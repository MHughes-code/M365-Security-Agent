using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SecurityAgent.Services;

public partial class AdvancedHuntingService
{
    internal const string ClientName = "hunting";
    internal const string EntraSource = "Entra ID";
    internal const string IdentitySource = "Identity logons (AD / AD FS / Cloud Apps)";
    internal const string UsbActions = """
        "UsbDriveMounted", "UsbDriveUnmounted", "PnpDeviceConnected", "PnpDeviceAllowed", "PnpDeviceBlocked",
        "ExternalDeviceConnected", "ExternalDeviceDisconnected", "RemovableStoragePolicyTriggered", "RemovableStorageFileEvent"
        """;
    internal const string SensorBinaries = """
        "MsSense.exe", "MsSenseS.exe", "SenseIR.exe", "SenseNdr.exe", "SenseCncProxy.exe",
        "SenseTVM.exe", "SenseCE.exe", "SenseSampleUploader.exe"
        """;
    internal const string SensorExpression = """
        InitiatingProcessFileName in~ ({{binaries}})
            or InitiatingProcessParentFileName in~ ({{binaries}})
            or InitiatingProcessFolderPath contains @"\Windows Defender Advanced Threat Protection\"
            or InitiatingProcessCommandLine contains @"\Windows Defender Advanced Threat Protection\"
        """;

    internal static readonly IReadOnlyDictionary<string, string[]> FileActions = new Dictionary<string, string[]>
    {
        ["viewed"] = ["FileAccessed", "FileAccessedExtended", "FilePreviewed"],
        ["edited"] = ["FileModified", "FileModifiedExtended"],
        ["uploaded"] = ["FileUploaded", "FileSyncUploadedFull"],
        ["downloaded"] = ["FileDownloaded", "FileSyncDownloadedFull"],
        ["deleted"] = ["FileDeleted", "FileRecycled", "FileDeletedFirstStageRecycleBin", "FileDeletedSecondStageRecycleBin"],
        ["shared"] = ["SharingSet", "SharingInvitationCreated", "SharingLinkCreated", "AnonymousLinkCreated",
            "CompanyLinkCreated", "SecureLinkCreated", "AddedToSharingLink", "AddedToSecureLink"],
        ["opened_via_link"] = ["SharingLinkUsed", "SecureLinkUsed", "AnonymousLinkUsed", "CompanyLinkUsed"],
        ["renamed"] = ["FileRenamed"],
        ["moved"] = ["FileMoved"],
        ["copied"] = ["FileCopied"],
        ["restored"] = ["FileRestored"]
    };
    internal static readonly string[] DeviceActivities = ["process", "network", "file", "all"];
    internal static readonly string[] DeviceActivityDetails = ["summary", "recent"];
    private static readonly string[] CoverageColumns = ["Timestamp", "FirstSeen", "LastSeen"];
    private static readonly string[] Severities = ["Low", "Medium", "High", "Critical"];
    private static readonly JsonSerializerOptions OutputJson = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };
    private readonly HttpClient _http;
    private readonly TokenService _tokenService;
    private readonly AgentConfiguration _config;
    private readonly OrganizationProfile _profile;
    private readonly IMemoryCache _cache;
    private readonly ILogger<AdvancedHuntingService> _logger;

    // KQL Templates for Tier 2 (auto-execute)
    private static readonly Dictionary<string, string> KqlTemplates = new()
    {
        ["search_emails"] = """
            EmailEvents
            | where {time_filter}
            | where SenderMailFromAddress =~ {email_address} or RecipientEmailAddress =~ {email_address}
            | project Timestamp, SenderMailFromAddress, RecipientEmailAddress,
                      Subject, DeliveryAction, DeliveryLocation, NetworkMessageId
            | order by Timestamp desc
            | take 100
            """,

        ["search_emails_by_subject"] = """
            EmailEvents
            | where {time_filter}
            | where Subject contains {keyword}
            | project Timestamp, SenderMailFromAddress, RecipientEmailAddress,
                      Subject, DeliveryAction, DeliveryLocation, NetworkMessageId
            | order by Timestamp desc
            | take 100
            """,

        ["search_email_urls"] = """
            EmailUrlInfo
            | where {time_filter}
            | join kind=inner EmailEvents on NetworkMessageId
            | where Url contains {url_pattern} or RecipientEmailAddress =~ {email_address}
            | project Timestamp, SenderMailFromAddress, RecipientEmailAddress,
                      Subject, Url, UrlDomain
            | order by Timestamp desc
            | take 100
            """,

        ["search_cloud_activity"] = """
            CloudAppEvents
            | where {time_filter}
            | where AccountDisplayName =~ {user_name}
                or AccountId =~ {user_name}
                or AccountObjectId =~ {user_name}
                or tostring(RawEventData.UserId) =~ {user_name}
            | project Timestamp, AccountDisplayName, AccountId, AccountObjectId, ActionType,
                      Application, ObjectName, IPAddress, City, CountryCode
            | order by Timestamp desc
            | take 100
            """,

        ["search_device_vulnerability_counts"] = """
            let PerDevice = materialize(
                DeviceTvmSoftwareVulnerabilities
                | where VulnerabilitySeverityLevel in ({severity_filter}) and isnotempty(DeviceId) and isnotempty(CveId)
                | project DeviceId, DeviceName, CveId, SoftwareName, VulnerabilitySeverityLevel
                | summarize Severity = max({severity_rank}), DeviceName = minif(DeviceName, isnotempty(DeviceName)),
                            SoftwareName = take_any(SoftwareName) by DeviceId, CveId
                | join kind=leftouter ({cve_knowledge}) on CveId
                | project DeviceId, DeviceName, CveId, Severity, Cvss, IsExploitAvailable, SoftwareName
                | partition hint.strategy=native by DeviceId (
                    sort by Cvss desc nulls last, CveId asc
                    | summarize DeviceName = minif(DeviceName, isnotempty(DeviceName)),
                                Total = count(), Critical = countif(Severity == 4), High = countif(Severity == 3),
                                Exploitable = countif(IsExploitAvailable == true), MaxCvss = max(Cvss),
                                TopCves = make_list_if(bag_pack("cve", CveId, "cvss", Cvss), isnotnull(Cvss), 5),
                                Software = make_set(SoftwareName, 5) by DeviceId
                )
            );
            let TotalDevices = toscalar(PerDevice | count);
            let Ranked = PerDevice | order by {sort_expression}, DeviceId asc | take {top};
            Ranked
            | join kind=leftouter (
                DeviceInfo
                | where Timestamp > ago(7d)
                | where DeviceId in (Ranked | project DeviceId) and isnotempty(DeviceName)
                | project DeviceId, Timestamp, RecentName = DeviceName
                | summarize arg_max(Timestamp, RecentName) by DeviceId
            ) on DeviceId
            | project DeviceId, DeviceName = coalesce(RecentName, DeviceName), Total, Critical, High,
                      Exploitable, MaxCvss, TopCves, Software, TotalDevices
            | order by {sort_expression}, DeviceId asc
            """,

        ["search_vulnerability_summary"] = """
            let AffectedDevices = toscalar(
                DeviceTvmSoftwareVulnerabilities
                | where isnotempty(CveId) and isnotempty(DeviceId)
                | summarize dcount(DeviceId)
            );
            DeviceTvmSoftwareVulnerabilities
            | where isnotempty(CveId)
            | project CveId, VulnerabilitySeverityLevel, CveTags, SoftwareVendor, OSPlatform,
                      SoftwareName, RecommendedSecurityUpdateId
            | summarize Severity = max({severity_rank}), ZeroDay = countif(CveTags has "ZeroDay") > 0,
                        WindowsUpdate = countif(({windows_os}) and isnotempty(RecommendedSecurityUpdateId)) > 0 by CveId
            | join kind=leftouter ({cve_knowledge}) on CveId
            | summarize TotalVulnerabilities = count(),
                        CriticalVulnerabilities = countif(Severity == 4),
                        HighVulnerabilities = countif(Severity == 3),
                        MediumVulnerabilities = countif(Severity == 2),
                        LowVulnerabilities = countif(Severity == 1),
                        ExploitableVulnerabilities = countif(IsExploitAvailable == true),
                        ZeroDayVulnerabilities = countif(ZeroDay),
                        WindowsUpdateListed = countif(WindowsUpdate),
                        OtherRemediation = countif(not(WindowsUpdate))
            | extend AffectedDevices = AffectedDevices
            """,

        ["search_device_vulnerabilities_detail"] = """
            DeviceTvmSoftwareVulnerabilities
            | where DeviceName =~ {device_name} or DeviceName startswith {device_name_dot}
            | where VulnerabilitySeverityLevel in ({severity_filter})
            | project DeviceName, CveId, VulnerabilitySeverityLevel, SoftwareName, SoftwareVersion,
                      RecommendedSecurityUpdate, RecommendedSecurityUpdateId
            | join kind=leftouter ({cve_knowledge}) on CveId
            | project DeviceName, CveId, VulnerabilitySeverityLevel, SoftwareName, SoftwareVersion,
                      CvssScore = Cvss, IsExploitAvailable, RecommendedSecurityUpdate, RecommendedSecurityUpdateId
            | order by CvssScore desc nulls last, CveId asc
            | take 200
            """,

        ["search_exploitable_vulnerabilities"] = """
            DeviceTvmSoftwareVulnerabilities
            | where isnotempty(CveId) and isnotempty(DeviceId)
            {optional_severity}
            | project CveId, DeviceId, DeviceName, SoftwareName, VulnerabilitySeverityLevel,
                      RecommendedSecurityUpdate
            | summarize SeverityRank = max({severity_rank}), Software = make_set(SoftwareName, 3),
                        DeviceCount = dcount(DeviceId), Devices = make_set(DeviceName, 10),
                        RecommendedSecurityUpdate = minif(RecommendedSecurityUpdate, isnotempty(RecommendedSecurityUpdate))
                by CveId
            | join kind=inner ({cve_knowledge} | where IsExploitAvailable == true) on CveId
            | project CveId, Severity = case(SeverityRank == 4, "Critical", SeverityRank == 3, "High",
                      SeverityRank == 2, "Medium", SeverityRank == 1, "Low", "Unknown"),
                      CvssScore = Cvss, Software, DeviceCount, Devices, RecommendedSecurityUpdate, PublishedDate
            | order by DeviceCount desc, CvssScore desc nulls last, CveId asc
            | take {top}
            """,

        ["search_windows_update_gaps"] = """
            DeviceTvmSoftwareVulnerabilities
            | where {windows_os}
            | where isnotempty(DeviceId) and isnotempty(RecommendedSecurityUpdateId)
            | project DeviceId, DeviceName, OSVersion, RecommendedSecurityUpdateId
            | summarize DeviceName = minif(DeviceName, isnotempty(DeviceName)), OSVersion = take_any(OSVersion)
                by DeviceId, RecommendedSecurityUpdateId
            | sort by DeviceId asc, RecommendedSecurityUpdateId asc
            | summarize DeviceName = minif(DeviceName, isnotempty(DeviceName)), OSVersion = take_any(OSVersion),
                        MissingUpdates = make_list(RecommendedSecurityUpdateId, 5), UpdateCount = count() by DeviceId
            | order by UpdateCount desc, DeviceId asc
            """,

        ["kpi_windows_update_gaps"] = """
            DeviceTvmSoftwareVulnerabilities
            | where {windows_os}
            | where isnotempty(DeviceId) and isnotempty(RecommendedSecurityUpdateId)
            | extend UpdateId = replace_regex(RecommendedSecurityUpdateId, @"(?i)^KB([0-9]+)$", @"\1")
            | where UpdateId !in (dynamic({excluded_update_ids}))
            | distinct DeviceId, UpdateId
            | summarize MissingUpdates = make_set(UpdateId), UpdateCount = count() by DeviceId
            """,

        // ── SharePoint / External Sharing ──

        ["search_external_sharing"] = """
            CloudAppEvents
            | where {time_filter}
            | where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
            | where ActionType in ("AddedToSharingLink", "AddedToSecureLink", "SharingInvitationCreated",
                                   "SharingSet", "SharingRevoked", "AnonymousLinkCreated",
                                   "AnonymousLinkUpdated", "AnonymousLinkUsed")
            | extend Target = tostring(RawEventData.TargetUserOrGroupName),
                     TargetType = tostring(RawEventData.TargetUserOrGroupType),
                     ObjectId = tostring(RawEventData.ObjectId),
                     SiteUrl = tostring(RawEventData.SiteUrl),
                     EventData = tostring(RawEventData.EventData),
                     LinkId = tostring(RawEventData.UniqueSharingId),
                     LinkScope = tostring(RawEventData.SharingLinkScope),
                     Permission = tostring(RawEventData.Permission)
            | extend Recipient = tolower(iff(Target contains "#ext#",
                         replace_regex(tostring(split(tolower(Target), "#ext#")[0]), @"^(.*)_([^_]*)$", @"\1@\2"), Target)),
                     LinkKind = extract(@"^SharingLinks\.[^.]+\.([^.]+)\.", 1, Target)
            | where ActionType startswith "Anonymous"
                 or (ActionType == "SharingSet" and Target contains ".Anonymous")
                 or ((TargetType =~ "Guest" or Target contains "#ext#"{external_invitation}){external_recipient})
            | project Timestamp, ActionType, AccountDisplayName, Target, TargetType, ObjectId, SiteUrl,
                      EventData, LinkId, LinkScope, Permission, Recipient, LinkKind
            | order by Timestamp desc
            | take 5000
            """,

        ["search_user_sharing"] = """
            CloudAppEvents
            | where {time_filter}
            | where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
            | where ActionType in ("SharingLinkCreated", "SharingInvitationCreated", "AnonymousLinkCreated",
                                    "AddedToSharingLink", "SharingSet", "SecureLinkCreated")
            | where AccountDisplayName =~ {user_name}
                or AccountId =~ {user_name}
                or AccountObjectId =~ {user_name}
            | extend SharedWith = tostring(RawEventData.TargetUserOrGroupName)
            | extend ItemName = tostring(RawEventData.ObjectId)
            | extend SiteUrl = tostring(RawEventData.SiteUrl)
            | project Timestamp, AccountDisplayName, ActionType, ItemName,
                      SharedWith, SiteUrl, IPAddress
            | order by Timestamp desc
            | take 100
            """,

        ["search_guest_activity"] = """
            CloudAppEvents
            | where {time_filter}
            | where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
            | where AccountId =~ {guest_email}
                or AccountDisplayName =~ {guest_name}
            | extend ItemName = tostring(RawEventData.ObjectId)
            | extend SiteUrl = tostring(RawEventData.SiteUrl)
            | project Timestamp, AccountDisplayName, AccountId, ActionType,
                      ItemName, SiteUrl, Application, IPAddress, CountryCode
            | order by Timestamp desc
            | take 200
            """,

        ["search_sign_ins"] = """
            EntraIdSignInEvents
            | where {time_filter}
            | where AccountUpn =~ {user_upn}
            {interactive_filter}
            | project Timestamp, Source = "Entra ID", Application, LogonType, ErrorCode,
                      Result = iff(ErrorCode == 0, "Success", "Failure"), IPAddress, Country, City,
                      DeviceName, ClientAppUsed, UserAgent, ConditionalAccessStatus, RiskLevelDuringSignIn
            | order by Timestamp desc
            | take 100
            """,

        ["search_identity_logons"] = """
            IdentityLogonEvents
            | where {time_filter}
            | where AccountUpn =~ {user_upn}
            | project Timestamp, Source = "Identity logons (AD / AD FS / Cloud Apps)", Application, LogonType,
                      ActionType, FailureReason, IPAddress, Location, DeviceName, Protocol, DestinationDeviceName
            | order by Timestamp desc
            | take 100
            """,

        ["search_file_activity"] = """
            CloudAppEvents
            | where {time_filter}
            | where ActionType in ({file_action_types})
            | where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
            | where AccountObjectId == {object_id} or tostring(RawEventData.UserId) =~ {user_upn}
            | extend FileName = coalesce(tostring(RawEventData.SourceFileName), extract(@"([^/]+)$", 1, ObjectName)),
                     SiteUrl = tostring(RawEventData.SiteUrl)
            | where isempty({site_contains}) or SiteUrl contains {site_contains}
            | where isempty({file_name_contains}) or FileName contains {file_name_contains}
            | project Timestamp, Action = case({file_action_mapping}, ""), ActionType, FileName,
                      FileUrl = ObjectName, SiteUrl, IPAddress, CountryCode,
                      Destination = iff(ActionType in ("FileCopied", "FileMoved", "FileRenamed"),
                          coalesce(tostring(RawEventData.DestinationFileName), tostring(RawEventData.DestinationRelativeUrl)), ""),
                      UserAgent = substring(UserAgent, 0, 200)
            | order by Timestamp desc
            """,

        ["search_usb_activity"] = """
            DeviceEvents
            | where {time_filter}
            | where ActionType in ({usb_actions})
            | where isempty({device_name}) or DeviceName =~ {device_name} or DeviceName startswith {device_name_dot}
            | extend Fields = parse_json(AdditionalFields)
            | extend ClassName = tostring(Fields.ClassName), MediaDeviceId = tostring(Fields.DeviceId),
                     Description = tostring(Fields.DeviceDescription), SerialNumber = tostring(Fields.SerialNumber),
                     ProductName = tostring(Fields.ProductName), MediaName = tostring(Fields.MediaName),
                     Verdict = tostring(Fields.RemovableStoragePolicyVerdict)
            | extend Category = case(
                ActionType in ("UsbDriveMounted", "UsbDriveUnmounted", "RemovableStorageFileEvent"), "Storage",
                ClassName in~ ("DiskDrive", "Volume", "CDROM") or MediaDeviceId startswith "USBSTOR", "Storage",
                ClassName =~ "WPD" or Description contains "MTP", "Portable device (MTP/WPD)",
                "Other")
            | where {include_other} or Category != "Other"
            | summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
                        Connections = countif(ActionType in ("PnpDeviceConnected", "ExternalDeviceConnected")),
                        Mounts = countif(ActionType == "UsbDriveMounted"),
                        Blocked = countif(ActionType == "PnpDeviceBlocked" or
                            (ActionType == "RemovableStoragePolicyTriggered" and Verdict in~ ("Deny", "Denied"))),
                        FileEvents = countif(ActionType == "RemovableStorageFileEvent"),
                        PolicyEvents = countif(ActionType == "RemovableStoragePolicyTriggered"),
                        Accounts = make_set_if(InitiatingProcessAccountName, isnotempty(InitiatingProcessAccountName))
                by DeviceName, Category, Item = coalesce(ProductName, Description, MediaName),
                   Id = coalesce(SerialNumber, MediaDeviceId)
            | order by LastSeen desc, DeviceName asc, Category asc, Item asc, Id asc
            """,

        ["search_device_activity"] = "{device_query}"
    };

    public AdvancedHuntingService(IHttpClientFactory httpClientFactory, TokenService tokenService,
        AgentConfiguration config, OrganizationProfile profile, ILogger<AdvancedHuntingService> logger,
        IMemoryCache cache)
    {
        _http = httpClientFactory.CreateClient(ClientName);
        _tokenService = tokenService;
        _config = config;
        _profile = profile;
        _logger = logger;
        _cache = cache;
    }

    // The scheduled reports consume Graph's raw response and supply their existing UTC date strings.
    public Task<string> RunTemplateQueryAsync(string templateName, Dictionary<string, string> parameters) =>
        RunTemplateQueryWithCancellationAsync(templateName, parameters, CancellationToken.None);

    internal async Task<string> RunTemplateQueryWithCancellationAsync(string templateName, Dictionary<string, string> parameters,
        CancellationToken ct)
    {
        try
        {
            var template = GetTemplate(templateName);
            var predicate = template.Contains("{time_filter}", StringComparison.Ordinal)
                ? $"Timestamp between (datetime({ReportDate(parameters["start_date"])}) .. datetime({ReportDate(parameters["end_date"])}))"
                : null;
            var query = RenderTemplate(templateName, parameters, predicate);
            var response = await ExecuteQueryAsync(query, ct);
            return response.Error is null ? response.Body! : JsonSerializer.Serialize(new { error = response.Error.Message, status = response.Error.Status });
        }
        catch (ArgumentException ex)
        {
            return JsonSerializer.Serialize(new { error = ex.Message, status = "invalid_input" });
        }
    }

    internal HuntingTimeWindow ResolveTimeWindow(string? start, string? end, DateTimeOffset now) =>
        HuntingTimeWindow.Resolve(start, end, now, _profile.TimeZone);

    internal static string TimeWindowResult(HuntingTimeWindow window) =>
        JsonSerializer.Serialize(new { status = "ok", window }, OutputJson);

    public Task<string> RunTemplateToolAsync(string templateName, Dictionary<string, string> parameters,
        CancellationToken cancellationToken = default) =>
        RunTemplateToolAsync(templateName, parameters, cancellationToken, windowNow: null);

    internal async Task<string> RunTemplateToolAsync(string templateName, Dictionary<string, string> parameters,
        CancellationToken cancellationToken, DateTimeOffset? windowNow)
    {
        var source = templateName;
        try
        {
            var template = GetTemplate(templateName);
            HuntingTimeWindow? window = null;
            if (template.Contains("{time_filter}", StringComparison.Ordinal) || templateName == "search_device_activity")
            {
                var now = windowNow ?? DateTimeOffset.UtcNow;
                window = HuntingTimeWindow.Resolve(parameters.GetValueOrDefault("start_date"),
                    parameters.GetValueOrDefault("end_date"), now, _profile.TimeZone,
                    defaultStartDays: templateName == "search_usb_activity" ? 7 : null);
            }

            var query = RenderTemplate(templateName, parameters, window?.KqlPredicate);
            if (templateName == "search_sign_ins")
            {
                var identityQuery = RenderTemplate("search_identity_logons", parameters, window!.KqlPredicate);
                var legs = await Task.WhenAll(
                    ReadQueryAsync(query, EntraSource, cancellationToken),
                    ReadQueryAsync(identityQuery, IdentitySource, cancellationToken));
                return Serialize(CombineSignIns(legs) with { Source = source, Window = window });
            }
            if (templateName == "search_file_activity")
            {
                var lookup = await SendAsync(HttpMethod.Get,
                    UserLookupPath(parameters["user_upn"]), null, cancellationToken);
                if (lookup.StatusCode == HttpStatusCode.NotFound)
                    return Serialize(new("invalid_input", source, Window: window, Message: "user not found"));
                if (lookup.Error is not null)
                    return Serialize(lookup.Error with { Source = source, Window = window });
                try
                {
                    using var document = JsonDocument.Parse(lookup.Body!);
                    if (!TryProperty(document.RootElement, "id", out var id) || id.ValueKind != JsonValueKind.String ||
                        string.IsNullOrWhiteSpace(id.GetString()))
                        return Serialize(new("failed", source, Window: window, Message: "malformed response"));
                    query = RenderTemplate(templateName, parameters, window!.KqlPredicate, id.GetString()!);
                }
                catch (JsonException)
                {
                    return Serialize(new("failed", source, Window: window, Message: "malformed response"));
                }
            }

            var result = await ReadQueryAsync(query, source, cancellationToken);
            if (templateName == "search_device_activity" && parameters.GetValueOrDefault("detail", "summary") == "summary")
                result = ApplyDeviceGroupLimit(result, parameters.GetValueOrDefault("activity", "all"));
            if (templateName == "search_device_vulnerability_counts" && result.Status == "ok")
            {
                var first = result.Rows?.FirstOrDefault();
                var total = first is not null && first.TryGetValue("TotalDevices", out var count) &&
                    count.ValueKind == JsonValueKind.Number && count.TryGetInt64(out var n) ? n : 0;
                result = result with { TotalDevices = total };
            }
            return Serialize(Trim(result with { Window = window }));
        }
        catch (ArgumentException ex)
        {
            return InvalidInput(source, ex.Message);
        }
    }

    public async Task<string> RunDynamicQueryAsync(string kql, CancellationToken cancellationToken = default)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(kql)))[..12];
        _logger.LogInformation("Executing approved hunting query: length {Length}, SHA-256 prefix {Hash}", kql.Length, hash);
        var result = Trim(await ReadQueryAsync(kql, "dynamic", cancellationToken));
        return Serialize(result.Status == "ok" ? result : result with { Query = kql });
    }

    internal static string InvalidInput(string source, string message) =>
        Serialize(new("invalid_input", source, Message: message));

    internal async Task<string> GetTableSchemaToolAsync(string tableName, CancellationToken cancellationToken) =>
        Serialize(Trim(await GetTableSchemaAsync(tableName, cancellationToken)));

    internal async Task<HuntingResult> GetTableSchemaAsync(string tableName, CancellationToken cancellationToken)
    {
        if (!TableNamePattern().IsMatch(tableName))
            return new("invalid_input", "schema", Message: "Invalid table name.");

        const string source = "schema";
        var cacheKey = (typeof(AdvancedHuntingService), tableName);
        if (_cache.TryGetValue<HuntingResult>(cacheKey, out var cached) && cached is not null)
            return cached;

        var result = await ReadQueryAsync($"{tableName} | getschema | project ColumnName, ColumnType", source, cancellationToken);
        if (result.Status == "ok")
            _cache.Set(cacheKey, result, TimeSpan.FromHours(24));
        return result;
    }

    private static string ReportDate(string value)
    {
        if (!DateTime.TryParseExact(value, ["yyyy-MM-dd", "yyyy-MM-dd'T'HH:mm:ss'Z'"],
                CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            throw new ArgumentException("Invalid report date.");
        return value;
    }

    private static string UserLookupPath(string upn)
    {
        var separator = upn.IndexOf('@');
        if (separator <= 0 || separator == upn.Length - 1 || upn.LastIndexOf('@') != separator ||
            upn.Any(character => char.IsWhiteSpace(character) || character is '/' or '\\'))
            throw new ArgumentException("A valid user principal name is required.");

        // OData requires key syntax for UPNs that begin with '$'.
        if (upn.StartsWith('$'))
            return "/users('" + Uri.EscapeDataString(upn.Replace("'", "''", StringComparison.Ordinal)) + "')?$select=id";
        return "/users/" + Uri.EscapeDataString(upn) + "?$select=id";
    }

    private static string GetTemplate(string templateName) =>
        KqlTemplates.TryGetValue(templateName, out var template)
            ? template
            : throw new ArgumentException($"Unknown template: {templateName}");

    internal string RenderTemplate(string templateName, Dictionary<string, string> parameters,
        string? predicate, string objectId = "")
    {
        var template = GetTemplate(templateName);
        _logger.LogInformation("Rendering hunting template {Template} with parameters {ParameterNames}",
            templateName, string.Join(", ", parameters.Keys));
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in parameters)
        {
            if (templateName == "kpi_windows_update_gaps" && name == "excluded_update_ids")
            {
                values[name] = JsonSerializer.Serialize(value.Split(',', StringSplitOptions.RemoveEmptyEntries));
                continue;
            }
            if (name is not ("start_date" or "end_date" or "actions" or "activity" or "detail" or "include_non_interactive" or
                "include_other" or "severity_filter" or "top" or "sort_by"))
                values[name] = KqlLiteral.Quote(value);
        }
        if (predicate is not null)
            values["time_filter"] = predicate;
        if (parameters.TryGetValue("severity_filter", out var severity))
            values["severity_filter"] = SeverityFilter(severity);
        if (parameters.TryGetValue("device_name", out var deviceName))
            values["device_name_dot"] = KqlLiteral.Quote(deviceName + ".");
        values["windows_os"] = WindowsOs;
        values["severity_rank"] = SeverityRank;
        values["cve_knowledge"] = CveKnowledge;

        switch (templateName)
        {
            case "search_external_sharing":
                values["external_invitation"] = "";
                values["external_recipient"] = "";
                if (_profile.OrganizationDomain is { } sharingDomain)
                {
                    values["external_invitation"] = """ or (ActionType == "SharingInvitationCreated" and isnotempty(Target) and Target contains "@")""";
                    values["external_recipient"] = $" and not(Recipient endswith {KqlLiteral.Quote("@" + sharingDomain)} or Recipient endswith {KqlLiteral.Quote("." + sharingDomain)})";
                }
                break;
            case "search_device_vulnerability_counts":
                values.TryAdd("severity_filter", SeverityFilter("Critical,High"));
                values["sort_expression"] = parameters.GetValueOrDefault("sort_by", "total") switch
                {
                    "total" => "Total desc",
                    "critical" => "Critical desc",
                    "exploitable" => "Exploitable desc",
                    "max_cvss" => "MaxCvss desc nulls last",
                    _ => throw new ArgumentException("Unknown sort_by. Use total, critical, exploitable, or max_cvss.")
                };
                values["top"] = ParseTop(parameters.GetValueOrDefault("top", "50"), 100).ToString(CultureInfo.InvariantCulture);
                break;
            case "search_exploitable_vulnerabilities":
                values["optional_severity"] = values.TryGetValue("severity_filter", out var filter)
                    ? $"| where VulnerabilitySeverityLevel in ({filter})" : "";
                values["top"] = ParseTop(parameters.GetValueOrDefault("top", "50"), 100).ToString(CultureInfo.InvariantCulture);
                break;
            case "search_sign_ins":
                values["interactive_filter"] = parameters.GetValueOrDefault("include_non_interactive") == "true"
                    ? "" : """| where LogonType has "interactiveUser" """;
                break;
            case "search_device_activity":
                values["device_query"] = DeviceQuery(parameters.GetValueOrDefault("activity", "all"),
                    parameters.GetValueOrDefault("detail", "summary"), predicate!,
                    RequiredValue(values, "device_name"), RequiredValue(values, "device_name_dot"));
                break;
            case "search_usb_activity":
                values.TryAdd("device_name", KqlLiteral.Quote(""));
                values.TryAdd("device_name_dot", KqlLiteral.Quote("."));
                values["usb_actions"] = UsbActions;
                values["include_other"] = parameters.GetValueOrDefault("include_other") == "true" ? "true" : "false";
                break;
            case "search_file_activity":
                values.TryAdd("site_contains", KqlLiteral.Quote(""));
                values.TryAdd("file_name_contains", KqlLiteral.Quote(""));
                values["object_id"] = KqlLiteral.Quote(objectId);
                ApplyFileActions(parameters.GetValueOrDefault("actions"), values);
                break;
        }
        return PlaceholderPattern().Replace(template, match => RequiredValue(values, match.Groups[1].Value));
    }

    private const string WindowsOs = """
        SoftwareVendor =~ "microsoft" and OSPlatform startswith "Windows"
        and (SoftwareName in~ ("windows_10", "windows_11") or SoftwareName startswith "windows_server")
        """;

    private const string SeverityRank = """
        case(VulnerabilitySeverityLevel == "Critical", 4, VulnerabilitySeverityLevel == "High", 3,
             VulnerabilitySeverityLevel == "Medium", 2, VulnerabilitySeverityLevel == "Low", 1, 0)
        """;

    private const string CveKnowledge = """
        DeviceTvmSoftwareVulnerabilitiesKB
        | project CveId, Cvss = toreal(CvssScore), IsExploitAvailable, PublishedDate, LastModifiedTime
        | summarize arg_max(LastModifiedTime, Cvss, IsExploitAvailable, PublishedDate) by CveId
        """;

    internal static int ParseTop(string value, int max)
    {
        if (int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var top) && top >= 1 && top <= max)
            return top;
        throw new ArgumentException($"top must be an integer from 1 to {max}.");
    }

    private static string RequiredValue(Dictionary<string, string> values, string key) =>
        values.TryGetValue(key, out var value) ? value : throw new ArgumentException($"Missing required parameter: {key}.");

    private static string SeverityFilter(string severity)
    {
        // Reports supply quoted items and tools supply plain items. Both are checked before encoding.
        var parts = severity.Split(',').Select(part => part.Trim().Trim('"')).ToArray();
        if (parts.Any(part => !Severities.Contains(part, StringComparer.OrdinalIgnoreCase)))
            throw new ArgumentException("Unknown severity.");
        return string.Join(", ", parts.Select(part =>
            KqlLiteral.Quote(Severities.First(value => value.Equals(part, StringComparison.OrdinalIgnoreCase)))));
    }

    private static void ApplyFileActions(string? input, Dictionary<string, string> values)
    {
        string[]? actions;
        try
        {
            actions = input is null ? FileActions.Keys.ToArray() : JsonSerializer.Deserialize<string[]>(input);
        }
        catch (JsonException)
        {
            throw new ArgumentException("File actions must be an array of strings.");
        }
        if (actions is null || actions.Length == 0 || actions.Any(action => action is null || !FileActions.ContainsKey(action)))
            throw new ArgumentException("Select at least one supported file action.");
        var distinct = actions.Distinct(StringComparer.Ordinal).ToArray();
        values["file_action_types"] = string.Join(", ", distinct.SelectMany(action => FileActions[action]).Select(KqlLiteral.Quote));
        values["file_action_mapping"] = string.Join(", ", distinct.Select(action =>
            $"ActionType in ({string.Join(", ", FileActions[action].Select(KqlLiteral.Quote))}), {KqlLiteral.Quote(action)}"));
    }

    private static string DeviceQuery(string activity, string detail, string predicate, string device, string deviceDot)
    {
        if (!DeviceActivities.Contains(activity, StringComparer.Ordinal))
            throw new ArgumentException("Unknown device activity.");
        if (!DeviceActivityDetails.Contains(detail, StringComparer.Ordinal))
            throw new ArgumentException("Unknown device activity detail.");
        var combined = activity == "all";
        var kinds = combined ? DeviceActivities.Where(kind => kind != "all") : [activity];
        var recent = detail == "recent";
        var sensor = SensorExpression.Replace("{{binaries}}", SensorBinaries, StringComparison.Ordinal);
        var legs = kinds.Select(kind =>
        {
            var table = kind switch
            {
                "process" => "DeviceProcessEvents",
                "network" => "DeviceNetworkEvents",
                _ => "DeviceFileEvents"
            };
            var processSensor = kind == "process" ? $" or FileName in~ ({SensorBinaries})" : "";
            var leg = $$"""
                {{table}}
                | where {{predicate}}
                | where DeviceName =~ {{device}} or DeviceName startswith {{deviceDot}}
                | extend InitiatingProcessParentFileName = tostring(column_ifexists("InitiatingProcessParentFileName", "")),
                         InitiatingProcessFolderPath = tostring(column_ifexists("InitiatingProcessFolderPath", "")),
                         InitiatingProcessCommandLine = tostring(column_ifexists("InitiatingProcessCommandLine", ""))
                | project Timestamp, DeviceName, ActionType,
                          FileName = tostring(column_ifexists("FileName", "")),
                          ProcessCommandLine = tostring(column_ifexists("ProcessCommandLine", "")),
                          RemoteUrl = tostring(column_ifexists("RemoteUrl", "")),
                          RemoteIP = tostring(column_ifexists("RemoteIP", "")),
                          LocalIP = tostring(column_ifexists("LocalIP", "")),
                          RemotePort = toint(column_ifexists("RemotePort", int(null))),
                          FolderPath = tostring(column_ifexists("FolderPath", "")),
                          AccountName = tostring(column_ifexists("AccountName", "")),
                          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName,
                          InitiatingProcessAccountDomain, InitiatingProcessAccountName,
                          LikelySensorActivity = {{sensor}}{{processSensor}}
                """;
            if (recent)
                return $"({leg})";

            var grouping = kind switch
            {
                "process" => """
                    SampleCommandLine = take_any(substring(ProcessCommandLine, 0, 300))
                    by DeviceName, FileName, InitiatingProcessFileName, AccountName, LikelySensorActivity
                    """,
                "network" => """
                    RemoteIPs = make_set(RemoteIP, 5)
                    by DeviceName, InitiatingProcessFileName, Destination = coalesce(RemoteUrl, RemoteIP),
                       RemotePort, ActionType, LikelySensorActivity
                    """,
                _ => """
                    SampleFile = take_any(FileName)
                    by DeviceName, ActionType, FolderPath, InitiatingProcessFileName, LikelySensorActivity
                    """
            };
            var kindColumn = combined ? $"\n| extend Kind = \"{kind}\"" : "";
            return $"""
                ({leg}
                | summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), {grouping}{kindColumn}
                | top 101 by Events desc)
                """;
        });
        var order = recent ? "order by Timestamp desc | take 200" :
            combined ? "order by Events desc, Kind asc" : "order by Events desc";
        return "union " + string.Join(",\n", legs) + " | " + order;
    }

    private static HuntingResult ApplyDeviceGroupLimit(HuntingResult result, string activity)
    {
        const int maxGroups = 100;
        if (result.Rows is not { Length: > maxGroups } rows)
            return result;

        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        var cappedKinds = new List<string>();
        var retained = new List<Dictionary<string, JsonElement>>(rows.Length);
        foreach (var row in rows)
        {
            var kind = activity == "all" && row.TryGetValue("Kind", out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString() ?? activity : activity;
            var count = counts[kind] = counts.GetValueOrDefault(kind) + 1;
            if (count <= maxGroups)
                retained.Add(row);
            else if (count == maxGroups + 1)
                cappedKinds.Add(kind);
        }

        return cappedKinds.Count == 0 ? result : result with
        {
            Rows = retained.ToArray(),
            TotalRows = retained.Count,
            GroupLimitReached = true,
            CappedKinds = cappedKinds.ToArray()
        };
    }

    private Task<GraphResponse> ExecuteQueryAsync(string query, CancellationToken cancellationToken) =>
        SendAsync(HttpMethod.Post, "/security/runHuntingQuery", JsonSerializer.Serialize(new { Query = query }), cancellationToken);

    private async Task<GraphResponse> SendAsync(HttpMethod method, string path, string? payload,
        CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, _config.HuntingTimeoutSeconds)));
        try
        {
            string token;
            try
            {
                token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, deadline.Token);
            }
            catch (Exception) when (!deadline.IsCancellationRequested)
            {
                return new(Error: new("failed", "", Message: "authentication failed"));
            }
            using var request = new HttpRequestMessage(method, _config.GraphBaseUrl.TrimEnd('/') + path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (payload is not null)
                request.Content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var body = await response.Content.ReadAsStringAsync(deadline.Token);
            if (response.IsSuccessStatusCode)
                return new(body, response.StatusCode);
            var error = MapError(response, body);
            _logger.LogWarning("Hunting Graph request failed with HTTP {StatusCode}: {Status}", (int)response.StatusCode, error.Status);
            return new(StatusCode: response.StatusCode, Error: error);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            return new(Error: new("timed_out", "", Message: "hunting deadline exceeded"));
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return new(Error: new("failed", "", Message: "network error"));
        }
    }

    private static HuntingResult MapError(HttpResponseMessage response, string body)
    {
        string? message = null;
        try
        {
            using var document = JsonDocument.Parse(body);
            if (TryProperty(document.RootElement, "error", out var error) &&
                TryProperty(error, "message", out var detail) && detail.ValueKind == JsonValueKind.String)
                message = detail.GetString();
        }
        catch (JsonException)
        {
            // Graph may return a non-JSON error page. The HTTP status is still available.
        }

        bool Contains(string text) => message?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;
        var status = response.StatusCode == HttpStatusCode.TooManyRequests || Contains("exceeded processing resources") ||
            Contains("allocated CPU") ? "throttled" :
            Contains("exceeded the timeout period") ? "timed_out" :
            Contains("excessive resource consumption") || Contains("Adjust use of the") ||
            Contains("exceeds the allowed size limit") ? "too_expensive" : "failed";
        object? retryAfter = null;
        if (status == "throttled")
        {
            if (response.Headers.RetryAfter?.Delta is TimeSpan delta)
                retryAfter = delta.TotalSeconds;
            else if (response.Headers.RetryAfter?.Date is DateTimeOffset date)
                retryAfter = Math.Max(0, Math.Ceiling((date - DateTimeOffset.UtcNow).TotalSeconds));
            else if (message is not null && RetryAfterPattern().Match(message) is { Success: true } match)
                retryAfter = match.Value;
        }
        var recognition = Contains("recognition error") || Contains("failed to resolve");
        message ??= $"Hunting request failed (HTTP {(int)response.StatusCode}).";
        return new(status, "", Message: message[..Math.Min(message.Length, 500)], RetryAfter: retryAfter)
        {
            Unresolved = status == "failed" && recognition
        };
    }

    private async Task<HuntingResult> ReadQueryAsync(string query, string source, CancellationToken cancellationToken)
    {
        var response = await ExecuteQueryAsync(query, cancellationToken);
        if (response.Error is not null)
            return response.Error with { Source = source };
        try
        {
            using var document = JsonDocument.Parse(response.Body!);
            if (!TryProperty(document.RootElement, "schema", out var schema) || schema.ValueKind != JsonValueKind.Array ||
                !TryProperty(document.RootElement, "results", out var results) || results.ValueKind != JsonValueKind.Array)
                throw new JsonException();
            var columns = schema.EnumerateArray().Select(column =>
                TryProperty(column, "name", out var name) && name.ValueKind == JsonValueKind.String &&
                !string.IsNullOrEmpty(name.GetString()) ? name.GetString()! : throw new JsonException()).ToArray();
            var rows = results.EnumerateArray().Select(row =>
            {
                if (row.ValueKind != JsonValueKind.Object)
                    throw new JsonException();
                var values = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                foreach (var column in columns)
                    values[column] = TryProperty(row, column, out var cell) ? cell.Clone() : JsonSerializer.SerializeToElement<object?>(null);
                return values;
            }).ToArray();
            return new("ok", source, Columns: columns, Rows: rows, TotalRows: rows.Length, ReturnedRows: rows.Length);
        }
        catch (JsonException)
        {
            return new("failed", source, Message: "malformed response");
        }
    }

    private HuntingResult CombineSignIns(HuntingResult[] results)
    {
        var success = results.Where(result => result.Status == "ok").ToArray();
        var failure = results.FirstOrDefault(result => result.Status != "ok");
        var availableRows = success.SelectMany(result => result.Rows!.Select(row => (result.Source, Row: row)))
            .OrderByDescending(entry => entry.Row.TryGetValue("Timestamp", out var timestamp) &&
                timestamp.ValueKind == JsonValueKind.String && timestamp.TryGetDateTimeOffset(out var instant) ? instant : default)
            .ToArray();
        var combined = Trim(new(success.Length == 2 ? "ok" : success.Length == 1 ? "partial" : failure!.Status, "",
            Columns: success.SelectMany(result => result.Columns!).Distinct(StringComparer.Ordinal).ToArray(),
            Rows: availableRows.Select(entry => entry.Row).ToArray(), TotalRows: availableRows.Length,
            Message: failure?.Message, RetryAfter: failure?.RetryAfter));
        var kept = availableRows.Take(combined.ReturnedRows);
        var legs = results.Select(result => new HuntingLeg(result.Source, result.Status,
            kept.Count(entry => entry.Source == result.Source),
            result.Message, result.RetryAfter)).ToArray();
        return combined with { Legs = legs };
    }

    private HuntingResult Trim(HuntingResult result) => Trim(result, _config, _profile.TimeZone);

    internal static HuntingResult Trim(HuntingResult result, AgentConfiguration config, TimeZoneInfo zone)
    {
        if (result.Rows is null)
            return result;

        var rows = new List<Dictionary<string, JsonElement>>();
        var budget = Math.Max(2, config.MaxHuntingResultChars);
        var length = 2; // Array brackets.
        var shortened = false;
        foreach (var original in result.Rows.Take(Math.Max(0, config.MaxHuntingResults)))
        {
            var row = new Dictionary<string, JsonElement>(original, StringComparer.Ordinal);
            var changed = false;
            foreach (var (column, value) in original)
            {
                if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 1000 } cell)
                    continue;
                const string suffix = "…[truncated]";
                var prefix = 1000 - suffix.Length;
                if (char.IsHighSurrogate(cell[prefix - 1]))
                    prefix--;
                row[column] = JsonSerializer.SerializeToElement(cell[..prefix] + suffix);
                changed = true;
            }
            var rowLength = JsonSerializer.Serialize(row, OutputJson).Length + (rows.Count == 0 ? 0 : 1);
            if (rowLength > budget - length)
                break;
            length += rowLength;
            rows.Add(row);
            shortened |= changed;
        }

        var dropped = rows.Count < result.TotalRows;
        var notes = new List<string>();
        if (!string.IsNullOrEmpty(result.Message))
            notes.Add(result.Message);
        if (dropped)
            notes.Add($"Showing {rows.Count:N0} of {result.TotalRows:N0} rows received. Refine the query for the rest.");
        if (shortened)
            notes.Add("Long string cells were truncated.");
        return result with
        {
            Rows = rows.ToArray(),
            ReturnedRows = rows.Count,
            Coverage = GetCoverage(rows, zone),
            Truncated = dropped || shortened,
            Message = notes.Count == 0 ? null : string.Join(" ", notes)
        };
    }

    private static HuntingCoverage? GetCoverage(List<Dictionary<string, JsonElement>> rows, TimeZoneInfo zone)
    {
        DateTimeOffset? first = null;
        DateTimeOffset? last = null;
        foreach (var row in rows)
        {
            foreach (var column in CoverageColumns)
            {
                if (!row.TryGetValue(column, out var cell) || cell.ValueKind != JsonValueKind.String ||
                    !cell.TryGetDateTime(out var dateTime))
                    continue;

                // Graph datetimes without an explicit offset are UTC.
                DateTimeOffset instant;
                if (dateTime.Kind == DateTimeKind.Unspecified)
                    instant = new DateTimeOffset(dateTime, TimeSpan.Zero);
                else if (!cell.TryGetDateTimeOffset(out instant))
                    continue;

                if (first is null || instant < first)
                    first = instant;
                if (last is null || instant > last)
                    last = instant;
            }
        }

        return first is { } firstEvent && last is { } lastEvent
            ? new(TimeZoneInfo.ConvertTime(firstEvent, zone), TimeZoneInfo.ConvertTime(lastEvent, zone))
            : null;
    }

    internal static bool TryProperty(JsonElement element, string name, out JsonElement value)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            if (element.TryGetProperty(name, out value))
                return true;
            foreach (var property in element.EnumerateObject())
            {
                if (property.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    value = property.Value;
                    return true;
                }
            }
        }
        value = default;
        return false;
    }

    internal static string Serialize(HuntingResult result) => JsonSerializer.Serialize(result with
    {
        Columns = result.Columns ?? [],
        Rows = result.Rows ?? []
    }, OutputJson);

    [GeneratedRegex(@"\{([a-z_]+)\}")]
    private static partial Regex PlaceholderPattern();

    [GeneratedRegex(@"\A[A-Za-z_][A-Za-z0-9_]{0,63}\z")]
    private static partial Regex TableNamePattern();

    [GeneratedRegex(@"again in [^.\r\n]{1,80}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RetryAfterPattern();

    private sealed record GraphResponse(string? Body = null, HttpStatusCode? StatusCode = null, HuntingResult? Error = null);
}

internal sealed record HuntingResult(string Status, string Source, HuntingTimeWindow? Window = null,
    string[]? Columns = null, Dictionary<string, JsonElement>[]? Rows = null, int TotalRows = 0,
    int ReturnedRows = 0, bool Truncated = false, string? Message = null, object? RetryAfter = null,
    string? Query = null, HuntingLeg[]? Legs = null, HuntingCoverage? Coverage = null,
    bool? GroupLimitReached = null, string[]? CappedKinds = null, long? TotalDevices = null)
{
    public bool? Partial { get; init; }
    public string? PartialNote { get; init; }
    public string? ErrorCode { get; init; }

    [JsonIgnore]
    public bool Unresolved { get; init; }
}

internal sealed record HuntingCoverage(DateTimeOffset FirstEvent, DateTimeOffset LastEvent);

internal sealed record HuntingLeg(string Source, string Status, int RowCount,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? Message,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] object? RetryAfter);

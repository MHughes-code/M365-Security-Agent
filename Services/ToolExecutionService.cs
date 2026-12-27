using Kusto.Language;
using Kusto.Language.Symbols;
using Kusto.Language.Syntax;
using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;
using System.Globalization;
using System.Text.Json;

namespace SecurityAgent.Services;

public class ToolExecutionService
{
    private readonly GraphApiService _graphService;
    private readonly DefenderApiService _defenderService;
    private readonly AdvancedHuntingService _huntingService;
    private readonly IntuneService _intuneService;
    private readonly ReportGeneratorService _reportGenerator;
    private readonly SharePointService _sharePoint;
    private readonly EmailService _email;
    private readonly ICredentialSource _credentialSource;
    private readonly CredentialMonitorOptions _credentialOptions;
    private readonly ILogger<ToolExecutionService> _logger;
    private readonly CoverageGapService? _coverage;
    private readonly OrganizationProfile? _profile;
    private readonly TimeProvider _clock;
    internal LogAnalyticsQueryService? LongTermLogs { get; }
    private static readonly HashSet<string> ForbiddenLogTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "union", "join", "lookup", "externaldata", "evaluate", "invoke", "set", "let", ";",
        "find", "search", "external_table", "adx", "arg", "stored_query_result", "stored_query_results"
    };
    private static readonly HashSet<string> ForbiddenLogFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "workspace", "app", "cluster", "database", "table", "resource", "materialize"
    };

    public ToolExecutionService(
        GraphApiService graphService,
        DefenderApiService defenderService,
        AdvancedHuntingService huntingService,
        IntuneService intuneService,
        ReportGeneratorService reportGenerator,
        SharePointService sharePoint,
        EmailService email,
        ICredentialSource credentialSource,
        CredentialMonitorOptions credentialOptions,
        ILogger<ToolExecutionService> logger,
        CoverageGapService? coverage = null, OrganizationProfile? profile = null, TimeProvider? clock = null,
        LogAnalyticsQueryService? longTermLogs = null)
    {
        _graphService = graphService;
        _defenderService = defenderService;
        _huntingService = huntingService;
        _intuneService = intuneService;
        _reportGenerator = reportGenerator;
        _sharePoint = sharePoint;
        _email = email;
        _credentialSource = credentialSource;
        _credentialOptions = credentialOptions;
        _logger = logger;
        _coverage = coverage;
        _profile = profile;
        _clock = clock ?? TimeProvider.System;
        LongTermLogs = longTermLogs;
    }

    /// <summary>
    /// Route a tool call to the appropriate service and return the result.
    /// </summary>
    public Task<string> ExecuteAsync(string toolName, string argumentsJson, CallerContext? caller = null) =>
        ExecuteWithCancellationAsync(toolName, argumentsJson, caller, CancellationToken.None);

    internal async Task<string> ExecuteWithCancellationAsync(string toolName, string argumentsJson, CallerContext? caller,
        CancellationToken cancellationToken, TurnProgress? progress = null)
    {
        if (toolName is "propose_advanced_hunting_query" or LogAnalyticsQueryService.ProposalTool)
            return """{"status":"failed","message":"Proposals are handled by the orchestrator."}""";

        if (toolName == LogAnalyticsQueryService.SchemaTool)
        {
            try
            {
                using var arguments = JsonDocument.Parse(argumentsJson);
                return LongTermLogs is { Options.Enabled: true } logs
                    ? await logs.SchemaToolAsync(GetRequiredHunting(arguments.RootElement, "table"), cancellationToken)
                    : AdvancedHuntingService.InvalidInput(toolName, "Long-term log search is disabled.");
            }
            catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
            {
                return AdvancedHuntingService.InvalidInput(toolName, "Provide a table from the long-term log allowlist.");
            }
        }

        var huntingTool = toolName.StartsWith("hunt_", StringComparison.Ordinal) || toolName is
            "get_hunting_table_schema" or "resolve_time_window" or "get_top_security_fixes" or "get_windows_update_gaps" or "get_coverage_gaps";

        try
        {
            using var arguments = JsonDocument.Parse(argumentsJson);
            var args = arguments.RootElement;
            if (huntingTool)
            {
                if (args.ValueKind != JsonValueKind.Object)
                    return AdvancedHuntingService.InvalidInput(toolName, "Tool arguments must be an object.");
                _logger.LogInformation("Executing hunting tool {Tool} with parameters {ParameterNames}",
                    toolName, string.Join(", ", args.EnumerateObject().Select(property => property.Name)));
            }
            else
            {
                _logger.LogInformation("Executing tool {Tool} with parameters {ParameterNames}", toolName,
                    args.ValueKind == JsonValueKind.Object
                        ? string.Join(", ", args.EnumerateObject().Select(property => property.Name)) : "");
            }
            return toolName switch
            {
                // ── Tier 1: Targeted Queries ──
                "resolve_user" => await _graphService.ResolveUserAsync(
                    GetRequired(args, "search_term"), ct: cancellationToken),

                "get_risk_detections" => await _graphService.GetRiskDetectionsAsync(
                    GetRequired(args, "user_id"),
                    GetOptional(args, "since"), ct: cancellationToken),

                "get_risky_sign_ins" => await _graphService.GetRiskySignInsAsync(
                    GetRequired(args, "user_id"),
                    GetOptional(args, "since"),
                    GetOptional(args, "risk_level"), ct: cancellationToken),

                "get_vulnerable_machines" => await _defenderService.GetMachinesAsync(
                    GetOptional(args, "device_type"),
                    GetOptional(args, "min_exposure"), ct: cancellationToken),

                "get_machine_vulnerabilities" => await _defenderService.GetMachineVulnerabilitiesAsync(
                    GetRequired(args, "machine_id"),
                    GetOptional(args, "min_severity"), ct: cancellationToken),

                "get_security_recommendations" => await _defenderService.GetRecommendationsAsync(
                    relatedSoftware: GetOptional(args, "related_software"), ct: cancellationToken),

                "get_top_security_fixes" => JsonSerializer.Serialize(new
                {
                    status = "ok",
                    recommendations = await _defenderService.GetTopRecommendationsWithCancellationAsync(
                        AdvancedHuntingService.ParseTop(TopArgument(args, "10"), 50), cancellationToken)
                }),

                "get_coverage_gaps" => await GetCoverageGapsAsync(cancellationToken),

                "get_windows_update_gaps" => await GetWindowsUpdateGapsAsync(cancellationToken),

                "get_incidents" => await _graphService.GetIncidentsAsync(
                    GetOptional(args, "severity"),
                    GetOptional(args, "status"),
                    GetOptional(args, "since"), ct: cancellationToken),

                // ── Intune / Device Management ──
                "get_device_compliance_summary" => await _intuneService.GetDeviceComplianceSummaryAsync(ct: cancellationToken),

                "get_noncompliant_devices" => await _intuneService.GetNoncompliantDevicesAsync(
                    GetOptional(args, "os_filter"), ct: cancellationToken),

                "get_compliance_policies" => await _intuneService.GetCompliancePoliciesAsync(ct: cancellationToken),

                "get_windows_update_rings" => await _intuneService.GetWindowsUpdateRingsAsync(ct: cancellationToken),

                "get_windows_update_status" => await _intuneService.GetWindowsUpdateStatusAsync(ct: cancellationToken),

                "get_intune_device_details" => await _intuneService.GetDeviceDetailsAsync(
                    GetRequired(args, "device_name"), ct: cancellationToken),

                "get_stale_devices" => await _intuneService.GetStaleDevicesAsync(
                    args.TryGetProperty("days_inactive", out var days) ? days.GetInt32() : 30, ct: cancellationToken),

                "get_devices_by_user" => await _intuneService.GetDevicesByUserAsync(
                    GetRequired(args, "user"), ct: cancellationToken),

                // ── SharePoint / Guest Access ──
                "get_guest_users" => await _graphService.GetGuestUsersWithCancellationAsync(cancellationToken),

                "get_guest_user_details" => await _graphService.GetGuestUserDetailsAsync(
                    GetRequired(args, "guest_id"), ct: cancellationToken),

                "get_hunting_table_schema" => await _huntingService.GetTableSchemaToolAsync(
                    GetRequiredHunting(args, "table_name"), cancellationToken),

                "resolve_time_window" => ResolveTimeWindow(args),

                // ── Tier 2: Template Hunting ──
                "hunt_emails" => await RunDatedTemplateAsync(
                    "search_emails", args,
                    new Dictionary<string, string>
                    {
                        ["email_address"] = GetRequiredHunting(args, "email_address")
                    }, cancellationToken),

                "hunt_emails_by_subject" => await RunDatedTemplateAsync(
                    "search_emails_by_subject", args,
                    new Dictionary<string, string>
                    {
                        ["keyword"] = GetRequiredHunting(args, "keyword")
                    }, cancellationToken),

                "hunt_sign_in_activity" => await RunDatedTemplateAsync(
                    "search_sign_ins", args,
                    new Dictionary<string, string>
                    {
                        ["user_upn"] = GetRequiredHunting(args, "user_upn"),
                        ["include_non_interactive"] = GetOptionalBoolean(args, "include_non_interactive")
                    }, cancellationToken),

                "hunt_device_activity" => await RunDatedTemplateAsync(
                    "search_device_activity", args,
                    new Dictionary<string, string>
                    {
                        ["device_name"] = GetRequiredHunting(args, "device_name"),
                        ["activity"] = GetOptional(args, "activity") ?? "all",
                        ["detail"] = GetOptional(args, "detail") ?? "summary"
                    }, cancellationToken),

                "hunt_cloud_activity" => await RunDatedTemplateAsync(
                    "search_cloud_activity", args,
                    new Dictionary<string, string>
                    {
                        ["user_name"] = GetRequiredHunting(args, "user_name")
                    }, cancellationToken),

                "hunt_email_urls" => await RunDatedTemplateAsync(
                    "search_email_urls", args,
                    new Dictionary<string, string>
                    {
                        ["url_pattern"] = GetOptional(args, "url_pattern") ?? "",
                        ["email_address"] = GetOptional(args, "email_address") ?? ""
                    }, cancellationToken),

                "hunt_device_vulnerabilities" => await _huntingService.RunTemplateToolAsync(
                    "search_device_vulnerability_counts", VulnerabilityArguments(args), cancellationToken),

                "hunt_exploitable_vulnerabilities" => await _huntingService.RunTemplateToolAsync(
                    "search_exploitable_vulnerabilities", VulnerabilityArguments(args), cancellationToken),

                "hunt_device_vulnerabilities_detail" => await _huntingService.RunTemplateToolAsync(
                    "search_device_vulnerabilities_detail",
                    new Dictionary<string, string>
                    {
                        ["device_name"] = GetRequiredHunting(args, "device_name"),
                        ["severity_filter"] = GetRequiredHunting(args, "min_severity")
                    }, cancellationToken),

                // ── SharePoint / External Sharing Hunting ──
                "hunt_external_sharing" => await RunDatedTemplateAsync(
                    "search_external_sharing", args, [], cancellationToken),

                "hunt_user_sharing_activity" => await RunDatedTemplateAsync(
                    "search_user_sharing", args,
                    new Dictionary<string, string>
                    {
                        ["user_name"] = GetRequiredHunting(args, "user_name")
                    }, cancellationToken),

                "hunt_guest_activity" => await RunDatedTemplateAsync(
                    "search_guest_activity", args,
                    new Dictionary<string, string>
                    {
                        ["guest_email"] = GetRequiredHunting(args, "guest_email"),
                        ["guest_name"] = GetOptional(args, "guest_name") ?? ""
                    }, cancellationToken),

                "hunt_file_activity" => await RunDatedTemplateAsync(
                    "search_file_activity", args, FileActivityParameters(args), cancellationToken),

                "hunt_usb_activity" => await RunDatedTemplateAsync(
                    "search_usb_activity", args, UsbActivityParameters(args), cancellationToken, requireStart: false),

                // ── Report Generation ──
                "generate_security_report" => await HandleReportGeneration(args, caller, progress, cancellationToken),

                "get_expiring_credentials" => await HandleExpiringCredentialsAsync(args),

                _ when huntingTool => AdvancedHuntingService.InvalidInput(toolName, $"Unknown tool: {toolName}"),
                _ => JsonSerializer.Serialize(new { error = $"Unknown tool: {toolName}" })
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (ArgumentException ex) when (huntingTool)
        {
            return AdvancedHuntingService.InvalidInput(toolName, ex.Message);
        }
        catch (Exception ex) when (huntingTool && ex is JsonException or InvalidOperationException)
        {
            return AdvancedHuntingService.InvalidInput(toolName, "Invalid hunting tool arguments.");
        }
        catch (Exception ex)
        {
            SafeApiLog.Failure(_logger, $"Error executing tool {toolName}", ex);
            return JsonSerializer.Serialize(new { error = $"Tool execution failed: {ex.Message}" });
        }
    }

    public async Task<ProposalCheck> CheckProposalAsync(string argumentsJson, CancellationToken ct)
    {
        const string source = "propose_advanced_hunting_query";
        ct.ThrowIfCancellationRequested();
        try
        {
            using var arguments = JsonDocument.Parse(argumentsJson);
            var kql = GetRequiredHunting(arguments.RootElement, "kql_query").Trim();
            var explanation = GetRequiredHunting(arguments.RootElement, "explanation");
            var scope = GetRequiredHunting(arguments.RootElement, "estimated_scope");
            if (kql.Length > 10_000)
                return new(Error: AdvancedHuntingService.InvalidInput(source, "KQL must be 10,000 characters or fewer."));

            var diagnostics = await new KqlProposalValidator(_huntingService, _logger).ValidateAsync(kql, ct);
            if (diagnostics.Length != 0)
            {
                _logger.LogInformation("Hunting proposal rejected: invalid_query, {DiagnosticCount} diagnostics", diagnostics.Length);
                return new(Error: JsonSerializer.Serialize(new { status = "invalid_query", diagnostics }));
            }

            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(kql)))[..12];
            _logger.LogInformation("Hunting query proposed: length {Length}, SHA-256 prefix {Hash}", kql.Length, hash);
            return new(kql, explanation, scope);
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            return new(Error: AdvancedHuntingService.InvalidInput(source, "Invalid hunting tool arguments."));
        }
    }

    internal async Task<ProposalCheck> CheckLongTermProposalAsync(string argumentsJson, CancellationToken ct)
    {
        static ProposalCheck Invalid(string message, bool query = false) => new(Error: query
            ? JsonSerializer.Serialize(new { status = "invalid_query", source = LogAnalyticsQueryService.ProposalTool, message })
            : AdvancedHuntingService.InvalidInput(LogAnalyticsQueryService.ProposalTool, message));

        ct.ThrowIfCancellationRequested();
        if (LongTermLogs is not { Options.Enabled: true } logs)
            return Invalid("Long-term log search is disabled.");

        string table;
        string body;
        string explanation;
        HuntingTimeWindow window;
        try
        {
            using var arguments = JsonDocument.Parse(argumentsJson);
            var args = arguments.RootElement;
            if (!logs.Options.Tables.TryGetValue(GetRequiredHunting(args, "table").Trim(), out var canonical))
                return Invalid("Choose a table from the long-term log allowlist.");
            table = canonical;
            body = GetRequiredHunting(args, "query_body");
            explanation = GetRequiredHunting(args, "explanation").Trim();
            if (body.Length > 5000 || !body.TrimStart().StartsWith('|'))
                return Invalid("Provide a pipeline starting with | and containing no more than 5,000 characters.");
            if (explanation.Length == 0)
                return Invalid("Provide a plain-English explanation.");
            var (start, end, capturedNow) = GetHuntingBounds(args, requireStart: true,
                maxLookbackHours: LongTermLogOptions.MaxLookbackHours);
            var now = capturedNow ?? HuntingTimeWindow.WholeSecond(_clock.GetUtcNow());
            window = HuntingTimeWindow.ResolveLongTerm(start!, end, now, _profile?.TimeZone ?? TimeZoneInfo.Utc,
                logs.Options.MaxWindowDays);
        }
        catch (ArgumentException ex)
        {
            return Invalid(ex.Message);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return Invalid("Invalid long-term log tool arguments.");
        }

        var tokens = KustoCode.Parse(body).GetLexicalTokens();
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i].Text;
            if (ForbiddenLogTokens.Contains(token) ||
                (ForbiddenLogFunctions.Contains(token) && i + 1 < tokens.Count && tokens[i + 1].Text == "("))
                return Invalid($"The pipeline cannot use {token} in long-term log searches.", query: true);
        }

        // Kusto stores comments as token trivia. Keep literal text intact.
        body = string.Concat(tokens.Select(token =>
            string.Concat(token.Trivia.Select(character => char.IsWhiteSpace(character) ? character : ' ')) + token.Text)).Trim();
        var query = $"{table}\n| where {window.KqlPredicate}\n{body}";
        if (KqlProposalValidator.SyntaxErrors(query).Length != 0)
            return Invalid("The pipeline has invalid KQL syntax.", query: true);

        var duration = window.EndUtc - window.StartUtc;
        var estimate = await logs.EstimateAsync(table, duration, ct);
        if (estimate > logs.Options.MaxScanGb)
            return Invalid($"The estimated scan exceeds {logs.Options.MaxScanGb} GB. Narrow the window or question.");
        if (estimate is null && duration > TimeSpan.FromDays(31))
            return Invalid("The scan estimate is unknown. Narrow the window to 31 days or less.");

        var schema = await logs.GetSchemaAsync(table, ct);
        if (schema is null)
            return Invalid("Couldn't check the table's columns; try again shortly.", query: true);
        var approvedTable = new TableSymbol(table, schema.Select(column =>
            new ColumnSymbol(column.Name, ScalarTypes.GetSymbol(column.Type) ?? ScalarTypes.Unknown)));
        var globals = GlobalState.Default.WithDatabase(new DatabaseSymbol("LongTermLogs", [approvedTable]));
        var analyzed = KustoCode.ParseAndAnalyze(query, globals);
        if (analyzed.GetDiagnostics().Count != 0 || analyzed.Syntax.GetDescendants<Expression>().Any(expression =>
            expression.ReferencedSymbol is DatabaseSymbol or ClusterSymbol ||
            expression is NameReference && expression.ReferencedSymbol is TableSymbol referenced &&
            !ReferenceEquals(referenced, approvedTable)))
            return Invalid("The pipeline must use known columns and functions and reference only the approved table.", query: true);

        var note = window.Note;
        if (logs.Options.DataStartDate is { } dataStart && DateOnly.FromDateTime(window.StartLocal.DateTime) < dataStart)
            note += FormattableString.Invariant($" (data collection started {dataStart:yyyy-MM-dd})");
        return new(query, explanation, note, LongTerm: new(table, logs.Options.WorkspaceId!.Value,
            window.StartUtc, window.EndUtc, estimate, logs.Options.LakeTables.Contains(table)));
    }

    public async Task<string> RunApprovedHuntingQueryAsync(string kql, CancellationToken ct)
    {
        try
        {
            return await _huntingService.RunDynamicQueryAsync(kql, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Approved hunting query failed: {ExceptionType}", ex.GetType().Name);
            return """{"status":"failed","source":"dynamic","message":"Tool execution failed."}""";
        }
    }

    public sealed record ProposalCheck(string? Kql = null, string? Explanation = null,
        string? EstimatedScope = null, string? Error = null, LongTermProposal? LongTerm = null);

    public sealed record LongTermProposal(string Table, Guid WorkspaceId, DateTimeOffset WindowStartUtc,
        DateTimeOffset WindowEndUtc, decimal? EstimatedScanGb, bool IsDataLake);

    private async Task<string> HandleExpiringCredentialsAsync(JsonElement args)
    {
        CredentialScan scan;
        try
        {
            scan = await _credentialSource.ScanAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            if (ex is DirectoryResponseException directoryError)
                _logger.LogWarning("Credential scan failed: Graph status {Status}", (int?)directoryError.StatusCode ?? 0);
            else
                _logger.LogWarning("Credential inventory scan failed: {ExceptionType}", ex.GetType().Name);
            return JsonSerializer.Serialize(new { error = "Could not read credential expiry data." });
        }

        var zone = _credentialOptions.TimeZone;
        var records = CredentialEvaluator.Evaluate(scan.Owners, DateTimeOffset.UtcNow, zone,
            _credentialOptions.Thresholds, _credentialOptions.ExcludedAppIds, GetCredentialDaysAhead(args));
        const int maxRecords = 50;
        return JsonSerializer.Serialize(new
        {
            records = records.Take(maxRecords).Select(record => new
            {
                ownerName = record.OwnerDisplayName,
                ownerType = CredentialDigestBuilder.OwnerTypeLabel(record.OwnerType),
                kind = record.Kind.ToString(),
                credentialName = record.CredentialDisplayName,
                localEndDate = CredentialDigestBuilder.LocalEndDate(record.EndDateTime, zone),
                daysRemaining = record.DaysRemaining,
                newerCredentialExists = record.HasReplacement
            }),
            omitted = Math.Max(0, records.Count - maxRecords),
            skippedEntries = scan.SkippedOwners + scan.SkippedCredentials
        });
    }

    internal static int GetCredentialDaysAhead(JsonElement args)
    {
        if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty("days_ahead", out var days) ||
            days.ValueKind != JsonValueKind.Number)
            return 30;

        if (days.TryGetInt32(out var value))
            return Math.Clamp(value, 1, 365);

        var raw = days.GetRawText();
        return raw.AsSpan().TrimStart('-').IndexOfAnyExceptInRange('0', '9') >= 0 ? 30
            : raw[0] == '-' ? 1 : 365;
    }

    // ── Helper methods for argument extraction ──

    private static string TopArgument(JsonElement args, string fallback)
    {
        if (!args.TryGetProperty("top", out var top))
            return fallback;
        if (top.ValueKind != JsonValueKind.Number || !top.TryGetInt32(out _))
            throw new ArgumentException("top must be an integer.");
        return top.GetRawText();
    }

    private static Dictionary<string, string> VulnerabilityArguments(JsonElement args)
    {
        var parameters = new Dictionary<string, string> { ["top"] = TopArgument(args, "50") };
        if (GetOptional(args, "severity") is { } severity)
            parameters["severity_filter"] = severity;
        if (GetOptional(args, "sort_by") is { } sort)
            parameters["sort_by"] = sort;
        return parameters;
    }

    private async Task<string> GetCoverageGapsAsync(CancellationToken cancellationToken)
    {
        var result = await _coverage!.GetCoverageAsync(_clock.GetUtcNow(), cancellationToken);
        return JsonSerializer.Serialize(new { status = "ok", result.Gaps, result.CouldBeOnboarded });
    }

    private async Task<string> GetWindowsUpdateGapsAsync(CancellationToken cancellationToken)
    {
        var hunting = await _huntingService.RunTemplateToolAsync("search_windows_update_gaps", [], cancellationToken);
        using var document = JsonDocument.Parse(hunting);
        var root = document.RootElement;
        if (CoverageGapService.Text(root, "status") != "ok")
            return hunting;
        var coverage = await _coverage!.GetCoverageAsync(_clock.GetUtcNow(), cancellationToken);
        var rows = CoverageGapService.JoinWindowsUpdates(root.GetProperty("rows").EnumerateArray(), coverage, _profile!);
        return JsonSerializer.Serialize(new
        {
            status = "ok", description = "Defender-observed missing updates",
            rows, truncated = root.GetProperty("truncated").GetBoolean()
        });
    }

    private async Task<string> HandleReportGeneration(JsonElement args, CallerContext? caller, TurnProgress? progress,
        CancellationToken ct)
    {
        var reportType = GetRequired(args, "report_type");
        var (sendEmail, emailTo, error) = ResolveReportRecipients(args, caller);
        if (error is not null)
            return JsonSerializer.Serialize(new { error });

        var results = new Dictionary<string, object>();
        var now = _clock.GetUtcNow();
        var trigger = new ReportTrigger(ReportTriggerKind.OnDemand, caller?.DisplayName);
        var dateStamp = _profile!.FormatLocalDate(now.UtcDateTime);

        // The HTTP API and scheduled reports retain their existing report cancellation behavior.
        var gatheringToken = progress is null ? CancellationToken.None : ct;
        if (reportType is "devices" or "both")
            await GenerateAndDeliverAsync("devicesReport", "Devices & Vulnerabilities Report",
                $"Devices-Vulnerabilities-Report-{dateStamp}.html", _reportGenerator.GenerateDevicesReportWithCancellationAsync);
        if (reportType is "sharepoint" or "both")
            await GenerateAndDeliverAsync("sharePointReport", "SharePoint & External Access Report",
                $"SharePoint-External-Access-Report-{dateStamp}.html", _reportGenerator.GenerateSharePointReportWithCancellationAsync);
        if (reportType == "kpi")
            await GenerateAndDeliverAsync("kpiReport", ReportGeneratorService.KpiReportName,
                KpiService.OnDemandFileName(_profile.ToLocal(now.UtcDateTime)), _reportGenerator.GenerateKpiReportAsync);
        gatheringToken.ThrowIfCancellationRequested();

        return JsonSerializer.Serialize(new
        {
            status = "success",
            message = $"Report(s) generated and uploaded to SharePoint.",
            reports = results
        });

        async Task GenerateAndDeliverAsync(string key, string name, string fileName,
            Func<ReportTrigger, DateTimeOffset, CancellationToken, Task<string>> generate)
        {
            gatheringToken.ThrowIfCancellationRequested();
            _logger.LogInformation("Generating {ReportName} on demand", name);
            var html = await generate(trigger, now, gatheringToken);
            gatheringToken.ThrowIfCancellationRequested();

            using var delivery = progress is null ? null : new CancellationTokenSource(TimeSpan.FromSeconds(60), _clock);
            var deliveryToken = delivery?.Token ?? CancellationToken.None;
            var url = await _sharePoint.UploadReportAsync(fileName, html, deliveryToken);
            TurnProgress.UploadedReport? uploaded = null;
            if (progress is not null && Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
                (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
            {
                uploaded = new(name, url, sendEmail);
                progress.UploadedReports.Add(uploaded);
            }

            var emailSent = false;
            try
            {
                emailSent = sendEmail && await _email.SendReportWithAttachmentAsync(name, url, html, fileName,
                    trigger, emailTo, deliveryToken);
            }
            catch (OperationCanceledException) when (deliveryToken.IsCancellationRequested)
            {
                _logger.LogWarning("Report email exceeded its delivery deadline for {ReportName}", name);
            }

            if (uploaded is not null)
                uploaded.EmailSent = emailSent;
            results[key] = new { sharePointUrl = url, emailSent };
        }
    }

    internal static (bool SendEmail, string? Recipients, string? Error) ResolveReportRecipients(
        JsonElement args, CallerContext? caller)
    {
        var sendEmail = args.TryGetProperty("send_email", out var email) && email.GetBoolean();
        var sendToSelf = args.TryGetProperty("email_to_self", out var self) && self.GetBoolean();
        if (!sendEmail && !sendToSelf)
            return (false, null, null);

        if (sendToSelf && caller?.InternalMail is null)
            return (false, null, "The current user's e-mail address is not available. Ask the user for an address.");

        var explicitRecipients = GetOptional(args, "email_to")?
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
        var recipients = sendToSelf ? [.. explicitRecipients, caller!.InternalMail!] : explicitRecipients;
        return (true, recipients.Length == 0 ? null : string.Join(',', recipients), null);
    }

    private static string GetRequired(JsonElement args, string propertyName)
    {
        if (args.TryGetProperty(propertyName, out var value))
        {
            return value.GetString() ?? throw new ArgumentException($"Required parameter '{propertyName}' is null");
        }
        throw new ArgumentException($"Required parameter '{propertyName}' is missing");
    }

    private static string? GetOptional(JsonElement args, string propertyName)
    {
        return args.TryGetProperty(propertyName, out var value) ? value.GetString() : null;
    }

    private static string GetRequiredHunting(JsonElement args, string name)
    {
        var value = GetRequired(args, name);
        return !string.IsNullOrWhiteSpace(value) ? value : throw new ArgumentException($"Required parameter '{name}' is empty.");
    }

    private static string GetOptionalBoolean(JsonElement args, string name) =>
        args.TryGetProperty(name, out var value) && value.GetBoolean() ? "true" : "false";

    private string ResolveTimeWindow(JsonElement args)
    {
        var (start, end, now) = GetHuntingBounds(args, requireStart: true);
        return AdvancedHuntingService.TimeWindowResult(
            _huntingService.ResolveTimeWindow(start, end, now ?? DateTimeOffset.UtcNow));
    }

    private Task<string> RunDatedTemplateAsync(string template, JsonElement args, Dictionary<string, string> parameters,
        CancellationToken cancellationToken, bool requireStart = true)
    {
        var (start, end, now) = GetHuntingBounds(args, requireStart);
        if (start is not null)
            parameters["start_date"] = start;
        parameters["end_date"] = end ?? "";
        return _huntingService.RunTemplateToolAsync(template, parameters, cancellationToken, now);
    }

    private (string? Start, string? End, DateTimeOffset? Now) GetHuntingBounds(JsonElement args, bool requireStart, int maxLookbackHours = 720)
    {
        var start = GetOptional(args, "start_date");
        var end = GetOptional(args, "end_date");
        start = string.IsNullOrWhiteSpace(start) ? null : start;
        end = string.IsNullOrWhiteSpace(end) ? null : end;

        if (!args.TryGetProperty("lookback_hours", out var lookback))
        {
            if (requireStart && start is null)
                throw new ArgumentException("Provide start_date or lookback_hours.");
            return (start, end, null);
        }

        if (start is not null || end is not null)
            throw new ArgumentException("Use lookback_hours without start_date or end_date.");
        if (lookback.ValueKind != JsonValueKind.Number || !lookback.TryGetDecimal(out var hours) ||
            hours < 1 || hours > maxLookbackHours || hours != decimal.Truncate(hours) ||
            !JsonElement.DeepEquals(lookback, JsonSerializer.SerializeToElement((int)hours)))
            throw new ArgumentException($"lookback_hours must be a whole number from 1 to {maxLookbackHours}.");

        var now = HuntingTimeWindow.WholeSecond(_clock.GetUtcNow());
        const string format = "yyyy-MM-dd'T'HH:mm:ss'Z'";
        return (now.AddHours(-(int)hours).ToString(format, CultureInfo.InvariantCulture),
            now.ToString(format, CultureInfo.InvariantCulture), now);
    }

    private static Dictionary<string, string> FileActivityParameters(JsonElement args)
    {
        var parameters = new Dictionary<string, string>
        {
            ["user_upn"] = GetRequiredHunting(args, "user_upn"),
            ["site_contains"] = GetOptional(args, "site_contains") ?? "",
            ["file_name_contains"] = GetOptional(args, "file_name_contains") ?? ""
        };
        if (args.TryGetProperty("actions", out var actions))
            parameters["actions"] = actions.GetRawText();
        return parameters;
    }

    private static Dictionary<string, string> UsbActivityParameters(JsonElement args)
    {
        var parameters = new Dictionary<string, string>
        {
            ["device_name"] = GetOptional(args, "device_name") ?? "",
            ["include_other"] = GetOptionalBoolean(args, "include_other")
        };
        return parameters;
    }
}

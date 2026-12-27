using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using System.Net;
using System.Text.Json;
using System.Web;

namespace SecurityAgent.Services;

public class GraphApiService
{
    private readonly HttpClient _http;
    private readonly TokenService _tokenService;
    private readonly AgentConfiguration _config;
    private readonly ILogger<GraphApiService> _logger;
    private readonly OrganizationProfile _profile;

    public GraphApiService(
        IHttpClientFactory httpClientFactory,
        TokenService tokenService,
        AgentConfiguration config,
        ILogger<GraphApiService> logger,
        OrganizationProfile profile)
    {
        _http = httpClientFactory.CreateClient(TransientRetryHandler.ClientName);
        _tokenService = tokenService;
        _config = config;
        _logger = logger;
        _profile = profile;
    }

    private async Task<HttpResponseMessage> GetAsync(string url, string token, CancellationToken ct, bool includeFutureEnums = false)
    {
        using var request = TransientRetryHandler.CreateRequest(HttpMethod.Get, url, token, nameof(GraphApiService));
        if (includeFutureEnums)
            request.Headers.TryAddWithoutValidation("Prefer", "include-unknown-enum-members");
        return await _http.SendAsync(request, ct);
    }

    /// <summary>
    /// Look up a user by display name, UPN, or email.
    /// Returns JSON with user ID, UPN, and display name.
    /// </summary>
    public async Task<string> ResolveUserAsync(string searchTerm, CancellationToken ct = default)
    {
        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);

        // Try exact UPN match first, then search by display name
        var encodedSearch = HttpUtility.UrlEncode(searchTerm);
        var url = $"{_config.GraphBaseUrl}/users?" +
                  $"$filter=userPrincipalName eq '{encodedSearch}' " +
                  $"or mail eq '{encodedSearch}' " +
                  $"or displayName eq '{encodedSearch}' " +
                  $"or startswith(displayName,'{encodedSearch}')" +
                  $"&$select=id,userPrincipalName,displayName,mail" +
                  $"&$top=5";

        _logger.LogInformation("Resolving user, search length {SearchLength}", searchTerm.Length);

        using var response = await GetAsync(url, token, ct);
        var content = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            SafeApiLog.Response(_logger, "Graph API error resolving user", response, content);
            return JsonSerializer.Serialize(new { error = $"Failed to resolve user: {response.StatusCode}", details = content });
        }

        return content;
    }

    /// <summary>
    /// Get risk detections for a specific user, optionally filtered by date.
    /// </summary>
    public async Task<string> GetRiskDetectionsAsync(string userId, string? since = null, CancellationToken ct = default)
    {
        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);

        var filter = $"userId eq '{userId}'";
        if (!string.IsNullOrEmpty(since))
        {
            // Ensure ISO 8601 format with time component for Graph API
            var sinceDate = since.Contains('T') ? since : $"{since}T00:00:00Z";
            filter += $" and detectedDateTime ge {sinceDate}";
        }

        var url = $"{_config.GraphBaseUrl}/identityProtection/riskDetections?" +
                  $"$filter={HttpUtility.UrlEncode(filter)}" +
                  $"&$orderby=detectedDateTime desc" +
                  $"&$top=50";

        SafeApiLog.GraphId(_logger, "Getting risk detections", userId);

        using var response = await GetAsync(url, token, ct);
        var content = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            SafeApiLog.Response(_logger, "Graph API error getting risk detections", response, content);
            return JsonSerializer.Serialize(new { error = $"Failed to get risk detections: {response.StatusCode}", details = content });
        }

        return content;
    }

    /// <summary>
    /// Get sign-in logs flagged as risky for a user.
    /// </summary>
    public async Task<string> GetRiskySignInsAsync(string userId, string? since = null, string? riskLevel = null, CancellationToken ct = default)
    {
        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);

        var filter = $"userId eq '{userId}'";
        if (!string.IsNullOrEmpty(since))
        {
            var sinceDate = since.Contains('T') ? since : $"{since}T00:00:00Z";
            filter += $" and createdDateTime ge {sinceDate}";
        }
        // Note: riskLevelDuringSignIn filter added only if explicitly requested
        // The ne 'none' filter causes 400 errors on some tenants
        if (!string.IsNullOrEmpty(riskLevel))
        {
            filter += $" and riskLevelDuringSignIn eq '{riskLevel}'";
        }

        var url = $"{_config.GraphBaseUrl}/auditLogs/signIns?" +
                  $"$filter={HttpUtility.UrlEncode(filter)}" +
                  $"&$top=50" +
                  $"&$select=id,createdDateTime,appDisplayName,userPrincipalName,ipAddress,location," +
                  $"riskLevelDuringSignIn,riskState,riskDetail,clientAppUsed," +
                  $"deviceDetail,conditionalAccessStatus,status";

        SafeApiLog.GraphId(_logger, "Getting risky sign-ins", userId);

        using var response = await GetAsync(url, token, ct);
        var content = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            SafeApiLog.Response(_logger, "Graph API error getting risky sign-ins", response, content);
            return JsonSerializer.Serialize(new { error = $"Failed to get risky sign-ins: {response.StatusCode}", details = content });
        }

        return FlattenSignIns(content, _profile, out var flattened) ? flattened : content;
    }

    internal static bool FlattenSignIns(string content, OrganizationProfile profile, out string flattened)
    {
        flattened = content;
        using var document = JsonDocument.Parse(content);
        if (!document.RootElement.TryGetProperty("value", out var values) || values.ValueKind != JsonValueKind.Array)
            return false;

        var rows = values.EnumerateArray().Select(row =>
        {
            row.TryGetProperty("location", out var location);
            row.TryGetProperty("deviceDetail", out var device);
            row.TryGetProperty("status", out var status);
            var parts = new[] { CoverageGapService.Text(location, "city"), CoverageGapService.Text(location, "countryOrRegion") };
            var time = row.TryGetProperty("createdDateTime", out var created) && created.ValueKind == JsonValueKind.String &&
                created.TryGetDateTimeOffset(out var timestamp) ? timestamp.UtcDateTime : (DateTime?)null;
            var result = "Unknown";
            if (AdvancedHuntingService.TryProperty(status, "errorCode", out var error) && error.ValueKind == JsonValueKind.Number &&
                error.TryGetInt32(out var code))
                result = code == 0 ? "Success" : $"Failure: {CoverageGapService.Text(status, "failureReason") ?? code.ToString(System.Globalization.CultureInfo.InvariantCulture)}";

            return new
            {
                Time = profile.FormatLocal(time),
                Application = CoverageGapService.Text(row, "appDisplayName"),
                IPAddress = CoverageGapService.Text(row, "ipAddress"),
                Location = string.Join(", ", parts.Where(part => !string.IsNullOrWhiteSpace(part))),
                ClientApp = CoverageGapService.Text(row, "clientAppUsed"),
                Device = CoverageGapService.Text(device, "displayName"),
                OS = CoverageGapService.Text(device, "operatingSystem"),
                ConditionalAccess = CoverageGapService.Text(row, "conditionalAccessStatus"),
                Result = result,
                RiskLevel = CoverageGapService.Text(row, "riskLevelDuringSignIn"),
                RiskState = CoverageGapService.Text(row, "riskState")
            };
        });
        flattened = JsonSerializer.Serialize(new
        {
            value = rows,
            truncated = document.RootElement.TryGetProperty("@odata.nextLink", out var next) && next.ValueKind == JsonValueKind.String
        });
        return true;
    }

    /// <summary>
    /// Get security incidents from Microsoft 365 Defender via Graph Security API.
    /// </summary>
    public async Task<string> GetIncidentsAsync(string? severity = null, string? status = null, string? since = null, CancellationToken ct = default)
    {
        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);

        var filters = new List<string>();
        if (!string.IsNullOrEmpty(severity))
            filters.Add($"severity eq '{severity}'");
        if (!string.IsNullOrEmpty(status))
            filters.Add($"status eq '{status}'");
        if (!string.IsNullOrEmpty(since))
        {
            var sinceDate = since.Contains('T') ? since : $"{since}T00:00:00Z";
            filters.Add($"createdDateTime ge {sinceDate}");
        }

        var filterQuery = filters.Count > 0 ? $"?$filter={string.Join(" and ", filters)}" : "";
        var url = $"{_config.GraphBaseUrl}/security/incidents{filterQuery}";

        _logger.LogInformation("Getting incidents");

        using var response = await GetAsync(url, token, ct);
        var content = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            SafeApiLog.Response(_logger, "Graph API error getting incidents", response, content);
            return JsonSerializer.Serialize(new { error = $"Failed to get incidents: {response.StatusCode}", details = content });
        }

        return content;
    }

    internal Task<IReadOnlyList<JsonElement>> GetKpiSecureScoresAsync(CancellationToken ct) =>
        ReadKpiPagesAsync("secureScores", null, ct);

    internal async Task<IReadOnlyList<JsonElement>> GetKpiIncidentsAsync(DateTimeOffset start, DateTimeOffset end,
        CancellationToken ct)
    {
        var lower = $"createdDateTime ge {start.UtcDateTime:O}";
        IReadOnlyList<JsonElement> incidents;
        try
        {
            incidents = await ReadKpiPagesAsync("incidents", $"{lower} and createdDateTime lt {end.UtcDateTime:O}", ct,
                retryRange: true);
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.BadRequest)
        {
            incidents = await ReadKpiPagesAsync("incidents", lower, ct);
        }
        return incidents.Where(incident => incident.GetProperty("createdDateTime").GetDateTimeOffset() is var created &&
            created >= start && created < end).ToArray();
    }

    internal Task<IReadOnlyList<JsonElement>> GetKpiOpenIncidentsAsync(string status, CancellationToken ct) =>
        ReadKpiPagesAsync("incidents", $"status eq '{status}'", ct);

    private async Task<IReadOnlyList<JsonElement>> ReadKpiPagesAsync(string collection, string? filter,
        CancellationToken ct, bool retryRange = false)
    {
        var origin = new Uri(_config.GraphBaseUrl);
        var url = $"{_config.GraphBaseUrl.TrimEnd('/')}/security/{collection}";
        if (collection == "secureScores")
            url += "?$top=90";
        else if (filter is not null)
            url += "?$filter=" + Uri.EscapeDataString(filter);

        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);
        var visited = new HashSet<string>(StringComparer.Ordinal);
        var rows = new List<JsonElement>();
        while (url is not null)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var page) || page.Scheme != origin.Scheme ||
                page.IdnHost != origin.IdnHost || page.Port != origin.Port || page.UserInfo.Length != 0 || !visited.Add(url))
                throw new InvalidOperationException("Invalid Graph KPI continuation URL.");

            using var response = await GetAsync(url, token, ct, includeFutureEnums: collection == "incidents");
            var content = await response.Content.ReadAsStringAsync(ct);
            if (!response.IsSuccessStatusCode)
            {
                SafeApiLog.Response(_logger, "Reading Graph KPI data", response, content);
                // Retry a rejected initial range filter only. A failed continuation invalidates the count.
                var status = response.StatusCode == HttpStatusCode.BadRequest && (!retryRange || visited.Count != 1)
                    ? null : (HttpStatusCode?)response.StatusCode;
                throw new HttpRequestException("Graph KPI request failed.", null, status);
            }

            using var document = JsonDocument.Parse(content);
            var root = document.RootElement;
            rows.AddRange(root.GetProperty("value").EnumerateArray().Select(row => row.Clone()));
            url = root.TryGetProperty("@odata.nextLink", out var next) ? next.GetString() : null;
        }
        return rows;
    }

    // ═══════════════════════════════════════════
    // SHAREPOINT / GUEST ACCESS
    // ═══════════════════════════════════════════

    /// <summary>
    /// Get all guest/external users in the tenant.
    /// Returns display name, email, creation date, and sign-in activity.
    /// </summary>
    public Task<string> GetGuestUsersAsync() => GetGuestUsersWithCancellationAsync(CancellationToken.None);

    internal async Task<string> GetGuestUsersWithCancellationAsync(CancellationToken ct)
    {
        try
        {
            var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);
            var (guests, status) = await ReadGuestsAsync(token, includeSignInActivity: true, ct);
            if (status is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden)
            {
                _logger.LogWarning("Guest sign-in activity request failed with HTTP {Status}. Retrying without sign-in activity",
                    (int)status.Value);
                (guests, status) = await ReadGuestsAsync(token, includeSignInActivity: false, ct);
                if (guests is not null)
                    return JsonSerializer.Serialize(new { value = guests, totalCount = guests.Count, signInActivityAvailable = false });
            }
            if (guests is not null)
                return JsonSerializer.Serialize(new { value = guests, totalCount = guests.Count });

            if (status is { } httpStatus)
            {
                _logger.LogWarning("Graph guest request failed with HTTP {Status}", (int)httpStatus);
                return JsonSerializer.Serialize(new { error = $"Failed to get guest users: {httpStatus}" });
            }
            _logger.LogWarning("Graph guest request did not return a value array");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogWarning("Graph guest request failed ({ExceptionType})", ex.GetType().Name);
        }
        return JsonSerializer.Serialize(new { error = "Failed to get guest users." });
    }

    private async Task<(List<JsonElement>? Guests, HttpStatusCode? Failure)> ReadGuestsAsync(
        string token, bool includeSignInActivity, CancellationToken ct)
    {
        const string fields = "id,displayName,mail,userPrincipalName,companyName,createdDateTime," +
                              "externalUserState,externalUserStateChangeDateTime,accountEnabled";
        var signInField = includeSignInActivity ? ",signInActivity" : "";
        var nextUrl = $"{_config.GraphBaseUrl}/users?$filter=userType eq 'Guest'&$select={fields}{signInField}&$top=120";
        var guests = new List<JsonElement>();

        while (!string.IsNullOrEmpty(nextUrl))
        {
            using var response = await GetAsync(nextUrl, token, ct);
            if (!response.IsSuccessStatusCode)
                return (null, response.StatusCode);

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("value", out var values) || values.ValueKind != JsonValueKind.Array)
                return (null, null);

            foreach (var item in values.EnumerateArray())
                guests.Add(item.Clone());
            nextUrl = doc.RootElement.TryGetProperty("@odata.nextLink", out var next) ? next.GetString() : null;
        }

        return (guests, null);
    }

    /// <summary>
    /// Get details on a specific guest user including sign-in activity.
    /// </summary>
    public async Task<string> GetGuestUserDetailsAsync(string guestId, CancellationToken ct = default)
    {
        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);

        var url = $"{_config.GraphBaseUrl}/users/{guestId}?" +
                  $"$select=id,displayName,mail,userPrincipalName,createdDateTime," +
                  $"externalUserState,externalUserStateChangeDateTime,accountEnabled," +
                  $"signInActivity,companyName,jobTitle";

        SafeApiLog.GraphId(_logger, "Getting guest user details", guestId);

        using var response = await GetAsync(url, token, ct);
        var content = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            SafeApiLog.Response(_logger, "Graph API error getting guest details", response, content);
            return JsonSerializer.Serialize(new { error = $"Failed to get guest user details: {response.StatusCode}", details = content });
        }

        return content;
    }
}

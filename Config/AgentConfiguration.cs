using Microsoft.Extensions.Logging;
using System.Globalization;
using System.Text.RegularExpressions;

namespace SecurityAgent.Config;

public class AgentConfiguration
{
    internal const string DefaultReportPrimaryColor = "#1f4e79";
    internal const string DefaultReportPrimaryDarkColor = "#163a5a";
    internal const string DefaultReportPrimaryLightColor = "#e8eef5";
    internal const string DefaultReportAccentColor = "#2e7d32";
    internal const string DefaultReportAccentLightColor = "#e8f5e9";
    internal const int DefaultReportGuestInactiveDays = 90;
    internal const int DefaultReportGuestInvitationPendingDays = 30;
    internal const int DefaultBotTurnTimeoutSeconds = 300;
    internal const int DefaultConversationMemoryTurns = 10;
    internal const int DefaultConversationMemoryMaxChars = 40_000;
    internal const int DefaultConversationMemoryIdleMinutes = 720;

    // Entra ID App Registration
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    public string ManagedIdentityClientId { get; set; } = "";

    // Azure OpenAI
    public string OpenAiEndpoint { get; set; } = "";
    public string OpenAiApiKey { get; set; } = "";
    public string OpenAiTokenScope { get; set; } = "https://cognitiveservices.azure.com/.default";
    public string DeploymentName { get; set; } = "gpt-41-mini-security-agent";

    // API Endpoints
    public string GraphBaseUrl { get; set; } = "https://graph.microsoft.com/v1.0";
    public string DefenderBaseUrl { get; set; } = "https://api.securitycenter.microsoft.com/api";

    // Token scopes
    public string GraphScope { get; set; } = "https://graph.microsoft.com/.default";
    public string DefenderScope { get; set; } = "https://api.securitycenter.microsoft.com/.default";

    // Agent behavior
    public int MaxAgentIterations { get; set; } = 15;
    public float? Temperature { get; set; }
    public string ReasoningEffort { get; set; } = "";
    public int MaxHuntingResults { get; set; } = 500;
    public int MaxHuntingResultChars { get; set; } = 60_000;
    public int HuntingTimeoutSeconds { get; set; } = 180;
    public int BotTurnTimeoutSeconds { get; set; } = DefaultBotTurnTimeoutSeconds;
    public int ConversationMemoryTurns { get; set; } = DefaultConversationMemoryTurns;
    public int ConversationMemoryMaxChars { get; set; } = DefaultConversationMemoryMaxChars;
    public int ConversationMemoryIdleMinutes { get; set; } = DefaultConversationMemoryIdleMinutes;
    public string AuthorizedUserObjectIds { get; set; } = "";
    public string AuthorizedGroupId { get; set; } = "";

    public string LongTermLogWorkspaceId { get; set; } = "";
    public string LongTermLogTables { get; set; } = "AuditLogs,SigninLogs,AADNonInteractiveUserSignInLogs,AADServicePrincipalSignInLogs,AADManagedIdentitySignInLogs,MicrosoftGraphActivityLogs,IntuneAuditLogs,CloudAppEvents,DeviceEvents,DeviceFileEvents,DeviceLogonEvents,EmailEvents,EmailUrlInfo,UrlClickEvents,IdentityLogonEvents";
    public string LongTermLogLakeTables { get; set; } = "AADNonInteractiveUserSignInLogs,MicrosoftGraphActivityLogs,CloudAppEvents,DeviceEvents,DeviceFileEvents,DeviceLogonEvents,EmailEvents,EmailUrlInfo,UrlClickEvents";
    public string LongTermLogDataStartDate { get; set; } = "";
    public string LongTermLogMaxWindowDays { get; set; } = "366";
    public string LongTermLogMaxScanGb { get; set; } = "25";

    // Report settings
    public string ReportSharePointSiteId { get; set; } = "";
    public string ReportDocumentLibrary { get; set; } = "Documents"; // drive/library name
    public string ReportFolderPath { get; set; } = ""; // subfolder path within the library
    public string ReportSharedMailbox { get; set; } = "";
    public string ReportRecipients { get; set; } = ""; // comma-separated emails
    public string ReportTeamsWebhookUrl { get; set; } = "";
    public int ReportGuestInactiveDays { get; set; } = DefaultReportGuestInactiveDays;
    public int ReportGuestInvitationPendingDays { get; set; } = DefaultReportGuestInvitationPendingDays;
    public string CredentialAlertThresholdDays { get; set; } = "30,14,7";
    public string CredentialAlertRecipients { get; set; } = "";
    public string CredentialAlertTeamsWebhookUrl { get; set; } = "";
    public string CredentialMonitorExcludedAppIds { get; set; } = "";
    public string ReportLogoSvgBase64 { get; set; } = ""; // white SVG logo, base64 encoded
    public string OrganizationDomain { get; set; } = "";
    public string OrganizationName { get; set; } = "";
    public string OrganizationShortName { get; set; } = "";
    public bool KpiReportEnabled { get; set; } = true;
    public string KpiPatchTargetPercent { get; set; } = "95";
    public string KpiCoverageTargetPercent { get; set; } = "100";
    public string KpiExcludedUpdateIds { get; set; } = "";
    public string TimeZoneId { get; set; } = "UTC";
    public string TimeZoneLabelStandard { get; set; } = "";
    public string TimeZoneLabelDaylight { get; set; } = "";
    public string ReportPrimaryColor { get; set; } = DefaultReportPrimaryColor;
    public string ReportPrimaryDarkColor { get; set; } = DefaultReportPrimaryDarkColor;
    public string ReportPrimaryLightColor { get; set; } = DefaultReportPrimaryLightColor;
    public string ReportAccentColor { get; set; } = DefaultReportAccentColor;
    public string ReportAccentLightColor { get; set; } = DefaultReportAccentLightColor;
}

internal sealed partial class LongTermLogOptions
{
    internal const int MaxLookbackHours = 8784;

    public LongTermLogOptions(AgentConfiguration config, ILogger logger)
    {
        if (Guid.TryParse(config.LongTermLogWorkspaceId, out var workspace) && workspace != Guid.Empty)
            WorkspaceId = workspace;
        else if (!string.IsNullOrWhiteSpace(config.LongTermLogWorkspaceId))
            logger.LogWarning("LongTermLogWorkspaceId is invalid. Long-term log search is disabled.");

        var tables = Split(config.LongTermLogTables);
        Tables = new HashSet<string>(tables.Where(table => TableNamePattern().IsMatch(table)), StringComparer.OrdinalIgnoreCase);
        var invalidTables = tables.Count(table => !TableNamePattern().IsMatch(table));
        if (invalidTables > 0)
            logger.LogWarning("Ignored {Count} invalid LongTermLogTables entries.", invalidTables);

        var lakeTables = Split(config.LongTermLogLakeTables);
        LakeTables = new HashSet<string>(lakeTables.Where(Tables.Contains), StringComparer.OrdinalIgnoreCase);
        var invalidLakeTables = lakeTables.Count(table => !Tables.Contains(table));
        if (invalidLakeTables > 0)
            logger.LogWarning("Ignored {Count} LongTermLogLakeTables entries outside the allowlist.", invalidLakeTables);

        if (DateOnly.TryParseExact(config.LongTermLogDataStartDate, "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out var date))
            DataStartDate = date;

        MaxWindowDays = ReadLimit(config.LongTermLogMaxWindowDays, 366, 366, nameof(config.LongTermLogMaxWindowDays), logger);
        MaxScanGb = ReadLimit(config.LongTermLogMaxScanGb, 1000, 25, nameof(config.LongTermLogMaxScanGb), logger);
    }

    public bool Enabled => WorkspaceId.HasValue;
    public Guid? WorkspaceId { get; }
    public HashSet<string> Tables { get; }
    public HashSet<string> LakeTables { get; }
    public DateOnly? DataStartDate { get; }
    public int MaxWindowDays { get; }
    public int MaxScanGb { get; }

    private static string[] Split(string input) =>
        input.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    private static int ReadLimit(string value, int maximum, int fallback, string name, ILogger logger)
    {
        if (int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var limit) &&
            limit >= 1 && limit <= maximum)
            return limit;
        logger.LogWarning("{Setting} is invalid. Using {Default}.", name, fallback);
        return fallback;
    }

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9_]{0,99}\z", RegexOptions.CultureInvariant)]
    private static partial Regex TableNamePattern();
}

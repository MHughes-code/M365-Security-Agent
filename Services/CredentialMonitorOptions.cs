using System.Globalization;
using Microsoft.Extensions.Logging;
using SecurityAgent.Config;

namespace SecurityAgent.Services;

public sealed class CredentialMonitorOptions
{
    public CredentialMonitorOptions(AgentConfiguration config, OrganizationProfile profile,
        ILogger<CredentialMonitorOptions> logger)
    {
        var thresholds = new HashSet<int>();
        var invalidThresholds = 0;
        foreach (var entry in config.CredentialAlertThresholdDays.Split(',', StringSplitOptions.TrimEntries))
        {
            if (int.TryParse(entry, NumberStyles.Integer, CultureInfo.InvariantCulture, out var days)
                && days > 0 && days < int.MaxValue)
                thresholds.Add(days);
            else
                invalidThresholds++;
        }
        if (invalidThresholds > 0)
            logger.LogWarning("CredentialAlertThresholdDays has {Count} invalid entries", invalidThresholds);
        Thresholds = thresholds.Count == 0 ? [30, 14, 7] : thresholds.OrderDescending().ToArray();

        var invalidAppIds = 0;
        foreach (var entry in config.CredentialMonitorExcludedAppIds.Split(',',
                     StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (Guid.TryParse(entry, out var id))
                ExcludedAppIds.Add(id);
            else
                invalidAppIds++;
        }
        if (invalidAppIds > 0)
            logger.LogWarning("CredentialMonitorExcludedAppIds has {Count} invalid entries", invalidAppIds);

        TimeZone = profile.TimeZone;
        var recipients = Resolve(config.CredentialAlertRecipients, config.ReportRecipients);
        if (recipients is not null && !string.IsNullOrWhiteSpace(config.ReportSharedMailbox))
        {
            var internalRecipients = EmailService.GetNotificationRecipients(recipients, profile);
            if (internalRecipients.Length > 0)
                Recipients = string.Join(',', internalRecipients);
        }

        var webhook = Resolve(config.CredentialAlertTeamsWebhookUrl, config.ReportTeamsWebhookUrl);
        if (Uri.TryCreate(webhook, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
            && string.IsNullOrEmpty(uri.UserInfo))
            TeamsWebhookUrl = webhook;
    }

    internal IReadOnlyList<int> Thresholds { get; }
    internal HashSet<Guid> ExcludedAppIds { get; } = [];
    internal string? Recipients { get; }
    internal string? TeamsWebhookUrl { get; }
    internal TimeZoneInfo TimeZone { get; }

    private static string? Resolve(string value, string fallback)
    {
        var resolved = (string.IsNullOrWhiteSpace(value) ? fallback : value).Trim();
        return resolved.Length == 0 || resolved.Equals("none", StringComparison.OrdinalIgnoreCase)
            ? null : resolved;
    }
}

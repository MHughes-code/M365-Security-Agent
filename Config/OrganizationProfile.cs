using Microsoft.Extensions.Logging;
using SecurityAgent.Models;
using System.Globalization;
using System.Text.RegularExpressions;

namespace SecurityAgent.Config;

public sealed class OrganizationProfile
{
    // System timers represent their maximum due time in milliseconds.
    private const int MaxBotTurnTimeoutSeconds = (int)((uint.MaxValue - 1) / 1000);
    private readonly string? _standardLabel;
    private readonly string? _daylightLabel;

    public OrganizationProfile(AgentConfiguration config, ILogger<OrganizationProfile> logger)
    {
        var name = Normalize(config.OrganizationName);
        HasOrganizationName = name.Length > 0;
        var shortName = Normalize(config.OrganizationShortName);
        Brand = shortName.Length > 0 ? shortName : name;
        AgentDisplayName = Title("Security Agent");
        DisplayName = HasOrganizationName ? name : AgentDisplayName;

        var domain = Normalize(config.OrganizationDomain).ToLowerInvariant();
        if (domain.StartsWith('@'))
            domain = domain[1..];

        if (Regex.IsMatch(domain, @"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"))
            OrganizationDomain = domain;
        else if (!string.IsNullOrWhiteSpace(config.OrganizationDomain))
            logger.LogWarning("OrganizationDomain is invalid and will be treated as unset");

        PrimaryColor = ValidateColor(config.ReportPrimaryColor, nameof(config.ReportPrimaryColor), AgentConfiguration.DefaultReportPrimaryColor, logger);
        PrimaryDarkColor = ValidateColor(config.ReportPrimaryDarkColor, nameof(config.ReportPrimaryDarkColor), AgentConfiguration.DefaultReportPrimaryDarkColor, logger);
        PrimaryLightColor = ValidateColor(config.ReportPrimaryLightColor, nameof(config.ReportPrimaryLightColor), AgentConfiguration.DefaultReportPrimaryLightColor, logger);
        AccentColor = ValidateColor(config.ReportAccentColor, nameof(config.ReportAccentColor), AgentConfiguration.DefaultReportAccentColor, logger);
        AccentLightColor = ValidateColor(config.ReportAccentLightColor, nameof(config.ReportAccentLightColor), AgentConfiguration.DefaultReportAccentLightColor, logger);
        ReportGuestInactiveDays = ValidateDays(config.ReportGuestInactiveDays, nameof(config.ReportGuestInactiveDays),
            AgentConfiguration.DefaultReportGuestInactiveDays, logger);
        ReportGuestInvitationPendingDays = ValidateDays(config.ReportGuestInvitationPendingDays,
            nameof(config.ReportGuestInvitationPendingDays), AgentConfiguration.DefaultReportGuestInvitationPendingDays, logger);
        BotTurnTimeoutSeconds = config.BotTurnTimeoutSeconds;
        if (BotTurnTimeoutSeconds < 30)
        {
            BotTurnTimeoutSeconds = AgentConfiguration.DefaultBotTurnTimeoutSeconds;
            logger.LogWarning("{SettingName} must be at least 30 seconds. Using the default of {Seconds} seconds",
                nameof(config.BotTurnTimeoutSeconds), BotTurnTimeoutSeconds);
        }
        else if (BotTurnTimeoutSeconds > MaxBotTurnTimeoutSeconds)
        {
            BotTurnTimeoutSeconds = MaxBotTurnTimeoutSeconds;
            logger.LogWarning("{SettingName} exceeds the timer limit. Using {Seconds} seconds",
                nameof(config.BotTurnTimeoutSeconds), BotTurnTimeoutSeconds);
        }

        ConversationMemoryTurns = ValidateMemorySetting(config.ConversationMemoryTurns, 0, 50,
            AgentConfiguration.DefaultConversationMemoryTurns, nameof(config.ConversationMemoryTurns), logger);
        ConversationMemoryMaxChars = ValidateMemorySetting(config.ConversationMemoryMaxChars, 12_000, int.MaxValue,
            AgentConfiguration.DefaultConversationMemoryMaxChars, nameof(config.ConversationMemoryMaxChars), logger);
        ConversationMemoryIdleMinutes = ValidateMemorySetting(config.ConversationMemoryIdleMinutes, 10, int.MaxValue,
            AgentConfiguration.DefaultConversationMemoryIdleMinutes, nameof(config.ConversationMemoryIdleMinutes), logger);

        var logo = Normalize(config.ReportLogoSvgBase64);
        if (Regex.IsMatch(logo, @"^[A-Za-z0-9+/]+={0,2}$"))
            LogoSvgBase64 = logo;
        else if (logo.Length > 0)
            logger.LogWarning("ReportLogoSvgBase64 is invalid and will be treated as unset");

        KpiPatchTargetPercent = ValidateTarget(config.KpiPatchTargetPercent, nameof(config.KpiPatchTargetPercent), 95, logger);
        KpiCoverageTargetPercent = ValidateTarget(config.KpiCoverageTargetPercent, nameof(config.KpiCoverageTargetPercent), 100, logger);
        var excluded = config.KpiExcludedUpdateIds.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var normalizedIds = excluded.Select(id => id.StartsWith("KB", StringComparison.OrdinalIgnoreCase) ? id[2..] : id)
            .ToArray();
        KpiExcludedUpdateIds = normalizedIds.Where(id => id.Length > 0 && id.All(char.IsAsciiDigit))
            .Distinct(StringComparer.Ordinal).ToArray();
        var invalidCount = normalizedIds.Count(id => id.Length == 0 || !id.All(char.IsAsciiDigit));
        if (invalidCount > 0)
            logger.LogWarning("Ignored {Count} invalid KPI update exclusions", invalidCount);

        var zoneId = Normalize(config.TimeZoneId);
        try
        {
            TimeZone = zoneId.Length == 0 ? TimeZoneInfo.Utc : TimeZoneInfo.FindSystemTimeZoneById(zoneId);
        }
        catch (Exception)
        {
            logger.LogWarning("TimeZoneId could not be resolved. Falling back to UTC");
            TimeZone = TimeZoneInfo.Utc;
        }

        var resolvedId = TimeZone.Id;
        KqlTimeZoneId = resolvedId == "UTC" || TimeZoneInfo.TryConvertIanaIdToWindowsId(resolvedId, out _)
            ? resolvedId
            : TimeZoneInfo.TryConvertWindowsIdToIanaId(resolvedId, out var ianaId) ? ianaId : null;

        var standardLabel = Normalize(config.TimeZoneLabelStandard);
        var daylightLabel = Normalize(config.TimeZoneLabelDaylight);
        _standardLabel = standardLabel.Length > 0 ? standardLabel : null;
        _daylightLabel = daylightLabel.Length > 0 ? daylightLabel : null;
    }

    public bool HasOrganizationName { get; }
    public string Brand { get; }
    public string AgentDisplayName { get; }
    public string DisplayName { get; }
    public string? OrganizationDomain { get; }
    public string PrimaryColor { get; }
    public string PrimaryDarkColor { get; }
    public string PrimaryLightColor { get; }
    public string AccentColor { get; }
    public string AccentLightColor { get; }
    public int ReportGuestInactiveDays { get; }
    public int ReportGuestInvitationPendingDays { get; }
    public int BotTurnTimeoutSeconds { get; }
    public int ConversationMemoryTurns { get; }
    public int ConversationMemoryMaxChars { get; }
    public int ConversationMemoryIdleMinutes { get; }
    public string? LogoSvgBase64 { get; }
    internal double KpiPatchTargetPercent { get; }
    internal double KpiCoverageTargetPercent { get; }
    internal IReadOnlyList<string> KpiExcludedUpdateIds { get; }
    public TimeZoneInfo TimeZone { get; }
    public string TimeZoneId => TimeZone.Id;
    public string? KqlTimeZoneId { get; }

    public string Title(string baseTitle) => Normalize($"{Brand} {baseTitle}");

    public string EmailSubject(string reportName) => Title($"Security Report: {reportName}");

    private static double ValidateTarget(string value, string name, int fallback, ILogger logger)
    {
        if (double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var target) && target is >= 1 and <= 100)
            return target;
        logger.LogWarning("{SettingName} must be between 1 and 100. Using the default of {Default}", name, fallback);
        return fallback;
    }

    private static int ValidateMemorySetting(int value, int minimum, int maximum, int fallback, string name,
        ILogger logger)
    {
        if (value >= minimum && value <= maximum)
            return value;

        logger.LogWarning("{SettingName} is out of range. Using the default of {Default}", name, fallback);
        return fallback;
    }

    public DateTime ToLocal(DateTime instant) => TimeZoneInfo.ConvertTimeFromUtc(AsUtc(instant), TimeZone);

    public string Label(DateTime instant)
    {
        var utc = AsUtc(instant);
        return ConfiguredLabel(utc) ?? OffsetLabel(utc);
    }

    public string FormatLocal(DateTime? instant) =>
        instant is DateTime value ? ToLocal(value).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "—";

    public string FormatLocalDate(DateTime? instant) =>
        instant is DateTime value ? ToLocal(value).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "—";

    public string PromptContext(DateTime utcNow) => PromptContext(utcNow, null);

    public string PromptContext(DateTime utcNow, CallerContext? caller)
    {
        var utc = AsUtc(utcNow);
        var label = ConfiguredLabel(utc);
        var labelSuffix = label is null ? "" : $" ({label})";
        var localTime = ToLocal(utc).ToString("HH:mm", CultureInfo.InvariantCulture);
        var context = $"Today: {FormatLocalDate(utc)}. Current time: {localTime} ({Label(utc)}). Organisation time zone: {TimeZoneId}, current offset {OffsetLabel(utc)}{labelSuffix}. The offset may vary by date.";
        if (KqlTimeZoneId is not null)
            context += $" KQL time zone: {KqlTimeZoneId}.";

        if (caller is null)
            return context + " Current user: unknown (request did not come from Teams).";

        var mail = caller.InternalMail is string address
            ? $"e-mail {StripCallerDelimiters(address)}"
            : "no internal e-mail address";
        return $"{context} Current user: {StripCallerDelimiters(caller.DisplayName)}; UPN {StripCallerDelimiters(caller.UserPrincipalName)}; {mail}.";
    }

    private static string StripCallerDelimiters(string value) => Regex.Replace(value, @"[<>\[\];\r\n\v\f\u0085\u2028\u2029]", "");

    public bool IsInternalAddress(string email)
    {
        if (OrganizationDomain is not string domain)
            return false;

        var address = email.Trim().ToLowerInvariant();
        var at = address.IndexOf('@');
        if (at <= 0 || at != address.LastIndexOf('@'))
            return false;

        var addressDomain = address[(at + 1)..];
        return addressDomain == domain ||
            (addressDomain.Length > domain.Length + 1 && addressDomain.EndsWith($".{domain}", StringComparison.Ordinal));
    }

    private string? ConfiguredLabel(DateTime utc) =>
        TimeZone.IsDaylightSavingTime(utc) ? _daylightLabel : _standardLabel;

    private string OffsetLabel(DateTime utc)
    {
        var offset = TimeZone.GetUtcOffset(utc);
        if (offset == TimeSpan.Zero)
            return "UTC";

        var sign = offset < TimeSpan.Zero ? "-" : "+";
        return $"UTC{sign}{offset.Duration().ToString(@"hh\:mm", CultureInfo.InvariantCulture)}";
    }

    private static DateTime AsUtc(DateTime instant) =>
        instant.Kind == DateTimeKind.Local ? instant.ToUniversalTime() : DateTime.SpecifyKind(instant, DateTimeKind.Utc);

    private static string Normalize(string? value) =>
        Regex.Replace(value?.Trim() ?? "", @"\s+", " ");

    private static int ValidateDays(int value, string settingName, int fallback, ILogger<OrganizationProfile> logger)
    {
        if (value >= 1)
            return value;
        logger.LogWarning("{SettingName} must be at least 1. Using the default of {Days} days", settingName, fallback);
        return fallback;
    }

    private static string ValidateColor(string? value, string settingName, string fallback, ILogger<OrganizationProfile> logger)
    {
        var color = Normalize(value);
        if (Regex.IsMatch(color, @"^#[0-9A-Fa-f]{6}$"))
            return color;

        logger.LogWarning("{SettingName} is invalid. Using the default colour", settingName);
        return fallback;
    }
}

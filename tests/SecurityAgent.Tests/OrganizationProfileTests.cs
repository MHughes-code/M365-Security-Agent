using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Models;
using Xunit;

namespace SecurityAgent.Tests;

public class OrganizationProfileTests
{
    [Theory]
    [InlineData(null, null, false, "", "Security Agent", "Security Agent")]
    [InlineData(" \t ", "\r\n ", false, "", "Security Agent", "Security Agent")]
    [InlineData("  Example\t Organization  ", "", true, "Example Organization", "Example Organization Security Agent", "Example Organization")]
    [InlineData(null, " Example ", false, "Example", "Example Security Agent", "Example Security Agent")]
    [InlineData(" Example Organization ", " Example ", true, "Example", "Example Security Agent", "Example Organization")]
    public void NamesAreNormalizedAndUseTheConfiguredFallbacks(
        string? name, string? shortName, bool hasName, string brand, string agentName, string displayName)
    {
        var profile = CreateProfile(new AgentConfiguration
        {
            OrganizationName = name!,
            OrganizationShortName = shortName!
        });

        Assert.Equal(hasName, profile.HasOrganizationName);
        Assert.Equal(brand, profile.Brand);
        Assert.Equal(agentName, profile.AgentDisplayName);
        Assert.Equal(displayName, profile.DisplayName);
        Assert.Equal(brand.Length == 0 ? "Report" : $"{brand} Report", profile.Title("Report"));
        Assert.Equal(brand.Length == 0 ? "Security Report: X" : $"{brand} Security Report: X", profile.EmailSubject("X"));
    }

    [Theory]
    [InlineData(1, "2026-01-15 07:00", "EST")]
    [InlineData(7, "2026-07-15 08:00", "EDT")]
    public void LocalTimesUseSeasonalLabels(int month, string expectedTime, string expectedLabel)
    {
        var profile = CreateEasternProfile();
        var instant = new DateTime(2026, month, 15, 12, 0, 0, DateTimeKind.Utc);

        Assert.Equal(expectedTime, profile.FormatLocal(instant));
        Assert.Equal(expectedLabel, profile.Label(instant));
    }

    [Theory]
    [InlineData(6, 59, "01:59", "EST", "UTC-05:00")]
    [InlineData(7, 0, "03:00", "EDT", "UTC-04:00")]
    public void LabelAndPromptOffsetChangeAtDaylightSavingBoundary(int hour, int minute, string localTime, string label, string offset)
    {
        var profile = CreateEasternProfile();
        var instant = new DateTime(2026, 3, 8, hour, minute, 0, DateTimeKind.Utc);

        Assert.Equal(label, profile.Label(instant));
        Assert.Contains($"Current time: {localTime} ({label}).", profile.PromptContext(instant));
        Assert.Contains($"current offset {offset} ({label}).", profile.PromptContext(instant));
    }

    [Theory]
    [InlineData(4, "2026-01-15", "23:30")]
    [InlineData(5, "2026-01-16", "00:30")]
    public void LocalDateAndPromptFollowLocalMidnight(int utcHour, string expectedDate, string expectedTime)
    {
        var profile = CreateEasternProfile();
        var instant = new DateTime(2026, 1, 16, utcHour, 30, 0, DateTimeKind.Utc);

        Assert.Equal(expectedDate, profile.FormatLocalDate(instant));
        Assert.Equal(
            $"Today: {expectedDate}. Current time: {expectedTime} (EST). Organisation time zone: {profile.TimeZoneId}, current offset UTC-05:00 (EST). The offset may vary by date. KQL time zone: America/New_York. Current user: unknown (request did not come from Teams).",
            profile.PromptContext(instant));
    }

    [Fact]
    public void ContextStripsDelimitersFromAllCallerFields()
    {
        var profile = CreateProfile(new AgentConfiguration());
        var caller = new CallerContext("10000000-0000-0000-0000-00000000000a", "[Example]; <User>\r\n",
            "u[ser]@example.com\u2028", "<mail>@example.com;\n");

        var context = profile.PromptContext(DateTime.UnixEpoch, caller);

        Assert.EndsWith(" Current user: Example User; UPN user@example.com; e-mail mail@example.com.", context);
    }

    [Fact]
    public void ContextDistinguishesCallerWithoutInternalMailFromUnknownCaller()
    {
        var profile = CreateProfile(new AgentConfiguration());
        var caller = new CallerContext("10000000-0000-0000-0000-00000000000a", "Example User", "user@example.net", null);

        Assert.EndsWith(" Current user: Example User; UPN user@example.net; no internal e-mail address.",
            profile.PromptContext(DateTime.UnixEpoch, caller));
        Assert.EndsWith(" Current user: unknown (request did not come from Teams).", profile.PromptContext(DateTime.UnixEpoch, null));
        Assert.Equal(profile.PromptContext(DateTime.UnixEpoch, null), profile.PromptContext(DateTime.UnixEpoch));
    }

    [Theory]
    [InlineData(1, "07:00", "UTC-05:00")]
    [InlineData(7, "08:00", "UTC-04:00")]
    public void UnconfiguredLabelsUseTheOffset(int month, string localTime, string offset)
    {
        var profile = CreateProfile(new AgentConfiguration { TimeZoneId = "America/New_York" });
        var instant = new DateTime(2026, month, 15, 12, 0, 0, DateTimeKind.Utc);

        Assert.Equal(offset, profile.Label(instant));
        Assert.Contains($"Current time: {localTime} ({offset}).", profile.PromptContext(instant));
        Assert.Contains($"current offset {offset}.", profile.PromptContext(instant));
    }

    [Fact]
    public void InvalidZoneFallsBackToUtc()
    {
        var profile = CreateProfile(new AgentConfiguration { TimeZoneId = "Invalid/Zone" });

        Assert.Equal(TimeZoneInfo.Utc.Id, profile.TimeZoneId);
        Assert.Equal("UTC", profile.Label(new DateTime(2026, 1, 15, 12, 0, 0, DateTimeKind.Utc)));
    }

    [Fact]
    public void InstantsDisplayIdenticallyAcrossDateTimeKinds()
    {
        var profile = CreateEasternProfile();
        var utc = new DateTime(2026, 7, 15, 12, 0, 0, DateTimeKind.Utc);

        Assert.Equal("2026-07-15 08:00", profile.FormatLocal(utc));
        Assert.Equal(profile.FormatLocal(utc), profile.FormatLocal(DateTime.SpecifyKind(utc, DateTimeKind.Unspecified)));
        Assert.Equal(profile.FormatLocal(utc), profile.FormatLocal(utc.ToLocalTime()));
    }

    [Fact]
    public void MissingDatesUseAnEmDash()
    {
        var profile = CreateProfile(new AgentConfiguration());

        Assert.Equal("—", profile.FormatLocal(null));
        Assert.Equal("—", profile.FormatLocalDate(null));
    }

    [Fact]
    public void InvalidColorsUseDefaultsAndInvalidLogoIsUnset()
    {
        var profile = CreateProfile(new AgentConfiguration
        {
            ReportPrimaryColor = "#123",
            ReportPrimaryDarkColor = "",
            ReportPrimaryLightColor = "transparent",
            ReportAccentColor = "#xyzxyz",
            ReportAccentLightColor = "#12345678",
            ReportLogoSvgBase64 = "invalid logo"
        });

        Assert.Equal("#1f4e79", profile.PrimaryColor);
        Assert.Equal("#163a5a", profile.PrimaryDarkColor);
        Assert.Equal("#e8eef5", profile.PrimaryLightColor);
        Assert.Equal("#2e7d32", profile.AccentColor);
        Assert.Equal("#e8f5e9", profile.AccentLightColor);
        Assert.Null(profile.LogoSvgBase64);
    }

    [Theory]
    [InlineData(" @Example.COM ", "example.com")]
    [InlineData("not a domain", null)]
    public void DomainIsNormalizedAndValidated(string configured, string? expected)
    {
        Assert.Equal(expected, CreateProfile(new AgentConfiguration { OrganizationDomain = configured }).OrganizationDomain);
    }

    [Theory]
    [InlineData("a@example.com", true)]
    [InlineData("A" + "@" + "Mail.Example.com", true)]
    [InlineData("a" + "@" + "badexample.com", false)]
    [InlineData("a" + "@" + "example.com.evil.net", false)]
    [InlineData("example.com", false)]
    [InlineData("", false)]
    public void InternalAddressesRequireTheConfiguredDomainOrSubdomain(string address, bool expected)
    {
        var profile = CreateProfile(new AgentConfiguration { OrganizationDomain = "example.com" });
        Assert.Equal(expected, profile.IsInternalAddress(address));
    }

    [Fact]
    public void MissingDomainRejectsAddresses()
    {
        Assert.False(CreateProfile(new AgentConfiguration()).IsInternalAddress("a@example.com"));
    }

    private static OrganizationProfile CreateEasternProfile() => CreateProfile(new AgentConfiguration
    {
        TimeZoneId = "America/New_York",
        TimeZoneLabelStandard = "EST",
        TimeZoneLabelDaylight = "EDT"
    });

    private static OrganizationProfile CreateProfile(AgentConfiguration config) =>
        new(config, NullLogger<OrganizationProfile>.Instance);
}

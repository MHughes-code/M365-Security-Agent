using Azure.Core;
using Kusto.Language;
using Kusto.Language.Symbols;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Services;
using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

public class HuntingReliabilityTests
{
    private const string Predicate =
        "Timestamp >= datetime(2026-11-26T00:00:00Z) and Timestamp < datetime(2026-11-29T00:00:00Z)";
    private const string Schema = """
        {"schema":[{"name":"ColumnName"},{"name":"ColumnType"}],
        "results":[{"columnName":"Timestamp","columnType":"datetime"},{"columnName":"AccountUpn","columnType":"string"}]}
        """;
    private const string EmptyRows = """{"schema":[],"results":[]}""";

    private static readonly TimeZoneInfo Zone = CreateDaylightSavingZone();
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 22, 47, 0, TimeSpan.Zero);
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("resolve_time_window", "24", 24)]
    [InlineData("resolve_time_window", "24.0", 24)]
    [InlineData("resolve_time_window", "2.4e1", 24)]
    [InlineData("resolve_time_window", "720", 720)]
    [InlineData("hunt_emails", "24", 24)]
    [InlineData("hunt_emails", "720", 720)]
    public async Task RollingWindowUsesOneWholeSecondInstant(string tool, string lookback, int hours)
    {
        using var fixture = new HuntingFixture();
        var clock = new CountingClock(Now.AddMilliseconds(543).AddTicks(2));
        var arguments = $$"""{"email_address":"user{{"@"}}example.invalid","lookback_hours":{{lookback}},"start_date":null,"end_date":" "}""";
        using var result = JsonDocument.Parse(await fixture.CreateTools(clock).ExecuteAsync(tool, arguments));

        Assert.Equal(1, clock.Reads);
        Assert.Equal("ok", result.RootElement.GetProperty("status").GetString());
        var window = result.RootElement.GetProperty("window");
        var start = Now.AddHours(-hours);
        Assert.Equal(start, window.GetProperty("startUtc").GetDateTimeOffset());
        Assert.Equal(Now, window.GetProperty("endUtc").GetDateTimeOffset());
        Assert.False(window.GetProperty("clamped").GetBoolean());
        Assert.EndsWith(" (now)", window.GetProperty("note").GetString());
        var predicate = FormattableString.Invariant(
            $"Timestamp >= datetime({start.UtcDateTime:O}) and Timestamp < datetime({Now.UtcDateTime:O})");
        Assert.Equal(predicate, window.GetProperty("kqlPredicate").GetString());
        if (tool == "resolve_time_window")
            Assert.Empty(fixture.Requests);
        else
            Assert.Contains(predicate, Assert.Single(fixture.Requests).Query);
    }

    [Theory]
    [InlineData("""{"lookback_hours":0}""")]
    [InlineData("""{"lookback_hours":721}""")]
    [InlineData("""{"lookback_hours":1.5}""")]
    [InlineData("""{"lookback_hours":24.000000000000000000000000000001}""")]
    [InlineData("""{"lookback_hours":"24"}""")]
    [InlineData("""{"lookback_hours":true}""")]
    [InlineData("""{"lookback_hours":null}""")]
    [InlineData("""{"lookback_hours":24,"start_date":"2026-11-27"}""")]
    [InlineData("""{"lookback_hours":24,"end_date":"2026-11-29"}""")]
    [InlineData("""{}""")]
    [InlineData("""{"start_date":""}""")]
    public async Task InvalidWindowInputIsRejectedBeforeUserLookupOrHunting(string windowArguments)
    {
        using var fixture = new HuntingFixture();
        var clock = new CountingClock(Now);
        var tools = fixture.CreateTools(clock);
        using var resolverResult = JsonDocument.Parse(await tools.ExecuteAsync("resolve_time_window", windowArguments));
        Assert.Equal("invalid_input", resolverResult.RootElement.GetProperty("status").GetString());
        var fileArguments = $$$$$$$$"""{"user_upn":"user{{{{{{{{"@"}}}}}}}}example.invalid","actions":["downloaded"]""" +
            (windowArguments.Length == 2 ? "}" : "," + windowArguments[1..]);
        using var templateResult = JsonDocument.Parse(await tools.ExecuteAsync("hunt_file_activity", fileArguments));
        Assert.Equal("invalid_input", templateResult.RootElement.GetProperty("status").GetString());
        Assert.Equal(0, clock.Reads);
        Assert.Empty(fixture.Requests);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UsbActivityKeepsItsSevenDayDefault(bool specifyEnd)
    {
        using var fixture = new HuntingFixture();
        var clock = new CountingClock(Now);
        var explicitEnd = DateTimeOffset.UtcNow.AddDays(-2).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'",
            System.Globalization.CultureInfo.InvariantCulture);
        var arguments = specifyEnd ? $$"""{"end_date":"{{explicitEnd}}","start_date":""}""" : "{}";
        using var result = JsonDocument.Parse(await fixture.CreateTools(clock).ExecuteAsync("hunt_usb_activity", arguments));

        Assert.Equal("ok", result.RootElement.GetProperty("status").GetString());
        var window = result.RootElement.GetProperty("window");
        var end = window.GetProperty("endUtc").GetDateTimeOffset();
        Assert.Equal(TimeSpan.FromDays(7), end - window.GetProperty("startUtc").GetDateTimeOffset());
        if (specifyEnd)
            Assert.Equal(explicitEnd, end.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'",
                System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(0, clock.Reads);
        Assert.Single(fixture.Requests);
    }

    [Fact]
    public async Task ExplicitDateBoundsStillWorkTogether()
    {
        using var fixture = new HuntingFixture();
        var clock = new CountingClock(Now);
        var end = DateTimeOffset.UtcNow.AddDays(-2);
        var start = end.AddDays(-3);
        var arguments = JsonSerializer.Serialize(new
        {
            start_date = start.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            end_date = end.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture)
        });
        using var result = JsonDocument.Parse(await fixture.CreateTools(clock).ExecuteAsync("resolve_time_window", arguments));

        Assert.Equal("ok", result.RootElement.GetProperty("status").GetString());
        var window = result.RootElement.GetProperty("window");
        Assert.Equal(start.ToUnixTimeSeconds(), window.GetProperty("startUtc").GetDateTimeOffset().ToUnixTimeSeconds());
        Assert.Equal(end.ToUnixTimeSeconds(), window.GetProperty("endUtc").GetDateTimeOffset().ToUnixTimeSeconds());
        Assert.Equal(0, clock.Reads);
    }

    [Fact]
    public void EveryDatedToolSchemaOffersAnOptionalLookback()
    {
        var datedTools = 0;
        foreach (var tool in new ToolDefinitionService().GetAllTools())
        {
            using var schema = JsonDocument.Parse(tool.FunctionParameters.ToMemory());
            var properties = schema.RootElement.GetProperty("properties");
            if (!properties.TryGetProperty("start_date", out _))
                continue;

            datedTools++;
            var lookback = properties.GetProperty("lookback_hours");
            Assert.Equal("integer", lookback.GetProperty("type").GetString());
            Assert.Equal(1, lookback.GetProperty("minimum").GetInt32());
            Assert.Equal(720, lookback.GetProperty("maximum").GetInt32());
            if (schema.RootElement.TryGetProperty("required", out var required))
                Assert.DoesNotContain(required.EnumerateArray(),
                    item => item.GetString() is "start_date" or "lookback_hours");
        }
        Assert.Equal(12, datedTools);
    }

    private static TimeZoneInfo CreateDaylightSavingZone()
    {
        var transitionTime = new DateTime(1, 1, 1, 2, 0, 0);
        var spring = TimeZoneInfo.TransitionTime.CreateFloatingDateRule(transitionTime, 3, 2, DayOfWeek.Sunday);
        var fall = TimeZoneInfo.TransitionTime.CreateFloatingDateRule(transitionTime, 11, 1, DayOfWeek.Sunday);
        var rule = TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(
            new DateTime(2026, 1, 1), new DateTime(2026, 12, 31), TimeSpan.FromHours(1), spring, fall);
        return TimeZoneInfo.CreateCustomTimeZone("TestDST", TimeSpan.FromHours(-4),
            "Test zone", "Test standard time", "Test daylight time", [rule]);
    }

    [Theory]
    [InlineData("2026-11-26", "2026-11-26", "2026-11-26T04:00:00Z", "2026-11-27T04:00:00Z")]
    [InlineData("2026-11-26T00:00", "2026-11-29", "2026-11-26T04:00:00Z", "2026-11-29T22:47:00Z")]
    [InlineData("2026-11-26T12:30:02.123+02:00", "2026-12-30", "2026-11-26T10:30:02.123Z", "2026-11-29T22:47:00Z")]
    [InlineData("2026-11-26T01:00Z", "", "2026-11-26T01:00:00Z", "2026-11-29T22:47:00Z")]
    public void ResolvesLocalAndInstantBounds(string start, string end, string expectedStart, string expectedEnd)
    {
        var window = HuntingTimeWindow.Resolve(start, end, Now, Zone);
        Assert.Equal(DateTimeOffset.Parse(expectedStart), window.StartUtc);
        Assert.Equal(DateTimeOffset.Parse(expectedEnd), window.EndUtc);
        Assert.Equal(Zone.Id, window.TimeZoneId);
        Assert.Contains("Timestamp <", window.KqlPredicate);
    }

    [Theory]
    [InlineData("2026-03-07", "2026-03-08", "2026-03-07T04:00:00Z", "2026-03-09T03:00:00Z")]
    [InlineData("2026-10-31", "2026-11-01", "2026-10-31T03:00:00Z", "2026-11-02T04:00:00Z")]
    [InlineData("2026-03-08T02:15:02.123", "2026-03-08", "2026-03-08T06:00:00Z", "2026-03-09T03:00:00Z")]
    [InlineData("2026-11-01T01:30", "2026-11-01", "2026-11-01T05:30:00Z", "2026-11-02T04:00:00Z")]
    public void ResolvesDaylightSavingTransitions(string start, string end, string expectedStart, string expectedEnd)
    {
        var window = HuntingTimeWindow.Resolve(start, end, Now, Zone, maxDays: 365);
        Assert.Equal(DateTimeOffset.Parse(expectedStart), window.StartUtc);
        Assert.Equal(DateTimeOffset.Parse(expectedEnd), window.EndUtc);
    }

    [Fact]
    public void ClampsRollingWindowAndRejectsInvalidDates()
    {
        var window = HuntingTimeWindow.Resolve("2026-08-01", null, Now, TimeZoneInfo.Utc);
        Assert.True(window.Clamped);
        Assert.Equal(Now.AddDays(-30), window.StartUtc);
        Assert.Equal(Now, window.EndUtc);
        Assert.Equal(Now, window.EndLocal);
        Assert.Contains("whole window", Assert.Throws<ArgumentException>(() =>
            HuntingTimeWindow.Resolve("2026-08-01", "2026-08-03", Now, TimeZoneInfo.Utc)).Message);
        Assert.Contains("bad", Assert.Throws<ArgumentException>(() =>
            HuntingTimeWindow.Resolve("bad", null, Now, TimeZoneInfo.Utc)).Message);
        Assert.Throws<ArgumentException>(() => HuntingTimeWindow.Resolve("2026-11-26", "9999-12-31", Now, TimeZoneInfo.Utc));
        Assert.Throws<ArgumentException>(() => HuntingTimeWindow.Resolve("2026-11-26T00:00", "2026-11-26T02:00Z", Now, Zone));
        Assert.Throws<ArgumentException>(() => HuntingTimeWindow.Resolve("2026-11-26T00:00+2:00", null, Now, Zone));
    }

    [Fact]
    public void QuotesVerbatimValuesAndRejectsInvalidLiterals()
    {
        Assert.Equal("\"é\\\"a\\\\\"", KqlLiteral.Quote("é\"a\\"));
        Assert.Throws<ArgumentException>(() => KqlLiteral.Quote("a\nb"));
        Assert.Throws<ArgumentException>(() => KqlLiteral.Quote(new string('a', 257)));
    }

    [Fact]
    public void DefaultsUsbStartToSevenDaysBeforeTheEffectiveEnd()
    {
        var window = HuntingTimeWindow.Resolve(null, "2026-11-26", Now, TimeZoneInfo.Utc, defaultStartDays: 7);
        Assert.Equal(TimeSpan.FromDays(7), window.EndUtc - window.StartUtc);
        Assert.Equal(new DateTimeOffset(2026, 11, 27, 0, 0, 0, TimeSpan.Zero), window.EndUtc);
    }

    [Theory]
    [InlineData("search_emails")]
    [InlineData("search_emails_by_subject")]
    [InlineData("search_email_urls")]
    [InlineData("search_cloud_activity")]
    [InlineData("search_external_sharing")]
    [InlineData("search_user_sharing")]
    [InlineData("search_guest_activity")]
    [InlineData("search_sign_ins")]
    [InlineData("search_identity_logons")]
    [InlineData("search_file_activity")]
    [InlineData("search_usb_activity")]
    [InlineData("search_device_activity")]
    public void RendersEveryDatedTemplateAsValidSyntax(string name)
    {
        using var fixture = new HuntingFixture();
        var parameters = new Dictionary<string, string>
        {
            ["email_address"] = "user" + "@" + "example.invalid", ["keyword"] = "query\"\\", ["url_pattern"] = "example.invalid",
            ["user_name"] = "Example User", ["guest_email"] = "guest" + "@" + "example.invalid", ["guest_name"] = "Guest",
            ["user_upn"] = "user" + "@" + "example.invalid", ["device_name"] = "example-device"
        };
        var query = fixture.Service.RenderTemplate(name, parameters, Predicate);
        Assert.Contains(Predicate, query);
        Assert.DoesNotMatch(@"\{[a-z_]+\}", query);
        Assert.Empty(KqlProposalValidator.SyntaxErrors(query));
    }

    [Fact]
    public void RendersExternalSharingEvidenceWithAnOptionalDomainFilter()
    {
        using var configured = new HuntingFixture();
        using var unset = new HuntingFixture(organizationDomain: "");
        var query = configured.Service.RenderTemplate("search_external_sharing", new(), Predicate);
        var queryWithoutDomain = unset.Service.RenderTemplate("search_external_sharing", new(), Predicate);
        foreach (var rendered in new[] { query, queryWithoutDomain })
        {
            Assert.Empty(KqlProposalValidator.SyntaxErrors(rendered));
            Assert.Contains(Predicate, rendered);
            Assert.Contains("""where ActionType in ("AddedToSharingLink", "AddedToSecureLink", "SharingInvitationCreated",""", rendered);
            Assert.Contains("\"SharingSet\", \"SharingRevoked\", \"AnonymousLinkCreated\",", rendered);
            Assert.Contains("\"AnonymousLinkUpdated\", \"AnonymousLinkUsed\")", rendered);
            Assert.Contains("""replace_regex(tostring(split(tolower(Target), "#ext#")[0]), @"^(.*)_([^_]*)$", @"\1@\2")""", rendered);
            Assert.Contains("""LinkKind = extract(@"^SharingLinks\.[^.]+\.([^.]+)\.", 1, Target)""", rendered);
            Assert.Contains("Permission, Recipient, LinkKind", rendered);
            Assert.Contains("| take 5000", rendered);
            Assert.DoesNotContain("| take 200", rendered);
            Assert.DoesNotMatch(@"\{[a-z_]+\}", rendered);
        }
        Assert.Contains("isnotempty(Target) and Target contains \"@\"", query);
        Assert.Contains("""not(Recipient endswith "@example.invalid" or Recipient endswith ".example.invalid")""", query);
        Assert.DoesNotContain("Recipient endswith", queryWithoutDomain);
        Assert.DoesNotContain("ActionType == \"SharingInvitationCreated\"", queryWithoutDomain);
        var userSharing = new Dictionary<string, string> { ["user_name"] = "Example User" };
        Assert.Equal(configured.Service.RenderTemplate("search_user_sharing", userSharing, Predicate),
            unset.Service.RenderTemplate("search_user_sharing", userSharing, Predicate));
    }

    [Fact]
    public void RendersFiltersAndSensorChecksWithoutRebindingUserValues()
    {
        using var fixture = new HuntingFixture();
        var signIn = new Dictionary<string, string> { ["user_upn"] = "user" + "@" + "example.invalid" };
        Assert.Contains("""LogonType has "interactiveUser" """.TrimEnd(),
            fixture.Service.RenderTemplate("search_sign_ins", signIn, Predicate));
        signIn["include_non_interactive"] = "true";
        Assert.DoesNotContain("LogonType has", fixture.Service.RenderTemplate("search_sign_ins", signIn, Predicate));

        var file = new Dictionary<string, string> { ["user_upn"] = "user" + "@" + "example.invalid", ["site_contains"] = "{time_filter}" };
        Assert.Contains("FileSyncUploadedFull", fixture.Service.RenderTemplate("search_file_activity", file, Predicate));
        file["actions"] = """["shared","opened_via_link"]""";
        var selected = fixture.Service.RenderTemplate("search_file_activity", file, Predicate);
        Assert.Contains("\"{time_filter}\"", selected);
        Assert.Contains("SharingLinkUsed", selected);
        Assert.Contains("AddedToSharingLink", selected);
        Assert.DoesNotContain("FileUploaded", selected);
        file["actions"] = """["viewed"]""";
        Assert.Contains("FilePreviewed", fixture.Service.RenderTemplate("search_file_activity", file, Predicate));

        var usb = fixture.Service.RenderTemplate("search_usb_activity", [], Predicate);
        Assert.Contains("""isempty("")""", usb);
        Assert.Contains("""false or Category != "Other" """.TrimEnd(), usb);
        usb = fixture.Service.RenderTemplate("search_usb_activity",
            new() { ["include_other"] = "true", ["device_name"] = "example-device" }, Predicate);
        Assert.Contains("""DeviceName =~ "example-device" """.TrimEnd(), usb);
        Assert.Contains("""true or Category != "Other" """.TrimEnd(), usb);

        var device = new Dictionary<string, string> { ["device_name"] = "example-device", ["activity"] = "process" };
        var process = fixture.Service.RenderTemplate("search_device_activity", device, Predicate);
        Assert.Contains("LikelySensorActivity = InitiatingProcessFileName in~", process);
        Assert.Contains("or FileName in~", process);
        Assert.Contains("InitiatingProcessParentFileName in~", process);
        Assert.Contains("InitiatingProcessFolderPath contains", process);
        Assert.Contains("InitiatingProcessCommandLine contains", process);
        Assert.Contains("""column_ifexists("InitiatingProcessParentFileName", "")""", process);
        Assert.Contains("MsSenseS.exe", process);
        device["activity"] = "network";
        var network = fixture.Service.RenderTemplate("search_device_activity", device, Predicate);
        Assert.DoesNotContain("or FileName in~", network);
        Assert.DoesNotContain("DeviceProcessEvents", network);
    }

    [Theory]
    [InlineData("process", 1)]
    [InlineData("network", 1)]
    [InlineData("file", 1)]
    [InlineData("all", 3)]
    public void SummarizesEachSelectedDeviceLegBeforeCombining(string activity, int legCount)
    {
        using var fixture = new HuntingFixture();
        var query = fixture.Service.RenderTemplate("search_device_activity",
            new() { ["device_name"] = "example-device", ["activity"] = activity }, Predicate);
        Assert.Empty(KqlProposalValidator.SyntaxErrors(query));
        var legs = query.Split("),\n(", StringSplitOptions.None);
        Assert.Equal(legCount, legs.Length);
        Assert.All(legs, leg =>
        {
            var time = leg.IndexOf($"| where {Predicate}", StringComparison.Ordinal);
            var device = leg.IndexOf("| where DeviceName", StringComparison.Ordinal);
            var summary = leg.IndexOf("| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)",
                StringComparison.Ordinal);
            var cap = leg.IndexOf("| top 101 by Events desc", StringComparison.Ordinal);
            Assert.True(time >= 0 && time < device && device < summary && summary < cap, leg);
            Assert.Contains("by DeviceName,", leg);
        });

        if (activity is "process" or "all")
            Assert.Contains("SampleCommandLine = take_any(substring(ProcessCommandLine, 0, 300))", query);
        if (activity is "network" or "all")
        {
            Assert.Contains("Destination = coalesce(RemoteUrl, RemoteIP)", query);
            Assert.Contains("RemoteIPs = make_set(RemoteIP, 5)", query);
        }
        if (activity is "file" or "all")
        {
            Assert.Contains("SampleFile = take_any(FileName)", query);
            Assert.Contains("by DeviceName, ActionType, FolderPath,", query);
        }
        if (activity == "all")
        {
            foreach (var kind in new[] { "process", "network", "file" })
                Assert.Contains($"Kind = \"{kind}\"", query);
            Assert.EndsWith("| order by Events desc, Kind asc", query);
        }
        else
        {
            Assert.DoesNotContain("Kind", query);
        }
    }

    [Theory]
    [InlineData("search_device_activity")]
    [InlineData("search_device_vulnerabilities_detail")]
    [InlineData("search_usb_activity")]
    public void QuotesBothFormsOfDeviceFilter(string template)
    {
        using var fixture = new HuntingFixture();
        var parameters = new Dictionary<string, string> { ["severity_filter"] = "High" };
        foreach (var name in new[] { "example-device", "example-device.example.invalid", "example\"\\device" })
        {
            parameters["device_name"] = name;
            var query = fixture.Service.RenderTemplate(template, parameters, Predicate);
            Assert.Contains($"DeviceName =~ {KqlLiteral.Quote(name)} or DeviceName startswith {KqlLiteral.Quote(name + ".")}", query);
            Assert.Empty(KqlProposalValidator.SyntaxErrors(query));
        }
    }

    [Theory]
    [InlineData(null, "ok")]
    [InlineData("recent", "ok")]
    [InlineData("unknown", "invalid_input")]
    public async Task RoutesDeviceActivityDetail(string? detail, string expectedStatus)
    {
        using var fixture = new HuntingFixture();
        var tools = new ToolExecutionService(null!, null!, fixture.Service, null!, null!, null!, null!, null!, null!,
            NullLogger<ToolExecutionService>.Instance);
        var arguments = new Dictionary<string, string>
        {
            ["device_name"] = "example-device",
            ["start_date"] = DateTimeOffset.UtcNow.AddDays(-1).ToString("yyyy-MM-dd")
        };
        if (detail is not null)
            arguments["detail"] = detail;
        using var result = JsonDocument.Parse(await tools.ExecuteWithCancellationAsync("hunt_device_activity",
            JsonSerializer.Serialize(arguments), null, Cancellation));

        Assert.Equal(expectedStatus, result.RootElement.GetProperty("status").GetString());
        if (expectedStatus == "invalid_input")
        {
            Assert.Empty(fixture.Requests);
            return;
        }

        var query = Assert.Single(fixture.Requests).Query!;
        Assert.Empty(KqlProposalValidator.SyntaxErrors(query));
        if (detail == "recent")
        {
            Assert.EndsWith("| order by Timestamp desc | take 200", query);
            Assert.DoesNotContain("| summarize", query);
            Assert.DoesNotContain("Kind", query);
        }
        else
        {
            Assert.Contains("| summarize", query);
            Assert.EndsWith("| order by Events desc, Kind asc", query);
        }
    }

    [Theory]
    [InlineData("search_device_activity")]
    [InlineData("search_device_vulnerabilities_detail")]
    [InlineData("search_usb_activity")]
    public async Task RejectsDeviceNamesTooLongForDottedLiteral(string template)
    {
        using var fixture = new HuntingFixture();
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync(template,
            new()
            {
                ["device_name"] = new string('a', 256),
                ["start_date"] = DateTimeOffset.UtcNow.AddDays(-1).ToString("yyyy-MM-dd"),
                ["severity_filter"] = "High"
            }, Cancellation));
        Assert.Equal("invalid_input", result.RootElement.GetProperty("status").GetString());
        Assert.Empty(fixture.Requests);
    }

    [Theory]
    [InlineData("search_device_vulnerability_counts")]
    [InlineData("search_device_vulnerabilities_detail")]
    [InlineData("search_vulnerability_summary")]
    [InlineData("search_exploitable_vulnerabilities")]
    [InlineData("search_windows_update_gaps")]
    public void RendersUndatedTemplatesAsValidSyntax(string name)
    {
        using var fixture = new HuntingFixture();
        var query = fixture.Service.RenderTemplate(name, new()
        {
            ["severity_filter"] = "Critical,High",
            ["device_name"] = "example-device"
        }, null);
        Assert.DoesNotMatch(@"\{[a-z_]+\}", query);
        Assert.Empty(KqlProposalValidator.SyntaxErrors(query));
        if (name == "search_device_vulnerabilities_detail")
        {
            var projections = System.Text.RegularExpressions.Regex.Matches(query, @"\| project ([^|]*)")
                .Where(match => match.Groups[1].Value.Contains("RecommendedSecurityUpdate", StringComparison.Ordinal))
                .ToArray();
            Assert.Equal(2, projections.Length);
            Assert.All(projections, project => Assert.Matches(@"\bRecommendedSecurityUpdateId\b", project.Value));
        }
        var database = new DatabaseSymbol("Defender",
            new TableSymbol("DeviceTvmSoftwareVulnerabilities",
                "(DeviceId:string, DeviceName:string, CveId:string, SoftwareVendor:string, SoftwareName:string, SoftwareVersion:string, OSPlatform:string, OSVersion:string, VulnerabilitySeverityLevel:string, RecommendedSecurityUpdate:string, RecommendedSecurityUpdateId:string, CveTags:dynamic)"),
            new TableSymbol("DeviceTvmSoftwareVulnerabilitiesKB",
                "(CveId:string, CvssScore:string, IsExploitAvailable:bool, LastModifiedTime:datetime, PublishedDate:datetime)"),
            new TableSymbol("DeviceInfo", "(DeviceId:string, DeviceName:string, Timestamp:datetime)"));
        Assert.DoesNotContain(KustoCode.ParseAndAnalyze(query, GlobalState.Default.WithDatabase(database))
            .GetDiagnostics(), diagnostic => diagnostic.Severity == DiagnosticSeverity.Error);
        Assert.DoesNotMatch(@"make_(set|list)\(\s*\w+\s*\)", query);
    }

    [Theory]
    [InlineData("""{"top":0}""")]
    [InlineData("""{"top":101}""")]
    [InlineData("""{"top":1.5}""")]
    [InlineData("""{"sort_by":"DeviceName"}""")]
    public async Task RejectsInvalidVulnerabilityRankingInput(string arguments)
    {
        using var fixture = new HuntingFixture();
        var tools = new ToolExecutionService(null!, null!, fixture.Service, null!, null!, null!, null!, null!, null!,
            NullLogger<ToolExecutionService>.Instance);
        using var result = JsonDocument.Parse(await tools.ExecuteAsync("hunt_device_vulnerabilities", arguments));
        Assert.Equal("invalid_input", result.RootElement.GetProperty("status").GetString());
        Assert.Empty(fixture.Requests);
    }

    [Fact]
    public async Task PreservesDeviceTotalWhenNoRankedRowsFit()
    {
        const string body = """
            {"schema":[{"name":"DeviceId"},{"name":"TotalDevices"}],
             "results":[{"DeviceId":"device-a","TotalDevices":59}]}
            """;
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, body));
        fixture.Configuration.MaxHuntingResultChars = 2;
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_device_vulnerability_counts", [], Cancellation));
        Assert.Equal(59, result.RootElement.GetProperty("totalDevices").GetInt32());
        Assert.Equal(0, result.RootElement.GetProperty("returnedRows").GetInt32());
        Assert.True(result.RootElement.GetProperty("truncated").GetBoolean());
    }

    [Fact]
    public async Task ReportsZeroMatchingDevicesOnEmptySuccess()
    {
        using var fixture = new HuntingFixture();
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync(
            "search_device_vulnerability_counts", [], Cancellation));
        Assert.Equal(0, result.RootElement.GetProperty("totalDevices").GetInt32());
    }

    [Fact]
    public void RendersExecutableRankingFixtureWithDistinctNumericExpectedResults()
    {
        using var fixture = new HuntingFixture();
        var query = fixture.Service.RenderTemplate("search_device_vulnerability_counts", [], null);
        const string input = """
            let DeviceTvmSoftwareVulnerabilities = datatable(DeviceId:string, DeviceName:string, CveId:string,
                SoftwareName:string, VulnerabilitySeverityLevel:string) [
                "a", "old-inventory", "first", "app-one", "Critical",
                "a", "old-inventory", "first", "app-two", "High",
                "a", "old-inventory", "second", "app-three", "High",
                "a", "old-inventory", "third", "app-four", "High",
                "a", "old-inventory", "fourth", "app-five", "High",
                "a", "old-inventory", "tie-b", "app-six", "High",
                "a", "old-inventory", "tie-a", "app-seven", "High",
                "a", "old-inventory", "no-kb", "app-eight", "High",
                "b", "shared", "second", "app-one", "High"
            ];
            let DeviceTvmSoftwareVulnerabilitiesKB = datatable(CveId:string, CvssScore:string, IsExploitAvailable:bool)
                ["first", "10.0", true, "second", "9.9", false, "third", "9.5", false,
                 "fourth", "9.0", false, "tie-b", "8.0", false, "tie-a", "8.0", false]
                | extend PublishedDate = datetime(2025-01-01), LastModifiedTime = datetime(2025-01-01);
            let DeviceInfo = datatable(DeviceId:string, DeviceName:string, DaysAgo:int)
                ["a", "stale-name", 8, "a", "shared", 1, "b", "stale-name", 8]
                | extend Timestamp = now() - DaysAgo * 1d;
            """;
        const string discrepancy = """
            let SoftwareIssues = union
                (Actual
                 | where coalesce(array_length(Software), 0) != iff(DeviceId == "a", 5, 1)
                 | project DeviceId, Issue = "Unexpected software count"),
                (Actual
                 | mv-expand Software
                 | where gettype(Software) != "string"
                 | project DeviceId, Issue = "Software item is not a string");
            Actual
            | mv-expand with_itemindex=Position TopCves
            | project DeviceId, Position, CveId = tostring(TopCves.cve), Score = toreal(TopCves.cvss),
                      DeviceName, Total, Critical, High, TotalDevices
            | join kind=fullouter (datatable(DeviceId:string, Position:long, ExpectedCve:string, ExpectedScore:real,
                ExpectedName:string, ExpectedTotal:long, ExpectedCritical:long, ExpectedHigh:long) [
                "a", 0, "first", 10.0, "shared", 7, 1, 6,
                "a", 1, "second", 9.9, "shared", 7, 1, 6,
                "a", 2, "third", 9.5, "shared", 7, 1, 6,
                "a", 3, "fourth", 9.0, "shared", 7, 1, 6,
                "a", 4, "tie-a", 8.0, "shared", 7, 1, 6,
                "b", 0, "second", 9.9, "shared", 1, 0, 1
            ]) on DeviceId, Position
            | where isempty(DeviceId) or isempty(DeviceId1) or CveId != ExpectedCve or Score != ExpectedScore
                or DeviceName != ExpectedName or Total != ExpectedTotal or Critical != ExpectedCritical
                or High != ExpectedHigh or TotalDevices != 2
            | project DeviceId = coalesce(DeviceId, DeviceId1), Issue = "Unexpected CVE or device data"
            | union SoftwareIssues
            """;
        var fixtureQuery = input + "\n" + query.ReplaceLineEndings("\n").Replace("\nRanked\n", "\nlet Actual = Ranked\n", StringComparison.Ordinal)
            + ";\n" + discrepancy;
        Assert.Contains("let Actual = Ranked", fixtureQuery);
        Assert.Contains("SoftwareName = take_any(SoftwareName)", query);
        Assert.Contains("Software = make_set(SoftwareName, 5) by DeviceId", query);
        Assert.Matches(@"DeviceInfo\s*\| where Timestamp > ago\(7d\)\s*\| where DeviceId in", query);
        Assert.Empty(KqlProposalValidator.SyntaxErrors(fixtureQuery));
        Assert.DoesNotContain(KustoCode.ParseAndAnalyze(fixtureQuery).GetDiagnostics(),
            diagnostic => diagnostic.Severity == DiagnosticSeverity.Error);
    }

    [Fact]
    public void RendersWindowsUpdateFixtureWithNonOsProductsAndDuplicateUpdates()
    {
        using var fixture = new HuntingFixture();
        var query = fixture.Service.RenderTemplate("search_windows_update_gaps", [], null);
        const string input = """
            let DeviceTvmSoftwareVulnerabilities = datatable(DeviceId:string, DeviceName:string, OSVersion:string,
                SoftwareVendor:string, OSPlatform:string, SoftwareName:string, RecommendedSecurityUpdateId:string) [
                "a", "client", "10.0.26100", "Microsoft", "Windows11", "WINDOWS_11", "update-a",
                "a", "client", "10.0.26100", "Microsoft", "Windows11", "WINDOWS_11", "update-a",
                "a", "client", "10.0.26100", "Microsoft", "Windows11", "windows_app", "wrong",
                "a", "client", "10.0.26100", "Microsoft", "Windows11", "WINDOWS_11", "",
                "b", "server", "10.0.26100", "Microsoft", "WindowsServer2025", "windows_server_2025", "update-b",
                "c", "linux", "", "Microsoft", "Linux", "windows_10", "wrong"
            ];
            """;
        const string discrepancy = """
            | mv-expand MissingUpdates to typeof(string)
            | join kind=fullouter (datatable(DeviceId:string, ExpectedId:string) ["a", "update-a", "b", "update-b"])
                on DeviceId
            | where isempty(DeviceId) or isempty(DeviceId1) or MissingUpdates != ExpectedId or UpdateCount != 1
            """;
        var fixtureQuery = input + "\n" + query + "\n" + discrepancy;
        Assert.Contains("SoftwareName in~ (\"windows_10\", \"windows_11\")", query);
        Assert.Contains("OSPlatform startswith \"Windows\"", query);
        Assert.Empty(KqlProposalValidator.SyntaxErrors(fixtureQuery));
        Assert.DoesNotContain(KustoCode.ParseAndAnalyze(fixtureQuery).GetDiagnostics(),
            diagnostic => diagnostic.Severity == DiagnosticSeverity.Error);
    }

    [Fact]
    public async Task NormalizesRowsAndAppliesRowCellAndCharacterLimits()
    {
        var response = JsonSerializer.Serialize(new
        {
            SCHEMA = new[] { new { NAME = "Command" } },
            RESULTS = new[] { new { command = new string('a', 1100) }, new { command = "second" } }
        });
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, response));
        fixture.Configuration.MaxHuntingResults = 1;
        using var result = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("print 1", Cancellation));
        var root = result.RootElement;
        Assert.Equal(2, root.GetProperty("totalRows").GetInt32());
        Assert.Equal(1, root.GetProperty("returnedRows").GetInt32());
        var cell = root.GetProperty("rows")[0].GetProperty("Command").GetString()!;
        Assert.EndsWith("…[truncated]", cell);
        Assert.Equal(1000, cell.Length);
        Assert.Contains("Long string cells", root.GetProperty("message").GetString());
        Assert.True(root.GetProperty("truncated").GetBoolean());

        fixture.Configuration.MaxHuntingResults = 10;
        fixture.Configuration.MaxHuntingResultChars = 500;
        using var trimmed = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("print 1", Cancellation));
        Assert.Equal(0, trimmed.RootElement.GetProperty("returnedRows").GetInt32());

        fixture.Configuration.MaxHuntingResultChars = 60_000;
        using var shortened = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("print 1", Cancellation));
        Assert.Equal(2, shortened.RootElement.GetProperty("returnedRows").GetInt32());
        Assert.True(shortened.RootElement.GetProperty("truncated").GetBoolean());
    }

    [Theory]
    [InlineData(400, "A recognition error occurred", "failed")]
    [InlineData(400, "QUERY EXCEEDED THE TIMEOUT PERIOD", "timed_out")]
    [InlineData(400, "Query stopped. Adjust use of the operator.", "too_expensive")]
    [InlineData(400, "You have exceeded processing resources allocated to this tenant. You can run queries again in 5 minutes.", "throttled")]
    [InlineData(429, "Please wait", "throttled")]
    public async Task MapsGraphErrors(int statusCode, string message, string status)
    {
        using var fixture = new HuntingFixture((_, _) =>
        {
            var response = new HttpResponseMessage((HttpStatusCode)statusCode)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { error = new { message }, hidden = "not returned" }))
            };
            if (statusCode == 429)
                response.Headers.RetryAfter = new(TimeSpan.FromSeconds(11));
            return Task.FromResult(response);
        });
        using var result = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("print 1", Cancellation));
        var root = result.RootElement;
        Assert.Equal(status, root.GetProperty("status").GetString());
        Assert.Equal(message, root.GetProperty("message").GetString());
        Assert.Equal("print 1", root.GetProperty("query").GetString());
        Assert.DoesNotContain("not returned", root.GetRawText());
        if (statusCode == 429)
            Assert.Equal(11, root.GetProperty("retryAfter").GetInt32());
        else if (status == "throttled")
            Assert.Equal("again in 5 minutes", root.GetProperty("retryAfter").GetString());
        Assert.Single(fixture.Requests);
    }

    [Fact]
    public async Task MapsMalformedSuccessAndKeepsRawReportResponse()
    {
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, "{}"));
        using var tool = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("print 1", Cancellation));
        Assert.Equal("malformed response", tool.RootElement.GetProperty("message").GetString());
        var report = await fixture.Service.RunTemplateQueryAsync("search_external_sharing",
            new() { ["start_date"] = "2026-10-01T12:00:00Z", ["end_date"] = "2026-10-07T12:00:00Z" });
        Assert.Equal("{}", report);
        Assert.Contains("Timestamp between (datetime(2026-10-01T12:00:00Z) .. datetime(2026-10-07T12:00:00Z))",
            fixture.Requests.Last().Query);
    }

    [Fact]
    public async Task TimesOutAndPropagatesCallerCancellation()
    {
        using var fixture = new HuntingFixture(async (_, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new InvalidOperationException("The request should have been cancelled.");
        });
        fixture.Configuration.HuntingTimeoutSeconds = 1;
        using var result = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("print 1", Cancellation));
        Assert.Equal("timed_out", result.RootElement.GetProperty("status").GetString());
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        caller.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => fixture.Service.RunDynamicQueryAsync("print 1", caller.Token));
    }

    [Fact]
    public async Task SetsIndependentAuthorizationOnConcurrentRequests()
    {
        var arrived = 0;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var fixture = new HuntingFixture(async (_, token) =>
        {
            if (Interlocked.Increment(ref arrived) == 2)
                gate.SetResult();
            await gate.Task.WaitAsync(token);
            return await Reply(HttpStatusCode.OK, EmptyRows);
        });
        await Task.WhenAll(fixture.Service.RunDynamicQueryAsync("print 1", Cancellation),
            fixture.Service.RunDynamicQueryAsync("print 2", Cancellation));
        Assert.Equal(2, fixture.Requests.Select(request => request.Token).Distinct().Count());
        Assert.Null(fixture.Client.DefaultRequestHeaders.Authorization);
    }

    [Fact]
    public async Task ReportsPartialSignInsWithRowsOnlyAtTheTopLevel()
    {
        using var fixture = new HuntingFixture((request, _) =>
            request.Query!.StartsWith("EntraIdSignInEvents", StringComparison.Ordinal)
                ? Reply(HttpStatusCode.OK,
                    """{"schema":[{"name":"Timestamp"},{"name":"Source"}],"results":[{"Timestamp":"2026-11-28T08:00:00Z","Source":"Entra ID"}]}""")
                : Reply(HttpStatusCode.TooManyRequests, """{"error":{"message":"Try again in 5 minutes."}}"""));
        var start = DateTimeOffset.UtcNow.AddDays(-2).ToString("yyyy-MM-dd");
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_sign_ins",
            new() { ["start_date"] = start, ["user_upn"] = "user" + "@" + "example.invalid" }, Cancellation));
        var root = result.RootElement;
        Assert.Equal("partial", root.GetProperty("status").GetString());
        Assert.Equal(1, root.GetProperty("returnedRows").GetInt32());
        Assert.Equal(new DateTimeOffset(2026, 11, 28, 8, 0, 0, TimeSpan.Zero),
            root.GetProperty("coverage").GetProperty("firstEvent").GetDateTimeOffset());
        var row = Assert.Single(root.GetProperty("rows").EnumerateArray());
        Assert.Equal("Entra ID", row.GetProperty("Source").GetString());
        var legs = root.GetProperty("legs");
        Assert.Equal("Entra ID", legs[0].GetProperty("source").GetString());
        Assert.Equal("ok", legs[0].GetProperty("status").GetString());
        Assert.Equal(1, legs[0].GetProperty("rowCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, legs[0].GetProperty("message").ValueKind);
        Assert.Equal(JsonValueKind.Null, legs[0].GetProperty("retryAfter").ValueKind);
        Assert.Equal(AdvancedHuntingService.IdentitySource, legs[1].GetProperty("source").GetString());
        Assert.Equal("throttled", legs[1].GetProperty("status").GetString());
        Assert.Equal(0, legs[1].GetProperty("rowCount").GetInt32());
        Assert.Equal("Try again in 5 minutes.", legs[1].GetProperty("message").GetString());
        Assert.Equal("again in 5 minutes", legs[1].GetProperty("retryAfter").GetString());
        Assert.All(legs.EnumerateArray(), leg => Assert.False(leg.TryGetProperty("rows", out _)));
        Assert.Equal(2, fixture.Requests.Count);
    }

    [Fact]
    public async Task SignInLegCountsDescribeTheRowsRetainedAfterTrimming()
    {
        using var fixture = new HuntingFixture((request, _) =>
        {
            var isEntra = request.Query!.StartsWith("EntraIdSignInEvents", StringComparison.Ordinal);
            return Reply(HttpStatusCode.OK, JsonSerializer.Serialize(new
            {
                schema = new[] { new { name = "Timestamp" }, new { name = "Source" } },
                results = new[]
                {
                    new
                    {
                        Timestamp = isEntra ? "2026-11-28T08:00:00Z" : "2026-11-28T09:00:00Z",
                        Source = isEntra ? AdvancedHuntingService.EntraSource : AdvancedHuntingService.IdentitySource
                    }
                }
            }));
        });
        fixture.Configuration.MaxHuntingResults = 1;
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_sign_ins",
            new()
            {
                ["start_date"] = DateTimeOffset.UtcNow.AddDays(-2).ToString("yyyy-MM-dd"),
                ["user_upn"] = "user" + "@" + "example.invalid"
            }, Cancellation));

        var root = result.RootElement;
        Assert.Equal(2, root.GetProperty("totalRows").GetInt32());
        var row = Assert.Single(root.GetProperty("rows").EnumerateArray());
        Assert.Equal(AdvancedHuntingService.IdentitySource, row.GetProperty("Source").GetString());
        var legs = root.GetProperty("legs");
        Assert.Equal(0, legs[0].GetProperty("rowCount").GetInt32());
        Assert.Equal(1, legs[1].GetProperty("rowCount").GetInt32());
        Assert.All(legs.EnumerateArray(), leg => Assert.False(leg.TryGetProperty("rows", out _)));
    }

    [Fact]
    public async Task DynamicCoverageUsesRetainedRowsAndConvertsInstantsToOrganizationTime()
    {
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, """
            {
              "schema":[{"name":"Timestamp"}],
              "results":[{"Timestamp":"2026-11-28T10:00:00+03:00"},{"Timestamp":"2026-11-28T08:00:00"},
                         {"Timestamp":"2026-11-28T03:00:00Z"}]
            }
            """), "Etc/GMT+4");
        fixture.Configuration.MaxHuntingResults = 2;
        using var result = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("DeviceProcessEvents", Cancellation));
        var coverage = result.RootElement.GetProperty("coverage");
        Assert.Equal("2026-11-28T03:00:00-04:00", coverage.GetProperty("firstEvent").GetString());
        Assert.Equal("2026-11-28T04:00:00-04:00", coverage.GetProperty("lastEvent").GetString());
        Assert.True(result.RootElement.GetProperty("truncated").GetBoolean());
    }

    [Fact]
    public async Task TemplateCoverageSpansSummaryGroupsWithValidEndpoints()
    {
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, """
            {
              "schema":[{"name":"FirstSeen"},{"name":"LastSeen"}],
              "results":[{"FirstSeen":"2026-11-28T09:00:00Z","LastSeen":"2026-11-28T11:00:00Z"},
                         {"FirstSeen":"2026-11-28T08:00:00Z","LastSeen":null},
                         {"FirstSeen":"invalid","LastSeen":"2026-11-28T12:00:00Z"}]
            }
            """));
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_device_activity",
            new() { ["device_name"] = "example-device", ["start_date"] = DateTimeOffset.UtcNow.AddDays(-1).ToString("yyyy-MM-dd") },
            Cancellation));
        var coverage = result.RootElement.GetProperty("coverage");
        Assert.Equal("2026-11-28T08:00:00+00:00", coverage.GetProperty("firstEvent").GetString());
        Assert.Equal("2026-11-28T12:00:00+00:00", coverage.GetProperty("lastEvent").GetString());
    }

    [Theory]
    [InlineData("""{"schema":[{"name":"ActionType"}],"results":[{"ActionType":"example"}]}""")]
    [InlineData("""{"schema":[{"name":"Timestamp"}],"results":[]}""")]
    [InlineData("""{"schema":[{"name":"Timestamp"}],"results":[{"Timestamp":"invalid"},{"Timestamp":null},{"Timestamp":123}]}""")]
    public async Task OmitsCoverageWithoutValidReturnedTimestamps(string body)
    {
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, body));
        using var result = JsonDocument.Parse(await fixture.Service.RunDynamicQueryAsync("DeviceProcessEvents", Cancellation));
        Assert.False(result.RootElement.TryGetProperty("coverage", out _));
    }

    [Fact]
    public async Task LooksUpExactUserAndValidatesFiltersBeforeNetworkCalls()
    {
        using var fixture = new HuntingFixture((request, _) => request.Method == HttpMethod.Get
            ? Reply(HttpStatusCode.OK, """{"id":"test-object-id"}""")
            : Reply(HttpStatusCode.OK, EmptyRows));
        var parameters = new Dictionary<string, string>
        {
            ["start_date"] = DateTimeOffset.UtcNow.AddDays(-2).ToString("yyyy-MM-dd"), ["user_upn"] = "user" + "@" + "example.invalid",
            ["actions"] = "[]"
        };
        using var invalid = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_file_activity", parameters, Cancellation));
        Assert.Equal("invalid_input", invalid.RootElement.GetProperty("status").GetString());
        Assert.Empty(fixture.Requests);
        parameters["actions"] = """["downloaded"]""";
        using var valid = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_file_activity", parameters, Cancellation));
        Assert.Equal("ok", valid.RootElement.GetProperty("status").GetString());
        Assert.Collection(fixture.Requests,
            request => Assert.EndsWith("/users/user%40example.invalid?$select=id", request.Uri.OriginalString),
            request => Assert.Contains($$$$$$$$"""AccountObjectId == "test-object-id" or tostring(RawEventData.UserId) =~ "user{{{{{{{{"@"}}}}}}}}example.invalid" """.TrimEnd(),
                request.Query));
    }

    [Fact]
    public async Task ReturnsInvalidInputWhenExactLookupFindsNoUser()
    {
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.NotFound, "{}"));
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_file_activity", new()
        {
            ["start_date"] = DateTimeOffset.UtcNow.AddDays(-2).ToString("yyyy-MM-dd"),
            ["user_upn"] = "guest_example.invalid#EXT#@example.invalid"
        }, Cancellation));
        Assert.Equal("invalid_input", result.RootElement.GetProperty("status").GetString());
        Assert.Equal("user not found", result.RootElement.GetProperty("message").GetString());
        Assert.Contains("%23EXT%23", Assert.Single(fixture.Requests).Uri.OriginalString);
    }

    [Fact]
    public async Task CachesValidSchemaAndRejectsInvalidNameBeforeCallingGraph()
    {
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, Schema));
        using var invalid = JsonDocument.Parse(await fixture.Service.GetTableSchemaToolAsync("T | print 1", Cancellation));
        Assert.Equal("invalid_input", invalid.RootElement.GetProperty("status").GetString());
        Assert.Empty(fixture.Requests);
        var first = await fixture.Service.GetTableSchemaToolAsync("_T", Cancellation);
        Assert.Equal(first, await fixture.Service.GetTableSchemaToolAsync("_T", Cancellation));
        Assert.Equal("_T | getschema | project ColumnName, ColumnType", Assert.Single(fixture.Requests).Query);
    }

    [Fact]
    public async Task ValidatesAndTrimsProposalWithoutRunningItsQuery()
    {
        using var fixture = new HuntingFixture();
        var tools = new ToolExecutionService(null!, null!, fixture.Service, null!, null!, null!, null!, null!, null!,
            NullLogger<ToolExecutionService>.Instance);

        Task<ToolExecutionService.ProposalCheck> Check(string query) => tools.CheckProposalAsync(
            JsonSerializer.Serialize(new { kql_query = query, explanation = "Print a value", estimated_scope = "One row" }),
            Cancellation);

        Assert.Contains("invalid_query", (await Check("print (")).Error);
        Assert.Contains("invalid_input", (await Check(new string('x', 10_001))).Error);
        Assert.Contains("invalid_input", (await tools.CheckProposalAsync("{", Cancellation)).Error);
        Assert.Equal("print 1", (await Check("  print 1  ")).Kql);
        Assert.Empty(fixture.Requests);
        Assert.Contains("\"status\":\"ok\"", await tools.RunApprovedHuntingQueryAsync("print 1", Cancellation));
        Assert.Equal("print 1", Assert.Single(fixture.Requests).Query);
    }

    [Theory]
    [InlineData("process", "summary", 150)]
    [InlineData("all", "summary", 2)]
    [InlineData("all", "recent", 150)]
    public async Task DeviceSummarySignalsRawCappedKindsBeforeTrimming(string activity, string detail, int limit)
    {
        var rows = Enumerable.Repeat(new { Kind = "process", Events = 1 }, 101)
            .Concat(activity == "all" ? [new { Kind = "file", Events = 1 }] : []);
        using var fixture = new HuntingFixture((_, _) => Reply(HttpStatusCode.OK, JsonSerializer.Serialize(new
        {
            schema = new[] { new { name = "Kind" }, new { name = "Events" } },
            results = rows
        })));
        fixture.Configuration.MaxHuntingResults = limit;
        using var result = JsonDocument.Parse(await fixture.Service.RunTemplateToolAsync("search_device_activity",
            new Dictionary<string, string>
            {
                ["device_name"] = "test-device",
                ["activity"] = activity,
                ["detail"] = detail,
                ["start_date"] = "2026-01-01"
            }, Cancellation));
        var root = result.RootElement;
        Assert.Equal(detail == "summary", root.TryGetProperty("groupLimitReached", out var reached));
        if (detail == "summary")
        {
            Assert.True(reached.GetBoolean());
            Assert.Equal("process", Assert.Single(root.GetProperty("cappedKinds").EnumerateArray()).GetString());
            Assert.Equal(Math.Min(limit, activity == "all" ? 101 : 100), root.GetProperty("returnedRows").GetInt32());
        }
    }

    [Fact]
    public async Task ValidatesSyntaxAndKnownColumnsAndFallsBackWhenSchemaIsUnavailable()
    {
        using var fixture = new HuntingFixture((request, _) =>
            request.Query!.StartsWith("Unavailable", StringComparison.Ordinal)
                ? Reply(HttpStatusCode.ServiceUnavailable, "")
                : request.Query.StartsWith("Missing", StringComparison.Ordinal)
                  ? Reply(HttpStatusCode.BadRequest, """{"error":{"message":"Failed to resolve table"}}""")
                  : Reply(HttpStatusCode.OK, Schema));
        var validator = new KqlProposalValidator(fixture.Service, NullLogger.Instance);
        Assert.NotEmpty(await validator.ValidateAsync("""Events | where AccountUpn contains~ "x" """, Cancellation));
        Assert.Empty(fixture.Requests);
        var unknown = Assert.Single(await validator.ValidateAsync("Events\n| project Typo", Cancellation));
        Assert.Contains("Typo", unknown.message);
        Assert.Equal(2, unknown.line);
        Assert.Equal(11, unknown.column);
        Assert.Empty(await validator.ValidateAsync("let Scoped = Events; Scoped | project AccountUpn", Cancellation));
        Assert.Empty(await validator.ValidateAsync("Events | extend X = UnknownFunction(Timestamp) | project AddedColumn", Cancellation));
        Assert.Empty(await validator.ValidateAsync("Unavailable | project Typo", Cancellation));
        Assert.Contains("Unknown table", Assert.Single(await validator.ValidateAsync("Missing | project Typo", Cancellation)).message);
    }

    [Fact]
    public void ReleasedPackageDiagnosticCodesMatchPolicy()
    {
        var database = new DatabaseSymbol("Hunting",
            new TableSymbol("Events", new ColumnSymbol("Timestamp", ScalarTypes.DateTime)),
            new TableSymbol("Other", new ColumnSymbol("OtherColumn", ScalarTypes.String)));
        var globals = GlobalState.Default.WithDatabase(database);
        Assert.Contains(KustoCode.ParseAndAnalyze("Missing | take 1", globals).GetDiagnostics(), d => d.Code == "KS204");
        Assert.Contains(KustoCode.ParseAndAnalyze("Events | project Missing", globals).GetDiagnostics(), d => d.Code == "KS142");
        Assert.Contains(KustoCode.ParseAndAnalyze("Events | extend X = UnknownFunction(Timestamp)", globals).GetDiagnostics(), d => d.Code == "KS211");
        Assert.Contains(KustoCode.ParseAndAnalyze("Events | join (Other) on Timestamp", globals).GetDiagnostics(), d => d.Code == "KS145");
    }

    private static Task<HttpResponseMessage> Reply(HttpStatusCode status, string body) =>
        Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });

    private sealed record CapturedRequest(HttpMethod Method, Uri Uri, string? Query, string? Token);

    private sealed class CountingClock(DateTimeOffset now) : TimeProvider
    {
        public int Reads { get; private set; }

        public override DateTimeOffset GetUtcNow()
        {
            Reads++;
            return now;
        }
    }

    private sealed class HuntingFixture : IDisposable
    {
        private readonly MemoryCache _cache = new(new MemoryCacheOptions());
        public AgentConfiguration Configuration { get; } = new() { GraphBaseUrl = "https://example.invalid/v1.0" };
        public ConcurrentQueue<CapturedRequest> Requests { get; } = new();
        public HttpClient Client { get; }
        public AdvancedHuntingService Service { get; }

        public ToolExecutionService CreateTools(TimeProvider clock) =>
            new(null!, null!, Service, null!, null!, null!, null!, null!, null!,
                NullLogger<ToolExecutionService>.Instance, clock: clock);

        public HuntingFixture(Func<CapturedRequest, CancellationToken, Task<HttpResponseMessage>>? respond = null,
            string timeZoneId = "UTC", string organizationDomain = "example.invalid")
        {
            Configuration.TimeZoneId = timeZoneId;
            Configuration.OrganizationDomain = organizationDomain;
            Client = new HttpClient(new CapturingHandler(Requests, respond ?? ((_, _) => Reply(HttpStatusCode.OK, EmptyRows))))
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
            var tokenService = new TokenService(new SequentialCredential(), NullLogger<TokenService>.Instance, TimeProvider.System);
            var profile = new OrganizationProfile(Configuration, NullLogger<OrganizationProfile>.Instance);
            Service = new AdvancedHuntingService(new HuntingClientFactory(Client), tokenService, Configuration, profile,
                NullLogger<AdvancedHuntingService>.Instance, _cache);
        }

        public void Dispose()
        {
            Client.Dispose();
            _cache.Dispose();
        }
    }

    private sealed class HuntingClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name)
        {
            Assert.Equal("hunting", name);
            return client;
        }
    }

    private sealed class CapturingHandler(ConcurrentQueue<CapturedRequest> requests,
        Func<CapturedRequest, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string? query = null;
            if (request.Content is not null)
            {
                using var body = JsonDocument.Parse(await request.Content.ReadAsStringAsync(cancellationToken));
                query = body.RootElement.GetProperty("Query").GetString();
            }
            var captured = new CapturedRequest(request.Method, request.RequestUri!, query, request.Headers.Authorization?.Parameter);
            requests.Enqueue(captured);
            return await respond(captured, cancellationToken);
        }
    }

    private sealed class SequentialCredential : TokenCredential
    {
        private int _calls;
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new($"mock-token-{Interlocked.Increment(ref _calls)}", DateTimeOffset.UtcNow.AddMinutes(2));
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}

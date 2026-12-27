using Azure;
using Azure.Core;
using Azure.Core.Serialization;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Functions;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace SecurityAgent.Tests;

public sealed partial class CoverageReportTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 16, 4, 30, 0, TimeSpan.Zero);

    [Fact]
    public void UsesEntraIdBeforeNameAndExcludesAllManagedPlatformsFromDiscovery()
    {
        var entraId = Guid.NewGuid().ToString("D");
        var otherId = Guid.NewGuid().ToString("D");
        var managed = new[]
        {
            Managed("a", "renamed", entraId),
            Managed("b", "NAME.example.invalid"),
            Managed("c", "collision", otherId),
            Managed("d", "old", null) with { LastSyncDateTime = Now.AddDays(-31) },
            Managed("e", "linux-managed", null) with { OperatingSystem = "Linux" },
            Managed("f", "inactive", null),
            Managed("boundary", "boundary", null)
        };
        var machines = new[]
        {
            Machine("a-other", "renamed", "CanBeOnboarded"),
            Machine("a-new", "other-name", "Onboarded", entraId) with { LastSeen = Now.AddDays(-9) },
            Machine("a-discovered", "other-name", "CanBeOnboarded", entraId),
            Machine("b", "name.other.invalid", "CanBeOnboarded") with { OsBuild = 26100 },
            Machine("c", "collision", "CanBeOnboarded", entraId),
            Machine("d", "old", null),
            Machine("e", "linux-managed", "CanBeOnboarded") with { OsPlatform = "Linux" },
            Machine("f", "inactive", "Onboarded") with { HealthStatus = null },
            Machine("g", "unmanaged", "CanBeOnboarded") with { OsPlatform = "WindowsServer2025" },
            Machine("boundary", "boundary", "Onboarded") with { LastSeen = Now.AddDays(-8) }
        };

        var result = CoverageGapService.Compare(managed, machines, Now, Profile());
        Assert.Equal("a-new", result.Matches[0].Machine!.Id);
        Assert.Equal(new[] { "SensorNotReporting", "NotOnboarded", "NotInDefender", "SensorNotReporting" },
            result.Gaps.Select(gap => gap.Category));
        Assert.Contains("KB5043950", result.Gaps[1].Hint);
        Assert.Equal("Unknown", result.Gaps[3].Health);
        Assert.Contains(result.CouldBeOnboarded, gap => gap.DeviceName == "unmanaged");
        Assert.DoesNotContain(result.CouldBeOnboarded, gap => gap.DeviceName is "linux-managed" or "name.other.invalid");
    }

    [Fact]
    public async Task PagesBothInventoriesAndSortsActiveRecommendationsAcrossPages()
    {
        var requests = new ConcurrentQueue<Uri>();
        using var fixture = new Fixture((uri, _) =>
        {
            requests.Enqueue(uri);
            return uri.AbsolutePath switch
            {
                "/api/machines" when uri.Query.Contains("$skip=0", StringComparison.Ordinal) => Reply(
                    JsonSerializer.Serialize(new { value = Enumerable.Range(0, 10_000).Select(id => new { id = id.ToString() }) })),
                "/api/machines" => Reply("""{"value":[{"id":"later","version":"25H2","osBuild":26200}]}"""),
                "/v1.0/deviceManagement/managedDevices" => Reply("""
                    {"value":[{"id":"first"}],"@odata.nextLink":"https://graph.example.invalid/v1.0/intune-next"}
                    """),
                "/v1.0/intune-next" => Reply("""{"value":[{"id":"second","complianceState":"compliant"}]}"""),
                "/api/recommendations" => Reply("""
                    {"value":[{"id":"excluded","status":"Exception","exposureImpact":100},{"id":"z","status":"Active","exposureImpact":10}],
                     "@odata.nextLink":"/api/recommendations-next"}
                    """),
                "/api/recommendations-next" => Reply("""
                    {"value":[{"id":"a","status":"active","exposureImpact":10},{"id":"b","status":"Active","exposureImpact":12.2}]}
                    """),
                _ => throw new InvalidOperationException("Unexpected HTTP call.")
            };
        });

        var allMachines = await fixture.Defender.GetAllMachinesAsync();
        var devices = await fixture.Intune.GetManagedDeviceInventoryAsync();
        var fixes = await fixture.Defender.GetTopRecommendationsAsync(2);

        Assert.Equal(10_001, allMachines.Count);
        Assert.Equal("25H2", allMachines[^1].Version);
        Assert.Equal(26200, allMachines[^1].OsBuild);
        Assert.Contains(requests, uri => uri.Query.Contains("$skip=10000", StringComparison.Ordinal));
        Assert.Equal(new[] { "first", "second" }, devices.Select(device => device.Id));
        Assert.Equal("compliant", devices[^1].ComplianceState);
        Assert.Equal(new[] { "b", "a" }, fixes.Select(fix => fix.Id));
    }

    [Fact]
    public async Task OnlyTreatsInitialMachineNotFoundAsEmpty()
    {
        using var empty = new Fixture((_, _) => Reply("{}", HttpStatusCode.NotFound));
        Assert.Empty(await empty.Defender.GetAllMachinesAsync());
        using var failed = new Fixture((uri, _) => uri.AbsolutePath == "/api/machines"
            ? Reply("""{"value":[],"@odata.nextLink":"/api/machines-next"}""")
            : Reply("{}", HttpStatusCode.NotFound));
        await Assert.ThrowsAsync<HttpRequestException>(() => failed.Defender.GetAllMachinesAsync());
    }

    [Fact]
    public async Task RejectsOffHostContinuationWithoutSendingCredentials()
    {
        using var fixture = new Fixture((uri, _) =>
        {
            Assert.Equal("defender.example.invalid", uri.Host);
            return Reply("""{"value":[{"id":"one"}],"@odata.nextLink":"https://other.example.invalid/machines"}""");
        });
        await Assert.ThrowsAsync<JsonException>(() => fixture.Defender.GetAllMachinesAsync());
    }

    [Fact]
    public void IncludesWindowsUpdateEvidenceAndMarksCoverageGapsUnknown()
    {
        var coverage = CoverageGapService.Compare(
            [Managed("a", "managed"), Managed("b", "unseen"), Managed("c", "inactive")],
            [Machine("defender-a", "managed", "Onboarded"),
             Machine("defender-c", "inactive", "Onboarded") with { HealthStatus = "Inactive" }], Now, Profile());
        using var updates = JsonDocument.Parse("""
            [{"DeviceId":"defender-a","DeviceName":"from-hunting","OSVersion":"fallback-version","MissingUpdates":["one","two"],"UpdateCount":6},
             {"DeviceId":"defender-c","DeviceName":"inactive","MissingUpdates":["stale"],"UpdateCount":1}]
            """);
        var rows = CoverageGapService.JoinWindowsUpdates(updates.RootElement.EnumerateArray(), coverage, Profile());
        Assert.Equal("managed", rows[0].DeviceName);
        Assert.Equal("10.0.26100", rows[0].OSVersion);
        Assert.Equal("2026-01-14 23:30", rows[0].IntuneLastSync);
        Assert.Equal(new[] { "one", "two" }, rows[0].MissingUpdates);
        Assert.Equal(6, rows[0].UpdateCount);
        Assert.All(rows.Skip(1), row =>
        {
            Assert.Equal(CoverageGapService.UnknownUpdateStatus, row.Status);
            Assert.Empty(row.MissingUpdates);
        });
        Assert.Equal(new[] { "unseen", "inactive" }, rows.Skip(1).Select(row => row.DeviceName));
    }

    [Theory]
    [InlineData("Windows", "10.0.26200.1234", true)]
    [InlineData("windows", "10.0.26100", true)]
    [InlineData("Windows", "10.0.22631.1234", false)]
    [InlineData("Windows", "unparseable", false)]
    [InlineData("Windows", null, false)]
    [InlineData("macOS", "10.0.26200.1234", false)]
    public void HintsWhenRecentWindowsDeviceIsMissingFromDefender(string os, string? version, bool expectHint)
    {
        const string newHint = "Possible cause: the Defender for Endpoint sensor component is not installed (see KB5043950), " +
            "or the onboarding policy has not reached this device.";
        var missing = Managed("missing", "missing") with { OperatingSystem = os, OsVersion = version };
        var notOnboarded = Managed("onboarding", "onboarding") with { OsVersion = null };
        var notReporting = Managed("inactive", "inactive") with { OsVersion = "10.0.26200" };
        var result = CoverageGapService.Compare([missing, notOnboarded, notReporting],
            [Machine("defender-onboarding", "onboarding", "CanBeOnboarded") with { OsBuild = 26100 },
             Machine("defender-inactive", "inactive", "Onboarded") with { OsBuild = 26200, HealthStatus = "Inactive" }],
            Now, Profile());

        Assert.Equal(expectHint ? newHint : null, Assert.Single(result.Gaps, gap => gap.Category == "NotInDefender").Hint);
        Assert.Equal("Possible cause: the Defender for Endpoint sensor component is not installed (see KB5043950).",
            Assert.Single(result.Gaps, gap => gap.Category == "NotOnboarded").Hint);
        Assert.Null(Assert.Single(result.Gaps, gap => gap.Category == "SensorNotReporting").Hint);
    }

    [Fact]
    public async Task RendersDevicesReportFromSyntheticGraphResponses()
    {
        const string devices = $$$$$$$$"""
            {"value":[
                {"id":"current","deviceName":"current","operatingSystem":"Windows","lastSyncDateTime":"2025-12-17T04:30:00Z","complianceState":"compliant"},
                {"id":"missing","deviceName":"missing","operatingSystem":"Windows","lastSyncDateTime":"2026-01-15T04:30:00Z","complianceState":"noncompliant"},
                {"id":"inactive","deviceName":"PC-LT-EXAMPLE1234","operatingSystem":"Windows","osVersion":"10.0.26100.1234","userPrincipalName":"sample.user{{{{{{{{"@"}}}}}}}}example.invalid","lastSyncDateTime":"2026-01-15T04:30:00Z"},
                {"id":"stale","deviceName":"stale","operatingSystem":"Windows","lastSyncDateTime":"2025-12-01T04:30:00Z","complianceState":"inGracePeriod"}]}
            """;
        const string machines = """
            {"value":[
                {"id":"defender-current","computerDnsName":"current","onboardingStatus":"Onboarded","healthStatus":"Active","lastSeen":"2025-12-17T04:30:00Z"},
                {"id":"defender-missing","computerDnsName":"missing","onboardingStatus":"Onboarded","healthStatus":"Active","lastSeen":"2026-01-15T04:30:00Z"},
                {"id":"defender-inactive","computerDnsName":"PC-LT-EXAMPLE1234","osPlatform":"Windows11","osBuild":26100,"onboardingStatus":"CanBeOnboarded","healthStatus":"NoSensorDataImpairedCommunication","lastSeen":"2026-01-15T04:30:00Z"},
                {"id":"defender-stale","computerDnsName":"stale","onboardingStatus":"Onboarded","healthStatus":"Active","lastSeen":"2025-12-01T04:30:00Z"},
                {"id":"discovered","computerDnsName":"PC-DISCOVERED-TEST","osPlatform":"WindowsServer2022","osBuild":26100,"onboardingStatus":"CanBeOnboarded","lastSeen":"2026-01-15T04:30:00Z"}]}
            """;
        const string counts = """
            {"schema":[],"results":[
                {"DeviceName":"native-array","TopCves":[{"CVE":"CVE-2026-0001","CVSS":9.8},"{\"cve\":\"CVE-2026-0002\",\"cvss\":\"8.1\"}","CVE-2026-0003",{"cve":"CVE-2026-0004","cvss":"unreadable"},{"cve":"CVE-2026-0005"},null,"{malformed","unreadable"],"Software":[null,"","Example Software"," "]},
                {"DeviceName":"encoded-array","TopCves":"[{\"cve\":\"CVE-2026-0006\",\"cvss\":9},\"{\\\"cve\\\":\\\"CVE-2026-0007\\\",\\\"cvss\\\":8.1}\",\"CVE-2026-0008\",null]"},
                {"DeviceName":"unreadable","TopCves":["private-example-value",{"cve":3},null],"Software":[null,""," "]},
                {"DeviceName":"also-unreadable","TopCves":[false]},
                {"DeviceName":"empty","TopCves":[]}]}
            """;
        const string gapRows = """
            {"schema":[],"results":[
                {"DeviceId":"DEFENDER-MISSING","MissingUpdates":[null,"","KB0000001"," ",42,true],"UpdateCount":6},
                {"DeviceId":"defender-stale","MissingUpdates":["KB0000002"],"UpdateCount":1},
                {"DeviceId":"unmanaged-id","DeviceName":"unmanaged","MissingUpdates":["KB0000003"],"UpdateCount":1}]}
            """;
        var logger = new ReportLogger();
        using var fixture = new Fixture((uri, body) => uri.AbsolutePath switch
        {
            "/v1.0/deviceManagement/managedDevices" => Reply(devices),
            "/api/machines" => Reply(machines),
            "/api/recommendations" => Reply("""
                {"value":[{"id":"example-fix","recommendationName":"Update example software","status":"Active","exposedMachinesCount":2,"exposureImpact":12.5,"remediationType":"SoftwareUpdate"}]}
                """),
            "/v1.0/security/runHuntingQuery" when body!.Contains("let PerDevice", StringComparison.Ordinal) => Reply(counts),
            "/v1.0/security/runHuntingQuery" when body!.Contains("MissingUpdates", StringComparison.Ordinal) => Reply(gapRows),
            "/v1.0/security/runHuntingQuery" when body!.Contains("order by DeviceCount desc", StringComparison.Ordinal) => Reply("""
                {"schema":[],"results":[{"CveId":"CVE-2026-0001","Severity":"Critical","CvssScore":9.8,"DeviceCount":2,"Software":["Example Software"],"RecommendedSecurityUpdate":"Update example software"}]}
                """),
            _ => EmptyReportResponse(uri)
        }, logger);

        var trigger = new ReportTrigger(ReportTriggerKind.OnDemand);
        var rendered = await fixture.Reports.GenerateDevicesReportAsync(trigger, Now);
        AssertReportLayout(rendered,
            ("Hint", [0, 3, 4, 7]),
            ("Defender last seen", [0, 2, 3]),
            ("Exposure impact", [1, 2]),
            ("OS Version", [0, 2, 5]),
            ("Top CVEs", [0, 1, 2, 3, 4, 5]),
            ("Affected devices", [2, 3]),
            ("Missing update count", [0, 1, 2, 4]),
            ("Days Inactive", [0, 2, 3]));
        var html = WebUtility.HtmlDecode(rendered);
        var sharePoint = await fixture.Reports.GenerateSharePointReportAsync(trigger, Now);
        Assert.Contains("<td>sample.user<wbr>@example.invalid</td>", rendered);
        Assert.Contains("<td>Can<wbr>Be<wbr>Onboarded</td><td>NoSensorData<wbr>Impaired<wbr>Communication</td>", rendered);
        Assert.Contains("<td>Not<wbr>Onboarded</td>", rendered);
        Assert.Contains("<td>Windows<wbr>Server2022</td>", rendered);
        Assert.Contains("<td>Software<wbr>Update</td>", rendered);
        Assert.Contains("Possible cause: the Defender for Endpoint sensor component is not installed (see KB5043950).", html);
        Assert.Contains("class=\"stats-bar stats-bar-compact\" style=\"grid-template-columns: repeat(7, minmax(0, 1fr))\"", html);
        Assert.Contains("class=\"stats-bar stats-bar-compact\" style=\"grid-template-columns: repeat(6, minmax(0, 1fr))\"", sharePoint);
        Assert.Contains("""<div class="stat-number orange">1</div><div class="stat-label">Missing Windows updates</div><div class="stat-detail">1 up to date · 1 unknown</div>""", html);
        Assert.Contains("3 Windows devices that synced in the last 30 days: 1 up to date, 1 missing security updates, 1 unknown (not reporting to Defender).", html);
        Assert.Contains("Up to date means Defender lists no missing Windows security update for the device. Unknown devices are listed under Coverage gaps.", html);
        var width = (100.0 / 3).ToString(System.Globalization.CultureInfo.InvariantCulture);
        foreach (var (color, label) in new[] { ("green", "Up to date"), ("orange", "Missing updates"), ("grey", "Unknown") })
        {
            Assert.Contains($"class=\"update-{color}\" style=\"width:{width}%\"", html);
            Assert.Contains($"class=\"legend-dot {color}\"></div> {label} (33%)", html);
        }
        Assert.Contains("""<td>KB0000001, 42, true</td><td class="nowrap">6</td>""", html);
        Assert.Contains("""<td>KB0000002</td><td class="nowrap">1</td>""", html);
        Assert.Contains("""<td>KB0000003</td><td class="nowrap">1</td>""", html);
        Assert.DoesNotContain(", ,", html);
        Assert.Contains("<td>CVE-2026-0001 (9.8), CVE-2026-0002 (8.1), CVE-2026-0003, CVE-2026-0004, CVE-2026-0005</td><td>Example Software</td>", html);
        Assert.Contains("<td>CVE-2026-0006 (9.0), CVE-2026-0007 (8.1), CVE-2026-0008</td><td>—</td>", html);
        foreach (var row in new[] { "unreadable", "also-unreadable", "empty" })
            Assert.Contains($"""<td class="nowrap">{row}</td>{string.Concat(Enumerable.Repeat("""<td class="nowrap">—</td>""", 5))}<td>—</td><td>—</td></tr>""", html);
        Assert.Equal("No readable TopCves entries. JSON value kinds: String, Object, Null", Assert.Single(logger.Warnings));
        Assert.Contains("""<td><span class="badge badge-noncompliant">Noncompliant</span> </td>""", html);
        Assert.Contains("""<td><span class="badge badge-medium">In grace period</span> </td>""", html);

        await File.WriteAllTextAsync(Path.Combine(AppContext.BaseDirectory, "07b-devices-report.html"), rendered,
            Xunit.TestContext.Current.CancellationToken);
    }

    [Theory]
    [InlineData("NoSensorDataImpairedCommunication", "NoSensorData<wbr>Impaired<wbr>Communication")]
    [InlineData("NotInDefender", "Not<wbr>In<wbr>Defender")]
    [InlineData("SensorNotReporting", "Sensor<wbr>Not<wbr>Reporting")]
    [InlineData("WindowsServer2022", "Windows<wbr>Server2022")]
    [InlineData("Windows11Enterprise", "Windows11<wbr>Enterprise")]
    [InlineData("XMLParser", "XML<wbr>Parser")]
    [InlineData("MDM", "MDM")]
    [InlineData("Windows", "Windows")]
    [InlineData("1234", "1234")]
    [InlineData("CVE-2026-0001", "CVE-2026-0001")]
    [InlineData("Already Onboarded", "Already Onboarded")]
    [InlineData("Windows<Server>", "Windows&lt;Server&gt;")]
    [InlineData("", "")]
    public void AddsBreaksToEncodedIdentifiers(string value, string expected) =>
        Assert.Equal(expected, ReportGeneratorService.EncodeIdentifier(value));

    [Theory]
    [InlineData("example.user" + "@" + "example.invalid", "example.user<wbr>@example.invalid")]
    [InlineData("a&b" + "@" + "example.invalid", "a&amp;b<wbr>@example.invalid")]
    [InlineData("Example User <user" + "@" + "example.invalid>", "Example User &lt;user" + "@" + "example.invalid&gt;")]
    [InlineData("ExampleUser", "ExampleUser")]
    [InlineData(null, "—")]
    public void AddsBreakAtTheEmailSeparatorAfterEncoding(string? value, string expected) =>
        Assert.Equal(expected, ReportGeneratorService.EncodeEmail(value));

    private static void AssertReportLayout(string html, params (string Header, int[] NoWrapColumns)[] expectedTables)
    {
        Assert.Matches(@"body\s*\{[^}]*max-width: 1600px", html);
        Assert.Matches(@"\.report-header\s*\{[^}]*padding: 36px 28px", html);
        Assert.Matches(@"\.section\s*\{[^}]*padding: 28px 28px", html);
        Assert.Matches(@"\.report-footer\s*\{[^}]*padding: 22px 28px", html);
        Assert.Contains("@media (max-width: 900px) {", html);
        Assert.Contains(".report-header, .section, .report-footer { padding-inline: 16px; }", html);
        Assert.Contains(".table-wrap { overflow-x: auto; }", html);
        Assert.Contains(".nowrap { white-space: nowrap; }", html);
        Assert.Contains("@page { size: landscape; margin: 10mm; }", html);
        var print = Regex.Match(html, @"@media print \{([\s\S]*?)</style>").Groups[1].Value;
        Assert.Contains("body { max-width: none; }", print);
        Assert.Contains("print-color-adjust: exact;", print);
        Assert.Contains(".table-wrap { overflow: visible; }", print);
        Assert.Contains("thead { display: table-header-group; }", print);
        Assert.Contains("tr, .stat-item, .alert-box, .bar-with-legend { break-inside: avoid; }", print);
        Assert.Contains(".section-header { break-after: avoid; }", print);
        Assert.Contains("tbody tr:hover { background: none; }", print);
        Assert.Contains("table { font-size: 10px; }", print);
        Assert.Contains("thead th, tbody td { padding-inline: 6px; overflow-wrap: break-word; }", print);
        Assert.DoesNotContain("anywhere", print);
        Assert.Contains("thead th { white-space: normal; }", print);

        var wrappedTables = Regex.Matches(html, """<div class="table-wrap">(<table>.*?</table>)</div>""",
            RegexOptions.Singleline);
        Assert.Equal(Regex.Matches(html, @"<table\b").Count, wrappedTables.Count);
        var tables = wrappedTables.Select(match => XElement.Parse(match.Groups[1].Value.Replace("<wbr>", "<wbr/>"))).ToArray();
        Assert.Equal(expectedTables.Length, tables.Length);
        for (var index = 0; index < tables.Length; index++)
        {
            var (header, nowrapColumns) = expectedTables[index];
            var table = tables[index];
            var headers = table.Descendants("th").Select(th => th.Value).ToArray();
            Assert.Contains(header, headers);
            var rows = table.Element("tbody")!.Elements("tr").ToArray();
            Assert.NotEmpty(rows);
            foreach (var row in rows)
            {
                var cells = row.Elements("td").ToArray();
                Assert.Equal(headers.Length, cells.Length);
                var actualColumns = cells.Select((cell, column) => (Class: (string?)cell.Attribute("class"), column))
                    .Where(entry => entry.Class == "nowrap").Select(entry => entry.column);
                Assert.Equal(nowrapColumns, actualColumns);
                Assert.All(nowrapColumns, column => Assert.Empty(cells[column].Descendants("wbr")));
            }
        }
    }

    [Theory]
    [InlineData("inventory")]
    [InlineData("defender")]
    [InlineData("hunting")]
    [InlineData("non-ok")]
    public async Task ShowsUnavailableWindowsUpdateStatusWhenASourceFails(string failedSource)
    {
        using var fixture = new Fixture((uri, body) => uri.AbsolutePath switch
        {
            "/v1.0/deviceManagement/managedDevices" when failedSource == "inventory" => Reply("{}", HttpStatusCode.Forbidden),
            "/api/machines" when failedSource == "defender" => Reply("{}", HttpStatusCode.Forbidden),
            "/v1.0/security/runHuntingQuery" when body!.Contains("MissingUpdates", StringComparison.Ordinal) =>
                failedSource switch
                {
                    "hunting" => Reply("{}", HttpStatusCode.TooManyRequests),
                    "non-ok" => Reply("""{"status":"partial","schema":[],"results":[]}"""),
                    _ => EmptyReportResponse(uri)
                },
            _ => EmptyReportResponse(uri)
        });

        var html = await fixture.Reports.GenerateDevicesReportAsync(new(ReportTriggerKind.OnDemand), Now);
        Assert.Contains("""<div class="stat-number orange">—</div><div class="stat-label">Missing Windows updates</div></div>""", html);
        Assert.Contains("— indicates an unavailable data source.", html);
        Assert.DoesNotContain("<div class=\"stat-detail\">", html);
        Assert.DoesNotContain("Windows devices that synced in the last 30 days:", html);
    }

    [Fact]
    public async Task RendersAnEmptyBarForAnEmptySuccessfulPopulation()
    {
        using var fixture = new Fixture((uri, _) => EmptyReportResponse(uri));
        var html = WebUtility.HtmlDecode(await fixture.Reports.GenerateDevicesReportAsync(new(ReportTriggerKind.OnDemand), Now));
        Assert.Contains("0 up to date · 0 unknown", html);
        Assert.Contains("0 Windows devices that synced in the last 30 days: 0 up to date, 0 missing security updates, 0 unknown", html);
        Assert.Contains("""<div class="compliance-bar"></div><div class="compliance-legend">""", html);
        Assert.DoesNotContain("class=\"update-green\"", html);
    }

    [Fact]
    public void CountsEachRecentIntuneDeviceOnceEvenWhenTheHuntIsEmpty()
    {
        var older = Managed("duplicate", "unmatched") with { LastSyncDateTime = Now.AddDays(-30) };
        var latest = Managed("DUPLICATE", "reporting");
        var otherOs = Managed("mac", "mac") with { OperatingSystem = "macOS" };
        var stale = Managed("stale", "stale") with { LastSyncDateTime = Now.AddDays(-30).AddSeconds(-1) };
        var neverSynced = Managed("never", "never") with { LastSyncDateTime = null };
        var awaitingOnboarding = Managed("onboarding", "onboarding");
        var coverage = CoverageGapService.Compare([older, latest, otherOs, stale, neverSynced, awaitingOnboarding],
            [Machine("defender-reporting", "reporting", "Onboarded"),
             Machine("defender-onboarding", "onboarding", "CanBeOnboarded")], Now, Profile());

        Assert.Equal(new WindowsUpdateStatusSummary(1, 0, 1),
            CoverageGapService.SummarizeWindowsUpdates([], coverage, Now));
    }

    [Theory]
    [InlineData("compliant", "Compliant", "compliant")]
    [InlineData("NONCOMPLIANT", "Noncompliant", "noncompliant")]
    [InlineData("inGracePeriod", "In grace period", "medium")]
    [InlineData("unknown", "Unknown", "info")]
    [InlineData(null, "Unknown", "info")]
    [InlineData("unrecognised", "Unknown", "info")]
    [InlineData("conflict", "Conflict", "info")]
    [InlineData("error", "Error", "info")]
    [InlineData("configManager", "Configuration Manager", "info")]
    public async Task MapsStaleComplianceValuesToBadges(string? state, string label, string cssClass)
    {
        var devices = JsonSerializer.Serialize(new { value = new[] { new { id = "stale", deviceName = "stale", complianceState = state } } });
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath.EndsWith("/managedDevices", StringComparison.Ordinal)
            ? Reply(devices) : EmptyReportResponse(uri));
        var html = await fixture.Reports.GenerateDevicesReportAsync(new(ReportTriggerKind.OnDemand), Now);
        Assert.Contains($"""<td class="nowrap">Never</td><td class="nowrap">—</td><td><span class="badge badge-{cssClass}">{label}</span> </td>""", html);
    }

    [Fact]
    public async Task FlattensSignInsAndPreservesGraphErrors()
    {
        var requested = false;
        using var fixture = new Fixture((uri, _) =>
        {
            Assert.Contains("appDisplayName", uri.Query);
            if (requested)
                return Reply("""{"error":{"code":"Forbidden"}}""", HttpStatusCode.Forbidden);
            requested = true;
            return Reply("""
                {"value":[{"appDisplayName":"Example app","createdDateTime":"2026-01-16T04:30:00Z",
                "deviceDetail":{"displayName":"Example device","operatingSystem":"Windows"},
                "location":{"city":"Example City","countryOrRegion":"EX"},"status":{"errorCode":0}},
                {"status":{"errorCode":123,"failureReason":"Example failure"}},{}]}
                """);
        });
        using var signIns = JsonDocument.Parse(await fixture.Graph.GetRiskySignInsAsync("test-user", ct: Xunit.TestContext.Current.CancellationToken));
        var rows = signIns.RootElement.GetProperty("value");
        Assert.Equal("2026-01-15 23:30", rows[0].GetProperty("Time").GetString());
        Assert.Equal("Example app", rows[0].GetProperty("Application").GetString());
        Assert.Equal("Windows", rows[0].GetProperty("OS").GetString());
        Assert.Equal("Success", rows[0].GetProperty("Result").GetString());
        Assert.Equal("Failure: Example failure", rows[1].GetProperty("Result").GetString());
        Assert.Equal("Unknown", rows[2].GetProperty("Result").GetString());
        using var error = JsonDocument.Parse(await fixture.Graph.GetRiskySignInsAsync("test-user", ct: Xunit.TestContext.Current.CancellationToken));
        Assert.True(error.RootElement.TryGetProperty("error", out _));
    }

    [Theory]
    [InlineData("scheduled", "Twice-monthly security posture summary", "Your twice-monthly")]
    [InlineData("http", "requested via the API", "was requested via the API")]
    [InlineData("bot", "requested by &lt;Requester&gt;", "was requested by &lt;Requester&gt;")]
    public async Task UsesTheSameLocalInstantForUploadsAttachmentsAndHtml(string path, string subtitle, string emailWording)
    {
        var uploads = new ConcurrentQueue<(Uri Uri, string Html)>();
        var emails = new ConcurrentQueue<string>();
        using var fixture = new Fixture((uri, body) =>
        {
            if (uri.AbsolutePath.EndsWith(":/content", StringComparison.Ordinal))
            {
                uploads.Enqueue((uri, body!));
                return Reply("""{"webUrl":"https://reports.example.invalid/report"}""");
            }
            if (uri.AbsolutePath.EndsWith("/drives", StringComparison.Ordinal))
                return Reply("""{"value":[{"id":"test-drive","driveType":"documentLibrary"}]}""");
            if (uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal))
            {
                emails.Enqueue(body!);
                return Reply("", HttpStatusCode.Accepted);
            }
            if (uri.AbsolutePath.EndsWith("/managedDevices", StringComparison.Ordinal))
                return Reply("""
                    {"value":[{"id":"never","deviceName":"never-device","complianceState":"compliant","lastSyncDateTime":"0001-01-01T00:00:00Z"},
                    {"id":"old","deviceName":"old-device","complianceState":"inGracePeriod","lastSyncDateTime":"2025-11-01T00:00:00Z"}]}
                    """);
            if (uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal))
            {
                if (body!.Contains("let PerDevice", StringComparison.Ordinal))
                    return Reply("{}", HttpStatusCode.TooManyRequests);
                if (body.Contains("MissingUpdates", StringComparison.Ordinal))
                    return Reply("""{"error":{"message":"Query exceeded the timeout period"}}""", HttpStatusCode.BadRequest);
                return Reply("""{"schema":[],"results":[]}""");
            }
            return Reply("""{"value":[]}""");
        });
        var clock = new TestClock();
        var function = new ReportFunction(fixture.Reports, fixture.SharePoint, fixture.Email, fixture.Config,
            NullLogger<ReportFunction>.Instance, fixture.Profile, clock, fixture.ClientFactory);

        switch (path)
        {
            case "scheduled":
                await function.RunScheduledReport(null!, Xunit.TestContext.Current.CancellationToken);
                break;
            case "http":
                using (var services = new ServiceCollection().Configure<WorkerOptions>(options =>
                    options.Serializer = new JsonObjectSerializer()).BuildServiceProvider())
                {
                    var request = new TestRequest(new TestContext { InstanceServices = services });
                    var response = await function.RunOnDemand(request, Xunit.TestContext.Current.CancellationToken);
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                }
                break;
            default:
                var tools = new ToolExecutionService(fixture.Graph, fixture.Defender, fixture.Hunting, fixture.Intune,
                    fixture.Reports, fixture.SharePoint, fixture.Email, null!, null!, NullLogger<ToolExecutionService>.Instance,
                    new CoverageGapService(fixture.Intune, fixture.Defender, fixture.Profile), fixture.Profile, clock);
                var result = await tools.ExecuteAsync("generate_security_report", """{"report_type":"both","send_email":true}""",
                    new("test-user", "<Requester>", "user" + "@" + "example.invalid", "user" + "@" + "example.invalid"));
                Assert.Contains("\"status\":\"success\"", result);
                break;
        }

        Assert.Equal(1, clock.Calls);
        Assert.Equal(2, uploads.Count);
        Assert.All(uploads, upload =>
        {
            Assert.Contains("-2026-01-15.html:/content", upload.Uri.AbsolutePath);
            Assert.Contains("Generated on 2026-01-15 at 11:30 PM", upload.Html);
            Assert.DoesNotContain("fonts.googleapis.com", upload.Html);
        });
        var devices = Assert.Single(uploads, upload => upload.Uri.AbsolutePath.Contains("Devices-Vulnerabilities", StringComparison.Ordinal)).Html;
        Assert.Contains(subtitle, devices);
        Assert.Contains("As of 2026-01-15 23:30", devices);
        Assert.Contains("1 device has never synced, 1 device has not synced in 30+ days", devices);
        Assert.Contains("""<td class="nowrap">Never</td><td class="nowrap">—</td><td><span class="badge badge-compliant">Compliant</span> </td>""", devices);
        Assert.Contains("""<td><span class="badge badge-medium">In grace period</span> </td>""", devices);
        Assert.Contains("The Advanced Hunting allowance was used up when this report ran.", devices);
        Assert.Contains("This section could not be generated (Query exceeded the timeout period).", devices);
        Assert.Equal(2, emails.Count);
        Assert.All(emails, email =>
        {
            using var payload = JsonDocument.Parse(email);
            var message = payload.RootElement.GetProperty("message");
            Assert.StartsWith("Security Report: ", message.GetProperty("subject").GetString());
            Assert.Contains(emailWording, message.GetProperty("body").GetProperty("content").GetString());
            Assert.EndsWith("-2026-01-15.html", message.GetProperty("attachments")[0].GetProperty("name").GetString());
        });
    }

    private static ManagedDevice Managed(string id, string name, string? entraId = null) =>
        new(id, name, entraId, "Windows", "10.0.26100", Now.AddDays(-1), null, "compliant");

    private static DefenderMachine Machine(string id, string name, string? status, string? entraId = null) =>
        new(id, name, entraId, "Windows11", "24H2", null, status, "Active", Now.AddDays(-1), null);

    private static OrganizationProfile Profile() => new(new AgentConfiguration { TimeZoneId = "America/New_York" },
        NullLogger<OrganizationProfile>.Instance);

    private static HttpResponseMessage Reply(string json, HttpStatusCode code = HttpStatusCode.OK) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage EmptyReportResponse(Uri uri) =>
        uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal)
            ? Reply("""{"schema":[],"results":[]}""") : Reply("""{"value":[]}""");

    private sealed class ReportLogger : ILogger<ReportGeneratorService>
    {
        public ConcurrentQueue<string> Warnings { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel == LogLevel.Warning;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
                Warnings.Enqueue(formatter(state, exception));
        }
    }

    private sealed class Fixture : IDisposable
    {
        private readonly HttpClient _client;
        private readonly MemoryCache _cache = new(new MemoryCacheOptions());
        public AgentConfiguration Config { get; } = new()
        {
            TimeZoneId = "America/New_York",
            GraphBaseUrl = "https://graph.example.invalid/v1.0",
            DefenderBaseUrl = "https://defender.example.invalid/api",
            ReportSharePointSiteId = "test-site",
            OrganizationDomain = "example.invalid",
            ReportSharedMailbox = "reports" + "@" + "example.invalid",
            ReportRecipients = "recipient" + "@" + "example.invalid"
        };
        public OrganizationProfile Profile { get; }
        public AdvancedHuntingService Hunting { get; }
        public IntuneService Intune { get; }
        public DefenderApiService Defender { get; }
        public GraphApiService Graph { get; }
        public ReportGeneratorService Reports { get; }
        public SharePointService SharePoint { get; }
        public EmailService Email { get; }
        public KpiService? Kpi { get; }
        public IHttpClientFactory ClientFactory { get; }

        public Fixture(Func<Uri, string?, HttpResponseMessage> respond, ILogger<ReportGeneratorService>? reportLogger = null,
            ILogger<GraphApiService>? graphLogger = null, ILogger<OrganizationProfile>? profileLogger = null,
            Action<AgentConfiguration>? configure = null,
            ILogger<IntuneService>? intuneLogger = null, ILogger<DefenderApiService>? defenderLogger = null,
            ILogger<SharePointService>? sharePointLogger = null, ILogger<EmailService>? emailLogger = null,
            Azure.Data.Tables.TableServiceClient? kpiTables = null)
        {
            configure?.Invoke(Config);
            _client = new(new TestHandler(respond));
            var clients = new TestClientFactory(_client);
            ClientFactory = clients;
            var tokens = new TokenService(new FakeCredential(), NullLogger<TokenService>.Instance, TimeProvider.System);
            Profile = new(Config, profileLogger ?? NullLogger<OrganizationProfile>.Instance);
            Hunting = new(clients, tokens, Config, Profile, NullLogger<AdvancedHuntingService>.Instance, _cache);
            Intune = new(clients, tokens, Config, intuneLogger ?? NullLogger<IntuneService>.Instance);
            Defender = new(clients, tokens, Config, defenderLogger ?? NullLogger<DefenderApiService>.Instance);
            Graph = new(clients, tokens, Config, graphLogger ?? NullLogger<GraphApiService>.Instance, Profile);
            if (kpiTables is not null)
                Kpi = new(Graph, new(Intune, Defender, Profile), Hunting, new(kpiTables), Profile, NullLogger<KpiService>.Instance);
            Reports = new(Intune, Graph, Defender, Hunting, Profile, reportLogger ?? NullLogger<ReportGeneratorService>.Instance, Kpi);
            SharePoint = new(clients, tokens, Config, sharePointLogger ?? NullLogger<SharePointService>.Instance);
            Email = new(clients, tokens, Config, Profile, emailLogger ?? NullLogger<EmailService>.Instance);
        }

        public void Dispose()
        {
            _client.Dispose();
            _cache.Dispose();
        }
    }

    private sealed class TestClock : TimeProvider
    {
        public int Calls { get; private set; }
        public override DateTimeOffset GetUtcNow() => Now.AddDays(Calls++);
    }

    private sealed class FakeCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("fixture-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class TestClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private sealed class TestHandler(Func<Uri, string?, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            respond(request.RequestUri!, request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken));
    }

    private sealed class TestContext : FunctionContext
    {
        public override string InvocationId => "test-invocation";
        public override string FunctionId => "test-function";
        public override TraceContext TraceContext => throw new NotSupportedException();
        public override BindingContext BindingContext => throw new NotSupportedException();
        public override RetryContext RetryContext => throw new NotSupportedException();
        public override IServiceProvider InstanceServices { get; set; } = null!;
        public override FunctionDefinition FunctionDefinition => throw new NotSupportedException();
        public override IDictionary<object, object> Items { get; set; } = new Dictionary<object, object>();
        public override IInvocationFeatures Features => throw new NotSupportedException();
    }

    private sealed class TestRequest(FunctionContext context, string body = """{"report":"both","email":true}""") : HttpRequestData(context)
    {
        public override Stream Body { get; } = new MemoryStream(Encoding.UTF8.GetBytes(body));
        public override HttpHeadersCollection Headers { get; } = [];
        public override IReadOnlyCollection<IHttpCookie> Cookies => [];
        public override Uri Url => new("https://agent.example.invalid/api/generate-report");
        public override IEnumerable<ClaimsIdentity> Identities => [];
        public override string Method => "POST";
        public override HttpResponseData CreateResponse() => new TestResponse(FunctionContext);
    }

    private sealed class TestResponse(FunctionContext context) : HttpResponseData(context)
    {
        public override HttpStatusCode StatusCode { get; set; }
        public override HttpHeadersCollection Headers { get; set; } = [];
        public override Stream Body { get; set; } = new MemoryStream();
        public override HttpCookies Cookies => throw new NotSupportedException();
    }
}

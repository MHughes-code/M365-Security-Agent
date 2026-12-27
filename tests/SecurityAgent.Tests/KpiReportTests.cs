using Azure;
using Azure.Core.Serialization;
using Azure.Data.Tables;
using Azure.Data.Tables.Models;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Functions;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

public sealed partial class CoverageReportTests
{
    private static readonly DateTimeOffset MarchRun = new(2026, 3, 31, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateOnly March = new(2026, 3, 1);

    [Theory]
    [InlineData("2026-02-28T12:00:00Z", "UTC", 2)]
    [InlineData("2028-02-29T12:00:00Z", "UTC", 2)]
    [InlineData("2026-04-30T12:00:00Z", "America/New_York", 4)]
    [InlineData("2026-01-30T12:00:00Z", "Pacific/Kiritimati", 1)]
    [InlineData("2026-01-31T12:00:00Z", "Pacific/Kiritimati", 1)]
    [InlineData("2026-04-29T12:00:00Z", "America/New_York", null)]
    public void KpiTimerChoosesLocalLastDayOrFirstDayCatchUp(string utc, string zone, int? month)
    {
        var local = TimeZoneInfo.ConvertTime(DateTimeOffset.Parse(utc), TimeZoneInfo.FindSystemTimeZoneById(zone));
        Assert.Equal(month, KpiService.ScheduledMonth(local.DateTime)?.Month);
    }

    [Fact]
    public async Task KpiIncidentRangeRetriesInitial400AndPagesThroughEmptyResults()
    {
        var requests = new List<string>();
        using var fixture = new Fixture((uri, _) =>
        {
            requests.Add(Uri.UnescapeDataString(uri.Query));
            return requests.Count switch
            {
                1 => Reply("{}", HttpStatusCode.BadRequest),
                2 => Reply("""{"value":[],"@odata.nextLink":"https://graph.example.invalid/v1.0/security/incidents?$skiptoken=next"}"""),
                _ => Reply("""
                    {"value":[{"id":"included","createdDateTime":"2026-03-01T05:00:00Z"},
                              {"id":"before","createdDateTime":"2026-03-01T04:59:59Z"},
                              {"id":"after","createdDateTime":"2026-04-01T04:00:00Z"}]}
                    """)
            };
        });
        var start = KpiService.MonthStartUtc(March, fixture.Profile.TimeZone);
        var end = KpiService.MonthStartUtc(March.AddMonths(1), fixture.Profile.TimeZone);
        var rows = await fixture.Graph.GetKpiIncidentsAsync(start, end, TestContextToken);
        Assert.Equal("included", Assert.Single(rows).GetProperty("id").GetString());
        Assert.Equal("?$filter=createdDateTime ge 2026-03-01T05:00:00.0000000Z and createdDateTime lt 2026-04-01T04:00:00.0000000Z", requests[0]);
        Assert.Equal("?$filter=createdDateTime ge 2026-03-01T05:00:00.0000000Z", requests[1]);
        Assert.Equal("?$skiptoken=next", requests[2]);
    }

    [Theory]
    [InlineData("https://other.example.invalid/v1.0/security/incidents", 1)]
    [InlineData("https://graph.example.invalid/v1.0/security/incidents?cursor=two", 2)]
    public async Task KpiIncidentPagingRejectsForeignOriginAndDoesNotPublishFailedContinuation(string next, int calls)
    {
        var requested = 0;
        using var fixture = new Fixture((_, _) => ++requested == 1
            ? Reply(JsonSerializer.Serialize(new Dictionary<string, object>
                { ["value"] = new[] { new { id = "partial" } }, ["@odata.nextLink"] = next }))
            : Reply("{}", HttpStatusCode.BadRequest));
        var ex = await Record.ExceptionAsync(() => fixture.Graph.GetKpiIncidentsAsync(
            MarchRun.AddDays(-1), MarchRun, TestContextToken));
        Assert.NotNull(ex);
        Assert.Equal(calls, requested);
    }

    [Fact]
    public async Task KpiCaptureUsesNewestScoresCountsAndNormalizedExclusions()
    {
        var routes = new ConcurrentBag<string>();
        var warnings = new KpiTestLogger();
        using var fixture = new Fixture((uri, body) =>
        {
            routes.Add(Uri.UnescapeDataString(uri.PathAndQuery));
            if (uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal))
            {
                using var request = JsonDocument.Parse(body!);
                var kql = request.RootElement.GetProperty("Query").GetString();
                Assert.Contains(@"replace_regex(RecommendedSecurityUpdateId, @""(?i)^KB([0-9]+)$"", @""\1"")", kql);
                Assert.Contains("""dynamic(["12345"])""", kql);
                Assert.True(kql!.IndexOf("!in", StringComparison.Ordinal) < kql.IndexOf("summarize", StringComparison.Ordinal));
                return Reply("""{"results":[{"DeviceId":"machine-missing","MissingUpdates":["22222","33333"],"UpdateCount":2}]}""");
            }
            return KpiResponse(uri);
        }, profileLogger: warnings, kpiTables: new FakeKpiTables(new FakeKpiTable()),
            configure: config =>
            {
                config.KpiExcludedUpdateIds = "KB12345,12345,invalid";
                config.KpiPatchTargetPercent = "invalid";
            });
        var kpi = fixture.Kpi!;
        var data = await kpi.CaptureAsync(March, MarchRun, new(new Dictionary<DateOnly, KpiSnapshot>(), false), TestContextToken);
        Assert.Equal(70, data.Current.Score!.Percent);
        Assert.Equal(46, data.Current.Score.Peers);
        Assert.Equal(65, data.PreviousScore);
        Assert.Equal(new KpiPatch(1, 1, 1), data.Current.Patch);
        Assert.Equal(new KpiCoverage(3, 4), data.Current.Coverage);
        Assert.Equal(new KpiIncidents(1, 0, 0, 0, 1, 1, 0, 0, 1, 0), data.Current.Incidents);
        Assert.Equal(2, data.Current.OpenIncidents);
        Assert.Equal(1, routes.Count(route => route.Contains("/managedDevices", StringComparison.Ordinal)));
        Assert.Collection(warnings.Warnings, text => Assert.Contains("default of 95", text),
            text => Assert.Contains("1 invalid KPI update exclusions", text));
        var html = fixture.Reports.RenderKpiReport(new(ReportTriggerKind.OnDemand), data);
        Assert.Contains("up 5.0 percentage points from February", html);
        Assert.Contains("46.0% average", html);
        Assert.Contains("Update IDs 12345 excluded as known false positives (configured)", html);
        Assert.Contains("22222, 33333", html);
        Assert.Contains("SensorNotReporting", html);
        Assert.DoesNotContain("excluded incident title", html);
    }

    [Theory]
    [InlineData(60.0, "up 10.0 percentage points from February")]
    [InlineData(80.0, "down 10.0 percentage points from February")]
    [InlineData(70.0, "unchanged from February")]
    [InlineData(null, null)]
    public async Task KpiFallsBackToSavedPreviousScoreAndDisplaysAnIndependentHuntingFailure(
        double? previous, string? wording)
    {
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath.EndsWith("/secureScores", StringComparison.Ordinal)
            ? Reply("""{"value":[{"createdDateTime":"2026-03-30T12:00:00Z","currentScore":70,"maxScore":100}]}""")
            : KpiResponse(uri), kpiTables: new FakeKpiTables(new FakeKpiTable()));
        var prior = March.AddMonths(-1);
        var history = new Dictionary<DateOnly, KpiSnapshot>();
        if (previous is double score)
            history[prior] = new(MarchRun.AddMonths(-1), new(score, 100, null), null, null, null, null, []);
        var data = await fixture.Kpi!.CaptureAsync(March, MarchRun, new(history, false), TestContextToken);
        var html = fixture.Reports.RenderKpiReport(new(ReportTriggerKind.OnDemand), data);
        Assert.Null(data.Current.Patch);
        Assert.NotNull(data.Current.Coverage);
        Assert.Null(data.Current.Score!.Peers);
        Assert.Contains("Not available this month (data source error)", html);
        Assert.DoesNotContain("excluded as known false positives", html);
        if (wording is not null)
            Assert.Contains(wording, html);
        else
            Assert.DoesNotContain("from February", html);
    }

    [Theory]
    [InlineData("{}", HttpStatusCode.ServiceUnavailable, "Not available this month (data source error)")]
    [InlineData("""{"value":[{"createdDateTime":"2026-03-30T12:00:00Z","currentScore":72,"maxScore":0}]}""",
        HttpStatusCode.OK, "<td>Microsoft Secure Score</td><td>—</td>")]
    [InlineData("""{"value":[]}""", HttpStatusCode.OK, "<td>Microsoft Secure Score</td><td>—</td>")]
    public async Task KpiDistinguishesSecureScoreErrorsFromMissingScoresAndMeetsEmptyIncidentTarget(
        string scoreBody, HttpStatusCode scoreStatus, string expected)
    {
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath switch
        {
            "/v1.0/security/secureScores" => Reply(scoreBody, scoreStatus),
            "/v1.0/security/incidents" => Reply("""{"value":[]}"""),
            "/v1.0/deviceManagement/managedDevices" or "/api/machines" => Reply("""{"value":[]}"""),
            "/v1.0/security/runHuntingQuery" => Reply("""{"results":[]}"""),
            _ => throw new InvalidOperationException(uri.AbsolutePath)
        }, kpiTables: new FakeKpiTables(new FakeKpiTable()));
        var html = await fixture.Reports.GenerateKpiReportAsync(new(ReportTriggerKind.OnDemand), MarchRun, TestContextToken);
        Assert.Contains(expected, html);
        Assert.Contains("Not available (no eligible devices)", html);
        Assert.Contains("No security incidents this month", html);
        Assert.Contains("<td>All resolved</td><td>Met</td>", html);
    }

    [Fact]
    public async Task KpiSnapshotCreatesMissingTableOnFirstWriteAndRoundTripsTheRecord()
    {
        var table = new FakeKpiTable { Created = false };
        var store = new KpiSnapshotStore(new FakeKpiTables(table));
        Assert.Empty(await store.ReadAsync(March, TestContextToken));
        var snapshot = new KpiSnapshot(MarchRun, new(10, 100, 45), new(0, 1, 1), new(0, 2), null, null, ["12345"]);
        await store.SaveAsync(March, snapshot, TestContextToken);
        Assert.True(table.Created);
        var read = (await store.ReadAsync(March, TestContextToken))[March];
        Assert.Equal(snapshot.Score, read.Score);
        Assert.Equal(snapshot.ExcludedUpdateIds, read.ExcludedUpdateIds);
    }

    [Fact]
    public async Task KpiSnapshotWriteFailureDoesNotFailDelivery()
    {
        var partialDelivery = new List<string>();
        var table = new FakeKpiTable { FailWrites = true };
        using var fixture = new Fixture((uri, _) =>
        {
            if (uri.AbsolutePath.EndsWith(":/content", StringComparison.Ordinal))
                partialDelivery.Add("upload");
            if (uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal))
                partialDelivery.Add("email");
            return KpiResponse(uri);
        }, kpiTables: new FakeKpiTables(table));
        var function = new KpiReportFunction(fixture.Config, fixture.Profile, new KpiClock(MarchRun),
            fixture.Kpi!, fixture.Reports, fixture.SharePoint, fixture.Email, NullLogger<KpiReportFunction>.Instance);
        await function.RunAsync(null!, TestContextToken);
        Assert.Equal(new[] { "upload", "email" }, partialDelivery);
        Assert.Empty(table.Records);
    }

    [Theory]
    [InlineData("2026-03-31T12:00:00Z", true, false, false, true)]
    [InlineData("2026-04-01T12:00:00Z", true, false, false, true)]
    [InlineData("2026-03-31T12:00:00Z", false, false, false, false)]
    [InlineData("2026-03-30T12:00:00Z", true, false, false, false)]
    [InlineData("2026-03-31T12:00:00Z", true, true, false, false)]
    [InlineData("2026-03-31T12:00:00Z", true, false, true, false)]
    public async Task KpiScheduledDeliverySavesOnlyAfterSuccess(string instant, bool enabled, bool alreadyDelivered,
        bool failMail, bool expectSave)
    {
        var actions = new List<string>();
        var table = new FakeKpiTable { OnWrite = () => actions.Add("save") };
        if (alreadyDelivered)
            table.Records.Add(new("kpi", "2026-03") { ["Snapshot"] = JsonSerializer.Serialize(
                new KpiSnapshot(MarchRun, null, null, null, null, null, [])) });
        var uploads = new List<string>();
        using var fixture = new Fixture((uri, body) =>
        {
            if (uri.AbsolutePath.EndsWith(":/content", StringComparison.Ordinal))
            {
                actions.Add("upload");
                uploads.Add(body!);
                Assert.EndsWith("/Security-KPI-Report-2026-03.html:/content", uri.AbsolutePath);
            }
            if (uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal))
            {
                actions.Add("email");
                if (failMail)
                    return Reply("{}", HttpStatusCode.Forbidden);
            }
            return KpiResponse(uri);
        }, configure: config => config.KpiReportEnabled = enabled, kpiTables: new FakeKpiTables(table));
        var function = new KpiReportFunction(fixture.Config, fixture.Profile, new KpiClock(DateTimeOffset.Parse(instant)),
            fixture.Kpi!, fixture.Reports, fixture.SharePoint, fixture.Email, NullLogger<KpiReportFunction>.Instance);
        await function.RunAsync(null!, TestContextToken);

        if (expectSave)
        {
            Assert.Equal(new[] { "upload", "email", "save" }, actions);
            var entity = Assert.Single(table.Records);
            Assert.Equal("kpi", entity.PartitionKey);
            Assert.Equal("2026-03", entity.RowKey);
            var body = entity.GetString("Snapshot");
            Assert.DoesNotContain("device-missing", body);
            Assert.DoesNotContain("excluded incident title", body);
            Assert.Contains("2026-03", Assert.Single(uploads));
            if (instant.StartsWith("2026-04-01", StringComparison.Ordinal))
                Assert.Contains("after month end", uploads[0]);
        }
        else
            Assert.Equal(failMail ? new[] { "upload", "email" } : [], actions);
    }

    [Theory]
    [InlineData("tool", "kpi", HttpStatusCode.OK)]
    [InlineData("http", "kpi", HttpStatusCode.OK)]
    [InlineData("http", "unknown", HttpStatusCode.BadRequest)]
    public async Task KpiOnDemandUsesDedicatedNameAndNeverWrites(string channel, string report, HttpStatusCode expected)
    {
        var table = new FakeKpiTable { FailReads = true };
        var uploads = new List<string>();
        using var fixture = new Fixture((uri, body) =>
        {
            if (uri.AbsolutePath.EndsWith(":/content", StringComparison.Ordinal))
            {
                Assert.EndsWith("/Security-KPI-Report-2026-03-on-demand-20260331-0800.html:/content", uri.AbsolutePath);
                uploads.Add(body!);
            }
            return KpiResponse(uri);
        }, kpiTables: new FakeKpiTables(table));
        var clock = new KpiClock(MarchRun);
        string result;
        if (channel == "http")
        {
            using var services = new ServiceCollection().Configure<WorkerOptions>(options =>
                options.Serializer = new JsonObjectSerializer()).BuildServiceProvider();
            var function = new ReportFunction(fixture.Reports, fixture.SharePoint, fixture.Email, fixture.Config,
                NullLogger<ReportFunction>.Instance, fixture.Profile, clock, fixture.ClientFactory);
            var request = new TestRequest(new TestContext { InstanceServices = services }, JsonSerializer.Serialize(new { report }));
            var response = await function.RunOnDemand(request, TestContextToken);
            Assert.Equal(expected, response.StatusCode);
            response.Body.Position = 0;
            using var reader = new StreamReader(response.Body);
            result = await reader.ReadToEndAsync(TestContextToken);
        }
        else
        {
            var tools = new ToolExecutionService(fixture.Graph, fixture.Defender, fixture.Hunting, fixture.Intune,
                fixture.Reports, fixture.SharePoint, fixture.Email, null!, null!, NullLogger<ToolExecutionService>.Instance,
                new CoverageGapService(fixture.Intune, fixture.Defender, fixture.Profile), fixture.Profile, clock);
            result = await tools.ExecuteAsync("generate_security_report", """{"report_type":"kpi"}""");
        }

        if (expected == HttpStatusCode.OK)
        {
            Assert.Contains("kpiReport", result);
            Assert.Contains("Not available (storage error)", Assert.Single(uploads));
        }
        else
            Assert.Empty(uploads);
        Assert.Empty(table.Records);
    }

    private static CancellationToken TestContextToken => Xunit.TestContext.Current.CancellationToken;

    private static HttpResponseMessage KpiResponse(Uri uri)
    {
        if (uri.AbsolutePath.EndsWith("/incidents", StringComparison.Ordinal) && uri.Query.Contains("status", StringComparison.Ordinal))
        {
            var query = Uri.UnescapeDataString(uri.Query);
            return query.Contains("'active'", StringComparison.Ordinal) ? Reply("""{"value":[{"id":"open-active"}]}""") :
                query.Contains("'awaitingAction'", StringComparison.Ordinal) ? Reply("""{"value":[{"id":"open-awaiting"}]}""") :
                Reply("""{"value":[]}""");
        }

        return uri.AbsolutePath switch
        {
            "/v1.0/security/secureScores" => Reply("""
                {"value":[
                    {"createdDateTime":"2026-03-20T12:00:00Z","currentScore":40,"maxScore":100},
                    {"createdDateTime":"2026-03-30T12:00:00Z","currentScore":140,"maxScore":200,"averageComparativeScores":[{"basis":"IndustryTypes","averageScore":109},{"basis":"TotalSeats","averageScore":46}]},
                    {"createdDateTime":"2026-02-28T12:00:00Z","currentScore":65,"maxScore":100},
                    {"createdDateTime":"2026-04-01T12:00:00Z","currentScore":90,"maxScore":100}
                ]}
                """),
            "/v1.0/security/incidents" => Reply("""
                {"value":[
                    {"id":"one","createdDateTime":"2026-03-01T08:00:00Z","severity":"high","status":"resolved","displayName":"excluded incident title"},
                    {"id":"two","createdDateTime":"2026-03-03T08:00:00Z","severity":"unknown","status":"awaitingAction"},
                    {"id":"three","createdDateTime":"2026-03-03T08:00:00Z","severity":"medium","status":"redirected"}
                ]}
                """),
            "/v1.0/deviceManagement/managedDevices" => Reply("""
                {"value":[
                    {"id":"one","deviceName":"device-current","operatingSystem":"Windows","lastSyncDateTime":"2026-03-30T12:00:00Z"},
                    {"id":"one","deviceName":"device-duplicate","operatingSystem":"Windows","lastSyncDateTime":"2026-03-22T12:00:00Z"},
                    {"id":"two","deviceName":"device-missing","operatingSystem":"Windows","lastSyncDateTime":"2026-03-30T12:00:00Z"},
                    {"id":"three","deviceName":"device-unknown","operatingSystem":"Windows","lastSyncDateTime":"2026-03-30T12:00:00Z"},
                    {"id":"four","deviceName":"device-mac","operatingSystem":"macOS","lastSyncDateTime":"2026-03-30T12:00:00Z"},
                    {"id":"five","deviceName":"device-stale","operatingSystem":"Windows","lastSyncDateTime":"2026-01-01T12:00:00Z"}
                ]}
                """),
            "/api/machines" => Reply("""
                {"value":[
                    {"id":"machine-current","computerDnsName":"device-current","onboardingStatus":"Onboarded","healthStatus":"Active","lastSeen":"2026-03-30T12:00:00Z"},
                    {"id":"machine-missing","computerDnsName":"device-missing","onboardingStatus":"Onboarded","healthStatus":"Active","lastSeen":"2026-03-30T12:00:00Z"},
                    {"id":"machine-unknown","computerDnsName":"device-unknown","onboardingStatus":"Onboarded","healthStatus":"Inactive","lastSeen":"2026-03-30T12:00:00Z"},
                    {"id":"machine-mac","computerDnsName":"device-mac","onboardingStatus":"Onboarded","healthStatus":"Active","lastSeen":"2026-03-30T12:00:00Z"}
                ]}
                """),
            "/v1.0/security/runHuntingQuery" => Reply("{}", HttpStatusCode.BadRequest),
            _ when uri.AbsolutePath.EndsWith("/drives", StringComparison.Ordinal) =>
                Reply("""{"value":[{"id":"test-drive","driveType":"documentLibrary"}]}"""),
            _ when uri.AbsolutePath.EndsWith(":/content", StringComparison.Ordinal) =>
                Reply("""{"webUrl":"https://reports.example.invalid/report"}"""),
            _ when uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal) => Reply("", HttpStatusCode.Accepted),
            _ => throw new InvalidOperationException(uri.AbsolutePath)
        };
    }

    private sealed class KpiClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class FakeKpiTables(FakeKpiTable table) : TableServiceClient
    {
        public override TableClient GetTableClient(string tableName)
        {
            Assert.Equal("KpiSnapshots", tableName);
            return table;
        }
    }

    private sealed class FakeKpiTable : TableClient
    {
        public List<TableEntity> Records { get; } = [];
        public bool FailReads { get; init; }
        public bool FailWrites { get; init; }
        public bool Created { get; set; } = true;
        public Action? OnWrite { get; init; }

        public override AsyncPageable<T> QueryAsync<T>(string filter, int? maxPerPage = null,
            IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            if (FailReads)
                throw new RequestFailedException(503, "Unavailable");
            if (!Created)
                throw new RequestFailedException(404, "Table missing");
            return AsyncPageable<T>.FromPages([Page<T>.FromValues(Records.Cast<T>().ToList(), null, null!)]);
        }

        public override Task<Response<TableItem>> CreateIfNotExistsAsync(CancellationToken cancellationToken = default)
        {
            Created = true;
            return Task.FromResult<Response<TableItem>>(null!);
        }

        public override Task<Response> UpsertEntityAsync<T>(T entity, TableUpdateMode mode = TableUpdateMode.Merge,
            CancellationToken cancellationToken = default)
        {
            Assert.Equal(TableUpdateMode.Replace, mode);
            if (FailWrites)
                throw new RequestFailedException(503, "Unavailable");
            if (!Created)
                throw new RequestFailedException(404, "Table missing");
            Records.Add((TableEntity)(ITableEntity)entity);
            OnWrite?.Invoke();
            return Task.FromResult<Response>(null!);
        }
    }

    private sealed class KpiTestLogger : ILogger<OrganizationProfile>
    {
        public List<string> Warnings { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning)
                Warnings.Add(formatter(state, exception));
        }
    }
}

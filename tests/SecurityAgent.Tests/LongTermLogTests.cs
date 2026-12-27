using Azure.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class LongTermLogTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    internal const string Query = "AuditLogs | count";
    private const string Result = """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Value","type":"string"}],"rows":[["row-sentinel"],["second"]]}]}""";
    internal const string Usage = """{"tables":[{"columns":[{"name":"Mb","type":"real"},{"name":"Records","type":"long"}],"rows":[[3100,31]]}]}""";
    internal const string Schema = """{"tables":[{"columns":[{"name":"ColumnName","type":"string"},{"name":"ColumnType","type":"string"}],"rows":[["TimeGenerated","datetime"],["OperationName","string"]]}]}""";

    [Fact]
    public void ConfigurationBindsBadNumbersAndDisablesAnInvalidWorkspace()
    {
        var defaults = new AgentConfiguration();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["LongTermLogWorkspaceId"] = "invalid",
            ["LongTermLogTables"] = "AuditLogs,1invalid, invalid-table, SigninLogs",
            ["LongTermLogLakeTables"] = "Missing, AUDITLOGS",
            ["LongTermLogMaxWindowDays"] = "NaN",
            ["LongTermLogMaxScanGb"] = "1001"
        }).Build().Get<AgentConfiguration>()!;
        var logger = new RecordingLogger();
        var options = new LongTermLogOptions(config, logger);

        Assert.False(options.Enabled);
        Assert.Equal(366, options.MaxWindowDays);
        Assert.Equal(25, options.MaxScanGb);
        Assert.Equal(2, options.Tables.Count);
        Assert.Contains("auditlogs", options.Tables);
        Assert.Single(options.LakeTables);
        Assert.Contains("Ignored 2 invalid", string.Join('\n', logger.Messages));
        Assert.Equal(5, logger.Messages.Count);
        Assert.False(new LongTermLogOptions(defaults, NullLogger.Instance).Enabled);
        Assert.Equal(9, new LongTermLogOptions(defaults, NullLogger.Instance).LakeTables.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ClientUsesExactlyOneAbsoluteTimespanOnTheConfiguredRoute(bool lake)
    {
        using var fixture = new Fixture((_, _) => Reply(HttpStatusCode.OK, Result), lake: lake);
        fixture.Config.MaxHuntingResults = 1;
        using var result = JsonDocument.Parse(await fixture.Service.RunAsync(fixture.Pending(), Ct));
        var request = Assert.Single(fixture.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("api.loganalytics.azure.com", request.Uri.Host);
        Assert.Equal("wait=170", request.Prefer);
        Assert.Equal($"/v1/workspaces/{fixture.Config.LongTermLogWorkspaceId}/{(lake ? "search" : "query")}", request.Uri.AbsolutePath);
        Assert.Equal(Query, request.Body.GetProperty("query").GetString());
        const string interval = "2026-05-31T12:00:00.0000000Z/2026-06-01T12:00:00.0000000Z";
        if (lake)
        {
            Assert.Equal("?timespan=" + interval, Uri.UnescapeDataString(request.Uri.Query));
            Assert.False(request.Body.TryGetProperty("timespan", out _));
        }
        else
        {
            Assert.Empty(request.Uri.Query);
            Assert.Equal(interval, request.Body.GetProperty("timespan").GetString());
        }

        Assert.Equal("https://api.loganalytics.io/.default", fixture.CredentialScope);
        Assert.Equal("long_term_logs", result.RootElement.GetProperty("source").GetString());
        Assert.True(result.RootElement.GetProperty("truncated").GetBoolean());
        Assert.Equal(2, result.RootElement.GetProperty("totalRows").GetInt32());
        Assert.Equal(1, result.RootElement.GetProperty("returnedRows").GetInt32());
        Assert.Equal("row-sentinel", result.RootElement.GetProperty("rows")[0].GetProperty("Value").GetString());
        Assert.DoesNotContain(fixture.Logger.Messages, message => message.Contains(Query) || message.Contains("row-sentinel"));

        fixture.Config.MaxHuntingResultChars = 2;
        using var trimmed = JsonDocument.Parse(await fixture.Service.RunAsync(fixture.Pending(), Ct));
        Assert.Empty(trimmed.RootElement.GetProperty("rows").EnumerateArray());
    }

    [Theory]
    [InlineData("[]", "partial_no_rows", 0)]
    [InlineData("[[2]]", "ok", 1)]
    public async Task PartialResultsKeepUsableRowsAndReportServiceNoteSeparately(string rows, string status, int count)
    {
        var response = $$"""
            {"error":{"code":"PartialError","details":[{"message":"detail-sentinel"}]},
             "tables":[{"columns":[{"name":"Value","type":"long"}],"rows":{{rows}} }]}
            """;
        using var fixture = new Fixture((_, _) => Reply(HttpStatusCode.OK, response));
        using var result = JsonDocument.Parse(await fixture.Service.RunAsync(fixture.Pending(), Ct));

        Assert.Equal(status, result.RootElement.GetProperty("status").GetString());
        Assert.True(result.RootElement.GetProperty("partial").GetBoolean());
        Assert.Equal(count, result.RootElement.GetProperty("returnedRows").GetInt32());
        Assert.Contains("detail-sentinel", result.RootElement.GetProperty("partialNote").GetString());
        Assert.DoesNotContain(fixture.Logger.Messages, message => message.Contains("detail-sentinel"));
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "invalid_query")]
    [InlineData(HttpStatusCode.Forbidden, "failed")]
    [InlineData(HttpStatusCode.ServiceUnavailable, "failed")]
    [InlineData(HttpStatusCode.OK, "failed")]
    public async Task MalformedAndFailedApprovedRequestsAreNeverReplayed(HttpStatusCode status, string resultStatus)
    {
        var message = "error-sentinel" + new string('x', 500);
        using var fixture = new Fixture((_, _) => Reply(status, JsonSerializer.Serialize(new
        {
            error = new { code = "BadArgument", message }
        })));
        using var result = JsonDocument.Parse(await fixture.Service.RunAsync(fixture.Pending(), Ct));
        Assert.Single(fixture.Requests);
        Assert.Equal(resultStatus, result.RootElement.GetProperty("status").GetString());
        if (status == HttpStatusCode.BadRequest)
        {
            Assert.Equal("BadArgument", result.RootElement.GetProperty("errorCode").GetString());
            Assert.Equal(500, result.RootElement.GetProperty("message").GetString()!.Length);
        }
        Assert.DoesNotContain(fixture.Logger.Messages, entry => entry.Contains("error-sentinel"));
    }

    [Fact]
    public async Task CallerCancellationAndRequestTimeoutHaveDistinctOutcomes()
    {
        using var fixture = new Fixture((_, _) => throw new InvalidOperationException());
        fixture.Config.HuntingTimeoutSeconds = 1;
        fixture.RespondAsync = async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            throw new InvalidOperationException();
        };
        using var timedOut = JsonDocument.Parse(await fixture.Service.RunAsync(fixture.Pending(), Ct));
        Assert.Equal("failed", timedOut.RootElement.GetProperty("status").GetString());
        Assert.Single(fixture.Requests);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var call = fixture.Service.RunAsync(fixture.Pending(), cancel.Token);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
    }

    [Fact]
    public async Task SchemaFallbackRetriesOneTransientStatusAndCachesSuccess()
    {
        var attempt = 0;
        using var fixture = new Fixture((_, _) => ++attempt switch
        {
            1 => new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                { Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.Zero) } },
            2 => Reply(HttpStatusCode.BadRequest),
            _ => Reply(HttpStatusCode.OK, """{"tables":[{"columns":[{"name":"TimeGenerated","type":"datetime"}],"rows":[]}]}""")
        }, lake: true);
        using var denied = JsonDocument.Parse(await fixture.Service.SchemaToolAsync("OtherTable", Ct));
        Assert.Equal("invalid_input", denied.RootElement.GetProperty("status").GetString());
        Assert.Empty(fixture.Requests);
        using var schema = JsonDocument.Parse(await fixture.Service.SchemaToolAsync("auditlogs", Ct));
        Assert.Equal("TimeGenerated", schema.RootElement.GetProperty("columns")[0].GetProperty("name").GetString());
        Assert.Equal("datetime", schema.RootElement.GetProperty("columns")[0].GetProperty("type").GetString());
        await fixture.Service.SchemaToolAsync("AuditLogs", Ct);
        Assert.Equal(["AuditLogs | getschema", "AuditLogs | getschema", "AuditLogs | take 0"], fixture.Requests.Select(r => r.Query));
        Assert.All(fixture.Requests, request => Assert.EndsWith("/search", request.Uri.AbsolutePath));
    }

    [Fact]
    public async Task ProposalUsesCanonicalTableWholeSecondsAndAllowsSameTableSubquery()
    {
        using var fixture = new Fixture();
        var result = await fixture.Tools.CheckLongTermProposalAsync(Arguments("auditlogs",
            "| where OperationName in (AuditLogs | project OperationName) // join ignored\n| where OperationName != 'union; join'", 36), Ct);
        Assert.Null(result.Error);
        Assert.Equal("AuditLogs", result.LongTerm!.Table);
        Assert.Equal(fixture.End.AddHours(-36), result.LongTerm.WindowStartUtc);
        Assert.Equal(fixture.End, result.LongTerm.WindowEndUtc);
        Assert.Equal(0.2m, result.LongTerm.EstimatedScanGb);
        Assert.StartsWith("AuditLogs\n| where TimeGenerated >= datetime(2026-05-31T00:00:00.0000000Z) and TimeGenerated < datetime(2026-06-01T12:00:00.0000000Z)", result.Kql);
        Assert.Contains("'union; join'", result.Kql);
        Assert.DoesNotContain("join ignored", result.Kql);
        Assert.Equal(2, fixture.Requests.Count);
        Assert.StartsWith("Usage |", fixture.Requests[0].Query);
        Assert.Equal("AuditLogs | getschema", fixture.Requests[1].Query);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProposalBindsLocalDayStringGrouping(bool lake)
    {
        using var fixture = new Fixture(lake: lake);
        const string body = """| summarize Events = count() by LocalDate = format_datetime(datetime_utc_to_local(TimeGenerated, "Europe/Dublin"), "yyyy-MM-dd")""";
        var result = await fixture.Tools.CheckLongTermProposalAsync(Arguments("AuditLogs", body, 24), Ct);

        Assert.Null(result.Error);
        Assert.Equal(lake, result.LongTerm!.IsDataLake);
        Assert.StartsWith("AuditLogs\n| where TimeGenerated >= datetime(", result.Kql);
        Assert.EndsWith(body, result.Kql);
    }

    [Fact]
    public async Task ProposalBindsNarrowAuditProjectionWithNestedTargets()
    {
        const string schema = """
            {"tables":[{"columns":[{"name":"ColumnName","type":"string"},{"name":"ColumnType","type":"string"}],
            "rows":[["TimeGenerated","datetime"],["OperationName","string"],["Result","string"],
            ["InitiatedBy","dynamic"],["TargetResources","dynamic"],["AdditionalDetails","dynamic"]]}]}
            """;
        using var fixture = new Fixture((request, _) =>
            Reply(HttpStatusCode.OK, request.Query == "AuditLogs | getschema" ? schema : Usage));
        const string body = """
            | mv-expand Target = TargetResources
            | project TimeGenerated, OperationName, Result,
                Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
                TargetName = coalesce(tostring(Target.displayName), tostring(Target.userPrincipalName))
            """;

        var result = await fixture.Tools.CheckLongTermProposalAsync(Arguments("AuditLogs", body, 24), Ct);

        Assert.Null(result.Error);
        Assert.EndsWith(body, result.Kql);
        Assert.Equal(2, fixture.Requests.Count);
    }

    [Theory]
    [InlineData("project OperationName")]
    [InlineData("| union AuditLogs")]
    [InlineData("| join (AuditLogs) on OperationName")]
    [InlineData("| lookup (AuditLogs) on OperationName")]
    [InlineData("| evaluate externaldata(x: string)")]
    [InlineData("| evaluate example()")]
    [InlineData("| where x in (workspace /* comment */ ('x').AuditLogs)")]
    [InlineData("| where x in (app('x').AuditLogs)")]
    [InlineData("| where x in (cluster('x').database('x').AuditLogs)")]
    [InlineData("| where x in (database('x').AuditLogs)")]
    [InlineData("| where x in (resource('x').AuditLogs)")]
    [InlineData("| where x in (table('AuditLogs'))")]
    [InlineData("| where x in (materialize(AuditLogs))")]
    [InlineData("| invoke example()")]
    [InlineData("| count; set query_results_cache_max_age = time(1h)")]
    [InlineData("| count; let x = 1")]
    [InlineData(".show version")]
    [InlineData("| count; print 1")]
    public async Task ProposalRejectsBannedAndInvalidPipelinesBeforeRequests(string body)
    {
        using var fixture = new Fixture();
        var result = await fixture.Tools.CheckLongTermProposalAsync(Arguments("AuditLogs", body, 1), Ct);
        Assert.NotNull(result.Error);
        Assert.Empty(fixture.Requests);
    }

    [Theory]
    [InlineData("| where MissingColumn == 'x'")]
    [InlineData("| where OperationName in (SigninLogs | project OperationName)")]
    [InlineData("| where UnknownFunction(OperationName)")]
    public async Task ProposalRejectsBindingDiagnosticsWithoutSubmittingProposedKql(string body)
    {
        using var fixture = new Fixture();
        var result = await fixture.Tools.CheckLongTermProposalAsync(Arguments("AuditLogs", body, 1), Ct);
        Assert.Contains("invalid_query", result.Error);
        Assert.All(fixture.Requests, r => Assert.DoesNotContain(body, r.Query));
    }

    [Fact]
    public async Task ProposalRejectsOversizedOrIncompleteInputsBeforeRequests()
    {
        using var fixture = new Fixture();
        Assert.NotNull((await fixture.Tools.CheckLongTermProposalAsync(Arguments("OtherTable", "| count", 24), Ct)).Error);
        Assert.NotNull((await fixture.Tools.CheckLongTermProposalAsync(Arguments("AuditLogs", "|" + new string('x', 5000), 24), Ct)).Error);
        Assert.NotNull((await fixture.Tools.CheckLongTermProposalAsync(Arguments("AuditLogs", "| count", 8785), Ct)).Error);
        Assert.NotNull((await fixture.Tools.CheckLongTermProposalAsync("""{"table":"AuditLogs","query_body":"| count","explanation":"Count"}""", Ct)).Error);
        Assert.Empty(fixture.Requests);
    }

    [Theory]
    [InlineData("zero", 744, true)]
    [InlineData("zero", 745, false)]
    [InlineData("failed", 24, true)]
    [InlineData("failed", 745, false)]
    [InlineData("high", 24, false)]
    public async Task UsageEnforcesKnownAndUnknownScanPolicies(string mode, int hours, bool allowed)
    {
        using var fixture = new Fixture((request, _) =>
        {
            if (!request.Query.StartsWith("Usage |", StringComparison.Ordinal))
                return Reply(HttpStatusCode.OK, Schema);
            return mode switch
            {
                "zero" => Reply(HttpStatusCode.OK, Usage.Replace("[3100,31]", "[0,0]")),
                "high" => Reply(HttpStatusCode.OK, Usage.Replace("[3100,31]", "[3100000,31]")),
                _ => Reply(HttpStatusCode.Forbidden)
            };
        });
        var result = await fixture.Tools.CheckLongTermProposalAsync(Arguments("AuditLogs", "| count", hours), Ct);
        Assert.Equal(allowed, result.Error is null);
        Assert.Null(result.LongTerm?.EstimatedScanGb);
        Assert.Equal(allowed ? 2 : 1, fixture.Requests.Count);
        Assert.Single(fixture.Requests, request => request.Query.StartsWith("Usage |"));
        Assert.DoesNotContain(fixture.Requests, request => request.Query.EndsWith("| count"));
    }

    [Fact]
    public async Task HistoricalShortWindowIsNotClampedToTheCurrentDate()
    {
        using var fixture = new Fixture();
        var result = await fixture.Tools.CheckLongTermProposalAsync("""
            {"table":"AuditLogs","query_body":"| count","explanation":"Count events.","start_date":"2025-01-01","end_date":"2025-01-02"}
            """, Ct);
        Assert.Null(result.Error);
        Assert.Equal(new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero), result.LongTerm!.WindowStartUtc);
        Assert.Equal(2, (result.LongTerm.WindowEndUtc - result.LongTerm.WindowStartUtc).TotalDays);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CardAndFallbackShowTheRouteSpecificCost(bool lake)
    {
        using var fixture = new Fixture(lake: lake);
        var pending = fixture.Pending();
        var card = ApprovalCardBuilder.BuildResolvedCard(pending, true, "Requester", fixture.Profile).Content.ToString()!;
        var fallback = ApprovalCardBuilder.BuildFallbackText(pending, typedReplies: false);
        Assert.Contains("long-term log search", card);
        Assert.Contains("long-term log search", fallback);
        Assert.Equal(lake, card.Contains("charged by the amount of data scanned"));
        Assert.Equal(lake, fallback.Contains("charged by the amount of data scanned"));
        Assert.Contains("estimate, based on the last 31 days", fallback);
    }

    [Fact]
    public void DisabledFeatureOmitsBothToolsAndPromptGuidance()
    {
        using var disabled = new Fixture(enabled: false);
        using var enabled = new Fixture();
        Assert.DoesNotContain(new ToolDefinitionService(disabled.Service).GetAllTools(),
            tool => tool.FunctionName is LogAnalyticsQueryService.ProposalTool or LogAnalyticsQueryService.SchemaTool);
        Assert.DoesNotContain("LONG-TERM LOGS", AgentOrchestrator.BuildSystemPrompt(disabled.Profile, disabled.Service.Options));
        Assert.Equal(2, new ToolDefinitionService(enabled.Service).GetAllTools().Count(
            tool => tool.FunctionName is LogAnalyticsQueryService.ProposalTool or LogAnalyticsQueryService.SchemaTool));
        Assert.Contains("workspace-only", AgentOrchestrator.BuildSystemPrompt(enabled.Profile, enabled.Service.Options));
    }

    internal static string Arguments(string table, string body, int hours) =>
        JsonSerializer.Serialize(new { table, query_body = body, lookback_hours = hours, explanation = "Count events." });

    internal static HttpResponseMessage Reply(HttpStatusCode status, string content = "{}") =>
        new(status) { Content = new StringContent(content) };

    internal sealed class Fixture : HttpMessageHandler, IHttpClientFactory
    {
        internal readonly AgentConfiguration Config = new();
        internal readonly OrganizationProfile Profile;
        internal readonly LogAnalyticsQueryService Service;
        internal readonly ToolExecutionService Tools;
        internal readonly RecordingLogger Logger = new();
        internal readonly List<Request> Requests = [];
        internal readonly DateTimeOffset End = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        internal DateTimeOffset Start => End.AddDays(-1);
        internal string? CredentialScope { get; private set; }
        internal Func<Request, CancellationToken, Task<HttpResponseMessage>>? RespondAsync { get; set; }
        private readonly Func<Request, CancellationToken, HttpResponseMessage> _respond;
        private readonly bool _lake;

        internal Fixture(Func<Request, CancellationToken, HttpResponseMessage>? respond = null, bool lake = false, bool enabled = true)
        {
            _lake = lake;
            _respond = respond ?? ((request, _) => Reply(HttpStatusCode.OK, request.Query switch
            {
                var query when query.StartsWith("Usage |", StringComparison.Ordinal) => Usage,
                "AuditLogs | getschema" => Schema,
                _ => Result
            }));
            Config.LongTermLogWorkspaceId = enabled ? Guid.NewGuid().ToString() : "";
            Config.LongTermLogTables = "AuditLogs,SigninLogs";
            Config.LongTermLogLakeTables = lake ? "AuditLogs" : "";
            Profile = new OrganizationProfile(Config, NullLogger<OrganizationProfile>.Instance);
            var clock = new FixedClock(End.AddMilliseconds(123));
            var token = new TokenService(new TestCredential(scope => CredentialScope = scope),
                NullLogger<TokenService>.Instance, clock);
            Service = new LogAnalyticsQueryService(this, token, Config, Profile, clock, Logger);
            Tools = new ToolExecutionService(null!, null!, null!, null!, null!, null!, null!, null!, null!,
                NullLogger<ToolExecutionService>.Instance, profile: Profile, clock: clock, longTermLogs: Service);
        }

        internal PendingApproval Pending() => new()
        {
            Target = PendingApproval.LongTermTarget, Table = "AuditLogs", WorkspaceId = Service.Options.WorkspaceId,
            WindowStartUtc = Start, WindowEndUtc = End, IsDataLake = _lake, Kql = Query,
            CreatedAtUtc = End, EstimatedScope = "Approved time window", EstimatedScanGb = 1.2m
        };

        public HttpClient CreateClient(string name)
        {
            Assert.Equal(LogAnalyticsQueryService.ClientName, name);
            return new HttpClient(this, disposeHandler: false);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
            var recorded = new Request(request.Method, request.RequestUri!, body.RootElement.Clone(),
                request.Headers.GetValues("Prefer").Single());
            Requests.Add(recorded);
            return RespondAsync is null ? _respond(recorded, ct) : await RespondAsync(recorded, ct);
        }
    }

    internal sealed record Request(HttpMethod Method, Uri Uri, JsonElement Body, string Prefer)
    {
        internal string Query => Body.GetProperty("query").GetString()!;
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class TestCredential(Action<string> record) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            record(Assert.Single(requestContext.Scopes));
            return new AccessToken("fake-token", DateTimeOffset.MaxValue);
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    internal sealed class RecordingLogger : ILogger<LogAnalyticsQueryService>
    {
        internal List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Messages.Add(formatter(state, exception));
    }
}

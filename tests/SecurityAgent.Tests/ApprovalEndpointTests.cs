using Azure;
using Azure.Storage.Blobs.Models;
using Microsoft.Agents.Authentication;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Core.Models;
using Microsoft.Agents.Core.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using OpenAI.Responses;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Functions;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.ClientModel.Primitives;
using System.Text;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

#pragma warning disable OPENAI001
public sealed class ApprovalEndpointTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly string _user = Guid.NewGuid().ToString();
    private readonly string _tenant = Guid.NewGuid().ToString();
    private readonly MemoryCache _cache = new(new MemoryCacheOptions());
    private readonly ModelHandler _model = new();
    private readonly HttpClient _modelClient;

    public ApprovalEndpointTests() => _modelClient = new HttpClient(_model);
    private readonly TestStore _store = new();
    private readonly TestMemory _memory = new();

    [Theory]
    [InlineData(false, false, "saved-card")]
    [InlineData(false, true, "saved-card")]
    [InlineData(true, false, null)]
    public async Task ReplacesAbandonedCardAfterClaimAndContinues(bool loseClaim, bool failUpdate, string? expectedUpdate)
    {
        var pending = Pending();
        await _store.SaveAsync(ApprovalStorageKey.Teams(pending.ConversationId), pending, ct: Ct);
        _store.LoseClaim = loseClaim;
        var adapter = new TestAdapter { FailUpdate = failUpdate };
        await TurnAsync(CreateBot(), adapter, pending, "typed", "", null, text: "Show device compliance");
        Assert.Equal(expectedUpdate, adapter.UpdatedId);
        Assert.Contains("Model answer", adapter.Messages);
    }

    [Theory]
    [InlineData("card", "reply-card", false, "reply-card")]
    [InlineData("card", "", false, null)]
    [InlineData("card", "reply-card", true, "reply-card")]
    [InlineData("typed", null, false, "saved-card")]
    public async Task TeamsResolvesOnceAndUpdatesTheOriginalCard(string mode, string? replyId,
        bool failUpdate, string? expectedUpdate)
    {
        var pending = Pending();
        var key = ApprovalStorageKey.Teams(pending.ConversationId);
        await _store.SaveAsync(key, pending, ct: Ct);
        var bot = CreateBot();
        var adapter = new TestAdapter { FailUpdate = failUpdate };

        await TurnAsync(bot, adapter, pending, mode, "approve", replyId);
        Assert.Equal(expectedUpdate, adapter.UpdatedId);
        Assert.Equal(1, _store.Claims);
        Assert.Contains("Model answer", adapter.Messages);

        if (mode == "card")
        {
            await TurnAsync(bot, adapter, pending, mode, "approve", replyId);
            Assert.Contains("This query was already approved by Requester.", adapter.Messages);
            Assert.Equal(1, _store.Claims);
        }
    }

    [Theory]
    [InlineData("invalid", "That approval button is no longer valid.")]
    [InlineData("stale", "There is no query waiting for approval.")]
    [InlineData("requester", "Only Original requester can approve or cancel this query.")]
    [InlineData("non-member", "You're not authorised to use this assistant.")]
    [InlineData("lost-claim", null)]
    [InlineData("storage-error", "I couldn't check the pending query right now.")]
    [InlineData("old-text", "A new query is waiting for your review")]
    [InlineData("ambiguous", "Reply yes to run it or no to cancel.")]
    public async Task TeamsRefusesUnmatchedOrUnsafeDecisions(string scenario, string? expected)
    {
        var pending = Pending();
        if (scenario == "requester")
            pending.RequesterId = Guid.NewGuid().ToString();
        var key = ApprovalStorageKey.Teams(pending.ConversationId);
        await _store.SaveAsync(key, pending, ct: Ct);
        _store.LoseClaim = scenario == "lost-claim";
        _store.FailedRead = scenario == "storage-error";
        var bot = CreateBot(member: scenario != "non-member");
        var adapter = new TestAdapter();
        var submitted = scenario == "stale" ? Pending() : pending;
        var typed = scenario is "old-text" or "ambiguous";

        await TurnAsync(bot, adapter, submitted, typed ? "typed" : "card",
            scenario == "invalid" ? "unknown" : "approve", "original-card",
            timestamp: scenario == "old-text" ? pending.CreatedAtUtc.AddSeconds(-1) : DateTimeOffset.UtcNow,
            text: scenario == "ambiguous" ? "yes but don't run it" : "yes please");

        Assert.Equal(0, _store.Claims);
        if (expected is null)
            Assert.Empty(adapter.Messages);
        else
            Assert.StartsWith(expected, Assert.Single(adapter.Messages));
        if (scenario is "invalid" or "non-member")
            Assert.Equal(0, _store.Peeks);
    }

    [Fact]
    public async Task TeamsNewQuestionAbandonsThePendingProposal()
    {
        var pending = Pending();
        var key = ApprovalStorageKey.Teams(pending.ConversationId);
        await _store.SaveAsync(key, pending, ct: Ct);
        var adapter = new TestAdapter();
        await TurnAsync(CreateBot(), adapter, pending, "typed", "approve", null, text: "A different question");
        Assert.Contains("Model answer", adapter.Messages);
        Assert.Equal(PendingStatus.Absent, (await _store.PeekAsync(key, Ct)).Status);
    }

    [Fact]
    public async Task ResetReplacesThePendingCardWithoutRunningTheModel()
    {
        var pending = Pending();
        var key = ApprovalStorageKey.Teams(pending.ConversationId);
        await _store.SaveAsync(key, pending, ct: Ct);
        var adapter = new TestAdapter();
        await TurnAsync(CreateBot(), adapter, pending, "typed", "", null, text: " new topic! ");
        Assert.Equal("saved-card", adapter.UpdatedId);
        Assert.Equal(PendingStatus.Absent, (await _store.PeekAsync(key, Ct)).Status);
        Assert.Equal(1, _memory.Clears);
        Assert.Empty(_model.Inputs);
    }

    [Theory]
    [InlineData("retry")]
    [InlineData("continue")]
    public async Task TeamsClarifiesContinuationRepliesAndKeepsTheFreshApproval(string text)
    {
        var pending = Pending();
        var key = ApprovalStorageKey.Teams(pending.ConversationId);
        var etag = await _store.SaveAsync(key, pending, ct: Ct);
        var adapter = new TestAdapter();

        await TurnAsync(CreateBot(), adapter, pending, "typed", "approve", null, text: text);

        Assert.Equal("Reply yes to run it or no to cancel.", Assert.Single(adapter.Messages));
        Assert.Equal(0, _model.ModelRequests);
        Assert.Empty(_model.HuntingQueries);
        Assert.Equal(0, _store.Claims);
        var remaining = await _store.PeekAsync(key, Ct);
        Assert.Equal(PendingStatus.Available, remaining.Status);
        Assert.Equal(pending.ProposalId, remaining.Approval?.ProposalId);
        Assert.Equal(etag, remaining.ETag);
    }

    [Fact]
    public async Task HttpApprovesOnlyItsOwnStateAndPlainQuestionsNeverResume()
    {
        var pending = Pending();
        var teamsKey = ApprovalStorageKey.Teams(pending.ConversationId);
        var httpKey = ApprovalStorageKey.Http(pending.ConversationId);
        await _store.SaveAsync(teamsKey, pending, ct: Ct);
        var function = new SecurityAgentFunction(CreateAgent(), _store, NullLogger<SecurityAgentFunction>.Instance);

        var decision = JsonSerializer.Serialize(new
        {
            conversationId = pending.ConversationId,
            approval = new { proposalId = pending.ProposalId, decision = "approve" }
        });
        Assert.IsType<ConflictObjectResult>(await function.Run(Request(decision)));
        Assert.IsType<BadRequestObjectResult>(await function.Run(Request("""{"approval":{"decision":"approve"}}""")));
        Assert.IsType<BadRequestObjectResult>(await function.Run(Request("""{"conversationId":"test","approval":{"decision":"unknown"}}""")));

        await _store.SaveAsync(httpKey, pending, ct: Ct);
        var reply = Assert.IsType<OkObjectResult>(await function.Run(Request(decision)));
        Assert.Equal("Model answer", JsonSerializer.SerializeToElement(reply.Value).GetProperty("message").GetString());
        Assert.Equal(PendingStatus.Absent, (await _store.PeekAsync(httpKey, Ct)).Status);

        await _store.SaveAsync(httpKey, pending, ct: Ct);
        var question = JsonSerializer.Serialize(new { conversationId = pending.ConversationId, question = "Different question" });
        Assert.IsType<OkObjectResult>(await function.Run(Request(question)));
        Assert.Equal(PendingStatus.Absent, (await _store.PeekAsync(httpKey, Ct)).Status);
        Assert.Equal(PendingStatus.Available, (await _store.PeekAsync(teamsKey, Ct)).Status);
    }

    [Theory]
    [InlineData("approve", 3)]
    [InlineData("reject", 2)]
    public async Task HttpContinuationKeepsCompletedToolResultsAndDoesNotRerunHunting(string decision, int modelCalls)
    {
        _model.PrepareResumeWithRateLimit = true;
        var pending = Pending();
        var key = ApprovalStorageKey.Http(pending.ConversationId);
        await _store.SaveAsync(key, pending, ct: Ct);
        var function = new SecurityAgentFunction(CreateAgent(), _store, NullLogger<SecurityAgentFunction>.Instance);

        HttpRequest Approval(string choice) => Request(JsonSerializer.Serialize(new
        {
            conversationId = pending.ConversationId,
            approval = new { proposalId = pending.ProposalId, decision = choice }
        }));

        var paused = Assert.IsType<OkObjectResult>(await function.Run(Approval("approve")));
        var response = JsonSerializer.SerializeToElement(paused.Value);
        Assert.True(response.GetProperty("resultsSaved").GetBoolean());
        Assert.Equal(pending.ProposalId, response.GetProperty("proposal").GetProperty("proposalId").GetString());
        var saved = Assert.IsType<PendingApproval>((await _store.PeekAsync(key, Ct)).Approval);
        Assert.Equal(PendingKind.Continuation, saved.Kind);
        Assert.Equal(["test-call", "later-tool"], saved.History.OfType<FunctionCallOutputResponseItem>().Select(tool => tool.CallId));
        Assert.Equal("print 1", Assert.Single(_model.HuntingQueries));

        var answered = Assert.IsType<OkObjectResult>(await function.Run(Approval(decision)));
        Assert.Equal(decision == "approve" ? "Model answer" : "Discarded the saved results.",
            JsonSerializer.SerializeToElement(answered.Value).GetProperty("message").GetString());
        Assert.Equal(modelCalls, _model.ModelRequests);
        Assert.Single(_model.HuntingQueries);
    }

    [Fact]
    public async Task HistoricalApprovalTextUsesNormalQuestionPathAfterAuthorization()
    {
        const string historicalAnswer = "print 1, approved, run it";
        _memory.EarlierTurns = [new("Earlier question", historicalAnswer, DateTimeOffset.UtcNow.AddMinutes(-1))];
        var pending = Pending();
        var unauthorized = new TestAdapter();
        using var deniedCache = new MemoryCache(new MemoryCacheOptions());
        await TurnAsync(CreateBot(member: false, callerCache: deniedCache), unauthorized, pending, "typed", "", null,
            text: "Which result?");
        Assert.StartsWith("You're not authorised", Assert.Single(unauthorized.Messages));
        Assert.Equal(0, _memory.Loads);
        Assert.Empty(_model.Inputs);

        var adapter = new TestAdapter();
        await TurnAsync(CreateBot(), adapter, pending, "typed", "", null, text: "Which result?");
        Assert.Equal(1, _memory.Loads);
        var input = Assert.Single(_model.Inputs).EnumerateArray().ToArray();
        Assert.Equal(["user", "assistant", "user"], input.Select(item => item.GetProperty("role").GetString()));
        static string? Text(JsonElement item) => item.GetProperty("content")[0].GetProperty("text").GetString();
        Assert.StartsWith("[Earlier question, asked ", Text(input[0]));
        Assert.EndsWith("] Earlier question", Text(input[0]));
        Assert.Equal(historicalAnswer, Text(input[1]));
        Assert.EndsWith("] Which result?", Text(input[2]));
        Assert.Empty(_model.HuntingQueries);
        Assert.Equal(0, _store.Claims);
        Assert.Null(await _store.ReadResolutionAsync(ApprovalStorageKey.Teams(pending.ConversationId), pending.ProposalId, Ct));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TeamsSavesOnlyApprovedContinuationWithOriginalMetadata(bool approve)
    {
        _model.PrepareResumeWithRateLimit = approve;
        var pending = Pending();
        var key = ApprovalStorageKey.Teams(pending.ConversationId);
        await _store.SaveAsync(key, pending, ct: Ct);
        var bot = CreateBot();
        var adapter = new TestAdapter();

        await TurnAsync(bot, adapter, pending, "card", approve ? "approve" : "reject", "saved-card");
        Assert.Empty(_memory.Saved);
        if (!approve)
        {
            Assert.Contains("Model answer", adapter.Messages);
            Assert.Empty(_model.HuntingQueries);
            return;
        }

        var saved = Assert.IsType<PendingApproval>((await _store.PeekAsync(key, Ct)).Approval);
        Assert.Equal(PendingKind.Continuation, saved.Kind);
        Assert.Equal(pending.Question, saved.Question);
        Assert.Equal(pending.AskedAtUtc, saved.AskedAtUtc);
        Assert.Equal(pending.MemoryGeneration, saved.MemoryGeneration);
        await TurnAsync(bot, adapter, pending, "typed", "", null, text: "continue");
        Assert.Equal(new ConversationTurn(pending.Question, "Model answer", pending.AskedAtUtc), Assert.Single(_memory.Saved));
        Assert.Equal(pending.MemoryGeneration, _memory.LastAppendGeneration);
        Assert.Single(_model.HuntingQueries);
        Assert.True(JsonElement.DeepEquals(_model.Inputs[1], _model.Inputs[2]));
    }

    [Theory]
    [InlineData("yes", 1)]
    [InlineData("no", 0)]
    public async Task TeamsTypedLongTermDecisionClaimsTheQueryOnce(string reply, int requests)
    {
        using var logs = new LongTermLogTests.Fixture(lake: true);
        var pending = logs.Pending();
        pending.ConversationId = "test-conversation";
        pending.ProposalId = Guid.NewGuid().ToString("N");
        pending.RequesterId = _user;
        pending.CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-1);
        pending.ToolCallId = "long-term-call";
        pending.History.Add(ResponseItem.CreateFunctionCallItem(pending.ToolCallId,
            LogAnalyticsQueryService.ProposalTool, BinaryData.FromString("{}")));
        await _store.SaveAsync(ApprovalStorageKey.Teams(pending.ConversationId), pending, ct: Ct);
        var bot = CreateBot(longTerm: logs.Service);
        var adapter = new TestAdapter();

        await TurnAsync(bot, adapter, pending, "typed", "", null, text: reply);
        await TurnAsync(bot, adapter, pending, "card", "approve", "original-card");

        Assert.Equal(1, _store.Claims);
        Assert.Equal(requests, logs.Requests.Count);
        Assert.Contains("Model answer", adapter.Messages);
    }

    private SecurityAgentBot CreateBot(bool member = true, IMemoryCache? callerCache = null, LogAnalyticsQueryService? longTerm = null)
    {
        var config = new AgentConfiguration { TenantId = _tenant, AuthorizedUserObjectIds = _user };
        var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
        var auth = new CallerAuthorizationService(config, profile, new TestDirectory(member), callerCache ?? _cache,
            NullLogger<CallerAuthorizationService>.Instance);
        return new SecurityAgentBot(CreateAgent(longTerm), _store, profile, auth, NullLogger<SecurityAgentBot>.Instance,
            TimeProvider.System, _memory);
    }

    private AgentOrchestrator CreateAgent(LogAnalyticsQueryService? longTerm = null)
    {
        var config = new AgentConfiguration
        {
            OpenAiEndpoint = "https://example.invalid",
            OpenAiApiKey = string.Concat("test", "-only"),
            DeploymentName = "test-deployment",
            GraphBaseUrl = "https://graph.example.invalid"
        };
        var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
        var hunting = new AdvancedHuntingService(new TestHttpClientFactory(_modelClient),
            new TokenService(new TestCredential(), NullLogger<TokenService>.Instance, TimeProvider.System),
            config, profile, NullLogger<AdvancedHuntingService>.Instance, _cache);
        var tools = new ToolExecutionService(null!, null!, hunting, null!, null!, null!, null!, null!, null!,
            NullLogger<ToolExecutionService>.Instance, longTermLogs: longTerm);
        return new AgentOrchestrator(new ToolDefinitionService(longTerm), tools, config, profile,
            NullLogger<AgentOrchestrator>.Instance, new HttpClientPipelineTransport(_modelClient), new System.ClientModel.Primitives.ClientRetryPolicy(0));
    }

    private PendingApproval Pending()
    {
        var pending = BlobPendingApprovalStoreTests.Proposal();
        pending.RequesterId = _user;
        pending.RequesterName = "Original requester";
        pending.CardActivityId = "saved-card";
        pending.ToolCallId = "test-call";
        pending.Question = "Original question";
        pending.AskedAtUtc = pending.CreatedAtUtc.AddMinutes(-1);
        pending.MemoryGeneration = _memory.Generation;
        pending.History.Add(ResponseItem.CreateFunctionCallItem("test-call", "propose_advanced_hunting_query", BinaryData.FromString("{}")));
        return pending;
    }

    private async Task TurnAsync(SecurityAgentBot bot, TestAdapter adapter, PendingApproval pending, string mode,
        string decision, string? replyId, DateTimeOffset? timestamp = null, string text = "yes please")
    {
        var json = JsonSerializer.Serialize(new
        {
            type = "message",
            id = Guid.NewGuid().ToString("N"),
            channelId = "msteams",
            serviceUrl = "https://example.invalid",
            timestamp = timestamp ?? DateTimeOffset.UtcNow,
            text = mode == "typed" ? text : null,
            value = mode == "card" ? new { action = "kql_approval", decision, proposalId = pending.ProposalId } : null,
            replyToId = replyId,
            conversation = new { id = pending.ConversationId, conversationType = "personal", tenantId = _tenant },
            from = new { id = "user", aadObjectId = _user },
            recipient = new { id = "bot" }
        });
        var activity = ProtocolJsonSerializer.ToObject<IActivity>(json);
        var context = new TurnContext(adapter, activity, new System.Security.Claims.ClaimsIdentity());
        await bot.OnTurnAsync(context, Ct);
    }

    private static HttpRequest Request(string body)
    {
        var context = new DefaultHttpContext { RequestAborted = Ct };
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        return context.Request;
    }

    public void Dispose()
    {
        _modelClient.Dispose();
        _cache.Dispose();
    }

    private sealed class TestStore : IPendingApprovalStore
    {
        private readonly Dictionary<string, PendingRead> _items = new();
        private readonly Dictionary<(string, string), ApprovalResolution> _markers = new();
        public int Claims { get; private set; }
        public int Peeks { get; private set; }
        public bool LoseClaim { get; set; }
        public bool FailedRead { get; set; }

        public Task<ETag> SaveAsync(string key, PendingApproval pending, BlobRequestConditions? conditions = null,
            CancellationToken ct = default)
        {
            var etag = new ETag(Guid.NewGuid().ToString());
            _items[key] = new(PendingStatus.Available, pending, etag);
            return Task.FromResult(etag);
        }

        public Task<PendingRead> PeekAsync(string key, CancellationToken ct = default)
        {
            Peeks++;
            return Task.FromResult(FailedRead ? new(PendingStatus.StorageError) :
                _items.GetValueOrDefault(key) ?? new(PendingStatus.Absent));
        }

        public Task<bool> TryClaimAsync(string key, ETag etag, CancellationToken ct = default)
        {
            if (LoseClaim || !_items.TryGetValue(key, out var current) || current.ETag != etag)
                return Task.FromResult(false);

            _items.Remove(key);
            Claims++;
            return Task.FromResult(true);
        }

        public Task WriteResolutionAsync(string key, string proposalId, ApprovalResolution resolution,
            CancellationToken ct = default)
        {
            _markers[(key, proposalId)] = resolution;
            return Task.CompletedTask;
        }

        public Task<ApprovalResolution?> ReadResolutionAsync(string key, string? proposalId, CancellationToken ct = default) =>
            Task.FromResult(proposalId is null ? null : _markers.GetValueOrDefault((key, proposalId)));
    }

    private sealed class TestDirectory(bool member) : ICallerDirectory
    {
        public Task<DirectoryUser?> GetUserAsync(Guid objectId, CancellationToken ct) =>
            Task.FromResult<DirectoryUser?>(new(objectId.ToString(), "Requester", "user" + "@" + "example.invalid", null, true,
                member ? "Member" : "Guest"));

        public Task<bool> IsMemberOfGroupAsync(Guid objectId, Guid groupId, CancellationToken ct) =>
            throw new InvalidOperationException("Unexpected group lookup.");
    }

    private sealed class TestAdapter() : AdapterWithErrorHandler(
        new RestChannelServiceClientFactory(new ConfigurationBuilder().Build(), new TestHttpClientFactory(null!),
            new ConfigurationConnections(new Dictionary<string, IAccessTokenProvider>(), [])),
        NullLogger<AdapterWithErrorHandler>.Instance, NullLogger<ChannelServiceAdapterBase>.Instance)
    {
        public bool FailUpdate { get; init; }
        public string? UpdatedId { get; private set; }
        public List<string> Messages { get; } = [];

        public override Task<ResourceResponse[]> SendActivitiesAsync(ITurnContext context, IActivity[] activities, CancellationToken ct)
        {
            Messages.AddRange(activities.OfType<IMessageActivity>().Select(message => message.Text).OfType<string>());
            return Task.FromResult(activities.Select(_ => new ResourceResponse { Id = "sent" }).ToArray());
        }

        public override Task<ResourceResponse> UpdateActivityAsync(ITurnContext context, IActivity activity, CancellationToken ct)
        {
            UpdatedId = activity.Id;
            return FailUpdate
                ? Task.FromException<ResourceResponse>(new HttpRequestException("Test update failure."))
                : Task.FromResult(new ResourceResponse { Id = activity.Id });
        }
    }

    private sealed class TestHttpClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private sealed class TestCredential : Azure.Core.TokenCredential
    {
        public override Azure.Core.AccessToken GetToken(Azure.Core.TokenRequestContext requestContext, CancellationToken ct) =>
            new("test-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(Azure.Core.TokenRequestContext requestContext,
            CancellationToken ct) => ValueTask.FromResult(GetToken(requestContext, ct));
    }

    private sealed class ModelHandler : HttpMessageHandler
    {
        public bool PrepareResumeWithRateLimit { get; set; }
        public int ModelRequests { get; private set; }
        public List<string> HuntingQueries { get; } = [];
        public List<JsonElement> Inputs { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            const string answer = """{"id":"test","object":"response","created_at":0,"model":"test","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Model answer","annotations":[]}]}]}""";
            if (request.RequestUri!.Host == "graph.example.invalid")
            {
                using var payload = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                HuntingQueries.Add(payload.RootElement.GetProperty("Query").GetString()!);
                return Reply(System.Net.HttpStatusCode.OK, """{"schema":[],"results":[]}""");
            }

            ModelRequests++;
            using var modelRequest = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
            Inputs.Add(modelRequest.RootElement.GetProperty("input").Clone());
            if (!PrepareResumeWithRateLimit)
                return Reply(System.Net.HttpStatusCode.OK, answer);
            return ModelRequests switch
            {
                1 => Reply(System.Net.HttpStatusCode.OK,
                    """{"id":"test","object":"response","created_at":0,"model":"test","status":"completed","output":[{"type":"reasoning","id":"rs_test","status":"completed","summary":[],"encrypted_content":"opaque"},{"type":"function_call","call_id":"later-tool","name":"unknown_test_tool","arguments":"{}"}]}"""),
                2 => Reply(System.Net.HttpStatusCode.TooManyRequests, """{"error":{"message":"Test 429"}}"""),
                _ => Reply(System.Net.HttpStatusCode.OK, answer)
            };
        }

        private static HttpResponseMessage Reply(System.Net.HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    internal sealed class TestMemory : IConversationMemoryStore
    {
        public Guid Generation { get; } = Guid.NewGuid();
        public IReadOnlyList<ConversationTurn> EarlierTurns { get; set; } = [];
        public List<ConversationTurn> Saved { get; } = [];
        public Guid? LastAppendGeneration { get; private set; }
        public int Loads { get; private set; }
        public int Clears { get; private set; }
        public Exception? LoadFailure { get; set; }
        public Exception? ClearFailure { get; set; }
        public Func<CancellationToken, Task>? BeforeAppend { get; set; }

        public Task<ConversationMemory> LoadAsync(string key, CancellationToken ct)
        {
            Loads++;
            return LoadFailure is { } failure ? Task.FromException<ConversationMemory>(failure)
                : Task.FromResult(new ConversationMemory(Generation, EarlierTurns));
        }

        public async Task AppendAsync(string key, Guid generation, ConversationTurn turn, CancellationToken ct)
        {
            if (BeforeAppend is { } before)
                await before(ct);
            LastAppendGeneration = generation;
            Saved.Add(turn);
        }

        public Task ClearAsync(string key, CancellationToken ct)
        {
            Clears++;
            return ClearFailure is { } failure ? Task.FromException(failure) : Task.CompletedTask;
        }
    }
}
#pragma warning restore OPENAI001

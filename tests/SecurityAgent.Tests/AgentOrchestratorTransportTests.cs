using Azure.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.ClientModel;
using System.ClientModel.Primitives;
using System.Net;
using System.Text;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

#pragma warning disable OPENAI001
public class AgentOrchestratorTransportTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string BusyMessage = "The AI service is busy right now. Please try again in a minute.";
    private const string ErrorBodySentinel = "test-rate-limit-body-sentinel";
    private const string ToolCompletionUsage =
        """{"input_tokens":20,"input_tokens_details":{"cached_tokens":11},"output_tokens":12,"total_tokens":32,"output_tokens_details":{"reasoning_tokens":5}}""";

    private const string ReasoningItem = """
        {"type":"reasoning","id":"rs_test","status":"completed","summary":[{"type":"summary_text","text":"A summary"}],"encrypted_content":"test-opaque"}
        """;

    [Theory]
    [InlineData("test-only", "Bearer test-only", false)]
    [InlineData(" ", "Bearer test-entra-token", true)]
    public async Task ChoosesAuthenticationAndPreservesTheV1Endpoint(string key, string header, bool useEntra)
    {
        using var handler = new CannedChatHandler(Answer("Final answer"));
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();
        var config = CreateConfiguration();
        config.ManagedIdentityClientId = Guid.NewGuid().ToString();
        config.OpenAiApiKey = key;
        config.OpenAiTokenScope = "https://token.example.invalid/.default";
        var credential = new RecordingCredential();

        await CreateAgent(client, config, logger, credential: credential).RunAgentAsync("Question", "test-conversation", null, Ct);

        var request = Assert.Single(handler.Requests);
        Assert.Equal(header, request.Authorization);
        Assert.Equal("https://example.invalid/openai/v1/responses", request.Uri.AbsoluteUri);
        Assert.Equal(useEntra ? new[] { config.OpenAiTokenScope } : [], credential.Scopes);
        Assert.Contains(logger.Entries, entry => entry.Message.Contains(
            useEntra ? "OpenAI auth: entra" : "OpenAI auth: api-key",
            StringComparison.Ordinal));
    }

    private static string ProposalCall(string query) => Call("call_proposal", "propose_advanced_hunting_query",
        JsonSerializer.Serialize(new { kql_query = query, explanation = "Return a constant", estimated_scope = "One row" }));

    [Theory]
    [InlineData("incomplete", "max_output_tokens")]
    [InlineData("incomplete", "content_filter")]
    [InlineData("failed", null)]
    [InlineData("cancelled", null)]
    [InlineData("queued", null)]
    [InlineData("in_progress", null)]
    [InlineData("completed", null)]
    public async Task NonNormalStatusOrRefusalNeverDispatchesTools(string status, string? reason)
    {
        const string refusal = """{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"refusal-log-sentinel"}]}""";
        var items = status == "completed" ? ProposalCall("print 1") + "," + refusal : ProposalCall("print 1");
        var details = reason is null ? "null" : JsonSerializer.Serialize(new { reason });
        using var handler = new CannedChatHandler(Completion(items, status, incompleteDetails: details));
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();

        var result = await CreateAgent(client, CreateConfiguration(), logger).RunAgentAsync("Question", "conversation", null, Ct);

        Assert.StartsWith("I couldn't produce an answer", result.Message);
        Assert.False(result.IsAnswer);
        Assert.Null(result.Pending);
        Assert.Single(handler.Requests);
        AssertSummary(logger, "no-answer", iterations: 1, completions: 1, input: 0, output: 0, reasoning: null);
        Assert.DoesNotContain(logger.Entries, entry => entry.Message.StartsWith("Tool call:", StringComparison.Ordinal));
        if (reason is not null)
        {
            var warning = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning);
            Assert.Equal(reason, warning.Values["Reason"]);
            Assert.Single(warning.Values.Keys, key => key != "{OriginalFormat}");
        }
        else if (status != "completed")
            Assert.Single(logger.Warnings);
        Assert.All(logger.Entries, entry => Assert.DoesNotContain("refusal-log-sentinel", entry.Message));
    }

    [Fact]
    public async Task MemoryQuestionAndAnswerAreSentWithoutEnteringLogs()
    {
        const string question = "question-privacy-sentinel";
        const string answer = "answer-privacy-sentinel";
        const string current = "current-question-privacy-sentinel";
        var asked = new DateTimeOffset(2026, 1, 3, 10, 20, 0, TimeSpan.Zero);
        var config = CreateConfiguration();
        var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
        using var handler = new CannedChatHandler(Answer(answer));
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();
        var result = await CreateAgent(client, config, logger).RunAgentAsync(current, "test-conversation", null, Ct, null,
            [new ConversationTurn(question, answer, asked)]);
        Assert.True(result.IsAnswer);

        var input = Assert.Single(handler.Requests).Body.GetProperty("input");
        Assert.Equal($"[Earlier question, asked {profile.FormatLocal(asked.UtcDateTime)}] {question}",
            input[0].GetProperty("content")[0].GetProperty("text").GetString());
        Assert.Equal(answer, input[1].GetProperty("content")[0].GetProperty("text").GetString());
        Assert.EndsWith(current, input[2].GetProperty("content")[0].GetProperty("text").GetString());
        var memoryLog = Assert.Single(logger.Entries, entry => entry.Message.StartsWith("Conversation memory:", StringComparison.Ordinal));
        Assert.Equal(1, memoryLog.Values["Turns"]);
        Assert.Equal(question.Length + answer.Length, memoryLog.Values["Chars"]);
        foreach (var sentinel in new[] { question, answer, current })
        {
            Assert.All(logger.Entries, entry =>
            {
                Assert.DoesNotContain(sentinel, entry.Message);
                Assert.All(entry.Values.Values, value => Assert.DoesNotContain(sentinel, value?.ToString() ?? ""));
            });
        }
    }

    [Theory]
    [InlineData(null, "", false)]
    [InlineData(0.1f, " None ", true)]
    [InlineData(null, "turbo", false)]
    public async Task SendsV1ResponsesRequestWithToolsAndConfiguredOptions(float? temperature, string reasoningEffort, bool includeOptions)
    {
        using var handler = new CannedChatHandler(Answer("Final answer"));
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();
        var config = CreateConfiguration();
        config.Temperature = temperature;
        config.ReasoningEffort = reasoningEffort;
        var agent = CreateAgent(client, config, logger);

        var result = await agent.RunAgentAsync("Question", "test-conversation", null, Ct);

        Assert.Equal("Final answer", result.Message);
        Assert.True(result.IsAnswer);
        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("https://example.invalid/openai/v1/responses", request.Uri.AbsoluteUri);
        Assert.Equal(config.DeploymentName, request.Body.GetProperty("model").GetString());
        Assert.False(request.Body.GetProperty("store").GetBoolean());
        Assert.False(request.Body.TryGetProperty("parallel_tool_calls", out _));
        Assert.Equal("reasoning.encrypted_content", Assert.Single(request.Body.GetProperty("include").EnumerateArray()).GetString());
        Assert.Contains("You are a security operations assistant", request.Body.GetProperty("instructions").GetString());
        Assert.False(request.Body.TryGetProperty("previous_response_id", out _));
        Assert.Equal("user", Assert.Single(request.Body.GetProperty("input").EnumerateArray()).GetProperty("role").GetString());
        var tools = new ToolDefinitionService().GetAllTools();
        var wireTools = request.Body.GetProperty("tools").EnumerateArray().ToArray();
        Assert.Equal(tools.Count, wireTools.Length);
        foreach (var (tool, wire) in tools.Zip(wireTools))
        {
            Assert.Equal(tool.FunctionName, wire.GetProperty("name").GetString());
            Assert.Equal(tool.FunctionDescription, wire.GetProperty("description").GetString());
            using var schema = JsonDocument.Parse(tool.FunctionParameters.ToMemory());
            Assert.True(JsonElement.DeepEquals(schema.RootElement, wire.GetProperty("parameters")));
            Assert.Equal(tool.FunctionSchemaIsStrict ?? false, wire.GetProperty("strict").GetBoolean());
        }
        Assert.Equal(includeOptions, request.Body.TryGetProperty("temperature", out var temperatureOption));
        Assert.Equal(includeOptions, request.Body.TryGetProperty("reasoning", out var effortOption));
        if (includeOptions)
        {
            Assert.Equal(0.1f, temperatureOption.GetSingle());
            Assert.Equal("none", effortOption.GetProperty("effort").GetString());
        }

        if (reasoningEffort == "turbo")
            Assert.Equal("Ignoring unrecognized reasoning effort.", Assert.Single(logger.Warnings));
        else
            Assert.Empty(logger.Warnings);
        AssertSummary(logger, "answer", iterations: 1, completions: 1, input: 0, output: 0, reasoning: null);
    }

    [Theory]
    [InlineData("{}", null, "{}", 0)]
    [InlineData("""{"reasoning_tokens":0}""", 0, """{"cached_tokens":0}""", 0)]
    [InlineData("""{"reasoning_tokens":5}""", 5, """{"cached_tokens":7}""", 7)]
    public async Task ReturnsFallbackWithoutTextAndLogsReportedUsage(string tokenDetails, int? reasoning,
        string inputDetails, int cached)
    {
        using var handler = new CannedChatHandler(Completion("",
            usage: $$"""{"input_tokens":14,"input_tokens_details":{{inputDetails}},"output_tokens":4,"total_tokens":18,"output_tokens_details":{{tokenDetails}} }"""));
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();

        var result = await CreateAgent(client, CreateConfiguration(), logger).RunAgentAsync("Question", "test-conversation", null, Ct);

        Assert.Equal("I couldn't produce an answer this time. Please try again or rephrase your question.", result.Message);
        Assert.False(result.AwaitingApproval);
        Assert.False(result.IsAnswer);
        Assert.Null(result.Pending);
        Assert.Contains("no answer text", Assert.Single(logger.Warnings));
        AssertSummary(logger, "no-answer", iterations: 1, completions: 1, input: 14, output: 4, reasoning, cached);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DefersProposalInOriginalToolCallOrder(bool invalidFirstProposal)
    {
        var firstTool = Call("call_first", invalidFirstProposal ? "propose_advanced_hunting_query" : "test_unknown_tool", "{}");
        var items = string.Join(',', ReasoningItem, firstTool, ProposalCall("print 1"), Call("call_skipped", "test_unknown_tool", "{}"));

        using var handler = new CannedChatHandler(Completion(items, usage: ToolCompletionUsage), Answer("Cancellation acknowledged."));
        using var client = new HttpClient(handler);
        var agent = CreateAgent(client, CreateConfiguration(), new RecordingLogger());
        var paused = await agent.RunAgentAsync("Question", "test-conversation", null, Ct);
        Assert.Single(handler.Requests);
        Assert.True(paused.AwaitingApproval);
        var pending = Assert.IsType<PendingApproval>(paused.Pending);
        Assert.Equal("print 1", pending.Kql);
        pending.History = ChatHistorySerializerTests.RoundTrip(pending.History);

        var answer = await agent.ResumeAfterApprovalAsync(pending, false, null, Ct);
        Assert.Equal("Cancellation acknowledged.", answer.Message);
        Assert.False(answer.IsAnswer);
        var messages = handler.Requests[1].Body.GetProperty("input").EnumerateArray().ToArray();
        Assert.Equal(["message", "reasoning", "function_call", "function_call", "function_call", "function_call_output",
            "function_call_output", "function_call_output"], messages.Select(ItemType));
        using var original = JsonDocument.Parse(ReasoningItem);
        Assert.True(JsonElement.DeepEquals(original.RootElement, messages[1]));
        Assert.Equal(["call_first", "call_proposal", "call_skipped"], messages.Skip(2).Take(3).Select(CallId));
        Assert.Equal(["call_first", "call_proposal", "call_skipped"],
            messages.Skip(5).Select(CallId));
        Assert.Contains(invalidFirstProposal ? "invalid_input" : "Unknown tool",
            messages[5].GetProperty("output").GetString());
        Assert.Contains("cancelled", messages[6].GetProperty("output").GetString());
        Assert.Contains("not_run", messages[7].GetProperty("output").GetString());
    }

    [Fact]
    public async Task InvalidHuntingProposalReturnsDiagnosticsAndContinuesTheTurn()
    {
        const string missingCiphertext = """{"type":"reasoning","id":"rs_drop","summary":[]}""";
        var items = string.Join(',', ReasoningItem, missingCiphertext, MessageItem("Checking"), ProposalCall("print ("),
            Call("call_skipped", "test_unknown_tool", "{}"));
        using var handler = new CannedChatHandler(Completion(items, usage: ToolCompletionUsage),
            Answer("The query needs correction."));
        using var client = new HttpClient(handler);
        var result = await CreateAgent(client, CreateConfiguration(), new RecordingLogger()).RunAgentAsync("Question", "test-conversation", null, Ct);

        Assert.False(result.AwaitingApproval);
        Assert.True(result.IsAnswer);
        Assert.Equal("The query needs correction.", result.Message);
        var replay = handler.Requests[1].Body.GetProperty("input").EnumerateArray().ToArray();
        Assert.Equal(["message", "reasoning", "message", "function_call", "function_call", "function_call_output",
            "function_call_output"], replay.Select(ItemType));
        using var original = JsonDocument.Parse(ReasoningItem);
        Assert.True(JsonElement.DeepEquals(original.RootElement, replay[1]));
        var toolMessages = replay.Skip(5).ToArray();
        Assert.Equal(["call_proposal", "call_skipped"], toolMessages.Select(CallId));
        using var proposal = JsonDocument.Parse(toolMessages[0].GetProperty("output").GetString()!);
        Assert.Equal("invalid_query", proposal.RootElement.GetProperty("status").GetString());
        Assert.NotEmpty(proposal.RootElement.GetProperty("diagnostics").EnumerateArray());
        Assert.DoesNotContain("waiting for approval", toolMessages[1].GetProperty("output").GetString());
    }

    [Theory]
    [InlineData(false, false, true)]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, true)]
    public async Task DeferredToolsShareOneSlotAndReplayOutputsInOrder(bool huntingFirst, bool invalidHunting, bool approve)
    {
        using var logs = new LongTermLogTests.Fixture(lake: true);
        var longTerm = Call("call_long_term", LogAnalyticsQueryService.ProposalTool,
            LongTermLogTests.Arguments("AuditLogs", "| count", 36));
        var hunting = ProposalCall(invalidHunting ? "print (" : "print 1");
        var items = huntingFirst ? $"{hunting},{longTerm}" : $"{longTerm},{hunting}";
        using var handler = new CannedChatHandler(Completion(items), Answer("Decision acknowledged."));
        using var client = new HttpClient(handler);
        var agent = CreateAgent(client, CreateConfiguration(), new RecordingLogger(), longTerm: logs);

        var paused = await agent.RunAgentAsync("Question", "test-conversation", null, Ct);
        var pending = Assert.IsType<PendingApproval>(paused.Pending);
        var longTermWon = !huntingFirst || invalidHunting;
        Assert.Equal(longTermWon ? PendingApproval.LongTermTarget : PendingApproval.HuntingTarget, pending.Target);
        Assert.Equal(longTermWon ? 2 : 0, logs.Requests.Count);
        pending.History = ChatHistorySerializerTests.RoundTrip(pending.History);
        var answer = await agent.ResumeAfterApprovalAsync(pending, approve, null, Ct);

        Assert.Equal("Decision acknowledged.", answer.Message);
        var outputs = handler.Requests[1].Body.GetProperty("input").EnumerateArray()
            .Where(item => ItemType(item) == "function_call_output").ToArray();
        Assert.Equal(huntingFirst ? ["call_proposal", "call_long_term"] : new[] { "call_long_term", "call_proposal" },
            outputs.Select(CallId));
        var deferred = Assert.Single(outputs, item => CallId(item) == pending.ToolCallId);
        Assert.Contains(approve ? "long_term_logs" : "cancelled", deferred.GetProperty("output").GetString());
        var sibling = Assert.Single(outputs, item => CallId(item) != pending.ToolCallId);
        Assert.Contains(invalidHunting ? "invalid_query" : "Another query is awaiting approval",
            sibling.GetProperty("output").GetString());
        if (approve)
        {
            Assert.Equal(3, logs.Requests.Count);
            Assert.Equal(pending.Kql, logs.Requests[2].Query);
            Assert.Equal(FormattableString.Invariant($"?timespan={pending.WindowStartUtc!.Value.UtcDateTime:O}/{pending.WindowEndUtc!.Value.UtcDateTime:O}"),
                Uri.UnescapeDataString(logs.Requests[2].Uri.Query));
        }
        else
        {
            Assert.Equal(longTermWon ? 2 : 0, logs.Requests.Count);
        }
    }

    [Theory]
    [InlineData("target")]
    [InlineData("function")]
    [InlineData("window")]
    [InlineData("workspace")]
    [InlineData("table")]
    [InlineData("disabled")]
    public async Task StaleLongTermApprovalExpiresWithoutExecuting(string reason)
    {
        using var logs = new LongTermLogTests.Fixture();
        using var handler = new CannedChatHandler(Completion(Call("call_long_term", LogAnalyticsQueryService.ProposalTool,
            LongTermLogTests.Arguments("AuditLogs", "| count", 24))));
        using var client = new HttpClient(handler);
        var config = CreateConfiguration();
        var agent = CreateAgent(client, config, new RecordingLogger(), longTerm: logs);
        var pending = Assert.IsType<PendingApproval>((await agent.RunAgentAsync("Question", "conversation", null, Ct)).Pending);
        switch (reason)
        {
            case "target": pending.Target = "unknown"; break;
            case "function": pending.Target = PendingApproval.HuntingTarget; break;
            case "window": pending.WindowEndUtc = null; break;
            case "workspace": pending.WorkspaceId = Guid.NewGuid(); break;
            case "table": pending.Table = "OtherTable"; break;
            case "disabled": agent = CreateAgent(client, config, new RecordingLogger()); break;
        }

        var expired = await agent.ResumeAfterApprovalAsync(pending, true, null, Ct);
        Assert.Equal(AgentOrchestrator.ExpiredApproval, expired.Message);
        Assert.False(expired.AwaitingApproval);
        Assert.Single(handler.Requests);
        Assert.Equal(2, logs.Requests.Count);
    }

    [Fact]
    public async Task LogsIterationLimitWhenNoLoopPassIsAllowed()
    {
        using var handler = new CannedChatHandler();
        using var client = new HttpClient(handler);
        var config = CreateConfiguration();
        config.MaxAgentIterations = 0;
        var logger = new RecordingLogger();

        var result = await CreateAgent(client, config, logger).RunAgentAsync("Question", "test-conversation", null, Ct);

        Assert.Contains("allowed steps", result.Message);
        Assert.Empty(handler.Requests);
        AssertSummary(logger, "iteration-limit", iterations: 0, completions: 0, input: 0, output: 0, reasoning: null);
    }

    [Theory]
    [InlineData("1500", "2", "1500 ms", "250", "0", "250", "0")]
    [InlineData(null, "7", "7 s", null, null, "(not given)", "(not given)")]
    [InlineData(null, null, "(not given)", null, null, "(not given)", "(not given)")]
    [InlineData(null, "soon", "(not given)", "unknown", "unknown", "(not given)", "(not given)")]
    [InlineData("soon", "7", "7 s", null, null, "(not given)", "(not given)")]
    public async Task HandlesRateLimitBeforeFirstCompletion(string? retryAfterMs, string? retryAfter,
        string expectedRetryAfter, string? remainingTokens, string? remainingRequests,
        string expectedRemainingTokens, string expectedRemainingRequests)
    {
        using var handler = new CannedChatHandler(RateLimited(
            ("retry-after-ms", retryAfterMs), ("retry-after", retryAfter),
            ("x-ratelimit-remaining-tokens", remainingTokens), ("x-ratelimit-remaining-requests", remainingRequests)));
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();

        var result = await CreateAgent(client, CreateConfiguration(), logger, new ClientRetryPolicy(0))
            .RunAgentAsync("Question", "test-conversation", null, Ct);

        Assert.Single(handler.Requests);
        Assert.Equal(BusyMessage, result.Message);
        Assert.True(result.RetryableFailure);
        Assert.False(result.AwaitingApproval);
        Assert.Null(result.Pending);
        var warning = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Null(warning.Exception);
        Assert.Equal("example-deployment", warning.Values["Deployment"]);
        Assert.Equal(expectedRetryAfter, warning.Values["RetryAfter"]);
        Assert.Equal(expectedRemainingTokens, warning.Values["RemainingTokens"]);
        Assert.Equal(expectedRemainingRequests, warning.Values["RemainingRequests"]);
        Assert.Equal(
            $"Model service rate-limited the request: deployment example-deployment, retry after {expectedRetryAfter}, remaining tokens {expectedRemainingTokens}, remaining requests {expectedRemainingRequests}",
            warning.Message);
        AssertSummary(logger, "rate-limited", iterations: 1, completions: 0, input: 0, output: 0, reasoning: null);

        Assert.DoesNotContain(ErrorBodySentinel, result.Message);
        Assert.All(logger.Entries, entry =>
        {
            Assert.DoesNotContain(ErrorBodySentinel, entry.Message);
            Assert.DoesNotContain(ErrorBodySentinel, entry.Exception?.ToString() ?? "");
            Assert.All(entry.Values.Values, value => Assert.DoesNotContain(ErrorBodySentinel, value?.ToString() ?? ""));
        });
    }

    [Fact]
    public async Task RateLimitAfterOrdinaryToolPreventsApprovalRetry()
    {
        // The report tool runs its recipient check locally and exits before calling any service.
        var reportCall = Call("call_report", "generate_security_report", """{"report_type":"devices","email_to_self":true}""");
        using var handler = new CannedChatHandler(Completion(reportCall, usage: ToolCompletionUsage), RateLimited());
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();

        var result = await CreateAgent(client, CreateConfiguration(), logger, new ClientRetryPolicy(0))
            .RunAgentAsync("Question", "test-conversation", null, Ct);

        Assert.Equal(2, handler.Requests.Count);
        var toolMessage = Assert.Single(handler.Requests[1].Body.GetProperty("input").EnumerateArray(),
            message => ItemType(message) == "function_call_output");
        Assert.Equal("call_report", CallId(toolMessage));
        using var toolResult = JsonDocument.Parse(toolMessage.GetProperty("output").GetString()!);
        Assert.Equal("The current user's e-mail address is not available. Ask the user for an address.",
            toolResult.RootElement.GetProperty("error").GetString());
        Assert.Equal("The AI service became busy before I could finish. Please ask again in a minute.", result.Message);
        Assert.False(result.RetryableFailure);
        Assert.False(result.AwaitingApproval);
        Assert.Null(result.Pending);
        Assert.Single(logger.Warnings);
        AssertSummary(logger, "rate-limited", iterations: 2, completions: 1, input: 20, output: 12, reasoning: 5, cached: 11);
    }

    [Fact]
    public async Task PropagatesOtherModelErrors()
    {
        using var handler = new CannedChatHandler(new CannedResponse(HttpStatusCode.BadRequest, """{"error":{"message":"Bad request"}}"""));
        using var client = new HttpClient(handler);
        var logger = new RecordingLogger();
        var agent = CreateAgent(client, CreateConfiguration(), logger, new ClientRetryPolicy(0));

        var exception = await Assert.ThrowsAsync<ClientResultException>(() => agent.RunAgentAsync("Question", "test-conversation", null, Ct));

        Assert.Equal(400, exception.Status);
        Assert.Empty(logger.Warnings);
        Assert.Empty(logger.Summaries);
    }

    private static AgentConfiguration CreateConfiguration() => new()
    {
        OpenAiEndpoint = "https://example.invalid/openai/",
        OpenAiApiKey = string.Concat("test", "-only"),
        DeploymentName = "example-deployment"
    };

    private static AgentOrchestrator CreateAgent(HttpClient client, AgentConfiguration config, RecordingLogger logger,
        ClientRetryPolicy? retryPolicy = null, TokenCredential? credential = null, LongTermLogTests.Fixture? longTerm = null)
    {
        // These tests only exercise tool paths that require no service dependencies.
        var toolExecution = longTerm?.Tools ?? new ToolExecutionService(null!, null!, null!, null!, null!, null!, null!, null!, null!,
            NullLogger<ToolExecutionService>.Instance);
        var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
        return new AgentOrchestrator(new ToolDefinitionService(longTerm?.Service), toolExecution, config, profile, logger,
            new HttpClientPipelineTransport(client), retryPolicy, credential);
    }

    private static string Answer(string text) => Completion(MessageItem(text));

    private static string MessageItem(string text) => $$"""
        {"type":"message","role":"assistant","content":[{"type":"output_text","text":{{JsonSerializer.Serialize(text)}},"annotations":[]}]}
        """;

    private static string Call(string id, string name, string arguments) => JsonSerializer.Serialize(new
    {
        type = "function_call", id = "fc_" + id, call_id = id, name, arguments, status = "completed"
    });

    private static string? ItemType(JsonElement item) => item.GetProperty("type").GetString();

    private static string? CallId(JsonElement item) => item.GetProperty("call_id").GetString();

    private static string Completion(string items, string status = "completed", string usage = "null",
        string incompleteDetails = "null") => $$"""
        {
          "id": "test-completion",
          "object": "response",
          "created_at": 0,
          "model": "example-deployment",
          "status":"{{status}}",
          "incomplete_details": {{incompleteDetails}},
          "output": [{{items}}],
          "usage": {{usage}}
        }
        """;

    private static void AssertSummary(RecordingLogger logger, string outcome, int iterations, int completions,
        int input, int output, int? reasoning, int cached = 0)
    {
        var summary = Assert.Single(logger.Summaries);
        Assert.Equal(outcome, summary["Outcome"]);
        Assert.Equal(iterations, summary["Iterations"]);
        Assert.Equal(completions, summary["Completions"]);
        Assert.Equal(input, summary["InputTokens"]);
        Assert.Equal(cached, summary["CachedTokens"]);
        Assert.Equal(output, summary["OutputTokens"]);
        Assert.Equal(reasoning, summary["ReasoningTokens"]);
        Assert.Equal("example-deployment", summary["Deployment"]);
    }

    private static CannedResponse RateLimited(params (string Name, string? Value)[] headers) =>
        new(HttpStatusCode.TooManyRequests, JsonSerializer.Serialize(new { error = new { message = ErrorBodySentinel } }),
            headers);

    private sealed record CannedResponse(HttpStatusCode Status, string Body,
        (string Name, string? Value)[]? Headers = null)
    {
        public static implicit operator CannedResponse(string body) => new(HttpStatusCode.OK, body);
    }

    private sealed class CannedChatHandler(params CannedResponse[] responses) : HttpMessageHandler
    {
        public List<(HttpMethod Method, Uri Uri, JsonElement Body, string? Authorization)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
            var response = responses[Requests.Count];
            Requests.Add((request.Method, request.RequestUri!, body.RootElement.Clone(),
                request.Headers.Authorization?.ToString()));
            var message = new HttpResponseMessage(response.Status)
            {
                Content = new StringContent(response.Body, Encoding.UTF8, "application/json")
            };
            foreach (var (name, value) in response.Headers ?? [])
            {
                if (value is not null)
                    message.Headers.TryAddWithoutValidation(name, value);
            }
            return message;
        }
    }

    private sealed class RecordingCredential : TokenCredential
    {
        public List<string> Scopes { get; } = [];

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Scopes.Add(Assert.Single(requestContext.Scopes));
            return new AccessToken("test-entra-token", DateTimeOffset.UtcNow.AddHours(1));
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext,
            CancellationToken cancellationToken) => ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed record LogEntry(LogLevel Level, string Message, IReadOnlyDictionary<string, object?> Values,
        Exception? Exception);

    private sealed class RecordingLogger : ILogger<AgentOrchestrator>
    {
        public List<LogEntry> Entries { get; } = [];
        public IEnumerable<IReadOnlyDictionary<string, object?>> Summaries => Entries
            .Where(entry => entry.Level == LogLevel.Information && entry.Message.StartsWith("Agent run finished:", StringComparison.Ordinal))
            .Select(entry => entry.Values);
        public IEnumerable<string> Warnings => Entries.Where(entry => entry.Level == LogLevel.Warning)
            .Select(entry => entry.Message);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var values = state is IEnumerable<KeyValuePair<string, object?>> structured
                ? structured.ToDictionary()
                : new Dictionary<string, object?>();
            Entries.Add(new LogEntry(logLevel, formatter(state, exception), values, exception));
        }
    }
}
#pragma warning restore OPENAI001

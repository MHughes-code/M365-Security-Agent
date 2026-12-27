using System.Collections.Concurrent;
using System.ClientModel.Primitives;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Azure.Core;
using Microsoft.Agents.Authentication;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Builder.Compat;
using Microsoft.Agents.Core.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using OpenAI.Responses;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Functions;
using SecurityAgent.Models;
using SecurityAgent.Services;
using Xunit;
using static SecurityAgent.Tests.BotMessagesFunctionTests;

namespace SecurityAgent.Tests;

public sealed class BotTurnBudgetTests
{
    [Fact]
    public async Task BotAndHttpAgentFailureLogsKeepOnlySafeDetails()
    {
        const string body = $$$$$$$$"""{"error":{"code":"Model.ReportRejected","message":"Private.xlsx, user{{{{{{{{"@"}}}}}}}}external.test, https://example.test/private"}}""";
        using var fixture = new Fixture();
        fixture.Http.Model = (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest)
            { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        const string text = "Find my Private.xlsx and user" + "@" + "external.test";
        await fixture.RunAsync(Ct, text).WaitAsync(Watchdog, Ct);
        var message = Assert.Single(fixture.BotLog.Entries, entry => entry.Message.StartsWith("Teams message from", StringComparison.Ordinal));
        Assert.Contains($"length {text.Length}", message.Message);
        Assert.Contains("test-conversation", message.Message);
        Assert.Contains(CallerId, message.Message);
        var agentStart = Assert.Single(fixture.AgentLog.Entries, entry => entry.Message.StartsWith("Agent started", StringComparison.Ordinal));
        Assert.Contains($"length {text.Length}", agentStart.Message);
        Assert.DoesNotContain(text, agentStart.Message);
        var botFailure = Assert.Single(fixture.BotLog.Entries, entry => entry.Level == LogLevel.Error);
        Assert.Contains("ClientResultException", botFailure.Message);
        Assert.Contains("status 400", botFailure.Message);
        Assert.Contains("Model.ReportRejected", botFailure.Message);
        Assert.Null(botFailure.Exception);
        Assert.DoesNotContain("Private.xlsx", message.Message + botFailure.Message);
        Assert.DoesNotContain("user" + "@" + "external.test", message.Message + botFailure.Message);
        Assert.DoesNotContain("https://example.test/private", botFailure.Message);

        var logger = new CleanupLogger<SecurityAgentFunction>();
        var function = new SecurityAgentFunction(fixture.Agent, fixture.Store, logger);
        var context = new DefaultHttpContext { RequestAborted = Ct };
        context.Request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new { question = text }));
        var response = Assert.IsType<ObjectResult>(await function.Run(context.Request));
        Assert.Equal(500, response.StatusCode);
        var httpFailure = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Error);
        Assert.Null(httpFailure.Exception);
        Assert.Contains("ClientResultException", httpFailure.Message);
        Assert.Contains("status 400", httpFailure.Message);
        Assert.DoesNotContain("Private.xlsx", httpFailure.Message);
    }

    [Fact]
    public async Task AdapterAndBotEndpointDoNotAttachDeliveryExceptions()
    {
        const string privateText = "Private.xlsx, user" + "@" + "external.test, https://example.test/private";
        using var fixture = new Fixture();
        fixture.Http.Connector = (activity, _) => activity.Type == "typing"
            ? Task.FromResult(ConnectorReply())
            : throw new HttpRequestException(privateText, null, HttpStatusCode.BadGateway);

        var response = Assert.IsType<ObjectResult>(await fixture.RunAsync(Ct).WaitAsync(Watchdog, Ct));
        Assert.Equal(500, response.StatusCode);
        var adapter = Assert.Single(fixture.AdapterLog.Entries, entry => entry.Level == LogLevel.Error);
        var endpoint = Assert.Single(fixture.FunctionLog.Entries, entry => entry.Level == LogLevel.Error);
        foreach (var entry in new[] { adapter, endpoint })
        {
            Assert.Null(entry.Exception);
            Assert.Contains("HttpRequestException", entry.Message);
            Assert.Contains("status 502", entry.Message);
            Assert.DoesNotContain("Private.xlsx", entry.Message);
            Assert.DoesNotContain("user" + "@" + "external.test", entry.Message);
            Assert.DoesNotContain("https://example.test/private", entry.Message);
        }
    }

    private const string CallerId = "20000000-0000-0000-0000-000000000003";
    private const string SlowMessage = "Working on it — this one is taking a little longer.";
    private const string Answer = "Model answer";
    private const string Question = "Private test question";
    private const string ReportUrl = "https://site.example.invalid/report.html";
    private static readonly TimeSpan Watchdog = TimeSpan.FromSeconds(10);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("  NEW TOPIC!!  ")]
    [InlineData("new CHAT.")]
    [InlineData("Start Over!")]
    [InlineData("reset")]
    [InlineData("Forget This Conversation!")]
    public async Task ResetPhrasesClearMemoryWithoutCallingModel(string message)
    {
        using var fixture = new Fixture();
        var result = await fixture.RunAsync(Ct, message);
        Assert.IsType<OkResult>(result);
        Assert.Equal(1, fixture.Memory.Clears);
        Assert.Equal(0, fixture.Memory.Loads);
        Assert.Equal(0, fixture.Http.ModelRequests);
        Assert.Equal("OK — starting fresh. I won't use our earlier messages in this chat.",
            Assert.Single(fixture.Http.Activities).Text);
    }

    [Theory]
    [InlineData("reset", "Chat memory is turned off, so there's nothing to clear.", 0)]
    [InlineData(Question, Answer, 1)]
    public async Task DisabledMemoryNeverTouchesItsStore(string message, string reply, int modelRequests)
    {
        using var fixture = new Fixture(memoryTurns: 0);
        Assert.IsType<OkResult>(await fixture.RunAsync(Ct, message));
        Assert.Equal(0, fixture.Memory.Clears);
        Assert.Equal(0, fixture.Memory.Loads);
        Assert.Empty(fixture.Memory.Saved);
        Assert.Equal(modelRequests, fixture.Http.ModelRequests);
        Assert.Contains(fixture.Http.Activities, activity => activity.Text == reply);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MemoryLoadOrResetFailureIsSafe(bool reset)
    {
        const string sentinel = "memory-exception-detail-sentinel";
        using var fixture = new Fixture();
        if (reset)
            fixture.Memory.ClearFailure = new JsonException(sentinel);
        else
            fixture.Memory.LoadFailure = new JsonException(sentinel);
        Assert.IsType<OkResult>(await fixture.RunAsync(Ct, reset ? "reset" : Question));

        Assert.Equal(reset ? 0 : 1, fixture.Http.ModelRequests);
        Assert.Empty(fixture.Memory.Saved);
        Assert.Contains(fixture.Http.Activities, activity => activity.Text == (reset
            ? "I couldn't clear our earlier messages right now. Please try again in a minute." : Answer));
        var warning = Assert.Single(fixture.BotLog.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal("Conversation memory operation failed: JsonException", warning.Message);
        Assert.Null(warning.Exception);
    }

    [Fact]
    public async Task NonAnswerDoesNotAppendMemory()
    {
        using var fixture = new Fixture();
        fixture.Http.Model = (_, _) => Task.FromResult(ModelCompletion());
        Assert.IsType<OkResult>(await fixture.RunAsync(Ct));
        Assert.Equal(1, fixture.Memory.Loads);
        Assert.Empty(fixture.Memory.Saved);
        Assert.Contains(fixture.Http.Activities, activity => activity.Text?.StartsWith("I couldn't produce an answer", StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task AppendDeadlineStartsAfterAllPartsAndDoesNotSendSecondReply()
    {
        using var fixture = new Fixture();
        string longAnswer = new('a', 4_100);
        fixture.Http.Model = (_, _) => Task.FromResult(Completion(longAnswer));
        var append = new PausedRequest();
        fixture.Memory.BeforeAppend = async ct =>
        {
            Assert.Equal(2, fixture.Http.Activities.Count(activity => activity.Type == "message"));
            await append.WaitAsync(ct);
        };
        var turn = fixture.RunAsync(Ct);
        await append.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(9);
        Assert.False(turn.IsCompleted);
        fixture.Clock.Advance(1);
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        Assert.Equal(2, fixture.Http.Activities.Count(activity => activity.Type == "message"));
        Assert.Contains(fixture.BotLog.Entries, entry => entry.Level == LogLevel.Warning && entry.Exception is null);
    }

    [Theory]
    [InlineData(null, 300, false)]
    [InlineData(29, 300, true)]
    [InlineData(30, 30, false)]
    [InlineData(int.MaxValue, 4_294_967, true)]
    public void TimeoutSettingIsValidated(int? configured, int expected, bool warning)
    {
        var config = new AgentConfiguration();
        if (configured is int seconds)
            config.BotTurnTimeoutSeconds = seconds;
        var logger = new CleanupLogger<OrganizationProfile>();
        Assert.Equal(expected, new OrganizationProfile(config, logger).BotTurnTimeoutSeconds);
        Assert.Equal(warning, logger.Entries.Any(entry => entry.Level == LogLevel.Warning &&
            entry.Message.Contains(nameof(AgentConfiguration.BotTurnTimeoutSeconds), StringComparison.Ordinal)));
    }

    [Fact]
    public async Task RealConnectorSendsAfterIncomingRequestClosesAndLogsOnce()
    {
        using var fixture = new Fixture();
        using var requestAbort = new CancellationTokenSource();
        var model = new PausedRequest();
        fixture.Http.Model = (_, ct) => model.WaitAsync(ct);
        var turn = fixture.RunAsync(requestAbort.Token);
        var modelToken = await model.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(2);
        requestAbort.Cancel();
        requestAbort.Cancel();
        Assert.False(modelToken.IsCancellationRequested);
        Assert.False(turn.IsCompleted);
        model.Release.TrySetResult(Completion());
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));

        Assert.Collection(fixture.Http.Activities, activity => Assert.Equal("typing", activity.Type), activity =>
        {
            Assert.Equal(Answer, activity.Text);
            Assert.Equal(HttpMethod.Post, activity.Method);
            Assert.EndsWith("/v3/conversations/test-conversation/activities/test-activity", activity.Path, StringComparison.Ordinal);
        });
        var log = Assert.Single(fixture.FunctionLog.Entries, entry => entry.Message.StartsWith("Channel closed", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, log.Level);
        Assert.Equal("Channel closed the bot request after 2 s; continuing the turn", log.Message);
        Assert.DoesNotContain(Question, log.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FastAgentSendsOnlyInitialTypingAndFinalAnswer()
    {
        using var fixture = new Fixture();
        var result = await fixture.RunAsync(Ct).WaitAsync(Watchdog, Ct);
        Assert.True(result is OkResult, string.Join("\n", fixture.FunctionLog.Entries.Select(entry => entry.Message)));
        fixture.Clock.Advance(20);
        Assert.Collection(fixture.Http.Activities, activity => Assert.Equal("typing", activity.Type),
            activity => Assert.Equal(Answer, activity.Text));
    }

    [Fact]
    public async Task SlowInitialTypingDoesNotBlockAnAgentAnswer()
    {
        using var fixture = new Fixture();
        var typing = new PausedRequest();
        fixture.Http.Connector = (activity, ct) => activity.Type == "typing"
            ? typing.WaitAsync(ct) : Task.FromResult(ConnectorReply());

        Assert.IsType<OkResult>(await fixture.RunAsync(Ct).WaitAsync(Watchdog, Ct));
        Assert.True((await typing.Started.Task.WaitAsync(Watchdog, Ct)).IsCancellationRequested);
        Assert.Collection(fixture.Http.Activities, activity => Assert.Equal("typing", activity.Type),
            activity => Assert.Equal(Answer, activity.Text));
    }

    [Fact]
    public async Task RequestAlreadyAbortedDoesNotStartATurnOrLogContinuation()
    {
        using var fixture = new Fixture();
        var token = new CancellationToken(canceled: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => fixture.RunAsync(token).WaitAsync(Watchdog, Ct));
        Assert.Empty(fixture.Http.Activities);
        Assert.Empty(fixture.FunctionLog.Entries);
    }

    [Fact]
    public async Task SlowAgentKeepsTypingAndReportsProgressOnceDespiteTypingFailures()
    {
        using var fixture = new Fixture();
        var model = new PausedRequest();
        fixture.Http.Model = (_, ct) => model.WaitAsync(ct);
        var typingAttempts = 0;
        fixture.Http.Connector = (activity, _) =>
        {
            if (activity.Type == "typing" && ++typingAttempts is 1 or 3)
                throw new HttpRequestException("Test typing failure");
            return Task.FromResult(ConnectorReply());
        };
        var turn = fixture.RunAsync(Ct);
        Assert.Equal("typing", (await fixture.Http.NextActivityAsync()).Type);
        await model.Started.Task.WaitAsync(Watchdog, Ct);
        await fixture.Clock.ProgressStarted.Task.WaitAsync(Watchdog, Ct);
        for (var tick = 1; tick <= 7; tick++)
        {
            fixture.Clock.Advance(3);
            if (tick == 5)
                Assert.Equal(SlowMessage, (await fixture.Http.NextActivityAsync()).Text);
            Assert.Equal("typing", (await fixture.Http.NextActivityAsync()).Type);
        }

        model.Release.TrySetResult(Completion());
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        fixture.Clock.Advance(6);
        Assert.Single(fixture.Http.Activities, activity => activity.Text == SlowMessage);
        Assert.Equal(Answer, fixture.Http.Activities.Last().Text);
        Assert.Equal(2, fixture.BotLog.Entries.Count(entry => entry.Level == LogLevel.Debug));
    }

    [Theory]
    [InlineData(30, "30 seconds", false)]
    [InlineData(300, "5 minutes", false)]
    [InlineData(30, "30 seconds", true)]
    public async Task BudgetTimeoutUsesFreshReplyAndNeverSendsGenericError(int budget, string limit, bool failReply)
    {
        using var fixture = new Fixture(budget);
        var model = new PausedRequest();
        fixture.Http.Model = (_, ct) => model.WaitAsync(ct);
        fixture.Http.Connector = (activity, ct) =>
        {
            if (activity.Text?.StartsWith("That took longer", StringComparison.Ordinal) == true)
            {
                Assert.True(ct.CanBeCanceled);
                Assert.False(ct.IsCancellationRequested);
                if (failReply)
                    throw new HttpRequestException("Test timeout reply failure");
            }
            return Task.FromResult(ConnectorReply());
        };
        var turn = fixture.RunAsync(Ct);
        var token = await model.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(budget - 1);
        Assert.False(token.IsCancellationRequested);
        fixture.Clock.Advance(1);
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        Assert.True(token.IsCancellationRequested);
        AssertTimeout(fixture, limit);
        Assert.Equal(failReply, fixture.BotLog.Entries.Any(entry => entry.Level == LogLevel.Warning &&
            entry.Message.StartsWith("Bot timeout reply failed", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task AuthorizationTimeoutLogsWithoutSendingAReply()
    {
        using var fixture = new Fixture();
        var authorizationStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Directory.Lookup = async ct =>
        {
            authorizationStarted.SetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
        };
        var turn = fixture.RunAsync(Ct);
        await authorizationStarted.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(30);
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        Assert.Empty(fixture.Http.Activities);
        Assert.Contains(fixture.BotLog.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Empty(fixture.AdapterLog.Entries);
    }

    [Fact]
    public async Task CompletedAnswerCanFinishDeliveryAfterAgentBudgetExpires()
    {
        using var fixture = new Fixture();
        var model = new PausedRequest();
        var delivery = new PausedRequest();
        fixture.Http.Model = (_, ct) => model.WaitAsync(ct);
        fixture.Http.Connector = (activity, ct) => activity.Text == Answer
            ? delivery.WaitAsync(ct) : Task.FromResult(ConnectorReply());
        var turn = fixture.RunAsync(Ct);
        await model.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(29);
        model.Release.TrySetResult(Completion());
        var deliveryToken = await delivery.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(1);
        Assert.False(deliveryToken.IsCancellationRequested);
        delivery.Release.TrySetResult(ConnectorReply());
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        Assert.Equal(Answer, fixture.Http.Activities.Last().Text);
    }

    [Fact]
    public async Task ApprovalResumeKeepsProgressAndLeavesClaimResolvedAtDeadline()
    {
        using var fixture = new Fixture();
        fixture.Store.Pending = ApprovalProposal();
        var model = new PausedRequest();
        fixture.Http.Model = (_, ct) => model.WaitAsync(ct);
        var turn = fixture.RunAsync(Ct, text: "yes");
        var card = await fixture.Http.NextActivityAsync();
        Assert.Equal(HttpMethod.Put, card.Method);
        Assert.EndsWith("/activities/approval-card", card.Path, StringComparison.Ordinal);
        Assert.Equal("typing", (await fixture.Http.NextActivityAsync()).Type);
        await model.Started.Task.WaitAsync(Watchdog, Ct);
        await fixture.Clock.ProgressStarted.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(15);
        Assert.Equal(SlowMessage, (await fixture.Http.NextActivityAsync()).Text);
        Assert.Equal("typing", (await fixture.Http.NextActivityAsync()).Type);
        fixture.Clock.Advance(15);
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        var timeout = AssertTimeout(fixture);
        Assert.EndsWith("The approved query may not have finished; ask again to see the results.", timeout, StringComparison.Ordinal);
        Assert.Null(fixture.Store.Pending);
        Assert.True(fixture.Store.Resolution?.Approved);
        Assert.Equal(0, fixture.Store.Saves);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BackgroundCardDistinguishesBudgetExpiryFromHostShutdown(bool stopping)
    {
        using var fixture = new Fixture();
        var proposal = ApprovalProposal();
        fixture.Store.Pending = proposal;
        var hunt = new PausedRequest();
        fixture.Http.Hunt = hunt.WaitAsync;
        var restart = "The service restarted before your query finished. Ask again to run it.";
        fixture.Http.Connector = (activity, ct) =>
        {
            if (activity.Text == restart)
            {
                Assert.True(ct.CanBeCanceled);
                Assert.False(ct.IsCancellationRequested);
            }
            return Task.FromResult(ConnectorReply());
        };

        Assert.IsType<OkResult>(await fixture.RunAsync(Ct, id: "submit", proposalId: proposal.ProposalId)
            .WaitAsync(Watchdog, Ct));
        var token = await hunt.Started.Task.WaitAsync(Watchdog, Ct);
        if (stopping)
            fixture.Lifetime.StopApplication();
        else
            fixture.Clock.Advance(30);

        await fixture.BackgroundLog.WaitForFinishAsync(Ct);
        Assert.True(token.IsCancellationRequested);
        if (stopping)
        {
            var message = Assert.Single(fixture.Http.Activities, activity => activity.Text is not null);
            Assert.Equal(restart, message.Text);
        }
        else
        {
            Assert.Contains("The approved query may not have finished", AssertTimeout(fixture));
        }
        Assert.DoesNotContain(fixture.BackgroundLog.Entries, entry => entry.Level >= LogLevel.Warning);
    }

    [Fact]
    public async Task DistinctCardClicksClaimRunAndResolveOnlyOnce()
    {
        using var fixture = new Fixture();
        var proposal = ApprovalProposal();
        fixture.Store.Pending = proposal;
        var peeks = 0;
        var bothRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Store.AfterPeek = ct =>
        {
            if (Interlocked.Increment(ref peeks) == 2)
                bothRead.TrySetResult();
            return bothRead.Task.WaitAsync(ct);
        };

        var acknowledgements = await Task.WhenAll(
            fixture.RunAsync(Ct, id: "submit-one", proposalId: proposal.ProposalId),
            fixture.RunAsync(Ct, id: "submit-two", proposalId: proposal.ProposalId)).WaitAsync(Watchdog, Ct);
        Assert.All(acknowledgements, result => Assert.IsType<OkResult>(result));
        await fixture.BackgroundLog.WaitForFinishAsync(Ct);
        await fixture.BackgroundLog.WaitForFinishAsync(Ct);

        Assert.Equal(2, peeks);
        Assert.Equal(1, fixture.Store.Claims);
        Assert.Equal(1, fixture.Http.HuntRequests);
        Assert.True(fixture.Store.Resolution?.Approved);
        var card = Assert.Single(fixture.Http.Activities, activity => activity.Method == HttpMethod.Put);
        Assert.EndsWith("/activities/submitted-card", card.Path, StringComparison.Ordinal);
        Assert.Single(fixture.Http.Activities, activity => activity.Text == Answer);
    }

    private static PendingApproval ApprovalProposal()
    {
        var proposal = BlobPendingApprovalStoreTests.Proposal();
        proposal.RequesterId = CallerId;
        proposal.CardActivityId = "approval-card";
        proposal.ToolCallId = "proposal-call";
#pragma warning disable OPENAI001
        proposal.History.Add(ResponseItem.CreateFunctionCallItem(proposal.ToolCallId,
            "propose_advanced_hunting_query", BinaryData.FromString("{}")));
#pragma warning restore OPENAI001
        return proposal;
    }

    [Fact]
    public async Task HttpApiStillCancelsModelRequestWhenCallerDisconnects()
    {
        using var fixture = new Fixture();
        using var abort = new CancellationTokenSource();
        var model = new PausedRequest();
        fixture.Http.Model = (_, ct) => model.WaitAsync(ct);
        var context = new DefaultHttpContext { RequestAborted = abort.Token };
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("""{"question":"test"}"""));
        var function = new SecurityAgentFunction(fixture.Agent, fixture.Store, NullLogger<SecurityAgentFunction>.Instance);
        var turn = function.Run(context.Request);
        var token = await model.Started.Task.WaitAsync(Watchdog, Ct);
        abort.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => turn.WaitAsync(Watchdog, Ct));
        Assert.True(token.IsCancellationRequested);
    }

    [Fact]
    public async Task UploadedReportIsInTimeoutReplyWhenTheNextModelCallIsCancelled()
    {
        using var fixture = new Fixture();
        var model = new PausedRequest();
        fixture.Http.Model = (index, ct) => index == 1
            ? Task.FromResult(ReportCompletion("sharepoint")) : model.WaitAsync(ct);
        var turn = fixture.RunAsync(Ct);
        await model.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(30);
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        var message = AssertTimeout(fixture);
        Assert.StartsWith($"- SharePoint & External Access Report: {ReportUrl} (email not requested)", message, StringComparison.Ordinal);
        Assert.Equal(1, fixture.Http.Uploads);
    }

    [Theory]
    [InlineData("sharepoint", 0)]
    [InlineData("both", 1)]
    public async Task DeadlineCancelsReportDataGatheringAndIncludesOnlyCompletedUploads(string type, int uploads)
    {
        using var fixture = new Fixture();
        var guests = new PausedRequest();
        fixture.Http.Model = (_, _) => Task.FromResult(ReportCompletion(type));
        fixture.Http.Guests = ct => guests.WaitAsync(ct);
        var turn = fixture.RunAsync(Ct);
        var token = await guests.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(30);
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        Assert.True(token.IsCancellationRequested);
        Assert.Equal(uploads, fixture.Http.Uploads);
        var message = AssertTimeout(fixture);
        if (uploads == 0)
            Assert.StartsWith("That took longer", message, StringComparison.Ordinal);
        else
            Assert.StartsWith($"- Devices & Vulnerabilities Report: {ReportUrl} (email not requested)", message, StringComparison.Ordinal);
        Assert.DoesNotContain("SharePoint & External Access Report:", message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InFlightUploadAndEmailHaveOneIndependentDeliveryWindow(bool emailDeadline)
    {
        using var fixture = new Fixture();
        var upload = new PausedRequest();
        var email = new PausedRequest();
        fixture.Http.Model = (_, _) => Task.FromResult(ReportCompletion("sharepoint", email: true));
        fixture.Http.Upload = ct => upload.WaitAsync(ct);
        fixture.Http.Email = ct => email.WaitAsync(ct);
        var turn = fixture.RunAsync(Ct);
        var uploadToken = await upload.Started.Task.WaitAsync(Watchdog, Ct);
        fixture.Clock.Advance(30);
        Assert.False(uploadToken.IsCancellationRequested);
        Assert.False(turn.IsCompleted);
        upload.Release.TrySetResult(Json($$"""{"webUrl":"{{ReportUrl}}"}"""));
        var emailToken = await email.Started.Task.WaitAsync(Watchdog, Ct);
        Assert.False(emailToken.IsCancellationRequested);
        if (emailDeadline)
            fixture.Clock.Advance(30);
        else
            email.Release.TrySetResult(new HttpResponseMessage(HttpStatusCode.Accepted));
        Assert.IsType<OkResult>(await turn.WaitAsync(Watchdog, Ct));
        Assert.Contains($"{ReportUrl} (email {(emailDeadline ? "failed" : "sent")})", AssertTimeout(fixture), StringComparison.Ordinal);
    }

    private static string AssertTimeout(Fixture fixture, string limit = "30 seconds")
    {
        var timeout = Assert.Single(fixture.Http.Activities, activity => activity.Text is not null && activity.Text != SlowMessage);
        Assert.Contains($"That took longer than {limit} and was stopped.", timeout.Text, StringComparison.Ordinal);
        Assert.Equal(timeout, fixture.Http.Activities.Last());
        Assert.Empty(fixture.AdapterLog.Entries);
        return timeout.Text!;
    }

    private static HttpResponseMessage ConnectorReply() => Json("""{"id":"sent"}""");

    private static HttpResponseMessage Completion(string text = Answer) => ModelCompletion(new
    {
        type = "message", role = "assistant", content = new[] { new { type = "output_text", text, annotations = Array.Empty<object>() } }
    });

    private static HttpResponseMessage ReportCompletion(string type, bool email = false) => ModelCompletion(new
    {
        type = "function_call", call_id = "report-call", name = "generate_security_report",
        arguments = JsonSerializer.Serialize(new { report_type = type, send_email = email })
    });

    private static HttpResponseMessage ModelCompletion(params object[] output) => Json(JsonSerializer.Serialize(new
    {
        id = "test", @object = "response", created_at = 0, model = "test", status = "completed", output
    }));

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK)
        { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private sealed class Fixture : IDisposable
    {
        private readonly BotTestTokens _tokens = new();
        private readonly TestClientFactory _clients;
        private readonly BotMessagesFunction _function;

        public Fixture(int budget = 30, int memoryTurns = 10)
        {
            var clients = _clients = new TestClientFactory(Http);
            var config = new AgentConfiguration
            {
                BotTurnTimeoutSeconds = budget, OpenAiEndpoint = "https://model.example.invalid", OpenAiApiKey = string.Concat("test", "-only"),
                ConversationMemoryTurns = memoryTurns,
                TenantId = BotTestTokens.DeploymentTenant.ToString(), AuthorizedUserObjectIds = CallerId,
                GraphBaseUrl = "https://graph.example.invalid", DefenderBaseUrl = "https://defender.example.invalid",
                ReportSharePointSiteId = "test-site", OrganizationDomain = "example.invalid",
                ReportSharedMailbox = "reports" + "@" + "example.invalid", ReportRecipients = "test" + "@" + "example.invalid"
            };
            var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
            var tokenService = new TokenService(new TestCredential(), NullLogger<TokenService>.Instance, Clock);
            var graph = new GraphApiService(clients, tokenService, config, NullLogger<GraphApiService>.Instance, profile);
            var defender = new DefenderApiService(clients, tokenService, config, NullLogger<DefenderApiService>.Instance);
            var intune = new IntuneService(clients, tokenService, config, NullLogger<IntuneService>.Instance);
            var hunting = new AdvancedHuntingService(clients, tokenService, config, profile,
                NullLogger<AdvancedHuntingService>.Instance, _tokens.Cache);
            var reports = new ReportGeneratorService(intune, graph, defender, hunting, profile, NullLogger<ReportGeneratorService>.Instance);
            var sharePoint = new SharePointService(clients, tokenService, config, NullLogger<SharePointService>.Instance);
            var email = new EmailService(clients, tokenService, config, profile, NullLogger<EmailService>.Instance);
            var tools = new ToolExecutionService(graph, defender, hunting, intune, reports, sharePoint, email,
                null!, null!, NullLogger<ToolExecutionService>.Instance, profile: profile, clock: Clock);
            Agent = new AgentOrchestrator(new ToolDefinitionService(), tools, config, profile,
                AgentLog, new HttpClientPipelineTransport(clients.CreateClient("model")), new ClientRetryPolicy(0));
            var auth = new CallerAuthorizationService(config, profile, Directory, _tokens.Cache,
                NullLogger<CallerAuthorizationService>.Instance);
            var bot = new SecurityAgentBot(Agent, Store, profile, auth, BotLog, Clock, Memory);
            var connections = new TestConnectorConnections();
            var factory = new RestChannelServiceClientFactory(new ConfigurationBuilder().Build(), clients, connections);
            var adapter = new AdapterWithErrorHandler(factory, AdapterLog, NullLogger<ChannelServiceAdapterBase>.Instance);
            var runner = new BackgroundTurnRunner(adapter, bot, profile, Clock, Lifetime, BackgroundLog);
            _function = new BotMessagesFunction(adapter, bot, _tokens.CreateValidator(), _tokens.Cache, FunctionLog, profile, Clock, runner);
        }

        public ManualClock Clock { get; } = new();
        public TestHttpHandler Http { get; } = new();
        public TestDirectory Directory { get; } = new();
        public TestStore Store { get; } = new();
        public ApprovalEndpointTests.TestMemory Memory { get; } = new();
        public AgentOrchestrator Agent { get; }
        public CleanupLogger<AgentOrchestrator> AgentLog { get; } = new();
        public CleanupLogger<BotMessagesFunction> FunctionLog { get; } = new();
        public CleanupLogger<SecurityAgentBot> BotLog { get; } = new();
        public CleanupLogger<AdapterWithErrorHandler> AdapterLog { get; } = new();
        public TestHostLifetime Lifetime { get; } = new();
        public BackgroundTurnLog BackgroundLog { get; } = new();

        public Task<IActionResult> RunAsync(CancellationToken abort, string text = Question,
            string id = "test-activity", string? proposalId = null)
        {
            var context = new DefaultHttpContext { RequestAborted = abort };
            var request = context.Request;
            request.Method = HttpMethods.Post;
            request.Headers.Authorization = "Bearer " + _tokens.CreateToken();
            request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new
            {
                type = "message", id, text = proposalId is null ? text : null, channelId = "msteams", serviceUrl = BotTestTokens.ServiceUrl,
                replyToId = proposalId is null ? null : "submitted-card",
                value = proposalId is null ? null : new { action = "kql_approval", decision = "approve", proposalId },
                timestamp = DateTimeOffset.UtcNow.AddSeconds(1),
                from = new { id = "user", aadObjectId = CallerId }, recipient = new { id = "agent" },
                conversation = new { id = "test-conversation", tenantId = BotTestTokens.DeploymentTenant, conversationType = "personal" }
            }));
            return _function.Run(request);
        }

        public void Dispose()
        {
            Lifetime.Dispose();
            _clients.Dispose();
            _tokens.Dispose();
        }
    }

    private sealed record Outbound(string? Type, string? Text, HttpMethod Method, string Path);

    private sealed class TestHttpHandler : HttpMessageHandler
    {
        private readonly Channel<Outbound> _outbound = Channel.CreateUnbounded<Outbound>();
        private int _modelRequests;
        private int _uploads;
        private int _huntRequests;
        public int Uploads => _uploads;
        public int ModelRequests => _modelRequests;
        public int HuntRequests => _huntRequests;
        public ConcurrentQueue<Outbound> Activities { get; } = new();
        public Func<int, CancellationToken, Task<HttpResponseMessage>> Model { get; set; } = (_, _) => Task.FromResult(Completion());
        public Func<CancellationToken, Task<HttpResponseMessage>> Hunt { get; set; } =
            _ => Task.FromResult(Json("""{"schema":[],"results":[]}"""));
        public Func<Outbound, CancellationToken, Task<HttpResponseMessage>> Connector { get; set; } = (_, _) => Task.FromResult(ConnectorReply());
        public Func<CancellationToken, Task<HttpResponseMessage>> Guests { get; set; } = _ => Task.FromResult(Json("""{"value":[]}"""));
        public Func<CancellationToken, Task<HttpResponseMessage>> Upload { get; set; } = _ => Task.FromResult(Json($$"""{"webUrl":"{{ReportUrl}}"}"""));
        public Func<CancellationToken, Task<HttpResponseMessage>> Email { get; set; } = _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted));

        public Task<Outbound> NextActivityAsync() => _outbound.Reader.ReadAsync(Ct).AsTask().WaitAsync(Watchdog, Ct);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!;
            if (uri.Host == "model.example.invalid")
                return await Model(Interlocked.Increment(ref _modelRequests), ct);
            if (uri.Host == new Uri(BotTestTokens.ServiceUrl).Host)
            {
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                var activity = new Outbound(body.RootElement.GetProperty("type").GetString(),
                    body.RootElement.TryGetProperty("text", out var text) ? text.GetString() : null,
                    request.Method, uri.AbsolutePath);
                Activities.Enqueue(activity);
                _outbound.Writer.TryWrite(activity);
                return await Connector(activity, ct);
            }

            if (uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref _huntRequests);
                return await Hunt(ct);
            }
            if (uri.AbsolutePath == "/users")
                return await Guests(ct);
            if (uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal))
                return await Email(ct);
            if (request.Method == HttpMethod.Put)
            {
                Interlocked.Increment(ref _uploads);
                return await Upload(ct);
            }
            if (uri.AbsolutePath.EndsWith("/drives", StringComparison.Ordinal))
                return Json("""{"value":[{"name":"Documents","id":"test-drive"}]}""");
            if (uri.AbsolutePath is "/machines" or "/recommendations" or "/deviceManagement/managedDevices")
                return Json("""{"value":[]}""");
            throw new InvalidOperationException($"Unexpected offline request {uri.Host}{uri.AbsolutePath}");
        }
    }

    private sealed class TestClientFactory(HttpMessageHandler handler) : IHttpClientFactory, IDisposable
    {
        private readonly ConcurrentBag<HttpClient> _clients = [];

        public HttpClient CreateClient(string name)
        {
            var client = new HttpClient(handler, disposeHandler: false);
            _clients.Add(client);
            return client;
        }

        public void Dispose()
        {
            foreach (var client in _clients)
                client.Dispose();
            handler.Dispose();
        }
    }

    private sealed class TestCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext context, CancellationToken ct) =>
            new("test-token", DateTimeOffset.MaxValue);

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken ct) =>
            ValueTask.FromResult(GetToken(context, ct));
    }

    private sealed class TestConnectorTokenProvider : IAccessTokenProvider
    {
        public ImmutableConnectionSettings ConnectionSettings { get; } = new(new TestConnectionSettings
            { ClientId = BotTestTokens.AppId });

        public Task<string> GetAccessTokenAsync(string resourceUrl, IList<string> scopes, bool forceRefresh) =>
            Task.FromResult("test-connector-token");

        public TokenCredential GetTokenCredential() => new TestCredential();
    }

    private sealed class TestConnectorConnections : IConnections
    {
        private readonly TestConnectorTokenProvider _provider = new();
        public IAccessTokenProvider GetConnection(string name) => _provider;
        public IAccessTokenProvider GetDefaultConnection() => _provider;
        public IAccessTokenProvider GetTokenProvider(ClaimsIdentity identity, string serviceUrl) => _provider;
        public IAccessTokenProvider GetTokenProvider(ClaimsIdentity identity, IActivity activity) => _provider;
        public bool TryGetConnection(string name, out IAccessTokenProvider provider)
        {
            provider = _provider;
            return true;
        }
    }

    private sealed class TestConnectionSettings : ConnectionSettingsBase;

    private sealed class TestDirectory : ICallerDirectory
    {
        public Func<CancellationToken, Task> Lookup { get; set; } = _ => Task.CompletedTask;

        public async Task<DirectoryUser?> GetUserAsync(Guid id, CancellationToken ct)
        {
            await Lookup(ct);
            return new(id.ToString(), "Requester", "user" + "@" + "example.invalid", null, true, "Member");
        }

        public Task<bool> IsMemberOfGroupAsync(Guid id, Guid groupId, CancellationToken ct) =>
            throw new InvalidOperationException("Unexpected group lookup.");
    }

    private sealed class TestStore : IPendingApprovalStore
    {
        private PendingApproval? _pending;
        private int _claims;
        public PendingApproval? Pending { get => Volatile.Read(ref _pending); set => Volatile.Write(ref _pending, value); }
        public int Claims => _claims;
        public Func<CancellationToken, Task>? AfterPeek { get; set; }
        public ApprovalResolution? Resolution { get; private set; }
        public int Saves { get; private set; }
        private static readonly Azure.ETag ETag = new("example-etag");

        public async Task<PendingRead> PeekAsync(string key, CancellationToken ct)
        {
            var pending = Pending;
            if (AfterPeek is not null)
                await AfterPeek(ct);
            return pending is null ? new PendingRead(PendingStatus.Absent) : new(PendingStatus.Available, pending, ETag);
        }

        public Task<bool> TryClaimAsync(string key, Azure.ETag etag, CancellationToken ct)
        {
            Assert.Equal(ETag, etag);
            if (Interlocked.Exchange(ref _pending, null) is null)
                return Task.FromResult(false);
            Interlocked.Increment(ref _claims);
            return Task.FromResult(true);
        }

        public Task WriteResolutionAsync(string key, string id, ApprovalResolution resolution, CancellationToken ct)
        {
            Resolution = resolution;
            return Task.CompletedTask;
        }

        public Task<ApprovalResolution?> ReadResolutionAsync(string key, string? id, CancellationToken ct) =>
            Task.FromResult(Resolution);

        public Task<Azure.ETag> SaveAsync(string key, PendingApproval pending, Azure.Storage.Blobs.Models.BlobRequestConditions? conditions,
            CancellationToken ct)
        {
            Saves++;
            Pending = pending;
            return Task.FromResult(ETag);
        }
    }

    private sealed class PausedRequest
    {
        public TaskCompletionSource<CancellationToken> Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<HttpResponseMessage> Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<HttpResponseMessage> WaitAsync(CancellationToken ct)
        {
            Started.TrySetResult(ct);
            return Release.Task.WaitAsync(ct);
        }
    }

    private sealed class ManualClock : TimeProvider
    {
        private readonly object _gate = new();
        private readonly List<TestTimer> _timers = [];
        private long _ticks;
        public TaskCompletionSource ProgressStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(GetTimestamp());
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref _ticks);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new TestTimer(this, callback, state);
            lock (_gate)
            {
                _timers.Add(timer);
                timer.Change(dueTime, period);
            }
            if (period == TimeSpan.FromSeconds(3))
                ProgressStarted.TrySetResult();
            return timer;
        }

        public void Advance(int seconds)
        {
            List<TestTimer> due;
            lock (_gate)
            {
                _ticks += TimeSpan.FromSeconds(seconds).Ticks;
                due = _timers.Where(timer => timer.Due <= _ticks).ToList();
                foreach (var timer in due)
                    timer.Due = timer.Period > 0 ? _ticks + timer.Period : long.MaxValue;
            }
            foreach (var timer in due)
                timer.Fire();
        }

        private sealed class TestTimer(ManualClock clock, TimerCallback callback, object? state) : ITimer
        {
            public long Due { get; set; }
            public long Period { get; private set; }
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (clock._gate)
                {
                    Due = dueTime == Timeout.InfiniteTimeSpan ? long.MaxValue : clock._ticks + dueTime.Ticks;
                    Period = period.Ticks;
                }
                return true;
            }
            public void Fire() => callback(state);
            public void Dispose()
            {
                lock (clock._gate)
                    clock._timers.Remove(this);
            }
            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }
}

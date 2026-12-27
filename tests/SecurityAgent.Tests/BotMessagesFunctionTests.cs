using System.Collections.Concurrent;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Agents.Authentication;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Builder.Compat;
using Microsoft.Agents.Core.Models;
using Microsoft.Agents.Core.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Functions;
using Xunit;

namespace SecurityAgent.Tests;

public class BotMessagesFunctionTests : IDisposable
{
    private const string CallerId = "20000000-0000-0000-0000-000000000003";
    private readonly BotTestTokens _tokens = new();
    private readonly TestHostLifetime _lifetime = new();
    private readonly BackgroundTurnLog _backgroundLog = new();
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly TimeSpan Watchdog = TimeSpan.FromSeconds(5);

    [Fact]
    public async Task RejectedTokenNeverReachesTheAdapter()
    {
        var adapter = new RecordingAdapter();
        var function = Function(adapter);
        var request = Request(CardBody(), _tokens.CreateToken(audience: "other"));
        Assert.Equal(401, Assert.IsType<StatusCodeResult>(await function.Run(request)).StatusCode);
        Assert.Equal(0, adapter.Calls);
    }

    [Fact]
    public async Task ColdMetadataFailureReturns503()
    {
        _tokens.Metadata.Offline = true;
        var adapter = new RecordingAdapter();
        var request = Request(CardBody(), _tokens.CreateToken());
        Assert.Equal(503, Assert.IsType<StatusCodeResult>(await Function(adapter).Run(request)).StatusCode);
        Assert.Equal(0, adapter.Calls);
    }

    [Theory]
    [InlineData("{")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"type":"message","value":{"action":"kql_approval"}}""")]
    public async Task InvalidJsonOrActivityReturns400(string body)
    {
        var adapter = new RecordingAdapter();
        Assert.IsType<BadRequestResult>(await Function(adapter).Run(Request(body, _tokens.CreateToken())));
        Assert.Equal(0, adapter.Calls);
    }

    [Theory]
    [InlineData("expectReplies")]
    [InlineData("stream")]
    public async Task UnsupportedDeliveryModeReturns400(string mode)
    {
        var adapter = new RecordingAdapter();
        var request = Request(Body(deliveryMode: mode, replyToId: "card"), _tokens.CreateToken());
        Assert.IsType<BadRequestResult>(await Function(adapter).Run(request));
        Assert.Equal(0, adapter.Calls);
    }

    [Theory]
    [InlineData("http://smba.trafficmanager.net/teams/")]
    [InlineData("https://smba.trafficmanager.net.example.invalid/teams/")]
    [InlineData("https://botframework.com/teams/")]
    public async Task DisallowedServiceUrlReturns401EvenWithMatchingClaim(string url)
    {
        var adapter = new RecordingAdapter();
        var request = Request(Body(serviceUrl: url), _tokens.CreateToken(serviceUrl: url));
        Assert.Equal(401, Assert.IsType<StatusCodeResult>(await Function(adapter).Run(request)).StatusCode);
        Assert.Equal(0, adapter.Calls);
    }

    [Theory]
    [InlineData("question")]
    [InlineData("yes")]
    public async Task ValidMessageIsAwaitedAndDuplicateReturns200DuringTheFirstTurn(string text)
    {
        var adapter = new RecordingAdapter { WaitForRelease = true };
        var original = Request(Body(text: text), _tokens.CreateToken());
        var function = Function(adapter);
        var first = function.Run(original);
        await adapter.Started.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        try
        {
            Assert.False(first.IsCompleted);
            Assert.IsType<OkResult>(await function.Run(Request(Body(text: text), _tokens.CreateToken())));
            Assert.Equal(1, adapter.Calls);
            Assert.Same(original.HttpContext.User.Identity, adapter.Identity);
            Assert.Equal(BotTestTokens.AppId, adapter.Identity?.FindFirst("aud")?.Value);
        }
        finally
        {
            adapter.Release.TrySetResult();
        }

        Assert.IsType<OkResult>(await first);
    }

    [Fact]
    public async Task CardReturnsBeforeTurnFinishesAndPreservesTheActivityAndIdentity()
    {
        var adapter = new RecordingAdapter { WaitForRelease = true, RunCallback = true };
        var agent = new RecordingHandler();
        var function = Function(adapter, agent);
        using var abort = new CancellationTokenSource();
        var request = Request(CardBody(), _tokens.CreateToken());
        request.HttpContext.RequestAborted = abort.Token;
        request.HttpContext.TraceIdentifier = "test-request";
        try
        {
            Assert.IsType<OkResult>(await function.Run(request).WaitAsync(Watchdog, Ct));
            await adapter.Started.Task.WaitAsync(Watchdog, Ct);
            Assert.Empty(agent.Activities);
            Assert.Same(request.HttpContext.User.Identity, adapter.Identity);
            Assert.Equal(BotTestTokens.AppId, adapter.Identity?.FindFirst("aud")?.Value);
            Assert.IsType<OkResult>(await function.Run(Request(CardBody(), _tokens.CreateToken())));
            Assert.Equal(1, adapter.Calls);
            abort.Cancel();
        }
        finally
        {
            adapter.Release.TrySetResult();
        }

        await _backgroundLog.WaitForFinishAsync(Ct);
        var activity = Assert.IsAssignableFrom<IMessageActivity>(agent.Message);
        Assert.Equal("same-card", activity.ReplyToId);
        Assert.Equal("test-request", activity.RequestId);
        Assert.Equal(CallerId, activity.From.AadObjectId);
        Assert.Equal(BotTestTokens.DeploymentTenant, activity.Conversation.TenantId);
        var value = Assert.IsType<JsonElement>(activity.Value);
        Assert.Equal("kql_approval", value.GetProperty("action").GetString());
        Assert.Equal("approve", value.GetProperty("decision").GetString());
        Assert.Equal("test-proposal", value.GetProperty("proposalId").GetString());
    }

    [Theory]
    [InlineData("stopping")]
    [InlineData("full")]
    public async Task UnavailableRunnerProcessesCardInline(string reason)
    {
        var adapter = new RecordingAdapter { WaitForRelease = true };
        var function = Function(adapter);
        var running = reason == "full" ? 4 : 0;
        if (reason == "stopping")
            _lifetime.StopApplication();

        Task<IActionResult>? inline = null;
        try
        {
            for (var i = 0; i < running; i++)
                Assert.IsType<OkResult>(await function.Run(Request(CardBody($"card-{i}"),
                    _tokens.CreateToken())).WaitAsync(Watchdog, Ct));

            inline = function.Run(Request(CardBody("inline"), _tokens.CreateToken()));
            for (var i = 0; i <= running; i++)
                await adapter.CallsStarted.Reader.ReadAsync(Ct).AsTask().WaitAsync(Watchdog, Ct);

            Assert.False(inline.IsCompleted);
            Assert.Contains(_backgroundLog.Entries, entry => entry.Level == LogLevel.Warning &&
                entry.Message == $"Background card action ran inline: {reason}");
        }
        finally
        {
            adapter.Release.TrySetResult();
        }

        Assert.IsType<OkResult>(await inline.WaitAsync(Watchdog, Ct));
        for (var i = 0; i < running; i++)
            await _backgroundLog.WaitForFinishAsync(Ct);
    }

    [Fact]
    public async Task BackgroundFaultIsLoggedOnceWithoutTheExceptionPayload()
    {
        var adapter = new RecordingAdapter { Error = new InvalidOperationException("private activity data") };
        Assert.IsType<OkResult>(await Function(adapter).Run(Request(CardBody(), _tokens.CreateToken())));
        await _backgroundLog.WaitForFinishAsync(Ct);
        var entry = Assert.Single(_backgroundLog.Entries, entry => entry.Level == LogLevel.Error);
        Assert.Contains("Background card action failed: InvalidOperationException", entry.Message);
        Assert.DoesNotContain("private activity data", entry.Message);
        Assert.Null(entry.Exception);
    }

    [Fact]
    public async Task InvokeResponseUsesProtocolJsonAndItsStatus()
    {
        var adapter = new RecordingAdapter
        {
            WaitForRelease = true, Reply = new InvokeResponse { Status = 201, Body = new { result = "ok" } }
        };
        var request = Request(Body(type: "invoke", replyToId: "same-card"), _tokens.CreateToken());
        var turn = Function(adapter).Run(request);
        try
        {
            await adapter.Started.Task.WaitAsync(Watchdog, Ct);
            Assert.False(turn.IsCompleted);
        }
        finally
        {
            adapter.Release.TrySetResult();
        }
        var response = Assert.IsType<ContentResult>(await turn.WaitAsync(Watchdog, Ct));
        Assert.Equal(201, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.ContentType);
        using var json = JsonDocument.Parse(response.Content!);
        Assert.Equal("ok", json.RootElement.GetProperty("result").GetString());
    }

    [Fact]
    public async Task RealAdapterKeepsSdkMessagePayloadOutOfDebugLogsAndRoutesBothTeamsActivities()
    {
        const string marker = "distinct-test-activity-body-marker";
        var capture = new CaptureLoggerProvider();
        var services = new ServiceCollection();
        services.AddLogging(logging => logging.SetMinimumLevel(LogLevel.Debug).AddProvider(capture)
            .AddFilter<CaptureLoggerProvider>("Microsoft.Agents.Builder", LogLevel.Debug));
        services.PostConfigure<LoggerFilterOptions>(BotTokenValidator.ConfigureSdkLogging);
        using var serviceProvider = services.BuildServiceProvider();
        var sdkLogger = serviceProvider.GetRequiredService<ILogger<ChannelServiceAdapterBase>>();
        sdkLogger.LogDebug("SDK debug sample");
        sdkLogger.LogWarning("SDK warning sample");
        Assert.DoesNotContain(capture.Entries, entry => entry.Message == "SDK debug sample");
        Assert.Contains(capture.Entries, entry => entry.Message == "SDK warning sample");

        var agent = new RecordingHandler();
        var adapter = new AdapterWithErrorHandler(Factory(), NullLogger<AdapterWithErrorHandler>.Instance, sdkLogger);
        var function = Function(adapter, agent);
        Assert.IsType<OkResult>(await function.Run(Request(Body(text: marker), _tokens.CreateToken())));
        Assert.IsType<OkResult>(await function.Run(Request(
            Body("conversationUpdate", id: "other-activity"), _tokens.CreateToken())));

        Assert.Equal(marker, agent.Text);
        Assert.Equal(2, agent.Activities.Count);
        Assert.All(agent.Activities, value =>
            Assert.Equal((CallerId, BotTestTokens.DeploymentTenant, "personal", "bot-account"), value));
        Assert.Equal(CallerId, agent.AddedMember);
        Assert.DoesNotContain(capture.Entries, entry =>
            entry.Category.StartsWith("Microsoft.Agents", StringComparison.Ordinal) && entry.Message.Contains(marker));
    }

    [Fact]
    public void AdaptiveCardHasTheSameStructuredAttachmentContent()
    {
        const string table = "| Severity | Count |\n| --- | --- |\n| high | 2 |";
        const string expected = """
            {
              "type": "AdaptiveCard",
              "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
              "version": "1.5",
              "msteams": { "width": "Full" },
              "body": [{
                "type": "Table", "gridStyle": "accent", "showGridLines": true,
                "columns": [{ "width": 1 }, { "width": 1 }],
                "rows": [{
                  "type": "TableRow", "style": "accent",
                  "cells": [
                    { "type": "TableCell", "items": [{ "type": "TextBlock", "text": "Severity", "weight": "bolder", "size": "small", "wrap": true }] },
                    { "type": "TableCell", "items": [{ "type": "TextBlock", "text": "Count", "weight": "bolder", "size": "small", "wrap": true }] }
                  ]
                }, {
                  "type": "TableRow",
                  "cells": [
                    { "type": "TableCell", "items": [{ "type": "TextBlock", "text": "🟠 high", "size": "small", "wrap": true }] },
                    { "type": "TableCell", "items": [{ "type": "TextBlock", "text": "2", "size": "small", "wrap": true }] }
                  ]
                }]
              }]
            }
            """;
        var card = Assert.IsType<Attachment>(AdaptiveCardBuilder.TryBuildCard(table));
        using var expectedJson = JsonDocument.Parse(expected);
        using var sent = JsonDocument.Parse(ProtocolJsonSerializer.ToJson(MessageFactory.Attachment(card)));
        var attachment = sent.RootElement.GetProperty("attachments")[0];
        Assert.Equal("application/vnd.microsoft.card.adaptive", attachment.GetProperty("contentType").GetString());
        Assert.True(JsonElement.DeepEquals(expectedJson.RootElement, attachment.GetProperty("content")));
    }

    public void Dispose()
    {
        _lifetime.Dispose();
        _tokens.Dispose();
    }

    private BotMessagesFunction Function(AdapterWithErrorHandler adapter, IAgent? agent = null)
    {
        agent ??= new RecordingHandler();
        var profile = new OrganizationProfile(new AgentConfiguration(), NullLogger<OrganizationProfile>.Instance);
        var runner = new BackgroundTurnRunner(adapter, agent, profile, TimeProvider.System, _lifetime, _backgroundLog);
        return new(adapter, agent, _tokens.CreateValidator(), _tokens.Cache,
            NullLogger<BotMessagesFunction>.Instance, profile, TimeProvider.System, runner);
    }

    private static string CardBody(string id = "test-submit") => Body(id: id, text: null, replyToId: "same-card");

    private static HttpRequest Request(string body, string token)
    {
        var request = new DefaultHttpContext().Request;
        request.Method = HttpMethods.Post;
        request.ContentType = "application/json";
        request.Headers.Authorization = new StringValues("Bearer " + token);
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        return request;
    }

    private static string Body(string type = "message", string id = "test-activity", string? text = "question",
        string? deliveryMode = null, string serviceUrl = BotTestTokens.ServiceUrl, string? replyToId = null) =>
        JsonSerializer.Serialize(new
        {
            type, id, text, deliveryMode, serviceUrl, replyToId,
            value = replyToId is null ? null : new { action = "kql_approval", decision = "approve", proposalId = "test-proposal" },
            name = type == "invoke" ? "test-invoke" : null,
            channelId = "msteams",
            from = new { id = "test-user", aadObjectId = CallerId },
            recipient = new { id = "bot-account" },
            conversation = new { id = "test-conversation", tenantId = BotTestTokens.DeploymentTenant, conversationType = "personal" },
            membersAdded = new[] { new { id = "test-user", aadObjectId = CallerId } }
        });

    private static RestChannelServiceClientFactory Factory() => new(new ConfigurationBuilder().Build(),
        new TestHttpClientFactory(), new ConfigurationConnections(new Dictionary<string, IAccessTokenProvider>(), []));

    private sealed class TestHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new NoNetworkHandler());
    }

    private sealed class NoNetworkHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            throw new InvalidOperationException("An offline bot test attempted an HTTP request.");
    }

    private sealed class RecordingAdapter() : AdapterWithErrorHandler(Factory(),
        NullLogger<AdapterWithErrorHandler>.Instance, NullLogger<ChannelServiceAdapterBase>.Instance)
    {
        private int _calls;
        public int Calls => _calls;
        public ClaimsIdentity? Identity { get; private set; }
        public bool WaitForRelease { get; init; }
        public bool RunCallback { get; init; }
        public Exception? Error { get; init; }
        public InvokeResponse? Reply { get; init; }
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Channel<IActivity> CallsStarted { get; } = Channel.CreateUnbounded<IActivity>();

        public override async Task<InvokeResponse> ProcessActivityAsync(ClaimsIdentity claimsIdentity, IActivity activity,
            AgentCallbackHandler callback, CancellationToken ct)
        {
            Interlocked.Increment(ref _calls);
            Identity = claimsIdentity;
            Started.TrySetResult();
            CallsStarted.Writer.TryWrite(activity);
            if (WaitForRelease)
                await Release.Task.WaitAsync(ct);
            if (Error is not null)
                throw Error;
            if (RunCallback)
            {
                using var context = new TurnContext(this, activity, claimsIdentity);
                await callback(context, ct);
            }
            return Reply!;
        }
    }

    private sealed class RecordingHandler : ActivityHandler
    {
        public List<(string Caller, string Tenant, string ConversationType, string Recipient)> Activities { get; } = [];
        public string? Text { get; private set; }
        public string? AddedMember { get; private set; }
        public IMessageActivity? Message { get; private set; }

        protected override Task OnMessageActivityAsync(ITurnContext<IMessageActivity> turnContext, CancellationToken ct)
        {
            Text = turnContext.Activity.Text;
            Message = turnContext.Activity;
            Record(turnContext.Activity);
            return Task.CompletedTask;
        }

        protected override Task OnMembersAddedAsync(IList<ChannelAccount> membersAdded,
            ITurnContext<IConversationUpdateActivity> turnContext, CancellationToken ct)
        {
            AddedMember = Assert.Single(membersAdded).AadObjectId;
            Record(turnContext.Activity);
            return Task.CompletedTask;
        }

        private void Record(IActivity activity) => Activities.Add((activity.From.AadObjectId, activity.Conversation.TenantId,
            activity.Conversation.ConversationType, activity.Recipient.Id));
    }

    internal sealed class TestHostLifetime : IHostApplicationLifetime, IDisposable
    {
        private readonly CancellationTokenSource _stopping = new();
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => _stopping.Token;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() => _stopping.Cancel();
        public void Dispose() => _stopping.Dispose();
    }

    internal sealed class BackgroundTurnLog : ILogger<BackgroundTurnRunner>
    {
        private readonly Channel<bool> _finished = Channel.CreateUnbounded<bool>();
        public ConcurrentQueue<(LogLevel Level, string Message, Exception? Exception)> Entries { get; } = new();
        public Task WaitForFinishAsync(CancellationToken ct) =>
            _finished.Reader.ReadAsync(ct).AsTask().WaitAsync(Watchdog, ct);
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var message = formatter(state, exception);
            Entries.Enqueue((logLevel, message, exception));
            if (message.StartsWith("Background card action finished in ", StringComparison.Ordinal))
                _finished.Writer.TryWrite(true);
        }
    }

    private sealed class CaptureLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<(string Category, string Message)> Entries { get; } = new();
        public ILogger CreateLogger(string categoryName) => new CaptureLogger(categoryName, Entries);
        public void Dispose() { }
    }

    private sealed class CaptureLogger(string category, ConcurrentQueue<(string Category, string Message)> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => entries.Enqueue((category, formatter(state, exception)));
    }
}

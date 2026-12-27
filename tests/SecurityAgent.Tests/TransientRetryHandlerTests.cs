using System.Net;
using System.Net.Http.Headers;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class TransientRetryHandlerTests
{
    private const string Url = "https://api.example.test/private/file.html?name=private";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HonorsRetryAfterWithoutLoggingUrl(bool asDate)
    {
        using var fixture = new Fixture((_, attempt, _) =>
        {
            var response = new HttpResponseMessage(attempt == 1 ? HttpStatusCode.TooManyRequests : HttpStatusCode.OK);
            if (attempt == 1)
                response.Headers.RetryAfter = asDate
                    ? new RetryConditionHeaderValue(DateTimeOffset.UnixEpoch.AddSeconds(2))
                    : new RetryConditionHeaderValue(TimeSpan.FromSeconds(2));
            return Task.FromResult(response);
        });
        using var request = Request(HttpMethod.Get);
        var result = fixture.Client.SendAsync(request, Ct);
        var delay = await fixture.Clock.NextDelayAsync();
        Assert.Equal(TimeSpan.FromSeconds(2), delay.Due);
        Assert.False(result.IsCompleted);
        delay.Fire();
        using var response = await result.WaitAsync(Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, fixture.Attempts);
        var entry = Assert.Single(fixture.Logger.Entries);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Contains("GraphApiService after 429", entry.Message);
        Assert.Contains("next attempt 2 in 00:00:02", entry.Message);
        Assert.DoesNotContain("private", entry.Message);
        Assert.DoesNotContain("https", entry.Message);
    }

    [Fact]
    public async Task UsesBackoffAndReturnsThirdResponse()
    {
        using var fixture = new Fixture((_, attempt, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
        {
            Content = new StringContent(attempt.ToString())
        }));
        var result = fixture.Client.GetAsync(Url, Ct);
        var first = await fixture.Clock.NextDelayAsync();
        Assert.InRange(first.Due.TotalSeconds, 1, 1.25);
        first.Fire();
        var second = await fixture.Clock.NextDelayAsync();
        Assert.InRange(second.Due.TotalSeconds, 2, 2.25);
        second.Fire();
        using var response = await result.WaitAsync(Ct);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("3", await response.Content.ReadAsStringAsync(Ct));
        Assert.Equal(3, fixture.Attempts);
    }

    [Theory]
    [InlineData("POST", "/users/example/sendMail", 503)]
    [InlineData("POST", "/security/runHuntingQuery", 429)]
    [InlineData("POST", "/users/example/checkMemberGroups", 504)]
    [InlineData("PUT", "/unmarked", 503)]
    [InlineData("GET", "/bad", 400)]
    [InlineData("GET", "/bad", 401)]
    [InlineData("GET", "/bad", 403)]
    [InlineData("GET", "/bad", 404)]
    [InlineData("GET", "/bad", 500)]
    public async Task ExcludedRequestsAreSentOnce(string method, string path, int status)
    {
        using var fixture = new Fixture((_, _, _) => Task.FromResult(new HttpResponseMessage((HttpStatusCode)status)));
        using var request = new HttpRequestMessage(new HttpMethod(method), "https://api.example.test" + path);
        using var response = await fixture.Client.SendAsync(request, Ct);
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal(1, fixture.Attempts);
        Assert.Empty(fixture.Logger.Entries);
    }

    [Fact]
    public async Task RetryAfterAboveCapReturnsWithoutWaiting()
    {
        using var fixture = new Fixture((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests)
        {
            Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(31)) }
        }));
        using var response = await fixture.Client.GetAsync(Url, Ct);
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.Equal(1, fixture.Attempts);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CallerCancellationStopsAttemptOrDelay(bool duringAttempt)
    {
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        using var fixture = new Fixture(async (_, _, token) =>
        {
            if (duringAttempt)
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return new(HttpStatusCode.GatewayTimeout);
        });
        var result = fixture.Client.GetAsync(Url, caller.Token);
        if (duringAttempt)
            await fixture.Clock.NextTimerAsync();
        else
            await fixture.Clock.NextDelayAsync();
        caller.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => result.WaitAsync(Ct));
        Assert.Equal(1, fixture.Attempts);
    }

    [Fact]
    public async Task AttemptTimeoutAndTransportErrorsCanBeRetried()
    {
        using var fixture = new Fixture(async (_, attempt, token) =>
        {
            if (attempt == 1)
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
            if (attempt == 2)
                throw new HttpRequestException("transport failure");
            return new(HttpStatusCode.OK);
        });
        var result = fixture.Client.GetAsync(Url, Ct);
        var timeout = await fixture.Clock.NextTimerAsync();
        Assert.Equal(TimeSpan.FromSeconds(30), timeout.Due);
        timeout.Fire();
        (await fixture.Clock.NextDelayAsync()).Fire();
        (await fixture.Clock.NextDelayAsync()).Fire();
        using var response = await result.WaitAsync(Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(3, fixture.Attempts);
        Assert.Contains(fixture.Logger.Entries, entry => entry.Message.Contains("TimeoutException"));
        Assert.Contains(fixture.Logger.Entries, entry => entry.Message.Contains("HttpRequestException"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ExhaustionPrefersLastResponseAndOtherwiseThrowsLastException(bool hadResponse)
    {
        using var fixture = new Fixture((_, attempt, _) =>
            hadResponse && attempt == 1
                ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests))
                : throw new HttpRequestException(attempt.ToString()));
        var result = fixture.Client.GetAsync(Url, Ct);
        (await fixture.Clock.NextDelayAsync()).Fire();
        (await fixture.Clock.NextDelayAsync()).Fire();
        if (hadResponse)
        {
            using var response = await result.WaitAsync(Ct);
            Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        }
        else
        {
            var error = await Assert.ThrowsAsync<HttpRequestException>(() => result.WaitAsync(Ct));
            Assert.Equal("3", error.Message);
        }
    }

    [Fact]
    public async Task MarkedUploadPreservesPathHeadersAndContentOnReplay()
    {
        var sends = new List<(Uri? Uri, string? Authorization, string? Header, string? ContentType, string Body)>();
        using var fixture = new Fixture(async (request, attempt, ct) =>
        {
            sends.Add((request.RequestUri, request.Headers.Authorization?.ToString(),
                request.Headers.GetValues("X-Example").Single(), request.Content!.Headers.ContentType?.ToString(),
                await request.Content.ReadAsStringAsync(ct)));
            return new(attempt == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.Created);
        });
        using var request = Request(HttpMethod.Put);
        request.Options.Set(TransientRetryHandler.ReplayUpload, true);
        request.Headers.Add("X-Example", "sample-value");
        request.Content = new StringContent("<html>sample</html>");
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("text/html");
        var result = fixture.Client.SendAsync(request, Ct);
        (await fixture.Clock.NextDelayAsync()).Fire();
        using var response = await result.WaitAsync(Ct);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(2, sends.Count);
        Assert.Equal((new Uri(Url), "Bearer test-token", "sample-value", "text/html", "<html>sample</html>"), sends[0]);
        Assert.Equal(sends[0], sends[1]);
    }

    private static HttpRequestMessage Request(HttpMethod method) =>
        TransientRetryHandler.CreateRequest(method, Url, "test-token", nameof(GraphApiService));

    private sealed class Fixture : IDisposable
    {
        public readonly RetryClock Clock = new();
        public readonly CleanupLogger<TransientRetryHandler> Logger = new();
        public readonly HttpClient Client;
        public int Attempts;

        public Fixture(Func<HttpRequestMessage, int, CancellationToken, Task<HttpResponseMessage>> send) =>
            Client = new(new TransientRetryHandler(Clock, Logger) { InnerHandler = new Transport(this, send) })
                { Timeout = Timeout.InfiniteTimeSpan };

        public void Dispose() => Client.Dispose();

        private sealed class Transport(Fixture fixture,
            Func<HttpRequestMessage, int, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                send(request, Interlocked.Increment(ref fixture.Attempts), cancellationToken);
        }
    }

    private sealed class RetryClock : TimeProvider
    {
        private readonly Channel<ManualTimer> _timers = Channel.CreateUnbounded<ManualTimer>();
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(callback, state, dueTime);
            _timers.Writer.TryWrite(timer);
            return timer;
        }

        internal async Task<ManualTimer> NextTimerAsync() =>
            await _timers.Reader.ReadAsync(Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), Ct);

        internal async Task<ManualTimer> NextDelayAsync()
        {
            var timer = await NextTimerAsync();
            return timer.Due == TimeSpan.FromSeconds(30) ? await NextTimerAsync() : timer;
        }
    }

    private sealed class ManualTimer(TimerCallback callback, object? state, TimeSpan due) : ITimer
    {
        public TimeSpan Due { get; } = due;
        public void Fire() => callback(state);
        public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}

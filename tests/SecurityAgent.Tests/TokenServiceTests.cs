using Azure.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public class TokenServiceTests
{
    private const string FirstScope = "https://first.example.invalid/.default";
    private const string SecondScope = "https://second.example.invalid/.default";

    [Theory]
    [InlineData(299, 1)]
    [InlineData(300, 2)]
    [InlineData(301, 2)]
    public async Task RefreshesOnlyWhenRemainingLifetimeIsAtMostFiveMinutes(int elapsedSeconds, int calls)
    {
        var clock = new TestClock();
        var credential = new TestCredential(clock);
        var service = new TokenService(credential, NullLogger<TokenService>.Instance, clock);

        Assert.Equal("test-token-1", await service.GetTokenAsync(FirstScope));
        clock.Now += TimeSpan.FromSeconds(elapsedSeconds);
        Assert.Equal($"test-token-{calls}", await service.GetTokenAsync(FirstScope));
        Assert.Equal(Enumerable.Repeat(FirstScope, calls), credential.Scopes);
    }

    [Fact]
    public async Task CachesScopesIndependently()
    {
        var clock = new TestClock();
        var credential = new TestCredential(clock);
        var service = new TokenService(credential, NullLogger<TokenService>.Instance, clock);

        Assert.Equal("test-token-1", await service.GetTokenAsync(FirstScope));
        Assert.Equal("test-token-2", await service.GetTokenAsync(SecondScope));
        Assert.Equal("test-token-1", await service.GetTokenAsync(FirstScope));
        Assert.Equal(new[] { FirstScope, SecondScope }, credential.Scopes);
    }

    [Fact]
    public async Task FailedRefreshRetriesAndLogsOnlyTheTypeAndScope()
    {
        var clock = new TestClock();
        var credential = new TestCredential(clock);
        var logger = new TestLogger<TokenService>();
        var service = new TokenService(credential, logger, clock);
        await service.GetTokenAsync(FirstScope);
        clock.Now += TimeSpan.FromMinutes(5);
        credential.Fail = true;

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.GetTokenAsync(FirstScope));
        var error = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Error);
        Assert.Equal("Failed to acquire token: InvalidOperationException", error.Message);
        Assert.Null(error.Exception);
        Assert.Single(logger.Entries, entry => entry.Message == "Authentication mode: client-secret");

        credential.Fail = false;
        Assert.Equal("test-token-3", await service.GetTokenAsync(FirstScope));
    }

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class TestCredential(TestClock clock) : TokenCredential
    {
        public List<string> Scopes { get; } = [];
        public bool Fail { get; set; }

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Scopes.Add(Assert.Single(requestContext.Scopes));
            if (Fail)
                throw new InvalidOperationException("test-token-1");
            return new AccessToken($"test-token-{Scopes.Count}", clock.Now.AddMinutes(10));
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext,
            CancellationToken cancellationToken) => ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}

internal sealed class TestLogger<T> : ILogger<T>
{
    public List<(LogLevel Level, string Message, Exception? Exception)> Entries { get; } = [];
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter) => Entries.Add((logLevel, formatter(state, exception), exception));
}

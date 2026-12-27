using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;

using Xunit;

namespace SecurityAgent.Tests;

public class CredentialMonitorServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 28, 11, 30, 0, TimeSpan.Zero);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task AlertsOnlyTheCurrentBucketAndRepeatsForLowerBucketOrEditedEndDate()
    {
        var fixture = new Fixture();
        var first = await fixture.RunAsync();
        Assert.Equal("sent", first.Outcome);
        Assert.Equal("sent", first.Teams);
        Assert.Equal("sent", first.Email);
        Assert.Equal(14, Assert.Single(first.NewAlerts).Bucket);
        Assert.Equal(1, fixture.Store.Writes);

        var repeat = await fixture.RunAsync();
        Assert.Equal("nothing-new", repeat.Outcome);
        Assert.Empty(repeat.NewAlerts);
        Assert.Equal("skipped", repeat.Teams);
        Assert.Equal(1, fixture.Teams.Calls);

        var lower = await fixture.RunAsync(now: Now.AddDays(4));
        Assert.Equal(7, Assert.Single(lower.NewAlerts).Bucket);

        fixture.Source.Owner = fixture.Source.Owner with
        {
            Credentials = [fixture.Credential with { EndDateTime = Now.AddDays(12) }]
        };
        var edited = await fixture.RunAsync(now: Now.AddDays(4));
        Assert.Equal(14, Assert.Single(edited.NewAlerts).Bucket);
        Assert.Equal(3, fixture.Store.Writes);
    }

    [Fact]
    public async Task ReplacementIsContextOnly()
    {
        var fixture = new Fixture();
        fixture.Source.Owner = fixture.Source.Owner with
        {
            Credentials = [fixture.Credential, fixture.Credential with
            {
                KeyId = Guid.NewGuid(), EndDateTime = Now.AddDays(50)
            }]
        };
        Assert.True(Assert.Single((await fixture.RunAsync()).NewAlerts).HasReplacement);
        Assert.Equal(1, fixture.Teams.Calls);
    }

    [Fact]
    public async Task DryRunDoesNotSendOrMutate()
    {
        var fixture = new Fixture();
        var result = await fixture.RunAsync(dryRun: true);
        Assert.Equal("dry-run", result.Outcome);
        Assert.Equal(3, result.ManagedIdentities);
        Assert.Equal("skipped", result.Teams);
        Assert.Single(result.NewAlerts);
        Assert.Equal(0, fixture.Teams.Calls);
        Assert.Equal(0, fixture.Email.Calls);
        Assert.Equal(0, fixture.Store.Writes);
        Assert.Equal(0, fixture.Store.Deletes);
        Assert.Contains("3 managed identities ignored", Assert.Single(fixture.Logger.Summaries));
    }

    [Fact]
    public async Task AttemptsEmailAfterTeamsThrowsAndSavesAcceptedAlert()
    {
        var fixture = new Fixture();
        fixture.Teams.FailWithException = true;
        var result = await fixture.RunAsync();
        Assert.Equal("failed", result.Teams);
        Assert.Equal("sent", result.Email);
        Assert.Equal(1, fixture.Email.Calls);
        Assert.Equal(1, fixture.Store.Writes);
        Assert.DoesNotContain(fixture.Logger.Messages, message => message.Contains("ignored detail", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CancellationStopsDeliveryAndStateUpdates()
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var fixture = new Fixture();
        fixture.Teams.OnSend = cancellation.Cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => fixture.RunAsync(ct: cancellation.Token));

        Assert.Equal(1, fixture.Teams.Calls);
        Assert.Equal(0, fixture.Email.Calls);
        Assert.Equal(0, fixture.Store.Writes);
        Assert.Equal(0, fixture.Store.Deletes);
        Assert.Single(fixture.Logger.Summaries);
    }

    [Fact]
    public async Task AllChannelsFailLeavesCurrentAlertStateButCleansRemovedRows()
    {
        var fixture = new Fixture();
        fixture.Teams.Accept = false;
        fixture.Email.Accept = false;
        var current = (fixture.Source.Owner.ObjectId, fixture.Credential.KeyId);
        fixture.Store.Alerts[current] = new StoredAlert(30, fixture.Credential.EndDateTime);
        fixture.Store.Alerts[(Guid.NewGuid(), Guid.NewGuid())] = new StoredAlert(7, Now);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.RunAsync());

        Assert.Equal("No credential alert could be delivered.", error.Message);
        Assert.Equal(current, Assert.Single(fixture.Store.Alerts).Key);
        Assert.Equal(30, fixture.Store.Alerts[current].LastBucket);
        Assert.Equal(0, fixture.Store.Writes);
        Assert.Equal(1, fixture.Store.Deletes);
        Assert.Contains("delivery-failed", Assert.Single(fixture.Logger.Summaries));
    }

    [Fact]
    public async Task ExplicitlyDisabledChannelsIgnoreReportFallbacks()
    {
        var fixture = new Fixture(new AgentConfiguration
        {
            ReportSharedMailbox = "shared" + "@" + "example.test",
            OrganizationDomain = "example.test",
            ReportRecipients = "operator" + "@" + "example.test",
            ReportTeamsWebhookUrl = "https://webhook.example.test",
            CredentialAlertRecipients = " NONE ",
            CredentialAlertTeamsWebhookUrl = "none"
        });
        var result = await fixture.RunAsync();
        Assert.Equal("not-configured", result.Outcome);
        Assert.Equal("not-configured", result.Teams);
        Assert.Equal("not-configured", result.Email);
        Assert.Equal(0, fixture.Teams.Calls);
        Assert.Equal(0, fixture.Email.Calls);
        Assert.Equal(0, fixture.Store.Writes);
        Assert.Single(fixture.Logger.Messages, message => message.StartsWith("Credential alert channel configuration:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, 403)]
    [InlineData((HttpStatusCode)0, 0)]
    [InlineData(null, 0)]
    public async Task ScanFailureLogsStatusAndDoesNotTouchStoreOrSend(HttpStatusCode? statusCode, int loggedStatus)
    {
        var fixture = new Fixture();
        var failure = new DirectoryResponseException(statusCode);
        fixture.Source.Failure = failure;

        Assert.Same(failure, await Assert.ThrowsAsync<DirectoryResponseException>(() => fixture.RunAsync()));

        Assert.Equal(0, fixture.Store.Reads);
        Assert.Equal(0, fixture.Store.Writes);
        Assert.Equal(0, fixture.Store.Deletes);
        Assert.Equal(0, fixture.Teams.Calls);
        Assert.Equal(0, fixture.Email.Calls);
        var summary = Assert.Single(fixture.Logger.Summaries);
        Assert.Contains("scan-failed", summary);
        Assert.Contains("0 managed identities ignored", summary);
        Assert.Equal($"Credential scan failed: Graph status {loggedStatus}", Assert.Single(fixture.Logger.Errors));
    }

    [Fact]
    public async Task StateWriteFailureAfterSendEscapesAndLeavesAlertForNextRun()
    {
        var fixture = new Fixture();
        fixture.Store.FailWrite = true;

        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.RunAsync());

        Assert.Equal(1, fixture.Teams.Calls);
        Assert.Equal(1, fixture.Email.Calls);
        Assert.Empty(fixture.Store.Alerts);
        Assert.Contains("sent", Assert.Single(fixture.Logger.Summaries));
        Assert.Contains("Could not save credential alert state: InvalidOperationException", fixture.Logger.Messages);
        Assert.DoesNotContain(fixture.Logger.Messages, message => message.Contains("ignored detail", StringComparison.Ordinal));

        fixture.Store.FailWrite = false;
        Assert.Single((await fixture.RunAsync()).NewAlerts);
        Assert.Equal(2, fixture.Teams.Calls);
    }

    private sealed class Fixture
    {
        private readonly CredentialMonitorService _monitor;

        public Fixture(AgentConfiguration? config = null)
        {
            config ??= new AgentConfiguration
            {
                ReportSharedMailbox = "shared" + "@" + "example.test",
                OrganizationDomain = "example.test",
                ReportRecipients = "operator" + "@" + "example.test, outside" + "@" + "example.invalid",
                ReportTeamsWebhookUrl = "https://webhook.example.test"
            };
            var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
            var options = new CredentialMonitorOptions(config, profile, NullLogger<CredentialMonitorOptions>.Instance);
            _monitor = new CredentialMonitorService(Source, Store, options, profile, Teams, Email, Logger);
        }

        public SourceFake Source { get; } = new();
        public StoreFake Store { get; } = new();
        public TeamsFake Teams { get; } = new();
        public EmailFake Email { get; } = new();
        public RecordingLogger Logger { get; } = new();
        public RawCredential Credential => Source.Owner.Credentials[0];

        public Task<CredentialCheckResult> RunAsync(bool dryRun = false, DateTimeOffset? now = null,
            CancellationToken? ct = null) =>
            _monitor.RunAsync(dryRun, new FixedTimeProvider(now ?? Now), ct ?? Ct);
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }

    private sealed class SourceFake : ICredentialSource
    {
        public CredentialOwner Owner { get; set; } = new(CredentialOwnerType.Application, Guid.NewGuid(),
            Guid.NewGuid(), "Demo app", [new RawCredential(CredentialKind.Secret, Guid.NewGuid(), "Demo",
                Now.AddDays(-1), Now.AddDays(10))]);
        public DirectoryResponseException? Failure { get; set; }

        public Task<CredentialScan> ScanAsync(CancellationToken ct) => Failure is { } failure
            ? Task.FromException<CredentialScan>(failure)
            : Task.FromResult(new CredentialScan([Owner], 1, 2, 3));
    }

    private sealed class StoreFake : ICredentialAlertStore
    {
        public Dictionary<(Guid, Guid), StoredAlert> Alerts { get; } = [];
        public int Reads { get; private set; }
        public int Writes { get; private set; }
        public int Deletes { get; private set; }
        public bool FailWrite { get; set; }

        public Task<IReadOnlyDictionary<(Guid, Guid), StoredAlert>> GetAllAsync(CancellationToken ct)
        {
            Reads++;
            return Task.FromResult<IReadOnlyDictionary<(Guid, Guid), StoredAlert>>(Alerts);
        }

        public Task SetAsync(Guid objectId, Guid keyId, int bucket, DateTimeOffset endDateTime,
            CancellationToken ct)
        {
            Writes++;
            if (FailWrite)
                return Task.FromException(new InvalidOperationException("ignored detail"));
            Alerts[(objectId, keyId)] = new StoredAlert(bucket, endDateTime);
            return Task.CompletedTask;
        }

        public Task DeleteExceptAsync(IReadOnlySet<(Guid, Guid)> keep, CancellationToken ct)
        {
            Deletes++;
            foreach (var key in Alerts.Keys.Except(keep).ToArray())
                Alerts.Remove(key);
            return Task.CompletedTask;
        }
    }

    private sealed class TeamsFake : ITeamsNotifier
    {
        public int Calls { get; private set; }
        public bool Accept { get; set; } = true;
        public bool FailWithException { get; set; }
        public Action? OnSend { get; set; }

        public Task<bool> PostAsync(string url, string payloadJson, CancellationToken ct)
        {
            Calls++;
            OnSend?.Invoke();
            return FailWithException ? Task.FromException<bool>(new HttpRequestException("ignored detail"))
                : Task.FromResult(Accept);
        }
    }

    private sealed class EmailFake : INotificationEmailSender
    {
        public int Calls { get; private set; }
        public bool Accept { get; set; } = true;

        public Task<bool> SendNotificationAsync(string subject, string htmlBody, string recipientsCsv, CancellationToken ct)
        {
            Calls++;
            Assert.Equal("operator" + "@" + "example.test", recipientsCsv);
            return Task.FromResult(Accept);
        }
    }

    private sealed class RecordingLogger : ILogger<CredentialMonitorService>
    {
        public List<string> Messages { get; } = [];
        public List<string> Errors { get; } = [];
        public IReadOnlyList<string> Summaries => Messages
            .Where(message => message.StartsWith("Credential check:", StringComparison.Ordinal)).ToArray();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Assert.Null(exception);
            var message = formatter(state, exception);
            Messages.Add(message);
            if (logLevel == LogLevel.Error)
                Errors.Add(message);
        }
    }
}

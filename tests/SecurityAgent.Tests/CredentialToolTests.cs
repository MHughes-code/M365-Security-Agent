using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;

using Xunit;

namespace SecurityAgent.Tests;

public class CredentialToolTests
{
    [Theory]
    [InlineData("{}", 30)]
    [InlineData("{\"days_ahead\":null}", 30)]
    [InlineData("{\"days_ahead\":\"90\"}", 30)]
    [InlineData("{\"days_ahead\":1.5}", 30)]
    [InlineData("{\"days_ahead\":0}", 1)]
    [InlineData("{\"days_ahead\":400}", 365)]
    [InlineData("{\"days_ahead\":9999999999999999999999}", 365)]
    [InlineData("{\"days_ahead\":-9999999999999999999999}", 1)]
    public void DefaultsAndClamps(string json, int days)
    {
        using var args = JsonDocument.Parse(json);
        Assert.Equal(days, ToolExecutionService.GetCredentialDaysAhead(args.RootElement));
    }

    [Fact]
    public async Task ToolCapsResultsAndOnlyReturnsAllowedMetadata()
    {
        var now = DateTimeOffset.UtcNow;
        var first = new RawCredential(CredentialKind.Secret, Guid.NewGuid(), "Demo secret", now.AddDays(-1),
            now.AddDays(3));
        var credentials = Enumerable.Range(0, 53).Select(index => first with
        {
            KeyId = Guid.NewGuid(), EndDateTime = first.EndDateTime.AddMinutes(index)
        }).ToArray();
        var owner = new CredentialOwner(CredentialOwnerType.Application, Guid.NewGuid(), Guid.NewGuid(),
            "Demo app", credentials);
        var config = new AgentConfiguration();
        var service = CreateService(new SourceFake(new CredentialScan([owner], 1, 2, 3)), config);

        var json = await service.ExecuteAsync("get_expiring_credentials", "{}");

        using var document = JsonDocument.Parse(json);
        Assert.Equal(3, document.RootElement.GetProperty("omitted").GetInt32());
        Assert.Equal(3, document.RootElement.GetProperty("skippedEntries").GetInt32());
        var records = document.RootElement.GetProperty("records");
        Assert.Equal(50, records.GetArrayLength());
        Assert.Equal("Demo app", records[0].GetProperty("ownerName").GetString());
        Assert.Equal("Demo secret", records[0].GetProperty("credentialName").GetString());
        Assert.Equal(7, records[0].EnumerateObject().Count());
        Assert.DoesNotContain(owner.ObjectId.ToString(), json);
        Assert.DoesNotContain(owner.AppId.ToString(), json);
    }

    [Fact]
    public async Task ToolReturnsAGenericScanError()
    {
        var service = CreateService(new SourceFake(null), new AgentConfiguration());

        Assert.Equal("""{"error":"Could not read credential expiry data."}""",
            await service.ExecuteAsync("get_expiring_credentials", "{}"));
    }

    [Fact]
    public async Task ToolLogsGraphStatusAndReturnsGenericScanError()
    {
        var logger = new WarningLogger();
        var source = new SourceFake(null, new DirectoryResponseException(HttpStatusCode.Forbidden));
        var service = CreateService(source, new AgentConfiguration(), logger);

        Assert.Equal("""{"error":"Could not read credential expiry data."}""",
            await service.ExecuteAsync("get_expiring_credentials", "{}"));
        Assert.Equal("Credential scan failed: Graph status 403", Assert.Single(logger.Warnings));
    }

    private static ToolExecutionService CreateService(ICredentialSource source, AgentConfiguration config,
        ILogger<ToolExecutionService>? logger = null)
    {
        var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
        var options = new CredentialMonitorOptions(config, profile, NullLogger<CredentialMonitorOptions>.Instance);
        return new ToolExecutionService(null!, null!, null!, null!, null!, null!, null!, source, options,
            logger ?? NullLogger<ToolExecutionService>.Instance);
    }

    private sealed class SourceFake(CredentialScan? scan, Exception? failure = null) : ICredentialSource
    {
        public Task<CredentialScan> ScanAsync(CancellationToken ct) => scan is not null
            ? Task.FromResult(scan)
            : Task.FromException<CredentialScan>(failure ?? new InvalidOperationException("ignored detail"));
    }

    private sealed class WarningLogger : ILogger<ToolExecutionService>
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

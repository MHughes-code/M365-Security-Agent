using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Logging;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class CleanupTests
{
    [Fact]
    public void ReadmeLinksToConfigurationReference()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecurityAgent.sln")))
            root = root.Parent;
        Assert.NotNull(root);
        var readme = File.ReadAllText(Path.Combine(root.FullName, "README.md"));
        Assert.Contains("](docs/CONFIGURATION.md)", readme, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("file or folder", "files or folders")]
    [InlineData("file or folder was", "files or folders were")]
    [InlineData("person", "people")]
    [InlineData("event had no item and is not shown", "events had no item and are not shown")]
    [InlineData("guest account", "guest accounts")]
    [InlineData("unredeemed invitation", "unredeemed invitations")]
    [InlineData("device has a Defender coverage gap", "devices have Defender coverage gaps")]
    [InlineData("vulnerability", "vulnerabilities")]
    [InlineData("device", "devices")]
    [InlineData("device has", "devices have")]
    [InlineData("day", "days")]
    public void ReportUsesSingularOnlyAtOne(string singular, string plural)
    {
        Assert.Equal(plural, ReportGeneratorService.Plural(0, singular, plural));
        Assert.Equal(singular, ReportGeneratorService.Plural(1, singular, plural));
        Assert.Equal(plural, ReportGeneratorService.Plural(2, singular, plural));
    }

    [Theory]
    [InlineData("""{"error":{"code":"Request.Bad-Value_3","message":"Spreadsheet.xlsx"}}""", "Request.Bad-Value_3")]
    [InlineData($$$$$$$$"""{"error":{"code":"user{{{{{{{{"@"}}}}}}}}example.test"}}""", null)]
    [InlineData("""{"error":{"code":"https://example.test/private"}}""", null)]
    [InlineData("""{"error":{"code":"Issue\n"}}""", null)]
    [InlineData("""{"error":{"code":43}}""", null)]
    [InlineData("""{"error":"missing object"}""", null)]
    [InlineData("not JSON", null)]
    public void ErrorResponsesLogOnlyStatusAndValidatedCode(string body, string? code)
    {
        var logger = new CleanupLogger<GraphApiService>();
        using var response = new HttpResponseMessage(HttpStatusCode.BadRequest);
        SafeApiLog.Response(logger, "Graph request failed", response, body);
        var entry = Assert.Single(logger.Entries);
        Assert.Null(entry.Exception);
        Assert.Equal(code is null ? "Graph request failed: HTTP 400" : $"Graph request failed: HTTP 400, service error {code}",
            entry.Message);
    }

    [Fact]
    public void LogsExceptionStatusTypesAndMethodFramesWithoutAttachingException()
    {
        var logger = new CleanupLogger<GraphApiService>();
        try
        {
            throw new HttpRequestException("private" + "@" + "partner.test stored in Private.xlsx",
                new InvalidOperationException("https://example.test/private"), HttpStatusCode.BadGateway);
        }
        catch (HttpRequestException ex)
        {
            SafeApiLog.Failure(logger, "Remote request failed", ex);
        }
        var entry = Assert.Single(logger.Entries);
        Assert.Null(entry.Exception);
        Assert.Contains("HttpRequestException", entry.Message);
        Assert.Contains("status 502", entry.Message);
        Assert.Contains("InvalidOperationException", entry.Message);
        Assert.Contains(nameof(LogsExceptionStatusTypesAndMethodFramesWithoutAttachingException), entry.Message);
        Assert.DoesNotContain("private", entry.Message, StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed class CleanupLogger<T> : ILogger<T>
{
    public ConcurrentQueue<(LogLevel Level, string Message, Exception? Exception)> Entries { get; } = new();
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter) => Entries.Enqueue((logLevel, formatter(state, exception), exception));
}

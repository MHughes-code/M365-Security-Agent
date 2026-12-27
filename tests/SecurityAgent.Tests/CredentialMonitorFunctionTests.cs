using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using SecurityAgent.Functions;
using SecurityAgent.Models;

using Xunit;

namespace SecurityAgent.Tests;

public class CredentialMonitorFunctionTests
{
    [Theory]
    [InlineData(null, true, true)]
    [InlineData("true", true, true)]
    [InlineData("FALSE", true, false)]
    [InlineData("yes", false, true)]
    [InlineData(" true ", false, true)]
    [InlineData("", false, true)]
    public void ParsesExactlyOneBooleanValueWhenPresent(string? value, bool valid, bool expected)
    {
        Assert.Equal(valid, CredentialMonitorFunction.TryParseDryRun(value is not null, new StringValues(value), out var dryRun));
        Assert.Equal(expected, dryRun);
    }

    [Fact]
    public void DuplicateValuesAreRejectedEvenIfTheyAgree()
    {
        Assert.False(CredentialMonitorFunction.TryParseDryRun(true, new StringValues(["false", "false"]), out _));
    }

    [Fact]
    public void MvcJsonUsesCamelCasePropertiesAndStringEnumsInBothArrays()
    {
        var services = new ServiceCollection();
        services.AddMvcCore();
        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<JsonOptions>>().Value.JsonSerializerOptions;
        var record = new CredentialRecord(CredentialOwnerType.ServicePrincipal, Guid.NewGuid(), Guid.NewGuid(),
            "Demo app", CredentialKind.Certificate, Guid.NewGuid(), "Demo certificate",
            new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero), 3, 7, false);
        var result = new CredentialCheckResult("dry-run", [record], [record], "skipped", "skipped", 0, 0, 3);

        using var document = JsonSerializer.SerializeToDocument(result, options);

        Assert.Equal(3, document.RootElement.GetProperty("managedIdentities").GetInt32());
        foreach (var collection in new[] { "records", "newAlerts" })
        {
            var entry = Assert.Single(document.RootElement.GetProperty(collection).EnumerateArray());
            Assert.Equal("ServicePrincipal", entry.GetProperty("ownerType").GetString());
            Assert.Equal("Certificate", entry.GetProperty("kind").GetString());
        }
    }
}

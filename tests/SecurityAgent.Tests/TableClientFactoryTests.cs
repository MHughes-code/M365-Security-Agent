using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public class TableClientFactoryTests
{
    [Theory]
    [InlineData("AzureWebJobsStorage", "DefaultEndpointsProtocol=https;AccountName=teststorage;AccountKey=dGVzdA==;EndpointSuffix=core.windows.net",
        "https://teststorage.table.core.windows.net/")]
    [InlineData("AzureWebJobsStorage:accountName", " teststorage ", "https://teststorage.table.core.windows.net/")]
    [InlineData("AzureWebJobsStorage:tableServiceUri", "https://tables.example.invalid/", "https://tables.example.invalid/")]
    [InlineData("AzureWebJobsStorage", " ", "http://127.0.0.1:10002/devstoreaccount1")]
    public void ResolvesEndpoint(string key, string value, string expected)
    {
        var factory = CreateFactory(new() { [key] = value });
        Assert.Equal(new Uri(expected), factory.Create(NullLogger<TableClientFactory>.Instance).Uri);
    }

    [Theory]
    [InlineData("AzureWebJobsStorage:accountName", "Invalid")]
    [InlineData("AzureWebJobsStorage:tableServiceUri", "http://tables.example.invalid")]
    [InlineData("AzureWebJobsStorage:managedIdentityResourceId", "/test/resource")]
    [InlineData("AzureWebJobsStorage:credential", "managedidentity")]
    public void RejectsInvalidOrPartialIdentitySettings(string key, string value)
    {
        var error = Assert.Throws<InvalidOperationException>(() => CreateFactory(new() { [key] = value }));
        if (key.EndsWith(":credential", StringComparison.Ordinal))
            Assert.Equal("Identity-based AzureWebJobsStorage needs accountName or tableServiceUri.", error.Message);
    }

    [Fact]
    public void TableEndpointTakesPrecedenceOverAccountAndDifferentIdentitiesWarn()
    {
        var factory = CreateFactory(new()
        {
            ["AzureWebJobsStorage:accountName"] = "teststorage",
            ["AzureWebJobsStorage:tableServiceUri"] = "https://tables.example.invalid",
            ["AzureWebJobsStorage:clientId"] = Guid.NewGuid().ToString()
        }, Guid.NewGuid().ToString());
        var logger = new TestLogger<TableClientFactory>();
        Assert.Equal(new Uri("https://tables.example.invalid/"), factory.Create(logger).Uri);
        Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning &&
            entry.Message.Contains("Using the storage identity", StringComparison.Ordinal));
    }

    [Fact]
    public void ConnectionStringTakesPrecedenceOverIdentitySettings()
    {
        var factory = CreateFactory(new()
        {
            ["AzureWebJobsStorage"] = "UseDevelopmentStorage=true",
            ["AzureWebJobsStorage:managedIdentityResourceId"] = "/test/resource"
        });
        Assert.Equal(new Uri("http://127.0.0.1:10002/devstoreaccount1"),
            factory.Create(NullLogger<TableClientFactory>.Instance).Uri);
    }

    private static TableClientFactory CreateFactory(Dictionary<string, string?> values, string? appIdentity = null) =>
        new(new ConfigurationBuilder().AddInMemoryCollection(values).Build(),
            new AppCredentialFactory(appIdentity is null ? AppCredentialFactoryTests.LegacyConfiguration() :
                new AgentConfiguration { ManagedIdentityClientId = appIdentity }));
}

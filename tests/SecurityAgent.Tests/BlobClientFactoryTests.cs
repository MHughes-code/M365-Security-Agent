using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public class BlobClientFactoryTests
{
    [Theory]
    [InlineData(null, null, "http://127.0.0.1:10000/devstoreaccount1")]
    [InlineData("AzureWebJobsStorage:accountName", " teststorage ", "https://teststorage.blob.core.windows.net/")]
    [InlineData("AzureWebJobsStorage:blobServiceUri", "https://blob.example.invalid/", "https://blob.example.invalid/")]
    public void ResolvesEndpoint(string? key, string? value, string expected)
    {
        var config = new Dictionary<string, string?>();
        if (key is not null)
            config[key] = value;
        Assert.Equal(new Uri(expected), Create(config).Create(NullLogger<BlobClientFactory>.Instance).Uri);
    }

    [Fact]
    public void UsesConnectionStringBeforeIdentitySettingsAndExplicitUriBeforeAccountName()
    {
        var settings = new Dictionary<string, string?>
        {
            ["AzureWebJobsStorage"] = " UseDevelopmentStorage=true ",
            ["AzureWebJobsStorage:accountName"] = "teststorage",
            ["AzureWebJobsStorage:blobServiceUri"] = "https://blob.example.invalid/"
        };
        Assert.Equal(10000, Create(settings).Create(NullLogger<BlobClientFactory>.Instance).Uri.Port);
        settings.Remove("AzureWebJobsStorage");
        Assert.Equal("blob.example.invalid", Create(settings).Create(NullLogger<BlobClientFactory>.Instance).Uri.Host);
    }

    [Theory]
    [InlineData("accountName", "Invalid")]
    [InlineData("blobServiceUri", "http://blob.example.invalid/")]
    [InlineData("managedIdentityResourceId", "/test/resource")]
    [InlineData("credential", "managedidentity")]
    public void RejectsInvalidOrPartialIdentitySettings(string key, string value) =>
        Assert.Throws<InvalidOperationException>(() => Create(new() { ["AzureWebJobsStorage:" + key] = value }));

    [Fact]
    public void UsesStorageClientIdWhenDifferentFromTheAppIdentity()
    {
        var configured = Guid.NewGuid().ToString();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["AzureWebJobsStorage:accountName"] = "teststorage",
            ["AzureWebJobsStorage:clientId"] = configured
        }).Build();
        var identity = new AppCredentialFactory(new AgentConfiguration { ManagedIdentityClientId = Guid.NewGuid().ToString() });
        var resolver = new StorageEndpointResolver(configuration, identity, "blob");

        Assert.IsType<Azure.Identity.ManagedIdentityCredential>(
            resolver.CreateCredential(NullLogger.Instance, "blobs", out var selected));
        Assert.Equal(configured, selected);
    }

    private static BlobClientFactory Create(Dictionary<string, string?> config) =>
        new(new ConfigurationBuilder().AddInMemoryCollection(config).Build(),
            new AppCredentialFactory(AppCredentialFactoryTests.LegacyConfiguration()));
}

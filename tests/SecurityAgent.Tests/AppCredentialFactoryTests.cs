using Azure.Identity;
using SecurityAgent.Config;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public class AppCredentialFactoryTests
{
    internal static AgentConfiguration LegacyConfiguration() => new()
    {
        TenantId = Guid.NewGuid().ToString(),
        ClientId = Guid.NewGuid().ToString(),
        ClientSecret = string.Concat("test", "-secret")
    };

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    public void EmptyIdentityUsesClientSecret(string value)
    {
        var config = LegacyConfiguration();
        config.ManagedIdentityClientId = value;
        var factory = new AppCredentialFactory(config);
        Assert.Equal("client-secret", factory.Mode);
        Assert.IsType<ClientSecretCredential>(factory.Credential);
    }

    [Fact]
    public void ValidIdentityUsesManagedIdentityWithoutLegacySettings()
    {
        var id = Guid.NewGuid();
        var factory = new AppCredentialFactory(new AgentConfiguration { ManagedIdentityClientId = $" {id:B} " });
        Assert.Equal("managed-identity", factory.Mode);
        Assert.Equal(id.ToString("D"), factory.ManagedIdentityClientId);
        Assert.IsType<ManagedIdentityCredential>(factory.Credential);
    }

    [Theory]
    [InlineData("test-invalid-value")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public void InvalidIdentityDoesNotEchoValue(string value)
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            new AppCredentialFactory(new AgentConfiguration { ManagedIdentityClientId = value }));
        Assert.Equal("AgentConfiguration:ManagedIdentityClientId must be a non-empty GUID.", error.Message);
    }

    [Fact]
    public void OpenAiRequiresAnIdentityOrKey()
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            AppCredentialFactory.ValidateOpenAiAuthentication("", " "));
        Assert.Equal("Set AgentConfiguration:OpenAiApiKey, or AgentConfiguration:ManagedIdentityClientId to use Entra ID.",
            error.Message);
        AppCredentialFactory.ValidateOpenAiAuthentication("", "test-key");
        AppCredentialFactory.ValidateOpenAiAuthentication(Guid.NewGuid().ToString(), "");
    }
}

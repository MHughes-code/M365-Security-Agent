using Microsoft.Agents.Authentication;
using Microsoft.Agents.Authentication.Msal;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SecurityAgent.Config;
using Xunit;

namespace SecurityAgent.Tests;

public class BotConfigurationTests
{
    private const string AppId = "10000000-0000-0000-0000-000000000001";
    private const string IdentityId = "10000000-0000-0000-0000-000000000002";
    private const string Tenant = "10000000-0000-0000-0000-000000000003";
    private const string OverrideId = "10000000-0000-0000-0000-000000000004";

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void ResolvesBothModesAndCreatesUsableSdkConnections(bool managed, bool explicitSettings)
    {
        var config = Config(
            ("BotConfiguration__AuthType", managed ? "usermanagedidentity" : "CLIENTSECRET"),
            ("BotConfiguration:MicrosoftAppId", explicitSettings ? OverrideId : ""),
            ("BotConfiguration:MicrosoftAppTenantId", explicitSettings ? OverrideId : ""),
            ("BotConfiguration:MicrosoftAppPassword", explicitSettings ? "explicit-test-value" : ""));
        var agent = Agent();
        var bot = BotConfiguration.Resolve(config, agent, BotConfiguration.ReadAuthType(config));
        Assert.Equal(explicitSettings ? OverrideId : managed ? IdentityId : AppId, bot.MicrosoftAppId);
        Assert.Equal(explicitSettings ? OverrideId : Tenant, bot.MicrosoftAppTenantId);
        Assert.Equal(managed, bot.PasswordIgnored);
        Assert.Equal(managed ? "" : explicitSettings ? "explicit-test-value" : agent.ClientSecret,
            bot.MicrosoftAppPassword);

        var sdk = bot.CreateConnectionConfiguration();
        const string prefix = "Connections:ServiceConnection:Settings:";
        Assert.Equal(bot.AuthType.ToString(), sdk[prefix + "AuthType"]);
        Assert.Equal(bot.MicrosoftAppId, sdk[prefix + "ClientId"]);
        Assert.Equal("https://api.botframework.com/.default", sdk[prefix + "Scopes:0"]);
        Assert.Equal(managed ? null : bot.MicrosoftAppPassword, sdk[prefix + "ClientSecret"]);
        Assert.Equal(managed ? null : $"https://login.microsoftonline.com/{bot.MicrosoftAppTenantId}",
            sdk[prefix + "AuthorityEndpoint"]);
        Assert.Equal("*", sdk["ConnectionsMap:0:ServiceUrl"]);
        Assert.Equal("ServiceConnection", sdk["ConnectionsMap:0:Connection"]);

        using var provider = new ServiceCollection().AddLogging().AddHttpClient()
            .AddSingleton<IConnections>(sp => new ConfigurationConnections(sp, sdk))
            .BuildServiceProvider();
        var connections = provider.GetRequiredService<IConnections>();
        Assert.IsType<MsalAuth>(connections.GetConnection("ServiceConnection"));
    }

    [Fact]
    public void BlankRawValueFallsThroughAndNonblankRawValueWins()
    {
        var config = Config(("BotConfiguration__AuthType", " "),
            ("BotConfiguration__MicrosoftAppId", "\t"), ("BotConfiguration:MicrosoftAppId", OverrideId),
            ("BotConfiguration__MicrosoftAppTenantId", OverrideId), ("BotConfiguration:MicrosoftAppTenantId", Tenant));
        Assert.Equal(BotAuthType.ClientSecret, BotConfiguration.ReadAuthType(config));
        var bot = BotConfiguration.Resolve(config, Agent(), BotAuthType.ClientSecret);
        Assert.Equal(OverrideId, bot.MicrosoftAppId);
        Assert.Equal(OverrideId, bot.MicrosoftAppTenantId);
    }

    [Fact]
    public void ManagedIdentityStartsWithoutLegacyValues()
    {
        var agent = new AgentConfiguration { ManagedIdentityClientId = IdentityId, TenantId = Tenant };
        var bot = BotConfiguration.Resolve(Config(), agent, BotAuthType.UserManagedIdentity);
        Assert.Equal(IdentityId, bot.MicrosoftAppId);
        Assert.False(bot.PasswordIgnored);
    }

    [Theory]
    [InlineData("MicrosoftAppId", "bad-id")]
    [InlineData("MicrosoftAppId", "00000000-0000-0000-0000-000000000000")]
    [InlineData("MicrosoftAppTenantId", "bad-tenant")]
    [InlineData("MicrosoftAppTenantId", "00000000-0000-0000-0000-000000000000")]
    [InlineData("AllowedCallerAppIds", "bad-caller")]
    [InlineData("AllowedCallerAppIds", ", ")]
    public void RejectsInvalidIds(string setting, string value)
    {
        var config = Config(($"BotConfiguration:{setting}", value));
        Assert.Contains(setting, Assert.Throws<InvalidOperationException>(() =>
            BotConfiguration.Resolve(config, Agent(), BotAuthType.ClientSecret)).Message);
    }

    [Fact]
    public void RejectsUnknownModeOrMissingPassword()
    {
        Assert.Throws<InvalidOperationException>(() =>
            BotConfiguration.ReadAuthType(Config(("BotConfiguration:AuthType", "other"))));
        var agent = Agent();
        agent.ClientSecret = "";
        Assert.Throws<InvalidOperationException>(() =>
            BotConfiguration.Resolve(Config(), agent, BotAuthType.ClientSecret));
    }

    [Theory]
    [InlineData(false, false, false, true, false, false)]
    [InlineData(true, true, true, false, false, false)]
    [InlineData(true, true, true, true, false, true)]
    [InlineData(true, true, false, false, true, false)]
    [InlineData(true, false, true, false, true, false)]
    [InlineData(true, false, false, true, true, true)]
    public void VaultReadsAreIndependent(bool useVault, bool managed, bool explicitPassword, bool openAiName,
        bool expectApp, bool expectOpenAi)
    {
        var config = Config(("KeyVaultUri", useVault ? "https://vault.example.invalid" : ""),
            ("KeyVault:ClientSecretName", "app-test"),
            ("KeyVault:OpenAiKeyName", openAiName ? "openai-test" : ""),
            ("BotConfiguration:MicrosoftAppPassword", explicitPassword ? "explicit-test-value" : " "));
        var agent = Agent();
        agent.ManagedIdentityClientId = managed ? IdentityId : "";
        agent.OpenAiApiKey = string.Concat("configured", "-test-value");
        var creates = 0;
        var names = new List<string>();
        BotConfiguration.LoadVaultSecrets(config, agent,
            managed && explicitPassword ? BotAuthType.UserManagedIdentity : BotAuthType.ClientSecret,
            _ =>
            {
                creates++;
                return name =>
                {
                    names.Add(name);
                    return $"vault-{name}";
                };
            });

        Assert.Equal(expectApp || expectOpenAi ? 1 : 0, creates);
        Assert.Equal(expectApp, names.Contains("app-test"));
        Assert.Equal(expectOpenAi, names.Contains("openai-test"));
        Assert.Equal(expectApp ? "vault-app-test" : "agent-test-value", agent.ClientSecret);
        Assert.Equal(expectOpenAi ? "vault-openai-test" : "configured-test-value", agent.OpenAiApiKey);
        if (explicitPassword && !managed)
        {
            Assert.Equal("explicit-test-value", BotConfiguration.Resolve(
                config, agent, BotAuthType.ClientSecret).MicrosoftAppPassword);
        }
    }

    private static AgentConfiguration Agent() => new()
    {
        ClientId = AppId,
        ManagedIdentityClientId = IdentityId,
        TenantId = Tenant,
        ClientSecret = string.Concat("agent", "-test-value")
    };

    private static IConfiguration Config(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder().AddInMemoryCollection(
            values.Select(value => new KeyValuePair<string, string?>(value.Key, value.Value))).Build();
}

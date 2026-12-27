using Microsoft.Extensions.Configuration;

namespace SecurityAgent.Config;

public class BotConfiguration
{
    private const string ConnectionName = "ServiceConnection";
    private const string BotServiceScope = "https://api.botframework.com/.default";
    private const string DefaultServiceUrlHosts = "smba.trafficmanager.net,*.botframework.com";

    public BotAuthType AuthType { get; init; }
    public string MicrosoftAppId { get; init; } = "";
    public string MicrosoftAppPassword { get; init; } = "";
    public string MicrosoftAppTenantId { get; init; } = "";
    public IReadOnlySet<Guid> AllowedCallerAppIds { get; init; } = new HashSet<Guid>();
    public IReadOnlyList<string> AllowedServiceUrlHosts { get; init; } = [];
    internal bool PasswordIgnored { get; init; }

    internal static BotAuthType ReadAuthType(IConfiguration configuration)
    {
        var value = ReadSetting(configuration, nameof(AuthType));
        if (value is null || value.Equals(nameof(BotAuthType.ClientSecret), StringComparison.OrdinalIgnoreCase))
            return BotAuthType.ClientSecret;
        if (value.Equals(nameof(BotAuthType.UserManagedIdentity), StringComparison.OrdinalIgnoreCase))
            return BotAuthType.UserManagedIdentity;
        throw new InvalidOperationException("BotConfiguration:AuthType must be ClientSecret or UserManagedIdentity.");
    }

    internal static BotConfiguration Resolve(IConfiguration configuration, AgentConfiguration agent, BotAuthType authType)
    {
        var useIdentity = authType == BotAuthType.UserManagedIdentity;
        var appId = ReadSetting(configuration, nameof(MicrosoftAppId)) ??
            (useIdentity ? agent.ManagedIdentityClientId : agent.ClientId);
        var tenant = ReadSetting(configuration, nameof(MicrosoftAppTenantId)) ?? agent.TenantId;
        var password = ReadSetting(configuration, nameof(MicrosoftAppPassword)) ?? agent.ClientSecret;

        var resolvedAppId = RequireGuid(appId, nameof(MicrosoftAppId));
        var resolvedTenant = RequireGuid(tenant, nameof(MicrosoftAppTenantId));
        if (!useIdentity && string.IsNullOrWhiteSpace(password))
            throw new InvalidOperationException("BotConfiguration:MicrosoftAppPassword is required in ClientSecret mode.");

        return new BotConfiguration
        {
            AuthType = authType,
            MicrosoftAppId = resolvedAppId.ToString("D"),
            MicrosoftAppTenantId = resolvedTenant.ToString("D"),
            MicrosoftAppPassword = useIdentity ? "" : password,
            PasswordIgnored = useIdentity && !string.IsNullOrWhiteSpace(password),
            AllowedCallerAppIds = (ReadSetting(configuration, nameof(AllowedCallerAppIds))
                ?.Split(',', StringSplitOptions.TrimEntries) ?? [])
                .Select(value => RequireGuid(value, nameof(AllowedCallerAppIds))).ToHashSet(),
            AllowedServiceUrlHosts = Split(ReadSetting(configuration, nameof(AllowedServiceUrlHosts)) ?? DefaultServiceUrlHosts)
        };
    }

    internal static void LoadVaultSecrets(IConfiguration configuration, AgentConfiguration agent, BotAuthType authType,
        Func<Uri, Func<string, string>> createSecretReader)
    {
        var vaultUri = configuration["KeyVaultUri"];
        if (string.IsNullOrWhiteSpace(vaultUri))
            return;

        var readAppSecret = string.IsNullOrWhiteSpace(agent.ManagedIdentityClientId) ||
            (authType == BotAuthType.ClientSecret && ReadSetting(configuration, nameof(MicrosoftAppPassword)) is null);
        var openAiKeyName = configuration["KeyVault:OpenAiKeyName"];
        if (!readAppSecret && string.IsNullOrWhiteSpace(openAiKeyName))
            return;

        var readSecret = createSecretReader(new Uri(vaultUri));
        if (readAppSecret)
            agent.ClientSecret = readSecret(configuration["KeyVault:ClientSecretName"] ?? "SecurityAgent-ClientSecret");

        if (!string.IsNullOrWhiteSpace(openAiKeyName))
        {
            var vaultKey = readSecret(openAiKeyName);
            if (!string.IsNullOrWhiteSpace(vaultKey))
                agent.OpenAiApiKey = vaultKey;
        }
    }

    internal IConfiguration CreateConnectionConfiguration()
    {
        const string prefix = "Connections:" + ConnectionName + ":Settings:";
        var settings = new Dictionary<string, string?>
        {
            [prefix + "AuthType"] = AuthType.ToString(),
            [prefix + "ClientId"] = MicrosoftAppId,
            [prefix + "Scopes:0"] = BotServiceScope,
            ["ConnectionsMap:0:ServiceUrl"] = "*",
            ["ConnectionsMap:0:Connection"] = ConnectionName
        };
        if (AuthType == BotAuthType.ClientSecret)
        {
            settings[prefix + "ClientSecret"] = MicrosoftAppPassword;
            settings[prefix + "AuthorityEndpoint"] = $"https://login.microsoftonline.com/{MicrosoftAppTenantId}";
        }

        return new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
    }

    private static string? ReadSetting(IConfiguration configuration, string name) =>
        Present(configuration[$"BotConfiguration__{name}"]) ?? Present(configuration[$"BotConfiguration:{name}"]);

    private static string? Present(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    private static string[] Split(string? value) =>
        value?.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries) ?? [];

    private static Guid RequireGuid(string? value, string setting) =>
        Guid.TryParse(value, out var id) && id != Guid.Empty
            ? id
            : throw new InvalidOperationException($"BotConfiguration:{setting} must contain a non-empty GUID.");
}

public enum BotAuthType
{
    ClientSecret,
    UserManagedIdentity
}

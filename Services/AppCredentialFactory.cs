using Azure.Core;
using Azure.Identity;
using SecurityAgent.Config;

namespace SecurityAgent.Services;

public sealed class AppCredentialFactory
{
    public AppCredentialFactory(AgentConfiguration config)
    {
        ManagedIdentityClientId = ValidateManagedIdentityClientId(config.ManagedIdentityClientId);
        Credential = ManagedIdentityClientId is string clientId
            ? new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(clientId))
            : new ClientSecretCredential(config.TenantId, config.ClientId, config.ClientSecret);
    }

    public TokenCredential Credential { get; }
    public string Mode => ManagedIdentityClientId is null ? "client-secret" : "managed-identity";
    internal string? ManagedIdentityClientId { get; }

    internal static string? ValidateManagedIdentityClientId(string? value)
    {
        value = value?.Trim();
        if (string.IsNullOrEmpty(value))
            return null;

        if (!Guid.TryParse(value, out var id) || id == Guid.Empty)
            throw new InvalidOperationException(
                "AgentConfiguration:ManagedIdentityClientId must be a non-empty GUID.");

        return id.ToString("D");
    }

    internal static void ValidateOpenAiAuthentication(string? managedIdentityClientId, string? apiKey)
    {
        if (string.IsNullOrWhiteSpace(managedIdentityClientId) && string.IsNullOrWhiteSpace(apiKey))
            throw new InvalidOperationException(
                "Set AgentConfiguration:OpenAiApiKey, or AgentConfiguration:ManagedIdentityClientId to use Entra ID.");
    }
}

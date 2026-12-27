using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace SecurityAgent.Services;

internal sealed class StorageEndpointResolver
{
    private readonly AppCredentialFactory _appCredential;
    private readonly string? _storageClientId;

    internal StorageEndpointResolver(IConfiguration config, AppCredentialFactory appCredential, string service)
    {
        _appCredential = appCredential;
        ConnectionString = ReadValue(config["AzureWebJobsStorage"]) ?? "UseDevelopmentStorage=true";
        if (ReadValue(config["AzureWebJobsStorage"]) is not null)
            return;

        var storage = config.GetSection("AzureWebJobsStorage");
        if (ReadValue(storage["managedIdentityResourceId"]) is not null)
            throw new InvalidOperationException("AzureWebJobsStorage:managedIdentityResourceId is unsupported.");

        var uriSetting = service + "ServiceUri";
        if (ReadValue(storage[uriSetting]) is string endpoint)
        {
            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ||
                uri.Scheme != Uri.UriSchemeHttps || uri.Host.Length == 0 || uri.UserInfo.Length != 0)
                throw new InvalidOperationException($"AzureWebJobsStorage:{uriSetting} must be an absolute HTTPS URI.");
            Endpoint = uri;
        }
        else if (ReadValue(storage["accountName"]) is string account)
        {
            if (account.Length is < 3 or > 24 ||
                account.Any(character => character is not (>= 'a' and <= 'z' or >= '0' and <= '9')))
                throw new InvalidOperationException("AzureWebJobsStorage:accountName must contain 3–24 lowercase letters or digits.");

            Endpoint = new Uri($"https://{account}.{service}.core.windows.net");
        }
        else if (storage.AsEnumerable().Any(setting => ReadValue(setting.Value) is not null))
        {
            throw new InvalidOperationException($"Identity-based AzureWebJobsStorage needs accountName or {uriSetting}.");
        }

        if (ReadValue(storage["clientId"]) is string clientId)
        {
            if (!Guid.TryParse(clientId, out var id) || id == Guid.Empty)
                throw new InvalidOperationException("AzureWebJobsStorage:clientId must be a non-empty GUID.");

            _storageClientId = id.ToString("D");
        }
    }

    internal string ConnectionString { get; }
    internal Uri? Endpoint { get; }

    internal TokenCredential CreateCredential(ILogger logger, string service, out string? clientId)
    {
        var appClientId = _appCredential.ManagedIdentityClientId;
        clientId = _storageClientId ?? appClientId;
        if (_storageClientId is not null && _storageClientId != appClientId)
        {
            if (appClientId is not null)
                logger.LogWarning("AzureWebJobsStorage:clientId differs from AgentConfiguration:ManagedIdentityClientId. Using the storage identity for {Service}.", service);

            return new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(_storageClientId));
        }

        return appClientId is null ? new DefaultAzureCredential() : _appCredential.Credential;
    }

    private static string? ReadValue(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

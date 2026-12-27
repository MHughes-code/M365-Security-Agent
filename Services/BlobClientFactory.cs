using Azure.Storage.Blobs;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace SecurityAgent.Services;

internal sealed class BlobClientFactory(IConfiguration config, AppCredentialFactory appCredential)
{
    private readonly StorageEndpointResolver _storage = new(config, appCredential, "blob");

    internal BlobServiceClient Create(ILogger<BlobClientFactory> logger)
    {
        if (_storage.Endpoint is not Uri endpoint)
        {
            logger.LogInformation("Blob storage authentication mode: connection string. Client ID: none.");
            return new BlobServiceClient(_storage.ConnectionString);
        }

        var credential = _storage.CreateCredential(logger, "blobs", out var clientId);
        logger.LogInformation("Blob storage authentication mode: {Mode}. Client ID: {ClientId}.",
            clientId is null ? "default Azure credential" : "managed identity", clientId ?? "none configured");
        return new BlobServiceClient(endpoint, credential);
    }
}

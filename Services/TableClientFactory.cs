using Azure.Data.Tables;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace SecurityAgent.Services;

internal sealed class TableClientFactory(IConfiguration config, AppCredentialFactory appCredential)
{
    private readonly StorageEndpointResolver _storage = new(config, appCredential, "table");

    internal TableServiceClient Create(ILogger<TableClientFactory> logger) =>
        _storage.Endpoint is Uri endpoint
            ? new TableServiceClient(endpoint, _storage.CreateCredential(logger, "tables", out _))
            : new TableServiceClient(_storage.ConnectionString);
}

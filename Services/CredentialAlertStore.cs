using Azure;
using Azure.Data.Tables;
using System.Runtime.CompilerServices;

namespace SecurityAgent.Services;

public sealed class CredentialAlertStore(TableServiceClient tableServiceClient) : ICredentialAlertStore
{
    private readonly TableClient _table = tableServiceClient.GetTableClient("CredentialAlerts");

    public async Task<IReadOnlyDictionary<(Guid ObjectId, Guid KeyId), StoredAlert>> GetAllAsync(
        CancellationToken ct)
    {
        var stored = new Dictionary<(Guid, Guid), StoredAlert>();
        await foreach (var entity in ReadRowsAsync(ct))
        {
            stored[GetKey(entity)] = new StoredAlert(entity.GetInt32("LastBucket")!.Value,
                entity.GetDateTimeOffset("EndDateTime")!.Value);
        }

        return stored;
    }

    public async Task SetAsync(Guid objectId, Guid keyId, int bucket, DateTimeOffset endDateTime,
        CancellationToken ct)
    {
        var entity = new TableEntity(objectId.ToString("D"), keyId.ToString("D"))
        {
            ["LastBucket"] = bucket,
            ["EndDateTime"] = endDateTime.ToUniversalTime()
        };

        try
        {
            await _table.UpsertEntityAsync(entity, TableUpdateMode.Replace, ct);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            await _table.CreateIfNotExistsAsync(ct);
            await _table.UpsertEntityAsync(entity, TableUpdateMode.Replace, ct);
        }
    }

    public async Task DeleteExceptAsync(IReadOnlySet<(Guid, Guid)> keep, CancellationToken ct)
    {
        await foreach (var entity in ReadRowsAsync(ct))
        {
            if (keep.Contains(GetKey(entity)))
                continue;

            try
            {
                await _table.DeleteEntityAsync(entity.PartitionKey, entity.RowKey, entity.ETag, ct);
            }
            catch (RequestFailedException ex) when (ex.Status is 404 or 412)
            {
                // Another run removed or updated this row after it was read.
            }
        }
    }

    private async IAsyncEnumerable<TableEntity> ReadRowsAsync([EnumeratorCancellation] CancellationToken ct)
    {
        await using var pages = _table.QueryAsync<TableEntity>(cancellationToken: ct)
            .AsPages().GetAsyncEnumerator(ct);
        while (true)
        {
            try
            {
                if (!await pages.MoveNextAsync())
                    yield break;
            }
            catch (RequestFailedException ex) when (ex.Status == 404)
            {
                yield break;
            }

            foreach (var entity in pages.Current.Values)
                yield return entity;
        }
    }

    private static (Guid, Guid) GetKey(TableEntity entity) =>
        (Guid.ParseExact(entity.PartitionKey, "D"), Guid.ParseExact(entity.RowKey, "D"));
}

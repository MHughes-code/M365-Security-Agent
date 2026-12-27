using Azure;
using Azure.Data.Tables;
using System.Globalization;
using System.Text.Json;

namespace SecurityAgent.Services;

public sealed class KpiSnapshotStore(TableServiceClient client)
{
    private const string Partition = "kpi";
    private readonly TableClient _table = client.GetTableClient("KpiSnapshots");

    internal async Task<IReadOnlyDictionary<DateOnly, KpiSnapshot>> ReadAsync(DateOnly month, CancellationToken ct)
    {
        var first = MonthKey(month.AddMonths(-5));
        var last = MonthKey(month);
        var records = new Dictionary<DateOnly, KpiSnapshot>();
        var filter = TableClient.CreateQueryFilter($"PartitionKey eq {Partition} and RowKey ge {first} and RowKey le {last}");
        var started = false;
        try
        {
            await foreach (var page in _table.QueryAsync<TableEntity>(filter, cancellationToken: ct).AsPages())
            {
                started = true;
                foreach (var entity in page.Values)
                {
                    var key = DateOnly.ParseExact(entity.RowKey + "-01", "yyyy-MM-dd", CultureInfo.InvariantCulture);
                    records[key] = JsonSerializer.Deserialize<KpiSnapshot>(entity.GetString("Snapshot")!)
                        ?? throw new JsonException("Invalid KPI snapshot.");
                }
            }
        }
        catch (RequestFailedException ex) when (ex.Status == 404 && !started)
        {
            // The table is created on the first successful scheduled delivery.
        }
        return records;
    }

    internal async Task SaveAsync(DateOnly month, KpiSnapshot snapshot, CancellationToken ct)
    {
        var entity = new TableEntity(Partition, MonthKey(month)) { ["Snapshot"] = JsonSerializer.Serialize(snapshot) };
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

    private static string MonthKey(DateOnly month) => month.ToString("yyyy-MM", CultureInfo.InvariantCulture);
}

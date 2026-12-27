using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace SecurityAgent.Services;

public sealed class LogAnalyticsQueryService(
    IHttpClientFactory clients, TokenService tokens, AgentConfiguration config,
    OrganizationProfile profile, TimeProvider clock, ILogger<LogAnalyticsQueryService> logger)
{
    internal const string ClientName = "LogAnalytics";
    internal const string ProposalTool = "propose_long_term_log_query";
    internal const string SchemaTool = "get_long_term_table_schema";
    private const string Source = PendingApproval.LongTermTarget;
    private const string Scope = "https://api.loganalytics.io/.default";
    private const string GenericFailure = "Tool execution failed.";
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromHours(6);
    private readonly ConcurrentDictionary<string, (Column[] Columns, DateTimeOffset Expires)> _schemas = new();
    private readonly ConcurrentDictionary<string, (decimal? Megabytes, DateTimeOffset Expires)> _usage = new();

    internal LongTermLogOptions Options { get; } = new(config, logger);

    internal bool CanResume(PendingApproval pending) =>
        Options.Enabled && pending.WorkspaceId == Options.WorkspaceId &&
        pending.Table is { } table && Options.Tables.TryGetValue(table, out var canonical) && table == canonical &&
        pending.IsDataLake == Options.LakeTables.Contains(table) &&
        pending.WindowStartUtc is { Offset.Ticks: 0 } start && pending.WindowEndUtc is { Offset.Ticks: 0 } end &&
        start < end && !string.IsNullOrWhiteSpace(pending.Kql);

    internal async Task<string> RunAsync(PendingApproval pending, CancellationToken ct)
    {
        var start = pending.WindowStartUtc!.Value;
        var end = pending.WindowEndUtc!.Value;
        var window = HuntingTimeWindow.DescribeLongTerm(start, end, profile.TimeZone);
        var response = await SendAsync(pending.Table!, pending.Kql, start, end, pending.IsDataLake!.Value, lookup: false, ct);
        var rows = response.Rows;
        var result = new HuntingResult(response.Status, Source, window,
            Columns: response.Columns?.Select(column => column.Name).ToArray(), Rows: rows,
            TotalRows: rows?.Length ?? 0, Message: response.Message)
        {
            Partial = response.Partial ? true : null,
            PartialNote = response.PartialNote,
            ErrorCode = response.ErrorCode
        };
        return AdvancedHuntingService.Serialize(AdvancedHuntingService.Trim(result, config, profile.TimeZone));
    }

    internal async Task<string> SchemaToolAsync(string table, CancellationToken ct)
    {
        if (!Options.Enabled || !Options.Tables.TryGetValue(table.Trim(), out var canonical))
            return AdvancedHuntingService.InvalidInput(SchemaTool, "Choose a table from the long-term log allowlist.");
        var columns = await GetSchemaAsync(canonical, ct);
        return columns is null
            ? """{"status":"failed","source":"long_term_logs","message":"Could not read the table schema."}"""
            : JsonSerializer.Serialize(new
            {
                status = "ok", source = Source, table = canonical,
                columns = columns.Select(column => new { name = column.Name, type = column.Type })
            });
    }

    internal async Task<Column[]?> GetSchemaAsync(string table, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var end = HuntingTimeWindow.WholeSecond(clock.GetUtcNow());
        if (_schemas.TryGetValue(table, out var cached) && cached.Expires > end)
            return cached.Columns;

        var lake = Options.LakeTables.Contains(table);
        var schema = await SendAsync(table, $"{table} | getschema", end.AddDays(-1), end, lake, lookup: true, ct);
        Column[]? columns = null;
        if (schema is { Status: "ok", Partial: false, Rows.Length: > 0 })
        {
            var discovered = schema.Rows.Select(row =>
                new Column(ReadString(row, "ColumnName") ?? "", ReadString(row, "ColumnType") ?? "")).ToArray();
            if (discovered.All(column => column is { Name.Length: > 0, Type.Length: > 0 }) &&
                discovered.Select(column => column.Name).Distinct(StringComparer.Ordinal).Count() == discovered.Length)
                columns = discovered;
        }
        if (columns is null)
        {
            var fallback = await SendAsync(table, $"{table} | take 0", end.AddDays(-1), end, lake, lookup: true, ct);
            if (fallback is { Status: "ok", Partial: false, Columns.Length: > 0 })
                columns = fallback.Columns;
        }
        if (columns is not null)
            _schemas[table] = (columns, clock.GetUtcNow() + CacheLifetime);
        return columns;
    }

    internal async Task<decimal?> EstimateAsync(string table, TimeSpan window, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var end = HuntingTimeWindow.WholeSecond(clock.GetUtcNow());
        if (!_usage.TryGetValue(table, out var cached) || cached.Expires <= end)
        {
            var query = $"Usage | where TimeGenerated > ago(31d) | where DataType == '{table}' | summarize Mb = sum(Quantity), Records = count()";
            var response = await SendAsync("Usage", query, end.AddDays(-31), end, lake: false, lookup: true, ct);
            decimal? megabytes = null;
            if (response is { Status: "ok", Partial: false, Rows.Length: 1 } &&
                response.Rows[0].TryGetValue("Records", out var records) && records.ValueKind == JsonValueKind.Number &&
                records.TryGetInt64(out var count) && count > 0 &&
                response.Rows[0].TryGetValue("Mb", out var mb) && mb.ValueKind == JsonValueKind.Number &&
                mb.TryGetDecimal(out var quantity) && quantity >= 0)
                megabytes = quantity;

            cached = (megabytes, clock.GetUtcNow() + CacheLifetime);
            _usage[table] = cached;
        }
        return cached.Megabytes is { } value
            ? Math.Ceiling(value / 1000 / 31 * ((decimal)window.Ticks / TimeSpan.TicksPerDay) * 10) / 10
            : null;
    }

    private async Task<QueryResponse> SendAsync(string table, string query, DateTimeOffset start, DateTimeOffset end,
        bool lake, bool lookup, CancellationToken ct)
    {
        var elapsed = Stopwatch.StartNew();
        var result = new QueryResponse("failed", Message: GenericFailure);
        var timespan = FormattableString.Invariant($"{start.UtcDateTime:O}/{end.UtcDateTime:O}");
        var workspaceUrl = $"https://api.loganalytics.azure.com/v1/workspaces/{Options.WorkspaceId:D}";
        var url = lake ? $"{workspaceUrl}/search?timespan={Uri.EscapeDataString(timespan)}" : $"{workspaceUrl}/query";
        var seconds = Math.Max(1, config.HuntingTimeoutSeconds);
        try
        {
            var token = await tokens.GetTokenWithCancellationAsync(Scope, ct);
            using var client = clients.CreateClient(ClientName);
            for (var attempt = 0; attempt < (lookup ? 2 : 1); attempt++)
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(seconds), clock);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = lake ? JsonContent.Create(new { query }) : JsonContent.Create(new { query, timespan })
                };
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                request.Headers.Add("Prefer", FormattableString.Invariant($"wait={Math.Max(1, seconds - 10)}"));
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, linked.Token);
                if (lookup && attempt == 0 && response.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
                {
                    var retry = response.Headers.RetryAfter;
                    var delay = retry?.Delta ?? (retry?.Date - clock.GetUtcNow()) ?? TimeSpan.Zero;
                    if (delay <= TimeSpan.FromSeconds(30))
                    {
                        response.Dispose();
                        if (delay > TimeSpan.Zero)
                            await Task.Delay(delay, clock, ct);
                        continue;
                    }
                }

                if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                    return result = new("failed", Message: "The agent does not have read access to the log workspace.");
                if (response.StatusCode == HttpStatusCode.BadRequest)
                {
                    var content = await response.Content.ReadAsStringAsync(linked.Token);
                    return result = ReadBadRequest(content);
                }
                if (!response.IsSuccessStatusCode)
                    return result;

                await using var stream = await response.Content.ReadAsStreamAsync(linked.Token);
                using var json = await JsonDocument.ParseAsync(stream, cancellationToken: linked.Token);
                return result = ReadResponse(json.RootElement);
            }
            return result;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(logger, "Log Analytics request failed", ex);
            return result;
        }
        finally
        {
            logger.LogInformation("Log Analytics table {Table}, window {Days} days, {Rows} rows, {ElapsedMs} ms, status {Status}, partial {Partial}",
                table, (end - start).TotalDays, result.Rows?.Length ?? 0, elapsed.ElapsedMilliseconds, result.Status, result.Partial);
        }
    }

    private static QueryResponse ReadBadRequest(string content)
    {
        var message = "Log Analytics rejected the query.";
        try
        {
            using var document = JsonDocument.Parse(content);
            message = ReadString(document.RootElement.GetProperty("error"), "message") ?? message;
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            // Keep the generic message when the service does not return a OneAPI error.
        }
        return new("invalid_query", Message: LimitMessage(message), ErrorCode: SafeApiLog.ErrorCode(content));
    }

    private static QueryResponse ReadResponse(JsonElement root)
    {
        var partial = root.TryGetProperty("error", out var error);
        if (partial && ReadString(error, "code") != "PartialError")
            return new("failed", Message: GenericFailure);

        var tables = root.GetProperty("tables");
        if (tables.ValueKind != JsonValueKind.Array || tables.GetArrayLength() == 0)
            return new("failed", Message: GenericFailure);
        var table = tables[0];
        var columns = table.GetProperty("columns").EnumerateArray().Select(column =>
            new Column(ReadString(column, "name") ?? "", ReadString(column, "type") ?? "")).ToArray();
        if (columns.Any(column => column.Name.Length == 0 || column.Type.Length == 0) ||
            columns.Select(column => column.Name).Distinct(StringComparer.Ordinal).Count() != columns.Length)
            return new("failed", Message: GenericFailure);

        var rows = table.GetProperty("rows").EnumerateArray().Select(row =>
        {
            if (row.GetArrayLength() != columns.Length)
                throw new JsonException("Log Analytics row does not match its schema.");
            return columns.Select((column, index) => (column.Name, Value: row[index].Clone()))
                .ToDictionary(cell => cell.Name, cell => cell.Value, StringComparer.Ordinal);
        }).ToArray();
        var note = partial
            ? LimitMessage(error.TryGetProperty("details", out var details) && details.ValueKind is not JsonValueKind.Null
                ? details.GetRawText() : ReadString(error, "message") ?? "Log Analytics returned partial results.")
            : null;
        return new(partial && rows.Length == 0 ? "partial_no_rows" : "ok", columns, rows, partial, note);
    }

    private static string? ReadString(Dictionary<string, JsonElement> row, string name) =>
        row.TryGetValue(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string? ReadString(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string LimitMessage(string message) =>
        message.Length <= 500 ? message : message[..(char.IsHighSurrogate(message[499]) ? 499 : 500)];

    internal sealed record Column(string Name, string Type);
    private sealed record QueryResponse(string Status, Column[]? Columns = null,
        Dictionary<string, JsonElement>[]? Rows = null, bool Partial = false, string? PartialNote = null,
        string? Message = null, string? ErrorCode = null);
}

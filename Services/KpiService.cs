using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using System.Globalization;
using System.Text.Json;

namespace SecurityAgent.Services;

internal sealed record KpiScore(double Current, double Maximum, double? Peers)
{
    public double Percent => Current / Maximum * 100;
}

internal sealed record KpiPatch(int UpToDate, int Missing, int Unknown)
{
    public int Population => UpToDate + Missing + Unknown;
    public double? Percent => Population == 0 ? null : 100.0 * UpToDate / Population;
}

internal sealed record KpiCoverage(int Covered, int Population)
{
    public double? Percent => Population == 0 ? null : 100.0 * Covered / Population;
}

internal sealed record KpiIncidents(int High, int Medium, int Low, int Informational, int OtherSeverity,
    int Resolved, int Active, int InProgress, int AwaitingAction, int OtherStatus)
{
    public int Total => High + Medium + Low + Informational + OtherSeverity;
}

internal sealed record KpiSnapshot(DateTimeOffset CapturedAt, KpiScore? Score, KpiPatch? Patch, KpiCoverage? Coverage,
    KpiIncidents? Incidents, int? OpenIncidents, IReadOnlyList<string> ExcludedUpdateIds);

internal sealed record KpiHistory(IReadOnlyDictionary<DateOnly, KpiSnapshot> Records, bool Unavailable);
internal sealed record KpiDeviceDetail(string Name, string Category, DateTimeOffset? LastSync);
internal sealed record KpiMissingUpdates(long Count, IReadOnlyList<string> UpdateIds);
internal sealed record KpiPatchDetail(string Name, KpiMissingUpdates? Updates);
internal sealed record KpiReportData(DateOnly Month, KpiSnapshot Current, KpiHistory History, double? PreviousScore,
    bool ScoreFailed, IReadOnlyList<KpiPatchDetail> PatchDetails, IReadOnlyList<KpiDeviceDetail> CoverageDetails,
    bool CatchUp);

public sealed class KpiService(GraphApiService graph, CoverageGapService coverage, AdvancedHuntingService hunting,
    KpiSnapshotStore store, OrganizationProfile profile, ILogger<KpiService> logger)
{
    internal DateOnly LocalMonth(DateTimeOffset now) => MonthOf(profile.ToLocal(now.UtcDateTime));

    internal static DateOnly? ScheduledMonth(DateTime local)
    {
        var month = MonthOf(local);
        if (local.Day == DateTime.DaysInMonth(local.Year, local.Month))
            return month;
        return local.Day == 1 ? month.AddMonths(-1) : null;
    }

    internal static string OnDemandFileName(DateTime local) => FormattableString.Invariant(
        $"Security-KPI-Report-{local:yyyy-MM}-on-demand-{local:yyyyMMdd-HHmm}.html");

    private static DateOnly MonthOf(DateTime date) => new(date.Year, date.Month, 1);

    internal static DateTimeOffset MonthStartUtc(DateOnly month, TimeZoneInfo zone)
    {
        var start = month.ToDateTime(TimeOnly.MinValue);
        while (zone.IsInvalidTime(start))
            start = start.AddMinutes(1);
        var offset = zone.IsAmbiguousTime(start) ? zone.GetAmbiguousTimeOffsets(start).Max() : zone.GetUtcOffset(start);
        return new DateTimeOffset(start, offset).ToUniversalTime();
    }

    internal async Task<KpiHistory> ReadHistoryAsync(DateOnly month, CancellationToken ct)
    {
        try
        {
            return new(await store.ReadAsync(month, ct), false);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(logger, "Reading KPI snapshots", ex, LogLevel.Warning);
            return new(new Dictionary<DateOnly, KpiSnapshot>(), true);
        }
    }

    internal async Task SaveAsync(DateOnly month, KpiSnapshot snapshot, CancellationToken ct)
    {
        try
        {
            await store.SaveAsync(month, snapshot, ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(logger, "Saving KPI snapshot", ex, LogLevel.Warning);
        }
    }

    internal async Task<KpiReportData> CaptureAsync(DateOnly month, DateTimeOffset now, KpiHistory history,
        CancellationToken ct)
    {
        var zone = profile.TimeZone;
        var start = MonthStartUtc(month, zone);
        var next = MonthStartUtc(month.AddMonths(1), zone);
        var end = now < next ? now : next;
        var scores = CollectAsync("Collecting Secure Score", async () =>
        {
            var rows = await graph.GetKpiSecureScoresAsync(ct);
            return new ScorePeriods(FindScore(rows, start, end),
                FindScore(rows, MonthStartUtc(month.AddMonths(-1), zone), start));
        }, ct);
        var inventory = CollectAsync<CoverageResult>("Collecting KPI inventory",
            async () => await coverage.GetCoverageAsync(now, ct), ct);
        var updates = CollectAsync("Collecting KPI Windows updates", () => ReadUpdatesAsync(ct), ct);
        var incidents = CollectAsync("Collecting monthly incidents",
            async () => CountIncidents(await graph.GetKpiIncidentsAsync(start, end, ct)), ct);
        var open = CollectAsync("Collecting open incidents", async () =>
        {
            var pages = await Task.WhenAll(new[] { "active", "inProgress", "awaitingAction" }
                .Select(status => graph.GetKpiOpenIncidentsAsync(status, ct)));
            return new OpenCount(pages.SelectMany(rows => rows).Select(row => row.GetProperty("id").GetString())
                .Distinct(StringComparer.Ordinal).Count());
        }, ct);
        await Task.WhenAll(scores, inventory, updates, incidents, open);
        ct.ThrowIfCancellationRequested();

        var scorePeriods = await scores;
        var score = ReadScore(scorePeriods?.Current);
        var previous = scorePeriods?.Previous is { } row
            ? ReadScore(row) : history.Records.GetValueOrDefault(month.AddMonths(-1))?.Score;

        var matches = await inventory;
        var missing = await updates;
        var devices = DeviceMetrics(matches, missing, now);
        var snapshot = new KpiSnapshot(now, score, devices.Patch, devices.Coverage, await incidents,
            (await open)?.Count, profile.KpiExcludedUpdateIds);
        return new(month, snapshot, history, previous?.Percent, scorePeriods is null, devices.PatchDetails,
            devices.CoverageDetails, month != LocalMonth(now));
    }

    private sealed record OpenCount(int Count);
    private sealed record ScorePeriods(JsonElement? Current, JsonElement? Previous);

    private async Task<T?> CollectAsync<T>(string operation, Func<Task<T?>> read, CancellationToken ct) where T : class
    {
        try
        {
            return await read();
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(logger, operation, ex);
            return null;
        }
    }

    internal static JsonElement? FindScore(IEnumerable<JsonElement> scores, DateTimeOffset start, DateTimeOffset end) =>
        scores.Select(row => (Row: row, Date: row.GetProperty("createdDateTime").GetDateTimeOffset()))
            .Where(value => value.Date >= start && value.Date < end).OrderByDescending(value => value.Date)
            .Select(value => (JsonElement?)value.Row).FirstOrDefault();

    internal static KpiScore? ReadScore(JsonElement? row)
    {
        if (row is not { } value || ReadNumber(value, "currentScore") is not double current ||
            ReadNumber(value, "maxScore") is not double maximum || maximum <= 0 ||
            !double.IsFinite(current / maximum * 100))
            return null;

        double? peers = null;
        if (value.TryGetProperty("averageComparativeScores", out var comparisons) && comparisons.ValueKind == JsonValueKind.Array)
        {
            foreach (var comparison in comparisons.EnumerateArray())
            {
                if (CoverageGapService.Text(comparison, "basis") == "TotalSeats")
                {
                    var average = ReadNumber(comparison, "averageScore");
                    peers = average is >= 0 and <= 100 ? average : null;
                    break;
                }
            }
        }
        return new(current, maximum, peers);
    }

    private static double? ReadNumber(JsonElement row, string field) =>
        row.TryGetProperty(field, out var number) && number.ValueKind == JsonValueKind.Number &&
        number.TryGetDouble(out var value) && double.IsFinite(value) ? value : null;

    internal static KpiIncidents CountIncidents(IEnumerable<JsonElement> rows)
    {
        var cohort = rows.Where(row => CoverageGapService.Text(row, "status") != "redirected")
            .DistinctBy(row => row.GetProperty("id").GetString(), StringComparer.Ordinal).ToArray();
        var high = Severity("high");
        var medium = Severity("medium");
        var low = Severity("low");
        var informational = Severity("informational");
        var resolved = Status("resolved");
        var active = Status("active");
        var inProgress = Status("inProgress");
        var awaitingAction = Status("awaitingAction");
        return new(high, medium, low, informational, cohort.Length - high - medium - low - informational,
            resolved, active, inProgress, awaitingAction, cohort.Length - resolved - active - inProgress - awaitingAction);

        int Severity(string value) => cohort.Count(row => CoverageGapService.Text(row, "severity") == value);
        int Status(string value) => cohort.Count(row => CoverageGapService.Text(row, "status") == value);
    }

    private async Task<Dictionary<string, KpiMissingUpdates>?> ReadUpdatesAsync(CancellationToken ct)
    {
        var args = new Dictionary<string, string> { ["excluded_update_ids"] = string.Join(',', profile.KpiExcludedUpdateIds) };
        using var document = JsonDocument.Parse(await hunting.RunTemplateQueryWithCancellationAsync("kpi_windows_update_gaps", args, ct));
        var root = document.RootElement;
        if (root.TryGetProperty("error", out _) || (root.TryGetProperty("status", out _) &&
            CoverageGapService.Text(root, "status") != "ok"))
            throw new InvalidOperationException("KPI Windows update query failed.");
        if (!AdvancedHuntingService.TryProperty(root, "results", out var rows))
            throw new JsonException("KPI Windows update query returned no results collection.");

        return rows.EnumerateArray().ToDictionary(
            row => CoverageGapService.Text(row, "DeviceId") ?? throw new JsonException("Missing device ID."),
            row =>
            {
                if (!AdvancedHuntingService.TryProperty(row, "UpdateCount", out var count) || !count.TryGetInt64(out var total))
                    throw new JsonException("Missing update count.");
                var ids = CoverageGapService.ReadListEntries(row, "MissingUpdates").ToArray();
                if (total != ids.LongLength)
                    throw new JsonException("Incomplete KPI update list.");
                return new KpiMissingUpdates(total, ids);
            }, StringComparer.OrdinalIgnoreCase);
    }

    internal sealed record DeviceResults(KpiPatch? Patch, KpiCoverage? Coverage, IReadOnlyList<KpiPatchDetail> PatchDetails,
        IReadOnlyList<KpiDeviceDetail> CoverageDetails);

    internal static DeviceResults DeviceMetrics(CoverageResult? inventory, IReadOnlyDictionary<string, KpiMissingUpdates>? missing,
        DateTimeOffset now)
    {
        if (inventory is null)
            return new(null, null, [], []);

        var devices = inventory.Matches.Where(match => CoverageGapService.SyncedRecently(match.Device, now) &&
                (CoverageGapService.EqualsText(match.Device.OperatingSystem, "Windows") ||
                 CoverageGapService.EqualsText(match.Device.OperatingSystem, "macOS")))
            .OrderByDescending(match => match.Device.LastSync).DistinctBy(match => match.Device.Id, StringComparer.OrdinalIgnoreCase);
        var coverageDetails = new List<KpiDeviceDetail>();
        var patchDetails = new List<KpiPatchDetail>();
        var population = 0;
        var upToDate = 0;
        var missingCount = 0;
        var unknown = 0;
        foreach (var (device, machine) in devices)
        {
            population++;
            var category = CoverageGapService.GapCategory(device, machine);
            var name = device.DeviceName ?? "Unknown";
            if (category is not null)
                coverageDetails.Add(new(name, category, device.LastSync));
            if (missing is null || !CoverageGapService.EqualsText(device.OperatingSystem, "Windows"))
                continue;

            if (category is not null)
            {
                unknown++;
                patchDetails.Add(new(name, null));
            }
            else if (missing.TryGetValue(machine!.Id, out var updates) && updates.Count > 0)
            {
                missingCount++;
                patchDetails.Add(new(name, updates));
            }
            else
                upToDate++;
        }

        return new(missing is null ? null : new(upToDate, missingCount, unknown),
            new(population - coverageDetails.Count, population), patchDetails, coverageDetails);
    }
}

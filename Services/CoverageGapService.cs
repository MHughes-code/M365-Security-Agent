using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecurityAgent.Config;

namespace SecurityAgent.Services;

public sealed record ManagedDevice(string Id, string? DeviceName, string? AzureADDeviceId, string? OperatingSystem,
    string? OsVersion, DateTimeOffset? LastSyncDateTime, string? UserPrincipalName, string? ComplianceState)
{
    internal DateTimeOffset? LastSync => LastSyncDateTime is { Year: > 1 } lastSync ? lastSync : null;
}

public sealed record CoverageGap(string DeviceName, string? User, string? OS, string? OSVersion, string IntuneLastSync,
    string DefenderStatus, string Health, string DefenderLastSeen, string Category, string? Hint);

internal sealed record DeviceMatch(ManagedDevice Device, DefenderMachine? Machine);

internal sealed record CoverageResult(IReadOnlyList<CoverageGap> Gaps, IReadOnlyList<CoverageGap> CouldBeOnboarded,
    IReadOnlyList<DeviceMatch> Matches);

public sealed record WindowsUpdateGap(string DeviceName, string? OSVersion, string IntuneLastSync,
    string[] MissingUpdates, long? UpdateCount, string? Status);

internal sealed record WindowsUpdateStatusSummary(int UpToDate, int MissingUpdates, int Unknown);

public sealed class CoverageGapService(IntuneService intune, DefenderApiService defender, OrganizationProfile profile)
{
    internal const string UnknownUpdateStatus = "Unknown (not reporting to Defender)";
    private static readonly Regex CveIdPattern = new(@"\ACVE-[0-9]{4}-[0-9]{4,}\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    internal async Task<CoverageResult> GetCoverageAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        var devices = intune.GetManagedDeviceInventoryWithCancellationAsync(ct);
        var machines = defender.GetAllMachinesWithCancellationAsync(ct);
        await Task.WhenAll(devices, machines);
        return Compare(await devices, await machines, now, profile);
    }

    internal static CoverageResult Compare(IReadOnlyList<ManagedDevice> devices, IReadOnlyList<DefenderMachine> machines,
        DateTimeOffset now, OrganizationProfile profile)
    {
        var byId = machines.Where(machine => DeviceId(machine.AadDeviceId).HasValue)
            .ToLookup(machine => DeviceId(machine.AadDeviceId));
        var byName = machines.Where(machine => ShortName(machine.ComputerDnsName).Length > 0)
            .ToLookup(machine => ShortName(machine.ComputerDnsName), StringComparer.OrdinalIgnoreCase);
        var matches = new List<DeviceMatch>(devices.Count);
        var matchedMachines = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var gaps = new List<CoverageGap>();
        foreach (var device in devices)
        {
            var id = DeviceId(device.AzureADDeviceId);
            var exact = id is not null ? byId[id] : [];
            var candidates = exact.Any()
                ? exact
                : byName[ShortName(device.DeviceName)]
                    .Where(machine => id is null || DeviceId(machine.AadDeviceId) is null);
            var ordered = candidates.OrderByDescending(IsOnboarded)
                .ThenByDescending(machine => machine.LastSeen).ThenBy(machine => machine.Id, StringComparer.Ordinal).ToArray();
            var match = ordered.FirstOrDefault();
            matches.Add(new(device, match));
            foreach (var machine in ordered)
                matchedMachines.Add(machine.Id);

            if ((!EqualsText(device.OperatingSystem, "Windows") && !EqualsText(device.OperatingSystem, "macOS")) ||
                !SyncedRecently(device, now))
                continue;

            var category = GapCategory(device, match);
            if (category is null)
                continue;

            string? hint = null;
            if (EqualsText(device.OperatingSystem, "Windows"))
            {
                if (category == "NotOnboarded" && StartsWith(match?.OsPlatform, "Windows") &&
                    !StartsWith(match?.OsPlatform, "WindowsServer") && !StartsWith(match?.OsPlatform, "Windows Server") &&
                    match?.OsBuild >= 26100)
                    hint = "Possible cause: the Defender for Endpoint sensor component is not installed (see KB5043950).";
                if (category == "NotInDefender" && Version.TryParse(device.OsVersion, out var version) && version.Build >= 26100)
                    hint = "Possible cause: the Defender for Endpoint sensor component is not installed (see KB5043950), " +
                        "or the onboarding policy has not reached this device.";
            }
            gaps.Add(Row(device, match, category, hint, profile));
        }

        var discovered = machines.Where(machine => !matchedMachines.Contains(machine.Id) &&
                EqualsText(machine.OnboardingStatus, "CanBeOnboarded") &&
                (StartsWith(machine.OsPlatform, "Windows") || StartsWith(machine.OsPlatform, "macOS") ||
                 StartsWith(machine.OsPlatform, "Linux")))
            .OrderByDescending(machine => machine.LastSeen).ThenBy(machine => machine.Id, StringComparer.Ordinal)
            .Take(50).Select(machine => Row(null, machine, "Could be onboarded", null, profile)).ToArray();
        return new(gaps, discovered, matches);
    }

    internal static IReadOnlyList<WindowsUpdateGap> JoinWindowsUpdates(IEnumerable<JsonElement> rows, CoverageResult coverage,
        OrganizationProfile profile)
    {
        var windows = coverage.Matches.Where(match => EqualsText(match.Device.OperatingSystem, "Windows")).ToArray();
        var byMachine = windows.Where(match => match.Machine is not null)
            .ToLookup(match => match.Machine!.Id, StringComparer.OrdinalIgnoreCase);
        var results = new List<WindowsUpdateGap>();
        foreach (var row in rows)
        {
            var match = byMachine[Text(row, "DeviceId") ?? ""]
                .OrderByDescending(entry => entry.Device.LastSync).ThenBy(entry => entry.Device.Id, StringComparer.Ordinal)
                .FirstOrDefault();
            if (match is not null && !IsReporting(match.Machine, match.Device.LastSync))
                continue;

            long? count = AdvancedHuntingService.TryProperty(row, "UpdateCount", out var value) &&
                value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) ? n : null;
            results.Add(new(match?.Device.DeviceName ?? Text(row, "DeviceName") ?? "Unknown",
                match?.Device.OsVersion ?? Text(row, "OSVersion"), profile.FormatLocal(match?.Device.LastSync?.UtcDateTime),
                ReadListEntries(row, "MissingUpdates").ToArray(), count, null));
        }

        results.AddRange(windows.Where(match => !IsReporting(match.Machine, match.Device.LastSync))
            .Select(match => new WindowsUpdateGap(match.Device.DeviceName ?? "Unknown", match.Device.OsVersion,
                profile.FormatLocal(match.Device.LastSync?.UtcDateTime), [], null, UnknownUpdateStatus)));
        return results;
    }

    internal static WindowsUpdateStatusSummary SummarizeWindowsUpdates(IEnumerable<JsonElement> rows,
        CoverageResult coverage, DateTimeOffset now)
    {
        var missingMachineIds = rows.Select(row => Text(row, "DeviceId")).OfType<string>()
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var population = coverage.Matches
            .Where(match => EqualsText(match.Device.OperatingSystem, "Windows") && SyncedRecently(match.Device, now))
            .OrderByDescending(match => match.Device.LastSync)
            .DistinctBy(match => match.Device.Id, StringComparer.OrdinalIgnoreCase);

        var upToDate = 0;
        var missing = 0;
        var unknown = 0;
        foreach (var match in population)
        {
            if (!IsReporting(match.Machine, match.Device.LastSync))
                unknown++;
            else if (missingMachineIds.Contains(match.Machine!.Id))
                missing++;
            else
                upToDate++;
        }

        return new(upToDate, missing, unknown);
    }

    private static CoverageGap Row(ManagedDevice? device, DefenderMachine? machine, string category, string? hint,
        OrganizationProfile profile) =>
        new(device?.DeviceName ?? machine?.ComputerDnsName ?? "Unknown", device?.UserPrincipalName,
            device?.OperatingSystem ?? machine?.OsPlatform, device?.OsVersion ?? machine?.Version,
            profile.FormatLocal(device?.LastSync?.UtcDateTime), machine?.OnboardingStatus ?? "Unknown",
            machine?.HealthStatus ?? "Unknown", profile.FormatLocal(machine?.LastSeen?.UtcDateTime), category, hint);

    internal static string? Text(JsonElement row, string property) =>
        AdvancedHuntingService.TryProperty(row, property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() : null;

    internal static JsonElement[] ReadArray(JsonElement row, string property)
    {
        if (!AdvancedHuntingService.TryProperty(row, property, out var value) || value.ValueKind == JsonValueKind.Null)
            return [];
        if (value.ValueKind == JsonValueKind.String)
        {
            using var document = JsonDocument.Parse(value.GetString()!);
            return document.RootElement.EnumerateArray().Select(item => item.Clone()).ToArray();
        }
        return value.EnumerateArray().ToArray();
    }

    internal static IReadOnlyList<(string Cve, double? Cvss)> ReadCveEntries(IEnumerable<JsonElement> entries)
    {
        var result = new List<(string Cve, double? Cvss)>();
        foreach (var entry in entries)
        {
            if (entry.ValueKind == JsonValueKind.Object)
            {
                AddObject(entry);
            }
            else if (entry.ValueKind == JsonValueKind.String && entry.GetString()?.Trim() is { Length: > 0 } text)
            {
                if (text.StartsWith('{'))
                {
                    try
                    {
                        using var document = JsonDocument.Parse(text);
                        AddObject(document.RootElement);
                    }
                    catch (JsonException)
                    {
                        // An unreadable entry does not invalidate the rest of the array.
                    }
                }
                else if (CveIdPattern.IsMatch(text))
                {
                    result.Add((text, null));
                }
            }
        }
        return result;

        void AddObject(JsonElement entry)
        {
            if (Text(entry, "cve")?.Trim() is not { } cve || !CveIdPattern.IsMatch(cve))
                return;

            double? score = null;
            if (AdvancedHuntingService.TryProperty(entry, "cvss", out var value))
            {
                double parsed = 0;
                var readable = value.ValueKind switch
                {
                    JsonValueKind.Number => value.TryGetDouble(out parsed),
                    JsonValueKind.String => double.TryParse(value.GetString(), NumberStyles.Float,
                        CultureInfo.InvariantCulture, out parsed),
                    _ => false
                };
                if (readable && double.IsFinite(parsed))
                    score = parsed;
            }
            result.Add((cve, score));
        }
    }

    internal static IEnumerable<string> ReadListEntries(JsonElement row, string property) =>
        ReadArray(row, property).Where(item => item.ValueKind is JsonValueKind.String or JsonValueKind.Number
            or JsonValueKind.True or JsonValueKind.False)
            .Select(item => item.ValueKind == JsonValueKind.String ? item.GetString()! : item.GetRawText())
            .Where(item => !string.IsNullOrWhiteSpace(item));

    internal static string? GapCategory(ManagedDevice device, DefenderMachine? machine) =>
        machine is null ? "NotInDefender" :
        !IsOnboarded(machine) ? "NotOnboarded" :
        !IsReporting(machine, device.LastSync) ? "SensorNotReporting" : null;

    internal static bool SyncedRecently(ManagedDevice device, DateTimeOffset now) =>
        device.LastSync is { } sync && sync >= now.AddDays(-30);

    private static bool IsReporting(DefenderMachine? machine, DateTimeOffset? intuneSync) =>
        machine is not null && IsOnboarded(machine) && EqualsText(machine.HealthStatus, "Active") &&
        machine.LastSeen is { } reported && (intuneSync is null || intuneSync.Value - reported <= TimeSpan.FromDays(7));

    private static bool IsOnboarded(DefenderMachine machine) => EqualsText(machine.OnboardingStatus, "Onboarded");
    internal static bool EqualsText(string? value, string expected) => string.Equals(value, expected, StringComparison.OrdinalIgnoreCase);
    private static bool StartsWith(string? value, string prefix) => value?.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) == true;
    private static Guid? DeviceId(string? id) => Guid.TryParse(id, out var parsed) && parsed != Guid.Empty ? parsed : null;
    private static string ShortName(string? name) => (name ?? "").Split('.', 2)[0].Trim();
}

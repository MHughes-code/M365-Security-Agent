using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace SecurityAgent.Services;

public class ReportGeneratorService
{
    private readonly IntuneService _intune;
    private readonly GraphApiService _graph;
    private readonly DefenderApiService _defender;
    private readonly AdvancedHuntingService _hunting;
    private readonly OrganizationProfile _profile;
    private readonly ILogger<ReportGeneratorService> _logger;
    private readonly string _cssStyles;
    private readonly KpiService? _kpi;

    public ReportGeneratorService(
        IntuneService intune,
        GraphApiService graph,
        DefenderApiService defender,
        AdvancedHuntingService hunting,
        OrganizationProfile profile,
        ILogger<ReportGeneratorService> logger,
        KpiService? kpi = null)
    {
        _intune = intune;
        _graph = graph;
        _defender = defender;
        _hunting = hunting;
        _profile = profile;
        _logger = logger;
        _cssStyles = BuildCssStyles(profile);
        _kpi = kpi;
    }

    internal async Task<string> GenerateKpiReportAsync(ReportTrigger trigger, DateTimeOffset now, CancellationToken ct)
    {
        var kpi = _kpi ?? throw new InvalidOperationException("KPI service is unavailable.");
        var month = kpi.LocalMonth(now);
        var history = await kpi.ReadHistoryAsync(month, ct);
        return RenderKpiReport(trigger, await kpi.CaptureAsync(month, now, history, ct));
    }

    internal const string KpiReportName = "Security KPI Report";

    internal string RenderKpiReport(ReportTrigger trigger, KpiReportData data)
    {
        const string absent = "—";
        const string unavailable = "Not available this month (data source error)";
        const string noDevices = "Not available (no eligible devices)";
        const string peerLabel = "organisations of a similar size";
        var month = data.Month;
        var current = data.Current;
        var now = current.CapturedAt.UtcDateTime;
        var local = _profile.ToLocal(now);
        var captureTime = $"{_profile.FormatLocal(now)} {_profile.Label(now)}";
        var previousMonth = month.AddMonths(-1);
        var previous = data.History.Records.GetValueOrDefault(previousMonth);
        var previousMissing = data.History.Unavailable ? "Not available (storage error)" : absent;
        var title = FormattableString.Invariant($"Security KPIs — {month:MMMM yyyy}");
        var captureNote = data.CatchUp ? FormattableString.Invariant($" (captured {local:d MMMM yyyy}, after month end)") : "";
        var html = new StringBuilder(GetHtmlHead(_profile.Title(title)));
        var subtitle = trigger.Kind == ReportTriggerKind.Scheduled ? "Monthly security summary" : trigger.Subtitle("monthly security summary");
        html.Append(GetHeader(title, subtitle, $"As of {captureTime}{captureNote}"));
        html.Append("<div class=\"content\">");

        var score = current.Score;
        var patch = current.Patch;
        var coverage = current.Coverage;
        var incidents = current.Incidents;
        var benchmark = score?.Peers is double peers ? $"{Pct(peers)} for {peerLabel}" : "Not available";
        var scoreDisplay = data.ScoreFailed ? unavailable : Pct(score?.Percent);
        var patchDisplay = patch is null ? unavailable : Pct(patch.Percent, noDevices);
        var coverageDisplay = coverage is null ? unavailable : Pct(coverage.Percent, noDevices);
        var incidentDisplay = incidents is null ? unavailable : IncidentHeadline(incidents);
        var patchTarget = _profile.KpiPatchTargetPercent;
        var coverageTarget = _profile.KpiCoverageTargetPercent;

        Section("Summary", () => Paragraph(string.Join(' ',
            score is null ? $"Microsoft Secure Score: {scoreDisplay}." :
                $"Microsoft Secure Score was {Pct(score.Percent)} as of {local.ToString("d MMMM", CultureInfo.InvariantCulture)}" +
                ChangeClause(score.Percent, data.PreviousScore) +
                (score.Peers is double average ? $" and {Relative(score.Percent, average)} the {Pct(average)} average for {peerLabel}." : "."),
            patch?.Percent is double patchPercent
                ? $"{Pct(patchPercent)} of Windows devices ({patch.UpToDate} of {patch.Population}) had no missing Windows security update" +
                  ChangeClause(patchPercent, previous?.Patch?.Percent) + $", {Relative(patchPercent, patchTarget)} the {Target(patchTarget)} target."
                : $"Patch compliance: {patchDisplay}.",
            coverage?.Percent is double coveragePercent
                ? $"{coverage.Covered} of {coverage.Population} managed {Plural(coverage.Population, "device", "devices")} ({Pct(coveragePercent)}) " +
                  $"{Plural(coverage.Covered, "was", "were")} protected and reporting to Defender for Endpoint" +
                  ChangeClause(coveragePercent, previous?.Coverage?.Percent) + "."
                : $"Endpoint protection coverage: {coverageDisplay}.",
            incidents switch
            {
                null => $"Security incidents: {incidentDisplay}.",
                { Total: 0 } => "No security incidents this month.",
                { Total: 1 } => $"There was 1 security incident this month ({incidents.High} high severity), " +
                    $"and it was {(incidents.Resolved == 1 ? "resolved" : "unresolved")} as of capture.",
                _ => $"There were {incidents.Total} security incidents this month ({incidents.High} high severity), " +
                    $"and {incidents.Resolved} were resolved as of capture."
            })));

        Section("Monthly KPIs", () =>
        {
            Table(["KPI", "This month", "Last month", "Change", "Target or benchmark", "Status"],
            [
                ["Microsoft Secure Score", scoreDisplay, Pct(data.PreviousScore, previousMissing),
                    Change(score?.Percent, data.PreviousScore), benchmark, Status(score?.Percent, score?.Peers)],
                ["Patch compliance", patchDisplay, Pct(previous?.Patch?.Percent, previousMissing),
                    Change(patch?.Percent, previous?.Patch?.Percent), Target(patchTarget), Status(patch?.Percent, patchTarget)],
                ["Endpoint protection coverage", coverageDisplay, Pct(previous?.Coverage?.Percent, previousMissing),
                    Change(coverage?.Percent, previous?.Coverage?.Percent), Target(coverageTarget), Status(coverage?.Percent, coverageTarget)],
                ["Security incidents", incidentDisplay, previous?.Incidents is { } past ? IncidentHeadline(past) : previousMissing,
                    incidents is not null && previous?.Incidents is { } prior
                        ? (incidents.Total - prior.Total).ToString("+0;-0;0", CultureInfo.InvariantCulture) : absent,
                    "All resolved", incidents is null ? absent : incidents.Total == incidents.Resolved ? "Met" : "Not met"]
            ]);
            Paragraph("Secure Score divides earned by available points. Patch compliance divides confirmed up-to-date Windows devices by eligible Windows devices. Coverage divides protected and reporting devices by eligible Windows and macOS devices. Incidents count cases created in the local reporting month, excluding merged cases.");
        });

        Section("Six-month trend", () => Table(["Month", "Secure Score", "Patch compliance", "Endpoint protection coverage", "Security incidents"],
            Enumerable.Range(-5, 6).Select(offset =>
            {
                var period = month.AddMonths(offset);
                var record = data.History.Records.GetValueOrDefault(period);
                return offset == 0
                    ? [period.ToString("MMMM yyyy", CultureInfo.InvariantCulture), scoreDisplay, patchDisplay, coverageDisplay, incidentDisplay]
                    : new[] { period.ToString("MMMM yyyy", CultureInfo.InvariantCulture),
                        Pct(record?.Score?.Percent, previousMissing), Pct(record?.Patch?.Percent, previousMissing),
                        Pct(record?.Coverage?.Percent, previousMissing),
                        record?.Incidents is { } saved ? IncidentHeadline(saved) : previousMissing };
            })));

        Section("Microsoft Secure Score", () => Paragraph(score is null
            ? (data.ScoreFailed ? unavailable : "Not available")
            : FormattableString.Invariant($"{score.Current:0.#} of {score.Maximum:0.#} points ({Pct(score.Percent)}). Benchmark for {peerLabel}: {Pct(score.Peers, "not available")}.")));

        Section("Patch compliance", () =>
        {
            Paragraph(patch is null ? unavailable : patch.Population == 0 ? noDevices :
                $"{patch.UpToDate} up to date, {patch.Missing} missing security updates, {patch.Unknown} unknown.");
            if (current.ExcludedUpdateIds.Count > 0)
                Paragraph($"Update IDs {string.Join(", ", current.ExcludedUpdateIds)} excluded as known false positives (configured).");
            if (data.PatchDetails.Count > 0)
                Table(["Device", "Missing update IDs", "Status"], data.PatchDetails.Select(row => new[]
                {
                    row.Name, row.Updates is null ? absent : string.Join(", ", row.Updates.UpdateIds),
                    row.Updates is null ? "Unknown" : $"{row.Updates.Count} missing"
                }));
        });

        Section("Endpoint protection coverage", () =>
        {
            Paragraph(coverage is null ? unavailable : coverage.Population == 0 ? noDevices :
                $"{coverage.Covered} of {coverage.Population} eligible devices covered.");
            if (data.CoverageDetails.Count > 0)
                Table(["Uncovered device", "Category", "Last Intune sync"], data.CoverageDetails.Select(row => new[]
                    { row.Name, row.Category, _profile.FormatLocal(row.LastSync?.UtcDateTime) }));
        });

        Section("Security incidents", () =>
        {
            if (incidents is null)
                Paragraph(unavailable);
            else
            {
                Paragraph($"Status as of {captureTime}.");
                Table(["Severity", "Count"], [Count("High", incidents.High), Count("Medium", incidents.Medium),
                    Count("Low", incidents.Low), Count("Informational", incidents.Informational), Count("Other", incidents.OtherSeverity)]);
                Table(["Status", "Count"], [Count("Resolved", incidents.Resolved), Count("Active", incidents.Active),
                    Count("In progress", incidents.InProgress), Count("Awaiting action", incidents.AwaitingAction), Count("Other", incidents.OtherStatus)]);
            }
            Paragraph($"Open incidents as of {captureTime}: {current.OpenIncidents?.ToString(CultureInfo.InvariantCulture) ?? unavailable}.");
        });

        html.Append("</div>").Append(GetFooter(title, now)).Append("</body></html>");
        return html.ToString();

        void Paragraph(string text) => html.Append("<p>").Append(Esc(text)).Append("</p>");

        void Section(string heading, Action content)
        {
            html.Append($"<div class=\"section\"><div class=\"section-header\"><div class=\"section-title\">{Esc(heading)}</div></div>");
            content();
            html.Append("</div>");
        }

        void Table(string[] columns, IEnumerable<string[]> rows)
        {
            BeginTable(html, columns);
            foreach (var row in rows)
            {
                html.Append("<tr>");
                foreach (var cell in row)
                    html.Append("<td>").Append(Esc(cell)).Append("</td>");
                html.Append("</tr>");
            }
            html.Append("</tbody></table></div>");
        }

        string ChangeClause(double value, double? prior)
        {
            if (prior is not double previousValue)
                return "";
            var from = previousMonth.ToString("MMMM", CultureInfo.InvariantCulture);
            var delta = Math.Round(value - previousValue, 1);
            return delta == 0 ? $", unchanged from {from}" :
                FormattableString.Invariant($", {(delta > 0 ? "up" : "down")} {Math.Abs(delta):0.0} percentage points from {from}");
        }

        static string[] Count(string label, int count) => [label, count.ToString(CultureInfo.InvariantCulture)];
        static string Pct(double? value, string fallback = absent) =>
            value is double percent ? FormattableString.Invariant($"{percent:0.0}%") : fallback;
        static string Target(double value) => FormattableString.Invariant($"{value:0.##}%");
        static string Change(double? value, double? prior) => value.HasValue && prior.HasValue
            ? Math.Round(value.Value - prior.Value, 1).ToString("+0.0;-0.0;0.0", CultureInfo.InvariantCulture) + " pp" : absent;
        static string Relative(double value, double target) => value < target ? "below" : value > target ? "above" : "equal to";
        static string Status(double? value, double? target) => value.HasValue && target.HasValue
            ? value.Value >= target.Value ? "Met" : "Not met" : absent;
        static string IncidentHeadline(KpiIncidents count) =>
            $"{count.Total} {Plural(count.Total, "incident", "incidents")} ({count.High} high), {count.Resolved} resolved";
    }

    // ═══════════════════════════════════════════════════════════════
    // REPORT 1: DEVICES & VULNERABILITIES
    // ═══════════════════════════════════════════════════════════════

    public Task<string> GenerateDevicesReportAsync(ReportTrigger trigger, DateTimeOffset now) =>
        GenerateDevicesReportWithCancellationAsync(trigger, now, CancellationToken.None);

    internal async Task<string> GenerateDevicesReportWithCancellationAsync(ReportTrigger trigger, DateTimeOffset now,
        CancellationToken ct)
    {
        var inventoryTask = LoadSectionAsync(() => _intune.GetManagedDeviceInventoryWithCancellationAsync(ct), ct);
        var machinesTask = LoadSectionAsync(() => _defender.GetAllMachinesWithCancellationAsync(ct), ct);
        var fixesTask = LoadSectionAsync(() => _defender.GetTopRecommendationsWithCancellationAsync(10, ct), ct);
        var summaryTask = LoadSectionAsync(() => ReadHuntingRowsAsync("search_vulnerability_summary", ct), ct);
        var countsTask = LoadSectionAsync(() => ReadHuntingRowsAsync("search_device_vulnerability_counts", ct), ct);
        var exploitsTask = LoadSectionAsync(() => ReadHuntingRowsAsync("search_exploitable_vulnerabilities", ct, new() { ["top"] = "20" }), ct);
        var updatesTask = LoadSectionAsync(() => ReadHuntingRowsAsync("search_windows_update_gaps", ct), ct);
        await Task.WhenAll(inventoryTask, machinesTask, fixesTask, summaryTask, countsTask, exploitsTask, updatesTask);
        ct.ThrowIfCancellationRequested();

        var inventory = await inventoryTask;
        var machines = await machinesTask;
        var fixes = await fixesTask;
        var summary = await summaryTask;
        var counts = await countsTask;
        var exploits = await exploitsTask;
        var updates = await updatesTask;
        var devices = inventory.Value ?? [];
        var coverage = inventory.Failure ?? machines.Failure;
        var comparison = coverage is null ? CoverageGapService.Compare(devices, machines.Value!, now, _profile) : null;
        var joinedUpdates = await LoadSectionAsync(() => Task.FromResult(comparison is not null && updates.Value is not null
            ? CoverageGapService.JoinWindowsUpdates(updates.Value, comparison, _profile) : []));
        var updateStatus = comparison is not null && updates.Value is not null
            ? CoverageGapService.SummarizeWindowsUpdates(updates.Value, comparison, now) : null;
        var stale = devices.Where(device => device.LastSync is null || now - device.LastSync.Value > TimeSpan.FromDays(30))
            .OrderBy(device => device.LastSync).ToArray();
        var compliant = devices.Count(device => CoverageGapService.EqualsText(device.ComplianceState, "compliant"));
        var noncompliant = devices.Where(device => CoverageGapService.EqualsText(device.ComplianceState, "noncompliant")).ToArray();
        var summaryRow = summary.Value?.FirstOrDefault() ?? default;
        var nowUtc = now.UtcDateTime;
        var warnedAboutCves = false;

        const string title = "Devices & Vulnerabilities Report";
        var html = new StringBuilder(GetHtmlHead(_profile.Title(title)));
        html.Append(GetHeader(title, trigger.Subtitle("security posture summary"),
            $"As of {_profile.FormatLocal(nowUtc)} {_profile.Label(nowUtc)}"));

        AppendStatsBar(html,
        [
            new("Compliant", inventory.Failure is null ? compliant : null, "green"),
            new("Noncompliant", inventory.Failure is null ? noncompliant.Length : null, "red"),
            new("Vulnerabilities", summary.Failure is null ? GetIntProp(summaryRow, "TotalVulnerabilities") : null, "orange"),
            new("Exploitable", summary.Failure is null ? GetIntProp(summaryRow, "ExploitableVulnerabilities") : null, "orange"),
            new("Missing Windows updates", updateStatus?.MissingUpdates, "orange", updateStatus is null
                ? null : $"{Number(updateStatus.UpToDate)} up to date · {Number(updateStatus.Unknown)} unknown"),
            new("Coverage gaps", comparison?.Gaps.Count, "red"),
            new("Stale devices", inventory.Failure is null ? stale.Length : null, "blue")
        ]);
        if (coverage is not null || summary.Failure is not null || updates.Failure is not null)
            Paragraph("— indicates an unavailable data source. See the affected section for details.");

        Section("Coverage gaps", coverage, () =>
        {
            var gaps = comparison!.Gaps;
            Paragraph(gaps.Count == 0
                ? "No gaps found among Intune-managed Windows and macOS devices that synced in the last 30 days."
                : $"{gaps.Count} recently synced Intune-managed {Plural(gaps.Count, "device has a Defender coverage gap", "devices have Defender coverage gaps")}.");
            if (gaps.Count > 0)
                Table(["Device", "User", "OS", "Version", "Intune last sync", "Defender status", "Health", "Defender last seen", "Category", "Hint"],
                    gaps.Select(gap => new[] { gap.DeviceName, gap.User, gap.OS, gap.OSVersion, gap.IntuneLastSync,
                        gap.DefenderStatus, gap.Health, gap.DefenderLastSeen, gap.Category, gap.Hint }), [0, 3, 4, 7]);
            html.Append("<h3>Could be onboarded</h3>");
            if (comparison.CouldBeOnboarded.Count > 0)
                Table(["Device", "OS", "Version", "Defender last seen"],
                    comparison.CouldBeOnboarded.Select(gap => new[] { gap.DeviceName, gap.OS, gap.OSVersion, gap.DefenderLastSeen }),
                    [0, 2, 3]);
            else
                Paragraph("No eligible Defender-discovered devices were found outside the Intune inventory.");
        });

        Section("Top 10 security fixes", fixes.Failure, () =>
        {
            if (fixes.Value!.Count == 0)
            {
                Paragraph("No active recommendations were returned.");
                return;
            }
            Table(["Recommendation", "Exposed devices", "Exposure impact", "Remediation type", "Exploit or alert"],
                fixes.Value.Select(fix => new[] { fix.RecommendationName, Number(fix.ExposedMachinesCount),
                    fix.ExposureImpact?.ToString("0.##", CultureInfo.InvariantCulture), fix.RemediationType,
                    string.Join(", ", new[] { fix.PublicExploit ? "Public exploit" : null, fix.ActiveAlert ? "Active alert" : null }
                        .OfType<string>()) }), [1, 2], badgeColumn: 4);
        });

        Section("Device Compliance", inventory.Failure, () =>
        {
            Paragraph($"{devices.Count} managed {Plural(devices.Count, "device", "devices")} — {compliant} compliant, {noncompliant.Length} noncompliant.");
            var compliantPct = devices.Count == 0 ? 0 : (int)Math.Round(100.0 * compliant / devices.Count);
            var noncompliantPct = devices.Count == 0 ? 0 : (int)Math.Round(100.0 * noncompliant.Length / devices.Count);
            html.Append("<div class=\"bar-with-legend\">");
            html.Append($"<div class=\"compliance-bar\"><div class=\"compliant\" style=\"width:{compliantPct}%\"></div><div class=\"noncompliant\" style=\"width:{noncompliantPct}%\"></div></div>");
            html.Append($"<div class=\"compliance-legend\"><div class=\"legend-item\"><div class=\"legend-dot green\"></div> Compliant ({compliantPct}%)</div><div class=\"legend-item\"><div class=\"legend-dot red\"></div> Noncompliant ({noncompliantPct}%)</div></div></div>");
            if (noncompliant.Length > 0)
                Table(["Device Name", "OS", "OS Version", "User", "Status", "Last Sync"],
                    noncompliant.Select(device => new[] { device.DeviceName, device.OperatingSystem, device.OsVersion,
                        device.UserPrincipalName, "Noncompliant", Sync(device) }), [0, 2, 5], badgeColumn: 4, badgeClass: "noncompliant");
        });

        Section("Vulnerabilities", null, () =>
        {
            if (summary.Failure is { } summaryFailure)
                Paragraph(FailureLine(summaryFailure));
            else
            {
                var vulnerabilityCount = GetIntProp(summaryRow, "TotalVulnerabilities");
                var affectedDevices = GetIntProp(summaryRow, "AffectedDevices");
                Paragraph($"{vulnerabilityCount} unique {Plural(vulnerabilityCount, "vulnerability", "vulnerabilities")} " +
                    $"across {affectedDevices} {Plural(affectedDevices, "device", "devices")}.");
                html.Append("<div class=\"ring-cards\">");
                foreach (var (label, column) in new[] { ("Total vulnerabilities", "TotalVulnerabilities"),
                             ("Exploitable", "ExploitableVulnerabilities"), ("Zero-day", "ZeroDayVulnerabilities"),
                             ("Critical", "CriticalVulnerabilities"), ("High", "HighVulnerabilities"),
                             ("Windows update listed", "WindowsUpdateListed"), ("Other remediation", "OtherRemediation") })
                    html.Append($"<div class=\"ring-card\"><div class=\"ring-stat-row\"><span>{label}</span><strong>{GetIntProp(summaryRow, column)}</strong></div></div>");
                html.Append("</div>");
                Paragraph("Other remediation can mean an application update, a configuration change, or no published fix.");
            }

            if (counts.Failure is { } countsFailure)
                Paragraph(FailureLine(countsFailure));
            else if (counts.Value!.Length > 0)
                Table(["Device", "Total", "Critical", "High", "Exploitable", "Max CVSS", "Top CVEs", "Software"],
                    counts.Value.Select(row => new[] { Cell(row, "DeviceName"), Cell(row, "Total"), Cell(row, "Critical"),
                        Cell(row, "High"), Cell(row, "Exploitable"), Cell(row, "MaxCvss"),
                        CveCell(row), ListCell(row, "Software") }), [0, 1, 2, 3, 4, 5]);
            else
                Paragraph("No devices matched the vulnerability severity filter.");
        });

        Section("Exploitable vulnerabilities", exploits.Failure, () =>
        {
            if (exploits.Value!.Length > 0)
                Table(["CVE", "Severity", "CVSS", "Affected devices", "Software", "Recommended update"],
                    exploits.Value.Select(row => new[] { Cell(row, "CveId"), Cell(row, "Severity"), Cell(row, "CvssScore"),
                        Cell(row, "DeviceCount"), ListCell(row, "Software"), Cell(row, "RecommendedSecurityUpdate") }), [2, 3]);
            else
                Paragraph("No exploitable vulnerabilities were returned.");
        });

        Section("Windows security updates", updates.Failure ?? coverage ?? joinedUpdates.Failure, () =>
        {
            var status = updateStatus!;
            var total = status.UpToDate + status.MissingUpdates + status.Unknown;
            Paragraph($"{total} Windows {Plural(total, "device", "devices")} that synced in the last 30 days: {status.UpToDate} up to date, " +
                $"{status.MissingUpdates} missing security updates, {status.Unknown} unknown (not reporting to Defender).");
            AppendUpdateStatusBar(html, status, total);
            Paragraph("Up to date means Defender lists no missing Windows security update for the device. " +
                "Unknown devices are listed under Coverage gaps.");
            if (joinedUpdates.Value!.Count > 0)
                Table(["Device", "OS version", "Intune last sync", "Missing update IDs", "Missing update count", "Status"],
                    joinedUpdates.Value.Select(update => new[] { update.DeviceName, update.OSVersion, update.IntuneLastSync,
                        string.Join(", ", update.MissingUpdates), Number(update.UpdateCount), update.Status }), [0, 1, 2, 4]);
            else
                Paragraph("No missing Windows security updates were returned.");
        });

        Section("Stale Devices", inventory.Failure, () =>
        {
            var never = stale.Count(device => device.LastSync is null);
            var notRecentlySynced = stale.Length - never;
            Paragraph($"{never} {Plural(never, "device has", "devices have")} never synced, " +
                $"{notRecentlySynced} {Plural(notRecentlySynced, "device has", "devices have")} not synced in 30+ days.");
            if (stale.Length > 0)
                Table(["Device Name", "User", "Last Sync", "Days Inactive", "Compliance"],
                    stale.Select(device => new[] { device.DeviceName, device.UserPrincipalName, Sync(device),
                        device.LastSync is { } lastSync ? Number((long)(now - lastSync).TotalDays) : null,
                        ComplianceBadgeLabel(device.ComplianceState) }), [0, 2, 3], badgeColumn: 4,
                    badgeClassSelector: ComplianceBadgeClass);
        });

        html.Append(GetFooter(title, nowUtc)).Append("</body></html>");
        return html.ToString();

        string Sync(ManagedDevice device) => device.LastSync is { } sync ? _profile.FormatLocal(sync.UtcDateTime) : "Never";
        void Paragraph(string value) => html.Append("<div class=\"section-summary\">").Append(Esc(value)).Append("</div>");

        string CveCell(JsonElement row)
        {
            var entries = CoverageGapService.ReadArray(row, "TopCves");
            var cves = CoverageGapService.ReadCveEntries(entries);
            if (cves.Count == 0 && entries.Length > 0 && !warnedAboutCves)
            {
                warnedAboutCves = true;
                _logger.LogWarning("No readable TopCves entries. JSON value kinds: {ValueKinds}",
                    string.Join(", ", entries.Select(entry => entry.ValueKind)));
            }

            return string.Join(", ", cves.Select(entry => entry.Cvss is { } score
                ? $"{entry.Cve} ({score.ToString("0.0", CultureInfo.InvariantCulture)})" : entry.Cve));
        }

        void Section(string heading, SectionFailure? failure, Action render)
        {
            html.Append($"<div class=\"section\"><div class=\"section-header\"><div class=\"section-title\">{Esc(heading)}</div></div>");
            if (failure is null)
                render();
            else
                Paragraph(FailureLine(failure));
            html.Append("</div>");
        }

        void Table(string[] columns, IEnumerable<string?[]> rows, int[] nowrapColumns, int badgeColumn = -1,
            string badgeClass = "high", Func<string, string>? badgeClassSelector = null)
        {
            BeginTable(html, columns);
            foreach (var row in rows)
            {
                html.Append("<tr>");
                for (var index = 0; index < row.Length; index++)
                {
                    var cell = row[index];
                    var nowrap = nowrapColumns.Contains(index);
                    html.Append(nowrap ? """<td class="nowrap">""" : "<td>");
                    if (index == badgeColumn && !string.IsNullOrWhiteSpace(cell))
                    {
                        foreach (var badge in cell.Split(", "))
                            html.Append($"<span class=\"badge badge-{badgeClassSelector?.Invoke(badge) ?? badgeClass}\">")
                                .Append(Esc(badge)).Append("</span> ");
                    }
                    else if (string.IsNullOrWhiteSpace(cell))
                        html.Append("—");
                    else if (nowrap)
                        html.Append(Esc(cell));
                    else
                        html.Append(columns[index] switch
                        {
                            "OS" or "Defender status" or "Health" or "Category" or "Remediation type" => EncodeIdentifier(cell),
                            "User" => EncodeEmail(cell),
                            _ => Esc(cell)
                        });
                    html.Append("</td>");
                }
                html.Append("</tr>");
            }
            html.Append("</tbody></table></div>");
        }
    }

    private sealed record SectionFailure(string Status, string Reason);
    private sealed record SectionResult<T>(T? Value, SectionFailure? Failure) where T : class;

    private async Task<SectionResult<T>> LoadSectionAsync<T>(Func<Task<T>> load, CancellationToken ct = default) where T : class
    {
        try
        {
            return new(await load(), null);
        }
        catch (HuntingSectionException ex)
        {
            return new(null, ex.Failure);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogWarning("Report data source failed: {ExceptionType}", ex.GetType().Name);
            var reason = ex switch
            {
                HttpRequestException { StatusCode: { } code } => $"HTTP {(int)code}",
                HttpRequestException => "network error",
                OperationCanceledException => "request timed out",
                JsonException or KeyNotFoundException => "malformed response",
                _ => "data source unavailable"
            };
            return new(null, new("failed", reason));
        }
    }

    private async Task<JsonElement[]> ReadHuntingRowsAsync(string name, CancellationToken ct,
        Dictionary<string, string>? parameters = null)
    {
        using var document = JsonDocument.Parse(await _hunting.RunTemplateQueryWithCancellationAsync(name, parameters ?? [], ct));
        var root = document.RootElement;
        var status = CoverageGapService.Text(root, "status");
        if (root.TryGetProperty("error", out var error) ||
            (name == "search_windows_update_gaps" && AdvancedHuntingService.TryProperty(root, "status", out _) &&
                !CoverageGapService.EqualsText(status, "ok")))
        {
            var message = error.ValueKind == JsonValueKind.String ? error.GetString() : null;
            var reason = message?.Split(['\r', '\n'], 2)[0].Trim() ?? "hunting request failed";
            throw new HuntingSectionException(new(status ?? "failed", reason[..Math.Min(reason.Length, 120)]));
        }

        var rows = root.GetProperty("results").EnumerateArray().Select(row =>
            row.ValueKind == JsonValueKind.Object ? row.Clone() : throw new JsonException()).ToArray();
        var arrayColumns = name switch
        {
            "search_device_vulnerability_counts" => new[] { "TopCves", "Software" },
            "search_exploitable_vulnerabilities" => new[] { "Software" },
            "search_windows_update_gaps" => new[] { "MissingUpdates" },
            _ => []
        };
        foreach (var row in rows)
            foreach (var column in arrayColumns)
                CoverageGapService.ReadArray(row, column);
        return rows;
    }

    private sealed class HuntingSectionException(SectionFailure failure) : Exception
    {
        public SectionFailure Failure { get; } = failure;
    }

    private static string FailureLine(SectionFailure failure) => failure.Status == "throttled"
        ? "The Advanced Hunting allowance was used up when this report ran."
        : $"This section could not be generated ({failure.Reason}).";

    private static string? Cell(JsonElement row, string property) =>
        AdvancedHuntingService.TryProperty(row, property, out var cell) && cell.ValueKind != JsonValueKind.Null
            ? cell.ToString() : null;

    private static string ListCell(JsonElement row, string property) =>
        string.Join(", ", CoverageGapService.ReadListEntries(row, property));

    private static string? Number(long? value) => value?.ToString(CultureInfo.InvariantCulture);

    private static string ComplianceBadgeLabel(string? state) => state?.ToLowerInvariant() switch
    {
        "compliant" => "Compliant",
        "noncompliant" => "Noncompliant",
        "ingraceperiod" => "In grace period",
        "conflict" => "Conflict",
        "error" => "Error",
        "configmanager" => "Configuration Manager",
        _ => "Unknown"
    };

    private static string ComplianceBadgeClass(string label) => label switch
    {
        "Compliant" => "compliant",
        "Noncompliant" => "noncompliant",
        "In grace period" => "medium",
        _ => "info"
    };

    private readonly record struct ReportStat(string Label, long? Value, string Color, string? Detail = null);

    private static void AppendStatsBar(StringBuilder html, ReportStat[] stats)
    {
        var compact = stats.Length > 4 ? " stats-bar-compact" : "";
        html.Append($"<div class=\"stats-bar{compact}\" style=\"grid-template-columns: repeat({stats.Length}, minmax(0, 1fr))\">");
        foreach (var stat in stats)
        {
            html.Append($"<div class=\"stat-item\"><div class=\"stat-number {stat.Color}\">{Number(stat.Value) ?? "—"}</div>")
                .Append($"<div class=\"stat-label\">{Esc(stat.Label)}</div>");
            if (stat.Detail is not null)
                html.Append($"<div class=\"stat-detail\">{Esc(stat.Detail)}</div>");
            html.Append("</div>");
        }
        html.Append("</div>");
    }

    internal static string Plural(int? count, string singular, string plural) => count == 1 ? singular : plural;

    private static void AppendUpdateStatusBar(StringBuilder html, WindowsUpdateStatusSummary status, int total)
    {
        var segments = new[]
        {
            (Label: "Up to date", Color: "green", Percent: Percent(status.UpToDate)),
            (Label: "Missing updates", Color: "orange", Percent: Percent(status.MissingUpdates)),
            (Label: "Unknown", Color: "grey", Percent: Percent(status.Unknown))
        };
        html.Append("<div class=\"bar-with-legend\"><div class=\"compliance-bar\">");
        if (total > 0)
            foreach (var segment in segments)
                html.Append($"<div class=\"update-{segment.Color}\" style=\"width:{segment.Percent.ToString(CultureInfo.InvariantCulture)}%\"></div>");
        html.Append("</div><div class=\"compliance-legend\">");
        foreach (var segment in segments)
            html.Append($"<div class=\"legend-item\"><div class=\"legend-dot {segment.Color}\"></div> {segment.Label} ({segment.Percent:0}%)</div>");
        html.Append("</div></div>");

        double Percent(int count) => total == 0 ? 0 : 100.0 * count / total;
    }

    // ═══════════════════════════════════════════════════════════════
    // REPORT 2: SHAREPOINT & EXTERNAL ACCESS
    // ═══════════════════════════════════════════════════════════════

    public Task<string> GenerateSharePointReportAsync(ReportTrigger trigger, DateTimeOffset now) =>
        GenerateSharePointReportWithCancellationAsync(trigger, now, CancellationToken.None);

    internal async Task<string> GenerateSharePointReportWithCancellationAsync(ReportTrigger trigger, DateTimeOffset now,
        CancellationToken ct)
    {
        _logger.LogInformation("Generating SharePoint & External Access Report");

        var nowUtc = now.UtcDateTime;
        var startUtc = SharePointPeriodStart(trigger.Kind, nowUtc);
        var guestTask = _graph.GetGuestUsersWithCancellationAsync(ct);
        var sharingTask = _hunting.RunTemplateQueryWithCancellationAsync("search_external_sharing", new()
        {
            ["start_date"] = startUtc.ToString("yyyy-MM-ddTHH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["end_date"] = nowUtc.ToString("yyyy-MM-ddTHH:mm:ss'Z'", CultureInfo.InvariantCulture)
        }, ct);
        await Task.WhenAll(guestTask, sharingTask);
        ct.ThrowIfCancellationRequested();

        var guestData = ParseGuestUsers(await guestTask);
        var sharingEvents = ParseSharingEvents(await sharingTask);
        var items = sharingEvents?.Where(e => e.ObjectId.Length > 0).GroupBy(e => e.ObjectId).ToArray();
        var files = items?.Select(BuildExternalFile).OfType<ExternalFile>()
            .OrderByDescending(file => file.Access == "Edit")
            .ThenByDescending(file => file.Item.IsOneDrive).ThenByDescending(file => file.LastShared).ToArray();
        var anyoneFiles = items?.Select(BuildAnyoneFile).OfType<AnyoneFile>()
            .OrderByDescending(file => file.Expiry == "No expiry")
            .ThenByDescending(file => file.Access == "Edit")
            .ThenByDescending(file => file.Uses).ToArray();

        var guestRows = guestData?.Guests.Select(guest => ClassifyGuest(guest, guestData.HasSignInActivity, nowUtc))
            .OrderBy(row => row.Action).ThenBy(row => row.Guest.LastSignIn ?? row.Guest.Created).ToArray();
        var inactive = guestData?.HasSignInActivity == true
            ? guestRows!.Count(row => row.Action == GuestAction.Inactive) : (int?)null;
        var unredeemed = guestRows?.Count(row => row.Action == GuestAction.Unredeemed);
        var recipientCount = files?.SelectMany(file => file.Recipients)
            .Select(recipient => recipient.Address).Distinct().Count();

        var html = new StringBuilder();
        html.Append(GetHtmlHead(_profile.Title("SharePoint & External Access Report")));
        html.Append(GetHeader("SharePoint & External Access Report",
            trigger.Subtitle("external access review"), FormatReportPeriod(startUtc, nowUtc)));
        AppendStatsBar(html,
        [
            new("Guest users", guestRows?.Length, "blue"),
            new("Files shared externally", files?.Length, "orange"),
            new("External recipients", recipientCount, "orange"),
            new("Files with Anyone links", anyoneFiles?.Length, "red"),
            new("Inactive guests", inactive, "orange", $"over {Number(_profile.ReportGuestInactiveDays)} {Plural(_profile.ReportGuestInactiveDays, "day", "days")}"),
            new("Unredeemed invitations", unredeemed, "red", $"over {Number(_profile.ReportGuestInvitationPendingDays)} {Plural(_profile.ReportGuestInvitationPendingDays, "day", "days")}")
        ]);

        AppendAnyoneFiles(html, anyoneFiles, nowUtc);
        AppendExternalFiles(html, files, recipientCount, sharingEvents, nowUtc);
        AppendExternalDomains(html, files, guestRows, guestData?.HasSignInActivity == true);
        AppendGuests(html, guestRows, guestData?.HasSignInActivity == true, inactive, unredeemed, nowUtc);
        html.Append(GetFooter("SharePoint & External Access Report", nowUtc));
        html.Append("</body></html>");

        _logger.LogInformation("SharePoint & External Access Report generated successfully");
        return html.ToString();
    }

    private static DateTime SharePointPeriodStart(ReportTriggerKind trigger, DateTime nowUtc)
    {
        if (trigger != ReportTriggerKind.Scheduled)
            return nowUtc.AddDays(-15);

        var cutoff = nowUtc.AddDays(-1);
        var first = new DateTime(cutoff.Year, cutoff.Month, 1, 11, 0, 0, DateTimeKind.Utc);
        var fifteenth = first.AddDays(14);
        if (cutoff >= fifteenth)
            return fifteenth;
        return cutoff >= first ? first : first.AddMonths(-1).AddDays(14);
    }

    private void AppendAnyoneFiles(StringBuilder html, AnyoneFile[]? files, DateTime nowUtc)
    {
        BeginSharingSection(html, "🔗", "yellow", "Anyone links by file");
        if (files is null)
        {
            SharingSummary(html, SharingUnavailable);
        }
        else if (files.Length == 0)
        {
            SharingSummary(html, "No Anyone links were created, changed or used in this period.");
        }
        else
        {
            SharingSummary(html, $"{Number(files.Length)} {Plural(files.Length, "file or folder", "files or folders")} had Anyone links created, changed or used in this period.");
            if (files.Any(file => file.Expiry != "Unknown" && (file.Expiry == "No expiry" || file.Access == "Edit")))
                html.Append("<div class=\"alert-box\">Anyone links with edit access or no expiry deserve review.</div>");

            BeginTable(html, "File or folder", "Site", "Created or changed by", "Links seen",
                "Access", "Expires", "Times used in period", $"Last used ({_profile.Label(nowUtc)})");
            foreach (var file in files)
            {
                AppendSharePointItem(html, file.Item);
                html.Append($"<td>{Esc(file.ChangedBy)}</td><td class=\"nowrap\">{Number(file.Links) ?? "—"}</td>");
                html.Append($"<td>{Esc(file.Access)}");
                AppendSharingDetail(html, file.LinkKinds);
                html.Append($"</td><td class=\"nowrap\">{Esc(file.Expiry)}</td><td class=\"nowrap\">{Number(file.Uses)}</td>");
                html.Append($"<td class=\"nowrap\">{_profile.FormatLocal(file.LastUsed)}</td></tr>");
            }
            html.Append("</tbody></table></div>");
        }
        SharingSummary(html, "What this report counts");
        SharingSummary(html, "Internal sharing, organisation-wide links and meeting recordings shared with attendees inside the organisation are not included. This report shows sharing activity in the period, not everyone who currently has access.");
        html.Append("</div>");
    }

    private void AppendExternalFiles(StringBuilder html, ExternalFile[]? files, int? recipientCount,
        SharingEvent[]? events, DateTime nowUtc)
    {
        BeginSharingSection(html, "🔗", "yellow", "External sharing by file");
        if (files is null)
        {
            SharingSummary(html, SharingUnavailable);
        }
        else if (files.Length == 0)
        {
            SharingSummary(html, "No files or folders were shared outside the organisation in this period.");
        }
        else
        {
            SharingSummary(html, $"{Number(files.Length)} {Plural(files.Length, "file or folder was", "files or folders were")} shared with " +
                $"{Number(recipientCount)} {Plural(recipientCount, "person", "people")} outside the organisation in this period.");
            BeginTable(html, "File or folder", "Site", "Shared by", "External recipients",
                "Access", "How", $"Last shared ({_profile.Label(nowUtc)})");
            foreach (var file in files)
            {
                AppendSharePointItem(html, file.Item);
                html.Append($"<td>{Esc(file.SharedBy)}</td><td>");
                html.AppendJoin(", ", file.Recipients.Select(recipient => recipient.Removed
                    ? $"<s>{EncodeEmail(recipient.Address)}</s> (removed)" : EncodeEmail(recipient.Address)));
                html.Append($"</td><td>{Esc(file.Access)}</td><td>{EncodeIdentifier(file.Methods)}</td>");
                html.Append($"<td class=\"nowrap\">{_profile.FormatLocal(file.LastShared)}</td></tr>");
            }
            html.Append("</tbody></table></div>");
        }

        if (events?.Length == 5000)
            SharingSummary(html, "Results were truncated at 5,000 events; the period may contain more.");
        if (events?.Count(e => e.ObjectId.Length == 0) is > 0 and var missingItems)
            SharingSummary(html, $"{Number(missingItems)} {Plural(missingItems, "event had no item and is not shown", "events had no item and are not shown")}");
        html.Append("</div>");
    }

    private static void AppendExternalDomains(StringBuilder html, ExternalFile[]? files, GuestRow[]? guestRows,
        bool hasSignInActivity)
    {
        BeginSharingSection(html, "🌐", "blue", "External organisations");
        if (files is null)
            SharingSummary(html, SharingUnavailable);
        if (guestRows is null)
            SharingSummary(html, GuestsUnavailable);

        var guestsByDomain = guestRows?.Where(row => row.Guest.Domain is not null)
            .ToLookup(row => row.Guest.Domain!);
        var sharingByDomain = files?.SelectMany(file => file.Recipients
                .Select(recipient => (file.Item.Id, recipient.Address, Domain: AddressDomain(recipient.Address)!)))
            .ToLookup(row => row.Domain);
        var domains = (guestsByDomain?.Select(group => group.Key) ?? [])
            .Union(sharingByDomain?.Select(group => group.Key) ?? [])
            .Select(domain => new
            {
                Domain = domain,
                Guests = guestsByDomain?[domain].Count(),
                Active = hasSignInActivity ? guestsByDomain?[domain].Count(row => row.RecentSignIn) : null,
                Files = sharingByDomain?[domain].Select(row => row.Id).Distinct().Count(),
                Recipients = sharingByDomain?[domain].Select(row => row.Address).Distinct().Count()
            })
            .OrderByDescending(row => row.Files).ThenByDescending(row => row.Guests)
            .ThenBy(row => row.Domain, StringComparer.Ordinal).ToArray();
        if (domains.Length > 0)
        {
            BeginTable(html, "Domain", "Guests", "Active guests", "Files shared in period", "Recipients in period");
            foreach (var row in domains)
            {
                html.Append($"<tr><td>{Esc(row.Domain)}</td><td class=\"nowrap\">{Number(row.Guests) ?? "—"}</td>");
                html.Append($"<td class=\"nowrap\">{Number(row.Active) ?? "—"}</td><td class=\"nowrap\">{Number(row.Files) ?? "—"}</td>");
                html.Append($"<td class=\"nowrap\">{Number(row.Recipients) ?? "—"}</td></tr>");
            }
            html.Append("</tbody></table></div>");
        }
        else if (files is not null && guestRows is not null)
        {
            SharingSummary(html, "No external domains were found.");
        }
        html.Append("</div>");
    }

    private void AppendGuests(StringBuilder html, GuestRow[]? rows, bool hasSignInActivity, int? inactive,
        int? unredeemed, DateTime nowUtc)
    {
        BeginSharingSection(html, "👤", "blue", "Guest users");
        if (rows is null)
        {
            SharingSummary(html, GuestsUnavailable);
            html.Append("</div>");
            return;
        }

        var accepted = rows.Count(row => row.Guest.Status == "Accepted");
        var pending = rows.Count(row => row.Guest.Status == "Pending");
        var unknown = rows.Length - accepted - pending;
        SharingSummary(html, $"{Number(rows.Length)} {Plural(rows.Length, "guest account", "guest accounts")}: " +
            $"{Number(accepted)} accepted, {Number(pending)} pending, {Number(unknown)} unknown. " +
            $"{Number(inactive) ?? "—"} inactive over {Number(_profile.ReportGuestInactiveDays)} {Plural(_profile.ReportGuestInactiveDays, "day", "days")}, " +
            $"{Number(unredeemed)} {Plural(unredeemed, "unredeemed invitation", "unredeemed invitations")} over " +
            $"{Number(_profile.ReportGuestInvitationPendingDays)} {Plural(_profile.ReportGuestInvitationPendingDays, "day", "days")}.");
        if (!hasSignInActivity)
            SharingSummary(html, "Sign-in activity unavailable (requires AuditLog.Read.All and Entra ID P1 or P2).");

        if (rows.Length > 0)
        {
            BeginTable(html, "Name", "Email", "Company", "Status", "Created", "Last sign-in", "Days since sign-in", "Action");
            foreach (var row in rows)
            {
                var guest = row.Guest;
                var statusClass = guest.Status switch
                {
                    "Accepted" => "compliant",
                    "Pending" => "noncompliant",
                    _ => "info"
                };
                var lastSignIn = _profile.FormatLocalDate(guest.LastSignIn);
                if (guest.SignInAttempt)
                    lastSignIn += " (attempt)";
                var daysSinceSignIn = guest.LastSignIn is { } last
                    ? Number((long)(nowUtc - last).TotalDays) : hasSignInActivity ? "No sign-in recorded" : "—";
                var action = row.Action switch
                {
                    GuestAction.Unredeemed => "Remove or resend",
                    GuestAction.Inactive => "Review",
                    _ => "—"
                };

                html.Append($"<tr><td>{Esc(guest.DisplayName)}</td><td>{EncodeEmail(guest.Email)}</td><td>");
                if (guest.Company is null && guest.Domain is not null)
                    html.Append($"<span class=\"sharing-detail\">{Esc(guest.Domain)}</span>");
                else
                    html.Append(Esc(guest.Company));
                html.Append($"</td><td class=\"nowrap\"><span class=\"badge badge-{statusClass}\">{guest.Status}</span>");
                if (guest.Disabled)
                    html.Append(" <span class=\"badge badge-high\">Disabled</span>");
                html.Append($"</td><td class=\"nowrap\">{_profile.FormatLocalDate(guest.Created)}</td><td class=\"nowrap\">{lastSignIn}</td>");
                html.Append($"<td class=\"nowrap\">{daysSinceSignIn}</td><td>{action}</td></tr>");
            }
            html.Append("</tbody></table></div>");
        }
        html.Append("</div>");
    }

    private const string SharingUnavailable = "External sharing data is unavailable for this period. Check the function logs.";
    private const string GuestsUnavailable = "Guest data is unavailable. Check the function logs.";

    private static void BeginSharingSection(StringBuilder html, string icon, string color, string title) =>
        html.Append($"<div class=\"section\"><div class=\"section-header\"><div class=\"section-icon {color}\">{icon}</div><div class=\"section-title\">{title}</div></div>");

    private static void SharingSummary(StringBuilder html, string summary) =>
        html.Append($"<div class=\"section-summary\">{Esc(summary)}</div>");

    private static void BeginTable(StringBuilder html, params string[] headers)
    {
        html.Append("<div class=\"table-wrap\"><table><thead><tr>");
        foreach (var header in headers)
            html.Append($"<th>{Esc(header)}</th>");
        html.Append("</tr></thead><tbody>");
    }

    private static void AppendSharePointItem(StringBuilder html, SharePointItem item)
    {
        html.Append($"<tr><td>{Esc(item.Name)}");
        AppendSharingDetail(html, item.Folder);
        html.Append($"</td><td>{Esc(item.Site)}</td>");
    }

    private static void AppendSharingDetail(StringBuilder html, string? detail)
    {
        if (detail is not null)
            html.Append($"<div class=\"sharing-detail\">{Esc(detail)}</div>");
    }

    // ═══════════════════════════════════════════════════════════════
    // HTML TEMPLATE COMPONENTS
    // ═══════════════════════════════════════════════════════════════

    private static string BuildCssStyles(OrganizationProfile profile) => $$"""
      :root {
        --brand-blue: {{profile.PrimaryColor}}; --brand-blue-dark: {{profile.PrimaryDarkColor}}; --brand-blue-light: {{profile.PrimaryLightColor}};
        --brand-green: {{profile.AccentColor}}; --brand-green-light: {{profile.AccentLightColor}};
        --brand-red: #d13438; --brand-red-light: #fce8e8;
        --brand-orange: #ff8c00; --brand-orange-light: #fff3e0;
        --brand-yellow: #ffc107; --brand-yellow-light: #fff8e1;
        --brand-gray-50: #f8f9fa; --brand-gray-100: #eef0f2; --brand-gray-200: #d8dce0;
        --brand-gray-500: #6c757d; --brand-gray-700: #3a4149; --brand-gray-900: #1a1e23;
      }
      * { margin: 0; padding: 0; box-sizing: border-box; }
      body { font-family: "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif; background: #fff; color: var(--brand-gray-700); line-height: 1.6; max-width: 1600px; margin: 0 auto; }
      .report-header { background: linear-gradient(135deg, var(--brand-blue) 0%, var(--brand-blue-dark) 100%); padding: 36px 28px; color: #fff; position: relative; overflow: hidden; }
      .report-header::after { content: ''; position: absolute; top: -60%; right: -8%; width: 400px; height: 400px; background: rgba(133,197,89,0.06); border-radius: 50%; }
      .header-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; position: relative; z-index: 1; }
      .logo-img { height: 56px; }
      .report-date-badge { background: rgba(255,255,255,0.15); padding: 8px 16px; border-radius: 8px; font-size: 13px; font-weight: 500; backdrop-filter: blur(4px); }
      .report-title { font-size: 30px; font-weight: 700; letter-spacing: -0.5px; margin-bottom: 4px; position: relative; z-index: 1; }
      .report-subtitle { font-size: 14px; opacity: 0.75; position: relative; z-index: 1; }
      .stats-bar { display: grid; gap: 0; border-bottom: 2px solid var(--brand-gray-100); }
      .stat-item { padding: 22px 28px; text-align: center; border-right: 1px solid var(--brand-gray-100); }
      .stats-bar-compact .stat-item { padding: 22px 10px; overflow-wrap: anywhere; }
      .stat-item:last-child { border-right: none; }
      .stat-number { font-size: 34px; font-weight: 700; line-height: 1; margin-bottom: 4px; }
      .stat-number.green { color: var(--brand-green); } .stat-number.red { color: var(--brand-red); }
      .stat-number.orange { color: var(--brand-orange); } .stat-number.blue { color: var(--brand-blue); }
      .stat-label { font-size: 11px; color: var(--brand-gray-500); text-transform: uppercase; letter-spacing: 1px; font-weight: 600; }
      .stat-detail { font-size: 10px; color: var(--brand-gray-500); margin-top: 4px; }
      .sharing-detail { font-size: 11px; color: var(--brand-gray-500); }
      .table-wrap { overflow-x: auto; }
      .section { padding: 28px 28px; border-bottom: 1px solid var(--brand-gray-100); }
      .section:last-child { border-bottom: none; }
      .section-header { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }
      .section-icon { width: 34px; height: 34px; border-radius: 9px; display: flex; align-items: center; justify-content: center; font-size: 17px; }
      .section-icon.blue { background: var(--brand-blue-light); } .section-icon.red { background: var(--brand-red-light); }
      .section-icon.green { background: var(--brand-green-light); } .section-icon.orange { background: var(--brand-orange-light); }
      .section-icon.yellow { background: var(--brand-yellow-light); }
      .section-title { font-size: 19px; font-weight: 700; color: var(--brand-gray-900); }
      .section-summary { font-size: 13px; color: var(--brand-gray-500); margin-bottom: 14px; }
      table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin: 8px 0; }
      thead th { background: var(--brand-gray-50); color: var(--brand-gray-500); font-weight: 600; text-align: left; padding: 9px 12px; border-bottom: 2px solid var(--brand-gray-200); font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.5px; white-space: nowrap; }
      tbody td { padding: 8px 12px; border-bottom: 1px solid var(--brand-gray-100); vertical-align: top; }
      tbody tr:hover { background: var(--brand-gray-50); }
      .nowrap { white-space: nowrap; }
      .badge { display: inline-block; padding: 2px 9px; border-radius: 10px; font-size: 10.5px; font-weight: 600; }
      .badge-critical { background: var(--brand-red-light); color: var(--brand-red); }
      .badge-high { background: var(--brand-orange-light); color: var(--brand-orange); }
      .badge-medium { background: var(--brand-yellow-light); color: #b38600; }
      .badge-low { background: var(--brand-green-light); color: #4a8c20; }
      .badge-info { background: var(--brand-blue-light); color: var(--brand-blue); }
      .badge-compliant { background: var(--brand-green-light); color: #4a8c20; }
      .badge-noncompliant { background: var(--brand-red-light); color: var(--brand-red); }
      .compliance-bar { height: 12px; border-radius: 6px; overflow: hidden; display: flex; background: var(--brand-gray-100); margin: 12px 0; }
      .compliance-bar .compliant { background: var(--brand-green); } .compliance-bar .noncompliant { background: var(--brand-red); }
      .compliance-bar .update-green { background: var(--brand-green); }
      .compliance-bar .update-orange, .legend-dot.orange { background: var(--brand-orange); }
      .compliance-bar .update-grey, .legend-dot.grey { background: var(--brand-gray-500); }
      .compliance-legend { display: flex; gap: 24px; margin-bottom: 14px; font-size: 12px; }
      .legend-item { display: flex; align-items: center; gap: 6px; }
      .legend-dot { width: 10px; height: 10px; border-radius: 50%; }
      .legend-dot.green { background: var(--brand-green); } .legend-dot.red { background: var(--brand-red); }
      .mono { font-family: "Cascadia Mono", Consolas, "SF Mono", Menlo, monospace; font-size: 11.5px; }
      .remediation { font-family: "Cascadia Mono", Consolas, "SF Mono", Menlo, monospace; font-size: 11px; color: var(--brand-gray-500); }
      .ring-cards { display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; margin-top: 8px; }
      .ring-card { border: 1px solid var(--brand-gray-200); border-radius: 10px; padding: 18px; background: var(--brand-gray-50); }
      .ring-card-title { font-weight: 700; font-size: 14px; color: var(--brand-gray-900); margin-bottom: 10px; }
      .ring-stat-row { display: flex; justify-content: space-between; padding: 5px 0; font-size: 12.5px; border-bottom: 1px solid var(--brand-gray-100); }
      .ring-stat-row:last-child { border-bottom: none; }
      .alert-box { border-left: 4px solid var(--brand-orange); background: var(--brand-orange-light); padding: 12px 16px; border-radius: 0 8px 8px 0; margin-bottom: 16px; font-size: 13px; }
      .alert-box.red { border-left-color: var(--brand-red); background: var(--brand-red-light); }
      .report-footer { padding: 22px 28px; background: var(--brand-gray-50); border-top: 2px solid var(--brand-gray-100); text-align: center; font-size: 11.5px; color: var(--brand-gray-500); }
      .footer-brand { font-weight: 600; color: var(--brand-blue); }
      @media (max-width: 900px) {
        .report-header, .section, .report-footer { padding-inline: 16px; }
      }
      @page { size: landscape; margin: 10mm; }
      @media print {
        body { max-width: none; }
        .report-header, .stats-bar, .badge, .compliance-bar, .alert-box, .legend-dot
          { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        .table-wrap { overflow: visible; }
        thead { display: table-header-group; }
        tr, .stat-item, .alert-box, .bar-with-legend { break-inside: avoid; }
        .section-header { break-after: avoid; }
        tbody tr:hover { background: none; }
        table { font-size: 10px; }
        thead th, tbody td { padding-inline: 6px; overflow-wrap: break-word; }
        thead th { white-space: normal; }
      }
    """;

    private string GetHtmlHead(string title) =>
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n" +
        "<meta charset=\"UTF-8\">\n" +
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n" +
        $"<title>{Esc(title)}</title>\n" +
        $"<style>{_cssStyles}</style>\n" +
        "</head>\n<body>\n";

    private string GetHeader(string title, string subtitle, string period)
    {
        var displayName = Esc(_profile.DisplayName);
        var logoImg = _profile.LogoSvgBase64 is string logo
            ? $"<img src=\"data:image/svg+xml;base64,{logo}\" alt=\"{displayName}\" class=\"logo-img\">"
            : $"<div style=\"font-size:18px;font-weight:700\">{displayName}</div>";

        return "<div class=\"report-header\">\n" +
            "  <div class=\"header-top\">\n" +
            $"    {logoImg}\n" +
            $"    <div class=\"report-date-badge\">{Esc(period)}</div>\n" +
            "  </div>\n" +
            $"  <div class=\"report-title\">{Esc(title)}</div>\n" +
            $"  <div class=\"report-subtitle\">{Esc(subtitle)}</div>\n" +
            "</div>\n";
    }

    private string GetFooter(string reportName, DateTime nowUtc)
    {
        var now = _profile.ToLocal(nowUtc);
        var generatedAt = FormattableString.Invariant($"Generated on {_profile.FormatLocalDate(nowUtc)} at {now:h:mm tt}");
        return "<div class=\"report-footer\">\n" +
            $"  <span class=\"footer-brand\">{Esc(_profile.DisplayName)}</span> — {Esc(reportName)}<br>\n" +
            $"  {generatedAt} {Esc(_profile.Label(nowUtc))} by {Esc(_profile.AgentDisplayName)}\n" +
            "</div>\n";
    }

    // ═══════════════════════════════════════════════════════════════
    // DATA PARSING HELPERS
    // ═══════════════════════════════════════════════════════════════

    private static int GetIntProp(JsonElement row, string name) =>
        int.TryParse(Cell(row, name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : 0;

    private sealed record GuestData(GuestInfo[] Guests, bool HasSignInActivity);
    private sealed record GuestInfo(string? DisplayName, string? Email, string? Domain, string? Company,
        string Status, bool Disabled, DateTime? Created, DateTime? StateChanged, DateTime? LastSignIn, bool SignInAttempt);
    private enum GuestAction { Unredeemed, Inactive, None }
    private sealed record GuestRow(GuestInfo Guest, GuestAction Action, bool RecentSignIn);

    private GuestData? ParseGuestUsers(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("value", out var values) || values.ValueKind != JsonValueKind.Array)
                return null;

            var hasSignInActivity = !doc.RootElement.TryGetProperty("signInActivityAvailable", out var available) ||
                available.ValueKind != JsonValueKind.False;
            return new(values.EnumerateArray().Select(item => ReadGuest(item, hasSignInActivity)).ToArray(),
                hasSignInActivity);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            _logger.LogWarning("Failed to parse guest users ({ExceptionType})", ex.GetType().Name);
            return null;
        }
    }

    private static GuestInfo ReadGuest(JsonElement item, bool hasSignInActivity)
    {
        DateTime? lastSignIn = null;
        var signInAttempt = false;
        if (hasSignInActivity && item.TryGetProperty("signInActivity", out var activity) &&
            activity.ValueKind == JsonValueKind.Object)
        {
            lastSignIn = ReadDate(activity, "lastSuccessfulSignInDateTime");
            if (lastSignIn is null)
            {
                var interactive = ReadDate(activity, "lastSignInDateTime");
                var nonInteractive = ReadDate(activity, "lastNonInteractiveSignInDateTime");
                lastSignIn = nonInteractive is not null && (interactive is null || nonInteractive > interactive)
                    ? nonInteractive : interactive;
                signInAttempt = lastSignIn is not null;
            }
        }
        var email = ReadText(item, "mail") ?? NormalizeGuestUpn(ReadText(item, "userPrincipalName"));
        var status = ReadText(item, "externalUserState")?.ToLowerInvariant() switch
        {
            "accepted" => "Accepted",
            "pendingacceptance" => "Pending",
            _ => "Unknown"
        };
        var disabled = item.TryGetProperty("accountEnabled", out var enabled) && enabled.ValueKind == JsonValueKind.False;
        return new GuestInfo(ReadText(item, "displayName"), email, AddressDomain(email),
            ReadText(item, "companyName"), status, disabled, ReadDate(item, "createdDateTime"),
            ReadDate(item, "externalUserStateChangeDateTime"), lastSignIn, signInAttempt);
    }

    internal static string? NormalizeGuestUpn(string? upn)
    {
        if (upn is null)
            return null;
        var marker = upn.IndexOf("#ext#", StringComparison.OrdinalIgnoreCase);
        if (marker < 0)
            return upn;
        var local = upn[..marker].ToLowerInvariant();
        var separator = local.LastIndexOf('_');
        return separator < 0 ? local : local[..separator] + "@" + local[(separator + 1)..];
    }

    private static string? AddressDomain(string? address)
    {
        if (address is null)
            return null;
        var at = address.IndexOf('@');
        return at > 0 && at == address.LastIndexOf('@') && at < address.Length - 1 && !address.Any(char.IsWhiteSpace)
            ? address[(at + 1)..].ToLowerInvariant() : null;
    }

    private GuestRow ClassifyGuest(GuestInfo guest, bool hasSignInActivity, DateTime nowUtc)
    {
        if (guest.Disabled)
            return new(guest, GuestAction.None, false);

        var recentSignIn = guest.LastSignIn is { } signIn &&
            (nowUtc - signIn).TotalDays <= _profile.ReportGuestInactiveDays;
        if (guest.Status == "Pending")
        {
            var invited = guest.StateChanged ?? guest.Created;
            var unredeemed = invited is null ||
                (nowUtc - invited.Value).TotalDays > _profile.ReportGuestInvitationPendingDays;
            return new(guest, unredeemed ? GuestAction.Unredeemed : GuestAction.None, recentSignIn);
        }
        var lastActivity = guest.LastSignIn ?? guest.Created;
        var inactive = hasSignInActivity && lastActivity is { } last &&
            (nowUtc - last).TotalDays > _profile.ReportGuestInactiveDays;
        return new(guest, inactive ? GuestAction.Inactive : GuestAction.None, recentSignIn);
    }

    private sealed record SharingEvent(DateTime? Timestamp, string Action, string? Account, string? Target,
        string? TargetType, string? Recipient, string ObjectId, string? SiteUrl, string? LinkId, string? LinkKind,
        string? Access, string? Expiry)
    {
        public bool IsLinkGrant => Action is "AddedToSharingLink" or "AddedToSecureLink";
        public bool IsAnonymous => Action.StartsWith("Anonymous", StringComparison.Ordinal) ||
            (Action == "SharingSet" && IsAnyoneKind(LinkKind));
    }

    private sealed record SharePointItem(string Id, string Name, string? Folder, string Site, bool IsOneDrive);
    private sealed record ExternalRecipient(string Address, bool Removed);
    private sealed record ExternalFile(SharePointItem Item, string? SharedBy, ExternalRecipient[] Recipients,
        string? Access, string? Methods, DateTime? LastShared);
    private sealed record AnyoneFile(SharePointItem Item, string? ChangedBy, int? Links, string? Access,
        string? LinkKinds, string Expiry, int Uses, DateTime? LastUsed);

    private SharingEvent[]? ParseSharingEvents(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("error", out _) ||
                !doc.RootElement.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Array)
            {
                _logger.LogWarning("External sharing hunt did not return a results array");
                return null;
            }
            return results.EnumerateArray().Select(ReadSharingEvent).ToArray();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            _logger.LogWarning("Failed to parse sharing events ({ExceptionType})", ex.GetType().Name);
            return null;
        }
    }

    private static SharingEvent ReadSharingEvent(JsonElement item)
    {
        var action = ReadText(item, "ActionType") ?? "";
        var kind = ReadText(item, "LinkKind");
        var (access, expiry) = ReadSharingDetails(ReadText(item, "EventData"),
            action == "SharingSet" && !IsAnyoneKind(kind));
        return new(ReadDate(item, "Timestamp"), action, ReadText(item, "AccountDisplayName"), ReadText(item, "Target"),
            ReadText(item, "TargetType"), ReadText(item, "Recipient")?.ToLowerInvariant(),
            ReadText(item, "ObjectId") ?? "", ReadText(item, "SiteUrl"), ReadText(item, "LinkId"), kind,
            HighestAccess([access, AnyoneKindAccess(kind)]), expiry);
    }

    internal static (string? Access, string? Expiry) ReadSharingDetails(string? eventData, bool directGrant)
    {
        if (eventData is null)
            return (null, null);
        try
        {
            var xml = XElement.Parse("<event>" + eventData + "</event>");
            var access = (string?)xml.Element(directGrant ? "PermissionsGranted" : "Type");
            access = access?.Trim();
            var display = access?.ToLowerInvariant() switch
            {
                "view" => "View",
                "edit" => "Edit",
                "read" when directGrant => "View",
                "contribute" or "full control" when directGrant => "Edit",
                { Length: > 0 } when directGrant => access,
                _ => null
            };
            var expiry = ((string?)xml.Element("ExpirationDate"))?.Trim();
            return (display, string.IsNullOrEmpty(expiry) ? null : expiry);
        }
        catch (XmlException)
        {
            return (null, null);
        }
    }

    private ExternalFile? BuildExternalFile(IGrouping<string, SharingEvent> item)
    {
        var evidence = item.Where(IsExternalRecipientEvent).ToArray();
        var grants = evidence.Where(e => e.Action != "SharingRevoked").ToArray();
        if (grants.Length == 0)
            return null;

        var distinctGrants = grants.Where(e => !e.IsLinkGrant).Concat(grants.Where(e => e.IsLinkGrant)
            .GroupBy(e => (LinkId: e.LinkId?.ToLowerInvariant(), e.Recipient, e.Timestamp))
            .Select(group => group.OrderByDescending(e => AccessRank(e.Access)).First()));
        var recipients = evidence.GroupBy(e => e.Recipient!).Where(group => group.Any(e => e.Action != "SharingRevoked"))
            .OrderBy(group => group.Key, StringComparer.Ordinal)
            .Select(group => new ExternalRecipient(group.Key, group.OrderByDescending(e => e.Timestamp)
                .ThenBy(e => e.Action == "SharingRevoked").First().Action == "SharingRevoked")).ToArray();

        return new(BuildSharePointItem(item.Key, grants.FirstOrDefault(e => e.SiteUrl is not null)?.SiteUrl),
            JoinDistinct(grants.Select(e => e.Account)), recipients, HighestAccess(distinctGrants.Select(e => e.Access)),
            JoinDistinct(grants.Select(e => e.Action switch
            {
                "SharingSet" => "Direct permission",
                "SharingInvitationCreated" => "Invitation",
                _ => "Link"
            })), grants.Max(e => e.Timestamp));
    }

    private bool IsExternalRecipientEvent(SharingEvent e)
    {
        if (e.IsAnonymous || e.LinkKind is not null || AddressDomain(e.Recipient) is null ||
            _profile.IsInternalAddress(e.Recipient!))
            return false;

        var guest = e.TargetType?.Equals("Guest", StringComparison.OrdinalIgnoreCase) == true ||
            e.Target?.Contains("#ext#", StringComparison.OrdinalIgnoreCase) == true;
        return e.Action switch
        {
            "SharingInvitationCreated" => guest || _profile.OrganizationDomain is not null,
            "SharingSet" or "SharingRevoked" or "AddedToSharingLink" or "AddedToSecureLink" => guest,
            _ => false
        };
    }

    private AnyoneFile? BuildAnyoneFile(IGrouping<string, SharingEvent> item)
    {
        var events = item.Where(e => e.IsAnonymous).ToArray();
        if (events.Length == 0)
            return null;

        var metadata = events.Where(e => e.Action is "SharingSet" or "AnonymousLinkCreated" or "AnonymousLinkUpdated")
            .OrderByDescending(e => e.Timestamp).ToArray();
        var uses = events.Where(e => e.Action == "AnonymousLinkUsed").ToArray();
        var latestExpiry = metadata.FirstOrDefault(e => e.Expiry is not null)?.Expiry;
        var expiry = latestExpiry ?? (metadata.Length == 0 ? "Unknown" : "No expiry");
        if (DateTime.TryParseExact(latestExpiry, "MM/dd/yyyy HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var utcExpiry))
            expiry = _profile.FormatLocalDate(utcExpiry);

        var ids = events.Select(e => e.LinkId ?? LinkIdFromTarget(e)).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).Count();
        return new(BuildSharePointItem(item.Key, events.FirstOrDefault(e => e.SiteUrl is not null)?.SiteUrl),
            JoinDistinct(metadata.Select(e => e.Account)), metadata.Length > 0 && ids > 0 ? ids : null,
            HighestAccess(events.Select(e => e.Access)), JoinDistinct(events.Select(e => DescribeLinkKind(e.LinkKind))),
            expiry, uses.Length, uses.Select(e => e.Timestamp).Max());
    }

    private static string? LinkIdFromTarget(SharingEvent e)
    {
        if (e.LinkKind is null || e.Target is null)
            return null;
        var lastDot = e.Target.LastIndexOf('.');
        return lastDot >= 0 && lastDot + 1 < e.Target.Length ? e.Target[(lastDot + 1)..] : null;
    }

    internal static string? DescribeLinkKind(string? kind) => kind?.ToLowerInvariant() switch
    {
        "anonymousview" => "Anyone (view)",
        "anonymousedit" => "Anyone (edit)",
        "flexible" => "Specific people",
        "organizationview" or "organizationedit" => "People in organisation",
        _ => null
    };

    private static bool IsAnyoneKind(string? kind) => AnyoneKindAccess(kind) is not null;

    private static string? AnyoneKindAccess(string? kind) => kind?.ToLowerInvariant() switch
    {
        "anonymousview" => "View",
        "anonymousedit" => "Edit",
        _ => null
    };

    private static int AccessRank(string? access) => access switch { "Edit" => 3, "View" => 2, null => 0, _ => 1 };

    private static string? HighestAccess(IEnumerable<string?> accesses) =>
        accesses.OrderByDescending(AccessRank).FirstOrDefault();

    private static string? JoinDistinct(IEnumerable<string?> values)
    {
        var joined = string.Join(", ", values.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase));
        return joined.Length > 0 ? joined : null;
    }

    private SharePointItem BuildSharePointItem(string objectId, string? siteUrl)
    {
        var site = WebUri(siteUrl);
        var siteParts = PathParts(site);
        var oneDrive = site?.Host.EndsWith("-my.sharepoint.com", StringComparison.OrdinalIgnoreCase) == true &&
            siteParts.Length >= 2 && siteParts[0].Equals("personal", StringComparison.OrdinalIgnoreCase);
        var siteName = "—";
        if (oneDrive)
        {
            var owner = Uri.UnescapeDataString(siteParts[1]);
            if (_profile.OrganizationDomain is { } domain)
            {
                var suffix = "_" + domain.Replace('.', '_');
                if (owner.Length > suffix.Length && owner.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                    owner = owner[..^suffix.Length];
            }
            siteName = $"OneDrive ({owner})";
        }
        else if (site is not null && siteParts.Length == 0)
        {
            siteName = "Home site";
        }
        else if (siteParts.Length >= 2 &&
                 (siteParts[0].Equals("sites", StringComparison.OrdinalIgnoreCase) ||
                  siteParts[0].Equals("teams", StringComparison.OrdinalIgnoreCase)))
        {
            siteName = Uri.UnescapeDataString(siteParts[1]);
        }

        var itemUri = WebUri(objectId);
        if (itemUri is null && site is not null)
            itemUri = WebUri(objectId, new Uri(site.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/"));
        var parts = itemUri is null
            ? objectId.Split(['?', '#'], 2)[0].Split('/', StringSplitOptions.RemoveEmptyEntries)
            : PathParts(itemUri);
        var name = parts.Length > 0 ? Uri.UnescapeDataString(parts[^1]) : "—";
        string? folder = null;
        if (itemUri is not null && site is not null &&
            itemUri.Authority.Equals(site.Authority, StringComparison.OrdinalIgnoreCase) &&
            parts.Length > siteParts.Length + 1 &&
            parts.Take(siteParts.Length).SequenceEqual(siteParts, StringComparer.OrdinalIgnoreCase))
        {
            folder = string.Join("/", parts[siteParts.Length..^1].Select(Uri.UnescapeDataString));
            var characters = StringInfo.ParseCombiningCharacters(folder);
            if (characters.Length > 60)
                folder = folder[..characters[29]] + "…" + folder[characters[^30]..];
        }
        return new(objectId, name, folder, siteName, oneDrive);
    }

    private static Uri? WebUri(string? value, Uri? baseUri = null)
    {
        if (value is null)
            return null;
        var ok = baseUri is null ? Uri.TryCreate(value, UriKind.Absolute, out var uri)
            : Uri.TryCreate(baseUri, value, out uri);
        return ok && uri!.Scheme is "http" or "https" ? uri : null;
    }

    private static string[] PathParts(Uri? uri) => uri?.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries) ?? [];

    private static string? ReadText(JsonElement item, string key) =>
        item.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String &&
        value.GetString()?.Trim() is { Length: > 0 } text ? text : null;

    private static DateTime? ReadDate(JsonElement item, string key) =>
        item.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String &&
        value.TryGetDateTimeOffset(out var date) ? date.UtcDateTime : null;

    // ═══════════════════════════════════════════════════════════════
    // UTILITY HELPERS
    // ═══════════════════════════════════════════════════════════════

    private static string Esc(string? value) =>
        System.Net.WebUtility.HtmlEncode(value ?? "—");

    internal static string EncodeIdentifier(string? value)
    {
        var encoded = Esc(value);
        if (!Regex.IsMatch(encoded, @"\A[A-Za-z][A-Za-z0-9]*\z"))
            return encoded;
        if (encoded == "NoSensorDataImpairedCommunication")
            return "NoSensorData<wbr>Impaired<wbr>Communication";

        return Regex.Replace(encoded, @"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "<wbr>");
    }

    internal static string EncodeEmail(string? value)
    {
        var encoded = Esc(value);
        var separator = encoded.IndexOf('@');
        return value is not null && separator > 0 && separator < encoded.Length - 1 &&
            separator == encoded.LastIndexOf('@') && !value.Any(char.IsWhiteSpace)
            ? encoded.Insert(separator, "<wbr>")
            : encoded;
    }

    private string FormatReportPeriod(DateTime startUtc, DateTime endUtc) =>
        FormattableString.Invariant($"{_profile.ToLocal(startUtc):MMMM d} – {_profile.ToLocal(endUtc):MMMM d, yyyy}");
}

using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;

namespace SecurityAgent.Functions;

public sealed class KpiReportFunction(AgentConfiguration config, OrganizationProfile profile, TimeProvider clock,
    KpiService kpi, ReportGeneratorService reports, SharePointService sharePoint, EmailService email,
    ILogger<KpiReportFunction> logger)
{
    [Function("ScheduledKpiReport")]
    public async Task RunAsync([TimerTrigger("0 0 12 * * *")] TimerInfo timer, CancellationToken ct)
    {
        if (!config.KpiReportEnabled)
            return;

        var now = clock.GetUtcNow();
        var local = profile.ToLocal(now.UtcDateTime);
        if (KpiService.ScheduledMonth(local) is not { } month)
            return;

        try
        {
            var history = await kpi.ReadHistoryAsync(month, ct);
            if (history.Records.ContainsKey(month))
                return;

            var trigger = new ReportTrigger(ReportTriggerKind.Scheduled);
            var data = await kpi.CaptureAsync(month, now, history, ct);
            var html = reports.RenderKpiReport(trigger, data);
            var fileName = FormattableString.Invariant($"Security-KPI-Report-{month:yyyy-MM}.html");
            var url = await sharePoint.UploadReportAsync(fileName, html, ct);
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            {
                logger.LogWarning("Scheduled KPI report upload failed");
                return;
            }

            if (!string.IsNullOrWhiteSpace(config.ReportRecipients) &&
                !await email.SendReportWithAttachmentAsync(ReportGeneratorService.KpiReportName, url, html,
                    fileName, trigger, null, ct))
            {
                logger.LogWarning("Scheduled KPI report email failed");
                return;
            }
            await kpi.SaveAsync(month, data.Current, ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(logger, "Scheduled KPI report failed", ex);
        }
    }
}

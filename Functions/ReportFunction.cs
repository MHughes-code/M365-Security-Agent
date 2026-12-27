using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.Net;
using Microsoft.AspNetCore.Http;
using System.Text.Json;

namespace SecurityAgent.Functions;

public class ReportFunction
{
    internal const string TeamsClientName = "ScheduledReportWebhook";
    private readonly IHttpClientFactory _httpClients;
    private readonly ReportGeneratorService _reportGenerator;
    private readonly SharePointService _sharePoint;
    private readonly EmailService _email;
    private readonly AgentConfiguration _config;
    private readonly ILogger<ReportFunction> _logger;
    private readonly OrganizationProfile _profile;
    private readonly TimeProvider _clock;

    public ReportFunction(
        ReportGeneratorService reportGenerator,
        SharePointService sharePoint,
        EmailService email,
        AgentConfiguration config,
        ILogger<ReportFunction> logger, OrganizationProfile profile, TimeProvider clock,
        IHttpClientFactory httpClients)
    {
        _reportGenerator = reportGenerator;
        _sharePoint = sharePoint;
        _email = email;
        _config = config;
        _logger = logger;
        _profile = profile;
        _clock = clock;
        _httpClients = httpClients;
    }

    /// <summary>
    /// Runs on the 1st and 15th of each month at 11:00 UTC.
    /// </summary>
    [Function("ScheduledReportGeneration")]
    public async Task RunScheduledReport(
        [TimerTrigger("0 0 11 1,15 * *")] TimerInfo timerInfo, CancellationToken ct = default)
    {
        try
        {
            var now = _clock.GetUtcNow();
            _logger.LogInformation("Scheduled report generation triggered at {Time}", now);
            await GenerateAndDistributeReportsAsync(now, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(_logger, "Scheduled report generation failed", ex);
            throw new InvalidOperationException("Scheduled report generation failed.");
        }
    }

    /// <summary>
    /// HTTP-triggered function for on-demand report generation.
    /// POST /api/generate-report
    /// Body: { "report": "devices" | "sharepoint" | "kpi" | "both", "email": true/false, "emailTo": "user@example.com" }
    /// </summary>
    [Function("GenerateReportOnDemand")]
    public async Task<HttpResponseData> RunOnDemand(
        [HttpTrigger(AuthorizationLevel.Function, "post", Route = "generate-report")] HttpRequestData req,
        CancellationToken invocationToken = default)
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(invocationToken,
            req.FunctionContext.GetHttpContext()?.RequestAborted ?? CancellationToken.None);
        var ct = cancellation.Token;
        _logger.LogInformation("On-demand report generation requested");

        string reportType = "both";
        bool sendEmail = false;
        string? emailTo = null;

        try
        {
            var body = await req.ReadAsStringAsync();
            if (!string.IsNullOrEmpty(body))
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("report", out var rt) && rt.ValueKind != JsonValueKind.Null)
                    reportType = rt.ValueKind == JsonValueKind.String ? rt.GetString()! : "";
                sendEmail = doc.RootElement.TryGetProperty("email", out var em) && em.GetBoolean();
                emailTo = doc.RootElement.TryGetProperty("emailTo", out var et) ? et.GetString() : null;
            }
        }
        catch { /* Use defaults */ }

        if (reportType is not ("devices" or "sharepoint" or "kpi" or "both"))
        {
            var rejected = req.CreateResponse(HttpStatusCode.BadRequest);
            await rejected.WriteAsJsonAsync(new { error = "Unknown report type." }, ct);
            return rejected;
        }

        try
        {
            var results = new Dictionary<string, object>();
            var now = _clock.GetUtcNow();
            var trigger = new ReportTrigger(ReportTriggerKind.OnDemand);

            if (reportType is "devices" or "both")
            {
                var (url, success) = await GenerateSingleReportAsync("devices", sendEmail, emailTo, trigger, now, ct);
                results["devicesReport"] = new { sharePointUrl = url, emailSent = success && sendEmail };
            }

            if (reportType is "sharepoint" or "both")
            {
                var (url, success) = await GenerateSingleReportAsync("sharepoint", sendEmail, emailTo, trigger, now, ct);
                results["sharePointReport"] = new { sharePointUrl = url, emailSent = success && sendEmail };
            }

            if (reportType == "kpi")
            {
                var (url, emailSent) = await GenerateSingleReportAsync("kpi", sendEmail, emailTo, trigger, now, ct);
                results["kpiReport"] = new { sharePointUrl = url, emailSent };
            }

            var response = req.CreateResponse(HttpStatusCode.OK);
            await response.WriteAsJsonAsync(results);
            return response;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(_logger, "On-demand report generation failed", ex);
            var errorResponse = req.CreateResponse(HttpStatusCode.InternalServerError);
            await errorResponse.WriteAsJsonAsync(new { error = ex.Message });
            return errorResponse;
        }
    }

    /// <summary>
    /// Generate both reports and distribute via SharePoint, email, and Teams.
    /// </summary>
    private async Task GenerateAndDistributeReportsAsync(DateTimeOffset now, CancellationToken ct)
    {
        var trigger = new ReportTrigger(ReportTriggerKind.Scheduled);
        var dateStamp = _profile.FormatLocalDate(now.UtcDateTime);

        // Generate both reports
        _logger.LogInformation("Generating Devices & Vulnerabilities Report...");
        var devicesHtml = await _reportGenerator.GenerateDevicesReportWithCancellationAsync(trigger, now, ct);
        var devicesFileName = $"Devices-Vulnerabilities-Report-{dateStamp}.html";

        _logger.LogInformation("Generating SharePoint & External Access Report...");
        var sharePointHtml = await _reportGenerator.GenerateSharePointReportWithCancellationAsync(trigger, now, ct);
        var sharePointFileName = $"SharePoint-External-Access-Report-{dateStamp}.html";

        // Upload to SharePoint
        var devicesUrl = await _sharePoint.UploadReportAsync(devicesFileName, devicesHtml, ct);
        var sharePointUrl = await _sharePoint.UploadReportAsync(sharePointFileName, sharePointHtml, ct);

        LogUpload("Devices & Vulnerabilities", devicesUrl);
        LogUpload("SharePoint & External Access", sharePointUrl);

        // Send notification emails with HTML reports attached
        if (!string.IsNullOrEmpty(_config.ReportRecipients))
        {
            await _email.SendReportWithAttachmentAsync(
                "Devices & Vulnerabilities Report", devicesUrl,
                devicesHtml, devicesFileName, trigger);

            await _email.SendReportWithAttachmentAsync(
                "SharePoint & External Access Report", sharePointUrl,
                sharePointHtml, sharePointFileName, trigger);
        }

        // Post to Teams webhook
        if (!string.IsNullOrEmpty(_config.ReportTeamsWebhookUrl))
        {
            await PostTeamsNotificationAsync(devicesUrl, sharePointUrl);
        }

        _logger.LogInformation("Scheduled report generation completed successfully");
    }

    /// <summary>
    /// Generate a single report and optionally email it.
    /// </summary>
    private async Task<(string url, bool emailSent)> GenerateSingleReportAsync(
        string reportType, bool sendEmail, string? emailTo, ReportTrigger trigger, DateTimeOffset now, CancellationToken ct)
    {
        var dateStamp = _profile.FormatLocalDate(now.UtcDateTime);
        string html, fileName, reportName;

        if (reportType == "devices")
        {
            html = await _reportGenerator.GenerateDevicesReportWithCancellationAsync(trigger, now, ct);
            fileName = $"Devices-Vulnerabilities-Report-{dateStamp}.html";
            reportName = "Devices & Vulnerabilities Report";
        }
        else if (reportType == "kpi")
        {
            html = await _reportGenerator.GenerateKpiReportAsync(trigger, now, ct);
            fileName = KpiService.OnDemandFileName(_profile.ToLocal(now.UtcDateTime));
            reportName = ReportGeneratorService.KpiReportName;
        }
        else
        {
            html = await _reportGenerator.GenerateSharePointReportWithCancellationAsync(trigger, now, ct);
            fileName = $"SharePoint-External-Access-Report-{dateStamp}.html";
            reportName = "SharePoint & External Access Report";
        }

        // Upload to SharePoint
        var url = await _sharePoint.UploadReportAsync(fileName, html, ct);
        LogUpload(reportName, url);

        // Send notification email with report attached if requested
        bool emailSent = false;
        if (sendEmail)
        {
            emailSent = await _email.SendReportWithAttachmentAsync(
                reportName, url, html, fileName, trigger, emailTo, ct);
        }

        return (url, emailSent);
    }

    private void LogUpload(string reportName, string url) =>
        _logger.LogInformation("SharePoint upload for {ReportName}, success {Success}", reportName,
            Uri.TryCreate(url, UriKind.Absolute, out var uploaded) && uploaded.Scheme == Uri.UriSchemeHttps);

    /// <summary>
    /// Post a summary notification to Teams via incoming webhook.
    /// </summary>
    private async Task PostTeamsNotificationAsync(string devicesUrl, string sharePointUrl)
    {
        try
        {
            using var httpClient = _httpClients.CreateClient(TeamsClientName);
            var card = new
            {
                type = "message",
                attachments = new[]
                {
                    new
                    {
                        contentType = "application/vnd.microsoft.card.adaptive",
                        contentUrl = (string?)null,
                        content = new
                        {
                            type = "AdaptiveCard",
                            version = "1.4",
                            msteams = new { width = "Full" },
                            body = new object[]
                            {
                                new {
                                    type = "TextBlock",
                                    text = "🛡️ Security Reports Generated",
                                    weight = "Bolder",
                                    size = "Large"
                                },
                                new {
                                    type = "TextBlock",
                                    text = $"Biweekly security reports have been generated and uploaded to SharePoint.",
                                    wrap = true
                                },
                                new {
                                    type = "ActionSet",
                                    actions = new object[]
                                    {
                                        new {
                                            type = "Action.OpenUrl",
                                            title = "📊 Devices & Vulnerabilities",
                                            url = devicesUrl
                                        },
                                        new {
                                            type = "Action.OpenUrl",
                                            title = "🔗 SharePoint & External Access",
                                            url = sharePointUrl
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };

            var json = JsonSerializer.Serialize(card);
            var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
            var response = await httpClient.PostAsync(_config.ReportTeamsWebhookUrl, content);

            if (response.IsSuccessStatusCode)
                _logger.LogInformation("Teams notification posted successfully");
            else
                _logger.LogWarning("Teams webhook returned {Status}", response.StatusCode);
        }
        catch (Exception ex)
        {
            SafeApiLog.Failure(_logger, "Failed to post Teams notification", ex, LogLevel.Warning);
        }
    }
}

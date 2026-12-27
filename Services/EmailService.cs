using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;
using System.Net.Http.Json;
using System.Net.Http.Headers;
using System.Net.Mail;
using System.Text;
using System.Text.Json;

namespace SecurityAgent.Services;

public class EmailService : INotificationEmailSender
{
    internal const string ReportClientName = "ReportMail";
    private readonly HttpClient _http;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TokenService _tokenService;
    private readonly AgentConfiguration _config;
    private readonly OrganizationProfile _profile;
    private readonly ILogger<EmailService> _logger;

    public EmailService(
        IHttpClientFactory httpClientFactory,
        TokenService tokenService,
        AgentConfiguration config,
        OrganizationProfile profile,
        ILogger<EmailService> logger)
    {
        _http = httpClientFactory.CreateClient(ReportClientName);
        _httpClientFactory = httpClientFactory;
        _tokenService = tokenService;
        _config = config;
        _profile = profile;
        _logger = logger;
    }

    public async Task<bool> SendNotificationAsync(string subject, string htmlBody, string recipientsCsv,
        CancellationToken ct)
    {
        var mailbox = _config.ReportSharedMailbox.Trim();
        var recipients = GetNotificationRecipients(recipientsCsv, _profile);
        if (mailbox.Length == 0 || recipients.Length == 0)
            return false;

        ct.ThrowIfCancellationRequested();
        var token = await _tokenService.GetTokenAsync(_config.GraphScope);
        using var client = _httpClientFactory.CreateClient(GraphCredentialSource.ClientName);
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"{_config.GraphBaseUrl.TrimEnd('/')}/users/{Uri.EscapeDataString(mailbox)}/sendMail")
        {
            Content = JsonContent.Create(new
            {
                message = new
                {
                    subject = _profile.EmailSubject(subject),
                    body = new { contentType = "HTML", content = htmlBody },
                    toRecipients = recipients.Select(address => new { emailAddress = new { address } }),
                    from = new { emailAddress = new { address = mailbox } }
                },
                saveToSentItems = true
            })
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
            _logger.LogWarning("Credential alert e-mail returned {Status}", (int)response.StatusCode);
        return response.IsSuccessStatusCode;
    }

    internal static string[] GetNotificationRecipients(string recipientsCsv, OrganizationProfile profile) =>
        recipientsCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(address => MailAddress.TryCreate(address, out var parsed) && parsed.Address == address &&
                profile.IsInternalAddress(address))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    /// <summary>
    /// Send a notification email with the full HTML report as an attachment.
    /// The email body is a styled notification with a "View Full Report" button
    /// linking to SharePoint, and the HTML file is attached for offline viewing.
    /// </summary>
    public Task<bool> SendReportWithAttachmentAsync(
        string reportName, string sharePointUrl, string htmlReport,
        string attachmentFileName, ReportTrigger trigger, string? recipientOverride = null) =>
        SendReportWithAttachmentAsync(reportName, sharePointUrl, htmlReport, attachmentFileName, trigger,
            recipientOverride, CancellationToken.None);

    internal async Task<bool> SendReportWithAttachmentAsync(
        string reportName, string sharePointUrl, string htmlReport,
        string attachmentFileName, ReportTrigger trigger, string? recipientOverride, CancellationToken ct)
    {
        if (_profile.OrganizationDomain is not string domain)
        {
            _logger.LogError("OrganizationDomain is not configured; report e-mail is disabled");
            return false;
        }

        var mailbox = _config.ReportSharedMailbox;
        if (string.IsNullOrEmpty(mailbox))
        {
            _logger.LogWarning("ReportSharedMailbox is not configured, skipping email");
            return false;
        }

        var recipients = recipientOverride ?? _config.ReportRecipients;
        if (string.IsNullOrEmpty(recipients))
        {
            _logger.LogWarning("No report recipients configured, skipping email");
            return false;
        }

        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);

        var toRecipients = recipients.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(email =>
            {
                // Validate domain restriction
                if (!_profile.IsInternalAddress(email))
                {
                    var at = email.IndexOf('@');
                    var suffix = at > 0 && at == email.LastIndexOf('@') ? email[(at + 1)..] : "";
                    var blockedDomain = Uri.CheckHostName(suffix) == UriHostNameType.Dns ? suffix : null;
                    _logger.LogWarning("Blocked report recipient with domain {BlockedDomain}", blockedDomain);
                    return false;
                }
                return true;
            })
            .Select(email => new
            {
                emailAddress = new { address = email }
            }).ToArray();

        if (toRecipients.Length == 0)
        {
            _logger.LogWarning("No valid recipients after domain filtering");
            return false;
        }

        // Build notification email body with inline styles (email-safe)
        var encodedName = System.Net.WebUtility.HtmlEncode(reportName);
        var encodedAgentName = System.Net.WebUtility.HtmlEncode(_profile.AgentDisplayName);
        var encodedUrl = System.Net.WebUtility.HtmlEncode(sharePointUrl);
        var introduction = trigger.Kind == ReportTriggerKind.Scheduled
            ? $"Your twice-monthly <strong>{encodedName}</strong> has been generated."
            : $"This on-demand <strong>{encodedName}</strong> was {System.Net.WebUtility.HtmlEncode(trigger.RequestDescription)}.";
        var hasSharePointLink = !string.IsNullOrEmpty(sharePointUrl) && !sharePointUrl.StartsWith("Error");

        var viewButton = hasSharePointLink
            ? $"<a href=\"{encodedUrl}\" style=\"display:inline-block;background:{_profile.PrimaryColor};color:white;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;font-family:'Segoe UI',Arial,sans-serif;\">View on SharePoint</a>"
            : "";
        var sharePointNote = hasSharePointLink
            ? "<p style=\"margin-top:16px;font-size:12px;color:#6c757d;font-family:'Segoe UI',Arial,sans-serif;\">This report is also available on the IT SharePoint site.</p>"
            : "";

        var emailBody = "<html><body style=\"margin:0;padding:0;background:#f8f9fa;\">" +
            "<table cellpadding=\"0\" cellspacing=\"0\" width=\"100%\" style=\"max-width:600px;margin:0 auto;\">" +
            $"<tr><td style=\"background:linear-gradient(135deg,{_profile.PrimaryColor},{_profile.PrimaryDarkColor});padding:24px 32px;color:white;\">" +
            $"<h1 style=\"margin:0;font-size:22px;font-weight:600;font-family:'Segoe UI',Arial,sans-serif;color:white;\">{encodedName}</h1>" +
            $"<p style=\"margin:4px 0 0;opacity:0.8;font-size:14px;font-family:'Segoe UI',Arial,sans-serif;color:white;\">Generated by {encodedAgentName}</p>" +
            "</td></tr>" +
            "<tr><td style=\"padding:24px 32px;background:white;border:1px solid #eef0f2;border-top:none;\">" +
            $"<p style=\"font-family:'Segoe UI',Arial,sans-serif;color:#3a4149;font-size:14px;\">{introduction} The full report is attached as an HTML file — open it in your browser for the best viewing experience.</p>" +
            $"<div style=\"margin-top:24px;\">{viewButton}</div>" +
            sharePointNote +
            "</td></tr></table></body></html>";

        // Base64 encode the HTML attachment
        var attachmentBytes = Encoding.UTF8.GetBytes(htmlReport);
        var attachmentBase64 = Convert.ToBase64String(attachmentBytes);

        // Build message using Dictionary to properly handle @odata.type
        var attachment = new Dictionary<string, object>
        {
            ["@odata.type"] = "#microsoft.graph.fileAttachment",
            ["name"] = attachmentFileName,
            ["contentType"] = "text/html",
            ["contentBytes"] = attachmentBase64
        };

        var messagePayload = new Dictionary<string, object>
        {
            ["message"] = new Dictionary<string, object>
            {
                ["subject"] = _profile.EmailSubject(reportName),
                ["body"] = new Dictionary<string, object>
                {
                    ["contentType"] = "HTML",
                    ["content"] = emailBody
                },
                ["toRecipients"] = toRecipients.Select(r => new Dictionary<string, object>
                {
                    ["emailAddress"] = new Dictionary<string, string> { ["address"] = r.emailAddress.address }
                }).ToArray(),
                ["from"] = new Dictionary<string, object>
                {
                    ["emailAddress"] = new Dictionary<string, string> { ["address"] = mailbox }
                },
                ["attachments"] = new[] { attachment }
            },
            ["saveToSentItems"] = true
        };

        var url = $"{_config.GraphBaseUrl}/users/{mailbox}/sendMail";
        var json = JsonSerializer.Serialize(messagePayload);
        var content = new StringContent(json, Encoding.UTF8, "application/json");

        _logger.LogInformation("Sending report email with attachment to {RecipientCount} recipients", toRecipients.Length);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await _http.SendAsync(request, ct);

            if (!response.IsSuccessStatusCode)
            {
                var errorContent = await response.Content.ReadAsStringAsync(ct);
                SafeApiLog.Response(_logger, "Failed to send email", response, errorContent);
                return false;
            }

            _logger.LogInformation("Report email sent successfully");
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(_logger, "Error sending report email", ex);
            return false;
        }
    }
}

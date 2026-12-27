using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace SecurityAgent.Services;

public class SharePointService
{
    private readonly HttpClient _http;
    private readonly TokenService _tokenService;
    private readonly AgentConfiguration _config;
    private readonly ILogger<SharePointService> _logger;

    public SharePointService(
        IHttpClientFactory httpClientFactory,
        TokenService tokenService,
        AgentConfiguration config,
        ILogger<SharePointService> logger)
    {
        _http = httpClientFactory.CreateClient(TransientRetryHandler.ClientName);
        _tokenService = tokenService;
        _config = config;
        _logger = logger;
    }

    private async Task<HttpResponseMessage> GetAsync(string url, string token, CancellationToken ct)
    {
        using var request = TransientRetryHandler.CreateRequest(HttpMethod.Get, url, token, nameof(SharePointService));
        return await _http.SendAsync(request, ct);
    }

    /// <summary>
    /// Upload an HTML report to a SharePoint document library.
    /// Creates the folder if it doesn't exist.
    /// Returns the web URL of the uploaded file.
    /// </summary>
    public Task<string> UploadReportAsync(string fileName, string htmlContent) =>
        UploadReportAsync(fileName, htmlContent, CancellationToken.None);

    internal async Task<string> UploadReportAsync(string fileName, string htmlContent, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(_config.ReportSharePointSiteId))
        {
            _logger.LogWarning("ReportSharePointSiteId is not configured, skipping SharePoint upload");
            return "";
        }

        var token = await _tokenService.GetTokenWithCancellationAsync(_config.GraphScope, ct);
        var siteId = _config.ReportSharePointSiteId;
        var libraryName = _config.ReportDocumentLibrary;

        _logger.LogInformation("Uploading report to SharePoint");

        try
        {
            // Get the drive (document library) for the site
            // First try to find the library by name
            var drivesUrl = $"{_config.GraphBaseUrl}/sites/{siteId}/drives";
            using var drivesResponse = await GetAsync(drivesUrl, token, ct);
            var drivesContent = await drivesResponse.Content.ReadAsStringAsync(ct);

            if (!drivesResponse.IsSuccessStatusCode)
            {
                SafeApiLog.Response(_logger, "Failed to list drives", drivesResponse, drivesContent);
                return $"Error: Failed to list SharePoint drives: {drivesResponse.StatusCode}";
            }

            string? driveId = null;
            using (var doc = JsonDocument.Parse(drivesContent))
            {
                if (doc.RootElement.TryGetProperty("value", out var drives))
                {
                    foreach (var drive in drives.EnumerateArray())
                    {
                        var name = drive.TryGetProperty("name", out var n) ? n.GetString() : "";
                        if (name?.Equals(libraryName, StringComparison.OrdinalIgnoreCase) == true)
                        {
                            driveId = drive.GetProperty("id").GetString();
                            break;
                        }
                    }

                    // If not found by name, use the default document library
                    if (driveId == null)
                    {
                        foreach (var drive in drives.EnumerateArray())
                        {
                            var driveType = drive.TryGetProperty("driveType", out var dt) ? dt.GetString() : "";
                            if (driveType == "documentLibrary")
                            {
                                driveId = drive.GetProperty("id").GetString();
                                _logger.LogWarning("Configured report library was unavailable. Using the default document library.");
                                break;
                            }
                        }
                    }
                }
            }

            if (string.IsNullOrEmpty(driveId))
            {
                return "Error: No document library found on SharePoint site";
            }

            // Upload the file — use simple upload for files < 4MB
            var bytes = Encoding.UTF8.GetBytes(htmlContent);
            var folderPath = _config.ReportFolderPath?.Trim().Trim('/') ?? "";
            var filePath = string.IsNullOrWhiteSpace(folderPath) ? fileName : $"{folderPath}/{fileName}";
            var uploadUrl = $"{_config.GraphBaseUrl}/drives/{driveId}/root:/{filePath}:/content";

            using var request = TransientRetryHandler.CreateRequest(HttpMethod.Put, uploadUrl, token, nameof(SharePointService));
            request.Options.Set(TransientRetryHandler.ReplayUpload, true);
            request.Content = new ByteArrayContent(bytes);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("text/html");

            using var uploadResponse = await _http.SendAsync(request, ct);
            var uploadContent = await uploadResponse.Content.ReadAsStringAsync(ct);

            if (!uploadResponse.IsSuccessStatusCode)
            {
                SafeApiLog.Response(_logger, "Failed to upload report", uploadResponse, uploadContent);
                return $"Error: Failed to upload: {uploadResponse.StatusCode}";
            }

            // Extract the web URL from the response
            using var uploadDoc = JsonDocument.Parse(uploadContent);
            var webUrl = uploadDoc.RootElement.TryGetProperty("webUrl", out var wu)
                ? wu.GetString() ?? "" : "";

            _logger.LogInformation("Report uploaded to SharePoint successfully");
            return webUrl;

        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            SafeApiLog.Failure(_logger, "Error uploading report to SharePoint", ex);
            return $"Error: {ex.Message}";
        }
    }
}

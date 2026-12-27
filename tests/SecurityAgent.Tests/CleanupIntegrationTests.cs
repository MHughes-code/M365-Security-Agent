using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core.Serialization;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SecurityAgent.Functions;
using SecurityAgent.Models;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public sealed partial class CoverageReportTests
{
    private const string PrivateFile = "Private-report.xlsx";
    private const string PrivateAddress = "private" + "@" + "partner.test";
    private const string PrivateUrl = "https://example.test/sites/Private";
    private const string ErrorBody = $$$$$$$$"""{"error":{"code":"Safe.RequestFailed","message":"Private-report.xlsx private{{{{{{{{"@"}}}}}}}}partner.test https://example.test/sites/Private"}}""";
    private static CancellationToken CleanupCt => Xunit.TestContext.Current.CancellationToken;

    [Fact]
    public async Task BothReportsUseSingularWordingAndBothBarsKeepTheirLegend()
    {
        const string item = "https://example.test/sites/Shared/Document.txt";
        using var fixture = new Fixture((uri, body) => uri.AbsolutePath switch
        {
            "/v1.0/deviceManagement/managedDevices" => Reply(JsonSerializer.Serialize(new
            {
                value = new[] { new { id = "device-1", operatingSystem = "Windows", deviceName = "example-device",
                    complianceState = "compliant", lastSyncDateTime = Now } }
            })),
            "/v1.0/security/runHuntingQuery" when body!.Contains("TotalVulnerabilities", StringComparison.Ordinal) =>
                Reply("""{"schema":[],"results":[{"TotalVulnerabilities":1,"AffectedDevices":1}]}"""),
            "/v1.0/security/runHuntingQuery" when body!.Contains("SharingInvitationCreated", StringComparison.Ordinal) =>
                SharingReply(ShareEvent("SharingInvitationCreated", item, "https://example.test/sites/Shared", "guest" + "@" + "partner.test"),
                    ShareEvent("AnonymousLinkUsed", item, "https://example.test/sites/Shared"),
                    ShareEvent("SharingSet", null, "https://example.test/sites/Shared")),
            "/v1.0/users" => Reply(JsonSerializer.Serialize(new
            {
                value = new[] { Guest("Example Guest", "PendingAcceptance", SharePointNow.AddDays(-45)) }
            })),
            _ => EmptyReportResponse(uri)
        });
        var trigger = new ReportTrigger(ReportTriggerKind.OnDemand);
        var devices = await fixture.Reports.GenerateDevicesReportWithCancellationAsync(trigger, Now, CleanupCt);
        var sharing = await fixture.Reports.GenerateSharePointReportWithCancellationAsync(trigger, SharePointNow, CleanupCt);
        Assert.Contains("1 recently synced Intune-managed device has a Defender coverage gap.", devices);
        Assert.Contains("1 managed device", devices);
        Assert.Contains("1 unique vulnerability across 1 device", devices);
        Assert.Contains("1 Windows device that synced", devices);
        Assert.Contains("1 file or folder had Anyone links", sharing);
        Assert.Contains("1 file or folder was shared with 1 person", sharing);
        Assert.Contains("1 event had no item and is not shown", sharing);
        Assert.Contains("1 guest account:", sharing);
        Assert.Contains("1 unredeemed invitation over", sharing);
        Assert.DoesNotMatch(@"\b1 (files|devices|events|people)\b", devices + sharing);
        var wrappers = Regex.Matches(devices,
            """<div class="bar-with-legend"><div class="compliance-bar">.*?</div><div class="compliance-legend">.*?</div></div></div>""");
        Assert.Equal(2, wrappers.Count);
        Assert.Matches(@"@media print[\s\S]*\.bar-with-legend\s*\{\s*break-inside: avoid;", devices);
    }

    [Fact]
    public async Task GraphAndIntuneLogCodesAndLengthsForEveryChangedCall()
    {
        var graph = new CleanupLogger<GraphApiService>();
        var intune = new CleanupLogger<IntuneService>();
        using var fixture = new Fixture((_, _) => Reply(ErrorBody, HttpStatusCode.BadRequest),
            graphLogger: graph, intuneLogger: intune);
        var id = Guid.Parse("11111111-1111-1111-1111-111111111111");
        await fixture.Graph.ResolveUserAsync(PrivateAddress, CleanupCt);
        await fixture.Graph.GetRiskDetectionsAsync(id.ToString(), ct: CleanupCt);
        await fixture.Graph.GetRiskySignInsAsync(PrivateAddress, ct: CleanupCt);
        await fixture.Graph.GetIncidentsAsync(PrivateFile, PrivateAddress, ct: CleanupCt);
        await fixture.Graph.GetGuestUserDetailsAsync(PrivateFile, CleanupCt);
        await fixture.Intune.GetDeviceComplianceSummaryAsync(CleanupCt);
        await fixture.Intune.GetNoncompliantDevicesAsync(PrivateFile, CleanupCt);
        await fixture.Intune.GetCompliancePoliciesAsync(CleanupCt);
        await fixture.Intune.GetWindowsUpdateRingsAsync(CleanupCt);
        await fixture.Intune.GetWindowsUpdateStatusAsync(CleanupCt);
        await fixture.Intune.GetDeviceDetailsAsync(PrivateFile, CleanupCt);
        await fixture.Intune.GetDevicesByUserAsync(PrivateAddress, CleanupCt);
        await fixture.Intune.GetStaleDevicesAsync(ct: CleanupCt);

        Assert.Equal(5, graph.Entries.Count(entry => entry.Level == LogLevel.Error));
        Assert.Equal(8, intune.Entries.Count(entry => entry.Level == LogLevel.Error));
        Assert.All(graph.Entries.Concat(intune.Entries), entry =>
        {
            AssertPrivateContentAbsent(entry.Message, entry.Exception);
            if (entry.Level == LogLevel.Error)
                Assert.Contains("HTTP 400, service error Safe.RequestFailed", entry.Message);
        });
        Assert.Contains(graph.Entries, entry => entry.Message == $"Resolving user, search length {PrivateAddress.Length}");
        Assert.Contains(graph.Entries, entry => entry.Message.EndsWith(id.ToString(), StringComparison.Ordinal));
        Assert.Contains(graph.Entries, entry => entry.Message == $"Getting guest user details for identifier of length {PrivateFile.Length}");
        Assert.Contains(intune.Entries, entry => entry.Message == $"Getting devices for user, identifier length {PrivateAddress.Length}");
        Assert.Contains(intune.Entries, entry => entry.Message == $"Getting device details, name length {PrivateFile.Length}");
    }

    [Fact]
    public async Task DefenderAndToolLogsOmitFilterValuesAndRawExceptions()
    {
        var defender = new CleanupLogger<DefenderApiService>();
        var tool = new CleanupLogger<ToolExecutionService>();
        using var fixture = new Fixture((_, _) => throw new HttpRequestException(PrivateUrl, null, HttpStatusCode.BadGateway),
            defenderLogger: defender);
        var execution = new ToolExecutionService(fixture.Graph, fixture.Defender, fixture.Hunting, fixture.Intune,
            fixture.Reports, fixture.SharePoint, fixture.Email, null!, null!, tool);
        var cases = new[]
        {
            ("get_vulnerable_machines", "device_type"),
            ("get_machine_vulnerabilities", "machine_id"),
            ("get_security_recommendations", "related_software")
        };
        foreach (var (name, parameter) in cases)
        {
            var args = JsonSerializer.Serialize(new Dictionary<string, string> { [parameter] = PrivateFile });
            await execution.ExecuteWithCancellationAsync(name, args, null, CleanupCt);
            Assert.Contains(tool.Entries, entry => entry.Message == $"Executing tool {name} with parameters {parameter}");
        }
        Assert.Equal(3, tool.Entries.Count(entry => entry.Level == LogLevel.Error));
        Assert.All(tool.Entries, entry =>
        {
            AssertPrivateContentAbsent(entry.Message, entry.Exception);
            if (entry.Level == LogLevel.Error)
                Assert.Contains("HttpRequestException; status 502", entry.Message);
        });
        Assert.Equal(3, defender.Entries.Count);
        Assert.All(defender.Entries, entry => AssertPrivateContentAbsent(entry.Message, entry.Exception));
    }

    [Fact]
    public async Task ReportDeliveryLogsOnlyLabelsCountsDomainsAndStatus()
    {
        var mail = new CleanupLogger<EmailService>();
        var sharepoint = new CleanupLogger<SharePointService>();
        var report = new CleanupLogger<ReportFunction>();
        var fail = false;
        using var fixture = new Fixture((uri, _) =>
        {
            if (uri == new Uri(PrivateUrl))
                throw new HttpRequestException(PrivateUrl, null, HttpStatusCode.BadGateway);
            if (uri.AbsolutePath.EndsWith("/drives", StringComparison.Ordinal))
                return fail ? Reply(ErrorBody, HttpStatusCode.Forbidden)
                    : Reply("""{"value":[{"name":"Documents","id":"drive","driveType":"documentLibrary"}]}""");
            if (uri.AbsolutePath.EndsWith(":/content", StringComparison.Ordinal))
                return uri.AbsolutePath.Contains(PrivateFile, StringComparison.Ordinal)
                    ? Reply(ErrorBody, HttpStatusCode.BadRequest)
                    : Reply(JsonSerializer.Serialize(new { webUrl = PrivateUrl }));
            if (uri.AbsolutePath.EndsWith("/sendMail", StringComparison.Ordinal))
                return Reply(ErrorBody, HttpStatusCode.BadRequest);
            if (uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal))
                return Reply("""{"schema":[],"results":[]}""");
            return Reply("""{"value":[]}""");
        }, configure: config =>
        {
            config.ReportDocumentLibrary = PrivateFile;
            config.ReportTeamsWebhookUrl = PrivateUrl;
        }, sharePointLogger: sharepoint, emailLogger: mail);
        var trigger = new ReportTrigger(ReportTriggerKind.OnDemand);
        await fixture.Email.SendReportWithAttachmentAsync("Devices & Vulnerabilities", PrivateUrl, "<html></html>",
            PrivateFile, trigger, PrivateAddress, CleanupCt);
        await fixture.SharePoint.UploadReportAsync(PrivateFile, "<html></html>", CleanupCt);
        fail = true;
        await fixture.SharePoint.UploadReportAsync(PrivateFile, "<html></html>", CleanupCt);
        fail = false;
        var function = new ReportFunction(fixture.Reports, fixture.SharePoint, fixture.Email, fixture.Config,
            report, fixture.Profile, new TestClock(), fixture.ClientFactory);
        await function.RunScheduledReport(null!, CleanupCt);

        Assert.Contains(report.Entries, entry => entry.Message == "SharePoint upload for Devices & Vulnerabilities, success True");
        Assert.Contains(report.Entries, entry => entry.Message == "SharePoint upload for SharePoint & External Access, success True");
        Assert.Contains(report.Entries, entry => entry.Message.Contains("Failed to post Teams notification: HttpRequestException; status 502"));
        Assert.Contains(mail.Entries, entry => entry.Message == "Blocked report recipient with domain partner.test");
        Assert.Contains(mail.Entries, entry => entry.Message == "Sending report email with attachment to 1 recipients");
        Assert.Contains(mail.Entries, entry => entry.Message == "Failed to send email: HTTP 400, service error Safe.RequestFailed");
        Assert.Contains(sharepoint.Entries, entry => entry.Message == "Failed to list drives: HTTP 403, service error Safe.RequestFailed");
        Assert.Contains(sharepoint.Entries, entry => entry.Message == "Failed to upload report: HTTP 400, service error Safe.RequestFailed");
        Assert.Contains(sharepoint.Entries, entry => entry.Message == "Report uploaded to SharePoint successfully");
        Assert.All(mail.Entries.Concat(sharepoint.Entries).Concat(report.Entries), entry =>
            AssertPrivateContentAbsent(entry.Message, entry.Exception));
    }

    [Fact]
    public async Task ReportEntrypointsLogSafeFailureDetails()
    {
        using var fixture = new Fixture((uri, _) => EmptyReportResponse(uri));
        var logger = new CleanupLogger<ReportFunction>();
        var function = new ReportFunction(fixture.Reports, fixture.SharePoint, fixture.Email, fixture.Config,
            logger, fixture.Profile, new FailingClock(), fixture.ClientFactory);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => function.RunScheduledReport(null!, CleanupCt));
        Assert.Null(error.InnerException);
        Assert.Equal("Scheduled report generation failed.", error.Message);
        using var services = new ServiceCollection().Configure<WorkerOptions>(options =>
            options.Serializer = new JsonObjectSerializer()).BuildServiceProvider();
        var request = new TestRequest(new TestContext { InstanceServices = services });
        var response = await function.RunOnDemand(request, CleanupCt);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        var errors = logger.Entries.Where(entry => entry.Level == LogLevel.Error).ToArray();
        Assert.Equal(2, errors.Length);
        Assert.All(errors, entry =>
        {
            AssertPrivateContentAbsent(entry.Message, entry.Exception);
            Assert.Contains("HttpRequestException; status 502", entry.Message);
        });
    }

    private sealed class FailingClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => throw new HttpRequestException(PrivateUrl, null, HttpStatusCode.BadGateway);
    }

    private static void AssertPrivateContentAbsent(string message, Exception? exception)
    {
        Assert.Null(exception);
        Assert.DoesNotContain(PrivateFile, message);
        Assert.DoesNotContain(PrivateAddress, message);
        Assert.DoesNotContain(PrivateUrl, message);
        Assert.DoesNotContain(ErrorBody, message);
    }
}

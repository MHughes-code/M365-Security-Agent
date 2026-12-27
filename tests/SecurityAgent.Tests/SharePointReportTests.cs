using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

public sealed partial class CoverageReportTests
{
    private const string TeamSite = "https://contoso.sharepoint.com/teams/Project%20Team";
    private const string HomeSite = "https://contoso.sharepoint.com/";
    private const string OneDrive = "https://contoso-my.sharepoint.com/personal/alex_example_invalid";
    private static readonly DateTimeOffset SharePointNow = new(2026, 3, 15, 11, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(ReportTriggerKind.Scheduled, "2026-03-15T11:00:00Z", "2026-03-01T11:00:00Z", "March 1 – March 15, 2026")]
    [InlineData(ReportTriggerKind.Scheduled, "2026-03-01T11:00:00Z", "2026-02-15T11:00:00Z", "February 15 – March 1, 2026")]
    [InlineData(ReportTriggerKind.Scheduled, "2026-03-16T11:00:00Z", "2026-03-15T11:00:00Z", "March 15 – March 16, 2026")]
    [InlineData(ReportTriggerKind.OnDemand, "2026-03-16T01:00:00Z", "2026-03-01T01:00:00Z", "February 28 – March 15, 2026")]
    public async Task SharePointWindowUsesTheReportTriggerAndLocalHeaderDates(ReportTriggerKind trigger,
        string run, string start, string header)
    {
        using var fixture = new Fixture((uri, body) =>
        {
            if (uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal))
            {
                using var payload = JsonDocument.Parse(body!);
                Assert.Contains($"Timestamp between (datetime({start}) .. datetime({run}))",
                    payload.RootElement.GetProperty("Query").GetString());
            }
            return EmptyReportResponse(uri);
        });

        var html = await fixture.Reports.GenerateSharePointReportAsync(new(trigger),
            DateTimeOffset.Parse(run, CultureInfo.InvariantCulture));
        Assert.Contains(header, WebUtility.HtmlDecode(html));
    }

    [Theory]
    [InlineData("Jane_Doe_partner.test#EXT#@contoso.onmicrosoft.com", "jane_doe" + "@" + "partner.test")]
    [InlineData("Jane" + "@" + "partner.test", "Jane" + "@" + "partner.test")]
    [InlineData("NoSeparator#ext#@contoso.onmicrosoft.com", "noseparator")]
    [InlineData(null, null)]
    public void NormalizesGuestUpns(string? upn, string? address) =>
        Assert.Equal(address, ReportGeneratorService.NormalizeGuestUpn(upn));

    [Theory]
    [InlineData("Flexible", "Specific people")]
    [InlineData("AnonymousView", "Anyone (view)")]
    [InlineData("AnonymousEdit", "Anyone (edit)")]
    [InlineData("OrganizationView", "People in organisation")]
    [InlineData("Other", null)]
    public void DescribesSharingLinkKinds(string kind, string? label) =>
        Assert.Equal(label, ReportGeneratorService.DescribeLinkKind(kind));

    [Theory]
    [InlineData("<Type>View</Type><ExpirationDate>04/20/2026 01:00:00</ExpirationDate>", false, "View", "04/20/2026 01:00:00")]
    [InlineData("<PermissionsGranted>Read</PermissionsGranted>", true, "View", null)]
    [InlineData("<PermissionsGranted>Contribute</PermissionsGranted>", true, "Edit", null)]
    [InlineData("<PermissionsGranted>Full Control</PermissionsGranted>", true, "Edit", null)]
    [InlineData("<PermissionsGranted>Custom</PermissionsGranted>", true, "Custom", null)]
    [InlineData("<Type>Edit", false, null, null)]
    public void ReadsSharingXmlFragments(string fragment, bool direct, string? access, string? expiry) =>
        Assert.Equal((access, expiry), ReportGeneratorService.ReadSharingDetails(fragment, direct));

    [Fact]
    public async Task RendersSharePointSampleWithSharingEvidenceAndGuestActivity()
    {
        const string budget = OneDrive + "/Documents/Budget%20%3C2026%3E.xlsx?download=1#ignored";
        const string plan = TeamSite + "/Shared%20Documents/Plans/Plan.docx/";
        const string recording = TeamSite + "/Shared%20Documents/Recordings/Guest-recording.mp4";
        const string named = "https://contoso.sharepoint.com/sites/Named%20Site";
        const string anyone = named + "/Shared%20Documents/Public.pdf";
        const string viewOnly = HomeSite + "Shared%20Documents/Used.pdf";
        const string otherDrive = "https://contoso-my.sharepoint.com/personal/pat_other_test/";
        const string noExpiry = otherDrive + "Documents/Open.docx";
        const string longFolder = "0123456789012345678901234567890123456789012345678901234567890123456789";
        const string retired = "retired" + "@" + "retired.test";
        const string jane = "jane_doe" + "@" + "partner.test";
        var rows = new[]
        {
            ShareEvent("AddedToSharingLink", budget, OneDrive, jane, account: "Alex <Owner>", linkId: "budget-link",
                target: "Jane_Doe_partner.test#ext#@contoso.onmicrosoft.com"),
            ShareEvent("AddedToSecureLink", budget, OneDrive, jane, account: "Alex <Owner>", linkId: "budget-link",
                xml: "<Type>Edit</Type>", target: "Jane_Doe_partner.test#ext#@contoso.onmicrosoft.com"),
            ShareEvent("SharingRevoked", budget, OneDrive, jane, day: 11),
            ShareEvent("AddedToSecureLink", budget, OneDrive, jane, day: 12, linkId: "budget-link", xml: "<Type>View</Type>"),
            ShareEvent("SharingSet", budget, OneDrive, retired, xml: "<PermissionsGranted>Read</PermissionsGranted>"),
            ShareEvent("SharingRevoked", budget, OneDrive, retired, day: 14),
            ShareEvent("SharingRevoked", plan, TeamSite, "tie" + "@" + "vendor.test", day: 13),
            ShareEvent("SharingSet", plan, TeamSite, "tie" + "@" + "vendor.test", day: 13, xml: "<PermissionsGranted>Contribute</PermissionsGranted>"),
            ShareEvent("SharingInvitationCreated", plan, TeamSite, "invite" + "@" + "partner.test", targetType: null),
            ShareEvent("SharingInvitationCreated", plan, TeamSite, "", targetType: null),
            ShareEvent("SharingInvitationCreated", plan, TeamSite, "member" + "@" + "sub.example.invalid", targetType: "Member"),
            ShareEvent("SharingSet", TeamSite + "/library/Organisation-link.docx", TeamSite,
                target: "SharingLinks.item.OrganizationView.org-link", kind: "OrganizationView", targetType: "SharePointGroup"),
            ShareEvent("AddedToSharingLink", recording, TeamSite, "visitor" + "@" + "partner.test", account: "Messaging Async Media"),
            ShareEvent("AddedToSharingLink", recording, TeamSite, "colleague" + "@" + "example.invalid", targetType: "Member",
                account: "Messaging Async Media"),
            ShareEvent("AddedToSecureLink", TeamSite + "/library/Internal-only.mp4", TeamSite, "member" + "@" + "example.invalid",
                targetType: "Member", account: "Messaging Async Media"),
            ShareEvent("SharingRevoked", TeamSite + "/library/Revoked-only.docx", TeamSite, "old" + "@" + "partner.test"),
            ShareEvent("SharingSet", HomeSite + longFolder + "/Long-path.docx", HomeSite, "name" + "@" + "vendor.test",
                xml: "<PermissionsGranted>Custom</PermissionsGranted>"),
            ShareEvent("SharingSet", named + "/Shared%20Documents/?download=1", named, "visitor" + "@" + "partner.test",
                xml: "<PermissionsGranted>Read</PermissionsGranted>"),
            ShareEvent("SharingSet", HomeSite + "prefix/sites/Hidden/Offsite.docx", HomeSite + "prefix/sites/Hidden",
                "other" + "@" + "zeta.test", xml: "<PermissionsGranted>Malformed"),
            ShareEvent("SharingSet", item: null, site: TeamSite, recipient: "unmapped" + "@" + "partner.test"),
            ShareEvent("SharingSet", anyone, named, target: "SharingLinks.item.AnonymousView.first-link",
                kind: "AnonymousView", targetType: "SharePointGroup"),
            ShareEvent("AnonymousLinkUpdated", anyone, named, day: 12, linkId: "FIRST-LINK",
                xml: "<Type>View</Type><ExpirationDate>04/10/2026 01:00:00</ExpirationDate>"),
            ShareEvent("AnonymousLinkUpdated", anyone, named, day: 13, linkId: "second-link",
                xml: "<Type>View</Type><ExpirationDate>04/20/2026 01:00:00</ExpirationDate>"),
            ShareEvent("AnonymousLinkUsed", anyone, named, day: 11),
            ShareEvent("AnonymousLinkUsed", anyone, named, day: 12),
            ShareEvent("AnonymousLinkUsed", anyone, named, day: 14),
            ShareEvent("AnonymousLinkUsed", viewOnly, HomeSite, day: 11),
            ShareEvent("AnonymousLinkUsed", viewOnly, HomeSite, day: 14),
            ShareEvent("AnonymousLinkCreated", noExpiry, otherDrive, xml: "<Type>Edit</Type>"),
            ShareEvent("AnonymousLinkUpdated", named + "/Odd.pdf", named, linkId: "odd-link",
                xml: "<Type>View</Type><ExpirationDate>expired &lt;date&gt;</ExpirationDate>")
        };
        var guests = new object[]
        {
            new { displayName = "Jane Doe", userPrincipalName = "Jane_Doe_partner.test#EXT#@contoso.onmicrosoft.com",
                companyName = "Partner <Research>", externalUserState = "Accepted", accountEnabled = true,
                signInActivity = new { lastSuccessfulSignInDateTime = "2026-03-01T01:00:00Z",
                    lastSignInDateTime = "2026-03-14T01:00:00Z", lastNonInteractiveSignInDateTime = "2026-03-13T01:00:00Z" } },
            new { displayName = "Attempt Only", mail = "attempt" + "@" + "VENDOR.test", externalUserState = "FutureValue",
                signInActivity = new { lastSignInDateTime = "2026-02-09T14:00:00Z",
                    lastNonInteractiveSignInDateTime = "2026-02-10T14:00:00Z" } },
            new { displayName = "Disabled Recent Guest", mail = "disabled" + "@" + "partner.test", externalUserState = "Accepted",
                accountEnabled = false, signInActivity = new { lastSuccessfulSignInDateTime = "2026-03-14T01:00:00Z" } },
            new { displayName = "Never Signed In", mail = "never" + "@" + "alone.test", externalUserState = (string?)null,
                createdDateTime = "2025-01-01T12:00:00Z" },
            new { displayName = "Pending Invitation", mail = "pending" + "@" + "partner.test", externalUserState = "PendingAcceptance",
                externalUserStateChangeDateTime = "2026-01-01T12:00:00Z" }
        };
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath.EndsWith("/users", StringComparison.Ordinal)
            ? Reply(JsonSerializer.Serialize(new { value = guests })) : SharingReply(rows));

        var rendered = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.Scheduled), SharePointNow);
        AssertReportLayout(rendered,
            ("Links seen", [3, 5, 6, 7]),
            ("External recipients", [6]),
            ("Active guests", [1, 2, 3, 4]),
            ("Days since sign-in", [3, 4, 5, 6]));
        Assert.Contains("<td>jane_doe<wbr>@partner.test</td>", rendered);
        Assert.Contains("jane_doe<wbr>@partner.test, <s>retired<wbr>@retired.test</s> (removed)", rendered);
        Assert.Contains("invite<wbr>@partner.test, tie<wbr>@vendor.test", rendered);
        var html = WebUtility.HtmlDecode(rendered.Replace("<wbr>", ""));
        var anyoneSection = SharingSection(html, "Anyone links by file");
        var sharing = SharingSection(html, "External sharing by file");
        var domains = SharingSection(html, "External organisations");
        var guestSection = SharingSection(html, "Guest users");

        Assert.DoesNotContain("#ext#", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SharingLinks.", html);
        Assert.DoesNotContain("Internal-only.mp4", html);
        Assert.DoesNotContain("Revoked-only.docx", html);
        Assert.DoesNotContain("Organisation-link.docx", html);
        Assert.DoesNotContain("unmapped" + "@" + "partner.test", html);
        Assert.Contains("1 event had no item and is not shown", sharing);
        Assert.Contains("Budget &lt;2026&gt;.xlsx", rendered);
        Assert.Contains("Alex &lt;Owner&gt;", rendered);
        Assert.Contains("Partner &lt;Research&gt;", rendered);
        Assert.Contains("<td>OneDrive (alex)</td>", sharing);
        Assert.Contains("<td>Project Team</td>", sharing);
        Assert.Contains("<td>Named Site</td>", anyoneSection);
        Assert.Contains("<td>Home site</td>", anyoneSection);
        Assert.Contains("<td>OneDrive (pat_other_test)</td>", anyoneSection);
        Assert.Contains("<td>Shared Documents</td><td>Named Site</td>", sharing);
        Assert.Contains("<td>Offsite.docx</td><td>—</td>", sharing);
        Assert.Contains("<td>Custom</td><td>Direct permission</td>", sharing);
        Assert.Contains("Shared Documents/Plans", sharing);
        Assert.Contains(longFolder[..29] + "…" + longFolder[^30..], sharing);

        Assert.Equal(1, sharing.Split(jane, StringSplitOptions.None).Length - 1);
        Assert.Contains($"{jane}, <s>{retired}</s> (removed)</td><td>Edit</td>", sharing);
        Assert.Contains("invite" + "@" + "partner.test, tie" + "@" + "vendor.test</td><td>Edit</td>", sharing);
        Assert.DoesNotContain("colleague" + "@" + "example.invalid", sharing);
        Assert.Contains("Messaging Async Media</td><td>visitor" + "@" + "partner.test", sharing);
        Assert.True(sharing.IndexOf("Budget", StringComparison.Ordinal) < sharing.IndexOf("Plan.docx", StringComparison.Ordinal));

        Assert.Equal(1, anyoneSection.Split("Public.pdf", StringSplitOptions.None).Length - 1);
        Assert.Contains("""<td>Named Site</td><td>Example Owner</td><td class="nowrap">2</td><td>View""", anyoneSection);
        Assert.Contains("""<td class="nowrap">2026-04-19</td><td class="nowrap">3</td><td class="nowrap">2026-03-14 08:00</td>""", anyoneSection);
        Assert.Contains("""<td>—</td><td class="nowrap">—</td><td>—</td><td class="nowrap">Unknown</td><td class="nowrap">2</td>""", anyoneSection);
        Assert.Contains("""<td class="nowrap">No expiry</td><td class="nowrap">0</td><td class="nowrap">—</td>""", anyoneSection);
        Assert.True(anyoneSection.IndexOf("Open.docx", StringComparison.Ordinal) < anyoneSection.IndexOf("Public.pdf", StringComparison.Ordinal));
        Assert.True(anyoneSection.IndexOf("Public.pdf", StringComparison.Ordinal) < anyoneSection.IndexOf("Used.pdf", StringComparison.Ordinal));
        Assert.Contains("expired &lt;date&gt;", rendered);
        Assert.Contains("class=\"alert-box\"", anyoneSection);
        Assert.Contains("This report shows sharing activity in the period, not everyone who currently has access.", anyoneSection);

        Assert.Contains("""<td>partner.test</td><td class="nowrap">3</td><td class="nowrap">1</td><td class="nowrap">4</td><td class="nowrap">3</td>""", domains);
        Assert.Contains("""<td>retired.test</td><td class="nowrap">0</td><td class="nowrap">0</td><td class="nowrap">1</td><td class="nowrap">1</td>""", domains);
        Assert.Contains("""<td>alone.test</td><td class="nowrap">1</td><td class="nowrap">0</td><td class="nowrap">0</td><td class="nowrap">0</td>""", domains);
        Assert.True(domains.IndexOf("partner.test", StringComparison.Ordinal) < domains.IndexOf("vendor.test", StringComparison.Ordinal));
        Assert.True(domains.IndexOf("retired.test", StringComparison.Ordinal) < domains.IndexOf("zeta.test", StringComparison.Ordinal));
        Assert.Contains("""<td class="nowrap">2026-02-28</td><td class="nowrap">14</td><td>—</td>""", guestSection);
        Assert.Contains("""<td class="nowrap">2026-02-10 (attempt)</td>""", guestSection);
        Assert.Contains("<span class=\"sharing-detail\">vendor.test</span>", guestSection);
        Assert.Contains("5 guest accounts: 2 accepted, 1 pending, 2 unknown. 1 inactive over 90 days, 1 unredeemed invitation over 30 days.", guestSection);
        Assert.Contains("Disabled</span>", guestSection);
        Assert.DoesNotContain("Expiring Guest Access", html);
        Assert.Contains("repeat(6, minmax(0, 1fr))", html);
        Assert.Equal(6, html.Split("class=\"stat-item\"", StringSplitOptions.None).Length - 1);
        Assert.Contains(">over 90 days</div>", html);
        Assert.Contains(">over 30 days</div>", html);
        Assert.Contains("<div class=\"stat-number orange\">6</div><div class=\"stat-label\">Files shared externally</div>", html);
        Assert.Contains("<div class=\"stat-number orange\">7</div><div class=\"stat-label\">External recipients</div>", html);
        Assert.Contains("<div class=\"stat-number red\">4</div><div class=\"stat-label\">Files with Anyone links</div>", html);

        await File.WriteAllTextAsync(Path.Combine(AppContext.BaseDirectory, "15-sharepoint-report.html"), rendered,
            Xunit.TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task UsesPluralWordingForTwoEventsWithoutAnItem()
    {
        var events = new[]
        {
            ShareEvent("SharingSet", item: null, site: TeamSite, day: 10),
            ShareEvent("SharingSet", item: null, site: TeamSite, day: 11)
        };
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal)
            ? SharingReply(events) : EmptyReportResponse(uri));

        var html = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.OnDemand), SharePointNow);
        Assert.Contains("2 events had no item and are not shown", SharingSection(html, "External sharing by file"));
    }

    [Fact]
    public async Task UseOnlyAnyoneEvidenceDoesNotTriggerAnAlert()
    {
        const string item = HomeSite + "Shared%20Documents/Use-only.pdf";
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal)
            ? SharingReply(ShareEvent("AnonymousLinkUsed", item, HomeSite), ShareEvent("AnonymousLinkUsed", item, HomeSite, day: 11))
            : EmptyReportResponse(uri));

        var html = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.OnDemand), SharePointNow);
        var section = SharingSection(html, "Anyone links by file");
        Assert.Contains("""<td>Home site</td><td>—</td><td class="nowrap">—</td><td>—</td><td class="nowrap">Unknown</td><td class="nowrap">2</td>""", section);
        Assert.DoesNotContain("class=\"alert-box\"", section);
    }

    [Fact]
    public async Task GuestActionsUseStrictElapsedTimeAndConfiguredThresholds()
    {
        var guests = new[]
        {
            Guest("At inactive threshold", "Accepted", signIn: SharePointNow.AddDays(-10)),
            Guest("Over inactive threshold", "Accepted", signIn: SharePointNow.AddDays(-10).AddSeconds(-1)),
            Guest("Old with no activity", null, created: SharePointNow.AddDays(-11)),
            Guest("New with no activity", null, created: SharePointNow.AddDays(-1)),
            Guest("Disabled old", "Accepted", created: SharePointNow.AddDays(-11), enabled: false),
            Guest("At pending threshold", "PendingAcceptance", created: SharePointNow.AddDays(-30), changed: SharePointNow.AddDays(-4)),
            Guest("Over pending threshold", "PendingAcceptance", created: SharePointNow.AddDays(-4).AddSeconds(-1)),
            Guest("Pending without dates", "PendingAcceptance"),
            Guest("Disabled pending", "PendingAcceptance", enabled: false)
        };
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath.EndsWith("/users", StringComparison.Ordinal)
            ? Reply(JsonSerializer.Serialize(new { value = guests })) : EmptyReportResponse(uri),
            configure: config => { config.ReportGuestInactiveDays = 10; config.ReportGuestInvitationPendingDays = 4; });

        var html = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.OnDemand), SharePointNow);
        Assert.Contains("2 inactive over 10 days, 2 unredeemed invitations over 4 days.", html);
        Assert.Contains("""<td class="nowrap">10</td><td>—</td>""", GuestTableRow(html, "At inactive threshold"));
        Assert.Contains("""<td class="nowrap">10</td><td>Review</td>""", GuestTableRow(html, "Over inactive threshold"));
        Assert.Contains("No sign-in recorded</td><td>Review</td>", GuestTableRow(html, "Old with no activity"));
        Assert.Contains("No sign-in recorded</td><td>—</td>", GuestTableRow(html, "New with no activity"));
        Assert.Contains("<td>—</td></tr>", GuestTableRow(html, "Disabled old"));
        Assert.Contains("<td>—</td></tr>", GuestTableRow(html, "At pending threshold"));
        Assert.Contains("<td>Remove or resend</td>", GuestTableRow(html, "Over pending threshold"));
        Assert.Contains("<td>Remove or resend</td>", GuestTableRow(html, "Pending without dates"));
        Assert.Contains("<td>—</td></tr>", GuestTableRow(html, "Disabled pending"));
        Assert.True(html.IndexOf("Over pending threshold", StringComparison.Ordinal) <
            html.IndexOf("Old with no activity", StringComparison.Ordinal));
        Assert.True(html.IndexOf("Old with no activity", StringComparison.Ordinal) <
            html.IndexOf("At inactive threshold", StringComparison.Ordinal));
    }

    [Fact]
    public async Task InvalidGuestThresholdsUseDefaultsAndLogWarnings()
    {
        var logger = new SharingLogger<OrganizationProfile>();
        using var fixture = new Fixture((uri, _) => EmptyReportResponse(uri), profileLogger: logger,
            configure: config => { config.ReportGuestInactiveDays = 0; config.ReportGuestInvitationPendingDays = -1; });
        var html = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.OnDemand), SharePointNow);
        Assert.Contains("0 guest accounts: 0 accepted, 0 pending, 0 unknown. 0 inactive over 90 days, 0 unredeemed invitations over 30 days.", html);
        Assert.Contains("<div class=\"stat-number blue\">0</div><div class=\"stat-label\">Guest users</div>", html);
        Assert.DoesNotContain("Guest data is unavailable", html);
        Assert.Equal(2, logger.Entries.Count);
        Assert.All(logger.Entries, entry => Assert.Equal(LogLevel.Warning, entry.Level));
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.BadRequest)]
    public async Task GuestFallbackRestartsPagingAndPreservesKnownGuestCounts(HttpStatusCode code)
    {
        var calls = new List<string>();
        var graphLogs = new SharingLogger<GraphApiService>();
        using var fixture = new Fixture((uri, _) =>
        {
            if (!uri.AbsolutePath.EndsWith("/users", StringComparison.Ordinal))
                return EmptyReportResponse(uri);
            var query = Uri.UnescapeDataString(uri.Query);
            calls.Add(query);
            if (query == "?page=2")
                return Reply($$$$$$$$"""{"error":"guest{{{{{{{{"@"}}}}}}}}partner.test, Private.docx, https://contoso.sharepoint.com/sites/Private"}""", code);
            if (query == "?fallback=2")
                return Reply($$$$$$$$"""{"value":[{"displayName":"Second fallback page","mail":"two{{{{{{{{"@"}}}}}}}}fallback.test"}]}""");
            Assert.Contains("?$filter=userType eq 'Guest'&$select=id,displayName,mail,userPrincipalName,companyName,createdDateTime", query);
            Assert.Contains("externalUserState,externalUserStateChangeDateTime,accountEnabled", query);
            Assert.Contains("$top=120", query);
            if (query.Contains(",signInActivity", StringComparison.Ordinal))
                return Reply($$$$$$$$"""{"value":[{"displayName":"Discard this page","mail":"duplicate{{{{{{{{"@"}}}}}}}}fallback.test"}],"@odata.nextLink":"https://graph.example.invalid/v1.0/users?page=2"}""");
            return Reply($$$$$$$$"""{"value":[{"displayName":"Fallback Pending","mail":"one{{{{{{{{"@"}}}}}}}}fallback.test","externalUserState":"PendingAcceptance"}],"@odata.nextLink":"https://graph.example.invalid/v1.0/users?fallback=2"}""");
        }, graphLogger: graphLogs);

        var html = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.Scheduled), SharePointNow);
        Assert.Equal(4, calls.Count);
        Assert.Contains(",signInActivity", calls[0]);
        Assert.DoesNotContain(",signInActivity", calls[2]);
        Assert.DoesNotContain("Discard this page", html);
        Assert.Contains("Second fallback page", html);
        Assert.Contains("2 guest accounts: 0 accepted, 1 pending, 1 unknown. — inactive over 90 days, 1 unredeemed invitation", html);
        Assert.Contains("Sign-in activity unavailable (requires AuditLog.Read.All and Entra ID P1 or P2).", html);
        Assert.Contains("""<td class="nowrap">—</td><td class="nowrap">—</td><td>Remove or resend</td>""", GuestTableRow(html, "Fallback Pending"));
        Assert.Contains("""<td>fallback.test</td><td class="nowrap">2</td><td class="nowrap">—</td><td class="nowrap">0</td><td class="nowrap">0</td>""", html);
        Assert.Contains("<div class=\"stat-number orange\">—</div><div class=\"stat-label\">Inactive guests</div>", html);
        Assert.Contains($"HTTP {(int)code}", Assert.Single(graphLogs.Entries).Text);
        Assert.DoesNotContain("guest" + "@" + "partner.test", graphLogs.Entries.Single().Text);
    }

    [Theory]
    [InlineData("guest-error")]
    [InlineData("guest-no-array")]
    [InlineData("guest-bad-item")]
    [InlineData("hunting")]
    public async Task SharingSourceFailuresPreserveHealthyCountsAndOmitPayloadDataFromLogs(string failedSource)
    {
        const string hidden = $$$$$$$$"""{"details":"private{{{{{{{{"@"}}}}}}}}partner.test, Private.docx, https://contoso.sharepoint.com/sites/Private"}""";
        var graphLogs = new SharingLogger<GraphApiService>();
        var reportLogs = new SharingLogger<ReportGeneratorService>();
        using var fixture = new Fixture((uri, _) =>
        {
            if (uri.AbsolutePath.EndsWith("/users", StringComparison.Ordinal))
                return failedSource switch
                {
                    "guest-error" => Reply(hidden, HttpStatusCode.ServiceUnavailable),
                    "guest-no-array" => Reply(hidden),
                    "guest-bad-item" => Reply($$$$$$$$"""{"value":["private{{{{{{{{"@"}}}}}}}}partner.test, Private.docx, https://contoso.sharepoint.com/sites/Private"]}"""),
                    _ => Reply($$$$$$$$"""{"value":[{"mail":"guest{{{{{{{{"@"}}}}}}}}healthy.test"}]}""")
                };
            return failedSource == "hunting"
                ? Reply($$$$$$$$"""{"results":["private{{{{{{{{"@"}}}}}}}}partner.test, Private.docx, https://contoso.sharepoint.com/sites/Private"]}""")
                : SharingReply(ShareEvent("SharingSet", TeamSite + "/Shared%20Documents/Healthy.docx", TeamSite, "guest" + "@" + "healthy.test"));
        }, reportLogs, graphLogs);

        var html = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.Scheduled), SharePointNow);
        if (failedSource == "hunting")
        {
            Assert.Contains("External sharing data is unavailable for this period.", html);
            Assert.Contains("""<td>healthy.test</td><td class="nowrap">1</td><td class="nowrap">0</td><td class="nowrap">—</td><td class="nowrap">—</td>""", html);
            Assert.Contains("<div class=\"stat-number red\">—</div><div class=\"stat-label\">Files with Anyone links</div>", html);
        }
        else
        {
            Assert.Contains("Guest data is unavailable.", html);
            Assert.Contains("""<td>healthy.test</td><td class="nowrap">—</td><td class="nowrap">—</td><td class="nowrap">1</td><td class="nowrap">1</td>""", html);
            Assert.Contains("<div class=\"stat-number blue\">—</div><div class=\"stat-label\">Guest users</div>", html);
        }
        var entries = reportLogs.Entries.Concat(graphLogs.Entries).ToArray();
        Assert.Contains(entries, entry => entry.Level == LogLevel.Warning);
        foreach (var value in new[] { "private" + "@" + "partner.test", "Private.docx", "https://contoso.sharepoint.com/sites/Private" })
        {
            Assert.DoesNotContain(entries, entry => entry.Text.Contains(value, StringComparison.Ordinal));
            Assert.DoesNotContain(value, html);
        }
    }

    [Theory]
    [InlineData(4999, false)]
    [InlineData(5000, true)]
    public async Task SharingTruncationUsesTheRawEventCount(int count, bool capped)
    {
        var rows = Enumerable.Repeat(ShareEvent("AnonymousLinkUsed", TeamSite + "/Used.pdf", TeamSite), count).ToArray();
        using var fixture = new Fixture((uri, _) => uri.AbsolutePath.EndsWith("/runHuntingQuery", StringComparison.Ordinal)
            ? SharingReply(rows) : EmptyReportResponse(uri));
        var html = await fixture.Reports.GenerateSharePointReportAsync(new(ReportTriggerKind.Scheduled), SharePointNow);
        Assert.Equal(capped, html.Contains("Results were truncated at 5,000 events; the period may contain more.", StringComparison.Ordinal));
    }

    private static HttpResponseMessage SharingReply(params object[] rows) =>
        Reply(JsonSerializer.Serialize(new { schema = Array.Empty<object>(), results = rows }));

    private static object ShareEvent(string action, string? item, string? site, string? recipient = null,
        string? targetType = "Guest", string? target = null, string? kind = null, string? linkId = null,
        string? xml = null, string account = "Example Owner", int day = 10) => new
        {
            Timestamp = new DateTimeOffset(2026, 3, day, 12, 0, 0, TimeSpan.Zero), ActionType = action,
            AccountDisplayName = action == "AnonymousLinkUsed" ? null : account, Target = target ?? recipient,
            TargetType = targetType, Recipient = recipient, ObjectId = item, SiteUrl = site, LinkId = linkId,
            LinkKind = kind, EventData = xml
        };

    private static object Guest(string name, string? status, DateTimeOffset? created = null,
        DateTimeOffset? changed = null, DateTimeOffset? signIn = null, bool enabled = true) => new
        {
            displayName = name, externalUserState = status, createdDateTime = created, externalUserStateChangeDateTime = changed,
            accountEnabled = enabled, signInActivity = new { lastSuccessfulSignInDateTime = signIn }
        };

    private static string SharingSection(string html, string title)
    {
        var start = html.IndexOf($"class=\"section-title\">{title}</div>", StringComparison.Ordinal);
        Assert.True(start >= 0, $"Missing section {title}");
        var end = html.IndexOf("<div class=\"section-header\">", start, StringComparison.Ordinal);
        return end < 0 ? html[start..] : html[start..end];
    }

    private static string GuestTableRow(string html, string name)
    {
        var start = html.IndexOf($"<tr><td>{name}</td>", StringComparison.Ordinal);
        Assert.True(start >= 0, $"Missing guest {name}");
        return html[start..(html.IndexOf("</tr>", start, StringComparison.Ordinal) + "</tr>".Length)];
    }

    private sealed class SharingLogger<T> : ILogger<T>
    {
        public ConcurrentQueue<(LogLevel Level, string Text)> Entries { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Entries.Enqueue((logLevel, formatter(state, exception) + exception?.ToString()));
    }
}

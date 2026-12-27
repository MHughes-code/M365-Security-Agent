using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;

using Xunit;

namespace SecurityAgent.Tests;

public class CredentialDigestBuilderTests
{
    private static readonly OrganizationProfile Profile = new(new AgentConfiguration
    {
        OrganizationName = "A&B <Agent>",
        ReportPrimaryColor = "#123456",
        ReportPrimaryLightColor = "#abcde0"
    }, NullLogger<OrganizationProfile>.Instance);

    [Fact]
    public void EmailEncodesValuesAndOmitsEmptySections()
    {
        var first = Record("<script> & app", "<script> & key");
        var html = CredentialDigestBuilder.BuildEmail([first], [], TimeZoneInfo.Utc, Profile, 7);

        Assert.DoesNotContain("<script>", html);
        Assert.Contains("&lt;script&gt; &amp; app", html);
        Assert.Contains("&lt;script&gt; &amp; key", html);
        Assert.Contains("Expires today", html);
        Assert.DoesNotContain("Also in the window", html);
    }

    [Fact]
    public void EmailUsesProfileAndHighlightsOnlyTheSmallestBucketAndExpiredDaysCells()
    {
        var smallest = Record("Demo app", "Demo credential") with { Bucket = 10, DaysRemaining = 8 };
        var expired = smallest with { Bucket = 0, DaysRemaining = 0 };
        var higher = smallest with { Bucket = 30, DaysRemaining = 20 };
        const string daysCell = "<td style=\"border:1px solid #dfe3e8;padding:6px 10px;text-align:left;";

        var html = CredentialDigestBuilder.BuildEmail([smallest], [expired], TimeZoneInfo.Utc, Profile, 10);
        var higherOnly = CredentialDigestBuilder.BuildEmail([higher], [], TimeZoneInfo.Utc, Profile, 10);

        Assert.Contains("background-color:#123456;", html);
        Assert.Contains("background-color:#abcde0;", html);
        Assert.Contains("A&amp;B &lt;Agent&gt; Security Agent", html);
        Assert.DoesNotContain("A&B <Agent>", html);
        Assert.Contains("border-collapse:collapse", html);
        Assert.DoesNotContain("<style", html);
        Assert.Contains(daysCell + "font-weight:bold;\">8 days left</td>", html);
        Assert.Contains(daysCell + "font-weight:bold;color:#b71c1c;\">Expired today</td>", html);
        Assert.Contains(daysCell + "\">20 days left</td>", higherOnly);
    }

    [Fact]
    public void FormatsSameDayExpiryInBothDigests()
    {
        var expired = Record("Demo app", "Demo credential") with { Bucket = 0 };

        Assert.Contains("Expired today", CredentialDigestBuilder.BuildEmail([expired], [], TimeZoneInfo.Utc, Profile, 7));
        Assert.Contains("Expired today", CredentialDigestBuilder.BuildTeams([expired], [], TimeZoneInfo.Utc));
    }

    [Fact]
    public void TeamsUsesRowAndByteCapsWithAccurateOmissionCounts()
    {
        var name = new string('漢', 90);
        var alerts = Enumerable.Repeat(Record("A" + name, name), 20).ToArray();
        var other = Enumerable.Repeat(Record("B" + name, name), 20).ToArray();

        var json = CredentialDigestBuilder.BuildTeams(alerts, other, TimeZoneInfo.Utc);

        Assert.True(Encoding.UTF8.GetByteCount(json) <= 20_000);
        using var document = JsonDocument.Parse(json);
        var card = document.RootElement.GetProperty("attachments")[0].GetProperty("content");
        Assert.Equal("1.4", card.GetProperty("version").GetString());
        var rows = card.GetProperty("body").EnumerateArray()
            .Select(block => block.GetProperty("text").GetString()!).ToArray();
        var newCount = rows.Count(row => row.StartsWith("A" + name, StringComparison.Ordinal));
        var otherCount = rows.Count(row => row.StartsWith("B" + name, StringComparison.Ordinal));
        Assert.Equal(15, newCount);
        Assert.InRange(otherCount, 0, 14);
        Assert.Contains($"…and {20 - newCount} more", rows);
        Assert.Contains($"…and {20 - otherCount} more", rows);
    }

    [Fact]
    public void TeamsRemovesRowsFromTheFirstSectionAfterTheSecondAndOmitsEmptySections()
    {
        // Markdown punctuation is escaped and then JSON-escaped.
        var wide = new string('<', 100);
        var alerts = Enumerable.Repeat(Record(wide, wide), 15).ToArray();

        var json = CredentialDigestBuilder.BuildTeams(alerts, [], TimeZoneInfo.Utc);
        using var document = JsonDocument.Parse(json);
        var rows = document.RootElement.GetProperty("attachments")[0].GetProperty("content").GetProperty("body")
            .EnumerateArray().Select(block => block.GetProperty("text").GetString()!).ToArray();
        Assert.True(Encoding.UTF8.GetByteCount(json) <= 20_000);
        Assert.DoesNotContain("Also in the window", rows);
        Assert.Contains(rows, row => row.EndsWith(" more", StringComparison.Ordinal));
    }

    private static CredentialRecord Record(string ownerName, string credentialName) =>
        new(CredentialOwnerType.Application, Guid.NewGuid(), Guid.NewGuid(), ownerName, CredentialKind.Secret,
            Guid.NewGuid(), credentialName, new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero), 0, 7, false);
}

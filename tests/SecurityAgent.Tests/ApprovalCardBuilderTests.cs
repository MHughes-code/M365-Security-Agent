using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Models;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

public class ApprovalCardBuilderTests
{
    [Fact]
    public void KeepsKqlAndProposalIdAndDisplaysLocalExpiry()
    {
        var profile = new OrganizationProfile(new AgentConfiguration { TimeZoneId = "America/Toronto" },
            NullLogger<OrganizationProfile>.Instance);
        var pending = new PendingApproval
        {
            ProposalId = Guid.NewGuid().ToString("N"),
            Kql = "print \"a\\\\b\", \"\"\n| take 1",
            CreatedAtUtc = new DateTimeOffset(2026, 3, 8, 6, 30, 0, TimeSpan.Zero)
        };
        var card = Assert.IsType<JsonElement>(ApprovalCardBuilder.BuildRequestCard(pending, profile).Content);
        Assert.Equal(pending.Kql, card.GetProperty("body")[3].GetProperty("text").GetString());
        Assert.Equal("2026-03-08 03:30 UTC-04:00",
            card.GetProperty("body")[2].GetProperty("facts")[2].GetProperty("value").GetString());
        var actions = card.GetProperty("actions").EnumerateArray().Select(action => action.GetProperty("data")).ToArray();
        Assert.Equal(["approve", "reject"], actions.Select(data => data.GetProperty("decision").GetString()));
        Assert.All(actions, data => Assert.Equal(pending.ProposalId, data.GetProperty("proposalId").GetString()));
        var resolved = Assert.IsType<JsonElement>(ApprovalCardBuilder.BuildResolvedCard(pending, true, "Requester", profile).Content);
        Assert.False(resolved.TryGetProperty("actions", out _));
        Assert.Equal("Approved by Requester", resolved.GetProperty("body")[4].GetProperty("text").GetString());
    }
}

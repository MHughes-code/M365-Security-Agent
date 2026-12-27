using Microsoft.Agents.Core.Models;
using SecurityAgent.Config;
using SecurityAgent.Models;
using System.Text.Json;

namespace SecurityAgent.Bot;

public static class ApprovalCardBuilder
{
    private const string LakeCost = "Data lake query: charged by the amount of data scanned.";

    public static Attachment BuildRequestCard(PendingApproval pending, OrganizationProfile profile) =>
        Build(pending, profile, resolution: null);

    public static Attachment BuildResolvedCard(PendingApproval pending, bool approved, string resolvedBy,
        OrganizationProfile profile) =>
        Build(pending, profile, approved ? $"Approved by {resolvedBy}" : $"Cancelled by {resolvedBy}");

    public static Attachment BuildReplacedCard(PendingApproval pending, OrganizationProfile profile) =>
        Build(pending, profile, "Replaced by a new question.");

    public static string BuildFallbackText(PendingApproval pending, bool typedReplies = true)
    {
        var fenceLength = 3;
        for (var i = 0; i < pending.Kql.Length; i++)
        {
            if (pending.Kql[i] != '`')
                continue;

            var start = i;
            while (i + 1 < pending.Kql.Length && pending.Kql[i + 1] == '`')
                i++;
            fenceLength = Math.Max(fenceLength, i - start + 2);
        }

        var fence = new string('`', fenceLength);
        var instruction = typedReplies
            ? "Reply \"yes\" to run it or \"no\" to cancel. It expires in 60 minutes."
            : "The approval expires in 60 minutes.";
        if (pending.Target == PendingApproval.LongTermTarget)
        {
            var cost = pending.IsDataLake != false ? LakeCost + "\n" : "";
            return $"""
                Approval needed: long-term log search

                {pending.Explanation}

                Table: {pending.Table}
                Window: {pending.EstimatedScope}
                Estimated data scanned: {FormatEstimate(pending)}
                {cost}Requested by: {pending.RequesterName ?? "Unknown"}

                {fence}kusto
                {pending.Kql}
                {fence}

                {instruction}
                """;
        }
        return $"""
            I'd like to run this Advanced Hunting query.

            {pending.Explanation}

            Scope: {pending.EstimatedScope}

            {fence}kusto
            {pending.Kql}
            {fence}

            {instruction}
            """;
    }

    private static Attachment Build(PendingApproval pending, OrganizationProfile profile, string? resolution)
    {
        var expires = pending.CreatedAtUtc.AddMinutes(60).UtcDateTime;
        var longTerm = pending.Target == PendingApproval.LongTermTarget;
        var facts = new List<object>();
        if (longTerm)
        {
            facts.Add(new { title = "Table", value = pending.Table });
            facts.Add(new { title = "Window", value = pending.EstimatedScope });
            facts.Add(new { title = "Estimated data scanned", value = FormatEstimate(pending) });
        }
        else
        {
            facts.Add(new { title = "Scope", value = pending.EstimatedScope });
        }
        facts.Add(new { title = "Requested by", value = pending.RequesterName ?? "Unknown" });
        facts.Add(new { title = "Expires", value = $"{profile.FormatLocal(expires)} {profile.Label(expires)}" });
        var body = new List<object>
        {
            new { type = "TextBlock", text = longTerm ? "Approval needed: long-term log search" : "Approval needed: Advanced Hunting query", weight = "Bolder" },
            new { type = "TextBlock", text = pending.Explanation, wrap = true },
            new { type = "FactSet", facts },
            new { type = "TextBlock", text = pending.Kql, wrap = true, fontType = "Monospace" }
        };
        if (longTerm && pending.IsDataLake != false)
            body.Insert(3, new { type = "TextBlock", text = LakeCost, wrap = true });

        var card = new Dictionary<string, object>
        {
            ["type"] = "AdaptiveCard",
            ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
            ["version"] = "1.5",
            ["msteams"] = new { width = "Full" },
            ["body"] = body
        };
        if (resolution is null)
        {
            card["actions"] = new[]
            {
                BuildAction("Run query", "positive", "approve", pending.ProposalId),
                BuildAction("Cancel", "destructive", "reject", pending.ProposalId)
            };
        }
        else
        {
            body.Add(new { type = "TextBlock", text = resolution, wrap = true });
        }

        return new Attachment
        {
            ContentType = "application/vnd.microsoft.card.adaptive",
            Content = JsonSerializer.SerializeToElement(card)
        };
    }

    private static string FormatEstimate(PendingApproval pending) =>
        pending.EstimatedScanGb is { } estimate
            ? FormattableString.Invariant($"{estimate:0.0} GB (estimate, based on the last 31 days)")
            : "unknown";

    private static object BuildAction(string title, string style, string decision, string proposalId) =>
        new { type = "Action.Submit", title, style, data = new { action = "kql_approval", decision, proposalId } };
}

using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using SecurityAgent.Config;
using SecurityAgent.Models;

namespace SecurityAgent.Services;

internal static class CredentialDigestBuilder
{
    private const string Footer = "Renew in the Entra admin centre → App registrations or Enterprise applications " +
        "→ Certificates & secrets. If a newer credential exists, confirm every integration uses it before deleting the old one.";
    private const int MaxTeamsRowsPerSection = 15;
    private const int MaxTeamsBytes = 20_000;
    private const int DaysColumnIndex = 5;
    private const string EmailCellStyle = "border:1px solid #dfe3e8;padding:6px 10px;text-align:left;";
    private static readonly string[] Headings =
        ["Owner", "Type", "Kind", "Credential", "End date", "Days remaining", "Replacement"];

    internal static string Title(int count) => FormattableString.Invariant($"Credential expiry: {count} need attention");

    internal static string BuildTeams(IReadOnlyList<CredentialRecord> newAlerts,
        IReadOnlyList<CredentialRecord> other, TimeZoneInfo zone)
    {
        var newRows = BuildRows(newAlerts.Take(MaxTeamsRowsPerSection), zone);
        var otherRows = BuildRows(other.Take(MaxTeamsRowsPerSection), zone);
        var newCount = newRows.Length;
        var otherCount = otherRows.Length;

        while (true)
        {
            var body = new List<object> { TextBlock(Title(newAlerts.Count), "Bolder") };
            AddTeamsSection(body, "New alerts", newRows, newCount, newAlerts.Count);
            AddTeamsSection(body, "Also in the window", otherRows, otherCount, other.Count);
            body.Add(TextBlock(Footer));

            var json = JsonSerializer.Serialize(new
            {
                type = "message",
                attachments = new[]
                {
                    new
                    {
                        contentType = "application/vnd.microsoft.card.adaptive",
                        contentUrl = (string?)null,
                        content = new Dictionary<string, object>
                        {
                            ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
                            ["type"] = "AdaptiveCard",
                            ["version"] = "1.4",
                            ["body"] = body
                        }
                    }
                }
            });

            if (Encoding.UTF8.GetByteCount(json) <= MaxTeamsBytes)
                return json;

            if (otherCount > 0)
                otherCount--;
            else
                newCount--;
        }
    }

    internal static string BuildEmail(IReadOnlyList<CredentialRecord> newAlerts,
        IReadOnlyList<CredentialRecord> other, TimeZoneInfo zone, OrganizationProfile profile, int smallestThreshold)
    {
        var html = new StringBuilder("<html><body style=\"margin:0;padding:0;\">");
        html.Append("<table role=\"presentation\" align=\"center\" cellpadding=\"0\" cellspacing=\"0\" width=\"100%\" " +
            "style=\"max-width:760px;margin:0 auto;font-family:'Segoe UI',Arial,sans-serif;font-size:14px;color:#3a4149;\">");
        html.Append($"<tr><td style=\"background-color:{profile.PrimaryColor};padding:24px 32px;color:#ffffff;\">");
        html.Append("<h1 style=\"margin:0;font-size:22px;color:#ffffff;\">")
            .Append(WebUtility.HtmlEncode(Title(newAlerts.Count))).Append("</h1>");
        html.Append("<p style=\"margin:4px 0 0;font-size:14px;color:#ffffff;\">")
            .Append(WebUtility.HtmlEncode(profile.AgentDisplayName)).Append("</p></td></tr>");
        html.Append("<tr><td style=\"padding:16px 32px;\">");
        AddEmailSection(html, "New alerts", newAlerts, zone, profile.PrimaryLightColor, smallestThreshold);
        AddEmailSection(html, "Also in the window", other, zone, profile.PrimaryLightColor, smallestThreshold);
        return html.Append("<p style=\"font-size:12px;color:#6c757d;\">").Append(WebUtility.HtmlEncode(Footer))
            .Append("</p></td></tr></table></body></html>").ToString();
    }

    internal static string OwnerTypeLabel(CredentialOwnerType type) =>
        type == CredentialOwnerType.Application ? "App registration" : "Enterprise app";

    internal static string LocalEndDate(DateTimeOffset endDate, TimeZoneInfo zone) =>
        TimeZoneInfo.ConvertTime(endDate, zone).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static string[][] BuildRows(IEnumerable<CredentialRecord> records, TimeZoneInfo zone) =>
        records.Select(record => BuildRow(record, zone)).ToArray();

    private static string[] BuildRow(CredentialRecord record, TimeZoneInfo zone)
    {
        var days = (record.Bucket, record.DaysRemaining) switch
        {
            (0, 0) => "Expired today",
            (0, var remaining) => FormattableString.Invariant($"Expired {-remaining} days ago"),
            (_, 0) => "Expires today",
            (_, var remaining) => FormattableString.Invariant($"{remaining} days left")
        };

        return [record.OwnerDisplayName, OwnerTypeLabel(record.OwnerType), record.Kind.ToString(),
            string.IsNullOrWhiteSpace(record.CredentialDisplayName) ? "(no name)" : record.CredentialDisplayName,
            LocalEndDate(record.EndDateTime, zone), days, record.HasReplacement ? "newer credential exists" : ""];
    }

    private static void AddTeamsSection(List<object> body, string title, string[][] rows, int count, int total)
    {
        if (total == 0)
            return;

        body.Add(TextBlock(title, "Bolder"));
        foreach (var row in rows.Take(count))
            body.Add(TextBlock(string.Join(" | ", row.Where(value => value.Length > 0).Select(EscapeTeamsText))));
        if (count < total)
            body.Add(TextBlock(FormattableString.Invariant($"…and {total - count} more")));
    }

    private static string EscapeTeamsText(string text)
    {
        var plainText = new StringBuilder(text.Length);
        foreach (var character in text)
        {
            if ("\\*_~`[]()<>#!".Contains(character))
                plainText.Append('\\');
            plainText.Append(char.IsControl(character) ? ' ' : character);
        }

        return plainText.ToString();
    }

    private static object TextBlock(string text, string weight = "Default") =>
        new { type = "TextBlock", text, wrap = true, weight };

    private static void AddEmailSection(StringBuilder html, string title,
        IReadOnlyList<CredentialRecord> records, TimeZoneInfo zone, string headerColor, int smallestThreshold)
    {
        if (records.Count == 0)
            return;

        html.Append("<h2>").Append(WebUtility.HtmlEncode(title))
            .Append("</h2><table style=\"width:100%;border-collapse:collapse;\"><thead><tr>");
        foreach (var heading in Headings)
            html.Append($"<th scope=\"col\" style=\"{EmailCellStyle}background-color:{headerColor};\">")
                .Append(WebUtility.HtmlEncode(heading)).Append("</th>");
        html.Append("</tr></thead><tbody>");

        foreach (var record in records)
        {
            html.Append("<tr>");
            var values = BuildRow(record, zone);
            for (var column = 0; column < values.Length; column++)
            {
                html.Append("<td style=\"").Append(EmailCellStyle);
                if (column == DaysColumnIndex)
                {
                    if (record.Bucket == 0)
                        html.Append("font-weight:bold;color:#b71c1c;");
                    else if (record.Bucket == smallestThreshold)
                        html.Append("font-weight:bold;");
                }
                html.Append("\">").Append(WebUtility.HtmlEncode(values[column])).Append("</td>");
            }
            html.Append("</tr>");
        }

        html.Append("</tbody></table>");
    }
}

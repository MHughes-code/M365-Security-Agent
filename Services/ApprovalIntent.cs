using System.Text.RegularExpressions;

namespace SecurityAgent.Services;

public enum ApprovalDecision { None, Approve, Reject, Ambiguous }

public static partial class ApprovalIntent
{
    private static readonly string[] Rejections =
        ["no", "n", "nope", "cancel", "reject", "stop", "don't", "dont", "do not"];

    private static readonly string[] Approvals =
        ["yes", "y", "yep", "yeah", "ok", "okay", "sure", "approve", "approved", "run it",
         "go ahead", "do it", "proceed", "execute", "confirmed", "confirm"];

    public static ApprovalDecision Parse(string? message, bool continuation = false)
    {
        if (string.IsNullOrWhiteSpace(message))
            return ApprovalDecision.None;

        var text = Whitespace().Replace(Punctuation().Replace(
            message.Trim().ToLowerInvariant().Replace('’', '\''), "").Trim(), " ");
        if (text.Length > 40)
            return ApprovalDecision.None;

        if (Rejections.Any(phrase => StartsWith(text, phrase)))
            return ApprovalDecision.Reject;

        var continuationOnly = StartsWith(text, "retry") || StartsWith(text, "continue");
        if (!continuationOnly && !Approvals.Any(phrase => StartsWith(text, phrase)))
            return ApprovalDecision.None;

        return (continuationOnly && !continuation) ||
            Rejections.Any(phrase => Regex.IsMatch(text, $@"\b{Regex.Escape(phrase)}\b"))
            ? ApprovalDecision.Ambiguous
            : ApprovalDecision.Approve;
    }

    private static bool StartsWith(string text, string phrase) =>
        text == phrase || text.StartsWith(phrase + " ", StringComparison.Ordinal);

    [GeneratedRegex(@"[.,!?]")]
    private static partial Regex Punctuation();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();
}

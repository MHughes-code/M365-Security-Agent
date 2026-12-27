namespace SecurityAgent.Models;

public enum ReportTriggerKind
{
    Scheduled,
    OnDemand
}

public sealed record ReportTrigger(ReportTriggerKind Kind, string? RequestedBy = null)
{
    internal string RequestDescription => string.IsNullOrWhiteSpace(RequestedBy)
        ? "requested via the API"
        : $"requested by {RequestedBy}";

    internal string Subtitle(string description) => Kind == ReportTriggerKind.Scheduled
        ? $"Twice-monthly {description}"
        : $"On-demand {description} — {RequestDescription}";
}

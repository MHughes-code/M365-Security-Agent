using OpenAI.Responses;

namespace SecurityAgent.Models;

public enum PendingKind { Approval, Continuation }

public sealed class PendingApproval
{
    internal const int CurrentHistoryVersion = 2;
    public int HistoryVersion => CurrentHistoryVersion;
    public string ProposalId { get; set; } = "";
    public string ConversationId { get; set; } = "";
    public string? RequesterId { get; set; }
    public string? RequesterName { get; set; }
    public string ToolCallId { get; set; } = "";
    public const string HuntingTarget = "advanced_hunting";
    public const string LongTermTarget = "long_term_logs";
    public string Target { get; set; } = HuntingTarget;
    public string? Table { get; set; }
    public Guid? WorkspaceId { get; set; }
    public DateTimeOffset? WindowStartUtc { get; set; }
    public DateTimeOffset? WindowEndUtc { get; set; }
    public decimal? EstimatedScanGb { get; set; }
    public bool? IsDataLake { get; set; }
    public string Kql { get; set; } = "";
    public string Explanation { get; set; } = "";
    public string EstimatedScope { get; set; } = "";
    public DateTimeOffset CreatedAtUtc { get; set; }
    public string Question { get; set; } = "";
    public DateTimeOffset AskedAtUtc { get; set; }
    public Guid? MemoryGeneration { get; set; }
    public PendingKind Kind { get; set; }
    public string? CardActivityId { get; set; }
#pragma warning disable OPENAI001
    public IList<ResponseItem> History { get; set; } = new List<ResponseItem>();
#pragma warning restore OPENAI001
}

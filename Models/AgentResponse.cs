namespace SecurityAgent.Models;

public class AgentResponse
{
    public string Message { get; set; } = "";
    public bool AwaitingApproval => Pending?.Kind == PendingKind.Approval;
    public PendingApproval? Pending { get; init; }
    public bool RetryableFailure { get; init; }
    public bool ResultsSaved { get; init; }
    public bool IsAnswer { get; init; }
}

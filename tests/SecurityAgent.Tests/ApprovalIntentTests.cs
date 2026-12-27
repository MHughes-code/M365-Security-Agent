using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public class ApprovalIntentTests
{
    [Theory]
    [InlineData("yes", ApprovalDecision.Approve)]
    [InlineData("Yes!", ApprovalDecision.Approve)]
    [InlineData("yes please", ApprovalDecision.Approve)]
    [InlineData("yes, approved", ApprovalDecision.Approve)]
    [InlineData("ok run it", ApprovalDecision.Approve)]
    [InlineData("go ahead", ApprovalDecision.Approve)]
    [InlineData("no", ApprovalDecision.Reject)]
    [InlineData("No, don't run it", ApprovalDecision.Reject)]
    [InlineData("cancel", ApprovalDecision.Reject)]
    [InlineData("yes but don’t run it", ApprovalDecision.Ambiguous)]
    [InlineData("yes, nonstop please", ApprovalDecision.Approve)]
    [InlineData("", ApprovalDecision.None)]
    [InlineData(null, ApprovalDecision.None)]
    [InlineData("show me noncompliant devices", ApprovalDecision.None)]
    [InlineData("yesterday's sign-ins", ApprovalDecision.None)]
    [InlineData("notify me", ApprovalDecision.None)]
    [InlineData("yes 1234567890123456789012345678901234567", ApprovalDecision.None)]
    public void ParsesTypedDecisions(string? text, ApprovalDecision expected) =>
        Assert.Equal(expected, ApprovalIntent.Parse(text));

    [Theory]
    [InlineData("continue")]
    [InlineData("retry")]
    public void ContinuationRepliesRequireClarificationForAFreshApproval(string text)
    {
        Assert.Equal(ApprovalDecision.Ambiguous, ApprovalIntent.Parse(text));
        Assert.Equal(ApprovalDecision.Approve, ApprovalIntent.Parse(text, continuation: true));
    }
}

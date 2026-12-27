using System.Text.Json;
using SecurityAgent.Models;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class ReportRecipientTests
{
    private static readonly CallerContext Caller = new("10000000-0000-0000-0000-00000000000a", "Example User",
        "user@example.com", "mail@example.com");

    [Theory]
    [InlineData("""{"email_to_self":true}""", "mail@example.com")]
    [InlineData("""{"send_email":true,"email_to":"other@example.com"}""", "other@example.com")]
    [InlineData("""{"send_email":false,"email_to_self":true,"email_to":" other@example.com, "}""", "other@example.com,mail@example.com")]
    [InlineData("""{"send_email":true}""", null)]
    [InlineData("""{"send_email":true,"email_to":" , "}""", null)]
    public void ResolvesVerifiedSelfAndExplicitRecipientsOrUsesDefaults(string arguments, string? expected)
    {
        using var document = JsonDocument.Parse(arguments);

        var result = ToolExecutionService.ResolveReportRecipients(document.RootElement, Caller);

        Assert.True(result.SendEmail);
        Assert.Equal(expected, result.Recipients);
        Assert.Null(result.Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SelfWithoutVerifiedMailFailsEvenWithAnExplicitRecipient(bool callerKnown)
    {
        using var document = JsonDocument.Parse("""{"email_to_self":true,"email_to":"other@example.com"}""");

        var result = ToolExecutionService.ResolveReportRecipients(document.RootElement,
            callerKnown ? Caller with { InternalMail = null } : null);

        Assert.False(result.SendEmail);
        Assert.Null(result.Recipients);
        Assert.Equal("The current user's e-mail address is not available. Ask the user for an address.", result.Error);
    }

    [Fact]
    public void NoMailRequestedDoesNotSendToDefaults()
    {
        using var document = JsonDocument.Parse("{}");

        Assert.Equal((false, null, null), ToolExecutionService.ResolveReportRecipients(document.RootElement, Caller));
    }
}

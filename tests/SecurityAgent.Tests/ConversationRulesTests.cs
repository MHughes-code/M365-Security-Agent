using SecurityAgent.Bot;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class ConversationRulesTests
{
    [Theory]
    [InlineData("personal", true)]
    [InlineData("PERSONAL", true)]
    [InlineData("groupChat", false)]
    [InlineData("channel", false)]
    [InlineData(null, false)]
    public void OnlyPersonalChatsAreAllowed(string? conversationType, bool expected) =>
        Assert.Equal(expected, ConversationRules.IsPersonalChat(conversationType));
}

using SecurityAgent.Bot;
using Xunit;

namespace SecurityAgent.Tests;

public class SmokeTests
{
    [Fact]
    public void FormatterReturnsText()
    {
        var result = MessageFormatter.EnhanceMessage("hello");

        Assert.False(string.IsNullOrEmpty(result));
    }
}

using OpenAI.Responses;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public class ModelClientSettingsTests
{
    [Theory]
    [InlineData("https://name.openai.azure.com", "https://name.openai.azure.com")]
    [InlineData(" https://name.openai.azure.com/ ", "https://name.openai.azure.com")]
    [InlineData("https://name.openai.azure.com/openai", "https://name.openai.azure.com")]
    [InlineData("https://name.openai.azure.com/openai/", "https://name.openai.azure.com")]
    [InlineData("https://name.openai.azure.com/openai/v1", "https://name.openai.azure.com")]
    [InlineData("https://name.openai.azure.com/openai/v1/", "https://name.openai.azure.com")]
    [InlineData("HTTPS://name.openai.azure.com/OPENAI/V1", "https://name.openai.azure.com")]
    [InlineData("https://name.services.ai.azure.com/", "https://name.services.ai.azure.com")]
    [InlineData("https://name.cognitiveservices.azure.com/", "https://name.cognitiveservices.azure.com")]
    [InlineData("https://example.invalid:8443", "https://example.invalid:8443")]
    public void BuildV1EndpointNormalizesResourceUrls(string endpoint, string authority)
    {
        Assert.Equal(authority + "/openai/v1", ModelClientSettings.BuildV1Endpoint(endpoint).AbsoluteUri);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("/openai/v1")]
    [InlineData("https://")]
    [InlineData("http://example.invalid")]
    [InlineData("https://example.invalid/other")]
    [InlineData("https://example.invalid/other/../openai/v1")]
    [InlineData("https://example.invalid/openai/v1?mode=test")]
    [InlineData("https://example.invalid/openai/v1#section")]
    [InlineData("https://example.invalid/openai/v1?")]
    [InlineData("https://example.invalid/openai/v1#")]
    [InlineData("https://user" + "@" + "example.invalid")]
    [InlineData("https://@example.invalid")]
    public void BuildV1EndpointRejectsInvalidResourceUrlsWithoutEchoingThem(string endpoint)
    {
        var exception = Assert.Throws<InvalidOperationException>(() => ModelClientSettings.BuildV1Endpoint(endpoint));

        Assert.Equal(
            "OpenAiEndpoint must be the resource's https endpoint, for example https://name.openai.azure.com/.",
            exception.Message);
    }

    [Theory]
    [InlineData(null, null, false)]
    [InlineData(" ", null, false)]
    [InlineData("None", "none", false)]
    [InlineData(" high ", "high", false)]
    [InlineData("turbo", null, true)]
    public void NormalizeReasoningEffortChecksSpelling(string? input, string? expected, bool expectedInvalid)
    {
        Assert.Equal(expected, ModelClientSettings.NormalizeReasoningEffort(input, out var invalid));
        Assert.Equal(expectedInvalid, invalid);
    }

#pragma warning disable OPENAI001
    [Fact]
    public void CreateOptionsOnlySetsConfiguredValues()
    {
        var unset = ModelClientSettings.CreateOptions(null, null);
        var configured = ModelClientSettings.CreateOptions(0.1f, "none");

        Assert.Null(unset.Temperature);
        Assert.Equal(0.1f, configured.Temperature);
        Assert.Empty(unset.Tools);
        Assert.Empty(configured.Tools);
        Assert.Null(unset.ReasoningOptions);
        Assert.Equal(ResponseReasoningEffortLevel.None, configured.ReasoningOptions.ReasoningEffortLevel);
    }

    [Theory]
    [InlineData("  Answer  ", null, "Answer")]
    [InlineData("  First", " second  ", "First second")]
    [InlineData(null, null, null)]
    [InlineData(" \t ", null, null)]
    public void ExtractTextJoinsAndTrimsOutputText(string? first, string? second, string? expected)
    {
        var parts = new List<ResponseContentPart>();
        if (first is not null)
            parts.Add(ResponseContentPart.CreateOutputTextPart(first, []));
        if (second is not null)
            parts.Add(ResponseContentPart.CreateOutputTextPart(second, []));

        Assert.Equal(expected, ModelClientSettings.ExtractText(parts));
    }

    [Fact]
    public void ExtractTextIgnoresImageParts()
    {
        Assert.Equal("Answer", ModelClientSettings.ExtractText([
            ResponseContentPart.CreateInputImagePart(new Uri("https://example.invalid/image.png")),
            ResponseContentPart.CreateOutputTextPart("Answer", [])
        ]));
    }
#pragma warning restore OPENAI001
}

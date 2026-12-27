using OpenAI.Responses;

namespace SecurityAgent.Services;

internal static class ModelClientSettings
{
    internal static readonly string[] KnownReasoningEfforts =
        ["none", "minimal", "low", "medium", "high", "xhigh", "max"];

    internal static Uri BuildV1Endpoint(string endpoint)
    {
        const string scheme = "https://";
        const string invalidEndpoint =
            "OpenAiEndpoint must be the resource's https endpoint, for example https://name.openai.azure.com/.";

        var value = endpoint?.Trim();
        if (value is null || !value.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)
            || value.AsSpan().ContainsAny('?', '#', '\\')
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            throw new InvalidOperationException(invalidEndpoint);
        }

        // Validate the supplied path before Uri can normalize dot segments or escaped characters.
        var authorityAndPath = value.AsSpan(scheme.Length);
        var pathStart = authorityAndPath.IndexOf('/');
        var authority = pathStart < 0 ? authorityAndPath : authorityAndPath[..pathStart];
        var path = pathStart < 0 ? "" : authorityAndPath[pathStart..].ToString().ToLowerInvariant();
        if (authority.Contains('@') || path is not ("" or "/" or "/openai" or "/openai/" or "/openai/v1" or "/openai/v1/"))
        {
            throw new InvalidOperationException(invalidEndpoint);
        }

        return new Uri(uri.GetLeftPart(UriPartial.Authority) + "/openai/v1");
    }

    internal static string? NormalizeReasoningEffort(string? value, out bool invalid)
    {
        invalid = false;
        if (string.IsNullOrWhiteSpace(value))
            return null;

        var normalized = value.Trim().ToLowerInvariant();
        if (KnownReasoningEfforts.Contains(normalized))
            return normalized;

        invalid = true;
        return null;
    }

#pragma warning disable OPENAI001
    internal static CreateResponseOptions CreateOptions(float? temperature, string? effort)
    {
        var options = new CreateResponseOptions
        {
            StoredOutputEnabled = false,
            Temperature = temperature
        };
        options.IncludedProperties.Add(IncludedResponseProperty.ReasoningEncryptedContent);
        if (effort is not null)
        {
            options.ReasoningOptions = new ResponseReasoningOptions
            {
                ReasoningEffortLevel = new ResponseReasoningEffortLevel(effort)
            };
        }

        return options;
    }

    internal static string? ExtractText(IEnumerable<ResponseContentPart> parts)
    {
        var text = string.Concat(parts
            .Where(part => part.Kind == ResponseContentPartKind.OutputText)
            .Select(part => part.Text)).Trim();
        return text.Length > 0 ? text : null;
    }
#pragma warning restore OPENAI001
}

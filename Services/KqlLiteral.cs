namespace SecurityAgent.Services;

internal static class KqlLiteral
{
    public static string Quote(string value)
    {
        if (value.Length > 256 || value.Any(char.IsControl))
            throw new ArgumentException("KQL literals must have at most 256 characters and contain no control characters.");

        return "\"" + value.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";
    }
}

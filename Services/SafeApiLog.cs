using Microsoft.Extensions.Logging;
using System.ClientModel;
using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecurityAgent.Services;

internal static partial class SafeApiLog
{
    [GeneratedRegex(@"\A[A-Za-z0-9_.-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCodePattern();

    internal static string? ErrorCode(string? content)
    {
        if (string.IsNullOrEmpty(content))
            return null;
        try
        {
            using var document = JsonDocument.Parse(content);
            if (document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object &&
                error.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String &&
                code.GetString() is { } value && ErrorCodePattern().IsMatch(value))
                return value;
        }
        catch (JsonException)
        {
            // Some providers return non-JSON error responses.
        }
        return null;
    }

    internal static void Response(ILogger logger, string operation, HttpResponseMessage response, string content)
    {
        if (ErrorCode(content) is { } code)
            logger.LogError("{Operation}: HTTP {Status}, service error {ErrorCode}", operation, (int)response.StatusCode, code);
        else
            logger.LogError("{Operation}: HTTP {Status}", operation, (int)response.StatusCode);
    }

    internal static void Failure(ILogger logger, string operation, Exception exception, LogLevel level = LogLevel.Error)
    {
        var status = exception switch
        {
            ClientResultException result => result.Status,
            HttpRequestException http => (int?)http.StatusCode,
            Azure.RequestFailedException azure => azure.Status,
            _ => null
        };
        var code = exception is Azure.RequestFailedException { ErrorCode: { } azureCode } &&
            ErrorCodePattern().IsMatch(azureCode) ? azureCode : null;
        if (exception is ClientResultException model)
        {
            try
            {
                code = ErrorCode(model.GetRawResponse()?.Content.ToString());
            }
            catch (InvalidOperationException)
            {
                // The SDK need not buffer the response body on every failure path.
            }
        }
        var innerTypes = new List<string>();
        for (var inner = exception.InnerException; inner is not null; inner = inner.InnerException)
            innerTypes.Add(inner.GetType().Name);
        logger.Log(level, "{Operation}: {ExceptionType}; status {Status}; service error {ErrorCode}; inner types {InnerTypes}\n{StackTrace}",
            operation, exception.GetType().Name, status, code, string.Join(", ", innerTypes),
            new StackTrace(exception, false).ToString());
    }

    internal static void GraphId(ILogger logger, string operation, string identifier)
    {
        if (Guid.TryParse(identifier, out var id))
            logger.LogInformation("{Operation} for object {ObjectId}", operation, id);
        else
            logger.LogInformation("{Operation} for identifier of length {IdentifierLength}", operation, identifier.Length);
    }
}

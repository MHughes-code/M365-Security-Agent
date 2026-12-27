namespace SecurityAgent.Services;

internal sealed class ModelServiceBusyException(
    string retryAfter,
    string remainingTokens,
    string remainingRequests) : Exception("The model service rate-limited the request.")
{
    public string RetryAfter { get; } = retryAfter;
    public string RemainingTokens { get; } = remainingTokens;
    public string RemainingRequests { get; } = remainingRequests;
}

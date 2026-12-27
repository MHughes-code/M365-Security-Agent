using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.ExceptionServices;

namespace SecurityAgent.Services;

internal sealed class TransientRetryHandler(TimeProvider clock, ILogger<TransientRetryHandler> logger)
    : DelegatingHandler
{
    internal const string ClientName = "TransientApi";
    internal static readonly HttpRequestOptionsKey<string> ServiceName = new("SecurityAgent.ServiceName");
    internal static readonly HttpRequestOptionsKey<bool> ReplayUpload = new("SecurityAgent.ReplayUpload");
    private static readonly TimeSpan AttemptTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromSeconds(30);

    internal static HttpRequestMessage CreateRequest(HttpMethod method, string url, string token, string service)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Options.Set(ServiceName, service);
        return request;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var upload = request.Method == HttpMethod.Put &&
            request.Options.TryGetValue(ReplayUpload, out var replay) && replay;
        var attempts = request.Method == HttpMethod.Get || upload ? 3 : 1;
        var content = upload && request.Content is not null
            ? await request.Content.ReadAsByteArrayAsync(ct) : null;
        HttpResponseMessage? lastResponse = null;
        ExceptionDispatchInfo? lastError = null;
        request.Options.TryGetValue(ServiceName, out var service);

        try
        {
            for (var attempt = 1; attempt <= attempts; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                using var copy = upload ? CopyUpload(request, content) : null;
                HttpResponseMessage? response = null;
                Exception? error = null;
                using (var timeout = new CancellationTokenSource(AttemptTimeout, clock))
                using (var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token))
                {
                    try
                    {
                        response = await base.SendAsync(copy ?? request, linked.Token);
                        await response.Content.LoadIntoBufferAsync(linked.Token);
                        ct.ThrowIfCancellationRequested();
                        timeout.Token.ThrowIfCancellationRequested();
                    }
                    catch (Exception ex)
                    {
                        var status = response?.StatusCode ?? (ex as HttpRequestException)?.StatusCode;
                        response?.Dispose();
                        response = null;
                        ct.ThrowIfCancellationRequested();
                        if (status is { } knownStatus && (int)knownStatus >= 400 && !IsTransient(knownStatus))
                            throw;
                        if (ex is OperationCanceledException && timeout.IsCancellationRequested)
                            error = new TimeoutException("The API attempt timed out.");
                        else if (ex is HttpRequestException or TimeoutException ||
                                 ex is OperationCanceledException { InnerException: TimeoutException })
                            error = ex;
                        else
                            throw;
                    }
                }

                var retryAfter = TimeSpan.Zero;
                if (response is not null)
                {
                    lastResponse?.Dispose();
                    lastResponse = response;
                    lastResponse.RequestMessage = request;
                    if (!IsTransient(response.StatusCode))
                        break;
                    var header = response.Headers.RetryAfter;
                    retryAfter = header?.Delta ?? (header?.Date - clock.GetUtcNow()) ?? TimeSpan.Zero;
                    if (retryAfter > MaxRetryAfter)
                        break;
                    if (header is null)
                        retryAfter = Backoff(attempt);
                }
                else
                {
                    lastError = ExceptionDispatchInfo.Capture(error!);
                    retryAfter = Backoff(attempt);
                }

                if (attempt == attempts)
                    break;

                var delay = retryAfter < TimeSpan.Zero ? TimeSpan.Zero : retryAfter;
                logger.LogInformation("Retrying {Service} after {Failure}; next attempt {Attempt} in {Delay}",
                    service ?? ClientName, response is null ? error!.GetType().Name : ((int)response.StatusCode).ToString(),
                    attempt + 1, delay);
                await Task.Delay(delay, clock, ct);
            }

            ct.ThrowIfCancellationRequested();
            if (lastResponse is null)
                lastError!.Throw();
            var result = lastResponse!;
            lastResponse = null;
            return result;
        }
        finally
        {
            lastResponse?.Dispose();
        }
    }

    private static bool IsTransient(HttpStatusCode status) =>
        status is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    private static TimeSpan Backoff(int attempt) =>
        TimeSpan.FromSeconds(Math.Pow(2, attempt - 1) + Random.Shared.NextDouble() * 0.25);

    private static HttpRequestMessage CopyUpload(HttpRequestMessage request, byte[]? content)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri)
        {
            Version = request.Version,
            VersionPolicy = request.VersionPolicy,
            Content = content is null ? null : new ByteArrayContent(content)
        };
        foreach (var header in request.Headers)
            copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        if (copy.Content is not null)
            foreach (var header in request.Content!.Headers)
                copy.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
        foreach (var option in request.Options)
            copy.Options.Set(new HttpRequestOptionsKey<object?>(option.Key), option.Value);
        return copy;
    }
}

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using SecurityAgent.Services;

namespace SecurityAgent.Functions;

public sealed class CredentialMonitorFunction(CredentialMonitorService monitor,
    ILogger<CredentialMonitorFunction> logger)
{
    [Function("CredentialMonitorTimer")]
    public async Task RunTimerAsync([TimerTrigger("0 30 11 * * *")] TimerInfo timer, CancellationToken ct)
    {
        try
        {
            await monitor.RunAsync(false, ct);
        }
        catch (Exception ex)
        {
            logger.LogError("Scheduled credential check failed: {ExceptionType}", ex.GetType().Name);
            throw;
        }
    }

    [Function("CredentialCheck")]
    public async Task<IActionResult> CheckAsync(
        [HttpTrigger(AuthorizationLevel.Function, "post", Route = "credential-check")] HttpRequest request,
        CancellationToken ct)
    {
        if (!TryParseDryRun(request.Query.ContainsKey("dryRun"), request.Query["dryRun"], out var dryRun))
            return new BadRequestObjectResult(new { error = "dryRun must be true or false." });

        try
        {
            return new OkObjectResult(await monitor.RunAsync(dryRun, ct));
        }
        catch (Exception ex)
        {
            logger.LogError("Credential check failed: {ExceptionType}", ex.GetType().Name);
            return new ObjectResult(new { error = "Credential check failed." }) { StatusCode = 500 };
        }
    }

    internal static bool TryParseDryRun(bool present, StringValues values, out bool dryRun)
    {
        dryRun = true;
        if (!present)
            return true;
        if (values.Count != 1)
            return false;
        if (string.Equals(values[0], "true", StringComparison.OrdinalIgnoreCase))
            return true;
        if (!string.Equals(values[0], "false", StringComparison.OrdinalIgnoreCase))
            return false;
        dryRun = false;
        return true;
    }
}

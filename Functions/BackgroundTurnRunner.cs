using System.Security.Claims;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Core.Models;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Services;

namespace SecurityAgent.Functions;

public sealed class BackgroundTurnRunner(
    AdapterWithErrorHandler adapter,
    IAgent bot,
    OrganizationProfile profile,
    TimeProvider clock,
    IHostApplicationLifetime lifetime,
    ILogger<BackgroundTurnRunner> logger)
{
    private const int ConcurrentTurnLimit = 4;
    private readonly SemaphoreSlim _slots = new(ConcurrentTurnLimit, ConcurrentTurnLimit);

    private enum CancellationCause { None, Budget, Stopping }

    internal bool TryRun(ClaimsIdentity identity, IActivity activity)
    {
        if (lifetime.ApplicationStopping.IsCancellationRequested)
        {
            logger.LogWarning("Background card action ran inline: {Reason}", "stopping");
            return false;
        }

        if (!_slots.Wait(0))
        {
            logger.LogWarning("Background card action ran inline: {Reason}", "full");
            return false;
        }

        if (lifetime.ApplicationStopping.IsCancellationRequested)
        {
            _slots.Release();
            logger.LogWarning("Background card action ran inline: {Reason}", "stopping");
            return false;
        }

        // The turn owns its inputs and should not inherit the request's ambient context.
        using (ExecutionContext.SuppressFlow())
            _ = Task.Run(() => RunAsync(identity, activity));
        return true;
    }

    private async Task RunAsync(ClaimsIdentity identity, IActivity activity)
    {
        var started = clock.GetTimestamp();
        try
        {
            using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(profile.BotTurnTimeoutSeconds), clock);
            using var turn = new CancellationTokenSource();
            // Record the first cancellation cause before cancelling the adapter token.
            var cause = (int)CancellationCause.None;
            void Cancel(CancellationCause reason)
            {
                if (Interlocked.CompareExchange(ref cause, (int)reason, (int)CancellationCause.None) ==
                    (int)CancellationCause.None)
                    turn.Cancel();
            }

            bool StoppedByHost() => Volatile.Read(ref cause) == (int)CancellationCause.Stopping;

            using (budget.Token.Register(() => Cancel(CancellationCause.Budget)))
            using (lifetime.ApplicationStopping.Register(() => Cancel(CancellationCause.Stopping)))
            {
                try
                {
                    turn.Token.ThrowIfCancellationRequested();
                    await adapter.ProcessActivityAsync(identity, activity, (context, token) =>
                    {
                        context.StackState.Set(SecurityAgentBot.HostStoppedTurnKey, (Func<bool>)StoppedByHost);
                        return bot.OnTurnAsync(context, token);
                    }, turn.Token);
                }
                catch (OperationCanceledException) when (turn.IsCancellationRequested)
                {
                    // The bot handles budget expiry during execution. Host cancellation has its own notice.
                }
            }

            if (StoppedByHost())
                await NotifyRestartAsync(identity, activity);
        }
        catch (Exception ex)
        {
            SafeApiLog.Failure(logger, "Background card action failed", ex);
        }
        finally
        {
            _slots.Release();
            logger.LogInformation("Background card action finished in {Seconds} s",
                clock.GetElapsedTime(started).TotalSeconds);
        }
    }

    private async Task NotifyRestartAsync(ClaimsIdentity identity, IActivity activity)
    {
        try
        {
            using var delivery = new CancellationTokenSource(TimeSpan.FromSeconds(10), clock);
            await adapter.ContinueConversationAsync(identity, activity.GetConversationReference(),
                (context, token) => context.SendActivityAsync(MessageFactory.Text(
                    "The service restarted before your query finished. Ask again to run it."), token),
                delivery.Token);
        }
        catch (Exception ex)
        {
            SafeApiLog.Failure(logger, "Background card restart notice failed", ex, LogLevel.Warning);
        }
    }
}

using Microsoft.Agents.Builder;
using Microsoft.Agents.Core.Models;
using Microsoft.Extensions.Logging;
using SecurityAgent.Services;

namespace SecurityAgent.Bot;

/// <summary>
/// Processes trusted activities inline and sends a generic warning when a turn fails.
/// </summary>
public class AdapterWithErrorHandler : ChannelServiceAdapterBase
{
    public AdapterWithErrorHandler(
        IChannelServiceClientFactory channelServiceClientFactory,
        ILogger<AdapterWithErrorHandler> logger,
        ILogger<ChannelServiceAdapterBase> sdkLogger)
        : base(channelServiceClientFactory, sdkLogger)
    {
        OnTurnError = async (turnContext, exception) =>
        {
            SafeApiLog.Failure(logger, "Bot turn error", exception);

            await turnContext.SendActivityAsync(
                MessageFactory.Text("⚠️ An error occurred while processing your request. Please try again."));
        };
    }
}

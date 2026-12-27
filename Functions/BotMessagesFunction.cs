using System.Security.Claims;
using System.Text.Json;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Core.Models;
using Microsoft.Agents.Core.Serialization;
using Microsoft.Agents.Core.Validation;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using SecurityAgent.Services;

namespace SecurityAgent.Functions;

/// <summary>
/// Authenticates and routes Teams activities at POST /api/messages.
/// </summary>
public class BotMessagesFunction
{
    private static readonly object DuplicateLock = new();

    private readonly AdapterWithErrorHandler _adapter;
    private readonly IAgent _bot;
    private readonly BotTokenValidator _validator;
    private readonly IMemoryCache _cache;
    private readonly ILogger<BotMessagesFunction> _logger;
    private readonly OrganizationProfile _profile;
    private readonly TimeProvider _clock;
    private readonly BackgroundTurnRunner _backgroundTurns;

    public BotMessagesFunction(AdapterWithErrorHandler adapter, IAgent bot, BotTokenValidator validator,
        IMemoryCache cache, ILogger<BotMessagesFunction> logger, OrganizationProfile profile, TimeProvider clock,
        BackgroundTurnRunner backgroundTurns)
    {
        _adapter = adapter;
        _bot = bot;
        _validator = validator;
        _cache = cache;
        _logger = logger;
        _profile = profile;
        _clock = clock;
        _backgroundTurns = backgroundTurns;
    }

    [Function("BotMessages")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "messages")] HttpRequest req)
    {
        var started = _clock.GetTimestamp();
        var ct = req.HttpContext.RequestAborted;
        _validator.LogAuthMode();
        var validation = await _validator.ValidateAsync(req.Headers.Authorization, ct);
        if (validation is BotTokenValidator.Rejected rejected)
            return Reject(rejected.Reason, StatusCodes.Status401Unauthorized);
        if (validation is BotTokenValidator.Unavailable)
            return Reject("metadata-unavailable", StatusCodes.Status503ServiceUnavailable);

        var validatedToken = (BotTokenValidator.Valid)validation;
        IActivity? activity;
        try
        {
            using var reader = new StreamReader(req.Body, leaveOpen: true);
            activity = ProtocolJsonSerializer.ToObject<IActivity>(await reader.ReadToEndAsync(ct));
        }
        catch (JsonException)
        {
            activity = null;
        }

        if (activity == null || !activity.Validate(ValidationContext.Channel | ValidationContext.Receiver))
        {
            _logger.LogWarning("Invalid bot activity.");
            return new BadRequestResult();
        }

        if (activity.DeliveryMode is DeliveryModes.ExpectReplies or DeliveryModes.Stream)
        {
            _logger.LogWarning("Unsupported bot activity delivery mode.");
            return new BadRequestResult();
        }

        if (_validator.ValidateActivity(validatedToken, activity.ServiceUrl, activity.ChannelId) is string reason)
            return Reject(reason, StatusCodes.Status401Unauthorized);

        ct.ThrowIfCancellationRequested();
        _validator.LogAccepted(validatedToken);
        if (IsDuplicate(activity))
        {
            _logger.LogInformation("Duplicate activity ignored");
            return new OkResult();
        }

        req.HttpContext.User = validatedToken.Principal;
        activity.RequestId ??= req.HttpContext.TraceIdentifier;
        var identity = (ClaimsIdentity)validatedToken.Principal.Identity!;
        if (activity.Type == ActivityTypes.Message && SecurityAgentBot.IsApprovalCardAction(activity) &&
            _backgroundTurns.TryRun(identity, activity))
        {
            _logger.LogInformation("Card action handed to background after {Seconds} s",
                _clock.GetElapsedTime(started).TotalSeconds);
            return new OkResult();
        }

        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(_profile.BotTurnTimeoutSeconds), _clock);
        using var disconnected = ct.Register(() => _logger.LogInformation(
            "Channel closed the bot request after {Seconds} s; continuing the turn",
            _clock.GetElapsedTime(started).TotalSeconds));
        InvokeResponse? response;
        try
        {
            response = await _adapter.ProcessActivityAsync(
                identity, activity, _bot.OnTurnAsync, budget.Token);
        }
        catch (OperationCanceledException) when (budget.IsCancellationRequested)
        {
            _logger.LogWarning("Bot turn budget expired during adapter processing.");
            return new OkResult();
        }
        catch (Exception ex)
        {
            SafeApiLog.Failure(_logger, "Error processing bot message", ex);
            return new ObjectResult(new { error = "Bot message processing failed." })
            {
                StatusCode = StatusCodes.Status500InternalServerError
            };
        }

        if (response is null)
            return new OkResult();
        var status = response.Status ?? StatusCodes.Status200OK;
        if (response.Body is null)
            return new StatusCodeResult(status);

        return new ContentResult
        {
            StatusCode = status,
            ContentType = "application/json; charset=utf-8",
            Content = ProtocolJsonSerializer.ToJson(response.Body)
        };
    }

    private IActionResult Reject(string reason, int status)
    {
        _logger.LogWarning("Bot request rejected: {Reason}", reason);
        return new StatusCodeResult(status);
    }

    private bool IsDuplicate(IActivity activity)
    {
        if (string.IsNullOrWhiteSpace(activity.Id))
            return false;

        var key = (activity.Conversation.Id, activity.Id);
        lock (DuplicateLock)
        {
            if (_cache.TryGetValue(key, out _))
                return true;
            _cache.Set(key, true, TimeSpan.FromMinutes(10));
            return false;
        }
    }
}

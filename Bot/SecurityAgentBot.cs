using Azure;
using Azure.Storage.Blobs.Models;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Builder.Compat;
using Microsoft.Agents.Core.Models;
using Microsoft.Extensions.Logging;
using System.Text.Json;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;

namespace SecurityAgent.Bot;

/// <summary>
/// Handles Teams bot messages by routing them to the existing AgentOrchestrator.
/// </summary>
public class SecurityAgentBot : ActivityHandler
{
    internal const string HostStoppedTurnKey = "SecurityAgent.HostStoppedTurn";

    private readonly AgentOrchestrator _agent;
    private readonly IPendingApprovalStore _store;
    private readonly IConversationMemoryStore _memory;
    private readonly OrganizationProfile _profile;
    private readonly CallerAuthorizationService _authorization;
    private readonly ILogger<SecurityAgentBot> _logger;
    private readonly TimeProvider _clock;

    public SecurityAgentBot(
        AgentOrchestrator agent,
        IPendingApprovalStore store,
        OrganizationProfile profile,
        CallerAuthorizationService authorization,
        ILogger<SecurityAgentBot> logger,
        TimeProvider clock,
        IConversationMemoryStore memory)
    {
        _agent = agent;
        _store = store;
        _memory = memory;
        _profile = profile;
        _authorization = authorization;
        _logger = logger;
        _clock = clock;
    }

    protected override async Task OnMessageActivityAsync(
        ITurnContext<IMessageActivity> turnContext,
        CancellationToken cancellationToken)
    {
        AgentTurn? turn;
        try
        {
            turn = await PrepareTurnAsync(turnContext, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning("Bot turn budget expired before agent execution.");
            return;
        }

        if (turn is not null)
            await RunAgentTurnAsync(turnContext, turn, cancellationToken);
    }

    private async Task<AgentTurn?> PrepareTurnAsync(ITurnContext<IMessageActivity> turnContext,
        CancellationToken cancellationToken)
    {
        var activity = turnContext.Activity;
        if (!ConversationRules.IsPersonalChat(activity.Conversation?.ConversationType))
        {
            await turnContext.SendActivityAsync(
                MessageFactory.Text("Please message me in a one-to-one chat. I don't answer in group chats or channels."),
                cancellationToken);
            return null;
        }

        var authorization = await _authorization.AuthorizeAsync(
            activity.From?.AadObjectId, activity.Conversation?.TenantId, cancellationToken);
        if (authorization.Decision != CallerDecision.Allowed || authorization.Caller is not CallerContext caller)
        {
            var reply = authorization.Decision == CallerDecision.CheckFailed
                ? "I couldn't verify your access right now. Please try again in a few minutes."
                : "You're not authorised to use this assistant. Contact your IT administrator if you need access.";
            await turnContext.SendActivityAsync(MessageFactory.Text(reply), cancellationToken);
            return null;
        }

        var userMessage = activity.Text?.Trim();
        var askedAtUtc = (activity.Timestamp ?? _clock.GetUtcNow()).ToUniversalTime();
        var conversationId = activity.Conversation!.Id;
        var key = ApprovalStorageKey.Teams(conversationId);
        var card = IsApprovalCardAction(activity);
        string? proposalId = null;
        var decision = ApprovalIntent.Parse(userMessage, continuation: true);
        if (card)
        {
            var submit = (JsonElement)activity.Value!;
            proposalId = ReadString(submit, "proposalId");
            decision = ReadString(submit, "decision") switch
            {
                "approve" => ApprovalDecision.Approve,
                "reject" => ApprovalDecision.Reject,
                _ => ApprovalDecision.None
            };
            if (string.IsNullOrWhiteSpace(proposalId) || decision == ApprovalDecision.None)
            {
                await ReplyAsync(turnContext, "That approval button is no longer valid.", cancellationToken);
                return null;
            }
        }
        else if (string.IsNullOrEmpty(userMessage))
        {
            await ReplyAsync(turnContext, "Please send a text message with your security question.", cancellationToken);
            return null;
        }

        try
        {
            var read = await _store.PeekAsync(key, cancellationToken);
            var pending = read.Approval;
            if (decision != ApprovalDecision.None && read.Status == PendingStatus.StorageError)
            {
                await ReplyAsync(turnContext, "I couldn't check the pending query right now. Please try again.", cancellationToken);
                return null;
            }

            if (!card && pending is not null)
                decision = ApprovalIntent.Parse(userMessage, pending.Kind == PendingKind.Continuation);

            if (decision != ApprovalDecision.None)
            {
                if (pending is null || card && (pending.ProposalId != proposalId || pending.Kind == PendingKind.Continuation))
                {
                    var marker = await _store.ReadResolutionAsync(key, proposalId, cancellationToken);
                    if (marker is not null)
                    {
                        var status = marker.Approved ? "approved" : "cancelled";
                        await ReplyAsync(turnContext, $"This query was already {status} by {marker.ResolverName}.", cancellationToken);
                        return null;
                    }
                    if (card)
                    {
                        await ReplyAsync(turnContext, AgentOrchestrator.ExpiredApproval, cancellationToken);
                        return null;
                    }
                }
                else
                {
                    return await PrepareDecisionAsync(turnContext, key, read, pending, decision, card, caller, cancellationToken);
                }
            }

            _logger.LogInformation("Teams message from {User} in {ConversationId}, length {MessageLength}",
                caller.ObjectId, conversationId, userMessage!.Length);
            if (pending is not null && await _store.TryClaimAsync(key, read.ETag, cancellationToken) &&
                !string.IsNullOrWhiteSpace(pending.CardActivityId))
            {
                await UpdateCardAsync(turnContext, pending.CardActivityId,
                    () => ApprovalCardBuilder.BuildReplacedCard(pending, _profile), cancellationToken);
            }

            if (IsMemoryReset(userMessage))
            {
                var reply = "Chat memory is turned off, so there's nothing to clear.";
                if (_profile.ConversationMemoryTurns > 0)
                {
                    var cleared = await TryMemoryOperationAsync(() => _memory.ClearAsync(key, cancellationToken));
                    reply = cleared
                        ? "OK — starting fresh. I won't use our earlier messages in this chat."
                        : "I couldn't clear our earlier messages right now. Please try again in a minute.";
                }
                await ReplyAsync(turnContext, reply, cancellationToken);
                return null;
            }

            ConversationMemory? memory = null;
            if (_profile.ConversationMemoryTurns > 0)
                await TryMemoryOperationAsync(async () => memory = await _memory.LoadAsync(key, cancellationToken));

            return new AgentTurn(key, (progress, ct) => _agent.RunAgentAsync(userMessage, conversationId, caller, ct,
                progress, memory?.Turns, askedAtUtc, memory?.Generation), userMessage, askedAtUtc, memory?.Generation);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SafeApiLog.Failure(_logger, "Agent execution failed for Teams message", ex);
            await ReplyAsync(turnContext, "⚠️ Sorry, something went wrong while processing your request. Please try again or rephrase your question.", cancellationToken);
            return null;
        }
    }

    private async Task<AgentTurn?> PrepareDecisionAsync(ITurnContext<IMessageActivity> turnContext, string key, PendingRead read,
        PendingApproval pending, ApprovalDecision decision, bool card, CallerContext caller, CancellationToken ct)
    {
        if (pending.RequesterId is not null && pending.RequesterId != caller.ObjectId)
        {
            await ReplyAsync(turnContext, $"Only {pending.RequesterName} can approve or cancel this query.", ct);
            return null;
        }

        if (!card && turnContext.Activity.Timestamp < pending.CreatedAtUtc)
        {
            await ReplyAsync(turnContext, "A new query is waiting for your review; please look at it first.", ct);
            return null;
        }

        if (decision == ApprovalDecision.Ambiguous)
        {
            await ReplyAsync(turnContext, "Reply yes to run it or no to cancel.", ct);
            return null;
        }

        if (!await _store.TryClaimAsync(key, read.ETag, ct))
            return null;

        if (!_agent.IsApprovalCurrent(pending))
        {
            await ReplyAsync(turnContext, AgentOrchestrator.ExpiredApproval, ct);
            return null;
        }

        var approved = decision == ApprovalDecision.Approve;
        if (pending.Kind == PendingKind.Approval)
        {
            await _store.WriteResolutionAsync(key, pending.ProposalId,
                new ApprovalResolution(approved, caller.DisplayName, DateTimeOffset.UtcNow), ct);
            await UpdateApprovalCardAsync(turnContext, pending, card ? turnContext.Activity.ReplyToId : pending.CardActivityId,
                approved, caller.DisplayName, card, ct);
        }
        else if (!approved)
        {
            await ReplyAsync(turnContext, "Discarded the saved results.", ct);
            return null;
        }

        return new AgentTurn(key,
            (progress, token) => _agent.ResumeAfterApprovalAsync(pending, approved, caller, token, progress),
            pending.Question, pending.AskedAtUtc, pending.MemoryGeneration, IsApprovalResume: true);
    }

    private sealed record AgentTurn(string Key, Func<TurnProgress, CancellationToken, Task<AgentResponse>> Run,
        string Question, DateTimeOffset AskedAtUtc, Guid? MemoryGeneration, bool IsApprovalResume = false);

    private static bool IsMemoryReset(string message) => message.TrimEnd('.', '!').TrimEnd().ToLowerInvariant() is
        "new topic" or "new chat" or "start over" or "reset" or "forget this conversation";

    private async Task<bool> TryMemoryOperationAsync(Func<Task> operation)
    {
        try
        {
            await operation();
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Conversation memory operation failed: {ExceptionType}", ex.GetType().Name);
            return false;
        }
    }

    private async Task RunAgentTurnAsync(ITurnContext turnContext, AgentTurn turn, CancellationToken ct)
    {
        var progress = new TurnProgress();
        try
        {
            AgentResponse result;
            try
            {
                result = await RunWithProgressAsync(turnContext, turn, progress, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                if (turnContext.StackState.Get<Func<bool>>(HostStoppedTurnKey)?.Invoke() != true)
                    await SendTimeoutAsync(turnContext, progress, turn.IsApprovalResume);
                return;
            }

            using var delivery = new CancellationTokenSource(TimeSpan.FromSeconds(30), _clock);
            await SendAgentResultAsync(turnContext, turn.Key, result, delivery.Token);
            if (_profile.ConversationMemoryTurns > 0 && result.IsAnswer && turn.MemoryGeneration is { } generation)
            {
                using var save = new CancellationTokenSource(TimeSpan.FromSeconds(10), _clock);
                await TryMemoryOperationAsync(() => _memory.AppendAsync(turn.Key, generation,
                    new ConversationTurn(turn.Question, result.Message, turn.AskedAtUtc), save.Token));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SafeApiLog.Failure(_logger, "Agent execution failed for Teams message", ex);
            using var delivery = new CancellationTokenSource(TimeSpan.FromSeconds(30), _clock);
            await ReplyAsync(turnContext, "⚠️ Sorry, something went wrong while processing your request. Please try again or rephrase your question.", delivery.Token);
        }
    }

    private async Task<AgentResponse> RunWithProgressAsync(ITurnContext turnContext, AgentTurn turn,
        TurnProgress progress, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var started = _clock.GetTimestamp();
        using var stopProgress = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var initialTyping = TrySendProgressAsync(turnContext, new Activity { Type = ActivityTypes.Typing }, stopProgress.Token);
        var feedback = initialTyping;
        try
        {
            var work = turn.Run(progress, ct);
            feedback = SendProgressAsync(turnContext, initialTyping, work, started, stopProgress.Token);
            return await work;
        }
        finally
        {
            stopProgress.Cancel();
            try
            {
                await feedback;
            }
            catch (OperationCanceledException) when (stopProgress.IsCancellationRequested)
            {
                // The turn completed or its budget expired.
            }
        }
    }

    private async Task SendProgressAsync(ITurnContext turnContext, Task initialTyping, Task work, long started,
        CancellationToken ct)
    {
        if (work.IsCompleted)
        {
            await initialTyping;
            return;
        }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(3), _clock);
        await initialTyping;
        var sentSlowMessage = false;
        while (!work.IsCompleted && await timer.WaitForNextTickAsync(ct) && !work.IsCompleted)
        {
            if (!sentSlowMessage && _clock.GetElapsedTime(started) >= TimeSpan.FromSeconds(15))
            {
                sentSlowMessage = true;
                await TrySendProgressAsync(turnContext,
                    MessageFactory.Text("Working on it — this one is taking a little longer."), ct);
            }
            if (!work.IsCompleted)
                await TrySendProgressAsync(turnContext, new Activity { Type = ActivityTypes.Typing }, ct);
        }
    }

    private async Task TrySendProgressAsync(ITurnContext turnContext, IActivity activity, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            await turnContext.SendActivityAsync(activity, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogDebug("Bot progress activity failed: {ExceptionType}", ex.GetType().Name);
        }
    }

    private async Task SendTimeoutAsync(ITurnContext turnContext, TurnProgress progress, bool approvalResume)
    {
        var seconds = _profile.BotTurnTimeoutSeconds;
        var minutes = seconds / 60;
        var limit = seconds % 60 == 0 ? $"{minutes} {(minutes == 1 ? "minute" : "minutes")}" : $"{seconds} seconds";
        var message = $"That took longer than {limit} and was stopped. Try a narrower question, such as a shorter time range or a single device.";
        if (approvalResume)
            message += " The approved query may not have finished; ask again to see the results.";
        if (progress.UploadedReports.Count > 0)
        {
            var reports = progress.UploadedReports.Select(report => $"- {report.Name}: {report.Url} (email {report.EmailStatus})");
            message = string.Join("\n", reports) + "\n\n" + message;
        }

        try
        {
            using var delivery = new CancellationTokenSource(TimeSpan.FromSeconds(15), _clock);
            await ReplyAsync(turnContext, message, delivery.Token);
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Bot timeout reply failed: {ExceptionType}", ex.GetType().Name);
        }
    }

    private async Task UpdateApprovalCardAsync(ITurnContext turnContext, PendingApproval pending,
        string? activityId, bool approved, string resolvedBy, bool submittedCard, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(activityId))
        {
            if (submittedCard)
                _logger.LogWarning("Approval card submit has no reply activity ID.");
            return;
        }

        await UpdateCardAsync(turnContext, activityId,
            () => ApprovalCardBuilder.BuildResolvedCard(pending, approved, resolvedBy, _profile), ct);
    }

    private async Task UpdateCardAsync(ITurnContext turnContext, string activityId, Func<Attachment> buildCard,
        CancellationToken ct)
    {
        try
        {
            var activity = MessageFactory.Attachment(buildCard());
            activity.Id = activityId;
            await turnContext.UpdateActivityAsync(activity, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Approval card update failed: {ExceptionType}", ex.GetType().Name);
        }
    }

    private async Task SendAgentResultAsync(ITurnContext turnContext, string key, AgentResponse result, CancellationToken ct)
    {
        if (result.Pending is not { } pending)
        {
            await SendResponseAsync(turnContext, result.Message, ct);
            return;
        }

        var continuation = pending.Kind == PendingKind.Continuation;
        ETag etag;
        try
        {
            etag = await _store.SaveAsync(key, pending,
                continuation ? new BlobRequestConditions { IfNoneMatch = ETag.All } : null, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Pending approval save failed: {ExceptionType}", ex.GetType().Name);
            await ReplyAsync(turnContext, continuation
                ? "The query ran, but the AI service is busy and I couldn't save the results. Please ask again."
                : "I couldn't save the query for approval. Please ask again.", ct);
            return;
        }

        if (continuation)
        {
            await ReplyAsync(turnContext, result.Message, ct);
            return;
        }

        ResourceResponse? sent;
        try
        {
            sent = await turnContext.SendActivityAsync(
                MessageFactory.Attachment(ApprovalCardBuilder.BuildRequestCard(pending, _profile)), ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Approval card send failed: {ExceptionType}", ex.GetType().Name);
            try
            {
                await ReplyAsync(turnContext, result.Message, ct);
            }
            catch (Exception fallback) when (fallback is not OperationCanceledException)
            {
                _logger.LogWarning("Approval fallback send failed: {ExceptionType}", fallback.GetType().Name);
                await _store.TryClaimAsync(key, etag, ct);
            }
            return;
        }

        if (string.IsNullOrWhiteSpace(sent?.Id))
            return;

        pending.CardActivityId = sent.Id;
        try
        {
            await _store.SaveAsync(key, pending, new BlobRequestConditions { IfMatch = etag }, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Approval card activity ID could not be saved: {ExceptionType}", ex.GetType().Name);
        }
    }

    internal static bool IsApprovalCardAction(IActivity activity) =>
        activity.Value is JsonElement value && ReadString(value, "action") == "kql_approval";

    private static string? ReadString(JsonElement value, string name) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var property) &&
        property.ValueKind == JsonValueKind.String ? property.GetString() : null;

    private static Task ReplyAsync(ITurnContext turnContext, string message, CancellationToken ct) =>
        turnContext.SendActivityAsync(MessageFactory.Text(message), ct);

    protected override async Task OnMembersAddedAsync(
        IList<ChannelAccount> membersAdded,
        ITurnContext<IConversationUpdateActivity> turnContext,
        CancellationToken cancellationToken)
    {
        var activity = turnContext.Activity;
        if (!ConversationRules.IsPersonalChat(activity.Conversation?.ConversationType))
            return;

        foreach (var member in membersAdded)
        {
            if (member.Id == activity.Recipient?.Id || string.IsNullOrWhiteSpace(member.AadObjectId))
                continue;

            var authorization = await _authorization.AuthorizeAsync(
                member.AadObjectId, activity.Conversation?.TenantId, cancellationToken);
            if (authorization.Decision == CallerDecision.Allowed)
            {
                await turnContext.SendActivityAsync(
                    MessageFactory.Text(
                        $"👋 Hi! I'm the {_profile.AgentDisplayName}. I can help you investigate security incidents, " +
                        "check device compliance, hunt for threats, and more.\n\n" +
                        "I remember the last few questions in this chat for follow-ups. Say \"new topic\" to start fresh.\n\n" +
                        "Try asking me things like:\n" +
                        "- \"Are there any active security incidents?\"\n" +
                        "- \"How many devices are compliant?\"\n" +
                        "- \"Show me noncompliant devices\"\n" +
                        "- \"Were there any risky sign-ins this week?\"\n" +
                        "- \"What vulnerabilities exist across our devices?\""),
                    cancellationToken);
            }
        }
    }

    /// <summary>
    /// Send a response to Teams. Tries an Adaptive Card for responses with
    /// markdown tables; falls back to emoji-enhanced text otherwise.
    /// </summary>
    private static async Task SendResponseAsync(
        ITurnContext turnContext,
        string message,
        CancellationToken cancellationToken)
    {
        // Try Adaptive Card for responses with markdown tables
        var card = AdaptiveCardBuilder.TryBuildCard(message);
        if (card != null)
        {
            await turnContext.SendActivityAsync(
                MessageFactory.Attachment(card),
                cancellationToken);
            return;
        }

        // Fall back to emoji-enhanced text
        var enhanced = MessageFormatter.EnhanceMessage(message);
        const int maxLength = 4000;

        if (enhanced.Length <= maxLength)
        {
            await turnContext.SendActivityAsync(
                MessageFactory.Text(enhanced),
                cancellationToken);
            return;
        }

        var chunks = SplitMessage(enhanced, maxLength);
        foreach (var chunk in chunks)
        {
            await turnContext.SendActivityAsync(
                MessageFactory.Text(chunk),
                cancellationToken);
        }
    }

    /// <summary>
    /// Split a long message into chunks, preferring paragraph boundaries.
    /// </summary>
    private static List<string> SplitMessage(string message, int maxLength)
    {
        var chunks = new List<string>();
        var remaining = message;

        while (remaining.Length > maxLength)
        {
            // Try to split at a paragraph boundary
            var splitIndex = remaining.LastIndexOf("\n\n", maxLength, StringComparison.Ordinal);
            if (splitIndex < maxLength / 2)
            {
                // No good paragraph break — try a single newline
                splitIndex = remaining.LastIndexOf('\n', maxLength);
            }
            if (splitIndex < maxLength / 2)
            {
                // No good newline — just split at max length
                splitIndex = maxLength;
            }

            chunks.Add(remaining[..splitIndex].TrimEnd());
            remaining = remaining[splitIndex..].TrimStart();
        }

        if (remaining.Length > 0)
            chunks.Add(remaining);

        return chunks;
    }
}

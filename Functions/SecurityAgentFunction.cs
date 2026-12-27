using Azure.Storage.Blobs.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using SecurityAgent.Bot;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.Text.Json;

namespace SecurityAgent.Functions;

public class SecurityAgentFunction(
    AgentOrchestrator agent, IPendingApprovalStore store, ILogger<SecurityAgentFunction> logger)
{
    [Function("SecurityAgent")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Function, "post", Route = "security-agent")] HttpRequest req)
    {
        var ct = req.HttpContext.RequestAborted;
        logger.LogInformation("Security agent invoked.");

        AgentRequest? request;
        try
        {
            request = await JsonSerializer.DeserializeAsync<AgentRequest>(req.Body,
                new JsonSerializerOptions(JsonSerializerDefaults.Web), ct);
        }
        catch (JsonException)
        {
            return new BadRequestObjectResult(new { error = "Invalid request body." });
        }

        if (request is null || (request.Approval is null && string.IsNullOrWhiteSpace(request.Question)))
            return new BadRequestObjectResult(new { error = "Missing 'question' field." });

        if ((request.Approval is not null && string.IsNullOrWhiteSpace(request.ConversationId)) ||
            (request.ConversationId is not null && string.IsNullOrWhiteSpace(request.ConversationId)))
            return new BadRequestObjectResult(new { error = "A valid 'conversationId' is required." });

        var conversationId = request.ConversationId ?? Guid.NewGuid().ToString();
        var key = ApprovalStorageKey.Http(conversationId);

        try
        {
            AgentResponse result;
            if (request.Approval is { } decision)
            {
                if (decision.Decision is not ("approve" or "reject"))
                    return new BadRequestObjectResult(new { error = "Decision must be 'approve' or 'reject'." });

                var read = await store.PeekAsync(key, ct);
                if (read.Status == PendingStatus.StorageError)
                    return new ObjectResult(new { error = "I couldn't check the pending query right now. Please try again." })
                    {
                        StatusCode = StatusCodes.Status503ServiceUnavailable
                    };

                if (read.Approval is not { } pending || pending.ProposalId != decision.ProposalId ||
                    !await store.TryClaimAsync(key, read.ETag, ct) || !agent.IsApprovalCurrent(pending))
                    return new ConflictObjectResult(new { error = "No matching query is awaiting approval." });

                result = await agent.ResumeAfterApprovalAsync(pending, decision.Decision == "approve", null, ct);
            }
            else
            {
                if (request.ConversationId is not null)
                {
                    var read = await store.PeekAsync(key, ct);
                    if (read.Approval is not null)
                        await store.TryClaimAsync(key, read.ETag, ct);
                }

                result = await agent.RunAgentAsync(request.Question, conversationId, null, ct);
            }

            var message = result.Message;
            object? proposal = null;
            var resultsSaved = false;
            if (result.Pending is { } next)
            {
                if (next.Kind == PendingKind.Continuation)
                {
                    try
                    {
                        await store.SaveAsync(key, next, new BlobRequestConditions { IfNoneMatch = Azure.ETag.All }, ct);
                        resultsSaved = true;
                        proposal = new { proposalId = next.ProposalId };
                        message = "The query has finished, but the AI service is busy. Its result is saved (it may be an error or a partial result). Resubmit the approval in a minute.";
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        logger.LogWarning("Approval continuation save failed: {ExceptionType}", ex.GetType().Name);
                        message = "The query ran, but the AI service is busy and I couldn't save the results. Please ask again.";
                    }
                }
                else
                {
                    await store.SaveAsync(key, next, ct: ct);
                    proposal = new
                    {
                        proposalId = next.ProposalId,
                        kql = next.Kql,
                        explanation = next.Explanation,
                        estimatedScope = next.EstimatedScope
                    };
                    message = ApprovalCardBuilder.BuildFallbackText(next, typedReplies: false);
                }
            }

            return new OkObjectResult(new { message, conversationId, awaitingApproval = result.AwaitingApproval, resultsSaved, proposal });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SafeApiLog.Failure(logger, "Agent execution failed", ex);
            return new ObjectResult(new { error = "Agent execution failed." }) { StatusCode = 500 };
        }
    }
}

public class AgentRequest
{
    public string Question { get; set; } = "";
    public string? ConversationId { get; set; }
    public AgentApprovalRequest? Approval { get; set; }
}

public class AgentApprovalRequest
{
    public string? ProposalId { get; set; }
    public string? Decision { get; set; }
}

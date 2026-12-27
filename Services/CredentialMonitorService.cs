using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;

namespace SecurityAgent.Services;

public sealed class CredentialMonitorService(ICredentialSource source, ICredentialAlertStore store,
    CredentialMonitorOptions options, OrganizationProfile profile, ITeamsNotifier teamsNotifier, INotificationEmailSender emailSender,
    ILogger<CredentialMonitorService> logger)
{
    public Task<CredentialCheckResult> RunAsync(bool dryRun, CancellationToken ct) =>
        RunAsync(dryRun, TimeProvider.System, ct);

    internal async Task<CredentialCheckResult> RunAsync(bool dryRun, TimeProvider clock, CancellationToken ct)
    {
        var outcome = "scan-failed";
        var teams = "skipped";
        var email = "skipped";
        CredentialScan? scan = null;
        IReadOnlyList<CredentialRecord> records = [];
        IReadOnlyList<CredentialRecord> newAlerts = [];

        try
        {
            try
            {
                scan = await source.ScanAsync(ct);
            }
            catch (DirectoryResponseException ex)
            {
                logger.LogError("Credential scan failed: Graph status {Status}", (int?)ex.StatusCode ?? 0);
                throw;
            }

            records = CredentialEvaluator.Evaluate(scan.Owners, clock.GetUtcNow(), options.TimeZone,
                options.Thresholds, options.ExcludedAppIds, options.Thresholds[0]);
            outcome = dryRun ? "dry-run" : "nothing-new";

            var stored = await store.GetAllAsync(ct);
            var inWindow = records.Where(record => record.Bucket != int.MaxValue).ToArray();
            newAlerts = inWindow.Where(record => IsNewAlert(record, stored)).ToArray();

            if (!dryRun)
            {
                if (newAlerts.Count > 0)
                {
                    teams = options.TeamsWebhookUrl is null ? "not-configured" : "skipped";
                    email = options.Recipients is null ? "not-configured" : "skipped";
                    if (teams == "not-configured" || email == "not-configured")
                        logger.LogWarning("Credential alert channel configuration: Teams {Teams}, e-mail {Email}",
                            teams == "not-configured" ? teams : "configured",
                            email == "not-configured" ? email : "configured");

                    outcome = options.TeamsWebhookUrl is null && options.Recipients is null
                        ? "not-configured" : "delivery-failed";
                    var other = inWindow.Except(newAlerts).ToArray();

                    if (options.TeamsWebhookUrl is { } url)
                    {
                        teams = await TrySendAsync("Teams", () =>
                            teamsNotifier.PostAsync(url,
                                CredentialDigestBuilder.BuildTeams(newAlerts, other, options.TimeZone), ct), ct);
                    }

                    if (options.Recipients is { } recipients)
                    {
                        email = await TrySendAsync("e-mail", () =>
                            emailSender.SendNotificationAsync(CredentialDigestBuilder.Title(newAlerts.Count),
                                CredentialDigestBuilder.BuildEmail(newAlerts, other, options.TimeZone, profile,
                                    options.Thresholds[^1]), recipients, ct), ct);
                    }

                    if (teams == "sent" || email == "sent")
                    {
                        outcome = "sent";
                        try
                        {
                            foreach (var record in newAlerts)
                                await store.SetAsync(record.ObjectId, record.KeyId, record.Bucket, record.EndDateTime, ct);
                        }
                        catch (Exception ex)
                        {
                            logger.LogError("Could not save credential alert state: {ExceptionType}", ex.GetType().Name);
                            throw;
                        }
                    }
                }

                await store.DeleteExceptAsync(inWindow.Select(record => (record.ObjectId, record.KeyId)).ToHashSet(), ct);
                if (outcome == "delivery-failed")
                    throw new InvalidOperationException("No credential alert could be delivered.");
            }

            return new CredentialCheckResult(outcome, records, newAlerts, teams, email,
                scan.SkippedOwners, scan.SkippedCredentials, scan.ManagedIdentities);
        }
        finally
        {
            logger.LogInformation("Credential check: {Outcome}, {Owners} owners, {Skipped} skipped entries, {ManagedIdentities} managed identities ignored, {Records} in window, {NewAlerts} new alerts, Teams {Teams}, e-mail {Email}",
                outcome, scan?.Owners.Count ?? 0, (scan?.SkippedOwners ?? 0) + (scan?.SkippedCredentials ?? 0),
                scan?.ManagedIdentities ?? 0, records.Count, newAlerts.Count, teams, email);
        }
    }

    private static bool IsNewAlert(CredentialRecord record,
        IReadOnlyDictionary<(Guid, Guid), StoredAlert> stored) =>
        !stored.TryGetValue((record.ObjectId, record.KeyId), out var last) ||
        last.EndDateTime != record.EndDateTime || last.LastBucket > record.Bucket;

    private async Task<string> TrySendAsync(string channel, Func<Task<bool>> send, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            var sent = await send();
            ct.ThrowIfCancellationRequested();
            return sent ? "sent" : "failed";
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning("Credential alert {Channel} failed: {ExceptionType}", channel, ex.GetType().Name);
            return "failed";
        }
    }
}

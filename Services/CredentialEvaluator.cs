using SecurityAgent.Models;

namespace SecurityAgent.Services;

internal static class CredentialEvaluator
{
    internal static IReadOnlyList<CredentialRecord> Evaluate(
        IReadOnlyList<CredentialOwner> owners, DateTimeOffset now, TimeZoneInfo zone,
        IReadOnlyList<int> thresholdsDescending, ISet<Guid> excludedAppIds, int lookAheadDays)
    {
        var today = TimeZoneInfo.ConvertTime(now, zone).Date;
        var records = new List<CredentialRecord>();
        var largestThreshold = thresholdsDescending[0];

        foreach (var owner in owners)
        {
            if (excludedAppIds.Contains(owner.AppId))
                continue;

            foreach (var credential in owner.Credentials)
            {
                var days = (TimeZoneInfo.ConvertTime(credential.EndDateTime, zone).Date - today).Days;
                var expired = credential.EndDateTime <= now;
                if (expired ? days < -30 : days > lookAheadDays)
                    continue;

                var bucket = expired ? 0 : thresholdsDescending.LastOrDefault(threshold => threshold >= days,
                    int.MaxValue);
                var hasReplacement = owner.Credentials.Any(other =>
                    other.Kind == credential.Kind && other.KeyId != credential.KeyId &&
                    other.StartDateTime <= now && other.EndDateTime > credential.EndDateTime &&
                    (other.EndDateTime - now).TotalDays > largestThreshold);

                records.Add(new CredentialRecord(owner.Type, owner.ObjectId, owner.AppId, owner.DisplayName,
                    credential.Kind, credential.KeyId, credential.DisplayName, credential.EndDateTime, days,
                    bucket, hasReplacement));
            }
        }

        return records.OrderBy(record => record.EndDateTime)
            .ThenBy(record => record.OwnerDisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(record => record.KeyId).ToArray();
    }
}

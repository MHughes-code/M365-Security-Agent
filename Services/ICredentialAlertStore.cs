namespace SecurityAgent.Services;

public sealed record StoredAlert(int LastBucket, DateTimeOffset EndDateTime);

public interface ICredentialAlertStore
{
    Task<IReadOnlyDictionary<(Guid ObjectId, Guid KeyId), StoredAlert>> GetAllAsync(CancellationToken ct);
    Task SetAsync(Guid objectId, Guid keyId, int bucket, DateTimeOffset endDateTime, CancellationToken ct);
    Task DeleteExceptAsync(IReadOnlySet<(Guid, Guid)> keep, CancellationToken ct);
}

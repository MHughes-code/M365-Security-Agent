using System.Text.Json.Serialization;

namespace SecurityAgent.Models;

public enum CredentialOwnerType { Application, ServicePrincipal }
public enum CredentialKind { Secret, Certificate }

public sealed record CredentialOwner(CredentialOwnerType Type, Guid ObjectId, Guid AppId,
    string DisplayName, IReadOnlyList<RawCredential> Credentials);

public sealed record RawCredential(CredentialKind Kind, Guid KeyId, string? DisplayName,
    DateTimeOffset? StartDateTime, DateTimeOffset EndDateTime);

public sealed record CredentialRecord(
    [property: JsonConverter(typeof(JsonStringEnumConverter))] CredentialOwnerType OwnerType,
    Guid ObjectId, Guid AppId, string OwnerDisplayName,
    [property: JsonConverter(typeof(JsonStringEnumConverter))] CredentialKind Kind,
    Guid KeyId, string? CredentialDisplayName,
    DateTimeOffset EndDateTime, int DaysRemaining, int Bucket, bool HasReplacement);

public sealed record CredentialScan(IReadOnlyList<CredentialOwner> Owners,
    int SkippedOwners, int SkippedCredentials, int ManagedIdentities);

public sealed record CredentialCheckResult(string Outcome, IReadOnlyList<CredentialRecord> Records,
    IReadOnlyList<CredentialRecord> NewAlerts, string Teams, string Email,
    int SkippedOwners, int SkippedCredentials, int ManagedIdentities);

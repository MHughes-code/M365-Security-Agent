namespace SecurityAgent.Models;

public sealed record CallerContext(
    string ObjectId,
    string DisplayName,
    string UserPrincipalName,
    string? InternalMail);

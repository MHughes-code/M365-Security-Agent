using System.Net;

namespace SecurityAgent.Services;

public sealed record DirectoryUser(string ObjectId, string? DisplayName,
    string UserPrincipalName, string? Mail, bool AccountEnabled, string UserType);

public interface ICallerDirectory
{
    Task<DirectoryUser?> GetUserAsync(Guid objectId, CancellationToken ct);
    Task<bool> IsMemberOfGroupAsync(Guid objectId, Guid groupId, CancellationToken ct);
}

public sealed class DirectoryResponseException : Exception
{
    public DirectoryResponseException(HttpStatusCode? statusCode = null)
        : base(statusCode is HttpStatusCode status ? $"{(int)status}" : "Invalid directory response.")
    {
        StatusCode = statusCode;
    }

    public HttpStatusCode? StatusCode { get; }
}

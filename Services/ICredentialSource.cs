using SecurityAgent.Models;

namespace SecurityAgent.Services;

public interface ICredentialSource
{
    Task<CredentialScan> ScanAsync(CancellationToken ct);
}

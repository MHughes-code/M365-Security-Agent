using System.Text;
using Microsoft.Extensions.Logging;

namespace SecurityAgent.Services;

public interface ITeamsNotifier
{
    Task<bool> PostAsync(string url, string payloadJson, CancellationToken ct);
}

internal sealed class TeamsNotifier(IHttpClientFactory clients, ILogger<TeamsNotifier> logger) : ITeamsNotifier
{
    internal const string ClientName = "CredentialTeams";

    public async Task<bool> PostAsync(string url, string payloadJson, CancellationToken ct)
    {
        using var client = clients.CreateClient(ClientName);
        using var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(payloadJson, Encoding.UTF8, "application/json")
        };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
            logger.LogWarning("Credential alert Teams webhook returned {Status}", (int)response.StatusCode);
        return response.IsSuccessStatusCode;
    }
}

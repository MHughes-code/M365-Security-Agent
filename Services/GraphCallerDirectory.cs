using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using SecurityAgent.Config;

namespace SecurityAgent.Services;

public sealed class GraphCallerDirectory : ICallerDirectory
{
    internal const string ClientName = "CallerDirectory";
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly Func<string, Task<string>> _getTokenAsync;
    private readonly AgentConfiguration _config;

    public GraphCallerDirectory(IHttpClientFactory httpClientFactory, TokenService tokenService, AgentConfiguration config)
        : this(httpClientFactory, tokenService.GetTokenAsync, config)
    {
    }

    internal GraphCallerDirectory(IHttpClientFactory httpClientFactory,
        Func<string, Task<string>> getTokenAsync, AgentConfiguration config)
    {
        _httpClientFactory = httpClientFactory;
        _getTokenAsync = getTokenAsync;
        _config = config;
    }

    public async Task<DirectoryUser?> GetUserAsync(Guid objectId, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"{_config.GraphBaseUrl}/users/{objectId:D}?$select=id,displayName,userPrincipalName,mail,accountEnabled,userType");
        using var response = await SendAsync(request, ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;

        using var document = await ReadResponseAsync(response, ct);
        var user = document.RootElement;
        var upn = ReadString(user, "userPrincipalName");
        var userType = ReadString(user, "userType");
        if (!Guid.TryParse(ReadString(user, "id"), out var id) || id != objectId ||
            string.IsNullOrWhiteSpace(upn) || userType is null ||
            !user.TryGetProperty("accountEnabled", out var enabled) ||
            enabled.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new DirectoryResponseException();
        }

        return new DirectoryUser(id.ToString("D"), ReadString(user, "displayName"),
            upn, ReadString(user, "mail"), enabled.GetBoolean(), userType);
    }

    public async Task<bool> IsMemberOfGroupAsync(Guid objectId, Guid groupId, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"{_config.GraphBaseUrl}/users/{objectId:D}/checkMemberGroups")
        {
            Content = JsonContent.Create(new { groupIds = new[] { groupId.ToString("D") } })
        };
        using var response = await SendAsync(request, ct);
        using var document = await ReadResponseAsync(response, ct);
        if (!document.RootElement.TryGetProperty("value", out var value) || value.ValueKind != JsonValueKind.Array)
            throw new DirectoryResponseException();

        var isMember = false;
        foreach (var element in value.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.String)
                throw new DirectoryResponseException();

            if (Guid.TryParse(element.GetString(), out var id) && id == groupId)
                isMember = true;
        }

        return isMember;
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var token = await _getTokenAsync(_config.GraphScope);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var client = _httpClientFactory.CreateClient(ClientName);
        return await client.SendAsync(request, ct);
    }

    private static async Task<JsonDocument> ReadResponseAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (!response.IsSuccessStatusCode)
            throw new DirectoryResponseException(response.StatusCode);

        JsonDocument document;
        try
        {
            using var content = await response.Content.ReadAsStreamAsync(ct);
            document = await JsonDocument.ParseAsync(content, cancellationToken: ct);
        }
        catch (JsonException)
        {
            throw new DirectoryResponseException();
        }

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            throw new DirectoryResponseException();
        }

        return document;
    }

    private static string? ReadString(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() : null;
}

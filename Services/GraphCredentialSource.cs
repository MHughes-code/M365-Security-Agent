using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using SecurityAgent.Config;
using SecurityAgent.Models;

namespace SecurityAgent.Services;

public sealed class GraphCredentialSource : ICredentialSource
{
    internal const string ClientName = "CredentialGraph";
    private const int MaxPages = 100;
    private const string Selection = "id,appId,displayName,passwordCredentials,keyCredentials";
    private readonly IHttpClientFactory _clients;
    private readonly Func<string, Task<string>> _getToken;
    private readonly AgentConfiguration _config;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;

    public GraphCredentialSource(IHttpClientFactory clients, TokenService tokens, AgentConfiguration config)
        : this(clients, tokens.GetTokenAsync, config, Task.Delay)
    {
    }

    internal GraphCredentialSource(IHttpClientFactory clients, Func<string, Task<string>> getToken,
        AgentConfiguration config, Func<TimeSpan, CancellationToken, Task> delay)
    {
        _clients = clients;
        _getToken = getToken;
        _config = config;
        _delay = delay;
    }

    public async Task<CredentialScan> ScanAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var token = await _getToken(_config.GraphScope);
        using var client = _clients.CreateClient(ClientName);
        var owners = new List<CredentialOwner>();
        var applications = await ReadCollectionAsync(client, token, owners, CredentialOwnerType.Application,
            "applications", 999, ct);
        var principals = await ReadCollectionAsync(client, token, owners, CredentialOwnerType.ServicePrincipal,
            "servicePrincipals", 100, ct);

        return new CredentialScan(owners, applications.Owners + principals.Owners,
            applications.Credentials + principals.Credentials, principals.ManagedIdentities);
    }

    private async Task<(int Owners, int Credentials, int ManagedIdentities)> ReadCollectionAsync(HttpClient client, string token,
        List<CredentialOwner> owners, CredentialOwnerType type, string collection, int pageSize, CancellationToken ct)
    {
        var baseUrl = _config.GraphBaseUrl.TrimEnd('/');
        var origin = new Uri(baseUrl);
        var isServicePrincipal = type == CredentialOwnerType.ServicePrincipal;
        var selection = isServicePrincipal ? Selection + ",servicePrincipalType" : Selection;
        var pageUri = new Uri($"{baseUrl}/{collection}?$select={selection}&$top={pageSize}");
        var skippedOwners = 0;
        var skippedCredentials = 0;
        var managedIdentities = 0;

        for (var page = 1; page <= MaxPages; page++)
        {
            using var response = await ReadPageAsync(client, token, pageUri, ct);
            using var body = await response.Content.ReadAsStreamAsync(ct);
            using var document = await ParseAsync(body, ct);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("value", out var items) ||
                items.ValueKind != JsonValueKind.Array)
                throw new DirectoryResponseException(0);

            foreach (var item in items.EnumerateArray())
            {
                if (isServicePrincipal && string.Equals(ReadName(item, "servicePrincipalType"),
                        "ManagedIdentity", StringComparison.OrdinalIgnoreCase))
                {
                    managedIdentities++;
                    continue;
                }

                if (!Guid.TryParse(ReadName(item, "id"), out var objectId) ||
                    !Guid.TryParse(ReadName(item, "appId"), out var appId))
                {
                    skippedOwners++;
                    continue;
                }

                var credentials = new List<RawCredential>();
                skippedCredentials += ReadCredentials(item, "passwordCredentials", CredentialKind.Secret, credentials);
                skippedCredentials += ReadCredentials(item, "keyCredentials", CredentialKind.Certificate, credentials);
                if (credentials.Count > 0)
                    owners.Add(new CredentialOwner(type, objectId, appId, ReadDisplayName(item) ?? "", credentials));
            }

            if (!root.TryGetProperty("@odata.nextLink", out var next))
                return (skippedOwners, skippedCredentials, managedIdentities);

            if (page == MaxPages || next.ValueKind != JsonValueKind.String ||
                !Uri.TryCreate(next.GetString(), UriKind.Absolute, out var nextUri) ||
                nextUri.Scheme != origin.Scheme || nextUri.Host != origin.Host || nextUri.Port != origin.Port ||
                nextUri.UserInfo.Length != 0 || nextUri.Fragment.Length != 0)
                throw new DirectoryResponseException(0);

            pageUri = nextUri;
        }

        throw new DirectoryResponseException(0);
    }

    private async Task<HttpResponseMessage> ReadPageAsync(HttpClient client, string token, Uri uri,
        CancellationToken ct)
    {
        using var request = CreateRequest(uri, token);
        var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            var seconds = response.Headers.RetryAfter?.Delta?.TotalSeconds ?? 10;
            response.Dispose();
            await _delay(TimeSpan.FromSeconds(Math.Clamp(seconds, 0, 60)), ct);

            using var retry = CreateRequest(uri, token);
            response = await client.SendAsync(retry, HttpCompletionOption.ResponseHeadersRead, ct);
        }

        if (response.IsSuccessStatusCode)
            return response;

        var status = response.StatusCode;
        response.Dispose();
        throw new DirectoryResponseException(status);
    }

    private static HttpRequestMessage CreateRequest(Uri uri, string token) =>
        new(HttpMethod.Get, uri) { Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) } };

    private static async Task<JsonDocument> ParseAsync(Stream stream, CancellationToken ct)
    {
        try
        {
            return await JsonDocument.ParseAsync(stream, cancellationToken: ct);
        }
        catch (JsonException)
        {
            throw new DirectoryResponseException(0);
        }
    }

    private static int ReadCredentials(JsonElement owner, string property, CredentialKind kind,
        List<RawCredential> credentials)
    {
        if (!owner.TryGetProperty(property, out var entries) || entries.ValueKind == JsonValueKind.Null)
            return 0;
        if (entries.ValueKind != JsonValueKind.Array)
            throw new DirectoryResponseException(0);

        var skipped = 0;
        foreach (var entry in entries.EnumerateArray())
        {
            if (Guid.TryParse(ReadName(entry, "keyId"), out var keyId) &&
                ReadDate(entry, "endDateTime") is { } endDate)
            {
                credentials.Add(new RawCredential(kind, keyId, ReadDisplayName(entry),
                    ReadDate(entry, "startDateTime"), endDate));
            }
            else
            {
                skipped++;
            }
        }

        return skipped;
    }

    private static string? ReadDisplayName(JsonElement element)
    {
        var name = ReadName(element, "displayName");
        if (name is not { Length: > 100 })
            return name;
        return name[..(char.IsHighSurrogate(name[99]) ? 99 : 100)];
    }

    private static string? ReadName(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value) &&
        value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static DateTimeOffset? ReadDate(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value) &&
        value.ValueKind == JsonValueKind.String && value.TryGetDateTimeOffset(out var date) ? date : null;
}

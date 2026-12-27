using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Microsoft.Extensions.Logging;
using OpenAI.Responses;
using SecurityAgent.Models;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecurityAgent.Services;

public enum PendingStatus { Absent, Expired, Available, StorageError }

public sealed record PendingRead(PendingStatus Status, PendingApproval? Approval = null, ETag ETag = default);
public sealed record ApprovalResolution(bool Approved, string ResolverName, DateTimeOffset ResolvedAtUtc);

public interface IPendingApprovalStore
{
    Task<ETag> SaveAsync(string key, PendingApproval pending, BlobRequestConditions? conditions = null,
        CancellationToken ct = default);
    Task<PendingRead> PeekAsync(string key, CancellationToken ct = default);
    Task<bool> TryClaimAsync(string key, ETag etag, CancellationToken ct = default);
    Task WriteResolutionAsync(string key, string proposalId, ApprovalResolution resolution, CancellationToken ct = default);
    Task<ApprovalResolution?> ReadResolutionAsync(string key, string? proposalId, CancellationToken ct = default);
}

internal static class ApprovalStorageKey
{
    internal static string Teams(string conversationId) => Make("teams", conversationId);
    internal static string Http(string conversationId) => Make("http", conversationId);

    private static string Make(string channel, string conversationId) =>
        channel + "/" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(conversationId)));
}

internal sealed class BlobPendingApprovalStore(BlobServiceClient service, ILogger<BlobPendingApprovalStore> logger)
    : IPendingApprovalStore
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(60);
    private static readonly JsonSerializerOptions Json = CreateJson();
    private readonly BlobContainerClient _container = service.GetBlobContainerClient("agent-state");
    private volatile bool _containerReady;

    public async Task<ETag> SaveAsync(string key, PendingApproval pending, BlobRequestConditions? conditions = null,
        CancellationToken ct = default)
    {
        if (!_containerReady)
        {
            await _container.CreateIfNotExistsAsync(cancellationToken: ct);
            _containerReady = true;
        }

        var response = await PendingBlob(key).UploadAsync(BinaryData.FromObjectAsJson(pending, Json),
            new BlobUploadOptions { Conditions = conditions, HttpHeaders = new() { ContentType = "application/json" } }, ct);
        return response.Value.ETag;
    }

    public async Task<PendingRead> PeekAsync(string key, CancellationToken ct = default)
    {
        try
        {
            var download = (await PendingBlob(key).DownloadContentAsync(ct)).Value;
            using var document = JsonDocument.Parse(download.Content.ToMemory());
            var root = document.RootElement;
            if (!root.TryGetProperty("historyVersion", out var version) || version.ValueKind != JsonValueKind.Number ||
                !version.TryGetInt32(out var number) || number != PendingApproval.CurrentHistoryVersion)
            {
                await TryClaimAsync(key, download.Details.ETag, ct);
                return new(PendingStatus.Expired);
            }

            if (!root.TryGetProperty("history", out var history) || history.ValueKind != JsonValueKind.Array)
                throw new JsonException("Missing response history.");

            var pending = root.Deserialize<PendingApproval>(Json) ?? throw new JsonException();
            if (DateTimeOffset.UtcNow - pending.CreatedAtUtc > Lifetime)
            {
                await TryClaimAsync(key, download.Details.ETag, ct);
                return new(PendingStatus.Expired);
            }
            return new(PendingStatus.Available, pending, download.Details.ETag);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return new(PendingStatus.Absent);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Pending approval read failed: {ExceptionType}", ex.GetType().Name);
            return new(PendingStatus.StorageError);
        }
    }

    public Task<bool> TryClaimAsync(string key, ETag etag, CancellationToken ct = default)
    {
        if (etag == default || etag == ETag.All)
            throw new ArgumentException("A specific blob version is required to claim an approval.", nameof(etag));

        return DeleteAsync(PendingBlob(key), etag, ct);
    }

    public async Task WriteResolutionAsync(string key, string proposalId, ApprovalResolution resolution,
        CancellationToken ct = default)
    {
        try
        {
            await ResolutionBlob(key, proposalId).UploadAsync(BinaryData.FromObjectAsJson(resolution, Json), ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Approval resolution save failed: {ExceptionType}", ex.GetType().Name);
        }
    }

    public async Task<ApprovalResolution?> ReadResolutionAsync(string key, string? proposalId, CancellationToken ct = default)
    {
        if (proposalId is not null && !Guid.TryParseExact(proposalId, "N", out _))
            return null;

        try
        {
            if (proposalId is not null)
                return await ReadMarkerAsync(ResolutionBlob(key, proposalId), ct);

            ApprovalResolution? latest = null;
            await foreach (var item in _container.GetBlobsAsync(BlobTraits.None, BlobStates.None, prefix: key + "/resolved/", cancellationToken: ct))
            {
                if (item.Properties.LastModified is { } lastModified && DateTimeOffset.UtcNow - lastModified > Lifetime)
                    continue;

                var marker = await ReadMarkerAsync(_container.GetBlobClient(item.Name), ct);
                if (marker is not null && (latest is null || marker.ResolvedAtUtc > latest.ResolvedAtUtc))
                    latest = marker;
            }
            return latest;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Approval resolution read failed: {ExceptionType}", ex.GetType().Name);
            return null;
        }
    }

    private async Task<ApprovalResolution?> ReadMarkerAsync(BlobClient blob, CancellationToken ct)
    {
        var download = (await blob.DownloadContentAsync(ct)).Value;
        var resolution = download.Content.ToObjectFromJson<ApprovalResolution>(Json) ?? throw new JsonException();
        if (DateTimeOffset.UtcNow - resolution.ResolvedAtUtc <= Lifetime)
            return resolution;

        await DeleteAsync(blob, download.Details.ETag, ct);
        return null;
    }

    private async Task<bool> DeleteAsync(BlobClient blob, ETag etag, CancellationToken ct)
    {
        try
        {
            await blob.DeleteAsync(conditions: new BlobRequestConditions { IfMatch = etag }, cancellationToken: ct);
            return true;
        }
        catch (RequestFailedException ex) when (ex.Status is 404 or 412)
        {
            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Pending approval delete failed: {ExceptionType}", ex.GetType().Name);
            return false;
        }
    }

    private BlobClient PendingBlob(string key) => _container.GetBlobClient(key + "/pending.json");

    private BlobClient ResolutionBlob(string key, string proposalId) =>
        _container.GetBlobClient(key + "/resolved/" + proposalId + ".json");

    private static JsonSerializerOptions CreateJson()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
        options.Converters.Add(new HistoryConverter());
        return options;
    }

#pragma warning disable OPENAI001
    private sealed class HistoryConverter : JsonConverter<IList<ResponseItem>>
    {
        public override IList<ResponseItem> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            using var document = JsonDocument.ParseValue(ref reader);
            return ChatHistorySerializer.Read(document.RootElement);
        }

        public override void Write(Utf8JsonWriter writer, IList<ResponseItem> value, JsonSerializerOptions options) =>
            ChatHistorySerializer.Write(writer, value);
    }
#pragma warning restore OPENAI001
}

using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using SecurityAgent.Config;
using System.Text.Json;

namespace SecurityAgent.Services;

public sealed record ConversationTurn(string Question, string Answer, DateTimeOffset AskedAtUtc);
public sealed record ConversationMemory(Guid Generation, IReadOnlyList<ConversationTurn> Turns);

public interface IConversationMemoryStore
{
    Task<ConversationMemory> LoadAsync(string key, CancellationToken ct = default);
    Task AppendAsync(string key, Guid generation, ConversationTurn turn, CancellationToken ct = default);
    Task ClearAsync(string key, CancellationToken ct = default);
}

internal sealed class BlobConversationMemoryStore(BlobServiceClient service, OrganizationProfile profile, TimeProvider clock)
    : IConversationMemoryStore
{
    private const int Version = 1;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly BlobContainerClient _container = service.GetBlobContainerClient("agent-state");
    private volatile bool _containerReady;

    public async Task<ConversationMemory> LoadAsync(string key, CancellationToken ct = default)
    {
        var blob = MemoryBlob(key);
        for (var attempt = 0; ; attempt++)
        {
            var download = await DownloadAsync(blob, ct);
            if (download is null)
                return new(Guid.Empty, []);

            var document = ReadDocument(download);
            var now = clock.GetUtcNow();
            if (!IsIdle(document, now))
                return new(document.Generation!.Value, Trim(document.Turns!));

            var empty = EmptyDocument(now);
            try
            {
                await WriteAsync(blob, download.Details.ETag, empty, ct);
                return new(empty.Generation!.Value, []);
            }
            catch (RequestFailedException ex) when (attempt == 0 && IsConflict(ex))
            {
                // Reload in case a newer turn or a reset replaced the idle document.
            }
        }
    }

    public Task AppendAsync(string key, Guid generation, ConversationTurn turn, CancellationToken ct = default) =>
        UpdateAsync(key, (download, now) =>
        {
            var current = download is null ? null : ReadDocument(download);
            if ((current?.Generation ?? Guid.Empty) != generation)
                return null;

            var turns = current is not null && !IsIdle(current, now) ? current.Turns! : [];
            return new MemoryDocument(Version, generation, now, Trim(turns.Append(turn)));
        }, ct);

    public Task ClearAsync(string key, CancellationToken ct = default) =>
        UpdateAsync(key, (_, now) => EmptyDocument(now), ct);

    private async Task UpdateAsync(string key, Func<BlobDownloadResult?, DateTimeOffset, MemoryDocument?> update,
        CancellationToken ct)
    {
        var blob = MemoryBlob(key);
        for (var attempt = 0; ; attempt++)
        {
            var download = await DownloadAsync(blob, ct);
            var document = update(download, clock.GetUtcNow());
            if (document is null)
                return;

            try
            {
                await WriteAsync(blob, download?.Details.ETag, document, ct);
                return;
            }
            catch (RequestFailedException ex) when (attempt == 0 && IsConflict(ex))
            {
                // Re-evaluate the update against the generation and ETag now in storage.
            }
        }
    }

    private List<ConversationTurn> Trim(IEnumerable<ConversationTurn> turns)
    {
        var kept = turns.OrderBy(turn => turn.AskedAtUtc)
            .TakeLast(profile.ConversationMemoryTurns)
            .Select(turn => new ConversationTurn(
                Clip(turn.Question, 4_000, "\n[…question shortened]"),
                Clip(turn.Answer, 8_000, "\n[…answer shortened]"), turn.AskedAtUtc))
            .ToList();
        var chars = kept.Sum(turn => turn.Question.Length + turn.Answer.Length);
        var first = 0;
        while (chars > profile.ConversationMemoryMaxChars)
        {
            chars -= kept[first].Question.Length + kept[first].Answer.Length;
            first++;
        }
        kept.RemoveRange(0, first);
        return kept;
    }

    private static string Clip(string text, int limit, string marker)
    {
        if (text.Length <= limit)
            return text;
        var length = limit - marker.Length;
        if (char.IsHighSurrogate(text[length - 1]))
            length--;
        return text[..length] + marker;
    }

    private bool IsIdle(MemoryDocument document, DateTimeOffset now) =>
        document.Turns!.Count > 0 && now - document.UpdatedAtUtc > TimeSpan.FromMinutes(profile.ConversationMemoryIdleMinutes);

    private static MemoryDocument EmptyDocument(DateTimeOffset now) => new(Version, Guid.NewGuid(), now, []);

    private static MemoryDocument ReadDocument(BlobDownloadResult download)
    {
        var document = download.Content.ToObjectFromJson<MemoryDocument>(Json);
        if (document is null || document.Version != Version || document.Generation is null ||
            document.UpdatedAtUtc == default || document.Turns is null ||
            document.Turns.Any(turn => turn is null || turn.Question is null || turn.Answer is null || turn.AskedAtUtc == default))
            throw new JsonException("Invalid conversation memory document.");

        return document;
    }

    private BlobClient MemoryBlob(string key) => _container.GetBlobClient(key + "/memory.json");

    private static async Task<BlobDownloadResult?> DownloadAsync(BlobClient blob, CancellationToken ct)
    {
        try
        {
            return (await blob.DownloadContentAsync(ct)).Value;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
    }

    private async Task WriteAsync(BlobClient blob, ETag? etag, MemoryDocument document, CancellationToken ct)
    {
        if (!_containerReady)
        {
            await _container.CreateIfNotExistsAsync(cancellationToken: ct);
            _containerReady = true;
        }

        var conditions = etag.HasValue
            ? new BlobRequestConditions { IfMatch = etag.Value }
            : new BlobRequestConditions { IfNoneMatch = ETag.All };
        await blob.UploadAsync(BinaryData.FromObjectAsJson(document, Json),
            new BlobUploadOptions { Conditions = conditions, HttpHeaders = new() { ContentType = "application/json" } }, ct);
    }

    private static bool IsConflict(RequestFailedException ex) => ex.Status is 404 or 409 or 412;

    private sealed record MemoryDocument(int Version, Guid? Generation, DateTimeOffset UpdatedAtUtc,
        List<ConversationTurn>? Turns);
}

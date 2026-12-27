using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Microsoft.Extensions.Logging.Abstractions;
using OpenAI.Responses;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;
using System.Text.Json;
using Xunit;

namespace SecurityAgent.Tests;

public class BlobPendingApprovalStoreTests
{
    private const string Key = "teams/test-key";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RoundTripsHistoryAndClaimsOnce()
    {
        var store = Create(new FakeBlob());
        var pending = Proposal();
        pending.Question = "Test question";
        pending.AskedAtUtc = pending.CreatedAtUtc.AddMinutes(-1);
        pending.MemoryGeneration = Guid.NewGuid();
#pragma warning disable OPENAI001
        pending.History.Add(ResponseItem.CreateUserMessageItem("Test question"));
        var etag = await store.SaveAsync(Key, pending, ct: Ct);
        var read = await store.PeekAsync(Key, Ct);
        Assert.Equal(PendingStatus.Available, read.Status);
        Assert.Equal(etag, read.ETag);
        Assert.Equal(pending.ProposalId, read.Approval!.ProposalId);
        var message = Assert.IsAssignableFrom<MessageResponseItem>(Assert.Single(read.Approval.History));
        Assert.Equal("Test question", Assert.Single(message.Content).Text);
#pragma warning restore OPENAI001
        Assert.Equal(pending.Question, read.Approval.Question);
        Assert.Equal(pending.AskedAtUtc, read.Approval.AskedAtUtc);
        Assert.Equal(pending.MemoryGeneration, read.Approval.MemoryGeneration);
        Assert.True(await store.TryClaimAsync(Key, read.ETag, Ct));
        Assert.False(await store.TryClaimAsync(Key, read.ETag, Ct));
        Assert.Equal(PendingStatus.Absent, (await store.PeekAsync(Key, Ct)).Status);
    }

    [Theory]
    [InlineData("""{"history":[{"Role":"user","Content":"Old question"}]}""")]
    [InlineData("""{"historyVersion":1,"history":"old"}""")]
    [InlineData("""{"historyVersion":null,"history":"old"}""")]
    public async Task LegacyHistoryExpiresBeforeItsHistoryIsParsed(string content)
    {
        var blob = new FakeBlob();
        blob.Seed(content);
        var store = Create(blob);
        Assert.Equal(PendingStatus.Expired, (await store.PeekAsync(Key, Ct)).Status);
        Assert.Equal(PendingStatus.Absent, (await store.PeekAsync(Key, Ct)).Status);
    }

    [Fact]
    public async Task MalformedCurrentHistoryReturnsStorageError()
    {
        var blob = new FakeBlob();
        blob.Seed("""{"historyVersion":2,"history":"invalid"}""");
        Assert.Equal(PendingStatus.StorageError, (await Create(blob).PeekAsync(Key, Ct)).Status);
    }

    [Fact]
    public async Task CurrentHistoryWithoutATargetDefaultsToAdvancedHunting()
    {
        var blob = new FakeBlob();
        var now = Proposal().CreatedAtUtc;
        blob.Seed($$"""{"historyVersion":2,"history":[],"createdAtUtc":"{{now:O}}"}""");
        var read = await Create(blob).PeekAsync(Key, Ct);
        Assert.Equal(PendingStatus.Available, read.Status);
        Assert.Equal(PendingApproval.HuntingTarget, read.Approval!.Target);
    }

    [Fact]
    public async Task LongTermApprovalRoundTripsMetadata()
    {
        var store = Create(new FakeBlob());
        var pending = Proposal();
        pending.Target = PendingApproval.LongTermTarget;
        pending.Table = "AuditLogs";
        pending.WorkspaceId = Guid.NewGuid();
        pending.WindowStartUtc = pending.CreatedAtUtc.AddDays(-10);
        pending.WindowEndUtc = pending.CreatedAtUtc.AddDays(-3);
        pending.EstimatedScanGb = 2.3m;
        pending.IsDataLake = true;
        await store.SaveAsync(Key, pending, ct: Ct);
        var saved = (await store.PeekAsync(Key, Ct)).Approval!;
        Assert.Equal(2, saved.HistoryVersion);
        Assert.Equal(pending.Target, saved.Target);
        Assert.Equal(pending.Table, saved.Table);
        Assert.Equal(pending.WorkspaceId, saved.WorkspaceId);
        Assert.Equal(pending.WindowStartUtc, saved.WindowStartUtc);
        Assert.Equal(pending.WindowEndUtc, saved.WindowEndUtc);
        Assert.Equal(pending.EstimatedScanGb, saved.EstimatedScanGb);
        Assert.Equal(pending.IsDataLake, saved.IsDataLake);
    }

    [Fact]
    public async Task ConversationMemoryOrdersAndTrimsTurnsOnAppendAndLoad()
    {
        var blob = new FakeBlob();
        var clock = new MemoryClock();
        var store = CreateMemory(blob, clock, turns: 2);
        var original = await store.LoadAsync(Key, Ct);
        Assert.Empty(original.Turns);
        var first = new ConversationTurn("First", "Answer one", clock.Now.AddMinutes(-2));
        var second = new ConversationTurn("Second", "Answer two", clock.Now);
        var third = new ConversationTurn("Third", "Answer three", clock.Now);

        await store.AppendAsync(Key, original.Generation, second, Ct);
        await store.AppendAsync(Key, original.Generation, first, Ct);
        await store.AppendAsync(Key, original.Generation, third, Ct);

        Assert.Equal([second, third], (await store.LoadAsync(Key, Ct)).Turns);
        var smaller = CreateMemory(blob, clock, turns: 1);
        Assert.Equal(third, Assert.Single((await smaller.LoadAsync(Key, Ct)).Turns));
    }

    [Fact]
    public async Task ConversationMemoryClipsFieldsAndKeepsNewestAtMinimumBudget()
    {
        var blob = new FakeBlob();
        var clock = new MemoryClock();
        var store = CreateMemory(blob, clock, chars: 12_000);
        var snapshot = await store.LoadAsync(Key, Ct);
        await store.AppendAsync(Key, snapshot.Generation, new("Old", "Answer", clock.Now.AddMinutes(-1)), Ct);
        await store.AppendAsync(Key, snapshot.Generation, new(new string('q', 4_001), new string('a', 8_001), clock.Now), Ct);
        var newest = Assert.Single((await store.LoadAsync(Key, Ct)).Turns);
        Assert.Equal(4_000, newest.Question.Length);
        Assert.Equal(8_000, newest.Answer.Length);
        Assert.EndsWith("\n[…question shortened]", newest.Question);
        Assert.EndsWith("\n[…answer shortened]", newest.Answer);
    }

    [Fact]
    public async Task IdleMemoryRewritesTheBlobAndChangesItsGeneration()
    {
        var blob = new FakeBlob();
        var clock = new MemoryClock();
        var store = CreateMemory(blob, clock, idleMinutes: 10);
        var initial = await store.LoadAsync(Key, Ct);
        await store.AppendAsync(Key, initial.Generation, new("Old", "Answer", clock.Now.AddMinutes(-30)), Ct);
        clock.Now = clock.Now.AddMinutes(10);
        Assert.Single((await store.LoadAsync(Key, Ct)).Turns);
        clock.Now = clock.Now.AddSeconds(1);

        var expired = await store.LoadAsync(Key, Ct);
        Assert.Empty(expired.Turns);
        Assert.NotEqual(initial.Generation, expired.Generation);
        using var stored = JsonDocument.Parse(blob.Content!.ToMemory());
        Assert.Equal(1, stored.RootElement.GetProperty("version").GetInt32());
        Assert.Empty(stored.RootElement.GetProperty("turns").EnumerateArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AppendRetriesOnceAndCannotRestoreMemoryAcrossReset(bool reset)
    {
        var blob = new FakeBlob();
        var clock = new MemoryClock();
        var store = CreateMemory(blob, clock);
        var initial = await store.LoadAsync(Key, Ct);
        var first = new ConversationTurn("First", "Answer one", clock.Now);
        var concurrent = new ConversationTurn("Concurrent", "Answer two", clock.Now);
        blob.BeforeUpload = () => reset ? store.ClearAsync(Key, Ct) : store.AppendAsync(Key, initial.Generation, concurrent, Ct);

        await store.AppendAsync(Key, initial.Generation, first, Ct);

        var result = await store.LoadAsync(Key, Ct);
        if (reset)
        {
            Assert.NotEqual(initial.Generation, result.Generation);
            Assert.Empty(result.Turns);
            Assert.Equal(2, blob.UploadAttempts);
        }
        else
        {
            Assert.Equal([concurrent, first], result.Turns);
            Assert.Equal(3, blob.UploadAttempts);
        }
    }

    [Fact]
    public async Task AppendStopsAfterTheSecondConflict()
    {
        var blob = new FakeBlob { RejectUploads = true };
        var clock = new MemoryClock();
        var store = CreateMemory(blob, clock);
        await Assert.ThrowsAsync<RequestFailedException>(() => store.AppendAsync(Key, Guid.Empty, new("Question", "Answer", clock.Now), Ct));
        Assert.Equal(2, blob.UploadAttempts);
    }

    [Theory]
    [InlineData("invalid JSON")]
    [InlineData("""{"version":2,"generation":"00000000-0000-0000-0000-000000000000","updatedAtUtc":"2026-01-01T00:00:00Z","turns":[]}""")]
    public async Task InvalidMemoryCanBeReset(string content)
    {
        var blob = new FakeBlob();
        blob.Seed(content);
        var store = CreateMemory(blob, new MemoryClock());
        await Assert.ThrowsAsync<JsonException>(() => store.LoadAsync(Key, Ct));
        await store.ClearAsync(Key, Ct);
        Assert.Empty((await store.LoadAsync(Key, Ct)).Turns);
    }

    [Fact]
    public async Task ReplacementSurvivesOldClaimAndConditionalContinuationSave()
    {
        var store = Create(new FakeBlob());
        var first = await store.SaveAsync(Key, Proposal(), ct: Ct);
        var replacement = Proposal();
        await store.SaveAsync(Key, replacement, ct: Ct);

        Assert.False(await store.TryClaimAsync(Key, first, Ct));
        await Assert.ThrowsAsync<RequestFailedException>(() => store.SaveAsync(Key, Proposal(),
            new BlobRequestConditions { IfNoneMatch = ETag.All }, Ct));
        Assert.Equal(replacement.ProposalId, (await store.PeekAsync(Key, Ct)).Approval!.ProposalId);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ExpiryDeletesOnlyTheVersionRead(bool replaceBeforeDelete)
    {
        var blob = new FakeBlob();
        var store = Create(blob);
        var expired = Proposal();
        expired.CreatedAtUtc = DateTimeOffset.UtcNow.AddHours(-2);
        await store.SaveAsync(Key, expired, ct: Ct);
        var fresh = Proposal();
        if (replaceBeforeDelete)
            blob.BeforeDelete = () => store.SaveAsync(Key, fresh, ct: Ct);

        Assert.Equal(PendingStatus.Expired, (await store.PeekAsync(Key, Ct)).Status);
        var remaining = await store.PeekAsync(Key, Ct);
        Assert.Equal(replaceBeforeDelete ? fresh.ProposalId : null, remaining.Approval?.ProposalId);
    }

    [Fact]
    public async Task SaveFailureThrowsAndReadFailureIsDistinct()
    {
        var store = Create(new FakeBlob { Failed = true });
        await Assert.ThrowsAsync<RequestFailedException>(() => store.SaveAsync(Key, Proposal(), ct: Ct));
        Assert.Equal(PendingStatus.StorageError, (await store.PeekAsync(Key, Ct)).Status);
    }

    internal static PendingApproval Proposal() => new()
    {
        ProposalId = Guid.NewGuid().ToString("N"),
        ConversationId = "test-conversation",
        Kql = "print 1",
        CreatedAtUtc = DateTimeOffset.UtcNow
    };

    private static BlobPendingApprovalStore Create(FakeBlob blob) =>
        new(new FakeBlobService(blob), NullLogger<BlobPendingApprovalStore>.Instance);

    private static BlobConversationMemoryStore CreateMemory(FakeBlob blob, MemoryClock clock, int turns = 10,
        int chars = 40_000, int idleMinutes = 720) => new(new FakeBlobService(blob), new OrganizationProfile(new AgentConfiguration
        {
            ConversationMemoryTurns = turns, ConversationMemoryMaxChars = chars, ConversationMemoryIdleMinutes = idleMinutes
        }, NullLogger<OrganizationProfile>.Instance), clock);

    private sealed class MemoryClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class FakeBlobService(FakeBlob blob) : BlobServiceClient
    {
        public override BlobContainerClient GetBlobContainerClient(string name) => new FakeContainer(blob);
    }

    private sealed class FakeContainer(FakeBlob blob) : BlobContainerClient
    {
        public override BlobClient GetBlobClient(string name) => blob;

        public override Task<Response<BlobContainerInfo>> CreateIfNotExistsAsync(PublicAccessType accessType,
            IDictionary<string, string> metadata, BlobContainerEncryptionScopeOptions encryptionScopeOptions,
            CancellationToken cancellationToken) => Task.FromResult<Response<BlobContainerInfo>>(null!);
    }

    private sealed class FakeBlob : BlobClient
    {
        private BinaryData? _content;
        private int _version;
        private ETag Tag => new(_version.ToString());

        public Func<Task>? BeforeDelete { get; set; }
        public Func<Task>? BeforeUpload { get; set; }
        public bool Failed { get; init; }
        public bool RejectUploads { get; init; }
        public BinaryData? Content => _content;
        public int UploadAttempts { get; private set; }

        public void Seed(string content)
        {
            _content = BinaryData.FromString(content);
            _version++;
        }

        public override async Task<Response<BlobContentInfo>> UploadAsync(BinaryData content, BlobUploadOptions options,
            CancellationToken cancellationToken)
        {
            UploadAttempts++;
            if (BeforeUpload is { } concurrent)
            {
                BeforeUpload = null;
                await concurrent();
            }
            if (Failed)
                throw new RequestFailedException(503, "Unavailable");
            if (RejectUploads || (_content is not null && options.Conditions?.IfNoneMatch == ETag.All) ||
                (options.Conditions?.IfMatch is { } tag && (_content is null || tag != Tag)))
                throw new RequestFailedException(412, "Version changed");

            _content = content;
            _version++;
            return Response.FromValue(BlobsModelFactory.BlobContentInfo(eTag: Tag), null!);
        }

        public override Task<Response<BlobDownloadResult>> DownloadContentAsync(CancellationToken cancellationToken)
        {
            if (Failed)
                throw new RequestFailedException(503, "Unavailable");
            if (_content is null)
                throw new RequestFailedException(404, "Absent");

            var details = BlobsModelFactory.BlobDownloadDetails(eTag: Tag);
            return Task.FromResult(Response.FromValue(BlobsModelFactory.BlobDownloadResult(_content, details), null!));
        }

        public override async Task<Response> DeleteAsync(DeleteSnapshotsOption snapshotsOption,
            BlobRequestConditions conditions, CancellationToken cancellationToken)
        {
            if (BeforeDelete is { } replace)
            {
                BeforeDelete = null;
                await replace();
            }
            if (_content is null)
                throw new RequestFailedException(404, "Absent");
            if (conditions.IfMatch != Tag)
                throw new RequestFailedException(412, "Version changed");

            _content = null;
            return null!;
        }
    }
}

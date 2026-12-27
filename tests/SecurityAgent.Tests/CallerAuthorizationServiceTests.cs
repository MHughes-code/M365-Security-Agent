using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Internal;
using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;
using Xunit;

namespace SecurityAgent.Tests;

public sealed class CallerAuthorizationServiceTests : IDisposable
{
    private static readonly Guid UserId = Guid.Parse("10000000-0000-0000-0000-00000000000a");
    private static readonly Guid TenantId = Guid.Parse("20000000-0000-0000-0000-000000000002");
    private static readonly Guid GroupId = Guid.Parse("30000000-0000-0000-0000-000000000003");
    private static readonly DirectoryUser Member = new(UserId.ToString("D"), " Example User ",
        "user@example.com", null, true, "Member");

    private readonly TestClock _clock = new();
    private readonly FakeDirectory _directory = new();
    private readonly MemoryCache _cache;

    public CallerAuthorizationServiceTests() => _cache = new MemoryCache(new MemoryCacheOptions { Clock = _clock });

    public void Dispose() => _cache.Dispose();

    [Theory]
    [InlineData("", false)]
    [InlineData("", true)]
    [InlineData("invalid", true)]
    public async Task UnconfiguredAccessOrTenantRefusesWithoutDirectoryCall(string tenant, bool listUser)
    {
        var service = Create(tenant: listUser ? tenant : TenantId.ToString("D"),
            ids: listUser ? UserId.ToString("D") : "");

        Assert.Equal(CallerDecision.NotConfigured, (await AuthorizeAsync(service)).Decision);
        Assert.Equal(0, _directory.UserCalls);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    [InlineData("invalid")]
    [InlineData("20000000-0000-0000-0000-000000000009")]
    public async Task InvalidOrWrongActivityTenantRefusesWithoutDirectoryCall(string? tenant)
    {
        var result = await Create().AuthorizeAsync(UserId.ToString("D"), tenant, TestContext.Current.CancellationToken);

        Assert.Equal(CallerDecision.WrongTenant, result.Decision);
        Assert.Equal(0, _directory.UserCalls);
    }

    [Fact]
    public async Task InvalidUserIdRefusesWithoutDirectoryCall()
    {
        var result = await Create().AuthorizeAsync("invalid", TenantId.ToString("D"), TestContext.Current.CancellationToken);

        Assert.Equal(CallerDecision.UnknownUser, result.Decision);
        Assert.Equal(0, _directory.UserCalls);
    }

    [Theory]
    [InlineData(null, false, CallerDecision.UnknownUser)]
    [InlineData("Member", false, CallerDecision.Disabled)]
    [InlineData("Guest", true, CallerDecision.Guest)]
    public async Task DirectoryMustReturnAnEnabledMember(string? userType, bool enabled, CallerDecision expected)
    {
        _directory.User = userType is null ? null : Member with { AccountEnabled = enabled, UserType = userType };

        var result = await AuthorizeAsync(Create(group: GroupId.ToString("D")));

        Assert.Equal(expected, result.Decision);
        Assert.Null(result.Caller);
        Assert.Equal(0, _directory.GroupCalls);
    }

    [Fact]
    public async Task ListedUserMatchesDifferentGuidFormsAndSkipsGroupLookup()
    {
        var service = Create(ids: $"invalid; {UserId:B}, another-invalid", group: GroupId.ToString("D"));

        var result = await service.AuthorizeAsync(UserId.ToString("B").ToUpperInvariant(), TenantId.ToString("N"),
            TestContext.Current.CancellationToken);

        Assert.Equal(CallerDecision.Allowed, result.Decision);
        var caller = Assert.IsType<CallerContext>(result.Caller);
        Assert.Equal(UserId.ToString("D"), caller.ObjectId);
        Assert.Equal("Example User", caller.DisplayName);
        Assert.Equal("user@example.com", caller.UserPrincipalName);
        Assert.Equal(0, _directory.GroupCalls);
    }

    [Theory]
    [InlineData(true, CallerDecision.Allowed)]
    [InlineData(false, CallerDecision.NotAuthorized)]
    public async Task GroupLookupDeterminesAccessForUnlistedMembers(bool member, CallerDecision expected)
    {
        _directory.IsMember = member;

        Assert.Equal(expected, (await AuthorizeAsync(Create(ids: "", group: GroupId.ToString("D")))).Decision);
        Assert.Equal(1, _directory.GroupCalls);
        Assert.Equal(GroupId, _directory.CheckedGroup);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DirectoryFailureIsNotCached(bool failGroupCheck)
    {
        var service = Create(ids: failGroupCheck ? "" : null, group: GroupId.ToString("D"));
        _directory.LookupFails = !failGroupCheck;
        _directory.GroupFails = failGroupCheck;
        Assert.Equal(CallerDecision.CheckFailed, (await AuthorizeAsync(service)).Decision);

        _directory.LookupFails = _directory.GroupFails = false;
        _directory.IsMember = true;
        Assert.Equal(CallerDecision.Allowed, (await AuthorizeAsync(service)).Decision);
        Assert.Equal(2, _directory.UserCalls);
    }

    [Fact]
    public async Task CancellationDuringDirectoryCheckRethrowsAndIsNotCached()
    {
        using var source = new CancellationTokenSource();
        _directory.CancelLookup = source.Cancel;
        var service = Create();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            service.AuthorizeAsync(UserId.ToString("D"), TenantId.ToString("D"), source.Token));

        _directory.CancelLookup = null;
        Assert.Equal(CallerDecision.Allowed, (await AuthorizeAsync(service)).Decision);
        Assert.Equal(2, _directory.UserCalls);
    }

    [Fact]
    public async Task AllowIsCachedAcrossGuidFormsAndTenantCheckStillRuns()
    {
        var service = Create();
        Assert.Equal(CallerDecision.Allowed, (await AuthorizeAsync(service)).Decision);
        _clock.UtcNow += TimeSpan.FromMinutes(9);

        var ct = TestContext.Current.CancellationToken;
        var cached = await service.AuthorizeAsync(UserId.ToString("B"), TenantId.ToString("D"), ct);
        var wrongTenant = await service.AuthorizeAsync(UserId.ToString("D"), Guid.Empty.ToString("D"), ct);

        Assert.Equal(CallerDecision.Allowed, cached.Decision);
        Assert.Equal(CallerDecision.WrongTenant, wrongTenant.Decision);
        Assert.Equal(1, _directory.UserCalls);

        _clock.UtcNow += TimeSpan.FromMinutes(1);
        Assert.Equal(CallerDecision.Allowed, (await AuthorizeAsync(service)).Decision);
        Assert.Equal(2, _directory.UserCalls);
    }

    [Fact]
    public async Task DenialIsRecheckedAfterOneMinuteEvenAfterACacheHit()
    {
        var service = Create(ids: "", group: GroupId.ToString("D"));
        Assert.Equal(CallerDecision.NotAuthorized, (await AuthorizeAsync(service)).Decision);
        _directory.IsMember = true;

        _clock.UtcNow += TimeSpan.FromSeconds(59);
        Assert.Equal(CallerDecision.NotAuthorized, (await AuthorizeAsync(service)).Decision);
        Assert.Equal(1, _directory.UserCalls);

        _clock.UtcNow += TimeSpan.FromSeconds(1);
        Assert.Equal(CallerDecision.Allowed, (await AuthorizeAsync(service)).Decision);
        Assert.Equal(2, _directory.UserCalls);
    }

    [Theory]
    [InlineData(" mail@example.com ", "upn@example.net", "mail@example.com")]
    [InlineData("mail@example.net", "upn@example.com", "upn@example.com")]
    [InlineData(null, "upn@example.net", null)]
    public async Task MailSelectionAndDisplayNameFallback(string? mail, string upn, string? expectedMail)
    {
        _directory.User = Member with { DisplayName = "  ", Mail = mail, UserPrincipalName = upn };

        var result = await AuthorizeAsync(Create());

        Assert.Equal(CallerDecision.Allowed, result.Decision);
        Assert.Equal(upn, result.Caller?.DisplayName);
        Assert.Equal(expectedMail, result.Caller?.InternalMail);
    }

    private CallerAuthorizationService Create(string? ids = null, string group = "", string? tenant = null)
    {
        var config = new AgentConfiguration
        {
            AuthorizedUserObjectIds = ids ?? UserId.ToString("D"),
            AuthorizedGroupId = group,
            TenantId = tenant ?? TenantId.ToString("D"),
            OrganizationDomain = "example.com"
        };
        var profile = new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance);
        return new(config, profile, _directory, _cache, NullLogger<CallerAuthorizationService>.Instance);
    }

    private static Task<CallerAuthorizationResult> AuthorizeAsync(CallerAuthorizationService service) =>
        service.AuthorizeAsync(UserId.ToString("D"), TenantId.ToString("D"), TestContext.Current.CancellationToken);

    private sealed class TestClock : ISystemClock
    {
        public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UtcNow;
    }

    private sealed class FakeDirectory : ICallerDirectory
    {
        public DirectoryUser? User { get; set; } = Member;
        public bool IsMember { get; set; }
        public bool LookupFails { get; set; }
        public bool GroupFails { get; set; }
        public Action? CancelLookup { get; set; }
        public int UserCalls { get; private set; }
        public int GroupCalls { get; private set; }
        public Guid CheckedGroup { get; private set; }

        public Task<DirectoryUser?> GetUserAsync(Guid objectId, CancellationToken ct)
        {
            UserCalls++;
            CancelLookup?.Invoke();
            ct.ThrowIfCancellationRequested();
            if (LookupFails)
                throw new InvalidOperationException();
            return Task.FromResult(User);
        }

        public Task<bool> IsMemberOfGroupAsync(Guid objectId, Guid groupId, CancellationToken ct)
        {
            GroupCalls++;
            CheckedGroup = groupId;
            if (GroupFails)
                throw new InvalidOperationException();
            return Task.FromResult(IsMember);
        }
    }
}

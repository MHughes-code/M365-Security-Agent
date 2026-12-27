using Microsoft.Extensions.Logging.Abstractions;
using SecurityAgent.Config;
using SecurityAgent.Models;
using SecurityAgent.Services;

using Xunit;

namespace SecurityAgent.Tests;

public class CredentialEvaluatorTests
{
    private static readonly DateTimeOffset Now = new(2026, 3, 8, 16, 0, 0, TimeSpan.Zero);
    private static readonly TimeZoneInfo Zone = TimeZoneInfo.FindSystemTimeZoneById("America/New_York");

    [Theory]
    [InlineData(31, int.MaxValue)]
    [InlineData(30, 30)]
    [InlineData(14, 14)]
    [InlineData(8, 14)]
    [InlineData(7, 7)]
    [InlineData(1, 7)]
    [InlineData(0, 0)]
    [InlineData(-30, 0)]
    [InlineData(-31, -1)]
    public void UsesLocalDateWindowAndSmallestMatchingBucket(int days, int bucket)
    {
        var result = Evaluate([Owner(Secret(Now.AddDays(days)))]);
        if (bucket == -1)
        {
            Assert.Empty(result);
            return;
        }

        var record = Assert.Single(result);
        Assert.Equal(days, record.DaysRemaining);
        Assert.Equal(bucket, record.Bucket);
    }

    [Theory]
    [InlineData(1, 7)]
    [InlineData(0, 0)]
    [InlineData(-1, 0)]
    public void ExpiryUsesTheInstantEvenOnTheSameDate(int minutes, int bucket)
    {
        var record = Assert.Single(Evaluate([Owner(Secret(Now.AddMinutes(minutes)))]));
        Assert.Equal(0, record.DaysRemaining);
        Assert.Equal(bucket, record.Bucket);
    }

    [Fact]
    public void UsesCalendarDaysAcrossDaylightSavingChange()
    {
        var now = new DateTimeOffset(2026, 3, 8, 4, 55, 0, TimeSpan.Zero);
        var end = new DateTimeOffset(2026, 3, 9, 4, 0, 0, TimeSpan.Zero);
        var record = Assert.Single(CredentialEvaluator.Evaluate([Owner(Secret(end))], now, Zone, [30, 14, 7], new HashSet<Guid>(), 30));
        Assert.Equal(2, record.DaysRemaining);
    }

    [Fact]
    public void ParsesCustomThresholdsAndExclusions()
    {
        var excluded = Owner(Secret(Now.AddDays(1)));
        var config = new AgentConfiguration
        {
            CredentialAlertThresholdDays = " 30, 45, 30, -2, invalid, 0 ",
            CredentialMonitorExcludedAppIds = $"{excluded.AppId:B},invalid"
        };
        var options = new CredentialMonitorOptions(config,
            new OrganizationProfile(config, NullLogger<OrganizationProfile>.Instance),
            NullLogger<CredentialMonitorOptions>.Instance);
        var record = Assert.Single(CredentialEvaluator.Evaluate([excluded, Owner(Secret(Now.AddDays(31)))],
            Now, options.TimeZone, options.Thresholds, options.ExcludedAppIds, options.Thresholds[0]));

        Assert.Equal([45, 30], options.Thresholds);
        Assert.Equal(45, record.Bucket);
    }

    [Fact]
    public void ReplacementRequiresActiveLaterCredentialOfSameKindAndOwner()
    {
        var target = Secret(Now.AddDays(40));
        var valid = Secret(Now.AddDays(60));
        var candidates = new[]
        {
            valid with { StartDateTime = Now.AddMinutes(1) },
            valid with { StartDateTime = null },
            valid with { Kind = CredentialKind.Certificate },
            valid with { EndDateTime = Now.AddDays(39) },
            valid with { EndDateTime = Now.AddDays(45) },
            valid with { KeyId = target.KeyId }
        };

        foreach (var candidate in candidates)
        {
            var result = Evaluate([Owner(target, candidate), Owner(valid)], [45, 30]);
            Assert.False(Assert.Single(result, record => record.EndDateTime == target.EndDateTime).HasReplacement);
        }

        var resultWithReplacement = Evaluate([Owner(target, valid)], [45, 30]);
        Assert.True(Assert.Single(resultWithReplacement).HasReplacement);
    }

    [Fact]
    public void SortsByEndInstantThenCaseInsensitiveNameThenKey()
    {
        var scarlet = new Guid(2, 0, 0, new byte[8]);
        var amber = new Guid(1, 0, 0, new byte[8]);
        var sameEnd = Now.AddDays(3);
        var later = Owner(Secret(sameEnd) with { KeyId = scarlet }) with { DisplayName = "alpha" };
        var earlier = Owner(Secret(sameEnd) with { KeyId = amber }) with { DisplayName = "Alpha" };
        var another = Owner(Secret(sameEnd)) with { DisplayName = "Beta" };
        var first = Owner(Secret(Now.AddMinutes(10))) with { DisplayName = "Zulu" };

        Assert.Equal([first.ObjectId, earlier.ObjectId, later.ObjectId, another.ObjectId],
            Evaluate([another, later, earlier, first]).Select(record => record.ObjectId));
    }

    private static IReadOnlyList<CredentialRecord> Evaluate(IReadOnlyList<CredentialOwner> owners,
        int[]? thresholds = null) =>
        CredentialEvaluator.Evaluate(owners, Now, Zone, thresholds ?? [30, 14, 7], new HashSet<Guid>(),
            thresholds?[0] ?? 365);

    private static CredentialOwner Owner(params RawCredential[] credentials) =>
        new(CredentialOwnerType.Application, Guid.NewGuid(), Guid.NewGuid(), "Demo app", credentials);

    private static RawCredential Secret(DateTimeOffset end) =>
        new(CredentialKind.Secret, Guid.NewGuid(), "Demo secret", Now.AddDays(-1), end);
}

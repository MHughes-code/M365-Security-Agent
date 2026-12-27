using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using SecurityAgent.Bot;
using SecurityAgent.Config;
using Xunit;

namespace SecurityAgent.Tests;

public class BotTokenValidatorTests : IDisposable
{
    private readonly BotTestTokens _tokens = new();

    [Fact]
    public async Task ConnectorRequiresSignedServiceUrlAndAnEndorsedChannel()
    {
        _tokens.AddEndorsement("msteams");
        var validator = _tokens.CreateValidator();
        var accepted = Assert.IsType<BotTokenValidator.Valid>(await Validate(validator, _tokens.CreateToken()));
        Assert.Equal(BotTokenValidator.Profile.Connector, accepted.Profile);
        Assert.Null(validator.ValidateActivity(accepted, BotTestTokens.ServiceUrl.ToUpperInvariant().TrimEnd('/'), "msteams"));
        Assert.Equal("serviceUrl", validator.ValidateActivity(accepted, "https://smba.trafficmanager.net/other", "msteams"));
        Assert.Equal("endorsement", validator.ValidateActivity(accepted, BotTestTokens.ServiceUrl, "webchat"));

        var missing = await Validate(validator, _tokens.CreateToken(serviceUrl: null));
        Assert.Equal("serviceUrl", Assert.IsType<BotTokenValidator.Rejected>(missing).Reason);
    }

    [Fact]
    public async Task ConnectorUsesAuthorizedPartyClaimForDiagnosticsWhenAppIdIsAbsent()
    {
        var caller = Guid.NewGuid();
        var result = await Validate(_tokens.CreateValidator(), _tokens.CreateToken(caller: caller));
        Assert.Equal(caller, Assert.IsType<BotTokenValidator.Valid>(result).Caller);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ServiceEntraProfilesCheckIssuerTenantAndVersionedCallerClaim(bool v2)
    {
        var caller = Guid.NewGuid();
        var validator = _tokens.CreateValidator(new HashSet<Guid> { caller });
        var tenant = _tokens.FirstServiceTenant;
        var issuer = BotTestTokens.EntraIssuer(tenant, v2);
        var accepted = Assert.IsType<BotTokenValidator.Valid>(
            await Validate(validator, _tokens.CreateToken(issuer, tenant: tenant, caller: caller, v2: v2)));
        Assert.Equal(BotTokenValidator.Profile.BotServiceEntra, accepted.Profile);
        Assert.Equal(caller, accepted.Caller);

        var wrongTenant = await Validate(validator, _tokens.CreateToken(issuer, tenant: Guid.NewGuid(), caller: caller, v2: v2));
        Assert.Equal("tenant", Assert.IsType<BotTokenValidator.Rejected>(wrongTenant).Reason);
        var wrongCaller = _tokens.CreateToken(issuer, tenant: tenant, caller: Guid.NewGuid(), v2: v2);
        Assert.Equal("caller", Assert.IsType<BotTokenValidator.Rejected>(await Validate(validator, wrongCaller)).Reason);
        var wrongClaim = _tokens.CreateToken(issuer, tenant: tenant, caller: caller, v2: !v2);
        Assert.Equal("caller", Assert.IsType<BotTokenValidator.Rejected>(await Validate(validator, wrongClaim)).Reason);
        Assert.IsType<BotTokenValidator.Valid>(await Validate(_tokens.CreateValidator(), wrongCaller));
    }

    [Theory]
    [InlineData("different-audience")]
    [InlineData(BotTestTokens.AppId + "/")]
    [InlineData("api://" + BotTestTokens.AppId)]
    public async Task AudienceMustBeExact(string audience)
    {
        var rejected = await Validate(_tokens.CreateValidator(), _tokens.CreateToken(audience: audience));
        Assert.Equal("audience", Assert.IsType<BotTokenValidator.Rejected>(rejected).Reason);
    }

    [Fact]
    public async Task UnknownAndDeploymentTenantIssuersNeverReadMetadata()
    {
        var validator = _tokens.CreateValidator();
        var deploymentTenant = Guid.Parse(BotTestTokens.DeploymentTenant);
        var unknown = _tokens.CreateToken("https://issuer.example.invalid");
        var deployment = _tokens.CreateToken(BotTestTokens.EntraIssuer(deploymentTenant, true), tenant: deploymentTenant);
        Assert.Equal("issuer", Assert.IsType<BotTokenValidator.Rejected>(await Validate(validator, unknown)).Reason);
        Assert.Equal("issuer", Assert.IsType<BotTokenValidator.Rejected>(await Validate(validator, deployment)).Reason);
        Assert.Equal(0, _tokens.Metadata.Reads);
    }

    [Theory]
    [InlineData(-6, false)]
    [InlineData(-4, true)]
    public async Task LifetimeIncludesFiveMinuteClockSkew(int minutes, bool expectedValid)
    {
        var result = await Validate(_tokens.CreateValidator(), _tokens.CreateToken(expiresInMinutes: minutes));
        if (expectedValid)
            Assert.IsType<BotTokenValidator.Valid>(result);
        else
            Assert.Equal("expired", Assert.IsType<BotTokenValidator.Rejected>(result).Reason);
    }

    [Fact]
    public async Task RejectsSignatureFromAnotherKeyWithTheSameId()
    {
        using var rsa = RSA.Create(2048);
        var token = _tokens.CreateToken(key: new RsaSecurityKey(rsa) { KeyId = _tokens.SigningKey.KeyId });
        var rejected = await Validate(_tokens.CreateValidator(), token);
        Assert.Equal("signature", Assert.IsType<BotTokenValidator.Rejected>(rejected).Reason);
        Assert.Equal(0, _tokens.Metadata.Refreshes);
    }

    [Fact]
    public async Task UnknownKeyRefreshIsThrottledPerUrlAndMetadataIsReadAgain()
    {
        var clock = new TestClock();
        var validator = _tokens.CreateValidator(clock: clock);
        var tenant = _tokens.FirstServiceTenant;
        using var rsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa) { KeyId = "next-test-key" };
        var v1 = _tokens.CreateToken(BotTestTokens.EntraIssuer(tenant, false), tenant: tenant, key: key);
        var v2 = _tokens.CreateToken(BotTestTokens.EntraIssuer(tenant, true), tenant: tenant, key: key);
        Assert.Equal("signature", Assert.IsType<BotTokenValidator.Rejected>(await Validate(validator, v1)).Reason);
        Assert.Equal("signature", Assert.IsType<BotTokenValidator.Rejected>(await Validate(validator, v2)).Reason);
        Assert.Equal(1, _tokens.Metadata.Refreshes);
        Assert.Equal(4, _tokens.Metadata.Reads);

        clock.UtcNow += TimeSpan.FromMinutes(5);
        _tokens.Metadata.RefreshedKey = key;
        Assert.IsType<BotTokenValidator.Valid>(await Validate(validator, v2));
        Assert.Equal(2, _tokens.Metadata.Refreshes);
    }

    [Fact]
    public async Task CachedKeysSurviveAnOutageAndColdFailureIsUnavailable()
    {
        var validator = _tokens.CreateValidator();
        var token = _tokens.CreateToken();
        Assert.IsType<BotTokenValidator.Valid>(await Validate(validator, token));
        _tokens.Metadata.Offline = true;
        Assert.IsType<BotTokenValidator.Valid>(await Validate(validator, token));
        Assert.IsType<BotTokenValidator.Unavailable>(await Validate(_tokens.CreateValidator(), token));
    }

    [Theory]
    [InlineData(null, "missing")]
    [InlineData("", "malformed")]
    [InlineData("Basic test-data", "malformed")]
    [InlineData("Bearer", "malformed")]
    [InlineData("Bearer a.b.c", "malformed")]
    public async Task RejectsMissingOrMalformedHeaders(string? value, string reason)
    {
        var rejected = await _tokens.CreateValidator().ValidateAsync(value is null ? [] : [value],
            TestContext.Current.CancellationToken);
        Assert.Equal(reason, Assert.IsType<BotTokenValidator.Rejected>(rejected).Reason);
        Assert.Equal(0, _tokens.Metadata.Reads);
    }

    [Fact]
    public async Task RejectsDuplicateAuthorizationHeaders()
    {
        var header = "Bearer " + _tokens.CreateToken();
        var rejected = await _tokens.CreateValidator().ValidateAsync([header, header],
            TestContext.Current.CancellationToken);
        Assert.Equal("malformed", Assert.IsType<BotTokenValidator.Rejected>(rejected).Reason);
        Assert.Equal(0, _tokens.Metadata.Reads);
    }

    private static Task<BotTokenValidator.Result> Validate(BotTokenValidator validator, string jwt) =>
        validator.ValidateAsync(["Bearer " + jwt], TestContext.Current.CancellationToken);

    public void Dispose() => _tokens.Dispose();

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}

internal sealed class BotTestTokens : IDisposable
{
    public const string AppId = "20000000-0000-0000-0000-000000000001";
    public const string DeploymentTenant = "20000000-0000-0000-0000-000000000002";
    public const string ServiceUrl = "https://smba.trafficmanager.net/teams/";

    private readonly RSA _rsa = RSA.Create(2048);
    internal readonly MemoryCache Cache = new(new MemoryCacheOptions());
    internal RsaSecurityKey SigningKey { get; }
    internal TestMetadata Metadata { get; } = new();
    internal Guid FirstServiceTenant { get; private set; }

    public BotTestTokens()
    {
        SigningKey = new RsaSecurityKey(_rsa) { KeyId = "current-test-key" };
        Metadata.Configuration.SigningKeys.Add(SigningKey);
    }

    internal BotTokenValidator CreateValidator(IReadOnlySet<Guid>? callers = null, TimeProvider? clock = null) =>
        new(new BotConfiguration
        {
            MicrosoftAppId = AppId,
            MicrosoftAppTenantId = DeploymentTenant,
            AllowedCallerAppIds = callers ?? new HashSet<Guid>(),
            AllowedServiceUrlHosts = ["smba.trafficmanager.net", "*.botframework.com"]
        }, Cache, NullLogger<BotTokenValidator>.Instance, clock ?? TimeProvider.System, url =>
        {
            if (FirstServiceTenant == Guid.Empty && new Uri(url).Host == "login.microsoftonline.com")
                FirstServiceTenant = Guid.Parse(new Uri(url).Segments[1].TrimEnd('/'));
            return Metadata;
        });

    internal string CreateToken(string issuer = BotTokenValidator.ConnectorIssuer, string audience = AppId,
        Guid? tenant = null, Guid? caller = null, bool v2 = true, string? serviceUrl = ServiceUrl,
        int expiresInMinutes = 30, RsaSecurityKey? key = null)
    {
        var claims = new Dictionary<string, object>();
        if (tenant is Guid tenantId)
            claims["tid"] = tenantId.ToString("D");
        if (caller is Guid callerId)
            claims[v2 ? "azp" : "appid"] = callerId.ToString("D");
        if (serviceUrl is not null)
            claims["serviceurl"] = serviceUrl;

        var now = DateTime.UtcNow;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            Claims = claims,
            IssuedAt = now.AddMinutes(-30),
            NotBefore = now.AddMinutes(-30),
            Expires = now.AddMinutes(expiresInMinutes),
            SigningCredentials = new SigningCredentials(key ?? SigningKey, SecurityAlgorithms.RsaSha256)
        });
    }

    internal void AddEndorsement(string channel)
    {
        var parameters = _rsa.ExportParameters(false);
        var jwks = JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new { kty = "RSA", kid = SigningKey.KeyId, n = Base64UrlEncoder.Encode(parameters.Modulus),
                    e = Base64UrlEncoder.Encode(parameters.Exponent), endorsements = new[] { channel } }
            }
        });
        Metadata.Configuration.JsonWebKeySet = new JsonWebKeySet(jwks);
    }

    internal static string EntraIssuer(Guid tenant, bool v2) => v2
        ? $"https://login.microsoftonline.com/{tenant:D}/v2.0"
        : $"https://sts.windows.net/{tenant:D}/";

    public void Dispose()
    {
        Cache.Dispose();
        _rsa.Dispose();
    }

    internal sealed class TestMetadata : BotTokenValidator.IMetadataSource
    {
        public OpenIdConnectConfiguration Configuration { get; } = new();
        public int Reads { get; private set; }
        public int Refreshes { get; private set; }
        public bool Offline { get; set; }
        public SecurityKey? RefreshedKey { get; set; }

        public Task<OpenIdConnectConfiguration> GetAsync(CancellationToken ct)
        {
            Reads++;
            return Offline
                ? Task.FromException<OpenIdConnectConfiguration>(new HttpRequestException("Test metadata unavailable"))
                : Task.FromResult(Configuration);
        }

        public void RequestRefresh()
        {
            Refreshes++;
            if (RefreshedKey is not null)
                Configuration.SigningKeys.Add(RefreshedKey);
        }
    }
}

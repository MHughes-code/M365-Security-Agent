using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using SecurityAgent.Config;

namespace SecurityAgent.Bot;

public class BotTokenValidator
{
    internal const string ConnectorIssuer = "https://api.botframework.com";
    private const string ConnectorMetadata = "https://login.botframework.com/v1/.well-known/openidconfiguration";
    // Public-cloud service issuer tenants from the pinned SDK sample:
    // https://github.com/microsoft/Agents-for-net/blob/v1.9.205/src/samples/Shared/AspNetExtensions.cs
    private static readonly Guid[] BotServiceTenants =
    [
        new("d6d49420-f39b-4df7-a1dc-d59a935871db"),
        new("f8cdef31-a31e-4b4a-93e4-5f571e91255a"),
        new("69e9b82d-4842-4902-8d1e-abc5b98a55e8")
    ];
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromMinutes(5);

    private readonly BotConfiguration _settings;
    private readonly ILogger<BotTokenValidator> _logger;
    private readonly IMemoryCache _cache;
    private readonly TimeProvider _clock;
    private readonly Dictionary<string, Issuer> _issuers = new(StringComparer.Ordinal);
    private readonly JsonWebTokenHandler _jwtHandler = new() { MapInboundClaims = false };
    private readonly object _acceptLogLock = new();
    private int _modeLogged;

    public BotTokenValidator(BotConfiguration settings, IMemoryCache cache, ILogger<BotTokenValidator> logger)
        : this(settings, cache, logger, TimeProvider.System, url => new MetadataSource(url))
    {
    }

    internal BotTokenValidator(BotConfiguration settings, IMemoryCache cache, ILogger<BotTokenValidator> logger,
        TimeProvider clock, Func<string, IMetadataSource> createSource)
    {
        _settings = settings;
        _cache = cache;
        _logger = logger;
        _clock = clock;
        _issuers.Add(ConnectorIssuer, new Issuer(new MetadataState(createSource(ConnectorMetadata)), null, "appid"));

        foreach (var tenant in BotServiceTenants)
        {
            var authority = $"https://login.microsoftonline.com/{tenant:D}/v2.0";
            var metadata = new MetadataState(createSource(authority + "/.well-known/openid-configuration"));
            _issuers.Add($"https://sts.windows.net/{tenant:D}/", new Issuer(metadata, tenant, "appid"));
            _issuers.Add(authority, new Issuer(metadata, tenant, "azp"));
        }
    }

    internal async Task<Result> ValidateAsync(IReadOnlyList<string?> headers, CancellationToken ct)
    {
        if (headers.Count == 0)
            return new Rejected("missing");

        if (headers.Count != 1 || !AuthenticationHeaderValue.TryParse(headers[0], out var header) ||
            !header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(header.Parameter) || !_jwtHandler.CanReadToken(header.Parameter))
            return new Rejected("malformed");

        JsonWebToken token;
        try
        {
            token = _jwtHandler.ReadJsonWebToken(header.Parameter);
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenException or JsonException or FormatException)
        {
            return new Rejected("malformed");
        }

        if (!_issuers.TryGetValue(token.Issuer, out var issuer))
            return new Rejected("issuer");

        var metadata = await issuer.Metadata.GetAsync(ct);
        if (metadata is null)
            return new Unavailable();

        if (!string.IsNullOrEmpty(token.Kid) && !metadata.SigningKeys.Any(key => key.KeyId == token.Kid))
        {
            issuer.Metadata.RequestRefresh(_clock.GetUtcNow());
            metadata = await issuer.Metadata.GetAsync(ct) ?? metadata;
            if (!metadata.SigningKeys.Any(key => key.KeyId == token.Kid))
                return new Rejected("signature");
        }

        var result = await _jwtHandler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = token.Issuer,
            ValidateAudience = true,
            ValidAudience = _settings.MicrosoftAppId,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            AudienceValidator = (audiences, _, _) =>
                audiences?.SequenceEqual([_settings.MicrosoftAppId], StringComparer.Ordinal) == true,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromMinutes(5),
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = metadata.SigningKeys,
            TryAllIssuerSigningKeys = string.IsNullOrEmpty(token.Kid)
        });
        ct.ThrowIfCancellationRequested();

        if (!result.IsValid)
        {
            return new Rejected(result.Exception switch
            {
                SecurityTokenInvalidAudienceException => "audience",
                SecurityTokenInvalidIssuerException => "issuer",
                SecurityTokenExpiredException or SecurityTokenNotYetValidException or
                    SecurityTokenNoExpirationException or SecurityTokenInvalidLifetimeException => "expired",
                _ => "signature"
            });
        }

        var principal = new ClaimsPrincipal(result.ClaimsIdentity);
        var serviceUrl = principal.FindFirst("serviceurl")?.Value;
        var callerClaim = principal.FindFirst(issuer.CallerClaim)?.Value;
        if (issuer.Tenant is null)
            callerClaim ??= principal.FindFirst("azp")?.Value;
        var caller = Guid.TryParse(callerClaim, out var id) ? (Guid?)id : null;
        if (issuer.Tenant is Guid tenant)
        {
            if (!Guid.TryParse(principal.FindFirst("tid")?.Value, out var tokenTenant) || tokenTenant != tenant)
                return new Rejected("tenant");
            if (_settings.AllowedCallerAppIds.Count > 0 &&
                (!caller.HasValue || !_settings.AllowedCallerAppIds.Contains(caller.Value)))
                return new Rejected("caller");

            return new Valid(principal, Profile.BotServiceEntra, token.Issuer, caller, serviceUrl, []);
        }

        if (string.IsNullOrWhiteSpace(serviceUrl))
            return new Rejected("serviceUrl");

        // The retriever retains the original JWKS alongside its converted signing keys.
        // Apply every endorsement policy associated with the verified key ID.
        var signingKeyId = result.SecurityToken.SigningKey?.KeyId;
        var endorsements = metadata.JsonWebKeySet?.Keys
            .Where(key => key.Kid == signingKeyId && key.AdditionalData.ContainsKey("endorsements"))
            .Select(key => JsonSerializer.SerializeToElement(key.AdditionalData["endorsements"]))
            .ToArray() ?? [];

        return new Valid(principal, Profile.Connector, token.Issuer, caller, serviceUrl, endorsements);
    }

    internal string? ValidateActivity(Valid token, string? serviceUrl, string? channelId)
    {
        if (!Uri.TryCreate(serviceUrl, UriKind.Absolute, out var url) ||
            !url.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !_settings.AllowedServiceUrlHosts.Any(host => MatchesHost(url.IdnHost, host)) ||
            (token.ServiceUrl is not null &&
                !string.Equals(token.ServiceUrl.TrimEnd('/'), serviceUrl.TrimEnd('/'), StringComparison.OrdinalIgnoreCase)))
            return "serviceUrl";

        foreach (var endorsement in token.Endorsements)
        {
            if (endorsement.ValueKind != JsonValueKind.Array ||
                !endorsement.EnumerateArray().Any(channel => channel.ValueKind == JsonValueKind.String &&
                    string.Equals(channel.GetString(), channelId, StringComparison.Ordinal)))
                return "endorsement";
        }

        return null;
    }

    private static bool MatchesHost(string host, string pattern) =>
        pattern.StartsWith("*.", StringComparison.Ordinal)
            ? host.Length > pattern.Length - 1 && host.EndsWith(pattern[1..], StringComparison.OrdinalIgnoreCase)
            : host.Equals(pattern, StringComparison.OrdinalIgnoreCase);

    internal void LogAuthMode()
    {
        if (Interlocked.Exchange(ref _modeLogged, 1) == 0)
        {
            var mode = _settings.AuthType == BotAuthType.UserManagedIdentity ? "user-managed-identity" : "client-secret";
            _logger.LogInformation("Bot channel auth: {Mode} (bot ID: {BotId})", mode, _settings.MicrosoftAppId);
        }
    }

    internal void LogAccepted(Valid token)
    {
        var key = (token.Profile, token.Issuer, token.Caller);
        lock (_acceptLogLock)
        {
            if (_cache.TryGetValue(key, out _))
                return;
            _cache.Set(key, true, TimeSpan.FromHours(1));
        }

        _logger.LogInformation("Bot token profile: {Profile}, issuer {Issuer}, caller {Caller}",
            token.Profile == Profile.Connector ? "Connector" : "Bot Service Entra",
            token.Issuer, token.Caller?.ToString("D") ?? "none");
    }

    internal static void ConfigureSdkLogging(LoggerFilterOptions options)
    {
        const string category = "Microsoft.Agents";
        var providers = options.Rules.Select(rule => rule.ProviderName).Append(null).Distinct().ToArray();
        for (var index = options.Rules.Count - 1; index >= 0; index--)
        {
            if (options.Rules[index].CategoryName?.StartsWith(category, StringComparison.OrdinalIgnoreCase) == true)
                options.Rules.RemoveAt(index);
        }

        // A provider-specific rule takes precedence over a rule shared by all providers.
        foreach (var provider in providers)
            options.Rules.Add(new LoggerFilterRule(provider, category, LogLevel.Warning, null));
    }

    internal abstract record Result;
    internal sealed record Valid(ClaimsPrincipal Principal, Profile Profile, string Issuer, Guid? Caller,
        string? ServiceUrl, IReadOnlyList<JsonElement> Endorsements) : Result;
    internal sealed record Rejected(string Reason) : Result;
    internal sealed record Unavailable : Result;
    internal enum Profile { Connector, BotServiceEntra }

    private sealed record Issuer(MetadataState Metadata, Guid? Tenant, string CallerClaim);

    internal interface IMetadataSource
    {
        Task<OpenIdConnectConfiguration> GetAsync(CancellationToken ct);
        void RequestRefresh();
    }

    private sealed class MetadataSource(string url) : IMetadataSource
    {
        private readonly ConfigurationManager<OpenIdConnectConfiguration> _manager = new(
            url, new OpenIdConnectConfigurationRetriever())
        {
            AutomaticRefreshInterval = TimeSpan.FromHours(12),
            RefreshInterval = BotTokenValidator.RefreshInterval
        };

        public Task<OpenIdConnectConfiguration> GetAsync(CancellationToken ct) => _manager.GetConfigurationAsync(ct);
        public void RequestRefresh() => _manager.RequestRefresh();
    }

    private sealed class MetadataState(IMetadataSource source)
    {
        private readonly object _refreshLock = new();
        private DateTimeOffset _nextRefresh;
        private OpenIdConnectConfiguration? _lastKnown;

        public async Task<OpenIdConnectConfiguration?> GetAsync(CancellationToken ct)
        {
            try
            {
                var current = await source.GetAsync(ct);
                if (current.SigningKeys.Count > 0)
                {
                    Volatile.Write(ref _lastKnown, current);
                    return current;
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                ex is InvalidOperationException or IOException or HttpRequestException or OperationCanceledException)
            {
                // Use cached keys when discovery is temporarily unavailable.
            }

            return Volatile.Read(ref _lastKnown);
        }

        public void RequestRefresh(DateTimeOffset now)
        {
            lock (_refreshLock)
            {
                if (now < _nextRefresh)
                    return;
                _nextRefresh = now + RefreshInterval;
                source.RequestRefresh();
            }
        }
    }
}

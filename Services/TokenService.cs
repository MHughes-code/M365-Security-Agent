using Azure.Core;
using Microsoft.Extensions.Logging;
using System.Collections.Concurrent;

namespace SecurityAgent.Services;

public class TokenService
{
    private readonly TokenCredential _credential;
    private readonly ConcurrentDictionary<string, AccessToken> _tokenCache = new();
    private readonly ILogger<TokenService> _logger;
    private readonly TimeProvider _clock;
    private readonly string _mode;
    private readonly string? _managedIdentityClientId;
    private int _modeLogged;

    public TokenService(AppCredentialFactory factory, ILogger<TokenService> logger)
        : this(factory.Credential, logger, TimeProvider.System, factory.Mode, factory.ManagedIdentityClientId)
    {
    }

    internal TokenService(TokenCredential credential, ILogger<TokenService> logger, TimeProvider clock,
        string mode = "client-secret", string? managedIdentityClientId = null)
    {
        _credential = credential;
        _logger = logger;
        _clock = clock;
        _mode = mode;
        _managedIdentityClientId = managedIdentityClientId;
    }

    /// <summary>
    /// Get an access token for the specified scope (Graph or Defender).
    /// Caches tokens and handles refresh automatically.
    /// </summary>
    public Task<string> GetTokenAsync(string scope) => GetTokenWithCancellationAsync(scope, CancellationToken.None);

    internal async Task<string> GetTokenWithCancellationAsync(string scope, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.Exchange(ref _modeLogged, 1) == 0)
        {
            if (_managedIdentityClientId is null)
                _logger.LogInformation("Authentication mode: {Mode}", _mode);
            else
                _logger.LogInformation("Authentication mode: {Mode} (client ID: {ClientId})", _mode, _managedIdentityClientId);
        }

        if (_tokenCache.TryGetValue(scope, out var cached) &&
            cached.ExpiresOn > _clock.GetUtcNow().AddMinutes(5))
        {
            return cached.Token;
        }

        try
        {
            var result = await _credential.GetTokenAsync(new TokenRequestContext([scope]), cancellationToken);

            _tokenCache[scope] = result;
            _logger.LogDebug("Acquired token, expires {Expiry}", result.ExpiresOn);

            return result.Token;
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogError("Failed to acquire token: {ExceptionType}", ex.GetType().Name);
            throw;
        }
    }
}

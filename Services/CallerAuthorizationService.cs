using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using SecurityAgent.Config;
using SecurityAgent.Models;

namespace SecurityAgent.Services;

public enum CallerDecision { Allowed, NotConfigured, WrongTenant, UnknownUser,
    Disabled, Guest, NotAuthorized, CheckFailed }

public sealed record CallerAuthorizationResult(CallerDecision Decision, CallerContext? Caller);

public sealed class CallerAuthorizationService
{
    private readonly OrganizationProfile _profile;
    private readonly ICallerDirectory _directory;
    private readonly IMemoryCache _cache;
    private readonly ILogger<CallerAuthorizationService> _logger;
    private readonly HashSet<Guid> _authorizedUsers = new();
    private readonly Guid? _authorizedGroup;
    private readonly Guid? _tenant;

    public CallerAuthorizationService(AgentConfiguration config, OrganizationProfile profile,
        ICallerDirectory directory, IMemoryCache cache, ILogger<CallerAuthorizationService> logger)
    {
        _profile = profile;
        _directory = directory;
        _cache = cache;
        _logger = logger;

        var invalidCount = 0;
        if (!string.IsNullOrWhiteSpace(config.AuthorizedUserObjectIds))
        {
            foreach (var entry in config.AuthorizedUserObjectIds.Split([',', ';'], StringSplitOptions.TrimEntries))
            {
                if (Guid.TryParse(entry, out var id))
                    _authorizedUsers.Add(id);
                else
                    invalidCount++;
            }
        }

        if (invalidCount > 0)
            _logger.LogWarning("Ignored {InvalidCount} invalid entries in AuthorizedUserObjectIds", invalidCount);

        if (Guid.TryParse(config.AuthorizedGroupId, out var group))
            _authorizedGroup = group;
        else if (!string.IsNullOrWhiteSpace(config.AuthorizedGroupId))
            _logger.LogWarning("AuthorizedGroupId is invalid and will be treated as unset");

        if (Guid.TryParse(config.TenantId, out var tenant))
            _tenant = tenant;
    }

    public async Task<CallerAuthorizationResult> AuthorizeAsync(string? objectId, string? tenantId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var hasObjectId = Guid.TryParse(objectId, out var id);
        var normalizedId = hasObjectId ? id.ToString("D") : null;

        if (_tenant is null || (_authorizedUsers.Count == 0 && _authorizedGroup is null))
            return LogDecision(new(CallerDecision.NotConfigured, null), normalizedId);

        if (!Guid.TryParse(tenantId, out var tenant) || tenant != _tenant)
            return LogDecision(new(CallerDecision.WrongTenant, null), normalizedId);

        if (!hasObjectId)
            return LogDecision(new(CallerDecision.UnknownUser, null), null);

        var cacheKey = $"caller:{normalizedId}";
        if (_cache.TryGetValue(cacheKey, out CallerAuthorizationResult? cached) && cached is not null)
            return LogDecision(cached, normalizedId, fromCache: true);

        CallerAuthorizationResult result;
        try
        {
            result = await CheckDirectoryAsync(id, ct);
            ct.ThrowIfCancellationRequested();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return LogDecision(new(CallerDecision.CheckFailed, null), normalizedId, exception: ex);
        }

        _cache.Set(cacheKey, result, TimeSpan.FromMinutes(result.Decision == CallerDecision.Allowed ? 10 : 1));
        return LogDecision(result, normalizedId);
    }

    private async Task<CallerAuthorizationResult> CheckDirectoryAsync(Guid id, CancellationToken ct)
    {
        var user = await _directory.GetUserAsync(id, ct);
        if (user is null)
            return new(CallerDecision.UnknownUser, null);
        if (!user.AccountEnabled)
            return new(CallerDecision.Disabled, null);
        if (!string.Equals(user.UserType, "Member", StringComparison.OrdinalIgnoreCase))
            return new(CallerDecision.Guest, null);
        if (!_authorizedUsers.Contains(id) &&
            !(_authorizedGroup is Guid group && await _directory.IsMemberOfGroupAsync(id, group, ct)))
        {
            return new(CallerDecision.NotAuthorized, null);
        }

        var displayName = string.IsNullOrWhiteSpace(user.DisplayName) ? user.UserPrincipalName : user.DisplayName.Trim();
        string? internalMail = null;
        if (user.Mail is string mail && _profile.IsInternalAddress(mail))
            internalMail = mail.Trim();
        else if (_profile.IsInternalAddress(user.UserPrincipalName))
            internalMail = user.UserPrincipalName.Trim();

        return new(CallerDecision.Allowed, new(id.ToString("D"), displayName, user.UserPrincipalName, internalMail));
    }

    private CallerAuthorizationResult LogDecision(CallerAuthorizationResult result, string? objectId,
        bool fromCache = false, Exception? exception = null)
    {
        if (exception is null)
        {
            _logger.LogInformation("Caller authorization {Decision} for {ObjectId}, cached {FromCache}",
                result.Decision, objectId, fromCache);
        }
        else
        {
            _logger.LogInformation("Caller authorization {Decision} for {ObjectId}, cached {FromCache}, exception {ExceptionType}, status {StatusCode}",
                result.Decision, objectId, fromCache, exception.GetType().Name,
                (int?)(exception as DirectoryResponseException)?.StatusCode);
        }

        return result;
    }
}

using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Security;

namespace SqlServer.ReadOnly.Infrastructure.Security;

/// <summary>
/// Mandatory gate used by every environment-scoped MCP tool (via ToolSupport.RunAsync).
/// Validates permissions through <see cref="IPermissionValidator"/>, caching a successful or
/// failed result for a short window per environment so every single tool call doesn't pay
/// for two extra round trips. Revalidation per environment is single-flighted (only one
/// in-flight check at a time) so concurrent callers can never observe a stale "valid" result
/// racing past a concurrently-discovered "invalid" one.
/// </summary>
public sealed class PermissionGate(IPermissionValidator validator, TimeProvider timeProvider, ILogger<PermissionGate> logger) : IPermissionGate
{
    private static readonly TimeSpan CacheDuration = TimeSpan.FromSeconds(60);

    private readonly ConcurrentDictionary<SqlEnvironment, CacheEntry> _cache = new();
    private readonly ConcurrentDictionary<SqlEnvironment, SemaphoreSlim> _locks = new();

    public async Task EnsureValidatedAsync(SqlEnvironment environment, CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();

        if (_cache.TryGetValue(environment, out var cached) && now - cached.ValidatedAt < CacheDuration)
        {
            ThrowIfInvalid(environment, cached.Result);
            return;
        }

        var gate = _locks.GetOrAdd(environment, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Re-check: another caller may have just refreshed the cache while we were
            // waiting for the lock. This is what makes revalidation single-flighted instead
            // of letting N concurrent callers all issue redundant (and racy) validations.
            now = timeProvider.GetUtcNow();
            if (_cache.TryGetValue(environment, out cached) && now - cached.ValidatedAt < CacheDuration)
            {
                ThrowIfInvalid(environment, cached.Result);
                return;
            }

            var result = await validator.ValidateAsync(environment, cancellationToken).ConfigureAwait(false);
            _cache[environment] = new CacheEntry(result, now);

            if (!result.IsValid)
            {
                logger.LogWarning("Permission gate blocking environment {Environment}: {FindingCount} finding(s).", environment, result.Findings.Count);
            }

            ThrowIfInvalid(environment, result);
        }
        finally
        {
            gate.Release();
        }
    }

    private static void ThrowIfInvalid(SqlEnvironment environment, PermissionValidationResult result)
    {
        if (!result.IsValid)
        {
            throw new PermissionValidationFailedException(environment, result.Findings);
        }
    }

    private sealed record CacheEntry(PermissionValidationResult Result, DateTimeOffset ValidatedAt);
}

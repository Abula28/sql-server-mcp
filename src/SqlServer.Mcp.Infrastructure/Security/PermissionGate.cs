using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Security;

namespace SqlServer.Mcp.Infrastructure.Security;

/// <summary>
/// Mandatory gate used by every environment-scoped MCP tool (via ToolSupport.RunAsync).
/// Validates permissions through <see cref="IPermissionValidator"/>, caching a successful or
/// failed result for a short window per environment so every single tool call doesn't pay
/// for two extra round trips. Revalidation per environment is single-flighted (only one
/// in-flight check at a time) so concurrent callers can never observe a stale "valid" result
/// racing past a concurrently-discovered "invalid" one.
/// </summary>
public sealed class PermissionGate(
    IPermissionValidator validator,
    IEnvironmentRegistry registry,
    TimeProvider timeProvider,
    ILogger<PermissionGate> logger) : IPermissionGate
{
    private static readonly TimeSpan CacheDuration = TimeSpan.FromSeconds(60);

    private readonly ConcurrentDictionary<SqlEnvironment, CacheEntry> _cache = new();
    private readonly ConcurrentDictionary<SqlEnvironment, SemaphoreSlim> _locks = new();

    public async Task EnsureValidatedAsync(SqlEnvironment environment, CancellationToken cancellationToken)
    {
        // The configured policy comes only from administrator configuration (resolved fresh
        // per call, never cached) — it cannot change at runtime, so there is no "downgrade"
        // for this gate to accidentally observe mid-flight.
        var policy = ResolvePolicy(environment);

        var now = timeProvider.GetUtcNow();

        if (_cache.TryGetValue(environment, out var cached) && now - cached.ValidatedAt < CacheDuration)
        {
            Apply(environment, policy, cached.Result);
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
                Apply(environment, policy, cached.Result);
                return;
            }

            var result = await validator.ValidateAsync(environment, cancellationToken).ConfigureAwait(false);
            _cache[environment] = new CacheEntry(result, now);

            Apply(environment, policy, result);
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task EnsureCapabilityAsync(SqlEnvironment environment, Capability capability, CancellationToken cancellationToken)
    {
        // EnsureValidatedAsync already throws PermissionValidationFailedException, fail-closed,
        // for a failed inspection or a policy that rejects access outright. Reaching the line
        // below means access IS permitted, so CapabilityAuthorizer only needs AccessPermitted —
        // see its implementation, which never reads NoElevatedPermissionsDetected.
        await EnsureValidatedAsync(environment, cancellationToken).ConfigureAwait(false);

        var policy = ResolvePolicy(environment);
        var outcome = new PermissionPolicyOutcome(AccessPermitted: true, NoElevatedPermissionsDetected: true);

        if (!CapabilityAuthorizer.IsGranted(policy, outcome, capability))
        {
            logger.LogWarning(
                "Permission gate denied capability {Capability} for environment {Environment} under policy {Policy}.",
                capability, environment, policy);
            throw new CapabilityNotPermittedException(environment, policy, capability);
        }
    }

    private PermissionPolicy ResolvePolicy(SqlEnvironment environment)
    {
        // An environment reaching the gate without a registered profile is a configuration
        // drift this server has no safe interpretation for — fail closed exactly like an
        // unrecognized policy value would, rather than guessing Strict or MetadataOnly.
        if (!registry.TryGetProfile(environment, out var profile))
        {
            throw new PermissionValidationFailedException(environment, ["Environment is not configured on this server."]);
        }

        return profile.PermissionPolicy;
    }

    private void Apply(SqlEnvironment environment, PermissionPolicy policy, PermissionValidationResult result)
    {
        var outcome = PermissionPolicyDecision.Evaluate(policy, result);

        if (!outcome.NoElevatedPermissionsDetected && !result.InspectionFailed)
        {
            // Permitted-with-elevation (MetadataOnly) or blocked-with-elevation (Strict) —
            // either way this must never be silent.
            logger.LogWarning(
                "Permission gate observed elevated permission finding(s) for environment {Environment} under policy {Policy} (access permitted: {AccessPermitted}): {FindingCount} finding(s).",
                environment, policy, outcome.AccessPermitted, result.Findings.Count);
        }
        else if (!outcome.AccessPermitted)
        {
            logger.LogWarning("Permission gate blocking environment {Environment} under policy {Policy}: {FindingCount} finding(s).", environment, policy, result.Findings.Count);
        }

        if (!outcome.AccessPermitted)
        {
            throw new PermissionValidationFailedException(environment, result.Findings.Count > 0 ? result.Findings : ["Permission policy evaluation rejected access."]);
        }
    }

    private sealed record CacheEntry(PermissionValidationResult Result, DateTimeOffset ValidatedAt);
}

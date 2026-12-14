using ModelContextProtocol;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Models;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Concurrency;

namespace SqlServer.Mcp.Tools;

/// <summary>
/// Shared plumbing for every database tool: strict environment parsing (no silent fallback,
/// no production, no unknown names), mandatory permission-gate enforcement, bounded
/// concurrency, and translation of internal exceptions into sanitized
/// <see cref="McpException"/>s so nothing about server internals, connection strings, or raw
/// SQL errors ever reaches the MCP response.
/// </summary>
internal static class ToolSupport
{
    public static SqlEnvironment RequireEnvironment(string environment)
    {
        if (!SqlEnvironmentParser.TryParse(environment, out var parsed))
        {
            throw new McpException($"Unknown or disallowed environment '{environment}'. Valid values: Dev, Preprod.");
        }

        return parsed;
    }

    /// <summary>
    /// The mandatory path for every tool that touches one real environment. Validates
    /// permissions for that environment (via the cached, fail-closed <see cref="IPermissionGate"/>)
    /// before running <paramref name="action"/> — there is no way to reach the repository
    /// call without passing this check first.
    /// </summary>
    public static Task<T> RunAsync<T>(
        RequestThrottle throttle,
        IErrorSanitizer sanitizer,
        IPermissionGate permissionGate,
        SqlEnvironment environment,
        Func<Task<T>> action,
        CancellationToken cancellationToken)
        => RunGatedAsync(throttle, sanitizer, permissionGate, [environment], action, cancellationToken);

    /// <summary>
    /// Same as <see cref="RunAsync{T}"/> but validates every environment in
    /// <paramref name="environments"/> before running <paramref name="action"/>. Used by
    /// compare_procedures, which always touches both Dev and Preprod.
    /// </summary>
    public static async Task<T> RunGatedAsync<T>(
        RequestThrottle throttle,
        IErrorSanitizer sanitizer,
        IPermissionGate permissionGate,
        IReadOnlyList<SqlEnvironment> environments,
        Func<Task<T>> action,
        CancellationToken cancellationToken)
    {
        using var _ = await throttle.AcquireAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            foreach (var environment in environments)
            {
                await permissionGate.EnsureValidatedAsync(environment, cancellationToken).ConfigureAwait(false);
            }

            return await action().ConfigureAwait(false);
        }
        catch (McpException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            var sanitized = sanitizer.Sanitize(ex);
            throw new McpException($"[{sanitized.Category}] {sanitized.Message}");
        }
    }

    /// <summary>
    /// The mandatory path for every change-preparation tool: validates permissions AND the
    /// specific <see cref="Capability"/> the operation requires (via
    /// <see cref="IPermissionGate.EnsureCapabilityAsync"/>, which centralizes the policy lookup
    /// through <c>CapabilityAuthorizer</c>) before running <paramref name="action"/>. Strict and
    /// MetadataOnly reject every call through this path, since neither grants any capability
    /// beyond <c>MetadataInspection</c> — see <c>CapabilityNotPermittedException</c>.
    /// </summary>
    public static async Task<T> RunCapabilityGatedAsync<T>(
        RequestThrottle throttle,
        IErrorSanitizer sanitizer,
        IPermissionGate permissionGate,
        SqlEnvironment environment,
        Capability capability,
        Func<Task<T>> action,
        CancellationToken cancellationToken)
    {
        using var _ = await throttle.AcquireAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await permissionGate.EnsureCapabilityAsync(environment, capability, cancellationToken).ConfigureAwait(false);
            return await action().ConfigureAwait(false);
        }
        catch (McpException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            var sanitized = sanitizer.Sanitize(ex);
            throw new McpException($"[{sanitized.Category}] {sanitized.Message}");
        }
    }

    /// <summary>
    /// Bypasses the permission gate. Exempt by design, and ONLY for these two cases:
    /// list_environments (never touches a database at all) and check_connection (whose
    /// entire purpose IS the live, uncached permission check — gating it would prevent it
    /// from ever reporting a failure back to the caller instead of just throwing).
    /// No other tool may use this method.
    /// </summary>
    public static async Task<T> RunUngatedAsync<T>(RequestThrottle throttle, IErrorSanitizer sanitizer, Func<Task<T>> action, CancellationToken cancellationToken)
    {
        using var _ = await throttle.AcquireAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (McpException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            var sanitized = sanitizer.Sanitize(ex);
            throw new McpException($"[{sanitized.Category}] {sanitized.Message}");
        }
    }

    public static PaginationRequest Paginate(int? skip, int? take) => PaginationRequest.Create(skip, take);

    /// <summary>
    /// Clamps a caller-supplied max-definition-length argument into a sane, positive range so
    /// a negative or zero value can never reach string-slicing code, and so a caller can
    /// never request more than the server's configured absolute ceiling.
    /// </summary>
    public static int ClampDefinitionLength(int? requested, int serverMaximum)
    {
        if (requested is null || requested <= 0)
        {
            return serverMaximum;
        }

        return Math.Min(requested.Value, serverMaximum);
    }

    public const string EnvironmentDescription = "Target environment. Must be exactly 'Dev' or 'Preprod'. Production is never a valid value.";
}

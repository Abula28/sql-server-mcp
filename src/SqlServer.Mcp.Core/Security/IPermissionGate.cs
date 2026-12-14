namespace SqlServer.Mcp.Core.Security;

/// <summary>
/// The single mandatory choke point between an MCP tool and the database: every tool that
/// touches a real environment must call <see cref="EnsureValidatedAsync"/> before doing
/// anything else. It wraps <see cref="IPermissionValidator"/> with a short-lived cache so
/// permission checks don't double the latency of every call, but it is still fail-closed —
/// a failing or erroring validation is never treated as "probably fine."
/// </summary>
public interface IPermissionGate
{
    /// <summary>
    /// Throws <see cref="PermissionValidationFailedException"/> if the environment's
    /// configured principal currently holds (or appears to hold, on validation failure) a
    /// dangerous permission. Returns normally only when validation has succeeded, either just
    /// now or within the cache window.
    /// </summary>
    Task EnsureValidatedAsync(SqlEnvironment environment, CancellationToken cancellationToken);

    /// <summary>
    /// Runs the same mandatory, fail-closed validation as <see cref="EnsureValidatedAsync"/>,
    /// then additionally throws <see cref="CapabilityNotPermittedException"/> if
    /// <paramref name="capability"/> is not granted by the environment's configured
    /// <see cref="PermissionPolicy"/> (via <see cref="CapabilityAuthorizer"/>). This is the
    /// single centralized choke point for every change-preparation (or future) operation that
    /// requires more than bare metadata access — individual tools must call this instead of
    /// comparing <see cref="PermissionPolicy"/> values themselves.
    /// </summary>
    Task EnsureCapabilityAsync(SqlEnvironment environment, Capability capability, CancellationToken cancellationToken);
}

/// <summary>
/// Raised by <see cref="IPermissionGate"/> when an environment's database principal fails
/// permission validation. The findings list contains only role/permission names — never
/// connection strings or credentials — so it is safe to surface directly to the MCP caller.
/// </summary>
public sealed class PermissionValidationFailedException(SqlEnvironment environment, IReadOnlyList<string> findings)
    : Exception($"Permission validation failed for environment '{environment}': {string.Join("; ", findings)}")
{
    public SqlEnvironment Environment { get; } = environment;

    public IReadOnlyList<string> Findings { get; } = findings;
}

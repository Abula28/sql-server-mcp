namespace SqlServer.ReadOnly.Core.Security;

/// <summary>
/// Resolves a database connection string for a given environment without ever exposing the
/// credential to callers outside the Infrastructure layer. Implementations must source
/// secrets from an OS-protected store (Windows Credential Manager) or Windows Integrated
/// Authentication — never from plaintext configuration, environment variables, or MCP tool
/// arguments.
/// </summary>
public interface ICredentialProvider
{
    /// <summary>
    /// Builds a complete, ready-to-use SqlConnection connection string for the given
    /// environment's configured server/database, injecting whatever authentication material
    /// is required. Throws <see cref="CredentialNotConfiguredException"/> if no credential has
    /// been provisioned (fail closed — never falls back to an unauthenticated or
    /// lower-privilege path).
    /// </summary>
    string BuildConnectionString(EnvironmentProfile profile);
}

public sealed class CredentialNotConfiguredException(string environmentName)
    : Exception($"No credential is configured for environment '{environmentName}'. Run the Setup utility manually to provision one.");

/// <summary>
/// Raised when the OS-protected credential store itself could not be read — distinct from
/// <see cref="CredentialNotConfiguredException"/> (nothing provisioned under that key, a
/// configuration problem) versus this (the store was reachable but reading it failed for some
/// other reason, e.g. the credential subsystem rejected the read). <paramref name="win32Error"/>
/// is a Win32 error code only — never a message, since Win32 error text can occasionally echo
/// back part of the request.
/// </summary>
public sealed class CredentialStoreAccessException(int win32Error)
    : Exception($"Windows Credential Manager read failed (Win32 error {win32Error}).")
{
    public int Win32Error { get; } = win32Error;
}

/// <summary>
/// Administrator-controlled, allowlisted connection target for one environment. These values
/// come only from the server's own configuration file — never from MCP caller input — so a
/// caller can never redirect the server at an arbitrary host or database.
///
/// <see cref="Encrypt"/> and <see cref="TrustServerCertificate"/> default to the secure
/// position (encrypted, validated) everywhere a profile is constructed from config binding —
/// see <see cref="SqlServer.ReadOnly.Infrastructure.Configuration.EnvironmentConfig"/>. Nothing
/// in this codebase ever flips either of them to a less secure value automatically (e.g. as a
/// fallback after a failed connection); the only way either becomes non-default is an explicit,
/// administrator-authored entry in appsettings.json or appsettings.Local.json.
/// </summary>
public sealed record EnvironmentProfile(
    SqlEnvironment Environment,
    string ServerName,
    string DatabaseName,
    bool UseIntegratedAuth,
    string? CredentialKey,
    bool Encrypt,
    bool TrustServerCertificate,
    string? HostNameInCertificate);

/// <summary>
/// Validates that the configured database principal has only the narrow, read-only
/// permissions this server requires. Must fail closed: any ambiguity, query error, or
/// detection of an elevated/dangerous permission results in validation failure, not a
/// best-effort pass.
/// </summary>
public interface IPermissionValidator
{
    Task<PermissionValidationResult> ValidateAsync(SqlEnvironment environment, CancellationToken cancellationToken);
}

public sealed record PermissionValidationResult(bool IsValid, IReadOnlyList<string> Findings);

/// <summary>
/// Strips exception detail (server names, raw T-SQL, driver internals, stack traces) down to
/// a caller-safe category + message so that MCP tool responses and logs never leak internal
/// infrastructure detail or credentials.
/// </summary>
public interface IErrorSanitizer
{
    SanitizedError Sanitize(Exception exception);
}

public sealed record SanitizedError(string Category, string Message);

/// <summary>
/// Best-effort, conservative detector for secret-shaped substrings (connection strings,
/// password literals, API keys, tokens) inside SQL definitions returned to the caller.
/// This is a mitigation, not a guarantee — proprietary source code may still contain
/// sensitive business logic that this detector does not recognize as a "secret".
/// </summary>
public interface ISecretRedactor
{
    string Redact(string text);
}

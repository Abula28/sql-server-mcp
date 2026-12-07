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
/// <summary>
/// <see cref="PermissionPolicy"/> defaults to <see cref="PermissionPolicy.Strict"/> everywhere a
/// profile is constructed from config binding, for the same reason <see cref="Encrypt"/> and
/// <see cref="TrustServerCertificate"/> do: nothing in this codebase ever changes it
/// automatically (e.g. after a failed connection or a permission-validation failure) — the only
/// way it becomes <see cref="PermissionPolicy.MetadataOnly"/> is an explicit, administrator-
/// authored entry in appsettings.json or appsettings.Local.json, validated at startup.
/// </summary>
public sealed record EnvironmentProfile(
    SqlEnvironment Environment,
    string ServerName,
    string DatabaseName,
    bool UseIntegratedAuth,
    string? CredentialKey,
    bool Encrypt,
    bool TrustServerCertificate,
    string? HostNameInCertificate,
    PermissionPolicy PermissionPolicy = PermissionPolicy.Strict);

/// <summary>
/// Raised at startup when an environment's configured <c>PermissionPolicy</c> value cannot be
/// parsed. Deliberately fails closed by refusing to register the environment at all AND
/// surfacing an explicit error (never silently dropping the entry and continuing as if it were
/// absent) — a typo in this specific field must be loud, not quietly permissive. The message
/// contains only the environment name and the fixed list of valid values, never the invalid
/// raw string, to avoid echoing arbitrary configuration content back into logs or exceptions.
/// </summary>
public sealed class InvalidPermissionPolicyConfigurationException(string environmentName)
    : Exception($"Environment '{environmentName}' has an invalid or unrecognized PermissionPolicy configured. Valid values: Strict, MetadataOnly.");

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

/// <summary>
/// <paramref name="IsValid"/> is true only when the inspection ran successfully AND found no
/// dangerous role membership or permission. <paramref name="InspectionFailed"/> distinguishes
/// *why* it might be false: true means the check itself could not be completed (connection
/// error, timeout, unexpected exception) and must always be treated as fail-closed regardless
/// of policy; false with a non-empty <paramref name="Findings"/> means the check ran fine and
/// positively detected an elevated permission — a case <see cref="PermissionPolicy.MetadataOnly"/>
/// is allowed to downgrade to a warning. This inspection is a fixed, non-exhaustive set of
/// role/permission checks (see <see cref="PermissionPolicyDecision"/> callers) — a clean result
/// is evidence of no *detected* elevation, never a comprehensive guarantee of database-level
/// read-only enforcement.
/// </summary>
public sealed record PermissionValidationResult(bool IsValid, IReadOnlyList<string> Findings, bool InspectionFailed = false);

/// <summary>
/// Controls how a configured environment's elevated-permission findings are handled. This
/// never changes what the server itself can execute — see <see cref="PermissionPolicyDecision"/>
/// and <c>PermissionGate</c> — it only changes whether a detected elevated permission blocks
/// access outright or is permitted with a loud warning for an explicitly approved account.
/// </summary>
public enum PermissionPolicy
{
    /// <summary>
    /// Default, recommended policy. Any detected elevated permission — or any failure to
    /// complete the inspection — blocks access. This is the server's original fail-closed
    /// behavior and nothing here may ever auto-downgrade an environment away from it.
    /// </summary>
    Strict = 0,

    /// <summary>
    /// Explicitly configured per environment by an administrator for an approved developer
    /// account that is known to hold elevated database permissions (e.g. db_owner). Detected
    /// elevated permissions are reported as security warnings instead of rejected. A failed
    /// inspection still blocks access, identically to <see cref="Strict"/>. This policy never
    /// grants the server itself any new executable capability — it only changes how an
    /// out-of-band fact about the underlying principal is reported versus enforced.
    /// </summary>
    MetadataOnly = 1,
}

/// <summary>
/// Parses an administrator-configured policy string against the strict allowlist. Unknown or
/// malformed values (typos, blank, anything other than exactly "Strict" or "MetadataOnly") are
/// rejected, never coerced or defaulted — callers must treat a parse failure as a configuration
/// error, not silently fall back to a permissive or even a default policy.
/// </summary>
public static class PermissionPolicyParser
{
    public static bool TryParse(string? value, out PermissionPolicy policy)
    {
        policy = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        switch (value.Trim().ToUpperInvariant())
        {
            case "STRICT":
                policy = PermissionPolicy.Strict;
                return true;
            case "METADATAONLY":
                policy = PermissionPolicy.MetadataOnly;
                return true;
            default:
                return false;
        }
    }
}

/// <summary>
/// The single source of truth for turning a permission inspection result into an access
/// decision under a given policy. Both the enforcement path (<c>PermissionGate</c>) and the
/// reporting path (<c>ConnectionDiagnosticsService</c>/check_connection) call this so they can
/// never disagree about whether access is permitted.
/// </summary>
public static class PermissionPolicyDecision
{
    public static PermissionPolicyOutcome Evaluate(PermissionPolicy policy, PermissionValidationResult result)
    {
        // A failed inspection is always fail-closed, for every policy, defined or not — there
        // is nothing to apply a policy TO when the check itself could not be completed.
        if (result.InspectionFailed)
        {
            return new PermissionPolicyOutcome(AccessPermitted: false, NoElevatedPermissionsDetected: false);
        }

        var noElevatedPermissionsDetected = result.Findings.Count == 0;

        return policy switch
        {
            PermissionPolicy.Strict => new PermissionPolicyOutcome(noElevatedPermissionsDetected, noElevatedPermissionsDetected),
            PermissionPolicy.MetadataOnly => new PermissionPolicyOutcome(AccessPermitted: true, noElevatedPermissionsDetected),
            // Any value outside the defined enum (e.g. an undefined numeric cast that bypassed
            // PermissionPolicyParser entirely) is treated as an unrecognized policy and rejected
            // — never treated as equivalent to Strict or, worse, MetadataOnly by accident.
            _ => new PermissionPolicyOutcome(AccessPermitted: false, noElevatedPermissionsDetected),
        };
    }
}

/// <summary>
/// <paramref name="NoElevatedPermissionsDetected"/> reflects only the fixed, non-exhaustive set
/// of role/permission checks <c>PermissionValidator</c> performs. It is deliberately NOT named
/// after "read-only" or "least privilege" — this server cannot verify every possible way a
/// principal could hold write/DDL/admin capability, so a true value here means "nothing this
/// server's specific checks look for was found," not a comprehensive guarantee.
/// </summary>
public sealed record PermissionPolicyOutcome(bool AccessPermitted, bool NoElevatedPermissionsDetected);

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

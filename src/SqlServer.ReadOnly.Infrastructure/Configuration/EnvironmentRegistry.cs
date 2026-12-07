using Microsoft.Extensions.Options;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Security;

namespace SqlServer.ReadOnly.Infrastructure.Configuration;

/// <summary>
/// Builds the allowlist of reachable environments strictly from administrator configuration.
/// Fails closed: if an environment entry is present but malformed (missing server/database
/// name), it is dropped rather than registered with a guessed value. "Production" and any
/// other unrecognized key are never admitted, even if present in configuration.
/// </summary>
public sealed class EnvironmentRegistry : IEnvironmentRegistry
{
    private readonly Dictionary<SqlEnvironment, EnvironmentProfile> _profiles = new();

    public EnvironmentRegistry(IOptions<ServerRootOptions> options)
    {
        foreach (var (key, config) in options.Value.Environments)
        {
            if (!SqlEnvironmentParser.TryParse(key, out var environment))
            {
                // Unknown or forbidden environment name (e.g. "Production") — skip silently,
                // never admit it into the allowlist.
                continue;
            }

            if (string.IsNullOrWhiteSpace(config.ServerName) || string.IsNullOrWhiteSpace(config.DatabaseName))
            {
                continue;
            }

            if (!config.UseIntegratedAuth && string.IsNullOrWhiteSpace(config.CredentialKey))
            {
                // SQL auth requested but no credential key configured — cannot resolve a
                // secret later, so refuse to register this environment at all.
                continue;
            }

            // Unlike the malformed-field cases above (silently dropped — the entry is simply
            // incomplete), an invalid PermissionPolicy value is a security-relevant typo that
            // must be loud: it throws and takes the whole server down at startup instead of
            // quietly continuing without this environment. See
            // InvalidPermissionPolicyConfigurationException for why.
            if (!PermissionPolicyParser.TryParse(config.PermissionPolicy, out var permissionPolicy))
            {
                throw new InvalidPermissionPolicyConfigurationException(key);
            }

            _profiles[environment] = new EnvironmentProfile(
                environment,
                config.ServerName.Trim(),
                config.DatabaseName.Trim(),
                config.UseIntegratedAuth,
                config.CredentialKey?.Trim(),
                config.Encrypt,
                config.TrustServerCertificate,
                string.IsNullOrWhiteSpace(config.HostNameInCertificate) ? null : config.HostNameInCertificate.Trim(),
                permissionPolicy);
        }
    }

    public IReadOnlyList<SqlEnvironment> ConfiguredEnvironments => _profiles.Keys.ToList();

    public bool TryGetProfile(SqlEnvironment environment, out EnvironmentProfile profile)
        => _profiles.TryGetValue(environment, out profile!);
}

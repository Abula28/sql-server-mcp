using System.ComponentModel.DataAnnotations;

namespace SqlServer.ReadOnly.Infrastructure.Configuration;

/// <summary>
/// Administrator-controlled, non-secret connection target for one environment. Bound from
/// appsettings.json / appsettings.{Environment}.json. Contains no credentials — only server
/// name, database name, and the authentication *mode* to use.
/// </summary>
public sealed class EnvironmentConfig
{
    [Required]
    public string ServerName { get; set; } = string.Empty;

    [Required]
    public string DatabaseName { get; set; } = string.Empty;

    /// <summary>
    /// When true, uses Windows Integrated Authentication and no credential lookup occurs.
    /// When false, a credential must have been separately provisioned via the Setup utility
    /// under <see cref="CredentialKey"/>, stored in Windows Credential Manager.
    /// </summary>
    public bool UseIntegratedAuth { get; set; } = true;

    /// <summary>
    /// Windows Credential Manager target name to look up when <see cref="UseIntegratedAuth"/>
    /// is false. Never a credential value itself.
    /// </summary>
    public string? CredentialKey { get; set; }
}

public sealed class ServerRootOptions
{
    public const string SectionName = "SqlServerReadOnlyMcp";

    /// <summary>
    /// Strict allowlist keyed by environment name ("Dev", "Preprod"). Any other key
    /// (including "Production") is ignored by the registry and never becomes reachable.
    /// </summary>
    public Dictionary<string, EnvironmentConfig> Environments { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public int ConnectTimeoutSeconds { get; set; } = 10;

    public int CommandTimeoutSeconds { get; set; } = 30;

    public int MaxConcurrentRequests { get; set; } = 4;

    public int MaxDefinitionLength { get; set; } = 200_000;
}

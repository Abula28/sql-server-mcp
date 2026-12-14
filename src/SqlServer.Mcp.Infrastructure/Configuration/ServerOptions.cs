using System.ComponentModel.DataAnnotations;

namespace SqlServer.Mcp.Infrastructure.Configuration;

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

    /// <summary>
    /// Whether to encrypt the connection. Defaults to true. Setting this to false disables
    /// encryption entirely — all traffic, including query results, travels in plaintext on
    /// the network. This is never the right permanent setting; it exists only so an
    /// administrator can make a deliberate, documented, temporary exception (e.g. while
    /// diagnosing a TLS problem) via appsettings.Local.json. There is no code path in this
    /// project that flips this automatically — it is read as-is from configuration.
    /// </summary>
    public bool Encrypt { get; set; } = true;

    /// <summary>
    /// Whether to skip TLS certificate validation. Defaults to false. Setting this to true
    /// means the server's identity is not verified at all, which permits an
    /// undetectable man-in-the-middle attack. This is a deliberate, administrator-approved
    /// override for a known, specific certificate trust problem — never a default, and never
    /// something this project enables on its own. Prefer <see cref="HostNameInCertificate"/>
    /// over this when the real problem is a hostname mismatch rather than an actually
    /// untrusted certificate.
    /// </summary>
    public bool TrustServerCertificate { get; set; } = false;

    /// <summary>
    /// Optional. The hostname SQL Server's certificate should be validated against, when it
    /// differs from <see cref="ServerName"/> (e.g. connecting by IP address, or through a
    /// load balancer/alias not reflected in the certificate's subject name). This is the
    /// SECURE fix for a certificate hostname mismatch — unlike <see cref="TrustServerCertificate"/>,
    /// it still fully validates the certificate, just against a different name. Ignored when
    /// <see cref="TrustServerCertificate"/> is true, since no validation occurs in that case.
    /// </summary>
    public string? HostNameInCertificate { get; set; }

    /// <summary>
    /// "Strict" (default), "MetadataOnly", or "ApprovedChanges" — see
    /// <see cref="SqlServer.Mcp.Core.Security.PermissionPolicy"/>. Parsed and validated by
    /// <see cref="SqlServer.Mcp.Infrastructure.Configuration.EnvironmentRegistry"/>; an
    /// unrecognized value fails server startup rather than silently dropping this environment
    /// or falling back to a default.
    /// </summary>
    public string PermissionPolicy { get; set; } = "Strict";
}

public sealed class ServerRootOptions
{
    public const string SectionName = "SqlServerMcp";

    /// <summary>
    /// Strict allowlist keyed by environment name ("Dev", "Preprod"). Any other key
    /// (including "Production") is ignored by the registry and never becomes reachable.
    /// </summary>
    public Dictionary<string, EnvironmentConfig> Environments { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public int ConnectTimeoutSeconds { get; set; } = 10;

    public int CommandTimeoutSeconds { get; set; } = 30;

    public int MaxConcurrentRequests { get; set; } = 4;

    public int MaxDefinitionLength { get; set; } = 200_000;

    /// <summary>
    /// Local directory (relative paths resolve against the server's content root) where change
    /// proposals and their audit trail are persisted as JSON — never inside the target
    /// database, and never containing credentials. Shared, by configuration, between this MCP
    /// server (which can only create/read/cancel proposals — see
    /// <see cref="SqlServer.Mcp.Core.ChangeManagement.IChangeProposalAuthoring"/>) and the
    /// separate, human-operated <c>SqlServer.Mcp.Approval</c> utility (the only process that can
    /// record an approval/rejection decision — see
    /// <see cref="SqlServer.Mcp.Core.ChangeManagement.IChangeApprovalRecorder"/>). Defaults to a
    /// folder next to the server executable so a fresh install works without any extra
    /// configuration.
    /// </summary>
    public string ChangeProposalsDirectory { get; set; } = "change-proposals";

    /// <summary>
    /// How long a proposal may sit in <see cref="SqlServer.Mcp.Core.ChangeManagement.ProposalStatus.PendingApproval"/>
    /// (or an earlier non-terminal status) before it is eligible to be reported/transitioned as
    /// <see cref="SqlServer.Mcp.Core.ChangeManagement.ProposalStatus.Expired"/>. Expiry is
    /// computed on read, never by a background job.
    /// </summary>
    public int ProposalExpiryHours { get; set; } = 168; // 7 days
}

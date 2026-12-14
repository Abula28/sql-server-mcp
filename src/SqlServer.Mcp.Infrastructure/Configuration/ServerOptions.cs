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

    /// <summary>
    /// Windows Credential Manager target name for the SEPARATE SQL credential the authorized
    /// execution utility must use for this environment — never the same value as
    /// <see cref="CredentialKey"/>, and only ever meaningful in that separate utility's own
    /// `appsettings.json` (the MCP host's configuration should leave this unset; it has no use
    /// for it and no code path reads it). See
    /// <see cref="SqlServer.Mcp.Core.Security.EnvironmentProfile.ExecutionCredentialKey"/> and
    /// `docs/SECURITY.md` "Execution authorization boundary".
    /// </summary>
    public string? ExecutionCredentialKey { get; set; }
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

    /// <summary>
    /// Maximum wall-clock duration (seconds) the authorized execution utility will allow a
    /// single approved script to run before cancelling it. A cancellation this causes does
    /// NOT mean the script's effects were rolled back — see
    /// <see cref="SqlServer.Mcp.Core.ChangeManagement.ExecutionOutcome.Unknown"/>.
    /// </summary>
    public int MaxExecutionDurationSeconds { get; set; } = 300;

    /// <summary>Per-batch command timeout (seconds), passed to <c>SqlCommand.CommandTimeout</c>
    /// for each GO-separated batch during authorized execution.</summary>
    public int ExecutionCommandTimeoutSeconds { get; set; } = 60;

    /// <summary>Maximum number of result sets sampled per batch during authorized execution.
    /// Additional result sets are still consumed (so later batches/affected-row counts remain
    /// accurate) but their row data is not captured.</summary>
    public int MaxExecutionResultSets { get; set; } = 5;

    /// <summary>Maximum number of rows sampled per captured result set during authorized
    /// execution. The actual row count returned by SQL Server is still reported; only the
    /// SAMPLE of row data is bounded.</summary>
    public int MaxExecutionResultRows { get; set; } = 50;

    /// <summary>Maximum length (characters) any single captured cell value is truncated to
    /// during authorized execution, to bound response size regardless of column content.</summary>
    public int MaxExecutionCellLength { get; set; } = 2000;
}

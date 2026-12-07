namespace SqlServer.ReadOnly.Core.Diagnostics;

/// <summary>
/// Ordered stages a connection attempt passes through. Stages 3-6 (NetworkConnection through
/// DatabaseAccess) all happen inside a single underlying SqlConnection.OpenAsync call — ADO.NET
/// does not expose separate hooks for "TCP connected" vs "TLS handshake complete" vs "SQL
/// login accepted" as individually awaitable steps. The diagnostics classifier assigns a
/// best-effort single failure stage based on the shape of whatever exception that call threw;
/// see docs/LIMITATIONS.md for the honest limits of that classification.
/// </summary>
public enum ConnectionStage
{
    ConfigurationResolution,
    CredentialResolution,
    NetworkConnection,
    TlsHandshake,
    SqlAuthentication,
    DatabaseAccess,
    PermissionValidation,
}

/// <summary>
/// The full, fixed set of diagnosable outcomes. "Unknown" is a deliberate, honest fallback —
/// it is always preferred over guessing a specific category the evidence doesn't actually
/// support.
/// </summary>
public enum ConnectionDiagnosticCode
{
    Success,
    CredentialKeyNotFound,
    CredentialRetrievalFailure,
    InvalidConfiguration,
    NetworkFailure,
    ConnectionTimeout,
    SqlAuthenticationFailure,
    DatabaseAccessDenied,
    UntrustedCertificate,
    CertificateHostnameMismatch,
    PermissionValidationFailure,
    UnknownConnectionFailure,
}

/// <summary>
/// Structured, sanitized result of a staged connection diagnostic. Every field here is safe to
/// return to an MCP caller and to log: no raw exception messages, no usernames/passwords, no
/// connection strings, no server addresses. <see cref="SqlErrorNumber"/> is included because a
/// bare SQL Server error NUMBER (e.g. 18456, 4060) is not sensitive on its own and is the single
/// most useful piece of information for a DBA diagnosing the specific failure.
/// </summary>
public sealed record ConnectionDiagnosticResult(
    bool Succeeded,
    ConnectionDiagnosticCode Code,
    ConnectionStage? FailedStage,
    int? SqlErrorNumber,
    string Summary,
    string Troubleshooting,
    IReadOnlyList<ConnectionStage> StagesReached,
    IReadOnlyList<ConnectionStage> StagesNotReached);

/// <summary>
/// Runs a full staged connection attempt for diagnostic purposes (used by check_connection) and
/// classifies exactly where and why it failed, instead of collapsing every failure into one
/// generic "connection could not be established" message.
/// </summary>
public interface IConnectionDiagnosticsService
{
    Task<ConnectionDiagnosticResult> DiagnoseAsync(SqlEnvironment environment, CancellationToken cancellationToken);
}

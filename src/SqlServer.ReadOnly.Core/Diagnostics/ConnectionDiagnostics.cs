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
///
/// The <c>Configured*</c> fields report what this environment's configuration SAYS, and the
/// <c>*Verified</c> fields report what was actually OBSERVED during this specific attempt —
/// these are deliberately kept separate so a caller can never read "TrustServerCertificate is
/// configured false" as "the certificate was actually validated this time." A field is null
/// when the corresponding stage was never reached (e.g. after an InvalidConfiguration failure,
/// there is no profile to report TLS configuration from at all).
/// </summary>
public sealed record ConnectionDiagnosticResult(
    bool Succeeded,
    ConnectionDiagnosticCode Code,
    ConnectionStage? FailedStage,
    int? SqlErrorNumber,
    string Summary,
    string Troubleshooting,
    IReadOnlyList<ConnectionStage> StagesReached,
    IReadOnlyList<ConnectionStage> StagesNotReached,
    bool? ConfiguredEncrypt,
    bool? ConfiguredTrustServerCertificate,
    string? ConfiguredHostNameInCertificate,
    bool EncryptionVerified,
    bool CertificateValidationVerified,
    IReadOnlyList<string> SecurityWarnings);

/// <summary>
/// Pure, testable generation of the explicit security warnings a configuration implies,
/// independent of whether any particular connection attempt succeeded or failed — an
/// administrator who has set Encrypt=false or TrustServerCertificate=true for an environment
/// should see that warning on every check_connection call against it, success or failure,
/// never just once.
/// </summary>
public static class TlsSecurityWarnings
{
    public static IReadOnlyList<string> For(bool encrypt, bool trustServerCertificate)
    {
        var warnings = new List<string>();

        if (!encrypt)
        {
            warnings.Add("Encrypt=false: this connection is NOT encrypted. All traffic, including query results, travels in plaintext on the network. This should only ever be a deliberate, administrator-approved, temporary override — never a permanent setting.");
        }

        if (trustServerCertificate)
        {
            warnings.Add("TrustServerCertificate=true: the server's TLS certificate is NOT being validated. This permits an undetectable man-in-the-middle attack. This must be an explicit, administrator-approved override for a known certificate problem — prefer configuring HostNameInCertificate instead if the real issue is a hostname mismatch, which stays fully validated.");
        }

        return warnings;
    }
}

/// <summary>
/// Runs a full staged connection attempt for diagnostic purposes (used by check_connection) and
/// classifies exactly where and why it failed, instead of collapsing every failure into one
/// generic "connection could not be established" message.
/// </summary>
public interface IConnectionDiagnosticsService
{
    Task<ConnectionDiagnosticResult> DiagnoseAsync(SqlEnvironment environment, CancellationToken cancellationToken);
}

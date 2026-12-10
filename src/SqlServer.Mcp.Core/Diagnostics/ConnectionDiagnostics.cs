namespace SqlServer.Mcp.Core.Diagnostics;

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
/// The application-level operation that was in flight when a connection attempt failed.
/// ADO.NET collapses network connect, TLS handshake, and SQL login into one
/// SqlConnection.OpenAsync call with no separate hooks, so this cannot distinguish those three
/// from the exception shape alone (see <see cref="ConnectionStage"/> for that best-effort
/// classification instead). What CAN be known precisely is which of *our own* steps the
/// exception came out of, because <see cref="SqlServer.Mcp.Infrastructure.Connections.SqlConnectionFactory"/>
/// tags the exception with one of these values at the point it catches it — before any
/// stage-guessing happens. "Unknown" is a deliberate fallback for an exception that reached this
/// classifier without ever passing through that tagging (e.g. a direct unit-test exception).
/// </summary>
public enum ConnectionOperation
{
    Unknown,
    EnvironmentResolution,
    CredentialRetrieval,
    ConnectionStringConstruction,
    SqlConnectionConstruction,
    SqlConnectionOpen,
    PermissionValidation,
}

/// <summary>
/// The <see cref="Exception.Data"/> key <see cref="SqlServer.Mcp.Infrastructure.Connections.SqlConnectionFactory"/>
/// uses to tag which of its own steps threw, read back by
/// <see cref="SqlServer.Mcp.Infrastructure.Diagnostics.ConnectionFailureClassifier"/>. Centralized here so
/// the two sides of the tag can never drift apart.
/// </summary>
public static class ConnectionOperationTag
{
    public const string DataKey = "SqlServer.Mcp.ConnectionOperation";
}

/// <summary>
/// Structured, sanitized result of a staged connection diagnostic. Every field here is safe to
/// return to an MCP caller and to log: no raw exception messages, no usernames/passwords, no
/// connection strings, no server addresses. <see cref="SqlErrorNumber"/> is included because a
/// bare SQL Server error NUMBER (e.g. 18456, 4060) is not sensitive on its own and is the single
/// most useful piece of information for a DBA diagnosing the specific failure. The same
/// reasoning applies to <see cref="ExceptionType"/>/<see cref="InnerExceptionTypes"/> (a .NET
/// type name, never a message), <see cref="HResult"/>, <see cref="SqlErrorState"/>,
/// <see cref="SqlErrorClass"/>, <see cref="SocketErrorCode"/>, and <see cref="NativeErrorCode"/>
/// — all are documented, non-sensitive diagnostic codes, never free-form text.
///
/// The <c>Configured*</c> fields report what this environment's configuration SAYS, and the
/// <c>*Verified</c> fields report what was actually OBSERVED during this specific attempt —
/// these are deliberately kept separate so a caller can never read "TrustServerCertificate is
/// configured false" as "the certificate was actually validated this time." A field is null
/// when the corresponding stage was never reached (e.g. after an InvalidConfiguration failure,
/// there is no profile to report TLS configuration from at all).
///
/// <see cref="FailedStage"/> is null when the exception's shape did not match any recognized
/// pattern — in that case this never pretends a later stage (TLS, SQL auth, ...) was reached or
/// not reached; see <see cref="Operation"/> for what IS known in that situation.
/// </summary>
/// <summary>
/// The permission-policy fields below are deliberately split so a <c>MetadataOnly</c>
/// connection using an elevated principal can never be misread as having passed strict
/// least-privilege validation: <see cref="ConfiguredPermissionPolicy"/>/<see cref="MetadataAccessPermitted"/>
/// report what the *configured policy* allows, while <see cref="NoElevatedPermissionsDetected"/>
/// reports the inspection's own finding independent of policy. A successful
/// <see cref="Succeeded"/> under <c>MetadataOnly</c> with <see cref="NoElevatedPermissionsDetected"/>
/// false means "access is permitted under the policy you explicitly configured," never "the
/// principal is least-privilege." <see cref="AvailableCapabilities"/> and
/// <see cref="ChangePreparationPermitted"/> report the output of
/// <see cref="SqlServer.Mcp.Core.Security.CapabilityAuthorizer"/> for this call: which
/// <see cref="SqlServer.Mcp.Core.Security.Capability"/> values the configured policy grants
/// given this inspection's outcome, both null whenever permission validation was never reached.
/// A true <see cref="ChangePreparationPermitted"/> means the policy permits that capability —
/// it does NOT mean a change-preparation tool exists to exercise it; none does yet.
/// <see cref="ApplicationEnforcesMetadataOnlyAccess"/> is a fixed
/// architectural fact (this server only ever issues its own predefined metadata queries) and is
/// always true regardless of connection outcome — it is reported here so a caller never has to
/// infer it, not because it varies.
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
    IReadOnlyList<string> SecurityWarnings,
    string? ExceptionType,
    IReadOnlyList<string> InnerExceptionTypes,
    string? HResult,
    byte? SqlErrorState,
    byte? SqlErrorClass,
    string? SocketErrorCode,
    int? NativeErrorCode,
    ConnectionOperation? Operation,
    string? ConfiguredPermissionPolicy = null,
    bool? PermissionInspectionSucceeded = null,
    bool? NoElevatedPermissionsDetected = null,
    bool? MetadataAccessPermitted = null,
    bool ApplicationEnforcesMetadataOnlyAccess = true,
    IReadOnlyList<string>? PermissionFindings = null,
    IReadOnlyList<string>? AvailableCapabilities = null,
    bool? ChangePreparationPermitted = null);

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

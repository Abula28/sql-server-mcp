using System.Net.Sockets;
using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Connections;

namespace SqlServer.ReadOnly.Infrastructure.Diagnostics;

/// <summary>
/// A small, deliberately exception-type-free summary of "what shape of failure happened",
/// extracted from a real exception by <see cref="ConnectionFailureClassifier.ExtractSignal"/>.
/// Classification (<see cref="ConnectionFailureClassifier.ClassifyFromSignal"/>) operates only
/// on this struct, which makes it fully unit-testable with synthetic data — SqlException has
/// no public constructor, so tests can never build a real one with a chosen error Number, but
/// they can build a ConnectionFailureSignal directly to exercise every classification branch.
/// </summary>
public sealed record ConnectionFailureSignal(
    int? SqlErrorNumber,
    bool IsSocketException,
    bool IsCertificateTrustFailure,
    bool IsCertificateNameMismatch,
    bool IsTimeout,
    bool IsCredentialNotConfigured,
    bool IsCredentialStoreAccessFailure,
    bool IsEnvironmentNotAllowed,
    bool IsPermissionValidationFailure);

/// <summary>
/// Classifies a connection failure into one of the fixed <see cref="ConnectionDiagnosticCode"/>
/// values and the <see cref="ConnectionStage"/> it most likely failed at. This is explicitly
/// best-effort: ADO.NET collapses network/TLS/SQL-login/database-access failures into a single
/// SqlConnection.OpenAsync call, so classification works backward from the shape of whatever
/// exception came out (type, inner exception chain, HResult, SqlException.Number) rather than
/// from any direct signal about which network-level step failed. When the evidence doesn't
/// clearly support a specific category, this always prefers UnknownConnectionFailure over
/// guessing — an honest "unknown" is more useful to a DBA than a confidently wrong category.
/// </summary>
public static class ConnectionFailureClassifier
{
    // CryptUI/CAPI2 HRESULTs for the two certificate failure shapes we distinguish. These are
    // standard, publicly documented Windows error codes — not sensitive.
    private const int CertUntrustedRoot = unchecked((int)0x800B0109); // CERT_E_UNTRUSTEDROOT
    private const int CertExpired = unchecked((int)0x800B0101);       // CERT_E_EXPIRED
    private const int CertNameMismatch = unchecked((int)0x800B010F);  // CERT_E_CN_NO_MATCH

    public static ConnectionFailureSignal ExtractSignal(Exception exception)
    {
        var sqlErrorNumber = (int?)null;
        var isSocket = false;
        var isCertTrust = false;
        var isCertName = false;
        var isTimeout = exception is TimeoutException or OperationCanceledException;

        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is SqlException sqlEx)
            {
                sqlErrorNumber ??= sqlEx.Number;
            }

            if (current is SocketException)
            {
                isSocket = true;
            }

            // Deliberately keyed off Exception.HResult rather than Win32Exception.ErrorCode:
            // Win32Exception's int constructor does not preserve an already-formed HRESULT
            // like CERT_E_UNTRUSTEDROOT as-is (it applies its own Win32-error-to-HRESULT
            // mapping), so a direct ErrorCode comparison against these HRESULT constants is
            // unreliable. In practice SqlClient/SChannel surface TLS failures as a plain
            // Exception (or AuthenticationException) with HResult already set to the real
            // HRESULT, which this check matches correctly.
            if (current.HResult == CertUntrustedRoot || current.HResult == CertExpired)
            {
                isCertTrust = true;
            }

            if (current.HResult == CertNameMismatch)
            {
                isCertName = true;
            }

            if (current is System.Security.Authentication.AuthenticationException)
            {
                // A generic TLS authentication failure with no more specific HResult we
                // recognize — treat as an untrusted-certificate shape rather than unknown,
                // since that is by far the most common cause in practice, but this is a
                // best-effort fallback, not a certainty.
                isCertTrust = isCertTrust || (!isCertName);
            }
        }

        return new ConnectionFailureSignal(
            sqlErrorNumber,
            isSocket,
            isCertTrust,
            isCertName,
            isTimeout,
            exception is CredentialNotConfiguredException,
            exception is CredentialStoreAccessException,
            exception is EnvironmentNotAllowedException,
            exception is PermissionValidationFailedException);
    }

    public static (ConnectionDiagnosticCode Code, ConnectionStage Stage) ClassifyFromSignal(ConnectionFailureSignal signal)
    {
        if (signal.IsEnvironmentNotAllowed)
        {
            return (ConnectionDiagnosticCode.InvalidConfiguration, ConnectionStage.ConfigurationResolution);
        }

        if (signal.IsCredentialNotConfigured)
        {
            return (ConnectionDiagnosticCode.CredentialKeyNotFound, ConnectionStage.CredentialResolution);
        }

        if (signal.IsCredentialStoreAccessFailure)
        {
            return (ConnectionDiagnosticCode.CredentialRetrievalFailure, ConnectionStage.CredentialResolution);
        }

        if (signal.IsPermissionValidationFailure)
        {
            return (ConnectionDiagnosticCode.PermissionValidationFailure, ConnectionStage.PermissionValidation);
        }

        // Certificate-shaped failures happen during the TLS handshake, before any SQL login
        // is attempted, so they take priority over SQL-error-number-based classification.
        if (signal.IsCertificateNameMismatch)
        {
            return (ConnectionDiagnosticCode.CertificateHostnameMismatch, ConnectionStage.TlsHandshake);
        }

        if (signal.IsCertificateTrustFailure)
        {
            return (ConnectionDiagnosticCode.UntrustedCertificate, ConnectionStage.TlsHandshake);
        }

        if (signal.SqlErrorNumber is { } number)
        {
            // Standard, publicly documented SQL Server error numbers. Not sensitive on their
            // own — no server name, credential, or query text is implied by the number alone.
            switch (number)
            {
                case 18456: // Login failed for user
                case 18452: // Login failed; not associated with a trusted SQL Server connection
                case 18470: // Login failed; account disabled
                    return (ConnectionDiagnosticCode.SqlAuthenticationFailure, ConnectionStage.SqlAuthentication);
                case 4060: // Cannot open database "X" requested by the login
                case 916:  // Server principal is not able to access database under current security context
                    return (ConnectionDiagnosticCode.DatabaseAccessDenied, ConnectionStage.DatabaseAccess);
                case -2: // Client-observed timeout
                    return (ConnectionDiagnosticCode.ConnectionTimeout, ConnectionStage.NetworkConnection);
                case -1:
                case 2:
                case 53:
                case 10060:
                    return (ConnectionDiagnosticCode.NetworkFailure, ConnectionStage.NetworkConnection);
            }
        }

        if (signal.IsTimeout)
        {
            return (ConnectionDiagnosticCode.ConnectionTimeout, ConnectionStage.NetworkConnection);
        }

        if (signal.IsSocketException)
        {
            return (ConnectionDiagnosticCode.NetworkFailure, ConnectionStage.NetworkConnection);
        }

        return (ConnectionDiagnosticCode.UnknownConnectionFailure, ConnectionStage.NetworkConnection);
    }

    public static string Troubleshooting(ConnectionDiagnosticCode code) => code switch
    {
        ConnectionDiagnosticCode.Success =>
            "No action needed.",
        ConnectionDiagnosticCode.CredentialKeyNotFound =>
            "No credential is stored under the configured CredentialKey. Run SqlServer.ReadOnly.Setup.exe to provision one, and confirm the CredentialKey in appsettings.json (or appsettings.Local.json) exactly matches the key you provisioned under.",
        ConnectionDiagnosticCode.CredentialRetrievalFailure =>
            "Windows Credential Manager could not be read, independent of whether a credential exists. Confirm the MCP server process is running as the same Windows user that provisioned the credential, and that Windows Credential Manager is not locked or unavailable.",
        ConnectionDiagnosticCode.InvalidConfiguration =>
            "The requested environment is not registered — check ServerName/DatabaseName are both non-empty in appsettings.json for this environment, and that UseIntegratedAuth/CredentialKey are consistent (a CredentialKey is required whenever UseIntegratedAuth is false).",
        ConnectionDiagnosticCode.NetworkFailure =>
            "The server could not be reached at the network level. Confirm the configured server name resolves and is reachable from this machine, that the SQL Server port is open, and that no firewall is blocking the connection.",
        ConnectionDiagnosticCode.ConnectionTimeout =>
            "The connection attempt did not complete within the configured timeout. This often indicates a network path issue (slow/blocked route) rather than the server being down. Consider increasing ConnectTimeoutSeconds if the server is known to be slow to respond, but investigate network latency first.",
        ConnectionDiagnosticCode.SqlAuthenticationFailure =>
            "The server rejected the login. For SQL authentication, verify the stored credential's username/password are correct and the login is not locked or disabled. For Windows Integrated Authentication, verify the MCP server process's Windows identity has a login on the target server.",
        ConnectionDiagnosticCode.DatabaseAccessDenied =>
            "The login succeeded but was denied access to the configured database. Ask the DBA to verify the principal has a user mapped in that specific database (see scripts/dba-setup-template.sql).",
        ConnectionDiagnosticCode.UntrustedCertificate =>
            "The server's TLS certificate was not trusted by this machine. This server never disables certificate validation to work around that — the correct fix is to ensure the certificate chains to a trusted root (e.g. install the CA certificate on this machine, or have the DBA issue a certificate from a trusted CA).",
        ConnectionDiagnosticCode.CertificateHostnameMismatch =>
            "The server's TLS certificate does not match the configured server name. Verify the ServerName in appsettings.json matches the name the certificate was actually issued for.",
        ConnectionDiagnosticCode.PermissionValidationFailure =>
            "The connection succeeded, but the configured database principal holds a disallowed permission (see the findings). Contact a DBA to correct the principal's permissions before using this environment further.",
        ConnectionDiagnosticCode.UnknownConnectionFailure =>
            "The failure did not match any recognized pattern. Check server-side logs (not available to this tool) or contact an administrator with the diagnostic code and stage reported here.",
        _ => "Contact an administrator.",
    };
}

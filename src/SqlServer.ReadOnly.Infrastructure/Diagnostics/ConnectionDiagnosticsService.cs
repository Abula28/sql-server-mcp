using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Connections;

namespace SqlServer.ReadOnly.Infrastructure.Diagnostics;

/// <summary>
/// Drives a full staged connection attempt for check_connection: resolve configuration, open a
/// connection (which itself resolves credentials, connects over the network, performs the TLS
/// handshake, and attempts SQL login/database access — all inside one
/// ISqlConnectionFactory.OpenAsync call), then validate permissions. Classifies exactly where
/// and why a failure happened using <see cref="ConnectionFailureClassifier"/>, and reports
/// which stages were reached versus never attempted.
/// </summary>
public sealed class ConnectionDiagnosticsService(
    IEnvironmentRegistry registry,
    ISqlConnectionFactory connectionFactory,
    IPermissionValidator permissionValidator) : IConnectionDiagnosticsService
{
    private static readonly ConnectionStage[] AllStages =
    [
        ConnectionStage.ConfigurationResolution,
        ConnectionStage.CredentialResolution,
        ConnectionStage.NetworkConnection,
        ConnectionStage.TlsHandshake,
        ConnectionStage.SqlAuthentication,
        ConnectionStage.DatabaseAccess,
        ConnectionStage.PermissionValidation,
    ];

    public async Task<ConnectionDiagnosticResult> DiagnoseAsync(SqlEnvironment environment, CancellationToken cancellationToken)
    {
        // Stage 1: configuration resolution. Checked explicitly (rather than relying solely on
        // the exception OpenAsync would throw) so a missing/malformed environment is reported
        // before any connection attempt — there is nothing further to diagnose once this fails.
        if (!registry.TryGetProfile(environment, out _))
        {
            return Failure(ConnectionDiagnosticCode.InvalidConfiguration, ConnectionStage.ConfigurationResolution, null);
        }

        try
        {
            await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            var signal = ConnectionFailureClassifier.ExtractSignal(ex);
            var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(signal);
            return Failure(code, stage, signal.SqlErrorNumber);
        }

        // Connection, TLS, SQL login, and database access all succeeded. Stage 7: permission
        // validation — the live, uncached check (this service IS check_connection's live
        // check; nothing here reads from IPermissionGate's cache).
        var permissionResult = await permissionValidator.ValidateAsync(environment, cancellationToken).ConfigureAwait(false);
        if (!permissionResult.IsValid)
        {
            return new ConnectionDiagnosticResult(
                Succeeded: false,
                Code: ConnectionDiagnosticCode.PermissionValidationFailure,
                FailedStage: ConnectionStage.PermissionValidation,
                SqlErrorNumber: null,
                Summary: $"Permission validation failed: {string.Join("; ", permissionResult.Findings)}",
                Troubleshooting: ConnectionFailureClassifier.Troubleshooting(ConnectionDiagnosticCode.PermissionValidationFailure),
                StagesReached: AllStages[..^1],
                StagesNotReached: []);
        }

        return new ConnectionDiagnosticResult(
            Succeeded: true,
            Code: ConnectionDiagnosticCode.Success,
            FailedStage: null,
            SqlErrorNumber: null,
            Summary: "Connection succeeded and permissions were validated.",
            Troubleshooting: ConnectionFailureClassifier.Troubleshooting(ConnectionDiagnosticCode.Success),
            StagesReached: AllStages,
            StagesNotReached: []);
    }

    private static ConnectionDiagnosticResult Failure(ConnectionDiagnosticCode code, ConnectionStage failedStage, int? sqlErrorNumber)
    {
        var failedIndex = Array.IndexOf(AllStages, failedStage);
        var reached = AllStages[..failedIndex];
        var notReached = AllStages[(failedIndex + 1)..];

        return new ConnectionDiagnosticResult(
            Succeeded: false,
            Code: code,
            FailedStage: failedStage,
            SqlErrorNumber: sqlErrorNumber,
            Summary: SummaryFor(code),
            Troubleshooting: ConnectionFailureClassifier.Troubleshooting(code),
            StagesReached: reached,
            StagesNotReached: notReached);
    }

    private static string SummaryFor(ConnectionDiagnosticCode code) => code switch
    {
        ConnectionDiagnosticCode.InvalidConfiguration => "The requested environment is not validly configured on this server.",
        ConnectionDiagnosticCode.CredentialKeyNotFound => "No credential is provisioned under the configured key.",
        ConnectionDiagnosticCode.CredentialRetrievalFailure => "The credential store could not be read.",
        ConnectionDiagnosticCode.NetworkFailure => "The server could not be reached over the network.",
        ConnectionDiagnosticCode.ConnectionTimeout => "The connection attempt timed out.",
        ConnectionDiagnosticCode.SqlAuthenticationFailure => "SQL Server rejected the login.",
        ConnectionDiagnosticCode.DatabaseAccessDenied => "The login succeeded but access to the configured database was denied.",
        ConnectionDiagnosticCode.UntrustedCertificate => "The server's TLS certificate is not trusted.",
        ConnectionDiagnosticCode.CertificateHostnameMismatch => "The server's TLS certificate does not match the configured server name.",
        ConnectionDiagnosticCode.PermissionValidationFailure => "The database principal failed permission validation.",
        _ => "The connection attempt failed for an unrecognized reason.",
    };
}

using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Diagnostics;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Connections;

namespace SqlServer.Mcp.Infrastructure.Diagnostics;

/// <summary>
/// Drives a full staged connection attempt for check_connection: resolve configuration, open a
/// connection (which itself resolves credentials, connects over the network, performs the TLS
/// handshake, and attempts SQL login/database access — all inside one
/// ISqlConnectionFactory.OpenAsync call), then validate permissions. Classifies exactly where
/// and why a failure happened using <see cref="ConnectionFailureClassifier"/>, reports which
/// stages were reached versus never attempted, and separately reports configured vs. verified
/// TLS properties plus any explicit security warnings implied by the configuration.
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
        // before any connection attempt — there is nothing further to diagnose once this fails,
        // and there is no profile to report TLS configuration from at all.
        if (!registry.TryGetProfile(environment, out var profile))
        {
            return Failure(ConnectionDiagnosticCode.InvalidConfiguration, ConnectionStage.ConfigurationResolution, null, null);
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
            return Failure(code, stage, signal, profile);
        }

        // Connection, TLS, SQL login, and database access all succeeded. Stage 7: permission
        // validation — the live, uncached check (this service IS check_connection's live
        // check; nothing here reads from IPermissionGate's cache).
        var permissionResult = await permissionValidator.ValidateAsync(environment, cancellationToken).ConfigureAwait(false);
        var warnings = new List<string>(TlsSecurityWarnings.For(profile.Encrypt, profile.TrustServerCertificate));
        var outcome = PermissionPolicyDecision.Evaluate(profile.PermissionPolicy, permissionResult);
        var grantedCapabilities = CapabilityAuthorizer.GrantedCapabilities(profile.PermissionPolicy, outcome);

        if ((profile.PermissionPolicy == PermissionPolicy.MetadataOnly || profile.PermissionPolicy == PermissionPolicy.ApprovedChanges)
            && !outcome.NoElevatedPermissionsDetected && !permissionResult.InspectionFailed)
        {
            // Never suppressed, never folded quietly into the generic TLS warning list without
            // this exact, explicit sentence — see CLAUDE.md requirement that neither policy's
            // connection using an elevated principal may misrepresent itself as read-only.
            var policyName = profile.PermissionPolicy == PermissionPolicy.MetadataOnly ? "MetadataOnly" : "ApprovedChanges";
            warnings.Add($"{policyName} policy is active. The database principal has elevated permissions. This MCP server restricts its own operations to predefined metadata queries{(profile.PermissionPolicy == PermissionPolicy.ApprovedChanges ? " and change-preparation (never execution)" : string.Empty)}, but the underlying database account is not read-only.");
        }

        if (profile.PermissionPolicy == PermissionPolicy.ApprovedChanges && outcome.AccessPermitted)
        {
            // Always present under ApprovedChanges, independent of elevation — this server does
            // not yet implement any tool that exercises Capability.ChangePreparation, so the
            // policy granting it must never be misread as "change preparation is available to
            // use right now."
            warnings.Add("ApprovedChanges policy is active. Change-proposal preparation tools (create/review/cancel a proposed SQL script) are enabled for this environment, but NO tool anywhere in this server can execute SQL, approve a proposal, or deploy it — those require a human running the separate SqlServer.Mcp.Approval utility and this organization's own authorized deployment mechanism.");
        }

        if (!outcome.AccessPermitted)
        {
            return new ConnectionDiagnosticResult(
                Succeeded: false,
                Code: ConnectionDiagnosticCode.PermissionValidationFailure,
                FailedStage: ConnectionStage.PermissionValidation,
                SqlErrorNumber: null,
                Summary: $"Permission validation failed: {string.Join("; ", permissionResult.Findings)}",
                Troubleshooting: ConnectionFailureClassifier.Troubleshooting(ConnectionDiagnosticCode.PermissionValidationFailure),
                StagesReached: AllStages[..^1],
                StagesNotReached: [],
                ConfiguredEncrypt: profile.Encrypt,
                ConfiguredTrustServerCertificate: profile.TrustServerCertificate,
                ConfiguredHostNameInCertificate: profile.HostNameInCertificate,
                // The connection itself succeeded (that's how we got here), so encryption and
                // certificate handling already happened exactly as configured — permission
                // validation failing afterward doesn't retroactively change that.
                EncryptionVerified: profile.Encrypt,
                CertificateValidationVerified: !profile.TrustServerCertificate,
                SecurityWarnings: warnings,
                ExceptionType: null,
                InnerExceptionTypes: [],
                HResult: null,
                SqlErrorState: null,
                SqlErrorClass: null,
                SocketErrorCode: null,
                NativeErrorCode: null,
                Operation: ConnectionOperation.PermissionValidation,
                ConfiguredPermissionPolicy: profile.PermissionPolicy.ToString(),
                PermissionInspectionSucceeded: !permissionResult.InspectionFailed,
                NoElevatedPermissionsDetected: outcome.NoElevatedPermissionsDetected,
                MetadataAccessPermitted: outcome.AccessPermitted,
                PermissionFindings: permissionResult.Findings,
                AvailableCapabilities: grantedCapabilities.Select(c => c.ToString()).OrderBy(x => x).ToList(),
                ChangePreparationPermitted: grantedCapabilities.Contains(Capability.ChangePreparation));
        }

        return new ConnectionDiagnosticResult(
            Succeeded: true,
            Code: ConnectionDiagnosticCode.Success,
            FailedStage: null,
            SqlErrorNumber: null,
            Summary: outcome.NoElevatedPermissionsDetected
                ? "Connection succeeded and permissions were validated."
                : $"Connection succeeded. Metadata access is permitted under the configured MetadataOnly policy, but the principal has elevated permissions: {string.Join("; ", permissionResult.Findings)}",
            Troubleshooting: ConnectionFailureClassifier.Troubleshooting(ConnectionDiagnosticCode.Success),
            StagesReached: AllStages,
            StagesNotReached: [],
            ConfiguredEncrypt: profile.Encrypt,
            ConfiguredTrustServerCertificate: profile.TrustServerCertificate,
            ConfiguredHostNameInCertificate: profile.HostNameInCertificate,
            EncryptionVerified: profile.Encrypt,
            CertificateValidationVerified: !profile.TrustServerCertificate,
            SecurityWarnings: warnings,
            ExceptionType: null,
            InnerExceptionTypes: [],
            HResult: null,
            SqlErrorState: null,
            SqlErrorClass: null,
            SocketErrorCode: null,
            NativeErrorCode: null,
            Operation: null,
            ConfiguredPermissionPolicy: profile.PermissionPolicy.ToString(),
            PermissionInspectionSucceeded: !permissionResult.InspectionFailed,
            NoElevatedPermissionsDetected: outcome.NoElevatedPermissionsDetected,
            MetadataAccessPermitted: outcome.AccessPermitted,
            PermissionFindings: permissionResult.Findings,
            AvailableCapabilities: grantedCapabilities.Select(c => c.ToString()).OrderBy(x => x).ToList(),
            ChangePreparationPermitted: grantedCapabilities.Contains(Capability.ChangePreparation));
    }

    private static ConnectionDiagnosticResult Failure(ConnectionDiagnosticCode code, ConnectionStage? failedStage, ConnectionFailureSignal? signal, EnvironmentProfile? profile)
    {
        IReadOnlyList<ConnectionStage> reached;
        IReadOnlyList<ConnectionStage> notReached;

        if (failedStage is { } stage)
        {
            var failedIndex = Array.IndexOf(AllStages, stage);
            reached = AllStages[..failedIndex];
            notReached = AllStages[(failedIndex + 1)..];
        }
        else
        {
            // The exception's shape did not match any recognized pattern, so the stage it
            // actually failed at is genuinely unknown — ADO.NET gives no way to tell
            // NetworkConnection, TlsHandshake, SqlAuthentication, and DatabaseAccess apart from
            // the outside once a single OpenAsync call has already thrown. Only claim the two
            // stages we DO have positive evidence for: ConfigurationResolution (we have a
            // profile) and CredentialResolution (CredentialNotConfiguredException/
            // CredentialStoreAccessException are both classified in their own branches above and
            // never reach this fallback). Everything from NetworkConnection onward is reported as
            // neither reached nor not-reached — not guessed in either direction.
            reached = [ConnectionStage.ConfigurationResolution, ConnectionStage.CredentialResolution];
            notReached = [];
        }

        // The connection attempt did not succeed, so even if Encrypt/TrustServerCertificate
        // are configured securely, we cannot claim either was actually VERIFIED this time —
        // only that configuration states the intent. These are always false on any failure
        // path, regardless of what's configured.
        return new ConnectionDiagnosticResult(
            Succeeded: false,
            Code: code,
            FailedStage: failedStage,
            SqlErrorNumber: signal?.SqlErrorNumber,
            Summary: SummaryFor(code),
            Troubleshooting: ConnectionFailureClassifier.Troubleshooting(code),
            StagesReached: reached,
            StagesNotReached: notReached,
            ConfiguredEncrypt: profile?.Encrypt,
            ConfiguredTrustServerCertificate: profile?.TrustServerCertificate,
            ConfiguredHostNameInCertificate: profile?.HostNameInCertificate,
            EncryptionVerified: false,
            CertificateValidationVerified: false,
            SecurityWarnings: profile is null ? [] : TlsSecurityWarnings.For(profile.Encrypt, profile.TrustServerCertificate),
            ExceptionType: signal?.ExceptionType,
            InnerExceptionTypes: signal?.InnerExceptionTypes ?? [],
            HResult: signal?.HResultHex,
            SqlErrorState: signal?.SqlErrorState,
            SqlErrorClass: signal?.SqlErrorClass,
            SocketErrorCode: signal?.SocketErrorCode?.ToString(),
            NativeErrorCode: signal?.NativeErrorCode,
            Operation: signal?.Operation,
            // Permission validation was never reached on this path — report only what IS
            // known (the configured policy, if a profile exists at all) and leave the rest
            // null rather than guessing an inspection outcome that never happened.
            ConfiguredPermissionPolicy: profile?.PermissionPolicy.ToString());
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

using System.Net.Sockets;
using Microsoft.Data.SqlClient;
using Moq;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Diagnostics;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Connections;
using SqlServer.Mcp.Infrastructure.Diagnostics;
using Xunit;

namespace SqlServer.Mcp.Infrastructure.Tests;

/// <summary>
/// Regression tests for the staged check_connection diagnostic. All dependencies are mocked —
/// no real database, credential store, or network is ever touched. Covers the fail-closed
/// classification at each stage, that stages after a failure are reported as never reached
/// (not conflated with "validated and passed"), and that cancellation is propagated rather
/// than misclassified as a connection timeout.
/// </summary>
public class ConnectionDiagnosticsServiceTests
{
    private static EnvironmentProfile DevProfile(bool encrypt = true, bool trustServerCertificate = false, string? hostNameInCertificate = null, PermissionPolicy permissionPolicy = PermissionPolicy.Strict)
        => new(SqlEnvironment.Dev, "synthetic-test-server", "synthetic-test-db", true, null, encrypt, trustServerCertificate, hostNameInCertificate, permissionPolicy);

    private static (Mock<IEnvironmentRegistry> Registry, Mock<ISqlConnectionFactory> Factory, Mock<IPermissionValidator> Validator, ConnectionDiagnosticsService Service)
        BuildHarness(EnvironmentProfile? profileOverride = null)
    {
        var registry = new Mock<IEnvironmentRegistry>();
        var factory = new Mock<ISqlConnectionFactory>();
        var validator = new Mock<IPermissionValidator>();
        var profile = profileOverride ?? DevProfile();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out profile)).Returns(true);

        var service = new ConnectionDiagnosticsService(registry.Object, factory.Object, validator.Object);
        return (registry, factory, validator, service);
    }

    [Fact]
    public async Task DiagnoseAsync_EnvironmentNotRegistered_ReturnsInvalidConfiguration_WithoutCallingFactory()
    {
        var registry = new Mock<IEnvironmentRegistry>();
        var factory = new Mock<ISqlConnectionFactory>();
        var validator = new Mock<IPermissionValidator>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Preprod, out It.Ref<EnvironmentProfile>.IsAny)).Returns(false);
        var service = new ConnectionDiagnosticsService(registry.Object, factory.Object, validator.Object);

        var result = await service.DiagnoseAsync(SqlEnvironment.Preprod, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal(ConnectionDiagnosticCode.InvalidConfiguration, result.Code);
        Assert.Equal(ConnectionStage.ConfigurationResolution, result.FailedStage);
        Assert.Empty(result.StagesReached);
        Assert.Equal(6, result.StagesNotReached.Count);
        factory.Verify(f => f.OpenAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task DiagnoseAsync_CredentialNotConfigured_ReturnsCredentialKeyNotFound()
    {
        var (_, factory, _, service) = BuildHarness();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new CredentialNotConfiguredException("Dev"));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal(ConnectionDiagnosticCode.CredentialKeyNotFound, result.Code);
        Assert.Equal(ConnectionStage.CredentialResolution, result.FailedStage);
        Assert.Equal([ConnectionStage.ConfigurationResolution], result.StagesReached);
        Assert.Equal(5, result.StagesNotReached.Count);
        Assert.DoesNotContain(ConnectionStage.CredentialResolution, result.StagesNotReached);
    }

    [Fact]
    public async Task DiagnoseAsync_CredentialStoreUnreadable_ReturnsCredentialRetrievalFailure()
    {
        var (_, factory, _, service) = BuildHarness();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new CredentialStoreAccessException(5));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(ConnectionDiagnosticCode.CredentialRetrievalFailure, result.Code);
        Assert.Equal(ConnectionStage.CredentialResolution, result.FailedStage);
    }

    [Fact]
    public async Task DiagnoseAsync_NetworkFailure_ReportsStagesReachedAndNotReachedCorrectly()
    {
        var (_, factory, _, service) = BuildHarness();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("wrapper", new SocketException((int)SocketError.HostNotFound)));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(ConnectionDiagnosticCode.NetworkFailure, result.Code);
        Assert.Equal(ConnectionStage.NetworkConnection, result.FailedStage);
        Assert.Equal([ConnectionStage.ConfigurationResolution, ConnectionStage.CredentialResolution], result.StagesReached);
        Assert.Equal(
            [ConnectionStage.TlsHandshake, ConnectionStage.SqlAuthentication, ConnectionStage.DatabaseAccess, ConnectionStage.PermissionValidation],
            result.StagesNotReached);
    }

    [Fact]
    public async Task DiagnoseAsync_UnrecognizedException_ReturnsUnknownFailure_NotAMisleadingSpecificCode()
    {
        var (_, factory, _, service) = BuildHarness();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("something unrelated"));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(ConnectionDiagnosticCode.UnknownConnectionFailure, result.Code);
    }

    /// <summary>
    /// Regression test for the exact symptom reported in production: an exception shape the
    /// classifier doesn't recognize must come back with FailedStage null (genuinely unknown),
    /// never silently relabeled as NetworkConnection — and it must never claim TlsHandshake,
    /// SqlAuthentication, DatabaseAccess, or PermissionValidation were "not reached" either,
    /// since that would be an equally ungrounded claim in the other direction.
    /// </summary>
    [Fact]
    public async Task DiagnoseAsync_UnrecognizedException_ReportsNullFailedStage_AndDoesNotClaimLaterStagesUnreached()
    {
        var (_, factory, _, service) = BuildHarness();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("something unrelated"));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Null(result.FailedStage);
        Assert.Equal([ConnectionStage.ConfigurationResolution, ConnectionStage.CredentialResolution], result.StagesReached);
        Assert.Empty(result.StagesNotReached);
    }

    [Fact]
    public async Task DiagnoseAsync_FailureExposesSafeExceptionMetadata()
    {
        var (_, factory, _, service) = BuildHarness();
        var ex = new InvalidOperationException("something unrelated");
        ex.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.SqlConnectionOpen;
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ThrowsAsync(ex);

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(typeof(InvalidOperationException).FullName, result.ExceptionType);
        Assert.NotNull(result.HResult);
        Assert.StartsWith("0x", result.HResult);
        Assert.Equal(ConnectionOperation.SqlConnectionOpen, result.Operation);
    }

    [Fact]
    public async Task DiagnoseAsync_FailureMetadata_NeverLeaksTheRawExceptionMessage()
    {
        var (_, factory, _, service) = BuildHarness();
        var secret = "Server=prod-sql-01;User Id=sa;Password=SuperSecret123!;";
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException(secret));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.DoesNotContain("SuperSecret123", result.ExceptionType ?? string.Empty);
        Assert.DoesNotContain("prod-sql-01", result.ExceptionType ?? string.Empty);
        Assert.All(result.InnerExceptionTypes, t => Assert.DoesNotContain("SuperSecret123", t));
        Assert.DoesNotContain("SuperSecret123", result.Summary);
        Assert.DoesNotContain("SuperSecret123", result.Troubleshooting);
    }

    [Fact]
    public async Task DiagnoseAsync_PassesThroughOperationTagSetByTheConnectionFactory()
    {
        // The real SqlConnectionFactory is what actually sets this tag (see
        // SqlConnectionFactoryTests for that); this test only proves the diagnostics service
        // forwards whatever operation tag arrives on the exception into the result unchanged.
        var (_, factory, _, service) = BuildHarness();
        var ex = new CredentialNotConfiguredException("Dev");
        ex.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.CredentialRetrieval;
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ThrowsAsync(ex);

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(ConnectionOperation.CredentialRetrieval, result.Operation);
    }

    [Fact]
    public async Task DiagnoseAsync_ConnectionAndPermissionsSucceed_ReturnsSuccessWithAllStagesReached()
    {
        var (_, factory, validator, service) = BuildHarness();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(ConnectionDiagnosticCode.Success, result.Code);
        Assert.Null(result.FailedStage);
        Assert.Equal(7, result.StagesReached.Count);
        Assert.Empty(result.StagesNotReached);
    }

    [Fact]
    public async Task DiagnoseAsync_ConnectionSucceedsButPermissionsInvalid_ReturnsPermissionValidationFailure()
    {
        var (_, factory, validator, service) = BuildHarness();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal(ConnectionDiagnosticCode.PermissionValidationFailure, result.Code);
        Assert.Equal(ConnectionStage.PermissionValidation, result.FailedStage);
        Assert.Equal(6, result.StagesReached.Count);
        Assert.DoesNotContain(ConnectionStage.PermissionValidation, result.StagesReached);
        Assert.Contains("db_owner", result.Summary);
        Assert.Equal(nameof(PermissionPolicy.Strict), result.ConfiguredPermissionPolicy);
        Assert.Equal(false, result.MetadataAccessPermitted);
        Assert.Equal(false, result.NoElevatedPermissionsDetected);
        Assert.Contains("db_owner", result.PermissionFindings!.Single());
    }

    [Fact]
    public async Task DiagnoseAsync_MetadataOnly_ElevatedPrincipal_PermitsAccess_ButDoesNotClaimStrictLeastPrivilege()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.MetadataOnly));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        // Access is permitted under the explicitly configured policy...
        Assert.True(result.Succeeded);
        Assert.Equal(nameof(PermissionPolicy.MetadataOnly), result.ConfiguredPermissionPolicy);
        Assert.Equal(true, result.MetadataAccessPermitted);
        // ...but this must never be misread as "the principal passed strict least-privilege
        // validation" — that claim must stay false.
        Assert.Equal(false, result.NoElevatedPermissionsDetected);
        Assert.True(result.ApplicationEnforcesMetadataOnlyAccess);
        Assert.Contains("db_owner", result.PermissionFindings!.Single());
        // The prominent, exact warning sentence must be present and never suppressed.
        Assert.Contains(result.SecurityWarnings, w => w.Contains("MetadataOnly policy is active") && w.Contains("not read-only"));
    }

    [Fact]
    public async Task DiagnoseAsync_MetadataOnly_CleanPrincipal_PermitsAccess_AndReportsNoElevatedPermissions()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.MetadataOnly));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(true, result.NoElevatedPermissionsDetected);
        Assert.DoesNotContain(result.SecurityWarnings, w => w.Contains("MetadataOnly policy is active"));
    }

    /// <summary>
    /// The one scenario MetadataOnly must not relax: an inspection that could not complete at
    /// all is not "elevated permissions found" and must still block access, identically to
    /// Strict.
    /// </summary>
    [Fact]
    public async Task DiagnoseAsync_MetadataOnly_InspectionFailure_StillBlocksAccess()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.MetadataOnly));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Validation could not be completed."], InspectionFailed: true));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal(false, result.MetadataAccessPermitted);
    }

    [Fact]
    public async Task DiagnoseAsync_ApprovedChanges_CleanPrincipal_GrantsMetadataInspectionAndChangePreparation()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.ApprovedChanges));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(nameof(PermissionPolicy.ApprovedChanges), result.ConfiguredPermissionPolicy);
        Assert.Equal(true, result.MetadataAccessPermitted);
        Assert.Equal(true, result.ChangePreparationPermitted);
        Assert.Contains("MetadataInspection", result.AvailableCapabilities!);
        Assert.Contains("ChangePreparation", result.AvailableCapabilities!);
        // Granting the capability by policy must still never claim it is implemented/usable.
        Assert.Contains(result.SecurityWarnings, w => w.Contains("ApprovedChanges policy is active") && w.Contains("NO tool anywhere in this server can execute SQL"));
    }

    [Fact]
    public async Task DiagnoseAsync_ApprovedChanges_ElevatedPrincipal_PermitsAccess_ButDoesNotClaimStrictLeastPrivilege()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.ApprovedChanges));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(true, result.MetadataAccessPermitted);
        Assert.Equal(false, result.NoElevatedPermissionsDetected);
        Assert.Equal(true, result.ChangePreparationPermitted);
        Assert.Contains(result.SecurityWarnings, w => w.Contains("ApprovedChanges policy is active") && w.Contains("elevated permissions") && w.Contains("not read-only"));
    }

    /// <summary>
    /// ApprovedChanges must not relax the one thing none of the three policies ever relax: an
    /// inspection that could not complete at all blocks access identically to Strict, and grants
    /// no capability — including ChangePreparation, which a naive implementation might
    /// mistakenly grant "because the policy allows it" without checking the inspection outcome.
    /// </summary>
    [Fact]
    public async Task DiagnoseAsync_ApprovedChanges_InspectionFailure_StillBlocksAccess_AndGrantsNoCapabilities()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.ApprovedChanges));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Validation could not be completed."], InspectionFailed: true));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal(false, result.MetadataAccessPermitted);
        Assert.Equal(false, result.ChangePreparationPermitted);
        Assert.Empty(result.AvailableCapabilities!);
    }

    [Fact]
    public async Task DiagnoseAsync_Strict_DoesNotGrantChangePreparation()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.Strict));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(false, result.ChangePreparationPermitted);
        Assert.DoesNotContain("ChangePreparation", result.AvailableCapabilities!);
    }

    [Fact]
    public async Task DiagnoseAsync_MetadataOnly_DoesNotGrantChangePreparation()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.MetadataOnly));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(false, result.ChangePreparationPermitted);
        Assert.DoesNotContain("ChangePreparation", result.AvailableCapabilities!);
    }

    [Fact]
    public async Task DiagnoseAsync_Strict_CleanPrincipal_ReportsConfiguredPolicyAndNoElevatedPermissions()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(permissionPolicy: PermissionPolicy.Strict));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(nameof(PermissionPolicy.Strict), result.ConfiguredPermissionPolicy);
        Assert.Equal(true, result.PermissionInspectionSucceeded);
        Assert.Equal(true, result.NoElevatedPermissionsDetected);
    }

    [Fact]
    public async Task DiagnoseAsync_SecureDefaults_Success_ReportsNoWarningsAndVerifiedTrue()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(encrypt: true, trustServerCertificate: false));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Empty(result.SecurityWarnings);
        Assert.Equal(true, result.ConfiguredEncrypt);
        Assert.Equal(false, result.ConfiguredTrustServerCertificate);
        Assert.True(result.EncryptionVerified);
        Assert.True(result.CertificateValidationVerified);
    }

    [Fact]
    public async Task DiagnoseAsync_EncryptFalse_Success_ReportsWarningAndEncryptionNotVerified()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(encrypt: false));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(false, result.ConfiguredEncrypt);
        Assert.False(result.EncryptionVerified);
        Assert.Single(result.SecurityWarnings);
        Assert.Contains("Encrypt=false", result.SecurityWarnings[0]);
    }

    [Fact]
    public async Task DiagnoseAsync_TrustServerCertificateTrue_Success_ReportsWarningAndCertificateNotVerified()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(trustServerCertificate: true));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.Equal(true, result.ConfiguredTrustServerCertificate);
        Assert.False(result.CertificateValidationVerified);
        Assert.Single(result.SecurityWarnings);
        Assert.Contains("TrustServerCertificate=true", result.SecurityWarnings[0]);
    }

    [Fact]
    public async Task DiagnoseAsync_BothEncryptFalseAndTrustServerCertificateTrue_Success_ReportsBothWarnings()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(encrypt: false, trustServerCertificate: true));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(2, result.SecurityWarnings.Count);
    }

    [Fact]
    public async Task DiagnoseAsync_HostNameInCertificateConfigured_ReportedButNoWarning()
    {
        var (_, factory, validator, service) = BuildHarness(DevProfile(hostNameInCertificate: "alias.internal.example"));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new SqlConnection());
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).ReturnsAsync(new PermissionValidationResult(true, []));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal("alias.internal.example", result.ConfiguredHostNameInCertificate);
        // HostNameInCertificate is the SECURE fix for a hostname mismatch — still fully
        // validated, just against a different name — so configuring it alone must never
        // itself produce a security warning.
        Assert.Empty(result.SecurityWarnings);
    }

    [Fact]
    public async Task DiagnoseAsync_TrustServerCertificateTrue_ButConnectionFails_StillReportsWarning_ButNotVerified()
    {
        var (_, factory, _, service) = BuildHarness(DevProfile(trustServerCertificate: true));
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("wrapper", new SocketException((int)SocketError.HostNotFound)));

        var result = await service.DiagnoseAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal(true, result.ConfiguredTrustServerCertificate);
        Assert.Single(result.SecurityWarnings);
        Assert.False(result.CertificateValidationVerified);
        Assert.False(result.EncryptionVerified);
    }

    [Fact]
    public async Task DiagnoseAsync_InvalidConfiguration_ReportsNoConfiguredTlsValues_NotFalseDefaults()
    {
        var registry = new Mock<IEnvironmentRegistry>();
        var factory = new Mock<ISqlConnectionFactory>();
        var validator = new Mock<IPermissionValidator>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Preprod, out It.Ref<EnvironmentProfile>.IsAny)).Returns(false);
        var service = new ConnectionDiagnosticsService(registry.Object, factory.Object, validator.Object);

        var result = await service.DiagnoseAsync(SqlEnvironment.Preprod, CancellationToken.None);

        // Null, not false/true — there is no profile at all to report TLS configuration
        // from, so this must not be conflated with "configured and verified false".
        Assert.Null(result.ConfiguredEncrypt);
        Assert.Null(result.ConfiguredTrustServerCertificate);
        Assert.Null(result.ConfiguredHostNameInCertificate);
        Assert.Empty(result.SecurityWarnings);
    }

    [Fact]
    public async Task DiagnoseAsync_RealCancellation_PropagatesRatherThanMisclassifiedAsTimeout()
    {
        var (_, factory, _, service) = BuildHarness();
        using var cts = new CancellationTokenSource();
        factory.Setup(f => f.OpenAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .Returns<SqlEnvironment, CancellationToken>((_, ct) =>
            {
                cts.Cancel();
                ct.ThrowIfCancellationRequested();
                return Task.FromResult(new SqlConnection());
            });

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => service.DiagnoseAsync(SqlEnvironment.Dev, cts.Token));
    }
}

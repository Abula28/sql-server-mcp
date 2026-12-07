using System.Net.Sockets;
using Microsoft.Data.SqlClient;
using Moq;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Connections;
using SqlServer.ReadOnly.Infrastructure.Diagnostics;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

/// <summary>
/// Regression tests for the staged check_connection diagnostic. All dependencies are mocked —
/// no real database, credential store, or network is ever touched. Covers the fail-closed
/// classification at each stage, that stages after a failure are reported as never reached
/// (not conflated with "validated and passed"), and that cancellation is propagated rather
/// than misclassified as a connection timeout.
/// </summary>
public class ConnectionDiagnosticsServiceTests
{
    private static EnvironmentProfile DevProfile()
        => new(SqlEnvironment.Dev, "synthetic-test-server", "synthetic-test-db", true, null);

    private static (Mock<IEnvironmentRegistry> Registry, Mock<ISqlConnectionFactory> Factory, Mock<IPermissionValidator> Validator, ConnectionDiagnosticsService Service)
        BuildHarness()
    {
        var registry = new Mock<IEnvironmentRegistry>();
        var factory = new Mock<ISqlConnectionFactory>();
        var validator = new Mock<IPermissionValidator>();
        var profile = DevProfile();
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

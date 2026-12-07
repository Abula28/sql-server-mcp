using Microsoft.Extensions.Options;
using Moq;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Repositories;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Concurrency;
using SqlServer.ReadOnly.Infrastructure.Configuration;
using SqlServer.ReadOnly.Infrastructure.Security;
using SqlServer.ReadOnly.Mcp.Tools;
using Xunit;

namespace SqlServer.ReadOnly.Mcp.Tests;

/// <summary>
/// Regression test proving the check_connection tool actually delegates to the structured
/// IConnectionDiagnosticsService (the fix for "Connection could not be established" being
/// undiagnosable) rather than any flat connected/not-connected boolean, and returns its result
/// unmodified. All dependencies are mocked — no real database is touched.
/// </summary>
public class EnvironmentToolsTests
{
    [Fact]
    public async Task CheckConnection_DelegatesToConnectionDiagnosticsService_AndReturnsItsResultUnmodified()
    {
        var registry = new Mock<IEnvironmentRegistry>();
        var repository = new Mock<IMetadataRepository>();
        var diagnostics = new Mock<IConnectionDiagnosticsService>();
        var permissionGate = new Mock<IPermissionGate>();
        var throttle = new RequestThrottle(Options.Create(new ServerRootOptions { MaxConcurrentRequests = 4 }));

        var expected = new ConnectionDiagnosticResult(
            Succeeded: false,
            Code: ConnectionDiagnosticCode.SqlAuthenticationFailure,
            FailedStage: ConnectionStage.SqlAuthentication,
            SqlErrorNumber: 18456,
            Summary: "SQL Server rejected the login.",
            Troubleshooting: "Verify the stored credential.",
            StagesReached: [ConnectionStage.ConfigurationResolution, ConnectionStage.CredentialResolution, ConnectionStage.NetworkConnection, ConnectionStage.TlsHandshake],
            StagesNotReached: [ConnectionStage.DatabaseAccess, ConnectionStage.PermissionValidation],
            ConfiguredEncrypt: true,
            ConfiguredTrustServerCertificate: false,
            ConfiguredHostNameInCertificate: null,
            EncryptionVerified: false,
            CertificateValidationVerified: false,
            SecurityWarnings: [],
            ExceptionType: "Microsoft.Data.SqlClient.SqlException",
            InnerExceptionTypes: [],
            HResult: "0x80131904",
            SqlErrorState: 1,
            SqlErrorClass: 14,
            SocketErrorCode: null,
            NativeErrorCode: null,
            Operation: ConnectionOperation.SqlConnectionOpen);

        diagnostics.Setup(d => d.DiagnoseAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(expected);

        var tools = new EnvironmentTools(registry.Object, repository.Object, diagnostics.Object, permissionGate.Object, throttle, new ErrorSanitizer());

        var actual = await tools.CheckConnection("Dev", CancellationToken.None);

        Assert.Equal(expected, actual);
        diagnostics.Verify(d => d.DiagnoseAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()), Times.Once);
        repository.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task CheckConnection_DoesNotConsultPermissionGate_ByDesign()
    {
        var registry = new Mock<IEnvironmentRegistry>();
        var repository = new Mock<IMetadataRepository>();
        var diagnostics = new Mock<IConnectionDiagnosticsService>();
        var permissionGate = new Mock<IPermissionGate>();
        var throttle = new RequestThrottle(Options.Create(new ServerRootOptions { MaxConcurrentRequests = 4 }));

        diagnostics.Setup(d => d.DiagnoseAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ConnectionDiagnosticResult(true, ConnectionDiagnosticCode.Success, null, null, "ok", "ok", [], [], true, false, null, true, true, [], null, [], null, null, null, null, null, null));

        var tools = new EnvironmentTools(registry.Object, repository.Object, diagnostics.Object, permissionGate.Object, throttle, new ErrorSanitizer());

        await tools.CheckConnection("Dev", CancellationToken.None);

        permissionGate.VerifyNoOtherCalls();
    }
}

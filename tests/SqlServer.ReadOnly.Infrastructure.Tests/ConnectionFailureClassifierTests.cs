using System.Net.Sockets;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Connections;
using SqlServer.ReadOnly.Infrastructure.Diagnostics;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

/// <summary>
/// Regression tests for structured connection diagnostics: the original "Connection could not
/// be established" message collapsed every failure mode into one undiagnosable string. These
/// tests exercise the classification logic for every requested diagnostic category using
/// synthetic signals/exceptions only — no real database, credential, or network access.
///
/// ClassifyFromSignal is tested directly with synthetic ConnectionFailureSignal values (pure
/// function, no exception construction needed). ExtractSignal is tested with real,
/// constructible exception types (SocketException, Win32Exception, TimeoutException,
/// OperationCanceledException, AuthenticationException, and this project's own exception
/// types) — Microsoft.Data.SqlClient.SqlException has no public constructor, so its specific
/// extraction path is exercised only indirectly via the classifier's SqlErrorNumber-based
/// synthetic tests, not via a real SqlException instance; this is a known, accepted gap.
/// </summary>
public class ConnectionFailureClassifierTests
{
    private static ConnectionFailureSignal Signal(
        int? sqlErrorNumber = null,
        bool isSocket = false,
        bool isCertTrust = false,
        bool isCertName = false,
        bool isTimeout = false,
        bool isCredentialNotConfigured = false,
        bool isCredentialStoreAccessFailure = false,
        bool isEnvironmentNotAllowed = false,
        bool isPermissionValidationFailure = false)
        => new(sqlErrorNumber, isSocket, isCertTrust, isCertName, isTimeout, isCredentialNotConfigured, isCredentialStoreAccessFailure, isEnvironmentNotAllowed, isPermissionValidationFailure);

    [Fact]
    public void Classify_EnvironmentNotAllowed_ReturnsInvalidConfiguration()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isEnvironmentNotAllowed: true));

        Assert.Equal(ConnectionDiagnosticCode.InvalidConfiguration, code);
        Assert.Equal(ConnectionStage.ConfigurationResolution, stage);
    }

    [Fact]
    public void Classify_CredentialNotConfigured_ReturnsCredentialKeyNotFound()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isCredentialNotConfigured: true));

        Assert.Equal(ConnectionDiagnosticCode.CredentialKeyNotFound, code);
        Assert.Equal(ConnectionStage.CredentialResolution, stage);
    }

    [Fact]
    public void Classify_CredentialStoreAccessFailure_ReturnsCredentialRetrievalFailure()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isCredentialStoreAccessFailure: true));

        Assert.Equal(ConnectionDiagnosticCode.CredentialRetrievalFailure, code);
        Assert.Equal(ConnectionStage.CredentialResolution, stage);
    }

    [Fact]
    public void Classify_PermissionValidationFailure_ReturnsPermissionValidationFailure()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isPermissionValidationFailure: true));

        Assert.Equal(ConnectionDiagnosticCode.PermissionValidationFailure, code);
        Assert.Equal(ConnectionStage.PermissionValidation, stage);
    }

    [Fact]
    public void Classify_CertificateNameMismatch_ReturnsCertificateHostnameMismatch()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isCertName: true));

        Assert.Equal(ConnectionDiagnosticCode.CertificateHostnameMismatch, code);
        Assert.Equal(ConnectionStage.TlsHandshake, stage);
    }

    [Fact]
    public void Classify_CertificateTrustFailure_ReturnsUntrustedCertificate()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isCertTrust: true));

        Assert.Equal(ConnectionDiagnosticCode.UntrustedCertificate, code);
        Assert.Equal(ConnectionStage.TlsHandshake, stage);
    }

    [Theory]
    [InlineData(18456)]
    [InlineData(18452)]
    [InlineData(18470)]
    public void Classify_LoginFailureSqlErrorNumbers_ReturnSqlAuthenticationFailure(int errorNumber)
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(sqlErrorNumber: errorNumber));

        Assert.Equal(ConnectionDiagnosticCode.SqlAuthenticationFailure, code);
        Assert.Equal(ConnectionStage.SqlAuthentication, stage);
    }

    [Theory]
    [InlineData(4060)]
    [InlineData(916)]
    public void Classify_DatabaseAccessSqlErrorNumbers_ReturnDatabaseAccessDenied(int errorNumber)
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(sqlErrorNumber: errorNumber));

        Assert.Equal(ConnectionDiagnosticCode.DatabaseAccessDenied, code);
        Assert.Equal(ConnectionStage.DatabaseAccess, stage);
    }

    [Fact]
    public void Classify_TimeoutSqlErrorNumber_ReturnsConnectionTimeout()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(sqlErrorNumber: -2));

        Assert.Equal(ConnectionDiagnosticCode.ConnectionTimeout, code);
        Assert.Equal(ConnectionStage.NetworkConnection, stage);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(2)]
    [InlineData(53)]
    [InlineData(10060)]
    public void Classify_TransportSqlErrorNumbers_ReturnNetworkFailure(int errorNumber)
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(sqlErrorNumber: errorNumber));

        Assert.Equal(ConnectionDiagnosticCode.NetworkFailure, code);
        Assert.Equal(ConnectionStage.NetworkConnection, stage);
    }

    [Fact]
    public void Classify_TimeoutFlagWithoutSqlErrorNumber_ReturnsConnectionTimeout()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isTimeout: true));

        Assert.Equal(ConnectionDiagnosticCode.ConnectionTimeout, code);
        Assert.Equal(ConnectionStage.NetworkConnection, stage);
    }

    [Fact]
    public void Classify_SocketExceptionFlagWithoutSqlErrorNumber_ReturnsNetworkFailure()
    {
        var (code, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isSocket: true));

        Assert.Equal(ConnectionDiagnosticCode.NetworkFailure, code);
        Assert.Equal(ConnectionStage.NetworkConnection, stage);
    }

    [Fact]
    public void Classify_NoRecognizedSignal_ReturnsUnknownRatherThanGuessing()
    {
        var (code, _) = ConnectionFailureClassifier.ClassifyFromSignal(Signal());

        Assert.Equal(ConnectionDiagnosticCode.UnknownConnectionFailure, code);
    }

    [Fact]
    public void Classify_UnrecognizedSqlErrorNumber_FallsBackToUnknown_NotAWrongGuess()
    {
        var (code, _) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(sqlErrorNumber: 999999));

        Assert.Equal(ConnectionDiagnosticCode.UnknownConnectionFailure, code);
    }

    /// <summary>
    /// Regression test for the bug this investigation was asked to find: the fallback branch
    /// used to return ConnectionStage.NetworkConnection for ANY unrecognized exception shape —
    /// a confident-looking guess with no actual evidence behind it (no SQL error number, no
    /// socket/timeout/certificate signal). A caller reading FailedStage=NetworkConnection would
    /// reasonably conclude TLS and SQL authentication were never reached, which may well be
    /// false. The stage must now come back null — "unknown" — whenever nothing in the signal
    /// actually supports a specific stage.
    /// </summary>
    [Fact]
    public void Classify_NoRecognizedSignal_ReturnsNullStage_NotNetworkConnection()
    {
        var (_, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal());

        Assert.Null(stage);
    }

    [Fact]
    public void Classify_UnrecognizedSqlErrorNumber_ReturnsNullStage_NotNetworkConnection()
    {
        var (_, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(sqlErrorNumber: 999999));

        Assert.Null(stage);
    }

    [Fact]
    public void Classify_SocketExceptionFlag_StillReturnsNetworkConnection_BecauseThatIsActualEvidence()
    {
        // Contrast with the two tests above: when there IS supporting evidence (a real socket
        // exception in the chain), NetworkConnection is the correct, evidence-backed stage —
        // only the no-evidence fallback changed.
        var (_, stage) = ConnectionFailureClassifier.ClassifyFromSignal(Signal(isSocket: true));

        Assert.Equal(ConnectionStage.NetworkConnection, stage);
    }

    [Fact]
    public void ExtractSignal_PopulatesExceptionTypeAndHResultHex()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new InvalidOperationException("unrelated"));

        Assert.Equal(typeof(InvalidOperationException).FullName, signal.ExceptionType);
        Assert.NotNull(signal.HResultHex);
        Assert.StartsWith("0x", signal.HResultHex);
    }

    [Fact]
    public void ExtractSignal_WrappedException_PopulatesInnerExceptionTypesExcludingOuter()
    {
        var inner = new SocketException((int)SocketError.HostNotFound);
        var outer = new InvalidOperationException("wrapper", inner);

        var signal = ConnectionFailureClassifier.ExtractSignal(outer);

        Assert.Equal(typeof(InvalidOperationException).FullName, signal.ExceptionType);
        Assert.Contains(typeof(SocketException).FullName!, signal.InnerExceptionTypes!);
        Assert.DoesNotContain(typeof(InvalidOperationException).FullName!, signal.InnerExceptionTypes!);
    }

    [Fact]
    public void ExtractSignal_SocketException_PopulatesSocketErrorCode()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new SocketException((int)SocketError.ConnectionRefused));

        Assert.Equal(SocketError.ConnectionRefused, signal.SocketErrorCode);
    }

    [Fact]
    public void ExtractSignal_Win32Exception_PopulatesNativeErrorCode()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new System.ComponentModel.Win32Exception(1225, "connection refused"));

        Assert.Equal(1225, signal.NativeErrorCode);
    }

    [Fact]
    public void ExtractSignal_NoOperationTag_LeavesOperationNull()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new InvalidOperationException("unrelated"));

        Assert.Null(signal.Operation);
    }

    [Fact]
    public void ExtractSignal_OperationTaggedViaExceptionData_IsReadBack()
    {
        var ex = new InvalidOperationException("boom");
        ex.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.SqlConnectionOpen;

        var signal = ConnectionFailureClassifier.ExtractSignal(ex);

        Assert.Equal(ConnectionOperation.SqlConnectionOpen, signal.Operation);
    }

    [Fact]
    public void ExtractSignal_OperationTaggedOnInnerException_IsStillReadBack()
    {
        var inner = new InvalidOperationException("boom");
        inner.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.CredentialRetrieval;
        var outer = new InvalidOperationException("wrapper", inner);

        var signal = ConnectionFailureClassifier.ExtractSignal(outer);

        Assert.Equal(ConnectionOperation.CredentialRetrieval, signal.Operation);
    }

    [Fact]
    public void ExtractSignal_NeverLeaksTheOriginalExceptionMessageInAnyMetadataField()
    {
        var secret = "Server=prod-sql-01;User Id=sa;Password=SuperSecret123!;";
        var signal = ConnectionFailureClassifier.ExtractSignal(new InvalidOperationException(secret));

        Assert.DoesNotContain("SuperSecret123", signal.ExceptionType);
        Assert.DoesNotContain("prod-sql-01", signal.ExceptionType);
        Assert.All(signal.InnerExceptionTypes ?? [], t => Assert.DoesNotContain("SuperSecret123", t));
    }

    [Fact]
    public void ExtractSignal_EnvironmentNotAllowedException_SetsFlag()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new EnvironmentNotAllowedException(SqlEnvironment.Dev));

        Assert.True(signal.IsEnvironmentNotAllowed);
    }

    [Fact]
    public void ExtractSignal_CredentialNotConfiguredException_SetsFlag()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new CredentialNotConfiguredException("Dev"));

        Assert.True(signal.IsCredentialNotConfigured);
    }

    [Fact]
    public void ExtractSignal_CredentialStoreAccessException_SetsFlag()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new CredentialStoreAccessException(5));

        Assert.True(signal.IsCredentialStoreAccessFailure);
    }

    [Fact]
    public void ExtractSignal_PermissionValidationFailedException_SetsFlag()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new PermissionValidationFailedException(SqlEnvironment.Dev, ["db_owner"]));

        Assert.True(signal.IsPermissionValidationFailure);
    }

    [Fact]
    public void ExtractSignal_SocketException_SetsIsSocketException()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new SocketException((int)SocketError.HostNotFound));

        Assert.True(signal.IsSocketException);
    }

    [Fact]
    public void ExtractSignal_TimeoutException_SetsIsTimeout()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new TimeoutException());

        Assert.True(signal.IsTimeout);
    }

    [Fact]
    public void ExtractSignal_OperationCanceledException_SetsIsTimeout()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new OperationCanceledException());

        Assert.True(signal.IsTimeout);
    }

    /// <summary>
    /// Test-only exception that lets tests set HResult directly (the public Exception type's
    /// HResult setter is protected, so only a derived type can assign it). Production code
    /// classifies on Exception.HResult specifically because that's how SqlClient/SChannel
    /// actually surface TLS certificate failures — not via Win32Exception.ErrorCode, whose
    /// int constructor does not preserve an already-formed HRESULT as-is.
    /// </summary>
    private sealed class HResultException : Exception
    {
        public HResultException(int hresult) => HResult = hresult;
    }

    [Fact]
    public void ExtractSignal_HResultUntrustedRoot_SetsCertificateTrustFlag()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new HResultException(unchecked((int)0x800B0109)));

        Assert.True(signal.IsCertificateTrustFailure);
        Assert.False(signal.IsCertificateNameMismatch);
    }

    [Fact]
    public void ExtractSignal_HResultExpiredCertificate_SetsCertificateTrustFlag()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new HResultException(unchecked((int)0x800B0101)));

        Assert.True(signal.IsCertificateTrustFailure);
    }

    [Fact]
    public void ExtractSignal_HResultNameMismatch_SetsCertificateNameFlag()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new HResultException(unchecked((int)0x800B010F)));

        Assert.True(signal.IsCertificateNameMismatch);
    }

    [Fact]
    public void ExtractSignal_WalksInnerExceptionChain()
    {
        var inner = new SocketException((int)SocketError.ConnectionRefused);
        var outer = new InvalidOperationException("wrapper", inner);

        var signal = ConnectionFailureClassifier.ExtractSignal(outer);

        Assert.True(signal.IsSocketException);
    }

    [Fact]
    public void ExtractSignal_UnrecognizedException_SetsNoFlags()
    {
        var signal = ConnectionFailureClassifier.ExtractSignal(new InvalidOperationException("unrelated"));

        Assert.Null(signal.SqlErrorNumber);
        Assert.False(signal.IsSocketException);
        Assert.False(signal.IsCertificateTrustFailure);
        Assert.False(signal.IsCertificateNameMismatch);
        Assert.False(signal.IsTimeout);
    }

    [Theory]
    [MemberData(nameof(AllDiagnosticCodes))]
    public void Troubleshooting_EveryDiagnosticCode_ReturnsNonEmptyActionableText(ConnectionDiagnosticCode code)
    {
        var text = ConnectionFailureClassifier.Troubleshooting(code);

        Assert.False(string.IsNullOrWhiteSpace(text));
    }

    [Theory]
    [MemberData(nameof(AllDiagnosticCodes))]
    public void Troubleshooting_NeverContainsConnectionStringOrServerAddressShapes(ConnectionDiagnosticCode code)
    {
        // Generic guidance referencing the CONCEPT of a username/password (e.g. "verify the
        // stored credential's username/password are correct") is expected and fine — this
        // checks for the actual LEAK SHAPES this server must never expose: an embedded
        // connection string or a concrete server address.
        var text = ConnectionFailureClassifier.Troubleshooting(code);

        Assert.DoesNotContain("Password=", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Server=", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Data Source=", text, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<object[]> AllDiagnosticCodes()
        => Enum.GetValues<ConnectionDiagnosticCode>().Select(c => new object[] { c });
}

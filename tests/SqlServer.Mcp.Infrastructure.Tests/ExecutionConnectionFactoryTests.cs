using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Credentials;
using SqlServer.Mcp.Infrastructure.Execution;
using Xunit;

namespace SqlServer.Mcp.Infrastructure.Tests;

/// <summary>
/// Exercises ONLY the fail-closed configuration checks ExecutionConnectionFactory performs
/// before ever attempting to open a real connection — no real SQL Server, no real credential,
/// and no company database is touched anywhere in this class. See
/// `docs/LIMITATIONS.md` "SQL execution testing boundary" for what remains untested (the
/// actual ADO.NET connection-open path) and why.
/// </summary>
public sealed class ExecutionConnectionFactoryTests : IDisposable
{
    private readonly string _testKey = $"test-exec-{Guid.NewGuid():N}";
    private readonly string _metadataKey = $"test-meta-{Guid.NewGuid():N}";
    private readonly WindowsCredentialStore _store = new();
    private readonly ExecutionConnectionFactory _factory;

    public ExecutionConnectionFactoryTests()
    {
        _factory = new ExecutionConnectionFactory(_store);
    }

    private static EnvironmentProfile ProfileWithExecutionKey(string? executionCredentialKey)
        => new(SqlEnvironment.Dev, "synthetic-server", "synthetic-db", UseIntegratedAuth: true, CredentialKey: null,
            Encrypt: true, TrustServerCertificate: false, HostNameInCertificate: null,
            PermissionPolicy: PermissionPolicy.ApprovedChanges, ExecutionCredentialKey: executionCredentialKey);

    private static EnvironmentProfile ProfileWithBothKeys(string metadataCredentialKey, string executionCredentialKey)
        => new(SqlEnvironment.Dev, "synthetic-server", "synthetic-db", UseIntegratedAuth: false, CredentialKey: metadataCredentialKey,
            Encrypt: true, TrustServerCertificate: false, HostNameInCertificate: null,
            PermissionPolicy: PermissionPolicy.ApprovedChanges, ExecutionCredentialKey: executionCredentialKey);

    [Fact]
    public async Task OpenAsync_NoExecutionCredentialKeyConfigured_ThrowsExecutionCredentialNotConfiguredException_WithoutAttemptingAConnection()
    {
        var profile = ProfileWithExecutionKey(executionCredentialKey: null);

        await Assert.ThrowsAsync<ExecutionCredentialNotConfiguredException>(
            () => _factory.OpenAsync(profile, connectTimeoutSeconds: 1, CancellationToken.None));
    }

    [Fact]
    public async Task OpenAsync_WhitespaceOnlyExecutionCredentialKey_ThrowsExecutionCredentialNotConfiguredException()
    {
        var profile = ProfileWithExecutionKey(executionCredentialKey: "   ");

        await Assert.ThrowsAsync<ExecutionCredentialNotConfiguredException>(
            () => _factory.OpenAsync(profile, connectTimeoutSeconds: 1, CancellationToken.None));
    }

    [Fact]
    public async Task OpenAsync_ExecutionCredentialKeyConfiguredButNothingProvisioned_ThrowsExecutionCredentialNotConfiguredException()
    {
        // _testKey is deliberately never written to the credential store — this simulates an
        // administrator having configured ExecutionCredentialKey without yet running the Setup
        // utility to provision the actual secret under it. Fails closed rather than falling
        // back to Integrated Authentication or any other weaker path.
        var profile = ProfileWithExecutionKey(_testKey);

        var ex = await Assert.ThrowsAsync<ExecutionCredentialNotConfiguredException>(
            () => _factory.OpenAsync(profile, connectTimeoutSeconds: 1, CancellationToken.None));

        Assert.Contains("Dev", ex.Message);
    }

    [Fact]
    public async Task OpenAsync_ExecutionAndMetadataKeysResolveToSameSqlLogin_ThrowsExecutionCredentialPrincipalNotIndependentException()
    {
        // Two DIFFERENTLY NAMED keys, but provisioned (e.g. by administrator mistake or
        // copy-paste) with the identical synthetic SQL login underneath. EnvironmentRegistry's
        // startup check only compares key NAMES and would admit this profile — this is the
        // runtime check that catches what the name-only check cannot.
        _store.Write(_metadataKey, "svc_shared_synthetic_login", "synthetic-password-1");
        _store.Write(_testKey, "svc_shared_synthetic_login", "synthetic-password-2");
        var profile = ProfileWithBothKeys(_metadataKey, _testKey);

        var ex = await Assert.ThrowsAsync<ExecutionCredentialPrincipalNotIndependentException>(
            () => _factory.OpenAsync(profile, connectTimeoutSeconds: 1, CancellationToken.None));

        Assert.Contains("Dev", ex.Message);
    }

    [Fact]
    public async Task OpenAsync_ExecutionAndMetadataKeysResolveToDifferentSqlLogins_DoesNotThrowPrincipalIndependenceException()
    {
        _store.Write(_metadataKey, "svc_metadata_synthetic_login", "synthetic-password-1");
        _store.Write(_testKey, "svc_execution_synthetic_login", "synthetic-password-2");
        var profile = ProfileWithBothKeys(_metadataKey, _testKey);

        // The independence check passes; the attempt then proceeds to a real (synthetic,
        // unreachable) connection open and fails for an unrelated reason — asserting it is NOT
        // the principal-independence exception is sufficient here, since actually opening a
        // connection against a real SQL Server is out of scope for this fail-closed-checks-only
        // test class (see docs/LIMITATIONS.md "SQL execution testing boundary").
        var ex = await Record.ExceptionAsync(
            () => _factory.OpenAsync(profile, connectTimeoutSeconds: 1, CancellationToken.None));

        Assert.NotNull(ex);
        Assert.IsNotType<ExecutionCredentialPrincipalNotIndependentException>(ex);
    }

    public void Dispose()
    {
        _store.Delete(_testKey);
        _store.Delete(_metadataKey);
    }
}

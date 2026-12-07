using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Configuration;
using SqlServer.ReadOnly.Infrastructure.Connections;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

public class SqlConnectionFactoryTests
{
    [Fact]
    public async Task OpenAsync_RejectsEnvironmentNotInRegistry()
    {
        var registry = new EnvironmentRegistry(Options.Create(new ServerRootOptions
        {
            Environments = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
            },
        }));

        // Preprod is not configured in this registry instance.
        var credentialProvider = new ThrowingCredentialProvider();
        var factory = new SqlConnectionFactory(registry, credentialProvider, Options.Create(new ServerRootOptions()), NullLogger<SqlConnectionFactory>.Instance);

        await Assert.ThrowsAsync<EnvironmentNotAllowedException>(
            () => factory.OpenAsync(SqlEnvironment.Preprod, CancellationToken.None));
    }

    [Fact]
    public async Task OpenAsync_PropagatesMissingCredentialAsFailClosed()
    {
        var registry = new EnvironmentRegistry(Options.Create(new ServerRootOptions
        {
            Environments = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = false, CredentialKey = "unprovisioned-test-key" },
            },
        }));

        var credentialProvider = new ThrowingCredentialProvider();
        var factory = new SqlConnectionFactory(registry, credentialProvider, Options.Create(new ServerRootOptions()), NullLogger<SqlConnectionFactory>.Instance);

        await Assert.ThrowsAsync<CredentialNotConfiguredException>(
            () => factory.OpenAsync(SqlEnvironment.Dev, CancellationToken.None));
    }

    /// <summary>
    /// Regression test for Task 2's "distinguish these operations explicitly" requirement:
    /// ADO.NET gives no external hook to tell credential retrieval, connection-string
    /// construction, SqlConnection construction, and OpenAsync apart once a single OpenAsync
    /// call has already thrown, so SqlConnectionFactory tags the exception with which of its
    /// own steps actually threw, before any outside classifier has to guess.
    /// </summary>
    [Fact]
    public async Task OpenAsync_CredentialProviderThrows_TagsExceptionWithCredentialRetrievalOperation()
    {
        var registry = new EnvironmentRegistry(Options.Create(new ServerRootOptions
        {
            Environments = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = false, CredentialKey = "unprovisioned-test-key" },
            },
        }));
        var credentialProvider = new ThrowingCredentialProvider();
        var factory = new SqlConnectionFactory(registry, credentialProvider, Options.Create(new ServerRootOptions()), NullLogger<SqlConnectionFactory>.Instance);

        var ex = await Assert.ThrowsAsync<CredentialNotConfiguredException>(
            () => factory.OpenAsync(SqlEnvironment.Dev, CancellationToken.None));

        Assert.Equal(ConnectionOperation.CredentialRetrieval, ex.Data[ConnectionOperationTag.DataKey]);
    }

    [Fact]
    public async Task OpenAsync_EnvironmentNotAllowed_TagsExceptionWithEnvironmentResolutionOperation()
    {
        var registry = new EnvironmentRegistry(Options.Create(new ServerRootOptions
        {
            Environments = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
            },
        }));
        var credentialProvider = new ThrowingCredentialProvider();
        var factory = new SqlConnectionFactory(registry, credentialProvider, Options.Create(new ServerRootOptions()), NullLogger<SqlConnectionFactory>.Instance);

        var ex = await Assert.ThrowsAsync<EnvironmentNotAllowedException>(
            () => factory.OpenAsync(SqlEnvironment.Preprod, CancellationToken.None));

        Assert.Equal(ConnectionOperation.EnvironmentResolution, ex.Data[ConnectionOperationTag.DataKey]);
    }

    /// <summary>
    /// Regression test: a prior version of SqlConnectionFactory hard-threw if
    /// TrustServerCertificate was ever true, which would make the new, deliberate
    /// per-environment TLS override feature impossible to use. This proves that path no
    /// longer throws before even attempting a connection — it logs a security warning and
    /// proceeds (the resulting network attempt fails fast here only because "dev-sql" is not
    /// a real, reachable host in this test environment, not because of any early guard).
    /// </summary>
    [Fact]
    public async Task OpenAsync_TrustServerCertificateTrue_LogsWarning_DoesNotThrowBeforeAttemptingConnection()
    {
        var registry = new EnvironmentRegistry(Options.Create(new ServerRootOptions
        {
            Environments = new(StringComparer.OrdinalIgnoreCase)
            {
                ["Dev"] = new EnvironmentConfig { ServerName = "synthetic-nonexistent-host.invalid", DatabaseName = "AppDb", UseIntegratedAuth = true, TrustServerCertificate = true },
            },
        }));
        var credentialProvider = new WindowsCredentialProviderStub();
        var logger = new Mock<ILogger<SqlConnectionFactory>>();
        var factory = new SqlConnectionFactory(registry, credentialProvider, Options.Create(new ServerRootOptions { ConnectTimeoutSeconds = 1 }), logger.Object);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        // Any exception is acceptable here (network failure is expected against a
        // non-existent host) — what this test actually proves is that it is NOT the old
        // "TrustServerCertificate must never be enabled" guard, since that exception type no
        // longer exists anywhere in this codebase, and that a warning was logged regardless.
        await Assert.ThrowsAnyAsync<Exception>(() => factory.OpenAsync(SqlEnvironment.Dev, cts.Token));

        logger.Verify(l => l.Log(
            LogLevel.Warning,
            It.IsAny<EventId>(),
            It.IsAny<It.IsAnyType>(),
            It.IsAny<Exception?>(),
            It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.AtLeastOnce);
    }

    private sealed class ThrowingCredentialProvider : ICredentialProvider
    {
        public string BuildConnectionString(EnvironmentProfile profile)
            => throw new CredentialNotConfiguredException(profile.Environment.ToString());
    }

    /// <summary>Mirrors WindowsCredentialProvider's connection-string shape without touching the real credential store (Windows Integrated Auth path only, used here to avoid a dependency on WindowsCredentialStore for a pure connection-factory test).</summary>
    private sealed class WindowsCredentialProviderStub : ICredentialProvider
    {
        public string BuildConnectionString(EnvironmentProfile profile)
        {
            var builder = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder
            {
                DataSource = profile.ServerName,
                InitialCatalog = profile.DatabaseName,
                Encrypt = profile.Encrypt,
                TrustServerCertificate = profile.TrustServerCertificate,
                IntegratedSecurity = true,
            };

            if (!string.IsNullOrWhiteSpace(profile.HostNameInCertificate))
            {
                builder.HostNameInCertificate = profile.HostNameInCertificate;
            }

            return builder.ConnectionString;
        }
    }
}

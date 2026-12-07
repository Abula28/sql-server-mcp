using Microsoft.Extensions.Options;
using SqlServer.ReadOnly.Core;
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
        var factory = new SqlConnectionFactory(registry, credentialProvider, Options.Create(new ServerRootOptions()));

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
        var factory = new SqlConnectionFactory(registry, credentialProvider, Options.Create(new ServerRootOptions()));

        await Assert.ThrowsAsync<CredentialNotConfiguredException>(
            () => factory.OpenAsync(SqlEnvironment.Dev, CancellationToken.None));
    }

    private sealed class ThrowingCredentialProvider : ICredentialProvider
    {
        public string BuildConnectionString(EnvironmentProfile profile)
            => throw new CredentialNotConfiguredException(profile.Environment.ToString());
    }
}

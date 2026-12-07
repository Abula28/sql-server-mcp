using Microsoft.Extensions.Options;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Infrastructure.Configuration;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

public class EnvironmentRegistryTests
{
    private static EnvironmentRegistry Build(Dictionary<string, EnvironmentConfig> environments)
        => new(Options.Create(new ServerRootOptions { Environments = environments }));

    [Fact]
    public void ResolvesConfiguredDevEnvironment()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.Equal("dev-sql", profile.ServerName);
        Assert.Equal("AppDb", profile.DatabaseName);
        Assert.Single(registry.ConfiguredEnvironments);
    }

    [Fact]
    public void ResolvesConfiguredPreprodEnvironment()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Preprod"] = new EnvironmentConfig { ServerName = "preprod-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Preprod, out var profile));
        Assert.Equal("preprod-sql", profile.ServerName);
    }

    [Fact]
    public void NeverRegistersAProductionEnvironmentEvenIfConfigured()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Production"] = new EnvironmentConfig { ServerName = "prod-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.Empty(registry.ConfiguredEnvironments);
    }

    [Fact]
    public void RejectsUnknownEnvironmentKey()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Staging"] = new EnvironmentConfig { ServerName = "staging-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.Empty(registry.ConfiguredEnvironments);
    }

    [Fact]
    public void FailsClosedWhenServerNameMissing()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.False(registry.TryGetProfile(SqlEnvironment.Dev, out _));
    }

    [Fact]
    public void FailsClosedWhenSqlAuthRequestedWithoutCredentialKey()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = false, CredentialKey = null },
        });

        Assert.False(registry.TryGetProfile(SqlEnvironment.Dev, out _));
    }

    [Fact]
    public void TryGetProfile_ReturnsFalseForUnconfiguredEnvironment()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase));

        Assert.False(registry.TryGetProfile(SqlEnvironment.Dev, out _));
        Assert.False(registry.TryGetProfile(SqlEnvironment.Preprod, out _));
    }

    [Fact]
    public void TlsSettings_DefaultToSecure_WhenNotSpecifiedInConfig()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.True(profile.Encrypt);
        Assert.False(profile.TrustServerCertificate);
        Assert.Null(profile.HostNameInCertificate);
    }

    [Fact]
    public void TlsSettings_ExplicitOverrides_PropagateIntoProfile()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig
            {
                ServerName = "dev-sql",
                DatabaseName = "AppDb",
                UseIntegratedAuth = true,
                Encrypt = false,
                TrustServerCertificate = true,
                HostNameInCertificate = "alias.internal.example",
            },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.False(profile.Encrypt);
        Assert.True(profile.TrustServerCertificate);
        Assert.Equal("alias.internal.example", profile.HostNameInCertificate);
    }

    [Fact]
    public void TlsSettings_AreIndependentPerEnvironment()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, TrustServerCertificate = true },
            ["Preprod"] = new EnvironmentConfig { ServerName = "preprod-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var dev));
        Assert.True(registry.TryGetProfile(SqlEnvironment.Preprod, out var preprod));
        Assert.True(dev.TrustServerCertificate);
        Assert.False(preprod.TrustServerCertificate);
    }

    [Fact]
    public void HostNameInCertificate_WhitespaceOnly_IsNormalizedToNull()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, HostNameInCertificate = "   " },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.Null(profile.HostNameInCertificate);
    }
}

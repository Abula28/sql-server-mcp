using Microsoft.Extensions.Options;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Configuration;
using Xunit;

namespace SqlServer.Mcp.Infrastructure.Tests;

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

    [Fact]
    public void PermissionPolicy_DefaultsToStrict_WhenNotSpecifiedInConfig()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.Equal(PermissionPolicy.Strict, profile.PermissionPolicy);
    }

    [Fact]
    public void PermissionPolicy_ExplicitMetadataOnly_PropagatesIntoProfile()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, PermissionPolicy = "MetadataOnly" },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.Equal(PermissionPolicy.MetadataOnly, profile.PermissionPolicy);
    }

    [Fact]
    public void PermissionPolicy_IsIndependentPerEnvironment()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, PermissionPolicy = "MetadataOnly" },
            ["Preprod"] = new EnvironmentConfig { ServerName = "preprod-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var dev));
        Assert.True(registry.TryGetProfile(SqlEnvironment.Preprod, out var preprod));
        Assert.Equal(PermissionPolicy.MetadataOnly, dev.PermissionPolicy);
        Assert.Equal(PermissionPolicy.Strict, preprod.PermissionPolicy);
    }

    [Fact]
    public void PermissionPolicy_ExplicitApprovedChanges_PropagatesIntoProfile()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, PermissionPolicy = "ApprovedChanges" },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.Equal(PermissionPolicy.ApprovedChanges, profile.PermissionPolicy);
    }

    [Fact]
    public void PermissionPolicy_ApprovedChangesIsIndependentPerEnvironment_AndNeverAssumedForTheOther()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, PermissionPolicy = "ApprovedChanges" },
            ["Preprod"] = new EnvironmentConfig { ServerName = "preprod-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var dev));
        Assert.True(registry.TryGetProfile(SqlEnvironment.Preprod, out var preprod));
        Assert.Equal(PermissionPolicy.ApprovedChanges, dev.PermissionPolicy);
        // Configuring ApprovedChanges for Dev must never leak into Preprod's resolved policy —
        // each environment's capability authorization is independent.
        Assert.Equal(PermissionPolicy.Strict, preprod.PermissionPolicy);
    }

    /// <summary>
    /// An invalid PermissionPolicy value must be loud, not quietly absorbed like a missing
    /// server/database name. Constructing the registry — the point where configuration is
    /// first bound and validated — must throw rather than silently drop the environment and
    /// let the server start as if it had simply never been configured.
    /// </summary>
    [Fact]
    public void PermissionPolicy_InvalidValue_ThrowsExplicitConfigurationError_InsteadOfSilentlyDropping()
    {
        var ex = Assert.Throws<InvalidPermissionPolicyConfigurationException>(() => Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, PermissionPolicy = "Permissive" },
        }));

        Assert.Contains("Dev", ex.Message);
        Assert.Contains("Strict", ex.Message);
        Assert.Contains("MetadataOnly", ex.Message);
        Assert.Contains("ApprovedChanges", ex.Message);
        // The invalid raw value itself must never be echoed back.
        Assert.DoesNotContain("Permissive", ex.Message);
    }

    [Fact]
    public void PermissionPolicy_BlankValue_ThrowsExplicitConfigurationError()
    {
        Assert.Throws<InvalidPermissionPolicyConfigurationException>(() => Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, PermissionPolicy = "" },
        }));
    }

    [Fact]
    public void ExecutionCredentialKey_IdenticalToCredentialKey_ThrowsExecutionCredentialNotIndependentException()
    {
        var ex = Assert.Throws<ExecutionCredentialNotIndependentException>(() => Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig
            {
                ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = false,
                CredentialKey = "shared-key", ExecutionCredentialKey = "shared-key",
            },
        }));

        Assert.Contains("Dev", ex.Message);
    }

    [Fact]
    public void ExecutionCredentialKey_DifferentFromCredentialKey_PropagatesIntoProfile()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig
            {
                ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = false,
                CredentialKey = "metadata-key", ExecutionCredentialKey = "execution-key",
            },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.Equal("metadata-key", profile.CredentialKey);
        Assert.Equal("execution-key", profile.ExecutionCredentialKey);
    }

    [Fact]
    public void ExecutionCredentialKey_Unset_DefaultsToNull_AndDoesNotConflictWithIntegratedAuthMetadataPath()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var profile));
        Assert.Null(profile.ExecutionCredentialKey);
    }

    [Fact]
    public void ExecutionCredentialKey_IsIndependentPerEnvironment()
    {
        var registry = Build(new(StringComparer.OrdinalIgnoreCase)
        {
            ["Dev"] = new EnvironmentConfig { ServerName = "dev-sql", DatabaseName = "AppDb", UseIntegratedAuth = true, ExecutionCredentialKey = "dev-exec-key" },
            ["Preprod"] = new EnvironmentConfig { ServerName = "preprod-sql", DatabaseName = "AppDb", UseIntegratedAuth = true },
        });

        Assert.True(registry.TryGetProfile(SqlEnvironment.Dev, out var dev));
        Assert.True(registry.TryGetProfile(SqlEnvironment.Preprod, out var preprod));
        Assert.Equal("dev-exec-key", dev.ExecutionCredentialKey);
        Assert.Null(preprod.ExecutionCredentialKey);
    }
}

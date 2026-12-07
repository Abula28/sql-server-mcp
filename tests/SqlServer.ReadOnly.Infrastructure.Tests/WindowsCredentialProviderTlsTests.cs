using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Credentials;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

/// <summary>
/// Regression tests proving every supported per-environment TLS configuration flows correctly
/// into the actual connection string. Uses the Windows Integrated Authentication path only
/// (UseIntegratedAuth: true), so no real Windows Credential Manager entry is ever read.
/// </summary>
public class WindowsCredentialProviderTlsTests
{
    private readonly WindowsCredentialProvider _provider = new(new WindowsCredentialStore());

    private static EnvironmentProfile Profile(bool encrypt, bool trustServerCertificate, string? hostNameInCertificate = null)
        => new(SqlEnvironment.Dev, "synthetic-test-server", "synthetic-test-db", true, null, encrypt, trustServerCertificate, hostNameInCertificate);

    [Fact]
    public void SecureDefaults_EncryptTrue_TrustServerCertificateFalse()
    {
        var builder = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: true, trustServerCertificate: false)));

        Assert.True(builder.Encrypt);
        Assert.False(builder.TrustServerCertificate);
    }

    [Fact]
    public void EncryptFalse_IsHonoredExactlyAsConfigured()
    {
        var builder = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: false, trustServerCertificate: false)));

        Assert.False(builder.Encrypt);
    }

    [Fact]
    public void TrustServerCertificateTrue_IsHonoredExactlyAsConfigured()
    {
        var builder = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: true, trustServerCertificate: true)));

        Assert.True(builder.TrustServerCertificate);
    }

    [Fact]
    public void EncryptFalseAndTrustServerCertificateTrue_BothHonoredTogether()
    {
        var builder = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: false, trustServerCertificate: true)));

        Assert.False(builder.Encrypt);
        Assert.True(builder.TrustServerCertificate);
    }

    [Fact]
    public void HostNameInCertificate_WhenSet_IsIncludedInConnectionString()
    {
        var builder = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: true, trustServerCertificate: false, hostNameInCertificate: "alias.internal.example")));

        Assert.Equal("alias.internal.example", builder.HostNameInCertificate);
    }

    [Fact]
    public void HostNameInCertificate_WhenNull_IsOmittedFromConnectionString()
    {
        var builder = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: true, trustServerCertificate: false)));

        Assert.Equal(string.Empty, builder.HostNameInCertificate);
    }

    [Fact]
    public void BuildConnectionString_NeverSetsTrustServerCertificateTrue_UnlessProfileSaysSo()
    {
        // Defense-in-depth regression: confirms there is no hidden path that forces
        // TrustServerCertificate to a fixed value regardless of the profile.
        var secure = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: true, trustServerCertificate: false)));
        var overridden = new SqlConnectionStringBuilder(_provider.BuildConnectionString(Profile(encrypt: true, trustServerCertificate: true)));

        Assert.False(secure.TrustServerCertificate);
        Assert.True(overridden.TrustServerCertificate);
    }
}

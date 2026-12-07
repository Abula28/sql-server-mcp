using SqlServer.ReadOnly.Core.Diagnostics;
using Xunit;

namespace SqlServer.ReadOnly.Core.Tests;

public class TlsSecurityWarningsTests
{
    [Fact]
    public void SecureDefaults_ProduceNoWarnings()
    {
        var warnings = TlsSecurityWarnings.For(encrypt: true, trustServerCertificate: false);

        Assert.Empty(warnings);
    }

    [Fact]
    public void EncryptFalse_ProducesExactlyOneWarning_MentioningEncrypt()
    {
        var warnings = TlsSecurityWarnings.For(encrypt: false, trustServerCertificate: false);

        Assert.Single(warnings);
        Assert.Contains("Encrypt=false", warnings[0]);
    }

    [Fact]
    public void TrustServerCertificateTrue_ProducesExactlyOneWarning_MentioningTrustServerCertificate()
    {
        var warnings = TlsSecurityWarnings.For(encrypt: true, trustServerCertificate: true);

        Assert.Single(warnings);
        Assert.Contains("TrustServerCertificate=true", warnings[0]);
    }

    [Fact]
    public void BothInsecure_ProducesTwoDistinctWarnings()
    {
        var warnings = TlsSecurityWarnings.For(encrypt: false, trustServerCertificate: true);

        Assert.Equal(2, warnings.Count);
        Assert.Contains(warnings, w => w.Contains("Encrypt=false"));
        Assert.Contains(warnings, w => w.Contains("TrustServerCertificate=true"));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public void Warnings_NeverContainConnectionStringOrServerAddressShapes(bool encrypt, bool trustServerCertificate)
    {
        var warnings = TlsSecurityWarnings.For(encrypt, trustServerCertificate);

        foreach (var warning in warnings)
        {
            Assert.DoesNotContain("Server=", warning, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Password=", warning, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Data Source=", warning, StringComparison.OrdinalIgnoreCase);
        }
    }
}

using SqlServer.ReadOnly.Infrastructure.Security;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

public class SecretRedactorTests
{
    private readonly SecretRedactor _redactor = new();

    [Fact]
    public void Redact_RemovesPasswordKeyword()
    {
        var input = "EXEC master..xp_cmdshell 'net use \\\\server /user:svc password=Sup3rSecret!';";
        var result = _redactor.Redact(input);

        Assert.DoesNotContain("Sup3rSecret!", result);
        Assert.Contains("[REDACTED:password=]", result);
    }

    [Fact]
    public void Redact_RemovesBearerToken()
    {
        var input = "-- call: Authorization: Bearer abc123.def456-ghi789";
        var result = _redactor.Redact(input);

        Assert.DoesNotContain("abc123.def456-ghi789", result);
    }

    [Fact]
    public void Redact_RemovesAwsAccessKeyShapedStrings()
    {
        var input = "DECLARE @key VARCHAR(50) = 'AKIAABCDEFGHIJKLMNOP';";
        var result = _redactor.Redact(input);

        Assert.DoesNotContain("AKIAABCDEFGHIJKLMNOP", result);
    }

    [Fact]
    public void Redact_LeavesOrdinaryBusinessLogicUntouched()
    {
        var input = "SELECT CustomerId, OrderTotal FROM dbo.Orders WHERE OrderTotal > 100;";
        var result = _redactor.Redact(input);

        Assert.Equal(input, result);
    }

    [Fact]
    public void Redact_DoesNotGuaranteeDetectionOfObfuscatedSecrets()
    {
        // Documents a known limitation: a secret split across string concatenation or encoded
        // (e.g. Base64) is NOT detected. This is intentional — see docs/SECURITY.md.
        var input = "DECLARE @p1 VARCHAR(20) = 'Sup3r'; DECLARE @p2 VARCHAR(20) = 'Secret!'; SET @combined = @p1 + @p2;";
        var result = _redactor.Redact(input);

        Assert.Equal(input, result);
    }
}

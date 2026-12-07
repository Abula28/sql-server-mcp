using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Connections;
using SqlServer.ReadOnly.Infrastructure.Security;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

public class ErrorSanitizerTests
{
    private readonly ErrorSanitizer _sanitizer = new();

    [Fact]
    public void Sanitize_CredentialNotConfigured_DoesNotLeakDetail()
    {
        var result = _sanitizer.Sanitize(new CredentialNotConfiguredException("Dev"));

        Assert.Equal("credential_not_configured", result.Category);
        Assert.DoesNotContain("password", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sanitize_EnvironmentNotAllowed_ReturnsFixedCategory()
    {
        var result = _sanitizer.Sanitize(new EnvironmentNotAllowedException(SqlServer.ReadOnly.Core.SqlEnvironment.Dev));

        Assert.Equal("environment_not_allowed", result.Category);
    }

    [Fact]
    public void Sanitize_UnknownException_NeverLeaksRawMessage()
    {
        var secret = "Server=prod-sql-01;User Id=sa;Password=SuperSecret123!;";
        var result = _sanitizer.Sanitize(new InvalidOperationException(secret));

        Assert.DoesNotContain("SuperSecret123", result.Message);
        Assert.DoesNotContain("prod-sql-01", result.Message);
        Assert.Equal("internal_error", result.Category);
    }

    [Fact]
    public void Sanitize_CredentialStoreAccessException_ReturnsSafeWin32ErrorOnly()
    {
        var result = _sanitizer.Sanitize(new CredentialStoreAccessException(5));

        Assert.Equal("credential_retrieval_failure", result.Category);
        Assert.Contains("5", result.Message);
    }

    [Fact]
    public void Sanitize_OperationCanceled_MapsToTimeoutCategory()
    {
        var result = _sanitizer.Sanitize(new OperationCanceledException());

        Assert.Equal("timeout_or_cancelled", result.Category);
    }
}

using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Infrastructure.Connections;
using SqlServer.ReadOnly.Infrastructure.Security;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

public class PermissionValidatorTests
{
    [Fact]
    public async Task ValidateAsync_FailsClosed_WhenConnectionFactoryThrows()
    {
        var factory = new Mock<ISqlConnectionFactory>();
        factory.Setup(f => f.OpenAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("simulated failure"));

        var validator = new PermissionValidator(factory.Object, NullLogger<PermissionValidator>.Instance);

        var result = await validator.ValidateAsync(SqlEnvironment.Dev, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Findings);
    }

    [Fact]
    public async Task ValidateAsync_PropagatesCancellation()
    {
        var factory = new Mock<ISqlConnectionFactory>();
        factory.Setup(f => f.OpenAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new OperationCanceledException());

        var validator = new PermissionValidator(factory.Object, NullLogger<PermissionValidator>.Instance);

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => validator.ValidateAsync(SqlEnvironment.Dev, CancellationToken.None));
    }
}

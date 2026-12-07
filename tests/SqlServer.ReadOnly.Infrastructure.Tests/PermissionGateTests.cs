using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Security;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

/// <summary>
/// Regression tests for the Critical finding from the independent security review: no
/// metadata tool actually enforced permission validation before touching the database — only
/// check_connection did, and nothing forced every other tool through it. These tests exercise
/// the gate itself (caching, single-flight concurrency, fail-closed behavior); separate tests
/// in SqlServer.ReadOnly.Mcp.Tests confirm every tool is actually wired through it.
/// </summary>
public class PermissionGateTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    [Fact]
    public async Task EnsureValidatedAsync_Throws_WhenValidatorReportsInvalid()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var gate = new PermissionGate(validator.Object, new ManualTimeProvider(), NullLogger<PermissionGate>.Instance);

        var ex = await Assert.ThrowsAsync<PermissionValidationFailedException>(
            () => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));

        Assert.Contains("db_owner", ex.Message);
    }

    [Fact]
    public async Task EnsureValidatedAsync_Succeeds_WhenValidatorReportsValid()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var gate = new PermissionGate(validator.Object, new ManualTimeProvider(), NullLogger<PermissionGate>.Instance);

        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
    }

    [Fact]
    public async Task EnsureValidatedAsync_CachesSuccessWithinTtl_DoesNotRequeryValidator()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var time = new ManualTimeProvider();
        var gate = new PermissionGate(validator.Object, time, NullLogger<PermissionGate>.Instance);

        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
        time.Advance(TimeSpan.FromSeconds(30));
        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);

        validator.Verify(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task EnsureValidatedAsync_RevalidatesAfterCacheExpires()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var time = new ManualTimeProvider();
        var gate = new PermissionGate(validator.Object, time, NullLogger<PermissionGate>.Instance);

        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
        time.Advance(TimeSpan.FromSeconds(61));
        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);

        validator.Verify(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task EnsureValidatedAsync_CachesFailureToo_DoesNotHammerValidatorOnRepeatedFailingCalls()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["sysadmin"]));

        var gate = new PermissionGate(validator.Object, new ManualTimeProvider(), NullLogger<PermissionGate>.Instance);

        await Assert.ThrowsAsync<PermissionValidationFailedException>(() => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));
        await Assert.ThrowsAsync<PermissionValidationFailedException>(() => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));

        validator.Verify(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task EnsureValidatedAsync_CachesIndependently_PerEnvironment()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));
        validator.Setup(v => v.ValidateAsync(SqlEnvironment.Preprod, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["db_owner"]));

        var gate = new PermissionGate(validator.Object, new ManualTimeProvider(), NullLogger<PermissionGate>.Instance);

        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
        await Assert.ThrowsAsync<PermissionValidationFailedException>(() => gate.EnsureValidatedAsync(SqlEnvironment.Preprod, CancellationToken.None));
    }

    [Fact]
    public async Task EnsureValidatedAsync_ConcurrentCallsAfterExpiry_AreSingleFlighted()
    {
        var callCount = 0;
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .Returns(async () =>
            {
                Interlocked.Increment(ref callCount);
                await Task.Delay(50);
                return new PermissionValidationResult(true, []);
            });

        var gate = new PermissionGate(validator.Object, new ManualTimeProvider(), NullLogger<PermissionGate>.Instance);

        var tasks = Enumerable.Range(0, 10).Select(_ => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));
        await Task.WhenAll(tasks);

        Assert.Equal(1, callCount);
    }
}

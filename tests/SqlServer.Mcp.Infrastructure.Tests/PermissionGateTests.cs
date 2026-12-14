using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Security;
using Xunit;

namespace SqlServer.Mcp.Infrastructure.Tests;

/// <summary>
/// Regression tests for the Critical finding from the independent security review: no
/// metadata tool actually enforced permission validation before touching the database — only
/// check_connection did, and nothing forced every other tool through it. These tests exercise
/// the gate itself (caching, single-flight concurrency, fail-closed behavior, and the
/// Strict/MetadataOnly policy split); separate tests in SqlServer.Mcp.Tests confirm
/// every tool is actually wired through it.
/// </summary>
public class PermissionGateTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private static Mock<IEnvironmentRegistry> RegistryFor(SqlEnvironment environment, PermissionPolicy policy)
    {
        var profile = new EnvironmentProfile(environment, "synthetic-server", "synthetic-db", true, null, true, false, null, policy);
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(environment, out profile)).Returns(true);
        return registry;
    }

    private static PermissionGate BuildGate(
        Mock<IPermissionValidator> validator,
        Mock<IEnvironmentRegistry> registry,
        TimeProvider? timeProvider = null)
        => new(validator.Object, registry.Object, timeProvider ?? new ManualTimeProvider(), NullLogger<PermissionGate>.Instance);

    [Fact]
    public async Task EnsureValidatedAsync_Throws_WhenValidatorReportsInvalid_UnderStrict()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict));

        var ex = await Assert.ThrowsAsync<PermissionValidationFailedException>(
            () => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));

        Assert.Contains("db_owner", ex.Message);
    }

    [Fact]
    public async Task EnsureValidatedAsync_Succeeds_WhenValidatorReportsValid_UnderStrict()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict));

        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
    }

    [Fact]
    public async Task EnsureValidatedAsync_CachesSuccessWithinTtl_DoesNotRequeryValidator()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var time = new ManualTimeProvider();
        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict), time);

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
        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict), time);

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

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict));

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

        var devProfile = new EnvironmentProfile(SqlEnvironment.Dev, "dev-sql", "db", true, null, true, false, null, PermissionPolicy.Strict);
        var preprodProfile = new EnvironmentProfile(SqlEnvironment.Preprod, "preprod-sql", "db", true, null, true, false, null, PermissionPolicy.Strict);
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out devProfile)).Returns(true);
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Preprod, out preprodProfile)).Returns(true);

        var gate = BuildGate(validator, registry);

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

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict));

        var tasks = Enumerable.Range(0, 10).Select(_ => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));
        await Task.WhenAll(tasks);

        Assert.Equal(1, callCount);
    }

    [Fact]
    public async Task EnsureValidatedAsync_UnconfiguredEnvironment_FailsClosed()
    {
        var validator = new Mock<IPermissionValidator>();
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Preprod, out It.Ref<EnvironmentProfile>.IsAny)).Returns(false);

        var gate = BuildGate(validator, registry);

        await Assert.ThrowsAsync<PermissionValidationFailedException>(
            () => gate.EnsureValidatedAsync(SqlEnvironment.Preprod, CancellationToken.None));
        validator.Verify(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task EnsureValidatedAsync_MetadataOnly_PermitsAccess_WhenPrincipalHoldsDbOwner()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.MetadataOnly));

        // Must not throw — this is the entire point of the explicitly-configured policy.
        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
    }

    [Fact]
    public async Task EnsureValidatedAsync_MetadataOnly_PermitsAccess_WhenPrincipalIsClean()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.MetadataOnly));

        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
    }

    /// <summary>
    /// The one case MetadataOnly must NOT relax: a failed inspection (the check itself could
    /// not run) is not the same as "elevated permissions found" and must fail closed under
    /// both policies identically.
    /// </summary>
    [Fact]
    public async Task EnsureValidatedAsync_MetadataOnly_StillFailsClosed_WhenInspectionItselfFails()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Validation could not be completed."], InspectionFailed: true));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.MetadataOnly));

        await Assert.ThrowsAsync<PermissionValidationFailedException>(
            () => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));
    }

    [Fact]
    public async Task EnsureValidatedAsync_PolicyIsIndependentPerEnvironment_StrictStillRejectsWhileMetadataOnlyPermits()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var devProfile = new EnvironmentProfile(SqlEnvironment.Dev, "dev-sql", "db", true, null, true, false, null, PermissionPolicy.MetadataOnly);
        var preprodProfile = new EnvironmentProfile(SqlEnvironment.Preprod, "preprod-sql", "db", true, null, true, false, null, PermissionPolicy.Strict);
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out devProfile)).Returns(true);
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Preprod, out preprodProfile)).Returns(true);

        var gate = BuildGate(validator, registry);

        await gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None);
        await Assert.ThrowsAsync<PermissionValidationFailedException>(
            () => gate.EnsureValidatedAsync(SqlEnvironment.Preprod, CancellationToken.None));
    }

    /// <summary>
    /// There is no code path that changes a cached result's policy interpretation after the
    /// fact — the policy itself is resolved fresh (from the registry) on every call, so a
    /// transient failure can never leave the gate "stuck" interpreting subsequent successes
    /// under the wrong policy, and nothing here ever moves an environment from Strict to
    /// MetadataOnly automatically.
    /// </summary>
    [Fact]
    public async Task EnsureValidatedAsync_NoAutomaticDowngradeFromStrictAfterFailure()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict));

        await Assert.ThrowsAsync<PermissionValidationFailedException>(() => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));
        // Still Strict, still rejects — nothing silently switched the policy after a failure.
        await Assert.ThrowsAsync<PermissionValidationFailedException>(() => gate.EnsureValidatedAsync(SqlEnvironment.Dev, CancellationToken.None));
    }

    [Fact]
    public async Task EnsureCapabilityAsync_Strict_RejectsChangePreparation_EvenWithCleanPrincipal()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.Strict));

        var ex = await Assert.ThrowsAsync<CapabilityNotPermittedException>(
            () => gate.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, CancellationToken.None));
        Assert.Equal(Capability.ChangePreparation, ex.Capability);
        Assert.Equal(PermissionPolicy.Strict, ex.Policy);
    }

    [Fact]
    public async Task EnsureCapabilityAsync_MetadataOnly_RejectsChangePreparation_EvenWithCleanPrincipal()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.MetadataOnly));

        await Assert.ThrowsAsync<CapabilityNotPermittedException>(
            () => gate.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, CancellationToken.None));
    }

    [Fact]
    public async Task EnsureCapabilityAsync_ApprovedChanges_GrantsChangePreparation_WhenInspectionSucceeds()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.ApprovedChanges));

        await gate.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, CancellationToken.None);
    }

    [Fact]
    public async Task EnsureCapabilityAsync_ApprovedChanges_StillGrantsChangePreparation_WithElevatedButDetectedPrincipal()
    {
        // ApprovedChanges downgrades elevation to a warning, same as MetadataOnly — this must
        // not block the capability any more than it blocks bare metadata access.
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.ApprovedChanges));

        await gate.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, CancellationToken.None);
    }

    [Fact]
    public async Task EnsureCapabilityAsync_ApprovedChanges_FailedInspection_StillFailsClosed()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Validation could not be completed."], InspectionFailed: true));

        var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, PermissionPolicy.ApprovedChanges));

        // The underlying gate throws PermissionValidationFailedException (access itself was
        // never permitted) rather than CapabilityNotPermittedException — there is nothing to
        // evaluate a capability against when the inspection didn't complete.
        await Assert.ThrowsAsync<PermissionValidationFailedException>(
            () => gate.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, CancellationToken.None));
    }

    [Fact]
    public async Task EnsureCapabilityAsync_UnconfiguredEnvironment_FailsClosed()
    {
        var validator = new Mock<IPermissionValidator>();
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Preprod, out It.Ref<EnvironmentProfile>.IsAny)).Returns(false);

        var gate = BuildGate(validator, registry);

        await Assert.ThrowsAsync<PermissionValidationFailedException>(
            () => gate.EnsureCapabilityAsync(SqlEnvironment.Preprod, Capability.ChangePreparation, CancellationToken.None));
    }

    [Fact]
    public async Task EnsureCapabilityAsync_MetadataInspection_IsGrantedUnderEveryPolicy_WhenAccessPermitted()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        foreach (var policy in new[] { PermissionPolicy.Strict, PermissionPolicy.MetadataOnly, PermissionPolicy.ApprovedChanges })
        {
            var gate = BuildGate(validator, RegistryFor(SqlEnvironment.Dev, policy));
            await gate.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.MetadataInspection, CancellationToken.None);
        }
    }
}

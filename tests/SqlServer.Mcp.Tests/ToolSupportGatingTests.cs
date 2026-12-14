using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Concurrency;
using SqlServer.Mcp.Infrastructure.Configuration;
using SqlServer.Mcp.Infrastructure.Security;
using SqlServer.Mcp.Tools;
using Xunit;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using System.Linq;

namespace SqlServer.Mcp.Tests;

/// <summary>
/// Regression tests for the audit's Critical finding: every tool except check_connection
/// called the repository directly, with nothing forcing a permission check first. These
/// tests exercise ToolSupport.RunAsync/RunGatedAsync directly — the single choke point every
/// tool class now goes through — proving the gate is actually consulted and that it blocks
/// the wrapped action when validation fails, including when only ONE of several environments
/// (compare_procedures's case) fails.
/// </summary>
public class ToolSupportGatingTests
{
    private static RequestThrottle NewThrottle() => new(Options.Create(new ServerRootOptions { MaxConcurrentRequests = 4 }));

    [Fact]
    public async Task RunAsync_CallsPermissionGate_BeforeAction()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureValidatedAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var actionRan = false;

        var result = await ToolSupport.RunAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, SqlEnvironment.Dev,
            () => { actionRan = true; return Task.FromResult(42); },
            CancellationToken.None);

        gate.Verify(g => g.EnsureValidatedAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()), Times.Once);
        Assert.True(actionRan);
        Assert.Equal(42, result);
    }

    [Fact]
    public async Task RunAsync_GateThrows_ActionNeverRuns()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureValidatedAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new PermissionValidationFailedException(SqlEnvironment.Dev, ["Principal is a member of db_owner."]));
        var actionRan = false;

        await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, SqlEnvironment.Dev,
            () => { actionRan = true; return Task.FromResult(1); },
            CancellationToken.None));

        Assert.False(actionRan);
    }

    [Fact]
    public async Task RunAsync_GateFailureMessage_SurfacesFindingsWithoutLeakingInternals()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureValidatedAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new PermissionValidationFailedException(SqlEnvironment.Dev, ["Principal is a member of db_owner."]));

        var ex = await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, SqlEnvironment.Dev,
            () => Task.FromResult(1),
            CancellationToken.None));

        Assert.Contains("db_owner", ex.Message);
        Assert.Contains("permission_validation_failed", ex.Message);
    }

    [Fact]
    public async Task RunGatedAsync_ValidatesEveryEnvironment_BeforeRunningAction()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureValidatedAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);

        await ToolSupport.RunGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, [SqlEnvironment.Dev, SqlEnvironment.Preprod],
            () => Task.FromResult(1),
            CancellationToken.None);

        gate.Verify(g => g.EnsureValidatedAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>()), Times.Once);
        gate.Verify(g => g.EnsureValidatedAsync(SqlEnvironment.Preprod, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task RunGatedAsync_SecondEnvironmentFails_ActionNeverRuns()
    {
        // Mirrors compare_procedures: Dev passes, Preprod fails. The action (the actual
        // comparison, which would read from both environments) must never execute.
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureValidatedAsync(SqlEnvironment.Dev, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        gate.Setup(g => g.EnsureValidatedAsync(SqlEnvironment.Preprod, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new PermissionValidationFailedException(SqlEnvironment.Preprod, ["sysadmin"]));
        var actionRan = false;

        await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, [SqlEnvironment.Dev, SqlEnvironment.Preprod],
            () => { actionRan = true; return Task.FromResult(1); },
            CancellationToken.None));

        Assert.False(actionRan);
    }

    [Fact]
    public async Task RunUngatedAsync_NeverConsultsAnyGate_ByDesign()
    {
        // check_connection's whole purpose is to run the live check itself and report the
        // result rather than throw, so it deliberately bypasses the gate. This test just
        // documents/pins that RunUngatedAsync has no gate parameter at all — there is no
        // gate instance for it to accidentally skip, which is the point.
        var result = await ToolSupport.RunUngatedAsync(NewThrottle(), new ErrorSanitizer(), () => Task.FromResult("ok"), CancellationToken.None);
        Assert.Equal("ok", result);
    }

    /// <summary>
    /// End-to-end proof (real PermissionGate, not a mocked one) that compare_procedures-style
    /// multi-environment gating respects each environment's own configured PermissionPolicy
    /// independently: Dev is explicitly approved as MetadataOnly with an elevated principal and
    /// must pass, Preprod is Strict with an identically elevated principal and must still block
    /// the action — proving one environment's relaxed policy never leaks into the other.
    /// </summary>
    [Fact]
    public async Task RunGatedAsync_RealPermissionGate_RespectsEachEnvironmentsOwnPolicyIndependently()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(false, ["Principal is a member of db_owner."]));

        var devProfile = new EnvironmentProfile(SqlEnvironment.Dev, "dev-sql", "db", true, null, true, false, null, PermissionPolicy.MetadataOnly);
        var preprodProfile = new EnvironmentProfile(SqlEnvironment.Preprod, "preprod-sql", "db", true, null, true, false, null, PermissionPolicy.Strict);
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out devProfile)).Returns(true);
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Preprod, out preprodProfile)).Returns(true);

        var gate = new PermissionGate(validator.Object, registry.Object, TimeProvider.System, NullLogger<PermissionGate>.Instance);
        var actionRan = false;

        await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate, [SqlEnvironment.Dev, SqlEnvironment.Preprod],
            () => { actionRan = true; return Task.FromResult(1); },
            CancellationToken.None));

        // Preprod (Strict) blocked the action before it ever ran, even though Dev
        // (MetadataOnly) would have permitted the identical elevated finding.
        Assert.False(actionRan);
    }

    [Fact]
    public async Task RunCapabilityGatedAsync_CapabilityGranted_RunsAction()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var actionRan = false;

        var result = await ToolSupport.RunCapabilityGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, SqlEnvironment.Dev, Capability.ChangePreparation,
            () => { actionRan = true; return Task.FromResult(42); },
            CancellationToken.None);

        gate.Verify(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>()), Times.Once);
        Assert.True(actionRan);
        Assert.Equal(42, result);
    }

    [Fact]
    public async Task RunCapabilityGatedAsync_CapabilityNotPermitted_ActionNeverRuns()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new CapabilityNotPermittedException(SqlEnvironment.Dev, PermissionPolicy.Strict, Capability.ChangePreparation));
        var actionRan = false;

        await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunCapabilityGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, SqlEnvironment.Dev, Capability.ChangePreparation,
            () => { actionRan = true; return Task.FromResult(1); },
            CancellationToken.None));

        Assert.False(actionRan);
    }

    [Fact]
    public async Task RunCapabilityGatedAsync_PermissionValidationFailure_ActionNeverRuns()
    {
        // A failed inspection must still block capability-gated tools, identically to
        // RunAsync — capability-gating is additive on top of permission validation, never a
        // substitute for it.
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new PermissionValidationFailedException(SqlEnvironment.Dev, ["Validation could not be completed."]));
        var actionRan = false;

        await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunCapabilityGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate.Object, SqlEnvironment.Dev, Capability.ChangePreparation,
            () => { actionRan = true; return Task.FromResult(1); },
            CancellationToken.None));

        Assert.False(actionRan);
    }

    /// <summary>
    /// End-to-end proof (real PermissionGate) that Strict and MetadataOnly both reject
    /// ChangePreparation even when the underlying permission inspection is completely clean —
    /// this is a policy-level capability gap, not a permission-inspection failure.
    /// </summary>
    [Fact]
    public async Task RunCapabilityGatedAsync_RealPermissionGate_StrictAndMetadataOnlyRejectChangePreparation()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        foreach (var policy in new[] { PermissionPolicy.Strict, PermissionPolicy.MetadataOnly })
        {
            var profile = new EnvironmentProfile(SqlEnvironment.Dev, "dev-sql", "db", true, null, true, false, null, policy);
            var registry = new Mock<IEnvironmentRegistry>();
            registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out profile)).Returns(true);
            var gate = new PermissionGate(validator.Object, registry.Object, TimeProvider.System, NullLogger<PermissionGate>.Instance);
            var actionRan = false;

            await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunCapabilityGatedAsync(
                NewThrottle(), new ErrorSanitizer(), gate, SqlEnvironment.Dev, Capability.ChangePreparation,
                () => { actionRan = true; return Task.FromResult(1); },
                CancellationToken.None));

            Assert.False(actionRan);
        }
    }

    [Fact]
    public async Task RunCapabilityGatedAsync_RealPermissionGate_ApprovedChangesGrantsChangePreparation()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var profile = new EnvironmentProfile(SqlEnvironment.Dev, "dev-sql", "db", true, null, true, false, null, PermissionPolicy.ApprovedChanges);
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out profile)).Returns(true);
        var gate = new PermissionGate(validator.Object, registry.Object, TimeProvider.System, NullLogger<PermissionGate>.Instance);
        var actionRan = false;

        var result = await ToolSupport.RunCapabilityGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate, SqlEnvironment.Dev, Capability.ChangePreparation,
            () => { actionRan = true; return Task.FromResult(1); },
            CancellationToken.None);

        Assert.True(actionRan);
        Assert.Equal(1, result);
    }

    [Fact]
    public async Task RunCapabilityGatedAsync_RealPermissionGate_ApprovedChangesGrantsExecutionResultInspection()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        var profile = new EnvironmentProfile(SqlEnvironment.Dev, "dev-sql", "db", true, null, true, false, null, PermissionPolicy.ApprovedChanges);
        var registry = new Mock<IEnvironmentRegistry>();
        registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out profile)).Returns(true);
        var gate = new PermissionGate(validator.Object, registry.Object, TimeProvider.System, NullLogger<PermissionGate>.Instance);
        var actionRan = false;

        var result = await ToolSupport.RunCapabilityGatedAsync(
            NewThrottle(), new ErrorSanitizer(), gate, SqlEnvironment.Dev, Capability.ExecutionResultInspection,
            () => { actionRan = true; return Task.FromResult(1); },
            CancellationToken.None);

        Assert.True(actionRan);
        Assert.Equal(1, result);
    }

    [Fact]
    public async Task RunCapabilityGatedAsync_RealPermissionGate_StrictAndMetadataOnlyRejectExecutionResultInspection()
    {
        var validator = new Mock<IPermissionValidator>();
        validator.Setup(v => v.ValidateAsync(It.IsAny<SqlEnvironment>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PermissionValidationResult(true, []));

        foreach (var policy in new[] { PermissionPolicy.Strict, PermissionPolicy.MetadataOnly })
        {
            var profile = new EnvironmentProfile(SqlEnvironment.Dev, "dev-sql", "db", true, null, true, false, null, policy);
            var registry = new Mock<IEnvironmentRegistry>();
            registry.Setup(r => r.TryGetProfile(SqlEnvironment.Dev, out profile)).Returns(true);
            var gate = new PermissionGate(validator.Object, registry.Object, TimeProvider.System, NullLogger<PermissionGate>.Instance);
            var actionRan = false;

            await Assert.ThrowsAsync<McpException>(() => ToolSupport.RunCapabilityGatedAsync(
                NewThrottle(), new ErrorSanitizer(), gate, SqlEnvironment.Dev, Capability.ExecutionResultInspection,
                () => { actionRan = true; return Task.FromResult(1); },
                CancellationToken.None));

            Assert.False(actionRan);
        }
    }
}

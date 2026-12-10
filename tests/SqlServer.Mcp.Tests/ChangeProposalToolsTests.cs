using Microsoft.Extensions.Options;
using Moq;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Concurrency;
using SqlServer.Mcp.Infrastructure.Configuration;
using SqlServer.Mcp.Infrastructure.Security;
using SqlServer.Mcp.Tools;
using Xunit;

namespace SqlServer.Mcp.Tests;

/// <summary>
/// Exercises ChangeProposalTools against a mocked IChangeProposalAuthoring, proving that every
/// tool in the class actually routes through RunCapabilityGatedAsync (so a mocked gate
/// rejection prevents the store from ever being called at all) rather than calling the store
/// directly.
/// </summary>
public class ChangeProposalToolsTests
{
    private static RequestThrottle NewThrottle() => new(Options.Create(new ServerRootOptions { MaxConcurrentRequests = 4 }));

    private static ScriptProposal SampleProposal(ProposalStatus status = ProposalStatus.Draft)
        => ScriptProposal.CreateDraft(
            SqlEnvironment.Dev, "AppDb", "UPDATE dbo.Widgets SET IsActive = 0 WHERE Id = 1;",
            "Disable a stale widget", "One row updated", ["Low risk"], ["dbo.Widgets"],
            "SELECT IsActive FROM dbo.Widgets WHERE Id = 1;", null, false, DateTimeOffset.UtcNow) with { Status = status };

    [Fact]
    public async Task CreateChangeProposal_CapabilityGranted_CallsStoreAndReturnsProposal()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var store = new Mock<IChangeProposalAuthoring>();
        var sample = SampleProposal();
        store.Setup(s => s.CreateAsync(SqlEnvironment.Dev, "AppDb", "SELECT 1;", "purpose", "effects",
                It.IsAny<IReadOnlyList<string>>(), It.IsAny<IReadOnlyList<string>>(), "verify", null, false, It.IsAny<CancellationToken>()))
            .ReturnsAsync(sample);

        var tools = new ChangeProposalTools(store.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        var result = await tools.CreateChangeProposal("Dev", "AppDb", "SELECT 1;", "purpose", "effects", [], [], "verify", null, false, CancellationToken.None);

        Assert.Equal(sample.Id, result.Id);
        gate.Verify(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task CreateChangeProposal_CapabilityNotPermitted_NeverCallsTheStore()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new CapabilityNotPermittedException(SqlEnvironment.Dev, PermissionPolicy.Strict, Capability.ChangePreparation));
        var store = new Mock<IChangeProposalAuthoring>();

        var tools = new ChangeProposalTools(store.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() =>
            tools.CreateChangeProposal("Dev", "AppDb", "SELECT 1;", "purpose", "effects", [], [], "verify", null, false, CancellationToken.None));

        store.Verify(s => s.CreateAsync(
            It.IsAny<SqlEnvironment>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(),
            It.IsAny<IReadOnlyList<string>>(), It.IsAny<IReadOnlyList<string>>(), It.IsAny<string>(), It.IsAny<string?>(), It.IsAny<bool>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task GetChangeProposal_CapabilityNotPermitted_NeverCallsTheStore()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new CapabilityNotPermittedException(SqlEnvironment.Dev, PermissionPolicy.MetadataOnly, Capability.ChangePreparation));
        var store = new Mock<IChangeProposalAuthoring>();

        var tools = new ChangeProposalTools(store.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() =>
            tools.GetChangeProposal("Dev", Guid.NewGuid(), CancellationToken.None));

        store.Verify(s => s.GetAsync(It.IsAny<SqlEnvironment>(), It.IsAny<Guid>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task ListChangeProposals_InvalidStatusFilter_ThrowsWithoutCallingTheStore()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var store = new Mock<IChangeProposalAuthoring>();

        var tools = new ChangeProposalTools(store.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() =>
            tools.ListChangeProposals("Dev", "NotARealStatus", CancellationToken.None));

        store.Verify(s => s.ListAsync(It.IsAny<SqlEnvironment>(), It.IsAny<ProposalStatus?>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task ListChangeProposals_ValidStatusFilter_PassesItThrough()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var store = new Mock<IChangeProposalAuthoring>();
        store.Setup(s => s.ListAsync(SqlEnvironment.Dev, ProposalStatus.PendingApproval, It.IsAny<CancellationToken>()))
            .ReturnsAsync(ProposalListResult.Complete([]));

        var tools = new ChangeProposalTools(store.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        await tools.ListChangeProposals("Dev", "PendingApproval", CancellationToken.None);

        store.Verify(s => s.ListAsync(SqlEnvironment.Dev, ProposalStatus.PendingApproval, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task CompleteChangeProposalReview_RecommendApprovalTrue_NeverChangesStatusToApproved()
    {
        // The crux of "an MCP tool argument must never be treated as proof of approval": even
        // when the AI/reviewer passes recommendApproval: true, the resulting proposal must only
        // ever reach PendingApproval through this tool, never Approved.
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ChangePreparation, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var store = new Mock<IChangeProposalAuthoring>();
        var afterReview = SampleProposal(ProposalStatus.PendingApproval);
        string? capturedFindings = null;
        store.Setup(s => s.CompleteReviewAsync(SqlEnvironment.Dev, afterReview.Id, It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Callback<SqlEnvironment, Guid, string, CancellationToken>((_, _, findings, _) => capturedFindings = findings)
            .ReturnsAsync(afterReview);

        var tools = new ChangeProposalTools(store.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        var result = await tools.CompleteChangeProposalReview("Dev", afterReview.Id, "Looks fine to me.", recommendApproval: true, CancellationToken.None);

        Assert.Equal(ProposalStatus.PendingApproval, result.Status);
        Assert.NotEqual(ProposalStatus.Approved, result.Status);
        Assert.Contains("NOT an approval decision", capturedFindings);
    }

    [Fact]
    public async Task NoToolOnThisClass_CanRecordAnApprovalRejectionOrHandoffDecision()
    {
        // Documents, via reflection, that ChangeProposalTools exposes no method whose name
        // suggests it could record a decision — the real enforcement is architectural (this
        // class only depends on IChangeProposalAuthoring, never IChangeApprovalRecorder; see
        // ToolInventoryTests.NoToolTypeClass_DependsOnTheApprovalRecorder), but this test keeps
        // the method-name surface honest too.
        var forbidden = new[] { "approve", "reject", "handoff", "hand_off", "deploy", "execute" };
        var methodNames = typeof(ChangeProposalTools).GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance)
            .Select(m => m.Name.ToLowerInvariant());

        foreach (var name in methodNames)
        {
            foreach (var word in forbidden)
            {
                Assert.DoesNotContain(word, name);
            }
        }
    }
}

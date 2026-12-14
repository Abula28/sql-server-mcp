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
/// Exercises ExecutionResultTools against a mocked IExecutionResultReader, proving its one tool
/// routes through RunCapabilityGatedAsync with Capability.ExecutionResultInspection (so a
/// capability rejection prevents the reader from ever being called) and that this class has no
/// path to claim, start, or influence an execution — only read its result after the fact.
/// </summary>
public class ExecutionResultToolsTests
{
    private static RequestThrottle NewThrottle() => new(Options.Create(new ServerRootOptions { MaxConcurrentRequests = 4 }));

    private static ExecutionRecord SampleExecution(Guid proposalId)
        => new(proposalId, SqlEnvironment.Dev, "AppDb", "deadbeef", "Status=Approved confirmed.", "op.erator",
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, ExecutionOutcome.Succeeded,
            [new BatchExecutionResult(0, 1, 0, [], [], false, TimeSpan.FromMilliseconds(5), true)], null, false, null);

    [Fact]
    public async Task GetExecutionResult_CapabilityGranted_CallsReaderAndReturnsResult()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ExecutionResultInspection, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var proposalId = Guid.NewGuid();
        var sample = SampleExecution(proposalId);
        var reader = new Mock<IExecutionResultReader>();
        reader.Setup(r => r.GetExecutionResultAsync(SqlEnvironment.Dev, proposalId, It.IsAny<CancellationToken>())).ReturnsAsync(sample);

        var tools = new ExecutionResultTools(reader.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        var result = await tools.GetExecutionResult("Dev", proposalId, CancellationToken.None);

        Assert.NotNull(result);
        Assert.Equal(ExecutionOutcome.Succeeded, result!.Outcome);
        gate.Verify(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ExecutionResultInspection, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetExecutionResult_NoExecutionEverClaimed_ReturnsNull()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ExecutionResultInspection, It.IsAny<CancellationToken>())).Returns(Task.CompletedTask);
        var proposalId = Guid.NewGuid();
        var reader = new Mock<IExecutionResultReader>();
        reader.Setup(r => r.GetExecutionResultAsync(SqlEnvironment.Dev, proposalId, It.IsAny<CancellationToken>())).ReturnsAsync((ExecutionRecord?)null);

        var tools = new ExecutionResultTools(reader.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        var result = await tools.GetExecutionResult("Dev", proposalId, CancellationToken.None);

        Assert.Null(result);
    }

    [Fact]
    public async Task GetExecutionResult_CapabilityNotPermitted_NeverCallsTheReader()
    {
        var gate = new Mock<IPermissionGate>();
        gate.Setup(g => g.EnsureCapabilityAsync(SqlEnvironment.Dev, Capability.ExecutionResultInspection, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new CapabilityNotPermittedException(SqlEnvironment.Dev, PermissionPolicy.Strict, Capability.ExecutionResultInspection));
        var reader = new Mock<IExecutionResultReader>();

        var tools = new ExecutionResultTools(reader.Object, gate.Object, NewThrottle(), new ErrorSanitizer());

        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() =>
            tools.GetExecutionResult("Dev", Guid.NewGuid(), CancellationToken.None));

        reader.Verify(r => r.GetExecutionResultAsync(It.IsAny<SqlEnvironment>(), It.IsAny<Guid>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public void NoMethodOnThisClass_CanClaimStartOrInfluenceAnExecution()
    {
        // Documents, via reflection, that ExecutionResultTools exposes no method whose name
        // suggests it could claim, start, or decide an execution outcome — the real enforcement
        // is architectural (this class only depends on IExecutionResultReader, never
        // IExecutionLifecycleRecorder; see ToolInventoryTests.NoToolTypeClass_DependsOnTheExecutionLifecycleRecorder),
        // but this keeps the method-name surface honest too.
        var forbidden = new[] { "claim", "start", "execute", "resolve", "record" };
        var methodNames = typeof(ExecutionResultTools).GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance)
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

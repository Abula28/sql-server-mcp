using System.ComponentModel;
using ModelContextProtocol.Server;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Concurrency;

namespace SqlServer.Mcp.Tools;

/// <summary>
/// Read-only inspection of an execution attempt's status and result. Requires
/// <see cref="Capability.ExecutionResultInspection"/>, which only
/// <see cref="PermissionPolicy.ApprovedChanges"/> grants. This class depends ONLY on
/// <see cref="IExecutionResultReader"/> — never <see cref="IExecutionLifecycleRecorder"/>, the
/// interface that can claim a proposal, start execution, or record its outcome, which no MCP
/// tool in this project is wired to (enforced by a dedicated test, mirroring
/// `IChangeApprovalRecorder`'s separation). There is no MCP tool anywhere in this project that
/// can trigger or influence execution — only observe it after the fact.
/// </summary>
[McpServerToolType]
public sealed class ExecutionResultTools(
    IExecutionResultReader executionResults,
    IPermissionGate permissionGate,
    RequestThrottle throttle,
    IErrorSanitizer sanitizer)
{
    [McpServerTool(Name = "get_execution_result")]
    [Description("Returns the execution record for a proposal, if one has ever been claimed, including status (ExecutionPending/Executing/Succeeded/Failed/ExecutionOutcomeUnknown), per-batch results (rows affected, bounded sample result data, truncation flags), and any sanitized error. Returns null if the proposal was never claimed for execution (e.g. it is still Approved, or was HandedOff instead). ExecutionOutcomeUnknown means the outcome genuinely could not be determined from this client and must be verified directly against the target database by a human — never assume it means success or failure.")]
    public async Task<ExecutionRecord?> GetExecutionResult(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("The proposal's unique identifier.")] Guid proposalId,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ExecutionResultInspection, async ()
            => await executionResults.GetExecutionResultAsync(env, proposalId, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }
}

using System.ComponentModel;
using ModelContextProtocol.Server;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Concurrency;

namespace SqlServer.Mcp.Tools;

/// <summary>
/// Change-preparation tools: creating, reading, reviewing, and cancelling a
/// <see cref="ScriptProposal"/> for a complete SQL script of ANY kind (SELECT, INSERT, UPDATE,
/// DELETE, MERGE, CREATE, ALTER, DROP, TRUNCATE, procedure execution, multi-statement or
/// transactional scripts, migrations — there is no keyword filter or statement-type
/// restriction here, by design: see docs/SECURITY.md "Script handling"). Every tool in this
/// class requires <see cref="Capability.ChangePreparation"/>, which only the
/// <see cref="PermissionPolicy.ApprovedChanges"/> policy grants — calling any of these under
/// <see cref="PermissionPolicy.Strict"/> or <see cref="PermissionPolicy.MetadataOnly"/> throws.
///
/// NONE of these tools execute the proposed script, and none of them can approve, reject, or
/// hand off a proposal — <see cref="IChangeApprovalRecorder"/> (the only interface that can do
/// that) is deliberately not referenced anywhere in this class or registered for this process;
/// see `src/SqlServer.Mcp.Approval` for the separate, human-operated utility that performs those
/// steps. A proposal's <c>Script</c>, <c>Environment</c>, and <c>DatabaseName</c> are immutable
/// once created — there is no "edit" tool — so a script under review can never be silently
/// changed out from under a reviewer or approver.
/// </summary>
[McpServerToolType]
public sealed class ChangeProposalTools(
    IChangeProposalAuthoring proposals,
    IPermissionGate permissionGate,
    RequestThrottle throttle,
    IErrorSanitizer sanitizer)
{
    [McpServerTool(Name = "create_change_proposal")]
    [Description("Creates a Draft change proposal for a complete SQL script (any statement type — this is NOT limited to a specific object type or operation). The script is stored exactly as supplied, immutably, alongside its SHA-256 checksum, for later independent review and human approval. This tool never executes the script and cannot approve, reject, or deploy the resulting proposal. Requires the ApprovedChanges permission policy for the target environment.")]
    public async Task<ScriptProposal> CreateChangeProposal(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Name of the target database the script is intended for.")] string databaseName,
        [Description("The complete, exact proposed SQL script. Treated as opaque, untrusted text — never parsed, filtered, or executed by this tool.")] string script,
        [Description("Human-readable explanation of why this change is being proposed.")] string purpose,
        [Description("Human-readable description of the expected effects of running this script.")] string expectedEffects,
        [Description("Known or suspected risks of this change, especially anything destructive or irreversible. Empty list is treated literally as 'no risks identified' — never assume this means risk-free.")] string[] identifiedRisks,
        [Description("Database objects this script is known to affect, where determinable. May be incomplete — see docs/LIMITATIONS.md dependency-metadata caveats; do not treat an empty list as proof of no other affected objects.")] string[] affectedObjects,
        [Description("Concrete instructions for verifying the change after it is applied (e.g. a query to run and the expected result).")] string verificationInstructions,
        [Description("Rollback instructions, if any exist. Null/empty if no rollback script is available for this change.")] string? rollbackInstructions,
        [Description("Must be explicitly set to true only if rollbackInstructions is a script the proposer is confident will reliably undo this change. Defaults to false — do not assume a supplied rollback script is reliable just because the text exists; many operations (e.g. TRUNCATE, DROP, most DELETEs without a prior backup) have no reliable rollback at all.")] bool hasReliableRollback,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ChangePreparation, async ()
            => await proposals.CreateAsync(
                env, databaseName, script, purpose, expectedEffects,
                identifiedRisks, affectedObjects, verificationInstructions,
                string.IsNullOrWhiteSpace(rollbackInstructions) ? null : rollbackInstructions,
                hasReliableRollback, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "get_change_proposal")]
    [Description("Returns the full content and current status of a change proposal by id. Reports the proposal exactly as recorded — reaching Approved status here means a human decision was recorded through the separate approval utility; it never means the script has been executed.")]
    public async Task<ScriptProposal> GetChangeProposal(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("The proposal's unique identifier, as returned by create_change_proposal.")] Guid proposalId,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ChangePreparation, async ()
            => await proposals.GetAsync(env, proposalId, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "list_change_proposals")]
    [Description("Lists change proposals for an environment, optionally filtered by status (Draft, PendingReview, PendingApproval, Approved, Rejected, Expired, Cancelled, HandedOff). The result's OmittedCount/OmittedReasons explicitly report any proposal that could not be included (a corrupted record, or one temporarily locked by a concurrent operation) — a zero OmittedCount means the listing is complete; a non-zero one is never silently hidden.")]
    public async Task<ProposalListResult> ListChangeProposals(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Optional exact status name to filter by. Null returns proposals in every status.")] string? statusFilter,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        ProposalStatus? parsedFilter = null;
        if (!string.IsNullOrWhiteSpace(statusFilter))
        {
            if (!Enum.TryParse<ProposalStatus>(statusFilter, ignoreCase: true, out var parsed))
            {
                throw new ModelContextProtocol.McpException($"Unknown proposal status '{statusFilter}'.");
            }

            parsedFilter = parsed;
        }

        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ChangePreparation, async ()
            => await proposals.ListAsync(env, parsedFilter, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "submit_change_proposal_for_review")]
    [Description("Moves a Draft proposal to PendingReview. This records that review is beginning — it never approves anything.")]
    public async Task<ScriptProposal> SubmitChangeProposalForReview(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("The proposal's unique identifier.")] Guid proposalId,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ChangePreparation, async ()
            => await proposals.SubmitForReviewAsync(env, proposalId, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "complete_change_proposal_review")]
    [Description("Records independent review findings and moves a PendingReview proposal to PendingApproval. recommendApproval is advisory input for the eventual human decision — recording it, even as true, is NEVER itself an approval and never changes the proposal's status to Approved. Only a human running the separate approval utility can do that.")]
    public async Task<ScriptProposal> CompleteChangeProposalReview(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("The proposal's unique identifier.")] Guid proposalId,
        [Description("Free-text findings from independent review of the proposed script (risks, correctness concerns, dependency/blast-radius notes).")] string reviewFindings,
        [Description("Advisory only. Recording a recommendation here, even 'true', is never treated as an approval decision.")] bool recommendApproval,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        var findings = $"{reviewFindings}{System.Environment.NewLine}[Advisory recommendation: {(recommendApproval ? "approve" : "do not approve")} — this is NOT an approval decision.]";
        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ChangePreparation, async ()
            => await proposals.CompleteReviewAsync(env, proposalId, findings, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "cancel_change_proposal")]
    [Description("Withdraws a non-terminal change proposal (Draft, PendingReview, or PendingApproval). Once Approved, Rejected, Expired, or HandedOff, a proposal can no longer be cancelled.")]
    public async Task<ScriptProposal> CancelChangeProposal(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("The proposal's unique identifier.")] Guid proposalId,
        [Description("Human-readable reason for withdrawing the proposal.")] string reason,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ChangePreparation, async ()
            => await proposals.CancelAsync(env, proposalId, reason, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "get_change_proposal_audit_log")]
    [Description("Returns the full, append-only audit trail for a change proposal: creation, review, and any recorded approval/rejection/expiry/cancellation/handoff events. Never contains credentials or secrets. A HandedOff event records that a deployment handoff occurred — it is not execution evidence.")]
    public async Task<IReadOnlyList<ChangeAuditEvent>> GetChangeProposalAuditLog(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("The proposal's unique identifier.")] Guid proposalId,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunCapabilityGatedAsync(throttle, sanitizer, permissionGate, env, Capability.ChangePreparation, async ()
            => await proposals.GetAuditLogAsync(env, proposalId, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }
}

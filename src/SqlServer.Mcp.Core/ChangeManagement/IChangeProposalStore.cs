namespace SqlServer.Mcp.Core.ChangeManagement;

/// <summary>
/// The only change-proposal surface any MCP tool may depend on. Everything here is
/// preparation: creating a proposal, reading it back, moving it through review, or
/// withdrawing it. Nothing in this interface can record an approval/rejection decision or a
/// deployment handoff — see <see cref="IChangeApprovalRecorder"/>, which is deliberately a
/// separate interface that no MCP tool constructor in this project takes a dependency on
/// (enforced by a dedicated test). This split is what makes it structurally impossible for an
/// MCP tool call — and therefore an AI conversation — to produce an approval, rather than
/// relying only on convention.
/// </summary>
public interface IChangeProposalAuthoring
{
    Task<ScriptProposal> CreateAsync(
        SqlEnvironment environment,
        string databaseName,
        string script,
        string purpose,
        string expectedEffects,
        IReadOnlyList<string> identifiedRisks,
        IReadOnlyList<string> affectedObjects,
        string verificationInstructions,
        string? rollbackInstructions,
        bool hasReliableRollback,
        CancellationToken cancellationToken);

    Task<ScriptProposal> GetAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken);

    /// <summary>
    /// Lists proposals for <paramref name="environment"/>, optionally filtered by status. The
    /// returned <see cref="ProposalListResult"/> never silently drops a record: a corrupted or
    /// momentarily lock-contended proposal is explicitly accounted for in
    /// <see cref="ProposalListResult.OmittedCount"/>/<see cref="ProposalListResult.OmittedReasons"/>
    /// rather than simply being absent from <see cref="ProposalListResult.Proposals"/> with no
    /// indication anything was skipped.
    /// </summary>
    Task<ProposalListResult> ListAsync(SqlEnvironment environment, ProposalStatus? statusFilter, CancellationToken cancellationToken);

    Task<ScriptProposal> SubmitForReviewAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken);

    /// <summary>
    /// Records that independent review has completed and moves the proposal to
    /// <see cref="ProposalStatus.PendingApproval"/>. <paramref name="reviewFindings"/> is
    /// informational input to the eventual human approval decision — recording findings here,
    /// including a positive recommendation, is never itself an approval.
    /// </summary>
    Task<ScriptProposal> CompleteReviewAsync(SqlEnvironment environment, Guid proposalId, string reviewFindings, CancellationToken cancellationToken);

    Task<ScriptProposal> CancelAsync(SqlEnvironment environment, Guid proposalId, string reason, CancellationToken cancellationToken);

    Task<IReadOnlyList<ChangeAuditEvent>> GetAuditLogAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken);
}

/// <summary>
/// The exclusive surface for recording a human approval/rejection decision or a deployment
/// handoff. No MCP tool in this project depends on this interface, and the MCP host
/// (`SqlServer.Mcp/Program.cs`) never registers it in its DI container — only the separate,
/// human-operated `SqlServer.Mcp.Approval` utility does. An MCP tool argument that merely
/// *claims* a human approved something is never treated as proof; the only way a proposal's
/// status actually becomes <see cref="ProposalStatus.Approved"/> is a call through this
/// interface, made by a human running that separate executable directly.
///
/// <b>This interface structurally prevents AI self-approval. It does NOT authenticate who is
/// calling it.</b> Every identity parameter below (<paramref name="approverIdentity"/> on
/// <see cref="RecordDecisionAsync"/>, <paramref name="operatorIdentity"/> on
/// <see cref="RecordHandoffAsync"/>) is free-text supplied by whoever is running the calling
/// process — there is no authentication behind it. See <see cref="ApprovalRecord"/> and
/// `docs/SECURITY.md` "Approval utility identity and authorization boundary" for exactly what
/// is and is not guaranteed.
/// </summary>
public interface IChangeApprovalRecorder
{
    /// <summary>
    /// Throws <see cref="ProposalApprovalMismatchException"/> if
    /// <paramref name="confirmedScriptChecksumHex"/> or <paramref name="confirmedEnvironment"/>
    /// does not match the proposal's own immutable values — an approval must always refer to
    /// the exact script content and target environment, never to an identifier alone.
    /// <paramref name="approverIdentity"/> is recorded as supplied, unauthenticated — see this
    /// interface's own documentation above.
    /// </summary>
    Task<ScriptProposal> RecordDecisionAsync(
        Guid proposalId,
        SqlEnvironment confirmedEnvironment,
        string confirmedScriptChecksumHex,
        ApprovalDecision decision,
        string approverIdentity,
        CancellationToken cancellationToken);

    Task<ScriptProposal> RecordHandoffAsync(Guid proposalId, SqlEnvironment environment, string operatorIdentity, CancellationToken cancellationToken);

    Task<ScriptProposal> ExpireAsync(Guid proposalId, SqlEnvironment environment, CancellationToken cancellationToken);
}

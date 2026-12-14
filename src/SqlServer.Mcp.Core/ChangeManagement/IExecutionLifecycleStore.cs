namespace SqlServer.Mcp.Core.ChangeManagement;

/// <summary>
/// Read-only execution surface safe for an MCP tool to depend on: inspecting the status and
/// result of an execution that has already happened (or is happening). Nothing here can claim
/// a proposal, start execution, or influence its outcome — see
/// <see cref="IExecutionLifecycleRecorder"/>, which is the only interface that can do any of
/// that, and which no MCP tool in this project is wired to (enforced by a dedicated test,
/// mirroring <c>IChangeApprovalRecorder</c>'s separation from Phase Three).
/// </summary>
public interface IExecutionResultReader
{
    /// <summary>Returns null if no execution has ever been claimed for this proposal.</summary>
    Task<ExecutionRecord?> GetExecutionResultAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken);
}

/// <summary>
/// The exclusive surface for claiming an approved proposal for execution, running it, and
/// recording its outcome. No MCP tool in this project depends on this interface, and the MCP
/// host (`SqlServer.Mcp/Program.cs`) never registers it in its dependency-injection container —
/// only a separate, human-operated execution utility does (mirroring exactly how
/// `SqlServer.Mcp.Approval` is the sole consumer of <see cref="IChangeApprovalRecorder"/>). An
/// MCP tool argument that merely claims "this was executed" or "a human authorized this" is
/// never treated as proof; nothing about this interface is reachable from an AI conversation.
///
/// <b>What this interface's separation guarantees, and what it does not.</b> It guarantees the
/// MCP server process cannot itself execute SQL, and cannot grant itself execution
/// authorization — there is no code path, no configuration flag, and no tool argument that
/// routes an MCP tool call into this interface. It does NOT authenticate who is running the
/// separate executable that does consume it, for the same reason
/// <see cref="IChangeApprovalRecorder"/> does not — see
/// `docs/SECURITY.md` "Execution authorization boundary" for the full discussion, including
/// what additional, separately provisioned controls (a distinct execution credential, a
/// least-privilege execution database principal) this project relies on to make the boundary
/// meaningful rather than purely nominal.
/// </summary>
public interface IExecutionLifecycleRecorder
{
    /// <summary>
    /// Atomically claims an <see cref="ProposalStatus.Approved"/> proposal for execution,
    /// transitioning it to <see cref="ProposalStatus.ExecutionPending"/>. Re-verifies the exact
    /// script checksum and target environment fresh, under the proposal's exclusive lock,
    /// immediately before claiming — exactly like <see cref="IChangeApprovalRecorder.RecordDecisionAsync"/>
    /// re-verifies before recording a decision. Throws <see cref="ProposalApprovalMismatchException"/>
    /// on a checksum/environment mismatch, and <see cref="InvalidProposalTransitionException"/>
    /// if the proposal is not currently <see cref="ProposalStatus.Approved"/> (including if it
    /// has already been claimed — a proposal can be claimed at most once, by construction: this
    /// method's own fresh-read-under-lock means a second concurrent claim attempt always
    /// observes the first claim's already-applied <see cref="ProposalStatus.ExecutionPending"/>
    /// and is rejected, never silently allowed to proceed in parallel).
    /// </summary>
    Task<ScriptProposal> ClaimForExecutionAsync(
        Guid proposalId,
        SqlEnvironment confirmedEnvironment,
        string confirmedScriptChecksumHex,
        string operatorIdentity,
        CancellationToken cancellationToken);

    /// <summary>
    /// Records that the claimed script is now actively running, transitioning
    /// <see cref="ProposalStatus.ExecutionPending"/> to <see cref="ProposalStatus.Executing"/>.
    /// Must be persisted BEFORE the first SQL batch is issued, so a crash mid-script leaves
    /// durable evidence that execution was attempted.
    /// </summary>
    Task<ScriptProposal> RecordExecutionStartedAsync(Guid proposalId, SqlEnvironment environment, CancellationToken cancellationToken);

    /// <summary>
    /// Records the final outcome of an execution attempt, transitioning
    /// <see cref="ProposalStatus.Executing"/> to <see cref="ProposalStatus.Succeeded"/>,
    /// <see cref="ProposalStatus.Failed"/>, or <see cref="ProposalStatus.ExecutionOutcomeUnknown"/>
    /// depending on <paramref name="outcome"/>. Never called more than once per proposal — the
    /// resulting status is terminal (or, for <see cref="ExecutionOutcome.Unknown"/>, requires
    /// <see cref="RecordManualResolutionAsync"/> rather than being retried automatically).
    /// </summary>
    Task<ScriptProposal> RecordExecutionOutcomeAsync(
        Guid proposalId,
        SqlEnvironment environment,
        ExecutionOutcome outcome,
        IReadOnlyList<BatchExecutionResult> batchResults,
        string? sanitizedError,
        CancellationToken cancellationToken);

    /// <summary>
    /// Resolves a proposal stuck in <see cref="ProposalStatus.ExecutionPending"/> or
    /// <see cref="ProposalStatus.Executing"/> (e.g. after a crashed execution process) into a
    /// definite terminal status, based on a human's direct investigation of the target
    /// database. This is the ONLY way out of those two statuses besides the normal
    /// start/complete calls — there is no automatic timeout-based resolution, by design: this
    /// project never guesses an execution outcome.
    /// </summary>
    Task<ScriptProposal> RecordManualResolutionAsync(
        Guid proposalId,
        SqlEnvironment environment,
        ExecutionManualResolutionAction resolution,
        string note,
        string operatorIdentity,
        CancellationToken cancellationToken);
}

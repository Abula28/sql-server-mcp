using System.Security.Cryptography;
using System.Text;

namespace SqlServer.Mcp.Core.ChangeManagement;

/// <summary>
/// Lifecycle state of a <see cref="ScriptProposal"/>. A proposal's SQL script and target
/// environment/database are immutable once created — there is no "edit" operation anywhere in
/// this project — so every state transition is a pure status change, never a content change.
/// If a script needs to be different, the correct action is to cancel this proposal and create
/// a new one, which gets its own identifier and its own checksum.
/// </summary>
public enum ProposalStatus
{
    /// <summary>Created, not yet submitted. Only state from which the proposal itself could
    /// still reasonably be abandoned without any review having occurred.</summary>
    Draft,

    /// <summary>Submitted for independent review. No approval has occurred yet.</summary>
    PendingReview,

    /// <summary>Independent review completed; waiting on a human approval decision. Review
    /// findings are informational input to that decision, never a substitute for it.</summary>
    PendingApproval,

    /// <summary>
    /// A human approval decision was recorded for this EXACT script checksum and environment
    /// by <see cref="IChangeApprovalRecorder"/> — a code path no MCP tool can reach. This status
    /// means a proposal has been approved; it never means the underlying SQL has been executed.
    /// </summary>
    Approved,

    /// <summary>A human rejection decision was recorded via <see cref="IChangeApprovalRecorder"/>.</summary>
    Rejected,

    /// <summary>The proposal sat in ANY non-terminal status (<see cref="Draft"/>,
    /// <see cref="PendingReview"/>, <see cref="PendingApproval"/>, or <see cref="Approved"/>)
    /// longer than the configured retention window without reaching a terminal outcome.
    /// Enforced consistently by every operation that loads a proposal — see
    /// <c>FileChangeProposalStore.LoadAsync</c> — never only by a prior read or listing call.</summary>
    Expired,

    /// <summary>Withdrawn by its author before a decision was recorded.</summary>
    Cancelled,

    /// <summary>
    /// An approved proposal was handed off to the organization's separately authorized
    /// deployment mechanism, recorded via <see cref="IChangeApprovalRecorder"/>. This status
    /// records that a handoff occurred — it is NOT evidence that the script executed
    /// successfully, or at all; this server has no visibility into the deployment mechanism's
    /// own outcome.
    /// </summary>
    HandedOff,
}

/// <summary>
/// Fail-closed transition table for <see cref="ProposalStatus"/>. Centralized here so no
/// individual store implementation or MCP tool re-derives (and risks getting wrong) which
/// transitions are legal.
///
/// <b>Two documented, load-bearing invariants this table enforces — verified directly by
/// <c>ProposalTransitionsTests</c>, not just by convention:</b>
/// <list type="bullet">
/// <item><b>Every non-terminal status (<see cref="ProposalStatus.Draft"/>,
/// <see cref="ProposalStatus.PendingReview"/>, <see cref="ProposalStatus.PendingApproval"/>,
/// <see cref="ProposalStatus.Approved"/>) can transition to <see cref="ProposalStatus.Expired"/>.</b>
/// An earlier version of this table omitted <c>Expired</c> from <c>Draft</c>'s and
/// <c>PendingReview</c>'s allowed targets, which silently meant a proposal could age forever
/// in either of those two statuses without ever actually expiring — a real bug, not a
/// documented design choice, since README.md/docs/SECURITY.md already described expiry as
/// applying to "any non-terminal status." Fixed here; see
/// `FileChangeProposalStoreTests.Expiry_*` for the regression coverage.</item>
/// <item><b>Cancellation is only possible before a human approval decision has been
/// recorded</b> — <see cref="ProposalStatus.Draft"/>, <see cref="ProposalStatus.PendingReview"/>,
/// and <see cref="ProposalStatus.PendingApproval"/> can all transition to
/// <see cref="ProposalStatus.Cancelled"/>, but <see cref="ProposalStatus.Approved"/> cannot —
/// once a human has approved a proposal, it can only proceed to
/// <see cref="ProposalStatus.HandedOff"/> or age into <see cref="ProposalStatus.Expired"/>,
/// never be withdrawn by its author. Earlier prose in this project's own documentation
/// imprecisely said "any non-terminal status can be cancelled," which did not match this
/// table; the documentation has been corrected to match this implementation rather than the
/// other way around, since loosening this table to allow cancelling an already-approved
/// proposal would let `cancel_change_proposal` — an MCP-tool-reachable, AI-callable
/// operation — silently retract a decision a human already made, which this project's
/// approval-integrity model treats as the wrong direction for this specific case to move.</item>
/// </list>
/// </summary>
public static class ProposalTransitions
{
    private static readonly Dictionary<ProposalStatus, ProposalStatus[]> Allowed = new()
    {
        [ProposalStatus.Draft] = [ProposalStatus.PendingReview, ProposalStatus.Cancelled, ProposalStatus.Expired],
        [ProposalStatus.PendingReview] = [ProposalStatus.PendingApproval, ProposalStatus.Cancelled, ProposalStatus.Expired],
        [ProposalStatus.PendingApproval] = [ProposalStatus.Approved, ProposalStatus.Rejected, ProposalStatus.Cancelled, ProposalStatus.Expired],
        [ProposalStatus.Approved] = [ProposalStatus.HandedOff, ProposalStatus.Expired],
        // Rejected, Expired, Cancelled, and HandedOff are all terminal: nothing transitions out
        // of them. A rejected or expired proposal cannot be "re-approved" — a new proposal (with
        // its own identifier and checksum) must be created instead.
        [ProposalStatus.Rejected] = [],
        [ProposalStatus.Expired] = [],
        [ProposalStatus.Cancelled] = [],
        [ProposalStatus.HandedOff] = [],
    };

    /// <summary>True only for a transition explicitly present in the allow-list above. An
    /// unrecognized source status (should be structurally impossible, but defended anyway)
    /// never falls through to "allowed".</summary>
    public static bool IsAllowed(ProposalStatus from, ProposalStatus to)
        => Allowed.TryGetValue(from, out var targets) && targets.Contains(to);

    public static void EnsureAllowed(Guid proposalId, ProposalStatus from, ProposalStatus to)
    {
        if (!IsAllowed(from, to))
        {
            throw new InvalidProposalTransitionException(proposalId, from, to);
        }
    }
}

/// <summary>
/// SHA-256 checksum of a script's exact text, used so an approval decision can be bound to the
/// precise content it was issued for — never to "proposal #N" alone, which could in principle
/// be confused with a different proposal. Hex-encoded, lowercase, no separators.
/// </summary>
public static class ScriptChecksum
{
    public static string Compute(string script)
    {
        var bytes = Encoding.UTF8.GetBytes(script);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexStringLower(hash);
    }
}

/// <summary>
/// A proposed, complete SQL script (any statement type — SELECT, INSERT, UPDATE, DELETE, MERGE,
/// CREATE, ALTER, DROP, TRUNCATE, procedure execution, multi-statement/transactional scripts,
/// migrations) prepared for independent human review and approval. This record is never
/// executed by this server or by any MCP tool — see `docs/SECURITY.md`. <see cref="Script"/>,
/// <see cref="Environment"/>, and <see cref="DatabaseName"/> are immutable for the life of the
/// proposal; there is no operation anywhere in this codebase that edits them in place.
/// <see cref="HasReliableRollback"/> is false by default and must be explicitly asserted true by
/// the proposal's author — this server never assumes a rollback script is reliable just because
/// one was supplied as text.
/// </summary>
public sealed record ScriptProposal(
    Guid Id,
    SqlEnvironment Environment,
    string DatabaseName,
    string Script,
    string ScriptChecksumHex,
    string Purpose,
    string ExpectedEffects,
    IReadOnlyList<string> IdentifiedRisks,
    IReadOnlyList<string> AffectedObjects,
    string VerificationInstructions,
    string? RollbackInstructions,
    bool HasReliableRollback,
    DateTimeOffset CreatedAtUtc,
    ProposalStatus Status)
{
    public static ScriptProposal CreateDraft(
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
        DateTimeOffset nowUtc)
        => new(
            Id: Guid.NewGuid(),
            Environment: environment,
            DatabaseName: databaseName,
            Script: script,
            ScriptChecksumHex: ScriptChecksum.Compute(script),
            Purpose: purpose,
            ExpectedEffects: expectedEffects,
            IdentifiedRisks: identifiedRisks,
            AffectedObjects: affectedObjects,
            VerificationInstructions: verificationInstructions,
            RollbackInstructions: rollbackInstructions,
            HasReliableRollback: hasReliableRollback,
            CreatedAtUtc: nowUtc,
            Status: ProposalStatus.Draft);

    public ScriptProposal WithStatus(ProposalStatus newStatus)
    {
        ProposalTransitions.EnsureAllowed(Id, Status, newStatus);
        return this with { Status = newStatus };
    }
}

public enum ApprovalDecision
{
    Approved,
    Rejected,
}

/// <summary>
/// The record of a decision, producible only through <see cref="IChangeApprovalRecorder"/> — a
/// code path no MCP tool in this project is wired to, so no AI conversation can produce one.
/// <see cref="ConfirmedScriptChecksumHex"/> and <see cref="ConfirmedEnvironment"/> must be
/// supplied by the approver and are checked against the proposal's own immutable values before
/// the decision is accepted (see <see cref="ProposalApprovalMismatchException"/>); a decision
/// always refers to the exact script content and target environment, never to a proposal
/// identifier alone.
///
/// <b>What this guarantees, and what it explicitly does NOT guarantee.</b> This record proves
/// that <i>something other than an MCP tool call</i> — specifically, a direct, interactive run
/// of the separate <c>SqlServer.Mcp.Approval</c> console executable — produced this decision,
/// which is what makes AI self-approval structurally impossible. It does NOT prove, verify, or
/// authenticate WHO ran that executable. <see cref="ApproverIdentity"/> is free-text the person
/// running the utility typed at a console prompt — there is no Windows identity check, no
/// Active Directory/SSO integration, no credential of any kind tied to it, and nothing stops
/// that text from being incorrect, impersonated, or fabricated by whoever has access to run the
/// executable. Process separation (a human had to be present to run a separate program in a
/// separate terminal) is a real, structural control against AI-driven approval; it is NOT, by
/// itself, human *authentication* or an *authorization* check that the specific person typing
/// is entitled to approve this specific proposal. An organization relying on this workflow must
/// supply its own authorization control for WHO is allowed to run
/// <c>SqlServer.Mcp.Approval</c> at all (e.g. restricting access to the machine/account it runs
/// under) — this project does not implement, and does not claim to implement, that control.
/// See `docs/SECURITY.md` "Approval utility identity and authorization boundary."
/// </summary>
public sealed record ApprovalRecord(
    Guid ProposalId,
    SqlEnvironment ConfirmedEnvironment,
    string ConfirmedScriptChecksumHex,
    ApprovalDecision Decision,
    string ApproverIdentity,
    DateTimeOffset DecidedAtUtc);

/// <summary>
/// Result of <see cref="IChangeProposalAuthoring.ListAsync"/>: the proposals that were
/// successfully loaded, plus an explicit, sanitized accounting of anything that was deliberately
/// omitted (a corrupted record rejected by integrity verification, or a proposal temporarily
/// unavailable because another operation currently holds its lock) rather than silently
/// dropped. <see cref="OmittedReasons"/> contains only proposal ids and a fixed, generic reason
/// phrase per omission — never a raw exception message, a file path, or script content — so it
/// is always safe to return directly to an MCP caller. An empty <see cref="OmittedReasons"/>
/// with <see cref="OmittedCount"/> of zero means the listing is complete.
/// </summary>
public sealed record ProposalListResult(
    IReadOnlyList<ScriptProposal> Proposals,
    int OmittedCount,
    IReadOnlyList<string> OmittedReasons)
{
    public static ProposalListResult Complete(IReadOnlyList<ScriptProposal> proposals) => new(proposals, 0, []);
}

public enum ChangeAuditEventType
{
    ProposalCreated,
    SubmittedForReview,
    ReviewCompleted,
    Approved,
    Rejected,
    Expired,
    Cancelled,
    HandedOff,
}

/// <summary>
/// One immutable, append-only audit entry. <see cref="Detail"/> is always free of credentials
/// or secrets by construction — nothing in the change-management subsystem ever touches a
/// connection string or credential, so there is nothing secret to accidentally capture here.
/// </summary>
public sealed record ChangeAuditEvent(
    Guid ProposalId,
    ChangeAuditEventType EventType,
    DateTimeOffset TimestampUtc,
    string Detail);

public sealed class ProposalNotFoundException(Guid proposalId)
    : Exception($"No change proposal exists with id '{proposalId}'.")
{
    public Guid ProposalId { get; } = proposalId;
}

public sealed class InvalidProposalTransitionException(Guid proposalId, ProposalStatus from, ProposalStatus to)
    : Exception($"Change proposal '{proposalId}' cannot transition from '{from}' to '{to}'.")
{
    public Guid ProposalId { get; } = proposalId;
    public ProposalStatus From { get; } = from;
    public ProposalStatus To { get; } = to;
}

/// <summary>
/// Raised by <see cref="IChangeApprovalRecorder"/> when an approval/rejection decision's
/// confirmed checksum or environment does not match the proposal's own immutable values. This
/// is the enforcement point for "approval must refer to the exact script content and target
/// environment" — a decision can never be recorded against the wrong content by accident, and
/// since proposals are immutable, there is no way for a legitimate approval to go stale except
/// by referring to the wrong proposal in the first place, which this also catches.
/// </summary>
public sealed class ProposalApprovalMismatchException(Guid proposalId)
    : Exception($"The confirmed script checksum and/or environment supplied for proposal '{proposalId}' does not match the proposal's own recorded values. The decision was not recorded.")
{
    public Guid ProposalId { get; } = proposalId;
}

/// <summary>
/// Raised when a persisted proposal record fails an integrity check — the script's recomputed
/// SHA-256 checksum does not match the checksum stored alongside it, or the record could not be
/// parsed as a well-formed proposal at all. A corrupted record is rejected outright: it is never
/// returned, never silently repaired, and never acted upon by any status transition.
///
/// <b>What this does and does not protect against.</b> Recomputing the checksum on every load
/// detects <i>accidental</i> corruption — a truncated write, a bit flip, a manually edited
/// <c>Script</c> field where the checksum wasn't (or couldn't be) updated to match. It is
/// explicitly NOT a defense against a capable attacker with write access to the local
/// filesystem: SHA-256 alone is an unkeyed hash, not a MAC or a signature, so anyone able to
/// modify <c>Script</c> is equally able to recompute and overwrite <c>ScriptChecksumHex</c> to
/// match, producing a record that passes this check while containing attacker-controlled
/// content. The local filesystem hosting <c>ChangeProposalsDirectory</c> is a trusted part of
/// this deployment, exactly like `appsettings.json`/`appsettings.Local.json` and the Windows
/// Credential Manager store — this check exists to catch mistakes and accidental damage, not to
/// extend that trust boundary to include a hostile actor with local file write access. See
/// `docs/SECURITY.md` "Script integrity verification — what it does and does not defend
/// against."
/// </summary>
public sealed class ProposalIntegrityException(Guid proposalId, string reason)
    : Exception($"Change proposal '{proposalId}' failed integrity verification and was rejected: {reason}")
{
    public Guid ProposalId { get; } = proposalId;
}

/// <summary>
/// Raised by an <see cref="IChangeProposalAuthoring"/>/<see cref="IChangeApprovalRecorder"/>
/// implementation when it could not complete an operation because it could not obtain
/// exclusive access to the proposal's backing record within a bounded time — for example,
/// another process (the MCP server or the separate approval utility) is concurrently reading
/// or writing the same proposal. This is always thrown BEFORE any read-modify-write sequence
/// begins or AFTER it has fully failed to start — never after a partial write — so a caller can
/// safely treat this as "nothing happened" and retry, never as "something may have partially
/// applied."
/// </summary>
public sealed class ProposalStorageConflictException(Guid proposalId)
    : Exception($"Could not obtain exclusive access to change proposal '{proposalId}' — another operation is in progress. No change was made; it is safe to retry.")
{
    public Guid ProposalId { get; } = proposalId;
}

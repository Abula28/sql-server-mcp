using Microsoft.Extensions.Options;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Infrastructure.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Configuration;
using Xunit;

namespace SqlServer.Mcp.Infrastructure.Tests;

/// <summary>
/// Exercises FileChangeProposalStore against a disposable, uniquely-named temp directory —
/// never a real install location, never touching a database or credential of any kind. Covers
/// the proposal lifecycle, checksum/environment-bound approval integrity, audit trail, and
/// expiry — the behaviors the approval workflow's safety properties depend on.
/// </summary>
public sealed class FileChangeProposalStoreTests : IDisposable
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "sqlservermcp-tests-" + Guid.NewGuid());
    private readonly ManualTimeProvider _time = new();

    private FileChangeProposalStore BuildStore(int proposalExpiryHours = 168)
        => new(Options.Create(new ServerRootOptions { ChangeProposalsDirectory = _directory, ProposalExpiryHours = proposalExpiryHours }), _time);

    private FileChangeProposalStore BuildStore(TimeSpan lockTimeout, TimeSpan lockRetryDelay)
        => new(Options.Create(new ServerRootOptions { ChangeProposalsDirectory = _directory, ProposalExpiryHours = 168 }), _time, lockTimeout, lockRetryDelay);

    private static Task<ScriptProposal> CreateSampleAsync(FileChangeProposalStore store, SqlEnvironment environment = SqlEnvironment.Dev, string script = "UPDATE dbo.Widgets SET IsActive = 0 WHERE Id = 1;")
        => store.CreateAsync(
            environment, "AppDb", script,
            purpose: "Disable a stale widget", expectedEffects: "One row updated",
            identifiedRisks: ["Low risk"], affectedObjects: ["dbo.Widgets"],
            verificationInstructions: "SELECT IsActive FROM dbo.Widgets WHERE Id = 1;",
            rollbackInstructions: "UPDATE dbo.Widgets SET IsActive = 1 WHERE Id = 1;",
            hasReliableRollback: true, cancellationToken: CancellationToken.None);

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task CreateAsync_PersistsAProposal_RetrievableByGetAsync()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);

        var fetched = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.Equal(created.Id, fetched.Id);
        Assert.Equal(created.Script, fetched.Script);
        Assert.Equal(created.ScriptChecksumHex, fetched.ScriptChecksumHex);
        Assert.Equal(ProposalStatus.Draft, fetched.Status);
    }

    [Fact]
    public async Task CreateAsync_AppendsAProposalCreatedAuditEvent()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.Contains(log, e => e.EventType == ChangeAuditEventType.ProposalCreated);
    }

    [Fact]
    public async Task GetAsync_WrongEnvironment_ThrowsProposalNotFound_RatherThanLeakingCrossEnvironmentData()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store, SqlEnvironment.Dev);

        await Assert.ThrowsAsync<ProposalNotFoundException>(
            () => store.GetAsync(SqlEnvironment.Preprod, created.Id, CancellationToken.None));
    }

    [Fact]
    public async Task GetAsync_UnknownId_ThrowsProposalNotFound()
    {
        var store = BuildStore();
        await Assert.ThrowsAsync<ProposalNotFoundException>(
            () => store.GetAsync(SqlEnvironment.Dev, Guid.NewGuid(), CancellationToken.None));
    }

    [Fact]
    public async Task ListAsync_ReturnsOnlyProposalsForTheRequestedEnvironment()
    {
        var store = BuildStore();
        await CreateSampleAsync(store, SqlEnvironment.Dev);
        await CreateSampleAsync(store, SqlEnvironment.Preprod);

        var devList = await store.ListAsync(SqlEnvironment.Dev, null, CancellationToken.None);
        var preprodList = await store.ListAsync(SqlEnvironment.Preprod, null, CancellationToken.None);

        Assert.Single(devList.Proposals);
        Assert.Single(preprodList.Proposals);
        Assert.All(devList.Proposals, p => Assert.Equal(SqlEnvironment.Dev, p.Environment));
        Assert.Equal(0, devList.OmittedCount);
        Assert.Empty(devList.OmittedReasons);
    }

    [Fact]
    public async Task ListAsync_FiltersByStatus()
    {
        var store = BuildStore();
        var draft = await CreateSampleAsync(store);
        var submitted = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, submitted.Id, CancellationToken.None);

        var drafts = await store.ListAsync(SqlEnvironment.Dev, ProposalStatus.Draft, CancellationToken.None);
        var pendingReview = await store.ListAsync(SqlEnvironment.Dev, ProposalStatus.PendingReview, CancellationToken.None);

        Assert.Single(drafts.Proposals);
        Assert.Equal(draft.Id, drafts.Proposals[0].Id);
        Assert.Single(pendingReview.Proposals);
        Assert.Equal(submitted.Id, pendingReview.Proposals[0].Id);
    }

    [Fact]
    public async Task SubmitForReviewAsync_TransitionsDraftToPendingReview()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);

        var updated = await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.Equal(ProposalStatus.PendingReview, updated.Status);
    }

    [Fact]
    public async Task SubmitForReviewAsync_FromPendingApproval_ThrowsInvalidTransition()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Looks fine.", CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None));
    }

    [Fact]
    public async Task CompleteReviewAsync_TransitionsToPendingApproval_AndRecordsFindings()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        var updated = await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "No concerns found.", CancellationToken.None);
        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.Equal(ProposalStatus.PendingApproval, updated.Status);
        Assert.Contains(log, e => e.EventType == ChangeAuditEventType.ReviewCompleted && e.Detail.Contains("No concerns found."));
    }

    [Fact]
    public async Task CancelAsync_FromDraft_Succeeds()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);

        var updated = await store.CancelAsync(SqlEnvironment.Dev, created.Id, "No longer needed.", CancellationToken.None);

        Assert.Equal(ProposalStatus.Cancelled, updated.Status);
    }

    [Fact]
    public async Task CancelAsync_AfterApproval_ThrowsInvalidTransition_TerminalStatusCannotBeWithdrawn()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);
        await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.CancelAsync(SqlEnvironment.Dev, created.Id, "Changed my mind.", CancellationToken.None));
    }

    [Fact]
    public async Task RecordDecisionAsync_CorrectChecksumAndEnvironment_Approves()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);

        var decided = await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None);

        Assert.Equal(ProposalStatus.Approved, decided.Status);
    }

    [Fact]
    public async Task RecordDecisionAsync_MismatchedChecksum_ThrowsMismatchException_AndDoesNotChangeStatus()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);

        // Simulates an approver confirming a DIFFERENT (e.g. stale, or belonging to a different
        // proposal entirely) checksum than what this proposal actually contains.
        await Assert.ThrowsAsync<ProposalApprovalMismatchException>(
            () => store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, "0000000000000000000000000000000000000000000000000000000000000000", ApprovalDecision.Approved, "jane.doe", CancellationToken.None));

        var stillPending = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.PendingApproval, stillPending.Status);
    }

    [Fact]
    public async Task RecordDecisionAsync_WrongEnvironment_ThrowsProposalNotFound_NeverRecordsAcrossEnvironments()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store, SqlEnvironment.Dev);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);

        await Assert.ThrowsAsync<ProposalNotFoundException>(
            () => store.RecordDecisionAsync(created.Id, SqlEnvironment.Preprod, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None));
    }

    [Fact]
    public async Task RecordDecisionAsync_Rejected_TransitionsToRejected()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Risky.", CancellationToken.None);

        var decided = await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Rejected, "jane.doe", CancellationToken.None);

        Assert.Equal(ProposalStatus.Rejected, decided.Status);
    }

    [Fact]
    public async Task RecordDecisionAsync_FromDraft_ThrowsInvalidTransition_ApprovalRequiresReviewFirst()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None));
    }

    [Fact]
    public async Task RecordHandoffAsync_AfterApproval_TransitionsToHandedOff()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);
        await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None);

        var handedOff = await store.RecordHandoffAsync(created.Id, SqlEnvironment.Dev, "deploy-bot-human-operator", CancellationToken.None);

        Assert.Equal(ProposalStatus.HandedOff, handedOff.Status);
    }

    [Fact]
    public async Task RecordHandoffAsync_WithoutApproval_ThrowsInvalidTransition()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.RecordHandoffAsync(created.Id, SqlEnvironment.Dev, "someone", CancellationToken.None));
    }

    [Fact]
    public async Task AuditLog_RecordsEveryLifecycleEvent_InOrder()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);
        await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None);
        await store.RecordHandoffAsync(created.Id, SqlEnvironment.Dev, "operator", CancellationToken.None);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.Equal(
            [ChangeAuditEventType.ProposalCreated, ChangeAuditEventType.SubmittedForReview, ChangeAuditEventType.ReviewCompleted, ChangeAuditEventType.Approved, ChangeAuditEventType.HandedOff],
            log.Select(e => e.EventType).ToArray());
    }

    [Fact]
    public async Task AuditLog_NeverContainsTheWordPasswordOrConnectionString()
    {
        // Nothing in the change-management subsystem ever touches a credential, so there is
        // nothing secret for the audit log to leak — this test exercises the full lifecycle and
        // checks that invariant holds in practice, not just by construction.
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);
        await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.All(log, e =>
        {
            Assert.DoesNotContain("password", e.Detail, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("connectionstring", e.Detail.Replace(" ", string.Empty), StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public async Task Expiry_NonTerminalProposal_PastRetentionWindow_IsReportedAndPersistedAsExpired()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Fine.", CancellationToken.None);

        _time.Advance(TimeSpan.FromHours(2));

        var fetched = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Expired, fetched.Status);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Contains(log, e => e.EventType == ChangeAuditEventType.Expired);
    }

    [Fact]
    public async Task Expiry_DoesNotApply_WhileWithinTheRetentionWindow()
    {
        var store = BuildStore(proposalExpiryHours: 100);
        var created = await CreateSampleAsync(store);

        _time.Advance(TimeSpan.FromHours(1));

        var fetched = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.NotEqual(ProposalStatus.Expired, fetched.Status);
    }

    [Fact]
    public async Task Expiry_NeverAppliesToATerminalStatus()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        var cancelled = await store.CancelAsync(SqlEnvironment.Dev, created.Id, "no longer needed", CancellationToken.None);
        Assert.Equal(ProposalStatus.Cancelled, cancelled.Status);

        _time.Advance(TimeSpan.FromHours(10));

        var fetched = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Cancelled, fetched.Status);
    }

    // ---------------------------------------------------------------------------------------
    // Expiry must be enforced identically by every operation, and must never depend on a prior
    // GetAsync/ListAsync call having already "noticed" that a proposal aged out. Each test below
    // ages a proposal past its retention window and then calls a MUTATING operation DIRECTLY —
    // with NO GetAsync/ListAsync call anywhere beforehand — and confirms the mutation itself
    // observes (and persists) the expiry before its own requested transition is even attempted.
    // ---------------------------------------------------------------------------------------

    [Fact]
    public async Task Expiry_EnforcedDirectly_BySubmitForReviewAsync_WithNoPriorReadOfAnyKind()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        _time.Advance(TimeSpan.FromHours(2));

        var ex = await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None));
        Assert.Equal(ProposalStatus.Expired, ex.From);

        // The attempted mutation's own fresh load is what flipped the on-disk state to
        // Expired — proven by reading the raw file directly, bypassing the store entirely, so
        // this cannot be satisfied by some OTHER call (there was none) having already applied it.
        var raw = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Status\": \"Expired\"", raw);
    }

    [Fact]
    public async Task Expiry_EnforcedDirectly_ByCancelAsync_WithNoPriorReadOfAnyKind()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        _time.Advance(TimeSpan.FromHours(2));

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.CancelAsync(SqlEnvironment.Dev, created.Id, "too late", CancellationToken.None));

        var raw = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Status\": \"Expired\"", raw);
    }

    [Fact]
    public async Task Expiry_EnforcedDirectly_ByCompleteReviewAsync_WithNoPriorReadOfAnyKind()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        _time.Advance(TimeSpan.FromHours(2));

        // No GetAsync/ListAsync call happens here — CompleteReviewAsync is called directly.
        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "late review", CancellationToken.None));

        var raw = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Status\": \"Expired\"", raw);
    }

    [Fact]
    public async Task Expiry_EnforcedDirectly_ByRecordDecisionAsync_WithNoPriorReadOfAnyKind()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "fine", CancellationToken.None);
        _time.Advance(TimeSpan.FromHours(2));

        // No GetAsync/ListAsync call happens here — the approval attempt is the very first
        // operation to touch this proposal after it aged out, and it is rejected rather than
        // silently approving an already-expired proposal.
        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.RecordDecisionAsync(
            created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None));

        var raw = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Status\": \"Expired\"", raw);
    }

    [Fact]
    public async Task Expiry_EnforcedDirectly_ByRecordHandoffAsync_WithNoPriorReadOfAnyKind()
    {
        // Approved -> Expired is allowed, so an Approved proposal left un-handed-off past the
        // retention window must still correctly expire the moment handoff is attempted, even
        // with no prior read.
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "fine", CancellationToken.None);
        await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None);
        _time.Advance(TimeSpan.FromHours(2));

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.RecordHandoffAsync(created.Id, SqlEnvironment.Dev, "operator", CancellationToken.None));

        var raw = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Status\": \"Expired\"", raw);
    }

    [Fact]
    public async Task Expiry_EnforcedDirectly_ByGetAuditLogAsync_WithNoPriorGetOrListCall()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        _time.Advance(TimeSpan.FromHours(2));

        // Reading the audit log is the first and only operation here — it must still observe
        // and persist the expiry, and the resulting log must contain the automatic Expired event.
        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Contains(log, e => e.EventType == ChangeAuditEventType.Expired);

        var raw = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Status\": \"Expired\"", raw);
    }

    [Fact]
    public async Task Expiry_EnforcedDirectly_FromDraftStatus_WithNoIntermediateTransitions()
    {
        // Regression for the specific bug this review caught: an earlier version of
        // ProposalTransitions omitted Expired from Draft's (and PendingReview's) allowed
        // targets, which meant a proposal sitting in Draft could never actually expire no
        // matter how old it got. This proves Draft itself expires directly.
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        _time.Advance(TimeSpan.FromHours(2));

        var fetched = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Expired, fetched.Status);
    }

    [Fact]
    public async Task Expiry_EnforcedDirectly_FromPendingReviewStatus()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        _time.Advance(TimeSpan.FromHours(2));

        var fetched = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Expired, fetched.Status);
    }

    [Fact]
    public async Task ExpireAsync_ManualCall_OnAProposalThatAutomaticallyExpiredAtLoadTime_IsIdempotent_NotAThrow()
    {
        // ExpireAsync's own LoadAsync call applies automatic expiry before ExpireAsync's
        // transform runs, so by the time the manual transition would be attempted the proposal
        // may already be Expired. This must behave as a no-op success, not an
        // InvalidProposalTransitionException — a human in the approval utility asking to
        // "expire this" a moment too late should see confirmation, not a confusing error.
        var store = BuildStore(proposalExpiryHours: 1);
        var created = await CreateSampleAsync(store);
        _time.Advance(TimeSpan.FromHours(2));

        var result = await store.ExpireAsync(created.Id, SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(ProposalStatus.Expired, result.Status);

        // Exactly one Expired audit event — the automatic one — never a duplicate from the
        // manual call that found nothing further to do.
        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(1, log.Count(e => e.EventType == ChangeAuditEventType.Expired));
    }

    [Fact]
    public async Task ExpireAsync_ManualCall_BeforeTheRetentionWindowElapses_StillExpiresItManually()
    {
        var store = BuildStore(proposalExpiryHours: 100);
        var created = await CreateSampleAsync(store);

        var result = await store.ExpireAsync(created.Id, SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(ProposalStatus.Expired, result.Status);
        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Contains(log, e => e.EventType == ChangeAuditEventType.Expired && e.Detail == "Manually expired.");
    }

    [Fact]
    public async Task Script_IsPersistedExactly_IncludingMultiStatementContent()
    {
        var multiStatement = """
            BEGIN TRANSACTION;
            UPDATE dbo.Widgets SET IsActive = 0 WHERE Id = 1;
            DELETE FROM dbo.WidgetAudit WHERE WidgetId = 1 AND Stale = 1;
            COMMIT TRANSACTION;
            """;
        var store = BuildStore();
        var created = await CreateSampleAsync(store, script: multiStatement);

        var fetched = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.Equal(multiStatement, fetched.Script);
    }

    private string ProposalFilePath(SqlEnvironment environment, Guid proposalId)
        => Path.Combine(_directory, environment.ToString(), $"{proposalId:D}.json");

    // ---------------------------------------------------------------------------------------
    // Cross-process consistency: lost-update prevention and conflicting lifecycle transitions.
    // Each concurrent Task below opens its own FileStream handle on the SAME sidecar .lock
    // file; FileShare.None is an OS-enforced sharing violation regardless of which process (or,
    // as here, which concurrent Task within one process) is attempting it, so this genuinely
    // exercises the same mutual-exclusion mechanism that would serialize the real MCP server
    // and the separate Approval utility against each other.
    // ---------------------------------------------------------------------------------------

    [Fact]
    public async Task ConcurrentCancelAttempts_ExactlyOneSucceeds_OthersRejectedWithoutCorruption()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(async _ =>
        {
            try
            {
                await store.CancelAsync(SqlEnvironment.Dev, created.Id, "concurrent cancel attempt", CancellationToken.None);
                return (Succeeded: true, Exception: (Exception?)null);
            }
            catch (InvalidProposalTransitionException ex)
            {
                return (Succeeded: false, Exception: (Exception?)ex);
            }
        }));

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal(7, results.Count(r => !r.Succeeded));
        Assert.All(results.Where(r => !r.Succeeded), r => Assert.IsType<InvalidProposalTransitionException>(r.Exception));

        var final = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Cancelled, final.Status);

        // No lost update AND no corruption: exactly one Cancelled audit event, not eight.
        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(1, log.Count(e => e.EventType == ChangeAuditEventType.Cancelled));
    }

    [Fact]
    public async Task ConcurrentCancelAndApproval_OnTheSamePendingApprovalProposal_ExactlyOneWins_RegardlessOfOrdering()
    {
        // Cancel (PendingApproval -> Cancelled) and Approve (PendingApproval -> Approved) are
        // BOTH individually valid from PendingApproval, so this is a genuine race, not a
        // same-operation retry — but neither remains valid once the OTHER has applied
        // (Cancelled has no outgoing transitions; Approved's only outgoing transitions are
        // HandedOff/Expired, never Cancelled), so exactly one must win no matter which of the
        // two the lock lets through first.
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "fine", CancellationToken.None);

        var cancel = Task.Run(() => store.CancelAsync(SqlEnvironment.Dev, created.Id, "racing cancel", CancellationToken.None));
        var approve = Task.Run(() => store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None));

        var outcomes = await Task.WhenAll(
            cancel.ContinueWith(t => t.IsCompletedSuccessfully),
            approve.ContinueWith(t => t.IsCompletedSuccessfully));

        // Exactly one of the two conflicting transitions wins — the lock serializes them and
        // the loser's fresh, lock-protected re-read of status causes ProposalTransitions to
        // reject it; it must never be the case that both silently "succeed" against stale data,
        // and never the case that both fail either.
        Assert.Equal(1, outcomes.Count(ok => ok));

        var final = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Contains(final.Status, new[] { ProposalStatus.Approved, ProposalStatus.Cancelled });

        // No corruption: the audit log reflects exactly the one decision that actually won,
        // never both, never neither.
        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        var terminalEvents = log.Count(e => e.EventType is ChangeAuditEventType.Approved or ChangeAuditEventType.Cancelled);
        Assert.Equal(1, terminalEvents);
    }

    [Fact]
    public async Task FailedTransition_NeverAppendsAnAuditEvent_OrChangesStoredState()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.CancelAsync(SqlEnvironment.Dev, created.Id, "withdraw it", CancellationToken.None);
        var logBefore = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        // Cancelled is terminal — submitting for review must fail, and fail WITHOUT touching
        // the stored proposal or its audit log at all.
        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None));

        var after = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        var logAfter = await store.GetAuditLogAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        Assert.Equal(ProposalStatus.Cancelled, after.Status);
        Assert.Equal(logBefore.Count, logAfter.Count);
    }

    [Fact]
    public async Task LockContention_AnotherHolderOfTheLockFile_ThrowsStorageConflict_WithoutReadingOrWriting()
    {
        var store = BuildStore(lockTimeout: TimeSpan.FromMilliseconds(300), lockRetryDelay: TimeSpan.FromMilliseconds(20));
        var created = await CreateSampleAsync(store);
        var lockPath = ProposalFilePath(SqlEnvironment.Dev, created.Id) + ".lock";

        // Simulates the lock being held by a concurrent operation (in the real deployment, by
        // the other process) for longer than this call is willing to wait.
        var externalHold = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

        ProposalStorageConflictException ex;
        try
        {
            ex = await Assert.ThrowsAsync<ProposalStorageConflictException>(
                () => store.CancelAsync(SqlEnvironment.Dev, created.Id, "should not apply", CancellationToken.None));
        }
        finally
        {
            // Release the simulated external holder BEFORE verifying state — GetAsync itself
            // also takes this same proposal's lock (it may need to write through an expiry
            // check), so it would otherwise legitimately see the same contention this test is
            // deliberately creating.
            await externalHold.DisposeAsync();
        }

        Assert.Equal(created.Id, ex.ProposalId);

        // Confirm NOTHING was read or written during the failed attempt: the proposal's status
        // is exactly what it was before, once the (now-released) contention is gone.
        var afterAttempt = await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Draft, afterAttempt.Status);
    }

    [Fact]
    public async Task ListAsync_OneProposalUnderExternalLockContention_IsOmitted_ButOthersAreStillReturned_WithoutThrowing()
    {
        var store = BuildStore(lockTimeout: TimeSpan.FromMilliseconds(200), lockRetryDelay: TimeSpan.FromMilliseconds(20));
        var contended = await CreateSampleAsync(store);
        var healthy = await CreateSampleAsync(store, script: "SELECT 1;");
        var lockPath = ProposalFilePath(SqlEnvironment.Dev, contended.Id) + ".lock";

        await using var externalHold = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

        var list = await store.ListAsync(SqlEnvironment.Dev, null, CancellationToken.None);

        Assert.DoesNotContain(list.Proposals, p => p.Id == contended.Id);
        Assert.Contains(list.Proposals, p => p.Id == healthy.Id);
        Assert.Equal(1, list.OmittedCount);
        Assert.Single(list.OmittedReasons);
        Assert.Contains(contended.Id.ToString(), list.OmittedReasons[0]);
        Assert.Contains("concurrent operation", list.OmittedReasons[0]);
    }

    [Fact]
    public async Task LockContention_Resolves_OnceTheOtherHolderReleases()
    {
        var store = BuildStore(lockTimeout: TimeSpan.FromSeconds(5), lockRetryDelay: TimeSpan.FromMilliseconds(20));
        var created = await CreateSampleAsync(store);
        var lockPath = ProposalFilePath(SqlEnvironment.Dev, created.Id) + ".lock";

        var externalHold = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        var cancelTask = store.CancelAsync(SqlEnvironment.Dev, created.Id, "retried after contention", CancellationToken.None);

        await Task.Delay(100);
        await externalHold.DisposeAsync();

        var result = await cancelTask;
        Assert.Equal(ProposalStatus.Cancelled, result.Status);
    }

    [Fact]
    public async Task Version_IncrementsOnEveryMutation_AndIsStableAcrossPureReads()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        var rawBeforeMutation = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Version\": 1", rawBeforeMutation);

        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);

        var rawAfterMutation = await File.ReadAllTextAsync(ProposalFilePath(SqlEnvironment.Dev, created.Id));
        Assert.Contains("\"Version\": 2", rawAfterMutation);
    }

    // ---------------------------------------------------------------------------------------
    // Script integrity validation: the stored checksum is never trusted on its own. These
    // tests write directly to the on-disk file — simulating accidental corruption or an
    // external edit — bypassing the store's own API entirely, which is the only way to produce
    // the mismatch this check exists to catch.
    // ---------------------------------------------------------------------------------------

    [Fact]
    public async Task GetAsync_ScriptDoesNotMatchItsStoredChecksum_ThrowsIntegrityException_AndNeverReturnsTheRecord()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        var path = ProposalFilePath(SqlEnvironment.Dev, created.Id);
        var raw = await File.ReadAllTextAsync(path);

        // Mutate ONLY the Script field's text, leaving ScriptChecksumHex exactly as it was —
        // this is precisely the "content and checksum disagree" scenario the check exists for.
        var tampered = raw.Replace("IsActive = 0", "IsActive = 1");
        Assert.NotEqual(raw, tampered);
        await File.WriteAllTextAsync(path, tampered);

        await Assert.ThrowsAsync<ProposalIntegrityException>(
            () => store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None));
    }

    [Fact]
    public async Task ListAsync_OneCorruptedRecordAmongMany_IsSkipped_ButOthersAreStillReturned()
    {
        var store = BuildStore();
        var corrupted = await CreateSampleAsync(store);
        var healthy = await CreateSampleAsync(store, script: "SELECT 1;");

        var path = ProposalFilePath(SqlEnvironment.Dev, corrupted.Id);
        var raw = await File.ReadAllTextAsync(path);
        await File.WriteAllTextAsync(path, raw.Replace("IsActive = 0", "IsActive = 1"));

        var list = await store.ListAsync(SqlEnvironment.Dev, null, CancellationToken.None);

        Assert.DoesNotContain(list.Proposals, p => p.Id == corrupted.Id);
        Assert.Contains(list.Proposals, p => p.Id == healthy.Id);
        Assert.Equal(1, list.OmittedCount);
        Assert.Single(list.OmittedReasons);
        Assert.Contains(corrupted.Id.ToString(), list.OmittedReasons[0]);
        Assert.Contains("integrity verification", list.OmittedReasons[0]);
    }

    [Fact]
    public async Task GetAsync_UnparseableFileContent_ThrowsIntegrityException_RatherThanAnUnrelatedCrash()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        var path = ProposalFilePath(SqlEnvironment.Dev, created.Id);

        await File.WriteAllTextAsync(path, "{ this is not valid json at all");

        await Assert.ThrowsAsync<ProposalIntegrityException>(
            () => store.GetAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None));
    }

    [Fact]
    public async Task RecordDecisionAsync_AgainstACorruptedRecord_RejectsOutright_NeverRecordsADecision()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "fine", CancellationToken.None);

        var path = ProposalFilePath(SqlEnvironment.Dev, created.Id);
        var raw = await File.ReadAllTextAsync(path);
        await File.WriteAllTextAsync(path, raw.Replace("IsActive = 0", "IsActive = 1"));

        // Even supplying the (now-stale, pre-tampering) original checksum must not succeed —
        // the record itself is rejected before a checksum comparison is even meaningful.
        await Assert.ThrowsAsync<ProposalIntegrityException>(() => store.RecordDecisionAsync(
            created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None));
    }
}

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

        Assert.Single(devList);
        Assert.Single(preprodList);
        Assert.All(devList, p => Assert.Equal(SqlEnvironment.Dev, p.Environment));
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

        Assert.Single(drafts);
        Assert.Equal(draft.Id, drafts[0].Id);
        Assert.Single(pendingReview);
        Assert.Equal(submitted.Id, pendingReview[0].Id);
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
}

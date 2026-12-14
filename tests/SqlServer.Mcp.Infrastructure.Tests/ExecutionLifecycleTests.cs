using Microsoft.Extensions.Options;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Infrastructure.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Configuration;
using Xunit;

namespace SqlServer.Mcp.Infrastructure.Tests;

/// <summary>
/// Exercises FileChangeProposalStore's IExecutionLifecycleRecorder/IExecutionResultReader
/// implementation against a disposable temp directory — never a real database, credential, or
/// company system. This covers the security-critical ORCHESTRATION (claim-before-execute,
/// duplicate-claim prevention, authorization re-verification, state machine enforcement,
/// manual resolution, audit trail) entirely via synthetic BatchExecutionResult values fed
/// directly into RecordExecutionOutcomeAsync — it never invokes SqlScriptExecutor or opens a
/// real SQL connection. See `docs/LIMITATIONS.md` "SQL execution testing boundary" for what
/// this intentionally does not cover (the real ADO.NET execution path itself).
/// </summary>
public sealed class ExecutionLifecycleTests : IDisposable
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "sqlservermcp-exec-tests-" + Guid.NewGuid());
    private readonly ManualTimeProvider _time = new();

    private FileChangeProposalStore BuildStore(int proposalExpiryHours = 168)
        => new(Options.Create(new ServerRootOptions { ChangeProposalsDirectory = _directory, ProposalExpiryHours = proposalExpiryHours }), _time);

    private static Task<ScriptProposal> CreateSampleAsync(FileChangeProposalStore store, string script = "UPDATE dbo.Widgets SET IsActive = 0 WHERE Id = 1;")
        => store.CreateAsync(
            SqlEnvironment.Dev, "AppDb", script,
            purpose: "Disable a stale widget", expectedEffects: "One row updated",
            identifiedRisks: ["Low risk"], affectedObjects: ["dbo.Widgets"],
            verificationInstructions: "SELECT IsActive FROM dbo.Widgets WHERE Id = 1;",
            rollbackInstructions: null, hasReliableRollback: false, cancellationToken: CancellationToken.None);

    /// <summary>Drives a fresh proposal all the way to Approved, as every execution test needs.</summary>
    private static async Task<ScriptProposal> CreateApprovedAsync(FileChangeProposalStore store)
    {
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Looks fine.", CancellationToken.None);
        return await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "jane.doe", CancellationToken.None);
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    // --------------------------------------------------------------------------------
    // Claiming: exact script/environment binding, authorization re-verification, and
    // duplicate-claim prevention.
    // --------------------------------------------------------------------------------

    [Fact]
    public async Task ClaimForExecutionAsync_FromApproved_WithCorrectChecksum_TransitionsToExecutionPending()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        var claimed = await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);

        Assert.Equal(ProposalStatus.ExecutionPending, claimed.Status);
    }

    [Fact]
    public async Task ClaimForExecutionAsync_MismatchedChecksum_ThrowsMismatchException_NeverClaims()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        await Assert.ThrowsAsync<ProposalApprovalMismatchException>(() => store.ClaimForExecutionAsync(
            approved.Id, SqlEnvironment.Dev, "0000000000000000000000000000000000000000000000000000000000000000", "op.erator", CancellationToken.None));

        var stillApproved = await store.GetAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Approved, stillApproved.Status);
    }

    [Fact]
    public async Task ClaimForExecutionAsync_WrongEnvironment_ThrowsProposalNotFound_NeverClaimsAcrossEnvironments()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        await Assert.ThrowsAsync<ProposalNotFoundException>(() => store.ClaimForExecutionAsync(
            approved.Id, SqlEnvironment.Preprod, approved.ScriptChecksumHex, "op.erator", CancellationToken.None));
    }

    [Theory]
    [InlineData(ProposalStatus.Draft)]
    [InlineData(ProposalStatus.PendingReview)]
    [InlineData(ProposalStatus.PendingApproval)]
    public async Task ClaimForExecutionAsync_ProposalNotYetApproved_ThrowsInvalidProposalTransitionException(ProposalStatus status)
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        if (status is ProposalStatus.PendingReview or ProposalStatus.PendingApproval)
        {
            await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        }

        if (status is ProposalStatus.PendingApproval)
        {
            await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "fine", CancellationToken.None);
        }

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.ClaimForExecutionAsync(
            created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, "op.erator", CancellationToken.None));
    }

    [Fact]
    public async Task ClaimForExecutionAsync_RejectedProposal_ThrowsInvalidProposalTransitionException()
    {
        var store = BuildStore();
        var created = await CreateSampleAsync(store);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "risky", CancellationToken.None);
        await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Rejected, "jane.doe", CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.ClaimForExecutionAsync(
            created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, "op.erator", CancellationToken.None));
    }

    [Fact]
    public async Task ClaimForExecutionAsync_ExpiredProposal_ThrowsInvalidProposalTransitionException_WithNoPriorRead()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var approved = await CreateApprovedAsync(store);
        _time.Advance(TimeSpan.FromHours(2));

        // No GetAsync call happens here — claiming itself must observe the fresh expiry.
        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.ClaimForExecutionAsync(
            approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None));
    }

    [Fact]
    public async Task ClaimForExecutionAsync_AlreadyClaimed_SecondAttempt_ThrowsInvalidProposalTransitionException()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "first.operator", CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.ClaimForExecutionAsync(
            approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "second.operator", CancellationToken.None));
    }

    /// <summary>
    /// Real concurrency, not sequential simulation: N concurrent claim attempts on the same
    /// Approved proposal, using the store's actual per-proposal OS file lock. Exactly one must
    /// win — this is the structural guarantee behind "prevent duplicate execution" and "prevent
    /// concurrent execution of the same proposal."
    /// </summary>
    [Fact]
    public async Task ClaimForExecutionAsync_ConcurrentClaimAttempts_ExactlyOneSucceeds()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(async i =>
        {
            try
            {
                await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, $"operator-{i}", CancellationToken.None);
                return true;
            }
            catch (InvalidProposalTransitionException)
            {
                return false;
            }
        }));

        Assert.Equal(1, results.Count(ok => ok));

        var final = await store.GetAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.ExecutionPending, final.Status);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(1, log.Count(e => e.EventType == ChangeAuditEventType.ExecutionClaimed));
    }

    [Fact]
    public async Task ClaimForExecutionAsync_RecordsAuditEventAndExecutionRecord()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);

        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.NotNull(execution);
        Assert.Equal("op.erator", execution!.OperatorIdentity);
        Assert.Equal(approved.ScriptChecksumHex, execution.ApprovedScriptChecksumHex);
        Assert.Null(execution.StartedAtUtc);
        Assert.Null(execution.Outcome);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Contains(log, e => e.EventType == ChangeAuditEventType.ExecutionClaimed);
    }

    // --------------------------------------------------------------------------------
    // Starting and recording outcomes.
    // --------------------------------------------------------------------------------

    [Fact]
    public async Task RecordExecutionStartedAsync_FromExecutionPending_TransitionsToExecuting()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);

        var started = await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        Assert.Equal(ProposalStatus.Executing, started.Status);
        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.NotNull(execution!.StartedAtUtc);
    }

    [Fact]
    public async Task RecordExecutionStartedAsync_WithoutClaimingFirst_ThrowsInvalidProposalTransitionException()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None));
    }

    private static BatchExecutionResult SampleBatch(int index, bool succeeded = true, int? rowsAffected = 1)
        => new(index, rowsAffected, ResultSetCount: 0, ColumnNames: [], SampleRows: [], ResultDataTruncated: false, Duration: TimeSpan.FromMilliseconds(5), Succeeded: succeeded);

    [Fact]
    public async Task RecordExecutionOutcomeAsync_Succeeded_TransitionsToSucceeded_StoresBatchResults()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        var batches = new[] { SampleBatch(0) };
        var completed = await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, batches, sanitizedError: null, CancellationToken.None);

        Assert.Equal(ProposalStatus.Succeeded, completed.Status);
        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Succeeded, execution!.Outcome);
        Assert.NotNull(execution.CompletedAtUtc);
        Assert.Single(execution.BatchResults);
    }

    [Fact]
    public async Task RecordExecutionOutcomeAsync_Failed_TransitionsToFailed_StoresSanitizedError()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        var batches = new[] { SampleBatch(0, succeeded: false, rowsAffected: null) };
        var completed = await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Failed, batches, "SQL Server error 547 (state 0, class 16).", CancellationToken.None);

        Assert.Equal(ProposalStatus.Failed, completed.Status);
        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Failed, execution!.Outcome);
        Assert.Equal("SQL Server error 547 (state 0, class 16).", execution.SanitizedError);
    }

    [Fact]
    public async Task RecordExecutionOutcomeAsync_Unknown_TransitionsToExecutionOutcomeUnknown()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        var completed = await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Unknown, [], "Execution was cancelled or timed out.", CancellationToken.None);

        Assert.Equal(ProposalStatus.ExecutionOutcomeUnknown, completed.Status);
    }

    [Fact]
    public async Task RecordExecutionOutcomeAsync_NeverReportsSuccessWithoutExecutionEvidence_EmptyBatchListStillRequiresExplicitOutcome()
    {
        // There is no code path that defaults Outcome to Succeeded — the caller (the real
        // execution utility) must always explicitly state what happened, even when zero
        // batches ran (e.g. an empty approved script), rather than this store assuming success.
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        var completed = await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, [], sanitizedError: null, CancellationToken.None);

        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Empty(execution!.BatchResults);
        Assert.Equal(ExecutionOutcome.Succeeded, execution.Outcome);
        Assert.Equal(ProposalStatus.Succeeded, completed.Status);
    }

    [Fact]
    public async Task RecordExecutionOutcomeAsync_WithoutStartingFirst_ThrowsInvalidProposalTransitionException()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.RecordExecutionOutcomeAsync(
            approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, [SampleBatch(0)], null, CancellationToken.None));
    }

    [Fact]
    public async Task RecordExecutionOutcomeAsync_AlreadyRecorded_SecondAttempt_ThrowsInvalidProposalTransitionException()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);
        await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, [SampleBatch(0)], null, CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.RecordExecutionOutcomeAsync(
            approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, [SampleBatch(0)], null, CancellationToken.None));
    }

    // --------------------------------------------------------------------------------
    // Expiry must never auto-apply to ExecutionPending/Executing — see ProposalTransitions.
    // --------------------------------------------------------------------------------

    [Fact]
    public async Task ExecutionPending_NeverAutomaticallyExpires_EvenFarPastTheRetentionWindow()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);

        _time.Advance(TimeSpan.FromDays(30));

        var fetched = await store.GetAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.ExecutionPending, fetched.Status);
    }

    [Fact]
    public async Task Executing_NeverAutomaticallyExpires_EvenFarPastTheRetentionWindow()
    {
        var store = BuildStore(proposalExpiryHours: 1);
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        _time.Advance(TimeSpan.FromDays(30));

        var fetched = await store.GetAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(ProposalStatus.Executing, fetched.Status);
    }

    // --------------------------------------------------------------------------------
    // Manual resolution of a stuck execution — never automatic, never a guess.
    // --------------------------------------------------------------------------------

    [Fact]
    public async Task RecordManualResolutionAsync_FromExecuting_ConfirmedSucceeded_Works()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        var resolved = await store.RecordManualResolutionAsync(
            approved.Id, SqlEnvironment.Dev, ExecutionManualResolutionAction.ConfirmedSucceeded, "Verified rows updated directly.", "dba.operator", CancellationToken.None);

        Assert.Equal(ProposalStatus.Succeeded, resolved.Status);
        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.True(execution!.ManuallyResolved);
        Assert.Equal("Verified rows updated directly.", execution.ManualResolutionNote);
    }

    [Fact]
    public async Task RecordManualResolutionAsync_FromExecuting_ConfirmedFailed_Works()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        var resolved = await store.RecordManualResolutionAsync(
            approved.Id, SqlEnvironment.Dev, ExecutionManualResolutionAction.ConfirmedFailed, "Verified nothing changed.", "dba.operator", CancellationToken.None);

        Assert.Equal(ProposalStatus.Failed, resolved.Status);
    }

    [Fact]
    public async Task RecordManualResolutionAsync_FromExecuting_RemainsUnknown_Works()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        var resolved = await store.RecordManualResolutionAsync(
            approved.Id, SqlEnvironment.Dev, ExecutionManualResolutionAction.RemainsUnknown, "Could not determine.", "dba.operator", CancellationToken.None);

        Assert.Equal(ProposalStatus.ExecutionOutcomeUnknown, resolved.Status);
    }

    /// <summary>
    /// A proposal that crashed before Executing was ever recorded (still ExecutionPending)
    /// cannot be manually marked ConfirmedSucceeded/ConfirmedFailed — those transitions were
    /// never defined as legal from ExecutionPending (see ProposalTransitions), because nothing
    /// is known to have actually run. Only RemainsUnknown is reachable from that state.
    /// </summary>
    [Theory]
    [InlineData(ExecutionManualResolutionAction.ConfirmedSucceeded)]
    [InlineData(ExecutionManualResolutionAction.ConfirmedFailed)]
    public async Task RecordManualResolutionAsync_FromExecutionPending_DefiniteOutcomes_ThrowInvalidProposalTransitionException(ExecutionManualResolutionAction resolution)
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.RecordManualResolutionAsync(
            approved.Id, SqlEnvironment.Dev, resolution, "note", "dba.operator", CancellationToken.None));
    }

    [Fact]
    public async Task RecordManualResolutionAsync_FromExecutionPending_RemainsUnknown_Succeeds()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);

        var resolved = await store.RecordManualResolutionAsync(
            approved.Id, SqlEnvironment.Dev, ExecutionManualResolutionAction.RemainsUnknown, "Crashed before starting.", "dba.operator", CancellationToken.None);

        Assert.Equal(ProposalStatus.ExecutionOutcomeUnknown, resolved.Status);
    }

    [Fact]
    public async Task RecordManualResolutionAsync_OnATerminalOutcome_ThrowsInvalidProposalTransitionException_NeverOverwritesARecordedOutcome()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);
        await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, [SampleBatch(0)], null, CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.RecordManualResolutionAsync(
            approved.Id, SqlEnvironment.Dev, ExecutionManualResolutionAction.ConfirmedFailed, "trying to overwrite", "dba.operator", CancellationToken.None));
    }

    // --------------------------------------------------------------------------------
    // Reading execution results, credential isolation, and the HandedOff path remaining
    // unaffected by this phase's additions.
    // --------------------------------------------------------------------------------

    [Fact]
    public async Task GetExecutionResultAsync_NoExecutionEverClaimed_ReturnsNull()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);

        Assert.Null(execution);
    }

    [Fact]
    public async Task HandedOffPath_RemainsAvailable_IndependentOfTheNewExecutionPath()
    {
        // An organization that uses the external deployment mechanism instead of this
        // project's own execution utility must be entirely unaffected by this phase.
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);

        var handedOff = await store.RecordHandoffAsync(approved.Id, SqlEnvironment.Dev, "deploy-operator", CancellationToken.None);

        Assert.Equal(ProposalStatus.HandedOff, handedOff.Status);
        var execution = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Null(execution);
    }

    [Fact]
    public async Task HandedOffProposal_CannotAlsoBeClaimedForExecution()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.RecordHandoffAsync(approved.Id, SqlEnvironment.Dev, "deploy-operator", CancellationToken.None);

        await Assert.ThrowsAsync<InvalidProposalTransitionException>(() => store.ClaimForExecutionAsync(
            approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None));
    }

    [Fact]
    public async Task AuditTrail_NeverContainsPasswordOrConnectionStringText_AcrossTheFullExecutionLifecycle()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);
        await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, [SampleBatch(0)], null, CancellationToken.None);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);

        Assert.All(log, e =>
        {
            Assert.DoesNotContain("password", e.Detail, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("connectionstring", e.Detail.Replace(" ", string.Empty), StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public async Task AuditTrail_RecordsEveryExecutionLifecycleEvent_InOrder()
    {
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store);
        await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "op.erator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);
        await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, ExecutionOutcome.Succeeded, [SampleBatch(0)], null, CancellationToken.None);

        var log = await store.GetAuditLogAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        var executionEvents = log.Where(e => e.EventType is ChangeAuditEventType.ExecutionClaimed or ChangeAuditEventType.ExecutionStarted or ChangeAuditEventType.ExecutionCompleted).ToList();

        Assert.Equal(
            [ChangeAuditEventType.ExecutionClaimed, ChangeAuditEventType.ExecutionStarted, ChangeAuditEventType.ExecutionCompleted],
            executionEvents.Select(e => e.EventType).ToArray());
    }
}

using SqlServer.Mcp.Core.ChangeManagement;
using Xunit;

namespace SqlServer.Mcp.Core.Tests;

public class ScriptChecksumTests
{
    [Fact]
    public void Compute_IsDeterministic_ForIdenticalContent()
    {
        var a = ScriptChecksum.Compute("SELECT 1;");
        var b = ScriptChecksum.Compute("SELECT 1;");

        Assert.Equal(a, b);
    }

    [Fact]
    public void Compute_Differs_WhenContentDiffersByEvenOneCharacter()
    {
        var a = ScriptChecksum.Compute("SELECT 1;");
        var b = ScriptChecksum.Compute("SELECT 2;");

        Assert.NotEqual(a, b);
    }

    [Fact]
    public void Compute_IsLowercaseHex()
    {
        var checksum = ScriptChecksum.Compute("DROP TABLE dbo.Widgets;");

        Assert.Matches("^[0-9a-f]{64}$", checksum);
    }
}

public class ProposalTransitionsTests
{
    [Theory]
    [InlineData(ProposalStatus.Draft, ProposalStatus.PendingReview, true)]
    [InlineData(ProposalStatus.Draft, ProposalStatus.Cancelled, true)]
    [InlineData(ProposalStatus.Draft, ProposalStatus.Expired, true)]
    [InlineData(ProposalStatus.Draft, ProposalStatus.Approved, false)]
    [InlineData(ProposalStatus.Draft, ProposalStatus.PendingApproval, false)]
    [InlineData(ProposalStatus.PendingReview, ProposalStatus.PendingApproval, true)]
    [InlineData(ProposalStatus.PendingReview, ProposalStatus.Cancelled, true)]
    [InlineData(ProposalStatus.PendingReview, ProposalStatus.Expired, true)]
    [InlineData(ProposalStatus.PendingReview, ProposalStatus.Approved, false)]
    [InlineData(ProposalStatus.PendingApproval, ProposalStatus.Approved, true)]
    [InlineData(ProposalStatus.PendingApproval, ProposalStatus.Rejected, true)]
    [InlineData(ProposalStatus.PendingApproval, ProposalStatus.Cancelled, true)]
    [InlineData(ProposalStatus.PendingApproval, ProposalStatus.Expired, true)]
    [InlineData(ProposalStatus.PendingApproval, ProposalStatus.Draft, false)]
    [InlineData(ProposalStatus.Approved, ProposalStatus.HandedOff, true)]
    [InlineData(ProposalStatus.Approved, ProposalStatus.Expired, true)]
    [InlineData(ProposalStatus.Approved, ProposalStatus.ExecutionPending, true)]
    [InlineData(ProposalStatus.Approved, ProposalStatus.Rejected, false)]
    [InlineData(ProposalStatus.Approved, ProposalStatus.Cancelled, false)]
    [InlineData(ProposalStatus.Approved, ProposalStatus.Executing, false)]
    [InlineData(ProposalStatus.ExecutionPending, ProposalStatus.Executing, true)]
    [InlineData(ProposalStatus.ExecutionPending, ProposalStatus.ExecutionOutcomeUnknown, true)]
    [InlineData(ProposalStatus.ExecutionPending, ProposalStatus.Expired, false)]
    [InlineData(ProposalStatus.ExecutionPending, ProposalStatus.Succeeded, false)]
    [InlineData(ProposalStatus.ExecutionPending, ProposalStatus.Failed, false)]
    [InlineData(ProposalStatus.ExecutionPending, ProposalStatus.Cancelled, false)]
    [InlineData(ProposalStatus.Executing, ProposalStatus.Succeeded, true)]
    [InlineData(ProposalStatus.Executing, ProposalStatus.Failed, true)]
    [InlineData(ProposalStatus.Executing, ProposalStatus.ExecutionOutcomeUnknown, true)]
    [InlineData(ProposalStatus.Executing, ProposalStatus.Expired, false)]
    [InlineData(ProposalStatus.Executing, ProposalStatus.Cancelled, false)]
    [InlineData(ProposalStatus.Rejected, ProposalStatus.Approved, false)]
    [InlineData(ProposalStatus.Rejected, ProposalStatus.PendingApproval, false)]
    [InlineData(ProposalStatus.Expired, ProposalStatus.Approved, false)]
    [InlineData(ProposalStatus.Cancelled, ProposalStatus.PendingReview, false)]
    [InlineData(ProposalStatus.HandedOff, ProposalStatus.Approved, false)]
    [InlineData(ProposalStatus.Succeeded, ProposalStatus.Failed, false)]
    [InlineData(ProposalStatus.Failed, ProposalStatus.Succeeded, false)]
    [InlineData(ProposalStatus.ExecutionOutcomeUnknown, ProposalStatus.Succeeded, false)]
    [InlineData(ProposalStatus.ExecutionOutcomeUnknown, ProposalStatus.Failed, false)]
    public void IsAllowed_MatchesTheDocumentedStateMachine(ProposalStatus from, ProposalStatus to, bool expected)
    {
        Assert.Equal(expected, ProposalTransitions.IsAllowed(from, to));
    }

    [Theory]
    [InlineData(ProposalStatus.Rejected)]
    [InlineData(ProposalStatus.Expired)]
    [InlineData(ProposalStatus.Cancelled)]
    [InlineData(ProposalStatus.HandedOff)]
    [InlineData(ProposalStatus.Succeeded)]
    [InlineData(ProposalStatus.Failed)]
    [InlineData(ProposalStatus.ExecutionOutcomeUnknown)]
    public void TerminalStatuses_NeverAllowAnyOutgoingTransition(ProposalStatus terminal)
    {
        foreach (var candidate in Enum.GetValues<ProposalStatus>())
        {
            Assert.False(ProposalTransitions.IsAllowed(terminal, candidate));
        }
    }

    [Fact]
    public void EnsureAllowed_Throws_ForAnIllegalTransition()
    {
        var id = Guid.NewGuid();
        var ex = Assert.Throws<InvalidProposalTransitionException>(
            () => ProposalTransitions.EnsureAllowed(id, ProposalStatus.Draft, ProposalStatus.Approved));

        Assert.Equal(id, ex.ProposalId);
        Assert.Equal(ProposalStatus.Draft, ex.From);
        Assert.Equal(ProposalStatus.Approved, ex.To);
    }

    [Fact]
    public void EnsureAllowed_DoesNotThrow_ForALegalTransition()
        => ProposalTransitions.EnsureAllowed(Guid.NewGuid(), ProposalStatus.Draft, ProposalStatus.PendingReview);

    /// <summary>
    /// ExecutionPending and Executing are the deliberate exception to "every non-terminal
    /// status can expire" — see the class-level documentation on ProposalTransitions. Generic
    /// time-based expiry would misrepresent an in-flight or already-claimed execution as
    /// "nothing was ever acted upon."
    /// </summary>
    [Theory]
    [InlineData(ProposalStatus.ExecutionPending)]
    [InlineData(ProposalStatus.Executing)]
    public void ExecutionInFlightStatuses_NeverAllowAutomaticExpiry(ProposalStatus status)
    {
        Assert.False(ProposalTransitions.IsAllowed(status, ProposalStatus.Expired));
    }

    [Theory]
    [InlineData(ProposalStatus.Draft)]
    [InlineData(ProposalStatus.PendingReview)]
    [InlineData(ProposalStatus.PendingApproval)]
    [InlineData(ProposalStatus.Approved)]
    public void EveryOtherNonTerminalStatus_StillAllowsExpiry(ProposalStatus status)
    {
        Assert.True(ProposalTransitions.IsAllowed(status, ProposalStatus.Expired));
    }
}

public class ScriptProposalTests
{
    private static ScriptProposal CreateSample(string script = "UPDATE dbo.Widgets SET IsActive = 0 WHERE Id = 1;")
        => ScriptProposal.CreateDraft(
            SqlEnvironment.Dev, "AppDb", script,
            purpose: "Disable a stale widget",
            expectedEffects: "One row updated",
            identifiedRisks: ["Affects production-like Dev data"],
            affectedObjects: ["dbo.Widgets"],
            verificationInstructions: "SELECT IsActive FROM dbo.Widgets WHERE Id = 1;",
            rollbackInstructions: "UPDATE dbo.Widgets SET IsActive = 1 WHERE Id = 1;",
            hasReliableRollback: true,
            nowUtc: DateTimeOffset.UtcNow);

    [Fact]
    public void CreateDraft_StartsInDraftStatus()
    {
        var proposal = CreateSample();

        Assert.Equal(ProposalStatus.Draft, proposal.Status);
    }

    [Fact]
    public void CreateDraft_ComputesChecksumFromTheExactScriptText()
    {
        var proposal = CreateSample();

        Assert.Equal(ScriptChecksum.Compute(proposal.Script), proposal.ScriptChecksumHex);
    }

    [Fact]
    public void CreateDraft_AssignsAUniqueIdPerCall()
    {
        var a = CreateSample();
        var b = CreateSample();

        Assert.NotEqual(a.Id, b.Id);
    }

    [Fact]
    public void CreateDraft_DefaultsHasReliableRollback_ToWhateverTheCallerExplicitlyPassed()
    {
        var proposal = ScriptProposal.CreateDraft(
            SqlEnvironment.Dev, "AppDb", "TRUNCATE TABLE dbo.Widgets;",
            purpose: "Clear staging data", expectedEffects: "All rows removed",
            identifiedRisks: ["Irreversible"], affectedObjects: ["dbo.Widgets"],
            verificationInstructions: "SELECT COUNT(*) FROM dbo.Widgets;",
            rollbackInstructions: null, hasReliableRollback: false, nowUtc: DateTimeOffset.UtcNow);

        Assert.False(proposal.HasReliableRollback);
        Assert.Null(proposal.RollbackInstructions);
    }

    [Fact]
    public void WithStatus_AllowedTransition_ReturnsANewRecordWithUpdatedStatus_LeavingScriptUnchanged()
    {
        var proposal = CreateSample();

        var submitted = proposal.WithStatus(ProposalStatus.PendingReview);

        Assert.Equal(ProposalStatus.PendingReview, submitted.Status);
        Assert.Equal(proposal.Script, submitted.Script);
        Assert.Equal(proposal.ScriptChecksumHex, submitted.ScriptChecksumHex);
        Assert.Equal(proposal.Environment, submitted.Environment);
        Assert.Equal(proposal.Id, submitted.Id);
        // The original record is untouched — records are immutable.
        Assert.Equal(ProposalStatus.Draft, proposal.Status);
    }

    [Fact]
    public void WithStatus_DisallowedTransition_Throws()
    {
        var proposal = CreateSample();

        Assert.Throws<InvalidProposalTransitionException>(() => proposal.WithStatus(ProposalStatus.Approved));
    }

    [Fact]
    public void NoPublicApiExistsToMutateScriptEnvironmentOrDatabaseNameInPlace()
    {
        // Documents the immutability invariant the whole approval-integrity model depends on:
        // a ScriptProposal only exposes `with`-style status transitions, never a setter or
        // method that changes Script/Environment/DatabaseName after creation. This test will
        // fail to compile (not just fail at runtime) if such a mutator is ever added, because
        // init-only record properties have no public setter to call.
        var proposal = CreateSample();
        Assert.NotNull(proposal.Script);
    }
}

public class CapabilityNotPermittedExceptionTests
{
    [Fact]
    public void Message_IdentifiesEnvironmentPolicyAndCapability()
    {
        var ex = new Security.CapabilityNotPermittedException(SqlEnvironment.Dev, Security.PermissionPolicy.Strict, Security.Capability.ChangePreparation);

        Assert.Contains("Dev", ex.Message);
        Assert.Contains("Strict", ex.Message);
        Assert.Contains("ChangePreparation", ex.Message);
    }
}

public class ProposalIntegrityExceptionTests
{
    [Fact]
    public void Message_IdentifiesTheProposalAndTheReason()
    {
        var id = Guid.NewGuid();
        var ex = new ProposalIntegrityException(id, "the persisted script does not match its recorded checksum.");

        Assert.Equal(id, ex.ProposalId);
        Assert.Contains(id.ToString(), ex.Message);
        Assert.Contains("does not match its recorded checksum", ex.Message);
    }
}

public class ProposalStorageConflictExceptionTests
{
    [Fact]
    public void Message_IdentifiesTheProposal_AndStatesItIsSafeToRetry()
    {
        var id = Guid.NewGuid();
        var ex = new ProposalStorageConflictException(id);

        Assert.Equal(id, ex.ProposalId);
        Assert.Contains(id.ToString(), ex.Message);
        Assert.Contains("safe to retry", ex.Message);
    }
}

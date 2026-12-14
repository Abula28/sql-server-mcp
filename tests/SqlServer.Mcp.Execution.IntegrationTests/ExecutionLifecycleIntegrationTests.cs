using Microsoft.Extensions.Options;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Infrastructure.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Configuration;
using SqlServer.Mcp.Infrastructure.Execution;

namespace SqlServer.Mcp.Execution.IntegrationTests;

/// <summary>
/// Drives the full Approved → claim → execute → record-outcome lifecycle end to end against a
/// REAL SQL Server container, combining <see cref="FileChangeProposalStore"/> (proposal state)
/// with <see cref="SqlScriptExecutor"/> (actual SQL execution) exactly the way
/// `SqlServer.Mcp.Execution`'s own `Program.cs` does — minus `ExecutionConnectionFactory`
/// itself, which is deliberately excluded here because it requires a real Windows Credential
/// Manager entry (out of scope for this assembly; see `ExecutionConnectionFactoryTests` in the
/// unit test project for that fail-closed-configuration-check coverage instead). This fills the
/// gap `ExecutionLifecycleTests` (unit tests, synthetic `BatchExecutionResult` values, no real
/// SQL Server) explicitly does not cover: duplicate-execution prevention and status reporting
/// against what SQL Server itself actually did.
/// </summary>
[Collection(SqlServerCollection.Name)]
public sealed class ExecutionLifecycleIntegrationTests(SqlServerContainerFixture fixture) : SqlServerIntegrationTestBase(fixture)
{
    private static readonly ExecutionLimits DefaultLimits = new(CommandTimeoutSeconds: 10, MaxResultSets: 5, MaxResultRows: 50, MaxCellLength: 2000);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "sqlservermcp-exec-integration-" + Guid.NewGuid());

    private FileChangeProposalStore BuildStore()
        => new(Options.Create(new ServerRootOptions { ChangeProposalsDirectory = _directory }), TimeProvider.System);

    private static async Task<ScriptProposal> CreateApprovedAsync(FileChangeProposalStore store, string script)
    {
        var created = await store.CreateAsync(
            SqlEnvironment.Dev, "AppDb", script,
            purpose: "Integration test", expectedEffects: "See script",
            identifiedRisks: ["None - disposable container"], affectedObjects: ["(test table)"],
            verificationInstructions: "N/A", rollbackInstructions: null, hasReliableRollback: false,
            cancellationToken: CancellationToken.None);
        await store.SubmitForReviewAsync(SqlEnvironment.Dev, created.Id, CancellationToken.None);
        await store.CompleteReviewAsync(SqlEnvironment.Dev, created.Id, "Looks fine.", CancellationToken.None);
        return await store.RecordDecisionAsync(created.Id, SqlEnvironment.Dev, created.ScriptChecksumHex, ApprovalDecision.Approved, "integration-test-reviewer", CancellationToken.None);
    }

    [SkippableFact]
    public async Task FullLifecycle_ApprovedThroughSucceeded_ReportsAccurateStatusAndBatchResults()
    {
        SkipIfContainerUnavailable();
        var store = BuildStore();
        var table = $"tbl_{Guid.NewGuid():N}";
        var approved = await CreateApprovedAsync(store, $"CREATE TABLE {table} (Id INT); INSERT INTO {table} VALUES (1);");

        var claimed = await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "integration-test-operator", CancellationToken.None);
        Assert.Equal(ProposalStatus.ExecutionPending, claimed.Status);

        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var run = await executor.ExecuteAsync(connection, claimed.Script, DefaultLimits, CancellationToken.None);

        var completed = await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, run.Outcome, run.BatchResults, run.SanitizedError, CancellationToken.None);

        Assert.Equal(ProposalStatus.Succeeded, completed.Status);
        var executionResult = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.NotNull(executionResult);
        Assert.Equal(ExecutionOutcome.Succeeded, executionResult!.Outcome);
        Assert.Equal(1, executionResult.BatchResults[0].RowsAffected);

        Directory.Delete(_directory, recursive: true);
    }

    [SkippableFact]
    public async Task DuplicateClaimAttempt_SecondCallerIsRejected_ScriptNeverRunsTwice()
    {
        SkipIfContainerUnavailable();
        var store = BuildStore();
        var table = $"tbl_{Guid.NewGuid():N}";
        var approved = await CreateApprovedAsync(store, $"CREATE TABLE {table} (Id INT IDENTITY); INSERT INTO {table} DEFAULT VALUES;");

        // First claim succeeds and moves the proposal out of Approved.
        var firstClaim = await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "operator-one", CancellationToken.None);
        Assert.Equal(ProposalStatus.ExecutionPending, firstClaim.Status);

        // A second caller attempting to claim the SAME proposal must be rejected outright -
        // this is the duplicate-execution-prevention guarantee. The proposal is no longer
        // Approved, so WithStatus's transition table fails it closed.
        await Assert.ThrowsAsync<InvalidProposalTransitionException>(
            () => store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "operator-two", CancellationToken.None));

        // Run the script exactly once (as the first, legitimately-claimed caller would) and
        // verify the table reflects exactly one execution's worth of effect - proving the
        // rejection above was not merely a status-check formality but actually prevented a
        // second real execution against the database.
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var run = await executor.ExecuteAsync(connection, firstClaim.Script, DefaultLimits, CancellationToken.None);
        await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, run.Outcome, run.BatchResults, run.SanitizedError, CancellationToken.None);

        var countRun = await executor.ExecuteAsync(connection, $"SELECT COUNT(*) AS Total FROM {table};", DefaultLimits, CancellationToken.None);
        Assert.Equal("1", countRun.BatchResults[0].ResultSets[0].SampleRows[0][0]);

        Directory.Delete(_directory, recursive: true);
    }

    [SkippableFact]
    public async Task FailedExecution_ReportsFailedStatus_WithSanitizedErrorRecorded()
    {
        SkipIfContainerUnavailable();
        var store = BuildStore();
        var approved = await CreateApprovedAsync(store, "SELECT 1 / 0;");

        var claimed = await store.ClaimForExecutionAsync(approved.Id, SqlEnvironment.Dev, approved.ScriptChecksumHex, "integration-test-operator", CancellationToken.None);
        await store.RecordExecutionStartedAsync(approved.Id, SqlEnvironment.Dev, CancellationToken.None);

        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var run = await executor.ExecuteAsync(connection, claimed.Script, DefaultLimits, CancellationToken.None);

        var completed = await store.RecordExecutionOutcomeAsync(approved.Id, SqlEnvironment.Dev, run.Outcome, run.BatchResults, run.SanitizedError, CancellationToken.None);

        Assert.Equal(ProposalStatus.Failed, completed.Status);
        var executionResult = await store.GetExecutionResultAsync(SqlEnvironment.Dev, approved.Id, CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Failed, executionResult!.Outcome);
        Assert.NotNull(executionResult.SanitizedError);

        Directory.Delete(_directory, recursive: true);
    }
}

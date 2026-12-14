using Microsoft.Data.SqlClient;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Execution;

namespace SqlServer.Mcp.Execution.IntegrationTests;

/// <summary>
/// REAL SQL Server integration tests for <see cref="SqlScriptExecutor"/> — every test in this
/// class runs actual SQL against a disposable Testcontainers-managed SQL Server instance, never
/// a mock, a fake, or a company database (see <see cref="SqlServerContainerFixture"/> for the
/// container lifecycle and the Docker-unavailable skip mechanism). This is deliberately a
/// SEPARATE assembly from `tests/SqlServer.Mcp.Infrastructure.Tests` (which is unit tests only,
/// fast, and never requires Docker) — see docs/LIMITATIONS.md "SQL Server integration testing
/// requires Docker" for why the two are not merged.
/// </summary>
[Collection(SqlServerCollection.Name)]
public sealed class SqlScriptExecutorIntegrationTests(SqlServerContainerFixture fixture) : SqlServerIntegrationTestBase(fixture)
{
    private static readonly ExecutionLimits DefaultLimits = new(CommandTimeoutSeconds: 10, MaxResultSets: 5, MaxResultRows: 50, MaxCellLength: 2000);

    private static string UniqueName(string prefix) => $"{prefix}_{Guid.NewGuid():N}";

    [SkippableFact]
    public async Task SelectStatement_ReturnsRowsAndColumns()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();

        var run = await executor.ExecuteAsync(connection, "SELECT 1 AS Id, 'hello' AS Greeting;", DefaultLimits, CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Succeeded, run.Outcome);
        var batch = Assert.Single(run.BatchResults);
        Assert.True(batch.Succeeded);
        var resultSet = Assert.Single(batch.ResultSets);
        Assert.Equal(["Id", "Greeting"], resultSet.ColumnNames);
        var row = Assert.Single(resultSet.SampleRows);
        Assert.Equal("1", row[0]);
        Assert.Equal("hello", row[1]);
    }

    [SkippableFact]
    public async Task MultipleResultSets_CapturesEachSetUpToTheConfiguredLimit()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();

        var run = await executor.ExecuteAsync(
            connection,
            "SELECT 1 AS A; SELECT 'x' AS B, 'y' AS C; SELECT 9 AS D;",
            DefaultLimits,
            CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Succeeded, run.Outcome);
        var batch = Assert.Single(run.BatchResults);
        Assert.Equal(3, batch.ResultSetCount);
        Assert.Equal(3, batch.ResultSets.Count);
        Assert.False(batch.ResultDataTruncated);
        Assert.Equal(["A"], batch.ResultSets[0].ColumnNames);
        Assert.Equal(["B", "C"], batch.ResultSets[1].ColumnNames);
        Assert.Equal(["D"], batch.ResultSets[2].ColumnNames);
    }

    [SkippableFact]
    public async Task MultipleResultSets_BeyondMaxResultSets_ReportsTrueCountAndFlagsTruncation()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var limits = DefaultLimits with { MaxResultSets = 1 };

        var run = await executor.ExecuteAsync(connection, "SELECT 1 AS A; SELECT 2 AS B; SELECT 3 AS C;", limits, CancellationToken.None);

        var batch = Assert.Single(run.BatchResults);
        Assert.Equal(3, batch.ResultSetCount);
        Assert.Single(batch.ResultSets);
        Assert.True(batch.ResultDataTruncated);
    }

    [SkippableFact]
    public async Task InsertUpdateDelete_ReportsRowsAffectedForEach()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var table = UniqueName("tbl");

        var create = await executor.ExecuteAsync(connection, $"CREATE TABLE {table} (Id INT PRIMARY KEY, Name NVARCHAR(50));", DefaultLimits, CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Succeeded, create.Outcome);

        var insert = await executor.ExecuteAsync(connection, $"INSERT INTO {table} (Id, Name) VALUES (1, 'a'), (2, 'b');", DefaultLimits, CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Succeeded, insert.Outcome);
        Assert.Equal(2, Assert.Single(insert.BatchResults).RowsAffected);

        var update = await executor.ExecuteAsync(connection, $"UPDATE {table} SET Name = 'z' WHERE Id = 1;", DefaultLimits, CancellationToken.None);
        Assert.Equal(1, Assert.Single(update.BatchResults).RowsAffected);

        var delete = await executor.ExecuteAsync(connection, $"DELETE FROM {table} WHERE Id = 2;", DefaultLimits, CancellationToken.None);
        Assert.Equal(1, Assert.Single(delete.BatchResults).RowsAffected);
    }

    [SkippableFact]
    public async Task CreateAndAlterTable_SucceedsAndIsVisibleAfterward()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var table = UniqueName("tbl");

        var create = await executor.ExecuteAsync(connection, $"CREATE TABLE {table} (Id INT);", DefaultLimits, CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Succeeded, create.Outcome);

        var alter = await executor.ExecuteAsync(connection, $"ALTER TABLE {table} ADD Name NVARCHAR(50) NULL;", DefaultLimits, CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Succeeded, alter.Outcome);

        var verify = await executor.ExecuteAsync(
            connection,
            $"SELECT COUNT(*) AS ColumnCount FROM sys.columns WHERE object_id = OBJECT_ID('{table}');",
            DefaultLimits,
            CancellationToken.None);
        Assert.Equal("2", Assert.Single(Assert.Single(verify.BatchResults).ResultSets).SampleRows[0][0]);
    }

    [SkippableFact]
    public async Task StoredProcedureExecution_ReturnsItsResultSet()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var procedure = UniqueName("proc");

        var createProc = await executor.ExecuteAsync(
            connection,
            $"CREATE PROCEDURE {procedure} AS BEGIN SELECT 42 AS Answer; END;",
            DefaultLimits,
            CancellationToken.None);
        Assert.Equal(ExecutionOutcome.Succeeded, createProc.Outcome);

        var call = await executor.ExecuteAsync(connection, $"EXEC {procedure};", DefaultLimits, CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Succeeded, call.Outcome);
        var resultSet = Assert.Single(Assert.Single(call.BatchResults).ResultSets);
        Assert.Equal("42", resultSet.SampleRows[0][0]);
    }

    [SkippableFact]
    public async Task MultiStatementScript_RunsAsOneBatchInOrder()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var table = UniqueName("tbl");

        var script = $"""
            CREATE TABLE {table} (Id INT);
            INSERT INTO {table} VALUES (1);
            INSERT INTO {table} VALUES (2);
            SELECT COUNT(*) AS Total FROM {table};
            """;

        var run = await executor.ExecuteAsync(connection, script, DefaultLimits, CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Succeeded, run.Outcome);
        var batch = Assert.Single(run.BatchResults);
        var resultSet = Assert.Single(batch.ResultSets);
        Assert.Equal("2", resultSet.SampleRows[0][0]);
    }

    [SkippableFact]
    public async Task GoSeparatedBatches_RunsEachBatchIndependently()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var table = UniqueName("tbl");

        var script = $"""
            CREATE TABLE {table} (Id INT);
            GO
            INSERT INTO {table} VALUES (1);
            GO
            SELECT COUNT(*) AS Total FROM {table};
            GO
            """;

        var run = await executor.ExecuteAsync(connection, script, DefaultLimits, CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Succeeded, run.Outcome);
        Assert.Equal(3, run.BatchResults.Count);
        Assert.Equal(0, run.BatchResults[0].BatchIndex);
        Assert.Equal(2, run.BatchResults[2].BatchIndex);
        var finalResultSet = Assert.Single(run.BatchResults[2].ResultSets);
        Assert.Equal("1", finalResultSet.SampleRows[0][0]);
    }

    [SkippableFact]
    public async Task ExplicitTransactionCommit_PersistsAcrossConnections()
    {
        SkipIfContainerUnavailable();
        var table = UniqueName("tbl");
        await using (var connection = await Fixture.OpenConnectionAsync())
        {
            var executor = new SqlScriptExecutor();
            var script = $"""
                CREATE TABLE {table} (Id INT);
                BEGIN TRAN;
                INSERT INTO {table} VALUES (1);
                COMMIT;
                """;
            var run = await executor.ExecuteAsync(connection, script, DefaultLimits, CancellationToken.None);
            Assert.Equal(ExecutionOutcome.Succeeded, run.Outcome);
        }

        await using var verifyConnection = await Fixture.OpenConnectionAsync();
        var verifyExecutor = new SqlScriptExecutor();
        var verifyRun = await verifyExecutor.ExecuteAsync(verifyConnection, $"SELECT COUNT(*) AS Total FROM {table};", DefaultLimits, CancellationToken.None);
        Assert.Equal("1", Assert.Single(Assert.Single(verifyRun.BatchResults).ResultSets).SampleRows[0][0]);
    }

    [SkippableFact]
    public async Task ExplicitTransactionRollback_LeavesNoEffect()
    {
        SkipIfContainerUnavailable();
        var table = UniqueName("tbl");
        await using (var connection = await Fixture.OpenConnectionAsync())
        {
            var executor = new SqlScriptExecutor();
            var script = $"""
                CREATE TABLE {table} (Id INT);
                BEGIN TRAN;
                INSERT INTO {table} VALUES (1);
                ROLLBACK;
                """;
            var run = await executor.ExecuteAsync(connection, script, DefaultLimits, CancellationToken.None);
            Assert.Equal(ExecutionOutcome.Succeeded, run.Outcome);
        }

        await using var verifyConnection = await Fixture.OpenConnectionAsync();
        var verifyExecutor = new SqlScriptExecutor();
        var verifyRun = await verifyExecutor.ExecuteAsync(verifyConnection, $"SELECT COUNT(*) AS Total FROM {table};", DefaultLimits, CancellationToken.None);
        Assert.Equal("0", Assert.Single(Assert.Single(verifyRun.BatchResults).ResultSets).SampleRows[0][0]);
    }

    [SkippableFact]
    public async Task SqlError_ClassifiedAsFailed_WithSanitizedMessage()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();

        var run = await executor.ExecuteAsync(connection, "SELECT 1 / 0;", DefaultLimits, CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Failed, run.Outcome);
        Assert.NotNull(run.SanitizedError);
        Assert.DoesNotContain("Password", run.SanitizedError, StringComparison.OrdinalIgnoreCase);
        var batch = Assert.Single(run.BatchResults);
        Assert.False(batch.Succeeded);
    }

    [SkippableFact]
    public async Task PartialExecution_EarlierBatchesSucceed_LaterBatchFails_StopsThere()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var table = UniqueName("tbl");

        var script = $"""
            CREATE TABLE {table} (Id INT);
            GO
            INSERT INTO {table} VALUES (1);
            GO
            SELECT 1 / 0;
            GO
            INSERT INTO {table} VALUES (2);
            GO
            """;

        var run = await executor.ExecuteAsync(connection, script, DefaultLimits, CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Failed, run.Outcome);
        // Only the first 3 batches were attempted (create, insert, failing select) — the 4th
        // batch (which would have inserted Id=2) never ran, proving partial execution stops
        // exactly at the failing batch rather than continuing or rolling back earlier batches.
        Assert.Equal(3, run.BatchResults.Count);

        var verifyRun = await executor.ExecuteAsync(connection, $"SELECT COUNT(*) AS Total FROM {table};", DefaultLimits, CancellationToken.None);
        Assert.Equal("1", Assert.Single(Assert.Single(verifyRun.BatchResults).ResultSets).SampleRows[0][0]);
    }

    [SkippableFact]
    public async Task Timeout_ClassifiedAsUnknown_NeverGuessedAsSucceededOrFailed()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        var limits = DefaultLimits with { CommandTimeoutSeconds = 1 };

        var run = await executor.ExecuteAsync(connection, "WAITFOR DELAY '00:00:05';", limits, CancellationToken.None);

        Assert.Equal(ExecutionOutcome.Unknown, run.Outcome);
        Assert.Contains("unknown", run.SanitizedError, StringComparison.OrdinalIgnoreCase);
    }

    [SkippableFact]
    public async Task Cancellation_ClassifiedAsUnknown_NeverGuessedAsSucceededOrFailed()
    {
        SkipIfContainerUnavailable();
        await using var connection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));

        var run = await executor.ExecuteAsync(connection, "WAITFOR DELAY '00:00:05';", DefaultLimits, cts.Token);

        Assert.Equal(ExecutionOutcome.Unknown, run.Outcome);
    }

    [SkippableFact]
    public async Task ConnectionInterruption_ServerSideKill_NeverClassifiedAsSucceeded()
    {
        SkipIfContainerUnavailable();
        await using var victimConnection = await Fixture.OpenConnectionAsync();
        var executor = new SqlScriptExecutor();

        int spid;
        await using (var spidCommand = victimConnection.CreateCommand())
        {
            spidCommand.CommandText = "SELECT @@SPID;";
            spid = (short)(await spidCommand.ExecuteScalarAsync())!;
        }

        await using var killerConnection = await Fixture.OpenConnectionAsync();
        var killTask = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromMilliseconds(800));
            await using var killCommand = killerConnection.CreateCommand();
            killCommand.CommandText = $"KILL {spid};";
            try
            {
                await killCommand.ExecuteNonQueryAsync();
            }
            catch
            {
                // KILL on a session running a long WAITFOR can itself race with the victim
                // connection tearing down; either outcome is fine, the assertion below is what
                // actually matters for this test.
            }
        });

        var run = await executor.ExecuteAsync(victimConnection, "WAITFOR DELAY '00:00:10';", DefaultLimits with { CommandTimeoutSeconds = 30 }, CancellationToken.None);
        await killTask;

        // A server-initiated KILL can surface to the client either as a definite SqlException
        // (SQL Server itself reporting the session was killed, classified Failed) or as a raw
        // connection-level interruption (classified Unknown) — which one depends on exact
        // timing this test does not control. The one outcome that must NEVER happen, and the
        // one this test actually verifies, is the interrupted execution being reported as a
        // confident Succeeded.
        Assert.NotEqual(ExecutionOutcome.Succeeded, run.Outcome);
    }
}

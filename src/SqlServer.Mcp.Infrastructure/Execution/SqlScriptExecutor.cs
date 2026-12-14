using System.Diagnostics;
using Microsoft.Data.SqlClient;
using SqlServer.Mcp.Core.ChangeManagement;

namespace SqlServer.Mcp.Infrastructure.Execution;

/// <summary>
/// Limits applied uniformly to every batch of an authorized execution run — see
/// `SqlServer.Mcp.Infrastructure.Configuration.ServerRootOptions`'s <c>MaxExecution*</c>
/// settings, the configuration source these are built from.
/// </summary>
public sealed record ExecutionLimits(int CommandTimeoutSeconds, int MaxResultSets, int MaxResultRows, int MaxCellLength);

/// <summary>The full outcome of running every batch of one approved script, up to and
/// including the point (if any) where a batch failed or was interrupted.</summary>
public sealed record ScriptExecutionRun(ExecutionOutcome Outcome, IReadOnlyList<BatchExecutionResult> BatchResults, string? SanitizedError);

/// <summary>
/// Runs a complete, already-approved SQL script against an already-open connection, batch by
/// batch, without ever special-casing a particular statement type — see
/// `docs/SECURITY.md` "SQL execution semantics" for the full design rationale. This class has
/// NO knowledge of proposals, approvals, or the file-based store; it only knows how to run SQL
/// text and report what happened, which keeps it trivially unit-testable (against a mocked/fake
/// connection-shaped dependency) without a real SQL Server, and keeps the proposal-lifecycle
/// logic in <c>FileChangeProposalStore</c> completely independent of ADO.NET specifics.
///
/// <b>Batch splitting</b> is delegated to <see cref="SqlBatchSplitter"/> — see that class for
/// the exact rules (bare <c>GO</c> only; the repeat-count form <c>GO 3</c> is not supported and
/// is instead passed through as literal, invalid SQL text that SQL Server itself will reject).
/// It is pulled out into its own pure, DB-free class specifically so it can be unit tested
/// directly — everything else in this class requires a real ADO.NET connection.
///
/// <b>Failure classification.</b> A <see cref="SqlException"/> is a definite response FROM SQL
/// Server — the batch did not succeed, and execution stops there, classified as
/// <see cref="ExecutionOutcome.Failed"/>. Anything else (cancellation, timeout, a broken
/// connection) is ambiguous — SQL Server's own transactional handling of an interrupted
/// connection is not observable from the client side — and is classified as
/// <see cref="ExecutionOutcome.Unknown"/>, never guessed as either success or failure.
///
/// <b>No automatic transaction wrapping.</b> This class never wraps the script, or any batch
/// of it, in an ambient transaction the script didn't itself request. If the approved script
/// contains its own <c>BEGIN TRAN</c>/<c>COMMIT</c>/<c>ROLLBACK</c>, that is executed exactly as
/// written; if it does not, a failure partway through leaves exactly whatever partial effects
/// the already-completed batches had — this class never assumes a script can be safely wrapped
/// or rolled back as a unit.
///
/// <b>Multiple result sets per batch.</b> Up to <see cref="ExecutionLimits.MaxResultSets"/>
/// result sets per batch are sampled with actual row data (each individually bounded by
/// <see cref="ExecutionLimits.MaxResultRows"/>/<see cref="ExecutionLimits.MaxCellLength"/>) —
/// every result set is still fully consumed regardless of this limit, so later batches and the
/// final <c>RowsAffected</c> count remain accurate even when a batch produces more sets than
/// <c>MaxResultSets</c> allows capturing. <see cref="BatchExecutionResult.ResultSetCount"/>
/// always reports the TRUE number of result sets the batch produced, even when some were not
/// captured.
/// </summary>
public sealed class SqlScriptExecutor : ISqlScriptExecutor
{
    public async Task<ScriptExecutionRun> ExecuteAsync(SqlConnection connection, string script, ExecutionLimits limits, CancellationToken cancellationToken)
    {
        var batches = SqlBatchSplitter.Split(script);
        var results = new List<BatchExecutionResult>();

        for (var i = 0; i < batches.Count; i++)
        {
            var stopwatch = Stopwatch.StartNew();
            try
            {
                var batchResult = await RunBatchAsync(connection, batches[i], i, limits, cancellationToken).ConfigureAwait(false);
                results.Add(batchResult with { Duration = stopwatch.Elapsed });
            }
            catch (SqlException ex)
            {
                results.Add(FailedBatch(i, stopwatch.Elapsed));
                return new ScriptExecutionRun(ExecutionOutcome.Failed, results, SanitizeSqlException(ex));
            }
            catch (OperationCanceledException)
            {
                results.Add(FailedBatch(i, stopwatch.Elapsed));
                return new ScriptExecutionRun(ExecutionOutcome.Unknown, results,
                    "Execution was cancelled or exceeded its configured timeout. SQL Server's handling of any statement already in flight is not observable from this client — treat the outcome as unknown and verify directly against the target database.");
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException)
            {
                // Connection-level interruption (broken pipe, unexpected close, etc.) — not a
                // definite SQL Server response, so this is ambiguous, never a confident guess.
                results.Add(FailedBatch(i, stopwatch.Elapsed));
                return new ScriptExecutionRun(ExecutionOutcome.Unknown, results,
                    "The connection was interrupted during execution. SQL Server's handling of any statement already in flight is not observable from this client — treat the outcome as unknown and verify directly against the target database.");
            }
        }

        return new ScriptExecutionRun(ExecutionOutcome.Succeeded, results, null);
    }

    private static async Task<BatchExecutionResult> RunBatchAsync(SqlConnection connection, string batchSql, int index, ExecutionLimits limits, CancellationToken cancellationToken)
    {
        using var command = connection.CreateCommand();
        command.CommandText = batchSql;
        command.CommandTimeout = limits.CommandTimeoutSeconds;

        var resultSets = new List<ResultSetSample>();
        var resultSetCount = 0;
        var anySetOmitted = false;

        await using (var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
        {
            do
            {
                resultSetCount++;
                var withinCapturedSetLimit = resultSetCount <= limits.MaxResultSets;

                var columnNames = new List<string>();
                if (withinCapturedSetLimit)
                {
                    for (var c = 0; c < reader.FieldCount; c++)
                    {
                        columnNames.Add(reader.GetName(c));
                    }
                }

                var sampleRows = new List<IReadOnlyList<string?>>();
                var setTruncated = false;
                var rowIndexInSet = 0;
                while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    rowIndexInSet++;
                    if (withinCapturedSetLimit && rowIndexInSet <= limits.MaxResultRows)
                    {
                        var row = new string?[reader.FieldCount];
                        for (var c = 0; c < reader.FieldCount; c++)
                        {
                            row[c] = StringifyCell(reader, c, limits.MaxCellLength);
                        }

                        sampleRows.Add(row);
                    }
                    else if (withinCapturedSetLimit)
                    {
                        setTruncated = true;
                    }
                }

                if (withinCapturedSetLimit)
                {
                    resultSets.Add(new ResultSetSample(columnNames, sampleRows, setTruncated));
                }
                else
                {
                    anySetOmitted = true;
                }
            }
            while (await reader.NextResultAsync(cancellationToken).ConfigureAwait(false));

            var rowsAffected = reader.RecordsAffected;
            var truncated = anySetOmitted || resultSets.Any(s => s.Truncated);
            return new BatchExecutionResult(
                index,
                rowsAffected >= 0 ? rowsAffected : null,
                resultSetCount,
                resultSets,
                truncated,
                TimeSpan.Zero, // overwritten by the caller with the real elapsed time
                Succeeded: true);
        }
    }

    private static string? StringifyCell(SqlDataReader reader, int ordinal, int maxLength)
    {
        if (reader.IsDBNull(ordinal))
        {
            return null;
        }

        var value = reader.GetValue(ordinal)?.ToString() ?? string.Empty;
        return value.Length > maxLength ? value[..maxLength] + "…" : value;
    }

    private static BatchExecutionResult FailedBatch(int index, TimeSpan duration)
        => new(index, null, 0, [], false, duration, Succeeded: false);

    /// <summary>
    /// Mirrors the sanitization every other tool in this project already applies to a
    /// <see cref="SqlException"/> — category plus a safe error number/message shape, never the
    /// raw exception text (which can occasionally echo back parameter values).
    /// </summary>
    private static string SanitizeSqlException(SqlException ex)
        => $"SQL Server error {ex.Number} (state {ex.State}, class {ex.Class}).";
}

public interface ISqlScriptExecutor
{
    Task<ScriptExecutionRun> ExecuteAsync(SqlConnection connection, string script, ExecutionLimits limits, CancellationToken cancellationToken);
}

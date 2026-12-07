using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;
using SqlServer.ReadOnly.Core.Repositories;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

public interface IProcedureComparer
{
    Task<ProcedureComparisonResult> CompareAsync(string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken);
}

/// <summary>
/// Compares a stored procedure's definition between Dev and Preprod. Read-only: it never
/// writes, synchronizes, or modifies either environment — it only reports what differs so a
/// human can decide what, if anything, to do about it.
/// </summary>
public sealed class ProcedureComparer(IMetadataRepository repository) : IProcedureComparer
{
    public async Task<ProcedureComparisonResult> CompareAsync(string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken)
    {
        var devTask = repository.GetProcedureAsync(SqlEnvironment.Dev, schema, name, maxDefinitionLength, cancellationToken);
        var preprodTask = repository.GetProcedureAsync(SqlEnvironment.Preprod, schema, name, maxDefinitionLength, cancellationToken);
        await Task.WhenAll(devTask, preprodTask).ConfigureAwait(false);

        var dev = devTask.Result;
        var preprod = preprodTask.Result;

        var differs = dev is not null && preprod is not null && dev.DefinitionHash != preprod.DefinitionHash;
        var diffLines = differs ? ComputeBoundedDiff(dev!.Definition, preprod!.Definition) : [];

        return new ProcedureComparisonResult(
            schema,
            name,
            dev is not null,
            preprod is not null,
            dev?.DefinitionHash,
            preprod?.DefinitionHash,
            dev?.ModifiedUtc,
            preprod?.ModifiedUtc,
            dev is null || preprod is null || differs,
            diffLines);
    }

    private static List<string> ComputeBoundedDiff(string? devText, string? preprodText)
    {
        var devLines = (devText ?? string.Empty).Split('\n');
        var preprodLines = (preprodText ?? string.Empty).Split('\n');
        var max = Math.Max(devLines.Length, preprodLines.Length);
        var diff = new List<string>();

        for (var i = 0; i < max && diff.Count < Validation.MaxDiffLines; i++)
        {
            var devLine = i < devLines.Length ? devLines[i] : null;
            var preprodLine = i < preprodLines.Length ? preprodLines[i] : null;
            if (devLine != preprodLine)
            {
                diff.Add($"L{i + 1}: DEV='{devLine}' PREPROD='{preprodLine}'");
            }
        }

        return diff;
    }
}

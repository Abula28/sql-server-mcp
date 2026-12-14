using System.Text;
using System.Text.RegularExpressions;

namespace SqlServer.Mcp.Infrastructure.Execution;

/// <summary>
/// Splits a complete SQL script into batches on <c>GO</c> separator lines — pure text
/// processing, no ADO.NET, no database connection, which is exactly why this is its own class:
/// it is the one piece of <see cref="SqlScriptExecutor"/>'s logic that can be directly unit
/// tested without a real SQL Server (see `docs/LIMITATIONS.md` "SQL execution testing boundary"
/// for what is and is not covered by this project's automated test suite).
///
/// A line that, after trimming, is exactly <c>GO</c> (case-insensitive) is a separator. The
/// sqlcmd/SSMS repeat-count form (<c>GO 3</c>) is deliberately NOT recognized — such a line is
/// treated as literal SQL text and passed through, which SQL Server will then reject as invalid
/// syntax. This is a known, documented limitation, not a silent mis-execution: a script relying
/// on repeat-count batches will fail loudly (a SQL syntax error), never silently run 3 times or
/// silently run once instead.
/// </summary>
public static class SqlBatchSplitter
{
    private static readonly Regex GoSeparator = new(@"^GO\s*$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static IReadOnlyList<string> Split(string script)
    {
        var lines = script.Replace("\r\n", "\n").Split('\n');
        var batches = new List<string>();
        var current = new StringBuilder();

        foreach (var line in lines)
        {
            if (GoSeparator.IsMatch(line.Trim()))
            {
                var text = current.ToString();
                if (!string.IsNullOrWhiteSpace(text))
                {
                    batches.Add(text);
                }

                current.Clear();
            }
            else
            {
                current.AppendLine(line);
            }
        }

        var last = current.ToString();
        if (!string.IsNullOrWhiteSpace(last))
        {
            batches.Add(last);
        }

        return batches;
    }
}

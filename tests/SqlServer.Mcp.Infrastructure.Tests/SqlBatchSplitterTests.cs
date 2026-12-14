using SqlServer.Mcp.Infrastructure.Execution;
using Xunit;

namespace SqlServer.Mcp.Infrastructure.Tests;

/// <summary>
/// Pure, DB-free unit tests for the one piece of authorized-execution logic that can be
/// directly exercised without a real SQL Server — see
/// `docs/LIMITATIONS.md` "SQL execution testing boundary" for what this phase's automated
/// test suite does and does not cover.
/// </summary>
public class SqlBatchSplitterTests
{
    [Fact]
    public void NoGoSeparator_ReturnsTheWholeScriptAsOneBatch()
    {
        var batches = SqlBatchSplitter.Split("SELECT 1;\nSELECT 2;");

        Assert.Single(batches);
        Assert.Contains("SELECT 1;", batches[0]);
        Assert.Contains("SELECT 2;", batches[0]);
    }

    [Fact]
    public void BareGoLine_SplitsIntoTwoBatches()
    {
        var script = "UPDATE dbo.Widgets SET IsActive = 0;\nGO\nSELECT COUNT(*) FROM dbo.Widgets;";

        var batches = SqlBatchSplitter.Split(script);

        Assert.Equal(2, batches.Count);
        Assert.Contains("UPDATE dbo.Widgets", batches[0]);
        Assert.Contains("SELECT COUNT(*)", batches[1]);
    }

    [Theory]
    [InlineData("GO")]
    [InlineData("go")]
    [InlineData("Go")]
    [InlineData("  GO  ")]
    [InlineData("GO\t")]
    public void GoSeparator_IsCaseInsensitive_AndToleratesSurroundingWhitespace(string separatorLine)
    {
        var script = $"SELECT 1;\n{separatorLine}\nSELECT 2;";

        var batches = SqlBatchSplitter.Split(script);

        Assert.Equal(2, batches.Count);
    }

    [Fact]
    public void GoWithRepeatCount_IsNotTreatedAsASeparator_PassedThroughAsLiteralText()
    {
        // Documented limitation: "GO 3" (sqlcmd's repeat-count form) is not supported. It must
        // be preserved as literal text within its batch, not silently dropped or treated as a
        // separator, so SQL Server itself rejects it as invalid syntax rather than this project
        // mis-executing it some other way.
        var script = "SELECT 1;\nGO 3\nSELECT 2;";

        var batches = SqlBatchSplitter.Split(script);

        Assert.Single(batches);
        Assert.Contains("GO 3", batches[0]);
    }

    [Fact]
    public void WordContainingGo_IsNotTreatedAsASeparator()
    {
        var script = "SELECT 'GOING' AS Status;\nGO\nSELECT 1;";

        var batches = SqlBatchSplitter.Split(script);

        Assert.Equal(2, batches.Count);
        Assert.Contains("GOING", batches[0]);
    }

    [Fact]
    public void EmptyBatchesBetweenConsecutiveGoLines_AreNotIncluded()
    {
        var script = "SELECT 1;\nGO\nGO\nSELECT 2;";

        var batches = SqlBatchSplitter.Split(script);

        Assert.Equal(2, batches.Count);
    }

    [Fact]
    public void TrailingGoWithNoFollowingContent_ProducesNoEmptyFinalBatch()
    {
        var script = "SELECT 1;\nGO\n";

        var batches = SqlBatchSplitter.Split(script);

        Assert.Single(batches);
    }

    [Fact]
    public void WhitespaceOnlyScript_ProducesNoBatches()
    {
        var batches = SqlBatchSplitter.Split("   \n\n  \n");

        Assert.Empty(batches);
    }

    [Fact]
    public void CrLfLineEndings_AreHandledIdenticallyToLf()
    {
        var crlfScript = "SELECT 1;\r\nGO\r\nSELECT 2;";
        var lfScript = "SELECT 1;\nGO\nSELECT 2;";

        var crlfBatches = SqlBatchSplitter.Split(crlfScript);
        var lfBatches = SqlBatchSplitter.Split(lfScript);

        Assert.Equal(lfBatches.Count, crlfBatches.Count);
        Assert.Equal(2, crlfBatches.Count);
    }

    [Fact]
    public void MultiStatementTransactionalScript_SplitsCorrectlyAcrossMultipleGoBatches()
    {
        var script = """
            BEGIN TRANSACTION;
            UPDATE dbo.Widgets SET IsActive = 0 WHERE Id = 1;
            COMMIT TRANSACTION;
            GO
            DELETE FROM dbo.WidgetAudit WHERE WidgetId = 1 AND Stale = 1;
            GO
            SELECT COUNT(*) FROM dbo.Widgets WHERE IsActive = 0;
            """;

        var batches = SqlBatchSplitter.Split(script);

        Assert.Equal(3, batches.Count);
        Assert.Contains("BEGIN TRANSACTION", batches[0]);
        Assert.Contains("DELETE FROM dbo.WidgetAudit", batches[1]);
        Assert.Contains("SELECT COUNT(*)", batches[2]);
    }
}

using SqlServer.ReadOnly.Mcp.Tools;
using Xunit;

namespace SqlServer.ReadOnly.Mcp.Tests;

/// <summary>
/// Regression tests for a Medium finding: maxDefinitionLength was passed straight from the
/// MCP caller into repository code with no validation, so a negative value caused an
/// unhandled ArgumentOutOfRangeException deep in string-slicing logic, and there was no
/// upper bound independent of what a caller requested.
/// </summary>
public class ToolSupportClampingTests
{
    [Theory]
    [InlineData(null, 200_000, 200_000)]
    [InlineData(0, 200_000, 200_000)]
    [InlineData(-1, 200_000, 200_000)]
    [InlineData(-1000, 50_000, 50_000)]
    public void ClampDefinitionLength_NonPositiveOrNull_FallsBackToServerMaximum(int? requested, int serverMax, int expected)
        => Assert.Equal(expected, ToolSupport.ClampDefinitionLength(requested, serverMax));

    [Fact]
    public void ClampDefinitionLength_WithinRange_PassesThroughUnchanged()
        => Assert.Equal(5000, ToolSupport.ClampDefinitionLength(5000, 200_000));

    [Fact]
    public void ClampDefinitionLength_ExceedsServerMaximum_IsClampedDown()
        => Assert.Equal(200_000, ToolSupport.ClampDefinitionLength(999_999_999, 200_000));
}

using ModelContextProtocol;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Tools;
using Xunit;

namespace SqlServer.Mcp.Tests;

public class ToolSupportTests
{
    [Theory]
    [InlineData("Dev", SqlEnvironment.Dev)]
    [InlineData("Preprod", SqlEnvironment.Preprod)]
    public void RequireEnvironment_AcceptsConfiguredNames(string input, SqlEnvironment expected)
        => Assert.Equal(expected, ToolSupport.RequireEnvironment(input));

    [Theory]
    [InlineData("Production")]
    [InlineData("prod")]
    [InlineData("Live")]
    [InlineData("")]
    [InlineData("DEV; DROP TABLE x")]
    public void RequireEnvironment_ThrowsMcpExceptionForDisallowedNames(string input)
        => Assert.Throws<McpException>(() => ToolSupport.RequireEnvironment(input));
}

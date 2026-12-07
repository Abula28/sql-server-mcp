using SqlServer.ReadOnly.Core;
using Xunit;

namespace SqlServer.ReadOnly.Core.Tests;

public class EnvironmentTests
{
    [Theory]
    [InlineData("Dev", SqlEnvironment.Dev)]
    [InlineData("dev", SqlEnvironment.Dev)]
    [InlineData("DEV", SqlEnvironment.Dev)]
    [InlineData("Preprod", SqlEnvironment.Preprod)]
    [InlineData("preprod", SqlEnvironment.Preprod)]
    public void TryParse_AcceptsConfiguredEnvironments(string input, SqlEnvironment expected)
    {
        var ok = SqlEnvironmentParser.TryParse(input, out var result);

        Assert.True(ok);
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("production")]
    [InlineData("Prod")]
    [InlineData("Live")]
    [InlineData("Staging")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(null)]
    public void TryParse_RejectsUnknownOrProductionEnvironments(string? input)
    {
        var ok = SqlEnvironmentParser.TryParse(input, out _);

        Assert.False(ok);
    }

    [Fact]
    public void Enum_HasNoProductionMember()
    {
        var names = Enum.GetNames<SqlEnvironment>();

        Assert.DoesNotContain(names, n => n.Equals("Production", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(["Dev", "Preprod"], names);
    }
}

using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;
using Xunit;

namespace SqlServer.ReadOnly.Core.Tests;

public class ValidationTests
{
    [Theory]
    [InlineData("dbo")]
    [InlineData("MySchema")]
    [InlineData("_underscore")]
    [InlineData("Name123")]
    public void IsValidIdentifier_AcceptsNormalIdentifiers(string value)
        => Assert.True(Validation.IsValidIdentifier(value));

    [Theory]
    [InlineData("'; DROP TABLE Users; --")]
    [InlineData("dbo; DELETE FROM x")]
    [InlineData("dbo'")]
    [InlineData("dbo--")]
    [InlineData("dbo]")]
    [InlineData("dbo.name")]
    [InlineData("dbo name")]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("1startswithdigit")]
    public void IsValidIdentifier_RejectsInjectionShapedInput(string? value)
        => Assert.False(Validation.IsValidIdentifier(value));

    [Fact]
    public void IsValidIdentifier_RejectsOverlyLongIdentifier()
        => Assert.False(Validation.IsValidIdentifier(new string('a', 300)));

    [Theory]
    [InlineData(-5, -5, 0, 50)]
    [InlineData(0, 0, 0, 50)]
    [InlineData(10, 20, 10, 20)]
    [InlineData(0, 1000, 0, PaginationRequest.MaxTake)]
    public void PaginationRequest_ClampsToBounds(int skipIn, int takeIn, int expectedSkip, int expectedTake)
    {
        var result = PaginationRequest.Create(skipIn, takeIn);

        Assert.Equal(expectedSkip, result.Skip);
        Assert.Equal(expectedTake, result.Take);
    }

    [Fact]
    public void PaginationRequest_DefaultsWhenNull()
    {
        var result = PaginationRequest.Create(null, null);

        Assert.Equal(0, result.Skip);
        Assert.Equal(PaginationRequest.DefaultTake, result.Take);
    }
}

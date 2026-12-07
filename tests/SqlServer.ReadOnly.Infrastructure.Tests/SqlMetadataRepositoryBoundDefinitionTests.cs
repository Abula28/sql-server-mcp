using SqlServer.ReadOnly.Infrastructure.Repositories;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

/// <summary>
/// Regression tests for a Medium finding: an unvalidated/negative maxDefinitionLength
/// argument reached `raw[..maxLength]`, which throws ArgumentOutOfRangeException for a
/// negative length. BoundDefinition is now hardened directly (defense-in-depth on top of
/// ToolSupport.ClampDefinitionLength, which already prevents a negative value from ever being
/// passed down from a tool call).
/// </summary>
public class SqlMetadataRepositoryBoundDefinitionTests
{
    [Fact]
    public void BoundDefinition_NegativeMaxLength_DoesNotThrow()
    {
        var (definition, isEncrypted, truncated) = SqlMetadataRepository.BoundDefinition("CREATE PROCEDURE dbo.Foo AS SELECT 1", -1);

        Assert.Equal(string.Empty, definition);
        Assert.False(isEncrypted);
        Assert.True(truncated);
    }

    [Fact]
    public void BoundDefinition_ZeroMaxLength_DoesNotThrow()
    {
        var (definition, _, truncated) = SqlMetadataRepository.BoundDefinition("CREATE PROCEDURE dbo.Foo AS SELECT 1", 0);

        Assert.Equal(string.Empty, definition);
        Assert.True(truncated);
    }

    [Fact]
    public void BoundDefinition_NullRaw_ReportsEncrypted()
    {
        var (definition, isEncrypted, truncated) = SqlMetadataRepository.BoundDefinition(null, 100);

        Assert.Null(definition);
        Assert.True(isEncrypted);
        Assert.False(truncated);
    }

    [Fact]
    public void BoundDefinition_WithinLimit_ReturnsUnchangedAndNotTruncated()
    {
        var (definition, isEncrypted, truncated) = SqlMetadataRepository.BoundDefinition("SELECT 1", 100);

        Assert.Equal("SELECT 1", definition);
        Assert.False(isEncrypted);
        Assert.False(truncated);
    }

    [Fact]
    public void BoundDefinition_ExceedsLimit_TruncatesAndFlags()
    {
        var (definition, _, truncated) = SqlMetadataRepository.BoundDefinition("0123456789", 5);

        Assert.Equal("01234", definition);
        Assert.True(truncated);
    }
}

namespace SqlServer.Mcp.Execution.IntegrationTests;

/// <summary>
/// Shared skip-gate for every REAL SQL Server integration test in this assembly. Every test
/// method must be a <c>[SkippableFact]</c> (from the Xunit.SkippableFact package, not the
/// plain xunit <c>[Fact]</c>) and must call <see cref="SkipIfContainerUnavailable"/> as its
/// first line — that is what turns "Docker isn't installed here" into a reported SKIP instead
/// of either a false PASS (if the body were silently no-op'd) or a FAIL that looks like a
/// product defect to anyone reading CI output.
/// </summary>
public abstract class SqlServerIntegrationTestBase(SqlServerContainerFixture fixture)
{
    protected SqlServerContainerFixture Fixture { get; } = fixture;

    protected void SkipIfContainerUnavailable()
        => Skip.IfNot(Fixture.IsAvailable, Fixture.UnavailableReason ?? "SQL Server container unavailable.");
}

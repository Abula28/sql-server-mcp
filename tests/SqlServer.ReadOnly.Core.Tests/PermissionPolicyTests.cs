using SqlServer.ReadOnly.Core.Security;
using Xunit;

namespace SqlServer.ReadOnly.Core.Tests;

public class PermissionPolicyParserTests
{
    [Theory]
    [InlineData("Strict", PermissionPolicy.Strict)]
    [InlineData("strict", PermissionPolicy.Strict)]
    [InlineData("STRICT", PermissionPolicy.Strict)]
    [InlineData("MetadataOnly", PermissionPolicy.MetadataOnly)]
    [InlineData("metadataonly", PermissionPolicy.MetadataOnly)]
    [InlineData("METADATAONLY", PermissionPolicy.MetadataOnly)]
    public void TryParse_AcceptsExactKnownValues(string input, PermissionPolicy expected)
    {
        var ok = PermissionPolicyParser.TryParse(input, out var result);

        Assert.True(ok);
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Strictt")]
    [InlineData("Metadata-Only")]
    [InlineData("Permissive")]
    [InlineData("Loose")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(null)]
    public void TryParse_RejectsUnknownOrMalformedValues(string? input)
    {
        var ok = PermissionPolicyParser.TryParse(input, out _);

        Assert.False(ok);
    }
}

public class PermissionPolicyDecisionTests
{
    private static PermissionValidationResult Clean() => new(true, []);

    private static PermissionValidationResult Elevated() => new(false, ["Principal is a member of db_owner."]);

    private static PermissionValidationResult InspectionFailure() => new(false, ["Validation could not be completed."], InspectionFailed: true);

    [Fact]
    public void Strict_Clean_PermitsAccess()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.Strict, Clean());

        Assert.True(outcome.AccessPermitted);
        Assert.True(outcome.NoElevatedPermissionsDetected);
    }

    [Fact]
    public void Strict_ElevatedFindings_RejectsAccess()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.Strict, Elevated());

        Assert.False(outcome.AccessPermitted);
        Assert.False(outcome.NoElevatedPermissionsDetected);
    }

    [Fact]
    public void Strict_InspectionFailure_RejectsAccess()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.Strict, InspectionFailure());

        Assert.False(outcome.AccessPermitted);
    }

    [Fact]
    public void MetadataOnly_Clean_PermitsAccess()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.MetadataOnly, Clean());

        Assert.True(outcome.AccessPermitted);
        Assert.True(outcome.NoElevatedPermissionsDetected);
    }

    [Fact]
    public void MetadataOnly_ElevatedFindings_PermitsAccessButReportsFindingsHonestly()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.MetadataOnly, Elevated());

        Assert.True(outcome.AccessPermitted);
        // MetadataOnly downgrades elevated findings to a warning, but it must never claim the
        // principal has no elevated permissions — that would misrepresent what was found.
        Assert.False(outcome.NoElevatedPermissionsDetected);
    }

    [Fact]
    public void MetadataOnly_InspectionFailure_StillFailsClosed()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.MetadataOnly, InspectionFailure());

        Assert.False(outcome.AccessPermitted);
    }

    [Fact]
    public void UndefinedNumericPolicyValue_IsRejected_EvenWithCleanInspectionResult()
    {
        // Simulates a value that bypassed PermissionPolicyParser entirely (e.g. an undefined
        // cast from an integer) — the decision function itself must still fail closed rather
        // than falling through to a default-equivalent-to-permissive branch.
        var undefinedPolicy = (PermissionPolicy)99;

        var outcome = PermissionPolicyDecision.Evaluate(undefinedPolicy, Clean());

        Assert.False(outcome.AccessPermitted);
    }

    [Fact]
    public void UndefinedNumericPolicyValue_IsRejected_EvenWithElevatedFindings()
    {
        var undefinedPolicy = (PermissionPolicy)(-1);

        var outcome = PermissionPolicyDecision.Evaluate(undefinedPolicy, Elevated());

        Assert.False(outcome.AccessPermitted);
    }
}

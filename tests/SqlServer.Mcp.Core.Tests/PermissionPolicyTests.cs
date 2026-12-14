using SqlServer.Mcp.Core.Security;
using Xunit;

namespace SqlServer.Mcp.Core.Tests;

public class PermissionPolicyParserTests
{
    [Theory]
    [InlineData("Strict", PermissionPolicy.Strict)]
    [InlineData("strict", PermissionPolicy.Strict)]
    [InlineData("STRICT", PermissionPolicy.Strict)]
    [InlineData("MetadataOnly", PermissionPolicy.MetadataOnly)]
    [InlineData("metadataonly", PermissionPolicy.MetadataOnly)]
    [InlineData("METADATAONLY", PermissionPolicy.MetadataOnly)]
    [InlineData("ApprovedChanges", PermissionPolicy.ApprovedChanges)]
    [InlineData("approvedchanges", PermissionPolicy.ApprovedChanges)]
    [InlineData("APPROVEDCHANGES", PermissionPolicy.ApprovedChanges)]
    public void TryParse_AcceptsExactKnownValues(string input, PermissionPolicy expected)
    {
        var ok = PermissionPolicyParser.TryParse(input, out var result);

        Assert.True(ok);
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("Strictt")]
    [InlineData("Metadata-Only")]
    [InlineData("Approved-Changes")]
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

    [Fact]
    public void ApprovedChanges_Clean_PermitsAccess()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.ApprovedChanges, Clean());

        Assert.True(outcome.AccessPermitted);
        Assert.True(outcome.NoElevatedPermissionsDetected);
    }

    [Fact]
    public void ApprovedChanges_ElevatedFindings_PermitsAccessButReportsFindingsHonestly()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.ApprovedChanges, Elevated());

        Assert.True(outcome.AccessPermitted);
        // Same as MetadataOnly: elevation is downgraded to a warning, but must never be
        // misreported as "no elevated permissions detected".
        Assert.False(outcome.NoElevatedPermissionsDetected);
    }

    [Fact]
    public void ApprovedChanges_InspectionFailure_StillFailsClosed()
    {
        var outcome = PermissionPolicyDecision.Evaluate(PermissionPolicy.ApprovedChanges, InspectionFailure());

        Assert.False(outcome.AccessPermitted);
    }
}

public class CapabilityAuthorizerTests
{
    private static PermissionPolicyOutcome Permitted(bool noElevatedPermissionsDetected = true)
        => new(AccessPermitted: true, noElevatedPermissionsDetected);

    private static PermissionPolicyOutcome Blocked()
        => new(AccessPermitted: false, NoElevatedPermissionsDetected: false);

    [Fact]
    public void Strict_Permitted_GrantsOnlyMetadataInspection()
    {
        var granted = CapabilityAuthorizer.GrantedCapabilities(PermissionPolicy.Strict, Permitted());

        Assert.Equal(new[] { Capability.MetadataInspection }, granted);
    }

    [Fact]
    public void MetadataOnly_Permitted_GrantsOnlyMetadataInspection()
    {
        var granted = CapabilityAuthorizer.GrantedCapabilities(PermissionPolicy.MetadataOnly, Permitted(noElevatedPermissionsDetected: false));

        Assert.Equal(new[] { Capability.MetadataInspection }, granted);
        Assert.False(granted.Contains(Capability.ChangePreparation));
    }

    [Fact]
    public void ApprovedChanges_Permitted_GrantsMetadataInspectionChangePreparationAndExecutionResultInspection()
    {
        var granted = CapabilityAuthorizer.GrantedCapabilities(PermissionPolicy.ApprovedChanges, Permitted());

        Assert.Contains(Capability.MetadataInspection, granted);
        Assert.Contains(Capability.ChangePreparation, granted);
        Assert.Contains(Capability.ExecutionResultInspection, granted);
        Assert.Equal(3, granted.Count);
    }

    [Theory]
    [InlineData(PermissionPolicy.Strict)]
    [InlineData(PermissionPolicy.MetadataOnly)]
    [InlineData(PermissionPolicy.ApprovedChanges)]
    public void AccessNotPermitted_GrantsNoCapabilities_RegardlessOfPolicy(PermissionPolicy policy)
    {
        var granted = CapabilityAuthorizer.GrantedCapabilities(policy, Blocked());

        Assert.Empty(granted);
    }

    [Fact]
    public void UnknownPolicy_GrantsNoCapabilities_EvenWithAccessPermittedTrue()
    {
        // Defensive: PermissionPolicyDecision.Evaluate already forces AccessPermitted to false
        // for an undefined policy value, but CapabilityAuthorizer must independently fail
        // closed too, rather than relying solely on the caller having gone through Evaluate.
        var undefinedPolicy = (PermissionPolicy)99;

        var granted = CapabilityAuthorizer.GrantedCapabilities(undefinedPolicy, Permitted());

        Assert.Empty(granted);
    }

    [Fact]
    public void IsGranted_MatchesGrantedCapabilitiesContains()
    {
        var outcome = Permitted();

        Assert.True(CapabilityAuthorizer.IsGranted(PermissionPolicy.ApprovedChanges, outcome, Capability.ChangePreparation));
        Assert.False(CapabilityAuthorizer.IsGranted(PermissionPolicy.Strict, outcome, Capability.ChangePreparation));
        Assert.False(CapabilityAuthorizer.IsGranted(PermissionPolicy.MetadataOnly, outcome, Capability.ChangePreparation));
    }
}

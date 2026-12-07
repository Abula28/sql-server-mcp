using System.Text.Json;
using Xunit;

namespace SqlServer.ReadOnly.Mcp.Tests;

/// <summary>
/// Regression test for a production incident: InvariantGlobalization was set to true in
/// SqlServer.ReadOnly.Mcp.csproj, which Microsoft confirms Microsoft.Data.SqlClient does not
/// support — it threw System.NotSupportedException (HResult 0x80131515) out of
/// SqlConnection.OpenAsync on every real connection attempt, with no SQL error number and no
/// socket/certificate/timeout signal, so the classifier had nothing to work with beyond
/// "unknown" (see ConnectionFailureClassifier). This asserts both that the setting a published
/// build actually ships with is false, and that the current process (which loads the same
/// runtime config the published server does) is not running in invariant mode.
/// </summary>
public class GlobalizationConfigurationTests
{
    private static string? LocateRuntimeConfig()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SqlServer.ReadOnly.Mcp.slnx")))
        {
            dir = dir.Parent;
        }

        if (dir is null)
        {
            return null;
        }

        var candidate = Path.Combine(dir.FullName, "src", "SqlServer.ReadOnly.Mcp", "bin", "Debug", "net10.0", "SqlServer.ReadOnly.Mcp.runtimeconfig.json");
        return File.Exists(candidate) ? candidate : null;
    }

    [Fact]
    public void BuiltRuntimeConfig_DoesNotEnableGlobalizationInvariantMode()
    {
        var path = LocateRuntimeConfig();
        if (path is null)
        {
            Assert.Fail("SqlServer.ReadOnly.Mcp.runtimeconfig.json was not found. Build the full solution (dotnet build) before running this test.");
            return;
        }

        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var configProperties = document.RootElement.GetProperty("runtimeOptions").GetProperty("configProperties");

        // Microsoft.Data.SqlClient does not support globalization-invariant mode (Microsoft-
        // confirmed) and throws NotSupportedException from SqlConnection.OpenAsync when it is
        // enabled. Absent is as safe as explicitly false — both mean invariant mode is off —
        // so this only fails if the property is present AND true.
        var invariantIsExplicitlyEnabled = configProperties.TryGetProperty("System.Globalization.Invariant", out var invariantProperty)
            && invariantProperty.ValueKind == JsonValueKind.True;

        Assert.False(invariantIsExplicitlyEnabled, "System.Globalization.Invariant must not be true in the published runtime config — Microsoft.Data.SqlClient does not support invariant globalization mode and will throw NotSupportedException from SqlConnection.OpenAsync.");
    }

    [Fact]
    public void CurrentProcess_IsNotRunningInGlobalizationInvariantMode()
    {
        // In invariant mode, CultureInfo.GetCultureInfo throws CultureNotFoundException for any
        // real culture name other than the invariant culture itself — this is the standard way
        // to detect the mode at runtime without relying on the (internal, non-public)
        // AppContext switch name.
        var isInvariant = false;
        try
        {
            _ = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        }
        catch (System.Globalization.CultureNotFoundException)
        {
            isInvariant = true;
        }

        Assert.False(isInvariant, "The test process is running in globalization-invariant mode. Microsoft.Data.SqlClient does not support this mode and will throw NotSupportedException from SqlConnection.OpenAsync.");
    }
}

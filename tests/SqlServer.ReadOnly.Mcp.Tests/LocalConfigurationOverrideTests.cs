using System.Diagnostics;
using System.Text.Json;
using Xunit;

namespace SqlServer.ReadOnly.Mcp.Tests;

/// <summary>
/// Regression test for the developer-local configuration override mechanism
/// (appsettings.Local.json, git-ignored, layered on top of the checked-in appsettings.json).
/// Proves the file is actually discovered and takes precedence by running the REAL built
/// server twice from an isolated copy of its own output directory: once with no override
/// (both Dev and Preprod resolve, matching the checked-in appsettings.json), and once with an
/// appsettings.Local.json that blanks out both environments' ServerName (which
/// EnvironmentRegistry treats as malformed and drops), proving the override was loaded and
/// won.
/// </summary>
public class LocalConfigurationOverrideTests
{
    private static string? LocateServerOutputDirectory()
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

        var candidate = Path.Combine(dir.FullName, "src", "SqlServer.ReadOnly.Mcp", "bin", "Debug", "net10.0");
        return Directory.Exists(candidate) && File.Exists(Path.Combine(candidate, "SqlServer.ReadOnly.Mcp.dll")) ? candidate : null;
    }

    [Fact]
    public async Task AppsettingsLocalJson_WhenPresent_OverridesCheckedInConfiguration()
    {
        var sourceDir = LocateServerOutputDirectory();
        if (sourceDir is null)
        {
            Assert.Fail("SqlServer.ReadOnly.Mcp output directory was not found. Build the full solution (dotnet build) before running this integration test.");
            return;
        }

        var isolatedDir = Path.Combine(Path.GetTempPath(), "mcp-local-override-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(isolatedDir);
        try
        {
            foreach (var file in Directory.GetFiles(sourceDir))
            {
                File.Copy(file, Path.Combine(isolatedDir, Path.GetFileName(file)), overwrite: true);
            }

            // No override present yet: both configured environments should resolve, matching
            // the checked-in appsettings.json already sitting in the output directory.
            var withoutOverride = await RunListEnvironmentsAsync(isolatedDir);
            Assert.Contains("Dev", withoutOverride);
            Assert.Contains("Preprod", withoutOverride);

            // Write an override that blanks ServerName for both environments. EnvironmentRegistry
            // drops any environment with an empty ServerName, so if this file is actually being
            // loaded (and winning over appsettings.json), both environments disappear.
            const string overrideJson = """
                {
                  "SqlServerReadOnlyMcp": {
                    "Environments": {
                      "Dev": { "ServerName": "", "DatabaseName": "", "UseIntegratedAuth": true },
                      "Preprod": { "ServerName": "", "DatabaseName": "", "UseIntegratedAuth": true }
                    }
                  }
                }
                """;
            await File.WriteAllTextAsync(Path.Combine(isolatedDir, "appsettings.Local.json"), overrideJson);

            var withOverride = await RunListEnvironmentsAsync(isolatedDir);
            Assert.Empty(withOverride);
        }
        finally
        {
            Directory.Delete(isolatedDir, recursive: true);
        }
    }

    private static async Task<List<string>> RunListEnvironmentsAsync(string workingDirectory)
    {
        var dllPath = Path.Combine(workingDirectory, "SqlServer.ReadOnly.Mcp.dll");
        var startInfo = new ProcessStartInfo
        {
            FileName = "dotnet",
            Arguments = $"\"{dllPath}\"",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = workingDirectory,
        };

        using var process = Process.Start(startInfo)!;

        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}""");
        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""");
        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_environments","arguments":{}}}""");
        await process.StandardInput.FlushAsync();

        _ = await ReadLineWithTimeoutAsync(process.StandardOutput, TimeSpan.FromSeconds(10));
        var toolCallResponseLine = await ReadLineWithTimeoutAsync(process.StandardOutput, TimeSpan.FromSeconds(10));

        process.StandardInput.Close();
        if (!process.WaitForExit(5000))
        {
            process.Kill(entireProcessTree: true);
        }

        Assert.NotNull(toolCallResponseLine);
        using var document = JsonDocument.Parse(toolCallResponseLine!);
        var text = document.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString();
        using var payload = JsonDocument.Parse(text!);
        return [.. payload.RootElement.GetProperty("environments").EnumerateArray().Select(e => e.GetString()!)];
    }

    private static async Task<string?> ReadLineWithTimeoutAsync(StreamReader reader, TimeSpan timeout)
    {
        var readTask = reader.ReadLineAsync();
        var completed = await Task.WhenAny(readTask, Task.Delay(timeout));
        return completed == readTask ? await readTask : null;
    }
}

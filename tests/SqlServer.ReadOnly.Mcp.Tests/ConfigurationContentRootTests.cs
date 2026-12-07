using System.Diagnostics;
using System.Text.Json;
using Xunit;

namespace SqlServer.ReadOnly.Mcp.Tests;

/// <summary>
/// Regression test for a High finding from the independent security review: the server
/// resolved appsettings.json relative to the process's CURRENT WORKING DIRECTORY, not its
/// own executable directory. Host.CreateApplicationBuilder defaults the content root to the
/// working directory, but Claude Code launches the server with ITS OWN working directory
/// (typically the consuming project's root) — so with the original code, the server would
/// silently report zero configured environments the moment it was registered and launched
/// the way the README instructs.
///
/// This was NOT caught by any of the original 69 tests: EnvironmentRegistryTests constructs
/// ServerRootOptions directly in memory (bypassing the real appsettings.json → IConfiguration
/// → Host.CreateApplicationBuilder pipeline entirely), and the existing
/// StdioProtocolPurityTests integration test explicitly sets WorkingDirectory to the server's
/// own directory, which happens to be the one setup that could never reveal this bug. This
/// test deliberately launches the real built server from an UNRELATED working directory to
/// close that gap.
/// </summary>
public class ConfigurationContentRootTests
{
    private static string? LocateServerDll()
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

        var candidate = Path.Combine(dir.FullName, "src", "SqlServer.ReadOnly.Mcp", "bin", "Debug", "net10.0", "SqlServer.ReadOnly.Mcp.dll");
        return File.Exists(candidate) ? candidate : null;
    }

    [Fact]
    public async Task ListEnvironments_ResolvesConfiguration_EvenWhenLaunchedFromAnUnrelatedWorkingDirectory()
    {
        var dllPath = LocateServerDll();
        if (dllPath is null)
        {
            Assert.Fail("SqlServer.ReadOnly.Mcp.dll was not found. Build the full solution (dotnet build) before running this integration test.");
            return;
        }

        // Deliberately NOT the dll's own directory — this is the whole point of the test.
        var unrelatedWorkingDirectory = Path.GetTempPath();

        var startInfo = new ProcessStartInfo
        {
            FileName = "dotnet",
            Arguments = $"\"{dllPath}\"",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = unrelatedWorkingDirectory,
        };

        using var process = Process.Start(startInfo)!;

        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}""");
        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""");
        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_environments","arguments":{}}}""");
        await process.StandardInput.FlushAsync();

        _ = await ReadLineWithTimeoutAsync(process.StandardOutput, TimeSpan.FromSeconds(10)); // initialize response
        var toolCallResponseLine = await ReadLineWithTimeoutAsync(process.StandardOutput, TimeSpan.FromSeconds(10));

        process.StandardInput.Close();
        if (!process.WaitForExit(5000))
        {
            process.Kill(entireProcessTree: true);
        }

        Assert.NotNull(toolCallResponseLine);
        using var document = JsonDocument.Parse(toolCallResponseLine!);
        var text = document.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString();
        Assert.NotNull(text);

        using var payload = JsonDocument.Parse(text!);
        var environments = payload.RootElement.GetProperty("environments").EnumerateArray().Select(e => e.GetString()).ToList();

        // The published appsettings.json next to the dll configures both Dev and Preprod.
        // Before the fix, this would be an empty array because the config file was never
        // found from an unrelated working directory.
        Assert.Contains("Dev", environments);
        Assert.Contains("Preprod", environments);
    }

    private static async Task<string?> ReadLineWithTimeoutAsync(StreamReader reader, TimeSpan timeout)
    {
        var readTask = reader.ReadLineAsync();
        var completed = await Task.WhenAny(readTask, Task.Delay(timeout));
        return completed == readTask ? await readTask : null;
    }
}

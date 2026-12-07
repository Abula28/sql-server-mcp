using System.Diagnostics;
using System.Text.Json;
using Xunit;

namespace SqlServer.ReadOnly.Mcp.Tests;

/// <summary>
/// Spawns the real, built MCP server process and verifies that every line written to stdout
/// is a well-formed JSON-RPC frame — i.e. that no log message, stack trace, or diagnostic
/// text ever leaks onto the protocol stream. All diagnostic logging must land on stderr.
/// </summary>
public class StdioProtocolPurityTests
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
    public async Task StdoutContainsOnlyValidJsonRpcFrames()
    {
        var dllPath = LocateServerDll();
        if (dllPath is null)
        {
            // Build order means the server project may not have been built yet in isolation.
            // Reported accurately rather than silently assumed to pass.
            Assert.Fail("SqlServer.ReadOnly.Mcp.dll was not found. Build the full solution (dotnet build) before running this integration test.");
            return;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = "dotnet",
            Arguments = $"\"{dllPath}\"",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(dllPath),
        };

        using var process = Process.Start(startInfo)!;

        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}""");
        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""");
        await process.StandardInput.WriteLineAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""");
        await process.StandardInput.FlushAsync();

        var stdoutLines = new List<string>();
        for (var i = 0; i < 2; i++)
        {
            var line = await ReadLineWithTimeoutAsync(process.StandardOutput, TimeSpan.FromSeconds(10));
            Assert.NotNull(line);
            stdoutLines.Add(line!);
        }

        process.StandardInput.Close();
        if (!process.WaitForExit(5000))
        {
            process.Kill(entireProcessTree: true);
        }

        Assert.Equal(2, stdoutLines.Count);
        foreach (var line in stdoutLines)
        {
            using var document = JsonDocument.Parse(line); // throws if not valid JSON
            Assert.True(document.RootElement.TryGetProperty("jsonrpc", out var jsonrpc));
            Assert.Equal("2.0", jsonrpc.GetString());
        }
    }

    private static async Task<string?> ReadLineWithTimeoutAsync(StreamReader reader, TimeSpan timeout)
    {
        var readTask = reader.ReadLineAsync();
        var completed = await Task.WhenAny(readTask, Task.Delay(timeout));
        return completed == readTask ? await readTask : null;
    }
}

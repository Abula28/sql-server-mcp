using System.ComponentModel;
using ModelContextProtocol.Server;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Models;
using SqlServer.ReadOnly.Core.Repositories;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Concurrency;

namespace SqlServer.ReadOnly.Mcp.Tools;

[McpServerToolType]
public sealed class EnvironmentTools(
    IEnvironmentRegistry registry,
    IMetadataRepository repository,
    IConnectionDiagnosticsService diagnostics,
    IPermissionGate permissionGate,
    RequestThrottle throttle,
    IErrorSanitizer sanitizer)
{
    // Exempt from the permission gate: this tool never opens a database connection at all.
    [McpServerTool(Name = "list_environments")]
    [Description("Lists the environment names configured on this server (Dev and/or Preprod only). Never returns server names, database names, or credentials.")]
    public object ListEnvironments()
        => new { environments = registry.ConfiguredEnvironments.Select(e => e.ToString()).OrderBy(x => x) };

    // Exempt from the permission gate BY DESIGN: this tool's entire purpose is to run the
    // live, uncached diagnostic and report the result — including failures — back to the
    // caller. Routing it through the gate would make it throw instead of report.
    [McpServerTool(Name = "check_connection")]
    [Description("Runs a staged connectivity/credential/permission diagnostic for the specified environment and returns a structured, sanitized result: a diagnostic code, which stage failed (if any), a safe SQL error number where applicable, which stages were reached versus never attempted, and actionable troubleshooting guidance. Never returns raw exception messages, usernames, passwords, connection strings, or server addresses.")]
    public async Task<ConnectionDiagnosticResult> CheckConnection(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        CancellationToken cancellationToken)
        => await ToolSupport.RunUngatedAsync(throttle, sanitizer, async () =>
        {
            var env = ToolSupport.RequireEnvironment(environment);
            return await diagnostics.DiagnoseAsync(env, cancellationToken).ConfigureAwait(false);
        }, cancellationToken).ConfigureAwait(false);

    [McpServerTool(Name = "get_database_info")]
    [Description("Returns database name, SQL Server version, edition, compatibility level, and collation. No connection secrets are included.")]
    public async Task<DatabaseInfo> GetDatabaseInfo(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async ()
            => await repository.GetDatabaseInfoAsync(env, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }
}

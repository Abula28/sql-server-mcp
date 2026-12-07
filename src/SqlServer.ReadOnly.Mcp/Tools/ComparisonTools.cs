using System.ComponentModel;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Server;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Concurrency;
using SqlServer.ReadOnly.Infrastructure.Configuration;
using SqlServer.ReadOnly.Infrastructure.Repositories;

namespace SqlServer.ReadOnly.Mcp.Tools;

[McpServerToolType]
public sealed class ComparisonTools(
    IProcedureComparer comparer,
    IPermissionGate permissionGate,
    RequestThrottle throttle,
    IErrorSanitizer sanitizer,
    IOptions<ServerRootOptions> options)
{
    private static readonly SqlEnvironment[] BothEnvironments = [SqlEnvironment.Dev, SqlEnvironment.Preprod];

    [McpServerTool(Name = "compare_procedures")]
    [Description("Compares a stored procedure's definition between the Dev and Preprod environments (always both — there is no environment argument because this tool's purpose is the comparison itself). Returns existence, definition hashes, modification timestamps, whether the definitions differ, and a bounded line-level diff. This tool is read-only: it never synchronizes or modifies either environment.")]
    public async Task<ProcedureComparisonResult> CompareProcedures(
        [Description("Schema name.")] string schema,
        [Description("Stored procedure name.")] string name,
        [Description("Maximum definition length to compare in characters (default 200000).")] int? maxDefinitionLength,
        CancellationToken cancellationToken)
    {
        // Validates permissions for BOTH Dev and Preprod before comparing — this tool has no
        // single "environment" argument to gate on, but it still must not read from either
        // environment without that environment's own permission check passing first.
        var boundedLength = ToolSupport.ClampDefinitionLength(maxDefinitionLength, options.Value.MaxDefinitionLength);
        return await ToolSupport.RunGatedAsync(throttle, sanitizer, permissionGate, BothEnvironments, async ()
            => await comparer.CompareAsync(schema, name, boundedLength, cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }
}

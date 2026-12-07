using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using SqlServer.ReadOnly.Core.Models;
using SqlServer.ReadOnly.Core.Repositories;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Concurrency;

namespace SqlServer.ReadOnly.Mcp.Tools;

[McpServerToolType]
public sealed class DependencyTools(
    IMetadataRepository repository,
    IPermissionGate permissionGate,
    RequestThrottle throttle,
    IErrorSanitizer sanitizer)
{
    private const string LimitationsNote =
        "Dependency metadata is read from sys.sql_expression_dependencies and is known to be " +
        "incomplete for dynamic SQL (EXEC(@sql), sp_executesql), cross-database references, and " +
        "some deferred-name-resolution constructs. An entry with IsAmbiguous=true means the " +
        "reference could not be resolved to a specific object. An empty or partial result is not " +
        "proof that no dependency exists.";

    [McpServerTool(Name = "get_dependencies")]
    [Description("Returns database objects referenced by the given procedure, function, view, or trigger. " + LimitationsNote)]
    public async Task<IReadOnlyList<DependencyInfo>> GetDependencies(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Schema name of the object to inspect.")] string schema,
        [Description("Name of the object to inspect.")] string name,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async () =>
        {
            var result = await repository.GetDependenciesAsync(env, schema, name, cancellationToken).ConfigureAwait(false);
            return result ?? throw new McpException($"Object '{schema}.{name}' was not found in environment '{environment}'.");
        }, cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "get_referencing_objects")]
    [Description("Returns database objects that reference the given object. " + LimitationsNote)]
    public async Task<IReadOnlyList<DependencyInfo>> GetReferencingObjects(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Schema name of the object to inspect.")] string schema,
        [Description("Name of the object to inspect.")] string name,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async () =>
        {
            var result = await repository.GetReferencingObjectsAsync(env, schema, name, cancellationToken).ConfigureAwait(false);
            return result ?? throw new McpException($"Object '{schema}.{name}' was not found in environment '{environment}'.");
        }, cancellationToken).ConfigureAwait(false);
    }
}

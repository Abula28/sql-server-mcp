using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using SqlServer.ReadOnly.Core.Models;
using SqlServer.ReadOnly.Core.Repositories;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Concurrency;

namespace SqlServer.ReadOnly.Mcp.Tools;

[McpServerToolType]
public sealed class TableTools(
    IMetadataRepository repository,
    IPermissionGate permissionGate,
    RequestThrottle throttle,
    IErrorSanitizer sanitizer)
{
    [McpServerTool(Name = "list_tables")]
    [Description("Lists tables, optionally filtered by schema, with bounded pagination. Never returns row data.")]
    public async Task<PagedResult<TableSummary>> ListTables(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Optional exact schema name filter.")] string? schema,
        [Description("Number of rows to skip (default 0).")] int? skip,
        [Description("Max rows to return, up to 200 (default 50).")] int? take,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async ()
            => await repository.ListTablesAsync(env, schema, ToolSupport.Paginate(skip, take), cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "get_table_schema")]
    [Description("Returns a table's columns: name, data type, length, precision, scale, nullability, identity configuration, default constraints, and computed column definitions. Never returns row data.")]
    public async Task<IReadOnlyList<ColumnInfo>> GetTableSchema(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Schema name.")] string schema,
        [Description("Table name.")] string name,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async () =>
        {
            var result = await repository.GetTableSchemaAsync(env, schema, name, cancellationToken).ConfigureAwait(false);
            return result ?? throw new McpException($"Table '{schema}.{name}' was not found in environment '{environment}'.");
        }, cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "get_indexes")]
    [Description("Returns a table's indexes: name, type, key columns, included columns, and uniqueness.")]
    public async Task<IReadOnlyList<IndexInfo>> GetIndexes(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Schema name.")] string schema,
        [Description("Table name.")] string name,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async () =>
        {
            var result = await repository.GetIndexesAsync(env, schema, name, cancellationToken).ConfigureAwait(false);
            return result ?? throw new McpException($"Table '{schema}.{name}' was not found in environment '{environment}'.");
        }, cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "get_constraints")]
    [Description("Returns a table's primary key, unique, check, and default constraints.")]
    public async Task<IReadOnlyList<ConstraintInfo>> GetConstraints(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Schema name.")] string schema,
        [Description("Table name.")] string name,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async () =>
        {
            var result = await repository.GetConstraintsAsync(env, schema, name, cancellationToken).ConfigureAwait(false);
            return result ?? throw new McpException($"Table '{schema}.{name}' was not found in environment '{environment}'.");
        }, cancellationToken).ConfigureAwait(false);
    }

    [McpServerTool(Name = "get_foreign_keys")]
    [Description("Returns a table's foreign key relationships: constrained columns and the referenced schema/table/columns.")]
    public async Task<IReadOnlyList<ForeignKeyInfo>> GetForeignKeys(
        [Description(ToolSupport.EnvironmentDescription)] string environment,
        [Description("Schema name.")] string schema,
        [Description("Table name.")] string name,
        CancellationToken cancellationToken)
    {
        var env = ToolSupport.RequireEnvironment(environment);
        return await ToolSupport.RunAsync(throttle, sanitizer, permissionGate, env, async () =>
        {
            var result = await repository.GetForeignKeysAsync(env, schema, name, cancellationToken).ConfigureAwait(false);
            return result ?? throw new McpException($"Table '{schema}.{name}' was not found in environment '{environment}'.");
        }, cancellationToken).ConfigureAwait(false);
    }
}

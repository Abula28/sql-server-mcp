using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

/// <summary>
/// Dependency metadata via sys.sql_expression_dependencies. This catalog view is known to be
/// incomplete for dynamic SQL (EXEC(@sql)), cross-database references, and some
/// name-resolution-deferred constructs — such references either do not appear here at all or
/// appear with null referenced_id ("ambiguous"). Callers must not treat an empty or partial
/// result as proof that an object has no dependents/dependencies; see docs/LIMITATIONS.md.
/// </summary>
public sealed partial class SqlMetadataRepository
{
    private const string ObjectExistsAnySql = """
        SELECT COUNT(*) FROM sys.objects o
        INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE s.name = @Schema AND o.name = @Name
        """;

    private const string GetDependenciesSql = """
        SELECT rs.name AS RefSchema, ed.referenced_entity_name AS RefName,
               ro.type_desc AS RefType,
               CASE WHEN ed.referenced_id IS NULL THEN 1 ELSE 0 END AS IsAmbiguous
        FROM sys.sql_expression_dependencies ed
        INNER JOIN sys.objects o ON o.object_id = ed.referencing_id
        INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        LEFT JOIN sys.objects ro ON ro.object_id = ed.referenced_id
        LEFT JOIN sys.schemas rs ON rs.schema_id = ro.schema_id
        WHERE s.name = @Schema AND o.name = @Name
        """;

    private const string GetReferencingObjectsSql = """
        SELECT s.name AS SchemaName, o.name AS ObjectName, o.type_desc AS ObjectType,
               CASE WHEN ed.referenced_id IS NULL THEN 1 ELSE 0 END AS IsAmbiguous
        FROM sys.sql_expression_dependencies ed
        INNER JOIN sys.objects o ON o.object_id = ed.referencing_id
        INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        INNER JOIN sys.objects ro ON ro.object_id = ed.referenced_id
        INNER JOIN sys.schemas rs ON rs.schema_id = ro.schema_id
        WHERE rs.name = @Schema AND ro.name = @Name
        """;

    public async Task<IReadOnlyList<DependencyInfo>?> GetDependenciesAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        if (!await ObjectExistsAsync(connection, ObjectExistsAnySql, schema, name, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        await using var command = await CreateCommandAsync(connection, GetDependenciesSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        var results = new List<DependencyInfo>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(new DependencyInfo(
                reader.IsDBNull(0) ? null : reader.GetString(0),
                reader.IsDBNull(1) ? null : reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.GetInt32(3) == 1));
        }

        return results;
    }

    public async Task<IReadOnlyList<DependencyInfo>?> GetReferencingObjectsAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        if (!await ObjectExistsAsync(connection, ObjectExistsAnySql, schema, name, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        await using var command = await CreateCommandAsync(connection, GetReferencingObjectsSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        var results = new List<DependencyInfo>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(new DependencyInfo(
                reader.GetString(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetInt32(3) == 1));
        }

        return results;
    }
}

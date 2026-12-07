using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

public sealed partial class SqlMetadataRepository
{
    private const string ListTablesSql = """
        SELECT s.name AS SchemaName, t.name AS TableName, t.create_date, t.modify_date
        FROM sys.tables t
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE (@Schema IS NULL OR s.name = @Schema)
        ORDER BY s.name, t.name
        OFFSET @Skip ROWS FETCH NEXT @Take ROWS ONLY
        """;

    private const string CountTablesSql = """
        SELECT COUNT(*)
        FROM sys.tables t
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE (@Schema IS NULL OR s.name = @Schema)
        """;

    public async Task<PagedResult<TableSummary>> ListTablesAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken)
    {
        if (schemaFilter is not null && !Validation.IsValidIdentifier(schemaFilter))
        {
            throw new ArgumentException("Invalid schema filter.", nameof(schemaFilter));
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        var total = await ScalarCountAsync(connection, CountTablesSql, schemaFilter, cancellationToken).ConfigureAwait(false);

        await using var command = await CreateCommandAsync(connection, ListTablesSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", (object?)schemaFilter ?? DBNull.Value);
        command.Parameters.AddWithValue("@Skip", pagination.Skip);
        command.Parameters.AddWithValue("@Take", pagination.Take);

        var items = new List<TableSummary>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new TableSummary(reader.GetString(0), reader.GetString(1), reader.GetDateTime(2), reader.GetDateTime(3)));
        }

        return new PagedResult<TableSummary>(items, pagination.Skip, pagination.Take, pagination.Skip + items.Count < total, items.Count);
    }

    private const string TableExistsSql = """
        SELECT COUNT(*) FROM sys.tables t
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE s.name = @Schema AND t.name = @Name
        """;

    private const string GetColumnsSql = """
        SELECT c.name, c.column_id, ty.name AS TypeName, c.max_length, c.precision, c.scale,
               c.is_nullable, c.is_identity,
               CAST(ISNULL(ic.seed_value, 0) AS BIGINT) AS SeedValue,
               CAST(ISNULL(ic.increment_value, 0) AS BIGINT) AS IncrementValue,
               dc.definition AS DefaultDefinition,
               c.is_computed, cc.definition AS ComputedDefinition
        FROM sys.columns c
        INNER JOIN sys.tables t ON t.object_id = c.object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        INNER JOIN sys.types ty ON ty.user_type_id = c.user_type_id
        LEFT JOIN sys.identity_columns ic ON ic.object_id = c.object_id AND ic.column_id = c.column_id
        LEFT JOIN sys.default_constraints dc ON dc.object_id = c.default_object_id
        LEFT JOIN sys.computed_columns cc ON cc.object_id = c.object_id AND cc.column_id = c.column_id
        WHERE s.name = @Schema AND t.name = @Name
        ORDER BY c.column_id
        """;

    public async Task<IReadOnlyList<ColumnInfo>?> GetTableSchemaAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);

        if (!await ObjectExistsAsync(connection, TableExistsSql, schema, name, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        await using var command = await CreateCommandAsync(connection, GetColumnsSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        var columns = new List<ColumnInfo>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var isIdentity = reader.GetBoolean(7);
            columns.Add(new ColumnInfo(
                reader.GetString(0),
                reader.GetInt32(1),
                reader.GetString(2),
                reader.GetInt16(3),
                reader.GetByte(4),
                reader.GetByte(5),
                reader.GetBoolean(6),
                isIdentity,
                isIdentity ? reader.GetInt64(8) : null,
                isIdentity ? reader.GetInt64(9) : null,
                reader.IsDBNull(10) ? null : reader.GetString(10),
                reader.GetBoolean(11),
                reader.IsDBNull(12) ? null : reader.GetString(12)));
        }

        return columns;
    }

    private async Task<bool> ObjectExistsAsync(Microsoft.Data.SqlClient.SqlConnection connection, string sql, string schema, string name, CancellationToken cancellationToken)
    {
        await using var command = await CreateCommandAsync(connection, sql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);
        var count = Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false));
        return count > 0;
    }

    private const string GetIndexesSql = """
        SELECT i.name AS IndexName, i.type_desc, i.is_unique, i.is_primary_key,
               c.name AS ColumnName, ic.is_included_column, ic.key_ordinal
        FROM sys.indexes i
        INNER JOIN sys.tables t ON t.object_id = i.object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        INNER JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id
        INNER JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
        WHERE s.name = @Schema AND t.name = @Name AND i.name IS NOT NULL
        ORDER BY i.name, ic.is_included_column, ic.key_ordinal
        """;

    public async Task<IReadOnlyList<IndexInfo>?> GetIndexesAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        if (!await ObjectExistsAsync(connection, TableExistsSql, schema, name, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        await using var command = await CreateCommandAsync(connection, GetIndexesSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        var byName = new Dictionary<string, (string Type, bool Unique, bool Pk, List<string> Key, List<string> Included)>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var indexName = reader.GetString(0);
            if (!byName.TryGetValue(indexName, out var entry))
            {
                entry = (reader.GetString(1), reader.GetBoolean(2), reader.GetBoolean(3), [], []);
                byName[indexName] = entry;
            }

            var isIncluded = reader.GetBoolean(5);
            var columnName = reader.GetString(4);
            if (isIncluded)
            {
                entry.Included.Add(columnName);
            }
            else
            {
                entry.Key.Add(columnName);
            }
        }

        return byName.Select(kv => new IndexInfo(kv.Key, kv.Value.Type, kv.Value.Unique, kv.Value.Pk, kv.Value.Key, kv.Value.Included)).ToList();
    }

    private const string GetConstraintsSql = """
        SELECT kc.name AS ConstraintName, kc.type_desc, c.name AS ColumnName, kc.type, NULL AS Definition, ic.key_ordinal
        FROM sys.key_constraints kc
        INNER JOIN sys.tables t ON t.object_id = kc.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        INNER JOIN sys.index_columns ic ON ic.object_id = kc.parent_object_id AND ic.index_id = kc.unique_index_id
        INNER JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
        WHERE s.name = @Schema AND t.name = @Name
        UNION ALL
        SELECT cc.name, 'CHECK_CONSTRAINT', NULL, 'CHECK', cc.definition, 0
        FROM sys.check_constraints cc
        INNER JOIN sys.tables t ON t.object_id = cc.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE s.name = @Schema AND t.name = @Name
        UNION ALL
        SELECT dc.name, 'DEFAULT_CONSTRAINT', col.name, 'DEFAULT', dc.definition, 0
        FROM sys.default_constraints dc
        INNER JOIN sys.tables t ON t.object_id = dc.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        INNER JOIN sys.columns col ON col.object_id = dc.parent_object_id AND col.column_id = dc.parent_column_id
        WHERE s.name = @Schema AND t.name = @Name
        ORDER BY ConstraintName, key_ordinal
        """;

    public async Task<IReadOnlyList<ConstraintInfo>?> GetConstraintsAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        if (!await ObjectExistsAsync(connection, TableExistsSql, schema, name, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        await using var command = await CreateCommandAsync(connection, GetConstraintsSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        var byName = new Dictionary<string, (string Type, List<string> Columns, string? Definition)>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var constraintName = reader.GetString(0);
            var constraintType = reader.GetString(3);
            var columnName = reader.IsDBNull(2) ? null : reader.GetString(2);
            var definition = reader.IsDBNull(4) ? null : reader.GetString(4);

            if (!byName.TryGetValue(constraintName, out var entry))
            {
                entry = (constraintType, [], definition);
                byName[constraintName] = entry;
            }

            if (columnName is not null)
            {
                entry.Columns.Add(columnName);
            }
        }

        return byName.Select(kv => new ConstraintInfo(kv.Key, kv.Value.Type, kv.Value.Columns, kv.Value.Definition)).ToList();
    }

    private const string GetForeignKeysSql = """
        SELECT fk.name AS FkName, s.name AS SchemaName, t.name AS TableName,
               c.name AS ColumnName, rs.name AS RefSchema, rt.name AS RefTable, rc.name AS RefColumn, fkc.constraint_column_id
        FROM sys.foreign_keys fk
        INNER JOIN sys.tables t ON t.object_id = fk.parent_object_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        INNER JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = fk.object_id
        INNER JOIN sys.columns c ON c.object_id = fkc.parent_object_id AND c.column_id = fkc.parent_column_id
        INNER JOIN sys.tables rt ON rt.object_id = fk.referenced_object_id
        INNER JOIN sys.schemas rs ON rs.schema_id = rt.schema_id
        INNER JOIN sys.columns rc ON rc.object_id = fkc.referenced_object_id AND rc.column_id = fkc.referenced_column_id
        WHERE s.name = @Schema AND t.name = @Name
        ORDER BY fk.name, fkc.constraint_column_id
        """;

    public async Task<IReadOnlyList<ForeignKeyInfo>?> GetForeignKeysAsync(SqlEnvironment environment, string schema, string name, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        if (!await ObjectExistsAsync(connection, TableExistsSql, schema, name, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        await using var command = await CreateCommandAsync(connection, GetForeignKeysSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        var byName = new Dictionary<string, (string Schema, string Table, List<string> Columns, string RefSchema, string RefTable, List<string> RefColumns)>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var fkName = reader.GetString(0);
            if (!byName.TryGetValue(fkName, out var entry))
            {
                entry = (reader.GetString(1), reader.GetString(2), [], reader.GetString(4), reader.GetString(5), []);
                byName[fkName] = entry;
            }

            entry.Columns.Add(reader.GetString(3));
            entry.RefColumns.Add(reader.GetString(6));
        }

        return byName.Select(kv => new ForeignKeyInfo(kv.Key, kv.Value.Schema, kv.Value.Table, kv.Value.Columns, kv.Value.RefSchema, kv.Value.RefTable, kv.Value.RefColumns)).ToList();
    }
}

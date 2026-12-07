using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

public sealed partial class SqlMetadataRepository
{
    private const string ListTriggersSql = """
        SELECT s.name AS SchemaName, t.name AS TableName, tr.name AS TriggerName, tr.create_date, tr.modify_date, tr.is_disabled
        FROM sys.triggers tr
        INNER JOIN sys.tables t ON t.object_id = tr.parent_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE tr.parent_class = 1 AND (@Schema IS NULL OR s.name = @Schema)
        ORDER BY s.name, t.name, tr.name
        OFFSET @Skip ROWS FETCH NEXT @Take ROWS ONLY
        """;

    private const string CountTriggersSql = """
        SELECT COUNT(*)
        FROM sys.triggers tr
        INNER JOIN sys.tables t ON t.object_id = tr.parent_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        WHERE tr.parent_class = 1 AND (@Schema IS NULL OR s.name = @Schema)
        """;

    public async Task<PagedResult<TriggerSummary>> ListTriggersAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken)
    {
        if (schemaFilter is not null && !Validation.IsValidIdentifier(schemaFilter))
        {
            throw new ArgumentException("Invalid schema filter.", nameof(schemaFilter));
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        var total = await ScalarCountAsync(connection, CountTriggersSql, schemaFilter, cancellationToken).ConfigureAwait(false);

        await using var command = await CreateCommandAsync(connection, ListTriggersSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", (object?)schemaFilter ?? DBNull.Value);
        command.Parameters.AddWithValue("@Skip", pagination.Skip);
        command.Parameters.AddWithValue("@Take", pagination.Take);

        var items = new List<TriggerSummary>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new TriggerSummary(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetDateTime(3), reader.GetDateTime(4), reader.GetBoolean(5)));
        }

        return new PagedResult<TriggerSummary>(items, pagination.Skip, pagination.Take, pagination.Skip + items.Count < total, items.Count);
    }

    private static readonly string GetTriggerSql = $"""
        SELECT s.name AS SchemaName, t.name AS TableName, tr.name AS TriggerName, tr.create_date, tr.modify_date, tr.is_disabled, SUBSTRING(m.definition, 1, {HardFetchCapChars}) AS Definition
        FROM sys.triggers tr
        INNER JOIN sys.tables t ON t.object_id = tr.parent_id
        INNER JOIN sys.schemas s ON s.schema_id = t.schema_id
        LEFT JOIN sys.sql_modules m ON m.object_id = tr.object_id
        WHERE tr.parent_class = 1 AND s.name = @Schema AND tr.name = @Name
        """;

    public async Task<TriggerDefinition?> GetTriggerAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken)
    {
        if (!Validation.IsValidIdentifier(schema) || !Validation.IsValidIdentifier(name))
        {
            throw new ArgumentException("Invalid identifier.");
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        await using var command = await CreateCommandAsync(connection, GetTriggerSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var tableName = reader.GetString(1);
        var created = reader.GetDateTime(3);
        var modified = reader.GetDateTime(4);
        var disabled = reader.GetBoolean(5);
        var rawDefinition = reader.IsDBNull(6) ? null : reader.GetString(6);

        var (definition, isEncrypted, truncated) = BoundDefinition(rawDefinition, maxDefinitionLength);
        var hash = rawDefinition is null ? "ENCRYPTED" : ComputeHash(rawDefinition);

        return new TriggerDefinition(schema, tableName, name, created, modified, disabled, definition, hash, isEncrypted, truncated);
    }
}

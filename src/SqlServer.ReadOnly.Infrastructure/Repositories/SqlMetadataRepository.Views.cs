using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

public sealed partial class SqlMetadataRepository
{
    private const string ListViewsSql = """
        SELECT s.name AS SchemaName, v.name AS ViewName, v.create_date, v.modify_date
        FROM sys.views v
        INNER JOIN sys.schemas s ON s.schema_id = v.schema_id
        WHERE (@Schema IS NULL OR s.name = @Schema)
        ORDER BY s.name, v.name
        OFFSET @Skip ROWS FETCH NEXT @Take ROWS ONLY
        """;

    private const string CountViewsSql = """
        SELECT COUNT(*)
        FROM sys.views v
        INNER JOIN sys.schemas s ON s.schema_id = v.schema_id
        WHERE (@Schema IS NULL OR s.name = @Schema)
        """;

    public async Task<PagedResult<ViewSummary>> ListViewsAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken)
    {
        if (schemaFilter is not null && !Validation.IsValidIdentifier(schemaFilter))
        {
            throw new ArgumentException("Invalid schema filter.", nameof(schemaFilter));
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        var total = await ScalarCountAsync(connection, CountViewsSql, schemaFilter, cancellationToken).ConfigureAwait(false);

        await using var command = await CreateCommandAsync(connection, ListViewsSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", (object?)schemaFilter ?? DBNull.Value);
        command.Parameters.AddWithValue("@Skip", pagination.Skip);
        command.Parameters.AddWithValue("@Take", pagination.Take);

        var items = new List<ViewSummary>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new ViewSummary(reader.GetString(0), reader.GetString(1), reader.GetDateTime(2), reader.GetDateTime(3)));
        }

        return new PagedResult<ViewSummary>(items, pagination.Skip, pagination.Take, pagination.Skip + items.Count < total, items.Count);
    }

    private static readonly string GetViewSql = $"""
        SELECT s.name AS SchemaName, v.name AS ViewName, v.create_date, v.modify_date, SUBSTRING(m.definition, 1, {HardFetchCapChars}) AS Definition
        FROM sys.views v
        INNER JOIN sys.schemas s ON s.schema_id = v.schema_id
        LEFT JOIN sys.sql_modules m ON m.object_id = v.object_id
        WHERE s.name = @Schema AND v.name = @Name
        """;

    public async Task<ViewDefinition?> GetViewAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        await using var command = await CreateCommandAsync(connection, GetViewSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var created = reader.GetDateTime(2);
        var modified = reader.GetDateTime(3);
        var rawDefinition = reader.IsDBNull(4) ? null : reader.GetString(4);

        var (definition, isEncrypted, truncated) = BoundDefinition(rawDefinition, maxDefinitionLength);
        var hash = rawDefinition is null ? "ENCRYPTED" : ComputeHash(rawDefinition);

        return new ViewDefinition(schema, name, created, modified, definition, hash, isEncrypted, truncated);
    }
}

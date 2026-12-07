using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

public sealed partial class SqlMetadataRepository
{
    private const string ListFunctionsSql = """
        SELECT s.name AS SchemaName, o.name AS FuncName, o.type_desc, o.create_date, o.modify_date
        FROM sys.objects o
        INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE o.type IN ('FN', 'IF', 'TF') AND (@Schema IS NULL OR s.name = @Schema)
        ORDER BY s.name, o.name
        OFFSET @Skip ROWS FETCH NEXT @Take ROWS ONLY
        """;

    private const string CountFunctionsSql = """
        SELECT COUNT(*)
        FROM sys.objects o
        INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE o.type IN ('FN', 'IF', 'TF') AND (@Schema IS NULL OR s.name = @Schema)
        """;

    public async Task<PagedResult<FunctionSummary>> ListFunctionsAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken)
    {
        if (schemaFilter is not null && !Validation.IsValidIdentifier(schemaFilter))
        {
            throw new ArgumentException("Invalid schema filter.", nameof(schemaFilter));
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        var total = await ScalarCountAsync(connection, CountFunctionsSql, schemaFilter, cancellationToken).ConfigureAwait(false);

        await using var command = await CreateCommandAsync(connection, ListFunctionsSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", (object?)schemaFilter ?? DBNull.Value);
        command.Parameters.AddWithValue("@Skip", pagination.Skip);
        command.Parameters.AddWithValue("@Take", pagination.Take);

        var items = new List<FunctionSummary>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new FunctionSummary(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetDateTime(3), reader.GetDateTime(4)));
        }

        return new PagedResult<FunctionSummary>(items, pagination.Skip, pagination.Take, pagination.Skip + items.Count < total, items.Count);
    }

    private static readonly string GetFunctionSql = $"""
        SELECT s.name AS SchemaName, o.name AS FuncName, o.type_desc, o.create_date, o.modify_date, SUBSTRING(m.definition, 1, {HardFetchCapChars}) AS Definition
        FROM sys.objects o
        INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        LEFT JOIN sys.sql_modules m ON m.object_id = o.object_id
        WHERE o.type IN ('FN', 'IF', 'TF') AND s.name = @Schema AND o.name = @Name
        """;

    private const string GetFunctionParametersSql = """
        SELECT par.name, t.name AS TypeName, par.max_length, par.precision, par.scale,
               par.is_output, par.has_default_value, par.parameter_id
        FROM sys.parameters par
        INNER JOIN sys.objects o ON o.object_id = par.object_id
        INNER JOIN sys.schemas s ON s.schema_id = o.schema_id
        INNER JOIN sys.types t ON t.user_type_id = par.user_type_id
        WHERE o.type IN ('FN', 'IF', 'TF') AND s.name = @Schema AND o.name = @Name AND par.parameter_id > 0
        ORDER BY par.parameter_id
        """;

    public async Task<FunctionDefinition?> GetFunctionAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);

        string functionType;
        DateTime created, modified;
        string? rawDefinition;

        await using (var command = await CreateCommandAsync(connection, GetFunctionSql, cancellationToken).ConfigureAwait(false))
        {
            command.Parameters.AddWithValue("@Schema", schema);
            command.Parameters.AddWithValue("@Name", name);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            functionType = reader.GetString(2);
            created = reader.GetDateTime(3);
            modified = reader.GetDateTime(4);
            rawDefinition = reader.IsDBNull(5) ? null : reader.GetString(5);
        }

        var parameters = new List<ParameterInfo>();
        await using (var command = await CreateCommandAsync(connection, GetFunctionParametersSql, cancellationToken).ConfigureAwait(false))
        {
            command.Parameters.AddWithValue("@Schema", schema);
            command.Parameters.AddWithValue("@Name", name);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                parameters.Add(new ParameterInfo(
                    reader.GetString(0),
                    reader.GetString(1),
                    reader.IsDBNull(2) ? null : reader.GetInt16(2),
                    reader.IsDBNull(3) ? null : reader.GetByte(3),
                    reader.IsDBNull(4) ? null : reader.GetByte(4),
                    reader.GetBoolean(5),
                    reader.GetBoolean(6),
                    reader.GetInt32(7)));
            }
        }

        var (definition, isEncrypted, truncated) = BoundDefinition(rawDefinition, maxDefinitionLength);
        var hash = rawDefinition is null ? "ENCRYPTED" : ComputeHash(rawDefinition);

        return new FunctionDefinition(schema, name, functionType, created, modified, parameters, definition, hash, isEncrypted, truncated);
    }
}

using System.Data;
using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

public sealed partial class SqlMetadataRepository
{
    private const string ListProceduresSql = """
        SELECT s.name AS SchemaName, p.name AS ProcName, p.create_date, p.modify_date
        FROM sys.procedures p
        INNER JOIN sys.schemas s ON s.schema_id = p.schema_id
        WHERE (@Schema IS NULL OR s.name = @Schema)
        ORDER BY s.name, p.name
        OFFSET @Skip ROWS FETCH NEXT @Take ROWS ONLY
        """;

    private const string CountProceduresSql = """
        SELECT COUNT(*)
        FROM sys.procedures p
        INNER JOIN sys.schemas s ON s.schema_id = p.schema_id
        WHERE (@Schema IS NULL OR s.name = @Schema)
        """;

    public async Task<PagedResult<ProcedureSummary>> ListProceduresAsync(SqlEnvironment environment, string? schemaFilter, PaginationRequest pagination, CancellationToken cancellationToken)
    {
        if (schemaFilter is not null && !Validation.IsValidIdentifier(schemaFilter))
        {
            throw new ArgumentException("Invalid schema filter.", nameof(schemaFilter));
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);

        var total = await ScalarCountAsync(connection, CountProceduresSql, schemaFilter, cancellationToken).ConfigureAwait(false);

        await using var command = await CreateCommandAsync(connection, ListProceduresSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", (object?)schemaFilter ?? DBNull.Value);
        command.Parameters.AddWithValue("@Skip", pagination.Skip);
        command.Parameters.AddWithValue("@Take", pagination.Take);

        var items = new List<ProcedureSummary>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new ProcedureSummary(reader.GetString(0), reader.GetString(1), reader.GetDateTime(2), reader.GetDateTime(3)));
        }

        return new PagedResult<ProcedureSummary>(items, pagination.Skip, pagination.Take, pagination.Skip + items.Count < total, items.Count);
    }

    private static async Task<int> ScalarCountAsync(SqlConnection connection, string sql, string? schemaFilter, CancellationToken cancellationToken)
    {
        await using var countCommand = connection.CreateCommand();
        countCommand.CommandText = sql;
        countCommand.CommandType = CommandType.Text;
        countCommand.Parameters.AddWithValue("@Schema", (object?)schemaFilter ?? DBNull.Value);
        var result = await countCommand.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
        return Convert.ToInt32(result);
    }

    private const string SearchProceduresSql = """
        SELECT s.name AS SchemaName, p.name AS ProcName, p.create_date, p.modify_date
        FROM sys.procedures p
        INNER JOIN sys.schemas s ON s.schema_id = p.schema_id
        WHERE p.name LIKE @Pattern
        ORDER BY s.name, p.name
        OFFSET @Skip ROWS FETCH NEXT @Take ROWS ONLY
        """;

    public async Task<PagedResult<ProcedureSummary>> SearchProceduresAsync(SqlEnvironment environment, string namePattern, PaginationRequest pagination, CancellationToken cancellationToken)
    {
        if (!Validation.IsValidSearchPattern(namePattern))
        {
            throw new ArgumentException("Invalid search pattern.", nameof(namePattern));
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        await using var command = await CreateCommandAsync(connection, SearchProceduresSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Pattern", $"%{EscapeLike(namePattern)}%");
        command.Parameters.AddWithValue("@Skip", pagination.Skip);
        command.Parameters.AddWithValue("@Take", pagination.Take);

        var items = new List<ProcedureSummary>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            items.Add(new ProcedureSummary(reader.GetString(0), reader.GetString(1), reader.GetDateTime(2), reader.GetDateTime(3)));
        }

        return new PagedResult<ProcedureSummary>(items, pagination.Skip, pagination.Take, items.Count == pagination.Take, items.Count);
    }

    private static string EscapeLike(string value)
        => value.Replace("[", "[[]").Replace("%", "[%]").Replace("_", "[_]");

    private static readonly string SearchProcedureDefinitionsSql = $"""
        SELECT s.name AS SchemaName, p.name AS ProcName, SUBSTRING(m.definition, 1, {HardFetchCapChars}) AS Definition
        FROM sys.sql_modules m
        INNER JOIN sys.procedures p ON p.object_id = m.object_id
        INNER JOIN sys.schemas s ON s.schema_id = p.schema_id
        WHERE m.definition LIKE @Pattern AND m.definition IS NOT NULL
        ORDER BY s.name, p.name
        """;

    public async Task<IReadOnlyList<DefinitionSearchHit>> SearchProcedureDefinitionsAsync(SqlEnvironment environment, string textPattern, CancellationToken cancellationToken)
    {
        if (!Validation.IsValidSearchPattern(textPattern))
        {
            throw new ArgumentException("Invalid search pattern.", nameof(textPattern));
        }

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        await using var command = await CreateCommandAsync(connection, SearchProcedureDefinitionsSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Pattern", $"%{EscapeLike(textPattern)}%");

        var hits = new List<DefinitionSearchHit>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false) && hits.Count < Validation.MaxSearchHits)
        {
            var schema = reader.GetString(0);
            var name = reader.GetString(1);
            var definition = reader.GetString(2);
            hits.Add(new DefinitionSearchHit(schema, name, "PROCEDURE", BuildSnippet(definition, textPattern)));
        }

        return hits;
    }

    private static string BuildSnippet(string definition, string pattern)
    {
        var idx = definition.IndexOf(pattern, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            idx = 0;
        }

        var start = Math.Max(0, idx - 100);
        var length = Math.Min(Validation.MaxSnippetLength, definition.Length - start);
        return definition.Substring(start, length);
    }

    private static readonly string GetProcedureSql = $"""
        SELECT s.name AS SchemaName, p.name AS ProcName, p.create_date, p.modify_date, SUBSTRING(m.definition, 1, {HardFetchCapChars}) AS Definition
        FROM sys.procedures p
        INNER JOIN sys.schemas s ON s.schema_id = p.schema_id
        LEFT JOIN sys.sql_modules m ON m.object_id = p.object_id
        WHERE s.name = @Schema AND p.name = @Name
        """;

    private const string GetProcedureParametersSql = """
        SELECT par.name, t.name AS TypeName, par.max_length, par.precision, par.scale,
               par.is_output, par.has_default_value, par.parameter_id
        FROM sys.parameters par
        INNER JOIN sys.procedures p ON p.object_id = par.object_id
        INNER JOIN sys.schemas s ON s.schema_id = p.schema_id
        INNER JOIN sys.types t ON t.user_type_id = par.user_type_id
        WHERE s.name = @Schema AND p.name = @Name
        ORDER BY par.parameter_id
        """;

    public async Task<ProcedureDefinition?> GetProcedureAsync(SqlEnvironment environment, string schema, string name, int maxDefinitionLength, CancellationToken cancellationToken)
    {
        ValidateRef(schema, name);

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);

        await using var command = await CreateCommandAsync(connection, GetProcedureSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        string? rawDefinition;
        DateTime created, modified;

        await using (var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
        {
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            created = reader.GetDateTime(2);
            modified = reader.GetDateTime(3);
            rawDefinition = reader.IsDBNull(4) ? null : reader.GetString(4);
        }

        var parameters = await GetParametersAsync(connection, schema, name, cancellationToken).ConfigureAwait(false);
        var (definition, isEncrypted, truncated) = BoundDefinition(rawDefinition, maxDefinitionLength);
        var hash = rawDefinition is null ? "ENCRYPTED" : ComputeHash(rawDefinition);

        return new ProcedureDefinition(schema, name, created, modified, parameters, definition, hash, isEncrypted, truncated);
    }

    private async Task<IReadOnlyList<ParameterInfo>> GetParametersAsync(SqlConnection connection, string schema, string name, CancellationToken cancellationToken)
    {
        await using var command = await CreateCommandAsync(connection, GetProcedureParametersSql, cancellationToken).ConfigureAwait(false);
        command.Parameters.AddWithValue("@Schema", schema);
        command.Parameters.AddWithValue("@Name", name);

        var parameters = new List<ParameterInfo>();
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

        return parameters;
    }
}

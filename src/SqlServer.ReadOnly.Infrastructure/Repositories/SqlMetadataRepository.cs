using System.Data;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Models;
using SqlServer.ReadOnly.Core.Repositories;
using SqlServer.ReadOnly.Infrastructure.Configuration;
using SqlServer.ReadOnly.Infrastructure.Connections;

namespace SqlServer.ReadOnly.Infrastructure.Repositories;

/// <summary>
/// Implements all metadata reads against fixed, parameterized T-SQL statements over SQL
/// Server catalog views. No method here ever concatenates caller-supplied text into a SQL
/// string — schema/object names and search patterns are always bound as parameters, and the
/// SQL text itself is a compile-time constant.
/// </summary>
public sealed partial class SqlMetadataRepository(ISqlConnectionFactory connectionFactory, IOptions<ServerRootOptions> options) : IMetadataRepository
{
    /// <summary>
    /// Fixed, non-caller-controlled ceiling (as a literal SQL constant, never a parameter
    /// bound to user input) on how many characters of a definition SQL Server itself returns
    /// to this process. This bounds worst-case memory/network usage for a single pathological
    /// object regardless of what a caller requests via maxDefinitionLength — that argument
    /// only controls display truncation of whatever comes back under this ceiling. A
    /// definition longer than this is reported as Truncated=true and its hash reflects only
    /// the retrieved prefix; see docs/LIMITATIONS.md.
    /// </summary>
    private const int HardFetchCapChars = 1_000_000;

    private int CommandTimeout => options.Value.CommandTimeoutSeconds;

    private async Task<SqlCommand> CreateCommandAsync(SqlConnection connection, string sql, CancellationToken cancellationToken)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandType = CommandType.Text;
        command.CommandTimeout = CommandTimeout;
        await Task.CompletedTask;
        return command;
    }

    private static string ComputeHash(string definition)
    {
        var bytes = Encoding.UTF8.GetBytes(definition);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash);
    }

    internal static (string? Definition, bool IsEncrypted, bool Truncated) BoundDefinition(string? raw, int maxLength)
    {
        if (raw is null)
        {
            // sys.sql_modules has no row for this object_id => the module is encrypted
            // (definition is NULL but the object exists), which the caller distinguishes
            // via the object lookup already having succeeded.
            return (null, true, false);
        }

        // Defense-in-depth: callers are expected to clamp maxLength to a positive value
        // before reaching here (see ToolSupport.ClampDefinitionLength), but a negative or
        // zero value must never be allowed to reach the range-slice below — raw[..maxLength]
        // throws ArgumentOutOfRangeException for a negative length.
        if (maxLength <= 0)
        {
            return (string.Empty, false, raw.Length > 0);
        }

        if (raw.Length > maxLength)
        {
            return (raw[..maxLength], false, true);
        }

        return (raw, false, false);
    }

    public async Task<DatabaseInfo> GetDatabaseInfoAsync(SqlEnvironment environment, CancellationToken cancellationToken)
    {
        const string sql = """
            SELECT
                DB_NAME() AS DatabaseName,
                CAST(SERVERPROPERTY('ProductVersion') AS NVARCHAR(128)) AS ServerVersion,
                CAST(SERVERPROPERTY('Edition') AS NVARCHAR(128)) AS Edition,
                d.compatibility_level AS CompatibilityLevel,
                d.collation_name AS Collation
            FROM sys.databases d
            WHERE d.database_id = DB_ID()
            """;

        await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
        await using var command = await CreateCommandAsync(connection, sql, cancellationToken).ConfigureAwait(false);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);

        if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Database metadata query returned no rows.");
        }

        return new DatabaseInfo(
            reader.GetString(0),
            reader.GetString(1),
            reader.GetString(2),
            (int)reader.GetByte(3),
            reader.GetString(4));
    }

    public async Task<ConnectionCheckResult> CheckConnectionAsync(SqlEnvironment environment, CancellationToken cancellationToken)
    {
        var warnings = new List<string>();
        bool connected;
        bool encrypted = false;

        try
        {
            await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);
            connected = connection.State == ConnectionState.Open;
            encrypted = true; // factory enforces Encrypt=true, TrustServerCertificate=false before open succeeds
        }
        catch (Exception)
        {
            return new ConnectionCheckResult(false, false, false, false, ["Connection could not be established."]);
        }

        return new ConnectionCheckResult(connected, encrypted, true, false, warnings);
    }

    private static SchemaObjectRef ValidateRef(string schema, string name)
    {
        if (!Validation.IsValidIdentifier(schema))
        {
            throw new ArgumentException("Invalid schema identifier.", nameof(schema));
        }

        if (!Validation.IsValidIdentifier(name))
        {
            throw new ArgumentException("Invalid object identifier.", nameof(name));
        }

        return new SchemaObjectRef(schema, name);
    }
}

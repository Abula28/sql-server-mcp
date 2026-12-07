using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Connections;

namespace SqlServer.ReadOnly.Infrastructure.Security;

/// <summary>
/// Independently verifies that the configured database principal does NOT hold dangerous
/// permissions, regardless of what the DBA setup script intended to grant. This is the
/// server's own belt-and-suspenders check — it never grants, revokes, or otherwise modifies
/// permissions, and it fails closed: any query failure, timeout, or detected elevated
/// permission is treated as "not valid", never as "assume it's fine".
/// </summary>
public sealed class PermissionValidator(ISqlConnectionFactory connectionFactory, ILogger<PermissionValidator> logger) : IPermissionValidator
{
    private const string DangerCheckSql = """
        SELECT
            CAST(IS_SRVROLEMEMBER('sysadmin') AS INT) AS IsSysAdmin,
            CAST(ISNULL(IS_ROLEMEMBER('db_owner'), 0) AS INT) AS IsDbOwner,
            CAST(ISNULL(IS_ROLEMEMBER('db_datawriter'), 0) AS INT) AS IsDbWriter,
            CAST(ISNULL(IS_ROLEMEMBER('db_ddladmin'), 0) AS INT) AS IsDdlAdmin,
            CAST(ISNULL(IS_ROLEMEMBER('db_securityadmin'), 0) AS INT) AS IsSecurityAdmin
        """;

    private const string DatabasePermissionSql = """
        SELECT permission_name
        FROM sys.fn_my_permissions(NULL, 'DATABASE')
        WHERE permission_name IN ('CONTROL', 'ALTER ANY USER', 'ALTER ANY ROLE',
                                   'INSERT', 'UPDATE', 'DELETE', 'EXECUTE', 'TAKE OWNERSHIP')
        """;

    public async Task<PermissionValidationResult> ValidateAsync(SqlEnvironment environment, CancellationToken cancellationToken)
    {
        var findings = new List<string>();

        try
        {
            await using var connection = await connectionFactory.OpenAsync(environment, cancellationToken).ConfigureAwait(false);

            await using var dangerCommand = connection.CreateCommand();
            dangerCommand.CommandText = DangerCheckSql;
            dangerCommand.CommandType = System.Data.CommandType.Text;
            dangerCommand.CommandTimeout = 10;

            await using (var reader = await dangerCommand.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false))
            {
                if (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (reader.GetInt32(0) == 1) findings.Add("Principal is a member of the sysadmin server role.");
                    if (reader.GetInt32(1) == 1) findings.Add("Principal is a member of db_owner.");
                    if (reader.GetInt32(2) == 1) findings.Add("Principal is a member of db_datawriter.");
                    if (reader.GetInt32(3) == 1) findings.Add("Principal is a member of db_ddladmin.");
                    if (reader.GetInt32(4) == 1) findings.Add("Principal is a member of db_securityadmin.");
                }
                else
                {
                    // The inspection itself did not produce a determinate result — this is
                    // "the check could not be completed", not "a positive finding of
                    // elevation". It must set InspectionFailed so PermissionPolicyDecision
                    // fails closed under MetadataOnly exactly as it does under Strict,
                    // instead of falling through to the generic findings-based path where
                    // MetadataOnly would otherwise be allowed to downgrade it to a warning.
                    logger.LogWarning("Permission validation produced no row for environment {Environment}; failing closed.", environment);
                    return new PermissionValidationResult(false, ["Unable to evaluate role membership (no row returned); treating as invalid."], InspectionFailed: true);
                }
            }

            await using var permCommand = connection.CreateCommand();
            permCommand.CommandText = DatabasePermissionSql;
            permCommand.CommandType = System.Data.CommandType.Text;
            permCommand.CommandTimeout = 10;

            await using var permReader = await permCommand.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await permReader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                findings.Add($"Principal holds dangerous database-level permission: {permReader.GetString(0)}.");
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogWarning("Permission validation failed to execute for environment {Environment}; failing closed.", environment);
            return new PermissionValidationResult(false, [$"Validation could not be completed ({ex.GetType().Name}); treating as invalid."], InspectionFailed: true);
        }

        return new PermissionValidationResult(findings.Count == 0, findings);
    }
}

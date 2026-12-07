using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Diagnostics;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Configuration;

namespace SqlServer.ReadOnly.Infrastructure.Connections;

/// <summary>
/// Opens SQL Server connections for an allowlisted environment only. Rejects any environment
/// not present in <see cref="IEnvironmentRegistry"/> (including Production and unknown names)
/// before a connection string is even built. ApplicationIntent=ReadOnly is set as a routing
/// hint for read-only replicas only — it is never treated as the security boundary; that
/// boundary is the database principal's permissions, enforced server-side and independently
/// checked by <see cref="IPermissionValidator"/>.
///
/// Encryption and certificate validation are secure by default (Encrypt=true,
/// TrustServerCertificate=false) and are read as-is from the resolved <see cref="EnvironmentProfile"/>
/// — this factory never flips either to a less secure value on its own (e.g. no automatic
/// retry with weaker settings after a failed connection). An administrator who has explicitly
/// configured a less secure value for one environment gets exactly that value, nothing more
/// and nothing less, and every such connection attempt is logged as a security warning.
/// </summary>
public sealed class SqlConnectionFactory(
    IEnvironmentRegistry registry,
    ICredentialProvider credentialProvider,
    IOptions<ServerRootOptions> options,
    ILogger<SqlConnectionFactory> logger) : ISqlConnectionFactory
{
    public async Task<SqlConnection> OpenAsync(SqlEnvironment environment, CancellationToken cancellationToken)
    {
        if (!registry.TryGetProfile(environment, out var profile))
        {
            var notAllowed = new EnvironmentNotAllowedException(environment);
            notAllowed.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.EnvironmentResolution;
            throw notAllowed;
        }

        if (profile.TrustServerCertificate)
        {
            logger.LogWarning("Opening connection to environment {Environment} with TrustServerCertificate=true: the server's TLS certificate will NOT be validated. This must be an explicit, administrator-approved configuration override.", environment);
        }

        if (!profile.Encrypt)
        {
            logger.LogWarning("Opening connection to environment {Environment} with Encrypt=false: traffic will NOT be encrypted. This must be an explicit, administrator-approved configuration override.", environment);
        }

        // Each step below is tagged with the ConnectionOperation it belongs to BEFORE any
        // stage-guessing happens downstream. ADO.NET gives no separate hook for "TCP connected"
        // vs "TLS handshake complete" vs "SQL login accepted" inside OpenAsync, but these four
        // steps ARE ours, so the classifier never has to guess which one of them threw.
        string connectionString;
        try
        {
            connectionString = credentialProvider.BuildConnectionString(profile);
        }
        catch (Exception ex)
        {
            ex.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.CredentialRetrieval;
            throw;
        }

        SqlConnectionStringBuilder builder;
        try
        {
            builder = new SqlConnectionStringBuilder(connectionString)
            {
                ConnectTimeout = options.Value.ConnectTimeoutSeconds,
            };
        }
        catch (Exception ex)
        {
            ex.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.ConnectionStringConstruction;
            throw;
        }

        SqlConnection connection;
        try
        {
            connection = new SqlConnection(builder.ConnectionString);
        }
        catch (Exception ex)
        {
            ex.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.SqlConnectionConstruction;
            throw;
        }

        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch (Exception ex)
        {
            if (ex is not OperationCanceledException)
            {
                ex.Data[ConnectionOperationTag.DataKey] = ConnectionOperation.SqlConnectionOpen;
            }

            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}

public sealed class EnvironmentNotAllowedException(SqlEnvironment environment)
    : Exception($"Environment '{environment}' is not configured on this server.");

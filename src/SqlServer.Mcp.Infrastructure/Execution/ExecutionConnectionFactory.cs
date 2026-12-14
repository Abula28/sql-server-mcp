using Microsoft.Data.SqlClient;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.Credentials;

namespace SqlServer.Mcp.Infrastructure.Execution;

/// <summary>
/// Opens a SQL connection for the authorized execution utility ONLY — never referenced by
/// `SqlServer.Mcp/Program.cs` or any MCP tool. Deliberately separate from
/// `WindowsCredentialProvider`/`SqlConnectionFactory` (the MCP host's own read path) for two
/// reasons:
///
/// 1. <b>Credential independence.</b> This factory ALWAYS requires
/// <see cref="EnvironmentProfile.ExecutionCredentialKey"/> to be configured — there is no
/// Windows Integrated Authentication fallback here, unlike the metadata path. Integrated Auth
/// would mean "whichever Windows account this process happens to run under," which this
/// project cannot verify is actually a different account/identity than whatever runs the MCP
/// server — requiring an explicit, separately provisioned SQL credential is a concrete, fail-closed
/// substitute for that unverifiable assumption. <see cref="EnvironmentRegistry"/> already
/// refuses to register a profile whose <c>ExecutionCredentialKey</c> equals its
/// <c>CredentialKey</c>; this factory additionally refuses outright if no
/// <c>ExecutionCredentialKey</c> is configured at all, even if the environment's metadata path
/// uses Windows Integrated Authentication.
///
/// 2. <b>No read-only routing hint.</b> `WindowsCredentialProvider` hardcodes
/// <c>ApplicationIntent=ReadOnly</c> — correct for the metadata-only path, but it would make
/// writes silently fail (or route to a read-only Always On replica) if reused here. This
/// factory never sets it.
///
/// See `docs/SECURITY.md` "Execution authorization boundary" for the full design.
/// </summary>
public sealed class ExecutionConnectionFactory(WindowsCredentialStore store)
{
    public async Task<SqlConnection> OpenAsync(EnvironmentProfile profile, int connectTimeoutSeconds, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(profile.ExecutionCredentialKey))
        {
            throw new ExecutionCredentialNotConfiguredException(profile.Environment.ToString());
        }

        var credential = store.TryRead(profile.ExecutionCredentialKey);
        if (credential is null)
        {
            throw new ExecutionCredentialNotConfiguredException(profile.Environment.ToString());
        }

        var builder = new SqlConnectionStringBuilder
        {
            DataSource = profile.ServerName,
            InitialCatalog = profile.DatabaseName,
            Encrypt = profile.Encrypt,
            TrustServerCertificate = profile.TrustServerCertificate,
            ApplicationName = "SqlServer.Mcp.Execution",
            Pooling = false,
            ConnectTimeout = connectTimeoutSeconds,
            IntegratedSecurity = false,
            UserID = credential.Value.UserName,
            Password = credential.Value.Password,
        };

        if (!string.IsNullOrWhiteSpace(profile.HostNameInCertificate))
        {
            builder.HostNameInCertificate = profile.HostNameInCertificate;
        }

        var connection = new SqlConnection(builder.ConnectionString);
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}

/// <summary>
/// Raised when no distinct execution credential is configured for an environment — either
/// <see cref="EnvironmentProfile.ExecutionCredentialKey"/> is unset, or nothing is provisioned
/// under that key in Windows Credential Manager. Fails closed: there is no fallback to
/// Integrated Authentication or to the metadata path's own credential.
/// </summary>
public sealed class ExecutionCredentialNotConfiguredException(string environmentName)
    : Exception($"No independent execution credential is configured for environment '{environmentName}'. Run the Setup utility to provision one under a dedicated ExecutionCredentialKey, distinct from the metadata CredentialKey.");

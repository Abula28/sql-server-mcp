using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core.Security;

namespace SqlServer.ReadOnly.Infrastructure.Credentials;

/// <summary>
/// Resolves connection strings using Windows Integrated Authentication where configured, or a
/// credential from Windows Credential Manager otherwise. Never reads environment variables,
/// configuration files, command-line arguments, or anything visible to the Claude Code
/// process for secret material — the only source is the OS-protected credential store.
/// </summary>
public sealed class WindowsCredentialProvider(WindowsCredentialStore store) : ICredentialProvider
{
    public string BuildConnectionString(EnvironmentProfile profile)
    {
        var builder = new SqlConnectionStringBuilder
        {
            DataSource = profile.ServerName,
            InitialCatalog = profile.DatabaseName,
            Encrypt = true,
            TrustServerCertificate = false,
            ApplicationIntent = ApplicationIntent.ReadOnly,
            ApplicationName = "SqlServer.ReadOnly.Mcp",
            Pooling = true,
        };

        if (profile.UseIntegratedAuth)
        {
            builder.IntegratedSecurity = true;
            return builder.ConnectionString;
        }

        if (string.IsNullOrWhiteSpace(profile.CredentialKey))
        {
            throw new CredentialNotConfiguredException(profile.Environment.ToString());
        }

        var credential = store.TryRead(profile.CredentialKey);
        if (credential is null)
        {
            throw new CredentialNotConfiguredException(profile.Environment.ToString());
        }

        builder.IntegratedSecurity = false;
        builder.UserID = credential.Value.UserName;
        builder.Password = credential.Value.Password;
        return builder.ConnectionString;
    }
}

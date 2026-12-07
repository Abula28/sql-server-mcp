using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Core.Security;
using SqlServer.ReadOnly.Infrastructure.Connections;

namespace SqlServer.ReadOnly.Infrastructure.Security;

/// <summary>
/// Maps exceptions to a small, fixed set of caller-safe categories. Raw exception messages
/// (which can contain server names, T-SQL text, or driver-internal detail) are never
/// returned to MCP callers or written to logs.
/// </summary>
public sealed class ErrorSanitizer : IErrorSanitizer
{
    public SanitizedError Sanitize(Exception exception) => exception switch
    {
        CredentialNotConfiguredException => new SanitizedError("credential_not_configured", "No credential is configured for this environment. Contact an administrator to provision one via the Setup utility."),
        CredentialStoreAccessException credEx => new SanitizedError("credential_retrieval_failure", $"Windows Credential Manager could not be read (Win32 error {credEx.Win32Error})."),
        EnvironmentNotAllowedException => new SanitizedError("environment_not_allowed", "The requested environment is not configured on this server."),
        PermissionValidationFailedException permEx => new SanitizedError("permission_validation_failed", $"The database principal for this environment failed a permission check: {string.Join("; ", permEx.Findings)}. Contact a DBA before proceeding."),
        OperationCanceledException => new SanitizedError("timeout_or_cancelled", "The operation was cancelled or exceeded its configured timeout."),
        SqlException sqlEx => new SanitizedError("database_error", $"The database rejected the request (error class {sqlEx.Class})."),
        ArgumentException => new SanitizedError("invalid_argument", "One or more arguments were invalid."),
        _ => new SanitizedError("internal_error", "An internal error occurred while processing the request."),
    };
}

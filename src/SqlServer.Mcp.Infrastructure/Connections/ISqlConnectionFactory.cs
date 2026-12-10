using Microsoft.Data.SqlClient;
using SqlServer.Mcp.Core;

namespace SqlServer.Mcp.Infrastructure.Connections;

public interface ISqlConnectionFactory
{
    Task<SqlConnection> OpenAsync(SqlEnvironment environment, CancellationToken cancellationToken);
}

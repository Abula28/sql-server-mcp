using Microsoft.Data.SqlClient;
using SqlServer.ReadOnly.Core;

namespace SqlServer.ReadOnly.Infrastructure.Connections;

public interface ISqlConnectionFactory
{
    Task<SqlConnection> OpenAsync(SqlEnvironment environment, CancellationToken cancellationToken);
}

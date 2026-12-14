using Microsoft.Data.SqlClient;
using Testcontainers.MsSql;

namespace SqlServer.Mcp.Execution.IntegrationTests;

/// <summary>
/// Starts one disposable, isolated SQL Server container (via Testcontainers) shared by every
/// test in <see cref="SqlServerCollection"/>. This is a REAL SQL Server instance — not a mock,
/// not a fake, not a connection to any company database — running entirely inside a Docker
/// container this fixture creates and tears down itself. The container uses the official
/// `mcr.microsoft.com/mssql/server` image with a randomly generated password known only to this
/// fixture; nothing here ever touches a real credential, a real server, or a real company
/// database, satisfying the same constraint the rest of this project's test suite already
/// follows for Windows Credential Manager (see `WindowsCredentialStoreTests`).
///
/// <b>Docker availability is NOT assumed.</b> If Docker (or any other requirement
/// Testcontainers needs) is unavailable, <see cref="InitializeAsync"/> catches the failure and
/// records it in <see cref="UnavailableReason"/> instead of throwing — every test in this
/// assembly must call <see cref="SqlServerIntegrationTestBase.SkipIfContainerUnavailable"/> (or
/// equivalently check <see cref="IsAvailable"/>) as its first line, so the test run reports
/// those tests as SKIPPED, never a false PASS and never a confusing FAIL that looks like a
/// product defect. See `docs/LIMITATIONS.md` "SQL Server integration testing requires Docker"
/// for the exact blocker this project hit and how to run this suite somewhere Docker exists.
/// </summary>
public sealed class SqlServerContainerFixture : IAsyncLifetime
{
    private MsSqlContainer? _container;

    public bool IsAvailable { get; private set; }

    public string? UnavailableReason { get; private set; }

    public string ConnectionString =>
        IsAvailable
            ? _container!.GetConnectionString()
            : throw new InvalidOperationException("The SQL Server container is not available in this test run. Check UnavailableReason / call SkipIfContainerUnavailable first.");

    public async Task InitializeAsync()
    {
        try
        {
            _container = new MsSqlBuilder("mcr.microsoft.com/mssql/server:2022-latest").Build();
            await _container.StartAsync().ConfigureAwait(false);
            IsAvailable = true;
        }
        catch (Exception ex)
        {
            // Deliberately broad: Docker-not-installed, Docker-daemon-not-running, no
            // permission to the Docker socket, and "image pull failed because there is no
            // network access" all surface as different exception types depending on platform
            // and Testcontainers version — none of them indicate a defect in THIS project, so
            // all of them are treated identically: integration tests are unavailable this run.
            UnavailableReason =
                $"Could not start a disposable SQL Server container via Testcontainers: {ex.GetType().Name}: {ex.Message}. " +
                "Docker (or an equivalent container runtime Testcontainers can reach) is required to run this test assembly — " +
                "see docs/LIMITATIONS.md 'SQL Server integration testing requires Docker' for setup instructions. " +
                "This is an environment limitation, not a product defect; these tests report Skipped, not Passed or Failed.";
            IsAvailable = false;
        }
    }

    public async Task DisposeAsync()
    {
        if (_container is not null)
        {
            await _container.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async Task<SqlConnection> OpenConnectionAsync(CancellationToken cancellationToken = default)
    {
        var connection = new SqlConnection(ConnectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        return connection;
    }
}

[CollectionDefinition(Name)]
public sealed class SqlServerCollection : ICollectionFixture<SqlServerContainerFixture>
{
    public const string Name = "SQL Server container";
}

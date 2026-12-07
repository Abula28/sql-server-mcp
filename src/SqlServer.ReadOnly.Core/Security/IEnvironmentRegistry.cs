namespace SqlServer.ReadOnly.Core.Security;

/// <summary>
/// Administrator-controlled registry of the only environments (and their connection targets)
/// the server will ever use. Built once at startup from server-side configuration; MCP
/// callers select an environment by name but can never introduce a new one.
/// </summary>
public interface IEnvironmentRegistry
{
    IReadOnlyList<SqlEnvironment> ConfiguredEnvironments { get; }

    bool TryGetProfile(SqlEnvironment environment, out EnvironmentProfile profile);
}

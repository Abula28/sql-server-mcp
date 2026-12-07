namespace SqlServer.ReadOnly.Core;

/// <summary>
/// Strictly enumerated set of environments the server is allowed to target.
/// Production is intentionally absent — there is no code path that can select it.
/// </summary>
public enum SqlEnvironment
{
    Dev = 0,
    Preprod = 1,
}

public static class SqlEnvironmentParser
{
    /// <summary>
    /// Parses a caller-supplied environment string against the strict allowlist.
    /// Unknown values (including "Production", "Prod", "Live", etc.) are rejected, never
    /// coerced or defaulted.
    /// </summary>
    public static bool TryParse(string? value, out SqlEnvironment environment)
    {
        environment = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        switch (value.Trim().ToUpperInvariant())
        {
            case "DEV":
                environment = SqlEnvironment.Dev;
                return true;
            case "PREPROD":
                environment = SqlEnvironment.Preprod;
                return true;
            default:
                return false;
        }
    }
}

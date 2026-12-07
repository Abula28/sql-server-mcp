using SqlServer.ReadOnly.Core;
using SqlServer.ReadOnly.Infrastructure.Credentials;

// ---------------------------------------------------------------------------------------
// Manual credential provisioning utility.
//
// This program is operated BY A HUMAN, DIRECTLY, in an interactive terminal. It is never
// invoked by the MCP server, by Claude Code, or by any automated agent. Its sole purpose is
// to store a SQL authentication credential in Windows Credential Manager (DPAPI-protected,
// scoped to the current Windows user) so that the MCP server process can later look it up by
// key — without the credential ever appearing in a config file, environment variable,
// command-line argument, or any text any AI agent could read.
//
// If the target environment uses Windows Integrated Authentication (the default), you do
// NOT need to run this utility at all — there is nothing to provision.
// ---------------------------------------------------------------------------------------

Console.WriteLine("SqlServer.ReadOnly.Mcp — Manual Credential Provisioning Utility");
Console.WriteLine("================================================================");
Console.WriteLine();
Console.WriteLine("This tool must be run manually by a developer or DBA, in a trusted terminal.");
Console.WriteLine("It is never invoked by Claude Code or the MCP server.");
Console.WriteLine();

var store = new WindowsCredentialStore();

while (true)
{
    Console.WriteLine("Choose an action:");
    Console.WriteLine("  1) Provision (write) a credential");
    Console.WriteLine("  2) Check whether a credential is already configured");
    Console.WriteLine("  3) Delete a credential");
    Console.WriteLine("  4) Exit");
    Console.Write("> ");
    var choice = Console.ReadLine()?.Trim();

    switch (choice)
    {
        case "1":
            Provision(store);
            break;
        case "2":
            Check(store);
            break;
        case "3":
            Delete(store);
            break;
        case "4":
        case null:
            return;
        default:
            Console.WriteLine("Unrecognized choice.");
            break;
    }

    Console.WriteLine();
}

static SqlEnvironment? PromptEnvironment()
{
    Console.Write("Environment (Dev/Preprod): ");
    var input = Console.ReadLine();
    if (!SqlEnvironmentParser.TryParse(input, out var environment))
    {
        Console.WriteLine("Invalid environment. Only 'Dev' and 'Preprod' are accepted — Production is never valid.");
        return null;
    }

    return environment;
}

static void Provision(WindowsCredentialStore store)
{
    var environment = PromptEnvironment();
    if (environment is null) return;

    Console.Write("Credential key (must match 'CredentialKey' in appsettings.json for this environment): ");
    var credentialKey = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(credentialKey))
    {
        Console.WriteLine("Credential key cannot be empty.");
        return;
    }

    Console.Write("SQL login user name: ");
    var userName = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(userName))
    {
        Console.WriteLine("User name cannot be empty.");
        return;
    }

    Console.Write("Password (input hidden): ");
    var password = ReadMaskedInput();
    Console.WriteLine();

    if (string.IsNullOrEmpty(password))
    {
        Console.WriteLine("Password cannot be empty. Aborting.");
        return;
    }

    Console.Write($"Confirm: store credential for {environment} under key '{credentialKey}'? (yes/no): ");
    if (Console.ReadLine()?.Trim().ToLowerInvariant() != "yes")
    {
        Console.WriteLine("Aborted.");
        return;
    }

    try
    {
        store.Write(credentialKey, userName, password);
        Console.WriteLine("Credential stored in Windows Credential Manager (DPAPI-protected, current user only).");
        Console.WriteLine("Remember to set UseIntegratedAuth=false and CredentialKey accordingly in appsettings.json.");
    }
    finally
    {
        // NOTE: reassigning `password` to a new string (e.g. `password = new string('\0', ...)`)
        // would NOT clear the original plaintext — strings are immutable, so that just
        // abandons the old reference while its bytes remain on the heap. SecretMemory.Zero
        // pins the EXISTING string's backing buffer and overwrites it in place.
        SecretMemory.Zero(password);
    }
}

static void Check(WindowsCredentialStore store)
{
    Console.Write("Credential key: ");
    var credentialKey = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(credentialKey))
    {
        Console.WriteLine("Credential key cannot be empty.");
        return;
    }

    var credential = store.TryRead(credentialKey);
    Console.WriteLine(credential is null
        ? "No credential is configured for that key."
        : $"A credential IS configured for that key (user name: {credential.Value.UserName}). The password itself is never displayed.");
}

static void Delete(WindowsCredentialStore store)
{
    Console.Write("Credential key to delete: ");
    var credentialKey = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(credentialKey))
    {
        Console.WriteLine("Credential key cannot be empty.");
        return;
    }

    Console.Write($"Confirm delete credential '{credentialKey}'? (yes/no): ");
    if (Console.ReadLine()?.Trim().ToLowerInvariant() != "yes")
    {
        Console.WriteLine("Aborted.");
        return;
    }

    Console.WriteLine(store.Delete(credentialKey) ? "Deleted." : "No credential found for that key.");
}

static string ReadMaskedInput()
{
    // A List<char> (rather than StringBuilder) is used so the buffer can be explicitly
    // zeroed in `finally` — StringBuilder.Clear() only resets Length, it does not overwrite
    // the characters already written into its internal array.
    var buffer = new List<char>();
    try
    {
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Count > 0) buffer.RemoveAt(buffer.Count - 1);
                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                buffer.Add(key.KeyChar);
            }
        }

        return new string(buffer.ToArray());
    }
    finally
    {
        for (var i = 0; i < buffer.Count; i++)
        {
            buffer[i] = '\0';
        }
    }
}

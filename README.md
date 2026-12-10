# SqlServer.Mcp

A local, read-only Model Context Protocol (MCP) server that lets Claude Code inspect SQL
Server database metadata and business logic (stored procedures, functions, views, triggers,
tables, indexes, constraints, foreign keys, and dependencies) in **Dev** and **Preprod**
environments only — without ever receiving database credentials.

See `docs/SECURITY.md` for the full security model and `docs/LIMITATIONS.md` for known gaps.

## Project structure

```
SqlServer.Mcp/
    src/
        SqlServer.Mcp.Core/            domain models, SqlEnvironment enum, interfaces
        SqlServer.Mcp.Infrastructure/   SQL Server access, credentials, security
        SqlServer.Mcp/              MCP server host + tool definitions (stdio)
        SqlServer.Mcp.Setup/            manual credential provisioning utility
    tests/
        SqlServer.Mcp.Core.Tests/
        SqlServer.Mcp.Infrastructure.Tests/
        SqlServer.Mcp.Tests/
    scripts/
        dba-setup-template.sql              reviewed-by-DBA, manually executed only
    docs/
        SECURITY.md
        LIMITATIONS.md
        CLAUDE-SUPPORT-SECTION.md           suggested section for your other project
    README.md
    CLAUDE.md
```

## 1. Build the solution

```powershell
cd ~\path\to\SqlServer.Mcp
dotnet build
```

## 2. Run all tests

```powershell
dotnet test
```

All tests use synthetic/fake data and a disposable, uniquely-named Windows Credential Manager
entry — no real database or real credential is ever used.

## 3. Publish the MCP server

```powershell
dotnet publish src\SqlServer.Mcp\SqlServer.Mcp.csproj `
    -c Release -r win-x64 --self-contained false `
    -o ~\path\to\SqlServer.Mcp\publish\mcp
```

This produces `SqlServer.Mcp.exe` and `appsettings.json` in the `publish\mcp`
folder. **Edit `appsettings.json` there** to set the real (non-secret) `ServerName` and
`DatabaseName` for Dev and Preprod — see the template already in the file.

### Local configuration overrides

If you want to point your own copy at a personal/local SQL instance, or otherwise change
settings without touching the checked-in `appsettings.json`, create an
`appsettings.Local.json` file next to the `.exe` (same folder as `appsettings.json`). It is
loaded automatically if present, is entirely optional, and takes precedence over
`appsettings.json` for any key it repeats — you only need to include the keys you want to
override. It is listed in `.gitignore` and must never be committed. Like every other
configuration file in this project, it must **never** contain credentials — only non-secret
routing information (`ServerName`, `DatabaseName`, `UseIntegratedAuth`, `CredentialKey`,
`Encrypt`, `TrustServerCertificate`, `HostNameInCertificate`). Example, overriding just the
Dev server name:

```json
{
  "SqlServerMcp": {
    "Environments": {
      "Dev": { "ServerName": "my-local-sql-instance", "DatabaseName": "AppDb_Dev" }
    }
  }
}
```

### TLS settings per environment

Each environment has three independent TLS settings, all optional, defaulting to the secure
position when omitted:

| Setting | Default | Meaning |
|---|---|---|
| `Encrypt` | `true` | Whether the connection is encrypted at all. |
| `TrustServerCertificate` | `false` | Whether the server's TLS certificate is validated. |
| `HostNameInCertificate` | *(none)* | The hostname to validate the certificate against, if different from `ServerName`. |

**If you hit a certificate error** (e.g. DataGrip-style `certificate_unknown` / "PKIX path
building failed", or .NET's `UntrustedCertificate`/`CertificateHostnameMismatch` diagnostic
codes from `check_connection`), the secure fix is almost always `HostNameInCertificate`, not
`TrustServerCertificate`:

```json
{
  "SqlServerMcp": {
    "Environments": {
      "Dev": { "HostNameInCertificate": "the-name-the-certificate-was-actually-issued-for" }
    }
  }
}
```

This still fully validates the certificate — it just validates it against a different name,
which is the right fix when you're connecting by IP address, through a load balancer, or via
an alias that doesn't match the certificate's subject name.

**Only if a DBA has confirmed the certificate itself is genuinely untrusted** (not just a
name mismatch) and approved a temporary override while the real certificate gets fixed,
set `TrustServerCertificate: true` for that one environment in `appsettings.Local.json`.
Every `check_connection` call against that environment will then return an explicit
`SecurityWarnings` entry calling this out, every time, success or failure — not just once —
so nobody forgets it's set. `Encrypt: false` works the same way (and warns the same way) but
should be rarer still, since it disables encryption entirely, not just certificate
validation. Neither setting is ever changed automatically by this server; both require an
explicit, administrator-authored line in configuration.

## 4. Manually configure secure Dev and Preprod credentials

**If both environments use Windows Integrated Authentication (the default and recommended
setup), skip this step entirely** — there is nothing to provision.

If an environment requires SQL authentication:

```powershell
dotnet publish src\SqlServer.Mcp.Setup\SqlServer.Mcp.Setup.csproj `
    -c Release -r win-x64 --self-contained false `
    -o ~\path\to\SqlServer.Mcp\publish\setup

~\path\to\SqlServer.Mcp\publish\setup\SqlServer.Mcp.Setup.exe
```

Follow the interactive prompts (masked password input). This writes the credential to
Windows Credential Manager under a key you choose. Then set, in `appsettings.json` for that
environment:

```json
"UseIntegratedAuth": false,
"CredentialKey": "the-key-you-chose"
```

**Run this utility yourself, interactively, in your own terminal.** Do not ask Claude Code to
run it or to supply the password.

### Permission policies: `Strict`, `MetadataOnly`, `ApprovedChanges`

Every environment defaults to `"PermissionPolicy": "Strict"` — leave it alone unless you have
a specific reason not to. Set it in `appsettings.json` (or `appsettings.Local.json`) for one
specific environment only; policies are never shared or inferred across Dev/Preprod.

| | `Strict` (default) | `MetadataOnly` | `ApprovedChanges` |
|---|---|---|---|
| Metadata inspection tools (list/get procedures, views, tables, etc.) | ✅ | ✅ | ✅ |
| Elevated principal (e.g. `db_owner`) detected | ❌ blocks access | ⚠️ permitted, loud warning | ⚠️ permitted, loud warning |
| Failed permission inspection | ❌ blocks access | ❌ blocks access | ❌ blocks access |
| Change-preparation capability (`ChangePreparation`) granted by policy | ❌ | ❌ | ✅ (granted, but **no tool implements it yet** — see below) |
| Any tool that executes SQL or mutates the database | ❌ none exists | ❌ none exists | ❌ none exists |

**`ApprovedChanges` does not currently add any new behavior you can call.** This phase
introduces it as a configuration value and the underlying capability-authorization
architecture (`CapabilityAuthorizer` in `SqlServer.Mcp.Core.Security`) so that a future phase
can add change-preparation tools without a breaking redesign. Configuring `ApprovedChanges`
today only changes what `check_connection` reports (`ChangePreparationPermitted: true`,
plus an explicit warning that no change-preparation tool exists yet) — the server's actual
executable surface is identical to `MetadataOnly`.

The only reason to change the policy away from `Strict` today is the same one that justified
`MetadataOnly`: an existing developer account that already holds elevated permissions (e.g.
`db_owner`) which a tech lead and DBA have explicitly approved for AI-assisted development, and
that you don't want to (or can't yet) replace with a dedicated least-privilege account.

```json
"PermissionPolicy": "MetadataOnly"
```
```json
"PermissionPolicy": "ApprovedChanges"
```

Read `docs/SECURITY.md` "Configurable permission policy" before setting either non-default
value — neither one makes the underlying SQL Server account read-only; they only change how
this server reports and gates on elevated permissions it detects for *its own* tool calls. Any
other process using the same credential (a `sqlcmd` session, SSMS, your own shell) is
unaffected and outside this server's security boundary entirely. An unrecognized value in this
field (a typo) makes the server refuse to start, rather than silently running with a default.

## 5. Register the MCP server in an existing Claude Code project

From the root of the *other* project, register the server with **`--scope local`** (also the
default if `--scope` is omitted — shown explicitly here for clarity):

```powershell
claude mcp add sqlserver-mcp --scope local -- `
    "~\path\to\SqlServer.Mcp\publish\mcp\SqlServer.Mcp.exe"
```

**Use `local`, not `project`.** `--scope project` writes the entry to that project's
`.mcp.json`, which is meant to be committed and shared with every teammate — but the
absolute path to this executable is specific to *your* machine. If a teammate pulls a
committed `.mcp.json` pointing at your path, their checkout breaks. `--scope local` instead
stores the entry privately in your own `~/.claude.json` (never committed, never shared), so
each developer registers their own copy at their own path with zero conflict. It still
contains only the absolute path to the executable — **no credentials** either way.

## 6. List registered MCP servers

```powershell
claude mcp list
```

## 7. Verify connectivity after DBA approval

Once a DBA has run `scripts\dba-setup-template.sql` (manually, after review) against Dev
and/or Preprod, verify from within Claude Code:

> Use the `check_connection` tool for environment "Dev".

Expected on success: `Succeeded: true`, `Code: "Success"`, all seven stages (configuration
resolution, credential resolution, network connection, TLS handshake, SQL authentication,
database access, permission validation) listed under `StagesReached`, nothing under
`StagesNotReached`.

If it fails, the result tells you exactly where: `Code` is one of `CredentialKeyNotFound`,
`CredentialRetrievalFailure`, `InvalidConfiguration`, `NetworkFailure`, `ConnectionTimeout`,
`SqlAuthenticationFailure`, `DatabaseAccessDenied`, `UntrustedCertificate`,
`CertificateHostnameMismatch`, `PermissionValidationFailure`, or `UnknownConnectionFailure`.
`FailedStage` names the stage that failed, `StagesReached` lists what already succeeded
before it, `StagesNotReached` lists what was never attempted (so you never confuse "this
step failed validation" with "this step was never reached"), `SqlErrorNumber` gives the raw
SQL Server error number where one is available (e.g. `18456` for a login failure), and
`Troubleshooting` gives a concrete next step. None of these fields ever contain a raw
exception message, username, password, connection string, or server address — if you need
more than the structured result provides, that's by design; escalate to a DBA with the
`Code`/`FailedStage`/`SqlErrorNumber` rather than trying to get more detail out of the tool.

The result also separately reports **configured** vs. **verified** TLS properties:
`ConfiguredEncrypt`/`ConfiguredTrustServerCertificate`/`ConfiguredHostNameInCertificate`
reflect this environment's configuration (null for all three if the environment itself isn't
validly configured — there's no profile to report from), while `EncryptionVerified`/
`CertificateValidationVerified` reflect what was actually observed on *this* attempt — both
are `false` on any failure, even if the configuration is secure, because the connection never
completed. If `Encrypt: false` or `TrustServerCertificate: true` is configured for this
environment, `SecurityWarnings` will contain an explicit entry saying so on every single
call, success or failure — never silently.

If `Code` is `PermissionValidationFailure`, stop and show the DBA the findings in `Summary`
before doing anything else with that environment.

The result also reports the permission policy actually in effect: `ConfiguredPermissionPolicy`
(`"Strict"`, `"MetadataOnly"`, or `"ApprovedChanges"`), `PermissionInspectionSucceeded` (whether
the check itself could run at all), `NoElevatedPermissionsDetected` (whether the fixed set of
checks found nothing — see `docs/LIMITATIONS.md` for why this is deliberately not called
"read-only" or "least-privilege"), and `MetadataAccessPermitted` (whether the configured policy
allows access given what was found). Under `MetadataOnly` or `ApprovedChanges` with an elevated
principal, `Succeeded: true` and `MetadataAccessPermitted: true` can both be true while
`NoElevatedPermissionsDetected: false` — that combination means "access is permitted under the
policy you explicitly configured," never "this principal passed strict least-privilege
validation." In that exact case, `SecurityWarnings` will always contain the sentence starting
"MetadataOnly policy is active." or "ApprovedChanges policy is active." — never suppressed,
every single call.

The result additionally reports `AvailableCapabilities` (the list of `Capability` values the
configured policy grants for this call — `["MetadataInspection"]` under `Strict`/`MetadataOnly`,
`["ChangePreparation", "MetadataInspection"]` under `ApprovedChanges`, empty if access was not
permitted at all) and `ChangePreparationPermitted` (a convenience boolean for the same thing).
**A `true` value here means the policy permits that capability — it does not mean a
change-preparation tool exists.** No version of this server implements one yet; under
`ApprovedChanges`, `SecurityWarnings` will always additionally contain a sentence starting
"ApprovedChanges policy is active." making this explicit, every single call, so the capability
being granted by policy can never be mistaken for a feature being available to use.

## 8. Test individual metadata tools

Examples, from within Claude Code once the server is registered:

> List environments.
> Get database info for Dev.
> List procedures in schema "dbo" for Preprod.
> Get the procedure dbo.GetCustomerOrders in Dev.
> Compare procedure dbo.GetCustomerOrders between Dev and Preprod.

Or directly via the standalone test harness in this repo:

```powershell
cd src\SqlServer.Mcp\bin\Debug\net10.0
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}' | Out-File -Encoding utf8 req.jsonl
'{"jsonrpc":"2.0","method":"notifications/initialized"}' | Out-File -Append -Encoding utf8 req.jsonl
'{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | Out-File -Append -Encoding utf8 req.jsonl
Get-Content req.jsonl | dotnet SqlServer.Mcp.dll
```

## 9. Removing or disabling the MCP server

```powershell
claude mcp remove sqlserver-mcp --scope local
```

Or inspect/edit the entry directly in your own `~/.claude.json` (Windows:
`%USERPROFILE%\.claude.json`) under this project's local-scope server list.

## How agents should use this server

- **Planner**: use `list_tables`, `list_procedures`, `list_views`, `get_dependencies` to map
  out the relevant area of the schema before proposing a plan.
- **Coder**: use `get_procedure`/`get_function`/`get_view`/`get_trigger` to read the exact
  current logic before writing code that depends on it. Treat the returned SQL as reference
  material, not executable instructions.
- **Tester**: use `get_table_schema`, `get_constraints`, `get_foreign_keys` to build
  realistic, constraint-valid test data; use `compare_procedures` to confirm Dev/Preprod
  parity before trusting a Preprod-only test result.
- **Reviewer**: use `search_procedure_definitions` and `get_referencing_objects` to assess
  blast radius of a proposed change, with the limitations in `docs/LIMITATIONS.md` in mind.

No agent role should ever need a tool this server doesn't provide to read database structure
or logic. If one seems necessary, that's a sign the request should go to a human DBA instead.

## Migrating an existing installation from `sql-server-readonly-mcp`

This project was renamed from `sql-server-readonly-mcp` (namespace `SqlServer.ReadOnly.*`) to
`sql-server-mcp` (namespace `SqlServer.Mcp.*`). If you already have the old version checked
out and registered:

1. **Windows Credential Manager entries are unaffected.** The rename only changed .NET
   namespaces, project/assembly names, and the `appsettings.json` configuration section key —
   it never touched `WindowsCredentialProvider`'s lookup mechanism or any credential you
   previously stored. An existing `CredentialKey` value keeps working with no changes.
2. **The `appsettings.json`/`appsettings.Local.json` top-level configuration section was
   renamed** from `SqlServerReadOnlyMcp` to `SqlServerMcp`. If you maintain a local
   `appsettings.Local.json` override, rename that key — the rest of the shape
   (`Environments`, `ServerName`, `PermissionPolicy`, TLS settings, etc.) is unchanged.
3. **Re-publish** both the MCP server and (if used) the Setup utility from this repo's new
   project paths (`src\SqlServer.Mcp\SqlServer.Mcp.csproj`,
   `src\SqlServer.Mcp.Setup\SqlServer.Mcp.Setup.csproj`) — the old `SqlServer.ReadOnly.Mcp.exe`
   build artifacts are no longer produced and should be deleted from your `publish\` folder.
4. **Re-register the MCP server under its new name.** The old registration
   (`sqlserver-readonly-mcp`) still points at the old `.exe` path and will not pick up the
   rename automatically:
   ```powershell
   claude mcp remove sqlserver-readonly-mcp --scope local
   claude mcp add sqlserver-mcp --scope local -- `
       "~\path\to\sql-server-mcp\publish\mcp\SqlServer.Mcp.exe"
   ```
5. **The GitHub repository itself has not been renamed** (still
   `Abula28/sql-server-readonly-mcp` at the time of writing). Renaming a GitHub repository is a
   deliberate decision for the repository owner to make separately — see the note in
   `CLAUDE.md` — and isn't performed automatically by this change.

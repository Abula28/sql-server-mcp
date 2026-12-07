# CLAUDE.md — SqlServer.ReadOnly.Mcp

This file governs any AI agent (Claude Code or otherwise) working **inside this repository**
(building, testing, or extending the MCP server itself). It is not the file meant for your
*other* project that will consume this server — see `docs/CLAUDE-SUPPORT-SECTION.md` for that.

## Non-negotiable rules for agents working in this repo

1. **Never add a tool, resource, or code path that accepts a credential, connection string,
   or password as input.** Credentials come only from Windows Integrated Authentication or
   Windows Credential Manager (via `SqlServer.ReadOnly.Infrastructure.Credentials`), read
   only by `SqlServer.ReadOnly.Setup` (the manual provisioning utility) and
   `WindowsCredentialProvider` (read-only, used by the running MCP server).
2. **Never add `EXEC`/`EXECUTE`, dynamic SQL, or any tool that lets a caller supply arbitrary
   SQL text.** Every repository method maps to exactly one fixed, parameterized SQL
   statement. If a new capability seems to require dynamic SQL, it does not belong in this
   project.
3. **Never add a `Production` (or equivalent) value to `SqlEnvironment`.** The enum has
   exactly two members: `Dev`, `Preprod`. This is enforced by `SqlEnvironmentParser` and
   covered by tests in `SqlServer.ReadOnly.Core.Tests`.
4. **Never run `scripts/dba-setup-template.sql` or any DBA script against a real database.**
   These are reviewed-by-a-human-DBA templates only.
5. **Never run `SqlServer.ReadOnly.Setup` with real credentials during development.** Tests
   and local runs must use synthetic/fake credentials only (see
   `WindowsCredentialStoreTests`, which uses a disposable, randomly-named test key).
6. **Keep stdout clean.** The MCP server communicates over stdio; stdout must carry only
   JSON-RPC frames. All logging goes through `ILogger` configured to write to stderr
   (`Program.cs`). Do not add `Console.WriteLine` calls to the `SqlServer.ReadOnly.Mcp`
   project.
7. **Before adding a new metadata tool**, confirm it reads from `sys.*` catalog views only,
   takes caller input exclusively as validated, parameterized arguments, and returns bounded,
   paginated results. Add a corresponding entry to `ToolInventoryTests.ExpectedToolNames` and
   to `ForbiddenNameFragments` review.
8. **Run the full test suite (`dotnet test`) before considering any change complete.** There
   is no live SQL Server in CI or local dev for this repo — tests use fakes/mocks and a real
   (but disposable, uniquely-keyed) Windows Credential Manager entry. Do not claim a change
   is "verified against a real database" unless you actually connected to a disposable test
   instance and say so explicitly.
9. **Do not weaken `IErrorSanitizer`, `ISecretRedactor`, or `PermissionValidator`'s fail-closed
   behavior** to make a test pass or a feature more convenient. If a test is failing because
   validation correctly rejects bad input, fix the input, not the validation.

## Useful context

- `docs/SECURITY.md` — the security model and threat model this server is built against.
- `docs/LIMITATIONS.md` — known gaps (dependency metadata, encrypted modules, diff
  granularity, redaction coverage).
- `scripts/dba-setup-template.sql` — the only sanctioned way a database principal gets
  created for this server, and it requires manual DBA review and execution.

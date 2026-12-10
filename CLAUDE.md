# CLAUDE.md — SqlServer.Mcp

This file governs any AI agent (Claude Code or otherwise) working **inside this repository**
(building, testing, or extending the MCP server itself). It is not the file meant for your
*other* project that will consume this server — see `docs/CLAUDE-SUPPORT-SECTION.md` for that.

## Non-negotiable rules for agents working in this repo

1. **Never add a tool, resource, or code path that accepts a credential, connection string,
   or password as input.** Credentials come only from Windows Integrated Authentication or
   Windows Credential Manager (via `SqlServer.Mcp.Infrastructure.Credentials`), read
   only by `SqlServer.Mcp.Setup` (the manual provisioning utility) and
   `WindowsCredentialProvider` (read-only, used by the running MCP server).
2. **Never add `EXEC`/`EXECUTE`, dynamic SQL, or any tool that lets a caller supply arbitrary
   SQL text.** Every repository method maps to exactly one fixed, parameterized SQL
   statement. If a new capability seems to require dynamic SQL, it does not belong in this
   project.
3. **Never add a `Production` (or equivalent) value to `SqlEnvironment`.** The enum has
   exactly two members: `Dev`, `Preprod`. This is enforced by `SqlEnvironmentParser` and
   covered by tests in `SqlServer.Mcp.Core.Tests`.
4. **Never run `scripts/dba-setup-template.sql` or any DBA script against a real database.**
   These are reviewed-by-a-human-DBA templates only.
5. **Never run `SqlServer.Mcp.Setup` with real credentials during development.** Tests
   and local runs must use synthetic/fake credentials only (see
   `WindowsCredentialStoreTests`, which uses a disposable, randomly-named test key).
6. **Keep stdout clean.** The MCP server communicates over stdio; stdout must carry only
   JSON-RPC frames. All logging goes through `ILogger` configured to write to stderr
   (`Program.cs`). Do not add `Console.WriteLine` calls to the `SqlServer.Mcp`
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
10. **`Capability.ChangePreparation` (granted only under `PermissionPolicy.ApprovedChanges`)
    means "prepare an artifact for independent human review," never "execute" or "apply."**
    `ChangeProposalTools` (`SqlServer.Mcp/Tools/ChangeProposalTools.cs`) may create, read, list,
    submit-for-review, complete-review, and cancel a `ScriptProposal` — never execute its
    script, never approve/reject/hand it off, and never accept an argument claiming a human did
    either of those as proof. Every change-preparation tool must call
    `ToolSupport.RunCapabilityGatedAsync` (which goes through
    `IPermissionGate.EnsureCapabilityAsync` → `CapabilityAuthorizer`) — never compare
    `PermissionPolicy` values directly in a tool or service.
11. **`IChangeApprovalRecorder` (approve/reject/handoff/expire a proposal) must never be a
    dependency of any `[McpServerToolType]` class, and `SqlServer.Mcp/Program.cs` must never
    register it in the MCP host's DI container.** It is consumed only by the separate,
    human-operated `SqlServer.Mcp.Approval` executable. This is enforced by
    `ToolInventoryTests.NoToolTypeClass_DependsOnTheApprovalRecorder` — if you need a tool to
    react to an approval decision, read the resulting status through
    `IChangeProposalAuthoring`/`get_change_proposal`, never by adding an approval-recording
    dependency to a tool.
12. **A `ScriptProposal`'s `Script`, `Environment`, and `DatabaseName` are immutable after
    creation.** Never add an "edit proposal" tool or method — if a script needs to change,
    cancel the proposal and create a new one. This is what makes "approval refers to the exact
    script content" a structural guarantee rather than a convention to remember.
13. **Do not add arbitrary/dynamic SQL execution, automatic deployment, or any code path that
    runs a proposal's script**, in this project or in `SqlServer.Mcp.Approval`, without the
    separate, explicit, later decision described in `docs/SECURITY.md` "Future execution
    integration." That document is a design boundary, not a standing authorization to build it.
14. **Never describe `SqlServer.Mcp.Approval` as authenticating or authorizing an approver's
    identity — it does not.** It proves only that a human ran a separate executable, not who
    that human is. `ApproverIdentity`/`operatorIdentity` are self-reported, unauthenticated
    free text. Do not add wording to README.md/docs/SECURITY.md that overstates this; see
    "Approval utility identity and authorization boundary" in `docs/SECURITY.md` for the exact
    claim this project does and does not make.
15. **`ProposalTransitions` encodes two deliberate, tested invariants — reconcile code and docs
    together if either ever needs to change, never one without the other:** every non-terminal
    status (`Draft`, `PendingReview`, `PendingApproval`, `Approved`) can expire, and only
    `Draft`/`PendingReview`/`PendingApproval` (never `Approved`) can be cancelled. `LoadAsync` in
    `FileChangeProposalStore` applies expiry unconditionally on every call, not only from
    `GetAsync`/`ListAsync` — any new read or mutation path must go through `LoadAsync` (directly
    or via `MutateAsync`), never read the proposal file by some other means, or it will silently
    reintroduce the "expiry depends on a prior read" bug this project has already fixed once.

## Permanent Git workflow (applies to every future session)

This repository uses a permanent feature-branch and pull-request workflow. There is no
exception for "small" changes.

1. **Never commit or push directly to `main`.** Before starting any work: check
   `git status` for uncommitted changes, confirm the current branch, `git fetch origin`, and
   branch from an up-to-date `main`.
2. **Create a descriptively named feature branch per logical unit of work**:
   `feature/<name>`, `fix/<bug-description>`, `refactor/<description>`, `docs/<description>`,
   or `chore/<description>`. Do not stack a new feature on an unmerged branch without calling
   out that dependency explicitly to the user.
3. **Commit using Conventional Commits**, with logically separated commits — do not mix
   unrelated changes (e.g. a rename and a new feature) into one commit. Never commit
   credentials, local configuration (`appsettings.*.Local.json`), generated secrets, or
   internal infrastructure details.
4. **Run `dotnet build` and `dotnet test` (all green) before opening a pull request.**
5. **Push the feature branch and open a pull request targeting `main`**, with a title and a
   description covering implementation details, test results, security implications,
   configuration changes, and migration instructions where relevant.
6. **Never force-push, never merge your own pull request, and never discard unrelated local
   changes.** A human reviews and merges every pull request into `main`.
7. **Renaming the GitHub repository itself is a separate, deliberate decision for the
   repository owner** — do not do this as part of any code change. The current remote is
   `Abula28/sql-server-readonly-mcp`; document (don't perform) any suggested rename.

## Useful context

- `docs/SECURITY.md` — the security model and threat model this server is built against.
- `docs/LIMITATIONS.md` — known gaps (dependency metadata, encrypted modules, diff
  granularity, redaction coverage).
- `scripts/dba-setup-template.sql` — the only sanctioned way a database principal gets
  created for this server, and it requires manual DBA review and execution.
- This project was renamed from `SqlServer.ReadOnly.*` / `sql-server-readonly-mcp` to
  `SqlServer.Mcp.*` / `sql-server-mcp` — see README.md "Migrating an existing installation"
  for compatibility notes (Windows Credential Manager entries are unaffected).

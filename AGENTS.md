# AGENTS.md — SqlServer.Mcp

This file governs any AI agent (not only Claude Code) working inside this repository. It
mirrors the rules in `CLAUDE.md`; if the two ever disagree, treat that as a bug and reconcile
them rather than picking one.

## Permanent Git workflow (applies to every future session)

This repository uses a permanent feature-branch and pull-request workflow. There is no
exception for "small" changes.

1. **Never commit or push directly to `main`.** Before starting any work: check `git status`
   for uncommitted changes, confirm the current branch, `git fetch origin`, and branch from an
   up-to-date `main`.
2. **Create a descriptively named feature branch per logical unit of work**:
   `feature/<name>`, `fix/<bug-description>`, `refactor/<description>`, `docs/<description>`,
   or `chore/<description>`. Do not stack a new feature on an unmerged branch without calling
   out that dependency explicitly to the user.
3. **Commit using Conventional Commits**, with logically separated commits — do not mix
   unrelated changes into one commit. Never commit credentials, local configuration
   (`appsettings.*.Local.json`), generated secrets, or internal infrastructure details.
4. **Run `dotnet build` and `dotnet test` (all green) before opening a pull request.**
5. **Push the feature branch and open a pull request targeting `main`**, with a title and a
   description covering implementation details, test results, security implications,
   configuration changes, and migration instructions where relevant.
6. **Never force-push, never merge your own pull request, and never discard unrelated local
   changes.** A human reviews and merges every pull request into `main`.
7. **Renaming the GitHub repository itself is a separate, deliberate decision for the
   repository owner** — do not do this as part of any code change.

## Non-negotiable security rules

See `CLAUDE.md` for the full list (no credential-accepting tool, no dynamic SQL/arbitrary SQL
execution, no `Production` environment, no running DBA scripts or the Setup utility against
real systems, stdout reserved for MCP protocol frames, mandatory permission inspection,
full test suite before considering any change complete). `docs/SECURITY.md` and
`docs/LIMITATIONS.md` have the detailed security model and known gaps.

`ApprovedChanges`/`Capability.ChangePreparation` permit *preparing* a `ScriptProposal`
(`ChangeProposalTools`: create/get/list/submit-for-review/complete-review/cancel) — never
executing, approving, rejecting, or handing one off. `Capability.ExecutionResultInspection`
permits only *reading* an execution's status/result (`ExecutionResultTools`) — never claiming,
starting, or deciding one. `IChangeApprovalRecorder` and `IExecutionLifecycleRecorder` (the
only interfaces that can record a decision or run a script) must never be a dependency of any
MCP tool or registered in `SqlServer.Mcp/Program.cs`'s DI container; only the separate,
human-operated `SqlServer.Mcp.Approval`/`SqlServer.Mcp.Execution` executables consume them —
enforced by `ToolInventoryTests.NoToolTypeClass_DependsOnTheApprovalRecorder`/
`NoToolTypeClass_DependsOnTheExecutionLifecycleRecorder`. A proposal's script, environment, and
database name are immutable after creation — never add an "edit" tool. The only code path that
runs a proposal's script is `SqlScriptExecutor`, invoked only by `SqlServer.Mcp.Execution` —
never add a second one, and never let the MCP host reference it. Always go through
`ToolSupport.RunCapabilityGatedAsync`/`CapabilityAuthorizer` — never compare `PermissionPolicy`
values directly in a tool or service.

`SqlServer.Mcp.Approval`/`SqlServer.Mcp.Execution` prove a human ran a separate process, never
who that human is — never describe either as authenticating or authorizing an
approver's/operator's identity (see `docs/SECURITY.md` "Approval utility identity and
authorization boundary" / "Execution authorization boundary"). Execution additionally requires
its own, independently provisioned SQL credential (`ExecutionCredentialKey`, never equal to
the metadata `CredentialKey`, never Integrated Auth) — `EnvironmentRegistry` checks the
configured key NAMES differ at startup, and `ExecutionConnectionFactory` additionally re-checks
the actual resolved SQL login usernames differ immediately before every connection
(`ExecutionCredentialPrincipalNotIndependentException`); both must keep failing closed if
independence is ever violated or unconfigured — do not weaken either check. Neither check (nor
anything else in this project) can prove the two logins are scoped to different permissions in
SQL Server itself, or that the two processes run under different Windows accounts — Windows
Credential Manager is scoped per Windows user, not per application — those remain DBA/deployment
prerequisites documented in `docs/SECURITY.md`, never something code alone can guarantee. Expiry is applied unconditionally inside
`FileChangeProposalStore.LoadAsync` on every call, not only from reads — any new code path
touching a proposal must go through `LoadAsync`/`MutateAsync`, never read the file by another
means. `ProposalTransitions` encodes several tested invariants: `Draft`/`PendingReview`/
`PendingApproval`/`Approved` can expire, `ExecutionPending`/`Executing` deliberately cannot
(only manual resolution), and only `Draft`/`PendingReview`/`PendingApproval` (never `Approved`)
can be cancelled — change code and docs together if any of these ever needs revisiting.

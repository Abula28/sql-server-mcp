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
executing, approving, rejecting, or handing one off. `IChangeApprovalRecorder` (the only
interface that can record those decisions) must never be a dependency of any MCP tool or
registered in `SqlServer.Mcp/Program.cs`'s DI container; only the separate, human-operated
`SqlServer.Mcp.Approval` executable consumes it — enforced by
`ToolInventoryTests.NoToolTypeClass_DependsOnTheApprovalRecorder`. A proposal's script,
environment, and database name are immutable after creation — never add an "edit" tool. Never
add arbitrary/dynamic SQL execution or automatic deployment without the separate, explicit
decision described in `docs/SECURITY.md` "Future execution integration." Always go through
`ToolSupport.RunCapabilityGatedAsync`/`CapabilityAuthorizer` — never compare `PermissionPolicy`
values directly in a tool or service.

`SqlServer.Mcp.Approval` proves a human ran a separate process, never who that human is —
never describe it as authenticating or authorizing an approver's identity (see
`docs/SECURITY.md` "Approval utility identity and authorization boundary"). Expiry is applied
unconditionally inside `FileChangeProposalStore.LoadAsync` on every call, not only from reads —
any new code path touching a proposal must go through `LoadAsync`/`MutateAsync`, never read
the file by another means. `ProposalTransitions` encodes two tested invariants: every
non-terminal status can expire, and only `Draft`/`PendingReview`/`PendingApproval` (never
`Approved`) can be cancelled — change code and docs together if either ever needs revisiting.

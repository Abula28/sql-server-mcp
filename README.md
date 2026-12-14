# SqlServer.Mcp

A local Model Context Protocol (MCP) server for general SQL Server development in **Dev** and
**Preprod** environments only, without ever giving Claude Code (or any MCP client) a database
credential.

- **Metadata inspection** (always available, every permission policy): stored procedures,
  functions, views, triggers, tables, indexes, constraints, foreign keys, and dependencies.
- **Change preparation** (only under the `ApprovedChanges` policy — see below): preparing a
  proposed SQL script of **any kind** — SELECT, INSERT, UPDATE, DELETE, MERGE, CREATE, ALTER,
  DROP, TRUNCATE, procedure execution, multi-statement/transactional scripts, migrations — as a
  checksummed, immutable proposal for independent review and a human approval decision.
- **Authorized execution** (only under `ApprovedChanges`, only through the separate
  `SqlServer.Mcp.Execution` utility — never through any MCP tool): running an *already
  Approved* script against the target database using its own, independently provisioned
  credential. **No MCP tool anywhere in this project can execute, claim, or approve a script,
  under any policy.** Claude Code (or any MCP client) can prepare a proposal and read back its
  execution result, but cannot cause it to run — see "Authorized SQL script execution" below
  for exactly what is and isn't implemented, and the specific boundary this project relies on.

See `docs/SECURITY.md` for the full security model and `docs/LIMITATIONS.md` for known gaps.

## Project structure

```
SqlServer.Mcp/
    src/
        SqlServer.Mcp.Core/            domain models, SqlEnvironment enum, interfaces,
                                        change-proposal models and state machine
        SqlServer.Mcp.Infrastructure/   SQL Server access, credentials, security,
                                        file-backed change-proposal store
        SqlServer.Mcp/                 MCP server host + tool definitions (stdio)
        SqlServer.Mcp.Setup/            manual credential provisioning utility
        SqlServer.Mcp.Approval/         manual change-proposal approval utility (NOT an MCP tool)
        SqlServer.Mcp.Execution/        manual authorized SQL execution utility (NOT an MCP tool)
    tests/
        SqlServer.Mcp.Core.Tests/
        SqlServer.Mcp.Infrastructure.Tests/
        SqlServer.Mcp.Tests/
        SqlServer.Mcp.Execution.IntegrationTests/   real, disposable SQL Server (Testcontainers) -
                                                     requires Docker; see docs/LIMITATIONS.md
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
entry — no real database or real credential is ever used. One test assembly,
`tests/SqlServer.Mcp.Execution.IntegrationTests`, additionally starts a real, disposable SQL
Server via Testcontainers and requires Docker — if Docker is unavailable, every test in that
assembly reports Skipped (never a false Passed) rather than failing the whole run; see
`docs/LIMITATIONS.md` "SQL Server integration testing requires Docker" for setup instructions.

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
| Change-proposal tools (`create_change_proposal`, review, etc. — see below) | ❌ rejected | ❌ rejected | ✅ |
| `get_execution_result` (read-only execution status/result) | ❌ rejected | ❌ rejected | ✅ |
| Approving, rejecting, or handing off a proposal via any MCP tool | ❌ no such tool exists under any policy |
| Claiming or executing a proposal via any MCP tool | ❌ no such tool exists under any policy |
| Merely enabling `ApprovedChanges` approving/authorizing any specific script | ❌ never — see below |

**`ApprovedChanges` unlocks three things, all gated through the centralized
`CapabilityAuthorizer` (`SqlServer.Mcp.Core.Security`) so `Strict`/`MetadataOnly` reject every
one of them outright:** change-*preparation* MCP tools
(`create_change_proposal`/`get_change_proposal`/`list_change_proposals`/
`submit_change_proposal_for_review`/`complete_change_proposal_review`/`cancel_change_proposal`/
`get_change_proposal_audit_log`), the read-only `get_execution_result` tool, and — for the
*separate, human-operated* utilities only, never for any MCP tool — the ability to approve a
proposal (`SqlServer.Mcp.Approval`) and the ability to execute an approved one
(`SqlServer.Mcp.Execution`). **No MCP tool anywhere in this project — under any policy — can
approve, reject, hand off, claim, or execute a proposal, and configuring `ApprovedChanges` for
an environment never, by itself, authorizes any individual script** — every script still
requires its own independent human review, approval, and (for execution) a separate claim-time
re-verification. See "Authorized SQL script execution" below.

The only reason to change the policy away from `Strict` for metadata-only purposes is the same
one that justified `MetadataOnly`: an existing developer account that already holds elevated
permissions (e.g. `db_owner`) which a tech lead and DBA have explicitly approved for
AI-assisted development, and that you don't want to (or can't yet) replace with a dedicated
least-privilege account. Use `ApprovedChanges` instead of `MetadataOnly` only when you also
want the change-proposal tools enabled for that environment.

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

### Change-management workflow (`ApprovedChanges` only)

This section describes exactly what is implemented today: preparing and reviewing a proposal,
and a human recording an approval/rejection/handoff decision. See "Authorized SQL script
execution" below for the separate, also-human-operated mechanism that can actually run an
approved script — nothing an MCP tool can reach executes SQL, in this section or that one.

**Proposal lifecycle** (see "Authorized SQL script execution" below for the `ExecutionPending`/
`Executing`/`Succeeded`/`Failed`/`ExecutionOutcomeUnknown` states reachable from `Approved`):

```
Draft --submit--> PendingReview --review complete--> PendingApproval --?--> Approved --handoff--> HandedOff
  |                    |                                   |                   |      \
  +------cancel--------+------------cancel-----------------+                   |       --claim--> (see execution lifecycle)
  |                    |                                   |                   |
  +------expires-------+--------------expires---------------+------expires------+
                                                             |
                                                        Rejected
```

- **Draft → PendingReview → PendingApproval**: `create_change_proposal`, `submit_change_proposal_for_review`,
  and `complete_change_proposal_review` — all MCP tools, all usable by Claude Code (or any MCP
  client) under `ApprovedChanges`. A proposal's script, target environment, and target database
  are **immutable from creation** — there is no "edit" tool; if the script needs to change,
  cancel this proposal and create a new one (with its own id and checksum).
- **PendingApproval → Approved/Rejected**, and **Approved → HandedOff**: **only** through the
  separate `SqlServer.Mcp.Approval` utility, run by a human directly in their own terminal. **No
  MCP tool can reach this step.** An MCP tool argument that merely claims "a human approved
  this" is never treated as proof — this is enforced structurally (the approval-recording
  interface is never even registered in the MCP server's dependency injection container), not
  just by convention. See "Approval utility identity and authorization boundary" below for the
  important caveat on exactly what this does and does not guarantee about *who* ran it.
- **`cancel_change_proposal` only withdraws `Draft`, `PendingReview`, or `PendingApproval`
  proposals** — once a human has recorded an `Approved` decision, the proposal can no longer be
  cancelled by its author (an MCP tool call); it can only proceed to `HandedOff` or age into
  `Expired`. This is a deliberate, narrower rule than "any non-terminal status" — allowing an
  AI-callable tool to retract an already-made human decision was judged the wrong direction for
  this one case to move.
- **`Draft`, `PendingReview`, `PendingApproval`, or `Approved` → `Expired`**: automatic, once a
  proposal has aged past `ProposalExpiryHours` (default 168 = 7 days) since creation without
  reaching a terminal outcome. Enforced identically by every operation that touches the
  proposal — `get_change_proposal`, `list_change_proposals`, `submit_change_proposal_for_review`,
  `complete_change_proposal_review`, `cancel_change_proposal`, `get_change_proposal_audit_log`,
  and the approval utility's approve/reject/handoff actions all apply it fresh, every time; it
  never depends on some earlier call having already "noticed" the proposal aged out. Calling any
  of those on an already-expired proposal both persists `Expired` (if it hadn't been already)
  and then correctly rejects the originally requested transition.

**What a proposal contains**: a unique id, target environment/database, the exact script text,
its SHA-256 checksum, purpose, expected effects, identified risks, affected objects (best
effort — may be incomplete, see `docs/LIMITATIONS.md`), verification instructions, optional
rollback instructions plus an explicit `hasReliableRollback` flag (defaults to `false` — a
rollback script's mere presence is never assumed reliable), creation timestamp, and current
status. Every status transition is appended to an audit log (`get_change_proposal_audit_log`)
that never contains credentials or secrets.

**`list_change_proposals` never silently returns an incomplete list.** Its result includes
`OmittedCount` and `OmittedReasons` alongside `Proposals` — if a proposal couldn't be included
(a corrupted record, or one temporarily locked by another in-flight operation), that is reported
explicitly rather than just being absent with no indication anything was skipped. `OmittedCount:
0` means the listing is complete.

**Approving a proposal:**

```powershell
dotnet publish src\SqlServer.Mcp.Approval\SqlServer.Mcp.Approval.csproj `
    -c Release -r win-x64 --self-contained false `
    -o ~\path\to\sql-server-mcp\publish\approval

~\path\to\sql-server-mcp\publish\approval\SqlServer.Mcp.Approval.exe
```

**Critical**: this utility's `ChangeProposalsDirectory` setting (in its own `appsettings.json`,
next to its own `.exe`) must point at the exact same physical directory as the running MCP
server's `ChangeProposalsDirectory` — an absolute, shared path is strongly recommended once you
move past local testing with the default relative path, since each `.exe` otherwise resolves a
relative path against its own folder. The utility shows you the exact script and requires you
to retype its checksum before recording a decision — approval always refers to the exact script
content and target environment, never to a proposal id alone.

**Approval utility identity and authorization boundary — read before relying on this.** Running
`SqlServer.Mcp.Approval` proves a human was directly involved — not an AI, not an MCP tool call,
not an automated process — because it is a separate executable with no MCP tool anywhere wired
to reach the interface it uses. **It does not prove, or even check, WHO that human is.** The
approver/operator identity it records is free-text typed at a console prompt: there is no
Windows identity check, no Active Directory/SSO integration, and nothing in this project stops
that text from being wrong, impersonated, or made up by anyone with access to run the
executable. Process separation (a structural guarantee: AI self-approval is impossible) is not
the same thing as human authentication or authorization (who specifically is allowed to make
this decision) — this project implements the former and explicitly does not implement the
latter. If your organization needs that guarantee, you must supply it yourself (e.g. restrict
who can log into the machine/account this utility runs under, or wrap it in your own
authentication layer) — see `docs/SECURITY.md` "Approval utility identity and authorization
boundary" for the full discussion.

**Configuration** (per-environment `ApprovedChanges`, plus two server-wide settings):

```json
{
  "SqlServerMcp": {
    "ChangeProposalsDirectory": "C:\\shared\\sql-server-mcp\\change-proposals",
    "ProposalExpiryHours": 168,
    "Environments": {
      "Dev": { "ServerName": "...", "DatabaseName": "...", "PermissionPolicy": "ApprovedChanges" }
    }
  }
}
```

**What this phase does NOT implement**: any MCP tool that executes, claims, or approves a
script, under any policy; any automatic deployment; any status transition that happens without
a human directly running `SqlServer.Mcp.Approval` or `SqlServer.Mcp.Execution`; and any claim
that `HandedOff` means the script ran successfully — it only means a human recorded that they
handed it to your organization's own deployment mechanism, external to this project entirely.

### Authorized SQL script execution (`ApprovedChanges` only)

An **`Approved`** proposal can be run through this project's own authorized execution
mechanism as an alternative to `HandedOff` — an organization uses one or the other for a given
proposal, never both. Like approval, **no MCP tool can reach any part of this** — claiming,
starting, or recording an execution outcome is reachable only through the separate
`SqlServer.Mcp.Execution` utility, run directly by a human. `get_execution_result` is the one
MCP tool that can see the outcome, read-only, after the fact.

**Execution lifecycle** (from `Approved`):

```
Approved --claim--> ExecutionPending --start--> Executing --+--> Succeeded
                          |                         |        +--> Failed
                          |                         |        +--> ExecutionOutcomeUnknown
                          +------(manual resolve)----+---------------^
                          (only RemainsUnknown is reachable here — see below)
```

- **`Approved` → `ExecutionPending`**: claiming. The exact script checksum and target
  environment are **re-verified fresh, immediately before claiming** — the same pattern as
  recording an approval decision — and the claim is **atomic**: if two attempts race (the real
  case this project defends against is the same proposal somehow being claimed twice), exactly
  one succeeds and the other is rejected, backed by the same real OS-level per-proposal file
  lock described in "Change-management workflow" above. A proposal can be claimed at most once
  — ever; there is no "re-claim" or "re-execute" for a proposal that reached any terminal
  outcome. If the script needs to run again, that requires a new proposal.
- **`ExecutionPending` → `Executing`**: persisted to disk **before** the first SQL batch is
  issued, specifically so a crashed execution process leaves durable evidence that execution
  was attempted, rather than silently reverting to looking like nothing happened.
- **`Executing` → `Succeeded`/`Failed`/`ExecutionOutcomeUnknown`**: a SQL Server error (a real
  response from the server) is `Failed`; a cancellation, timeout, or dropped connection is
  `ExecutionOutcomeUnknown` — **never guessed as success or failure**, because SQL Server's own
  transactional handling of an interrupted connection is not observable from the client side.
  See "SQL execution semantics" in `docs/SECURITY.md` for exactly how batches are run and
  classified.
- **`ExecutionPending`/`Executing` never auto-expire** — unlike every other non-terminal
  status, because generic time-based expiry would misrepresent an in-flight or already-claimed
  execution as "nothing was ever acted upon." A proposal stuck in either status (e.g. after a
  crashed execution process) can only be resolved by a human running
  `SqlServer.Mcp.Execution`'s manual-resolution option, into `Succeeded`, `Failed`, or
  `ExecutionOutcomeUnknown` based on their own direct investigation of the target database —
  **never automatically, and never retried**. Only `ExecutionOutcomeUnknown` is reachable this
  way from `ExecutionPending` (nothing is known to have actually run yet); all three are
  reachable from `Executing`.

**Running an authorized execution:**

```powershell
dotnet publish src\SqlServer.Mcp.Execution\SqlServer.Mcp.Execution.csproj `
    -c Release -r win-x64 --self-contained false `
    -o ~\path\to\sql-server-mcp\publish\execution

~\path\to\sql-server-mcp\publish\execution\SqlServer.Mcp.Execution.exe
```

Like the Approval utility, `ChangeProposalsDirectory` in this utility's own `appsettings.json`
must point at the same physical directory as the MCP server and `SqlServer.Mcp.Approval`. The
utility re-displays the exact script, requires you to retype its checksum to confirm, prompts
for your (self-reported, unauthenticated — see below) identity, and only then claims and runs
it — one batch at a time, split on `GO` separator lines (see "SQL execution semantics").

**Execution authorization boundary — the most important part of this phase, read before relying
on it.** Process separation (a human had to run a different executable) makes AI self-approval
and AI-triggered execution structurally impossible, exactly as it does for approval — but by
itself it is **not** a strong enough boundary for something that applies real, potentially
destructive changes to a database. This project adds one further, concrete, independently
verifiable control:

- **Execution requires its own, separately provisioned SQL credential — never the one the MCP
  server's metadata path uses, and never Windows Integrated Authentication.** Configure
  `ExecutionCredentialKey` per environment in `SqlServer.Mcp.Execution`'s own
  `appsettings.json`, and provision the actual secret under that key with the existing Setup
  utility — a DBA should scope that SQL login to exactly the permissions your organization is
  comfortable granting this execution path, never `sysadmin`, and ideally never the same login
  the metadata-only path uses either. `EnvironmentRegistry` **refuses to start** if
  `ExecutionCredentialKey` is ever configured identical to the metadata `CredentialKey` for the
  same environment, and `ExecutionConnectionFactory` additionally **refuses to connect** if the
  two keys resolve to the same actual SQL login username even under two different key names —
  both checked and enforced, not just documented. Neither check can verify the two logins are
  scoped to meaningfully different permissions in SQL Server itself, or that the MCP host and
  `SqlServer.Mcp.Execution` run under different Windows accounts (Windows Credential Manager is
  scoped per Windows user, not per application) — see `docs/SECURITY.md` "Execution
  authorization boundary" for those deployment prerequisites.
- **What this does NOT solve**: it does not authenticate *who* ran `SqlServer.Mcp.Execution`.
  The operator identity recorded is self-reported, unauthenticated free text — identical
  caveat to the Approval utility's identity, see above. **If independent execution
  authorization cannot be meaningfully established in your deployment** (e.g. you cannot
  provision a genuinely separate credential, or cannot restrict who can run this executable),
  **do not use this mechanism** — use `HandedOff` and your organization's own, already-trusted
  deployment process instead. This project would rather you fail closed onto the external path
  than rely on a weaker in-project substitute. See `docs/SECURITY.md` "Execution authorization
  boundary" for the full discussion.

**Configuration** (per-environment, in `SqlServer.Mcp.Execution`'s own `appsettings.json` only
— the MCP host's configuration never needs or uses these fields):

```json
{
  "SqlServerMcp": {
    "ChangeProposalsDirectory": "C:\\shared\\sql-server-mcp\\change-proposals",
    "ConnectTimeoutSeconds": 10,
    "MaxExecutionDurationSeconds": 300,
    "ExecutionCommandTimeoutSeconds": 60,
    "MaxExecutionResultSets": 5,
    "MaxExecutionResultRows": 50,
    "MaxExecutionCellLength": 2000,
    "Environments": {
      "Dev": { "ServerName": "...", "DatabaseName": "...", "ExecutionCredentialKey": "dev-execution-key" }
    }
  }
}
```

**Example end-to-end workflow**, Dev environment configured `ApprovedChanges`:

1. In Claude Code: *"Create a change proposal to add an index on dbo.Orders.CustomerId in
   Dev"* → `create_change_proposal` → `Draft`.
2. *"Submit it for review"* → `submit_change_proposal_for_review` → `PendingReview`.
3. *"Review this proposal for blast radius using get_dependencies and
   get_referencing_objects, then record the findings"* → `complete_change_proposal_review` →
   `PendingApproval`. (This step can be another AI agent or a human; recording a positive
   recommendation here is never itself an approval.)
4. A human runs `SqlServer.Mcp.Approval`, reads the exact script, retypes its checksum, and
   approves → `Approved`.
5. A human (the same person or someone else, per your organization's policy) runs
   `SqlServer.Mcp.Execution`, re-reads the exact script, retypes its checksum again, and
   executes → `ExecutionPending` → `Executing` → `Succeeded` (or `Failed`/`ExecutionOutcomeUnknown`).
6. In Claude Code: *"What was the result of that proposal?"* → `get_execution_result` →
   reports status, rows affected, and any sanitized error — read-only, after the fact.
7. If the outcome was `ExecutionOutcomeUnknown`, a human investigates the target database
   directly and resolves it via `SqlServer.Mcp.Execution`'s manual-resolution option.

**Upgrading an existing `ApprovedChanges` installation to add execution**: this is additive —
existing proposals, approvals, and the `HandedOff` path are completely unaffected; nothing
about them changes. Execution stays unavailable (and `ClaimForExecutionAsync` fails closed)
until you deliberately publish `SqlServer.Mcp.Execution` and provision a dedicated
`ExecutionCredentialKey` for an environment — there is no way to reach it by accident.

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
Under `ApprovedChanges`, `SecurityWarnings` will always additionally contain a sentence starting
"ApprovedChanges policy is active." confirming that the change-proposal *preparation* tools are
enabled — but, every single call, also stating explicitly that no tool can execute, approve, or
deploy a proposal. **A `true` `ChangePreparationPermitted` means the policy permits preparing a
proposal, never that executing one is possible through this server.**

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
- **Change proposer** (only when the target environment is configured `ApprovedChanges`): use
  `create_change_proposal` with the exact SQL script, then `submit_change_proposal_for_review`
  and `complete_change_proposal_review` to record independent review findings. Never claim a
  proposal is "approved" in conversation with the user — only `list_change_proposals`/
  `get_change_proposal` reflect the real status, and only a human running the separate
  `SqlServer.Mcp.Approval` utility can change it to `Approved`.

No agent role should ever need a tool this server doesn't provide to read database structure
or logic, and no agent role should ever need (or be given) a tool that executes SQL or applies
a database change — if a request seems to need either, that's a sign it should go to a human
DBA/deployment process instead.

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

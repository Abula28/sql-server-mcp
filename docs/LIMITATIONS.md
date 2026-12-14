# Known limitations

## Connection diagnostics (`check_connection`)

`ConnectionDiagnosticsService` classifies connection failures by inspecting the shape of
whatever exception `SqlConnection.OpenAsync` threw (exception type, inner-exception chain,
HResult, and `SqlException.Number`). This is inherently best-effort:

- ADO.NET does not expose network-connect, TLS-handshake, SQL-login, and database-access as
  separately awaitable steps — they all happen inside one `OpenAsync` call. The reported
  `FailedStage` is the classifier's best guess at which of those four sub-steps actually
  failed, not a direct observation.
- Certificate failures (`UntrustedCertificate`, `CertificateHostnameMismatch`) are detected by
  matching specific, well-known Windows CryptoAPI HRESULTs
  (`CERT_E_UNTRUSTEDROOT`/`CERT_E_EXPIRED`/`CERT_E_CN_NO_MATCH`) found anywhere in the
  exception's inner-exception chain. A TLS failure that doesn't surface one of those exact
  HRESULTs (e.g. a driver version that wraps the detail differently) falls back to
  `UnknownConnectionFailure` rather than a possibly-wrong specific category — this server
  always prefers an honest "unknown" over a confident guess the evidence doesn't support.
- SQL error number ranges used for `NetworkFailure`/`ConnectionTimeout` classification
  (`-1`, `2`, `53`, `10060`, `-2`) are common, observed values, not an exhaustive or
  version-guaranteed list from Microsoft.
- A diagnostic result's `SqlErrorNumber` is only populated when the failure came from a real
  `SqlException`; failures classified from an `EnvironmentNotAllowedException`,
  `CredentialNotConfiguredException`, `CredentialStoreAccessException`, or
  `PermissionValidationFailedException` never reach SQL Server at all, so there is no SQL
  error number to report for those categories by definition.

## Dependency metadata (`get_dependencies`, `get_referencing_objects`)

Backed by `sys.sql_expression_dependencies`, which SQL Server itself documents as incomplete:

- **Dynamic SQL** (`EXEC(@sql)`, `sp_executesql`) is invisible to this catalog view entirely.
  A procedure that builds and runs SQL at runtime will not show its "real" dependencies.
- **Cross-database references** (three- or four-part names pointing at another database) may
  not resolve, especially if the referenced database isn't the one currently connected.
- **Deferred name resolution**: objects referenced before they exist, or referenced in a way
  SQL Server can't bind at parse time, appear with `referenced_id = NULL`. This server surfaces
  that as `IsAmbiguous: true` rather than silently dropping the row — but the caller must
  still treat an empty or partial dependency list as **"not proven absent,"** not as
  "confirmed no dependents/dependencies."

**Practical implication:** if you're assessing blast radius before asking a human to change a
stored procedure, treat `get_dependencies`/`get_referencing_objects` as a useful starting
point, not a complete call graph. Cross-reference with `search_procedure_definitions` for the
object's name as an additional (also imperfect) signal.

## Definition length bounding and hashing

`maxDefinitionLength` (a tool argument) only controls how much of a definition is included in
the *response* — it is clamped server-side to a positive value no greater than the
administrator-configured `MaxDefinitionLength` (default 200,000 characters;
`ToolSupport.ClampDefinitionLength`), so a negative, zero, or absurdly large caller-supplied
value can no longer reach string-slicing code or request an unbounded amount of data.

Independently of that argument, every query that retrieves a full definition wraps it in
`SUBSTRING(definition, 1, 1000000)` — a fixed, non-configurable, non-caller-controlled SQL
constant — so SQL Server itself never sends more than 1,000,000 characters of any single
object's definition back to this process, bounding worst-case memory/network use regardless
of what the caller asked for. The practical effect only matters for pathologically large
generated code: for a definition longer than that hard cap, the returned `DefinitionHash` is
computed over the truncated prefix only, not the true full text, so `compare_procedures` could
report two such objects as identical when they actually differ beyond the first million
characters. Realistic stored procedures, functions, views, and triggers are many orders of
magnitude smaller than this, so this is expected to be a theoretical edge case, not a
practical one — but it is not detected or warned about by any tool.

## Encrypted modules

If a procedure, function, view, or trigger was created `WITH ENCRYPTION`,
`sys.sql_modules.definition` is `NULL` even though the object exists. This server reports
`IsEncrypted: true` and `Definition: null` rather than treating it as "not found" — but it
cannot retrieve the underlying logic, by design (SQL Server itself withholds it from the
connected principal).

## Definition search (`search_procedure_definitions`)

Uses a `LIKE` pattern match against `sys.sql_modules.definition`. This is a plain substring
search, not a parser — it will not understand SQL syntax, won't find logically equivalent but
textually different code, and is capped at 50 hits to bound response size. A hit's snippet is
centered on the first match only.

## Comparison (`compare_procedures`)

Line-based diff, not an AST-aware diff. Whitespace-only changes, reformatted but semantically
identical code, and reordered but equivalent statements will all show as "differs." The diff
is bounded to 200 lines — a procedure with more differing lines than that will be reported as
`Differs: true` with a truncated line list, not a complete diff.

## Secret redaction

See `docs/SECURITY.md` — redaction is best-effort pattern matching, not a guarantee.

## Permission validation

`PermissionValidator` checks a fixed list of known-dangerous roles and permissions (sysadmin,
db_owner, db_datawriter, db_ddladmin, db_securityadmin, and a short list of database-level
permissions). It is not an exhaustive enumeration of every way a principal could be
over-privileged (e.g. object-level `CONTROL` grants on a specific schema are not individually
enumerated). Treat it as a safety net that fails closed on the cases it does check, not as a
substitute for DBA review of `scripts/dba-setup-template.sql`'s verification queries.

This is also why `check_connection`'s `NoElevatedPermissionsDetected` field is named around
what was *detected*, not around "read-only" or "least privilege": a `true` value means this
server's specific, fixed checks found nothing, never a comprehensive guarantee that the
principal is incapable of writing. Under the `MetadataOnly` policy (see
`docs/SECURITY.md` "Configurable permission policy") this distinction matters even more,
since access is permitted there precisely in the case where elevation WAS detected — the field
name is chosen so that outcome can never be misread as a least-privilege pass.

## Permission policy (`Strict` / `MetadataOnly` / `ApprovedChanges`)

The policy decision (`PermissionPolicyDecision.Evaluate`) only changes what happens with a
finding this fixed inspection already produced — it cannot detect anything `PermissionValidator`
itself wouldn't have found under `Strict` either. If a future way for a principal to hold write
access exists that the current role/permission checks don't cover, neither `MetadataOnly` nor
`ApprovedChanges` offers any additional protection against it beyond what `Strict` already
would have missed. The real safety boundary for both non-default policies is architectural
(this server only ever issues its own fixed metadata queries), not the permission inspection.

## Capability model (`CapabilityAuthorizer`) — authorization, not an execution guarantee

`ApprovedChanges` grants the `ChangePreparation` capability through `CapabilityAuthorizer`, and
as of this phase that capability IS exercised by `ChangeProposalTools` (create/get/list/submit
for review/complete review/cancel a change proposal, plus reading its audit log). Granting this
capability is still only an authorization decision, never an execution guarantee or a
convenience that skips human review:

- The set of MCP tools callable under `ApprovedChanges` is strictly larger than under
  `Strict`/`MetadataOnly` (the seven `*_change_proposal*` tools plus `get_execution_result`),
  but none of them — under any policy — can execute SQL, claim, approve, reject, or deploy
  anything. `ToolInventoryTests` asserts this both by exact tool-name enumeration and by
  forbidden-fragment matching (`approve`, `reject`, `deploy`, `handoff`, `execute`, `claim`).
- A failed permission inspection, or `Strict`/`MetadataOnly`, blocks every change-proposal and
  execution-result tool identically to how it blocks metadata tools — neither `ChangePreparation`
  nor `ExecutionResultInspection` is ever granted as a side-effect of some other check
  succeeding; both are checked explicitly via `IPermissionGate.EnsureCapabilityAsync` on every
  call.
- The approval/rejection/handoff decision, and separately the claim/start/complete/resolve an
  execution, are both architecturally unreachable from any MCP tool — see `docs/SECURITY.md`
  "Approval workflow and the approver-impersonation boundary" and "Execution authorization
  boundary." Both are structural properties (separate interfaces, never registered in the MCP
  host's DI container, consumed only by separate executables), not a convention that a future
  tool could accidentally violate without failing `NoToolTypeClass_DependsOnTheApprovalRecorder`/
  `NoToolTypeClass_DependsOnTheExecutionLifecycleRecorder`.

## Change-proposal lifecycle and persistence

- **Local file storage, not a database table.** `FileChangeProposalStore` persists proposals
  and their audit trail as JSON under a configured directory. This is a local developer
  workflow tool, not a distributed database — it is designed for the concurrency pattern this
  project actually has (the MCP server and one human running the separate approval utility),
  not for a large number of simultaneous writers.
- **The MCP server and the `SqlServer.Mcp.Approval` utility are separate processes** that must
  be configured with the *same* `ChangeProposalsDirectory` to see each other's proposals — this
  is an operational requirement (see README.md), not something this server can verify or
  enforce automatically; a misconfigured path produces a silently empty-seeming proposal list,
  not an error, because from that process's point of view the directory genuinely has nothing
  in it yet.
- **Expiry is computed on access (any access), not by a background job.** A proposal that
  should have expired will not visibly change status until the next time ANY operation touches
  it — not only `get_change_proposal`/`list_change_proposals`, but also
  `submit_change_proposal_for_review`, `complete_change_proposal_review`,
  `cancel_change_proposal`, `get_change_proposal_audit_log`, and the approval utility's
  approve/reject/handoff actions, all of which apply it identically and fresh on every call
  (see `docs/SECURITY.md` "Expiry enforcement consistency"). There is still no scheduled
  process in this project that proactively expires proposals in the background while nothing
  touches them at all — a proposal that nobody ever queries, submits, reviews, cancels, or
  decides on will sit un-expired on disk indefinitely, with a stale `CreatedAtUtc` the only
  evidence it should have expired, until something finally does touch it.
- **No cross-environment or cross-database portability check.** Nothing validates that
  `DatabaseName` on a proposal actually matches the environment's configured `DatabaseName` in
  `appsettings.json` — the proposal's `DatabaseName` is free-text supplied by whoever calls
  `create_change_proposal`, for human-readable identification only.
- **Approver/operator identity is self-reported, not authenticated.** `SqlServer.Mcp.Approval`
  records whatever free text is typed at its identity prompt with no Windows identity check, no
  SSO/Active Directory integration, and no verification that the person typing is who they
  claim or is authorized to decide on this specific proposal. The structural guarantee this
  project provides is narrower than it might sound: it proves a *process other than the MCP
  server* produced the decision (so an AI conversation cannot self-approve), not *who* ran that
  process. See `docs/SECURITY.md` "Approval utility identity and authorization boundary" — an
  organization needing authenticated approver identity must supply that control itself (e.g.
  restricting who can run the utility at all); this project does not implement it.
- **Cross-process consistency is now enforced with a real OS-level file lock, not just an
  in-process semaphore** — see `docs/SECURITY.md` "Cross-process consistency and lost-update
  prevention" for the full design. The residual limitation is availability, not correctness: if
  the MCP server and the approval utility contend for the same proposal at the same instant,
  the second caller waits (bounded by a timeout, default 10 seconds) and then either proceeds
  against the first caller's already-applied change or — if the wait times out — fails loudly
  with `ProposalStorageConflictException` having read and written nothing. Given this is a
  low-frequency, human-paced workflow, occasionally having to retry a call that lost a lock race
  is an acceptable cost for the correctness guarantee it buys; it is not a defect to fix by
  retrying automatically inside the store itself, since an automatic retry could plausibly
  re-apply an action the caller no longer wants given the now-different state.
- **The stored checksum is re-verified against the stored script on every single load** — not
  trusted on its own — and a mismatch is rejected outright via `ProposalIntegrityException`
  rather than returned, repaired, or acted upon; see `docs/SECURITY.md` "Script integrity
  verification" for exactly what this does and does not defend against. The residual limitation
  is specifically that this detects *accidental* corruption (a truncated write, a manual edit
  that forgot to update the checksum, a bit flip), never a capable attacker: SHA-256 alone is an
  unkeyed hash, not a MAC or a signature, so anyone with write access to the local filesystem
  could recompute and overwrite the checksum to match tampered content, producing a record that
  passes this check. The local filesystem hosting `ChangeProposalsDirectory` remains a trusted
  part of this deployment, exactly like `appsettings.json`/`appsettings.Local.json` and the
  Windows Credential Manager store — this check exists to catch mistakes, not to extend that
  trust boundary to a hostile local actor.
- **`list_change_proposals` reports, rather than hides, an incomplete listing.** A corrupted or
  momentarily contended proposal is excluded from the returned `Proposals` collection but
  explicitly counted and explained in `OmittedCount`/`OmittedReasons` — see `docs/SECURITY.md`
  "Listing observability." The residual limitation is that `OmittedReasons` is deliberately
  coarse (a proposal id and a fixed, generic phrase) rather than the full exception detail — by
  design, to stay safe to return directly to an MCP caller, but it means a human investigating
  WHY a specific proposal was omitted still needs to query that one proposal directly
  (`get_change_proposal`) to get the full, typed exception.

## Authorized SQL script execution (`SqlServer.Mcp.Execution`)

- **SQL Server integration testing requires Docker.** `tests/SqlServer.Mcp.Execution.IntegrationTests`
  exercises `SqlScriptExecutor`'s actual ADO.NET interaction — SELECT/multiple result sets,
  INSERT/UPDATE/DELETE, CREATE/ALTER, stored procedures, multi-statement scripts, `GO`-separated
  batches, explicit transaction commit/rollback, SQL errors, partial execution, timeouts,
  cancellation, server-side connection interruption, and the full claim→execute→record lifecycle
  (duplicate-execution prevention, accurate status reporting) — against a REAL, disposable SQL
  Server started via Testcontainers (`Testcontainers.MsSql`), never a company database or real
  credential. This is a SEPARATE assembly from the fast, Docker-free unit test projects
  (`SqlServer.Mcp.Infrastructure.Tests`, which still covers only the orchestration logic and the
  pure `SqlBatchSplitter` text-processing logic without a real connection).

  **This assembly requires a working Docker (or compatible OCI container runtime) daemon
  reachable by the Testcontainers library.** Every test is a `[SkippableFact]` gated by
  `SqlServerContainerFixture`, which attempts to start the container once per test run and, if
  that fails for ANY reason (Docker not installed, daemon not running, no permission to the
  Docker socket, no network access to pull the image), marks every test in the assembly
  Skipped — never a false Passed, and never a Failed that looks like a product defect. **In this
  project's own development/CI environment at the time of this writing, Docker is not
  installed, so this assembly's 18 tests report Skipped, not Passed** — this is an environment
  limitation of where the code was written, not a claim that the scenarios above have been
  verified end-to-end. To actually run them:

  1. Install Docker Desktop (Windows/Mac) or the Docker Engine (Linux), and confirm
     `docker info` succeeds.
  2. From the repository root, run `dotnet test tests/SqlServer.Mcp.Execution.IntegrationTests`.
  3. The first run pulls `mcr.microsoft.com/mssql/server:2022-latest` (several hundred MB);
     subsequent runs reuse the cached image. Each test run starts and tears down its own
     container — nothing persists between runs, and nothing here ever touches a company
     database or a real credential.
- **`GO` repeat-count batches (`GO 3`) are not supported.** `SqlBatchSplitter` only recognizes a
  bare `GO` line as a separator; the sqlcmd repeat-count form is passed through as literal SQL
  text, which SQL Server then rejects as a syntax error. A script relying on this feature will
  fail loudly, not silently run the wrong number of times.
- **No automatic transaction wrapping, ever.** `SqlScriptExecutor` never wraps a script or any
  batch of it in a transaction the script didn't itself request. A multi-batch script that fails
  partway through leaves exactly whatever effects the already-completed batches had — there is
  no automatic rollback of earlier, already-committed batches. A script's own
  `BEGIN TRAN`/`COMMIT`/`ROLLBACK` statements are the only transactional behavior this project
  ever provides, and only if the script's author included them.
- **`ExecutionOutcomeUnknown` requires a human, every time.** A cancelled, timed-out, or
  connection-interrupted execution is never automatically reclassified as succeeded or failed —
  resolving it requires a human directly querying the target database and recording what they
  found via `SqlServer.Mcp.Execution`'s manual-resolution option. There is no heuristic in this
  project (e.g. "if rows exist matching the expected state, assume success") that infers an
  outcome on a human's behalf.
- **Result data limits are coarse, not per-column or per-type aware.** `MaxExecutionResultSets`/
  `MaxExecutionResultRows`/`MaxExecutionCellLength` apply uniformly regardless of what a column
  actually contains — a single oversized binary/text column is truncated exactly like any other
  cell, which may occasionally cut a value at an unhelpful boundary (e.g. mid-multi-byte
  character in the rendered string). `ResultDataTruncated` on the affected batch always reports
  when this happened; it is never silent.
- **Up to `MaxExecutionResultSets` result sets per batch are sampled with actual row data.**
  Any result sets beyond that configured limit (default 5) are still fully consumed (so later
  batches and the final `RowsAffected` count remain accurate) but their row contents are not
  captured — `BatchExecutionResult.ResultSetCount` always reports the true total, while
  `ResultSets.Count` reports how many were actually captured, and `ResultDataTruncated` is set
  whenever the two differ (or any captured set's own row count exceeded `MaxExecutionResultRows`).
- **Database target validation is application-level only.** `SqlServer.Mcp.Execution` checks,
  before claiming anything, that a proposal's declared `DatabaseName` string matches the
  environment's configured `DatabaseName`; after opening the connection it additionally runs
  `SELECT DB_NAME()` and refuses to execute (recording the claimed proposal `Failed`, with
  nothing from the script run) if the live connection reports a different database than
  configured. Both checks only ever compare database NAMES this application already trusts
  (proposal content and its own configuration) against what SQL Server itself reports for the
  *current connection* — neither check, nor anything else in this project, inspects or restricts
  what the script itself does once it is running. **A script executed against the correct
  `InitialCatalog` can still read or write a different database** via a three-part name
  (`OtherDb.dbo.Table`), `OPENQUERY`/`OPENROWSET`, or a linked server, and can still reach other
  servers entirely via a linked server definition that already exists on the target instance —
  none of that is observable or preventable from the client side these checks run on. **The only
  real boundary against either is SQL Server's own permission grants on the execution login**
  (scoped by a DBA via `scripts/dba-execution-setup-template.sql` — e.g. not granting
  cross-database ownership chaining, `ALTER ANY LINKED SERVER`, or access to linked server
  definitions the login shouldn't use) — this project's own name/live-connection checks are a
  useful early refusal for configuration drift and proposer mistakes, never a substitute for
  database-enforced permissions, and must never be described as providing isolation by
  themselves.
- **Execution authorization relies on credential separation your organization must actually
  provision correctly.** `EnvironmentRegistry` enforces that `ExecutionCredentialKey` differs
  from `CredentialKey` (a key-NAME comparison) when both are configured, and
  `ExecutionConnectionFactory` additionally re-verifies that the two keys resolve to different
  SQL login USERNAMES immediately before every connection — but only when the metadata path
  itself uses a SQL login; there is nothing to compare against when the metadata path uses
  Windows Integrated Authentication instead. Neither check, nor anything else in this project,
  can verify that the underlying SQL login behind `ExecutionCredentialKey` is actually scoped to
  appropriate, reviewed permissions, or that it differs in practice from the metadata login's
  permissions even when the two login NAMES differ — that review is a DBA responsibility this
  project cannot automate or verify, exactly like
  `scripts/dba-setup-template.sql` already requires for the metadata-only principal.
- **Credential separation only means something if the two processes run under different
  Windows accounts.** Windows Credential Manager scopes every entry to the Windows account that
  wrote it, not to a specific application — the key name (`SqlServer.Mcp:<key>`) is just a
  label within that account's own store. If the MCP server and `SqlServer.Mcp.Execution` run
  under the same Windows account, that account can read both credentials regardless of key
  names or resolved usernames, which makes the checks above necessary but not sufficient.
  Provisioning the execution credential under a Windows account genuinely distinct from the one
  running the MCP host is a deployment decision this project cannot make or enforce for you —
  see `docs/SECURITY.md` "Execution authorization boundary" for the full discussion.

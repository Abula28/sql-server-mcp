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
  `Strict`/`MetadataOnly` (the seven `*_change_proposal*` tools), but none of them — under any
  policy — can execute SQL, approve, reject, or deploy anything. `ToolInventoryTests` asserts
  this both by exact tool-name enumeration and by forbidden-fragment matching
  (`approve`, `reject`, `deploy`, `handoff`, `execute`).
- A failed permission inspection, or `Strict`/`MetadataOnly`, blocks every change-proposal tool
  identically to how it blocks metadata tools — `ChangePreparation` is never granted as a
  side-effect of some other check succeeding; it is checked explicitly via
  `IPermissionGate.EnsureCapabilityAsync` on every call.
- The approval/rejection/handoff decision is architecturally unreachable from any MCP tool — see
  `docs/SECURITY.md` "Approval workflow and the approver-impersonation boundary." This is a
  structural property (a separate interface, never registered in the MCP host's DI container,
  consumed only by a separate executable), not a convention that a future tool could
  accidentally violate without failing `NoToolTypeClass_DependsOnTheApprovalRecorder`.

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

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

## Capability model (`CapabilityAuthorizer`) — authorization, not a feature

`ApprovedChanges` grants the `ChangePreparation` capability through `CapabilityAuthorizer`, but
as of this phase **no MCP tool exists that reads, checks, or acts on that grant.** It is pure
authorization-architecture groundwork for a future change-management phase. Concretely:

- Configuring `ApprovedChanges` today changes `check_connection`'s reported
  `AvailableCapabilities`/`ChangePreparationPermitted` fields and adds an explicit security
  warning — it changes nothing else observable about the server's behavior. The set of callable
  MCP tools (verified by `ToolInventoryTests`) is identical across all three policies.
- A future phase that adds change-preparation tools must still independently enforce the
  existing restrictions (no arbitrary SQL execution, no automatic database mutation, mandatory
  human approval before any handoff to a deployment mechanism) — `CapabilityAuthorizer` granting
  `ChangePreparation` is a necessary precondition for such a tool to act, never a substitute for
  those restrictions.

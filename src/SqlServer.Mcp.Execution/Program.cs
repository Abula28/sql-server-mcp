using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Core.Security;
using SqlServer.Mcp.Infrastructure.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Configuration;
using SqlServer.Mcp.Infrastructure.Connections;
using SqlServer.Mcp.Infrastructure.Credentials;
using SqlServer.Mcp.Infrastructure.Execution;

// ---------------------------------------------------------------------------------------
// Authorized SQL script execution utility.
//
// This program is operated BY A HUMAN, DIRECTLY, in an interactive terminal. It is never
// invoked by the MCP server, by Claude Code, or by any automated agent — there is no MCP tool
// anywhere in this project that can reach IExecutionLifecycleRecorder, the interface this
// utility uses to claim a proposal and run its script. An MCP tool argument that merely claims
// "a human authorized this execution" is never treated as proof.
//
// WHAT THIS UTILITY DOES NOT DO: it does not authenticate the person running it, for the same
// reason SqlServer.Mcp.Approval does not — see docs/SECURITY.md "Execution authorization
// boundary". Running this executable proves a human (not an AI) was directly involved; it does
// NOT prove who that human is or that they were authorized to execute this specific script.
//
// WHAT MAKES EXECUTION A SEPARATE, MEANINGFUL BOUNDARY from mere process separation: this
// utility REQUIRES its own, independently provisioned SQL credential
// (ExecutionCredentialKey) for every environment — never the same credential the MCP server's
// metadata path uses, and never Windows Integrated Authentication (which cannot be verified as
// a different identity than whatever account runs the MCP server). EnvironmentRegistry
// refuses to start if ExecutionCredentialKey equals the metadata CredentialKey; this utility
// refuses to execute if no ExecutionCredentialKey is configured at all. Provision this
// credential with the Setup utility, under a login a DBA has reviewed and scoped to exactly
// the permissions your organization is comfortable granting this execution path — never
// sysadmin, never the same login the metadata-only path uses.
//
// This utility NEVER accepts a database credential as a command-line argument, environment
// variable, or configuration file value — only from Windows Credential Manager.
// ---------------------------------------------------------------------------------------

Console.WriteLine("SqlServer.Mcp — Authorized SQL Script Execution Utility");
Console.WriteLine("================================================================");
Console.WriteLine();
Console.WriteLine("This tool must be run manually by a human, in a trusted terminal.");
Console.WriteLine("It is never invoked by Claude Code or the MCP server.");
Console.WriteLine();
Console.WriteLine("NOTE: the identity you enter below is self-reported and NOT independently");
Console.WriteLine("authenticated by this tool. It proves a human ran this executable directly,");
Console.WriteLine("not who that human is or that they were authorized to execute this script.");
Console.WriteLine();
Console.WriteLine("Only a proposal in status 'Approved' can be claimed here. Executing applies");
Console.WriteLine("real, potentially destructive changes to the target database — there is no");
Console.WriteLine("automatic rollback, and an interrupted execution does NOT mean SQL Server");
Console.WriteLine("rolled anything back. Read the exact script before confirming.");
Console.WriteLine();

var configuration = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: false)
    .AddJsonFile("appsettings.Local.json", optional: true)
    .Build();

var serverOptions = new ServerRootOptions();
configuration.GetSection(ServerRootOptions.SectionName).Bind(serverOptions);
var options = Options.Create(serverOptions);

var store = new FileChangeProposalStore(options, TimeProvider.System);
var registry = new EnvironmentRegistry(options);
var credentialStore = new WindowsCredentialStore();
var connectionFactory = new ExecutionConnectionFactory(credentialStore);
var scriptExecutor = new SqlScriptExecutor();

Console.WriteLine($"Change proposals directory: {serverOptions.ChangeProposalsDirectory}");
Console.WriteLine("Confirm this is the SAME directory the running MCP server and SqlServer.Mcp.Approval are configured with.");
Console.WriteLine();

while (true)
{
    Console.WriteLine("Choose an action:");
    Console.WriteLine("  1) List proposals for an environment");
    Console.WriteLine("  2) View a proposal (full script + audit log + execution record)");
    Console.WriteLine("  3) Execute an Approved proposal");
    Console.WriteLine("  4) Manually resolve a stuck ExecutionPending/Executing proposal");
    Console.WriteLine("  5) Exit");
    Console.Write("> ");
    var choice = Console.ReadLine()?.Trim();

    try
    {
        switch (choice)
        {
            case "1":
                await ListAsync(store);
                break;
            case "2":
                await ViewAsync(store);
                break;
            case "3":
                await ExecuteAsync(store, registry, connectionFactory, scriptExecutor, serverOptions);
                break;
            case "4":
                await ResolveAsync(store);
                break;
            case "5":
            case null:
                return;
            default:
                Console.WriteLine("Unrecognized choice.");
                break;
        }
    }
    catch (Exception ex) when (ex is ProposalNotFoundException or ProposalApprovalMismatchException
        or ProposalIntegrityException or ProposalStorageConflictException or InvalidProposalTransitionException
        or ExecutionCredentialNotConfiguredException or EnvironmentNotAllowedException)
    {
        Console.WriteLine($"Could not complete the action: {ex.Message}");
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

static Guid? PromptProposalId()
{
    Console.Write("Proposal id: ");
    var input = Console.ReadLine()?.Trim();
    if (!Guid.TryParse(input, out var id))
    {
        Console.WriteLine("Invalid proposal id.");
        return null;
    }

    return id;
}

static async Task ListAsync(FileChangeProposalStore store)
{
    var environment = PromptEnvironment();
    if (environment is null) return;

    var result = await store.ListAsync(environment.Value, statusFilter: null, CancellationToken.None);
    if (result.Proposals.Count == 0)
    {
        Console.WriteLine("No proposals found.");
    }

    foreach (var p in result.Proposals)
    {
        Console.WriteLine($"  {p.Id}  [{p.Status}]  {p.DatabaseName}  created {p.CreatedAtUtc:u}  purpose: {Truncate(p.Purpose)}");
    }

    if (result.OmittedCount > 0)
    {
        Console.WriteLine();
        Console.WriteLine($"WARNING: this listing is INCOMPLETE — {result.OmittedCount} proposal(s) could not be shown:");
        foreach (var reason in result.OmittedReasons)
        {
            Console.WriteLine($"  {reason}");
        }
    }
}

static async Task ViewAsync(FileChangeProposalStore store)
{
    var environment = PromptEnvironment();
    if (environment is null) return;
    var id = PromptProposalId();
    if (id is null) return;

    var proposal = await store.GetAsync(environment.Value, id.Value, CancellationToken.None);
    var auditLog = await store.GetAuditLogAsync(environment.Value, id.Value, CancellationToken.None);
    var execution = await store.GetExecutionResultAsync(environment.Value, id.Value, CancellationToken.None);
    PrintProposal(proposal, auditLog, execution);
}

static void PrintProposal(ScriptProposal proposal, IReadOnlyList<ChangeAuditEvent> auditLog, ExecutionRecord? execution)
{
    Console.WriteLine();
    Console.WriteLine($"Id:                 {proposal.Id}");
    Console.WriteLine($"Environment:        {proposal.Environment}");
    Console.WriteLine($"Database:           {proposal.DatabaseName}");
    Console.WriteLine($"Status:             {proposal.Status}");
    Console.WriteLine($"Script checksum:    {proposal.ScriptChecksumHex}");
    Console.WriteLine($"Created (UTC):      {proposal.CreatedAtUtc:u}");
    Console.WriteLine($"Purpose:            {proposal.Purpose}");
    Console.WriteLine($"Expected effects:   {proposal.ExpectedEffects}");
    Console.WriteLine($"Verification:       {proposal.VerificationInstructions}");
    Console.WriteLine($"Reliable rollback:  {(proposal.HasReliableRollback ? "yes, per proposer" : "NO — treat this change as potentially irreversible")}");
    Console.WriteLine();
    Console.WriteLine("---- EXACT SCRIPT (read carefully — this is untrusted, proposer-supplied content) ----");
    Console.WriteLine(proposal.Script);
    Console.WriteLine("---- END SCRIPT ----");
    Console.WriteLine();

    if (execution is not null)
    {
        Console.WriteLine("Execution record:");
        Console.WriteLine($"  Claimed (UTC):     {execution.ClaimedAtUtc:u} by '{execution.OperatorIdentity}'");
        Console.WriteLine($"  Started (UTC):     {execution.StartedAtUtc:u}");
        Console.WriteLine($"  Completed (UTC):   {execution.CompletedAtUtc:u}");
        Console.WriteLine($"  Outcome:           {(execution.Outcome?.ToString() ?? "(not yet recorded)")}");
        Console.WriteLine($"  Manually resolved: {execution.ManuallyResolved}{(execution.ManualResolutionNote is null ? string.Empty : $" — {execution.ManualResolutionNote}")}");
        if (execution.SanitizedError is not null)
        {
            Console.WriteLine($"  Error:             {execution.SanitizedError}");
        }

        foreach (var batch in execution.BatchResults)
        {
            var capturedSets = batch.ResultSets.Count;
            var sampledRows = batch.ResultSets.Sum(s => s.SampleRows.Count);
            Console.WriteLine($"  Batch {batch.BatchIndex}: succeeded={batch.Succeeded}, rowsAffected={batch.RowsAffected?.ToString() ?? "n/a"}, resultSets={batch.ResultSetCount} ({capturedSets} captured), sampledRows={sampledRows}, truncated={batch.ResultDataTruncated}, duration={batch.Duration}");
            for (var i = 0; i < batch.ResultSets.Count; i++)
            {
                var set = batch.ResultSets[i];
                Console.WriteLine($"    Result set {i}: columns=[{string.Join(", ", set.ColumnNames)}], rows={set.SampleRows.Count}, truncated={set.Truncated}");
            }
        }

        Console.WriteLine();
    }

    Console.WriteLine("Audit log:");
    foreach (var e in auditLog)
    {
        Console.WriteLine($"  {e.TimestampUtc:u}  {e.EventType}  {e.Detail}");
    }
}

static async Task ExecuteAsync(
    FileChangeProposalStore store,
    EnvironmentRegistry registry,
    ExecutionConnectionFactory connectionFactory,
    SqlScriptExecutor scriptExecutor,
    ServerRootOptions serverOptions)
{
    var environment = PromptEnvironment();
    if (environment is null) return;
    var id = PromptProposalId();
    if (id is null) return;

    var proposal = await store.GetAsync(environment.Value, id.Value, CancellationToken.None);
    if (proposal.Status != ProposalStatus.Approved)
    {
        Console.WriteLine($"This proposal is in status '{proposal.Status}', not Approved. Only an Approved proposal can be claimed for execution.");
        return;
    }

    // The configured database target is independently validated against this environment's
    // own registry entry BEFORE anything is claimed — a proposal whose declared DatabaseName
    // does not match what this environment is actually configured to point at is refused
    // outright, never claimed, never executed. (ExecutionConnectionFactory/the registry are
    // what actually determine where the connection goes — proposal.DatabaseName is otherwise
    // free text supplied at creation time, see docs/LIMITATIONS.md — this check is what makes
    // it meaningful rather than purely informational for the one operation that matters most.)
    if (!registry.TryGetProfile(environment.Value, out var profile))
    {
        Console.WriteLine($"Environment '{environment}' is not configured in this utility's own appsettings.json. Refusing to execute.");
        return;
    }

    if (!string.Equals(proposal.DatabaseName, profile.DatabaseName, StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine($"REFUSING TO EXECUTE: this proposal declares database '{proposal.DatabaseName}', but environment '{environment}' is configured to point at '{profile.DatabaseName}'. Nothing was claimed.");
        return;
    }

    Console.WriteLine();
    Console.WriteLine("Re-displaying the exact proposal content before you execute it:");
    var auditLogForDisplay = await store.GetAuditLogAsync(environment.Value, id.Value, CancellationToken.None);
    PrintProposal(proposal, auditLogForDisplay, execution: null);
    Console.WriteLine();

    Console.Write($"Type the script checksum EXACTLY to confirm you are executing this exact content ('{proposal.ScriptChecksumHex}'): ");
    var confirmedChecksum = Console.ReadLine()?.Trim() ?? string.Empty;

    Console.Write("Your identity (self-reported, NOT authenticated - for the audit record only): ");
    var operatorIdentity = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(operatorIdentity))
    {
        Console.WriteLine("Identity cannot be empty. Aborting.");
        return;
    }

    Console.Write($"Confirm: EXECUTE this exact approved script against {environment} / {proposal.DatabaseName}? This applies real changes. (yes/no): ");
    if (Console.ReadLine()?.Trim().ToLowerInvariant() != "yes")
    {
        Console.WriteLine("Aborted. Nothing was claimed or executed.");
        return;
    }

    // Claiming re-verifies the checksum/environment fresh, under the proposal's lock,
    // immediately before anything else happens — authorization is checked again right before
    // execution, not just trusted from the Approved status alone. The CLAIMED proposal
    // returned here — not the earlier display copy above — is what gets executed below, so
    // execution always runs against the exact, just-re-verified instance, never a
    // theoretically-stale in-memory copy (proposals are immutable, so these are the same
    // content in practice, but this closes even the theoretical gap).
    var claimed = await store.ClaimForExecutionAsync(id.Value, environment.Value, confirmedChecksum, operatorIdentity, CancellationToken.None);
    await store.RecordExecutionStartedAsync(id.Value, environment.Value, CancellationToken.None);

    var limits = new ExecutionLimits(
        serverOptions.ExecutionCommandTimeoutSeconds,
        serverOptions.MaxExecutionResultSets,
        serverOptions.MaxExecutionResultRows,
        serverOptions.MaxExecutionCellLength);

    using var durationLimit = new CancellationTokenSource(TimeSpan.FromSeconds(serverOptions.MaxExecutionDurationSeconds));

    // From this point on, the proposal is already claimed and in status 'Executing' — that
    // state deliberately cannot expire (see ProposalTransitions), so any exception that escapes
    // this method uncaught would otherwise crash the whole utility and leave the proposal stuck,
    // recoverable only via option 4's manual resolution. A connection that never successfully
    // opens means, with certainty, that zero statements ever ran — unlike an interruption DURING
    // execution (which SqlScriptExecutor itself correctly classifies as Unknown), there is no
    // ambiguity here, so this is recorded as a confident Failed rather than left to crash or to
    // require a human to guess.
    SqlConnection connection;
    try
    {
        Console.WriteLine("Connecting with the dedicated execution credential...");
        connection = await connectionFactory.OpenAsync(profile, serverOptions.ConnectTimeoutSeconds, durationLimit.Token);
    }
    catch (Exception ex) when (ex is SqlException or InvalidOperationException or IOException or OperationCanceledException or TimeoutException)
    {
        var connectError = "Failed to open a connection with the dedicated execution credential before any script content could run.";
        Console.WriteLine($"REFUSING TO EXECUTE: {connectError} ({ex.GetType().Name})");
        var abortedProposal = await store.RecordExecutionOutcomeAsync(id.Value, environment.Value, ExecutionOutcome.Failed, [], connectError, CancellationToken.None);
        Console.WriteLine($"Proposal status is now '{abortedProposal.Status}'.");
        return;
    }

    await using (connection)
    {
        // The configuration-level checks above (registry lookup, DatabaseName string comparison)
        // happen BEFORE any connection exists — they can only ever be as accurate as this
        // utility's own appsettings.json. Re-verify against what the connection the server
        // actually opened reports, immediately after opening it and before any script content
        // runs. This catches configuration/server drift the name-only check cannot see (e.g. the
        // execution login's own default database differs from InitialCatalog, a connection
        // redirect, or a stale registry entry) — it does NOT, and cannot, catch a script that
        // reaches into a different database via a three-part name or a linked server once it is
        // already running; see docs/LIMITATIONS.md "Database target validation is
        // application-level only" for that residual risk, which only SQL Server's own permission
        // grants on the execution login can actually close.
        var liveDatabaseName = await GetLiveDatabaseNameAsync(connection, durationLimit.Token);
        if (!string.Equals(liveDatabaseName, profile.DatabaseName, StringComparison.OrdinalIgnoreCase))
        {
            var mismatchError = $"Live connection reported database '{liveDatabaseName}', but environment '{environment}' is configured to point at '{profile.DatabaseName}'. Execution aborted before any script content ran.";
            Console.WriteLine($"REFUSING TO EXECUTE: {mismatchError}");
            var abortedProposal = await store.RecordExecutionOutcomeAsync(id.Value, environment.Value, ExecutionOutcome.Failed, [], mismatchError, CancellationToken.None);
            Console.WriteLine($"Proposal status is now '{abortedProposal.Status}'.");
            return;
        }

        Console.WriteLine("Executing...");
        var run = await scriptExecutor.ExecuteAsync(connection, claimed.Script, limits, durationLimit.Token);

        var updated = await store.RecordExecutionOutcomeAsync(id.Value, environment.Value, run.Outcome, run.BatchResults, run.SanitizedError, CancellationToken.None);
        Console.WriteLine($"Execution finished. Outcome: {run.Outcome}. Proposal status is now '{updated.Status}'.");
        if (run.Outcome == ExecutionOutcome.Unknown)
        {
            Console.WriteLine("The outcome is UNKNOWN — verify directly against the target database and use option 4 to record what you find.");
        }
    }
}

static async Task ResolveAsync(FileChangeProposalStore store)
{
    var environment = PromptEnvironment();
    if (environment is null) return;
    var id = PromptProposalId();
    if (id is null) return;

    var proposal = await store.GetAsync(environment.Value, id.Value, CancellationToken.None);
    if (proposal.Status is not (ProposalStatus.ExecutionPending or ProposalStatus.Executing))
    {
        Console.WriteLine($"This proposal is in status '{proposal.Status}', not ExecutionPending or Executing. Nothing to resolve.");
        return;
    }

    Console.WriteLine("Choose the resolution, based on your own direct investigation of the target database:");
    Console.WriteLine("  1) Confirmed succeeded (I verified the script's effects were applied)");
    Console.WriteLine("  2) Confirmed failed (I verified the script's effects were NOT applied)");
    Console.WriteLine("  3) Remains unknown (I could not determine the outcome with confidence)");
    Console.Write("> ");
    var resolution = Console.ReadLine()?.Trim() switch
    {
        "1" => ExecutionManualResolutionAction.ConfirmedSucceeded,
        "2" => ExecutionManualResolutionAction.ConfirmedFailed,
        "3" => ExecutionManualResolutionAction.RemainsUnknown,
        _ => (ExecutionManualResolutionAction?)null,
    };
    if (resolution is null)
    {
        Console.WriteLine("Unrecognized choice.");
        return;
    }

    Console.Write("Note describing what you investigated and found: ");
    var note = Console.ReadLine()?.Trim() ?? string.Empty;

    Console.Write("Your identity (self-reported, NOT authenticated - for the audit record only): ");
    var operatorIdentity = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(operatorIdentity))
    {
        Console.WriteLine("Identity cannot be empty. Aborting.");
        return;
    }

    var updated = await store.RecordManualResolutionAsync(id.Value, environment.Value, resolution.Value, note, operatorIdentity, CancellationToken.None);
    Console.WriteLine($"Recorded. Proposal status is now '{updated.Status}'.");
}

static string Truncate(string s) => s.Length <= 60 ? s : s[..57] + "...";

static async Task<string?> GetLiveDatabaseNameAsync(SqlConnection connection, CancellationToken cancellationToken)
{
    await using var command = connection.CreateCommand();
    command.CommandText = "SELECT DB_NAME();";
    var result = await command.ExecuteScalarAsync(cancellationToken);
    return result as string;
}

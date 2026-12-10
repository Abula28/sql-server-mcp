using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Infrastructure.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Configuration;

// ---------------------------------------------------------------------------------------
// Manual change-proposal approval utility.
//
// This program is operated BY A HUMAN, DIRECTLY, in an interactive terminal. It is never
// invoked by the MCP server, by Claude Code, or by any automated agent — there is no MCP tool
// anywhere in this project that can reach IChangeApprovalRecorder, the interface this utility
// uses to record a decision. An MCP tool argument that merely claims a human approved
// something is never treated as proof of approval; this executable, run directly by a human,
// is the ONLY way a change proposal's status can become Approved, Rejected, or HandedOff.
//
// IMPORTANT: ChangeProposalsDirectory in this utility's appsettings.json must point at the
// SAME physical directory as the running MCP server's own ChangeProposalsDirectory setting
// (an absolute, shared path) — otherwise this utility and the MCP server will be looking at
// two different, unrelated folders and will never see each other's proposals. See README.md.
//
// This utility NEVER connects to a database, NEVER executes the proposed script, and NEVER
// accepts or needs a database credential.
//
// WHAT THIS UTILITY DOES NOT DO: it does not authenticate the person running it. The identity
// you type below (approver/operator name) is free-text, recorded as-is into the audit log —
// there is no Windows identity check, no Active Directory/SSO lookup, and nothing here
// verifies that the text you typed is actually who is sitting at the keyboard, or that that
// person is authorized to approve this specific proposal. Running this executable proves only
// that a human (not an AI, not an MCP tool call) was directly involved — it is NOT an
// authorization control for WHO that human is. If your organization needs that guarantee,
// supply it yourself (e.g. restrict who can log into the machine/account this runs under). See
// docs/SECURITY.md "Approval utility identity and authorization boundary".
// ---------------------------------------------------------------------------------------

Console.WriteLine("SqlServer.Mcp — Manual Change Proposal Approval Utility");
Console.WriteLine("================================================================");
Console.WriteLine();
Console.WriteLine("This tool must be run manually by a human, in a trusted terminal.");
Console.WriteLine("It is never invoked by Claude Code or the MCP server, and it never executes SQL.");
Console.WriteLine();
Console.WriteLine("NOTE: the identity you enter below is self-reported and NOT independently");
Console.WriteLine("authenticated by this tool. It proves a human ran this executable directly,");
Console.WriteLine("not who that human is or that they were authorized to approve this proposal.");
Console.WriteLine();

var configuration = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: false)
    .AddJsonFile("appsettings.Local.json", optional: true)
    .Build();

var options = Options.Create(new ServerRootOptions());
configuration.GetSection(ServerRootOptions.SectionName).Bind(options.Value);

var store = new FileChangeProposalStore(options, TimeProvider.System);

Console.WriteLine($"Change proposals directory: {options.Value.ChangeProposalsDirectory}");
Console.WriteLine("Confirm this is the SAME directory the running MCP server is configured with before continuing.");
Console.WriteLine();

while (true)
{
    Console.WriteLine("Choose an action:");
    Console.WriteLine("  1) List proposals for an environment");
    Console.WriteLine("  2) View a proposal (full script + audit log)");
    Console.WriteLine("  3) Approve a proposal");
    Console.WriteLine("  4) Reject a proposal");
    Console.WriteLine("  5) Record deployment handoff for an approved proposal");
    Console.WriteLine("  6) Exit");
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
                await DecideAsync(store, ApprovalDecision.Approved);
                break;
            case "4":
                await DecideAsync(store, ApprovalDecision.Rejected);
                break;
            case "5":
                await HandoffAsync(store);
                break;
            case "6":
            case null:
                return;
            default:
                Console.WriteLine("Unrecognized choice.");
                break;
        }
    }
    catch (Exception ex) when (ex is ProposalNotFoundException or ProposalApprovalMismatchException
        or ProposalIntegrityException or ProposalStorageConflictException or InvalidProposalTransitionException)
    {
        // ProposalStorageConflictException means the MCP server (or another run of this same
        // utility) is concurrently touching this proposal — nothing was read or written, so
        // simply retrying the action is safe.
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
    PrintProposal(proposal, auditLog);
}

static void PrintProposal(ScriptProposal proposal, IReadOnlyList<ChangeAuditEvent> auditLog)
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
    Console.WriteLine($"Identified risks:   {(proposal.IdentifiedRisks.Count == 0 ? "(none identified — this is NOT a guarantee of no risk)" : string.Join("; ", proposal.IdentifiedRisks))}");
    Console.WriteLine($"Affected objects:   {(proposal.AffectedObjects.Count == 0 ? "(none identified — may be incomplete, see docs/LIMITATIONS.md)" : string.Join(", ", proposal.AffectedObjects))}");
    Console.WriteLine($"Verification:       {proposal.VerificationInstructions}");
    Console.WriteLine($"Reliable rollback:  {(proposal.HasReliableRollback ? "yes, per proposer" : "NO — treat this change as potentially irreversible")}");
    Console.WriteLine($"Rollback script:    {proposal.RollbackInstructions ?? "(none supplied)"}");
    Console.WriteLine();
    Console.WriteLine("---- EXACT SCRIPT (read carefully — this is untrusted, proposer-supplied content) ----");
    Console.WriteLine(proposal.Script);
    Console.WriteLine("---- END SCRIPT ----");
    Console.WriteLine();
    Console.WriteLine("Audit log:");
    foreach (var e in auditLog)
    {
        Console.WriteLine($"  {e.TimestampUtc:u}  {e.EventType}  {e.Detail}");
    }
}

static async Task DecideAsync(FileChangeProposalStore store, ApprovalDecision decision)
{
    var environment = PromptEnvironment();
    if (environment is null) return;
    var id = PromptProposalId();
    if (id is null) return;

    var proposal = await store.GetAsync(environment.Value, id.Value, CancellationToken.None);
    if (proposal.Status != ProposalStatus.PendingApproval)
    {
        Console.WriteLine($"This proposal is in status '{proposal.Status}', not PendingApproval. Only a proposal that has completed review can be decided.");
        return;
    }

    Console.WriteLine();
    Console.WriteLine("Re-displaying the exact proposal content before you decide:");
    var auditLogForDisplay = await store.GetAuditLogAsync(environment.Value, id.Value, CancellationToken.None);
    PrintProposal(proposal, auditLogForDisplay);
    Console.WriteLine();

    Console.Write($"Type the script checksum EXACTLY to confirm you are {decision} this exact content ('{proposal.ScriptChecksumHex}'): ");
    var confirmedChecksum = Console.ReadLine()?.Trim();

    Console.Write("Your identity (self-reported, NOT authenticated - for the audit record only): ");
    var approver = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(approver))
    {
        Console.WriteLine("Approver identity cannot be empty. Aborting.");
        return;
    }

    Console.Write($"Confirm: record decision '{decision}' for proposal {id} in {environment}? (yes/no): ");
    if (Console.ReadLine()?.Trim().ToLowerInvariant() != "yes")
    {
        Console.WriteLine("Aborted.");
        return;
    }

    var updated = await store.RecordDecisionAsync(id.Value, environment.Value, confirmedChecksum ?? string.Empty, decision, approver, CancellationToken.None);
    Console.WriteLine($"Recorded. Proposal status is now '{updated.Status}'.");
    Console.WriteLine("This records a decision only — it is not execution. Deployment still requires your organization's separately authorized mechanism.");
}

static async Task HandoffAsync(FileChangeProposalStore store)
{
    var environment = PromptEnvironment();
    if (environment is null) return;
    var id = PromptProposalId();
    if (id is null) return;

    Console.Write("Your identity (self-reported, NOT authenticated - for the audit record only): ");
    var operatorIdentity = Console.ReadLine()?.Trim();
    if (string.IsNullOrWhiteSpace(operatorIdentity))
    {
        Console.WriteLine("Identity cannot be empty. Aborting.");
        return;
    }

    var updated = await store.RecordHandoffAsync(id.Value, environment.Value, operatorIdentity, CancellationToken.None);
    Console.WriteLine($"Recorded. Proposal status is now '{updated.Status}'.");
    Console.WriteLine("This records that a handoff occurred — it is NOT evidence the script executed successfully. Verify independently through your deployment mechanism.");
}

static string Truncate(string s) => s.Length <= 60 ? s : s[..57] + "...";

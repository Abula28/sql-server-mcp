using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;
using SqlServer.Mcp.Core;
using SqlServer.Mcp.Core.ChangeManagement;
using SqlServer.Mcp.Infrastructure.Configuration;

namespace SqlServer.Mcp.Infrastructure.ChangeManagement;

/// <summary>
/// Persists change proposals and their audit trail as JSON files on local disk — never inside
/// the target database, and never containing credentials or SQL connection information. One
/// file per proposal, under <c>{ChangeProposalsDirectory}/{Environment}/{ProposalId}.json</c>,
/// so a caller can never retrieve a proposal under the wrong environment by accident: the
/// environment is part of the lookup path, not just a field inside the file.
///
/// Implements both <see cref="IChangeProposalAuthoring"/> (registered for MCP tools) and
/// <see cref="IChangeApprovalRecorder"/> (registered only for the separate
/// <c>SqlServer.Mcp.Approval</c> utility — see that project's Program.cs and
/// `SqlServer.Mcp/Program.cs`, which never resolves this type as
/// <see cref="IChangeApprovalRecorder"/>). The split is enforced by which interface each host's
/// DI container is told to resolve, not by anything in this class itself — this class is simply
/// the shared, file-based storage both sides read and write.
///
/// <b>Cross-process concurrency.</b> The MCP server and the separate approval utility are two
/// independent OS processes that may act on the same proposal at nearly the same time. Every
/// operation that can mutate a proposal (<see cref="SubmitForReviewAsync"/>,
/// <see cref="CompleteReviewAsync"/>, <see cref="CancelAsync"/>, <see cref="RecordDecisionAsync"/>,
/// <see cref="RecordHandoffAsync"/>, <see cref="ExpireAsync"/>, and the automatic expiry check
/// inside <see cref="GetAsync"/>/<see cref="ListAsync"/>) takes a real OS-level exclusive lock
/// on a sidecar <c>.lock</c> file for that one proposal (<c>FileShare.None</c>, which the
/// Windows/CLR file system enforces across processes, not just within this one), and — critically
/// — only reads the proposal's CURRENT on-disk state after that lock is held, never before. A
/// caller can never supply a previously-loaded, possibly-stale <see cref="ScriptProposal"/> back
/// into a mutating method; every mutation re-reads fresh state under the lock, runs
/// <see cref="ProposalTransitions"/> against that fresh state, and only then writes. This is
/// what makes a lost update structurally impossible: whichever of two concurrent callers
/// acquires the lock second always sees the first caller's already-applied change and is
/// evaluated against it, not against stale data. If the lock cannot be acquired within a bounded
/// time, <see cref="ProposalStorageConflictException"/> is thrown and nothing is read or written
/// — never a partial operation.
///
/// <b>Expiry enforcement.</b> <see cref="LoadAsync"/> — the single read path every public
/// method ultimately goes through — applies automatic expiry unconditionally on every call, not
/// only from <see cref="GetAsync"/>/<see cref="ListAsync"/>. Calling, say,
/// <see cref="SubmitForReviewAsync"/> directly on a proposal that aged out while no one had
/// read it yet still correctly expires it (and persists that) before the submit transition is
/// even attempted, which then fails with <see cref="InvalidProposalTransitionException"/> —
/// expiry never depends on some earlier call having "noticed" it first.
///
/// <b>Listing observability.</b> <see cref="ListAsync"/> never silently drops a record: a
/// corrupted (failed integrity check) or momentarily lock-contended proposal is excluded from
/// <see cref="ProposalListResult.Proposals"/> but explicitly accounted for in
/// <see cref="ProposalListResult.OmittedCount"/>/<see cref="ProposalListResult.OmittedReasons"/>.
/// </summary>
/// <summary>
/// Also implements <see cref="IExecutionLifecycleRecorder"/> (claim/start/complete/resolve an
/// execution — registered only for the separate execution utility, never for the MCP host, for
/// the same reason <see cref="IChangeApprovalRecorder"/> is kept out of it) and
/// <see cref="IExecutionResultReader"/> (read-only execution status/result — this one IS safe
/// for MCP tools, gated by <c>Capability.ExecutionResultInspection</c>). See
/// `docs/SECURITY.md` "Execution authorization boundary".
/// </summary>
public sealed class FileChangeProposalStore : IChangeProposalAuthoring, IChangeApprovalRecorder, IExecutionLifecycleRecorder, IExecutionResultReader
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private static readonly TimeSpan DefaultLockRetryDelay = TimeSpan.FromMilliseconds(25);
    private static readonly TimeSpan DefaultLockTimeout = TimeSpan.FromSeconds(10);

    private readonly string _rootDirectory;
    private readonly TimeSpan _expiry;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _lockTimeout;
    private readonly TimeSpan _lockRetryDelay;

    public FileChangeProposalStore(IOptions<ServerRootOptions> options, TimeProvider timeProvider)
        : this(options, timeProvider, DefaultLockTimeout, DefaultLockRetryDelay)
    {
    }

    /// <summary>
    /// Test/tuning seam for <paramref name="lockTimeout"/>/<paramref name="lockRetryDelay"/> —
    /// production code should use the simpler constructor above, which applies sensible
    /// defaults. Lock-wait timing is deliberately measured with a real wall-clock
    /// <see cref="Stopwatch"/>, independent of <paramref name="timeProvider"/>: the latter
    /// governs domain timestamps (proposal creation, audit events, expiry), which tests
    /// legitimately want to fast-forward, but doing the same to lock-wait timing would make a
    /// contention timeout untestable (a mocked clock that never advances on its own would make
    /// the retry loop spin forever instead of ever reaching its deadline).
    /// </summary>
    public FileChangeProposalStore(IOptions<ServerRootOptions> options, TimeProvider timeProvider, TimeSpan lockTimeout, TimeSpan lockRetryDelay)
    {
        _timeProvider = timeProvider;
        var configured = options.Value.ChangeProposalsDirectory;
        _rootDirectory = Path.IsPathRooted(configured)
            ? configured
            : Path.Combine(AppContext.BaseDirectory, configured);
        _expiry = TimeSpan.FromHours(Math.Max(1, options.Value.ProposalExpiryHours));
        _lockTimeout = lockTimeout;
        _lockRetryDelay = lockRetryDelay;
    }

    public async Task<ScriptProposal> CreateAsync(
        SqlEnvironment environment,
        string databaseName,
        string script,
        string purpose,
        string expectedEffects,
        IReadOnlyList<string> identifiedRisks,
        IReadOnlyList<string> affectedObjects,
        string verificationInstructions,
        string? rollbackInstructions,
        bool hasReliableRollback,
        CancellationToken cancellationToken)
    {
        var proposal = ScriptProposal.CreateDraft(
            environment, databaseName, script, purpose, expectedEffects, identifiedRisks,
            affectedObjects, verificationInstructions, rollbackInstructions, hasReliableRollback,
            _timeProvider.GetUtcNow());

        // A freshly minted Guid.NewGuid() colliding with an existing proposal id is not a
        // realistic concern, but routing creation through the same per-proposal lock as every
        // other operation costs nothing and keeps exactly one code path responsible for
        // "write a proposal file safely".
        return await WithProposalLockAsync(environment, proposal.Id, async () =>
        {
            var file = new ProposalFile(proposal, [], Version: 1);
            Append(file, ChangeAuditEventType.ProposalCreated, $"Proposal created for {databaseName} in {environment}.");
            await SaveAsync(file, cancellationToken).ConfigureAwait(false);
            return file.Proposal;
        }, cancellationToken).ConfigureAwait(false);
    }

    public Task<ScriptProposal> GetAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
        => WithProposalLockAsync(environment, proposalId, async () =>
        {
            var file = await LoadAsync(environment, proposalId, cancellationToken).ConfigureAwait(false);
            return file.Proposal;
        }, cancellationToken);

    public async Task<ProposalListResult> ListAsync(SqlEnvironment environment, ProposalStatus? statusFilter, CancellationToken cancellationToken)
    {
        var directory = EnvironmentDirectory(environment);
        if (!Directory.Exists(directory))
        {
            return ProposalListResult.Complete([]);
        }

        var results = new List<ScriptProposal>();
        var omittedReasons = new List<string>();
        foreach (var path in Directory.EnumerateFiles(directory, "*.json"))
        {
            var fileName = Path.GetFileNameWithoutExtension(path);
            if (!Guid.TryParse(fileName, out var proposalId))
            {
                // A file that isn't even named like a proposal id is not something this store
                // ever wrote — skip it silently rather than guessing at an identity for it; it
                // has no proposal id to report an omission reason against.
                continue;
            }

            ProposalFile file;
            try
            {
                file = await WithProposalLockAsync(environment, proposalId,
                    () => LoadAsync(environment, proposalId, cancellationToken), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (ProposalIntegrityException)
            {
                // A single corrupted record must never take down the whole listing, and must
                // never be silently included as if it were valid — it is explicitly accounted
                // for in OmittedReasons rather than just absent with no indication anything was
                // skipped. GetAsync for this exact id will still (correctly) throw loudly if a
                // caller asks for it by id specifically.
                omittedReasons.Add($"Proposal {proposalId}: omitted — failed integrity verification.");
                continue;
            }
            catch (ProposalNotFoundException)
            {
                // Benign race: the file existed when we enumerated the directory but was
                // removed/renamed by the time we acquired the lock (should not happen via any
                // operation this store exposes, since nothing deletes proposal files, but is
                // handled defensively rather than assumed impossible). Not reported as an
                // omission since, from the caller's point of view, it simply no longer exists —
                // not that something was skipped.
                continue;
            }
            catch (ProposalStorageConflictException)
            {
                // Another operation (the MCP server itself, or the separate approval utility)
                // is concurrently mutating this one proposal right now. A listing is a
                // best-effort snapshot, not a transaction spanning every proposal — rather than
                // failing the ENTIRE list because exactly one proposal happened to be contended
                // at this instant, that one proposal is explicitly reported as omitted from
                // this snapshot; it will appear again on the next call once the contention has
                // cleared. This never risks returning stale or incorrect data for the omitted
                // proposal (it is excluded, not included-with-old-values) and never affects any
                // other proposal in the same listing.
                omittedReasons.Add($"Proposal {proposalId}: omitted — temporarily unavailable due to a concurrent operation.");
                continue;
            }

            if (statusFilter is null || file.Proposal.Status == statusFilter)
            {
                results.Add(file.Proposal);
            }
        }

        return new ProposalListResult(results.OrderBy(p => p.CreatedAtUtc).ToList(), omittedReasons.Count, omittedReasons);
    }

    public Task<ScriptProposal> SubmitForReviewAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            var updated = file.Proposal.WithStatus(ProposalStatus.PendingReview);
            var newFile = file with { Proposal = updated };
            Append(newFile, ChangeAuditEventType.SubmittedForReview, "Submitted for independent review.");
            return newFile;
        }, cancellationToken);

    public Task<ScriptProposal> CompleteReviewAsync(SqlEnvironment environment, Guid proposalId, string reviewFindings, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            var updated = file.Proposal.WithStatus(ProposalStatus.PendingApproval);
            var newFile = file with { Proposal = updated };
            Append(newFile, ChangeAuditEventType.ReviewCompleted, reviewFindings);
            return newFile;
        }, cancellationToken);

    public Task<ScriptProposal> CancelAsync(SqlEnvironment environment, Guid proposalId, string reason, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            var updated = file.Proposal.WithStatus(ProposalStatus.Cancelled);
            var newFile = file with { Proposal = updated };
            Append(newFile, ChangeAuditEventType.Cancelled, reason);
            return newFile;
        }, cancellationToken);

    public Task<IReadOnlyList<ChangeAuditEvent>> GetAuditLogAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
        => WithProposalLockAsync(environment, proposalId, async () =>
        {
            var file = await LoadAsync(environment, proposalId, cancellationToken).ConfigureAwait(false);
            return (IReadOnlyList<ChangeAuditEvent>)file.AuditLog.ToList();
        }, cancellationToken);

    public Task<ScriptProposal> RecordDecisionAsync(
        Guid proposalId,
        SqlEnvironment confirmedEnvironment,
        string confirmedScriptChecksumHex,
        ApprovalDecision decision,
        string approverIdentity,
        CancellationToken cancellationToken)
        => MutateAsync(confirmedEnvironment, proposalId, file =>
        {
            // Approval must refer to the EXACT script content and target environment. The
            // environment match is already guaranteed by the file lookup path itself
            // (LoadAsync throws ProposalNotFoundException if the id doesn't exist under this
            // environment), but the checksum is checked explicitly and independently here —
            // never inferred from the lookup succeeding, and always against the FRESH,
            // lock-protected, just-re-verified-for-integrity copy, never a caller-supplied one.
            if (!string.Equals(file.Proposal.ScriptChecksumHex, confirmedScriptChecksumHex, StringComparison.OrdinalIgnoreCase))
            {
                throw new ProposalApprovalMismatchException(proposalId);
            }

            var newStatus = decision == ApprovalDecision.Approved ? ProposalStatus.Approved : ProposalStatus.Rejected;
            var updated = file.Proposal.WithStatus(newStatus);
            var eventType = decision == ApprovalDecision.Approved ? ChangeAuditEventType.Approved : ChangeAuditEventType.Rejected;
            var newFile = file with { Proposal = updated };
            Append(newFile, eventType, $"Decision '{decision}' recorded by '{approverIdentity}' for checksum {confirmedScriptChecksumHex}.");
            return newFile;
        }, cancellationToken);

    public Task<ScriptProposal> RecordHandoffAsync(Guid proposalId, SqlEnvironment environment, string operatorIdentity, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            var updated = file.Proposal.WithStatus(ProposalStatus.HandedOff);
            var newFile = file with { Proposal = updated };
            Append(newFile, ChangeAuditEventType.HandedOff, $"Handed off to the authorized deployment mechanism by '{operatorIdentity}'. This records a handoff, not execution evidence.");
            return newFile;
        }, cancellationToken);

    public Task<ScriptProposal> ExpireAsync(Guid proposalId, SqlEnvironment environment, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            // Idempotent: LoadAsync (inside MutateAsync) already applies automatic expiry to
            // ANY non-terminal status before this transform ever runs, so by the time control
            // reaches here the proposal may already be Expired. Re-attempting Expired->Expired
            // would throw (Expired is terminal — see ProposalTransitions), which would turn a
            // manual "expire this" request that arrives slightly too late into a confusing
            // error instead of the no-op it actually is. Only perform (and audit) the
            // transition when it is still genuinely needed.
            if (file.Proposal.Status == ProposalStatus.Expired)
            {
                return file;
            }

            var updated = file.Proposal.WithStatus(ProposalStatus.Expired);
            var newFile = file with { Proposal = updated };
            Append(newFile, ChangeAuditEventType.Expired, "Manually expired.");
            return newFile;
        }, cancellationToken);

    public Task<ExecutionRecord?> GetExecutionResultAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
        => WithProposalLockAsync(environment, proposalId, async () =>
        {
            var file = await LoadAsync(environment, proposalId, cancellationToken).ConfigureAwait(false);
            return file.Execution;
        }, cancellationToken);

    public Task<ScriptProposal> ClaimForExecutionAsync(
        Guid proposalId,
        SqlEnvironment confirmedEnvironment,
        string confirmedScriptChecksumHex,
        string operatorIdentity,
        CancellationToken cancellationToken)
        => MutateAsync(confirmedEnvironment, proposalId, file =>
        {
            // Authorization is re-checked fresh, immediately before claiming — identical in
            // spirit to RecordDecisionAsync's checksum/environment re-verification. A proposal
            // whose status is not currently Approved (including one already claimed by a
            // concurrent caller who won the lock race) fails via WithStatus below.
            if (!string.Equals(file.Proposal.ScriptChecksumHex, confirmedScriptChecksumHex, StringComparison.OrdinalIgnoreCase))
            {
                throw new ProposalApprovalMismatchException(proposalId);
            }

            var updated = file.Proposal.WithStatus(ProposalStatus.ExecutionPending);
            var evidence = $"Status=Approved confirmed; ScriptChecksum confirmed; Environment={confirmedEnvironment} confirmed — all re-verified fresh at claim time.";
            var execution = new ExecutionRecord(
                proposalId, confirmedEnvironment, file.Proposal.DatabaseName, confirmedScriptChecksumHex,
                evidence, operatorIdentity, _timeProvider.GetUtcNow(),
                StartedAtUtc: null, CompletedAtUtc: null, Outcome: null, BatchResults: [], SanitizedError: null,
                ManuallyResolved: false, ManualResolutionNote: null);
            var newFile = (file with { Proposal = updated }) with { Execution = execution };
            Append(newFile, ChangeAuditEventType.ExecutionClaimed, $"Claimed for execution by '{operatorIdentity}'.");
            return newFile;
        }, cancellationToken);

    public Task<ScriptProposal> RecordExecutionStartedAsync(Guid proposalId, SqlEnvironment environment, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            var updated = file.Proposal.WithStatus(ProposalStatus.Executing);
            var execution = file.Execution ?? throw new ProposalIntegrityException(proposalId, "proposal is ExecutionPending but has no associated execution record.");
            var newExecution = execution with { StartedAtUtc = _timeProvider.GetUtcNow() };
            var newFile = (file with { Proposal = updated }) with { Execution = newExecution };
            Append(newFile, ChangeAuditEventType.ExecutionStarted, "Execution started.");
            return newFile;
        }, cancellationToken);

    public Task<ScriptProposal> RecordExecutionOutcomeAsync(
        Guid proposalId,
        SqlEnvironment environment,
        ExecutionOutcome outcome,
        IReadOnlyList<BatchExecutionResult> batchResults,
        string? sanitizedError,
        CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            var newStatus = outcome switch
            {
                ExecutionOutcome.Succeeded => ProposalStatus.Succeeded,
                ExecutionOutcome.Failed => ProposalStatus.Failed,
                ExecutionOutcome.Unknown => ProposalStatus.ExecutionOutcomeUnknown,
                _ => throw new ArgumentOutOfRangeException(nameof(outcome), outcome, null),
            };
            var updated = file.Proposal.WithStatus(newStatus);
            var execution = file.Execution ?? throw new ProposalIntegrityException(proposalId, "proposal is Executing but has no associated execution record.");
            var newExecution = execution with
            {
                CompletedAtUtc = _timeProvider.GetUtcNow(),
                Outcome = outcome,
                BatchResults = batchResults,
                SanitizedError = sanitizedError,
            };
            var eventType = outcome switch
            {
                ExecutionOutcome.Succeeded => ChangeAuditEventType.ExecutionCompleted,
                ExecutionOutcome.Failed => ChangeAuditEventType.ExecutionFailed,
                _ => ChangeAuditEventType.ExecutionOutcomeUnknown,
            };
            var newFile = (file with { Proposal = updated }) with { Execution = newExecution };
            Append(newFile, eventType, $"Execution outcome: {outcome}. {batchResults.Count} batch(es) attempted.{(sanitizedError is null ? string.Empty : $" {sanitizedError}")}");
            return newFile;
        }, cancellationToken);

    public Task<ScriptProposal> RecordManualResolutionAsync(
        Guid proposalId,
        SqlEnvironment environment,
        ExecutionManualResolutionAction resolution,
        string note,
        string operatorIdentity,
        CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, file =>
        {
            var (newStatus, outcome) = resolution switch
            {
                ExecutionManualResolutionAction.ConfirmedSucceeded => (ProposalStatus.Succeeded, ExecutionOutcome.Succeeded),
                ExecutionManualResolutionAction.ConfirmedFailed => (ProposalStatus.Failed, ExecutionOutcome.Failed),
                ExecutionManualResolutionAction.RemainsUnknown => (ProposalStatus.ExecutionOutcomeUnknown, ExecutionOutcome.Unknown),
                _ => throw new ArgumentOutOfRangeException(nameof(resolution), resolution, null),
            };

            // Fails closed via ProposalTransitions: e.g. resolving a proposal that never left
            // ExecutionPending (crashed before any SQL ran) as ConfirmedSucceeded/ConfirmedFailed
            // is correctly rejected, since that transition was never defined as legal — only
            // RemainsUnknown is reachable from ExecutionPending.
            var updated = file.Proposal.WithStatus(newStatus);
            var execution = file.Execution ?? throw new ProposalIntegrityException(proposalId, "no execution record exists to resolve.");
            var newExecution = execution with
            {
                CompletedAtUtc = execution.CompletedAtUtc ?? _timeProvider.GetUtcNow(),
                Outcome = outcome,
                ManuallyResolved = true,
                ManualResolutionNote = note,
            };
            var newFile = (file with { Proposal = updated }) with { Execution = newExecution };
            Append(newFile, ChangeAuditEventType.ExecutionManuallyResolved, $"Manually resolved as '{resolution}' by '{operatorIdentity}': {note}");
            return newFile;
        }, cancellationToken);

    /// <summary>
    /// The one path every mutation goes through: acquire the proposal's exclusive lock, load
    /// its CURRENT on-disk state (never a stale, caller-supplied copy — and with expiry already
    /// freshly applied by <see cref="LoadAsync"/>, see below), run <paramref name="transform"/>
    /// (which performs the status-transition validation via <see cref="ScriptProposal.WithStatus"/>
    /// and appends the corresponding audit event) against that fresh state, persist the result,
    /// and only then release the lock. If <paramref name="transform"/> throws (an invalid
    /// transition, a checksum mismatch), nothing further is written and the proposal's on-disk
    /// state is left exactly as <see cref="LoadAsync"/> last left it.
    /// </summary>
    private Task<ScriptProposal> MutateAsync(SqlEnvironment environment, Guid proposalId, Func<ProposalFile, ProposalFile> transform, CancellationToken cancellationToken)
        => WithProposalLockAsync(environment, proposalId, async () =>
        {
            var file = await LoadAsync(environment, proposalId, cancellationToken).ConfigureAwait(false);
            var updatedFile = transform(file) with { Version = file.Version + 1 };
            await SaveAsync(updatedFile, cancellationToken).ConfigureAwait(false);
            return updatedFile.Proposal;
        }, cancellationToken);

    /// <summary>
    /// Transitions a non-terminal proposal to <see cref="ProposalStatus.Expired"/>, persisting
    /// the change, whenever it has sat without reaching a terminal outcome past the configured
    /// retention window. Terminal statuses (Rejected, Cancelled, HandedOff) and Expired itself
    /// are left alone — <see cref="ProposalTransitions"/> would reject re-transitioning them
    /// anyway, but this check avoids even attempting it.
    /// </summary>
    private async Task<ProposalFile> ApplyExpiryIfDueAsync(ProposalFile file, CancellationToken cancellationToken)
    {
        var proposal = file.Proposal;
        if (proposal.Status is ProposalStatus.Rejected or ProposalStatus.Cancelled or ProposalStatus.HandedOff or ProposalStatus.Expired)
        {
            return file;
        }

        if (!ProposalTransitions.IsAllowed(proposal.Status, ProposalStatus.Expired))
        {
            return file;
        }

        if (_timeProvider.GetUtcNow() - proposal.CreatedAtUtc < _expiry)
        {
            return file;
        }

        var expired = proposal.WithStatus(ProposalStatus.Expired);
        var updatedFile = (file with { Proposal = expired }) with { Version = file.Version + 1 };
        Append(updatedFile, ChangeAuditEventType.Expired, "Expired automatically after exceeding the configured retention window without reaching a terminal outcome.");
        await SaveAsync(updatedFile, cancellationToken).ConfigureAwait(false);
        return updatedFile;
    }

    private void Append(ProposalFile file, ChangeAuditEventType eventType, string detail)
        => file.AuditLog.Add(new ChangeAuditEvent(file.Proposal.Id, eventType, _timeProvider.GetUtcNow(), detail));

    /// <summary>
    /// The single entry point every operation uses to read a proposal's current state — called
    /// by <see cref="GetAsync"/>, <see cref="ListAsync"/>, <see cref="GetAuditLogAsync"/>, and
    /// (via <see cref="MutateAsync"/>) every mutating operation. Applies automatic expiry
    /// (<see cref="ApplyExpiryIfDueAsync"/>) unconditionally, on every single call, as part of
    /// the load itself — expiry is therefore enforced identically regardless of which operation
    /// happens to touch the proposal first, and never depends on a prior <c>GetAsync</c> or
    /// <c>ListAsync</c> call having already "noticed" it. Concretely: calling
    /// <c>SubmitForReviewAsync</c> directly on a proposal that aged out while sitting in
    /// <c>Draft</c>, with NO prior read of any kind, still correctly observes (and persists)
    /// <c>Expired</c> before the submit transition is even attempted — the attempted submit then
    /// fails with <see cref="InvalidProposalTransitionException"/>, exactly as it would have if
    /// a <c>GetAsync</c> had happened to run first.
    /// </summary>
    private async Task<ProposalFile> LoadAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
    {
        var path = ProposalFilePath(environment, proposalId);
        if (!File.Exists(path))
        {
            throw new ProposalNotFoundException(proposalId);
        }

        var file = await ReadFileAsync(environment, proposalId, path, cancellationToken).ConfigureAwait(false);
        return await ApplyExpiryIfDueAsync(file, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Deserializes a proposal file and verifies its integrity before returning it:
    /// malformed/unparseable JSON and a script whose recomputed SHA-256 no longer matches its
    /// stored <see cref="ScriptProposal.ScriptChecksumHex"/> are both treated as corruption and
    /// rejected via <see cref="ProposalIntegrityException"/> — a corrupted record is never
    /// returned, never silently repaired, and never acted upon. See that exception's
    /// documentation, and `docs/SECURITY.md`, for exactly what this check does and does not
    /// defend against (accidental corruption, not a filesystem-level attacker).
    /// </summary>
    private static async Task<ProposalFile> ReadFileAsync(SqlEnvironment environment, Guid proposalId, string path, CancellationToken cancellationToken)
    {
        ProposalFile? file;
        try
        {
            await using var stream = File.OpenRead(path);
            file = await JsonSerializer.DeserializeAsync<ProposalFile>(stream, SerializerOptions, cancellationToken).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            throw new ProposalIntegrityException(proposalId, "the record could not be parsed as a well-formed proposal.");
        }

        if (file is null)
        {
            throw new ProposalIntegrityException(proposalId, "the record deserialized to nothing.");
        }

        if (file.Proposal.Id != proposalId || file.Proposal.Environment != environment)
        {
            // Defends against a file that was copied/renamed into the wrong slot — its own
            // declared identity disagrees with the location it was found at.
            throw new ProposalIntegrityException(proposalId, "the record's own id/environment does not match where it was found.");
        }

        var recomputed = ScriptChecksum.Compute(file.Proposal.Script);
        if (!string.Equals(recomputed, file.Proposal.ScriptChecksumHex, StringComparison.OrdinalIgnoreCase))
        {
            throw new ProposalIntegrityException(proposalId, "the persisted script does not match its recorded checksum.");
        }

        return file;
    }

    private async Task SaveAsync(ProposalFile file, CancellationToken cancellationToken)
    {
        var directory = EnvironmentDirectory(file.Proposal.Environment);
        Directory.CreateDirectory(directory);
        var path = ProposalFilePath(file.Proposal.Environment, file.Proposal.Id);
        var tempPath = path + $".{Guid.NewGuid():N}.tmp";

        try
        {
            await using (var stream = File.Create(tempPath))
            {
                await JsonSerializer.SerializeAsync(stream, file, SerializerOptions, cancellationToken).ConfigureAwait(false);
            }

            // File.Move with overwrite is atomic on the same volume — a concurrent reader
            // (another process that only takes a plain, lock-free read for an operation that
            // cannot itself mutate) always observes either the fully-old or fully-new content,
            // never a torn write. Readers that CAN mutate always go through the same
            // per-proposal lock this write is already running under, so they never race this at
            // all. A short retry absorbs a transient "file in use" (commonly antivirus
            // real-time scanning briefly opening a just-created file) rather than failing the
            // whole operation over a momentary OS-level hiccup unrelated to this store's own
            // locking, which already prevents any genuine concurrent writer.
            MoveWithTransientRetry(tempPath, path);
        }
        finally
        {
            // Best-effort cleanup if serialization or the move itself failed partway —
            // never leaves a stray temp file behind, and never touches the real path on
            // failure, so the previous, still-valid content is untouched.
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    /// <summary>
    /// A transient <see cref="IOException"/>/<see cref="UnauthorizedAccessException"/> on
    /// <see cref="File.Move(string, string, bool)"/> — most commonly another process (antivirus
    /// real-time scanning is the usual culprit) briefly holding the just-created temp file open
    /// — is retried a few times with a short delay before giving up and letting the exception
    /// propagate. This is unrelated to this store's own per-proposal lock, which already
    /// guarantees no genuine concurrent writer exists; it exists purely to absorb an
    /// uncooperative external process's momentary file handle.
    /// </summary>
    private static void MoveWithTransientRetry(string sourcePath, string destinationPath)
    {
        const int maxAttempts = 5;
        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                File.Move(sourcePath, destinationPath, overwrite: true);
                return;
            }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && attempt < maxAttempts)
            {
                Thread.Sleep(20 * attempt);
            }
        }
    }

    /// <summary>
    /// Acquires a real OS-level exclusive lock (<see cref="FileShare.None"/>) on a sidecar
    /// <c>.lock</c> file for this one proposal before running <paramref name="action"/>, and
    /// releases it afterward regardless of outcome. <see cref="FileShare.None"/> is enforced by
    /// the operating system across every process on the machine, not just within this one —
    /// this is what gives the MCP server and the separate approval utility true mutual
    /// exclusion over the same proposal, not merely an in-process convention. Retries on
    /// contention with a short delay, bounded by <see cref="_lockTimeout"/> measured with a
    /// real wall-clock <see cref="Stopwatch"/>; on timeout, throws
    /// <see cref="ProposalStorageConflictException"/> having neither read nor written anything.
    /// </summary>
    private async Task<T> WithProposalLockAsync<T>(SqlEnvironment environment, Guid proposalId, Func<Task<T>> action, CancellationToken cancellationToken)
    {
        var directory = EnvironmentDirectory(environment);
        Directory.CreateDirectory(directory);
        var lockPath = ProposalFilePath(environment, proposalId) + ".lock";

        var stopwatch = Stopwatch.StartNew();
        FileStream? lockHandle = null;
        while (lockHandle is null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                lockHandle = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException)
            {
                if (stopwatch.Elapsed >= _lockTimeout)
                {
                    throw new ProposalStorageConflictException(proposalId);
                }

                await Task.Delay(_lockRetryDelay, cancellationToken).ConfigureAwait(false);
            }
        }

        try
        {
            return await action().ConfigureAwait(false);
        }
        finally
        {
            lockHandle.Dispose();
        }
    }

    private string EnvironmentDirectory(SqlEnvironment environment) => Path.Combine(_rootDirectory, environment.ToString());

    private string ProposalFilePath(SqlEnvironment environment, Guid proposalId) => Path.Combine(EnvironmentDirectory(environment), $"{proposalId:D}.json");

    /// <summary>
    /// <see cref="Version"/> increments on every successful mutation purely for observability
    /// (it is not load-bearing for correctness — <see cref="WithProposalLockAsync{T}"/> already
    /// guarantees every mutation sees fresh state, so there is never a stale version to detect
    /// against). It lets a human inspecting a proposal file directly see how many times it has
    /// changed.
    /// </summary>
    private sealed record ProposalFile(ScriptProposal Proposal, List<ChangeAuditEvent> AuditLog, int Version = 1, ExecutionRecord? Execution = null);
}

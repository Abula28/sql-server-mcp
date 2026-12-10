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
/// All read-modify-write sequences run under a single in-process semaphore. This is a local
/// developer-facing workflow tool with low concurrency expectations, not a high-throughput
/// store — simple mutual exclusion is sufficient and avoids a more complex (and more
/// error-prone) fine-grained locking scheme.
/// </summary>
public sealed class FileChangeProposalStore : IChangeProposalAuthoring, IChangeApprovalRecorder
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string _rootDirectory;
    private readonly TimeSpan _expiry;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _ioLock = new(1, 1);

    public FileChangeProposalStore(IOptions<ServerRootOptions> options, TimeProvider timeProvider)
    {
        _timeProvider = timeProvider;
        var configured = options.Value.ChangeProposalsDirectory;
        _rootDirectory = Path.IsPathRooted(configured)
            ? configured
            : Path.Combine(AppContext.BaseDirectory, configured);
        _expiry = TimeSpan.FromHours(Math.Max(1, options.Value.ProposalExpiryHours));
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

        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var file = new ProposalFile(proposal, []);
            Append(file, ChangeAuditEventType.ProposalCreated, $"Proposal created for {databaseName} in {environment}.");
            await SaveAsync(file, cancellationToken).ConfigureAwait(false);
            return file.Proposal;
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public async Task<ScriptProposal> GetAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var file = await LoadAsync(environment, proposalId, cancellationToken).ConfigureAwait(false);
            file = await ApplyExpiryIfDueAsync(file, cancellationToken).ConfigureAwait(false);
            return file.Proposal;
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public async Task<IReadOnlyList<ScriptProposal>> ListAsync(SqlEnvironment environment, ProposalStatus? statusFilter, CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var directory = EnvironmentDirectory(environment);
            if (!Directory.Exists(directory))
            {
                return [];
            }

            var results = new List<ScriptProposal>();
            foreach (var path in Directory.EnumerateFiles(directory, "*.json"))
            {
                var file = await ReadFileAsync(path, cancellationToken).ConfigureAwait(false);
                file = await ApplyExpiryIfDueAsync(file, cancellationToken).ConfigureAwait(false);
                if (statusFilter is null || file.Proposal.Status == statusFilter)
                {
                    results.Add(file.Proposal);
                }
            }

            return results.OrderBy(p => p.CreatedAtUtc).ToList();
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public Task<ScriptProposal> SubmitForReviewAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, ProposalStatus.PendingReview, ChangeAuditEventType.SubmittedForReview, "Submitted for independent review.", cancellationToken);

    public Task<ScriptProposal> CompleteReviewAsync(SqlEnvironment environment, Guid proposalId, string reviewFindings, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, ProposalStatus.PendingApproval, ChangeAuditEventType.ReviewCompleted, reviewFindings, cancellationToken);

    public Task<ScriptProposal> CancelAsync(SqlEnvironment environment, Guid proposalId, string reason, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, ProposalStatus.Cancelled, ChangeAuditEventType.Cancelled, reason, cancellationToken);

    public async Task<IReadOnlyList<ChangeAuditEvent>> GetAuditLogAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var file = await LoadAsync(environment, proposalId, cancellationToken).ConfigureAwait(false);
            return file.AuditLog.ToList();
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public async Task<ScriptProposal> RecordDecisionAsync(
        Guid proposalId,
        SqlEnvironment confirmedEnvironment,
        string confirmedScriptChecksumHex,
        ApprovalDecision decision,
        string approverIdentity,
        CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var file = await LoadAsync(confirmedEnvironment, proposalId, cancellationToken).ConfigureAwait(false);

            // Approval must refer to the EXACT script content and target environment. The
            // environment match is already guaranteed by the file lookup path itself
            // (LoadAsync throws ProposalNotFoundException if the id doesn't exist under this
            // environment), but the checksum is checked explicitly and independently here —
            // never inferred from the lookup succeeding.
            if (!string.Equals(file.Proposal.ScriptChecksumHex, confirmedScriptChecksumHex, StringComparison.OrdinalIgnoreCase))
            {
                throw new ProposalApprovalMismatchException(proposalId);
            }

            var newStatus = decision == ApprovalDecision.Approved ? ProposalStatus.Approved : ProposalStatus.Rejected;
            var updated = file.Proposal.WithStatus(newStatus);
            var eventType = decision == ApprovalDecision.Approved ? ChangeAuditEventType.Approved : ChangeAuditEventType.Rejected;
            var updatedFile = file with { Proposal = updated };
            Append(updatedFile, eventType, $"Decision '{decision}' recorded by '{approverIdentity}' for checksum {confirmedScriptChecksumHex}.");
            await SaveAsync(updatedFile, cancellationToken).ConfigureAwait(false);
            return updatedFile.Proposal;
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public Task<ScriptProposal> RecordHandoffAsync(Guid proposalId, SqlEnvironment environment, string operatorIdentity, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, ProposalStatus.HandedOff, ChangeAuditEventType.HandedOff, $"Handed off to the authorized deployment mechanism by '{operatorIdentity}'. This records a handoff, not execution evidence.", cancellationToken);

    public Task<ScriptProposal> ExpireAsync(Guid proposalId, SqlEnvironment environment, CancellationToken cancellationToken)
        => MutateAsync(environment, proposalId, ProposalStatus.Expired, ChangeAuditEventType.Expired, "Manually expired.", cancellationToken);

    private async Task<ScriptProposal> MutateAsync(SqlEnvironment environment, Guid proposalId, ProposalStatus newStatus, ChangeAuditEventType eventType, string detail, CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var file = await LoadAsync(environment, proposalId, cancellationToken).ConfigureAwait(false);
            var updated = file.Proposal.WithStatus(newStatus);
            var updatedFile = file with { Proposal = updated };
            Append(updatedFile, eventType, detail);
            await SaveAsync(updatedFile, cancellationToken).ConfigureAwait(false);
            return updatedFile.Proposal;
        }
        finally
        {
            _ioLock.Release();
        }
    }

    /// <summary>
    /// Transitions a non-terminal proposal to <see cref="ProposalStatus.Expired"/>, persisting
    /// the change, whenever it has sat without a decision past the configured retention window.
    /// Called on every read so a caller never observes a status that silently diverges from
    /// what is actually true of the proposal's age. Terminal statuses (Rejected, Cancelled,
    /// HandedOff) and Expired itself are left alone — <see cref="ProposalTransitions"/> would
    /// reject re-transitioning them anyway, but this check avoids even attempting it.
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
        var updatedFile = file with { Proposal = expired };
        Append(updatedFile, ChangeAuditEventType.Expired, "Expired automatically after exceeding the configured retention window without a decision.");
        await SaveAsync(updatedFile, cancellationToken).ConfigureAwait(false);
        return updatedFile;
    }

    private void Append(ProposalFile file, ChangeAuditEventType eventType, string detail)
        => file.AuditLog.Add(new ChangeAuditEvent(file.Proposal.Id, eventType, _timeProvider.GetUtcNow(), detail));

    private async Task<ProposalFile> LoadAsync(SqlEnvironment environment, Guid proposalId, CancellationToken cancellationToken)
    {
        var path = ProposalFilePath(environment, proposalId);
        if (!File.Exists(path))
        {
            throw new ProposalNotFoundException(proposalId);
        }

        return await ReadFileAsync(path, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<ProposalFile> ReadFileAsync(string path, CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(path);
        var file = await JsonSerializer.DeserializeAsync<ProposalFile>(stream, SerializerOptions, cancellationToken).ConfigureAwait(false);
        return file ?? throw new InvalidOperationException($"Change proposal file at '{path}' could not be read.");
    }

    private async Task SaveAsync(ProposalFile file, CancellationToken cancellationToken)
    {
        var directory = EnvironmentDirectory(file.Proposal.Environment);
        Directory.CreateDirectory(directory);
        var path = ProposalFilePath(file.Proposal.Environment, file.Proposal.Id);
        var tempPath = path + ".tmp";

        await using (var stream = File.Create(tempPath))
        {
            await JsonSerializer.SerializeAsync(stream, file, SerializerOptions, cancellationToken).ConfigureAwait(false);
        }

        File.Move(tempPath, path, overwrite: true);
    }

    private string EnvironmentDirectory(SqlEnvironment environment) => Path.Combine(_rootDirectory, environment.ToString());

    private string ProposalFilePath(SqlEnvironment environment, Guid proposalId) => Path.Combine(EnvironmentDirectory(environment), $"{proposalId:D}.json");

    private sealed record ProposalFile(ScriptProposal Proposal, List<ChangeAuditEvent> AuditLog);
}

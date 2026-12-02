using System.Text.Json;
using System.Text.Json.Serialization;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Lifecycle state persisted in <c>vault/tx/&lt;txId&gt;.json</c>.
/// </summary>
public enum TxStatus
{
    Pending,
    Applying,
    Committed,
    RolledBack,
    RollbackFailed
}

/// <summary>
/// Journaled restore mutation enabling exact pre-restore undo or new-target deletion on rollback.
/// </summary>
public sealed record TxOperationRecord
{
    public PlannedOperationKind Kind { get; init; }
    public string AdapterId { get; init; } = string.Empty;
    public string ItemId { get; init; } = string.Empty;
    public string LogicalPath { get; init; } = string.Empty;
    public bool RequiresElevation { get; init; }
    public bool ExistedBeforeRestore { get; init; }
    public string? UndoBlobSha256 { get; init; }

    // FileWrite fields
    public string? TargetPath { get; init; }
    public string? StagedFilePath { get; init; }
    public string? StagedSha256 { get; init; }

    // RegistryApply fields
    public RegistryRoot? RegistryRoot { get; init; }
    public string? RegistrySubKeyPath { get; init; }

    // SqliteUpsert fields
    public string? DatabasePath { get; init; }
    public string? TableName { get; init; }
}

/// <summary>
/// Write-ahead transaction journal persisted in <c>vault/tx/&lt;txId&gt;.json</c>.
/// </summary>
public sealed record TxJournalRecord
{
    public string TxId { get; init; } = string.Empty;
    public string SourceSnapshotId { get; init; } = string.Empty;
    public string? PreRestoreUndoSnapshotId { get; init; }
    public TxStatus Status { get; init; }
    public DateTimeOffset StartedUtc { get; init; }
    public DateTimeOffset? CompletedUtc { get; init; }
    public IReadOnlyList<TxOperationRecord> Operations { get; init; } = [];
    public IReadOnlyList<string> Errors { get; init; } = [];
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(TxJournalRecord))]
[JsonSerializable(typeof(TxOperationRecord))]
[JsonSerializable(typeof(IReadOnlyList<TxOperationRecord>))]
[JsonSerializable(typeof(TxStatus))]
[JsonSerializable(typeof(PlannedOperationKind))]
[JsonSerializable(typeof(RegistryRoot))]
internal sealed partial class TxJournalJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Reads and atomically persists AOT-safe write-ahead transaction journals under <see cref="VaultPaths.TxDir"/>.
/// </summary>
public sealed class TxJournal
{
    private readonly VaultPaths _paths;

    public TxJournal(VaultPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
    }

    public string GetJournalPath(string txId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(txId);
        foreach (var ch in txId)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch != '-' && ch != '_')
            {
                throw new ArgumentException($"Invalid transaction id '{txId}'.", nameof(txId));
            }
        }

        return Path.Combine(_paths.TxDir, $"{txId}.json");
    }

    public async Task WriteAsync(TxJournalRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        ct.ThrowIfCancellationRequested();

        var journalPath = GetJournalPath(record.TxId);
        Directory.CreateDirectory(_paths.TxDir);

        var bytes = JsonSerializer.SerializeToUtf8Bytes(record, TxJournalJsonContext.Default.TxJournalRecord);
        var tempPath = $"{journalPath}.{Guid.NewGuid():N}.tmp";

        try
        {
            await File.WriteAllBytesAsync(tempPath, bytes, ct).ConfigureAwait(false);
            File.Move(tempPath, journalPath, overwrite: true);
        }
        catch
        {
            TryDeleteTemp(tempPath);
            throw;
        }
    }

    public async Task<TxJournalRecord?> ReadAsync(string txId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var journalPath = GetJournalPath(txId);
        if (!File.Exists(journalPath))
        {
            return null;
        }

        var bytes = await File.ReadAllBytesAsync(journalPath, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize(bytes, TxJournalJsonContext.Default.TxJournalRecord);
    }

    public async Task<IReadOnlyList<TxJournalRecord>> ListAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (!Directory.Exists(_paths.TxDir))
        {
            return [];
        }

        var records = new List<TxJournalRecord>();
        foreach (var file in Directory.EnumerateFiles(_paths.TxDir, "*.json", SearchOption.TopDirectoryOnly))
        {
            ct.ThrowIfCancellationRequested();
            var bytes = await File.ReadAllBytesAsync(file, ct).ConfigureAwait(false);
            var record = JsonSerializer.Deserialize(bytes, TxJournalJsonContext.Default.TxJournalRecord);
            if (record is not null)
            {
                records.Add(record);
            }
        }

        records.Sort(static (left, right) =>
        {
            var cmp = right.StartedUtc.CompareTo(left.StartedUtc);
            return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(right.TxId, left.TxId);
        });

        return records.AsReadOnly();
    }

    public async Task<TxJournalRecord?> GetLatestRollbackCandidateAsync(CancellationToken ct = default)
    {
        var all = await ListAsync(ct).ConfigureAwait(false);
        var newestNonRolledBack = all.FirstOrDefault(static r => r.Status != TxStatus.RolledBack);
        return newestNonRolledBack is { Status: TxStatus.Committed or TxStatus.Applying or TxStatus.RollbackFailed }
            ? newestNonRolledBack
            : null;
    }

    private static void TryDeleteTemp(string tempPath)
    {
        try
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

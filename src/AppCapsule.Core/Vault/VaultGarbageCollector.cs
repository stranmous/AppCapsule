using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Vault;

/// <summary>
/// Retention and cleanup configuration for <see cref="VaultGarbageCollector"/> (<c>capsule gc</c>, Spec §6).
/// </summary>
public sealed record VaultGcOptions
{
    /// <summary>
    /// Number of most recent non-undo snapshots to retain (across <c>manual</c>, <c>scheduled</c>, and <c>rescue</c>).
    /// When <c>null</c>, no <c>--keep-last</c> limit is applied unless <see cref="KeepMonthly"/> is set.
    /// </summary>
    public int? KeepLast { get; init; }

    /// <summary>
    /// Number of most recent distinct UTC calendar months (<c>YYYY-MM</c>) for which the newest non-undo
    /// snapshot in each month is retained.
    /// </summary>
    public int? KeepMonthly { get; init; }

    /// <summary>
    /// Retention age window for unpinned <see cref="SnapshotKind.PreRestoreUndo"/> snapshots.
    /// Undo snapshots strictly older than <c>NowUtc - UndoRetentionWindow</c> are eligible for pruning.
    /// </summary>
    public TimeSpan UndoRetentionWindow { get; init; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Optional reference UTC timestamp used to evaluate <see cref="UndoRetentionWindow"/> (defaults to <see cref="DateTimeOffset.UtcNow"/>).
    /// </summary>
    public DateTimeOffset? NowUtc { get; init; }

    /// <summary>
    /// When <c>true</c>, computes the exact pruning plan without mutating <c>catalog.db</c> or deleting blob files.
    /// </summary>
    public bool DryRun { get; init; }

    /// <summary>
    /// When <c>true</c>, also removes unindexed orphan <c>.blob</c> files on disk that have no row in <c>blobs</c>.
    /// </summary>
    public bool SweepUnindexedBlobFiles { get; init; } = true;
}

/// <summary>
/// Result returned by <see cref="VaultGarbageCollector.CollectAsync"/>.
/// </summary>
public sealed record VaultGcResult
{
    public bool WasDryRun { get; init; }
    public IReadOnlyList<string> RetainedSnapshotIds { get; init; } = [];
    public IReadOnlyList<string> PrunedSnapshotIds { get; init; } = [];
    public IReadOnlyList<string> OrphanedBlobSha256s { get; init; } = [];
    public IReadOnlyList<string> SweptUnindexedBlobFiles { get; init; } = [];
    public long ReclaimedCompressedBytes { get; init; }
}

/// <summary>
/// Prunes unpinned expired snapshots according to <c>--keep-last</c>, <c>--keep-monthly</c>, and undo retention
/// rules, reconciles <c>blobs.ref_count</c> transactionally, and deletes orphaned CAS blobs (Spec §6).
/// </summary>
public sealed class VaultGarbageCollector
{
    private readonly VaultPaths _paths;
    private readonly BlobStore _blobStore;

    public VaultGarbageCollector(VaultPaths paths, BlobStore? blobStore = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
        _blobStore = blobStore ?? new BlobStore(paths);
    }

    /// <summary>
    /// Executes (or dry-runs) snapshot retention pruning and orphaned CAS blob reclamation.
    /// </summary>
    public async Task<VaultGcResult> CollectAsync(
        VaultGcOptions options,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        ct.ThrowIfCancellationRequested();

        ValidateOptions(options);

        var nowUtc = (options.NowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var undoCutoffUtc = nowUtc - options.UndoRetentionWindow;

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await CatalogMigrations.MigrateAsync(connection, ct).ConfigureAwait(false);

        var allSnapshots = await LoadAllSnapshotsNewestFirstAsync(connection, ct).ConfigureAwait(false);
        var (retainedIds, prunedIds) = ComputeRetentionPlan(allSnapshots, options, undoCutoffUtc);

        if (options.DryRun)
        {
            var (dryRunOrphans, dryRunBytes) = await PreviewOrphanedBlobsAsync(connection, prunedIds, ct)
                .ConfigureAwait(false);
            var unindexedDryRun = options.SweepUnindexedBlobFiles
                ? await FindUnindexedBlobFilesAsync(connection, dryRunOrphans, ct).ConfigureAwait(false)
                : [];

            var unindexedBytes = unindexedDryRun.Sum(static p => File.Exists(p) ? new FileInfo(p).Length : 0L);

            return new VaultGcResult
            {
                WasDryRun = true,
                RetainedSnapshotIds = retainedIds.AsReadOnly(),
                PrunedSnapshotIds = prunedIds.AsReadOnly(),
                OrphanedBlobSha256s = dryRunOrphans.AsReadOnly(),
                SweptUnindexedBlobFiles = unindexedDryRun.AsReadOnly(),
                ReclaimedCompressedBytes = dryRunBytes + unindexedBytes
            };
        }

        var deletedOrphans = new List<string>();
        long reclaimedBytes = 0;

        await using (var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false))
        {
            if (prunedIds.Count > 0)
            {
                await ClearParentReferencesToPrunedAsync(connection, transaction, prunedIds, ct).ConfigureAwait(false);
                await DeleteSnapshotsAsync(connection, transaction, prunedIds, ct).ConfigureAwait(false);
            }

            await RecomputeBlobRefCountsAsync(connection, transaction, ct).ConfigureAwait(false);
            var orphans = await DeleteZeroRefBlobsAsync(connection, transaction, ct).ConfigureAwait(false);

            foreach (var (sha, compressedBytes) in orphans)
            {
                deletedOrphans.Add(sha);
                reclaimedBytes += compressedBytes;
            }

            await transaction.CommitAsync(ct).ConfigureAwait(false);
        }

        // Delete orphaned blob files on disk only after SQLite commit succeeds.
        foreach (var sha in deletedOrphans)
        {
            ct.ThrowIfCancellationRequested();
            await _blobStore.DeleteBlobFileAsync(sha, ct).ConfigureAwait(false);
        }

        var sweptFiles = new List<string>();
        if (options.SweepUnindexedBlobFiles)
        {
            var unindexed = await FindUnindexedBlobFilesAsync(connection, [], ct).ConfigureAwait(false);
            foreach (var path in unindexed)
            {
                ct.ThrowIfCancellationRequested();
                if (File.Exists(path))
                {
                    reclaimedBytes += new FileInfo(path).Length;
                    File.Delete(path);
                    sweptFiles.Add(path);
                }
            }
        }

        return new VaultGcResult
        {
            WasDryRun = false,
            RetainedSnapshotIds = retainedIds.AsReadOnly(),
            PrunedSnapshotIds = prunedIds.AsReadOnly(),
            OrphanedBlobSha256s = deletedOrphans.AsReadOnly(),
            SweptUnindexedBlobFiles = sweptFiles.AsReadOnly(),
            ReclaimedCompressedBytes = reclaimedBytes
        };
    }

    internal static (List<string> RetainedIds, List<string> PrunedIds) ComputeRetentionPlan(
        IReadOnlyList<SnapshotRecord> snapshotsNewestFirst,
        VaultGcOptions options,
        DateTimeOffset undoCutoffUtc)
    {
        var retainedSet = new HashSet<string>(StringComparer.Ordinal);

        // 1. Pinned snapshots are always immune to GC retention pruning (Spec §6).
        foreach (var snapshot in snapshotsNewestFirst)
        {
            if (snapshot.Pinned)
            {
                retainedSet.Add(snapshot.SnapshotId);
            }
        }

        // 2. Non-undo snapshots: apply --keep-last and --keep-monthly union.
        var nonUndoSnapshots = snapshotsNewestFirst
            .Where(static s => s.Kind != SnapshotKind.PreRestoreUndo)
            .ToList();

        if (options.KeepLast is null && options.KeepMonthly is null)
        {
            // No non-undo pruning policy specified: retain all non-undo snapshots.
            foreach (var snapshot in nonUndoSnapshots)
            {
                retainedSet.Add(snapshot.SnapshotId);
            }
        }
        else
        {
            if (options.KeepLast is { } keepLast && keepLast > 0)
            {
                foreach (var snapshot in nonUndoSnapshots.Take(keepLast))
                {
                    retainedSet.Add(snapshot.SnapshotId);
                }
            }

            if (options.KeepMonthly is { } keepMonthly && keepMonthly > 0)
            {
                var keptMonths = new HashSet<(int Year, int Month)>();
                foreach (var snapshot in nonUndoSnapshots)
                {
                    var utc = snapshot.CreatedUtc.ToUniversalTime();
                    var key = (utc.Year, utc.Month);
                    if (keptMonths.Contains(key))
                    {
                        continue;
                    }

                    if (keptMonths.Count >= keepMonthly)
                    {
                        break;
                    }

                    keptMonths.Add(key);
                    retainedSet.Add(snapshot.SnapshotId);
                }
            }
        }

        // 3. pre_restore_undo snapshots: retain those within UndoRetentionWindow (or pinned).
        foreach (var snapshot in snapshotsNewestFirst)
        {
            if (snapshot.Kind != SnapshotKind.PreRestoreUndo)
            {
                continue;
            }

            if (snapshot.CreatedUtc.ToUniversalTime() >= undoCutoffUtc)
            {
                retainedSet.Add(snapshot.SnapshotId);
            }
        }

        var retainedIds = new List<string>();
        var prunedIds = new List<string>();

        foreach (var snapshot in snapshotsNewestFirst)
        {
            if (retainedSet.Contains(snapshot.SnapshotId))
            {
                retainedIds.Add(snapshot.SnapshotId);
            }
            else
            {
                prunedIds.Add(snapshot.SnapshotId);
            }
        }

        return (retainedIds, prunedIds);
    }

    private static void ValidateOptions(VaultGcOptions options)
    {
        if (options.KeepLast is < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "KeepLast must be non-negative.");
        }

        if (options.KeepMonthly is < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "KeepMonthly must be non-negative.");
        }

        if (options.UndoRetentionWindow < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "UndoRetentionWindow must be non-negative.");
        }
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        _paths.EnsureDirectories();

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = _paths.CatalogDbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            DefaultTimeout = 30
        };

        var connection = new SqliteConnection(builder.ConnectionString);
        try
        {
            await connection.OpenAsync(ct).ConfigureAwait(false);
            await using var pragmaCmd = connection.CreateCommand();
            pragmaCmd.CommandText = "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
            await pragmaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<List<SnapshotRecord>> LoadAllSnapshotsNewestFirstAsync(
        SqliteConnection connection,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT snapshot_id, profile_id, machine_id, kind, label, pinned,
                   parent_snapshot_id, source_root, created_utc, total_raw_bytes, total_stored_bytes
            FROM snapshots
            ORDER BY created_utc DESC, rowid DESC;
            """;

        var snapshots = new List<SnapshotRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            snapshots.Add(new SnapshotRecord
            {
                SnapshotId = reader.GetString(0),
                ProfileId = reader.IsDBNull(1) ? null : reader.GetString(1),
                MachineId = reader.GetString(2),
                Kind = VaultValueCodec.ParseSnapshotKind(reader.GetString(3)),
                Label = reader.GetString(4),
                Pinned = reader.GetInt64(5) != 0,
                ParentSnapshotId = reader.IsDBNull(6) ? null : reader.GetString(6),
                SourceRoot = reader.IsDBNull(7) ? null : reader.GetString(7),
                CreatedUtc = VaultValueCodec.ParseUtc(reader.GetString(8)),
                TotalRawBytes = reader.GetInt64(9),
                TotalStoredBytes = reader.GetInt64(10)
            });
        }

        return snapshots;
    }

    private static async Task<(List<string> Orphans, long ReclaimedBytes)> PreviewOrphanedBlobsAsync(
        SqliteConnection connection,
        IReadOnlyList<string> prunedIds,
        CancellationToken ct)
    {
        var prunedSet = new HashSet<string>(prunedIds, StringComparer.Ordinal);

        // Compute remaining reference counts in-memory without mutating SQLite.
        var remainingRefs = new Dictionary<string, int>(StringComparer.Ordinal);
        await using (var entryCmd = connection.CreateCommand())
        {
            entryCmd.CommandText = "SELECT snapshot_id, raw_sha256 FROM snapshot_entries;";
            await using var reader = await entryCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var snapId = reader.GetString(0);
                if (prunedSet.Contains(snapId))
                {
                    continue;
                }

                var sha = reader.GetString(1);
                remainingRefs[sha] = remainingRefs.GetValueOrDefault(sha) + 1;
            }
        }

        var orphans = new List<string>();
        long bytes = 0;

        await using (var blobCmd = connection.CreateCommand())
        {
            blobCmd.CommandText = "SELECT sha256, compressed_size_bytes FROM blobs ORDER BY sha256 ASC;";
            await using var reader = await blobCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var sha = reader.GetString(0);
                if (remainingRefs.GetValueOrDefault(sha) == 0)
                {
                    orphans.Add(sha);
                    bytes += reader.GetInt64(1);
                }
            }
        }

        return (orphans, bytes);
    }

    private static async Task ClearParentReferencesToPrunedAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IReadOnlyList<string> prunedIds,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "UPDATE snapshots SET parent_snapshot_id = NULL WHERE parent_snapshot_id = @id;";
        var idParam = cmd.Parameters.Add("@id", SqliteType.Text);

        foreach (var id in prunedIds)
        {
            idParam.Value = id;
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task DeleteSnapshotsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IReadOnlyList<string> prunedIds,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "DELETE FROM snapshots WHERE snapshot_id = @id;";
        var idParam = cmd.Parameters.Add("@id", SqliteType.Text);

        foreach (var id in prunedIds)
        {
            idParam.Value = id;
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task RecomputeBlobRefCountsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            UPDATE blobs
            SET ref_count = (
                SELECT COUNT(*)
                FROM snapshot_entries
                WHERE snapshot_entries.raw_sha256 = blobs.sha256
            );
            """;
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<List<(string Sha256, long CompressedBytes)>> DeleteZeroRefBlobsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        CancellationToken ct)
    {
        var orphans = new List<(string Sha256, long CompressedBytes)>();

        await using (var selectCmd = connection.CreateCommand())
        {
            selectCmd.Transaction = transaction;
            selectCmd.CommandText = """
                SELECT sha256, compressed_size_bytes
                FROM blobs
                WHERE ref_count <= 0
                ORDER BY sha256 ASC;
                """;
            await using var reader = await selectCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                orphans.Add((reader.GetString(0), reader.GetInt64(1)));
            }
        }

        if (orphans.Count > 0)
        {
            await using var deleteCmd = connection.CreateCommand();
            deleteCmd.Transaction = transaction;
            deleteCmd.CommandText = "DELETE FROM blobs WHERE ref_count <= 0;";
            await deleteCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        return orphans;
    }

    private async Task<List<string>> FindUnindexedBlobFilesAsync(
        SqliteConnection connection,
        IReadOnlyList<string> alreadyPlannedOrphans,
        CancellationToken ct)
    {
        if (!Directory.Exists(_paths.BlobsDir))
        {
            return [];
        }

        var indexedShas = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var cmd = connection.CreateCommand())
        {
            cmd.CommandText = "SELECT sha256 FROM blobs;";
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                indexedShas.Add(reader.GetString(0));
            }
        }

        var plannedSet = new HashSet<string>(alreadyPlannedOrphans, StringComparer.OrdinalIgnoreCase);
        var unindexed = new List<string>();

        foreach (var filePath in Directory.EnumerateFiles(_paths.BlobsDir, "*.blob", SearchOption.AllDirectories))
        {
            ct.ThrowIfCancellationRequested();
            var stem = Path.GetFileNameWithoutExtension(filePath);
            if (!indexedShas.Contains(stem) && !plannedSet.Contains(stem))
            {
                unindexed.Add(filePath);
            }
        }

        unindexed.Sort(StringComparer.Ordinal);
        return unindexed;
    }
}

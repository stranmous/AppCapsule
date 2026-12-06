using System.Security.Cryptography;
using System.Text.Json;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Executes validated <see cref="RestorePlan"/> instances through the 5-phase Spec §8.5 lifecycle
/// (validate → <c>pre_restore_undo</c> → stage → apply → commit/auto-rollback) and supports manual <c>undo</c>.
/// </summary>
public sealed class RestoreTransactionCoordinator
{
    private static readonly TimeSpan GracefulCloseTimeout = TimeSpan.FromSeconds(5);

    private readonly VaultPaths _paths;
    private readonly VaultRepository _repository;
    private readonly BlobStore _blobStore;
    private readonly ICaptureSource _targetSource;
    private readonly IRestoreTarget _restoreTarget;
    private readonly IVaultBlobProtector? _blobProtector;
    private readonly TxJournal _journalStore;

    public RestoreTransactionCoordinator(
        VaultPaths paths,
        VaultRepository repository,
        BlobStore blobStore,
        ICaptureSource targetSource,
        IRestoreTarget restoreTarget,
        IVaultBlobProtector? blobProtector = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(blobStore);
        ArgumentNullException.ThrowIfNull(targetSource);
        ArgumentNullException.ThrowIfNull(restoreTarget);

        _paths = paths;
        _repository = repository;
        _blobStore = blobStore;
        _targetSource = targetSource;
        _restoreTarget = restoreTarget;
        _blobProtector = blobProtector;
        _journalStore = new TxJournal(paths);
    }

    /// <summary>
    /// Validates, snapshots pre-restore state, stages, and atomically applies <paramref name="plan"/>.
    /// Automatically rolls back all Phase 4 mutations on any mid-apply exception.
    /// </summary>
    public async Task<RestoreExecutionResult> ExecuteAsync(
        RestorePlan plan,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ct.ThrowIfCancellationRequested();

        // Phase 1: Elevation, integrity, unresolved volumes, compatibility, and file locks.
        var elevatedIds = CollectElevatedAdapterIds(plan);
        if (!plan.SkipElevated && elevatedIds.Count > 0 && !_restoreTarget.IsCurrentProcessElevated())
        {
            throw new ElevationRequiredException(elevatedIds);
        }

        var executableOps = ResolveExecutableOperations(plan);

        var validationErrors = await ValidatePhase1Async(plan, executableOps, ct).ConfigureAwait(false);
        if (validationErrors.Count > 0)
        {
            return new RestoreExecutionResult
            {
                Succeeded = false,
                Status = RestoreExecutionStatus.ValidationFailed,
                Errors = validationErrors.AsReadOnly(),
                Warnings = plan.Warnings,
                Checklist = plan.Checklist
            };
        }

        var lockCheckResult = await CheckAndResolveLocksAsync(plan, executableOps, ct).ConfigureAwait(false);
        if (lockCheckResult is not null)
        {
            return lockCheckResult;
        }

        if (executableOps.Count == 0)
        {
            return new RestoreExecutionResult
            {
                Succeeded = true,
                Status = RestoreExecutionStatus.Committed,
                Warnings = plan.Warnings,
                Checklist = plan.Checklist
            };
        }

        var txId = EngineSupport.GenerateSortableId();
        var txStagingDir = Path.Combine(_paths.StagingDir, txId);
        var warnings = new List<string>(plan.Warnings);

        // Phase 2: Prepare SnapshotKind.PreRestoreUndo blobs and metadata before mutating disk or registry.
        // Persisted to catalog.db only after Phase 3 staging and SHA-256 verification succeed.
        var preparedUndo = await PreparePreRestoreUndoAsync(txId, plan, executableOps, ct).ConfigureAwait(false);

        // Phase 3: Stage detokenized/merged bytes into vault/staging/<txId>/ and verify SHA-256 checksums.
        List<TxOperationRecord> journalOps;
        try
        {
            journalOps = await StageOperationsAsync(txStagingDir, executableOps, preparedUndo.State, ct)
                .ConfigureAwait(false);
            await PersistPreRestoreUndoAsync(preparedUndo, ct).ConfigureAwait(false);
        }
        catch
        {
            TryCleanupStagingDirectory(txStagingDir, warnings);
            throw;
        }

        var journal = new TxJournalRecord
        {
            TxId = txId,
            SourceSnapshotId = plan.SourceSnapshotId,
            PreRestoreUndoSnapshotId = preparedUndo.State.UndoSnapshotId,
            Status = TxStatus.Applying,
            StartedUtc = DateTimeOffset.UtcNow,
            Operations = journalOps.AsReadOnly()
        };

        // Phase 4: Persist Applying journal and execute user-scoped (4a) then elevated (4b) mutations.
        try
        {
            await _journalStore.WriteAsync(journal, ct).ConfigureAwait(false);
        }
        catch
        {
            TryCleanupStagingDirectory(txStagingDir, warnings);
            throw;
        }

        var appliedFiles = 0;
        var appliedRegistries = 0;
        var appliedSqlites = 0;
        var lastAttemptedIndex = -1;

        try
        {
            for (var i = 0; i < executableOps.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                lastAttemptedIndex = i;

                var op = executableOps[i];
                var journalOp = journalOps[i];

                switch (op.Kind)
                {
                    case PlannedOperationKind.FileWrite:
                    {
                        var stagedBytes = await ReadAndVerifyStagedBytesAsync(
                            journalOp.StagedFilePath!,
                            journalOp.StagedSha256!,
                            ct).ConfigureAwait(false);
                        await _restoreTarget.WriteFileAtomicAsync(op.FileWrite!.TargetPath, stagedBytes, ct)
                            .ConfigureAwait(false);
                        appliedFiles++;
                        break;
                    }

                    case PlannedOperationKind.RegistryApply:
                    {
                        var regOp = op.RegistryOperation!;
                        await _restoreTarget.ApplyRegistryTreeAsync(
                            regOp.Root,
                            regOp.SubKeyPath,
                            regOp.Tree,
                            regOp.Mode,
                            ct).ConfigureAwait(false);
                        appliedRegistries++;
                        break;
                    }

                    case PlannedOperationKind.SqliteUpsert:
                    {
                        var sqlOp = op.SqliteUpsert!;
                        await _restoreTarget.UpsertSqliteKvAsync(
                            sqlOp.DatabasePath,
                            sqlOp.TableName,
                            sqlOp.Entries,
                            ct).ConfigureAwait(false);
                        appliedSqlites++;
                        break;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            var rollbackOutcome = await RollbackJournalInternalAsync(
                journal,
                maxOperationIndexInclusive: lastAttemptedIndex,
                applyException: ex,
                txStagingDir,
                warnings,
                CancellationToken.None).ConfigureAwait(false);

            if (ex is OperationCanceledException && ct.IsCancellationRequested)
            {
                throw;
            }

            return rollbackOutcome with { Checklist = plan.Checklist };
        }

        // Phase 5: Mark Committed and clean staging directory.
        var committedJournal = journal with
        {
            Status = TxStatus.Committed,
            CompletedUtc = DateTimeOffset.UtcNow
        };
        await _journalStore.WriteAsync(committedJournal, CancellationToken.None).ConfigureAwait(false);
        TryCleanupStagingDirectory(txStagingDir, warnings);

        return new RestoreExecutionResult
        {
            Succeeded = true,
            Status = RestoreExecutionStatus.Committed,
            TxId = txId,
            PreRestoreUndoSnapshotId = preparedUndo.State.UndoSnapshotId,
            AppliedFileCount = appliedFiles,
            AppliedRegistryCount = appliedRegistries,
            AppliedSqliteCount = appliedSqlites,
            Warnings = warnings.AsReadOnly(),
            Checklist = plan.Checklist
        };
    }

    /// <summary>
    /// Rolls back the specified <paramref name="txId"/> (or the latest committed/in-flight transaction when <c>null</c>)
    /// using <c>tx/&lt;txId&gt;.json</c> and its <c>pre_restore_undo</c> snapshot blobs.
    /// </summary>
    public async Task<RestoreExecutionResult> RollbackAsync(
        string? txId = null,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        TxJournalRecord? journal;
        if (!string.IsNullOrWhiteSpace(txId))
        {
            journal = await _journalStore.ReadAsync(txId.Trim(), ct).ConfigureAwait(false);
            if (journal is null)
            {
                return new RestoreExecutionResult
                {
                    Succeeded = false,
                    Status = RestoreExecutionStatus.NothingToRollback,
                    TxId = txId,
                    Errors = [$"Transaction journal '{txId}' was not found."]
                };
            }

            if (journal.Status == TxStatus.RolledBack)
            {
                return new RestoreExecutionResult
                {
                    Succeeded = true,
                    Status = RestoreExecutionStatus.RolledBack,
                    TxId = journal.TxId,
                    PreRestoreUndoSnapshotId = journal.PreRestoreUndoSnapshotId,
                    Warnings = [$"Transaction '{journal.TxId}' was already rolled back."]
                };
            }
        }
        else
        {
            journal = await _journalStore.GetLatestRollbackCandidateAsync(ct).ConfigureAwait(false);
            if (journal is null)
            {
                var fallbackUndo = await _repository.GetLatestUndoSnapshotAsync(ct).ConfigureAwait(false);
                if (fallbackUndo is null)
                {
                    return new RestoreExecutionResult
                    {
                        Succeeded = false,
                        Status = RestoreExecutionStatus.NothingToRollback,
                        Errors = ["No committed restore transaction or pre_restore_undo snapshot was found."]
                    };
                }

                var existingJournals = await _journalStore.ListAsync(ct).ConfigureAwait(false);
                var undoAlreadyTrackedByJournal = existingJournals.Any(j =>
                    string.Equals(j.PreRestoreUndoSnapshotId, fallbackUndo.SnapshotId, StringComparison.Ordinal));
                if (undoAlreadyTrackedByJournal)
                {
                    return new RestoreExecutionResult
                    {
                        Succeeded = false,
                        Status = RestoreExecutionStatus.NothingToRollback,
                        Errors = ["All recorded restore transactions have already been rolled back."]
                    };
                }

                return await RollbackFromUndoSnapshotOnlyAsync(fallbackUndo.SnapshotId, ct).ConfigureAwait(false);
            }
        }

        var (requiresElevation, elevatedIds) = CollectElevatedAdapterIds(journal);
        if (requiresElevation && !_restoreTarget.IsCurrentProcessElevated())
        {
            throw new ElevationRequiredException(elevatedIds);
        }

        var stagingDir = Path.Combine(_paths.StagingDir, journal.TxId);
        var warnings = new List<string>();
        var result = await RollbackJournalInternalAsync(
            journal,
            maxOperationIndexInclusive: journal.Operations.Count - 1,
            applyException: null,
            stagingDir,
            warnings,
            ct).ConfigureAwait(false);

        return result with { Succeeded = result.Status == RestoreExecutionStatus.RolledBack };
    }

    private async Task<List<string>> ValidatePhase1Async(
        RestorePlan plan,
        IReadOnlyList<PlannedRestoreOperation> executableOps,
        CancellationToken ct)
    {
        var errors = new List<string>();
        EngineSupport.AddUniqueStrings(errors, plan.ValidationErrors, StringComparer.Ordinal);

        if (plan.UnresolvedVolumeAliases.Count > 0)
        {
            errors.Add(
                $"Unresolved volume alias(es) must be mapped before restore: {string.Join(", ", plan.UnresolvedVolumeAliases)}.");
        }

        foreach (var issue in plan.CompatibilityIssues)
        {
            if (issue.Severity == CompatibilitySeverity.Blocking)
            {
                EngineSupport.AddUniqueStrings(errors, [issue.Message], StringComparer.Ordinal);
            }
        }

        var activeAdapterIds = executableOps
            .Select(static o => o.AdapterId)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var shasToVerify = new HashSet<string>(plan.SourceBlobSha256s, StringComparer.Ordinal);
        if (shasToVerify.Count == 0 && !string.IsNullOrWhiteSpace(plan.SourceSnapshotId) && activeAdapterIds.Count > 0)
        {
            var bundle = await _repository.GetSnapshotAsync(plan.SourceSnapshotId, ct).ConfigureAwait(false);
            if (bundle is not null)
            {
                foreach (var entry in bundle.Entries)
                {
                    if (activeAdapterIds.Contains(entry.AdapterId))
                    {
                        shasToVerify.Add(entry.RawSha256);
                    }
                }
            }
        }

        foreach (var sha in shasToVerify)
        {
            ct.ThrowIfCancellationRequested();
            var blobMeta = await _repository.GetBlobMetadataAsync(sha, ct).ConfigureAwait(false);
            bool valid;
            if (blobMeta is { IsDpapiProtected: true })
            {
                valid = _blobProtector is not null &&
                        await _blobStore.VerifyProtectedIntegrityAsync(sha, _blobProtector, ct).ConfigureAwait(false);
            }
            else
            {
                valid = await _blobStore.VerifyIntegrityAsync(sha, ct).ConfigureAwait(false);
            }

            if (!valid)
            {
                errors.Add($"Source vault blob '{sha}' is missing or failed SHA-256 integrity verification.");
            }
        }

        return errors;
    }

    private async Task<RestoreExecutionResult?> CheckAndResolveLocksAsync(
        RestorePlan plan,
        IReadOnlyList<PlannedRestoreOperation> executableOps,
        CancellationToken ct)
    {
        var targetPaths = RestorePlanner.CollectTargetFilePaths(executableOps);
        if (targetPaths.Count == 0)
        {
            return null;
        }

        var locks = _restoreTarget.InspectLocks(targetPaths);
        if (locks.Count == 0)
        {
            return null;
        }

        if (plan.CloseApps)
        {
            var pids = locks.Select(static l => l.Pid).Where(static p => p > 0).Distinct().ToList();
            if (pids.Count > 0)
            {
                await _restoreTarget.TryGracefulCloseAsync(pids, GracefulCloseTimeout, ct).ConfigureAwait(false);
                locks = _restoreTarget.InspectLocks(targetPaths);
            }
        }

        if (locks.Count == 0)
        {
            return null;
        }

        return new RestoreExecutionResult
        {
            Succeeded = false,
            Status = RestoreExecutionStatus.BlockedByLocks,
            BlockingLocks = locks,
            Errors = locks
                .Select(static l =>
                    $"Target path '{l.LockedPath}' is locked by '{l.ProcessName}' (PID {l.Pid}, app '{l.AppName}').")
                .ToList()
                .AsReadOnly(),
            Warnings = plan.Warnings,
            Checklist = plan.Checklist
        };
    }

    private async Task<PreparedPreRestoreUndo> PreparePreRestoreUndoAsync(
        string txId,
        RestorePlan plan,
        IReadOnlyList<PlannedRestoreOperation> executableOps,
        CancellationToken ct)
    {
        var machine = _targetSource.GetMachineMetadata();

        var undoSnapshotId = $"undo-{txId}";
        var fileStates = new Dictionary<string, TargetPreState>(StringComparer.OrdinalIgnoreCase);
        var registryStates = new Dictionary<(RegistryRoot Root, string SubKeyPath), TargetPreState>(RegistryKeyTupleComparer.Instance);
        var sqliteStates = new Dictionary<string, TargetPreState>(StringComparer.OrdinalIgnoreCase);

        var undoEntries = new List<SnapshotEntryRecord>();
        var blobsBySha = new Dictionary<string, BlobRecord>(StringComparer.Ordinal);
        long totalRawBytes = 0;

        foreach (var op in executableOps)
        {
            ct.ThrowIfCancellationRequested();

            switch (op.Kind)
            {
                case PlannedOperationKind.FileWrite:
                {
                    var targetPath = op.FileWrite!.TargetPath;
                    if (fileStates.ContainsKey(targetPath))
                    {
                        break;
                    }

                    if (_targetSource.FileExists(targetPath))
                    {
                        var existingBytes = await ReadSourceFileBytesAsync(targetPath, ct).ConfigureAwait(false);
                        var blob = await _blobStore.PutAsync(existingBytes, isDpapiProtected: false, ct)
                            .ConfigureAwait(false);
                        blobsBySha.TryAdd(blob.Sha256, blob);
                        totalRawBytes += existingBytes.LongLength;

                        undoEntries.Add(new SnapshotEntryRecord
                        {
                            SnapshotId = undoSnapshotId,
                            AdapterId = op.AdapterId,
                            ItemId = op.ItemId,
                            LogicalPath = targetPath,
                            EntryKind = EntryKind.File,
                            RawSha256 = blob.Sha256,
                            NormalizedSha256 = blob.Sha256,
                            RawSizeBytes = existingBytes.LongLength
                        });

                        fileStates[targetPath] = new TargetPreState(ExistedBeforeRestore: true, UndoBlobSha256: blob.Sha256);
                    }
                    else
                    {
                        fileStates[targetPath] = new TargetPreState(ExistedBeforeRestore: false, UndoBlobSha256: null);
                    }

                    break;
                }

                case PlannedOperationKind.RegistryApply:
                {
                    var regOp = op.RegistryOperation!;
                    var regKey = (regOp.Root, regOp.SubKeyPath.Trim('\\'));
                    if (registryStates.ContainsKey(regKey))
                    {
                        break;
                    }

                    var existingTree = _targetSource.ReadRegistrySubtree(regOp.Root, regOp.SubKeyPath);
                    if (existingTree is not null)
                    {
                        var treeBytes = JsonSerializer.SerializeToUtf8Bytes(
                            existingTree,
                            RegistrySnapshotJsonContext.Default.RegistryTreeSnapshot);
                        var blob = await _blobStore.PutAsync(treeBytes, isDpapiProtected: false, ct)
                            .ConfigureAwait(false);
                        blobsBySha.TryAdd(blob.Sha256, blob);
                        totalRawBytes += treeBytes.LongLength;

                        undoEntries.Add(new SnapshotEntryRecord
                        {
                            SnapshotId = undoSnapshotId,
                            AdapterId = op.AdapterId,
                            ItemId = op.ItemId,
                            LogicalPath = EngineSupport.FormatRegistryLogicalPath(regOp.Root, regOp.SubKeyPath),
                            EntryKind = EntryKind.Registry,
                            RawSha256 = blob.Sha256,
                            NormalizedSha256 = blob.Sha256,
                            RawSizeBytes = treeBytes.LongLength
                        });

                        registryStates[regKey] = new TargetPreState(ExistedBeforeRestore: true, UndoBlobSha256: blob.Sha256);
                    }
                    else
                    {
                        registryStates[regKey] = new TargetPreState(ExistedBeforeRestore: false, UndoBlobSha256: null);
                    }

                    break;
                }

                case PlannedOperationKind.SqliteUpsert:
                {
                    var dbPath = op.SqliteUpsert!.DatabasePath;
                    if (sqliteStates.ContainsKey(dbPath))
                    {
                        break;
                    }

                    if (_targetSource.FileExists(dbPath))
                    {
                        byte[] dbBytes;
                        try
                        {
                            dbBytes = _targetSource.ReadSqliteDatabaseBytes(dbPath);
                        }
                        catch (FileNotFoundException)
                        {
                            dbBytes = await ReadSourceFileBytesAsync(dbPath, ct).ConfigureAwait(false);
                        }

                        var blob = await _blobStore.PutAsync(dbBytes, isDpapiProtected: false, ct)
                            .ConfigureAwait(false);
                        blobsBySha.TryAdd(blob.Sha256, blob);
                        totalRawBytes += dbBytes.LongLength;

                        undoEntries.Add(new SnapshotEntryRecord
                        {
                            SnapshotId = undoSnapshotId,
                            AdapterId = op.AdapterId,
                            ItemId = op.ItemId,
                            LogicalPath = dbPath,
                            EntryKind = EntryKind.File,
                            RawSha256 = blob.Sha256,
                            NormalizedSha256 = blob.Sha256,
                            RawSizeBytes = dbBytes.LongLength
                        });

                        sqliteStates[dbPath] = new TargetPreState(ExistedBeforeRestore: true, UndoBlobSha256: blob.Sha256);
                    }
                    else
                    {
                        sqliteStates[dbPath] = new TargetPreState(ExistedBeforeRestore: false, UndoBlobSha256: null);
                    }

                    break;
                }
            }
        }

        long totalStoredBytes = 0;
        foreach (var blob in blobsBySha.Values)
        {
            totalStoredBytes += blob.CompressedSizeBytes;
        }

        var undoAdapters = BuildUndoAdapterRecords(undoSnapshotId, plan, executableOps);
        var undoSnapshot = new SnapshotRecord
        {
            SnapshotId = undoSnapshotId,
            MachineId = machine.MachineId,
            Kind = SnapshotKind.PreRestoreUndo,
            Label = $"Pre-restore undo for {plan.SourceSnapshotId} (tx {txId})",
            ParentSnapshotId = plan.SourceSnapshotId,
            CreatedUtc = DateTimeOffset.UtcNow,
            TotalRawBytes = totalRawBytes,
            TotalStoredBytes = totalStoredBytes
        };

        var state = new PreRestoreUndoState(undoSnapshotId, fileStates, registryStates, sqliteStates);
        return new PreparedPreRestoreUndo(
            machine,
            undoSnapshot,
            undoAdapters,
            undoEntries.AsReadOnly(),
            blobsBySha.Values.ToList().AsReadOnly(),
            state);
    }

    private async Task PersistPreRestoreUndoAsync(PreparedPreRestoreUndo prepared, CancellationToken ct)
    {
        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        await _repository.UpsertMachineAsync(prepared.Machine, ct).ConfigureAwait(false);
        await _repository.SaveSnapshotAsync(
            prepared.UndoSnapshot,
            prepared.UndoAdapters,
            prepared.UndoEntries,
            volumes: [],
            prepared.Blobs,
            ct).ConfigureAwait(false);
    }

    private async Task<List<TxOperationRecord>> StageOperationsAsync(
        string txStagingDir,
        IReadOnlyList<PlannedRestoreOperation> executableOps,
        PreRestoreUndoState undoState,
        CancellationToken ct)
    {
        Directory.CreateDirectory(txStagingDir);
        var journalOps = new List<TxOperationRecord>(executableOps.Count);

        for (var i = 0; i < executableOps.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var op = executableOps[i];

            switch (op.Kind)
            {
                case PlannedOperationKind.FileWrite:
                {
                    var fw = op.FileWrite!;
                    var expectedSha = Convert.ToHexStringLower(SHA256.HashData(fw.ContentBytes));
                    var stagedPath = Path.Combine(txStagingDir, $"op_{i:D4}_{expectedSha[..12]}.bin");
                    await File.WriteAllBytesAsync(stagedPath, fw.ContentBytes, ct).ConfigureAwait(false);

                    var verifiedSha = await ComputeFileSha256Async(stagedPath, ct).ConfigureAwait(false);
                    if (!string.Equals(verifiedSha, expectedSha, StringComparison.Ordinal))
                    {
                        throw new InvalidDataException(
                            $"Staged file '{stagedPath}' failed SHA-256 verification (expected '{expectedSha}', actual '{verifiedSha}').");
                    }

                    var pre = undoState.Files[fw.TargetPath];
                    journalOps.Add(new TxOperationRecord
                    {
                        Kind = PlannedOperationKind.FileWrite,
                        AdapterId = op.AdapterId,
                        ItemId = op.ItemId,
                        LogicalPath = op.LogicalPath,
                        RequiresElevation = op.RequiresElevation,
                        ExistedBeforeRestore = pre.ExistedBeforeRestore,
                        UndoBlobSha256 = pre.UndoBlobSha256,
                        TargetPath = fw.TargetPath,
                        StagedFilePath = stagedPath,
                        StagedSha256 = expectedSha
                    });
                    break;
                }

                case PlannedOperationKind.RegistryApply:
                {
                    var reg = op.RegistryOperation!;
                    var pre = undoState.Registries[(reg.Root, reg.SubKeyPath.Trim('\\'))];
                    journalOps.Add(new TxOperationRecord
                    {
                        Kind = PlannedOperationKind.RegistryApply,
                        AdapterId = op.AdapterId,
                        ItemId = op.ItemId,
                        LogicalPath = op.LogicalPath,
                        RequiresElevation = op.RequiresElevation,
                        ExistedBeforeRestore = pre.ExistedBeforeRestore,
                        UndoBlobSha256 = pre.UndoBlobSha256,
                        RegistryRoot = reg.Root,
                        RegistrySubKeyPath = reg.SubKeyPath
                    });
                    break;
                }

                case PlannedOperationKind.SqliteUpsert:
                {
                    var sql = op.SqliteUpsert!;
                    var pre = undoState.Sqlites[sql.DatabasePath];
                    journalOps.Add(new TxOperationRecord
                    {
                        Kind = PlannedOperationKind.SqliteUpsert,
                        AdapterId = op.AdapterId,
                        ItemId = op.ItemId,
                        LogicalPath = op.LogicalPath,
                        RequiresElevation = op.RequiresElevation,
                        ExistedBeforeRestore = pre.ExistedBeforeRestore,
                        UndoBlobSha256 = pre.UndoBlobSha256,
                        DatabasePath = sql.DatabasePath,
                        TableName = sql.TableName
                    });
                    break;
                }
            }
        }

        return journalOps;
    }

    private async Task<RestoreExecutionResult> RollbackJournalInternalAsync(
        TxJournalRecord journal,
        int maxOperationIndexInclusive,
        Exception? applyException,
        string txStagingDir,
        List<string> warnings,
        CancellationToken ct)
    {
        var errors = new List<string>();
        if (applyException is not null)
        {
            errors.Add(applyException.Message);
        }

        var rollbackErrors = new List<string>();
        var revertedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var revertedRegistries = new HashSet<(RegistryRoot Root, string SubKeyPath)>(RegistryKeyTupleComparer.Instance);
        var revertedSqlites = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var upperBound = Math.Min(maxOperationIndexInclusive, journal.Operations.Count - 1);
        for (var i = upperBound; i >= 0; i--)
        {
            var op = journal.Operations[i];
            try
            {
                switch (op.Kind)
                {
                    case PlannedOperationKind.FileWrite when !string.IsNullOrWhiteSpace(op.TargetPath):
                    {
                        if (!revertedFiles.Add(op.TargetPath))
                        {
                            break;
                        }

                        if (op.ExistedBeforeRestore && !string.IsNullOrWhiteSpace(op.UndoBlobSha256))
                        {
                            var previousBytes = await _blobStore.GetAsync(op.UndoBlobSha256, ct).ConfigureAwait(false);
                            await _restoreTarget.WriteFileAtomicAsync(op.TargetPath, previousBytes, ct).ConfigureAwait(false);
                        }
                        else
                        {
                            await _restoreTarget.DeleteFileIfExistsAsync(op.TargetPath, ct).ConfigureAwait(false);
                        }

                        break;
                    }

                    case PlannedOperationKind.RegistryApply when op.RegistryRoot is { } root && !string.IsNullOrWhiteSpace(op.RegistrySubKeyPath):
                    {
                        var regKey = (root, op.RegistrySubKeyPath.Trim('\\'));
                        if (!revertedRegistries.Add(regKey))
                        {
                            break;
                        }

                        RegistryTreeSnapshot? previousTree = null;
                        if (op.ExistedBeforeRestore && !string.IsNullOrWhiteSpace(op.UndoBlobSha256))
                        {
                            var treeBytes = await _blobStore.GetAsync(op.UndoBlobSha256, ct).ConfigureAwait(false);
                            previousTree = JsonSerializer.Deserialize(
                                treeBytes,
                                RegistrySnapshotJsonContext.Default.RegistryTreeSnapshot);
                        }

                        await _restoreTarget.RestoreRegistryFromSnapshotAsync(
                            root,
                            op.RegistrySubKeyPath,
                            previousTree,
                            ct).ConfigureAwait(false);
                        break;
                    }

                    case PlannedOperationKind.SqliteUpsert when !string.IsNullOrWhiteSpace(op.DatabasePath):
                    {
                        if (!revertedSqlites.Add(op.DatabasePath))
                        {
                            break;
                        }

                        if (op.ExistedBeforeRestore && !string.IsNullOrWhiteSpace(op.UndoBlobSha256))
                        {
                            var previousDbBytes = await _blobStore.GetAsync(op.UndoBlobSha256, ct).ConfigureAwait(false);
                            await _restoreTarget.WriteFileAtomicAsync(op.DatabasePath, previousDbBytes, ct).ConfigureAwait(false);
                        }
                        else
                        {
                            await _restoreTarget.DeleteFileIfExistsAsync(op.DatabasePath, ct).ConfigureAwait(false);
                        }

                        break;
                    }
                }
            }
            catch (Exception rollbackEx)
            {
                var errMsg = $"Rollback error on '{op.LogicalPath}': {rollbackEx.Message}";
                rollbackErrors.Add(errMsg);
                errors.Add(errMsg);
            }
        }

        var finalStatus = rollbackErrors.Count == 0 ? TxStatus.RolledBack : TxStatus.RollbackFailed;
        var updatedJournal = journal with
        {
            Status = finalStatus,
            CompletedUtc = DateTimeOffset.UtcNow,
            Errors = errors.AsReadOnly()
        };

        try
        {
            await _journalStore.WriteAsync(updatedJournal, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception journalEx)
        {
            finalStatus = TxStatus.RollbackFailed;
            errors.Add($"Failed updating transaction journal '{journal.TxId}': {journalEx.Message}");
        }

        TryCleanupStagingDirectory(txStagingDir, warnings);

        return new RestoreExecutionResult
        {
            Succeeded = false,
            Status = finalStatus == TxStatus.RolledBack
                ? RestoreExecutionStatus.RolledBack
                : RestoreExecutionStatus.RollbackFailed,
            TxId = journal.TxId,
            PreRestoreUndoSnapshotId = journal.PreRestoreUndoSnapshotId,
            Errors = errors.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        };
    }

    private async Task<RestoreExecutionResult> RollbackFromUndoSnapshotOnlyAsync(
        string undoSnapshotId,
        CancellationToken ct)
    {
        var bundle = await _repository.GetSnapshotAsync(undoSnapshotId, ct).ConfigureAwait(false);
        if (bundle is null)
        {
            return new RestoreExecutionResult
            {
                Succeeded = false,
                Status = RestoreExecutionStatus.NothingToRollback,
                Errors = [$"Pre-restore undo snapshot '{undoSnapshotId}' could not be loaded."]
            };
        }

        var (requiresElevation, elevatedIds) = CollectElevatedAdapterIds(bundle);
        if (requiresElevation && !_restoreTarget.IsCurrentProcessElevated())
        {
            throw new ElevationRequiredException(elevatedIds);
        }

        var errors = new List<string>();
        foreach (var entry in bundle.Entries)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var bytes = await _blobStore.GetAsync(entry.RawSha256, ct).ConfigureAwait(false);
                if (entry.EntryKind == EntryKind.Registry &&
                    RegistrySubtreePrimitive.TryParseRegistryTarget(entry.LogicalPath, out var root, out var subKey))
                {
                    var tree = JsonSerializer.Deserialize(bytes, RegistrySnapshotJsonContext.Default.RegistryTreeSnapshot);
                    await _restoreTarget.RestoreRegistryFromSnapshotAsync(root, subKey, tree, ct).ConfigureAwait(false);
                }
                else if (entry.EntryKind == EntryKind.File)
                {
                    await _restoreTarget.WriteFileAtomicAsync(entry.LogicalPath, bytes, ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                errors.Add($"Rollback error on '{entry.LogicalPath}': {ex.Message}");
            }
        }

        return new RestoreExecutionResult
        {
            Succeeded = errors.Count == 0,
            Status = errors.Count == 0
                ? RestoreExecutionStatus.RolledBack
                : RestoreExecutionStatus.RollbackFailed,
            PreRestoreUndoSnapshotId = undoSnapshotId,
            Errors = errors.AsReadOnly()
        };
    }

    private async Task<byte[]> ReadSourceFileBytesAsync(string path, CancellationToken ct)
    {
        await using var stream = _targetSource.OpenRead(path);
        using var ms = new MemoryStream();
        await stream.CopyToAsync(ms, ct).ConfigureAwait(false);
        return ms.ToArray();
    }

    private static async Task<byte[]> ReadAndVerifyStagedBytesAsync(
        string stagedPath,
        string expectedSha256,
        CancellationToken ct)
    {
        var bytes = await File.ReadAllBytesAsync(stagedPath, ct).ConfigureAwait(false);
        var actualSha = Convert.ToHexStringLower(SHA256.HashData(bytes));
        if (!string.Equals(actualSha, expectedSha256, StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                $"Staged file '{stagedPath}' changed or corrupted before apply (expected '{expectedSha256}', actual '{actualSha}').");
        }

        return bytes;
    }

    private static async Task<string> ComputeFileSha256Async(string path, CancellationToken ct)
    {
        await using var fs = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 81920,
            useAsync: true);
        var hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
    }

    private static IReadOnlyList<string> CollectElevatedAdapterIds(RestorePlan plan)
    {
        var ids = new List<string>();
        EngineSupport.AddUniqueStrings(ids, plan.ElevatedAdapterIds, StringComparer.OrdinalIgnoreCase);
        foreach (var op in plan.Operations)
        {
            if (op.RequiresElevation || op.RegistryOperation?.Root == RegistryRoot.Hklm)
            {
                EngineSupport.AddUniqueStrings(ids, [op.AdapterId], StringComparer.OrdinalIgnoreCase);
            }
        }

        return ids.AsReadOnly();
    }

    private (bool RequiresElevation, IReadOnlyList<string> AdapterIds) CollectElevatedAdapterIds(TxJournalRecord journal)
    {
        var anyElevated = false;
        var ids = new List<string>();

        foreach (var op in journal.Operations)
        {
            var isElevated =
                op.RequiresElevation ||
                op.RegistryRoot == RegistryRoot.Hklm ||
                (op.Kind == PlannedOperationKind.RegistryApply &&
                 RegistrySubtreePrimitive.TryParseRegistryTarget(op.LogicalPath, out var parsedRoot, out _) &&
                 parsedRoot == RegistryRoot.Hklm) ||
                IsElevatedTargetPath(op.TargetPath) ||
                IsElevatedTargetPath(op.DatabasePath) ||
                (op.Kind == PlannedOperationKind.FileWrite && IsElevatedTargetPath(op.LogicalPath));

            if (isElevated)
            {
                anyElevated = true;
                EngineSupport.AddUniqueStrings(ids, [op.AdapterId], StringComparer.OrdinalIgnoreCase);
            }
        }

        return (anyElevated, ids.AsReadOnly());
    }

    private (bool RequiresElevation, IReadOnlyList<string> AdapterIds) CollectElevatedAdapterIds(SnapshotBundle bundle)
    {
        var anyElevated = false;
        var ids = new List<string>();

        foreach (var entry in bundle.Entries)
        {
            var isElevated =
                (entry.EntryKind == EntryKind.Registry &&
                 RegistrySubtreePrimitive.TryParseRegistryTarget(entry.LogicalPath, out var root, out _) &&
                 root == RegistryRoot.Hklm) ||
                (entry.EntryKind == EntryKind.File &&
                 IsElevatedTargetPath(entry.LogicalPath));

            if (isElevated)
            {
                anyElevated = true;
                EngineSupport.AddUniqueStrings(ids, [entry.AdapterId], StringComparer.OrdinalIgnoreCase);
            }
        }

        return (anyElevated, ids.AsReadOnly());
    }

    private bool IsElevatedTargetPath(string? targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return false;
        }

        var normalized = PrimitiveSupport.NormalizeWindowsPath(targetPath);
        if (HasElevatedKnownTokenPrefix(normalized))
        {
            return true;
        }

        string?[] elevatedRoots =
        [
            _targetSource.ResolveKnownFolder(KnownFolderToken.ProgramFiles),
            _targetSource.ResolveKnownFolder(KnownFolderToken.ProgramFilesX86),
            PrimitiveSupport.ResolveWindowsDirectory(_targetSource),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        ];

        foreach (var root in elevatedRoots)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            var cleanRoot = PrimitiveSupport.NormalizeWindowsPath(root).TrimEnd('\\');
            if (cleanRoot.Length == 0)
            {
                continue;
            }

            if (string.Equals(normalized, cleanRoot, StringComparison.OrdinalIgnoreCase) ||
                (normalized.Length > cleanRoot.Length &&
                 normalized.StartsWith(cleanRoot, StringComparison.OrdinalIgnoreCase) &&
                 normalized[cleanRoot.Length] == '\\'))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasElevatedKnownTokenPrefix(string normalizedPath)
    {
        ReadOnlySpan<string> tokens = ["{{WINDIR}}", "{{PROGRAMFILES}}", "{{PROGRAMFILESX86}}"];
        foreach (var token in tokens)
        {
            if (normalizedPath.Equals(token, StringComparison.OrdinalIgnoreCase) ||
                (normalizedPath.Length > token.Length &&
                 normalizedPath.StartsWith(token, StringComparison.OrdinalIgnoreCase) &&
                 normalizedPath[token.Length] is '\\' or '/'))
            {
                return true;
            }
        }

        return false;
    }

    private static IReadOnlyList<PlannedRestoreOperation> ResolveExecutableOperations(RestorePlan plan)
    {
        var userScoped = new List<PlannedRestoreOperation>();
        var elevated = new List<PlannedRestoreOperation>();

        foreach (var op in plan.Operations)
        {
            var isElevated = op.RequiresElevation || op.RegistryOperation?.Root == RegistryRoot.Hklm;
            if (isElevated)
            {
                if (!plan.SkipElevated)
                {
                    elevated.Add(op);
                }
            }
            else
            {
                userScoped.Add(op);
            }
        }

        // Spec §8.5: Phase 4a applies user-scoped mutations first, then Phase 4b applies elevated mutations.
        var ordered = new List<PlannedRestoreOperation>(userScoped.Count + elevated.Count);
        ordered.AddRange(userScoped);
        ordered.AddRange(elevated);
        return ordered.AsReadOnly();
    }

    private static IReadOnlyList<SnapshotAdapterRecord> BuildUndoAdapterRecords(
        string undoSnapshotId,
        RestorePlan plan,
        IReadOnlyList<PlannedRestoreOperation> executableOps)
    {
        var activeAdapterIds = executableOps
            .Select(static o => o.AdapterId)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var plannedById = plan.Adapters.ToDictionary(static a => a.AdapterId, StringComparer.OrdinalIgnoreCase);
        var records = new List<SnapshotAdapterRecord>(activeAdapterIds.Count);

        foreach (var adapterId in activeAdapterIds)
        {
            var channel = plannedById.TryGetValue(adapterId, out var planned) && !string.IsNullOrWhiteSpace(planned.TargetChannel)
                ? planned.TargetChannel
                : "system";

            records.Add(new SnapshotAdapterRecord
            {
                SnapshotId = undoSnapshotId,
                AdapterId = adapterId,
                AdapterVersion = "1.0.0",
                Channel = channel,
                Status = AdapterCaptureStatus.Captured
            });
        }

        return records.AsReadOnly();
    }

    private static void TryCleanupStagingDirectory(string txStagingDir, List<string> warnings)
    {
        try
        {
            if (Directory.Exists(txStagingDir))
            {
                Directory.Delete(txStagingDir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warnings.Add($"Failed to clean staging directory '{txStagingDir}': {ex.Message}");
        }
    }

    private sealed record TargetPreState(bool ExistedBeforeRestore, string? UndoBlobSha256);

    private sealed record PreRestoreUndoState(
        string UndoSnapshotId,
        Dictionary<string, TargetPreState> Files,
        Dictionary<(RegistryRoot Root, string SubKeyPath), TargetPreState> Registries,
        Dictionary<string, TargetPreState> Sqlites);

    private sealed record PreparedPreRestoreUndo(
        MachineRecord Machine,
        SnapshotRecord UndoSnapshot,
        IReadOnlyList<SnapshotAdapterRecord> UndoAdapters,
        IReadOnlyList<SnapshotEntryRecord> UndoEntries,
        IReadOnlyList<BlobRecord> Blobs,
        PreRestoreUndoState State);

    private sealed class RegistryKeyTupleComparer : IEqualityComparer<(RegistryRoot Root, string SubKeyPath)>
    {
        public static RegistryKeyTupleComparer Instance { get; } = new();

        public bool Equals((RegistryRoot Root, string SubKeyPath) x, (RegistryRoot Root, string SubKeyPath) y) =>
            x.Root == y.Root && string.Equals(x.SubKeyPath, y.SubKeyPath, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((RegistryRoot Root, string SubKeyPath) obj) =>
            HashCode.Combine(obj.Root, StringComparer.OrdinalIgnoreCase.GetHashCode(obj.SubKeyPath));
    }
}

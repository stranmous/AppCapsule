using AppCapsule.Core.Adapters;
using AppCapsule.Core.Sources;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Process holding an open lock on a target path slated for restore.
/// </summary>
public sealed record RestoreTargetLockInfo(
    int Pid,
    string ProcessName,
    string AppName,
    string LockedPath);

/// <summary>
/// Platform-agnostic target mutation contract used by <see cref="RestorePlanner"/> and
/// <see cref="RestoreTransactionCoordinator"/> to inspect locks, enforce elevation, and execute atomic writes/rollbacks.
/// </summary>
public interface IRestoreTarget
{
    bool IsCurrentProcessElevated();

    IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths);

    Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct);

    Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct);

    Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct);

    Task ApplyRegistryTreeAsync(
        RegistryRoot root,
        string subKeyPath,
        RegistryTreeSnapshot tree,
        RestoreMode mode,
        CancellationToken ct);

    Task RestoreRegistryFromSnapshotAsync(
        RegistryRoot root,
        string subKeyPath,
        RegistryTreeSnapshot? previousTree,
        CancellationToken ct);

    Task UpsertSqliteKvAsync(
        string dbPath,
        IReadOnlyDictionary<string, string?> entries,
        CancellationToken ct);

    Task UpsertSqliteKvAsync(
        string dbPath,
        string tableName,
        IReadOnlyDictionary<string, string?> entries,
        CancellationToken ct) =>
        UpsertSqliteKvAsync(dbPath, entries, ct);
}

using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Sources;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows;

/// <summary>
/// Live Windows 10/11 implementation of <see cref="IRestoreTarget"/> providing elevation inspection,
/// Restart Manager lock queries, graceful <c>WM_CLOSE</c> shutdown, atomic file replacement,
/// lossless registry updates/rollbacks, and transactional SQLite key-value upserts.
/// </summary>
public sealed partial class WindowsRestoreTarget : IRestoreTarget
{
    public const string DefaultSqliteTableName = "ItemTable";

    private readonly bool _isTargetDifferentUser;
    private readonly string? _targetUserSid;

    public WindowsRestoreTarget(string? targetUsername = null)
    {
        (_isTargetDifferentUser, _targetUserSid) = WindowsRegistryHelper.ResolveTargetUserContext(targetUsername);
    }

    internal WindowsRestoreTarget(string? targetUsername, string? targetUserSid)
    {
        var currentUser = Environment.UserName;
        if (string.IsNullOrWhiteSpace(targetUsername) ||
            string.Equals(targetUsername.Trim(), currentUser, StringComparison.OrdinalIgnoreCase))
        {
            _isTargetDifferentUser = false;
            _targetUserSid = string.IsNullOrWhiteSpace(targetUserSid)
                ? WindowsRegistryHelper.TryGetCurrentUserSid()
                : targetUserSid.Trim();
        }
        else
        {
            _isTargetDifferentUser = true;
            _targetUserSid = string.IsNullOrWhiteSpace(targetUserSid) ? null : targetUserSid.Trim();
        }
    }

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidSqliteIdentifierRegex();

    public bool IsCurrentProcessElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths) =>
        RestartManagerLockInspector.InspectLocks(filePaths);

    public async Task<bool> TryGracefulCloseAsync(
        IReadOnlyList<int> pids,
        TimeSpan timeout,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(pids);
        ct.ThrowIfCancellationRequested();

        var targetPids = pids
            .Where(static pid => pid > 0 && pid != Environment.ProcessId)
            .Distinct()
            .ToList();

        if (targetPids.Count == 0)
        {
            return true;
        }

        var trackedProcesses = new List<Process>();
        try
        {
            foreach (var pid in targetPids)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var proc = Process.GetProcessById(pid);
                    if (proc.HasExited)
                    {
                        proc.Dispose();
                        continue;
                    }

                    _ = proc.CloseMainWindow();
                    trackedProcesses.Add(proc);
                }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
                {
                    // Process already exited or cannot be opened; skip cleanly.
                }
            }

            if (trackedProcesses.Count == 0)
            {
                return true;
            }

            var effectiveTimeout = timeout <= TimeSpan.Zero ? TimeSpan.Zero : timeout;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(effectiveTimeout);

            foreach (var proc in trackedProcesses)
            {
                if (proc.HasExited)
                {
                    continue;
                }

                try
                {
                    await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
                {
                    // Process exited or access denied while waiting.
                }
            }

            foreach (var proc in trackedProcesses)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        return false;
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
                {
                    return false;
                }
            }

            return true;
        }
        finally
        {
            foreach (var proc in trackedProcesses)
            {
                proc.Dispose();
            }
        }
    }

    public async Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetPath);
        ArgumentNullException.ThrowIfNull(bytes);
        ct.ThrowIfCancellationRequested();

        var fullTargetPath = Path.GetFullPath(targetPath);
        var directory = Path.GetDirectoryName(fullTargetPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempPath = $"{fullTargetPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            await using (var fs = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 81920,
                useAsync: true))
            {
                await fs.WriteAsync(bytes, ct).ConfigureAwait(false);
                await fs.FlushAsync(ct).ConfigureAwait(false);
                fs.Flush(flushToDisk: true);
            }

            ct.ThrowIfCancellationRequested();

            if (File.Exists(fullTargetPath))
            {
                File.Replace(tempPath, fullTargetPath, destinationBackupFileName: null, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(tempPath, fullTargetPath, overwrite: false);
            }
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Best-effort cleanup of failed temp write.
                }
            }
        }
    }

    public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!string.IsNullOrWhiteSpace(targetPath) && File.Exists(targetPath))
        {
            File.Delete(targetPath);
        }

        return Task.CompletedTask;
    }

    public Task ApplyRegistryTreeAsync(
        RegistryRoot root,
        string subKeyPath,
        RegistryTreeSnapshot tree,
        RestoreMode mode,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        WindowsRegistryHelper.ApplySubtree(
            root,
            subKeyPath,
            tree,
            mode,
            skipScrubSentinel: true,
            isTargetDifferentUser: _isTargetDifferentUser,
            targetUserSid: _targetUserSid);
        return Task.CompletedTask;
    }

    public Task RestoreRegistryFromSnapshotAsync(
        RegistryRoot root,
        string subKeyPath,
        RegistryTreeSnapshot? previousTree,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        WindowsRegistryHelper.RestoreFromSnapshot(
            root,
            subKeyPath,
            previousTree,
            isTargetDifferentUser: _isTargetDifferentUser,
            targetUserSid: _targetUserSid);
        return Task.CompletedTask;
    }

    public Task UpsertSqliteKvAsync(
        string dbPath,
        IReadOnlyDictionary<string, string?> entries,
        CancellationToken ct) =>
        UpsertSqliteKvAsync(dbPath, DefaultSqliteTableName, entries, ct);

    public async Task UpsertSqliteKvAsync(
        string dbPath,
        string tableName,
        IReadOnlyDictionary<string, string?> entries,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        ArgumentNullException.ThrowIfNull(entries);
        ct.ThrowIfCancellationRequested();

        var trimmedTable = tableName.Trim();
        if (!ValidSqliteIdentifierRegex().IsMatch(trimmedTable))
        {
            throw new ArgumentException($"Invalid SQLite table name '{tableName}'.", nameof(tableName));
        }

        if (entries.Count == 0)
        {
            return;
        }

        var fullDbPath = Path.GetFullPath(dbPath);
        var dir = Path.GetDirectoryName(fullDbPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = fullDbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            DefaultTimeout = 30
        };

        await using var connection = new SqliteConnection(builder.ConnectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);

        await using (var pragmaCmd = connection.CreateCommand())
        {
            pragmaCmd.CommandText = "PRAGMA busy_timeout = 5000;";
            await pragmaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);

        await using (var createCmd = connection.CreateCommand())
        {
            createCmd.Transaction = transaction;
            createCmd.CommandText = $"CREATE TABLE IF NOT EXISTS [{trimmedTable}] (key TEXT PRIMARY KEY, value TEXT);";
            await createCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var upsertCmd = connection.CreateCommand())
        {
            upsertCmd.Transaction = transaction;
            upsertCmd.CommandText = $"INSERT OR REPLACE INTO [{trimmedTable}] (key, value) VALUES (@key, @value);";
            var keyParam = upsertCmd.Parameters.Add("@key", SqliteType.Text);
            var valueParam = upsertCmd.Parameters.Add("@value", SqliteType.Text);

            foreach (var (key, value) in entries)
            {
                ct.ThrowIfCancellationRequested();
                keyParam.Value = key;
                valueParam.Value = value is null ? DBNull.Value : value;
                await upsertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }

        await transaction.CommitAsync(ct).ConfigureAwait(false);
    }
}

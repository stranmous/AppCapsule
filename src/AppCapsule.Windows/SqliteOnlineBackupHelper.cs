using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows;

/// <summary>
/// Performs consistent online SQLite database snapshots via <see cref="SqliteConnection.BackupDatabase"/>,
/// safely capturing live WAL-mode databases while writers or readers hold open connections.
/// </summary>
public static class SqliteOnlineBackupHelper
{
    /// <summary>
    /// Creates an atomic, self-contained copy of <paramref name="dbPath"/> using SQLite online backup
    /// and returns its raw bytes.
    /// </summary>
    public static byte[] BackupDatabaseToBytes(string dbPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);

        if (!File.Exists(dbPath))
        {
            throw new FileNotFoundException($"SQLite database '{dbPath}' was not found.", dbPath);
        }

        var fullSourcePath = Path.GetFullPath(dbPath);
        var tempBackupPath = Path.Combine(
            Path.GetTempPath(),
            $"appcapsule-sqlite-backup-{Guid.NewGuid():N}.db");

        try
        {
            var sourceBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = fullSourcePath,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false,
                DefaultTimeout = 10
            };

            var destBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = tempBackupPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
                DefaultTimeout = 10
            };

            using (var sourceConn = new SqliteConnection(sourceBuilder.ConnectionString))
            using (var destConn = new SqliteConnection(destBuilder.ConnectionString))
            {
                sourceConn.Open();
                using (var pragmaCmd = sourceConn.CreateCommand())
                {
                    pragmaCmd.CommandText = "PRAGMA busy_timeout = 5000;";
                    pragmaCmd.ExecuteNonQuery();
                }

                destConn.Open();
                sourceConn.BackupDatabase(destConn);
            }

            return File.ReadAllBytes(tempBackupPath);
        }
        finally
        {
            TryDeleteIfExists(tempBackupPath);
            TryDeleteIfExists(tempBackupPath + "-wal");
            TryDeleteIfExists(tempBackupPath + "-shm");
            TryDeleteIfExists(tempBackupPath + "-journal");
        }
    }

    private static void TryDeleteIfExists(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort cleanup of temp SQLite backup file.
        }
    }
}

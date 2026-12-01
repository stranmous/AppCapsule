using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests;

public sealed class SqliteOnlineBackupTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_SqliteBackupTests_{Guid.NewGuid():N}");

    public SqliteOnlineBackupTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public void BackupDatabaseToBytes_CapturesUncheckpointedWalTransactionsWhileWriterAndUncommittedTxAreOpen()
    {
        var dbPath = Path.Combine(_tempRoot, "state.vscdb");
        var verifyPath = Path.Combine(_tempRoot, "verified-backup.db");

        using (var writerConn = new SqliteConnection($"Data Source={dbPath};Mode=ReadWriteCreate;Pooling=False"))
        {
            writerConn.Open();

            using (var setupCmd = writerConn.CreateCommand())
            {
                setupCmd.CommandText = """
                    PRAGMA journal_mode = WAL;
                    PRAGMA wal_autocheckpoint = 0;
                    CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);
                    INSERT INTO ItemTable (key, value) VALUES ('initial.key', 'v1');
                    """;
                setupCmd.ExecuteNonQuery();
            }

            // Hold a read snapshot so WAL frames cannot be truncated/checkpointed, then commit more WAL frames.
            using var readerSnapConn = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly;Pooling=False");
            readerSnapConn.Open();
            using (var snapTx = readerSnapConn.BeginTransaction())
            {
                using (var snapRead = readerSnapConn.CreateCommand())
                {
                    snapRead.Transaction = snapTx;
                    snapRead.CommandText = "SELECT COUNT(*) FROM ItemTable;";
                    Assert.Equal(1L, Convert.ToInt64(snapRead.ExecuteScalar()));
                }

                // Write committed rows into the WAL while readerSnapConn prevents checkpointing.
                using (var tx1 = writerConn.BeginTransaction())
                {
                    using var insert1 = writerConn.CreateCommand();
                    insert1.Transaction = tx1;
                    insert1.CommandText = """
                        INSERT INTO ItemTable (key, value) VALUES ('workbench.colorTheme', 'Monokai');
                        INSERT INTO ItemTable (key, value) VALUES ('editor.fontSize', '15');
                        """;
                    insert1.ExecuteNonQuery();
                    tx1.Commit();
                }

                // Also open an uncommitted WAL transaction while backup runs to confirm snapshot isolation & zero SQLITE_BUSY.
                using (var uncommittedTx = writerConn.BeginTransaction())
                {
                    using (var uncommittedCmd = writerConn.CreateCommand())
                    {
                        uncommittedCmd.Transaction = uncommittedTx;
                        uncommittedCmd.CommandText = "INSERT INTO ItemTable (key, value) VALUES ('uncommitted.key', 'should-not-appear');";
                        uncommittedCmd.ExecuteNonQuery();
                    }

                    var walPath = dbPath + "-wal";
                    Assert.True(File.Exists(walPath));
                    Assert.True(new FileInfo(walPath).Length > 0);

                    // Run online backup while open connections, uncheckpointed WAL frames, and an uncommitted tx are active.
                    var backupBytes = SqliteOnlineBackupHelper.BackupDatabaseToBytes(dbPath);
                    Assert.NotEmpty(backupBytes);

                    File.WriteAllBytes(verifyPath, backupBytes);
                    uncommittedTx.Rollback();
                }
            }
        }

        var copiedRows = new Dictionary<string, string>(StringComparer.Ordinal);
        using (var verifyConn = new SqliteConnection($"Data Source={verifyPath};Mode=ReadOnly;Pooling=False"))
        {
            verifyConn.Open();
            using var checkCmd = verifyConn.CreateCommand();
            checkCmd.CommandText = "SELECT key, value FROM ItemTable ORDER BY key;";
            using var reader = checkCmd.ExecuteReader();
            while (reader.Read())
            {
                copiedRows[reader.GetString(0)] = reader.GetString(1);
            }
        }

        Assert.Equal(3, copiedRows.Count);
        Assert.Equal("v1", copiedRows["initial.key"]);
        Assert.Equal("Monokai", copiedRows["workbench.colorTheme"]);
        Assert.Equal("15", copiedRows["editor.fontSize"]);
    }
}

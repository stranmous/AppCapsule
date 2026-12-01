using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Vault;

/// <summary>
/// Applies SQLite WAL configuration and versioned schema migrations for <c>catalog.db</c>.
/// </summary>
internal static class CatalogMigrations
{
    private const int CurrentSchemaVersion = 1;

    private const string SchemaV1Sql = """
        CREATE TABLE IF NOT EXISTS machines (
            machine_id       TEXT PRIMARY KEY,
            hostname         TEXT NOT NULL,
            windows_version  TEXT NOT NULL,
            username         TEXT NOT NULL,
            is_offline_source INTEGER NOT NULL DEFAULT 0,
            first_seen_utc   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS profiles (
            profile_id       TEXT PRIMARY KEY,
            name             TEXT NOT NULL UNIQUE,
            description      TEXT NOT NULL DEFAULT '',
            created_utc      TEXT NOT NULL,
            updated_utc      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS profile_adapters (
            profile_id       TEXT NOT NULL REFERENCES profiles(profile_id) ON DELETE CASCADE,
            adapter_id       TEXT NOT NULL,
            PRIMARY KEY (profile_id, adapter_id)
        );

        CREATE TABLE IF NOT EXISTS snapshots (
            snapshot_id      TEXT PRIMARY KEY,
            profile_id       TEXT REFERENCES profiles(profile_id) ON DELETE SET NULL,
            machine_id       TEXT NOT NULL REFERENCES machines(machine_id),
            kind             TEXT NOT NULL CHECK (kind IN ('manual','scheduled','pre_restore_undo','rescue')),
            label            TEXT NOT NULL DEFAULT '',
            pinned           INTEGER NOT NULL DEFAULT 0,
            parent_snapshot_id TEXT REFERENCES snapshots(snapshot_id),
            source_root      TEXT,
            created_utc      TEXT NOT NULL,
            total_raw_bytes  INTEGER NOT NULL,
            total_stored_bytes INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS snapshot_adapters (
            snapshot_id      TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
            adapter_id       TEXT NOT NULL,
            adapter_version  TEXT NOT NULL,
            channel          TEXT NOT NULL,
            app_version      TEXT,
            status           TEXT NOT NULL CHECK (status IN ('captured','partial','skipped_not_installed','skipped_offline','failed')),
            warnings_json    TEXT NOT NULL DEFAULT '[]',
            checklist_json   TEXT NOT NULL DEFAULT '[]',
            PRIMARY KEY (snapshot_id, adapter_id)
        );

        CREATE TABLE IF NOT EXISTS blobs (
            sha256           TEXT PRIMARY KEY,
            compressed_size_bytes INTEGER NOT NULL,
            raw_size_bytes   INTEGER NOT NULL,
            compression      TEXT NOT NULL DEFAULT 'brotli',
            is_dpapi_protected INTEGER NOT NULL DEFAULT 0,
            ref_count        INTEGER NOT NULL DEFAULT 1,
            created_utc      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS snapshot_entries (
            entry_id         INTEGER PRIMARY KEY AUTOINCREMENT,
            snapshot_id      TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
            adapter_id       TEXT NOT NULL,
            item_id          TEXT NOT NULL,
            logical_path     TEXT NOT NULL,
            entry_kind       TEXT NOT NULL CHECK (entry_kind IN ('file','registry','cli_inventory','metadata')),
            raw_sha256       TEXT NOT NULL REFERENCES blobs(sha256),
            normalized_sha256 TEXT NOT NULL,
            raw_size_bytes   INTEGER NOT NULL,
            contains_secrets_scrubbed INTEGER NOT NULL DEFAULT 0,
            modified_utc     TEXT
        );

        CREATE TABLE IF NOT EXISTS volume_aliases (
            alias            TEXT NOT NULL,
            volume_label     TEXT,
            volume_serial    TEXT,
            last_drive_letter TEXT NOT NULL,
            PRIMARY KEY (alias, last_drive_letter)
        );

        CREATE INDEX IF NOT EXISTS idx_snapshots_profile_kind_created
            ON snapshots(profile_id, kind, created_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_snapshots_kind_created
            ON snapshots(kind, created_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_snapshot_entries_snapshot
            ON snapshot_entries(snapshot_id);
        CREATE INDEX IF NOT EXISTS idx_snapshot_entries_sha256
            ON snapshot_entries(raw_sha256);
        """;

    internal static async Task MigrateAsync(SqliteConnection connection, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(connection);

        await using (var pragmaCmd = connection.CreateCommand())
        {
            pragmaCmd.CommandText = "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;";
            await pragmaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        long currentVersion;
        await using (var versionCmd = connection.CreateCommand())
        {
            versionCmd.CommandText = "PRAGMA user_version;";
            var rawVersion = await versionCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            currentVersion = rawVersion is long version ? version : 0L;
        }

        if (currentVersion >= CurrentSchemaVersion)
        {
            return;
        }

        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);

        if (currentVersion < 1)
        {
            await using var schemaCmd = connection.CreateCommand();
            schemaCmd.Transaction = transaction;
            schemaCmd.CommandText = SchemaV1Sql;
            await schemaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

            await using var setVersionCmd = connection.CreateCommand();
            setVersionCmd.Transaction = transaction;
            setVersionCmd.CommandText = "PRAGMA user_version = 1;";
            await setVersionCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await transaction.CommitAsync(ct).ConfigureAwait(false);
    }
}

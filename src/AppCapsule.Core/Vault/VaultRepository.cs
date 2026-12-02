using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Vault;

/// <summary>
/// SQLite WAL catalog repository managing machines, profiles, snapshots, entries, blobs, and volume aliases.
/// </summary>
public sealed class VaultRepository
{
    private readonly VaultPaths _paths;

    public VaultRepository(VaultPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
    }

    /// <summary>
    /// Creates vault directories, opens <c>catalog.db</c>, enables WAL + foreign keys, and applies migrations.
    /// </summary>
    public async Task InitializeAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        _paths.EnsureDirectories();

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await CatalogMigrations.MigrateAsync(connection, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Inserts or updates machine metadata in the <c>machines</c> table.
    /// </summary>
    public async Task UpsertMachineAsync(MachineRecord machine, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(machine);
        ArgumentException.ThrowIfNullOrWhiteSpace(machine.MachineId);
        ArgumentException.ThrowIfNullOrWhiteSpace(machine.Hostname);
        ArgumentException.ThrowIfNullOrWhiteSpace(machine.WindowsVersion);
        ArgumentException.ThrowIfNullOrWhiteSpace(machine.Username);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO machines (machine_id, hostname, windows_version, username, is_offline_source, first_seen_utc)
            VALUES (@machine_id, @hostname, @windows_version, @username, @is_offline_source, @first_seen_utc)
            ON CONFLICT(machine_id) DO UPDATE SET
                hostname = excluded.hostname,
                windows_version = excluded.windows_version,
                username = excluded.username,
                is_offline_source = excluded.is_offline_source;
            """;

        cmd.Parameters.AddWithValue("@machine_id", machine.MachineId);
        cmd.Parameters.AddWithValue("@hostname", machine.Hostname);
        cmd.Parameters.AddWithValue("@windows_version", machine.WindowsVersion);
        cmd.Parameters.AddWithValue("@username", machine.Username);
        cmd.Parameters.AddWithValue("@is_offline_source", machine.IsOfflineSource ? 1 : 0);
        cmd.Parameters.AddWithValue("@first_seen_utc", VaultValueCodec.FormatUtc(machine.FirstSeenUtc));

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Inserts or updates a workstation profile and atomically replaces its <c>profile_adapters</c> set.
    /// </summary>
    public async Task UpsertProfileAsync(
        ProfileRecord profile,
        IReadOnlyList<string> adapterIds,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(adapterIds);
        ArgumentException.ThrowIfNullOrWhiteSpace(profile.ProfileId);
        ArgumentException.ThrowIfNullOrWhiteSpace(profile.Name);
        ArgumentNullException.ThrowIfNull(profile.Description);

        var distinctAdapterIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var adapterId in adapterIds)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(adapterId);
            distinctAdapterIds.Add(adapterId);
        }

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);

        await using (var profileCmd = connection.CreateCommand())
        {
            profileCmd.Transaction = transaction;
            profileCmd.CommandText = """
                INSERT INTO profiles (profile_id, name, description, created_utc, updated_utc)
                VALUES (@profile_id, @name, @description, @created_utc, @updated_utc)
                ON CONFLICT(profile_id) DO UPDATE SET
                    name = excluded.name,
                    description = excluded.description,
                    updated_utc = excluded.updated_utc;
                """;
            profileCmd.Parameters.AddWithValue("@profile_id", profile.ProfileId);
            profileCmd.Parameters.AddWithValue("@name", profile.Name);
            profileCmd.Parameters.AddWithValue("@description", profile.Description);
            profileCmd.Parameters.AddWithValue("@created_utc", VaultValueCodec.FormatUtc(profile.CreatedUtc));
            profileCmd.Parameters.AddWithValue("@updated_utc", VaultValueCodec.FormatUtc(profile.UpdatedUtc));

            await profileCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var deleteCmd = connection.CreateCommand())
        {
            deleteCmd.Transaction = transaction;
            deleteCmd.CommandText = "DELETE FROM profile_adapters WHERE profile_id = @profile_id;";
            deleteCmd.Parameters.AddWithValue("@profile_id", profile.ProfileId);
            await deleteCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (distinctAdapterIds.Count > 0)
        {
            await using var insertAdapterCmd = connection.CreateCommand();
            insertAdapterCmd.Transaction = transaction;
            insertAdapterCmd.CommandText =
                "INSERT INTO profile_adapters (profile_id, adapter_id) VALUES (@profile_id, @adapter_id);";
            var profileParam = insertAdapterCmd.Parameters.Add("@profile_id", SqliteType.Text);
            var adapterParam = insertAdapterCmd.Parameters.Add("@adapter_id", SqliteType.Text);
            profileParam.Value = profile.ProfileId;

            foreach (var adapterId in distinctAdapterIds)
            {
                adapterParam.Value = adapterId;
                await insertAdapterCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }

        await transaction.CommitAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Loads a workstation profile by exact <paramref name="profileName"/>, or <c>null</c> if not found.
    /// </summary>
    public async Task<ProfileRecord?> GetProfileByNameAsync(
        string profileName,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profileName);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT profile_id, name, description, created_utc, updated_utc
            FROM profiles
            WHERE name = @name;
            """;
        cmd.Parameters.AddWithValue("@name", profileName);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return new ProfileRecord
        {
            ProfileId = reader.GetString(0),
            Name = reader.GetString(1),
            Description = reader.GetString(2),
            CreatedUtc = VaultValueCodec.ParseUtc(reader.GetString(3)),
            UpdatedUtc = VaultValueCodec.ParseUtc(reader.GetString(4))
        };
    }

    /// <summary>
    /// Returns the ordered adapter IDs configured for <paramref name="profileName"/>.
    /// </summary>
    public async Task<IReadOnlyList<string>> GetProfileAdaptersAsync(
        string profileName,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profileName);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT pa.adapter_id
            FROM profile_adapters pa
            INNER JOIN profiles p ON p.profile_id = pa.profile_id
            WHERE p.name = @profile_name
            ORDER BY pa.adapter_id ASC;
            """;
        cmd.Parameters.AddWithValue("@profile_name", profileName);

        var adapters = new List<string>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            adapters.Add(reader.GetString(0));
        }

        return adapters.AsReadOnly();
    }

    /// <summary>
    /// Atomically persists a snapshot, its adapter results, blob ref-counts, entries, and volume aliases.
    /// </summary>
    public Task SaveSnapshotAsync(
        SnapshotRecord snapshot,
        IReadOnlyList<SnapshotAdapterRecord> adapters,
        IReadOnlyList<SnapshotEntryRecord> entries,
        IReadOnlyList<VolumeAliasRecord> volumes,
        CancellationToken ct = default) =>
        SaveSnapshotAsync(snapshot, adapters, entries, volumes, blobs: null, ct);

    /// <summary>
    /// Atomically persists a snapshot, its adapter results, optional blob metadata (including DPAPI flags),
    /// blob ref-counts, entries, and volume aliases.
    /// </summary>
    public async Task SaveSnapshotAsync(
        SnapshotRecord snapshot,
        IReadOnlyList<SnapshotAdapterRecord> adapters,
        IReadOnlyList<SnapshotEntryRecord> entries,
        IReadOnlyList<VolumeAliasRecord> volumes,
        IReadOnlyList<BlobRecord>? blobs,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(adapters);
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(volumes);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshot.SnapshotId);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshot.MachineId);
        ArgumentNullException.ThrowIfNull(snapshot.Label);
        ArgumentOutOfRangeException.ThrowIfNegative(snapshot.TotalRawBytes);
        ArgumentOutOfRangeException.ThrowIfNegative(snapshot.TotalStoredBytes);

        var blobsBySha = BuildBlobLookup(blobs);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);

        await InsertSnapshotRowAsync(connection, transaction, snapshot, ct).ConfigureAwait(false);
        await InsertSnapshotAdaptersAsync(connection, transaction, snapshot.SnapshotId, adapters, ct).ConfigureAwait(false);
        await InsertBlobsAndEntriesAsync(connection, transaction, snapshot, entries, blobsBySha, ct).ConfigureAwait(false);
        await UpsertVolumeAliasesAsync(connection, transaction, volumes, ct).ConfigureAwait(false);

        await transaction.CommitAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Inserts or updates blob catalog metadata (including <c>is_dpapi_protected</c>) without altering <c>ref_count</c>
    /// on existing rows. New rows start with <c>ref_count = 0</c> until referenced by saved snapshot entries.
    /// </summary>
    public async Task UpsertBlobAsync(BlobRecord blob, CancellationToken ct = default)
    {
        var normalizedSha = ValidateBlobRecord(blob, nameof(blob));

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO blobs (sha256, compressed_size_bytes, raw_size_bytes, compression, is_dpapi_protected, ref_count, created_utc)
            VALUES (@sha256, @compressed_size_bytes, @raw_size_bytes, @compression, @is_dpapi_protected, 0, @created_utc)
            ON CONFLICT(sha256) DO UPDATE SET
                compressed_size_bytes = CASE
                    WHEN excluded.compressed_size_bytes > 0 THEN excluded.compressed_size_bytes
                    ELSE blobs.compressed_size_bytes
                END,
                raw_size_bytes = excluded.raw_size_bytes,
                compression = excluded.compression,
                is_dpapi_protected = MAX(blobs.is_dpapi_protected, excluded.is_dpapi_protected);
            """;

        cmd.Parameters.AddWithValue("@sha256", normalizedSha);
        cmd.Parameters.AddWithValue("@compressed_size_bytes", blob.CompressedSizeBytes);
        cmd.Parameters.AddWithValue("@raw_size_bytes", blob.RawSizeBytes);
        cmd.Parameters.AddWithValue("@compression", blob.Compression);
        cmd.Parameters.AddWithValue("@is_dpapi_protected", blob.IsDpapiProtected ? 1 : 0);
        cmd.Parameters.AddWithValue("@created_utc", VaultValueCodec.FormatUtc(blob.CreatedUtc));

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Loads a full snapshot bundle by ID, or <c>null</c> if the snapshot does not exist.
    /// </summary>
    public async Task<SnapshotBundle?> GetSnapshotAsync(string snapshotId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshotId);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

        SnapshotRecord? snapshot = null;
        await using (var snapCmd = connection.CreateCommand())
        {
            snapCmd.CommandText = """
                SELECT snapshot_id, profile_id, machine_id, kind, label, pinned,
                       parent_snapshot_id, source_root, created_utc, total_raw_bytes, total_stored_bytes
                FROM snapshots
                WHERE snapshot_id = @snapshot_id;
                """;
            snapCmd.Parameters.AddWithValue("@snapshot_id", snapshotId);

            await using var reader = await snapCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                snapshot = ReadSnapshotRecord(reader);
            }
        }

        if (snapshot is null)
        {
            return null;
        }

        var machine = await ReadMachineAsync(connection, snapshot.MachineId, ct).ConfigureAwait(false);
        var adapters = await ReadSnapshotAdaptersAsync(connection, snapshot.SnapshotId, ct).ConfigureAwait(false);
        var entries = await ReadSnapshotEntriesAsync(connection, snapshot.SnapshotId, ct).ConfigureAwait(false);
        var volumes = await ReadVolumeAliasesAsync(connection, ct).ConfigureAwait(false);

        return new SnapshotBundle
        {
            Snapshot = snapshot,
            Machine = machine,
            Adapters = adapters,
            Entries = entries,
            Volumes = volumes
        };
    }

    /// <summary>
    /// Lists snapshots filtered optionally by <paramref name="profileId"/> and <paramref name="kind"/>,
    /// ordered newest-first.
    /// </summary>
    public async Task<IReadOnlyList<SnapshotRecord>> ListSnapshotsAsync(
        string? profileId = null,
        SnapshotKind? kind = null,
        CancellationToken ct = default)
    {
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();

        var clauses = new List<string>(2);
        if (profileId is not null)
        {
            clauses.Add("profile_id = @profile_id");
            cmd.Parameters.AddWithValue("@profile_id", profileId);
        }

        if (kind is { } snapshotKind)
        {
            clauses.Add("kind = @kind");
            cmd.Parameters.AddWithValue("@kind", VaultValueCodec.FormatSnapshotKind(snapshotKind));
        }

        var whereClause = clauses.Count > 0 ? $"WHERE {string.Join(" AND ", clauses)}" : string.Empty;
        cmd.CommandText = $"""
            SELECT snapshot_id, profile_id, machine_id, kind, label, pinned,
                   parent_snapshot_id, source_root, created_utc, total_raw_bytes, total_stored_bytes
            FROM snapshots
            {whereClause}
            ORDER BY created_utc DESC, rowid DESC;
            """;

        var snapshots = new List<SnapshotRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            snapshots.Add(ReadSnapshotRecord(reader));
        }

        return snapshots.AsReadOnly();
    }

    /// <summary>
    /// Returns the most recent <see cref="SnapshotKind.PreRestoreUndo"/> snapshot, or <c>null</c> if none exists.
    /// </summary>
    public async Task<SnapshotRecord?> GetLatestUndoSnapshotAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT snapshot_id, profile_id, machine_id, kind, label, pinned,
                   parent_snapshot_id, source_root, created_utc, total_raw_bytes, total_stored_bytes
            FROM snapshots
            WHERE kind = 'pre_restore_undo'
            ORDER BY created_utc DESC, rowid DESC
            LIMIT 1;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false)
            ? ReadSnapshotRecord(reader)
            : null;
    }

    /// <summary>
    /// Returns catalog metadata for a blob by SHA-256 digest, or <c>null</c> if not indexed.
    /// </summary>
    public async Task<BlobRecord?> GetBlobMetadataAsync(string sha256, CancellationToken ct = default)
    {
        var normalizedSha = VaultValueCodec.NormalizeAndValidateSha256(sha256);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT sha256, compressed_size_bytes, raw_size_bytes, compression, is_dpapi_protected, ref_count, created_utc
            FROM blobs
            WHERE sha256 = @sha256;
            """;
        cmd.Parameters.AddWithValue("@sha256", normalizedSha);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return new BlobRecord
        {
            Sha256 = reader.GetString(0),
            CompressedSizeBytes = reader.GetInt64(1),
            RawSizeBytes = reader.GetInt64(2),
            Compression = reader.GetString(3),
            IsDpapiProtected = reader.GetInt64(4) != 0,
            RefCount = reader.GetInt32(5),
            CreatedUtc = VaultValueCodec.ParseUtc(reader.GetString(6))
        };
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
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

    private static async Task InsertSnapshotRowAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        SnapshotRecord snapshot,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO snapshots (
                snapshot_id, profile_id, machine_id, kind, label, pinned,
                parent_snapshot_id, source_root, created_utc, total_raw_bytes, total_stored_bytes
            )
            VALUES (
                @snapshot_id, @profile_id, @machine_id, @kind, @label, @pinned,
                @parent_snapshot_id, @source_root, @created_utc, @total_raw_bytes, @total_stored_bytes
            );
            """;

        cmd.Parameters.AddWithValue("@snapshot_id", snapshot.SnapshotId);
        cmd.Parameters.AddWithValue("@profile_id", DbNullIfNull(snapshot.ProfileId));
        cmd.Parameters.AddWithValue("@machine_id", snapshot.MachineId);
        cmd.Parameters.AddWithValue("@kind", VaultValueCodec.FormatSnapshotKind(snapshot.Kind));
        cmd.Parameters.AddWithValue("@label", snapshot.Label);
        cmd.Parameters.AddWithValue("@pinned", snapshot.Pinned ? 1 : 0);
        cmd.Parameters.AddWithValue("@parent_snapshot_id", DbNullIfNull(snapshot.ParentSnapshotId));
        cmd.Parameters.AddWithValue("@source_root", DbNullIfNull(snapshot.SourceRoot));
        cmd.Parameters.AddWithValue("@created_utc", VaultValueCodec.FormatUtc(snapshot.CreatedUtc));
        cmd.Parameters.AddWithValue("@total_raw_bytes", snapshot.TotalRawBytes);
        cmd.Parameters.AddWithValue("@total_stored_bytes", snapshot.TotalStoredBytes);

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task InsertSnapshotAdaptersAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string snapshotId,
        IReadOnlyList<SnapshotAdapterRecord> adapters,
        CancellationToken ct)
    {
        if (adapters.Count == 0)
        {
            return;
        }

        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO snapshot_adapters (
                snapshot_id, adapter_id, adapter_version, channel, app_version, status, warnings_json, checklist_json
            )
            VALUES (
                @snapshot_id, @adapter_id, @adapter_version, @channel, @app_version, @status, @warnings_json, @checklist_json
            );
            """;

        var snapshotIdParam = cmd.Parameters.Add("@snapshot_id", SqliteType.Text);
        var adapterIdParam = cmd.Parameters.Add("@adapter_id", SqliteType.Text);
        var adapterVersionParam = cmd.Parameters.Add("@adapter_version", SqliteType.Text);
        var channelParam = cmd.Parameters.Add("@channel", SqliteType.Text);
        var appVersionParam = cmd.Parameters.Add("@app_version", SqliteType.Text);
        var statusParam = cmd.Parameters.Add("@status", SqliteType.Text);
        var warningsParam = cmd.Parameters.Add("@warnings_json", SqliteType.Text);
        var checklistParam = cmd.Parameters.Add("@checklist_json", SqliteType.Text);

        snapshotIdParam.Value = snapshotId;

        foreach (var adapter in adapters)
        {
            ArgumentNullException.ThrowIfNull(adapter);
            ArgumentException.ThrowIfNullOrWhiteSpace(adapter.AdapterId);
            ArgumentNullException.ThrowIfNull(adapter.AdapterVersion);
            ArgumentException.ThrowIfNullOrWhiteSpace(adapter.Channel);

            var warnings = adapter.Warnings ?? [];
            var checklist = adapter.Checklist ?? [];

            adapterIdParam.Value = adapter.AdapterId;
            adapterVersionParam.Value = adapter.AdapterVersion;
            channelParam.Value = adapter.Channel;
            appVersionParam.Value = DbNullIfNull(adapter.AppVersion);
            statusParam.Value = VaultValueCodec.FormatAdapterStatus(adapter.Status);
            warningsParam.Value = JsonSerializer.Serialize(warnings, VaultJsonContext.Default.IReadOnlyListString);
            checklistParam.Value = JsonSerializer.Serialize(checklist, VaultJsonContext.Default.IReadOnlyListString);

            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private async Task InsertBlobsAndEntriesAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        SnapshotRecord snapshot,
        IReadOnlyList<SnapshotEntryRecord> entries,
        Dictionary<string, BlobRecord>? blobsBySha,
        CancellationToken ct)
    {
        if (entries.Count == 0)
        {
            return;
        }

        await using var blobCmd = connection.CreateCommand();
        blobCmd.Transaction = transaction;
        blobCmd.CommandText = """
            INSERT INTO blobs (sha256, compressed_size_bytes, raw_size_bytes, compression, is_dpapi_protected, ref_count, created_utc)
            VALUES (@sha256, @compressed_size_bytes, @raw_size_bytes, @compression, @is_dpapi_protected, 1, @created_utc)
            ON CONFLICT(sha256) DO UPDATE SET
                compressed_size_bytes = CASE
                    WHEN excluded.compressed_size_bytes > 0 THEN excluded.compressed_size_bytes
                    ELSE blobs.compressed_size_bytes
                END,
                is_dpapi_protected = MAX(blobs.is_dpapi_protected, excluded.is_dpapi_protected),
                ref_count = blobs.ref_count + 1;
            """;

        var blobShaParam = blobCmd.Parameters.Add("@sha256", SqliteType.Text);
        var blobCompressedParam = blobCmd.Parameters.Add("@compressed_size_bytes", SqliteType.Integer);
        var blobRawParam = blobCmd.Parameters.Add("@raw_size_bytes", SqliteType.Integer);
        var blobCompressionParam = blobCmd.Parameters.Add("@compression", SqliteType.Text);
        var blobDpapiParam = blobCmd.Parameters.Add("@is_dpapi_protected", SqliteType.Integer);
        var blobCreatedParam = blobCmd.Parameters.Add("@created_utc", SqliteType.Text);
        var defaultCreatedUtc = VaultValueCodec.FormatUtc(snapshot.CreatedUtc);

        await using var entryCmd = connection.CreateCommand();
        entryCmd.Transaction = transaction;
        entryCmd.CommandText = """
            INSERT INTO snapshot_entries (
                snapshot_id, adapter_id, item_id, logical_path, entry_kind,
                raw_sha256, normalized_sha256, raw_size_bytes, contains_secrets_scrubbed, modified_utc
            )
            VALUES (
                @snapshot_id, @adapter_id, @item_id, @logical_path, @entry_kind,
                @raw_sha256, @normalized_sha256, @raw_size_bytes, @contains_secrets_scrubbed, @modified_utc
            );
            """;

        var entrySnapshotParam = entryCmd.Parameters.Add("@snapshot_id", SqliteType.Text);
        var entryAdapterParam = entryCmd.Parameters.Add("@adapter_id", SqliteType.Text);
        var entryItemParam = entryCmd.Parameters.Add("@item_id", SqliteType.Text);
        var entryLogicalPathParam = entryCmd.Parameters.Add("@logical_path", SqliteType.Text);
        var entryKindParam = entryCmd.Parameters.Add("@entry_kind", SqliteType.Text);
        var entryRawShaParam = entryCmd.Parameters.Add("@raw_sha256", SqliteType.Text);
        var entryNormShaParam = entryCmd.Parameters.Add("@normalized_sha256", SqliteType.Text);
        var entryRawSizeParam = entryCmd.Parameters.Add("@raw_size_bytes", SqliteType.Integer);
        var entryScrubbedParam = entryCmd.Parameters.Add("@contains_secrets_scrubbed", SqliteType.Integer);
        var entryModifiedParam = entryCmd.Parameters.Add("@modified_utc", SqliteType.Text);

        entrySnapshotParam.Value = snapshot.SnapshotId;

        foreach (var entry in entries)
        {
            ArgumentNullException.ThrowIfNull(entry);
            ArgumentException.ThrowIfNullOrWhiteSpace(entry.AdapterId);
            ArgumentException.ThrowIfNullOrWhiteSpace(entry.ItemId);
            ArgumentException.ThrowIfNullOrWhiteSpace(entry.LogicalPath);
            ArgumentOutOfRangeException.ThrowIfNegative(entry.RawSizeBytes);

            var rawSha = VaultValueCodec.NormalizeAndValidateSha256(entry.RawSha256, nameof(entries));
            var normalizedSha = VaultValueCodec.NormalizeAndValidateSha256(entry.NormalizedSha256, nameof(entries));

            BlobRecord? blobMeta = null;
            blobsBySha?.TryGetValue(rawSha, out blobMeta);

            long compressedSize;
            if (blobMeta is { CompressedSizeBytes: > 0 })
            {
                compressedSize = blobMeta.CompressedSizeBytes;
            }
            else
            {
                var blobPath = _paths.GetBlobFilePath(rawSha);
                compressedSize = File.Exists(blobPath) ? new FileInfo(blobPath).Length : 0L;
            }

            blobShaParam.Value = rawSha;
            blobCompressedParam.Value = compressedSize;
            blobRawParam.Value = entry.RawSizeBytes;
            blobCompressionParam.Value = blobMeta?.Compression ?? "brotli";
            blobDpapiParam.Value = blobMeta is { IsDpapiProtected: true } ? 1 : 0;
            blobCreatedParam.Value = blobMeta is not null
                ? VaultValueCodec.FormatUtc(blobMeta.CreatedUtc)
                : defaultCreatedUtc;
            await blobCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

            entryAdapterParam.Value = entry.AdapterId;
            entryItemParam.Value = entry.ItemId;
            entryLogicalPathParam.Value = entry.LogicalPath;
            entryKindParam.Value = VaultValueCodec.FormatEntryKind(entry.EntryKind);
            entryRawShaParam.Value = rawSha;
            entryNormShaParam.Value = normalizedSha;
            entryRawSizeParam.Value = entry.RawSizeBytes;
            entryScrubbedParam.Value = entry.ContainsSecretsScrubbed ? 1 : 0;
            entryModifiedParam.Value = entry.ModifiedUtc is { } modified
                ? VaultValueCodec.FormatUtc(modified)
                : DBNull.Value;

            await entryCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static Dictionary<string, BlobRecord>? BuildBlobLookup(IReadOnlyList<BlobRecord>? blobs)
    {
        if (blobs is null || blobs.Count == 0)
        {
            return null;
        }

        var map = new Dictionary<string, BlobRecord>(blobs.Count, StringComparer.Ordinal);
        foreach (var blob in blobs)
        {
            var normalizedSha = ValidateBlobRecord(blob, nameof(blobs));
            if (map.TryGetValue(normalizedSha, out var existing))
            {
                map[normalizedSha] = existing with
                {
                    IsDpapiProtected = existing.IsDpapiProtected || blob.IsDpapiProtected,
                    CompressedSizeBytes = blob.CompressedSizeBytes > 0
                        ? blob.CompressedSizeBytes
                        : existing.CompressedSizeBytes
                };
            }
            else
            {
                map[normalizedSha] = blob;
            }
        }

        return map;
    }

    private static string ValidateBlobRecord(BlobRecord blob, string paramName)
    {
        ArgumentNullException.ThrowIfNull(blob, paramName);
        var normalizedSha = VaultValueCodec.NormalizeAndValidateSha256(blob.Sha256, paramName);
        ArgumentOutOfRangeException.ThrowIfNegative(blob.CompressedSizeBytes);
        ArgumentOutOfRangeException.ThrowIfNegative(blob.RawSizeBytes);
        ArgumentException.ThrowIfNullOrWhiteSpace(blob.Compression);
        return normalizedSha;
    }

    private static async Task UpsertVolumeAliasesAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IReadOnlyList<VolumeAliasRecord> volumes,
        CancellationToken ct)
    {
        if (volumes.Count == 0)
        {
            return;
        }

        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO volume_aliases (alias, volume_label, volume_serial, last_drive_letter)
            VALUES (@alias, @volume_label, @volume_serial, @last_drive_letter)
            ON CONFLICT(alias, last_drive_letter) DO UPDATE SET
                volume_label = excluded.volume_label,
                volume_serial = excluded.volume_serial;
            """;

        var aliasParam = cmd.Parameters.Add("@alias", SqliteType.Text);
        var labelParam = cmd.Parameters.Add("@volume_label", SqliteType.Text);
        var serialParam = cmd.Parameters.Add("@volume_serial", SqliteType.Text);
        var driveParam = cmd.Parameters.Add("@last_drive_letter", SqliteType.Text);

        foreach (var volume in volumes)
        {
            ArgumentNullException.ThrowIfNull(volume);
            ArgumentException.ThrowIfNullOrWhiteSpace(volume.Alias);
            ArgumentException.ThrowIfNullOrWhiteSpace(volume.LastDriveLetter);

            aliasParam.Value = volume.Alias;
            labelParam.Value = DbNullIfNull(volume.VolumeLabel);
            serialParam.Value = DbNullIfNull(volume.VolumeSerial);
            driveParam.Value = volume.LastDriveLetter;

            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task<MachineRecord?> ReadMachineAsync(
        SqliteConnection connection,
        string machineId,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT machine_id, hostname, windows_version, username, is_offline_source, first_seen_utc
            FROM machines
            WHERE machine_id = @machine_id;
            """;
        cmd.Parameters.AddWithValue("@machine_id", machineId);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return new MachineRecord
        {
            MachineId = reader.GetString(0),
            Hostname = reader.GetString(1),
            WindowsVersion = reader.GetString(2),
            Username = reader.GetString(3),
            IsOfflineSource = reader.GetInt64(4) != 0,
            FirstSeenUtc = VaultValueCodec.ParseUtc(reader.GetString(5))
        };
    }

    private static async Task<IReadOnlyList<SnapshotAdapterRecord>> ReadSnapshotAdaptersAsync(
        SqliteConnection connection,
        string snapshotId,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT snapshot_id, adapter_id, adapter_version, channel, app_version, status, warnings_json, checklist_json
            FROM snapshot_adapters
            WHERE snapshot_id = @snapshot_id
            ORDER BY adapter_id ASC;
            """;
        cmd.Parameters.AddWithValue("@snapshot_id", snapshotId);

        var adapters = new List<SnapshotAdapterRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var warnings = JsonSerializer.Deserialize(reader.GetString(6), VaultJsonContext.Default.StringArray) ?? [];
            var checklist = JsonSerializer.Deserialize(reader.GetString(7), VaultJsonContext.Default.StringArray) ?? [];

            adapters.Add(new SnapshotAdapterRecord
            {
                SnapshotId = reader.GetString(0),
                AdapterId = reader.GetString(1),
                AdapterVersion = reader.GetString(2),
                Channel = reader.GetString(3),
                AppVersion = reader.IsDBNull(4) ? null : reader.GetString(4),
                Status = VaultValueCodec.ParseAdapterStatus(reader.GetString(5)),
                Warnings = Array.AsReadOnly(warnings),
                Checklist = Array.AsReadOnly(checklist)
            });
        }

        return adapters.AsReadOnly();
    }

    private static async Task<IReadOnlyList<SnapshotEntryRecord>> ReadSnapshotEntriesAsync(
        SqliteConnection connection,
        string snapshotId,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT entry_id, snapshot_id, adapter_id, item_id, logical_path, entry_kind,
                   raw_sha256, normalized_sha256, raw_size_bytes, contains_secrets_scrubbed, modified_utc
            FROM snapshot_entries
            WHERE snapshot_id = @snapshot_id
            ORDER BY entry_id ASC;
            """;
        cmd.Parameters.AddWithValue("@snapshot_id", snapshotId);

        var entries = new List<SnapshotEntryRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            entries.Add(new SnapshotEntryRecord
            {
                EntryId = reader.GetInt64(0),
                SnapshotId = reader.GetString(1),
                AdapterId = reader.GetString(2),
                ItemId = reader.GetString(3),
                LogicalPath = reader.GetString(4),
                EntryKind = VaultValueCodec.ParseEntryKind(reader.GetString(5)),
                RawSha256 = reader.GetString(6),
                NormalizedSha256 = reader.GetString(7),
                RawSizeBytes = reader.GetInt64(8),
                ContainsSecretsScrubbed = reader.GetInt64(9) != 0,
                ModifiedUtc = reader.IsDBNull(10) ? null : VaultValueCodec.ParseUtc(reader.GetString(10))
            });
        }

        return entries.AsReadOnly();
    }

    private static async Task<IReadOnlyList<VolumeAliasRecord>> ReadVolumeAliasesAsync(
        SqliteConnection connection,
        CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT alias, volume_label, volume_serial, last_drive_letter
            FROM volume_aliases
            ORDER BY alias ASC, last_drive_letter ASC;
            """;

        var volumes = new List<VolumeAliasRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            volumes.Add(new VolumeAliasRecord
            {
                Alias = reader.GetString(0),
                VolumeLabel = reader.IsDBNull(1) ? null : reader.GetString(1),
                VolumeSerial = reader.IsDBNull(2) ? null : reader.GetString(2),
                LastDriveLetter = reader.GetString(3)
            });
        }

        return volumes.AsReadOnly();
    }

    private static SnapshotRecord ReadSnapshotRecord(SqliteDataReader reader) => new()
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
    };

    private static object DbNullIfNull(string? value) => value is null ? DBNull.Value : value;
}

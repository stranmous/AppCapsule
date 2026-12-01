using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using AppCapsule.Core.Vault;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Tests.Vault;

public sealed class VaultRepositoryTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_VaultTests_{Guid.NewGuid():N}");

    public VaultRepositoryTests()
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
    public void VaultPaths_ResolvesStandardSubdirectories_AndHonorsEnvOverride()
    {
        var paths = new VaultPaths(_tempRoot);

        Assert.Equal(Path.GetFullPath(_tempRoot), paths.Root);
        Assert.Equal(Path.Combine(paths.Root, "catalog.db"), paths.CatalogDbPath);
        Assert.Equal(Path.Combine(paths.Root, "blobs"), paths.BlobsDir);
        Assert.Equal(Path.Combine(paths.Root, "custom-adapters"), paths.CustomAdaptersDir);
        Assert.Equal(Path.Combine(paths.Root, "tx"), paths.TxDir);
        Assert.Equal(Path.Combine(paths.Root, "staging"), paths.StagingDir);

        var originalEnv = Environment.GetEnvironmentVariable("APPCAPSULE_VAULT");
        try
        {
            var overridePath = Path.Combine(_tempRoot, "env-vault");
            Environment.SetEnvironmentVariable("APPCAPSULE_VAULT", overridePath);
            var envPaths = VaultPaths.Default();
            Assert.Equal(Path.GetFullPath(overridePath), envPaths.Root);

            Environment.SetEnvironmentVariable("APPCAPSULE_VAULT", null);
            var defaultPaths = VaultPaths.Default();
            var expectedDefault = Path.GetFullPath(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AppCapsule",
                "vault"));
            Assert.Equal(expectedDefault, defaultPaths.Root);
        }
        finally
        {
            Environment.SetEnvironmentVariable("APPCAPSULE_VAULT", originalEnv);
        }

        Assert.ThrowsAny<ArgumentException>(() => new VaultPaths("   "));
    }

    [Fact]
    public async Task BlobStore_PutGetVerifyDelete_RoundTripsAndShardsBySha256()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "blob-roundtrip"));
        var blobStore = new BlobStore(paths);
        var payload = "hello-brotli-cas-payload"u8.ToArray();
        var expectedSha = Convert.ToHexStringLower(SHA256.HashData(payload));

        var record = await blobStore.PutAsync(payload, ct: ct);

        Assert.Equal(expectedSha, record.Sha256);
        Assert.Equal(payload.Length, record.RawSizeBytes);
        Assert.True(record.CompressedSizeBytes > 0);
        Assert.Equal("brotli", record.Compression);
        Assert.False(record.IsDpapiProtected);

        var expectedBlobFile = Path.Combine(
            paths.BlobsDir,
            expectedSha[..2],
            expectedSha[2..4],
            $"{expectedSha}.blob");
        Assert.True(File.Exists(expectedBlobFile));

        Assert.True(await blobStore.VerifyIntegrityAsync(expectedSha, ct));
        Assert.True(await blobStore.VerifyIntegrityAsync(expectedSha.ToUpperInvariant(), ct));
        Assert.Equal(payload, await blobStore.GetAsync(expectedSha, ct));
        Assert.Equal(payload, await blobStore.GetAsync(expectedSha.ToUpperInvariant(), ct));

        await blobStore.DeleteBlobFileAsync(expectedSha, ct);
        Assert.False(File.Exists(expectedBlobFile));
        Assert.False(await blobStore.VerifyIntegrityAsync(expectedSha, ct));
        await Assert.ThrowsAsync<FileNotFoundException>(() => blobStore.GetAsync(expectedSha, ct));

        // Deleting an already-absent blob file is idempotent.
        await blobStore.DeleteBlobFileAsync(expectedSha, ct);
    }

    [Fact]
    public async Task BlobStore_EmptyPayload_RoundTripsCleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "blob-empty"));
        var blobStore = new BlobStore(paths);

        var record = await blobStore.PutAsync(ReadOnlyMemory<byte>.Empty, ct: ct);

        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", record.Sha256);
        Assert.Equal(0, record.RawSizeBytes);
        Assert.True(await blobStore.VerifyIntegrityAsync(record.Sha256, ct));
        Assert.Empty(await blobStore.GetAsync(record.Sha256, ct));
    }

    [Fact]
    public async Task BlobStore_DetectsTamperedCompressedBlobOnVerify()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "blob-tamper"));
        var blobStore = new BlobStore(paths);

        var rec = await blobStore.PutAsync("sensitive-config"u8.ToArray(), isDpapiProtected: true, ct: ct);
        Assert.True(rec.IsDpapiProtected);

        var blobPath = blobStore.GetBlobPath(rec.Sha256);
        var originalBytes = await File.ReadAllBytesAsync(blobPath, ct);

        // Flip final byte (even Brotli flush/ISLAST marker), middle byte, first byte, trailing byte, and 0-byte truncation.
        for (var i = 0; i < originalBytes.Length; i++)
        {
            var mutated = (byte[])originalBytes.Clone();
            mutated[i] ^= 0xFF;
            await File.WriteAllBytesAsync(blobPath, mutated, ct);

            Assert.False(await blobStore.VerifyIntegrityAsync(rec.Sha256, ct));
            await Assert.ThrowsAsync<InvalidDataException>(() => blobStore.GetAsync(rec.Sha256, ct));
        }

        await File.WriteAllBytesAsync(blobPath, [.. originalBytes, 0x00], ct);
        Assert.False(await blobStore.VerifyIntegrityAsync(rec.Sha256, ct));
        await Assert.ThrowsAsync<InvalidDataException>(() => blobStore.GetAsync(rec.Sha256, ct));

        await File.WriteAllBytesAsync(blobPath, [], ct);
        Assert.False(await blobStore.VerifyIntegrityAsync(rec.Sha256, ct));
        await Assert.ThrowsAsync<InvalidDataException>(() => blobStore.GetAsync(rec.Sha256, ct));
    }

    [Fact]
    public async Task BlobStore_LargePayloadExceedingStreamBuffer_RoundTripsCleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "blob-large"));
        var blobStore = new BlobStore(paths);

        var payload = new byte[256 * 1024];
        RandomNumberGenerator.Fill(payload);

        var rec = await blobStore.PutAsync(payload, ct: ct);

        Assert.True(await blobStore.VerifyIntegrityAsync(rec.Sha256, ct));
        Assert.Equal(payload, await blobStore.GetAsync(rec.Sha256, ct));
    }

    [Fact]
    public async Task BlobStore_DetectsValidBrotliWithMismatchedSha256()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "blob-mismatch"));
        var blobStore = new BlobStore(paths);

        var rec = await blobStore.PutAsync("original-content"u8.ToArray(), ct: ct);
        var blobPath = Path.Combine(paths.BlobsDir, rec.Sha256[..2], rec.Sha256[2..4], $"{rec.Sha256}.blob");

        await using (var fs = new FileStream(blobPath, FileMode.Create, FileAccess.Write, FileShare.None))
        await using (var brotli = new BrotliStream(fs, CompressionLevel.Optimal))
        {
            await brotli.WriteAsync("substituted-valid-brotli"u8.ToArray(), ct);
        }

        Assert.False(await blobStore.VerifyIntegrityAsync(rec.Sha256, ct));
        await Assert.ThrowsAsync<InvalidDataException>(() => blobStore.GetAsync(rec.Sha256, ct));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-sha256")]
    [InlineData("../../evil")]
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")]
    public async Task BlobStore_RejectsInvalidSha256Inputs(string badSha)
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "blob-invalid-sha"));
        var blobStore = new BlobStore(paths);

        await Assert.ThrowsAsync<ArgumentException>(() => blobStore.GetAsync(badSha, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => blobStore.VerifyIntegrityAsync(badSha, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => blobStore.DeleteBlobFileAsync(badSha, ct));
    }

    [Fact]
    public async Task InitializeAsync_EnablesWalModeAndCreatesAllEightSpecTablesIdempotently()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-init"));
        var repo = new VaultRepository(paths);

        await repo.InitializeAsync(ct);
        await repo.InitializeAsync(ct);

        Assert.True(Directory.Exists(paths.BlobsDir));
        Assert.True(Directory.Exists(paths.CustomAdaptersDir));
        Assert.True(Directory.Exists(paths.TxDir));
        Assert.True(Directory.Exists(paths.StagingDir));
        Assert.True(File.Exists(paths.CatalogDbPath));

        await using var conn = new SqliteConnection($"Data Source={paths.CatalogDbPath}");
        await conn.OpenAsync(ct);

        await using (var pragmaCmd = conn.CreateCommand())
        {
            pragmaCmd.CommandText = "PRAGMA journal_mode;";
            var mode = (string?)await pragmaCmd.ExecuteScalarAsync(ct);
            Assert.Equal("wal", mode, ignoreCase: true);
        }

        var tables = new HashSet<string>(StringComparer.Ordinal);
        await using (var tablesCmd = conn.CreateCommand())
        {
            tablesCmd.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%';";
            await using var reader = await tablesCmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                tables.Add(reader.GetString(0));
            }
        }

        Assert.Equal(
            [
                "blobs",
                "machines",
                "profile_adapters",
                "profiles",
                "snapshot_adapters",
                "snapshot_entries",
                "snapshots",
                "volume_aliases"
            ],
            tables.OrderBy(static t => t, StringComparer.Ordinal).ToArray());

        var snapshotColumns = await ReadColumnNamesAsync(conn, "snapshots", ct);
        Assert.Contains("pinned", snapshotColumns);

        var blobColumns = await ReadColumnNamesAsync(conn, "blobs", ct);
        Assert.Contains("is_dpapi_protected", blobColumns);
    }

    [Fact]
    public async Task UpsertMachineAndProfile_PersistsAndUpdatesCorrectly()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-machine-profile"));
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);

        var firstSeen = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        var machine = new MachineRecord
        {
            MachineId = "mach-01",
            Hostname = "OLD-HOST",
            WindowsVersion = "10.0.26300.9974",
            Username = "Waqas",
            IsOfflineSource = false,
            FirstSeenUtc = firstSeen
        };
        await repo.UpsertMachineAsync(machine, ct);

        await repo.UpsertMachineAsync(
            machine with
            {
                Hostname = "NEW-HOST",
                WindowsVersion = "10.0.26300.9999",
                Username = "WaqasAdmin",
                IsOfflineSource = true,
                FirstSeenUtc = firstSeen.AddDays(5)
            },
            ct);

        var profile = new ProfileRecord
        {
            ProfileId = "prof-creator",
            Name = "Creator Studio",
            Description = "Audio and streaming tools",
            CreatedUtc = firstSeen,
            UpdatedUtc = firstSeen
        };
        await repo.UpsertProfileAsync(profile, ["obs-studio", "equalizer-apo"], ct);
        Assert.Equal(["equalizer-apo", "obs-studio"], await repo.GetProfileAdaptersAsync("Creator Studio", ct));

        var updatedProfileUtc = firstSeen.AddHours(2);
        await repo.UpsertProfileAsync(
            profile with
            {
                Name = "Creator Studio Pro",
                Description = "Updated creator tools",
                CreatedUtc = firstSeen.AddDays(10),
                UpdatedUtc = updatedProfileUtc
            },
            ["vscode", "obs-studio", "vscode"],
            ct);

        Assert.Equal(["obs-studio", "vscode"], await repo.GetProfileAdaptersAsync("Creator Studio Pro", ct));
        Assert.Empty(await repo.GetProfileAdaptersAsync("Creator Studio", ct));
        Assert.Empty(await repo.GetProfileAdaptersAsync("DoesNotExist", ct));

        await using var conn = new SqliteConnection($"Data Source={paths.CatalogDbPath}");
        await conn.OpenAsync(ct);

        await using (var machineCmd = conn.CreateCommand())
        {
            machineCmd.CommandText = """
                SELECT hostname, windows_version, username, is_offline_source, first_seen_utc
                FROM machines
                WHERE machine_id = @id;
                """;
            machineCmd.Parameters.AddWithValue("@id", machine.MachineId);
            await using var reader = await machineCmd.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            Assert.Equal("NEW-HOST", reader.GetString(0));
            Assert.Equal("10.0.26300.9999", reader.GetString(1));
            Assert.Equal("WaqasAdmin", reader.GetString(2));
            Assert.Equal(1, reader.GetInt64(3));
            Assert.Equal(firstSeen, DateTimeOffset.Parse(reader.GetString(4), CultureInfo.InvariantCulture));
        }

        await using (var profileCmd = conn.CreateCommand())
        {
            profileCmd.CommandText = """
                SELECT name, description, created_utc, updated_utc
                FROM profiles
                WHERE profile_id = @id;
                """;
            profileCmd.Parameters.AddWithValue("@id", profile.ProfileId);
            await using var reader = await profileCmd.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            Assert.Equal("Creator Studio Pro", reader.GetString(0));
            Assert.Equal("Updated creator tools", reader.GetString(1));
            Assert.Equal(firstSeen, DateTimeOffset.Parse(reader.GetString(2), CultureInfo.InvariantCulture));
            Assert.Equal(updatedProfileUtc, DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public async Task UpsertBlobAsync_And_SaveSnapshotWithBlobs_PersistsIsDpapiProtectedWithoutDoubleCountingRefCount()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-dpapi-blobs"));
        var blobStore = new BlobStore(paths);
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);

        var machine = CreateMachine("mach-dpapi");
        await repo.UpsertMachineAsync(machine, ct);

        // Path 1: UpsertBlobAsync followed by 5-arg SaveSnapshotAsync + second SaveSnapshotAsync
        var keyPayloadA = "dpapi-protected-key-a"u8.ToArray();
        var blobA = await blobStore.PutAsync(keyPayloadA, isDpapiProtected: true, ct: ct);
        await repo.UpsertBlobAsync(blobA, ct);

        var initialMetaA = await repo.GetBlobMetadataAsync(blobA.Sha256, ct);
        Assert.NotNull(initialMetaA);
        Assert.True(initialMetaA.IsDpapiProtected);
        Assert.Equal(0, initialMetaA.RefCount);
        Assert.Equal(blobA.CompressedSizeBytes, initialMetaA.CompressedSizeBytes);

        var t0 = new DateTimeOffset(2026, 12, 1, 11, 0, 0, TimeSpan.Zero);
        var snapA1 = new SnapshotRecord
        {
            SnapshotId = "snap-dpapi-a1",
            MachineId = machine.MachineId,
            Kind = SnapshotKind.Manual,
            CreatedUtc = t0,
            TotalRawBytes = keyPayloadA.Length,
            TotalStoredBytes = blobA.CompressedSizeBytes
        };
        var entryA = new SnapshotEntryRecord
        {
            SnapshotId = snapA1.SnapshotId,
            AdapterId = "system-ssh-safe",
            ItemId = "id-ed25519",
            LogicalPath = "{{USERPROFILE}}/.ssh/id_ed25519",
            EntryKind = EntryKind.File,
            RawSha256 = blobA.Sha256,
            NormalizedSha256 = blobA.Sha256,
            RawSizeBytes = keyPayloadA.Length
        };

        await repo.SaveSnapshotAsync(snapA1, [], [entryA], [], ct);
        var afterFirstSnapA = await repo.GetBlobMetadataAsync(blobA.Sha256, ct);
        Assert.NotNull(afterFirstSnapA);
        Assert.True(afterFirstSnapA.IsDpapiProtected);
        Assert.Equal(1, afterFirstSnapA.RefCount);

        await repo.SaveSnapshotAsync(snapA1 with { SnapshotId = "snap-dpapi-a2", CreatedUtc = t0.AddMinutes(1) }, [], [entryA], [], ct);
        var afterSecondSnapA = await repo.GetBlobMetadataAsync(blobA.Sha256, ct);
        Assert.NotNull(afterSecondSnapA);
        Assert.True(afterSecondSnapA.IsDpapiProtected);
        Assert.Equal(2, afterSecondSnapA.RefCount);

        // Path 2: Atomic 6-arg SaveSnapshotAsync(..., blobs, ct) followed by 5-arg SaveSnapshotAsync
        var keyPayloadB = "dpapi-protected-key-b"u8.ToArray();
        var blobB = await blobStore.PutAsync(keyPayloadB, isDpapiProtected: true, ct: ct);
        var snapB1 = new SnapshotRecord
        {
            SnapshotId = "snap-dpapi-b1",
            MachineId = machine.MachineId,
            Kind = SnapshotKind.Rescue,
            CreatedUtc = t0.AddMinutes(2),
            TotalRawBytes = keyPayloadB.Length,
            TotalStoredBytes = blobB.CompressedSizeBytes
        };
        var entryB = entryA with
        {
            SnapshotId = snapB1.SnapshotId,
            LogicalPath = "{{USERPROFILE}}/.ssh/id_rsa",
            RawSha256 = blobB.Sha256,
            NormalizedSha256 = blobB.Sha256,
            RawSizeBytes = keyPayloadB.Length
        };

        await repo.SaveSnapshotAsync(snapB1, [], [entryB], [], [blobB], ct);
        var afterFirstSnapB = await repo.GetBlobMetadataAsync(blobB.Sha256, ct);
        Assert.NotNull(afterFirstSnapB);
        Assert.True(afterFirstSnapB.IsDpapiProtected);
        Assert.Equal(1, afterFirstSnapB.RefCount);

        // Subsequent 5-arg save referencing same blob must not clobber is_dpapi_protected back to 0.
        await repo.SaveSnapshotAsync(snapB1 with { SnapshotId = "snap-dpapi-b2", CreatedUtc = t0.AddMinutes(3) }, [], [entryB], [], ct);
        var afterSecondSnapB = await repo.GetBlobMetadataAsync(blobB.Sha256, ct);
        Assert.NotNull(afterSecondSnapB);
        Assert.True(afterSecondSnapB.IsDpapiProtected);
        Assert.Equal(2, afterSecondSnapB.RefCount);

        // Non-DPAPI UpsertBlobAsync must not downgrade an existing DPAPI-protected blob.
        await repo.UpsertBlobAsync(blobB with { IsDpapiProtected = false }, ct);
        var afterNonDpapiUpsert = await repo.GetBlobMetadataAsync(blobB.Sha256, ct);
        Assert.NotNull(afterNonDpapiUpsert);
        Assert.True(afterNonDpapiUpsert.IsDpapiProtected);
        Assert.Equal(2, afterNonDpapiUpsert.RefCount);
    }

    [Fact]
    public async Task SaveSnapshot_DeduplicatesIdenticalBlobsAndIncrementsRefCount()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-dedup"));
        var blobStore = new BlobStore(paths);
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);

        var payload = "hello-config"u8.ToArray();
        var blob1 = await blobStore.PutAsync(payload, ct: ct);
        var blob2 = await blobStore.PutAsync(payload, ct: ct);
        Assert.Equal(blob1.Sha256, blob2.Sha256);

        var testMachine = CreateMachine("mach-dedup");
        await repo.UpsertMachineAsync(testMachine, ct);

        var t0 = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
        var snap1 = new SnapshotRecord
        {
            SnapshotId = "snap-001",
            MachineId = testMachine.MachineId,
            Kind = SnapshotKind.Manual,
            Label = "first",
            CreatedUtc = t0,
            TotalRawBytes = payload.Length,
            TotalStoredBytes = blob1.CompressedSizeBytes
        };
        var snap2 = new SnapshotRecord
        {
            SnapshotId = "snap-002",
            MachineId = testMachine.MachineId,
            Kind = SnapshotKind.Manual,
            Label = "second",
            ParentSnapshotId = "snap-001",
            CreatedUtc = t0.AddMinutes(1),
            TotalRawBytes = payload.Length,
            TotalStoredBytes = blob1.CompressedSizeBytes
        };
        var adapter1 = new SnapshotAdapterRecord
        {
            SnapshotId = snap1.SnapshotId,
            AdapterId = "obs-studio",
            AdapterVersion = "1.0.0",
            Channel = "win32",
            Status = AdapterCaptureStatus.Captured
        };
        var adapter2 = adapter1 with { SnapshotId = snap2.SnapshotId };
        var entryWithBlob1 = new SnapshotEntryRecord
        {
            SnapshotId = snap1.SnapshotId,
            AdapterId = "obs-studio",
            ItemId = "global-ini",
            LogicalPath = "{{APPDATA}}/obs-studio/global.ini",
            EntryKind = EntryKind.File,
            RawSha256 = blob1.Sha256,
            NormalizedSha256 = blob1.Sha256,
            RawSizeBytes = payload.Length
        };

        await repo.SaveSnapshotAsync(snap1, [adapter1], [entryWithBlob1], [], ct);
        await repo.SaveSnapshotAsync(snap2, [adapter2], [entryWithBlob1], [], ct);

        var blobMeta = await repo.GetBlobMetadataAsync(blob1.Sha256, ct);
        Assert.NotNull(blobMeta);
        Assert.Equal(2, blobMeta.RefCount);
        Assert.Equal(blob1.CompressedSizeBytes, blobMeta.CompressedSizeBytes);
        Assert.Equal(payload.Length, blobMeta.RawSizeBytes);
        Assert.Equal("brotli", blobMeta.Compression);
        Assert.False(blobMeta.IsDpapiProtected);
        Assert.True(await blobStore.VerifyIntegrityAsync(blob1.Sha256, ct));
    }

    [Fact]
    public async Task SaveSnapshot_SingleSnapshotWithDuplicateBlobEntries_CountsEachEntryReference()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-dup-entries"));
        var blobStore = new BlobStore(paths);
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);

        var payload = "shared-across-two-items"u8.ToArray();
        var blob = await blobStore.PutAsync(payload, ct: ct);

        var machine = CreateMachine("mach-dup-entries");
        await repo.UpsertMachineAsync(machine, ct);

        var snapshot = new SnapshotRecord
        {
            SnapshotId = "snap-dup-entries",
            MachineId = machine.MachineId,
            Kind = SnapshotKind.Manual,
            CreatedUtc = DateTimeOffset.UtcNow,
            TotalRawBytes = payload.Length * 2,
            TotalStoredBytes = blob.CompressedSizeBytes
        };

        var entry1 = new SnapshotEntryRecord
        {
            SnapshotId = snapshot.SnapshotId,
            AdapterId = "app-a",
            ItemId = "cfg-1",
            LogicalPath = "{{APPDATA}}/a.json",
            EntryKind = EntryKind.File,
            RawSha256 = blob.Sha256,
            NormalizedSha256 = blob.Sha256,
            RawSizeBytes = payload.Length
        };
        var entry2 = entry1 with
        {
            AdapterId = "app-b",
            ItemId = "cfg-2",
            LogicalPath = "{{APPDATA}}/b.json"
        };

        await repo.SaveSnapshotAsync(snapshot, [], [entry1, entry2], [], ct);

        var blobMeta = await repo.GetBlobMetadataAsync(blob.Sha256, ct);
        Assert.NotNull(blobMeta);
        Assert.Equal(2, blobMeta.RefCount);
    }

    [Fact]
    public async Task GetSnapshotAsync_ReturnsCompleteBundleWithJsonColumnsAndVolumes()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-bundle"));
        var blobStore = new BlobStore(paths);
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);

        var machine = CreateMachine("mach-bundle") with { IsOfflineSource = true };
        var created = new DateTimeOffset(2026, 12, 1, 9, 30, 0, TimeSpan.Zero);
        var profile = new ProfileRecord
        {
            ProfileId = "prof-dev",
            Name = "AI Developer",
            Description = "Dev setup",
            CreatedUtc = created,
            UpdatedUtc = created
        };
        await repo.UpsertMachineAsync(machine, ct);
        await repo.UpsertProfileAsync(profile, ["vscode"], ct);

        var payload = """{"editor.fontSize":16,"apiToken":"[SCRUBBED_BY_APPCAPSULE]"}"""u8.ToArray();
        var blob = await blobStore.PutAsync(payload, ct: ct);

        var snapshot = new SnapshotRecord
        {
            SnapshotId = "snap-bundle-01",
            ProfileId = profile.ProfileId,
            MachineId = machine.MachineId,
            Kind = SnapshotKind.Rescue,
            Label = "rescue-drive-d",
            Pinned = true,
            SourceRoot = @"D:\Users\Waqas",
            CreatedUtc = created,
            TotalRawBytes = payload.Length,
            TotalStoredBytes = blob.CompressedSizeBytes
        };

        var adapter = new SnapshotAdapterRecord
        {
            SnapshotId = snapshot.SnapshotId,
            AdapterId = "vscode",
            AdapterVersion = "1.2.0",
            Channel = "win32",
            AppVersion = "1.96.0",
            Status = AdapterCaptureStatus.Partial,
            Warnings = ["Skipped large extension cache"],
            Checklist = ["Re-authenticate GitHub Copilot"]
        };

        var entry = new SnapshotEntryRecord
        {
            SnapshotId = snapshot.SnapshotId,
            AdapterId = "vscode",
            ItemId = "settings",
            LogicalPath = "{{APPDATA}}/Code/User/settings.json",
            EntryKind = EntryKind.File,
            RawSha256 = blob.Sha256,
            NormalizedSha256 = new string('a', 64),
            RawSizeBytes = payload.Length,
            ContainsSecretsScrubbed = true,
            ModifiedUtc = created.AddMinutes(-5)
        };

        var volume = new VolumeAliasRecord
        {
            Alias = "Media",
            VolumeLabel = "WorkMedia",
            VolumeSerial = "ABCD-1234",
            LastDriveLetter = "E:"
        };

        await repo.SaveSnapshotAsync(snapshot, [adapter], [entry], [volume], ct);

        Assert.Null(await repo.GetSnapshotAsync("does-not-exist", ct));

        var bundle = await repo.GetSnapshotAsync(snapshot.SnapshotId, ct);
        Assert.NotNull(bundle);
        Assert.Equal(snapshot, bundle.Snapshot);
        Assert.Equal(machine, bundle.Machine);

        var loadedAdapter = Assert.Single(bundle.Adapters);
        Assert.Equal("vscode", loadedAdapter.AdapterId);
        Assert.Equal("1.96.0", loadedAdapter.AppVersion);
        Assert.Equal(AdapterCaptureStatus.Partial, loadedAdapter.Status);
        Assert.Equal(["Skipped large extension cache"], loadedAdapter.Warnings);
        Assert.Equal(["Re-authenticate GitHub Copilot"], loadedAdapter.Checklist);

        var loadedEntry = Assert.Single(bundle.Entries);
        Assert.True(loadedEntry.EntryId > 0);
        Assert.Equal(snapshot.SnapshotId, loadedEntry.SnapshotId);
        Assert.Equal(EntryKind.File, loadedEntry.EntryKind);
        Assert.Equal(blob.Sha256, loadedEntry.RawSha256);
        Assert.Equal(new string('a', 64), loadedEntry.NormalizedSha256);
        Assert.True(loadedEntry.ContainsSecretsScrubbed);
        Assert.Equal(created.AddMinutes(-5), loadedEntry.ModifiedUtc);

        var loadedVolume = Assert.Single(bundle.Volumes);
        Assert.Equal(volume, loadedVolume);
    }

    [Fact]
    public async Task ListSnapshotsAndGetLatestUndoSnapshot_FilterAndOrderCorrectly()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-list"));
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);

        var machine = CreateMachine("mach-list");
        await repo.UpsertMachineAsync(machine, ct);

        var baseTime = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
        await repo.UpsertProfileAsync(
            new ProfileRecord
            {
                ProfileId = "p1",
                Name = "P1",
                CreatedUtc = baseTime,
                UpdatedUtc = baseTime
            },
            [],
            ct);
        await repo.UpsertProfileAsync(
            new ProfileRecord
            {
                ProfileId = "p2",
                Name = "P2",
                CreatedUtc = baseTime,
                UpdatedUtc = baseTime
            },
            [],
            ct);

        Assert.Null(await repo.GetLatestUndoSnapshotAsync(ct));

        await repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = "s-manual",
                ProfileId = "p1",
                MachineId = machine.MachineId,
                Kind = SnapshotKind.Manual,
                CreatedUtc = baseTime
            },
            [],
            [],
            [],
            ct);
        await repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = "s-undo-1",
                ProfileId = "p1",
                MachineId = machine.MachineId,
                Kind = SnapshotKind.PreRestoreUndo,
                CreatedUtc = baseTime.AddMinutes(1)
            },
            [],
            [],
            [],
            ct);
        await repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = "s-undo-2",
                ProfileId = "p2",
                MachineId = machine.MachineId,
                Kind = SnapshotKind.PreRestoreUndo,
                CreatedUtc = baseTime.AddMinutes(2)
            },
            [],
            [],
            [],
            ct);
        await repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = "s-sched",
                ProfileId = "p1",
                MachineId = machine.MachineId,
                Kind = SnapshotKind.Scheduled,
                CreatedUtc = baseTime.AddMinutes(3)
            },
            [],
            [],
            [],
            ct);

        var all = await repo.ListSnapshotsAsync(ct: ct);
        Assert.Equal(["s-sched", "s-undo-2", "s-undo-1", "s-manual"], all.Select(static s => s.SnapshotId).ToArray());

        var p1Only = await repo.ListSnapshotsAsync(profileId: "p1", ct: ct);
        Assert.Equal(["s-sched", "s-undo-1", "s-manual"], p1Only.Select(static s => s.SnapshotId).ToArray());

        var undoOnly = await repo.ListSnapshotsAsync(kind: SnapshotKind.PreRestoreUndo, ct: ct);
        Assert.Equal(["s-undo-2", "s-undo-1"], undoOnly.Select(static s => s.SnapshotId).ToArray());

        var p1Undo = await repo.ListSnapshotsAsync(profileId: "p1", kind: SnapshotKind.PreRestoreUndo, ct: ct);
        Assert.Equal(["s-undo-1"], p1Undo.Select(static s => s.SnapshotId).ToArray());

        var latestUndo = await repo.GetLatestUndoSnapshotAsync(ct);
        Assert.NotNull(latestUndo);
        Assert.Equal("s-undo-2", latestUndo.SnapshotId);
    }

    [Fact]
    public async Task SaveSnapshotAsync_ForeignKeyFailure_RollsBackTransactionCleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-rollback"));
        var blobStore = new BlobStore(paths);
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);

        var blob = await blobStore.PutAsync("tx-rollback-payload"u8.ToArray(), ct: ct);

        var badSnapshot = new SnapshotRecord
        {
            SnapshotId = "snap-bad-fk",
            MachineId = "missing-machine",
            Kind = SnapshotKind.Manual,
            CreatedUtc = DateTimeOffset.UtcNow
        };
        var entry = new SnapshotEntryRecord
        {
            SnapshotId = badSnapshot.SnapshotId,
            AdapterId = "git",
            ItemId = "gitconfig",
            LogicalPath = "{{USERPROFILE}}/.gitconfig",
            EntryKind = EntryKind.File,
            RawSha256 = blob.Sha256,
            NormalizedSha256 = blob.Sha256,
            RawSizeBytes = blob.RawSizeBytes
        };

        await Assert.ThrowsAsync<SqliteException>(() =>
            repo.SaveSnapshotAsync(badSnapshot, [], [entry], [], ct));

        Assert.Null(await repo.GetSnapshotAsync(badSnapshot.SnapshotId, ct));
        Assert.Null(await repo.GetBlobMetadataAsync(blob.Sha256, ct));
    }

    private static async Task<HashSet<string>> ReadColumnNamesAsync(
        SqliteConnection conn,
        string tableName,
        CancellationToken ct)
    {
        var columns = new HashSet<string>(StringComparer.Ordinal);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info({tableName});";
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            columns.Add(reader.GetString(1));
        }

        return columns;
    }

    private static MachineRecord CreateMachine(string machineId) => new()
    {
        MachineId = machineId,
        Hostname = "WORKSTATION",
        WindowsVersion = "10.0.26300.9974",
        Username = "Waqas",
        IsOfflineSource = false,
        FirstSeenUtc = new DateTimeOffset(2026, 12, 1, 7, 0, 0, TimeSpan.Zero)
    };
}

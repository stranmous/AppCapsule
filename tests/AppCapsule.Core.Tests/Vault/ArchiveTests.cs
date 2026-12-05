using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Core.Tests.Vault;

public sealed class ArchiveTests : IDisposable
{
    private readonly string _tempRoot;

    public ArchiveTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"AppCapsule_ArchiveTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task EncryptAndDecryptStream_WithDefaultArgon2idParameters_MatchesSpecHeaderAndRoundTrips()
    {
        var ct = TestContext.Current.CancellationToken;
        var plaintext = Encoding.UTF8.GetBytes("AppCapsule APPCAP01 default Argon2id verification payload.");

        using var creds = ArchiveCredentials.FromPassword("correct-horse-battery-staple!");
        var options = new ArchiveEncryptionOptions { Credentials = creds };

        using var input = new MemoryStream(plaintext);
        using var encrypted = new MemoryStream();
        var writtenHeader = await ArchiveEnvelopeCrypto.EncryptStreamAsync(input, encrypted, options, ct);

        var wire = encrypted.ToArray();
        Assert.True(wire.Length >= ArchiveEnvelopeHeader.HeaderSizeBytes + 4 + plaintext.Length + 16 + 4 + 16);
        Assert.Equal("APPCAP01", Encoding.ASCII.GetString(wire, 0, 8));
        Assert.Equal((ushort)1, BinaryPrimitives.ReadUInt16LittleEndian(wire.AsSpan(8, 2)));
        Assert.Equal((byte)1, wire[10]);
        Assert.Equal(65_536u, BinaryPrimitives.ReadUInt32LittleEndian(wire.AsSpan(11, 4)));
        Assert.Equal(3u, BinaryPrimitives.ReadUInt32LittleEndian(wire.AsSpan(15, 4)));
        Assert.Equal((byte)4, wire[19]);
        Assert.Equal(ArchiveEnvelopeHeader.SaltSizeBytes, writtenHeader.Salt.Length);
        Assert.Equal(ArchiveEnvelopeHeader.BaseNonceSizeBytes, writtenHeader.BaseNonce.Length);

        encrypted.Position = 0;
        Assert.True(await ArchiveEnvelopeCrypto.IsEncryptedStreamAsync(encrypted, ct));
        Assert.Equal(0, encrypted.Position);

        using var decrypted = new MemoryStream();
        var parsedHeader = await ArchiveEnvelopeCrypto.DecryptStreamAsync(encrypted, decrypted, creds, ct);

        Assert.Equal(ArchiveCipherSuite.Argon2idAes256Gcm64K, parsedHeader.CipherSuite);
        Assert.Equal(65_536u, parsedHeader.MemoryKiB);
        Assert.Equal(3u, parsedHeader.Iterations);
        Assert.Equal((byte)4, parsedHeader.Parallelism);
        Assert.Equal(plaintext, decrypted.ToArray());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(65_536)]
    [InlineData(65_537)]
    [InlineData(200_000)]
    public async Task EncryptAndDecryptStream_WithKeyfileSuite_HandlesEmptyExactAndMultiChunkBoundaries(int payloadSize)
    {
        var ct = TestContext.Current.CancellationToken;
        var plaintext = RandomNumberGenerator.GetBytes(payloadSize);
        var keyfilePath = Path.Combine(_tempRoot, $"keyfile-{payloadSize}.bin");
        await File.WriteAllBytesAsync(keyfilePath, RandomNumberGenerator.GetBytes(64), ct);

        using var creds = ArchiveCredentials.FromKeyfilePath(keyfilePath);
        var options = new ArchiveEncryptionOptions { Credentials = creds };

        using var input = new MemoryStream(plaintext);
        using var encrypted = new MemoryStream();
        var header = await ArchiveEnvelopeCrypto.EncryptStreamAsync(input, encrypted, options, ct);

        Assert.Equal(ArchiveCipherSuite.HkdfSha256Aes256Gcm64K, header.CipherSuite);
        Assert.Equal(0u, header.MemoryKiB);
        Assert.Equal(0u, header.Iterations);
        Assert.Equal((byte)0, header.Parallelism);

        encrypted.Position = 0;
        using var decrypted = new MemoryStream();
        await ArchiveEnvelopeCrypto.DecryptStreamAsync(encrypted, decrypted, creds, ct);

        Assert.Equal(plaintext, decrypted.ToArray());
    }

    [Fact]
    public async Task DecryptStream_WrongPasswordOrKeyfileOrSuiteMismatch_FailsAuthentication()
    {
        var ct = TestContext.Current.CancellationToken;
        var plaintext = Encoding.UTF8.GetBytes("Sensitive settings payload.");

        using var rightPassword = ArchiveCredentials.FromPassword("alpha-secret");
        using var wrongPassword = ArchiveCredentials.FromPassword("beta-secret");
        using var keyfileCreds = ArchiveCredentials.FromKeyfileBytes(RandomNumberGenerator.GetBytes(32));

        var fastOptions = new ArchiveEncryptionOptions
        {
            Credentials = rightPassword,
            Argon2MemoryKiB = 1024,
            Argon2Iterations = 1,
            Argon2Parallelism = 1
        };

        using var encrypted = new MemoryStream();
        await ArchiveEnvelopeCrypto.EncryptStreamAsync(new MemoryStream(plaintext), encrypted, fastOptions, ct);

        encrypted.Position = 0;
        await Assert.ThrowsAsync<AuthenticationTagMismatchException>(() =>
            ArchiveEnvelopeCrypto.DecryptStreamAsync(encrypted, new MemoryStream(), wrongPassword, ct));

        encrypted.Position = 0;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ArchiveEnvelopeCrypto.DecryptStreamAsync(encrypted, new MemoryStream(), keyfileCreds, ct));
    }

    [Fact]
    public async Task DecryptStream_DetectsHeaderTamperingCiphertextBitFlipReorderingTruncationAndTrailingBytes()
    {
        var ct = TestContext.Current.CancellationToken;
        // 150 KiB produces 3 data chunks (64 KiB, 64 KiB, 22 KiB) + 1 EOF sentinel frame.
        var plaintext = RandomNumberGenerator.GetBytes(150_000);
        using var creds = ArchiveCredentials.FromKeyfileBytes(RandomNumberGenerator.GetBytes(32));
        var options = new ArchiveEncryptionOptions { Credentials = creds };

        using var encrypted = new MemoryStream();
        await ArchiveEnvelopeCrypto.EncryptStreamAsync(new MemoryStream(plaintext), encrypted, options, ct);
        var originalWire = encrypted.ToArray();

        // 1. Tamper header (flip 1 bit in Salt at offset 20)
        var tamperedHeader = (byte[])originalWire.Clone();
        tamperedHeader[20] ^= 0x01;
        await Assert.ThrowsAsync<AuthenticationTagMismatchException>(() =>
            ArchiveEnvelopeCrypto.DecryptStreamAsync(new MemoryStream(tamperedHeader), new MemoryStream(), creds, ct));

        // 2. Tamper ciphertext byte inside chunk 0
        var tamperedCipher = (byte[])originalWire.Clone();
        tamperedCipher[ArchiveEnvelopeHeader.HeaderSizeBytes + 4 + 100] ^= 0x80;
        await Assert.ThrowsAsync<AuthenticationTagMismatchException>(() =>
            ArchiveEnvelopeCrypto.DecryptStreamAsync(new MemoryStream(tamperedCipher), new MemoryStream(), creds, ct));

        // 3. Reorder chunk 0 and chunk 1 (both are 65536 bytes + 4 length + 16 tag = 65556 bytes)
        var reordered = (byte[])originalWire.Clone();
        const int fullFrameSize = 4 + ArchiveEnvelopeCrypto.ChunkPlaintextSizeBytes + ArchiveEnvelopeCrypto.GcmTagSizeBytes;
        var chunk0Offset = ArchiveEnvelopeHeader.HeaderSizeBytes;
        var chunk1Offset = chunk0Offset + fullFrameSize;
        var chunk0Copy = reordered[chunk0Offset..(chunk0Offset + fullFrameSize)];
        Buffer.BlockCopy(reordered, chunk1Offset, reordered, chunk0Offset, fullFrameSize);
        Buffer.BlockCopy(chunk0Copy, 0, reordered, chunk1Offset, fullFrameSize);
        await Assert.ThrowsAsync<AuthenticationTagMismatchException>(() =>
            ArchiveEnvelopeCrypto.DecryptStreamAsync(new MemoryStream(reordered), new MemoryStream(), creds, ct));

        // 4. Truncation attack: strip the 20-byte EOF sentinel frame (4-byte 0xFFFFFFFF + 16-byte tag)
        var truncated = originalWire[..^20];
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            ArchiveEnvelopeCrypto.DecryptStreamAsync(new MemoryStream(truncated), new MemoryStream(), creds, ct));

        // 5. Trailing garbage after EOF sentinel
        var withTrailing = new byte[originalWire.Length + 1];
        Buffer.BlockCopy(originalWire, 0, withTrailing, 0, originalWire.Length);
        withTrailing[^1] = 0x42;
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            ArchiveEnvelopeCrypto.DecryptStreamAsync(new MemoryStream(withTrailing), new MemoryStream(), creds, ct));
    }

    [Fact]
    public async Task ExportAndImport_UnencryptedCapsule_PreservesSpecZipLayoutAndImportsIntoFreshVault()
    {
        var ct = TestContext.Current.CancellationToken;
        var (sourceRepo, sourceBlobs, bundle) = await SeedVaultWithSampleSnapshotAsync("src-plain", includeDpapiKey: false, ct);

        var service = new CapsuleArchiveService();
        var archivePath = Path.Combine(_tempRoot, "workstation-plain.capsule");

        var exportResult = await service.ExportAsync(bundle, sourceRepo, sourceBlobs, archivePath, options: null, ct);

        Assert.False(exportResult.IsEncrypted);
        Assert.Null(exportResult.CipherSuite);
        Assert.Equal(3, exportResult.EntryCount);
        Assert.Equal(0, exportResult.IncludedPrivateKeyCount);
        Assert.True(exportResult.HasWingetConfig);
        Assert.True(exportResult.HasDevToolsInventory);

        // Verify standard ZIP layout matches Spec §6
        using (var zip = ZipFile.OpenRead(archivePath))
        {
            Assert.NotNull(zip.GetEntry("capsule.manifest.json"));
            Assert.NotNull(zip.GetEntry("winget/config.winget"));
            Assert.NotNull(zip.GetEntry("packages/dev-tools.json"));
            Assert.Contains(zip.Entries, e => e.FullName.StartsWith("payload/vscode/settings/", StringComparison.Ordinal));
        }

        // Import into a clean target vault
        var (targetRepo, targetBlobs) = await CreateEmptyVaultAsync("dst-plain", ct);
        var importResult = await service.ImportToVaultAsync(archivePath, targetRepo, targetBlobs, ct: ct);

        Assert.False(importResult.IsEncrypted);
        Assert.Equal(bundle.Snapshot.SnapshotId, importResult.SnapshotId);
        Assert.Equal(3, importResult.ImportedEntryCount);
        Assert.Equal(0, importResult.ImportedPrivateKeyCount);

        var imported = await targetRepo.GetSnapshotAsync(bundle.Snapshot.SnapshotId, ct);
        Assert.NotNull(imported);
        Assert.Equal(bundle.Machine!.Hostname, imported.Machine!.Hostname);
        Assert.Equal(bundle.Adapters.Count, imported.Adapters.Count);
        Assert.Equal(bundle.Entries.Count, imported.Entries.Count);
        Assert.Equal(bundle.Volumes.Count, imported.Volumes.Count);

        foreach (var entry in imported.Entries)
        {
            var sourceBytes = await sourceBlobs.GetAsync(entry.RawSha256, ct);
            var targetBytes = await targetBlobs.GetAsync(entry.RawSha256, ct);
            Assert.Equal(sourceBytes, targetBytes);
        }
    }

    [Fact]
    public async Task ExportAndImport_EncryptedCapsuleWithPrivateKeys_EnforcesDpapiFailClosedRules()
    {
        var ct = TestContext.Current.CancellationToken;
        var protector = new ReversibleTestBlobProtector();
        var (sourceRepo, sourceBlobs, bundle) = await SeedVaultWithSampleSnapshotAsync("src-dpapi", includeDpapiKey: true, ct, protector);
        var (plainRepo, plainBlobs, plainBundle) = await SeedVaultWithSampleSnapshotAsync("src-no-keys", includeDpapiKey: false, ct);

        var service = new CapsuleArchiveService();
        using var creds = ArchiveCredentials.FromKeyfileBytes(RandomNumberGenerator.GetBytes(32));
        var encryption = new ArchiveEncryptionOptions { Credentials = creds };

        // 1. Fail closed: DPAPI-protected snapshot cannot export unencrypted
        await Assert.ThrowsAsync<CapsuleArchiveSecurityException>(() =>
            service.ExportAsync(bundle, sourceRepo, sourceBlobs, Path.Combine(_tempRoot, "fail-unencrypted.capsule"), options: null, ct));

        // 2. Fail closed: --include-private-keys without encryption rejected
        await Assert.ThrowsAsync<CapsuleArchiveSecurityException>(() =>
            service.ExportAsync(
                bundle,
                sourceRepo,
                sourceBlobs,
                Path.Combine(_tempRoot, "fail-no-encrypt.capsule"),
                new CapsuleExportOptions { IncludePrivateKeys = true, BlobProtector = protector },
                ct));

        // 3. Fail fast: --include-private-keys on snapshot without private keys rejected
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.ExportAsync(
                plainBundle,
                plainRepo,
                plainBlobs,
                Path.Combine(_tempRoot, "fail-no-keys.capsule"),
                new CapsuleExportOptions { Encryption = encryption, IncludePrivateKeys = true, BlobProtector = protector },
                ct));

        // 4. Fail closed: DPAPI snapshot encrypted without IncludePrivateKeys / BlobProtector rejected
        await Assert.ThrowsAsync<CapsuleArchiveSecurityException>(() =>
            service.ExportAsync(
                bundle,
                sourceRepo,
                sourceBlobs,
                Path.Combine(_tempRoot, "fail-no-optin.capsule"),
                new CapsuleExportOptions { Encryption = encryption, IncludePrivateKeys = false },
                ct));

        await Assert.ThrowsAsync<CapsuleArchiveSecurityException>(() =>
            service.ExportAsync(
                bundle,
                sourceRepo,
                sourceBlobs,
                Path.Combine(_tempRoot, "fail-no-protector.capsule"),
                new CapsuleExportOptions { Encryption = encryption, IncludePrivateKeys = true, BlobProtector = null },
                ct));

        // 5. Authorized encrypted export with IncludePrivateKeys + IVaultBlobProtector succeeds
        var encryptedPath = Path.Combine(_tempRoot, "workstation-encrypted.capsule");
        var exportResult = await service.ExportAsync(
            bundle,
            sourceRepo,
            sourceBlobs,
            encryptedPath,
            new CapsuleExportOptions
            {
                Encryption = encryption,
                IncludePrivateKeys = true,
                BlobProtector = protector
            },
            ct);

        Assert.True(exportResult.IsEncrypted);
        Assert.Equal(ArchiveCipherSuite.HkdfSha256Aes256Gcm64K, exportResult.CipherSuite);
        Assert.Equal(1, exportResult.IncludedPrivateKeyCount);

        // Verify raw file starts with APPCAP01 and cannot be opened as plain ZIP
        var prefix = new byte[8];
        await using (var fs = File.OpenRead(encryptedPath))
        {
            await fs.ReadExactlyAsync(prefix, ct);
        }

        Assert.True(ArchiveEnvelopeCrypto.HasAppCap01Magic(prefix));

        // Reading manifest without credentials fails
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.ReadManifestAsync(encryptedPath, credentials: null, ct));

        var (manifest, isEncrypted) = await service.ReadManifestAsync(encryptedPath, creds, ct);
        Assert.True(isEncrypted);
        Assert.True(manifest.IncludesPrivateKeys);
        Assert.Single(manifest.Entries, static e => e.IsPrivateKey);

        // Importing archive with private keys without protector fails closed
        var (targetRepo, targetBlobs) = await CreateEmptyVaultAsync("dst-dpapi", ct);
        await Assert.ThrowsAsync<CapsuleArchiveSecurityException>(() =>
            service.ImportToVaultAsync(encryptedPath, targetRepo, targetBlobs, creds, blobProtector: null, ct));

        // Importing with credentials + protector re-wraps private key blob at rest
        var importResult = await service.ImportToVaultAsync(encryptedPath, targetRepo, targetBlobs, creds, protector, ct);
        Assert.True(importResult.IsEncrypted);
        Assert.Equal(1, importResult.ImportedPrivateKeyCount);

        var privateKeyEntry = Assert.Single(manifest.Entries, static e => e.IsPrivateKey);
        var importedBlobMeta = await targetRepo.GetBlobMetadataAsync(privateKeyEntry.RawSha256, ct);
        Assert.NotNull(importedBlobMeta);
        Assert.True(importedBlobMeta.IsDpapiProtected);
    }

    [Fact]
    public async Task ImportToVault_TamperedPayloadInUnencryptedZip_FailsSha256Verification()
    {
        var ct = TestContext.Current.CancellationToken;
        var (sourceRepo, sourceBlobs, bundle) = await SeedVaultWithSampleSnapshotAsync("src-tamper", includeDpapiKey: false, ct);

        var service = new CapsuleArchiveService();
        var archivePath = Path.Combine(_tempRoot, "tampered.capsule");
        await service.ExportAsync(bundle, sourceRepo, sourceBlobs, archivePath, options: null, ct);

        // Corrupt winget/config.winget inside the ZIP without updating capsule.manifest.json
        using (var zip = ZipFile.Open(archivePath, ZipArchiveMode.Update))
        {
            var entry = zip.GetEntry("winget/config.winget")!;
            entry.Delete();
            var replacement = zip.CreateEntry("winget/config.winget");
            await using var writer = new StreamWriter(replacement.Open(), Encoding.UTF8);
            await writer.WriteAsync("corrupted: true\n");
        }

        var (targetRepo, targetBlobs) = await CreateEmptyVaultAsync("dst-tamper", ct);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            service.ImportToVaultAsync(archivePath, targetRepo, targetBlobs, ct: ct));
    }

    [Fact]
    public async Task ImportToVault_SnapshotWithForeignProfileAndParentIds_ImportsCleanlyIntoFreshVault()
    {
        var ct = TestContext.Current.CancellationToken;
        var (sourceRepo, sourceBlobs) = await CreateEmptyVaultAsync("src-fk", ct);

        var machine = new MachineRecord
        {
            MachineId = "machine-fk-01",
            Hostname = "WORKSTATION-FK",
            WindowsVersion = "10.0.26300.9974",
            Username = "alice",
            IsOfflineSource = false,
            FirstSeenUtc = DateTimeOffset.UtcNow
        };
        await sourceRepo.UpsertMachineAsync(machine, ct);

        var profile = new ProfileRecord
        {
            ProfileId = "profile-fk-01",
            Name = "Workstation Profile",
            Description = "Foreign profile",
            CreatedUtc = DateTimeOffset.UtcNow,
            UpdatedUtc = DateTimeOffset.UtcNow
        };
        await sourceRepo.UpsertProfileAsync(profile, ["vscode"], ct);

        var payloadBlob = await sourceBlobs.PutAsync(Encoding.UTF8.GetBytes("{\"fontSize\":15}\n"), isDpapiProtected: false, ct);

        var parentSnapshot = new SnapshotRecord
        {
            SnapshotId = "snap-parent-01",
            ProfileId = profile.ProfileId,
            MachineId = machine.MachineId,
            Kind = SnapshotKind.Manual,
            Label = "Parent",
            Pinned = false,
            CreatedUtc = DateTimeOffset.UtcNow.AddMinutes(-5),
            TotalRawBytes = payloadBlob.RawSizeBytes,
            TotalStoredBytes = payloadBlob.CompressedSizeBytes
        };

        var parentEntry = new SnapshotEntryRecord
        {
            SnapshotId = parentSnapshot.SnapshotId,
            AdapterId = "vscode",
            ItemId = "settings",
            LogicalPath = "{{APPDATA}}/Code/User/settings.json",
            EntryKind = EntryKind.File,
            RawSha256 = payloadBlob.Sha256,
            NormalizedSha256 = payloadBlob.Sha256,
            RawSizeBytes = payloadBlob.RawSizeBytes
        };

        await sourceRepo.SaveSnapshotAsync(
            parentSnapshot,
            [new SnapshotAdapterRecord
            {
                SnapshotId = parentSnapshot.SnapshotId,
                AdapterId = "vscode",
                AdapterVersion = "1.0.0",
                Channel = "win32",
                Status = AdapterCaptureStatus.Captured
            }],
            [parentEntry],
            [],
            [payloadBlob],
            ct);

        var childSnapshot = new SnapshotRecord
        {
            SnapshotId = "snap-child-02",
            ProfileId = profile.ProfileId,
            MachineId = machine.MachineId,
            Kind = SnapshotKind.Manual,
            Label = "Child",
            Pinned = false,
            ParentSnapshotId = parentSnapshot.SnapshotId,
            CreatedUtc = DateTimeOffset.UtcNow,
            TotalRawBytes = payloadBlob.RawSizeBytes,
            TotalStoredBytes = payloadBlob.CompressedSizeBytes
        };

        var childEntry = parentEntry with { SnapshotId = childSnapshot.SnapshotId };

        await sourceRepo.SaveSnapshotAsync(
            childSnapshot,
            [new SnapshotAdapterRecord
            {
                SnapshotId = childSnapshot.SnapshotId,
                AdapterId = "vscode",
                AdapterVersion = "1.0.0",
                Channel = "win32",
                Status = AdapterCaptureStatus.Captured
            }],
            [childEntry],
            [],
            [payloadBlob],
            ct);

        var childBundle = await sourceRepo.GetSnapshotAsync(childSnapshot.SnapshotId, ct);
        Assert.NotNull(childBundle);

        var service = new CapsuleArchiveService();
        var archivePath = Path.Combine(_tempRoot, "foreign-fk.capsule");
        await service.ExportAsync(childBundle, sourceRepo, sourceBlobs, archivePath, options: null, ct);

        var (targetRepo, targetBlobs) = await CreateEmptyVaultAsync("dst-fk", ct);
        var importResult = await service.ImportToVaultAsync(archivePath, targetRepo, targetBlobs, ct: ct);

        Assert.Equal(childSnapshot.SnapshotId, importResult.SnapshotId);
        Assert.Equal(1, importResult.ImportedEntryCount);

        var importedBundle = await targetRepo.GetSnapshotAsync(childSnapshot.SnapshotId, ct);
        Assert.NotNull(importedBundle);
        Assert.Null(importedBundle.Snapshot.ProfileId);
        Assert.Null(importedBundle.Snapshot.ParentSnapshotId);
    }

    private async Task<(VaultRepository Repo, BlobStore Blobs)> CreateEmptyVaultAsync(string name, CancellationToken ct)
    {
        var paths = new VaultPaths(Path.Combine(_tempRoot, name));
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);
        return (repo, new BlobStore(paths));
    }

    private async Task<(VaultRepository Repo, BlobStore Blobs, SnapshotBundle Bundle)> SeedVaultWithSampleSnapshotAsync(
        string name,
        bool includeDpapiKey,
        CancellationToken ct,
        IVaultBlobProtector? protector = null)
    {
        var (repo, blobs) = await CreateEmptyVaultAsync(name, ct);

        var machine = new MachineRecord
        {
            MachineId = "machine-test-01",
            Hostname = "WORKSTATION-01",
            WindowsVersion = "10.0.26300.9974",
            Username = "alice",
            IsOfflineSource = false,
            FirstSeenUtc = DateTimeOffset.UtcNow
        };
        await repo.UpsertMachineAsync(machine, ct);

        var vscodeBytes = Encoding.UTF8.GetBytes("{\"editor.fontSize\":14}\n");
        var wingetBytes = Encoding.UTF8.GetBytes("$schema: https://aka.ms/dsc/schemas/v3/bundled/config/document.json\n");
        var devToolsBytes = Encoding.UTF8.GetBytes("{\"scoop\":[\"git\"]}\n");

        var b1 = await blobs.PutAsync(vscodeBytes, isDpapiProtected: false, ct);
        var b2 = await blobs.PutAsync(wingetBytes, isDpapiProtected: false, ct);
        var b3 = await blobs.PutAsync(devToolsBytes, isDpapiProtected: false, ct);

        var blobRecords = new List<BlobRecord> { b1, b2, b3 };
        var entries = new List<SnapshotEntryRecord>
        {
            new()
            {
                SnapshotId = "snap-20261203-01",
                AdapterId = "vscode",
                ItemId = "settings",
                LogicalPath = "{{APPDATA}}/Code/User/settings.json",
                EntryKind = EntryKind.File,
                RawSha256 = b1.Sha256,
                NormalizedSha256 = b1.Sha256,
                RawSizeBytes = b1.RawSizeBytes
            },
            new()
            {
                SnapshotId = "snap-20261203-01",
                AdapterId = "system-dev-packages",
                ItemId = "dev-inventory",
                LogicalPath = "winget/config.winget",
                EntryKind = EntryKind.CliInventory,
                RawSha256 = b2.Sha256,
                NormalizedSha256 = b2.Sha256,
                RawSizeBytes = b2.RawSizeBytes
            },
            new()
            {
                SnapshotId = "snap-20261203-01",
                AdapterId = "system-dev-packages",
                ItemId = "dev-inventory",
                LogicalPath = "packages/dev-tools.json",
                EntryKind = EntryKind.CliInventory,
                RawSha256 = b3.Sha256,
                NormalizedSha256 = b3.Sha256,
                RawSizeBytes = b3.RawSizeBytes
            }
        };

        if (includeDpapiKey)
        {
            var keyPlaintext = Encoding.UTF8.GetBytes("-----BEGIN OPENSSH PRIVATE KEY-----\ntest-key\n-----END OPENSSH PRIVATE KEY-----\n");
            var keySha = Convert.ToHexStringLower(SHA256.HashData(keyPlaintext));
            var protectedKey = (protector ?? new ReversibleTestBlobProtector()).Protect(keyPlaintext);

            var protectedPath = blobs.GetBlobPath(keySha);
            Directory.CreateDirectory(Path.GetDirectoryName(protectedPath)!);
            await using (var fs = File.Create(protectedPath))
            await using (var brotli = new BrotliStream(fs, CompressionLevel.Optimal))
            {
                await brotli.WriteAsync(protectedKey, ct);
            }

            var bKey = new BlobRecord
            {
                Sha256 = keySha,
                CompressedSizeBytes = new FileInfo(protectedPath).Length,
                RawSizeBytes = keyPlaintext.Length,
                Compression = "brotli",
                IsDpapiProtected = true,
                RefCount = 1,
                CreatedUtc = DateTimeOffset.UtcNow
            };
            blobRecords.Add(bKey);
            entries.Add(new SnapshotEntryRecord
            {
                SnapshotId = "snap-20261203-01",
                AdapterId = "system-ssh-safe",
                ItemId = "ssh-private-keys",
                LogicalPath = "{{USERPROFILE}}/.ssh/id_ed25519",
                EntryKind = EntryKind.File,
                RawSha256 = keySha,
                NormalizedSha256 = keySha,
                RawSizeBytes = keyPlaintext.Length
            });
        }

        var snapshot = new SnapshotRecord
        {
            SnapshotId = "snap-20261203-01",
            MachineId = machine.MachineId,
            Kind = SnapshotKind.Manual,
            Label = "M2-01 Archive Test",
            Pinned = false,
            CreatedUtc = DateTimeOffset.UtcNow,
            TotalRawBytes = entries.Sum(static e => e.RawSizeBytes),
            TotalStoredBytes = blobRecords.Sum(static b => b.CompressedSizeBytes)
        };

        var adapters = new List<SnapshotAdapterRecord>
        {
            new()
            {
                SnapshotId = snapshot.SnapshotId,
                AdapterId = "vscode",
                AdapterVersion = "1.0.0",
                Channel = "win32",
                AppVersion = "1.95.0",
                Status = AdapterCaptureStatus.Captured,
                Checklist = ["Sign in to VS Code Settings Sync if desired."]
            },
            new()
            {
                SnapshotId = snapshot.SnapshotId,
                AdapterId = "system-dev-packages",
                AdapterVersion = "1.0.0",
                Channel = "system",
                Status = AdapterCaptureStatus.Captured
            }
        };

        var volumes = new List<VolumeAliasRecord>
        {
            new()
            {
                Alias = "Media",
                VolumeLabel = "Media",
                VolumeSerial = "ABCD-1234",
                LastDriveLetter = "D:"
            }
        };

        await repo.SaveSnapshotAsync(snapshot, adapters, entries, volumes, blobRecords, ct);
        var hydrated = await repo.GetSnapshotAsync(snapshot.SnapshotId, ct);
        Assert.NotNull(hydrated);
        return (repo, blobs, hydrated);
    }

    private sealed class ReversibleTestBlobProtector : IVaultBlobProtector
    {
        private static readonly byte[] Prefix = "DPAPI_SIM:"u8.ToArray();

        public byte[] Protect(ReadOnlySpan<byte> plaintext)
        {
            var output = new byte[Prefix.Length + plaintext.Length];
            Prefix.CopyTo(output, 0);
            for (var i = 0; i < plaintext.Length; i++)
            {
                output[Prefix.Length + i] = (byte)(plaintext[i] ^ 0xA5);
            }

            return output;
        }

        public byte[] Unprotect(ReadOnlySpan<byte> protectedBytes)
        {
            if (protectedBytes.Length < Prefix.Length || !protectedBytes[..Prefix.Length].SequenceEqual(Prefix))
            {
                throw new CryptographicException("Invalid simulated DPAPI blob header.");
            }

            var output = new byte[protectedBytes.Length - Prefix.Length];
            for (var i = 0; i < output.Length; i++)
            {
                output[i] = (byte)(protectedBytes[Prefix.Length + i] ^ 0xA5);
            }

            return output;
        }
    }
}

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AppCapsule.Core.Vault.Archive;

/// <summary>
/// Packs vault snapshots into portable unencrypted ZIP or encrypted <c>APPCAP01</c> <c>.capsule</c> archives
/// and unpacks/imports them back into a vault with strict SHA-256 and DPAPI fail-closed verification.
/// </summary>
public sealed class CapsuleArchiveService
{
    public const string ManifestEntryName = "capsule.manifest.json";
    public const string WingetConfigEntryName = "winget/config.winget";
    public const string DevToolsEntryName = "packages/dev-tools.json";

    /// <summary>
    /// Exports a vault snapshot into a portable <c>.capsule</c> archive (unencrypted ZIP or encrypted <c>APPCAP01</c>).
    /// </summary>
    public async Task<CapsuleExportResult> ExportAsync(
        SnapshotBundle bundle,
        VaultRepository repository,
        BlobStore blobStore,
        string outputPath,
        CapsuleExportOptions? options = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(blobStore);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        ct.ThrowIfCancellationRequested();

        options ??= new CapsuleExportOptions();
        var isEncrypted = options.Encryption is not null;

        if (options.IncludePrivateKeys && !isEncrypted)
        {
            throw new CapsuleArchiveSecurityException(
                "Exporting with --include-private-keys requires --encrypt; unencrypted .capsule exports fail closed.");
        }

        // Inspect blob metadata upfront so DPAPI / private-key policy fails closed before writing any output.
        var entryBlobRecords = new Dictionary<string, BlobRecord?>(StringComparer.Ordinal);
        var dpapiEntryCount = 0;

        foreach (var entry in bundle.Entries)
        {
            var normalizedSha = VaultValueCodec.NormalizeAndValidateSha256(entry.RawSha256);
            if (!entryBlobRecords.TryGetValue(normalizedSha, out var blobMeta))
            {
                blobMeta = await repository.GetBlobMetadataAsync(normalizedSha, ct).ConfigureAwait(false);
                entryBlobRecords[normalizedSha] = blobMeta;
            }

            if (blobMeta is { IsDpapiProtected: true })
            {
                dpapiEntryCount++;
            }
        }

        if (dpapiEntryCount > 0 && !isEncrypted)
        {
            throw new CapsuleArchiveSecurityException(
                $"Snapshot '{bundle.Snapshot.SnapshotId}' contains {dpapiEntryCount} DPAPI-protected private key blob(s) and cannot be exported to an unencrypted .capsule archive.");
        }

        if (options.IncludePrivateKeys && dpapiEntryCount == 0)
        {
            throw new InvalidOperationException(
                $"Snapshot '{bundle.Snapshot.SnapshotId}' was not captured with --include-private-keys (no DPAPI-protected private key blobs found).");
        }

        if (dpapiEntryCount > 0 && !options.IncludePrivateKeys)
        {
            throw new CapsuleArchiveSecurityException(
                $"Snapshot '{bundle.Snapshot.SnapshotId}' contains {dpapiEntryCount} DPAPI-protected private key blob(s). Pass IncludePrivateKeys=true with encryption and an IVaultBlobProtector to export them.");
        }

        if (dpapiEntryCount > 0 && options.BlobProtector is null)
        {
            throw new CapsuleArchiveSecurityException(
                "An IVaultBlobProtector is required to unwrap DPAPI-protected private key blobs for encrypted export.");
        }

        var parentDir = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        var tempOutputPath = $"{outputPath}.{Guid.NewGuid():N}.tmp";

        try
        {
            var manifestEntries = new List<CapsuleManifestEntry>(bundle.Entries.Count);
            var usedArchivePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var hasWingetConfig = false;
            var hasDevToolsInventory = false;
            long totalRawBytes = 0;

            var checklist = bundle.Adapters
                .SelectMany(static a => a.Checklist)
                .Where(static note => !string.IsNullOrWhiteSpace(note))
                .Distinct(StringComparer.Ordinal)
                .ToList()
                .AsReadOnly();

            if (isEncrypted)
            {
                // Build ZIP payload in memory (or zeroed buffer) so decrypted private keys never touch disk unencrypted.
                using var zipBuffer = new MemoryStream();
                await WriteZipPayloadAsync(
                    zipBuffer,
                    bundle,
                    blobStore,
                    entryBlobRecords,
                    options,
                    checklist,
                    manifestEntries,
                    usedArchivePaths,
                    ct).ConfigureAwait(false);

                hasWingetConfig = usedArchivePaths.Contains(WingetConfigEntryName);
                hasDevToolsInventory = usedArchivePaths.Contains(DevToolsEntryName);
                totalRawBytes = manifestEntries.Sum(static e => e.RawSizeBytes);

                zipBuffer.Position = 0;
                try
                {
                    await using var encryptedStream = new FileStream(
                        tempOutputPath,
                        FileMode.CreateNew,
                        FileAccess.Write,
                        FileShare.None,
                        81_920,
                        useAsync: true);

                    await ArchiveEnvelopeCrypto.EncryptStreamAsync(
                        zipBuffer,
                        encryptedStream,
                        options.Encryption!,
                        ct).ConfigureAwait(false);
                }
                finally
                {
                    if (zipBuffer.TryGetBuffer(out var seg) && seg.Array is not null)
                    {
                        CryptographicOperations.ZeroMemory(seg.Array.AsSpan(seg.Offset, seg.Count));
                    }
                }
            }
            else
            {
                await using var zipFileStream = new FileStream(
                    tempOutputPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    81_920,
                    useAsync: true);

                await WriteZipPayloadAsync(
                    zipFileStream,
                    bundle,
                    blobStore,
                    entryBlobRecords,
                    options,
                    checklist,
                    manifestEntries,
                    usedArchivePaths,
                    ct).ConfigureAwait(false);

                hasWingetConfig = usedArchivePaths.Contains(WingetConfigEntryName);
                hasDevToolsInventory = usedArchivePaths.Contains(DevToolsEntryName);
                totalRawBytes = manifestEntries.Sum(static e => e.RawSizeBytes);
            }

            var archiveSize = new FileInfo(tempOutputPath).Length;
            File.Move(tempOutputPath, outputPath, overwrite: true);

            return new CapsuleExportResult
            {
                OutputPath = outputPath,
                SnapshotId = bundle.Snapshot.SnapshotId,
                IsEncrypted = isEncrypted,
                CipherSuite = options.Encryption?.Credentials.CipherSuite,
                EntryCount = manifestEntries.Count,
                IncludedPrivateKeyCount = dpapiEntryCount,
                TotalRawBytes = totalRawBytes,
                ArchiveSizeBytes = archiveSize,
                HasWingetConfig = hasWingetConfig,
                HasDevToolsInventory = hasDevToolsInventory
            };
        }
        catch
        {
            TryDeleteFile(tempOutputPath);
            throw;
        }
    }

    /// <summary>
    /// Reads and validates <c>capsule.manifest.json</c> from an unencrypted or encrypted <c>.capsule</c> archive.
    /// </summary>
    public async Task<(CapsuleManifest Manifest, bool IsEncrypted)> ReadManifestAsync(
        string archivePath,
        ArchiveCredentials? credentials = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        ct.ThrowIfCancellationRequested();

        var (zipStream, isEncrypted) = await OpenDecryptedZipStreamAsync(archivePath, credentials, ct).ConfigureAwait(false);
        await using (zipStream)
        {
            try
            {
                using var zip = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: true);
                var manifest = await ReadManifestFromZipAsync(zip, ct).ConfigureAwait(false);
                return (manifest, isEncrypted);
            }
            finally
            {
                ZeroMemoryStream(zipStream);
            }
        }
    }

    /// <summary>
    /// Unpacks an unencrypted or encrypted <c>.capsule</c> archive, verifies every payload SHA-256 digest,
    /// re-wraps any private keys via <paramref name="blobProtector"/>, and imports the snapshot into the vault.
    /// </summary>
    public async Task<CapsuleImportResult> ImportToVaultAsync(
        string archivePath,
        VaultRepository repository,
        BlobStore blobStore,
        ArchiveCredentials? credentials = null,
        IVaultBlobProtector? blobProtector = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archivePath);
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(blobStore);
        ct.ThrowIfCancellationRequested();

        var (zipStream, isEncrypted) = await OpenDecryptedZipStreamAsync(archivePath, credentials, ct).ConfigureAwait(false);
        await using (zipStream)
        {
            try
            {
                using var zip = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: true);
                var manifest = await ReadManifestFromZipAsync(zip, ct).ConfigureAwait(false);

                var hasPrivateKeys = manifest.IncludesPrivateKeys || manifest.Entries.Any(static e => e.IsPrivateKey);
                if (hasPrivateKeys && !isEncrypted)
                {
                    throw new CapsuleArchiveSecurityException(
                        "Refusing to import private keys from an unencrypted .capsule archive.");
                }

                if (hasPrivateKeys && blobProtector is null)
                {
                    throw new CapsuleArchiveSecurityException(
                        "An IVaultBlobProtector is required to re-wrap private key blobs into the vault on import.");
                }

                var importedBlobs = new List<BlobRecord>(manifest.Entries.Count);
                var importedEntries = new List<SnapshotEntryRecord>(manifest.Entries.Count);
                var importedPrivateKeyCount = 0;

                foreach (var manifestEntry in manifest.Entries)
                {
                    ct.ThrowIfCancellationRequested();

                    var expectedSha = VaultValueCodec.NormalizeAndValidateSha256(manifestEntry.RawSha256);
                    var zipEntry = zip.GetEntry(manifestEntry.ArchivePath)
                        ?? throw new InvalidDataException(
                            $"Capsule archive is missing payload entry '{manifestEntry.ArchivePath}' declared in manifest.");

                    byte[] payloadBytes;
                    await using (var entryStream = zipEntry.Open())
                    using (var ms = new MemoryStream())
                    {
                        await entryStream.CopyToAsync(ms, ct).ConfigureAwait(false);
                        payloadBytes = ms.ToArray();
                    }

                    try
                    {
                        var actualSha = Convert.ToHexStringLower(SHA256.HashData(payloadBytes));
                        if (!string.Equals(actualSha, expectedSha, StringComparison.Ordinal))
                        {
                            throw new InvalidDataException(
                                $"Payload integrity failure for '{manifestEntry.ArchivePath}': expected SHA-256 '{expectedSha}', actual '{actualSha}'.");
                        }

                        BlobRecord storedBlob;
                        if (manifestEntry.IsPrivateKey)
                        {
                            var existingMeta = await repository.GetBlobMetadataAsync(expectedSha, ct).ConfigureAwait(false);
                            var existingIsProtected = existingMeta is { IsDpapiProtected: true };
                            var protectedBytes = blobProtector!.Protect(payloadBytes);
                            storedBlob = await StoreProtectedBlobAsync(
                                blobStore,
                                expectedSha,
                                payloadBytes.Length,
                                protectedBytes,
                                existingIsProtected,
                                ct).ConfigureAwait(false);
                            importedPrivateKeyCount++;
                        }
                        else
                        {
                            storedBlob = await blobStore.PutAsync(payloadBytes, isDpapiProtected: false, ct)
                                .ConfigureAwait(false);
                        }

                        importedBlobs.Add(storedBlob);
                        importedEntries.Add(new SnapshotEntryRecord
                        {
                            SnapshotId = manifest.Snapshot.SnapshotId,
                            AdapterId = manifestEntry.AdapterId,
                            ItemId = manifestEntry.ItemId,
                            LogicalPath = manifestEntry.LogicalPath,
                            EntryKind = manifestEntry.EntryKind,
                            RawSha256 = expectedSha,
                            NormalizedSha256 = VaultValueCodec.NormalizeAndValidateSha256(manifestEntry.NormalizedSha256),
                            RawSizeBytes = payloadBytes.Length,
                            ContainsSecretsScrubbed = manifestEntry.ContainsSecretsScrubbed,
                            ModifiedUtc = manifestEntry.ModifiedUtc
                        });
                    }
                    finally
                    {
                        if (manifestEntry.IsPrivateKey)
                        {
                            CryptographicOperations.ZeroMemory(payloadBytes);
                        }
                    }
                }

                if (manifest.Machine is not null)
                {
                    await repository.UpsertMachineAsync(manifest.Machine, ct).ConfigureAwait(false);
                }

                string? resolvedParentId = null;
                if (!string.IsNullOrWhiteSpace(manifest.Snapshot.ParentSnapshotId) &&
                    await repository.GetSnapshotAsync(manifest.Snapshot.ParentSnapshotId, ct).ConfigureAwait(false) is not null)
                {
                    resolvedParentId = manifest.Snapshot.ParentSnapshotId;
                }

                var snapshotToSave = manifest.Snapshot with
                {
                    ProfileId = null, // Profiles are vault-local and not bundled in CapsuleManifest
                    ParentSnapshotId = resolvedParentId
                };

                await repository.SaveSnapshotAsync(
                    snapshotToSave,
                    manifest.Adapters,
                    importedEntries,
                    manifest.Volumes,
                    importedBlobs,
                    ct).ConfigureAwait(false);

                return new CapsuleImportResult
                {
                    ArchivePath = archivePath,
                    SnapshotId = snapshotToSave.SnapshotId,
                    IsEncrypted = isEncrypted,
                    ImportedEntryCount = importedEntries.Count,
                    ImportedPrivateKeyCount = importedPrivateKeyCount,
                    Manifest = manifest
                };
            }
            finally
            {
                ZeroMemoryStream(zipStream);
            }
        }
    }

    internal static string BuildArchiveEntryPath(
        SnapshotEntryRecord entry,
        HashSet<string> usedArchivePaths)
    {
        var normalizedLogical = entry.LogicalPath.Replace('\\', '/').TrimStart('/');
        if (string.Equals(normalizedLogical, WingetConfigEntryName, StringComparison.OrdinalIgnoreCase) &&
            usedArchivePaths.Add(WingetConfigEntryName))
        {
            return WingetConfigEntryName;
        }

        if (string.Equals(normalizedLogical, DevToolsEntryName, StringComparison.OrdinalIgnoreCase) &&
            usedArchivePaths.Add(DevToolsEntryName))
        {
            return DevToolsEntryName;
        }

        var safeAdapter = SanitizePathSegment(entry.AdapterId);
        var safeItem = SanitizePathSegment(entry.ItemId);
        var encodedLogical = EncodeLogicalPath(normalizedLogical);
        var candidate = $"payload/{safeAdapter}/{safeItem}/{encodedLogical}";

        if (usedArchivePaths.Add(candidate))
        {
            return candidate;
        }

        var suffix = 2;
        while (true)
        {
            var disambiguated = $"{candidate}__{suffix}";
            if (usedArchivePaths.Add(disambiguated))
            {
                return disambiguated;
            }

            suffix++;
        }
    }

    private static async Task WriteZipPayloadAsync(
        Stream destination,
        SnapshotBundle bundle,
        BlobStore blobStore,
        Dictionary<string, BlobRecord?> entryBlobRecords,
        CapsuleExportOptions options,
        IReadOnlyList<string> checklist,
        List<CapsuleManifestEntry> manifestEntries,
        HashSet<string> usedArchivePaths,
        CancellationToken ct)
    {
        using var zip = new ZipArchive(destination, ZipArchiveMode.Create, leaveOpen: true);

        foreach (var entry in bundle.Entries)
        {
            ct.ThrowIfCancellationRequested();

            var normalizedSha = VaultValueCodec.NormalizeAndValidateSha256(entry.RawSha256);
            var blobMeta = entryBlobRecords[normalizedSha];
            var isPrivateKey = blobMeta is { IsDpapiProtected: true };

            byte[] payloadBytes;
            if (isPrivateKey)
            {
                var protectedBytes = await ReadProtectedBlobBytesAsync(blobStore, normalizedSha, ct).ConfigureAwait(false);
                payloadBytes = options.BlobProtector!.Unprotect(protectedBytes);
                var unwrappedSha = Convert.ToHexStringLower(SHA256.HashData(payloadBytes));
                if (!string.Equals(unwrappedSha, normalizedSha, StringComparison.Ordinal))
                {
                    CryptographicOperations.ZeroMemory(payloadBytes);
                    throw new InvalidDataException(
                        $"Unwrapped DPAPI blob '{normalizedSha}' failed SHA-256 verification (actual '{unwrappedSha}').");
                }
            }
            else
            {
                payloadBytes = await blobStore.GetAsync(normalizedSha, ct).ConfigureAwait(false);
            }

            try
            {
                var archivePath = BuildArchiveEntryPath(entry, usedArchivePaths);
                var zipEntry = zip.CreateEntry(archivePath, CompressionLevel.Optimal);
                await using (var entryStream = zipEntry.Open())
                {
                    await entryStream.WriteAsync(payloadBytes, ct).ConfigureAwait(false);
                }

                manifestEntries.Add(new CapsuleManifestEntry
                {
                    AdapterId = entry.AdapterId,
                    ItemId = entry.ItemId,
                    LogicalPath = entry.LogicalPath,
                    ArchivePath = archivePath,
                    EntryKind = entry.EntryKind,
                    RawSha256 = normalizedSha,
                    NormalizedSha256 = VaultValueCodec.NormalizeAndValidateSha256(entry.NormalizedSha256),
                    RawSizeBytes = payloadBytes.Length,
                    ContainsSecretsScrubbed = entry.ContainsSecretsScrubbed,
                    IsPrivateKey = isPrivateKey,
                    ModifiedUtc = entry.ModifiedUtc
                });
            }
            finally
            {
                if (isPrivateKey)
                {
                    CryptographicOperations.ZeroMemory(payloadBytes);
                }
            }
        }

        var manifest = new CapsuleManifest
        {
            SchemaVersion = CapsuleManifest.CurrentSchemaVersion,
            ExportedUtc = DateTimeOffset.UtcNow,
            IncludesPrivateKeys = options.IncludePrivateKeys,
            Snapshot = bundle.Snapshot,
            Machine = bundle.Machine,
            Adapters = bundle.Adapters,
            Volumes = bundle.Volumes,
            Entries = manifestEntries.AsReadOnly(),
            PostRestoreChecklist = checklist
        };

        var manifestEntry = zip.CreateEntry(ManifestEntryName, CompressionLevel.Optimal);
        await using var manifestStream = manifestEntry.Open();
        await JsonSerializer.SerializeAsync(
            manifestStream,
            manifest,
            CapsuleArchiveJsonContext.Default.CapsuleManifest,
            ct).ConfigureAwait(false);
    }

    private static async Task<(Stream ZipStream, bool IsEncrypted)> OpenDecryptedZipStreamAsync(
        string archivePath,
        ArchiveCredentials? credentials,
        CancellationToken ct)
    {
        if (!File.Exists(archivePath))
        {
            throw new FileNotFoundException($"Capsule archive was not found at '{archivePath}'.", archivePath);
        }

        var fileStream = new FileStream(
            archivePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            81_920,
            useAsync: true);

        try
        {
            var isEncrypted = await ArchiveEnvelopeCrypto.IsEncryptedStreamAsync(fileStream, ct).ConfigureAwait(false);
            if (!isEncrypted)
            {
                return (fileStream, false);
            }

            if (credentials is null)
            {
                throw new InvalidOperationException(
                    $"Archive '{archivePath}' is encrypted (APPCAP01). Provide password or keyfile credentials to decrypt it.");
            }

            var decryptedZip = new MemoryStream();
            try
            {
                await ArchiveEnvelopeCrypto.DecryptStreamAsync(fileStream, decryptedZip, credentials, ct)
                    .ConfigureAwait(false);
                decryptedZip.Position = 0;
                await fileStream.DisposeAsync().ConfigureAwait(false);
                return (decryptedZip, true);
            }
            catch
            {
                if (decryptedZip.TryGetBuffer(out var seg) && seg.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(seg.Array.AsSpan(seg.Offset, seg.Count));
                }

                await decryptedZip.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        catch
        {
            await fileStream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<CapsuleManifest> ReadManifestFromZipAsync(ZipArchive zip, CancellationToken ct)
    {
        var manifestEntry = zip.GetEntry(ManifestEntryName)
            ?? throw new InvalidDataException($"Capsule archive is missing required '{ManifestEntryName}'.");

        await using var stream = manifestEntry.Open();
        var manifest = await JsonSerializer.DeserializeAsync(
            stream,
            CapsuleArchiveJsonContext.Default.CapsuleManifest,
            ct).ConfigureAwait(false);

        if (manifest is null)
        {
            throw new InvalidDataException($"Capsule '{ManifestEntryName}' deserialized to null.");
        }

        if (manifest.SchemaVersion != CapsuleManifest.CurrentSchemaVersion)
        {
            throw new InvalidDataException(
                $"Unsupported capsule manifest schema version {manifest.SchemaVersion} (expected {CapsuleManifest.CurrentSchemaVersion}).");
        }

        return manifest;
    }

    /// <summary>
    /// Stores a DPAPI-protected payload at the sharded path keyed by its plaintext SHA-256 digest
    /// (Spec §6: <c>blobs.sha256</c> is the SHA-256 of plaintext before compression/DPAPI wrap).
    /// </summary>
    private static async Task<BlobRecord> StoreProtectedBlobAsync(
        BlobStore blobStore,
        string plaintextSha256,
        long plaintextSizeBytes,
        byte[] protectedBytes,
        bool existingIsProtected,
        CancellationToken ct)
    {
        var blobPath = blobStore.GetBlobPath(plaintextSha256);
        var blobDir = Path.GetDirectoryName(blobPath)!;
        Directory.CreateDirectory(blobDir);

        long compressedSize;
        if (existingIsProtected && File.Exists(blobPath))
        {
            compressedSize = new FileInfo(blobPath).Length;
        }
        else
        {
            var tempPath = $"{blobPath}.{Guid.NewGuid():N}.tmp";
            try
            {
                await using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81_920, useAsync: true))
                await using (var brotli = new BrotliStream(fs, CompressionLevel.Optimal, leaveOpen: true))
                {
                    await brotli.WriteAsync(protectedBytes, ct).ConfigureAwait(false);
                }

                compressedSize = new FileInfo(tempPath).Length;
                File.Move(tempPath, blobPath, overwrite: true);
            }
            catch
            {
                TryDeleteFile(tempPath);
                throw;
            }
        }

        return new BlobRecord
        {
            Sha256 = plaintextSha256,
            CompressedSizeBytes = compressedSize,
            RawSizeBytes = plaintextSizeBytes,
            Compression = "brotli",
            IsDpapiProtected = true,
            RefCount = 1,
            CreatedUtc = DateTimeOffset.UtcNow
        };
    }

    private static void ZeroMemoryStream(Stream stream)
    {
        if (stream is MemoryStream ms && ms.TryGetBuffer(out var seg) && seg.Array is not null)
        {
            CryptographicOperations.ZeroMemory(seg.Array.AsSpan(seg.Offset, seg.Count));
        }
    }

    private static async Task<byte[]> ReadProtectedBlobBytesAsync(
        BlobStore blobStore,
        string plaintextSha256,
        CancellationToken ct)
    {
        var blobPath = blobStore.GetBlobPath(plaintextSha256);
        if (!File.Exists(blobPath))
        {
            throw new FileNotFoundException($"Protected blob '{plaintextSha256}' was not found at '{blobPath}'.", blobPath);
        }

        await using var fs = new FileStream(blobPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81_920, useAsync: true);
        await using var brotli = new BrotliStream(fs, CompressionMode.Decompress);
        using var output = new MemoryStream();
        await brotli.CopyToAsync(output, ct).ConfigureAwait(false);
        return output.ToArray();
    }

    private static string EncodeLogicalPath(string normalizedLogicalPath)
    {
        var segments = normalizedLogicalPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return "_root";
        }

        var encodedSegments = new string[segments.Length];
        for (var i = 0; i < segments.Length; i++)
        {
            encodedSegments[i] = SanitizePathSegment(segments[i]);
        }

        return string.Join('/', encodedSegments);
    }

    private static string SanitizePathSegment(string segment)
    {
        if (segment is "." or "..")
        {
            return Uri.EscapeDataString(segment).Replace(".", "%2E", StringComparison.Ordinal);
        }

        var sb = new StringBuilder(segment.Length);
        foreach (var ch in segment)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')
            {
                sb.Append(ch);
            }
            else
            {
                sb.Append('%').Append(((int)ch).ToString("X2"));
            }
        }

        return sb.Length == 0 ? "_" : sb.ToString();
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

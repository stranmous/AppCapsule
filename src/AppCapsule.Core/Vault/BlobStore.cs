using System.Buffers;
using System.IO.Compression;
using System.Security.Cryptography;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Core.Vault;

/// <summary>
/// Content-addressable Brotli-compressed blob store under <c>blobs/&lt;aa&gt;/&lt;bb&gt;/&lt;sha256&gt;.blob</c>.
/// </summary>
public sealed class BlobStore
{
    private const int StreamBufferSize = 81920;
    private readonly VaultPaths _paths;

    public BlobStore(VaultPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
    }

    /// <summary>
    /// Resolves the sharded on-disk path for <paramref name="sha256"/>.
    /// </summary>
    public string GetBlobPath(string sha256)
    {
        var normalized = VaultValueCodec.NormalizeAndValidateSha256(sha256);
        return _paths.GetBlobFilePath(normalized);
    }

    /// <summary>
    /// Computes the plaintext SHA-256 digest and atomically writes the Brotli-compressed payload if absent.
    /// </summary>
    public async Task<BlobRecord> PutAsync(
        ReadOnlyMemory<byte> plaintext,
        bool isDpapiProtected = false,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var sha256 = Convert.ToHexStringLower(SHA256.HashData(plaintext.Span));
        var blobPath = _paths.GetBlobFilePath(sha256);
        var blobDir = Path.GetDirectoryName(blobPath)!;
        Directory.CreateDirectory(blobDir);

        long compressedSize;
        if (File.Exists(blobPath))
        {
            compressedSize = new FileInfo(blobPath).Length;
        }
        else
        {
            compressedSize = await WriteCompressedBlobAtomicallyAsync(blobPath, plaintext, overwrite: false, ct)
                .ConfigureAwait(false);
        }

        return new BlobRecord
        {
            Sha256 = sha256,
            CompressedSizeBytes = compressedSize,
            RawSizeBytes = plaintext.Length,
            Compression = "brotli",
            IsDpapiProtected = isDpapiProtected,
            RefCount = 1,
            CreatedUtc = DateTimeOffset.UtcNow
        };
    }

    /// <summary>
    /// Computes the plaintext SHA-256 digest, wraps <paramref name="plaintext"/> via <paramref name="protector"/>
    /// (DPAPI <c>CurrentUser</c>), and atomically writes the Brotli-compressed protected blob at rest.
    /// </summary>
    public async Task<BlobRecord> PutProtectedAsync(
        ReadOnlyMemory<byte> plaintext,
        IVaultBlobProtector protector,
        bool existingIsProtected = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(protector);
        ct.ThrowIfCancellationRequested();

        var sha256 = Convert.ToHexStringLower(SHA256.HashData(plaintext.Span));
        var blobPath = _paths.GetBlobFilePath(sha256);
        var blobDir = Path.GetDirectoryName(blobPath)!;
        Directory.CreateDirectory(blobDir);

        long compressedSize;
        if (existingIsProtected && File.Exists(blobPath))
        {
            compressedSize = new FileInfo(blobPath).Length;
        }
        else
        {
            var protectedBytes = protector.Protect(plaintext.Span);
            compressedSize = await WriteCompressedBlobAtomicallyAsync(
                blobPath,
                protectedBytes,
                overwrite: true,
                ct).ConfigureAwait(false);
        }

        return new BlobRecord
        {
            Sha256 = sha256,
            CompressedSizeBytes = compressedSize,
            RawSizeBytes = plaintext.Length,
            Compression = "brotli",
            IsDpapiProtected = true,
            RefCount = 1,
            CreatedUtc = DateTimeOffset.UtcNow
        };
    }

    /// <summary>
    /// Reads, Brotli-decompresses, unwraps via <paramref name="protector"/>, and SHA-256-verifies
    /// a DPAPI-protected blob identified by its plaintext <paramref name="sha256"/>.
    /// </summary>
    public async Task<byte[]> GetProtectedAsync(
        string sha256,
        IVaultBlobProtector protector,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(protector);

        var normalized = VaultValueCodec.NormalizeAndValidateSha256(sha256);
        var blobPath = _paths.GetBlobFilePath(normalized);

        if (!File.Exists(blobPath))
        {
            throw new FileNotFoundException($"Protected blob '{normalized}' was not found at '{blobPath}'.", blobPath);
        }

        byte[] protectedBytes;
        await using (var fs = new FileStream(
            blobPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            StreamBufferSize,
            useAsync: true))
        await using (var brotli = new BrotliStream(fs, CompressionMode.Decompress))
        using (var output = new MemoryStream())
        {
            await brotli.CopyToAsync(output, ct).ConfigureAwait(false);
            protectedBytes = output.ToArray();
        }

        var plaintext = protector.Unprotect(protectedBytes);
        var actualSha = Convert.ToHexStringLower(SHA256.HashData(plaintext));
        if (!string.Equals(actualSha, normalized, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new InvalidDataException(
                $"Protected blob '{normalized}' failed SHA-256 integrity verification (actual '{actualSha}').");
        }

        return plaintext;
    }

    /// <summary>
    /// Verifies a DPAPI-protected blob can be decompressed, unwrapped by <paramref name="protector"/>,
    /// and matches its expected plaintext SHA-256 without retaining plaintext in memory.
    /// </summary>
    public async Task<bool> VerifyProtectedIntegrityAsync(
        string sha256,
        IVaultBlobProtector protector,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(protector);

        var normalized = VaultValueCodec.NormalizeAndValidateSha256(sha256);
        var blobPath = _paths.GetBlobFilePath(normalized);

        if (!File.Exists(blobPath))
        {
            return false;
        }

        byte[]? plaintext = null;
        try
        {
            plaintext = await GetProtectedAsync(normalized, protector, ct).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException or CryptographicException)
        {
            return false;
        }
        finally
        {
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    /// <summary>
    /// Reads, decompresses, and SHA-256-verifies the blob identified by <paramref name="sha256"/>.
    /// </summary>
    public async Task<byte[]> GetAsync(string sha256, CancellationToken ct = default)
    {
        var normalized = VaultValueCodec.NormalizeAndValidateSha256(sha256);
        var blobPath = _paths.GetBlobFilePath(normalized);

        if (!File.Exists(blobPath))
        {
            throw new FileNotFoundException($"Blob '{normalized}' was not found at '{blobPath}'.", blobPath);
        }

        using var output = new MemoryStream();
        await DecompressAndVerifyCoreAsync(blobPath, normalized, output, throwOnCorruption: true, ct)
            .ConfigureAwait(false);
        return output.ToArray();
    }

    /// <summary>
    /// Streams and decompresses the stored blob to verify its Brotli stream and SHA-256 digest
    /// without retaining plaintext in memory.
    /// </summary>
    public async Task<bool> VerifyIntegrityAsync(string sha256, CancellationToken ct = default)
    {
        var normalized = VaultValueCodec.NormalizeAndValidateSha256(sha256);
        var blobPath = _paths.GetBlobFilePath(normalized);

        if (!File.Exists(blobPath))
        {
            return false;
        }

        try
        {
            return await DecompressAndVerifyCoreAsync(blobPath, normalized, output: null, throwOnCorruption: false, ct)
                .ConfigureAwait(false);
        }
        catch (FileNotFoundException)
        {
            return false;
        }
    }

    /// <summary>
    /// Deletes the on-disk compressed blob file if it exists.
    /// </summary>
    public Task DeleteBlobFileAsync(string sha256, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var normalized = VaultValueCodec.NormalizeAndValidateSha256(sha256);
        var blobPath = _paths.GetBlobFilePath(normalized);

        if (File.Exists(blobPath))
        {
            File.Delete(blobPath);
        }

        return Task.CompletedTask;
    }

    private static async Task<bool> DecompressAndVerifyCoreAsync(
        string blobPath,
        string expectedSha256,
        MemoryStream? output,
        bool throwOnCorruption,
        CancellationToken ct)
    {
        await using var fs = new FileStream(
            blobPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            StreamBufferSize,
            useAsync: true);

        if (fs.Length == 0)
        {
            return HandleCorruption(
                throwOnCorruption,
                $"Blob '{expectedSha256}' is empty (0 bytes).");
        }

        using var decoder = new BrotliDecoder();
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        var inputBuffer = new byte[StreamBufferSize];
        var outputBuffer = new byte[StreamBufferSize];
        var inputOffset = 0;
        var inputCount = await fs.ReadAsync(inputBuffer, ct).ConfigureAwait(false);
        var eof = inputCount == 0;

        while (true)
        {
            ct.ThrowIfCancellationRequested();

            var status = decoder.Decompress(
                inputBuffer.AsSpan(inputOffset, inputCount),
                outputBuffer,
                out var bytesConsumed,
                out var bytesWritten);

            inputOffset += bytesConsumed;
            inputCount -= bytesConsumed;

            if (bytesWritten > 0)
            {
                hasher.AppendData(outputBuffer.AsSpan(0, bytesWritten));
                output?.Write(outputBuffer, 0, bytesWritten);
            }

            switch (status)
            {
                case OperationStatus.Done:
                    if (inputCount > 0 || (!eof && await fs.ReadAsync(inputBuffer, ct).ConfigureAwait(false) > 0))
                    {
                        return HandleCorruption(
                            throwOnCorruption,
                            $"Blob '{expectedSha256}' contains trailing bytes after Brotli stream end.");
                    }

                    var actualSha = Convert.ToHexStringLower(hasher.GetHashAndReset());
                    if (!string.Equals(actualSha, expectedSha256, StringComparison.Ordinal))
                    {
                        return HandleCorruption(
                            throwOnCorruption,
                            $"Blob '{expectedSha256}' failed SHA-256 integrity verification (actual '{actualSha}').");
                    }

                    return true;

                case OperationStatus.DestinationTooSmall:
                    continue;

                case OperationStatus.NeedMoreData:
                    if (eof)
                    {
                        return HandleCorruption(
                            throwOnCorruption,
                            $"Blob '{expectedSha256}' contains a truncated or corrupted Brotli stream.");
                    }

                    if (inputCount > 0 && inputOffset > 0)
                    {
                        Buffer.BlockCopy(inputBuffer, inputOffset, inputBuffer, 0, inputCount);
                    }

                    inputOffset = 0;
                    if (inputCount == inputBuffer.Length)
                    {
                        return HandleCorruption(
                            throwOnCorruption,
                            $"Blob '{expectedSha256}' exceeded Brotli decoder input window without progress.");
                    }

                    var read = await fs.ReadAsync(inputBuffer.AsMemory(inputCount), ct).ConfigureAwait(false);
                    if (read == 0)
                    {
                        eof = true;
                    }
                    else
                    {
                        inputCount += read;
                    }

                    break;

                case OperationStatus.InvalidData:
                default:
                    return HandleCorruption(
                        throwOnCorruption,
                        $"Blob '{expectedSha256}' contains corrupted Brotli data.");
            }
        }
    }

    private static bool HandleCorruption(bool throwOnCorruption, string message)
    {
        if (throwOnCorruption)
        {
            throw new InvalidDataException(message);
        }

        return false;
    }

    private static async Task<long> WriteCompressedBlobAtomicallyAsync(
        string blobPath,
        ReadOnlyMemory<byte> plaintext,
        bool overwrite,
        CancellationToken ct)
    {
        var tempPath = $"{blobPath}.{Guid.NewGuid():N}.tmp";

        try
        {
            await using (var fs = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                StreamBufferSize,
                useAsync: true))
            await using (var brotli = new BrotliStream(fs, CompressionLevel.Optimal, leaveOpen: true))
            {
                await brotli.WriteAsync(plaintext, ct).ConfigureAwait(false);
            }

            var compressedSize = new FileInfo(tempPath).Length;

            try
            {
                File.Move(tempPath, blobPath, overwrite: overwrite);
                return compressedSize;
            }
            catch (IOException) when (!overwrite && File.Exists(blobPath))
            {
                TryDeleteTempFile(tempPath);
                return new FileInfo(blobPath).Length;
            }
        }
        catch
        {
            TryDeleteTempFile(tempPath);
            throw;
        }
    }

    private static void TryDeleteTempFile(string tempPath)
    {
        try
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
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

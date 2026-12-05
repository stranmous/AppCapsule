using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Isopoh.Cryptography.Argon2;
using Isopoh.Cryptography.SecureArray;

namespace AppCapsule.Core.Vault.Archive;

/// <summary>
/// Streaming <c>APPCAP01</c> AEAD envelope encryptor/decryptor using 64 KiB <c>AES-256-GCM</c> chunks
/// with <c>Argon2id</c> (password) or <c>HKDF-SHA256</c> (keyfile) key derivation (Spec §6).
/// </summary>
public static class ArchiveEnvelopeCrypto
{
    public const int ChunkPlaintextSizeBytes = 65_536;
    public const int GcmTagSizeBytes = 16;
    public const int KeySizeBytes = 32;
    public const uint EofSentinelChunkLength = 0xFFFF_FFFF;

    private const int AadSizeBytes = ArchiveEnvelopeHeader.HeaderSizeBytes + sizeof(ulong) + sizeof(uint);
    private static ReadOnlySpan<byte> HkdfInfo => "APPCAP01-KEYFILE-AES256GCM-V1"u8;

    /// <summary>
    /// Returns <c>true</c> if <paramref name="prefix"/> begins with the 8-byte <c>APPCAP01</c> magic.
    /// </summary>
    public static bool HasAppCap01Magic(ReadOnlySpan<byte> prefix) =>
        prefix.Length >= ArchiveEnvelopeHeader.MagicBytes.Length &&
        prefix[..ArchiveEnvelopeHeader.MagicBytes.Length].SequenceEqual(ArchiveEnvelopeHeader.MagicBytes);

    /// <summary>
    /// Peeks the first 8 bytes of a seekable stream to determine whether it is an encrypted <c>APPCAP01</c> archive.
    /// </summary>
    public static async Task<bool> IsEncryptedStreamAsync(Stream stream, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek)
        {
            throw new ArgumentException("Stream must support seeking to peek the APPCAP01 magic header.", nameof(stream));
        }

        var origin = stream.Position;
        var prefix = new byte[ArchiveEnvelopeHeader.MagicBytes.Length];
        var read = await ReadAtMostAsync(stream, prefix, ct).ConfigureAwait(false);
        stream.Position = origin;
        return read == prefix.Length && HasAppCap01Magic(prefix);
    }

    /// <summary>
    /// Encrypts <paramref name="plaintextInput"/> into <paramref name="encryptedOutput"/> using
    /// streaming 64 KiB <c>AES-256-GCM</c> chunks and an explicit <c>0xFFFFFFFF</c> EOF sentinel frame.
    /// </summary>
    public static async Task<ArchiveEnvelopeHeader> EncryptStreamAsync(
        Stream plaintextInput,
        Stream encryptedOutput,
        ArchiveEncryptionOptions options,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(plaintextInput);
        ArgumentNullException.ThrowIfNull(encryptedOutput);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Credentials);
        ct.ThrowIfCancellationRequested();

        var suite = options.Credentials.CipherSuite;
        var header = new ArchiveEnvelopeHeader
        {
            FormatVersion = ArchiveEnvelopeHeader.CurrentFormatVersion,
            CipherSuite = suite,
            MemoryKiB = suite == ArchiveCipherSuite.Argon2idAes256Gcm64K ? options.Argon2MemoryKiB : 0,
            Iterations = suite == ArchiveCipherSuite.Argon2idAes256Gcm64K ? options.Argon2Iterations : 0,
            Parallelism = suite == ArchiveCipherSuite.Argon2idAes256Gcm64K ? options.Argon2Parallelism : (byte)0,
            Salt = RandomNumberGenerator.GetBytes(ArchiveEnvelopeHeader.SaltSizeBytes),
            BaseNonce = RandomNumberGenerator.GetBytes(ArchiveEnvelopeHeader.BaseNonceSizeBytes)
        };

        var headerBytes = new byte[ArchiveEnvelopeHeader.HeaderSizeBytes];
        header.WriteTo(headerBytes);

        var key = DeriveKey(header, options.Credentials);
        var plainBuffer = ArrayPool<byte>.Shared.Rent(ChunkPlaintextSizeBytes);
        var cipherBuffer = ArrayPool<byte>.Shared.Rent(ChunkPlaintextSizeBytes);
        var frameHeader = new byte[sizeof(uint)];
        var tagBuffer = new byte[GcmTagSizeBytes];
        var nonceBuffer = new byte[ArchiveEnvelopeHeader.BaseNonceSizeBytes];
        var aadBuffer = new byte[AadSizeBytes];

        try
        {
            await encryptedOutput.WriteAsync(headerBytes, ct).ConfigureAwait(false);

            using var aesGcm = new AesGcm(key, GcmTagSizeBytes);
            ulong chunkIndex = 0;

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                var bytesRead = await ReadFullChunkAsync(plaintextInput, plainBuffer.AsMemory(0, ChunkPlaintextSizeBytes), ct)
                    .ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    break;
                }

                var chunkLength = checked((uint)bytesRead);
                DeriveChunkNonce(header.BaseNonce, chunkIndex, nonceBuffer);
                BuildChunkAad(headerBytes, chunkIndex, chunkLength, aadBuffer);

                aesGcm.Encrypt(
                    nonceBuffer,
                    plainBuffer.AsSpan(0, bytesRead),
                    cipherBuffer.AsSpan(0, bytesRead),
                    tagBuffer,
                    aadBuffer);

                BinaryPrimitives.WriteUInt32LittleEndian(frameHeader, chunkLength);
                await encryptedOutput.WriteAsync(frameHeader, ct).ConfigureAwait(false);
                await encryptedOutput.WriteAsync(cipherBuffer.AsMemory(0, bytesRead), ct).ConfigureAwait(false);
                await encryptedOutput.WriteAsync(tagBuffer, ct).ConfigureAwait(false);

                chunkIndex++;
            }

            // Explicit EOF sentinel frame (ChunkLength = 0xFFFFFFFF, 0 ciphertext bytes, 16-byte GCM tag).
            DeriveChunkNonce(header.BaseNonce, chunkIndex, nonceBuffer);
            BuildChunkAad(headerBytes, chunkIndex, EofSentinelChunkLength, aadBuffer);

            aesGcm.Encrypt(
                nonceBuffer,
                ReadOnlySpan<byte>.Empty,
                Span<byte>.Empty,
                tagBuffer,
                aadBuffer);

            BinaryPrimitives.WriteUInt32LittleEndian(frameHeader, EofSentinelChunkLength);
            await encryptedOutput.WriteAsync(frameHeader, ct).ConfigureAwait(false);
            await encryptedOutput.WriteAsync(tagBuffer, ct).ConfigureAwait(false);

            return header;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plainBuffer.AsSpan(0, ChunkPlaintextSizeBytes));
            ArrayPool<byte>.Shared.Return(plainBuffer);
            ArrayPool<byte>.Shared.Return(cipherBuffer);
        }
    }

    /// <summary>
    /// Decrypts and authenticates an <c>APPCAP01</c> stream into <paramref name="plaintextOutput"/>,
    /// rejecting tampered headers, modified/reordered chunks, missing EOF sentinels, or trailing bytes.
    /// </summary>
    public static async Task<ArchiveEnvelopeHeader> DecryptStreamAsync(
        Stream encryptedInput,
        Stream plaintextOutput,
        ArchiveCredentials credentials,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(encryptedInput);
        ArgumentNullException.ThrowIfNull(plaintextOutput);
        ArgumentNullException.ThrowIfNull(credentials);
        ct.ThrowIfCancellationRequested();

        var headerBytes = new byte[ArchiveEnvelopeHeader.HeaderSizeBytes];
        var headerRead = await ReadAtMostAsync(encryptedInput, headerBytes, ct).ConfigureAwait(false);
        if (headerRead < ArchiveEnvelopeHeader.HeaderSizeBytes)
        {
            throw new InvalidDataException(
                $"Encrypted capsule header is truncated (expected {ArchiveEnvelopeHeader.HeaderSizeBytes} bytes, got {headerRead}).");
        }

        var header = ArchiveEnvelopeHeader.Parse(headerBytes);
        if (header.CipherSuite != credentials.CipherSuite)
        {
            throw new InvalidOperationException(
                $"Archive requires cipher suite '{header.CipherSuite}', but credentials were supplied for '{credentials.CipherSuite}'.");
        }

        var key = DeriveKey(header, credentials);
        var cipherBuffer = ArrayPool<byte>.Shared.Rent(ChunkPlaintextSizeBytes);
        var plainBuffer = ArrayPool<byte>.Shared.Rent(ChunkPlaintextSizeBytes);
        var frameHeader = new byte[sizeof(uint)];
        var tagBuffer = new byte[GcmTagSizeBytes];
        var nonceBuffer = new byte[ArchiveEnvelopeHeader.BaseNonceSizeBytes];
        var aadBuffer = new byte[AadSizeBytes];

        try
        {
            using var aesGcm = new AesGcm(key, GcmTagSizeBytes);
            ulong chunkIndex = 0;
            var sawEofSentinel = false;

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                var lenRead = await ReadAtMostAsync(encryptedInput, frameHeader, ct).ConfigureAwait(false);
                if (lenRead == 0)
                {
                    break;
                }

                if (lenRead < sizeof(uint))
                {
                    throw new InvalidDataException("Encrypted capsule stream is truncated inside chunk length header.");
                }

                var chunkLength = BinaryPrimitives.ReadUInt32LittleEndian(frameHeader);
                if (chunkLength == EofSentinelChunkLength)
                {
                    var eofTagRead = await ReadAtMostAsync(encryptedInput, tagBuffer, ct).ConfigureAwait(false);
                    if (eofTagRead < GcmTagSizeBytes)
                    {
                        throw new InvalidDataException("Encrypted capsule EOF sentinel frame is truncated.");
                    }

                    DeriveChunkNonce(header.BaseNonce, chunkIndex, nonceBuffer);
                    BuildChunkAad(headerBytes, chunkIndex, EofSentinelChunkLength, aadBuffer);

                    aesGcm.Decrypt(
                        nonceBuffer,
                        ReadOnlySpan<byte>.Empty,
                        tagBuffer,
                        Span<byte>.Empty,
                        aadBuffer);

                    var trailingProbe = new byte[1];
                    if (await encryptedInput.ReadAsync(trailingProbe, ct).ConfigureAwait(false) > 0)
                    {
                        throw new InvalidDataException("Encrypted capsule contains unexpected trailing bytes after EOF sentinel.");
                    }

                    sawEofSentinel = true;
                    break;
                }

                if (chunkLength == 0 || chunkLength > ChunkPlaintextSizeBytes)
                {
                    throw new InvalidDataException(
                        $"Invalid encrypted chunk length {chunkLength} at chunk {chunkIndex} (must be 1..{ChunkPlaintextSizeBytes} or EOF sentinel).");
                }

                var lengthInt = (int)chunkLength;
                var cipherRead = await ReadAtMostAsync(encryptedInput, cipherBuffer.AsMemory(0, lengthInt), ct).ConfigureAwait(false);
                if (cipherRead < lengthInt)
                {
                    throw new InvalidDataException($"Encrypted capsule chunk {chunkIndex} ciphertext is truncated.");
                }

                var tagRead = await ReadAtMostAsync(encryptedInput, tagBuffer, ct).ConfigureAwait(false);
                if (tagRead < GcmTagSizeBytes)
                {
                    throw new InvalidDataException($"Encrypted capsule chunk {chunkIndex} authentication tag is truncated.");
                }

                DeriveChunkNonce(header.BaseNonce, chunkIndex, nonceBuffer);
                BuildChunkAad(headerBytes, chunkIndex, chunkLength, aadBuffer);

                aesGcm.Decrypt(
                    nonceBuffer,
                    cipherBuffer.AsSpan(0, lengthInt),
                    tagBuffer,
                    plainBuffer.AsSpan(0, lengthInt),
                    aadBuffer);

                await plaintextOutput.WriteAsync(plainBuffer.AsMemory(0, lengthInt), ct).ConfigureAwait(false);
                chunkIndex++;
            }

            if (!sawEofSentinel)
            {
                throw new InvalidDataException("Encrypted capsule stream ended without an authenticated EOF sentinel frame.");
            }

            return header;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plainBuffer.AsSpan(0, ChunkPlaintextSizeBytes));
            ArrayPool<byte>.Shared.Return(cipherBuffer);
            ArrayPool<byte>.Shared.Return(plainBuffer);
        }
    }

    internal static byte[] DeriveKey(ArchiveEnvelopeHeader header, ArchiveCredentials credentials)
    {
        return header.CipherSuite switch
        {
            ArchiveCipherSuite.Argon2idAes256Gcm64K => DeriveArgon2idKey(header, credentials.SecretBytes),
            ArchiveCipherSuite.HkdfSha256Aes256Gcm64K => DeriveHkdfKey(header, credentials.SecretBytes),
            _ => throw new InvalidDataException($"Unsupported APPCAP01 cipher suite '{header.CipherSuite}'.")
        };
    }

    internal static void DeriveChunkNonce(ReadOnlySpan<byte> baseNonce, ulong chunkIndex, Span<byte> destination)
    {
        baseNonce[..4].CopyTo(destination[..4]);
        var counter = BinaryPrimitives.ReadUInt64LittleEndian(baseNonce.Slice(4, 8)) ^ chunkIndex;
        BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(4, 8), counter);
    }

    internal static void BuildChunkAad(
        ReadOnlySpan<byte> headerBytes,
        ulong chunkIndex,
        uint chunkLength,
        Span<byte> destination)
    {
        headerBytes[..ArchiveEnvelopeHeader.HeaderSizeBytes].CopyTo(destination[..ArchiveEnvelopeHeader.HeaderSizeBytes]);
        BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(ArchiveEnvelopeHeader.HeaderSizeBytes, sizeof(ulong)), chunkIndex);
        BinaryPrimitives.WriteUInt32LittleEndian(
            destination.Slice(ArchiveEnvelopeHeader.HeaderSizeBytes + sizeof(ulong), sizeof(uint)),
            chunkLength);
    }

    private static byte[] DeriveHkdfKey(ArchiveEnvelopeHeader header, ReadOnlySpan<byte> keyfileBytes)
    {
        var key = new byte[KeySizeBytes];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, keyfileBytes, key, header.Salt, HkdfInfo);
        return key;
    }

    private static byte[] DeriveArgon2idKey(ArchiveEnvelopeHeader header, ReadOnlySpan<byte> passwordBytes)
    {
        var passwordCopy = passwordBytes.ToArray();
        try
        {
            var config = new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                TimeCost = checked((int)header.Iterations),
                MemoryCost = checked((int)header.MemoryKiB),
                Lanes = header.Parallelism,
                Threads = header.Parallelism,
                Password = passwordCopy,
                Salt = header.Salt,
                HashLength = KeySizeBytes
            };

            using var argon2 = new Argon2(config);
            using SecureArray<byte> hash = argon2.Hash();
            return hash.Buffer.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordCopy);
        }
    }

    private static async Task<int> ReadFullChunkAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[total..], ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static async Task<int> ReadAtMostAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[total..], ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }
}

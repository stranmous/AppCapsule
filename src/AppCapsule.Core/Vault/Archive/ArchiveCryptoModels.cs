using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace AppCapsule.Core.Vault.Archive;

/// <summary>
/// Supported key-derivation + AEAD cipher suites in the <c>APPCAP01</c> archive envelope (Spec §6).
/// </summary>
public enum ArchiveCipherSuite : byte
{
    /// <summary>
    /// Password-derived Argon2id KDF + 64 KiB chunked AES-256-GCM.
    /// </summary>
    Argon2idAes256Gcm64K = 1,

    /// <summary>
    /// Keyfile-derived HKDF-SHA256 KDF + 64 KiB chunked AES-256-GCM.
    /// </summary>
    HkdfSha256Aes256Gcm64K = 2
}

/// <summary>
/// Fixed 48-byte binary header of an encrypted <c>APPCAP01</c> <c>.capsule</c> archive.
/// </summary>
public sealed record ArchiveEnvelopeHeader
{
    public const int HeaderSizeBytes = 48;
    public const ushort CurrentFormatVersion = 1;
    public const int SaltSizeBytes = 16;
    public const int BaseNonceSizeBytes = 12;

    public const uint DefaultArgon2MemoryKiB = 65_536;
    public const uint DefaultArgon2Iterations = 3;
    public const byte DefaultArgon2Parallelism = 4;

    public const uint MinArgon2MemoryKiB = 8;
    public const uint MaxArgon2MemoryKiB = 1_048_576; // 1 GiB upper safety cap
    public const uint MaxArgon2Iterations = 64;
    public const byte MaxArgon2Parallelism = 64;

    public static ReadOnlySpan<byte> MagicBytes => "APPCAP01"u8;

    public ushort FormatVersion { get; init; } = CurrentFormatVersion;
    public ArchiveCipherSuite CipherSuite { get; init; }
    public uint MemoryKiB { get; init; }
    public uint Iterations { get; init; }
    public byte Parallelism { get; init; }
    public byte[] Salt { get; init; } = [];
    public byte[] BaseNonce { get; init; } = [];

    /// <summary>
    /// Serializes this header into a 48-byte span matching Spec §6 byte-for-byte.
    /// </summary>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < HeaderSizeBytes)
        {
            throw new ArgumentException($"Destination buffer must be at least {HeaderSizeBytes} bytes.", nameof(destination));
        }

        Validate();

        MagicBytes.CopyTo(destination[..8]);
        BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(8, 2), FormatVersion);
        destination[10] = (byte)CipherSuite;
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(11, 4), MemoryKiB);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(15, 4), Iterations);
        destination[19] = Parallelism;
        Salt.AsSpan().CopyTo(destination.Slice(20, SaltSizeBytes));
        BaseNonce.AsSpan().CopyTo(destination.Slice(36, BaseNonceSizeBytes));
    }

    /// <summary>
    /// Parses and validates a 48-byte <c>APPCAP01</c> envelope header.
    /// </summary>
    public static ArchiveEnvelopeHeader Parse(ReadOnlySpan<byte> source)
    {
        if (source.Length < HeaderSizeBytes)
        {
            throw new InvalidDataException($"Encrypted capsule header is truncated (expected {HeaderSizeBytes} bytes, got {source.Length}).");
        }

        if (!source[..8].SequenceEqual(MagicBytes))
        {
            throw new InvalidDataException("Invalid capsule envelope magic (expected 'APPCAP01').");
        }

        var version = BinaryPrimitives.ReadUInt16LittleEndian(source.Slice(8, 2));
        if (version != CurrentFormatVersion)
        {
            throw new InvalidDataException($"Unsupported APPCAP01 format version {version} (supported: {CurrentFormatVersion}).");
        }

        var suiteByte = source[10];
        if (!Enum.IsDefined((ArchiveCipherSuite)suiteByte))
        {
            throw new InvalidDataException($"Unsupported APPCAP01 cipher suite id {suiteByte}.");
        }

        var header = new ArchiveEnvelopeHeader
        {
            FormatVersion = version,
            CipherSuite = (ArchiveCipherSuite)suiteByte,
            MemoryKiB = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(11, 4)),
            Iterations = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(15, 4)),
            Parallelism = source[19],
            Salt = source.Slice(20, SaltSizeBytes).ToArray(),
            BaseNonce = source.Slice(36, BaseNonceSizeBytes).ToArray()
        };

        header.Validate();
        return header;
    }

    public void Validate()
    {
        if (FormatVersion != CurrentFormatVersion)
        {
            throw new InvalidDataException($"Unsupported APPCAP01 format version {FormatVersion}.");
        }

        if (Salt.Length != SaltSizeBytes)
        {
            throw new InvalidDataException($"Header salt must be exactly {SaltSizeBytes} bytes.");
        }

        if (BaseNonce.Length != BaseNonceSizeBytes)
        {
            throw new InvalidDataException($"Header base nonce must be exactly {BaseNonceSizeBytes} bytes.");
        }

        switch (CipherSuite)
        {
            case ArchiveCipherSuite.Argon2idAes256Gcm64K:
                if (MemoryKiB < MinArgon2MemoryKiB || MemoryKiB > MaxArgon2MemoryKiB)
                {
                    throw new InvalidDataException(
                        $"Argon2id MemoryKiB ({MemoryKiB}) is outside the permitted range [{MinArgon2MemoryKiB}, {MaxArgon2MemoryKiB}].");
                }

                if (Iterations < 1 || Iterations > MaxArgon2Iterations)
                {
                    throw new InvalidDataException(
                        $"Argon2id Iterations ({Iterations}) is outside the permitted range [1, {MaxArgon2Iterations}].");
                }

                if (Parallelism < 1 || Parallelism > MaxArgon2Parallelism)
                {
                    throw new InvalidDataException(
                        $"Argon2id Parallelism ({Parallelism}) is outside the permitted range [1, {MaxArgon2Parallelism}].");
                }

                break;

            case ArchiveCipherSuite.HkdfSha256Aes256Gcm64K:
                if (MemoryKiB != 0 || Iterations != 0 || Parallelism != 0)
                {
                    throw new InvalidDataException(
                        "HKDF-SHA256 keyfile suite requires MemoryKiB=0, Iterations=0, and Parallelism=0.");
                }

                break;

            default:
                throw new InvalidDataException($"Unsupported APPCAP01 cipher suite '{CipherSuite}'.");
        }
    }
}

/// <summary>
/// Encryption/decryption credentials (password or keyfile bytes) for <c>APPCAP01</c> archives.
/// </summary>
public sealed class ArchiveCredentials : IDisposable
{
    private readonly byte[] _secretBytes;
    private bool _disposed;

    private ArchiveCredentials(ArchiveCipherSuite cipherSuite, byte[] secretBytes)
    {
        CipherSuite = cipherSuite;
        _secretBytes = secretBytes;
    }

    public ArchiveCipherSuite CipherSuite { get; }

    public ReadOnlySpan<byte> SecretBytes
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _secretBytes;
        }
    }

    public static ArchiveCredentials FromPassword(string password)
    {
        if (string.IsNullOrEmpty(password))
        {
            throw new ArgumentException("Password must not be empty.", nameof(password));
        }

        return new ArchiveCredentials(ArchiveCipherSuite.Argon2idAes256Gcm64K, Encoding.UTF8.GetBytes(password));
    }

    public static ArchiveCredentials FromKeyfileBytes(ReadOnlySpan<byte> keyBytes)
    {
        if (keyBytes.IsEmpty)
        {
            throw new ArgumentException("Keyfile bytes must not be empty.", nameof(keyBytes));
        }

        return new ArchiveCredentials(ArchiveCipherSuite.HkdfSha256Aes256Gcm64K, keyBytes.ToArray());
    }

    public static ArchiveCredentials FromKeyfilePath(string keyfilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyfilePath);
        var bytes = File.ReadAllBytes(keyfilePath);
        if (bytes.Length == 0)
        {
            throw new InvalidDataException($"Keyfile '{keyfilePath}' is empty.");
        }

        return new ArchiveCredentials(ArchiveCipherSuite.HkdfSha256Aes256Gcm64K, bytes);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_secretBytes);
        _disposed = true;
    }

    public override string ToString() => $"ArchiveCredentials({CipherSuite})";
}

/// <summary>
/// Options controlling <c>APPCAP01</c> stream encryption parameters.
/// </summary>
public sealed record ArchiveEncryptionOptions
{
    public required ArchiveCredentials Credentials { get; init; }
    public uint Argon2MemoryKiB { get; init; } = ArchiveEnvelopeHeader.DefaultArgon2MemoryKiB;
    public uint Argon2Iterations { get; init; } = ArchiveEnvelopeHeader.DefaultArgon2Iterations;
    public byte Argon2Parallelism { get; init; } = ArchiveEnvelopeHeader.DefaultArgon2Parallelism;
}

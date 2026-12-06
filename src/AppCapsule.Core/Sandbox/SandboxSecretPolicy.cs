using System.Security.Cryptography;

namespace AppCapsule.Core.Sandbox;

/// <summary>
/// Exception thrown when a Windows Sandbox verification request violates Spec §8.8 secret hygiene rules.
/// </summary>
public sealed class SandboxSecretPolicyException : InvalidOperationException
{
    public SandboxSecretPolicyException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Outcome of evaluating <see cref="SandboxSecretPolicy"/> for a sandbox verification run.
/// </summary>
public sealed record SandboxSecretPolicyDecision(
    bool Allowed,
    bool RequiresEphemeralKeyfile,
    bool MountsPrivateKeys,
    string Reason);

/// <summary>
/// Enforces Spec §8.8 sandbox secret hygiene: blocks mounting capsules or keyfiles that expose
/// private keys inside Windows Sandbox unless <see cref="SandboxRunOptions.AllowSandboxSecrets"/> is
/// explicitly enabled, and provides deterministic zeroing/cleanup for ephemeral test keyfiles.
/// </summary>
public static class SandboxSecretPolicy
{
    /// <summary>
    /// Evaluates whether mounting the target capsule/keyfile into Windows Sandbox is permitted.
    /// </summary>
    public static SandboxSecretPolicyDecision Evaluate(
        SandboxRunOptions options,
        bool archiveContainsPrivateKeys,
        bool archiveIsEncrypted)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (archiveContainsPrivateKeys && !options.AllowSandboxSecrets)
        {
            return new SandboxSecretPolicyDecision(
                Allowed: false,
                RequiresEphemeralKeyfile: false,
                MountsPrivateKeys: true,
                Reason: "Refusing to mount a capsule containing private keys into Windows Sandbox. Scrub private keys from the verification capsule or pass --allow-sandbox-secrets explicitly.");
        }

        if (archiveContainsPrivateKeys && !archiveIsEncrypted)
        {
            return new SandboxSecretPolicyDecision(
                Allowed: false,
                RequiresEphemeralKeyfile: false,
                MountsPrivateKeys: true,
                Reason: "Refusing to mount an unencrypted capsule containing private keys into Windows Sandbox.");
        }

        var requiresEphemeralKeyfile = archiveIsEncrypted && string.IsNullOrWhiteSpace(options.KeyFilePath);
        return new SandboxSecretPolicyDecision(
            Allowed: true,
            RequiresEphemeralKeyfile: requiresEphemeralKeyfile,
            MountsPrivateKeys: archiveContainsPrivateKeys,
            Reason: archiveContainsPrivateKeys
                ? "Encrypted private-key capsule permitted because AllowSandboxSecrets is enabled."
                : (archiveIsEncrypted
                    ? "Encrypted capsule without private keys permitted."
                    : "Unencrypted scrubbed capsule permitted."));
    }

    /// <summary>
    /// Validates sandbox secret hygiene and throws <see cref="SandboxSecretPolicyException"/> if blocked.
    /// </summary>
    public static SandboxSecretPolicyDecision EnsureAllowed(
        SandboxRunOptions options,
        bool archiveContainsPrivateKeys,
        bool archiveIsEncrypted)
    {
        var decision = Evaluate(options, archiveContainsPrivateKeys, archiveIsEncrypted);
        if (!decision.Allowed)
        {
            throw new SandboxSecretPolicyException(decision.Reason);
        }

        return decision;
    }

    /// <summary>
    /// Writes an ephemeral keyfile under <paramref name="directory"/> and returns an
    /// <see cref="EphemeralSandboxKeyfile"/> scope that overwrites it with zeros and deletes it on dispose.
    /// </summary>
    public static EphemeralSandboxKeyfile CreateEphemeralKeyfile(
        string directory,
        ReadOnlySpan<byte> keyBytes,
        string fileName = "ephemeral-verify.key")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (keyBytes.IsEmpty)
        {
            throw new ArgumentException("Ephemeral keyfile bytes must not be empty.", nameof(keyBytes));
        }

        if (fileName.Contains('/', StringComparison.Ordinal) ||
            fileName.Contains('\\', StringComparison.Ordinal) ||
            fileName.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException("Ephemeral keyfile name must be a simple filename.", nameof(fileName));
        }

        Directory.CreateDirectory(directory);
        var fullPath = Path.Combine(directory, fileName);
        File.WriteAllBytes(fullPath, keyBytes.ToArray());
        return new EphemeralSandboxKeyfile(fullPath, keyBytes.Length);
    }
}

/// <summary>
/// Disposable scope that tracks an ephemeral sandbox keyfile and zeroes + deletes it on cleanup.
/// </summary>
public sealed class EphemeralSandboxKeyfile : IDisposable
{
    private readonly int _byteLength;
    private bool _disposed;

    internal EphemeralSandboxKeyfile(string filePath, int byteLength)
    {
        FilePath = filePath;
        _byteLength = byteLength;
    }

    public string FilePath { get; }

    public string FileName => Path.GetFileName(FilePath);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            if (File.Exists(FilePath))
            {
                var zeros = new byte[Math.Max(_byteLength, 64)];
                using (var fs = new FileStream(FilePath, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    fs.Write(zeros, 0, zeros.Length);
                    fs.Flush(flushToDisk: true);
                }

                CryptographicOperations.ZeroMemory(zeros);
                File.Delete(FilePath);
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

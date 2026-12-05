namespace AppCapsule.Core.Vault.Archive;

/// <summary>
/// Platform-agnostic boundary for protecting and unprotecting sensitive vault blobs at rest
/// (implemented on Windows via <c>ProtectedData</c> / DPAPI <c>CurrentUser</c> in <c>AppCapsule.Windows</c>).
/// </summary>
public interface IVaultBlobProtector
{
    /// <summary>
    /// Wraps <paramref name="plaintext"/> for at-rest vault storage.
    /// </summary>
    byte[] Protect(ReadOnlySpan<byte> plaintext);

    /// <summary>
    /// Unwraps <paramref name="protectedBytes"/> back to plaintext for authorized encrypted export or restore.
    /// </summary>
    byte[] Unprotect(ReadOnlySpan<byte> protectedBytes);
}

/// <summary>
/// Default fail-closed protector used on non-Windows hosts or when no DPAPI protector is configured.
/// </summary>
public sealed class UnsupportedVaultBlobProtector : IVaultBlobProtector
{
    public static UnsupportedVaultBlobProtector Instance { get; } = new();

    private UnsupportedVaultBlobProtector()
    {
    }

    public byte[] Protect(ReadOnlySpan<byte> plaintext) =>
        throw new PlatformNotSupportedException(
            "DPAPI vault blob protection is only available on Windows via a configured IVaultBlobProtector.");

    public byte[] Unprotect(ReadOnlySpan<byte> protectedBytes) =>
        throw new PlatformNotSupportedException(
            "DPAPI-protected vault blobs cannot be unwrapped without a Windows IVaultBlobProtector.");
}

using System.Security.Cryptography;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Windows.Security;

/// <summary>
/// Windows DPAPI (<c>CurrentUser</c>) protector implementing <see cref="IVaultBlobProtector"/>
/// to wrap optional raw private keys at rest inside <c>vault/blobs/</c> (Spec §8.3).
/// </summary>
public sealed class WindowsDpapiBlobProtector : IVaultBlobProtector
{
    // Domain-separation entropy bound to AppCapsule vault blobs (safe to keep constant, non-secret).
    private static ReadOnlySpan<byte> EntropyBytes => "AppCapsule.Vault.DPAPI.v1"u8;

    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        var copy = plaintext.ToArray();
        try
        {
            return ProtectedData.Protect(copy, EntropyBytes.ToArray(), DataProtectionScope.CurrentUser);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    public byte[] Unprotect(ReadOnlySpan<byte> protectedBytes)
    {
        return ProtectedData.Unprotect(
            protectedBytes.ToArray(),
            EntropyBytes.ToArray(),
            DataProtectionScope.CurrentUser);
    }
}

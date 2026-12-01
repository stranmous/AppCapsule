namespace AppCapsule.Core.Vault;

/// <summary>
/// Resolves directory and file paths inside an AppCapsule content-addressable vault.
/// </summary>
public sealed record VaultPaths
{
    public VaultPaths(string root)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        Root = Path.GetFullPath(root);
    }

    public string Root { get; init; }

    public string CatalogDbPath => Path.Combine(Root, "catalog.db");

    public string BlobsDir => Path.Combine(Root, "blobs");

    public string CustomAdaptersDir => Path.Combine(Root, "custom-adapters");

    public string TxDir => Path.Combine(Root, "tx");

    public string StagingDir => Path.Combine(Root, "staging");

    /// <summary>
    /// Resolves the default vault root (<c>%LOCALAPPDATA%\AppCapsule\vault</c>),
    /// or the <c>APPCAPSULE_VAULT</c> environment variable when set.
    /// </summary>
    public static VaultPaths Default()
    {
        var envOverride = Environment.GetEnvironmentVariable("APPCAPSULE_VAULT");
        if (!string.IsNullOrWhiteSpace(envOverride))
        {
            return new VaultPaths(envOverride);
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                "AppData",
                "Local");
        }

        return new VaultPaths(Path.Combine(localAppData, "AppCapsule", "vault"));
    }

    /// <summary>
    /// Creates all standard vault directories if they do not already exist.
    /// </summary>
    public void EnsureDirectories()
    {
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(BlobsDir);
        Directory.CreateDirectory(CustomAdaptersDir);
        Directory.CreateDirectory(TxDir);
        Directory.CreateDirectory(StagingDir);
    }

    internal string GetBlobFilePath(string normalizedSha256) =>
        Path.Combine(BlobsDir, normalizedSha256[..2], normalizedSha256[2..4], $"{normalizedSha256}.blob");
}

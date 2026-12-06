using System.Security.Cryptography;
using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Windows.Hooks;
using AppCapsule.Windows.Security;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Security;

public sealed class WindowsDpapiBlobProtectorTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_DpapiTests_{Guid.NewGuid():N}");

    public WindowsDpapiBlobProtectorTests()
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
    public void Protect_And_Unprotect_RoundTripsPlaintext_AndUsesRandomCiphertext()
    {
        var protector = new WindowsDpapiBlobProtector();
        var secret = Encoding.UTF8.GetBytes("-----BEGIN OPENSSH PRIVATE KEY-----\ntest-material\n-----END OPENSSH PRIVATE KEY-----\n");

        var protectedA = protector.Protect(secret);
        var protectedB = protector.Protect(secret);

        Assert.NotEqual(secret, protectedA);
        Assert.NotEqual(protectedA, protectedB); // DPAPI includes random entropy/IV per Protect call
        Assert.Equal(secret, protector.Unprotect(protectedA));
        Assert.Equal(secret, protector.Unprotect(protectedB));
    }

    [Fact]
    public void Unprotect_TamperedCiphertext_ThrowsCryptographicException()
    {
        var protector = new WindowsDpapiBlobProtector();
        var secret = Encoding.UTF8.GetBytes("super-secret-ssh-private-key");
        var protectedBytes = protector.Protect(secret);
        protectedBytes[^1] ^= 0xFF;

        Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect(protectedBytes));
    }

    [Fact]
    public async Task EndToEnd_IncludePrivateKeys_ProtectsAtRest_ExportsEncrypted_ImportsAndRestoresCleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var sourceUser = Path.Combine(_tempRoot, "src-user");
        var targetUser = Path.Combine(_tempRoot, "dst-user");
        var sshSrc = Path.Combine(sourceUser, ".ssh");
        Directory.CreateDirectory(sshSrc);
        Directory.CreateDirectory(targetUser);

        var privateKeyText = "-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-key-material-line-1\n-----END OPENSSH PRIVATE KEY-----\n";
        var privateKeyBytes = Encoding.UTF8.GetBytes(privateKeyText);
        var publicKeyText = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestPublicKeyBlobForDpapiRoundTrip alice@appcapsule\n";
        var sshConfigText = "Host devbox\n    HostName 10.0.0.42\n    IdentityFile ~/.ssh/id_ed25519\n";

        await File.WriteAllBytesAsync(Path.Combine(sshSrc, "id_ed25519"), privateKeyBytes, ct);
        await File.WriteAllTextAsync(Path.Combine(sshSrc, "id_ed25519.pub"), publicKeyText, ct);
        await File.WriteAllTextAsync(Path.Combine(sshSrc, "config"), sshConfigText, ct);

        var sshManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-ssh-safe",
            Name = "SSH Config & Keys",
            Version = "1.0.0",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "ssh-safe",
                    Type = PrimitiveType.CustomHook,
                    HookId = "ssh-fingerprint",
                    RestoreMode = RestoreMode.Merge,
                    RewritePaths = true
                }
            ]
        };

        var protector = new WindowsDpapiBlobProtector();
        var hooks = new Dictionary<string, ICustomAdapterHook>(StringComparer.Ordinal)
        {
            ["ssh-fingerprint"] = new SshFingerprintHook()
        };

        var srcVaultPaths = new VaultPaths(Path.Combine(_tempRoot, "src-vault"));
        var srcRepo = new VaultRepository(srcVaultPaths);
        var srcBlobs = new BlobStore(srcVaultPaths);
        var orchestrator = new CaptureOrchestrator(srcRepo, srcBlobs, hooks, blobProtector: protector);

        var bundle = await orchestrator.CaptureAsync(new CaptureRequest
        {
            Source = new SyntheticDiskSource(sourceUser, "alice"),
            Adapters = [sshManifest],
            Kind = SnapshotKind.Manual,
            Label = "SSH + Private Keys",
            IncludePrivateKeys = true
        }, ct);

        var privEntry = Assert.Single(bundle.Entries, static e => e.LogicalPath.EndsWith("/id_ed25519", StringComparison.Ordinal));
        var blobMeta = await srcRepo.GetBlobMetadataAsync(privEntry.RawSha256, ct);
        Assert.NotNull(blobMeta);
        Assert.True(blobMeta.IsDpapiProtected);

        // Plaintext private key must NOT appear on disk unencrypted in vault/blobs
        var plainUnwrap = await srcBlobs.GetProtectedAsync(privEntry.RawSha256, protector, ct);
        Assert.Equal(privateKeyBytes, plainUnwrap);
        await Assert.ThrowsAsync<InvalidDataException>(() => srcBlobs.GetAsync(privEntry.RawSha256, ct));

        var archiveService = new CapsuleArchiveService();
        var unencryptedPath = Path.Combine(_tempRoot, "bad.capsule");
        await Assert.ThrowsAsync<CapsuleArchiveSecurityException>(() =>
            archiveService.ExportAsync(bundle, srcRepo, srcBlobs, unencryptedPath, options: null, ct));
        Assert.False(File.Exists(unencryptedPath));

        var encryptedPath = Path.Combine(_tempRoot, "ssh-keys.capsule");
        using var creds = ArchiveCredentials.FromKeyfileBytes("dpapi-e2e-keyfile-material-32bytes!"u8);
        var exportResult = await archiveService.ExportAsync(
            bundle,
            srcRepo,
            srcBlobs,
            encryptedPath,
            new CapsuleExportOptions
            {
                Encryption = new ArchiveEncryptionOptions { Credentials = creds },
                IncludePrivateKeys = true,
                BlobProtector = protector
            },
            ct);
        Assert.Equal(1, exportResult.IncludedPrivateKeyCount);

        // Import into a brand new vault and restore to targetUser
        var dstVaultPaths = new VaultPaths(Path.Combine(_tempRoot, "dst-vault"));
        var dstRepo = new VaultRepository(dstVaultPaths);
        await dstRepo.InitializeAsync(ct);
        var dstBlobs = new BlobStore(dstVaultPaths);

        var importResult = await archiveService.ImportToVaultAsync(encryptedPath, dstRepo, dstBlobs, creds, protector, ct);
        Assert.Equal(1, importResult.ImportedPrivateKeyCount);

        var dstSource = new SyntheticDiskSource(targetUser, "bob");
        var dstTarget = new SyntheticRestoreTarget();
        var planner = new RestorePlanner(dstRepo, dstBlobs, hooks, restoreTarget: dstTarget, blobProtector: protector);
        var plan = await planner.PlanAsync(new RestorePlanRequest
        {
            SnapshotId = importResult.SnapshotId,
            TargetSource = dstSource,
            Adapters = [sshManifest]
        }, ct);

        Assert.Empty(plan.ValidationErrors);
        Assert.Contains(plan.FileWrites, w => w.TargetPath.EndsWith(@"id_ed25519", StringComparison.OrdinalIgnoreCase));

        var coordinator = new RestoreTransactionCoordinator(dstVaultPaths, dstRepo, dstBlobs, dstSource, dstTarget, protector);
        var execResult = await coordinator.ExecuteAsync(plan, ct);
        Assert.True(execResult.Succeeded);

        var restoredPrivateKey = await File.ReadAllBytesAsync(Path.Combine(targetUser, ".ssh", "id_ed25519"), ct);
        Assert.Equal(privateKeyBytes, restoredPrivateKey);
    }

    private sealed class SyntheticDiskSource(string userProfileDir, string username) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;

        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = $"machine-{username}",
            Hostname = "DPAPI-TEST-PC",
            WindowsVersion = "10.0.26300.9974",
            Username = username
        };

        public IReadOnlyList<string> DiscoverUsers() => [username];

        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
        {
            KnownFolderToken.UserProfile => userProfileDir,
            KnownFolderToken.AppData => Path.Combine(userProfileDir, "AppData", "Roaming"),
            KnownFolderToken.LocalAppData => Path.Combine(userProfileDir, "AppData", "Local"),
            KnownFolderToken.ProgramData => Path.Combine(userProfileDir, "ProgramData"),
            _ => null
        };

        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => File.Exists(path);
        public Stream OpenRead(string path) => File.OpenRead(path);

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) =>
            Directory.Exists(root)
                ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
                : [];

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => File.ReadAllBytes(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }

    private sealed class SyntheticRestoreTarget : IRestoreTarget
    {
        public bool IsCurrentProcessElevated() => false;
        public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths) => [];
        public Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct) => Task.FromResult(true);

        public async Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
            await File.WriteAllBytesAsync(targetPath, bytes, ct);
        }

        public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct)
        {
            if (File.Exists(targetPath))
            {
                File.Delete(targetPath);
            }

            return Task.CompletedTask;
        }

        public Task ApplyRegistryTreeAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree, RestoreMode mode, CancellationToken ct) =>
            Task.CompletedTask;

        public Task RestoreRegistryFromSnapshotAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot? previousTree, CancellationToken ct) =>
            Task.CompletedTask;

        public Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct) =>
            Task.CompletedTask;
    }
}

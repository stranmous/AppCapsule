using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Windows.Sandbox;

/// <summary>
/// Full result of staging, executing, and parsing a Windows Sandbox verification run.
/// </summary>
public sealed record WindowsSandboxVerificationResult(
    SandboxReport Report,
    SandboxSecretPolicyDecision SecretDecision,
    bool StagedWingetConfig);

/// <summary>
/// Orchestrates staging <c>ro-input/</c>, <c>rw-output/</c>, <c>verify.ps1</c>, and <c>verify.wsb</c>,
/// invoking <see cref="ISandboxProcessRunner"/>, parsing <c>sandbox-report.json</c>, and cleaning temp artifacts (Spec §8.8).
/// </summary>
public sealed class WindowsSandboxVerificationService
{
    private readonly VaultRepository _repository;
    private readonly BlobStore _blobStore;
    private readonly CapsuleArchiveService _archiveService;
    private readonly IVaultBlobProtector _blobProtector;
    private readonly string _builtInAdaptersDir;
    private readonly string _customAdaptersDir;
    private readonly ISandboxProcessRunner _processRunner;
    private readonly string? _capsuleExecutablePath;
    private readonly SandboxWsbGenerator _wsbGenerator;
    private readonly SandboxVerifyScriptRenderer _scriptRenderer;

    public WindowsSandboxVerificationService(
        VaultRepository repository,
        BlobStore blobStore,
        CapsuleArchiveService archiveService,
        IVaultBlobProtector blobProtector,
        string builtInAdaptersDir,
        string customAdaptersDir,
        ISandboxProcessRunner? processRunner = null,
        string? capsuleExecutablePath = null,
        SandboxWsbGenerator? wsbGenerator = null,
        SandboxVerifyScriptRenderer? scriptRenderer = null)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        _blobStore = blobStore ?? throw new ArgumentNullException(nameof(blobStore));
        _archiveService = archiveService ?? throw new ArgumentNullException(nameof(archiveService));
        _blobProtector = blobProtector ?? throw new ArgumentNullException(nameof(blobProtector));
        _builtInAdaptersDir = builtInAdaptersDir ?? throw new ArgumentNullException(nameof(builtInAdaptersDir));
        _customAdaptersDir = customAdaptersDir ?? throw new ArgumentNullException(nameof(customAdaptersDir));
        _processRunner = processRunner ?? new WindowsSandboxProcessRunner();
        _capsuleExecutablePath = capsuleExecutablePath;
        _wsbGenerator = wsbGenerator ?? new SandboxWsbGenerator();
        _scriptRenderer = scriptRenderer ?? new SandboxVerifyScriptRenderer();
    }

    public async Task<WindowsSandboxVerificationResult> VerifyAsync(
        SandboxRunOptions options,
        ArchiveCredentials? sourceArchiveCredentials = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        ct.ThrowIfCancellationRequested();

        var rootDir = Path.Combine(
            Path.GetTempPath(),
            $"AppCapsule_Sandbox_{Guid.NewGuid():N}");
        var layout = SandboxWorkspaceLayout.CreateUnder(rootDir);
        Directory.CreateDirectory(layout.RoInputDir);
        Directory.CreateDirectory(layout.RwOutputDir);

        EphemeralSandboxKeyfile? ephemeralKeyfile = null;

        try
        {
            var stagedCapsulePath = Path.Combine(layout.RoInputDir, SandboxVerifyScriptRenderer.DefaultCapsuleFileName);
            CapsuleManifest manifest;
            SandboxSecretPolicyDecision secretDecision;
            var stagedWingetConfig = false;

            if (File.Exists(options.SnapshotOrCapsulePath))
            {
                var sourceArchivePath = Path.GetFullPath(options.SnapshotOrCapsulePath);
                var sourceEncrypted = IsAppCap01File(sourceArchivePath);
                if (sourceEncrypted && sourceArchiveCredentials is null)
                {
                    throw new ArgumentException(
                        $"Encrypted archive '{sourceArchivePath}' requires --password-stdin or --keyfile <path>.");
                }

                (manifest, _) = await _archiveService.ReadManifestAsync(sourceArchivePath, sourceArchiveCredentials, ct)
                    .ConfigureAwait(false);
                var containsPrivateKeys = manifest.IncludesPrivateKeys || manifest.Entries.Any(static e => e.IsPrivateKey);
                secretDecision = SandboxSecretPolicy.EnsureAllowed(options, containsPrivateKeys, sourceEncrypted);

                if (!sourceEncrypted)
                {
                    File.Copy(sourceArchivePath, stagedCapsulePath, overwrite: true);
                }
                else
                {
                    var keyBytes = await ResolveEphemeralSandboxKeyBytesAsync(options, ct).ConfigureAwait(false);
                    ephemeralKeyfile = SandboxSecretPolicy.CreateEphemeralKeyfile(layout.RoInputDir, keyBytes);
                    try
                    {
                        if (!string.IsNullOrWhiteSpace(options.KeyFilePath) &&
                            sourceArchiveCredentials!.CipherSuite == ArchiveCipherSuite.HkdfSha256Aes256Gcm64K)
                        {
                            // Source archive already decrypts directly with the staged keyfile.
                            File.Copy(sourceArchivePath, stagedCapsulePath, overwrite: true);
                        }
                        else
                        {
                            // Password-encrypted archive: re-pack into an ephemeral-keyfile encrypted archive in a temp subvault.
                            manifest = await RepackWithEphemeralKeyfileAsync(
                                rootDir,
                                sourceArchivePath,
                                sourceArchiveCredentials!,
                                ephemeralKeyfile.FilePath,
                                stagedCapsulePath,
                                containsPrivateKeys,
                                ct).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(keyBytes);
                    }
                }
            }
            else
            {
                await _repository.InitializeAsync(ct).ConfigureAwait(false);
                var bundle = await _repository.GetSnapshotAsync(options.SnapshotOrCapsulePath.Trim(), ct)
                    .ConfigureAwait(false)
                    ?? throw new KeyNotFoundException(
                        $"Snapshot '{options.SnapshotOrCapsulePath}' was not found in vault and does not exist as a .capsule file.");

                var dpapiShas = await CollectDpapiBlobShasAsync(bundle, ct).ConfigureAwait(false);
                var hasPrivateKeys = dpapiShas.Count > 0;

                if (hasPrivateKeys && options.AllowSandboxSecrets)
                {
                    secretDecision = SandboxSecretPolicy.EnsureAllowed(options, archiveContainsPrivateKeys: true, archiveIsEncrypted: true);
                    var keyBytes = RandomNumberGenerator.GetBytes(32);
                    try
                    {
                        ephemeralKeyfile = SandboxSecretPolicy.CreateEphemeralKeyfile(layout.RoInputDir, keyBytes);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(keyBytes);
                    }

                    using var keyCreds = ArchiveCredentials.FromKeyfilePath(ephemeralKeyfile.FilePath);
                    await _archiveService.ExportAsync(
                        bundle,
                        _repository,
                        _blobStore,
                        stagedCapsulePath,
                        new CapsuleExportOptions
                        {
                            Encryption = new ArchiveEncryptionOptions { Credentials = keyCreds },
                            IncludePrivateKeys = true,
                            BlobProtector = _blobProtector
                        },
                        ct).ConfigureAwait(false);
                }
                else
                {
                    // Scrub DPAPI private-key blobs when verifying a snapshot without --allow-sandbox-secrets (Spec §8.8).
                    var scrubbedBundle = dpapiShas.Count > 0
                        ? bundle with { Entries = bundle.Entries.Where(e => !dpapiShas.Contains(e.RawSha256)).ToList().AsReadOnly() }
                        : bundle;

                    secretDecision = SandboxSecretPolicy.EnsureAllowed(options, archiveContainsPrivateKeys: false, archiveIsEncrypted: false);
                    await _archiveService.ExportAsync(
                        scrubbedBundle,
                        _repository,
                        _blobStore,
                        stagedCapsulePath,
                        new CapsuleExportOptions { IncludePrivateKeys = false },
                        ct).ConfigureAwait(false);
                }

                using var snapshotCreds = ephemeralKeyfile is not null
                    ? ArchiveCredentials.FromKeyfilePath(ephemeralKeyfile.FilePath)
                    : null;
                (manifest, _) = await _archiveService.ReadManifestAsync(
                    stagedCapsulePath,
                    snapshotCreds,
                    ct).ConfigureAwait(false);
            }

            // Stage capsule.manifest.json & optional winget/config.winget beside verification.capsule for verify.ps1.
            using var manifestStageCreds = ephemeralKeyfile is not null
                ? ArchiveCredentials.FromKeyfilePath(ephemeralKeyfile.FilePath)
                : null;
            await StageManifestAndWingetAsync(
                stagedCapsulePath,
                manifestStageCreds,
                layout.RoInputDir,
                options.IncludeWingetConfig,
                ct).ConfigureAwait(false);

            stagedWingetConfig = File.Exists(Path.Combine(layout.RoInputDir, "winget", "config.winget"));
            var effectiveOptions = options with { IncludeWingetConfig = stagedWingetConfig };

            StageCapsuleExecutable(layout.RoInputDir);
            StageAdapters(layout.RoInputDir);

            await _scriptRenderer.WriteVerifyScriptAsync(
                layout,
                effectiveOptions,
                SandboxVerifyScriptRenderer.DefaultCapsuleFileName,
                ephemeralKeyfile?.FileName,
                ct).ConfigureAwait(false);

            await _wsbGenerator.WriteWsbFileAsync(layout, effectiveOptions, ct).ConfigureAwait(false);

            var processResult = await _processRunner.RunAsync(layout, effectiveOptions.EffectiveTimeout, ct)
                .ConfigureAwait(false);

            SandboxReport report;
            if (File.Exists(layout.ReportJsonPath))
            {
                report = await SandboxReportSerializer.ReadFromFileAsync(layout.ReportJsonPath, ct)
                    .ConfigureAwait(false);
            }
            else
            {
                var logExcerpt = File.Exists(layout.LogFilePath)
                    ? await File.ReadAllTextAsync(layout.LogFilePath, ct).ConfigureAwait(false)
                    : string.Empty;

                var reason = processResult.TimedOut
                    ? $"Windows Sandbox timed out after {effectiveOptions.EffectiveTimeoutSeconds}s before writing sandbox-report.json."
                    : $"Windows Sandbox exited (code {processResult.ExitCode}) without writing sandbox-report.json.";

                report = new SandboxReport
                {
                    Passed = false,
                    Failures = [new SandboxVerificationFailure { AdapterId = "sandbox-runner", Target = layout.ReportJsonPath, Reason = reason }],
                    UndoVerified = false,
                    DurationMs = (long)processResult.Elapsed.TotalMilliseconds,
                    ExitCode = processResult.ExitCode,
                    LogExcerpt = logExcerpt
                };
            }

            return new WindowsSandboxVerificationResult(report, secretDecision, stagedWingetConfig);
        }
        finally
        {
            ephemeralKeyfile?.Dispose();
            TryDeleteDirectory(rootDir);
        }
    }

    private static async Task<byte[]> ResolveEphemeralSandboxKeyBytesAsync(SandboxRunOptions options, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(options.KeyFilePath) && File.Exists(options.KeyFilePath))
        {
            return await File.ReadAllBytesAsync(options.KeyFilePath.Trim(), ct).ConfigureAwait(false);
        }

        return RandomNumberGenerator.GetBytes(32);
    }

    private async Task<CapsuleManifest> RepackWithEphemeralKeyfileAsync(
        string rootDir,
        string sourceArchivePath,
        ArchiveCredentials sourceCredentials,
        string ephemeralKeyfilePath,
        string destinationArchivePath,
        bool includePrivateKeys,
        CancellationToken ct)
    {
        var tempVaultRoot = Path.Combine(rootDir, "temp-repack-vault");
        var tempPaths = new VaultPaths(tempVaultRoot);
        var tempRepo = new VaultRepository(tempPaths);
        var tempBlobs = new BlobStore(tempPaths);
        await tempRepo.InitializeAsync(ct).ConfigureAwait(false);

        var import = await _archiveService.ImportToVaultAsync(
            sourceArchivePath,
            tempRepo,
            tempBlobs,
            sourceCredentials,
            _blobProtector,
            ct).ConfigureAwait(false);

        var bundle = await tempRepo.GetSnapshotAsync(import.SnapshotId, ct).ConfigureAwait(false)
            ?? throw new InvalidDataException($"Re-packed snapshot '{import.SnapshotId}' could not be loaded.");

        using var ephemeralCreds = ArchiveCredentials.FromKeyfilePath(ephemeralKeyfilePath);
        await _archiveService.ExportAsync(
            bundle,
            tempRepo,
            tempBlobs,
            destinationArchivePath,
            new CapsuleExportOptions
            {
                Encryption = new ArchiveEncryptionOptions { Credentials = ephemeralCreds },
                IncludePrivateKeys = includePrivateKeys,
                BlobProtector = _blobProtector
            },
            ct).ConfigureAwait(false);

        return import.Manifest;
    }

    private async Task<HashSet<string>> CollectDpapiBlobShasAsync(SnapshotBundle bundle, CancellationToken ct)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in bundle.Entries)
        {
            var meta = await _repository.GetBlobMetadataAsync(entry.RawSha256, ct).ConfigureAwait(false);
            if (meta is { IsDpapiProtected: true })
            {
                set.Add(entry.RawSha256);
            }
        }

        return set;
    }

    private static async Task StageManifestAndWingetAsync(
        string stagedCapsulePath,
        ArchiveCredentials? credentials,
        string roInputDir,
        bool includeWingetConfig,
        CancellationToken ct)
    {
        if (credentials is null && !IsAppCap01File(stagedCapsulePath))
        {
            using var zip = ZipFile.OpenRead(stagedCapsulePath);
            await ExtractManifestAndWingetEntriesAsync(zip, roInputDir, includeWingetConfig, ct).ConfigureAwait(false);
            return;
        }

        if (credentials is not null)
        {
            using var ms = new MemoryStream();
            await using (var fs = File.OpenRead(stagedCapsulePath))
            {
                await ArchiveEnvelopeCrypto.DecryptStreamAsync(fs, ms, credentials, ct).ConfigureAwait(false);
            }

            try
            {
                ms.Position = 0;
                using var zip = new ZipArchive(ms, ZipArchiveMode.Read, leaveOpen: true);
                await ExtractManifestAndWingetEntriesAsync(zip, roInputDir, includeWingetConfig, ct).ConfigureAwait(false);
            }
            finally
            {
                if (ms.TryGetBuffer(out var seg) && seg.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(seg.Array.AsSpan(seg.Offset, seg.Count));
                }
            }
        }
    }

    private static async Task ExtractManifestAndWingetEntriesAsync(
        ZipArchive zip,
        string roInputDir,
        bool includeWingetConfig,
        CancellationToken ct)
    {
        var manifestEntry = zip.GetEntry(CapsuleArchiveService.ManifestEntryName);
        if (manifestEntry is not null)
        {
            var manifestDest = Path.Combine(roInputDir, CapsuleArchiveService.ManifestEntryName);
            await using var src = manifestEntry.Open();
            await using var dst = File.Create(manifestDest);
            await src.CopyToAsync(dst, ct).ConfigureAwait(false);
        }

        if (!includeWingetConfig)
        {
            return;
        }

        var wingetEntry = zip.GetEntry(CapsuleArchiveService.WingetConfigEntryName);
        if (wingetEntry is not null)
        {
            var wingetDest = Path.Combine(roInputDir, "winget", "config.winget");
            Directory.CreateDirectory(Path.GetDirectoryName(wingetDest)!);
            await using var src = wingetEntry.Open();
            await using var dst = File.Create(wingetDest);
            await src.CopyToAsync(dst, ct).ConfigureAwait(false);
        }
    }

    private void StageCapsuleExecutable(string roInputDir)
    {
        var sourceExe = _capsuleExecutablePath;
        if (string.IsNullOrWhiteSpace(sourceExe))
        {
            var baseCandidate = Path.Combine(AppContext.BaseDirectory, "capsule.exe");
            sourceExe = File.Exists(baseCandidate) ? baseCandidate : Environment.ProcessPath;
        }

        if (string.IsNullOrWhiteSpace(sourceExe) || !File.Exists(sourceExe))
        {
            throw new FileNotFoundException(
                "Could not locate portable capsule.exe to stage into Windows Sandbox ro-input.");
        }

        var destExe = Path.Combine(roInputDir, "capsule.exe");
        File.Copy(sourceExe, destExe, overwrite: true);
    }

    private void StageAdapters(string roInputDir)
    {
        var destRoot = Path.Combine(roInputDir, "adapters");
        if (Directory.Exists(_builtInAdaptersDir))
        {
            CopyDirectoryRecursive(_builtInAdaptersDir, destRoot);
        }

        if (Directory.Exists(_customAdaptersDir))
        {
            var customDest = Path.Combine(destRoot, "custom");
            CopyDirectoryRecursive(_customAdaptersDir, customDest);
        }
    }

    private static void CopyDirectoryRecursive(string sourceDir, string destDir)
    {
        Directory.CreateDirectory(destDir);
        foreach (var file in Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(sourceDir, file);
            var destPath = Path.Combine(destDir, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(destPath)!);
            File.Copy(file, destPath, overwrite: true);
        }
    }

    private static bool IsAppCap01File(string path)
    {
        Span<byte> header = stackalloc byte[8];
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var read = fs.Read(header);
        return read == 8 && ArchiveEnvelopeCrypto.HasAppCap01Magic(header);
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup of temp staging folder.
        }
    }
}

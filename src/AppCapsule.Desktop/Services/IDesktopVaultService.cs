using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Desktop.Services;

/// <summary>
/// Application service facade connecting Desktop ViewModels to <c>AppCapsule.Core</c>
/// (<see cref="VaultRepository"/>, <see cref="BlobStore"/>, <see cref="AdapterLoader"/>,
/// <see cref="VaultGarbageCollector"/>, <see cref="CapsuleArchiveService"/>, <see cref="GitDirExporter"/>,
/// and <see cref="OfflineDriveSource"/>).
/// </summary>
public interface IDesktopVaultService
{
    Task<DesktopDashboardSnapshot> LoadDashboardAsync(string? profileName = null, CancellationToken ct = default);

    Task<IReadOnlyList<string>> LoadProfileNamesAsync(CancellationToken ct = default);

    Task<IReadOnlyList<DesktopAdapterSummary>> LoadAdaptersAsync(string? profileName = null, CancellationToken ct = default);

    Task<IReadOnlyList<SnapshotRecord>> LoadSnapshotsAsync(CancellationToken ct = default);

    Task SetSnapshotPinnedAsync(string snapshotId, bool pinned, CancellationToken ct = default);

    Task<VaultGcResult> PreviewGarbageCollectionAsync(VaultGcOptions options, CancellationToken ct = default);

    Task<DesktopOperationStatus> ExportSnapshotAsync(DesktopSnapshotExportRequest request, CancellationToken ct = default);

    Task<IReadOnlyList<DesktopDiffRow>> ComputeSemanticDiffAsync(
        string snapshotIdA,
        string snapshotIdB,
        bool includeNoise,
        CancellationToken ct = default);

    Task<DesktopRestorePreview> PreviewRestoreAsync(
        string snapshotId,
        IReadOnlyDictionary<string, string> volumeMappings,
        CancellationToken ct = default);

    Task<DesktopOperationStatus> ApplyRestoreAsync(
        string snapshotId,
        IReadOnlyDictionary<string, string> volumeMappings,
        bool skipElevated,
        CancellationToken ct = default);

    Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default);

    Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName = null, CancellationToken ct = default);

    Task<DesktopOperationStatus> TriggerQuickScanAsync(CancellationToken ct = default);

    Task<DesktopRescuePreview> InspectOfflineDriveAsync(
        string sourceRoot,
        string originalSystemDrive,
        CancellationToken ct = default);

    Task<DesktopOperationStatus> ExportRescueReportAsync(
        string sourceRoot,
        string targetUser,
        string originalSystemDrive,
        string outputDirectory,
        CancellationToken ct = default);

    /// <summary>
    /// Captures a new workstation save point with an optional human-readable label.
    /// Non-breaking default interface method delegating to <see cref="TriggerQuickCaptureAsync(string?, CancellationToken)"/>.
    /// </summary>
    Task<DesktopOperationStatus> TriggerQuickCaptureAsync(
        string? profileName,
        string? label,
        CancellationToken ct = default) => TriggerQuickCaptureAsync(profileName, ct);

    /// <summary>
    /// Validates and saves a Learn App YAML adapter into the user's custom adapters directory.
    /// Non-breaking default interface method for custom test doubles.
    /// </summary>
    Task<DesktopOperationStatus> SaveCustomAdapterAsync(
        string appName,
        string yamlContent,
        CancellationToken ct = default) =>
        Task.FromResult(new DesktopOperationStatus(
            Succeeded: false,
            Message: "Saving custom adapters is not supported by this vault service."));
}

/// <summary>
/// Default <see cref="IDesktopVaultService"/> backed directly by <c>AppCapsule.Core</c>.
/// </summary>
public sealed class DefaultDesktopVaultService : IDesktopVaultService
{
    private readonly VaultPaths _vaultPaths;
    private readonly VaultRepository _repository;
    private readonly BlobStore _blobStore;
    private readonly VaultGarbageCollector _gc;
    private readonly CapsuleArchiveService _archiveService = new();
    private readonly GitDirExporter _gitDirExporter = new();
    private readonly AdapterLoader _adapterLoader = new();
    private readonly RescueReportGenerator _rescueReportGenerator = new();
    private readonly IDesktopPlatformBridge _platformBridge;
    private readonly string _adaptersDir;

    public DefaultDesktopVaultService(
        VaultPaths? vaultPaths = null,
        string? adaptersDir = null,
        IDesktopPlatformBridge? platformBridge = null)
    {
        _vaultPaths = vaultPaths ?? new VaultPaths(ResolveDefaultVaultDir());
        _repository = new VaultRepository(_vaultPaths);
        _blobStore = new BlobStore(_vaultPaths);
        _gc = new VaultGarbageCollector(_vaultPaths, _blobStore);
        _platformBridge = platformBridge ?? new CrossPlatformDesktopBridge();
        _adaptersDir = adaptersDir ?? ResolveAdaptersDirectory();
    }

    public async Task<DesktopDashboardSnapshot> LoadDashboardAsync(string? profileName = null, CancellationToken ct = default)
    {
        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        var snapshots = await _repository.ListSnapshotsAsync(ct: ct).ConfigureAwait(false);
        var drift = await _platformBridge.GetTrayDriftStatusAsync(ct).ConfigureAwait(false);

        var latest = snapshots.FirstOrDefault();
        var totalRaw = snapshots.Sum(static s => s.TotalRawBytes);
        var totalStored = snapshots.Sum(static s => s.TotalStoredBytes);
        var dedupRatio = totalRaw > 0
            ? Math.Max(0.0, (1.0 - ((double)totalStored / totalRaw)) * 100.0)
            : 0.0;

        return new DesktopDashboardSnapshot(
            ActiveProfile: string.IsNullOrWhiteSpace(profileName) ? "Default Workstation" : profileName,
            LastSnapshotUtc: latest?.CreatedUtc,
            LastSnapshotId: latest?.SnapshotId,
            TotalSnapshots: snapshots.Count,
            TotalRawBytes: totalRaw,
            TotalStoredBytes: totalStored,
            DeduplicationRatioPercent: Math.Round(dedupRatio, 1),
            DriftChangeCount: drift.MeaningfulChangeCount,
            DriftBadgeText: drift.SummaryText);
    }

    public Task<IReadOnlyList<string>> LoadProfileNamesAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult<IReadOnlyList<string>>(["Default Workstation", "Developer", "Creator Studio"]);
    }

    public Task<IReadOnlyList<DesktopAdapterSummary>> LoadAdaptersAsync(string? profileName = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (!Directory.Exists(_adaptersDir))
        {
            return Task.FromResult<IReadOnlyList<DesktopAdapterSummary>>([]);
        }

        var manifests = _adapterLoader.LoadAll(_adaptersDir, Directory.Exists(_vaultPaths.CustomAdaptersDir) ? _vaultPaths.CustomAdaptersDir : null);
        var summaries = manifests
            .OrderBy(static m => m.Name, StringComparer.OrdinalIgnoreCase)
            .Select(static m => new DesktopAdapterSummary(
                Id: m.Id,
                Name: m.Name,
                Category: m.Category,
                SupportLevel: m.SupportLevel,
                Channel: m.Channels.Count > 0 ? string.Join(" / ", m.Channels.Keys) : (m.Category == AdapterCategory.System ? "system" : "offline"),
                VersionDisplay: string.IsNullOrWhiteSpace(m.Version) ? "-" : m.Version,
                RequiresElevation: m.RequiresElevation))
            .ToList();

        return Task.FromResult<IReadOnlyList<DesktopAdapterSummary>>(summaries.AsReadOnly());
    }

    public async Task<IReadOnlyList<SnapshotRecord>> LoadSnapshotsAsync(CancellationToken ct = default)
    {
        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        return await _repository.ListSnapshotsAsync(ct: ct).ConfigureAwait(false);
    }

    public async Task SetSnapshotPinnedAsync(string snapshotId, bool pinned, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshotId);
        await _repository.InitializeAsync(ct).ConfigureAwait(false);

        await using var conn = new SqliteConnection($"Data Source={_vaultPaths.CatalogDbPath}");
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE snapshots SET pinned = @pinned WHERE snapshot_id = @id;";
        cmd.Parameters.AddWithValue("@pinned", pinned ? 1 : 0);
        cmd.Parameters.AddWithValue("@id", snapshotId);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public Task<VaultGcResult> PreviewGarbageCollectionAsync(VaultGcOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        return _gc.CollectAsync(options with { DryRun = true }, ct);
    }

    public async Task<DesktopOperationStatus> ExportSnapshotAsync(
        DesktopSnapshotExportRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.SnapshotId))
        {
            return new DesktopOperationStatus(false, "Select a snapshot to export.");
        }

        if (string.IsNullOrWhiteSpace(request.OutputPath))
        {
            return new DesktopOperationStatus(false, "Specify an export output path.");
        }

        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        var bundle = await _repository.GetSnapshotAsync(request.SnapshotId.Trim(), ct).ConfigureAwait(false);
        if (bundle is null)
        {
            return new DesktopOperationStatus(false, $"Snapshot '{request.SnapshotId}' was not found in the vault.");
        }

        var outputPath = request.OutputPath.Trim();

        if (request.Format == DesktopExportFormat.GitDir)
        {
            var gitResult = await _gitDirExporter.ExportAsync(bundle, _repository, _blobStore, outputPath, ct: ct)
                .ConfigureAwait(false);
            return new DesktopOperationStatus(
                true,
                $"Exported {gitResult.ExportedEntryCount} entry/entries to git-dir '{gitResult.OutputDirectory}'.");
        }

        var targetCapsulePath = Directory.Exists(outputPath)
            ? Path.Combine(outputPath, $"{bundle.Snapshot.SnapshotId}.capsule")
            : (outputPath.EndsWith(".capsule", StringComparison.OrdinalIgnoreCase) ? outputPath : outputPath + ".capsule");

        if (request.Encrypt)
        {
            if (string.IsNullOrEmpty(request.Passphrase))
            {
                return new DesktopOperationStatus(false, "Enter a passphrase to export an encrypted .capsule archive.");
            }

            using var credentials = ArchiveCredentials.FromPassword(request.Passphrase);
            var exportOptions = new CapsuleExportOptions
            {
                Encryption = new ArchiveEncryptionOptions { Credentials = credentials }
            };

            var encResult = await _archiveService.ExportAsync(
                bundle,
                _repository,
                _blobStore,
                targetCapsulePath,
                exportOptions,
                ct).ConfigureAwait(false);

            return new DesktopOperationStatus(
                true,
                $"Exported encrypted APPCAP01 archive ({encResult.EntryCount} entries, {encResult.ArchiveSizeBytes} B) to '{encResult.OutputPath}'.");
        }

        var plainResult = await _archiveService.ExportAsync(
            bundle,
            _repository,
            _blobStore,
            targetCapsulePath,
            options: null,
            ct).ConfigureAwait(false);

        return new DesktopOperationStatus(
            true,
            $"Exported .capsule archive ({plainResult.EntryCount} entries, {plainResult.ArchiveSizeBytes} B) to '{plainResult.OutputPath}'.");
    }

    public async Task<IReadOnlyList<DesktopDiffRow>> ComputeSemanticDiffAsync(
        string snapshotIdA,
        string snapshotIdB,
        bool includeNoise,
        CancellationToken ct = default)
    {
        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        var bundleA = await _repository.GetSnapshotAsync(snapshotIdA, ct).ConfigureAwait(false);
        var bundleB = await _repository.GetSnapshotAsync(snapshotIdB, ct).ConfigureAwait(false);
        if (bundleA is null || bundleB is null)
        {
            return [];
        }

        var mapA = bundleA.Entries.ToDictionary(static e => $"{e.AdapterId}|{e.LogicalPath}", StringComparer.OrdinalIgnoreCase);
        var mapB = bundleB.Entries.ToDictionary(static e => $"{e.AdapterId}|{e.LogicalPath}", StringComparer.OrdinalIgnoreCase);
        var allKeys = mapA.Keys.Union(mapB.Keys, StringComparer.OrdinalIgnoreCase).OrderBy(static k => k, StringComparer.OrdinalIgnoreCase);

        var rows = new List<DesktopDiffRow>();
        foreach (var key in allKeys)
        {
            ct.ThrowIfCancellationRequested();
            var hasA = mapA.TryGetValue(key, out var entryA);
            var hasB = mapB.TryGetValue(key, out var entryB);

            if (hasA && !hasB)
            {
                rows.Add(new DesktopDiffRow(entryA!.AdapterId, entryA.LogicalPath, "Removed", "Present only in baseline snapshot", IsNoise: false));
                continue;
            }

            if (!hasA && hasB)
            {
                rows.Add(new DesktopDiffRow(entryB!.AdapterId, entryB.LogicalPath, "Added", "Added in target snapshot", IsNoise: false));
                continue;
            }

            var semanticSame = string.Equals(entryA!.NormalizedSha256, entryB!.NormalizedSha256, StringComparison.OrdinalIgnoreCase);
            var rawSame = string.Equals(entryA.RawSha256, entryB.RawSha256, StringComparison.OrdinalIgnoreCase);

            if (rawSame)
            {
                continue;
            }

            if (semanticSame && !includeNoise)
            {
                continue;
            }

            var detail = semanticSame
                ? "Volatile/noise-only formatting change (normalized hash identical)"
                : $"Semantic content changed ({entryA.NormalizedSha256[..8]} -> {entryB.NormalizedSha256[..8]})";
            rows.Add(new DesktopDiffRow(entryB.AdapterId, entryB.LogicalPath, "Modified", detail, IsNoise: semanticSame));
        }

        return rows.AsReadOnly();
    }

    public async Task<DesktopRestorePreview> PreviewRestoreAsync(
        string snapshotId,
        IReadOnlyDictionary<string, string> volumeMappings,
        CancellationToken ct = default)
    {
        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        var bundle = await _repository.GetSnapshotAsync(snapshotId, ct).ConfigureAwait(false);
        if (bundle is null)
        {
            return new DesktopRestorePreview(
                SnapshotId: snapshotId,
                RequiresElevation: false,
                CompatibilityWarnings: [$"Snapshot '{snapshotId}' was not found in the vault."],
                Volumes: [],
                LockingProcesses: [],
                PlannedFileOperations: 0,
                PlannedRegistryOperations: 0);
        }

        var volumes = bundle.Volumes
            .Select(v => new DesktopVolumeRemapRow(
                Alias: v.Alias,
                LastDriveLetter: v.LastDriveLetter,
                ResolvedTargetPath: volumeMappings.TryGetValue(v.Alias, out var mapped) ? mapped : null))
            .ToList();

        var filePaths = bundle.Entries.Where(static e => e.EntryKind == EntryKind.File).Select(static e => e.LogicalPath).ToList();
        var locks = await _platformBridge.InspectLocksAsync(filePaths, ct).ConfigureAwait(false);
        var warnings = bundle.Adapters.SelectMany(static a => a.Warnings).Distinct(StringComparer.Ordinal).ToList();

        return new DesktopRestorePreview(
            SnapshotId: snapshotId,
            RequiresElevation: bundle.Entries.Any(static e => e.LogicalPath.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase)),
            CompatibilityWarnings: warnings.AsReadOnly(),
            Volumes: volumes.AsReadOnly(),
            LockingProcesses: locks,
            PlannedFileOperations: filePaths.Count,
            PlannedRegistryOperations: bundle.Entries.Count(static e => e.EntryKind == EntryKind.Registry));
    }

    public Task<DesktopOperationStatus> ApplyRestoreAsync(
        string snapshotId,
        IReadOnlyDictionary<string, string> volumeMappings,
        bool skipElevated,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (_platformBridge is IDesktopVaultOperationsBridge ops)
        {
            return ops.ApplyRestoreAsync(snapshotId, volumeMappings, skipElevated, ct);
        }

        return Task.FromResult(new DesktopOperationStatus(
            Succeeded: false,
            Message: $"Restore apply for '{snapshotId}' requires the Windows IRestoreTarget bridge."));
    }

    public Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (_platformBridge is IDesktopVaultOperationsBridge ops)
        {
            return ops.UndoLatestRestoreAsync(ct);
        }

        return Task.FromResult(new DesktopOperationStatus(
            Succeeded: false,
            Message: "Transactional undo requires the Windows IRestoreTarget bridge."));
    }

    public Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (_platformBridge is IDesktopVaultOperationsBridge ops)
        {
            return ops.CaptureLiveAsync(profileName, ct);
        }

        return Task.FromResult(new DesktopOperationStatus(
            Succeeded: false,
            Message: "Live capture requires LiveWindowsSource on Windows."));
    }

    public async Task<DesktopOperationStatus> TriggerQuickCaptureAsync(
        string? profileName,
        string? label,
        CancellationToken ct = default)
    {
        var result = await TriggerQuickCaptureAsync(profileName, ct).ConfigureAwait(false);
        var trimmedLabel = label?.Trim();
        if (!result.Succeeded || string.IsNullOrEmpty(trimmedLabel))
        {
            return result;
        }

        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        var snapshots = await _repository.ListSnapshotsAsync(ct: ct).ConfigureAwait(false);
        var latest = snapshots.FirstOrDefault();
        if (latest is not null)
        {
            await using var conn = new SqliteConnection($"Data Source={_vaultPaths.CatalogDbPath}");
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE snapshots SET label = @label WHERE snapshot_id = @id;";
            cmd.Parameters.AddWithValue("@label", trimmedLabel);
            cmd.Parameters.AddWithValue("@id", latest.SnapshotId);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return new DesktopOperationStatus(true, $"{result.Message} Named '{trimmedLabel}'.");
        }

        return result;
    }

    public async Task<DesktopOperationStatus> SaveCustomAdapterAsync(
        string appName,
        string yamlContent,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(yamlContent))
        {
            return new DesktopOperationStatus(false, "Generate or enter YAML adapter content before saving.");
        }

        var fallbackSlug = SanitizeAdapterSlug(appName);
        AdapterManifest manifest;
        try
        {
            manifest = _adapterLoader.LoadFromYaml(yamlContent, $"{fallbackSlug}.yaml");
        }
        catch (Exception ex)
        {
            return new DesktopOperationStatus(false, $"Could not parse adapter YAML: {ex.Message}");
        }

        var validation = AdapterValidator.Validate(manifest);
        if (!validation.IsValid)
        {
            return new DesktopOperationStatus(
                false,
                $"Adapter YAML validation failed: {string.Join("; ", validation.Errors)}");
        }

        var slug = SanitizeAdapterSlug(string.IsNullOrWhiteSpace(manifest.Id) ? fallbackSlug : manifest.Id);
        Directory.CreateDirectory(_vaultPaths.CustomAdaptersDir);
        var targetPath = Path.Combine(_vaultPaths.CustomAdaptersDir, $"{slug}.yaml");
        await File.WriteAllTextAsync(targetPath, yamlContent, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), ct)
            .ConfigureAwait(false);

        return new DesktopOperationStatus(
            true,
            $"Saved custom adapter '{manifest.Name}' ({slug}.yaml) to '{targetPath}'.");
    }

    private static string SanitizeAdapterSlug(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "custom-app";
        }

        var sb = new StringBuilder(raw.Length);
        var prevDash = false;
        foreach (var ch in raw.Trim().ToLowerInvariant())
        {
            if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))
            {
                sb.Append(ch);
                prevDash = false;
            }
            else if (!prevDash && sb.Length > 0)
            {
                sb.Append('-');
                prevDash = true;
            }
        }

        var slug = sb.ToString().Trim('-');
        return string.IsNullOrEmpty(slug) ? "custom-app" : slug;
    }

    public Task<DesktopOperationStatus> TriggerQuickScanAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(new DesktopOperationStatus(
            Succeeded: true,
            Message: "Adapter catalog refreshed."));
    }

    public Task<DesktopRescuePreview> InspectOfflineDriveAsync(
        string sourceRoot,
        string originalSystemDrive,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            var source = new OfflineDriveSource(new OfflineDriveOptions
            {
                SourceRoot = sourceRoot,
                OriginalSystemDrive = originalSystemDrive
            });

            var users = source.DiscoverUsers();
            var manifests = Directory.Exists(_adaptersDir) ? _adapterLoader.LoadAll(_adaptersDir) : [];
            var recoverable = manifests
                .Where(m => m.SupportLevel == SupportLevel.RescueOnly || source.DetectChannels(m).Count > 0)
                .Select(static m => m.Id)
                .OrderBy(static id => id, StringComparer.Ordinal)
                .ToList();

            return Task.FromResult(new DesktopRescuePreview(
                SourceRoot: sourceRoot,
                OriginalSystemDrive: originalSystemDrive,
                DiscoveredUsers: users,
                RecoverableAdapterIds: recoverable.AsReadOnly(),
                AccessWarning: null));
        }
        catch (OfflineAccessDeniedException ex)
        {
            return Task.FromResult(new DesktopRescuePreview(
                SourceRoot: sourceRoot,
                OriginalSystemDrive: originalSystemDrive,
                DiscoveredUsers: [],
                RecoverableAdapterIds: [],
                AccessWarning: ex.Message));
        }
    }

    public async Task<DesktopOperationStatus> ExportRescueReportAsync(
        string sourceRoot,
        string targetUser,
        string originalSystemDrive,
        string outputDirectory,
        CancellationToken ct = default)
    {
        var bundle = new SnapshotBundle
        {
            Snapshot = new SnapshotRecord
            {
                SnapshotId = $"rescue-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}",
                Kind = SnapshotKind.Rescue,
                SourceRoot = sourceRoot,
                CreatedUtc = DateTimeOffset.UtcNow
            },
            Machine = new MachineRecord
            {
                MachineId = "offline-preview",
                Hostname = "OFFLINE-DRIVE",
                Username = targetUser,
                WindowsVersion = "offline",
                IsOfflineSource = true
            }
        };

        var output = await _rescueReportGenerator.WriteReportsAsync(
            bundle,
            outputDirectory,
            new RescueReportOptions { OriginalSystemDrive = originalSystemDrive },
            ct).ConfigureAwait(false);

        return new DesktopOperationStatus(true, $"Rescue report written to '{output.HtmlPath}'.");
    }

    private static string ResolveDefaultVaultDir()
    {
        var env = Environment.GetEnvironmentVariable("APPCAPSULE_VAULT");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(string.IsNullOrWhiteSpace(localAppData) ? Path.GetTempPath() : localAppData, "AppCapsule", "vault");
    }

    private static string ResolveAdaptersDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "adapters");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        return Path.Combine(AppContext.BaseDirectory, "adapters");
    }
}

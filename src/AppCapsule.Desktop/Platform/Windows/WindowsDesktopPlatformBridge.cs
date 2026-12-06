using System.Diagnostics;
using System.Security.Principal;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Desktop.Services;
using AppCapsule.Windows;
using AppCapsule.Windows.Ipc;
using AppCapsule.Windows.Learn;
using AppCapsule.Windows.Sandbox;
using AppCapsule.Windows.Scheduling;
using AppCapsule.Windows.Security;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace AppCapsule.Desktop.Platform.Windows;

/// <summary>
/// Live Windows 10/11 <see cref="IDesktopPlatformBridge"/> and <see cref="IDesktopVaultOperationsBridge"/>
/// wiring <c>AppCapsule.Desktop</c> to Restart Manager, Windows Sandbox (<c>.wsb</c>),
/// UAC <c>--elevated-worker</c> IPC, live capture/restore/undo, Learn App recording, and Avalonia storage pickers.
/// </summary>
public sealed class WindowsDesktopPlatformBridge : IDesktopPlatformBridge, IDesktopVaultOperationsBridge, IDesktopScheduleBridge
{
    private readonly VaultPaths _vaultPaths;
    private readonly string _builtInAdaptersDir;
    private readonly string _customAdaptersDir;
    private readonly ICaptureSource _captureSource;
    private readonly IRestoreTarget _restoreTarget;
    private readonly IVaultBlobProtector _blobProtector;
    private readonly IReadOnlyDictionary<string, ICustomAdapterHook> _hooks;
    private readonly VaultRepository _repository;
    private readonly BlobStore _blobStore;
    private readonly AdapterLoader _adapterLoader = new();
    private readonly CaptureOrchestrator _captureOrchestrator;
    private readonly RestorePlanner _restorePlanner;
    private readonly RestoreTransactionCoordinator _restoreCoordinator;
    private readonly WindowsLearnService _learnService;
    private readonly WindowsSandboxVerificationService _sandboxService;
    private readonly Func<SandboxAvailabilityStatus> _sandboxAvailabilityProbe;
    private readonly WindowsTaskSchedulerService _schedulerService;
    private readonly Func<string, CancellationToken, Task<bool>> _isTaskRegisteredAsync;
    private readonly string? _capsuleExecutablePath;
    private readonly TimeSpan _defaultLearnDuration;
    private readonly bool _hasInjectedEtwRecorder;

    public WindowsDesktopPlatformBridge(
        VaultPaths? vaultPaths = null,
        string? builtInAdaptersDir = null,
        string? customAdaptersDir = null,
        ICaptureSource? captureSource = null,
        IRestoreTarget? restoreTarget = null,
        ISandboxProcessRunner? sandboxProcessRunner = null,
        string? capsuleExecutablePath = null,
        Func<SandboxAvailabilityStatus>? sandboxAvailabilityProbe = null,
        ILearnSessionRecorder? standardLearnRecorder = null,
        ILearnSessionRecorder? etwLearnRecorder = null,
        TimeSpan? defaultLearnDuration = null,
        IReadOnlyDictionary<string, ICustomAdapterHook>? hooks = null,
        WindowsTaskSchedulerService? taskSchedulerService = null,
        Func<string, CancellationToken, Task<bool>>? isTaskRegisteredAsync = null)
    {
        _vaultPaths = vaultPaths ?? VaultPaths.Default();
        _builtInAdaptersDir = string.IsNullOrWhiteSpace(builtInAdaptersDir)
            ? ResolveAdaptersDirectory()
            : Path.GetFullPath(builtInAdaptersDir);
        _customAdaptersDir = string.IsNullOrWhiteSpace(customAdaptersDir)
            ? _vaultPaths.CustomAdaptersDir
            : Path.GetFullPath(customAdaptersDir);

        _captureSource = captureSource ?? new LiveWindowsSource();
        _restoreTarget = restoreTarget ?? new WindowsRestoreTarget();
        _blobProtector = new WindowsDpapiBlobProtector();
        _hooks = hooks ?? WindowsHookRegistry.CreateDefault();

        _repository = new VaultRepository(_vaultPaths);
        _blobStore = new BlobStore(_vaultPaths);
        _captureOrchestrator = new CaptureOrchestrator(_repository, _blobStore, _hooks, blobProtector: _blobProtector);
        _restorePlanner = new RestorePlanner(_repository, _blobStore, _hooks, restoreTarget: _restoreTarget, blobProtector: _blobProtector);
        _restoreCoordinator = new RestoreTransactionCoordinator(
            _vaultPaths,
            _repository,
            _blobStore,
            _captureSource,
            _restoreTarget,
            _blobProtector);

        _hasInjectedEtwRecorder = etwLearnRecorder is not null;
        _learnService = new WindowsLearnService(
            _captureSource,
            _vaultPaths,
            standardLearnRecorder ?? new StandardLearnRecorder(),
            etwLearnRecorder ?? new KernelEtwLearnRecorder(() => _restoreTarget.IsCurrentProcessElevated()));

        _capsuleExecutablePath = ResolveCapsuleExecutablePath(capsuleExecutablePath);
        _sandboxAvailabilityProbe = sandboxAvailabilityProbe ?? WindowsSandboxAvailability.CheckHost;
        _sandboxService = new WindowsSandboxVerificationService(
            _repository,
            _blobStore,
            new CapsuleArchiveService(),
            _blobProtector,
            _builtInAdaptersDir,
            _customAdaptersDir,
            sandboxProcessRunner,
            _capsuleExecutablePath);

        _defaultLearnDuration = defaultLearnDuration ?? TimeSpan.FromSeconds(5);
        _schedulerService = taskSchedulerService ?? new WindowsTaskSchedulerService();
        _isTaskRegisteredAsync = isTaskRegisteredAsync ?? QueryTaskExistsAsync;
    }

    public DesktopPlatformCapabilities GetCapabilities()
    {
        var sandbox = _sandboxAvailabilityProbe();
        var elevated = _restoreTarget.IsCurrentProcessElevated();
        var roleLabel = elevated ? "Administrator" : "Standard User";
        var sandboxLabel = sandbox.IsAvailable ? "Enabled" : "Unavailable";

        return new DesktopPlatformCapabilities(
            IsWindows: true,
            IsWindowsSandboxAvailable: sandbox.IsAvailable,
            IsElevated: elevated,
            SupportsTrayDriftMonitor: true,
            PlatformSummary: $"Windows {Environment.OSVersion.Version} • {roleLabel} • Windows Sandbox: {sandboxLabel}");
    }

    public async Task<string?> PickFolderAsync(string title, string? initialPath = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (Application.Current?.ApplicationLifetime is not IClassicDesktopStyleApplicationLifetime desktop ||
            desktop.MainWindow?.StorageProvider is not { CanPickFolder: true } storageProvider)
        {
            return initialPath;
        }

        return await Dispatcher.UIThread.InvokeAsync(async () =>
        {
            IStorageFolder? suggestedStart = null;
            if (!string.IsNullOrWhiteSpace(initialPath) && Directory.Exists(initialPath))
            {
                suggestedStart = await storageProvider.TryGetFolderFromPathAsync(initialPath).ConfigureAwait(true);
            }

            var folders = await storageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = string.IsNullOrWhiteSpace(title) ? "Select Folder" : title,
                AllowMultiple = false,
                SuggestedStartLocation = suggestedStart
            }).ConfigureAwait(true);

            return folders.Count > 0 ? folders[0].TryGetLocalPath() ?? initialPath : null;
        });
    }

    public async Task<SandboxReport> RunWindowsSandboxAsync(SandboxRunOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        ct.ThrowIfCancellationRequested();

        var result = await _sandboxService.VerifyAsync(options, sourceArchiveCredentials: null, ct).ConfigureAwait(false);
        return result.Report;
    }

    public Task<IReadOnlyList<RestoreTargetLockInfo>> InspectLocksAsync(
        IReadOnlyList<string> targetPaths,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(targetPaths);
        ct.ThrowIfCancellationRequested();

        var existingPaths = targetPaths
            .Where(static p => !string.IsNullOrWhiteSpace(p) && Path.IsPathFullyQualified(p) && File.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (existingPaths.Length == 0)
        {
            return Task.FromResult<IReadOnlyList<RestoreTargetLockInfo>>([]);
        }

        return Task.FromResult(_restoreTarget.InspectLocks(existingPaths));
    }

    public Task<bool> TryCloseLockingProcessesAsync(
        IReadOnlyList<int> processIds,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(processIds);
        ct.ThrowIfCancellationRequested();
        return _restoreTarget.TryGracefulCloseAsync(processIds, timeout, ct);
    }

    public Task<ElevatedWorkerStatus> GetElevatedWorkerStatusAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var elevated = _restoreTarget.IsCurrentProcessElevated();
        if (elevated)
        {
            return Task.FromResult(new ElevatedWorkerStatus(
                IsAvailable: true,
                IsConnected: true,
                StatusMessage: "Running with Administrator privileges (direct HKLM / ETW access active)."));
        }

        var hasWorkerBinary = _capsuleExecutablePath is not null && File.Exists(_capsuleExecutablePath);
        return Task.FromResult(new ElevatedWorkerStatus(
            IsAvailable: hasWorkerBinary,
            IsConnected: false,
            StatusMessage: hasWorkerBinary
                ? "Standard-user mode: UAC --elevated-worker authenticated named-pipe helper ready on demand."
                : "Standard-user mode: place capsule.exe beside AppCapsule.Desktop.exe to enable UAC --elevated-worker elevation."));
    }

    public async Task<DriftMonitorStatus> GetTrayDriftStatusAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (!File.Exists(_vaultPaths.CatalogDbPath))
        {
            return new DriftMonitorStatus(0, DateTimeOffset.UtcNow, "No baseline snapshot yet");
        }

        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        var snapshots = await _repository.ListSnapshotsAsync(ct: ct).ConfigureAwait(false);
        var baseline = snapshots.FirstOrDefault(static s => s.Kind != SnapshotKind.PreRestoreUndo);
        if (baseline is null)
        {
            return new DriftMonitorStatus(0, DateTimeOffset.UtcNow, "No baseline snapshot yet");
        }

        var bundle = await _repository.GetSnapshotAsync(baseline.SnapshotId, ct).ConfigureAwait(false);
        if (bundle is null)
        {
            return new DriftMonitorStatus(0, DateTimeOffset.UtcNow, "Baseline snapshot unavailable");
        }

        var allAdapters = LoadAdaptersSafe();
        var evaluatedAdapterIds = bundle.Adapters
            .Select(static a => a.AdapterId)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var targetAdapters = allAdapters
            .Where(a => evaluatedAdapterIds.Contains(a.Id))
            .ToList()
            .AsReadOnly();

        if (targetAdapters.Count == 0)
        {
            return new DriftMonitorStatus(0, DateTimeOffset.UtcNow, "No matching baseline adapters");
        }

        var livePreview = await _captureOrchestrator.EvaluateLiveAsync(
            new CaptureRequest
            {
                Source = _captureSource,
                Adapters = targetAdapters
            },
            ct).ConfigureAwait(false);

        var baselineByKey = bundle.Entries.ToDictionary(
            static e => $"{e.AdapterId}|{e.ItemId}|{e.LogicalPath}",
            static e => e,
            StringComparer.OrdinalIgnoreCase);

        var meaningfulChanges = 0;
        var matchedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var liveEntry in livePreview.Entries)
        {
            var key = $"{liveEntry.AdapterId}|{liveEntry.ItemId}|{liveEntry.LogicalPath}";
            matchedKeys.Add(key);

            if (!baselineByKey.TryGetValue(key, out var baselineEntry) ||
                !string.Equals(baselineEntry.NormalizedSha256, liveEntry.NormalizedSha256, StringComparison.OrdinalIgnoreCase))
            {
                meaningfulChanges++;
            }
        }

        foreach (var key in baselineByKey.Keys)
        {
            if (!matchedKeys.Contains(key))
            {
                meaningfulChanges++;
            }
        }

        var summary = meaningfulChanges == 0
            ? $"In sync with {baseline.SnapshotId}"
            : $"{meaningfulChanges} meaningful change(s) since {baseline.SnapshotId}";

        return new DriftMonitorStatus(meaningfulChanges, DateTimeOffset.UtcNow, summary);
    }

    public async Task<LearnDraftResult> RunLearnSessionAsync(
        string appName,
        string? executablePath,
        LearnRecordingMode mode,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appName);
        ct.ThrowIfCancellationRequested();

        var isElevated = _restoreTarget.IsCurrentProcessElevated();
        if (mode == LearnRecordingMode.ElevatedKernelEtw && !isElevated && !_hasInjectedEtwRecorder)
        {
            return await RunElevatedEtwLearnOverPipeAsync(appName, executablePath, ct).ConfigureAwait(false);
        }

        var target = string.IsNullOrWhiteSpace(executablePath) ? appName.Trim() : executablePath.Trim();
        var outcome = await _learnService.LearnAsync(
            new WindowsLearnRequest
            {
                AppOrExecutable = target,
                DisplayName = appName.Trim(),
                Mode = mode,
                Duration = _defaultLearnDuration,
                LaunchExecutable = false
            },
            ct).ConfigureAwait(false);

        return outcome.Draft;
    }

    public async Task<DesktopOperationStatus> CaptureLiveAsync(string? profileName = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        await _repository.InitializeAsync(ct).ConfigureAwait(false);

        var adapters = LoadAdaptersSafe();
        string? profileId = null;
        IReadOnlyList<string>? filter = null;

        if (!string.IsNullOrWhiteSpace(profileName))
        {
            var trimmed = profileName.Trim();
            var matched = await _repository.GetProfileByNameAsync(trimmed, ct).ConfigureAwait(false);
            if (matched is not null)
            {
                profileId = matched.ProfileId;
                filter = await _repository.GetProfileAdaptersAsync(trimmed, ct).ConfigureAwait(false);
            }
        }

        var bundle = await _captureOrchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = _captureSource,
                Adapters = adapters,
                Kind = SnapshotKind.Manual,
                Label = string.IsNullOrWhiteSpace(profileName) ? "Desktop capture" : $"Desktop capture ({profileName.Trim()})",
                ProfileId = profileId,
                AdapterFilter = filter
            },
            ct).ConfigureAwait(false);

        return new DesktopOperationStatus(
            true,
            $"Captured snapshot '{bundle.Snapshot.SnapshotId}' ({bundle.Entries.Count} entries across {bundle.Adapters.Count} adapter(s)).");
    }

    public async Task<DesktopOperationStatus> ApplyRestoreAsync(
        string snapshotId,
        IReadOnlyDictionary<string, string> volumeMappings,
        bool skipElevated,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshotId);
        ArgumentNullException.ThrowIfNull(volumeMappings);
        ct.ThrowIfCancellationRequested();

        if (!File.Exists(_vaultPaths.CatalogDbPath))
        {
            return new DesktopOperationStatus(false, $"Vault catalog '{_vaultPaths.CatalogDbPath}' does not exist.");
        }

        await _repository.InitializeAsync(ct).ConfigureAwait(false);
        var adapters = LoadAdaptersSafe();

        var plan = await _restorePlanner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = snapshotId,
                TargetSource = _captureSource,
                Adapters = adapters,
                SkipElevated = skipElevated,
                VolumeOverrides = volumeMappings
            },
            ct).ConfigureAwait(false);

        if (plan.DetectedLocks.Count > 0)
        {
            return new DesktopOperationStatus(false, $"Restore blocked by {plan.DetectedLocks.Count} open file lock(s). Close locking apps first.");
        }

        if (plan.RequiresElevation && !skipElevated && !_restoreTarget.IsCurrentProcessElevated())
        {
            return new DesktopOperationStatus(
                false,
                "Restore touches HKLM/Machine targets. Re-run elevated as Administrator or enable 'Skip Elevated Targets'.");
        }

        var result = await _restoreCoordinator.ExecuteAsync(plan, ct).ConfigureAwait(false);
        return result.Succeeded
            ? new DesktopOperationStatus(
                true,
                $"Restored snapshot '{snapshotId}' (tx: {result.TxId}, undo snapshot: {result.PreRestoreUndoSnapshotId ?? "none"}). Applied {result.AppliedFileCount} file(s) and {result.AppliedRegistryCount} registry entries.")
            : new DesktopOperationStatus(
                false,
                result.Errors.Count > 0
                    ? string.Join("; ", result.Errors)
                    : $"Restore finished with status {result.Status}.");
    }

    public async Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var hasDb = File.Exists(_vaultPaths.CatalogDbPath);
        var hasJournals = Directory.Exists(_vaultPaths.TxDir) && Directory.EnumerateFiles(_vaultPaths.TxDir, "*.json").Any();
        if (!hasDb && !hasJournals)
        {
            return new DesktopOperationStatus(false, "No committed restore transaction or pre_restore_undo snapshot was found.");
        }

        if (hasDb)
        {
            await _repository.InitializeAsync(ct).ConfigureAwait(false);
        }

        var result = await _restoreCoordinator.RollbackAsync(txId: null, ct).ConfigureAwait(false);
        return result.Status == RestoreExecutionStatus.RolledBack
            ? new DesktopOperationStatus(true, $"Rolled back transaction '{result.TxId}' cleanly.")
            : new DesktopOperationStatus(false, result.Errors.Count > 0 ? string.Join("; ", result.Errors) : $"Rollback status: {result.Status}");
    }

    public async Task<IReadOnlyList<DesktopScheduleStatus>> GetScheduleStatusAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        var driftEnabled = await _isTaskRegisteredAsync(WindowsTaskSchedulerService.DriftCheckTaskName, ct).ConfigureAwait(false);
        var autoEnabled = await _isTaskRegisteredAsync(WindowsTaskSchedulerService.AutoSnapshotTaskName, ct).ConfigureAwait(false);

        return
        [
            new DesktopScheduleStatus(
                TaskName: WindowsTaskSchedulerService.DriftCheckTaskName,
                Kind: DesktopScheduleTaskKind.DriftCheck,
                IsEnabled: driftEnabled,
                IntervalHours: 24,
                ProfileName: null,
                StatusSummary: driftEnabled ? "Registered in Windows Task Scheduler" : "Not scheduled"),
            new DesktopScheduleStatus(
                TaskName: WindowsTaskSchedulerService.AutoSnapshotTaskName,
                Kind: DesktopScheduleTaskKind.AutoSnapshot,
                IsEnabled: autoEnabled,
                IntervalHours: 24,
                ProfileName: null,
                StatusSummary: autoEnabled ? "Registered in Windows Task Scheduler" : "Not scheduled")
        ];
    }

    public async Task<DesktopScheduleStatus> ConfigureScheduleAsync(
        DesktopScheduleRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();

        var mode = request.Kind == DesktopScheduleTaskKind.DriftCheck
            ? ScheduleMode.DriftCheck
            : ScheduleMode.AutoSnapshot;

        var result = await _schedulerService.ConfigureAsync(
            new ScheduleOptions
            {
                Mode = mode,
                IntervalHours = request.IntervalHours,
                Enable = request.Enable,
                CapsuleExecutablePath = _capsuleExecutablePath,
                VaultRoot = _vaultPaths.Root,
                ProfileName = request.ProfileName
            },
            ct).ConfigureAwait(false);

        if (!result.Succeeded)
        {
            throw new InvalidOperationException(result.Message);
        }

        return new DesktopScheduleStatus(
            TaskName: result.TaskName,
            Kind: request.Kind,
            IsEnabled: result.Enabled,
            IntervalHours: result.IntervalHours,
            ProfileName: string.IsNullOrWhiteSpace(request.ProfileName) ? null : request.ProfileName.Trim(),
            StatusSummary: result.Message);
    }

    private static async Task<bool> QueryTaskExistsAsync(string taskName, CancellationToken ct)
    {
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "schtasks.exe",
                    Arguments = $"/query /tn \"{taskName}\"",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                }
            };

            if (!process.Start())
            {
                return false;
            }

            await process.WaitForExitAsync(ct).ConfigureAwait(false);
            return process.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private async Task<LearnDraftResult> RunElevatedEtwLearnOverPipeAsync(
        string appName,
        string? executablePath,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_capsuleExecutablePath) || !File.Exists(_capsuleExecutablePath))
        {
            return new LearnDraftResult
            {
                Manifest = new AdapterManifest
                {
                    SchemaVersion = 1,
                    Id = $"custom-{appName.Trim().ToLowerInvariant().Replace(' ', '-')}",
                    Name = appName.Trim(),
                    Category = AdapterCategory.Utility,
                    Version = "1.0.0",
                    SupportLevel = SupportLevel.Partial
                },
                YamlText = string.Empty,
                Validation = new ValidationResult(
                    false,
                    ["Kernel ETW recording requires capsule.exe beside AppCapsule.Desktop.exe or running elevated as Administrator."])
            };
        }

        var sid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID for --elevated-worker ACL.");

        var (workerProcess, client) = await ElevatedWorkerLauncher.LaunchAndConnectAsync(
            _capsuleExecutablePath,
            _vaultPaths.Root,
            sid,
            TimeSpan.FromSeconds(15),
            ct).ConfigureAwait(false);

        try
        {
            await using (client.ConfigureAwait(false))
            {
                var fullExePath = string.IsNullOrWhiteSpace(executablePath) ? null : Path.GetFullPath(executablePath.Trim());
                var events = await client.StreamLearnEtwAsync(
                    new LearnRecorderOptions
                    {
                        AppName = appName.Trim(),
                        ExecutablePath = fullExePath,
                        RegistryRootSubKey = "Software",
                        LaunchExecutable = false,
                        Duration = _defaultLearnDuration
                    },
                    onEvent: null,
                    ct).ConfigureAwait(false);

                var synthesizer = new LearnAdapterSynthesizer();
                var draft = synthesizer.Synthesize(new LearnSessionRequest
                {
                    AppName = appName.Trim(),
                    ExecutablePath = fullExePath,
                    Mode = LearnRecordingMode.ElevatedKernelEtw,
                    Tokenization = BuildTokenizationContext(_captureSource),
                    Events = events
                });

                Directory.CreateDirectory(_vaultPaths.CustomAdaptersDir);
                var outputPath = Path.Combine(_vaultPaths.CustomAdaptersDir, $"{draft.Manifest.Id}.yaml");
                await File.WriteAllTextAsync(outputPath, draft.YamlText, ct).ConfigureAwait(false);

                await client.ShutdownAsync(ct).ConfigureAwait(false);
                return draft;
            }
        }
        finally
        {
            try
            {
                if (!workerProcess.HasExited)
                {
                    workerProcess.WaitForExit(3000);
                }
            }
            catch
            {
                // Ignore cleanup wait failures.
            }
            finally
            {
                workerProcess.Dispose();
            }
        }
    }

    private static TokenizationContext BuildTokenizationContext(ICaptureSource source)
    {
        var folders = new Dictionary<KnownFolderToken, string>();
        foreach (var token in Enum.GetValues<KnownFolderToken>())
        {
            var resolved = source.ResolveKnownFolder(token);
            if (!string.IsNullOrWhiteSpace(resolved))
            {
                folders[token] = resolved;
            }
        }

        return new TokenizationContext(folders, source.GetFixedVolumes());
    }

    private IReadOnlyList<AdapterManifest> LoadAdaptersSafe()
    {
        if (!Directory.Exists(_builtInAdaptersDir))
        {
            return [];
        }

        return _adapterLoader.LoadAll(_builtInAdaptersDir, Directory.Exists(_customAdaptersDir) ? _customAdaptersDir : null);
    }

    private static string? ResolveCapsuleExecutablePath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return Path.GetFullPath(explicitPath.Trim());
        }

        var sideBySide = Path.Combine(AppContext.BaseDirectory, "capsule.exe");
        if (File.Exists(sideBySide))
        {
            return Path.GetFullPath(sideBySide);
        }

        // Dev-tree fallback from AppCapsule.Desktop/bin/<Config>/<TFM>/ to AppCapsule.Cli/bin/<Config>/<TFM>/capsule.exe
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 6 && dir is not null; i++)
        {
            var cliCandidate = Path.Combine(dir.FullName, "src", "AppCapsule.Cli", "bin", "Debug", "net10.0-windows10.0.19041.0", "capsule.exe");
            if (File.Exists(cliCandidate))
            {
                return Path.GetFullPath(cliCandidate);
            }

            var releaseCandidate = Path.Combine(dir.FullName, "src", "AppCapsule.Cli", "bin", "Release", "net10.0-windows10.0.19041.0", "capsule.exe");
            if (File.Exists(releaseCandidate))
            {
                return Path.GetFullPath(releaseCandidate);
            }

            dir = dir.Parent;
        }

        return null;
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

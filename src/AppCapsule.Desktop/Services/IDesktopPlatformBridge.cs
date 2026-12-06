using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Sandbox;

namespace AppCapsule.Desktop.Services;

/// <summary>
/// Platform integration seam allowing <c>M4-01B</c> (<c>AppCapsule.Windows</c>) to plug in
/// Windows Sandbox launch, Restart Manager lock inspection, UAC <c>--elevated-worker</c> IPC,
/// tray drift monitoring, and native folder pickers without coupling <c>AppCapsule.Desktop</c>
/// to Win32 P/Invoke.
/// </summary>
public interface IDesktopPlatformBridge
{
    DesktopPlatformCapabilities GetCapabilities();

    Task<string?> PickFolderAsync(string title, string? initialPath = null, CancellationToken ct = default);

    Task<SandboxReport> RunWindowsSandboxAsync(SandboxRunOptions options, CancellationToken ct = default);

    Task<IReadOnlyList<RestoreTargetLockInfo>> InspectLocksAsync(IReadOnlyList<string> targetPaths, CancellationToken ct = default);

    Task<bool> TryCloseLockingProcessesAsync(IReadOnlyList<int> processIds, TimeSpan timeout, CancellationToken ct = default);

    Task<ElevatedWorkerStatus> GetElevatedWorkerStatusAsync(CancellationToken ct = default);

    Task<DriftMonitorStatus> GetTrayDriftStatusAsync(CancellationToken ct = default);

    Task<LearnDraftResult> RunLearnSessionAsync(
        string appName,
        string? executablePath,
        LearnRecordingMode mode,
        CancellationToken ct = default);
}

/// <summary>
/// Optional Windows-backed live capture, transactional restore, and undo operations
/// implemented by <c>WindowsDesktopPlatformBridge</c> and consumed by <see cref="DefaultDesktopVaultService"/>.
/// </summary>
public interface IDesktopVaultOperationsBridge
{
    Task<DesktopOperationStatus> CaptureLiveAsync(string? profileName = null, CancellationToken ct = default);

    Task<DesktopOperationStatus> ApplyRestoreAsync(
        string snapshotId,
        IReadOnlyDictionary<string, string> volumeMappings,
        bool skipElevated,
        CancellationToken ct = default);

    Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default);
}

/// <summary>
/// Default headless/cross-platform fallback implementation used on Linux/macOS and prior to
/// <c>M4-01B</c> Windows platform wiring.
/// </summary>
public sealed class CrossPlatformDesktopBridge : IDesktopPlatformBridge
{
    private readonly LearnAdapterSynthesizer _learnSynthesizer = new();

    public DesktopPlatformCapabilities GetCapabilities() => new(
        IsWindows: OperatingSystem.IsWindows(),
        IsWindowsSandboxAvailable: false,
        IsElevated: false,
        SupportsTrayDriftMonitor: false,
        PlatformSummary: OperatingSystem.IsWindows()
            ? "Windows (Desktop Shell — connect M4-01B platform bridge for live Win32/Sandbox/ETW)"
            : "Cross-Platform Preview Shell (Win32/Sandbox/ETW actions require Windows host)");

    public Task<string?> PickFolderAsync(string title, string? initialPath = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(initialPath);
    }

    public Task<SandboxReport> RunWindowsSandboxAsync(SandboxRunOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        ct.ThrowIfCancellationRequested();

        return Task.FromResult(new SandboxReport
        {
            Passed = false,
            UndoVerified = false,
            ExitCode = 1,
            DurationMs = 0,
            Failures =
            [
                new SandboxVerificationFailure
                {
                    AdapterId = "windows-sandbox",
                    Target = options.SnapshotOrCapsulePath,
                    Reason = "WindowsSandbox.exe runner is not attached in cross-platform preview mode (wired in M4-01B)."
                }
            ],
            LogExcerpt = "Windows Sandbox requires Windows Pro/Enterprise host bridge (M4-01B)."
        });
    }

    public Task<IReadOnlyList<RestoreTargetLockInfo>> InspectLocksAsync(
        IReadOnlyList<string> targetPaths,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult<IReadOnlyList<RestoreTargetLockInfo>>([]);
    }

    public Task<bool> TryCloseLockingProcessesAsync(
        IReadOnlyList<int> processIds,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(false);
    }

    public Task<ElevatedWorkerStatus> GetElevatedWorkerStatusAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(new ElevatedWorkerStatus(
            IsAvailable: false,
            IsConnected: false,
            StatusMessage: "Standard-user mode (UAC --elevated-worker pipe activates on demand on Windows)."));
    }

    public Task<DriftMonitorStatus> GetTrayDriftStatusAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(new DriftMonitorStatus(
            MeaningfulChangeCount: 0,
            LastCheckedUtc: DateTimeOffset.UtcNow,
            SummaryText: "No drift detected"));
    }

    public Task<LearnDraftResult> RunLearnSessionAsync(
        string appName,
        string? executablePath,
        LearnRecordingMode mode,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appName);
        ct.ThrowIfCancellationRequested();

        var draft = _learnSynthesizer.Synthesize(new LearnSessionRequest
        {
            AppName = appName,
            ExecutablePath = executablePath,
            Mode = mode,
            Tokenization = new Core.Paths.TokenizationContext(
                new Dictionary<Core.Paths.KnownFolderToken, string>(),
                []),
            Events = []
        });

        return Task.FromResult(draft);
    }
}

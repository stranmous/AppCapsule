using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Platform.Windows;
using AppCapsule.Desktop.Services;
using AppCapsule.Windows;
using AppCapsule.Windows.Learn;
using AppCapsule.Windows.Sandbox;
using AppCapsule.Windows.Scheduling;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Desktop.Tests;

public sealed class WindowsPlatformBridgeTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_DesktopWinTests_{Guid.NewGuid():N}");

    public WindowsPlatformBridgeTests()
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
    public async Task CapabilitiesAndElevatedWorkerStatus_ReportExpectedWindowsMetadata()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultDir = Path.Combine(_tempRoot, "vault");
        var adaptersDir = Path.Combine(_tempRoot, "adapters");
        var fakeExe = Path.Combine(_tempRoot, "capsule.exe");
        Directory.CreateDirectory(adaptersDir);
        await File.WriteAllTextAsync(fakeExe, "stub", ct);

        var bridge = new WindowsDesktopPlatformBridge(
            vaultPaths: new VaultPaths(vaultDir),
            builtInAdaptersDir: adaptersDir,
            capsuleExecutablePath: fakeExe,
            sandboxAvailabilityProbe: () => new SandboxAvailabilityStatus(true, @"C:\Windows\System32\WindowsSandbox.exe", "Professional", null));

        var caps = bridge.GetCapabilities();
        var workerStatus = await bridge.GetElevatedWorkerStatusAsync(ct);

        Assert.True(caps.IsWindows);
        Assert.True(caps.IsWindowsSandboxAvailable);
        Assert.True(caps.SupportsTrayDriftMonitor);
        Assert.Contains("Windows Sandbox: Enabled", caps.PlatformSummary);
        Assert.True(workerStatus.IsAvailable);
    }

    [Fact]
    public async Task LiveCapture_DriftStatus_RestoreApply_Undo_AndSandbox_ExecuteIsolatedEndToEnd()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultDir = Path.Combine(_tempRoot, "vault");
        var adaptersDir = Path.Combine(_tempRoot, "adapters");
        var userDir = Path.Combine(_tempRoot, "user");
        var appDataDir = Path.Combine(userDir, "AppData", "Roaming");
        var noteAppDir = Path.Combine(appDataDir, "NoteApp");
        var configFile = Path.Combine(noteAppDir, "settings.json");
        var fakeExe = Path.Combine(_tempRoot, "capsule.exe");

        Directory.CreateDirectory(adaptersDir);
        Directory.CreateDirectory(noteAppDir);
        await File.WriteAllTextAsync(fakeExe, "stub", ct);
        await File.WriteAllTextAsync(configFile, """{ "theme": "dark", "fontSize": 14 }""", ct);
        await File.WriteAllTextAsync(
            Path.Combine(adaptersDir, "note-app.yaml"),
            """
            schemaVersion: 1
            id: note-app
            name: Note App
            category: utility
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths:
                    - "%APPDATA%/NoteApp"
            items:
              - id: settings
                type: json-subset
                path: "%APPDATA%/NoteApp/settings.json"
            """,
            ct);

        var fakeSource = new TempLiveSource(userDir, appDataDir, Path.Combine(userDir, "AppData", "Local"));
        var fakeSandboxRunner = new FixedSandboxRunner();
        var fakeRecorder = new StubLearnRecorder(configFile);

        var bridge = new WindowsDesktopPlatformBridge(
            vaultPaths: new VaultPaths(vaultDir),
            builtInAdaptersDir: adaptersDir,
            captureSource: fakeSource,
            restoreTarget: new WindowsRestoreTarget(),
            sandboxProcessRunner: fakeSandboxRunner,
            capsuleExecutablePath: fakeExe,
            sandboxAvailabilityProbe: () => new SandboxAvailabilityStatus(true, @"C:\Windows\System32\WindowsSandbox.exe", "Professional", null),
            standardLearnRecorder: fakeRecorder,
            etwLearnRecorder: fakeRecorder,
            defaultLearnDuration: TimeSpan.FromMilliseconds(10));

        var vaultService = new DefaultDesktopVaultService(
            vaultPaths: new VaultPaths(vaultDir),
            adaptersDir: adaptersDir,
            platformBridge: bridge);

        // 1. Live capture via DefaultDesktopVaultService -> WindowsDesktopPlatformBridge
        var captureStatus = await vaultService.TriggerQuickCaptureAsync(ct: ct);
        Assert.True(captureStatus.Succeeded, captureStatus.Message);
        Assert.Contains("Captured snapshot", captureStatus.Message);

        var snapshots = await vaultService.LoadSnapshotsAsync(ct);
        var baseline = Assert.Single(snapshots);

        // 2. Clean drift check matches baseline (0 changes)
        var cleanDrift = await bridge.GetTrayDriftStatusAsync(ct);
        Assert.Equal(0, cleanDrift.MeaningfulChangeCount);

        // 3. Mutate config file and confirm live drift detects 1 semantic change
        await File.WriteAllTextAsync(configFile, """{ "theme": "light", "fontSize": 16 }""", ct);
        var dirtyDrift = await bridge.GetTrayDriftStatusAsync(ct);
        Assert.Equal(1, dirtyDrift.MeaningfulChangeCount);

        // 4. Restore baseline via DefaultDesktopVaultService (creates pre_restore_undo)
        var restoreStatus = await vaultService.ApplyRestoreAsync(
            baseline.SnapshotId,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            skipElevated: false,
            ct);
        Assert.True(restoreStatus.Succeeded, restoreStatus.Message);
        Assert.Contains("\"theme\": \"dark\"", await File.ReadAllTextAsync(configFile, ct));

        // 5. Undo latest restore brings back mutated file
        var undoStatus = await vaultService.UndoLatestRestoreAsync(ct);
        Assert.True(undoStatus.Succeeded, undoStatus.Message);
        Assert.Contains("\"theme\": \"light\"", await File.ReadAllTextAsync(configFile, ct));

        // 6. Windows Sandbox verification routes cleanly through WindowsSandboxVerificationService
        var sandboxReport = await bridge.RunWindowsSandboxAsync(
            new SandboxRunOptions { SnapshotOrCapsulePath = baseline.SnapshotId },
            ct);
        Assert.True(sandboxReport.Passed);
        Assert.True(sandboxReport.UndoVerified);
        Assert.Contains("note-app", sandboxReport.AdaptersVerified);

        // 7. Learn App session synthesizes valid YAML draft
        var learnDraft = await bridge.RunLearnSessionAsync("NoteApp", null, LearnRecordingMode.StandardFileSystemWatcher, ct);
        Assert.True(learnDraft.Validation.IsValid);
        Assert.Contains("schemaVersion: 1", learnDraft.YamlText);
    }

    [Fact]
    public async Task ScheduleBridge_ConfigureAndQuery_RoutesThroughWindowsTaskSchedulerService()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultDir = Path.Combine(_tempRoot, "sched-vault");
        var adaptersDir = Path.Combine(_tempRoot, "sched-adapters");
        var fakeExe = Path.Combine(_tempRoot, "capsule.exe");
        Directory.CreateDirectory(adaptersDir);
        await File.WriteAllTextAsync(fakeExe, "stub", ct);

        var registered = false;
        var scheduler = new WindowsTaskSchedulerService((_, args, _) =>
        {
            registered = args.Contains("/create", StringComparison.OrdinalIgnoreCase);
            return Task.FromResult(new CliExecutionResult(0, "SUCCESS", string.Empty, false));
        });

        var bridge = new WindowsDesktopPlatformBridge(
            vaultPaths: new VaultPaths(vaultDir),
            builtInAdaptersDir: adaptersDir,
            capsuleExecutablePath: fakeExe,
            taskSchedulerService: scheduler,
            isTaskRegisteredAsync: (name, _) => Task.FromResult(
                registered && string.Equals(name, WindowsTaskSchedulerService.DriftCheckTaskName, StringComparison.Ordinal)));

        var initial = await bridge.GetScheduleStatusAsync(ct);
        Assert.Equal(2, initial.Count);
        Assert.All(initial, s => Assert.False(s.IsEnabled));

        var enabled = await bridge.ConfigureScheduleAsync(
            new DesktopScheduleRequest(DesktopScheduleTaskKind.DriftCheck, Enable: true, IntervalHours: 12, ProfileName: "Dev"),
            ct);
        Assert.True(enabled.IsEnabled);
        Assert.Equal(12, enabled.IntervalHours);

        var afterEnable = await bridge.GetScheduleStatusAsync(ct);
        Assert.True(afterEnable.Single(s => s.Kind == DesktopScheduleTaskKind.DriftCheck).IsEnabled);
        Assert.False(afterEnable.Single(s => s.Kind == DesktopScheduleTaskKind.AutoSnapshot).IsEnabled);
    }

    private sealed class TempLiveSource(string userDir, string appData, string localAppData) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "win-test", Hostname = "WIN-TEST", WindowsVersion = "10.0.26100", Username = "TestUser" };
        public IReadOnlyList<string> DiscoverUsers() => ["TestUser"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
        {
            KnownFolderToken.UserProfile => userDir,
            KnownFolderToken.AppData => appData,
            KnownFolderToken.LocalAppData => localAppData,
            _ => null
        };
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => File.Exists(path);
        public Stream OpenRead(string path) => File.OpenRead(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) =>
            Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories) : [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => [];
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) =>
            [new InstalledChannelInfo("win32", Path.Combine(appData, "NoteApp"), null)];
    }

    private sealed class FixedSandboxRunner : ISandboxProcessRunner
    {
        public async Task<SandboxProcessResult> RunAsync(SandboxWorkspaceLayout layout, TimeSpan timeout, CancellationToken ct = default)
        {
            await SandboxReportSerializer.WriteToFileAsync(
                layout.ReportJsonPath,
                new SandboxReport
                {
                    Passed = true,
                    AdaptersVerified = ["note-app"],
                    UndoVerified = true,
                    DurationMs = 42,
                    ExitCode = 0
                },
                ct);
            return new SandboxProcessResult { ExitCode = 0, Elapsed = TimeSpan.FromMilliseconds(42) };
        }
    }

    private sealed class StubLearnRecorder(string configPath) : ILearnSessionRecorder
    {
        public Task<IReadOnlyList<LearnRecordedEvent>> RecordAsync(LearnRecorderOptions options, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<LearnRecordedEvent>>([
                new LearnRecordedEvent
                {
                    TimestampUtc = DateTimeOffset.UtcNow,
                    Kind = LearnEventKind.FileWrite,
                    Path = configPath
                }
            ]);
    }
}

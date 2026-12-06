using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Services;
using AppCapsule.Desktop.ViewModels;

namespace AppCapsule.Desktop.Tests;

/// <summary>
/// Cross-platform headless tests for M4-07 plain-English &amp; user-friendly Desktop UX overhaul:
/// Quick Start + per-screen guide toggles, human-first SnapshotTimelineItem.DisplayTitle,
/// optional Dashboard CaptureLabel pass-through/reset, SaveCustomAdapterAsync validation &amp; file write,
/// and clean UTF-8 bullet encoding in MainWindowViewModel.
/// </summary>
public sealed class DesktopUxClarityTests : IDisposable
{
    private readonly string _tempRoot;

    public DesktopUxClarityTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"AppCapsule_DesktopUxClarity_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public void DashboardQuickStart_AndAllSixViewModels_ToggleGuideCleanly()
    {
        var vault = new FakeUxVaultService();
        var bridge = new CrossPlatformDesktopBridge();
        var shell = new MainWindowViewModel(vault, bridge);

        // Quick Start starts visible and toggles cleanly
        Assert.True(shell.Dashboard.ShowQuickStart);
        Assert.Equal("Hide Quick Start", shell.Dashboard.QuickStartToggleLabel);
        shell.Dashboard.ToggleQuickStartCommand.Execute(null);
        Assert.False(shell.Dashboard.ShowQuickStart);
        Assert.Equal("? Show Quick Start", shell.Dashboard.QuickStartToggleLabel);
        shell.Dashboard.ToggleQuickStartCommand.Execute(null);
        Assert.True(shell.Dashboard.ShowQuickStart);

        // All 6 screen ViewModels inherit ShowGuide + ToggleGuideCommand
        ViewModelBase[] screens =
        [
            shell.Dashboard,
            shell.Workstation,
            shell.Snapshots,
            shell.RestoreWizard,
            shell.RescueLearn,
            shell.Schedule
        ];

        foreach (var screen in screens)
        {
            Assert.True(screen.ShowGuide);
            Assert.Equal("Hide Guide", screen.GuideToggleLabel);
            screen.ToggleGuideCommand.Execute(null);
            Assert.False(screen.ShowGuide);
            Assert.Equal("? Show Guide", screen.GuideToggleLabel);
        }
    }

    [Fact]
    public void SnapshotTimelineItem_DisplayTitle_FormatsHumanFirstLabelAndKindFallbacks()
    {
        var now = new DateTimeOffset(2026, 12, 7, 10, 30, 0, TimeSpan.Zero);

        var labeled = new SnapshotTimelineItem(new SnapshotRecord
        {
            SnapshotId = "20261207-103000-abc",
            MachineId = "m1",
            Kind = SnapshotKind.Manual,
            Label = "Before PowerShell tweak",
            CreatedUtc = now
        });
        Assert.Equal("Before PowerShell tweak", labeled.DisplayTitle);
        Assert.Contains("Before PowerShell tweak", labeled.PickerDisplay);
        Assert.Contains("20261207-103000-abc", labeled.PickerDisplay);
        Assert.Contains("\u2022", labeled.PickerDisplay);
        Assert.DoesNotContain("â€¢", labeled.PickerDisplay);

        var manualUnlabeled = new SnapshotTimelineItem(new SnapshotRecord
        {
            SnapshotId = "20261207-103001-def",
            MachineId = "m1",
            Kind = SnapshotKind.Manual,
            Label = string.Empty,
            CreatedUtc = now
        });
        Assert.Equal("Workstation Backup", manualUnlabeled.DisplayTitle);

        var autoUnlabeled = new SnapshotTimelineItem(new SnapshotRecord
        {
            SnapshotId = "20261207-103002-ghi",
            MachineId = "m1",
            Kind = SnapshotKind.Scheduled,
            Label = "   ",
            CreatedUtc = now
        });
        Assert.Equal("Scheduled Save Point", autoUnlabeled.DisplayTitle);

        var rescueUnlabeled = new SnapshotTimelineItem(new SnapshotRecord
        {
            SnapshotId = "20261207-103003-jkl",
            MachineId = "m1",
            Kind = SnapshotKind.Rescue,
            Label = string.Empty,
            CreatedUtc = now
        });
        Assert.Equal("Dead-PC Rescue Backup", rescueUnlabeled.DisplayTitle);
    }

    [Fact]
    public async Task DashboardViewModel_PassesOptionalCaptureLabel_AndClearsOnlyOnSuccess()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeUxVaultService { CaptureShouldSucceed = true };
        var vm = new DashboardViewModel(vault);

        await vm.RefreshAsync(ct);
        Assert.Equal("Before Driver Update", vm.LastSnapshotTitle);

        vm.CaptureLabel = "  before-windows-update  ";
        await vm.QuickCaptureAsync(ct);

        Assert.False(vm.HasError);
        Assert.Equal("before-windows-update", vault.LastCapturedLabel);
        Assert.Equal(string.Empty, vm.CaptureLabel);

        // Failed capture preserves user's typed label so they don't have to retype it
        vault.CaptureShouldSucceed = false;
        vm.CaptureLabel = "keep-this-label";
        await vm.QuickCaptureAsync(ct);

        Assert.True(vm.HasError);
        Assert.Equal("keep-this-label", vm.CaptureLabel);
    }

    [Fact]
    public async Task SaveCustomAdapterAsync_ValidatesWritesYamlAndRefreshesWorkstation()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultPaths = new VaultPaths(Path.Combine(_tempRoot, "vault"));
        var builtInAdaptersDir = Path.Combine(_tempRoot, "adapters");
        Directory.CreateDirectory(builtInAdaptersDir);

        var bridge = new CrossPlatformDesktopBridge();
        var service = new DefaultDesktopVaultService(vaultPaths, adaptersDir: builtInAdaptersDir, platformBridge: bridge);

        // 1. Invalid YAML is rejected cleanly without writing a file
        var badResult = await service.SaveCustomAdapterAsync("Broken App", "not: [valid: yaml", ct);
        Assert.False(badResult.Succeeded);

        // 2. Valid YAML is validated and written to custom-adapters/<slug>.yaml
        const string validYaml = """
            schemaVersion: 1
            id: my-obsidian-notes
            name: Obsidian Custom
            version: "1.0.0"
            category: utility
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths: ["%APPDATA%/obsidian"]
            items:
              - id: settings
                type: file-glob
                restoreMode: replace
                path: "%APPDATA%/obsidian"
                include:
                  - "obsidian.json"
            """;

        var okResult = await service.SaveCustomAdapterAsync("Obsidian Custom", validYaml, ct);
        Assert.True(okResult.Succeeded, okResult.Message);

        var expectedFile = Path.Combine(vaultPaths.CustomAdaptersDir, "my-obsidian-notes.yaml");
        Assert.True(File.Exists(expectedFile));
        Assert.Contains("my-obsidian-notes", await File.ReadAllTextAsync(expectedFile, ct));

        // 3. RescueLearnViewModel.SaveCustomAdapterCommand saves and triggers Workstation refresh callback
        var shell = new MainWindowViewModel(service, bridge);
        shell.RescueLearn.LearnAppName = "Obsidian Custom";
        shell.RescueLearn.DraftYamlPreview = validYaml;
        await shell.RescueLearn.SaveCustomAdapterAsync(ct);

        Assert.False(shell.RescueLearn.HasError);
        Assert.Contains(shell.Workstation.FilteredAdapters, a => a.Id == "my-obsidian-notes");
        Assert.True(shell.HasToast);
    }

    [Fact]
    public void MainWindowViewModel_CapabilityPill_UsesCleanUnicodeBulletWithNoMojibake()
    {
        var vault = new FakeUxVaultService();

        var sandboxStandard = new MainWindowViewModel(vault, new StubCapsBridge(isWindows: true, sandbox: true, elevated: false));
        Assert.Equal("Sandbox Ready \u2022 Standard", sandboxStandard.CapabilityPillText);
        Assert.DoesNotContain("â€¢", sandboxStandard.CapabilityPillText);

        var sandboxAdmin = new MainWindowViewModel(vault, new StubCapsBridge(isWindows: true, sandbox: true, elevated: true));
        Assert.Equal("Sandbox Ready \u2022 Admin", sandboxAdmin.CapabilityPillText);
        Assert.DoesNotContain("â€¢", sandboxAdmin.CapabilityPillText);

        var windowsOnly = new MainWindowViewModel(vault, new StubCapsBridge(isWindows: true, sandbox: false, elevated: false));
        Assert.Equal("Windows \u2022 Standard", windowsOnly.CapabilityPillText);
        Assert.DoesNotContain("â€¢", windowsOnly.CapabilityPillText);

        var preview = new MainWindowViewModel(vault, new StubCapsBridge(isWindows: false, sandbox: false, elevated: false));
        Assert.Equal("Cross-Platform Preview", preview.CapabilityPillText);
    }

    private sealed class FakeUxVaultService : IDesktopVaultService
    {
        public bool CaptureShouldSucceed { get; set; } = true;
        public string? LastCapturedLabel { get; private set; }

        private static readonly IReadOnlyList<SnapshotRecord> s_snapshots =
        [
            new SnapshotRecord
            {
                SnapshotId = "20261207-100000-01",
                MachineId = "m1",
                Kind = SnapshotKind.Manual,
                Label = "Before Driver Update",
                CreatedUtc = new DateTimeOffset(2026, 12, 7, 10, 0, 0, TimeSpan.Zero),
                TotalRawBytes = 2048,
                TotalStoredBytes = 512
            }
        ];

        public Task<DesktopDashboardSnapshot> LoadDashboardAsync(string? profileName = null, CancellationToken ct = default) =>
            Task.FromResult(new DesktopDashboardSnapshot(
                profileName ?? "Default Workstation",
                s_snapshots[0].CreatedUtc,
                s_snapshots[0].SnapshotId,
                1,
                2048,
                512,
                75.0,
                0,
                "In sync"));

        public Task<IReadOnlyList<string>> LoadProfileNamesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>(["Default Workstation"]);

        public Task<IReadOnlyList<DesktopAdapterSummary>> LoadAdaptersAsync(string? profileName = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DesktopAdapterSummary>>([]);

        public Task<IReadOnlyList<SnapshotRecord>> LoadSnapshotsAsync(CancellationToken ct = default) =>
            Task.FromResult(s_snapshots);

        public Task SetSnapshotPinnedAsync(string snapshotId, bool pinned, CancellationToken ct = default) => Task.CompletedTask;
        public Task<VaultGcResult> PreviewGarbageCollectionAsync(VaultGcOptions options, CancellationToken ct = default) => Task.FromResult(new VaultGcResult());
        public Task<DesktopOperationStatus> ExportSnapshotAsync(DesktopSnapshotExportRequest request, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<IReadOnlyList<DesktopDiffRow>> ComputeSemanticDiffAsync(string snapshotIdA, string snapshotIdB, bool includeNoise, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DesktopDiffRow>>([]);
        public Task<DesktopRestorePreview> PreviewRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, CancellationToken ct = default) => Task.FromResult(new DesktopRestorePreview(snapshotId, false, [], [], [], 0, 0));
        public Task<DesktopOperationStatus> ApplyRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, bool skipElevated, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName = null, CancellationToken ct = default) => TriggerQuickCaptureAsync(profileName, null, ct);

        public Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName, string? label, CancellationToken ct = default)
        {
            LastCapturedLabel = label;
            return Task.FromResult(CaptureShouldSucceed
                ? new DesktopOperationStatus(true, $"Saved '{label ?? "Workstation Backup"}'.")
                : new DesktopOperationStatus(false, "Simulated capture failure."));
        }

        public Task<DesktopOperationStatus> TriggerQuickScanAsync(CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<DesktopRescuePreview> InspectOfflineDriveAsync(string sourceRoot, string originalSystemDrive, CancellationToken ct = default) => Task.FromResult(new DesktopRescuePreview(sourceRoot, originalSystemDrive, [], [], null));
        public Task<DesktopOperationStatus> ExportRescueReportAsync(string sourceRoot, string targetUser, string originalSystemDrive, string outputDirectory, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
    }

    private sealed class StubCapsBridge(bool isWindows, bool sandbox, bool elevated) : IDesktopPlatformBridge
    {
        public DesktopPlatformCapabilities GetCapabilities() =>
            new(isWindows, sandbox, elevated, isWindows, "Stub Platform");

        public Task<ElevatedWorkerStatus> GetElevatedWorkerStatusAsync(CancellationToken ct = default) =>
            Task.FromResult(new ElevatedWorkerStatus(false, false, "Stub"));

        public Task<DriftMonitorStatus> GetTrayDriftStatusAsync(CancellationToken ct = default) =>
            Task.FromResult(new DriftMonitorStatus(0, DateTimeOffset.UtcNow, "In sync"));

        public Task<IReadOnlyList<RestoreTargetLockInfo>> InspectLocksAsync(IReadOnlyList<string> targetPaths, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<RestoreTargetLockInfo>>([]);

        public Task<bool> TryCloseLockingProcessesAsync(IReadOnlyList<int> pids, TimeSpan gracefulTimeout, CancellationToken ct = default) =>
            Task.FromResult(true);

        public Task<string?> PickFolderAsync(string title, string? initialPath = null, CancellationToken ct = default) =>
            Task.FromResult<string?>(null);

        public Task<SandboxReport> RunWindowsSandboxAsync(SandboxRunOptions options, CancellationToken ct = default) =>
            Task.FromResult(new SandboxReport { Passed = true });

        public Task<LearnDraftResult> RunLearnSessionAsync(string appName, string? executablePath, LearnRecordingMode mode, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

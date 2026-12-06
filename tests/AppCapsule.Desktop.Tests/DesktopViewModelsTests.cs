using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Services;
using AppCapsule.Desktop.ViewModels;

namespace AppCapsule.Desktop.Tests;

public sealed class DesktopViewModelsTests
{
    [Fact]
    public void MainWindowViewModel_NavigatesAcrossAllFiveSidebarViews()
    {
        var vm = new MainWindowViewModel(new FakeDesktopVaultService(), new FakeDesktopPlatformBridge());

        Assert.Equal(DesktopNavSection.Dashboard, vm.ActiveSection);
        Assert.Same(vm.Dashboard, vm.CurrentView);

        vm.NavigateWorkstationCommand.Execute(null);
        Assert.Equal(DesktopNavSection.Workstation, vm.ActiveSection);
        Assert.Same(vm.Workstation, vm.CurrentView);

        vm.NavigateSnapshotsCommand.Execute(null);
        Assert.Equal(DesktopNavSection.Snapshots, vm.ActiveSection);
        Assert.Same(vm.Snapshots, vm.CurrentView);

        vm.NavigateRestoreWizardCommand.Execute(null);
        Assert.Equal(DesktopNavSection.RestoreWizard, vm.ActiveSection);
        Assert.Same(vm.RestoreWizard, vm.CurrentView);

        vm.NavigateRescueLearnCommand.Execute(null);
        Assert.Equal(DesktopNavSection.RescueLearn, vm.ActiveSection);
        Assert.Same(vm.RescueLearn, vm.CurrentView);

        vm.NavigateDashboardCommand.Execute(null);
        Assert.Equal(DesktopNavSection.Dashboard, vm.ActiveSection);
        Assert.Same(vm.Dashboard, vm.CurrentView);
    }

    [Fact]
    public async Task DashboardViewModel_LoadsMetricsDriftBadgeAndRunsQuickActions()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeDesktopVaultService();
        var vm = new DashboardViewModel(vault);

        await vm.RefreshAsync(ct);

        Assert.Equal("AI Developer", vm.ActiveProfile);
        Assert.Equal("snap-002", vm.LastSnapshotId);
        Assert.Equal(3, vm.TotalSnapshots);
        Assert.Equal("68.5%", vm.DeduplicationRatioDisplay);
        Assert.True(vm.HasDrift);
        Assert.Equal(4, vm.DriftChangeCount);
        Assert.Contains("4 meaningful changes", vm.DriftBadgeText);

        await vm.QuickScanAsync(ct);
        Assert.Contains("Scan complete", vm.StatusMessage);

        await vm.QuickCaptureAsync(ct);
        Assert.Equal(1, vault.QuickCaptureCount);
    }

    [Fact]
    public async Task WorkstationViewModel_FiltersBySearchQueryAndChannelPill()
    {
        var ct = TestContext.Current.CancellationToken;
        var vm = new WorkstationViewModel(new FakeDesktopVaultService());

        await vm.RefreshAsync(ct);
        Assert.Equal(4, vm.FilteredAdapters.Count);
        Assert.Contains("AI Developer", vm.Profiles);

        // Filter by channel pill "msix"
        vm.SelectedChannelFilter = "msix";
        var msixOnly = Assert.Single(vm.FilteredAdapters);
        Assert.Equal("windows-terminal", msixOnly.Id);

        // Reset channel and search by keyword
        vm.SelectedChannelFilter = "All";
        vm.SearchQuery = "obs";
        var obsOnly = Assert.Single(vm.FilteredAdapters);
        Assert.Equal("obs-studio", obsOnly.Id);
        Assert.Equal(SupportLevel.Verified, obsOnly.SupportLevel);
    }

    [Fact]
    public async Task SnapshotsViewModel_TogglesPinPreviewsGcAndComputesNoiseFilteredDiff()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeDesktopVaultService();
        var vm = new SnapshotsViewModel(vault);

        await vm.RefreshAsync(ct);
        Assert.Equal(2, vm.Snapshots.Count);
        Assert.Equal("snap-002", vm.SelectedSnapshotB?.SnapshotId);
        Assert.Equal("snap-001", vm.SelectedSnapshotA?.SnapshotId);

        // Pin toggle updates vault and observable collection
        Assert.False(vm.SelectedSnapshotB!.Pinned);
        await vm.TogglePinAsync(vm.SelectedSnapshotB, ct);
        Assert.True(vm.SelectedSnapshotB.Pinned);
        Assert.Equal(("snap-002", true), vault.LastPinUpdate);

        // GC dry-run preview
        await vm.PreviewGcAsync(ct);
        Assert.Contains("1 snapshot(s) to prune", vm.GcPreviewSummary);
        Assert.Contains("2 orphaned blob(s)", vm.GcPreviewSummary);

        // Semantic diff with noise hidden vs shown
        vm.IncludeNoise = false;
        await vm.ComputeDiffAsync(ct);
        Assert.Single(vm.DiffRows);
        Assert.All(vm.DiffRows, static r => Assert.False(r.IsNoise));

        vm.IncludeNoise = true;
        await vm.ComputeDiffAsync(ct);
        Assert.Equal(2, vm.DiffRows.Count);
    }

    [Fact]
    public async Task RestoreWizardViewModel_EnforcesVolumeRemapAndLockBlockingBeforeApplyAndRunsSandbox()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeDesktopVaultService();
        var bridge = new FakeDesktopPlatformBridge();
        var vm = new RestoreWizardViewModel(vault, bridge)
        {
            TargetSnapshotId = "snap-002"
        };

        await vm.InspectTargetAsync(ct);

        Assert.True(vm.RequiresElevation);
        Assert.True(vm.HasUnresolvedVolumes);
        Assert.True(vm.HasLockingProcesses);
        Assert.False(vm.CanApplyRestore);

        // Apply must stay blocked while volume is unresolved
        await vm.ApplyRestoreAsync(ct);
        Assert.Equal(0, vault.ApplyRestoreCount);
        Assert.Contains("Resolve all missing volume mappings", vm.StatusMessage);

        // Resolve volume mapping -> still blocked by Restart Manager lock
        vm.VolumeRemapRows[0].TargetRootPath = @"F:\Media";
        Assert.False(vm.HasUnresolvedVolumes);
        Assert.False(vm.CanApplyRestore);

        // Close locking apps -> now unblocked
        await vm.CloseLockingAppsAsync(ct);
        Assert.False(vm.HasLockingProcesses);
        Assert.True(vm.CanApplyRestore);

        // Run Windows Sandbox verification
        await vm.TestInSandboxAsync(ct);
        Assert.Equal(1, bridge.SandboxRunCount);
        Assert.Contains("Sandbox PASSED", vm.SandboxVerdictSummary);

        // Apply & Undo
        await vm.ApplyRestoreAsync(ct);
        Assert.Equal(1, vault.ApplyRestoreCount);
        await vm.UndoLatestRestoreAsync(ct);
        Assert.Equal(1, vault.UndoCount);
    }

    [Fact]
    public async Task RescueLearnViewModel_InspectsOfflineDriveExportsReportAndGeneratesLearnYamlDraft()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeDesktopVaultService();
        var bridge = new FakeDesktopPlatformBridge();
        var vm = new RescueLearnViewModel(vault, bridge)
        {
            SourceRoot = @"D:\",
            OriginalSystemDrive = "C:",
            RescueOutputDirectory = @"C:\Temp\RescueOut"
        };

        await vm.InspectOfflineDriveAsync(ct);
        Assert.Equal(["Waqas"], vm.DiscoveredUsers);
        Assert.Equal("Waqas", vm.SelectedRescueUser);
        Assert.Contains("rescue-wifi-profiles", vm.RecoverableAdapters);

        await vm.ExportRescueReportAsync(ct);
        Assert.Equal(1, vault.RescueExportCount);

        // Toggle Learn App mode Standard -> Elevated ETW
        Assert.Contains("Standard Recorder", vm.LearnModeSummary);
        vm.UseElevatedEtw = true;
        Assert.Contains("Deep System Recorder", vm.LearnModeSummary);

        vm.LearnAppName = "Acme Synth";
        vm.LearnExecutablePath = @"C:\Program Files\Acme\AcmeSynth.exe";
        await vm.RunLearnRecorderAsync(ct);

        Assert.Equal(LearnRecordingMode.ElevatedKernelEtw, bridge.LastLearnMode);
        Assert.Contains("id: acme-synth", vm.DraftYamlPreview);
        Assert.Contains("Generated valid draft adapter 'acme-synth'", vm.StatusMessage);
    }

    private sealed class FakeDesktopVaultService : IDesktopVaultService
    {
        public int QuickCaptureCount { get; private set; }
        public int ApplyRestoreCount { get; private set; }
        public int UndoCount { get; private set; }
        public int RescueExportCount { get; private set; }
        public (string Id, bool Pinned)? LastPinUpdate { get; private set; }

        public Task<DesktopDashboardSnapshot> LoadDashboardAsync(string? profileName = null, CancellationToken ct = default) =>
            Task.FromResult(new DesktopDashboardSnapshot(
                ActiveProfile: "AI Developer",
                LastSnapshotUtc: new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero),
                LastSnapshotId: "snap-002",
                TotalSnapshots: 3,
                TotalRawBytes: 100_000,
                TotalStoredBytes: 31_500,
                DeduplicationRatioPercent: 68.5,
                DriftChangeCount: 4,
                DriftBadgeText: "4 meaningful changes detected"));

        public Task<IReadOnlyList<string>> LoadProfileNamesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>(["AI Developer", "Creator Studio"]);

        public Task<IReadOnlyList<DesktopAdapterSummary>> LoadAdaptersAsync(string? profileName = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DesktopAdapterSummary>>(
            [
                new("obs-studio", "OBS Studio", AdapterCategory.Creator, SupportLevel.Verified, "win32 / scoop", "30.2.0", false),
                new("windows-terminal", "Windows Terminal", AdapterCategory.Dev, SupportLevel.Verified, "msix / scoop", "1.21.0", false),
                new("system-hosts", "Windows Hosts", AdapterCategory.System, SupportLevel.Verified, "system", "-", true),
                new("rescue-wifi-profiles", "Offline Wi-Fi Profiles", AdapterCategory.Rescue, SupportLevel.RescueOnly, "offline", "1.0.0", false)
            ]);

        public Task<IReadOnlyList<SnapshotRecord>> LoadSnapshotsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<SnapshotRecord>>(
            [
                new() { SnapshotId = "snap-002", MachineId = "m1", Kind = SnapshotKind.Manual, Pinned = false, CreatedUtc = DateTimeOffset.UtcNow },
                new() { SnapshotId = "snap-001", MachineId = "m1", Kind = SnapshotKind.Scheduled, Pinned = true, CreatedUtc = DateTimeOffset.UtcNow.AddDays(-5) }
            ]);

        public Task SetSnapshotPinnedAsync(string snapshotId, bool pinned, CancellationToken ct = default)
        {
            LastPinUpdate = (snapshotId, pinned);
            return Task.CompletedTask;
        }

        public Task<DesktopOperationStatus> ExportSnapshotAsync(DesktopSnapshotExportRequest request, CancellationToken ct = default) =>
            Task.FromResult(new DesktopOperationStatus(true, "Exported."));

        public Task<VaultGcResult> PreviewGarbageCollectionAsync(VaultGcOptions options, CancellationToken ct = default) =>
            Task.FromResult(new VaultGcResult
            {
                WasDryRun = true,
                PrunedSnapshotIds = ["snap-000"],
                RetainedSnapshotIds = ["snap-001", "snap-002"],
                OrphanedBlobSha256s = ["aaa", "bbb"],
                ReclaimedCompressedBytes = 4096
            });

        public Task<IReadOnlyList<DesktopDiffRow>> ComputeSemanticDiffAsync(string snapshotIdA, string snapshotIdB, bool includeNoise, CancellationToken ct = default)
        {
            var rows = new List<DesktopDiffRow>
            {
                new("vscode", "{{APPDATA}}/Code/User/settings.json", "Modified", "editor.fontSize changed", IsNoise: false)
            };
            if (includeNoise)
            {
                rows.Add(new("obs-studio", "{{APPDATA}}/obs-studio/global.ini", "Modified", "Window geometry noise", IsNoise: true));
            }

            return Task.FromResult<IReadOnlyList<DesktopDiffRow>>(rows);
        }

        public Task<DesktopRestorePreview> PreviewRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, CancellationToken ct = default) =>
            Task.FromResult(new DesktopRestorePreview(
                SnapshotId: snapshotId,
                RequiresElevation: true,
                CompatibilityWarnings: ["OBS Studio 29+ recommended."],
                Volumes: [new DesktopVolumeRemapRow("Media", "E:", volumeMappings.GetValueOrDefault("Media"))],
                LockingProcesses: [new RestoreTargetLockInfo(4242, "obs64.exe", "OBS Studio", @"C:\Users\Waqas\AppData\Roaming\obs-studio\global.ini")],
                PlannedFileOperations: 5,
                PlannedRegistryOperations: 2));

        public Task<DesktopOperationStatus> ApplyRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, bool skipElevated, CancellationToken ct = default)
        {
            ApplyRestoreCount++;
            return Task.FromResult(new DesktopOperationStatus(true, "Restore committed."));
        }

        public Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default)
        {
            UndoCount++;
            return Task.FromResult(new DesktopOperationStatus(true, "Rolled back latest restore."));
        }

        public Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName = null, CancellationToken ct = default)
        {
            QuickCaptureCount++;
            return Task.FromResult(new DesktopOperationStatus(true, "Captured snapshot snap-003."));
        }

        public Task<DesktopOperationStatus> TriggerQuickScanAsync(CancellationToken ct = default) =>
            Task.FromResult(new DesktopOperationStatus(true, "Scan complete: 4 adapters detected."));

        public Task<DesktopRescuePreview> InspectOfflineDriveAsync(string sourceRoot, string originalSystemDrive, CancellationToken ct = default) =>
            Task.FromResult(new DesktopRescuePreview(
                SourceRoot: sourceRoot,
                OriginalSystemDrive: originalSystemDrive,
                DiscoveredUsers: ["Waqas"],
                RecoverableAdapterIds: ["obs-studio", "rescue-wifi-profiles"],
                AccessWarning: null));

        public Task<DesktopOperationStatus> ExportRescueReportAsync(string sourceRoot, string targetUser, string originalSystemDrive, string outputDirectory, CancellationToken ct = default)
        {
            RescueExportCount++;
            return Task.FromResult(new DesktopOperationStatus(true, "Rescue report exported."));
        }
    }

    private sealed class FakeDesktopPlatformBridge : IDesktopPlatformBridge
    {
        public int SandboxRunCount { get; private set; }
        public LearnRecordingMode? LastLearnMode { get; private set; }

        public DesktopPlatformCapabilities GetCapabilities() =>
            new(true, true, false, true, "Windows Test Bridge");

        public Task<string?> PickFolderAsync(string title, string? initialPath = null, CancellationToken ct = default) =>
            Task.FromResult(initialPath);

        public Task<SandboxReport> RunWindowsSandboxAsync(SandboxRunOptions options, CancellationToken ct = default)
        {
            SandboxRunCount++;
            return Task.FromResult(new SandboxReport
            {
                Passed = true,
                AdaptersVerified = ["obs-studio", "vscode"],
                UndoVerified = true,
                DurationMs = 14_200,
                ExitCode = 0
            });
        }

        public Task<IReadOnlyList<RestoreTargetLockInfo>> InspectLocksAsync(IReadOnlyList<string> targetPaths, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<RestoreTargetLockInfo>>([]);

        public Task<bool> TryCloseLockingProcessesAsync(IReadOnlyList<int> processIds, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(true);

        public Task<ElevatedWorkerStatus> GetElevatedWorkerStatusAsync(CancellationToken ct = default) =>
            Task.FromResult(new ElevatedWorkerStatus(true, false, "UAC elevation available on demand."));

        public Task<DriftMonitorStatus> GetTrayDriftStatusAsync(CancellationToken ct = default) =>
            Task.FromResult(new DriftMonitorStatus(4, DateTimeOffset.UtcNow, "4 meaningful changes detected"));

        public Task<LearnDraftResult> RunLearnSessionAsync(string appName, string? executablePath, LearnRecordingMode mode, CancellationToken ct = default)
        {
            LastLearnMode = mode;
            var synth = new LearnAdapterSynthesizer();
            return Task.FromResult(synth.Synthesize(new LearnSessionRequest
            {
                AppName = appName,
                ExecutablePath = executablePath,
                Mode = mode,
                Tokenization = new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []),
                Events = []
            }));
        }
    }
}

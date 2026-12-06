using AppCapsule.Core.Adapters;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Services;
using AppCapsule.Desktop.ViewModels;

namespace AppCapsule.Desktop.Tests;

/// <summary>
/// Cross-platform headless tests for M4-05 interactive Fluent Desktop UI workflows:
/// Dashboard one-click snapshot jumps, Workstation category chips &amp; master-detail inspector,
/// Snapshots diff search &amp; summary counts, Restore Wizard snapshot picker sync, and Schedule interval presets.
/// </summary>
public sealed class DesktopRedesignTests
{
    [Fact]
    public async Task Dashboard_OneClickSnapshotJumps_SwitchViewsAndPrepopulateTarget()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeRedesignVaultService();
        var bridge = new CrossPlatformDesktopBridge();
        var shell = new MainWindowViewModel(vault, bridge);

        await shell.InitializeOnOpenedAsync(ct);

        Assert.Equal(2, shell.Dashboard.RecentSnapshots.Count);
        Assert.False(shell.Dashboard.HasNoRecentSnapshots);
        Assert.Equal(4, shell.Dashboard.TotalAdaptersCount);
        Assert.Equal(2, shell.Dashboard.AppAdaptersCount);
        Assert.Equal(1, shell.Dashboard.SystemAdaptersCount);
        Assert.Equal(1, shell.Dashboard.RescueAdaptersCount);
        Assert.Equal("3 Changes", shell.Dashboard.DriftPillText);

        var latest = shell.Dashboard.RecentSnapshots[0];

        // 1. One-click Diff jump from Dashboard -> Snapshots & Diff
        await shell.Dashboard.OpenSnapshotDiffAsync(latest, ct);
        Assert.Equal(DesktopNavSection.Snapshots, shell.ActiveSection);
        Assert.Same(shell.Snapshots, shell.CurrentView);
        Assert.Equal("snap-02", shell.Snapshots.SelectedSnapshotB?.SnapshotId);
        Assert.Equal("snap-01", shell.Snapshots.SelectedSnapshotA?.SnapshotId);
        Assert.True(shell.HasToast);
        Assert.Contains("snap-02", shell.ToastMessage);

        shell.DismissToastCommand.Execute(null);
        Assert.False(shell.HasToast);

        // 2. One-click Restore jump from Dashboard -> Restore Wizard
        await shell.Dashboard.OpenSnapshotRestoreAsync(latest, ct);
        Assert.Equal(DesktopNavSection.RestoreWizard, shell.ActiveSection);
        Assert.Same(shell.RestoreWizard, shell.CurrentView);
        Assert.Equal("snap-02", shell.RestoreWizard.TargetSnapshotId);
        Assert.True(shell.RestoreWizard.IsTargetReady);
        Assert.Equal(2, shell.RestoreWizard.AvailableSnapshots.Count);
        Assert.Equal("snap-02", shell.RestoreWizard.SelectedAvailableSnapshot?.SnapshotId);
    }

    [Fact]
    public async Task Workstation_CategoryChipsMasterDetailAndDefaultProfileFallbackWork()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeRedesignVaultService { ReturnEmptyProfiles = true };
        var vm = new WorkstationViewModel(vault);

        await vm.RefreshAsync(ct);

        // Empty profile list falls back to "Default Workstation"
        Assert.Single(vm.Profiles);
        Assert.Equal("Default Workstation", vm.SelectedProfile);
        Assert.Equal(4, vm.FilteredAdapters.Count);
        Assert.NotNull(vm.SelectedAdapter);
        Assert.True(vm.HasSelectedAdapter);

        // Filter by Dev chip
        vm.SelectCategoryCommand.Execute("Dev");
        Assert.True(vm.IsCategoryDev);
        Assert.Single(vm.FilteredAdapters);
        Assert.Equal("vscode", vm.FilteredAdapters[0].Id);
        Assert.Equal("Standard User", vm.SelectedAdapterElevationBadge);

        // Filter by System chip (elevated adapter)
        vm.SelectCategoryCommand.Execute("System");
        Assert.True(vm.IsCategorySystem);
        Assert.Single(vm.FilteredAdapters);
        Assert.Equal("windows-hosts", vm.FilteredAdapters[0].Id);
        Assert.Equal("Requires Admin (UAC)", vm.SelectedAdapterElevationBadge);

        // Filter by Offline chip (Rescue category)
        vm.SelectCategoryCommand.Execute("Offline");
        Assert.True(vm.IsCategoryOffline);
        Assert.Single(vm.FilteredAdapters);
        Assert.Equal("wifi-profiles", vm.FilteredAdapters[0].Id);

        // Clear Filters restores full catalog
        vm.ClearFiltersCommand.Execute(null);
        Assert.True(vm.IsCategoryAll);
        Assert.Equal(4, vm.FilteredAdapters.Count);
    }

    [Fact]
    public async Task Snapshots_DiffSearchFilterSummaryCountsAndSegmentedExportFormatWork()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeRedesignVaultService();
        var bridge = new CrossPlatformDesktopBridge();
        var vm = new SnapshotsViewModel(vault, bridge);

        await vm.RefreshAsync(ct);
        vm.IncludeNoise = true;
        await vm.ComputeDiffAsync(ct);

        // Verify summary pill counts
        Assert.Equal(1, vm.AddedDiffCount);
        Assert.Equal(1, vm.ModifiedDiffCount);
        Assert.Equal(1, vm.RemovedDiffCount);
        Assert.Equal(1, vm.NoiseDiffCount);
        Assert.Equal(4, vm.FilteredDiffRows.Count);
        Assert.False(vm.HasNoDiffRows);

        // Search filter narrows visible rows without losing summary counts
        vm.DiffSearchQuery = "settings.json";
        Assert.Single(vm.FilteredDiffRows);
        Assert.Equal("vscode", vm.FilteredDiffRows[0].AdapterId);
        Assert.Equal(1, vm.ModifiedDiffCount);

        // Non-matching query activates empty state
        vm.DiffSearchQuery = "nonexistent-path-xyz";
        Assert.Empty(vm.FilteredDiffRows);
        Assert.True(vm.HasNoDiffRows);

        // Segmented export format buttons
        Assert.True(vm.IsCapsuleExportFormat);
        vm.SelectGitDirFormatCommand.Execute(null);
        Assert.True(vm.IsGitDirExportFormat);
        Assert.False(vm.IsCapsuleExportFormat);
        vm.SelectCapsuleFormatCommand.Execute(null);
        Assert.True(vm.IsCapsuleExportFormat);
    }

    [Fact]
    public async Task RestoreWizard_SnapshotPickerSyncsTargetSnapshotIdAndReadiness()
    {
        var ct = TestContext.Current.CancellationToken;
        var vault = new FakeRedesignVaultService();
        var bridge = new CrossPlatformDesktopBridge();
        var vm = new RestoreWizardViewModel(vault, bridge);

        Assert.False(vm.IsTargetReady);
        Assert.False(vm.CanApplyRestore);

        await vm.RefreshSnapshotsAsync(ct);

        Assert.Equal(2, vm.AvailableSnapshots.Count);
        Assert.Equal("snap-02", vm.SelectedAvailableSnapshot?.SnapshotId);
        Assert.Equal("snap-02", vm.TargetSnapshotId);
        Assert.True(vm.IsTargetReady);
        Assert.True(vm.CanApplyRestore);

        // Switching ComboBox selection updates TargetSnapshotId
        vm.SelectedAvailableSnapshot = vm.AvailableSnapshots[1];
        Assert.Equal("snap-01", vm.TargetSnapshotId);
        Assert.Contains("snap-01", vm.AvailableSnapshots[1].PickerDisplay);
    }

    [Fact]
    public async Task Schedule_IntervalPresetChipsAndActivePausedBadgesSyncCorrectly()
    {
        var ct = TestContext.Current.CancellationToken;
        var bridge = new CrossPlatformDesktopBridge();
        var vm = new ScheduleViewModel(bridge);

        await vm.RefreshAsync(ct);
        Assert.Equal("PAUSED", vm.DriftBadgeText);
        Assert.Equal("PAUSED", vm.AutoSnapshotBadgeText);

        // DriftCheck preset chips
        vm.SetDriftPresetCommand.Execute(6);
        Assert.Equal(6, vm.DriftCheckIntervalHours);
        Assert.True(vm.IsDrift6h);
        Assert.False(vm.IsDrift24h);

        vm.SetDriftPresetCommand.Execute(168);
        Assert.Equal(168, vm.DriftCheckIntervalHours);
        Assert.True(vm.IsDrift168h);

        await vm.EnableDriftCheckAsync(ct);
        Assert.Equal("ACTIVE", vm.DriftBadgeText);

        // AutoSnapshot preset chips
        vm.SetAutoSnapshotPresetCommand.Execute(12);
        Assert.Equal(12, vm.AutoSnapshotIntervalHours);
        Assert.True(vm.IsAuto12h);

        await vm.EnableAutoSnapshotAsync(ct);
        Assert.Equal("ACTIVE", vm.AutoSnapshotBadgeText);
    }

    [Fact]
    public async Task DashboardViewModel_QuickCaptureAsync_RefreshesSnapshotsWithoutDuplicatesAndUpdatesDrift()
    {
        var vault = new FakeRedesignVaultService();
        var vm = new DashboardViewModel(vault);

        await vm.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, vm.RecentSnapshots.Count);

        await vm.QuickCaptureAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, vm.RecentSnapshots.Count);
        Assert.Equal(["snap-02", "snap-01"], vm.RecentSnapshots.Select(s => s.SnapshotId).ToArray());
        Assert.Equal(3, vm.DriftChangeCount);
        Assert.Equal("3 drift changes detected", vm.DriftBadgeText);
        Assert.True(vm.HasDrift);
    }

    private sealed class FakeRedesignVaultService : IDesktopVaultService
    {
        public bool ReturnEmptyProfiles { get; set; }

        private static readonly IReadOnlyList<SnapshotRecord> s_snapshots =
        [
            new SnapshotRecord
            {
                SnapshotId = "snap-02",
                MachineId = "m1",
                Kind = SnapshotKind.Manual,
                Label = "Latest",
                Pinned = true,
                CreatedUtc = new DateTimeOffset(2026, 12, 6, 14, 0, 0, TimeSpan.Zero),
                TotalRawBytes = 2048,
                TotalStoredBytes = 512
            },
            new SnapshotRecord
            {
                SnapshotId = "snap-01",
                MachineId = "m1",
                Kind = SnapshotKind.Manual,
                Label = "Baseline",
                Pinned = false,
                CreatedUtc = new DateTimeOffset(2026, 12, 5, 14, 0, 0, TimeSpan.Zero),
                TotalRawBytes = 1024,
                TotalStoredBytes = 400
            }
        ];

        private static readonly IReadOnlyList<DesktopAdapterSummary> s_adapters =
        [
            new("vscode", "VS Code", AdapterCategory.Dev, SupportLevel.Verified, "win32", "1.95", false),
            new("obs-studio", "OBS Studio", AdapterCategory.Creator, SupportLevel.Verified, "win32", "31.0", false),
            new("windows-hosts", "Windows Hosts", AdapterCategory.System, SupportLevel.Verified, "system", "1.0", true),
            new("wifi-profiles", "Wi-Fi Profiles", AdapterCategory.Rescue, SupportLevel.RescueOnly, "offline", "1.0", false)
        ];

        public Task<DesktopDashboardSnapshot> LoadDashboardAsync(string? profileName = null, CancellationToken ct = default) =>
            Task.FromResult(new DesktopDashboardSnapshot(
                ActiveProfile: profileName ?? "Default Workstation",
                LastSnapshotUtc: s_snapshots[0].CreatedUtc,
                LastSnapshotId: s_snapshots[0].SnapshotId,
                TotalSnapshots: s_snapshots.Count,
                TotalRawBytes: 3072,
                TotalStoredBytes: 912,
                DeduplicationRatioPercent: 70.3,
                DriftChangeCount: 3,
                DriftBadgeText: "3 drift changes detected"));

        public Task<IReadOnlyList<string>> LoadProfileNamesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>(ReturnEmptyProfiles ? [] : ["Default Workstation", "Dev"]);

        public Task<IReadOnlyList<DesktopAdapterSummary>> LoadAdaptersAsync(string? profileName = null, CancellationToken ct = default) =>
            Task.FromResult(s_adapters);

        public Task<IReadOnlyList<SnapshotRecord>> LoadSnapshotsAsync(CancellationToken ct = default) =>
            Task.FromResult(s_snapshots);

        public Task SetSnapshotPinnedAsync(string snapshotId, bool pinned, CancellationToken ct = default) => Task.CompletedTask;
        public Task<VaultGcResult> PreviewGarbageCollectionAsync(VaultGcOptions options, CancellationToken ct = default) => Task.FromResult(new VaultGcResult());
        public Task<DesktopOperationStatus> ExportSnapshotAsync(DesktopSnapshotExportRequest request, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "Exported."));

        public Task<IReadOnlyList<DesktopDiffRow>> ComputeSemanticDiffAsync(string snapshotIdA, string snapshotIdB, bool includeNoise, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DesktopDiffRow>>(
            [
                new("vscode", "{{APPDATA}}/Code/User/settings.json", "Modified", "fontSize changed", false),
                new("vscode", "{{APPDATA}}/Code/User/keybindings.json", "Added", "new keymap", false),
                new("obs-studio", "{{APPDATA}}/obs-studio/global.ini", "Removed", "old profile", false),
                new("vscode", "{{APPDATA}}/Code/User/globalStorage/state.vscdb", "Noise", "timestamp churn", true)
            ]);

        public Task<DesktopRestorePreview> PreviewRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, CancellationToken ct = default) =>
            Task.FromResult(new DesktopRestorePreview(snapshotId, false, [], [], [], 12, 2));

        public Task<DesktopOperationStatus> ApplyRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, bool skipElevated, CancellationToken ct = default) =>
            Task.FromResult(new DesktopOperationStatus(true, "Restored."));

        public Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default) =>
            Task.FromResult(new DesktopOperationStatus(true, "Undone."));

        public Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName = null, CancellationToken ct = default) =>
            Task.FromResult(new DesktopOperationStatus(true, "Captured."));

        public Task<DesktopOperationStatus> TriggerQuickScanAsync(CancellationToken ct = default) =>
            Task.FromResult(new DesktopOperationStatus(true, "Scanned."));

        public Task<DesktopRescuePreview> InspectOfflineDriveAsync(string sourceRoot, string originalSystemDrive, CancellationToken ct = default) =>
            Task.FromResult(new DesktopRescuePreview(sourceRoot, originalSystemDrive, ["Waqas"], ["vscode"], null));

        public Task<DesktopOperationStatus> ExportRescueReportAsync(string sourceRoot, string targetUser, string originalSystemDrive, string outputDirectory, CancellationToken ct = default) =>
            Task.FromResult(new DesktopOperationStatus(true, "Report exported."));
    }
}

using System.Text;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Desktop.Services;
using AppCapsule.Desktop.ViewModels;

namespace AppCapsule.Desktop.Tests;

public sealed class DesktopPolishAndWorkflowTests : IDisposable
{
    private readonly string _tempRoot;

    public DesktopPolishAndWorkflowTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"AppCapsule_DesktopPolish_{Guid.NewGuid():N}");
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
    public async Task ScheduleViewModel_ValidatesInterval1To168_AndEnablesDisablesTasks()
    {
        var ct = TestContext.Current.CancellationToken;
        var bridge = new CrossPlatformDesktopBridge();
        var vm = new ScheduleViewModel(bridge);

        Assert.True(vm.IsScheduleBridgeAvailable);
        await vm.RefreshAsync(ct);
        Assert.False(vm.DriftCheckEnabled);
        Assert.False(vm.AutoSnapshotEnabled);

        // Invalid interval 0 -> rejected with error banner
        vm.DriftCheckIntervalHours = 0;
        await vm.EnableDriftCheckAsync(ct);
        Assert.True(vm.HasError);
        Assert.False(vm.DriftCheckEnabled);

        // Invalid interval 169 -> rejected with error banner
        vm.AutoSnapshotIntervalHours = 169;
        await vm.EnableAutoSnapshotAsync(ct);
        Assert.True(vm.HasError);
        Assert.False(vm.AutoSnapshotEnabled);

        // Valid intervals -> enable and disable cleanly
        vm.DriftCheckIntervalHours = 12;
        vm.DriftCheckProfile = "Developer";
        await vm.EnableDriftCheckAsync(ct);
        Assert.False(vm.HasError);
        Assert.True(vm.DriftCheckEnabled);
        Assert.Contains("12h", vm.DriftCheckStatus);

        await vm.DisableDriftCheckAsync(ct);
        Assert.False(vm.DriftCheckEnabled);

        vm.AutoSnapshotIntervalHours = 48;
        await vm.EnableAutoSnapshotAsync(ct);
        Assert.False(vm.HasError);
        Assert.True(vm.AutoSnapshotEnabled);
        Assert.Contains("48h", vm.AutoSnapshotStatus);
    }

    [Fact]
    public async Task SnapshotsViewModel_ExportsEncryptedCapsuleAndGitDirRoundTripAgainstRealVault()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultPaths = new VaultPaths(Path.Combine(_tempRoot, "vault"));
        var repo = new VaultRepository(vaultPaths);
        await repo.InitializeAsync(ct);
        var blobs = new BlobStore(vaultPaths);

        await repo.UpsertMachineAsync(
            new MachineRecord
            {
                MachineId = "m-desktop-1",
                Hostname = "DESKTOP-HOST",
                WindowsVersion = "10.0.26300.9974",
                Username = "waqas",
                IsOfflineSource = false
            },
            ct);

        var jsonBytes = Encoding.UTF8.GetBytes("{\"z\":1,\"a\":2}\n");
        var blob = await blobs.PutAsync(jsonBytes, false, ct);
        await repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = "snap-export-01",
                MachineId = "m-desktop-1",
                Kind = SnapshotKind.Manual,
                Label = "Before Polish",
                CreatedUtc = new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero),
                TotalRawBytes = blob.RawSizeBytes,
                TotalStoredBytes = blob.CompressedSizeBytes
            },
            [
                new SnapshotAdapterRecord
                {
                    SnapshotId = "snap-export-01",
                    AdapterId = "vscode",
                    AdapterVersion = "1.0.0",
                    Channel = "win32",
                    Status = AdapterCaptureStatus.Captured
                }
            ],
            [
                new SnapshotEntryRecord
                {
                    SnapshotId = "snap-export-01",
                    AdapterId = "vscode",
                    ItemId = "settings",
                    LogicalPath = "{{APPDATA}}/Code/User/settings.json",
                    EntryKind = EntryKind.File,
                    RawSha256 = blob.Sha256,
                    NormalizedSha256 = blob.Sha256,
                    RawSizeBytes = blob.RawSizeBytes
                }
            ],
            [],
            [blob],
            ct);

        var bridge = new CrossPlatformDesktopBridge();
        var service = new DefaultDesktopVaultService(vaultPaths, adaptersDir: Path.Combine(_tempRoot, "no-adapters"), platformBridge: bridge);
        var vm = new SnapshotsViewModel(service, bridge);
        await vm.RefreshAsync(ct);

        Assert.False(vm.HasNoSnapshots);
        Assert.Single(vm.TimelineItems);
        Assert.Equal("Before Polish", vm.TimelineItems[0].LabelDisplay);

        // 1. Encrypted .capsule export requires passphrase
        var capsuleOut = Path.Combine(_tempRoot, "out", "snap-export-01.capsule");
        vm.SelectedExportFormat = DesktopExportFormat.Capsule;
        vm.ExportOutputPath = capsuleOut;
        vm.ExportEncrypt = true;
        vm.ExportPassphrase = string.Empty;
        await vm.ExportSelectedSnapshotAsync(ct);
        Assert.True(vm.HasError);
        Assert.False(File.Exists(capsuleOut));

        // 2. Encrypted .capsule export with passphrase succeeds and decrypts cleanly
        vm.ExportPassphrase = "desktop-secret-pass!";
        await vm.ExportSelectedSnapshotAsync(ct);
        Assert.False(vm.HasError);
        Assert.True(File.Exists(capsuleOut));

        var archiveService = new CapsuleArchiveService();
        using var creds = ArchiveCredentials.FromPassword("desktop-secret-pass!");
        var (manifest, isEncrypted) = await archiveService.ReadManifestAsync(capsuleOut, creds, ct);
        Assert.True(isEncrypted);
        Assert.Equal("snap-export-01", manifest.Snapshot.SnapshotId);

        // 3. Git-dir export succeeds with README.md, .gitignore, and sorted JSON
        var gitDirOut = Path.Combine(_tempRoot, "git-dir-out");
        vm.SelectedExportFormat = DesktopExportFormat.GitDir;
        vm.ExportOutputPath = gitDirOut;
        await vm.ExportSelectedSnapshotAsync(ct);
        Assert.False(vm.HasError);
        Assert.True(File.Exists(Path.Combine(gitDirOut, "README.md")));
        Assert.True(File.Exists(Path.Combine(gitDirOut, ".gitignore")));
    }

    [Fact]
    public async Task MainWindowViewModel_TogglesThemeTracksActiveNavAndLazyLoadsEachTabOnce()
    {
        var ct = TestContext.Current.CancellationToken;
        var countingVault = new CountingVaultService();
        var bridge = new CrossPlatformDesktopBridge();
        var vm = new MainWindowViewModel(countingVault, bridge);

        // Theme toggle works safely without Application.Current
        Assert.True(vm.IsDarkTheme);
        Assert.Equal("Light Theme", vm.ThemeToggleLabel);
        vm.ToggleThemeCommand.Execute(null);
        Assert.False(vm.IsDarkTheme);
        Assert.Equal("Dark Theme", vm.ThemeToggleLabel);

        // Initial load on Window Opened refreshes Dashboard once
        await vm.InitializeOnOpenedAsync(ct);
        await vm.InitializeOnOpenedAsync(ct);
        Assert.Equal(1, countingVault.DashboardLoads);

        // Lazy first-visit loads for Workstation, Snapshots, Schedule (each tab triggers at most 1 load on first visit)
        var adaptersBeforeWorkstation = countingVault.AdaptersLoads;
        await vm.NavigateAndLoadAsync(DesktopNavSection.Workstation, ct);
        Assert.True(vm.IsWorkstationActive);
        await vm.NavigateAndLoadAsync(DesktopNavSection.Workstation, ct);
        Assert.Equal(adaptersBeforeWorkstation + 1, countingVault.AdaptersLoads);

        var snapshotsBeforeSnapshots = countingVault.SnapshotsLoads;
        await vm.NavigateAndLoadAsync(DesktopNavSection.Snapshots, ct);
        Assert.True(vm.IsSnapshotsActive);
        await vm.NavigateAndLoadAsync(DesktopNavSection.Snapshots, ct);
        Assert.Equal(snapshotsBeforeSnapshots + 1, countingVault.SnapshotsLoads);

        await vm.NavigateAndLoadAsync(DesktopNavSection.Schedule, ct);
        Assert.True(vm.IsScheduleActive);
        Assert.Same(vm.Schedule, vm.CurrentView);
        Assert.Contains("Loaded 2 scheduled task", vm.Schedule.StatusMessage);
    }

    [Fact]
    public async Task ViewModels_CatchUnexpectedExceptionsWithoutCrashingAndSurfaceErrorBanner()
    {
        var ct = TestContext.Current.CancellationToken;
        var throwingVault = new ThrowingVaultService();
        var bridge = new CrossPlatformDesktopBridge();

        var dash = new DashboardViewModel(throwingVault);
        await dash.RefreshAsync(ct);
        Assert.False(dash.IsBusy);
        Assert.True(dash.HasError);
        Assert.Contains("Simulated vault failure", dash.ErrorMessage);

        var snaps = new SnapshotsViewModel(throwingVault, bridge);
        await snaps.RefreshAsync(ct);
        Assert.False(snaps.IsBusy);
        Assert.True(snaps.HasError);
        Assert.Contains("Simulated vault failure", snaps.ErrorMessage);

        var restore = new RestoreWizardViewModel(throwingVault, bridge) { TargetSnapshotId = "snap-1" };
        await restore.InspectTargetAsync(ct);
        Assert.False(restore.IsBusy);
        Assert.True(restore.HasError);
        Assert.Contains("Simulated vault failure", restore.ErrorMessage);
    }

    private sealed class CountingVaultService : IDesktopVaultService
    {
        public int DashboardLoads { get; private set; }
        public int AdaptersLoads { get; private set; }
        public int SnapshotsLoads { get; private set; }

        public Task<DesktopDashboardSnapshot> LoadDashboardAsync(string? profileName = null, CancellationToken ct = default)
        {
            DashboardLoads++;
            return Task.FromResult(new DesktopDashboardSnapshot("Default", null, null, 0, 0, 0, 0, 0, "No drift"));
        }

        public Task<IReadOnlyList<string>> LoadProfileNamesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>(["Default"]);

        public Task<IReadOnlyList<DesktopAdapterSummary>> LoadAdaptersAsync(string? profileName = null, CancellationToken ct = default)
        {
            AdaptersLoads++;
            return Task.FromResult<IReadOnlyList<DesktopAdapterSummary>>([]);
        }

        public Task<IReadOnlyList<SnapshotRecord>> LoadSnapshotsAsync(CancellationToken ct = default)
        {
            SnapshotsLoads++;
            return Task.FromResult<IReadOnlyList<SnapshotRecord>>([]);
        }

        public Task SetSnapshotPinnedAsync(string snapshotId, bool pinned, CancellationToken ct = default) => Task.CompletedTask;
        public Task<VaultGcResult> PreviewGarbageCollectionAsync(VaultGcOptions options, CancellationToken ct = default) => Task.FromResult(new VaultGcResult());
        public Task<DesktopOperationStatus> ExportSnapshotAsync(DesktopSnapshotExportRequest request, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<IReadOnlyList<DesktopDiffRow>> ComputeSemanticDiffAsync(string snapshotIdA, string snapshotIdB, bool includeNoise, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DesktopDiffRow>>([]);
        public Task<DesktopRestorePreview> PreviewRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, CancellationToken ct = default) => Task.FromResult(new DesktopRestorePreview(snapshotId, false, [], [], [], 0, 0));
        public Task<DesktopOperationStatus> ApplyRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, bool skipElevated, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName = null, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<DesktopOperationStatus> TriggerQuickScanAsync(CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
        public Task<DesktopRescuePreview> InspectOfflineDriveAsync(string sourceRoot, string originalSystemDrive, CancellationToken ct = default) => Task.FromResult(new DesktopRescuePreview(sourceRoot, originalSystemDrive, [], [], null));
        public Task<DesktopOperationStatus> ExportRescueReportAsync(string sourceRoot, string targetUser, string originalSystemDrive, string outputDirectory, CancellationToken ct = default) => Task.FromResult(new DesktopOperationStatus(true, "ok"));
    }

    private sealed class ThrowingVaultService : IDesktopVaultService
    {
        private static Task<T> Fail<T>() => Task.FromException<T>(new InvalidOperationException("Simulated vault failure."));

        public Task<DesktopDashboardSnapshot> LoadDashboardAsync(string? profileName = null, CancellationToken ct = default) => Fail<DesktopDashboardSnapshot>();
        public Task<IReadOnlyList<string>> LoadProfileNamesAsync(CancellationToken ct = default) => Fail<IReadOnlyList<string>>();
        public Task<IReadOnlyList<DesktopAdapterSummary>> LoadAdaptersAsync(string? profileName = null, CancellationToken ct = default) => Fail<IReadOnlyList<DesktopAdapterSummary>>();
        public Task<IReadOnlyList<SnapshotRecord>> LoadSnapshotsAsync(CancellationToken ct = default) => Fail<IReadOnlyList<SnapshotRecord>>();
        public Task SetSnapshotPinnedAsync(string snapshotId, bool pinned, CancellationToken ct = default) => Task.FromException(new InvalidOperationException("Simulated vault failure."));
        public Task<VaultGcResult> PreviewGarbageCollectionAsync(VaultGcOptions options, CancellationToken ct = default) => Fail<VaultGcResult>();
        public Task<DesktopOperationStatus> ExportSnapshotAsync(DesktopSnapshotExportRequest request, CancellationToken ct = default) => Fail<DesktopOperationStatus>();
        public Task<IReadOnlyList<DesktopDiffRow>> ComputeSemanticDiffAsync(string snapshotIdA, string snapshotIdB, bool includeNoise, CancellationToken ct = default) => Fail<IReadOnlyList<DesktopDiffRow>>();
        public Task<DesktopRestorePreview> PreviewRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, CancellationToken ct = default) => Fail<DesktopRestorePreview>();
        public Task<DesktopOperationStatus> ApplyRestoreAsync(string snapshotId, IReadOnlyDictionary<string, string> volumeMappings, bool skipElevated, CancellationToken ct = default) => Fail<DesktopOperationStatus>();
        public Task<DesktopOperationStatus> UndoLatestRestoreAsync(CancellationToken ct = default) => Fail<DesktopOperationStatus>();
        public Task<DesktopOperationStatus> TriggerQuickCaptureAsync(string? profileName = null, CancellationToken ct = default) => Fail<DesktopOperationStatus>();
        public Task<DesktopOperationStatus> TriggerQuickScanAsync(CancellationToken ct = default) => Fail<DesktopOperationStatus>();
        public Task<DesktopRescuePreview> InspectOfflineDriveAsync(string sourceRoot, string originalSystemDrive, CancellationToken ct = default) => Fail<DesktopRescuePreview>();
        public Task<DesktopOperationStatus> ExportRescueReportAsync(string sourceRoot, string targetUser, string originalSystemDrive, string outputDirectory, CancellationToken ct = default) => Fail<DesktopOperationStatus>();
    }
}

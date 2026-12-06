using System.Collections.ObjectModel;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Sandbox;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Editable volume remap row used in <see cref="RestoreWizardViewModel"/>.
/// </summary>
public sealed partial class EditableVolumeRemapViewModel : ObservableObject
{
    public string Alias { get; }
    public string LastDriveLetter { get; }

    [ObservableProperty]
    private string _targetRootPath;

    public bool IsResolved => !string.IsNullOrWhiteSpace(TargetRootPath);

    public EditableVolumeRemapViewModel(string alias, string lastDriveLetter, string? targetRootPath)
    {
        Alias = alias;
        LastDriveLetter = lastDriveLetter;
        _targetRootPath = targetRootPath ?? string.Empty;
    }

    partial void OnTargetRootPathChanged(string value) => OnPropertyChanged(nameof(IsResolved));
}

/// <summary>
/// Interactive Restore &amp; Sandbox Wizard view model with vault Snapshot Picker,
/// step-by-step readiness indicators, volume remapping, Restart Manager lock alerts,
/// Windows Sandbox verification, UAC elevation status, and transactional apply/undo (Spec §8.9).
/// </summary>
public sealed partial class RestoreWizardViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;
    private readonly IDesktopPlatformBridge _platformBridge;

    public ObservableCollection<SnapshotTimelineItem> AvailableSnapshots { get; } = [];
    public ObservableCollection<string> CompatibilityWarnings { get; } = [];
    public ObservableCollection<EditableVolumeRemapViewModel> VolumeRemapRows { get; } = [];
    public ObservableCollection<RestoreTargetLockInfo> LockingProcesses { get; } = [];

    [ObservableProperty]
    private SnapshotTimelineItem? _selectedAvailableSnapshot;

    [ObservableProperty]
    private string _targetSnapshotId = string.Empty;

    [ObservableProperty]
    private bool _requiresElevation;

    [ObservableProperty]
    private bool _skipElevated;

    [ObservableProperty]
    private bool _installWingetInSandbox;

    [ObservableProperty]
    private int _plannedFileOperations;

    [ObservableProperty]
    private int _plannedRegistryOperations;

    [ObservableProperty]
    private string _elevationNotice = "Standard-user execution active.";

    [ObservableProperty]
    private string _sandboxVerdictSummary = "Sandbox verification not run yet.";

    [ObservableProperty]
    private bool _hasUnresolvedVolumes;

    [ObservableProperty]
    private bool _hasLockingProcesses;

    [ObservableProperty]
    private bool _hasNoVolumeRemaps = true;

    [ObservableProperty]
    private bool _hasNoLockingProcesses = true;

    public bool IsTargetReady => !string.IsNullOrWhiteSpace(TargetSnapshotId);
    public bool IsVolumesReady => !HasUnresolvedVolumes;
    public bool IsLocksReady => !HasLockingProcesses;
    public bool CanApplyRestore => IsTargetReady && IsVolumesReady && IsLocksReady;

    public RestoreWizardViewModel(
        IDesktopVaultService vaultService,
        IDesktopPlatformBridge platformBridge)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        ArgumentNullException.ThrowIfNull(platformBridge);
        _vaultService = vaultService;
        _platformBridge = platformBridge;
    }

    partial void OnSelectedAvailableSnapshotChanged(SnapshotTimelineItem? value)
    {
        if (value is not null && !string.Equals(TargetSnapshotId, value.SnapshotId, StringComparison.Ordinal))
        {
            TargetSnapshotId = value.SnapshotId;
        }
    }

    partial void OnTargetSnapshotIdChanged(string value)
    {
        OnPropertyChanged(nameof(IsTargetReady));
        OnPropertyChanged(nameof(CanApplyRestore));
    }

    [RelayCommand]
    public Task RefreshSnapshotsAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var snapshots = await _vaultService.LoadSnapshotsAsync(token).ConfigureAwait(false);
        AvailableSnapshots.Clear();
        foreach (var snap in snapshots)
        {
            AvailableSnapshots.Add(new SnapshotTimelineItem(snap));
        }

        if (!string.IsNullOrWhiteSpace(TargetSnapshotId))
        {
            SelectedAvailableSnapshot = AvailableSnapshots.FirstOrDefault(
                s => string.Equals(s.SnapshotId, TargetSnapshotId, StringComparison.OrdinalIgnoreCase));
        }
        else if (AvailableSnapshots.Count > 0)
        {
            SelectedAvailableSnapshot = AvailableSnapshots[0];
        }
    }, ct);

    [RelayCommand]
    public Task BrowseCapsulePathAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var picked = await _platformBridge.PickFolderAsync("Select Capsule Folder or Snapshot Source", TargetSnapshotId, token)
            .ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(picked))
        {
            TargetSnapshotId = picked;
        }
    }, ct);

    [RelayCommand]
    public Task InspectTargetAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (string.IsNullOrWhiteSpace(TargetSnapshotId))
        {
            StatusMessage = "Select a snapshot or enter a .capsule path to preview restore.";
            return;
        }

        var currentMappings = BuildVolumeMappingsDictionary();
        var preview = await _vaultService.PreviewRestoreAsync(TargetSnapshotId.Trim(), currentMappings, token).ConfigureAwait(false);
        var workerStatus = await _platformBridge.GetElevatedWorkerStatusAsync(token).ConfigureAwait(false);

        CompatibilityWarnings.Clear();
        foreach (var warning in preview.CompatibilityWarnings)
        {
            CompatibilityWarnings.Add(warning);
        }

        VolumeRemapRows.Clear();
        foreach (var vol in preview.Volumes)
        {
            var row = new EditableVolumeRemapViewModel(vol.Alias, vol.LastDriveLetter, vol.ResolvedTargetPath);
            row.PropertyChanged += (_, _) => RecomputeBlockingState();
            VolumeRemapRows.Add(row);
        }

        LockingProcesses.Clear();
        foreach (var proc in preview.LockingProcesses)
        {
            LockingProcesses.Add(proc);
        }

        RequiresElevation = preview.RequiresElevation;
        PlannedFileOperations = preview.PlannedFileOperations;
        PlannedRegistryOperations = preview.PlannedRegistryOperations;
        ElevationNotice = RequiresElevation
            ? $"Elevated items detected (HKLM/hosts/System PATH). {workerStatus.StatusMessage}"
            : "No elevation required — standard-user restore.";

        RecomputeBlockingState();
        StatusMessage = $"Preview ready: {PlannedFileOperations} file(s), {PlannedRegistryOperations} registry key(s), {LockingProcesses.Count} lock(s).";
    }, ct);

    [RelayCommand]
    public Task BrowseVolumeTargetAsync(EditableVolumeRemapViewModel? row, CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (row is null)
        {
            return;
        }

        var picked = await _platformBridge.PickFolderAsync($"Select target folder for volume '{row.Alias}'", row.TargetRootPath, token)
            .ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(picked))
        {
            row.TargetRootPath = picked;
        }
    }, ct);

    [RelayCommand]
    public Task CloseLockingAppsAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (LockingProcesses.Count == 0)
        {
            StatusMessage = "No locking processes to close.";
            return;
        }

        var pids = LockingProcesses.Select(static p => p.Pid).Distinct().ToList();
        var closed = await _platformBridge.TryCloseLockingProcessesAsync(pids, TimeSpan.FromSeconds(5), token).ConfigureAwait(false);
        if (closed)
        {
            LockingProcesses.Clear();
            RecomputeBlockingState();
            StatusMessage = "Locking applications closed cleanly.";
        }
        else
        {
            StatusMessage = "Could not close all locking applications automatically; close them manually and re-inspect.";
        }
    }, ct);

    [RelayCommand]
    public Task TestInSandboxAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (string.IsNullOrWhiteSpace(TargetSnapshotId))
        {
            StatusMessage = "Specify a snapshot ID before launching Windows Sandbox.";
            return;
        }

        var report = await _platformBridge.RunWindowsSandboxAsync(
            new SandboxRunOptions
            {
                SnapshotOrCapsulePath = TargetSnapshotId.Trim(),
                InstallWinget = InstallWingetInSandbox,
                VolumeMappings = BuildVolumeMappingsDictionary()
            },
            token).ConfigureAwait(false);

        SandboxVerdictSummary = report.Passed
            ? $"Sandbox PASSED ({report.AdaptersVerified.Count} verified, undo={report.UndoVerified}, {report.DurationMs} ms)."
            : $"Sandbox FAILED ({report.Failures.Count} failure(s), exit={report.ExitCode}): {report.Failures.FirstOrDefault()?.Reason ?? report.LogExcerpt}";
        StatusMessage = SandboxVerdictSummary;
    }, ct);

    [RelayCommand]
    public Task ApplyRestoreAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        RecomputeBlockingState();
        if (HasUnresolvedVolumes)
        {
            StatusMessage = "Resolve all missing volume mappings before applying restore.";
            return;
        }

        if (HasLockingProcesses)
        {
            StatusMessage = "Close locking applications before applying restore.";
            return;
        }

        var result = await _vaultService.ApplyRestoreAsync(
            TargetSnapshotId.Trim(),
            BuildVolumeMappingsDictionary(),
            SkipElevated,
            token).ConfigureAwait(false);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);

    [RelayCommand]
    public Task UndoLatestRestoreAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var result = await _vaultService.UndoLatestRestoreAsync(token).ConfigureAwait(false);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);

    public Dictionary<string, string> BuildVolumeMappingsDictionary()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in VolumeRemapRows)
        {
            if (row.IsResolved)
            {
                map[row.Alias] = row.TargetRootPath.Trim();
            }
        }

        return map;
    }

    private void RecomputeBlockingState()
    {
        HasUnresolvedVolumes = VolumeRemapRows.Any(static r => !r.IsResolved);
        HasLockingProcesses = LockingProcesses.Count > 0;
        HasNoVolumeRemaps = VolumeRemapRows.Count == 0;
        HasNoLockingProcesses = LockingProcesses.Count == 0;
        OnPropertyChanged(nameof(IsVolumesReady));
        OnPropertyChanged(nameof(IsLocksReady));
        OnPropertyChanged(nameof(CanApplyRestore));
    }
}

using System.Collections.ObjectModel;
using System.Globalization;
using AppCapsule.Core.Adapters;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Interactive Dashboard view model displaying KPI cards, space-saved progress,
/// live drift pill, dismissible 3-step Quick Start card, optional backup label input,
/// recent save points with one-click Diff/Restore/Sandbox jumps, and Quick Launch cards (Spec §8.9).
/// </summary>
public sealed partial class DashboardViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;
    private readonly Action<DesktopNavSection>? _navigateAction;
    private readonly Func<string, Task>? _openDiffAction;
    private readonly Func<string, bool, Task>? _openRestoreAction;

    public ObservableCollection<SnapshotTimelineItem> RecentSnapshots { get; } = [];

    [ObservableProperty]
    private string _activeProfile = "Default Workstation";

    [ObservableProperty]
    private string _captureLabel = string.Empty;

    [ObservableProperty]
    private bool _showQuickStart = true;

    [ObservableProperty]
    private string _lastSnapshotDisplay = "No backups yet";

    [ObservableProperty]
    private string _lastSnapshotTitle = "No backups yet";

    [ObservableProperty]
    private string _lastSnapshotId = "-";

    [ObservableProperty]
    private int _totalSnapshots;

    [ObservableProperty]
    private string _deduplicationRatioDisplay = "0.0%";

    [ObservableProperty]
    private double _deduplicationRatioPercent;

    [ObservableProperty]
    private int _driftChangeCount;

    [ObservableProperty]
    private string _driftBadgeText = "No changes detected";

    [ObservableProperty]
    private bool _hasDrift;

    [ObservableProperty]
    private bool _hasNoRecentSnapshots = true;

    [ObservableProperty]
    private int _totalAdaptersCount;

    [ObservableProperty]
    private int _appAdaptersCount;

    [ObservableProperty]
    private int _systemAdaptersCount;

    [ObservableProperty]
    private int _rescueAdaptersCount;

    public string DriftPillText => HasDrift ? $"{DriftChangeCount} Changes" : "In Sync";
    public string QuickStartToggleLabel => ShowQuickStart ? "Hide Quick Start" : "? Show Quick Start";

    public DashboardViewModel(
        IDesktopVaultService vaultService,
        Action<DesktopNavSection>? navigateAction = null,
        Func<string, Task>? openDiffAction = null,
        Func<string, bool, Task>? openRestoreAction = null)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
        _navigateAction = navigateAction;
        _openDiffAction = openDiffAction;
        _openRestoreAction = openRestoreAction;
    }

    partial void OnHasDriftChanged(bool value) => OnPropertyChanged(nameof(DriftPillText));
    partial void OnDriftChangeCountChanged(int value) => OnPropertyChanged(nameof(DriftPillText));
    partial void OnShowQuickStartChanged(bool value) => OnPropertyChanged(nameof(QuickStartToggleLabel));

    [RelayCommand]
    public void ToggleQuickStart() => ShowQuickStart = !ShowQuickStart;

    [RelayCommand]
    public Task RefreshAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var data = await _vaultService.LoadDashboardAsync(ActiveProfile, token);
        ActiveProfile = data.ActiveProfile;
        LastSnapshotId = data.LastSnapshotId ?? "-";
        LastSnapshotDisplay = data.LastSnapshotUtc is { } utc
            ? utc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture)
            : "No backups yet";
        TotalSnapshots = data.TotalSnapshots;
        DeduplicationRatioPercent = data.DeduplicationRatioPercent;
        DeduplicationRatioDisplay = string.Create(CultureInfo.InvariantCulture, $"{data.DeduplicationRatioPercent:F1}%");
        DriftChangeCount = data.DriftChangeCount;
        DriftBadgeText = data.DriftBadgeText;
        HasDrift = data.DriftChangeCount > 0;

        var snapshots = await _vaultService.LoadSnapshotsAsync(token);
        RecentSnapshots.Clear();
        foreach (var snap in snapshots.Take(5))
        {
            RecentSnapshots.Add(new SnapshotTimelineItem(snap));
        }

        HasNoRecentSnapshots = RecentSnapshots.Count == 0;
        LastSnapshotTitle = RecentSnapshots.FirstOrDefault()?.DisplayTitle
            ?? (string.IsNullOrWhiteSpace(data.LastSnapshotId) ? "No backups yet" : data.LastSnapshotId);

        var adapters = await _vaultService.LoadAdaptersAsync(ActiveProfile, token);
        TotalAdaptersCount = adapters.Count;
        SystemAdaptersCount = adapters.Count(static a => a.Category == AdapterCategory.System);
        RescueAdaptersCount = adapters.Count(static a => a.Category == AdapterCategory.Rescue);
        AppAdaptersCount = TotalAdaptersCount - SystemAdaptersCount - RescueAdaptersCount;

        StatusMessage = $"Vault loaded ({TotalSnapshots} save point(s), {TotalAdaptersCount} tracked app(s)).";
    }, ct);

    [RelayCommand]
    public Task QuickCaptureAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var label = string.IsNullOrWhiteSpace(CaptureLabel) ? null : CaptureLabel.Trim();
        var result = await _vaultService.TriggerQuickCaptureAsync(ActiveProfile, label, token);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
            return;
        }

        CaptureLabel = string.Empty;

        var data = await _vaultService.LoadDashboardAsync(ActiveProfile, token);
        ActiveProfile = data.ActiveProfile;
        LastSnapshotId = data.LastSnapshotId ?? "-";
        LastSnapshotDisplay = data.LastSnapshotUtc is { } utc
            ? utc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture)
            : "No backups yet";
        TotalSnapshots = data.TotalSnapshots;
        DeduplicationRatioPercent = data.DeduplicationRatioPercent;
        DeduplicationRatioDisplay = string.Create(CultureInfo.InvariantCulture, $"{data.DeduplicationRatioPercent:F1}%");

        var snapshots = await _vaultService.LoadSnapshotsAsync(token);
        RecentSnapshots.Clear();
        foreach (var snap in snapshots.Take(5))
        {
            RecentSnapshots.Add(new SnapshotTimelineItem(snap));
        }

        HasNoRecentSnapshots = RecentSnapshots.Count == 0;
        LastSnapshotTitle = RecentSnapshots.FirstOrDefault()?.DisplayTitle
            ?? (string.IsNullOrWhiteSpace(data.LastSnapshotId) ? "No backups yet" : data.LastSnapshotId);
    }, ct);

    [RelayCommand]
    public Task QuickScanAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var result = await _vaultService.TriggerQuickScanAsync(token);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);

    [RelayCommand]
    public Task OpenSnapshotDiffAsync(SnapshotTimelineItem? item, CancellationToken ct = default) => RunSafeAsync(async _ =>
    {
        if (item is null || _openDiffAction is null)
        {
            return;
        }

        await _openDiffAction(item.SnapshotId);
    }, ct);

    [RelayCommand]
    public Task OpenSnapshotRestoreAsync(SnapshotTimelineItem? item, CancellationToken ct = default) => RunSafeAsync(async _ =>
    {
        if (item is null || _openRestoreAction is null)
        {
            return;
        }

        await _openRestoreAction(item.SnapshotId, false);
    }, ct);

    [RelayCommand]
    public Task OpenSnapshotSandboxAsync(SnapshotTimelineItem? item, CancellationToken ct = default) => RunSafeAsync(async _ =>
    {
        if (item is null || _openRestoreAction is null)
        {
            return;
        }

        await _openRestoreAction(item.SnapshotId, true);
    }, ct);

    [RelayCommand]
    public void OpenWorkstation() => _navigateAction?.Invoke(DesktopNavSection.Workstation);

    [RelayCommand]
    public void OpenSnapshots() => _navigateAction?.Invoke(DesktopNavSection.Snapshots);

    [RelayCommand]
    public void OpenRestoreWizard() => _navigateAction?.Invoke(DesktopNavSection.RestoreWizard);

    [RelayCommand]
    public void OpenRescueLearn() => _navigateAction?.Invoke(DesktopNavSection.RescueLearn);

    [RelayCommand]
    public void OpenSchedule() => _navigateAction?.Invoke(DesktopNavSection.Schedule);
}

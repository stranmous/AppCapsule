using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// 6th Desktop view model managing Windows Task Scheduler automation for
/// <c>\AppCapsule\DriftCheck</c> and <c>\AppCapsule\AutoSnapshot</c> with quick interval preset chips (Spec §8.9).
/// </summary>
public sealed partial class ScheduleViewModel : ViewModelBase
{
    public const int MinIntervalHours = 1;
    public const int MaxIntervalHours = 168;

    private readonly IDesktopScheduleBridge? _scheduleBridge;

    [ObservableProperty]
    private bool _isScheduleBridgeAvailable;

    // DriftCheck task state
    [ObservableProperty]
    private bool _driftCheckEnabled;

    [ObservableProperty]
    private int _driftCheckIntervalHours = 24;

    [ObservableProperty]
    private string _driftCheckProfile = string.Empty;

    [ObservableProperty]
    private string _driftCheckStatus = "Not loaded yet.";

    // AutoSnapshot task state
    [ObservableProperty]
    private bool _autoSnapshotEnabled;

    [ObservableProperty]
    private int _autoSnapshotIntervalHours = 24;

    [ObservableProperty]
    private string _autoSnapshotProfile = string.Empty;

    [ObservableProperty]
    private string _autoSnapshotStatus = "Not loaded yet.";

    public string DriftBadgeText => DriftCheckEnabled ? "ACTIVE" : "PAUSED";
    public string AutoSnapshotBadgeText => AutoSnapshotEnabled ? "ACTIVE" : "PAUSED";

    public bool IsDrift6h => DriftCheckIntervalHours == 6;
    public bool IsDrift12h => DriftCheckIntervalHours == 12;
    public bool IsDrift24h => DriftCheckIntervalHours == 24;
    public bool IsDrift168h => DriftCheckIntervalHours == 168;

    public bool IsAuto6h => AutoSnapshotIntervalHours == 6;
    public bool IsAuto12h => AutoSnapshotIntervalHours == 12;
    public bool IsAuto24h => AutoSnapshotIntervalHours == 24;
    public bool IsAuto168h => AutoSnapshotIntervalHours == 168;

    public ScheduleViewModel(IDesktopPlatformBridge platformBridge)
    {
        ArgumentNullException.ThrowIfNull(platformBridge);
        _scheduleBridge = platformBridge as IDesktopScheduleBridge;
        _isScheduleBridgeAvailable = _scheduleBridge is not null;
        if (!_isScheduleBridgeAvailable)
        {
            StatusMessage = "Task Scheduler bridge is not attached on this host.";
        }
    }

    partial void OnDriftCheckEnabledChanged(bool value) => OnPropertyChanged(nameof(DriftBadgeText));
    partial void OnAutoSnapshotEnabledChanged(bool value) => OnPropertyChanged(nameof(AutoSnapshotBadgeText));

    partial void OnDriftCheckIntervalHoursChanged(int value)
    {
        OnPropertyChanged(nameof(IsDrift6h));
        OnPropertyChanged(nameof(IsDrift12h));
        OnPropertyChanged(nameof(IsDrift24h));
        OnPropertyChanged(nameof(IsDrift168h));
    }

    partial void OnAutoSnapshotIntervalHoursChanged(int value)
    {
        OnPropertyChanged(nameof(IsAuto6h));
        OnPropertyChanged(nameof(IsAuto12h));
        OnPropertyChanged(nameof(IsAuto24h));
        OnPropertyChanged(nameof(IsAuto168h));
    }

    [RelayCommand]
    public void SetDriftPreset(int hours) => DriftCheckIntervalHours = hours;

    [RelayCommand]
    public void SetAutoSnapshotPreset(int hours) => AutoSnapshotIntervalHours = hours;

    [RelayCommand]
    public Task RefreshAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (_scheduleBridge is null)
        {
            StatusMessage = "Task Scheduler bridge is unavailable on this host.";
            return;
        }

        var statuses = await _scheduleBridge.GetScheduleStatusAsync(token).ConfigureAwait(false);
        foreach (var status in statuses)
        {
            ApplyStatus(status);
        }

        StatusMessage = $"Loaded {statuses.Count} scheduled task status(es).";
    }, ct);

    [RelayCommand]
    public Task EnableDriftCheckAsync(CancellationToken ct = default) =>
        ConfigureAsync(DesktopScheduleTaskKind.DriftCheck, enable: true, DriftCheckIntervalHours, DriftCheckProfile, ct);

    [RelayCommand]
    public Task DisableDriftCheckAsync(CancellationToken ct = default) =>
        ConfigureAsync(DesktopScheduleTaskKind.DriftCheck, enable: false, DriftCheckIntervalHours, DriftCheckProfile, ct);

    [RelayCommand]
    public Task EnableAutoSnapshotAsync(CancellationToken ct = default) =>
        ConfigureAsync(DesktopScheduleTaskKind.AutoSnapshot, enable: true, AutoSnapshotIntervalHours, AutoSnapshotProfile, ct);

    [RelayCommand]
    public Task DisableAutoSnapshotAsync(CancellationToken ct = default) =>
        ConfigureAsync(DesktopScheduleTaskKind.AutoSnapshot, enable: false, AutoSnapshotIntervalHours, AutoSnapshotProfile, ct);

    private Task ConfigureAsync(
        DesktopScheduleTaskKind kind,
        bool enable,
        int intervalHours,
        string profileName,
        CancellationToken ct) => RunSafeAsync(async token =>
    {
        if (_scheduleBridge is null)
        {
            SetError("Task Scheduler bridge is unavailable on this host.");
            return;
        }

        if (enable && (intervalHours < MinIntervalHours || intervalHours > MaxIntervalHours))
        {
            SetError($"Interval hours must be between {MinIntervalHours} and {MaxIntervalHours} (got {intervalHours}).");
            return;
        }

        var result = await _scheduleBridge.ConfigureScheduleAsync(
            new DesktopScheduleRequest(
                Kind: kind,
                Enable: enable,
                IntervalHours: intervalHours,
                ProfileName: string.IsNullOrWhiteSpace(profileName) ? null : profileName.Trim()),
            token).ConfigureAwait(false);

        ApplyStatus(result);
        StatusMessage = $"{result.TaskName}: {result.StatusSummary}";
    }, ct);

    private void ApplyStatus(DesktopScheduleStatus status)
    {
        if (status.Kind == DesktopScheduleTaskKind.DriftCheck)
        {
            DriftCheckEnabled = status.IsEnabled;
            DriftCheckIntervalHours = status.IntervalHours;
            DriftCheckProfile = status.ProfileName ?? string.Empty;
            DriftCheckStatus = status.StatusSummary;
        }
        else
        {
            AutoSnapshotEnabled = status.IsEnabled;
            AutoSnapshotIntervalHours = status.IntervalHours;
            AutoSnapshotProfile = status.ProfileName ?? string.Empty;
            AutoSnapshotStatus = status.StatusSummary;
        }
    }
}

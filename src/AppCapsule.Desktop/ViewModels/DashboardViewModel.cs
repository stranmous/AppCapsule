using System.Globalization;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Dashboard view model displaying active profile, last snapshot timestamp, CAS deduplication ratio,
/// live drift badge, and quick scan/capture triggers (Spec §8.9).
/// </summary>
public sealed partial class DashboardViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;

    [ObservableProperty]
    private string _activeProfile = "Default Workstation";

    [ObservableProperty]
    private string _lastSnapshotDisplay = "No snapshots yet";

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
    private string _driftBadgeText = "No drift detected";

    [ObservableProperty]
    private bool _hasDrift;

    public DashboardViewModel(IDesktopVaultService vaultService)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
    }

    [RelayCommand]
    public Task RefreshAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var data = await _vaultService.LoadDashboardAsync(ActiveProfile, token).ConfigureAwait(false);
        ActiveProfile = data.ActiveProfile;
        LastSnapshotId = data.LastSnapshotId ?? "-";
        LastSnapshotDisplay = data.LastSnapshotUtc is { } utc
            ? utc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture)
            : "No snapshots yet";
        TotalSnapshots = data.TotalSnapshots;
        DeduplicationRatioPercent = data.DeduplicationRatioPercent;
        DeduplicationRatioDisplay = string.Create(CultureInfo.InvariantCulture, $"{data.DeduplicationRatioPercent:F1}%");
        DriftChangeCount = data.DriftChangeCount;
        DriftBadgeText = data.DriftBadgeText;
        HasDrift = data.DriftChangeCount > 0;
        StatusMessage = $"Vault loaded ({TotalSnapshots} snapshot(s)).";
    }, ct);

    [RelayCommand]
    public Task QuickCaptureAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var result = await _vaultService.TriggerQuickCaptureAsync(ActiveProfile, token).ConfigureAwait(false);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
            return;
        }

        var data = await _vaultService.LoadDashboardAsync(ActiveProfile, token).ConfigureAwait(false);
        ActiveProfile = data.ActiveProfile;
        LastSnapshotId = data.LastSnapshotId ?? "-";
        LastSnapshotDisplay = data.LastSnapshotUtc is { } utc
            ? utc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture)
            : "No snapshots yet";
        TotalSnapshots = data.TotalSnapshots;
        DeduplicationRatioPercent = data.DeduplicationRatioPercent;
        DeduplicationRatioDisplay = string.Create(CultureInfo.InvariantCulture, $"{data.DeduplicationRatioPercent:F1}%");
    }, ct);

    [RelayCommand]
    public Task QuickScanAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var result = await _vaultService.TriggerQuickScanAsync(token).ConfigureAwait(false);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);
}

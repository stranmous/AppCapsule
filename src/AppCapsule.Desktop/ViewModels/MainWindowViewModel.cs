using AppCapsule.Desktop.Services;
using Avalonia;
using Avalonia.Styling;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Root shell view model hosting the 6 sidebar views, cross-view jump actions,
/// Dark/Light theme toggle, capability status pills, dismissible top toast banner,
/// and lazy first-visit data auto-loading (Spec §8.9).
/// </summary>
public sealed partial class MainWindowViewModel : ViewModelBase
{
    private bool _dashboardLoaded;
    private bool _workstationLoaded;
    private bool _snapshotsLoaded;
    private bool _restoreSnapshotsLoaded;
    private bool _scheduleLoaded;

    public DashboardViewModel Dashboard { get; }
    public WorkstationViewModel Workstation { get; }
    public SnapshotsViewModel Snapshots { get; }
    public RestoreWizardViewModel RestoreWizard { get; }
    public RescueLearnViewModel RescueLearn { get; }
    public ScheduleViewModel Schedule { get; }

    [ObservableProperty]
    private DesktopNavSection _activeSection = DesktopNavSection.Dashboard;

    [ObservableProperty]
    private ViewModelBase _currentView;

    [ObservableProperty]
    private string _platformBanner;

    [ObservableProperty]
    private string _capabilityPillText;

    [ObservableProperty]
    private bool _isDarkTheme = true;

    [ObservableProperty]
    private string? _toastMessage;

    [ObservableProperty]
    private bool _isToastError;

    public bool HasToast => !string.IsNullOrWhiteSpace(ToastMessage);
    public string ThemeToggleLabel => IsDarkTheme ? "Light Theme" : "Dark Theme";

    public bool IsDashboardActive => ActiveSection == DesktopNavSection.Dashboard;
    public bool IsWorkstationActive => ActiveSection == DesktopNavSection.Workstation;
    public bool IsSnapshotsActive => ActiveSection == DesktopNavSection.Snapshots;
    public bool IsRestoreWizardActive => ActiveSection == DesktopNavSection.RestoreWizard;
    public bool IsRescueLearnActive => ActiveSection == DesktopNavSection.RescueLearn;
    public bool IsScheduleActive => ActiveSection == DesktopNavSection.Schedule;

    public MainWindowViewModel(
        IDesktopVaultService vaultService,
        IDesktopPlatformBridge platformBridge)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        ArgumentNullException.ThrowIfNull(platformBridge);

        Dashboard = new DashboardViewModel(
            vaultService,
            navigateAction: Navigate,
            openDiffAction: id => JumpToSnapshotDiffAsync(id),
            openRestoreAction: (id, sandbox) => JumpToSnapshotRestoreAsync(id, sandbox));
        Workstation = new WorkstationViewModel(vaultService);
        Snapshots = new SnapshotsViewModel(
            vaultService,
            platformBridge,
            openRestoreAction: (id, sandbox) => JumpToSnapshotRestoreAsync(id, sandbox));
        RestoreWizard = new RestoreWizardViewModel(vaultService, platformBridge);
        RescueLearn = new RescueLearnViewModel(
            vaultService,
            platformBridge,
            onCustomAdapterSaved: OnCustomAdapterSavedAsync);
        Schedule = new ScheduleViewModel(platformBridge);

        _currentView = Dashboard;
        var caps = platformBridge.GetCapabilities();
        _platformBanner = caps.PlatformSummary;
        _capabilityPillText = caps.IsWindowsSandboxAvailable
            ? (caps.IsElevated ? "Sandbox Ready \u2022 Admin" : "Sandbox Ready \u2022 Standard")
            : (caps.IsWindows ? "Windows \u2022 Standard" : "Cross-Platform Preview");
        StatusMessage = "Ready";
    }

    partial void OnActiveSectionChanged(DesktopNavSection value)
    {
        OnPropertyChanged(nameof(IsDashboardActive));
        OnPropertyChanged(nameof(IsWorkstationActive));
        OnPropertyChanged(nameof(IsSnapshotsActive));
        OnPropertyChanged(nameof(IsRestoreWizardActive));
        OnPropertyChanged(nameof(IsRescueLearnActive));
        OnPropertyChanged(nameof(IsScheduleActive));
    }

    partial void OnIsDarkThemeChanged(bool value)
    {
        OnPropertyChanged(nameof(ThemeToggleLabel));
        if (Application.Current is not null)
        {
            Application.Current.RequestedThemeVariant = value ? ThemeVariant.Dark : ThemeVariant.Light;
        }
    }

    partial void OnToastMessageChanged(string? value) => OnPropertyChanged(nameof(HasToast));

    [RelayCommand]
    public void DismissToast()
    {
        ToastMessage = null;
        IsToastError = false;
    }

    public void ShowToast(string message, bool isError = false)
    {
        ToastMessage = message;
        IsToastError = isError;
        StatusMessage = message;
    }

    /// <summary>
    /// Triggered on <c>MainWindow.Opened</c> to load live dashboard state immediately on startup.
    /// </summary>
    public async Task InitializeOnOpenedAsync(CancellationToken ct = default)
    {
        if (_dashboardLoaded)
        {
            return;
        }

        _dashboardLoaded = true;
        await Dashboard.RefreshAsync(ct);
    }

    [RelayCommand]
    public void ToggleTheme()
    {
        IsDarkTheme = !IsDarkTheme;
        ShowToast(IsDarkTheme ? "Switched to Dark theme." : "Switched to Light theme.");
    }

    [RelayCommand]
    public void Navigate(DesktopNavSection section)
    {
        ActiveSection = section;
        CurrentView = ResolveViewModel(section);
        _ = TriggerLazyLoadForSectionAsync(section);
    }

    /// <summary>
    /// Awaits lazy first-visit initialization for the given section (useful for deterministic tests and UI navigation).
    /// </summary>
    public async Task NavigateAndLoadAsync(DesktopNavSection section, CancellationToken ct = default)
    {
        ActiveSection = section;
        CurrentView = ResolveViewModel(section);
        await TriggerLazyLoadForSectionAsync(section, ct);
    }

    /// <summary>
    /// Jumps from Dashboard directly to Save Points &amp; Export pre-focused on <paramref name="snapshotId"/>.
    /// </summary>
    public async Task JumpToSnapshotDiffAsync(string snapshotId, CancellationToken ct = default)
    {
        ActiveSection = DesktopNavSection.Snapshots;
        CurrentView = Snapshots;
        _snapshotsLoaded = true;
        await Snapshots.FocusSnapshotAndDiffAsync(snapshotId, ct);
        ShowToast($"Opened comparison for save point '{snapshotId}'.");
    }

    /// <summary>
    /// Jumps from Dashboard or Save Points directly to Restore &amp; Sandbox pre-populated with <paramref name="snapshotId"/>.
    /// </summary>
    public async Task JumpToSnapshotRestoreAsync(string snapshotId, bool autoRunSandbox = false, CancellationToken ct = default)
    {
        ActiveSection = DesktopNavSection.RestoreWizard;
        CurrentView = RestoreWizard;
        RestoreWizard.TargetSnapshotId = snapshotId;
        if (!_restoreSnapshotsLoaded)
        {
            _restoreSnapshotsLoaded = true;
            await RestoreWizard.RefreshSnapshotsAsync(ct);
        }

        await RestoreWizard.InspectTargetAsync(ct);
        if (autoRunSandbox)
        {
            await RestoreWizard.TestInSandboxAsync(ct);
            ShowToast($"Sandbox check finished for '{snapshotId}'.");
        }
        else
        {
            ShowToast($"Loaded save point '{snapshotId}' into Restore & Sandbox.");
        }
    }

    [RelayCommand]
    public void NavigateDashboard() => Navigate(DesktopNavSection.Dashboard);

    [RelayCommand]
    public void NavigateWorkstation() => Navigate(DesktopNavSection.Workstation);

    [RelayCommand]
    public void NavigateSnapshots() => Navigate(DesktopNavSection.Snapshots);

    [RelayCommand]
    public void NavigateRestoreWizard() => Navigate(DesktopNavSection.RestoreWizard);

    [RelayCommand]
    public void NavigateRescueLearn() => Navigate(DesktopNavSection.RescueLearn);

    [RelayCommand]
    public void NavigateSchedule() => Navigate(DesktopNavSection.Schedule);

    private async Task OnCustomAdapterSavedAsync()
    {
        _workstationLoaded = true;
        await Workstation.RefreshAsync();
        ShowToast("Custom adapter saved and added to Tracked Apps.");
    }

    private ViewModelBase ResolveViewModel(DesktopNavSection section) => section switch
    {
        DesktopNavSection.Dashboard => Dashboard,
        DesktopNavSection.Workstation => Workstation,
        DesktopNavSection.Snapshots => Snapshots,
        DesktopNavSection.RestoreWizard => RestoreWizard,
        DesktopNavSection.RescueLearn => RescueLearn,
        DesktopNavSection.Schedule => Schedule,
        _ => Dashboard
    };

    private async Task TriggerLazyLoadForSectionAsync(DesktopNavSection section, CancellationToken ct = default)
    {
        switch (section)
        {
            case DesktopNavSection.Dashboard when !_dashboardLoaded:
                _dashboardLoaded = true;
                await Dashboard.RefreshAsync(ct);
                break;

            case DesktopNavSection.Workstation when !_workstationLoaded:
                _workstationLoaded = true;
                await Workstation.RefreshAsync(ct);
                break;

            case DesktopNavSection.Snapshots when !_snapshotsLoaded:
                _snapshotsLoaded = true;
                await Snapshots.RefreshAsync(ct);
                break;

            case DesktopNavSection.RestoreWizard when !_restoreSnapshotsLoaded:
                _restoreSnapshotsLoaded = true;
                await RestoreWizard.RefreshSnapshotsAsync(ct);
                break;

            case DesktopNavSection.Schedule when !_scheduleLoaded:
                _scheduleLoaded = true;
                await Schedule.RefreshAsync(ct);
                break;
        }
    }
}

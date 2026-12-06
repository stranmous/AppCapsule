using AppCapsule.Desktop.Services;
using Avalonia;
using Avalonia.Styling;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Root shell view model hosting the 6 sidebar views, Dark/Light theme toggle,
/// active navigation indicators, and lazy first-visit data auto-loading (Spec §8.9).
/// </summary>
public sealed partial class MainWindowViewModel : ViewModelBase
{
    private bool _dashboardLoaded;
    private bool _workstationLoaded;
    private bool _snapshotsLoaded;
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
    private bool _isDarkTheme = true;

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

        Dashboard = new DashboardViewModel(vaultService);
        Workstation = new WorkstationViewModel(vaultService);
        Snapshots = new SnapshotsViewModel(vaultService, platformBridge);
        RestoreWizard = new RestoreWizardViewModel(vaultService, platformBridge);
        RescueLearn = new RescueLearnViewModel(vaultService, platformBridge);
        Schedule = new ScheduleViewModel(platformBridge);

        _currentView = Dashboard;
        _platformBanner = platformBridge.GetCapabilities().PlatformSummary;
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
        await Dashboard.RefreshAsync(ct).ConfigureAwait(false);
    }

    [RelayCommand]
    public void ToggleTheme()
    {
        IsDarkTheme = !IsDarkTheme;
        StatusMessage = IsDarkTheme ? "Switched to Dark theme." : "Switched to Light theme.";
    }

    [RelayCommand]
    public void Navigate(DesktopNavSection section)
    {
        ActiveSection = section;
        CurrentView = section switch
        {
            DesktopNavSection.Dashboard => Dashboard,
            DesktopNavSection.Workstation => Workstation,
            DesktopNavSection.Snapshots => Snapshots,
            DesktopNavSection.RestoreWizard => RestoreWizard,
            DesktopNavSection.RescueLearn => RescueLearn,
            DesktopNavSection.Schedule => Schedule,
            _ => Dashboard
        };

        _ = TriggerLazyLoadForSectionAsync(section);
    }

    /// <summary>
    /// Awaits lazy first-visit initialization for the given section (useful for deterministic tests and UI navigation).
    /// </summary>
    public async Task NavigateAndLoadAsync(DesktopNavSection section, CancellationToken ct = default)
    {
        ActiveSection = section;
        CurrentView = section switch
        {
            DesktopNavSection.Dashboard => Dashboard,
            DesktopNavSection.Workstation => Workstation,
            DesktopNavSection.Snapshots => Snapshots,
            DesktopNavSection.RestoreWizard => RestoreWizard,
            DesktopNavSection.RescueLearn => RescueLearn,
            DesktopNavSection.Schedule => Schedule,
            _ => Dashboard
        };

        await TriggerLazyLoadForSectionAsync(section, ct).ConfigureAwait(false);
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

    private async Task TriggerLazyLoadForSectionAsync(DesktopNavSection section, CancellationToken ct = default)
    {
        switch (section)
        {
            case DesktopNavSection.Dashboard when !_dashboardLoaded:
                _dashboardLoaded = true;
                await Dashboard.RefreshAsync(ct).ConfigureAwait(false);
                break;

            case DesktopNavSection.Workstation when !_workstationLoaded:
                _workstationLoaded = true;
                await Workstation.RefreshAsync(ct).ConfigureAwait(false);
                break;

            case DesktopNavSection.Snapshots when !_snapshotsLoaded:
                _snapshotsLoaded = true;
                await Snapshots.RefreshAsync(ct).ConfigureAwait(false);
                break;

            case DesktopNavSection.Schedule when !_scheduleLoaded:
                _scheduleLoaded = true;
                await Schedule.RefreshAsync(ct).ConfigureAwait(false);
                break;
        }
    }
}

using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Root shell view model hosting the 5 primary sidebar views and global platform/status state (Spec §8.9).
/// </summary>
public sealed partial class MainWindowViewModel : ViewModelBase
{
    public DashboardViewModel Dashboard { get; }
    public WorkstationViewModel Workstation { get; }
    public SnapshotsViewModel Snapshots { get; }
    public RestoreWizardViewModel RestoreWizard { get; }
    public RescueLearnViewModel RescueLearn { get; }

    [ObservableProperty]
    private DesktopNavSection _activeSection = DesktopNavSection.Dashboard;

    [ObservableProperty]
    private ViewModelBase _currentView;

    [ObservableProperty]
    private string _platformBanner;

    public MainWindowViewModel(
        IDesktopVaultService vaultService,
        IDesktopPlatformBridge platformBridge)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        ArgumentNullException.ThrowIfNull(platformBridge);

        Dashboard = new DashboardViewModel(vaultService);
        Workstation = new WorkstationViewModel(vaultService);
        Snapshots = new SnapshotsViewModel(vaultService);
        RestoreWizard = new RestoreWizardViewModel(vaultService, platformBridge);
        RescueLearn = new RescueLearnViewModel(vaultService, platformBridge);

        _currentView = Dashboard;
        _platformBanner = platformBridge.GetCapabilities().PlatformSummary;
        StatusMessage = "Ready";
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
            _ => Dashboard
        };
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
}

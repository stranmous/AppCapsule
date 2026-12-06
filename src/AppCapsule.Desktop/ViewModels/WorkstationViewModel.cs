using System.Collections.ObjectModel;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Workstation &amp; Adapters view model displaying detected adapters with channel pills,
/// support tiers, live search filtering, and profile selection (Spec §8.9).
/// </summary>
public sealed partial class WorkstationViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;
    private readonly List<DesktopAdapterSummary> _allAdapters = [];

    public ObservableCollection<DesktopAdapterSummary> FilteredAdapters { get; } = [];
    public ObservableCollection<string> Profiles { get; } = [];
    public IReadOnlyList<string> ChannelFilters { get; } = ["All", "win32", "msix", "scoop", "portable", "system", "offline"];

    [ObservableProperty]
    private string _selectedProfile = "Default Workstation";

    [ObservableProperty]
    private string _searchQuery = string.Empty;

    [ObservableProperty]
    private string _selectedChannelFilter = "All";

    public WorkstationViewModel(IDesktopVaultService vaultService)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
    }

    partial void OnSearchQueryChanged(string value) => ApplyFilters();

    partial void OnSelectedChannelFilterChanged(string value) => ApplyFilters();

    [RelayCommand]
    public async Task RefreshAsync(CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            var profileNames = await _vaultService.LoadProfileNamesAsync(ct).ConfigureAwait(false);
            Profiles.Clear();
            foreach (var profile in profileNames)
            {
                Profiles.Add(profile);
            }

            if (!Profiles.Contains(SelectedProfile) && Profiles.Count > 0)
            {
                SelectedProfile = Profiles[0];
            }

            var adapters = await _vaultService.LoadAdaptersAsync(SelectedProfile, ct).ConfigureAwait(false);
            _allAdapters.Clear();
            _allAdapters.AddRange(adapters);
            ApplyFilters();
            StatusMessage = $"Showing {FilteredAdapters.Count} of {_allAdapters.Count} adapter(s).";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ApplyFilters()
    {
        FilteredAdapters.Clear();
        var query = SearchQuery.Trim();
        var channel = SelectedChannelFilter;

        foreach (var adapter in _allAdapters)
        {
            if (!string.Equals(channel, "All", StringComparison.OrdinalIgnoreCase) &&
                !adapter.Channel.Contains(channel, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(query) &&
                !adapter.Id.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !adapter.Name.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !adapter.Category.ToString().Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            FilteredAdapters.Add(adapter);
        }

        StatusMessage = $"Showing {FilteredAdapters.Count} of {_allAdapters.Count} adapter(s).";
    }
}

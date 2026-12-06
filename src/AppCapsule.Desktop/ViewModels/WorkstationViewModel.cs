using System.Collections.ObjectModel;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Workstation &amp; Adapters view model displaying detected adapters with channel pills,
/// support tiers, live search filtering, empty-state flags, and profile selection (Spec §8.9).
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

    [ObservableProperty]
    private bool _isEmptyState = true;

    public WorkstationViewModel(IDesktopVaultService vaultService)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
    }

    partial void OnSearchQueryChanged(string value) => ApplyFilters();

    partial void OnSelectedChannelFilterChanged(string value) => ApplyFilters();

    [RelayCommand]
    public Task RefreshAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var profileNames = await _vaultService.LoadProfileNamesAsync(token).ConfigureAwait(false);
        Profiles.Clear();
        foreach (var profile in profileNames)
        {
            Profiles.Add(profile);
        }

        if (!Profiles.Contains(SelectedProfile) && Profiles.Count > 0)
        {
            SelectedProfile = Profiles[0];
        }

        var adapters = await _vaultService.LoadAdaptersAsync(SelectedProfile, token).ConfigureAwait(false);
        _allAdapters.Clear();
        _allAdapters.AddRange(adapters);
        ApplyFilters();
    }, ct);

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

        IsEmptyState = FilteredAdapters.Count == 0;
        StatusMessage = $"Showing {FilteredAdapters.Count} of {_allAdapters.Count} adapter(s).";
    }
}

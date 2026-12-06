using System.Collections.ObjectModel;
using AppCapsule.Core.Adapters;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Interactive Workstation &amp; Adapters view model with category filter chips, channel filter,
/// search box, profile selector (with Default Workstation fallback), and master-detail inspector (Spec §8.9).
/// </summary>
public sealed partial class WorkstationViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;
    private readonly List<DesktopAdapterSummary> _allAdapters = [];

    public ObservableCollection<DesktopAdapterSummary> FilteredAdapters { get; } = [];
    public ObservableCollection<string> Profiles { get; } = ["Default Workstation"];
    public IReadOnlyList<string> ChannelFilters { get; } = ["All", "win32", "msix", "scoop", "portable", "system", "offline"];

    [ObservableProperty]
    private string _selectedProfile = "Default Workstation";

    [ObservableProperty]
    private string _searchQuery = string.Empty;

    [ObservableProperty]
    private string _selectedChannelFilter = "All";

    [ObservableProperty]
    private string _selectedCategoryFilter = "All";

    [ObservableProperty]
    private DesktopAdapterSummary? _selectedAdapter;

    [ObservableProperty]
    private bool _isEmptyState = true;

    public bool HasSelectedAdapter => SelectedAdapter is not null;
    public string SelectedAdapterElevationBadge => SelectedAdapter is { RequiresElevation: true } ? "Requires Admin (UAC)" : "Standard User";

    public bool IsCategoryAll => string.Equals(SelectedCategoryFilter, "All", StringComparison.OrdinalIgnoreCase);
    public bool IsCategoryDev => string.Equals(SelectedCategoryFilter, "Dev", StringComparison.OrdinalIgnoreCase);
    public bool IsCategoryCreator => string.Equals(SelectedCategoryFilter, "Creator", StringComparison.OrdinalIgnoreCase);
    public bool IsCategoryUtility => string.Equals(SelectedCategoryFilter, "Utility", StringComparison.OrdinalIgnoreCase);
    public bool IsCategorySystem => string.Equals(SelectedCategoryFilter, "System", StringComparison.OrdinalIgnoreCase);
    public bool IsCategoryOffline => string.Equals(SelectedCategoryFilter, "Offline", StringComparison.OrdinalIgnoreCase);

    public WorkstationViewModel(IDesktopVaultService vaultService)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
    }

    partial void OnSearchQueryChanged(string value) => ApplyFilters();

    partial void OnSelectedChannelFilterChanged(string value) => ApplyFilters();

    partial void OnSelectedCategoryFilterChanged(string value)
    {
        OnPropertyChanged(nameof(IsCategoryAll));
        OnPropertyChanged(nameof(IsCategoryDev));
        OnPropertyChanged(nameof(IsCategoryCreator));
        OnPropertyChanged(nameof(IsCategoryUtility));
        OnPropertyChanged(nameof(IsCategorySystem));
        OnPropertyChanged(nameof(IsCategoryOffline));
        ApplyFilters();
    }

    partial void OnSelectedAdapterChanged(DesktopAdapterSummary? value)
    {
        OnPropertyChanged(nameof(HasSelectedAdapter));
        OnPropertyChanged(nameof(SelectedAdapterElevationBadge));
    }

    [RelayCommand]
    public void SelectCategory(string? category)
    {
        SelectedCategoryFilter = string.IsNullOrWhiteSpace(category) ? "All" : category;
    }

    [RelayCommand]
    public void ClearFilters()
    {
        SearchQuery = string.Empty;
        SelectedChannelFilter = "All";
        SelectedCategoryFilter = "All";
    }

    [RelayCommand]
    public Task CaptureAllAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var result = await _vaultService.TriggerQuickCaptureAsync(SelectedProfile, token).ConfigureAwait(false);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);

    [RelayCommand]
    public Task RefreshAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var profileNames = await _vaultService.LoadProfileNamesAsync(token).ConfigureAwait(false);
        Profiles.Clear();
        if (profileNames.Count == 0)
        {
            Profiles.Add("Default Workstation");
        }
        else
        {
            foreach (var profile in profileNames)
            {
                Profiles.Add(profile);
            }
        }

        if (!Profiles.Contains(SelectedProfile))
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
        var prevId = SelectedAdapter?.Id;
        FilteredAdapters.Clear();
        var query = SearchQuery.Trim();
        var channel = SelectedChannelFilter;
        var category = SelectedCategoryFilter;

        foreach (var adapter in _allAdapters)
        {
            if (!MatchesCategory(adapter, category))
            {
                continue;
            }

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
        SelectedAdapter = prevId is not null
            ? FilteredAdapters.FirstOrDefault(a => string.Equals(a.Id, prevId, StringComparison.Ordinal)) ?? FilteredAdapters.FirstOrDefault()
            : FilteredAdapters.FirstOrDefault();

        StatusMessage = $"Showing {FilteredAdapters.Count} of {_allAdapters.Count} adapter(s).";
    }

    private static bool MatchesCategory(DesktopAdapterSummary adapter, string category)
    {
        if (string.Equals(category, "All", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(category, "Offline", StringComparison.OrdinalIgnoreCase))
        {
            return adapter.Category == AdapterCategory.Rescue ||
                   adapter.SupportLevel == SupportLevel.RescueOnly;
        }

        return string.Equals(adapter.Category.ToString(), category, StringComparison.OrdinalIgnoreCase);
    }
}

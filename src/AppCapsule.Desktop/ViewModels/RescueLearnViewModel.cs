using System.Collections.ObjectModel;
using AppCapsule.Core.Learn;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Rescue &amp; Learn Tools view model driving Wedge B offline dead-SSD inspection/report export
/// with folder browse buttons and dual-mode Learn App recording (Standard FSW vs Elevated ETW)
/// with YAML draft preview (Spec §8.9).
/// </summary>
public sealed partial class RescueLearnViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;
    private readonly IDesktopPlatformBridge _platformBridge;

    public ObservableCollection<string> DiscoveredUsers { get; } = [];
    public ObservableCollection<string> RecoverableAdapters { get; } = [];

    // Dead-SSD Rescue state
    [ObservableProperty]
    private string _sourceRoot = string.Empty;

    [ObservableProperty]
    private string _originalSystemDrive = "C:";

    [ObservableProperty]
    private string? _selectedRescueUser;

    [ObservableProperty]
    private string _rescueOutputDirectory = string.Empty;

    [ObservableProperty]
    private string? _rescueAccessWarning;

    // Learn App recorder state
    [ObservableProperty]
    private string _learnAppName = string.Empty;

    [ObservableProperty]
    private string _learnExecutablePath = string.Empty;

    [ObservableProperty]
    private bool _useElevatedEtw;

    [ObservableProperty]
    private string _learnModeSummary = "Standard Mode (Non-Elevated FileSystemWatcher + HKCU diff)";

    [ObservableProperty]
    private string _draftYamlPreview = "# Click 'Synthesize / Record Draft' to generate a validated YAML adapter preview.";

    public RescueLearnViewModel(
        IDesktopVaultService vaultService,
        IDesktopPlatformBridge platformBridge)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        ArgumentNullException.ThrowIfNull(platformBridge);
        _vaultService = vaultService;
        _platformBridge = platformBridge;
    }

    partial void OnUseElevatedEtwChanged(bool value)
    {
        LearnModeSummary = value
            ? "Elevated Deep Trace Mode (Kernel ETW via --elevated-worker named pipe)"
            : "Standard Mode (Non-Elevated FileSystemWatcher + HKCU diff)";
    }

    [RelayCommand]
    public Task BrowseSourceRootAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var picked = await _platformBridge.PickFolderAsync("Select Offline Windows Drive or User Root", SourceRoot, token)
            .ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(picked))
        {
            SourceRoot = picked;
        }
    }, ct);

    [RelayCommand]
    public Task BrowseRescueOutputDirectoryAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var picked = await _platformBridge.PickFolderAsync("Select Rescue Report Output Folder", RescueOutputDirectory, token)
            .ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(picked))
        {
            RescueOutputDirectory = picked;
        }
    }, ct);

    [RelayCommand]
    public Task InspectOfflineDriveAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (string.IsNullOrWhiteSpace(SourceRoot))
        {
            StatusMessage = "Enter a dead-drive root (e.g. D:\\ or D:\\Users\\OldUser).";
            return;
        }

        var preview = await _vaultService.InspectOfflineDriveAsync(
            SourceRoot.Trim(),
            string.IsNullOrWhiteSpace(OriginalSystemDrive) ? "C:" : OriginalSystemDrive.Trim(),
            token).ConfigureAwait(false);

        DiscoveredUsers.Clear();
        foreach (var user in preview.DiscoveredUsers)
        {
            DiscoveredUsers.Add(user);
        }

        SelectedRescueUser = DiscoveredUsers.FirstOrDefault();

        RecoverableAdapters.Clear();
        foreach (var adapterId in preview.RecoverableAdapterIds)
        {
            RecoverableAdapters.Add(adapterId);
        }

        RescueAccessWarning = preview.AccessWarning;
        StatusMessage = !string.IsNullOrWhiteSpace(preview.AccessWarning)
            ? preview.AccessWarning
            : $"Found {DiscoveredUsers.Count} user(s) and {RecoverableAdapters.Count} recoverable adapter(s).";
    }, ct);

    [RelayCommand]
    public Task ExportRescueReportAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (string.IsNullOrWhiteSpace(SourceRoot) || string.IsNullOrWhiteSpace(SelectedRescueUser))
        {
            StatusMessage = "Inspect an offline drive and select a user profile first.";
            return;
        }

        var outDir = string.IsNullOrWhiteSpace(RescueOutputDirectory)
            ? Path.Combine(Path.GetTempPath(), "AppCapsule-Rescue-Report")
            : RescueOutputDirectory.Trim();

        var result = await _vaultService.ExportRescueReportAsync(
            SourceRoot.Trim(),
            SelectedRescueUser,
            string.IsNullOrWhiteSpace(OriginalSystemDrive) ? "C:" : OriginalSystemDrive.Trim(),
            outDir,
            token).ConfigureAwait(false);
        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);

    [RelayCommand]
    public Task RunLearnRecorderAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (string.IsNullOrWhiteSpace(LearnAppName))
        {
            StatusMessage = "Enter an application name to record/synthesize a draft adapter.";
            return;
        }

        var mode = UseElevatedEtw
            ? LearnRecordingMode.ElevatedKernelEtw
            : LearnRecordingMode.StandardFileSystemWatcher;

        var draft = await _platformBridge.RunLearnSessionAsync(
            LearnAppName.Trim(),
            string.IsNullOrWhiteSpace(LearnExecutablePath) ? null : LearnExecutablePath.Trim(),
            mode,
            token).ConfigureAwait(false);

        DraftYamlPreview = draft.YamlText;
        StatusMessage = draft.Validation.IsValid
            ? $"Generated valid draft adapter '{draft.Manifest.Id}' ({draft.Manifest.Items.Count} item(s), {draft.FilteredNoiseCount} noise event(s) filtered)."
            : $"Draft adapter '{draft.Manifest.Id}' has {draft.Validation.Errors.Count} validation warning(s).";
    }, ct);
}

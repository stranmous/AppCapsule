using System.Collections.ObjectModel;
using System.Globalization;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Formatted display wrapper for a <see cref="SnapshotRecord"/> in the Snapshots timeline &amp; pickers.
/// </summary>
public sealed record SnapshotTimelineItem(SnapshotRecord Record)
{
    public string SnapshotId => Record.SnapshotId;
    public SnapshotKind Kind => Record.Kind;
    public bool Pinned => Record.Pinned;
    public string CreatedUtcDisplay => Record.CreatedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
    public string LabelDisplay => string.IsNullOrWhiteSpace(Record.Label) ? "(unlabeled)" : Record.Label;
    public string SizeSummary => FormatBytes(Record.TotalRawBytes) + " raw / " + FormatBytes(Record.TotalStoredBytes) + " stored";
    public string DisplayTitle => !string.IsNullOrWhiteSpace(Record.Label)
        ? Record.Label.Trim()
        : Record.Kind switch
        {
            SnapshotKind.Scheduled => "Scheduled Save Point",
            SnapshotKind.PreRestoreUndo => "Auto-Undo Safety Backup",
            SnapshotKind.Rescue => "Dead-PC Rescue Backup",
            _ => "Workstation Backup"
        };

    public string PickerDisplay => $"{DisplayTitle} \u2022 {CreatedUtcDisplay} ({SnapshotId})";

    private static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KiB"),
        _ => string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0):F2} MiB")
    };
}

/// <summary>
/// Interactive Snapshots &amp; Semantic Diff view model providing timeline cards, pin toggles,
/// GC preview, Export Studio (segmented Capsule/Git-Dir), diff path search filter, summary counts,
/// and one-click Open in Restore jump (Spec §8.9).
/// </summary>
public sealed partial class SnapshotsViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;
    private readonly IDesktopPlatformBridge _platformBridge;
    private readonly Func<string, bool, Task>? _openRestoreAction;
    private readonly List<DesktopDiffRow> _allDiffRows = [];

    public ObservableCollection<SnapshotRecord> Snapshots { get; } = [];
    public ObservableCollection<SnapshotTimelineItem> TimelineItems { get; } = [];
    public ObservableCollection<DesktopDiffRow> DiffRows { get; } = [];
    public ObservableCollection<DesktopDiffRow> FilteredDiffRows { get; } = [];
    public IReadOnlyList<DesktopExportFormat> ExportFormats { get; } = [DesktopExportFormat.Capsule, DesktopExportFormat.GitDir];

    [ObservableProperty]
    private SnapshotRecord? _selectedSnapshotA;

    [ObservableProperty]
    private SnapshotRecord? _selectedSnapshotB;

    [ObservableProperty]
    private SnapshotTimelineItem? _selectedTimelineItemA;

    [ObservableProperty]
    private SnapshotTimelineItem? _selectedTimelineItemB;

    [ObservableProperty]
    private bool _includeNoise;

    [ObservableProperty]
    private string _diffSearchQuery = string.Empty;

    [ObservableProperty]
    private int _addedDiffCount;

    [ObservableProperty]
    private int _modifiedDiffCount;

    [ObservableProperty]
    private int _removedDiffCount;

    [ObservableProperty]
    private int _noiseDiffCount;

    [ObservableProperty]
    private int _gcKeepLast = 10;

    [ObservableProperty]
    private int _gcKeepMonthly = 3;

    [ObservableProperty]
    private string _gcPreviewSummary = "Run GC Preview to estimate reclaimable snapshots and blobs.";

    [ObservableProperty]
    private DesktopExportFormat _selectedExportFormat = DesktopExportFormat.Capsule;

    [ObservableProperty]
    private string _exportOutputPath = string.Empty;

    [ObservableProperty]
    private bool _exportEncrypt;

    [ObservableProperty]
    private string _exportPassphrase = string.Empty;

    [ObservableProperty]
    private bool _hasNoSnapshots = true;

    [ObservableProperty]
    private bool _hasNoDiffRows = true;

    public bool IsCapsuleExportFormat => SelectedExportFormat == DesktopExportFormat.Capsule;
    public bool IsGitDirExportFormat => SelectedExportFormat == DesktopExportFormat.GitDir;

    public SnapshotsViewModel(
        IDesktopVaultService vaultService,
        IDesktopPlatformBridge? platformBridge = null,
        Func<string, bool, Task>? openRestoreAction = null)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
        _platformBridge = platformBridge ?? new CrossPlatformDesktopBridge();
        _openRestoreAction = openRestoreAction;
    }

    partial void OnSelectedTimelineItemAChanged(SnapshotTimelineItem? value)
    {
        if (value is not null && SelectedSnapshotA?.SnapshotId != value.SnapshotId)
        {
            SelectedSnapshotA = value.Record;
        }
    }

    partial void OnSelectedTimelineItemBChanged(SnapshotTimelineItem? value)
    {
        if (value is not null && SelectedSnapshotB?.SnapshotId != value.SnapshotId)
        {
            SelectedSnapshotB = value.Record;
        }
    }

    partial void OnSelectedExportFormatChanged(DesktopExportFormat value)
    {
        OnPropertyChanged(nameof(IsCapsuleExportFormat));
        OnPropertyChanged(nameof(IsGitDirExportFormat));
    }

    partial void OnDiffSearchQueryChanged(string value) => ApplyDiffFilter();

    [RelayCommand]
    public void SelectCapsuleFormat() => SelectedExportFormat = DesktopExportFormat.Capsule;

    [RelayCommand]
    public void SelectGitDirFormat() => SelectedExportFormat = DesktopExportFormat.GitDir;

    [RelayCommand]
    public Task RefreshAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var items = await _vaultService.LoadSnapshotsAsync(token);
        Snapshots.Clear();
        TimelineItems.Clear();
        foreach (var snap in items)
        {
            Snapshots.Add(snap);
            TimelineItems.Add(new SnapshotTimelineItem(snap));
        }

        SelectedSnapshotB = Snapshots.FirstOrDefault();
        SelectedSnapshotA = Snapshots.Count > 1 ? Snapshots[1] : SelectedSnapshotB;
        SelectedTimelineItemB = TimelineItems.FirstOrDefault();
        SelectedTimelineItemA = TimelineItems.Count > 1 ? TimelineItems[1] : SelectedTimelineItemB;
        HasNoSnapshots = Snapshots.Count == 0;
        StatusMessage = $"Loaded {Snapshots.Count} snapshot(s).";
    }, ct);

    /// <summary>
    /// Selects a snapshot by ID as Target B (and picks the next older snapshot as Baseline A) and runs diff.
    /// </summary>
    public async Task FocusSnapshotAndDiffAsync(string snapshotId, CancellationToken ct = default)
    {
        if (TimelineItems.Count == 0)
        {
            await RefreshAsync(ct);
        }

        var idx = -1;
        for (var i = 0; i < TimelineItems.Count; i++)
        {
            if (string.Equals(TimelineItems[i].SnapshotId, snapshotId, StringComparison.OrdinalIgnoreCase))
            {
                idx = i;
                break;
            }
        }

        if (idx >= 0)
        {
            SelectedTimelineItemB = TimelineItems[idx];
            SelectedSnapshotB = TimelineItems[idx].Record;
            var baselineIdx = idx + 1 < TimelineItems.Count ? idx + 1 : idx;
            SelectedTimelineItemA = TimelineItems[baselineIdx];
            SelectedSnapshotA = TimelineItems[baselineIdx].Record;
            await ComputeDiffAsync(ct);
        }
    }

    [RelayCommand]
    public Task OpenSelectedInRestoreAsync(SnapshotTimelineItem? item, CancellationToken ct = default) => RunSafeAsync(async _ =>
    {
        var targetId = item?.SnapshotId ?? SelectedTimelineItemB?.SnapshotId ?? SelectedSnapshotB?.SnapshotId;
        if (string.IsNullOrWhiteSpace(targetId) || _openRestoreAction is null)
        {
            return;
        }

        await _openRestoreAction(targetId, false);
    }, ct);

    [RelayCommand]
    public Task TogglePinAsync(SnapshotRecord? snapshot, CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        snapshot ??= SelectedSnapshotB;
        if (snapshot is null)
        {
            StatusMessage = "Select a snapshot to pin or unpin.";
            return;
        }

        var nextPinned = !snapshot.Pinned;
        await _vaultService.SetSnapshotPinnedAsync(snapshot.SnapshotId, nextPinned, token);

        var index = Snapshots.IndexOf(snapshot);
        if (index >= 0)
        {
            var updated = snapshot with { Pinned = nextPinned };
            var updatedItem = new SnapshotTimelineItem(updated);
            Snapshots[index] = updated;
            TimelineItems[index] = updatedItem;

            if (SelectedSnapshotA?.SnapshotId == updated.SnapshotId)
            {
                SelectedSnapshotA = updated;
                SelectedTimelineItemA = updatedItem;
            }

            if (SelectedSnapshotB?.SnapshotId == updated.SnapshotId)
            {
                SelectedSnapshotB = updated;
                SelectedTimelineItemB = updatedItem;
            }
        }

        StatusMessage = nextPinned
            ? $"Pinned snapshot '{snapshot.SnapshotId}' (immune to GC)."
            : $"Unpinned snapshot '{snapshot.SnapshotId}'.";
    }, ct);

    [RelayCommand]
    public Task PreviewGcAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var preview = await _vaultService.PreviewGarbageCollectionAsync(
            new VaultGcOptions
            {
                KeepLast = GcKeepLast,
                KeepMonthly = GcKeepMonthly,
                DryRun = true
            },
            token);

        GcPreviewSummary = string.Create(
            CultureInfo.InvariantCulture,
            $"GC Preview: {preview.PrunedSnapshotIds.Count} snapshot(s) to prune, {preview.RetainedSnapshotIds.Count} retained, {preview.OrphanedBlobSha256s.Count} orphaned blob(s), {preview.ReclaimedCompressedBytes} B reclaimable.");
        StatusMessage = GcPreviewSummary;
    }, ct);

    [RelayCommand]
    public Task ComputeDiffAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        if (SelectedSnapshotA is null || SelectedSnapshotB is null)
        {
            StatusMessage = "Select two snapshots to compute a semantic diff.";
            return;
        }

        var rows = await _vaultService.ComputeSemanticDiffAsync(
            SelectedSnapshotA.SnapshotId,
            SelectedSnapshotB.SnapshotId,
            IncludeNoise,
            token);

        _allDiffRows.Clear();
        _allDiffRows.AddRange(rows);

        DiffRows.Clear();
        foreach (var row in rows)
        {
            DiffRows.Add(row);
        }

        AddedDiffCount = rows.Count(static r => r.IsAdded);
        ModifiedDiffCount = rows.Count(static r => r.IsModified);
        RemovedDiffCount = rows.Count(static r => r.IsRemoved);
        NoiseDiffCount = rows.Count(static r => r.IsNoise);

        ApplyDiffFilter();
        StatusMessage = $"Diff '{SelectedSnapshotA.SnapshotId}' -> '{SelectedSnapshotB.SnapshotId}': {_allDiffRows.Count} change(s) (IncludeNoise={IncludeNoise}).";
    }, ct);

    [RelayCommand]
    public Task BrowseExportPathAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var picked = await _platformBridge.PickFolderAsync("Select Export Folder", ExportOutputPath, token);
        if (!string.IsNullOrWhiteSpace(picked))
        {
            ExportOutputPath = picked;
        }
    }, ct);

    [RelayCommand]
    public Task ExportSelectedSnapshotAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var target = SelectedSnapshotB ?? SelectedTimelineItemB?.Record;
        if (target is null)
        {
            SetError("Select a target snapshot (B) before exporting.");
            return;
        }

        if (string.IsNullOrWhiteSpace(ExportOutputPath))
        {
            SetError("Specify an export output folder or file path.");
            return;
        }

        if (SelectedExportFormat == DesktopExportFormat.Capsule && ExportEncrypt && string.IsNullOrEmpty(ExportPassphrase))
        {
            SetError("Enter a passphrase to export an encrypted .capsule archive.");
            return;
        }

        var result = await _vaultService.ExportSnapshotAsync(
            new DesktopSnapshotExportRequest(
                SnapshotId: target.SnapshotId,
                Format: SelectedExportFormat,
                OutputPath: ExportOutputPath.Trim(),
                Encrypt: SelectedExportFormat == DesktopExportFormat.Capsule && ExportEncrypt,
                Passphrase: SelectedExportFormat == DesktopExportFormat.Capsule && ExportEncrypt ? ExportPassphrase : null),
            token);

        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);

    private void ApplyDiffFilter()
    {
        FilteredDiffRows.Clear();
        var query = DiffSearchQuery.Trim();

        foreach (var row in _allDiffRows)
        {
            if (!string.IsNullOrEmpty(query) &&
                !row.LogicalPath.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !row.AdapterId.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !row.Detail.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !row.ChangeKind.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            FilteredDiffRows.Add(row);
        }

        HasNoDiffRows = FilteredDiffRows.Count == 0;
    }
}

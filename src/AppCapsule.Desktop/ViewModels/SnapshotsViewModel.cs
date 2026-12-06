using System.Collections.ObjectModel;
using System.Globalization;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Formatted display wrapper for a <see cref="SnapshotRecord"/> in the Snapshots timeline.
/// </summary>
public sealed record SnapshotTimelineItem(SnapshotRecord Record)
{
    public string SnapshotId => Record.SnapshotId;
    public SnapshotKind Kind => Record.Kind;
    public bool Pinned => Record.Pinned;
    public string CreatedUtcDisplay => Record.CreatedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
    public string LabelDisplay => string.IsNullOrWhiteSpace(Record.Label) ? "(unlabeled)" : Record.Label;
    public string SizeSummary => FormatBytes(Record.TotalRawBytes) + " raw / " + FormatBytes(Record.TotalStoredBytes) + " stored";

    private static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KiB"),
        _ => string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0):F2} MiB")
    };
}

/// <summary>
/// Snapshots &amp; Semantic Diff view model providing formatted timeline management, pin toggles,
/// retention GC dry-run previews, inline <c>.capsule</c> / <c>git-dir</c> export, and noise-filtered
/// semantic diffs (Spec §8.9).
/// </summary>
public sealed partial class SnapshotsViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;
    private readonly IDesktopPlatformBridge _platformBridge;

    public ObservableCollection<SnapshotRecord> Snapshots { get; } = [];
    public ObservableCollection<SnapshotTimelineItem> TimelineItems { get; } = [];
    public ObservableCollection<DesktopDiffRow> DiffRows { get; } = [];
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

    public SnapshotsViewModel(
        IDesktopVaultService vaultService,
        IDesktopPlatformBridge? platformBridge = null)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
        _platformBridge = platformBridge ?? new CrossPlatformDesktopBridge();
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

    partial void OnSelectedExportFormatChanged(DesktopExportFormat value) =>
        OnPropertyChanged(nameof(IsCapsuleExportFormat));

    [RelayCommand]
    public Task RefreshAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var items = await _vaultService.LoadSnapshotsAsync(token).ConfigureAwait(false);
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
        await _vaultService.SetSnapshotPinnedAsync(snapshot.SnapshotId, nextPinned, token).ConfigureAwait(false);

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
            token).ConfigureAwait(false);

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
            token).ConfigureAwait(false);

        DiffRows.Clear();
        foreach (var row in rows)
        {
            DiffRows.Add(row);
        }

        HasNoDiffRows = DiffRows.Count == 0;
        StatusMessage = $"Diff '{SelectedSnapshotA.SnapshotId}' -> '{SelectedSnapshotB.SnapshotId}': {DiffRows.Count} change(s) (IncludeNoise={IncludeNoise}).";
    }, ct);

    [RelayCommand]
    public Task BrowseExportPathAsync(CancellationToken ct = default) => RunSafeAsync(async token =>
    {
        var picked = await _platformBridge.PickFolderAsync("Select Export Folder", ExportOutputPath, token).ConfigureAwait(false);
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
            token).ConfigureAwait(false);

        StatusMessage = result.Message;
        if (!result.Succeeded)
        {
            ErrorMessage = result.Message;
        }
    }, ct);
}

using System.Collections.ObjectModel;
using System.Globalization;
using AppCapsule.Core.Vault;
using AppCapsule.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AppCapsule.Desktop.ViewModels;

/// <summary>
/// Snapshots &amp; Semantic Diff view model providing timeline management, pin toggles,
/// retention GC dry-run previews, and noise-filtered semantic diffs (Spec §8.9).
/// </summary>
public sealed partial class SnapshotsViewModel : ViewModelBase
{
    private readonly IDesktopVaultService _vaultService;

    public ObservableCollection<SnapshotRecord> Snapshots { get; } = [];
    public ObservableCollection<DesktopDiffRow> DiffRows { get; } = [];

    [ObservableProperty]
    private SnapshotRecord? _selectedSnapshotA;

    [ObservableProperty]
    private SnapshotRecord? _selectedSnapshotB;

    [ObservableProperty]
    private bool _includeNoise;

    [ObservableProperty]
    private int _gcKeepLast = 10;

    [ObservableProperty]
    private int _gcKeepMonthly = 3;

    [ObservableProperty]
    private string _gcPreviewSummary = "Run GC Preview to estimate reclaimable snapshots and blobs.";

    public SnapshotsViewModel(IDesktopVaultService vaultService)
    {
        ArgumentNullException.ThrowIfNull(vaultService);
        _vaultService = vaultService;
    }

    [RelayCommand]
    public async Task RefreshAsync(CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            var items = await _vaultService.LoadSnapshotsAsync(ct).ConfigureAwait(false);
            Snapshots.Clear();
            foreach (var snap in items)
            {
                Snapshots.Add(snap);
            }

            SelectedSnapshotB = Snapshots.FirstOrDefault();
            SelectedSnapshotA = Snapshots.Count > 1 ? Snapshots[1] : SelectedSnapshotB;
            StatusMessage = $"Loaded {Snapshots.Count} snapshot(s).";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task TogglePinAsync(SnapshotRecord? snapshot, CancellationToken ct = default)
    {
        snapshot ??= SelectedSnapshotB;
        if (snapshot is null)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var nextPinned = !snapshot.Pinned;
            await _vaultService.SetSnapshotPinnedAsync(snapshot.SnapshotId, nextPinned, ct).ConfigureAwait(false);

            var index = Snapshots.IndexOf(snapshot);
            if (index >= 0)
            {
                var updated = snapshot with { Pinned = nextPinned };
                Snapshots[index] = updated;
                if (SelectedSnapshotA?.SnapshotId == updated.SnapshotId)
                {
                    SelectedSnapshotA = updated;
                }

                if (SelectedSnapshotB?.SnapshotId == updated.SnapshotId)
                {
                    SelectedSnapshotB = updated;
                }
            }

            StatusMessage = nextPinned
                ? $"Pinned snapshot '{snapshot.SnapshotId}' (immune to GC)."
                : $"Unpinned snapshot '{snapshot.SnapshotId}'.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task PreviewGcAsync(CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            var preview = await _vaultService.PreviewGarbageCollectionAsync(
                new VaultGcOptions
                {
                    KeepLast = GcKeepLast,
                    KeepMonthly = GcKeepMonthly,
                    DryRun = true
                },
                ct).ConfigureAwait(false);

            GcPreviewSummary = string.Create(
                CultureInfo.InvariantCulture,
                $"GC Preview: {preview.PrunedSnapshotIds.Count} snapshot(s) to prune, {preview.RetainedSnapshotIds.Count} retained, {preview.OrphanedBlobSha256s.Count} orphaned blob(s), {preview.ReclaimedCompressedBytes} B reclaimable.");
            StatusMessage = GcPreviewSummary;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task ComputeDiffAsync(CancellationToken ct = default)
    {
        if (SelectedSnapshotA is null || SelectedSnapshotB is null)
        {
            StatusMessage = "Select two snapshots to compute a semantic diff.";
            return;
        }

        IsBusy = true;
        try
        {
            var rows = await _vaultService.ComputeSemanticDiffAsync(
                SelectedSnapshotA.SnapshotId,
                SelectedSnapshotB.SnapshotId,
                IncludeNoise,
                ct).ConfigureAwait(false);

            DiffRows.Clear();
            foreach (var row in rows)
            {
                DiffRows.Add(row);
            }

            StatusMessage = $"Diff '{SelectedSnapshotA.SnapshotId}' -> '{SelectedSnapshotB.SnapshotId}': {DiffRows.Count} change(s) (IncludeNoise={IncludeNoise}).";
        }
        finally
        {
            IsBusy = false;
        }
    }
}

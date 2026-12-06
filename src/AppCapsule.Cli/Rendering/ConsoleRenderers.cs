using System.Globalization;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Windows.Learn;
using AppCapsule.Windows.Scheduling;
using Spectre.Console;

namespace AppCapsule.Cli.Rendering;

internal readonly record struct SnapshotEntryKey(string AdapterId, string ItemId, string LogicalPath);

internal sealed class SnapshotEntryKeyComparer : IEqualityComparer<SnapshotEntryKey>
{
    public static readonly SnapshotEntryKeyComparer Instance = new();

    public bool Equals(SnapshotEntryKey x, SnapshotEntryKey y) =>
        string.Equals(x.AdapterId, y.AdapterId, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(x.ItemId, y.ItemId, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(x.LogicalPath, y.LogicalPath, StringComparison.OrdinalIgnoreCase);

    public int GetHashCode(SnapshotEntryKey obj) => HashCode.Combine(
        StringComparer.OrdinalIgnoreCase.GetHashCode(obj.AdapterId),
        StringComparer.OrdinalIgnoreCase.GetHashCode(obj.ItemId),
        StringComparer.OrdinalIgnoreCase.GetHashCode(obj.LogicalPath));
}

internal enum DiffEntryStatus
{
    Unchanged,
    Modified,
    Added,
    Removed
}

internal sealed record DiffEntryReport(
    string AdapterId,
    string ItemId,
    string LogicalPath,
    DiffEntryStatus Status,
    SemanticFormat Format,
    IReadOnlyList<DiffChange> StructuredChanges,
    IReadOnlyList<string> UnifiedLines,
    string? Note = null);

public sealed record DriftEntryJson
{
    public string AdapterId { get; init; } = string.Empty;
    public string ItemId { get; init; } = string.Empty;
    public string LogicalPath { get; init; } = string.Empty;
    public string EntryKind { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string? BaselineNormalizedSha256 { get; init; }
    public string? LiveNormalizedSha256 { get; init; }
}

public sealed record DriftReportJson
{
    public string BaselineSnapshotId { get; init; } = string.Empty;
    public string BaselineLabel { get; init; } = string.Empty;
    public DateTimeOffset BaselineCreatedUtc { get; init; }
    public string? ProfileName { get; init; }
    public DateTimeOffset EvaluatedUtc { get; init; }
    public bool HasDrift { get; init; }
    public int TotalChecked { get; init; }
    public int MatchedCount { get; init; }
    public int ModifiedCount { get; init; }
    public int MissingOnTargetCount { get; init; }
    public int AddedOnTargetCount { get; init; }
    public int DriftedCount { get; init; }
    public IReadOnlyList<DriftEntryJson> Entries { get; init; } = [];
}

/// <summary>
/// Spectre.Console table and summary renderers for all <c>capsule.exe</c> commands.
/// </summary>
internal static class ConsoleRenderers
{
    public static void RenderError(IAnsiConsole errorConsole, string message)
    {
        errorConsole.MarkupLine($"[red]Error:[/] {Markup.Escape(message)}");
    }

    public static void RenderErrorList(IAnsiConsole errorConsole, string heading, IEnumerable<string> errors)
    {
        errorConsole.MarkupLine($"[red]{Markup.Escape(heading)}[/]");
        foreach (var err in errors)
        {
            errorConsole.MarkupLine($"  [red]-[/] {Markup.Escape(err)}");
        }
    }

    public static void RenderNote(IAnsiConsole console, string message)
    {
        console.MarkupLine($"[yellow]Note:[/] {Markup.Escape(message)}");
    }

    public static void RenderScanResults(
        IAnsiConsole console,
        IReadOnlyList<AdapterScanResult> results,
        IReadOnlyDictionary<string, IReadOnlyList<string>> runningProcessesByAdapter,
        IReadOnlyList<RestoreTargetLockInfo> detectedLocks)
    {
        if (results.Count == 0)
        {
            console.MarkupLine("[yellow]No adapters matched the current selection.[/]");
            return;
        }

        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Adapter");
        table.AddColumn("Name");
        table.AddColumn("Category");
        table.AddColumn("Support");
        table.AddColumn("Status");
        table.AddColumn("Channel");
        table.AddColumn("Version");
        table.AddColumn("Elevation");
        table.AddColumn("Active Processes / Locks");

        var lockCountsByPath = detectedLocks
            .GroupBy(static l => l.LockedPath, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(static g => g.Key, static g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var detectedCount = 0;
        foreach (var item in results)
        {
            if (item.Status is ChannelResolutionStatus.Detected or ChannelResolutionStatus.NoChannelsDefined)
            {
                detectedCount++;
            }

            var statusMarkup = item.Status switch
            {
                ChannelResolutionStatus.Detected => "[green]Detected[/]",
                ChannelResolutionStatus.NoChannelsDefined => "[green]System[/]",
                ChannelResolutionStatus.SkippedNotInstalled => "[grey]Not Installed[/]",
                _ => $"[yellow]{Markup.Escape(item.Status.ToString())}[/]"
            };

            var processList = runningProcessesByAdapter.TryGetValue(item.AdapterId, out var procs) && procs.Count > 0
                ? string.Join(", ", procs)
                : "-";

            if (!string.IsNullOrWhiteSpace(item.ChannelRoot) &&
                lockCountsByPath.TryGetValue(item.ChannelRoot, out var rootLocks) &&
                rootLocks.Count > 0)
            {
                var lockSummary = string.Join(", ", rootLocks.Select(static l => $"{l.ProcessName}({l.Pid})"));
                processList = processList == "-" ? lockSummary : $"{processList}; {lockSummary}";
            }

            table.AddRow(
                Markup.Escape(item.AdapterId),
                Markup.Escape(item.AdapterName),
                Markup.Escape(item.Category.ToString()),
                Markup.Escape(item.SupportLevel.ToString()),
                statusMarkup,
                Markup.Escape(item.Channel ?? "-"),
                Markup.Escape(item.DetectedVersion ?? "-"),
                item.RequiresElevation ? "[yellow]Admin[/]" : "User",
                Markup.Escape(processList));
        }

        console.Write(table);
        console.MarkupLine(
            $"Scan complete: [bold]{detectedCount}[/] active of [bold]{results.Count}[/] adapter(s).");

        if (detectedLocks.Count > 0)
        {
            RenderLocksTable(console, detectedLocks);
        }
    }

    public static void RenderCaptureSummary(IAnsiConsole console, SnapshotBundle bundle, string? profileName)
    {
        var snap = bundle.Snapshot;
        var entriesByAdapter = bundle.Entries
            .GroupBy(static e => e.AdapterId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(static g => g.Key, static g => g.Count(), StringComparer.OrdinalIgnoreCase);

        console.MarkupLine(
            $"[green]Captured snapshot[/] [bold]{Markup.Escape(snap.SnapshotId)}[/] " +
            $"(Kind: {Markup.Escape(FormatSnapshotKind(snap.Kind))}, " +
            $"Pinned: {(snap.Pinned ? "[yellow]Yes[/]" : "No")}, " +
            $"Label: {Markup.Escape(string.IsNullOrEmpty(snap.Label) ? "-" : snap.Label)}" +
            $"{(string.IsNullOrWhiteSpace(profileName) ? string.Empty : $", Profile: {Markup.Escape(profileName)}")})");

        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Adapter");
        table.AddColumn("Status");
        table.AddColumn("Channel");
        table.AddColumn("Version");
        table.AddColumn("Entries");
        table.AddColumn("Warnings");

        var allWarnings = new List<string>();
        var allChecklist = new List<string>();

        foreach (var adapter in bundle.Adapters)
        {
            var entryCount = entriesByAdapter.GetValueOrDefault(adapter.AdapterId);
            var statusMarkup = adapter.Status switch
            {
                AdapterCaptureStatus.Captured => "[green]Captured[/]",
                AdapterCaptureStatus.Partial => "[yellow]Partial[/]",
                AdapterCaptureStatus.SkippedNotInstalled => "[grey]Skipped (Not Installed)[/]",
                AdapterCaptureStatus.SkippedOffline => "[grey]Skipped (Offline)[/]",
                AdapterCaptureStatus.Failed => "[red]Failed[/]",
                _ => Markup.Escape(adapter.Status.ToString())
            };

            table.AddRow(
                Markup.Escape(adapter.AdapterId),
                statusMarkup,
                Markup.Escape(adapter.Channel),
                Markup.Escape(adapter.AppVersion ?? "-"),
                entryCount.ToString(CultureInfo.InvariantCulture),
                adapter.Warnings.Count.ToString(CultureInfo.InvariantCulture));

            foreach (var warning in adapter.Warnings)
            {
                allWarnings.Add($"[{adapter.AdapterId}] {warning}");
            }

            foreach (var note in adapter.Checklist)
            {
                if (!allChecklist.Contains(note, StringComparer.Ordinal))
                {
                    allChecklist.Add(note);
                }
            }
        }

        console.Write(table);

        var savedBytes = Math.Max(0L, snap.TotalRawBytes - snap.TotalStoredBytes);
        var savedPct = snap.TotalRawBytes > 0
            ? (double)savedBytes / snap.TotalRawBytes * 100.0
            : 0.0;

        console.MarkupLine(
            $"Entries: [bold]{bundle.Entries.Count}[/] | " +
            $"Raw: [bold]{Markup.Escape(FormatByteCount(snap.TotalRawBytes))}[/] | " +
            $"Stored: [bold]{Markup.Escape(FormatByteCount(snap.TotalStoredBytes))}[/] | " +
            $"Saved: [green]{Markup.Escape(FormatByteCount(savedBytes))} ({savedPct.ToString("F1", CultureInfo.InvariantCulture)}%)[/]");

        RenderBulletSection(console, "Warnings", allWarnings, "yellow");
        RenderBulletSection(console, "Post-Restore Checklist", allChecklist, "cyan");
    }

    public static void RenderSnapshots(
        IAnsiConsole console,
        IReadOnlyList<SnapshotRecord> snapshots,
        string? profileName)
    {
        if (snapshots.Count == 0)
        {
            var suffix = string.IsNullOrWhiteSpace(profileName) ? string.Empty : $" for profile '{profileName}'";
            console.MarkupLine($"[yellow]No snapshots found{Markup.Escape(suffix)}.[/]");
            return;
        }

        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Snapshot ID");
        table.AddColumn("Kind");
        table.AddColumn("Pinned");
        table.AddColumn("Label");
        table.AddColumn("Raw Size");
        table.AddColumn("Stored Size");
        table.AddColumn("Created (UTC)");

        foreach (var snap in snapshots)
        {
            table.AddRow(
                Markup.Escape(snap.SnapshotId),
                Markup.Escape(FormatSnapshotKind(snap.Kind)),
                snap.Pinned ? "[yellow]Pinned[/]" : "No",
                Markup.Escape(string.IsNullOrEmpty(snap.Label) ? "-" : snap.Label),
                Markup.Escape(FormatByteCount(snap.TotalRawBytes)),
                Markup.Escape(FormatByteCount(snap.TotalStoredBytes)),
                Markup.Escape(snap.CreatedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture)));
        }

        console.Write(table);
        console.MarkupLine($"Total snapshots: [bold]{snapshots.Count}[/]");
    }

    public static void RenderDiffReport(
        IAnsiConsole console,
        string leftLabel,
        string rightLabel,
        IReadOnlyList<DiffEntryReport> entries)
    {
        console.MarkupLine($"Diff: [bold]{Markup.Escape(leftLabel)}[/] -> [bold]{Markup.Escape(rightLabel)}[/]");

        var changed = entries.Where(static e => e.Status != DiffEntryStatus.Unchanged).ToList();
        var unchangedCount = entries.Count - changed.Count;

        if (changed.Count == 0)
        {
            console.MarkupLine(
                $"[green]No semantic differences detected[/] ({unchangedCount} unchanged entry/entries).");
            return;
        }

        var summaryTable = new Table().Border(TableBorder.Rounded);
        summaryTable.AddColumn("Adapter");
        summaryTable.AddColumn("Item");
        summaryTable.AddColumn("Logical Path");
        summaryTable.AddColumn("Status");
        summaryTable.AddColumn("Details");

        foreach (var entry in changed)
        {
            var statusMarkup = entry.Status switch
            {
                DiffEntryStatus.Modified => "[yellow]Modified[/]",
                DiffEntryStatus.Added => "[green]Added[/]",
                DiffEntryStatus.Removed => "[red]Removed[/]",
                _ => Markup.Escape(entry.Status.ToString())
            };

            var details = entry.Note
                ?? (entry.StructuredChanges.Count > 0
                    ? $"{entry.StructuredChanges.Count} change(s)"
                    : entry.UnifiedLines.Count > 0
                        ? $"{entry.UnifiedLines.Count} diff line(s)"
                        : entry.Status.ToString());

            summaryTable.AddRow(
                Markup.Escape(entry.AdapterId),
                Markup.Escape(entry.ItemId),
                Markup.Escape(entry.LogicalPath),
                statusMarkup,
                Markup.Escape(details));
        }

        console.Write(summaryTable);

        foreach (var entry in changed)
        {
            if (entry.StructuredChanges.Count > 0)
            {
                console.MarkupLine(
                    $"[bold]{Markup.Escape(entry.AdapterId)}/{Markup.Escape(entry.ItemId)}[/] ({Markup.Escape(entry.LogicalPath)}):");

                var changeTable = new Table().Border(TableBorder.Simple);
                changeTable.AddColumn("Kind");
                changeTable.AddColumn("Path");
                changeTable.AddColumn("Old");
                changeTable.AddColumn("New");

                foreach (var change in entry.StructuredChanges)
                {
                    var kindMarkup = change.Kind switch
                    {
                        DiffChangeKind.Added => "[green]Added[/]",
                        DiffChangeKind.Removed => "[red]Removed[/]",
                        DiffChangeKind.Modified => "[yellow]Modified[/]",
                        _ => Markup.Escape(change.Kind.ToString())
                    };

                    changeTable.AddRow(
                        kindMarkup,
                        Markup.Escape(change.Path),
                        Markup.Escape(change.OldValue ?? "-"),
                        Markup.Escape(change.NewValue ?? "-"));
                }

                console.Write(changeTable);
            }
            else if (entry.UnifiedLines.Count > 0)
            {
                console.MarkupLine(
                    $"[bold]{Markup.Escape(entry.AdapterId)}/{Markup.Escape(entry.ItemId)}[/] ({Markup.Escape(entry.LogicalPath)}):");

                foreach (var line in entry.UnifiedLines)
                {
                    if (line.StartsWith('+') && !line.StartsWith("+++", StringComparison.Ordinal))
                    {
                        console.MarkupLine($"[green]{Markup.Escape(line)}[/]");
                    }
                    else if (line.StartsWith('-') && !line.StartsWith("---", StringComparison.Ordinal))
                    {
                        console.MarkupLine($"[red]{Markup.Escape(line)}[/]");
                    }
                    else
                    {
                        console.MarkupLine(Markup.Escape(line));
                    }
                }
            }
        }

        console.MarkupLine(
            $"Summary: [yellow]{changed.Count(static e => e.Status == DiffEntryStatus.Modified)} modified[/], " +
            $"[green]{changed.Count(static e => e.Status == DiffEntryStatus.Added)} added[/], " +
            $"[red]{changed.Count(static e => e.Status == DiffEntryStatus.Removed)} removed[/], " +
            $"{unchangedCount} unchanged.");
    }

    public static void RenderRestorePreview(IAnsiConsole console, RestorePlan plan, bool compactForApply = false)
    {
        console.MarkupLine($"Restore Preview for snapshot [bold]{Markup.Escape(plan.SourceSnapshotId)}[/]");

        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Adapter");
        table.AddColumn("Status");
        table.AddColumn("Channels");
        table.AddColumn("Ops");
        table.AddColumn("Elevation");

        foreach (var adapter in plan.Adapters)
        {
            var statusMarkup = adapter.Status switch
            {
                PlannedAdapterStatus.Ready => "[green]Ready[/]",
                PlannedAdapterStatus.SkippedNotInstalled => "[grey]Skipped (Not Installed)[/]",
                PlannedAdapterStatus.RequiresPackageInstall => "[yellow]Requires Package Install[/]",
                PlannedAdapterStatus.SkippedElevated => "[yellow]Skipped (Elevated)[/]",
                PlannedAdapterStatus.SkippedNotInSnapshot => "[grey]Skipped (Not in Snapshot)[/]",
                PlannedAdapterStatus.SkippedRescueOnly => "[grey]Skipped (Rescue Only)[/]",
                PlannedAdapterStatus.MissingManifest => "[yellow]Missing Manifest[/]",
                PlannedAdapterStatus.BlockedCompatibility => "[red]Blocked (Compatibility)[/]",
                _ => Markup.Escape(adapter.Status.ToString())
            };

            var channelFlow = $"{adapter.SourceChannel ?? "-"} -> {adapter.TargetChannel ?? "-"}";
            var elevationText = adapter.RequiresElevation
                ? (adapter.Status == PlannedAdapterStatus.SkippedElevated ? "[grey]Skipped[/]" : "[yellow]Admin Required[/]")
                : "User";

            table.AddRow(
                Markup.Escape(adapter.AdapterId),
                statusMarkup,
                Markup.Escape(channelFlow),
                adapter.Operations.Count.ToString(CultureInfo.InvariantCulture),
                elevationText);
        }

        console.Write(table);
        console.MarkupLine(
            $"Planned operations: [bold]{plan.Operations.Count}[/] " +
            $"(Files: {plan.FileWrites.Count}, Registry: {plan.RegistryOperations.Count}, SQLite: {plan.SqliteUpserts.Count})");

        if (plan.EffectiveVolumeRoots.Count > 0)
        {
            var mapped = plan.EffectiveVolumeRoots
                .Select(static kv => $"{kv.Key} -> {kv.Value}")
                .ToList();
            RenderBulletSection(console, "Volume Mappings", mapped, "cyan");
        }

        if (plan.UnresolvedVolumeAliases.Count > 0)
        {
            RenderBulletSection(
                console,
                "Unresolved Volume Aliases (use --map-volume K=V)",
                plan.UnresolvedVolumeAliases,
                "red");
        }

        if (plan.CompatibilityIssues.Count > 0)
        {
            var issueLines = plan.CompatibilityIssues
                .Select(static i => $"[{i.Severity}] {i.AdapterId}: {i.Message}")
                .ToList();
            RenderBulletSection(console, "Compatibility Checks", issueLines, "yellow");
        }

        if (!compactForApply && plan.DetectedLocks.Count > 0)
        {
            RenderLocksTable(console, plan.DetectedLocks);
        }

        RenderBulletSection(console, "Missing Referenced Paths", plan.MissingReferencedPaths, "yellow");
        RenderBulletSection(console, "Recommended Commands", plan.RecommendedCommands, "cyan");
        RenderBulletSection(console, "Validation Errors", plan.ValidationErrors, "red");
        if (!compactForApply)
        {
            RenderBulletSection(console, "Warnings", plan.Warnings, "yellow");
            RenderBulletSection(console, "Post-Restore Checklist", plan.Checklist, "cyan");
        }
    }

    public static void RenderRestoreExecutionResult(
        IAnsiConsole console,
        IAnsiConsole errorConsole,
        RestoreExecutionResult result)
    {
        if (result.Status == RestoreExecutionStatus.Committed)
        {
            console.MarkupLine(
                $"[green]Restore committed[/] (TX: [bold]{Markup.Escape(result.TxId ?? "-")}[/], " +
                $"Pre-Restore Undo: [bold]{Markup.Escape(result.PreRestoreUndoSnapshotId ?? "-")}[/])");
            console.MarkupLine(
                $"Applied operations: Files={result.AppliedFileCount}, Registry={result.AppliedRegistryCount}, SQLite={result.AppliedSqliteCount}");
            RenderBulletSection(console, "Warnings", result.Warnings, "yellow");
            RenderBulletSection(console, "Post-Restore Checklist", result.Checklist, "cyan");
            return;
        }

        if (result.Status == RestoreExecutionStatus.BlockedByLocks)
        {
            RenderError(errorConsole, "Restore blocked by active file locks. Close the locking applications or pass --close-apps.");
            if (result.BlockingLocks.Count > 0)
            {
                RenderLocksTable(errorConsole, result.BlockingLocks);
            }

            return;
        }

        var heading = result.Status switch
        {
            RestoreExecutionStatus.ValidationFailed => "Restore validation failed:",
            RestoreExecutionStatus.RolledBack => $"Restore failed and was automatically rolled back (TX: {result.TxId ?? "-"}):",
            RestoreExecutionStatus.RollbackFailed => $"Restore failed and automatic rollback encountered errors (TX: {result.TxId ?? "-"}):",
            _ => $"Restore finished with status {result.Status}:"
        };

        RenderErrorList(errorConsole, heading, result.Errors);
    }

    public static void RenderUndoResult(
        IAnsiConsole console,
        IAnsiConsole errorConsole,
        RestoreExecutionResult result)
    {
        if (result.Status == RestoreExecutionStatus.RolledBack)
        {
            console.MarkupLine(
                $"[green]Rollback complete[/] (TX: [bold]{Markup.Escape(result.TxId ?? "-")}[/], " +
                $"Undo Snapshot: [bold]{Markup.Escape(result.PreRestoreUndoSnapshotId ?? "-")}[/])");
            RenderBulletSection(console, "Warnings", result.Warnings, "yellow");
            return;
        }

        var heading = result.Status == RestoreExecutionStatus.NothingToRollback
            ? "Nothing to roll back:"
            : $"Rollback failed ({result.Status}):";
        RenderErrorList(errorConsole, heading, result.Errors);
    }

    public static void RenderDriftReport(IAnsiConsole console, DriftReportJson report)
    {
        console.MarkupLine(
            $"Drift check against baseline [bold]{Markup.Escape(report.BaselineSnapshotId)}[/] " +
            $"(Label: {Markup.Escape(string.IsNullOrEmpty(report.BaselineLabel) ? "-" : report.BaselineLabel)})");

        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Adapter");
        table.AddColumn("Item");
        table.AddColumn("Logical Path");
        table.AddColumn("Kind");
        table.AddColumn("Status");

        foreach (var entry in report.Entries)
        {
            var statusMarkup = entry.Status switch
            {
                "Matched" => "[green]Matched[/]",
                "Modified" => "[yellow]Modified[/]",
                "MissingOnTarget" => "[red]MissingOnTarget[/]",
                "AddedOnTarget" => "[cyan]AddedOnTarget[/]",
                _ => Markup.Escape(entry.Status)
            };

            table.AddRow(
                Markup.Escape(entry.AdapterId),
                Markup.Escape(entry.ItemId),
                Markup.Escape(entry.LogicalPath),
                Markup.Escape(entry.EntryKind),
                statusMarkup);
        }

        console.Write(table);
        console.MarkupLine(
            $"Checked: [bold]{report.TotalChecked}[/] | " +
            $"Matched: [green]{report.MatchedCount}[/] | " +
            $"Modified: [yellow]{report.ModifiedCount}[/] | " +
            $"Missing: [red]{report.MissingOnTargetCount}[/] | " +
            $"Added: [cyan]{report.AddedOnTargetCount}[/] | " +
            $"Drifted total: [bold]{report.DriftedCount}[/]");
    }

    public static void RenderCapsuleExportResult(IAnsiConsole console, CapsuleExportResult result)
    {
        var securityLabel = result.IsEncrypted
            ? $"[green]Encrypted ({Markup.Escape(result.CipherSuite?.ToString() ?? "APPCAP01")})[/]"
            : "Unencrypted (ZIP)";

        console.MarkupLine(
            $"[green]Exported .capsule[/] [bold]{Markup.Escape(result.OutputPath)}[/] " +
            $"(Snapshot: {Markup.Escape(result.SnapshotId)}, Mode: {securityLabel})");
        console.MarkupLine(
            $"Entries: [bold]{result.EntryCount}[/] | " +
            $"Private Keys: [bold]{result.IncludedPrivateKeyCount}[/] | " +
            $"Archive Size: [bold]{Markup.Escape(FormatByteCount(result.ArchiveSizeBytes))}[/] | " +
            $"winget: {(result.HasWingetConfig ? "Yes" : "No")} | dev-tools: {(result.HasDevToolsInventory ? "Yes" : "No")}");
    }

    public static void RenderGitDirExportResult(IAnsiConsole console, GitDirExportResult result)
    {
        console.MarkupLine(
            $"[green]Exported git-dir[/] [bold]{Markup.Escape(result.OutputDirectory)}[/] " +
            $"(Snapshot: {Markup.Escape(result.SnapshotId)})");
        console.MarkupLine(
            $"Entries: [bold]{result.ExportedEntryCount}[/] | Files Written: [bold]{result.ExportedRelativePaths.Count}[/] | " +
            $"winget: {(result.HasWingetConfig ? "Yes" : "No")} | dev-tools: {(result.HasDevToolsInventory ? "Yes" : "No")}");

        if (result.SkippedRescueAdapterIds.Count > 0)
        {
            RenderBulletSection(console, "Excluded Rescue-Only Adapters", result.SkippedRescueAdapterIds, "yellow");
        }

        if (result.UnresolvedVolumeTokens.Count > 0)
        {
            RenderBulletSection(console, "Referenced Volume Tokens", result.UnresolvedVolumeTokens, "cyan");
        }
    }

    public static void RenderGcResult(IAnsiConsole console, VaultGcResult result)
    {
        var prefix = result.WasDryRun ? "[yellow]GC Dry-Run Preview[/]" : "[green]GC Complete[/]";
        console.MarkupLine(prefix);
        console.MarkupLine(
            $"Retained snapshots: [bold]{result.RetainedSnapshotIds.Count}[/] | " +
            $"Pruned snapshots: [bold]{result.PrunedSnapshotIds.Count}[/] | " +
            $"Orphaned blobs: [bold]{result.OrphanedBlobSha256s.Count}[/] | " +
            $"Unindexed blob files: [bold]{result.SweptUnindexedBlobFiles.Count}[/] | " +
            $"Reclaimed: [green]{Markup.Escape(FormatByteCount(result.ReclaimedCompressedBytes))}[/]");

        RenderBulletSection(console, "Pruned Snapshot IDs", result.PrunedSnapshotIds, "yellow");
    }

    public static void RenderRescueReportOutput(IAnsiConsole console, RescueReportOutput output)
    {
        console.MarkupLine($"[green]Rescue report written:[/]");
        console.MarkupLine($"  HTML: [bold]{Markup.Escape(output.HtmlPath)}[/]");
        console.MarkupLine($"  JSON: [bold]{Markup.Escape(output.JsonPath)}[/]");

        if (output.Report.UnresolvedForeignVolumes.Count > 0)
        {
            RenderBulletSection(console, "Unresolved Foreign Volumes", output.Report.UnresolvedForeignVolumes, "yellow");
        }

        if (output.Report.PostRestoreReauthChecklist.Count > 0)
        {
            RenderBulletSection(console, "Rescue Re-Auth Checklist", output.Report.PostRestoreReauthChecklist, "cyan");
        }
    }

    public static void RenderLearnSummary(IAnsiConsole console, WindowsLearnOutcome outcome, LearnRecordingMode mode)
    {
        var draft = outcome.Draft;
        var modeText = mode == LearnRecordingMode.ElevatedKernelEtw ? "Elevated Kernel ETW" : "Standard FSW + HKCU Diff";
        console.MarkupLine(
            $"[green]Learn session complete[/] ([bold]{Markup.Escape(modeText)}[/]): " +
            $"recorded [bold]{outcome.RecordedEvents.Count}[/] event(s), filtered [grey]{draft.FilteredNoiseCount}[/] noise event(s).");

        if (draft.RankedCandidates.Count > 0)
        {
            var table = new Table().Border(TableBorder.Rounded);
            table.AddColumn("Score");
            table.AddColumn("Kind");
            table.AddColumn("Candidate Path");
            table.AddColumn("Touches");
            table.AddColumn("Signals");

            foreach (var candidate in draft.RankedCandidates)
            {
                table.AddRow(
                    candidate.Score.ToString(CultureInfo.InvariantCulture),
                    candidate.IsRegistry ? "Registry" : "Files",
                    Markup.Escape(candidate.CanonicalPath),
                    candidate.TouchCount.ToString(CultureInfo.InvariantCulture),
                    Markup.Escape(string.Join(", ", candidate.Reasons)));
            }

            console.Write(table);
        }

        RenderBulletSection(console, "Auto-Excluded Secret Files", draft.AutoExcludedFiles, "yellow");
        RenderBulletSection(console, "Auto-Excluded Secret Keys", draft.AutoExcludedKeys, "yellow");

        if (draft.Validation.IsValid)
        {
            console.MarkupLine($"[green]Draft YAML validated and written to:[/] [bold]{Markup.Escape(outcome.OutputPath)}[/]");
        }
        else
        {
            RenderErrorList(console, $"Draft validation failed ({outcome.OutputPath}):", draft.Validation.Errors);
        }
    }

    public static void RenderSandboxReport(
        IAnsiConsole console,
        IAnsiConsole errorConsole,
        SandboxReport report)
    {
        var heading = report.Passed
            ? "[green]Windows Sandbox Verification PASSED[/]"
            : "[red]Windows Sandbox Verification FAILED[/]";
        console.MarkupLine(heading);

        var summary = new Table().Border(TableBorder.Rounded);
        summary.AddColumn("Metric");
        summary.AddColumn("Value");
        summary.AddRow("Adapters Verified", report.AdaptersVerified.Count.ToString(CultureInfo.InvariantCulture));
        summary.AddRow("Skipped (MSIX Uninstalled)", report.AdaptersSkippedMsix.Count.ToString(CultureInfo.InvariantCulture));
        summary.AddRow("Undo Verified", report.UndoVerified ? "[green]Yes[/]" : "[red]No[/]");
        summary.AddRow("Duration", $"{report.DurationMs.ToString("N0", CultureInfo.InvariantCulture)} ms");
        summary.AddRow("Failures", report.Failures.Count.ToString(CultureInfo.InvariantCulture));
        console.Write(summary);

        if (report.AdaptersSkippedMsix.Count > 0)
        {
            RenderBulletSection(console, "Skipped MSIX Adapters", report.AdaptersSkippedMsix, "yellow");
        }

        if (report.Failures.Count > 0)
        {
            errorConsole.MarkupLine("[red]Sandbox Verification Failures:[/]");
            foreach (var failure in report.Failures)
            {
                errorConsole.MarkupLine(
                    $"  [red]-[/] [[{Markup.Escape(failure.AdapterId)}]] {Markup.Escape(failure.Target)}: {Markup.Escape(failure.Reason)}");
            }

            if (!string.IsNullOrWhiteSpace(report.LogExcerpt))
            {
                errorConsole.MarkupLine("[grey]Sandbox Log Excerpt:[/]");
                errorConsole.WriteLine(report.LogExcerpt.Trim());
            }
        }
    }

    public static void RenderScheduleResult(IAnsiConsole console, ScheduleResult result)
    {
        var headingColor = result.Succeeded ? "green" : "red";

        console.MarkupLine($"[{headingColor}]{Markup.Escape(result.Message)}[/]");

        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Property");
        table.AddColumn("Value");
        table.AddRow("Task Name", Markup.Escape(result.TaskName));
        table.AddRow("Mode", Markup.Escape(result.Mode.ToString()));
        table.AddRow("State", result.Enabled ? "[green]Enabled[/]" : "[yellow]Disabled[/]");
        if (result.Enabled)
        {
            table.AddRow("Interval", $"Every {result.IntervalHours.ToString(CultureInfo.InvariantCulture)} hour(s)");
            table.AddRow("Command", Markup.Escape(result.TaskRunCommand));
        }

        console.Write(table);
    }

    internal static string FormatByteCount(long bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes.ToString("N0", CultureInfo.InvariantCulture)} B";
        }

        string[] units = ["B", "KiB", "MiB", "GiB"];
        double value = bytes;
        var unitIdx = 0;
        while (value >= 1024 && unitIdx < units.Length - 1)
        {
            value /= 1024;
            unitIdx++;
        }

        return $"{bytes.ToString("N0", CultureInfo.InvariantCulture)} B ({value.ToString("F1", CultureInfo.InvariantCulture)} {units[unitIdx]})";
    }

    private static void RenderLocksTable(IAnsiConsole console, IReadOnlyList<RestoreTargetLockInfo> locks)
    {
        var table = new Table().Border(TableBorder.Simple);
        table.AddColumn("PID");
        table.AddColumn("Process");
        table.AddColumn("Application");
        table.AddColumn("Locked Path");

        foreach (var lockInfo in locks)
        {
            table.AddRow(
                lockInfo.Pid.ToString(CultureInfo.InvariantCulture),
                Markup.Escape(lockInfo.ProcessName),
                Markup.Escape(lockInfo.AppName),
                Markup.Escape(lockInfo.LockedPath));
        }

        console.Write(table);
    }

    private static void RenderBulletSection(
        IAnsiConsole console,
        string title,
        IReadOnlyList<string> items,
        string color)
    {
        if (items.Count == 0)
        {
            return;
        }

        console.MarkupLine($"[{color}]{Markup.Escape(title)}:[/]");
        foreach (var item in items)
        {
            console.MarkupLine($"  [{color}]-[/] {Markup.Escape(item)}");
        }
    }

    private static string FormatSnapshotKind(SnapshotKind kind) => kind switch
    {
        SnapshotKind.Manual => "manual",
        SnapshotKind.Scheduled => "scheduled",
        SnapshotKind.PreRestoreUndo => "pre_restore_undo",
        SnapshotKind.Rescue => "rescue",
        _ => kind.ToString().ToLowerInvariant()
    };
}

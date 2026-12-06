using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Vault;

namespace AppCapsule.Desktop.Services;

/// <summary>
/// Sidebar navigation destinations in the AppCapsule Fluent desktop shell (Spec §8.9).
/// </summary>
public enum DesktopNavSection
{
    Dashboard,
    Workstation,
    Snapshots,
    RestoreWizard,
    RescueLearn,
    Schedule
}

/// <summary>
/// Export format supported from the Desktop Snapshots view.
/// </summary>
public enum DesktopExportFormat
{
    Capsule,
    GitDir
}

/// <summary>
/// Windows Task Scheduler automation task kinds managed by the Schedule &amp; Automation view.
/// </summary>
public enum DesktopScheduleTaskKind
{
    DriftCheck,
    AutoSnapshot
}

public sealed record DesktopPlatformCapabilities(
    bool IsWindows,
    bool IsWindowsSandboxAvailable,
    bool IsElevated,
    bool SupportsTrayDriftMonitor,
    string PlatformSummary);

public sealed record ElevatedWorkerStatus(
    bool IsAvailable,
    bool IsConnected,
    string StatusMessage);

public sealed record DriftMonitorStatus(
    int MeaningfulChangeCount,
    DateTimeOffset? LastCheckedUtc,
    string SummaryText);

public sealed record DesktopDashboardSnapshot(
    string ActiveProfile,
    DateTimeOffset? LastSnapshotUtc,
    string? LastSnapshotId,
    int TotalSnapshots,
    long TotalRawBytes,
    long TotalStoredBytes,
    double DeduplicationRatioPercent,
    int DriftChangeCount,
    string DriftBadgeText);

public sealed record DesktopAdapterSummary(
    string Id,
    string Name,
    AdapterCategory Category,
    SupportLevel SupportLevel,
    string Channel,
    string VersionDisplay,
    bool RequiresElevation);

public sealed record DesktopDiffRow(
    string AdapterId,
    string LogicalPath,
    string ChangeKind,
    string Detail,
    bool IsNoise)
{
    public bool IsAdded => !IsNoise && string.Equals(ChangeKind, "Added", StringComparison.OrdinalIgnoreCase);
    public bool IsModified => !IsNoise && string.Equals(ChangeKind, "Modified", StringComparison.OrdinalIgnoreCase);
    public bool IsRemoved => !IsNoise && string.Equals(ChangeKind, "Removed", StringComparison.OrdinalIgnoreCase);
    public string BadgeText => IsNoise ? "NOISE" : ChangeKind.ToUpperInvariant();
}

public sealed record DesktopVolumeRemapRow(
    string Alias,
    string LastDriveLetter,
    string? ResolvedTargetPath);

public sealed record DesktopRestorePreview(
    string SnapshotId,
    bool RequiresElevation,
    IReadOnlyList<string> CompatibilityWarnings,
    IReadOnlyList<DesktopVolumeRemapRow> Volumes,
    IReadOnlyList<RestoreTargetLockInfo> LockingProcesses,
    int PlannedFileOperations,
    int PlannedRegistryOperations);

public sealed record DesktopOperationStatus(
    bool Succeeded,
    string Message);

public sealed record DesktopRescuePreview(
    string SourceRoot,
    string OriginalSystemDrive,
    IReadOnlyList<string> DiscoveredUsers,
    IReadOnlyList<string> RecoverableAdapterIds,
    string? AccessWarning);

public sealed record DesktopSnapshotExportRequest(
    string SnapshotId,
    DesktopExportFormat Format,
    string OutputPath,
    bool Encrypt = false,
    string? Passphrase = null);

public sealed record DesktopScheduleRequest(
    DesktopScheduleTaskKind Kind,
    bool Enable,
    int IntervalHours = 24,
    string? ProfileName = null);

public sealed record DesktopScheduleStatus(
    string TaskName,
    DesktopScheduleTaskKind Kind,
    bool IsEnabled,
    int IntervalHours,
    string? ProfileName,
    string StatusSummary);

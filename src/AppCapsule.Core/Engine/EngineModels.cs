using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using PathModels = AppCapsule.Core.Paths;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Thrown when a non-elevated restore plan targets elevated adapters or <c>HKLM</c> registry paths
/// without <c>skipElevated: true</c>.
/// </summary>
public sealed class ElevationRequiredException : Exception
{
    public ElevationRequiredException(IReadOnlyList<string> elevatedAdapterIds)
        : base(FormatMessage(elevatedAdapterIds))
    {
        ArgumentNullException.ThrowIfNull(elevatedAdapterIds);
        ElevatedAdapterIds = elevatedAdapterIds.ToArray().AsReadOnly();
    }

    public ElevationRequiredException(IReadOnlyList<string> elevatedAdapterIds, string message)
        : base(message)
    {
        ArgumentNullException.ThrowIfNull(elevatedAdapterIds);
        ElevatedAdapterIds = elevatedAdapterIds.ToArray().AsReadOnly();
    }

    public IReadOnlyList<string> ElevatedAdapterIds { get; }

    private static string FormatMessage(IReadOnlyList<string> elevatedAdapterIds)
    {
        ArgumentNullException.ThrowIfNull(elevatedAdapterIds);
        return elevatedAdapterIds.Count == 0
            ? "Administrator elevation is required to execute this restore."
            : $"Administrator elevation is required for adapter(s): {string.Join(", ", elevatedAdapterIds)}.";
    }
}

/// <summary>
/// Input parameters for <see cref="CaptureOrchestrator.CaptureAsync"/>.
/// </summary>
public sealed record CaptureRequest
{
    public required ICaptureSource Source { get; init; }
    public required IReadOnlyList<AdapterManifest> Adapters { get; init; }
    public SnapshotKind Kind { get; init; } = SnapshotKind.Manual;
    public string Label { get; init; } = string.Empty;
    public bool Pin { get; init; }
    public string? ProfileId { get; init; }
    public string? ParentSnapshotId { get; init; }
    public string? SourceRoot { get; init; }
    public IReadOnlyList<string>? AdapterFilter { get; init; }
    public bool IncludePrivateKeys { get; init; }
}

/// <summary>
/// In-memory captured payload and normalized digest produced by <see cref="CaptureOrchestrator.EvaluateLiveAsync"/>
/// without writing to the vault catalog or CAS blob store.
/// </summary>
public sealed record LiveCapturedEntry
{
    public string AdapterId { get; init; } = string.Empty;
    public string ItemId { get; init; } = string.Empty;
    public string LogicalPath { get; init; } = string.Empty;
    public EntryKind EntryKind { get; init; }
    public SemanticFormat SemanticFormat { get; init; }
    public string RawSha256 { get; init; } = string.Empty;
    public string NormalizedSha256 { get; init; } = string.Empty;
    public long RawSizeBytes { get; init; }
    public bool ContainsSecretsScrubbed { get; init; }
    public byte[] ContentBytes { get; init; } = [];
}

/// <summary>
/// Complete in-memory live evaluation preview returned by <see cref="CaptureOrchestrator.EvaluateLiveAsync"/>.
/// </summary>
public sealed record LiveCapturePreview
{
    public MachineRecord Machine { get; init; } = new();
    public IReadOnlyList<SnapshotAdapterRecord> Adapters { get; init; } = [];
    public IReadOnlyList<LiveCapturedEntry> Entries { get; init; } = [];
    public IReadOnlyList<VolumeAliasRecord> ReferencedVolumes { get; init; } = [];
}

/// <summary>
/// Channel detection summary for a single adapter evaluated against an <see cref="ICaptureSource"/>.
/// </summary>
public sealed record AdapterScanResult(
    string AdapterId,
    string AdapterName,
    AdapterCategory Category,
    SupportLevel SupportLevel,
    ChannelResolutionStatus Status,
    string? Channel,
    string? ChannelRoot,
    string? DetectedVersion,
    string? WingetId,
    bool RequiresElevation);

/// <summary>
/// Input parameters for <see cref="RestorePlanner.PlanAsync"/>.
/// </summary>
public sealed record RestorePlanRequest
{
    public required string SnapshotId { get; init; }
    public required ICaptureSource TargetSource { get; init; }
    public required IReadOnlyList<AdapterManifest> Adapters { get; init; }
    public IReadOnlyList<string>? AdapterFilter { get; init; }
    public bool PreseedMissing { get; init; }
    public bool SkipElevated { get; init; }
    public bool CloseApps { get; init; }
    public IReadOnlyDictionary<string, string>? VolumeOverrides { get; init; }
}

/// <summary>
/// Planning status for an adapter evaluated by <see cref="RestorePlanner"/>.
/// </summary>
public enum PlannedAdapterStatus
{
    Ready,
    SkippedNotInstalled,
    RequiresPackageInstall,
    SkippedElevated,
    SkippedNotInSnapshot,
    SkippedRescueOnly,
    MissingManifest,
    BlockedCompatibility
}

/// <summary>
/// Evaluated compatibility rule finding produced during restore planning.
/// </summary>
public sealed record CompatibilityIssue(
    string AdapterId,
    string RuleKind,
    string RuleValue,
    CompatibilitySeverity Severity,
    string Message);

/// <summary>
/// Mutating operation category inside a <see cref="RestorePlan"/>.
/// </summary>
public enum PlannedOperationKind
{
    FileWrite,
    RegistryApply,
    SqliteUpsert
}

/// <summary>
/// Ordered executable mutation planned for Phase 4 apply.
/// </summary>
public sealed record PlannedRestoreOperation
{
    public required string AdapterId { get; init; }
    public required string ItemId { get; init; }
    public required string LogicalPath { get; init; }
    public bool RequiresElevation { get; init; }
    public PlannedOperationKind Kind { get; init; }
    public StagedFileWrite? FileWrite { get; init; }
    public RegistryRestoreOperation? RegistryOperation { get; init; }
    public SqliteUpsertBatch? SqliteUpsert { get; init; }
}

/// <summary>
/// Per-adapter restore preview and staged operations produced by <see cref="RestorePlanner"/>.
/// </summary>
public sealed record PlannedAdapterRestore
{
    public string AdapterId { get; init; } = string.Empty;
    public string AdapterName { get; init; } = string.Empty;
    public PlannedAdapterStatus Status { get; init; }
    public string? SourceChannel { get; init; }
    public string? TargetChannel { get; init; }
    public bool RequiresElevation { get; init; }
    public bool IsPreseeded { get; init; }
    public string? WingetId { get; init; }
    public string? MsixPackageFamily { get; init; }
    public IReadOnlyList<string> ProcessesToClose { get; init; } = [];
    public IReadOnlyList<StagedFileWrite> FileWrites { get; init; } = [];
    public IReadOnlyList<RegistryRestoreOperation> RegistryOperations { get; init; } = [];
    public IReadOnlyList<SqliteUpsertBatch> SqliteUpserts { get; init; } = [];
    public IReadOnlyList<PlannedRestoreOperation> Operations { get; init; } = [];
    public IReadOnlyList<string> MissingReferencedPaths { get; init; } = [];
    public IReadOnlyList<string> RecommendedCommands { get; init; } = [];
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> Checklist { get; init; } = [];
}

/// <summary>
/// Dry-run preview and executable restore plan produced by <see cref="RestorePlanner.PlanAsync"/>.
/// </summary>
public sealed record RestorePlan
{
    public string SourceSnapshotId { get; init; } = string.Empty;
    public bool PreseedMissing { get; init; }
    public bool SkipElevated { get; init; }
    public bool CloseApps { get; init; }
    public IReadOnlyList<PlannedAdapterRestore> Adapters { get; init; } = [];
    public IReadOnlyList<PlannedRestoreOperation> Operations { get; init; } = [];
    public IReadOnlyList<StagedFileWrite> FileWrites { get; init; } = [];
    public IReadOnlyList<RegistryRestoreOperation> RegistryOperations { get; init; } = [];
    public IReadOnlyList<SqliteUpsertBatch> SqliteUpserts { get; init; } = [];
    public PathModels.VolumeRemapPlan VolumePlan { get; init; } = new(new Dictionary<string, string>(), []);
    public IReadOnlyDictionary<string, string> EffectiveVolumeRoots { get; init; } = new Dictionary<string, string>();
    public IReadOnlyList<string> UnresolvedVolumeAliases { get; init; } = [];
    public IReadOnlyList<string> ElevatedAdapterIds { get; init; } = [];
    public bool RequiresElevation => !SkipElevated && ElevatedAdapterIds.Count > 0;
    public IReadOnlyList<CompatibilityIssue> CompatibilityIssues { get; init; } = [];
    public IReadOnlyList<RestoreTargetLockInfo> DetectedLocks { get; init; } = [];
    public IReadOnlyList<string> SourceBlobSha256s { get; init; } = [];
    public IReadOnlyList<string> ValidationErrors { get; init; } = [];
    public IReadOnlyList<string> MissingReferencedPaths { get; init; } = [];
    public IReadOnlyList<string> RecommendedCommands { get; init; } = [];
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> Checklist { get; init; } = [];
}

/// <summary>
/// Outcome status of a restore or rollback execution.
/// </summary>
public enum RestoreExecutionStatus
{
    Committed,
    RolledBack,
    RollbackFailed,
    BlockedByLocks,
    ValidationFailed,
    NothingToRollback
}

/// <summary>
/// Execution summary returned by <see cref="RestoreTransactionCoordinator.ExecuteAsync"/> and
/// <see cref="RestoreTransactionCoordinator.RollbackAsync"/>.
/// </summary>
public sealed record RestoreExecutionResult
{
    public bool Succeeded { get; init; }
    public RestoreExecutionStatus Status { get; init; }
    public string? TxId { get; init; }
    public string? PreRestoreUndoSnapshotId { get; init; }
    public int AppliedFileCount { get; init; }
    public int AppliedRegistryCount { get; init; }
    public int AppliedSqliteCount { get; init; }
    public IReadOnlyList<RestoreTargetLockInfo> BlockingLocks { get; init; } = [];
    public IReadOnlyList<string> Errors { get; init; } = [];
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> Checklist { get; init; } = [];
}

internal static class EngineSupport
{
    internal static IReadOnlyDictionary<PrimitiveType, IAdapterPrimitive> BuildPrimitiveMap(
        IReadOnlyDictionary<PrimitiveType, IAdapterPrimitive>? overrides)
    {
        var map = new Dictionary<PrimitiveType, IAdapterPrimitive>
        {
            [PrimitiveType.FileGlob] = new FileGlobPrimitive(),
            [PrimitiveType.JsonSubset] = new JsonSubsetPrimitive(),
            [PrimitiveType.IniSection] = new IniSectionPrimitive(),
            [PrimitiveType.XmlXPath] = new XmlXPathPrimitive(),
            [PrimitiveType.RegistrySubtree] = new RegistrySubtreePrimitive(),
            [PrimitiveType.SqliteKv] = new SqliteKvPrimitive(),
            [PrimitiveType.CliInventory] = new CliInventoryPrimitive(),
            [PrimitiveType.PathRewrite] = new PathRewritePrimitive()
        };

        if (overrides is not null)
        {
            foreach (var (type, primitive) in overrides)
            {
                ArgumentNullException.ThrowIfNull(primitive);
                map[type] = primitive;
            }
        }

        return map;
    }

    internal static void AddUniqueStrings(List<string> target, IEnumerable<string> additions, StringComparer comparer)
    {
        foreach (var item in additions)
        {
            if (!string.IsNullOrWhiteSpace(item) && !target.Contains(item, comparer))
            {
                target.Add(item);
            }
        }
    }

    internal static HashSet<string>? BuildFilterSet(IReadOnlyList<string>? adapterFilter)
    {
        if (adapterFilter is null || adapterFilter.Count == 0)
        {
            return null;
        }

        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in adapterFilter)
        {
            if (!string.IsNullOrWhiteSpace(id))
            {
                set.Add(id.Trim());
            }
        }

        return set.Count == 0 ? null : set;
    }

    internal static string FormatRegistryLogicalPath(RegistryRoot root, string subKeyPath)
    {
        var prefix = root switch
        {
            RegistryRoot.Hkcu => "HKCU",
            RegistryRoot.Hklm => "HKLM",
            _ => throw new ArgumentOutOfRangeException(nameof(root), root, "Unsupported registry root.")
        };

        var cleanSubKey = subKeyPath.Replace('\\', '/').Trim('/');
        return string.IsNullOrEmpty(cleanSubKey) ? prefix : $"{prefix}/{cleanSubKey}";
    }

    internal static string GenerateSortableId() =>
        $"{DateTimeOffset.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid().ToString("N")[..8]}";

    internal static bool ItemTargetsHklmRegistry(AdapterItem item) =>
        item.Type == PrimitiveType.RegistrySubtree &&
        TargetsHklmRegistryRoot(item.RegistryKey ?? item.Path);

    internal static bool TargetsHklmRegistryRoot(string? rawKeyOrPath)
    {
        if (string.IsNullOrWhiteSpace(rawKeyOrPath))
        {
            return false;
        }

        var normalized = rawKeyOrPath.Trim().Replace('/', '\\').TrimStart('\\');
        var slashIdx = normalized.IndexOf('\\');
        var rootSegment = slashIdx >= 0 ? normalized[..slashIdx] : normalized;
        return rootSegment.Equals("HKLM", StringComparison.OrdinalIgnoreCase) ||
               rootSegment.Equals("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase);
    }
}

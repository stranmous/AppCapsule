using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;

namespace AppCapsule.Core.Learn;

/// <summary>
/// Recording backend that produced a set of <see cref="LearnRecordedEvent"/> entries (Spec §8.6).
/// </summary>
public enum LearnRecordingMode
{
    /// <summary>
    /// Non-elevated <c>FileSystemWatcher</c> + <c>HKCU\Software</c> before/after diff.
    /// </summary>
    StandardFileSystemWatcher,

    /// <summary>
    /// Elevated Kernel ETW (<c>FileIO</c> + <c>Registry</c>) filtered to the target PID tree.
    /// </summary>
    ElevatedKernelEtw
}

/// <summary>
/// Kind of filesystem or registry mutation observed during a <c>capsule learn</c> session.
/// </summary>
public enum LearnEventKind
{
    FileWrite,
    FileRename,
    FileDelete,
    RegistryValueSet,
    RegistryKeyCreate,
    RegistryDelete
}

/// <summary>
/// Single filesystem or registry mutation recorded by a Windows watcher or ETW backend.
/// </summary>
public sealed record LearnRecordedEvent
{
    public required LearnEventKind Kind { get; init; }
    public required string Path { get; init; }
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;
    public int? ProcessId { get; init; }
    public string? ProcessName { get; init; }
    public string? ValueName { get; init; }
}

/// <summary>
/// Input payload for <see cref="LearnAdapterSynthesizer.Synthesize"/>.
/// </summary>
public sealed record LearnSessionRequest
{
    public required string AppName { get; init; }
    public string? ExecutablePath { get; init; }
    public string? CompanyName { get; init; }
    public AdapterCategory Category { get; init; } = AdapterCategory.Utility;
    public LearnRecordingMode Mode { get; init; } = LearnRecordingMode.StandardFileSystemWatcher;
    public required TokenizationContext Tokenization { get; init; }
    public required IReadOnlyList<LearnRecordedEvent> Events { get; init; }

    /// <summary>
    /// Optional read-only file content callback used to run <c>SecretScanner</c> over recorded config files
    /// and auto-populate <c>exclude</c> / <c>excludeKeys</c> rules.
    /// </summary>
    public Func<string, byte[]?>? FileContentProvider { get; init; }

    /// <summary>
    /// Maximum number of top-ranked directory/registry candidates to include in the draft manifest.
    /// </summary>
    public int MaxCandidates { get; init; } = 8;
}

/// <summary>
/// Ranked configuration directory or registry subtree candidate discovered during learning.
/// </summary>
public sealed record LearnRankedCandidate(
    string CanonicalPath,
    bool IsRegistry,
    int Score,
    int TouchCount,
    IReadOnlyList<string> Reasons);

/// <summary>
/// Synthesized draft adapter manifest, validated YAML text, and secret/noise diagnostics.
/// </summary>
public sealed record LearnDraftResult
{
    public required AdapterManifest Manifest { get; init; }
    public required string YamlText { get; init; }
    public required ValidationResult Validation { get; init; }
    public IReadOnlyList<LearnRankedCandidate> RankedCandidates { get; init; } = [];
    public IReadOnlyList<string> AutoExcludedFiles { get; init; } = [];
    public IReadOnlyList<string> AutoExcludedKeys { get; init; } = [];
    public int FilteredNoiseCount { get; init; }
}

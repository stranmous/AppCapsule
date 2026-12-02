using System.Collections.ObjectModel;

namespace AppCapsule.Core.Adapters;

/// <summary>
/// High-level functional group for an application, system, or rescue adapter.
/// </summary>
public enum AdapterCategory
{
    Dev,
    Creator,
    Utility,
    Browser,
    System,
    Rescue
}

/// <summary>
/// Verification and restore capability tier of an adapter.
/// </summary>
public enum SupportLevel
{
    Verified,
    Partial,
    InventoryOnly,
    RescueOnly
}

/// <summary>
/// Declarative capture/restore engine primitive type (or custom hook escape hatch).
/// </summary>
public enum PrimitiveType
{
    FileGlob,
    JsonSubset,
    IniSection,
    XmlXPath,
    RegistrySubtree,
    SqliteKv,
    CliInventory,
    PathRewrite,
    CustomHook
}

/// <summary>
/// Restore write semantics for an adapter item.
/// </summary>
public enum RestoreMode
{
    Merge,
    Replace
}

/// <summary>
/// Severity level for adapter compatibility checks during restore planning.
/// </summary>
public enum CompatibilitySeverity
{
    Info,
    Warning,
    Blocking
}

/// <summary>
/// Result returned by <see cref="AdapterValidator.Validate"/>.
/// </summary>
public sealed record ValidationResult(bool IsValid, IReadOnlyList<string> Errors);

/// <summary>
/// Detection probes used to locate an installed application channel.
/// </summary>
public sealed record ChannelDetectProbe
{
    public string? WingetId { get; init; }
    public IReadOnlyList<string> Paths { get; init; } = [];
    public string? RegistryKey { get; init; }
    public string? PackageFamilyName { get; init; }
}

/// <summary>
/// Installation channel definition (e.g., <c>win32</c>, <c>msix</c>, <c>scoop</c>, <c>portable</c>).
/// </summary>
public sealed record ChannelDefinition
{
    public ChannelDetectProbe? Detect { get; init; }
    public string? RootOverride { get; init; }
}

/// <summary>
/// Single declarative capture/restore item within an adapter manifest.
/// </summary>
public sealed record AdapterItem
{
    public string Id { get; init; } = string.Empty;
    public PrimitiveType Type { get; init; }
    public RestoreMode? RestoreMode { get; init; }

    /// <summary>
    /// Effective restore mode: <see cref="Adapters.RestoreMode.Replace"/> for <see cref="PrimitiveType.FileGlob"/>
    /// and <see cref="Adapters.RestoreMode.Merge"/> for all other primitives unless overridden explicitly.
    /// </summary>
    public RestoreMode EffectiveRestoreMode =>
        RestoreMode ?? (Type == PrimitiveType.FileGlob ? Adapters.RestoreMode.Replace : Adapters.RestoreMode.Merge);

    public string? Path { get; init; }
    public string? RegistryKey { get; init; }
    public IReadOnlyList<string> Include { get; init; } = [];
    public IReadOnlyList<string> Exclude { get; init; } = [];
    public IReadOnlyList<string> IncludeKeys { get; init; } = [];
    public IReadOnlyList<string> ExcludeKeys { get; init; } = [];
    public IReadOnlyList<string> ExcludeSections { get; init; } = [];
    public IReadOnlyList<string> ExcludeValues { get; init; } = [];
    public IReadOnlyList<string> IncludeValues { get; init; } = [];
    public IReadOnlyList<string> XPaths { get; init; } = [];
    public IReadOnlyList<string> IncludeKeyPrefixes { get; init; } = [];
    public IReadOnlyList<string> ExcludeKeyPrefixes { get; init; } = [];
    public string? Table { get; init; }
    public string? Executable { get; init; }
    public string? Args { get; init; }
    public bool RewritePaths { get; init; }
    public bool AllowLargeAssets { get; init; }
    public string? HookId { get; init; }
}

/// <summary>
/// Pre-restore compatibility rule evaluated against the target system/application.
/// </summary>
public sealed record CompatibilityRule
{
    public string Kind { get; init; } = string.Empty;
    public string Value { get; init; } = string.Empty;
    public CompatibilitySeverity Severity { get; init; } = CompatibilitySeverity.Warning;
    public string? Message { get; init; }
}

/// <summary>
/// Declarative YAML adapter manifest describing how to detect, capture, and restore an app or system area.
/// </summary>
public sealed record AdapterManifest
{
    public int SchemaVersion { get; init; }
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string? Version { get; init; }
    public AdapterCategory Category { get; init; }
    public SupportLevel SupportLevel { get; init; }
    public IReadOnlyList<string> ProcessesToClose { get; init; } = [];
    public bool RequiresElevation { get; init; }
    public IReadOnlyDictionary<string, ChannelDefinition> Channels { get; init; } =
        new ReadOnlyDictionary<string, ChannelDefinition>(new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal));
    public IReadOnlyList<AdapterItem> Items { get; init; } = [];
    public IReadOnlyList<CompatibilityRule> CompatibilityRules { get; init; } = [];
    public IReadOnlyList<string> PostRestoreNotes { get; init; } = [];
    public string? SourcePath { get; init; }
}

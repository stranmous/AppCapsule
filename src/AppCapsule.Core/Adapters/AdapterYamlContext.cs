using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.Serialization;

namespace AppCapsule.Core.Adapters;

/// <summary>
/// Source-generated static YamlDotNet serialization context for NativeAOT-safe manifest loading.
/// </summary>
[YamlStaticContext]
[YamlSerializable(typeof(YamlAdapterManifest))]
[YamlSerializable(typeof(YamlChannelDefinition))]
[YamlSerializable(typeof(YamlChannelDetectProbe))]
[YamlSerializable(typeof(YamlAdapterItem))]
[YamlSerializable(typeof(YamlCompatibilityRule))]
public sealed partial class AdapterYamlContext : StaticContext
{
}

internal sealed class YamlAdapterManifest
{
    public int SchemaVersion { get; set; }
    public string? Id { get; set; }
    public string? Name { get; set; }
    public string? Version { get; set; }
    public AdapterCategory? Category { get; set; }
    public SupportLevel? SupportLevel { get; set; }
    public List<string>? ProcessesToClose { get; set; }
    public bool RequiresElevation { get; set; }
    public Dictionary<string, YamlChannelDefinition>? Channels { get; set; }
    public List<YamlAdapterItem>? Items { get; set; }
    public List<YamlCompatibilityRule>? CompatibilityRules { get; set; }
    public List<string>? PostRestoreNotes { get; set; }
}

internal sealed class YamlChannelDefinition
{
    public YamlChannelDetectProbe? Detect { get; set; }
    public string? RootOverride { get; set; }
}

internal sealed class YamlChannelDetectProbe
{
    public string? WingetId { get; set; }
    public List<string>? Paths { get; set; }
    public string? RegistryKey { get; set; }
    public string? PackageFamilyName { get; set; }
}

internal sealed class YamlAdapterItem
{
    public string? Id { get; set; }
    public PrimitiveType? Type { get; set; }
    public RestoreMode? RestoreMode { get; set; }
    public string? Path { get; set; }
    public string? RegistryKey { get; set; }
    public List<string>? Include { get; set; }
    public List<string>? Exclude { get; set; }
    public List<string>? IncludeKeys { get; set; }
    public List<string>? ExcludeKeys { get; set; }
    public List<string>? ExcludeSections { get; set; }
    public List<string>? ExcludeValues { get; set; }
    public List<string>? IncludeValues { get; set; }

    [YamlMember(Alias = "xpaths", ApplyNamingConventions = false)]
    public List<string>? XPaths { get; set; }

    public List<string>? IncludeKeyPrefixes { get; set; }
    public List<string>? ExcludeKeyPrefixes { get; set; }
    public string? Table { get; set; }
    public string? Executable { get; set; }
    public string? Args { get; set; }
    public bool RewritePaths { get; set; }
    public bool AllowLargeAssets { get; set; }
    public string? HookId { get; set; }
}

internal sealed class YamlCompatibilityRule
{
    public string? Kind { get; set; }
    public string? Value { get; set; }
    public CompatibilitySeverity? Severity { get; set; }
    public string? Message { get; set; }
}

/// <summary>
/// Reflection-free <see cref="IYamlTypeConverter"/> mapping kebab-case and snake_case YAML enum strings.
/// </summary>
internal sealed class AdapterEnumYamlConverter : IYamlTypeConverter
{
    public bool Accepts(Type type) =>
        type == typeof(AdapterCategory) || type == typeof(AdapterCategory?) ||
        type == typeof(SupportLevel) || type == typeof(SupportLevel?) ||
        type == typeof(PrimitiveType) || type == typeof(PrimitiveType?) ||
        type == typeof(RestoreMode) || type == typeof(RestoreMode?) ||
        type == typeof(CompatibilitySeverity) || type == typeof(CompatibilitySeverity?);

    public object? ReadYaml(IParser parser, Type type, ObjectDeserializer rootDeserializer)
    {
        var scalar = parser.Consume<Scalar>();
        var targetType = Nullable.GetUnderlyingType(type) ?? type;
        var isNullable = targetType != type;

        if (isNullable && IsYamlNullScalar(scalar))
        {
            return null;
        }

        return targetType switch
        {
            var t when t == typeof(AdapterCategory) => ParseCategory(scalar),
            var t when t == typeof(SupportLevel) => ParseSupportLevel(scalar),
            var t when t == typeof(PrimitiveType) => ParsePrimitiveType(scalar),
            var t when t == typeof(RestoreMode) => ParseRestoreMode(scalar),
            var t when t == typeof(CompatibilitySeverity) => ParseCompatibilitySeverity(scalar),
            _ => throw new YamlException(scalar.Start, scalar.End, $"Unsupported enum type '{type.Name}'.")
        };
    }

    public void WriteYaml(IEmitter emitter, object? value, Type type, ObjectSerializer serializer)
    {
        if (value is null)
        {
            emitter.Emit(new Scalar(AnchorName.Empty, TagName.Empty, "null", ScalarStyle.Plain, true, false));
            return;
        }

        var formatted = value switch
        {
            AdapterCategory category => FormatCategory(category),
            SupportLevel support => FormatSupportLevel(support),
            PrimitiveType primitive => FormatPrimitiveType(primitive),
            RestoreMode restoreMode => FormatRestoreMode(restoreMode),
            CompatibilitySeverity severity => FormatCompatibilitySeverity(severity),
            _ => throw new InvalidOperationException($"Unsupported enum value type '{value.GetType().Name}'.")
        };

        emitter.Emit(new Scalar(AnchorName.Empty, TagName.Empty, formatted, ScalarStyle.Plain, true, false));
    }

    internal static string FormatPrimitiveType(PrimitiveType primitive) => primitive switch
    {
        PrimitiveType.FileGlob => "file-glob",
        PrimitiveType.JsonSubset => "json-subset",
        PrimitiveType.IniSection => "ini-section",
        PrimitiveType.XmlXPath => "xml-xpath",
        PrimitiveType.RegistrySubtree => "registry-subtree",
        PrimitiveType.SqliteKv => "sqlite-kv",
        PrimitiveType.CliInventory => "cli-inventory",
        PrimitiveType.PathRewrite => "path-rewrite",
        PrimitiveType.CustomHook => "custom-hook",
        _ => throw new ArgumentOutOfRangeException(nameof(primitive), primitive, "Unknown primitive type.")
    };

    private static bool IsYamlNullScalar(Scalar scalar) =>
        scalar.Style == ScalarStyle.Plain && scalar.Value is "" or "null" or "~";

    private static AdapterCategory ParseCategory(Scalar scalar) => scalar.Value switch
    {
        "dev" => AdapterCategory.Dev,
        "creator" => AdapterCategory.Creator,
        "utility" => AdapterCategory.Utility,
        "browser" => AdapterCategory.Browser,
        "system" => AdapterCategory.System,
        "rescue" => AdapterCategory.Rescue,
        _ => throw InvalidEnum(scalar, "category", "dev, creator, utility, browser, system, rescue")
    };

    private static SupportLevel ParseSupportLevel(Scalar scalar) => scalar.Value switch
    {
        "verified" => SupportLevel.Verified,
        "partial" => SupportLevel.Partial,
        "inventory_only" => SupportLevel.InventoryOnly,
        "rescue_only" => SupportLevel.RescueOnly,
        _ => throw InvalidEnum(scalar, "supportLevel", "verified, partial, inventory_only, rescue_only")
    };

    private static PrimitiveType ParsePrimitiveType(Scalar scalar) => scalar.Value switch
    {
        "file-glob" => PrimitiveType.FileGlob,
        "json-subset" => PrimitiveType.JsonSubset,
        "ini-section" => PrimitiveType.IniSection,
        "xml-xpath" => PrimitiveType.XmlXPath,
        "registry-subtree" => PrimitiveType.RegistrySubtree,
        "sqlite-kv" => PrimitiveType.SqliteKv,
        "cli-inventory" => PrimitiveType.CliInventory,
        "path-rewrite" => PrimitiveType.PathRewrite,
        "custom-hook" => PrimitiveType.CustomHook,
        _ => throw InvalidEnum(scalar, "type", "file-glob, json-subset, ini-section, xml-xpath, registry-subtree, sqlite-kv, cli-inventory, path-rewrite, custom-hook")
    };

    private static RestoreMode ParseRestoreMode(Scalar scalar) => scalar.Value switch
    {
        "merge" => RestoreMode.Merge,
        "replace" => RestoreMode.Replace,
        _ => throw InvalidEnum(scalar, "restoreMode", "merge, replace")
    };

    private static CompatibilitySeverity ParseCompatibilitySeverity(Scalar scalar) => scalar.Value switch
    {
        "info" => CompatibilitySeverity.Info,
        "warning" => CompatibilitySeverity.Warning,
        "blocking" => CompatibilitySeverity.Blocking,
        _ => throw InvalidEnum(scalar, "severity", "info, warning, blocking")
    };

    private static string FormatCategory(AdapterCategory category) => category switch
    {
        AdapterCategory.Dev => "dev",
        AdapterCategory.Creator => "creator",
        AdapterCategory.Utility => "utility",
        AdapterCategory.Browser => "browser",
        AdapterCategory.System => "system",
        AdapterCategory.Rescue => "rescue",
        _ => throw new ArgumentOutOfRangeException(nameof(category), category, "Unknown adapter category.")
    };

    private static string FormatSupportLevel(SupportLevel supportLevel) => supportLevel switch
    {
        SupportLevel.Verified => "verified",
        SupportLevel.Partial => "partial",
        SupportLevel.InventoryOnly => "inventory_only",
        SupportLevel.RescueOnly => "rescue_only",
        _ => throw new ArgumentOutOfRangeException(nameof(supportLevel), supportLevel, "Unknown support level.")
    };

    private static string FormatRestoreMode(RestoreMode restoreMode) => restoreMode switch
    {
        RestoreMode.Merge => "merge",
        RestoreMode.Replace => "replace",
        _ => throw new ArgumentOutOfRangeException(nameof(restoreMode), restoreMode, "Unknown restore mode.")
    };

    private static string FormatCompatibilitySeverity(CompatibilitySeverity severity) => severity switch
    {
        CompatibilitySeverity.Info => "info",
        CompatibilitySeverity.Warning => "warning",
        CompatibilitySeverity.Blocking => "blocking",
        _ => throw new ArgumentOutOfRangeException(nameof(severity), severity, "Unknown compatibility severity.")
    };

    private static YamlException InvalidEnum(Scalar scalar, string fieldName, string expectedValues) =>
        new(scalar.Start, scalar.End, $"Invalid {fieldName} value '{scalar.Value}'. Expected one of: {expectedValues}.");
}

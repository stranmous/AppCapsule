using System.Text.RegularExpressions;

namespace AppCapsule.Core.Adapters;

/// <summary>
/// Validates <see cref="AdapterManifest"/> definitions against Spec §7 schema and engine invariants.
/// </summary>
public static partial class AdapterValidator
{
    private static readonly HashSet<string> SupportedChannels = new(StringComparer.Ordinal)
    {
        "win32",
        "msix",
        "scoop",
        "portable"
    };

    [GeneratedRegex("^[a-z0-9]+(-[a-z0-9]+)*$", RegexOptions.CultureInvariant)]
    private static partial Regex KebabCaseRegex();

    /// <summary>
    /// Validates <paramref name="manifest"/> and optionally checks <c>custom-hook</c> IDs against
    /// <paramref name="registeredHookIds"/>.
    /// </summary>
    public static ValidationResult Validate(AdapterManifest manifest, IReadOnlySet<string>? registeredHookIds = null)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        var errors = new List<string>();

        if (manifest.SchemaVersion != 1)
        {
            errors.Add($"schemaVersion must equal 1 (got {manifest.SchemaVersion}).");
        }

        if (string.IsNullOrWhiteSpace(manifest.Id) || !KebabCaseRegex().IsMatch(manifest.Id))
        {
            errors.Add($"Adapter id '{manifest.Id}' must be non-empty lowercase kebab-case.");
        }

        if (string.IsNullOrWhiteSpace(manifest.Name))
        {
            errors.Add("Adapter name must not be empty.");
        }

        ValidateOptionalNonBlank(manifest.Version, "version", errors);
        ValidateNonBlankStrings(manifest.ProcessesToClose, "processesToClose", errors);
        ValidateNonBlankStrings(manifest.PostRestoreNotes, "postRestoreNotes", errors);

        if (!Enum.IsDefined(manifest.Category))
        {
            errors.Add($"Adapter category '{manifest.Category}' is not defined.");
        }

        if (!Enum.IsDefined(manifest.SupportLevel))
        {
            errors.Add($"Adapter supportLevel '{manifest.SupportLevel}' is not defined.");
        }

        ValidateChannels(manifest.Channels, errors);
        ValidateItems(manifest, registeredHookIds, errors);
        ValidateCompatibilityRules(manifest.CompatibilityRules, errors);

        return new ValidationResult(errors.Count == 0, errors.AsReadOnly());
    }

    private static void ValidateChannels(
        IReadOnlyDictionary<string, ChannelDefinition> channels,
        List<string> errors)
    {
        foreach (var (channelName, definition) in channels)
        {
            if (!SupportedChannels.Contains(channelName))
            {
                errors.Add($"Unsupported channel '{channelName}'. Allowed channels: win32, msix, scoop, portable.");
            }

            if (definition is null || definition.Detect is null)
            {
                errors.Add($"Channel '{channelName}' must define a 'detect' probe.");
                continue;
            }

            ValidateOptionalNonBlank(definition.RootOverride, $"channels.{channelName}.rootOverride", errors);

            var probe = definition.Detect;
            ValidateOptionalNonBlank(probe.WingetId, $"channels.{channelName}.detect.wingetId", errors);
            ValidateOptionalNonBlank(probe.RegistryKey, $"channels.{channelName}.detect.registryKey", errors);
            ValidateOptionalNonBlank(probe.PackageFamilyName, $"channels.{channelName}.detect.packageFamilyName", errors);
            ValidateNonBlankStrings(probe.Paths, $"channels.{channelName}.detect.paths", errors);

            var hasPathProbe = probe.Paths.Count > 0 && probe.Paths.All(static p => !string.IsNullOrWhiteSpace(p));
            var hasProbe =
                !string.IsNullOrWhiteSpace(probe.WingetId) ||
                hasPathProbe ||
                !string.IsNullOrWhiteSpace(probe.RegistryKey) ||
                !string.IsNullOrWhiteSpace(probe.PackageFamilyName);

            if (!hasProbe)
            {
                errors.Add(
                    $"Channel '{channelName}' detect probe must specify at least one of wingetId, paths, registryKey, or packageFamilyName.");
            }
        }
    }

    private static void ValidateItems(
        AdapterManifest manifest,
        IReadOnlySet<string>? registeredHookIds,
        List<string> errors)
    {
        if (manifest.SupportLevel != SupportLevel.InventoryOnly && manifest.Items.Count == 0)
        {
            errors.Add("Adapter must define at least one item unless supportLevel is 'inventory_only'.");
            return;
        }

        var seenItemIds = new HashSet<string>(StringComparer.Ordinal);
        for (var index = 0; index < manifest.Items.Count; index++)
        {
            var item = manifest.Items[index];
            if (item is null)
            {
                errors.Add($"Item at index {index} must not be null.");
                continue;
            }

            if (string.IsNullOrWhiteSpace(item.Id) || !KebabCaseRegex().IsMatch(item.Id))
            {
                errors.Add($"Item id '{item.Id}' at index {index} must be non-empty lowercase kebab-case.");
            }
            else if (!seenItemIds.Add(item.Id))
            {
                errors.Add($"Duplicate item id '{item.Id}' in adapter '{manifest.Id}'.");
            }

            if (!Enum.IsDefined(item.Type))
            {
                errors.Add($"Item '{item.Id}' has unsupported primitive type '{item.Type}'.");
                continue;
            }

            if (item.RestoreMode is { } explicitMode && !Enum.IsDefined(explicitMode))
            {
                errors.Add($"Item '{item.Id}' has unsupported restoreMode '{explicitMode}'.");
            }

            ValidateItemStrings(item, errors);
            ValidateItemPrimitive(item, registeredHookIds, errors);
        }
    }

    private static void ValidateItemStrings(AdapterItem item, List<string> errors)
    {
        var prefix = $"items['{item.Id}']";
        ValidateOptionalNonBlank(item.Path, $"{prefix}.path", errors);
        ValidateOptionalNonBlank(item.RegistryKey, $"{prefix}.registryKey", errors);
        ValidateOptionalNonBlank(item.Table, $"{prefix}.table", errors);
        ValidateOptionalNonBlank(item.Executable, $"{prefix}.executable", errors);
        ValidateOptionalNonBlank(item.HookId, $"{prefix}.hookId", errors);

        ValidateNonBlankStrings(item.Include, $"{prefix}.include", errors);
        ValidateNonBlankStrings(item.Exclude, $"{prefix}.exclude", errors);
        ValidateNonBlankStrings(item.IncludeKeys, $"{prefix}.includeKeys", errors);
        ValidateNonBlankStrings(item.ExcludeKeys, $"{prefix}.excludeKeys", errors);
        ValidateNonBlankStrings(item.ExcludeSections, $"{prefix}.excludeSections", errors);
        ValidateNonBlankStrings(item.ExcludeValues, $"{prefix}.excludeValues", errors);
        ValidateNonBlankStrings(item.IncludeValues, $"{prefix}.includeValues", errors);
        ValidateNonBlankStrings(item.XPaths, $"{prefix}.xpaths", errors);
        ValidateNonBlankStrings(item.IncludeKeyPrefixes, $"{prefix}.includeKeyPrefixes", errors);
        ValidateNonBlankStrings(item.ExcludeKeyPrefixes, $"{prefix}.excludeKeyPrefixes", errors);
    }

    private static void ValidateItemPrimitive(
        AdapterItem item,
        IReadOnlySet<string>? registeredHookIds,
        List<string> errors)
    {
        if (item.Type != PrimitiveType.CustomHook && !string.IsNullOrWhiteSpace(item.HookId))
        {
            errors.Add($"Item '{item.Id}' specifies hookId '{item.HookId}' but type is not 'custom-hook'.");
        }

        if (item.Type != PrimitiveType.RegistrySubtree && item.IncludeValues.Count > 0)
        {
            errors.Add($"Item '{item.Id}' specifies 'includeValues' which is only supported on 'registry-subtree' items.");
        }

        switch (item.Type)
        {
            case PrimitiveType.CustomHook:
                if (string.IsNullOrWhiteSpace(item.HookId))
                {
                    errors.Add($"Item '{item.Id}' of type 'custom-hook' requires a non-empty hookId.");
                }
                else if (registeredHookIds is not null && !registeredHookIds.Contains(item.HookId))
                {
                    errors.Add($"Item '{item.Id}' references unregistered hookId '{item.HookId}'.");
                }

                break;

            case PrimitiveType.CliInventory:
                if (string.IsNullOrWhiteSpace(item.Executable))
                {
                    errors.Add($"Item '{item.Id}' of type 'cli-inventory' requires 'executable'.");
                }

                break;

            case PrimitiveType.RegistrySubtree:
                if (string.IsNullOrWhiteSpace(item.RegistryKey) && string.IsNullOrWhiteSpace(item.Path))
                {
                    errors.Add($"Item '{item.Id}' of type 'registry-subtree' requires 'registryKey' or 'path'.");
                }

                break;

            case PrimitiveType.XmlXPath:
                if (string.IsNullOrWhiteSpace(item.Path))
                {
                    errors.Add($"Item '{item.Id}' of type 'xml-xpath' requires 'path'.");
                }

                if (item.XPaths.Count == 0 || item.XPaths.Any(string.IsNullOrWhiteSpace))
                {
                    errors.Add($"Item '{item.Id}' of type 'xml-xpath' requires at least one non-empty XPath in 'xpaths'.");
                }

                break;

            default:
                if (string.IsNullOrWhiteSpace(item.Path))
                {
                    var typeName = AdapterEnumYamlConverter.FormatPrimitiveType(item.Type);
                    errors.Add($"Item '{item.Id}' of type '{typeName}' requires 'path'.");
                }

                break;
        }
    }

    private static void ValidateCompatibilityRules(
        IReadOnlyList<CompatibilityRule> rules,
        List<string> errors)
    {
        for (var index = 0; index < rules.Count; index++)
        {
            var rule = rules[index];
            if (rule is null)
            {
                errors.Add($"Compatibility rule at index {index} must not be null.");
                continue;
            }

            if (string.IsNullOrWhiteSpace(rule.Kind))
            {
                errors.Add($"Compatibility rule at index {index} must specify 'kind'.");
            }

            if (string.IsNullOrWhiteSpace(rule.Value))
            {
                errors.Add($"Compatibility rule at index {index} must specify 'value'.");
            }

            if (!Enum.IsDefined(rule.Severity))
            {
                errors.Add($"Compatibility rule at index {index} has invalid severity '{rule.Severity}'.");
            }

            ValidateOptionalNonBlank(rule.Message, $"compatibilityRules[{index}].message", errors);
        }
    }

    private static void ValidateOptionalNonBlank(string? value, string fieldName, List<string> errors)
    {
        if (value is not null && string.IsNullOrWhiteSpace(value))
        {
            errors.Add($"Field '{fieldName}' must not be empty or whitespace when specified.");
        }
    }

    private static void ValidateNonBlankStrings(IReadOnlyList<string> values, string fieldName, List<string> errors)
    {
        for (var index = 0; index < values.Count; index++)
        {
            if (string.IsNullOrWhiteSpace(values[index]))
            {
                errors.Add($"Field '{fieldName}[{index}]' must not be null, empty, or whitespace.");
            }
        }
    }
}

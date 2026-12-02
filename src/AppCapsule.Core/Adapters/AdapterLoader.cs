using System.Collections.ObjectModel;
using YamlDotNet.Core;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace AppCapsule.Core.Adapters;

/// <summary>
/// Loads declarative YAML adapter manifests using the NativeAOT static YamlDotNet context.
/// </summary>
public sealed class AdapterLoader
{
    private readonly IDeserializer _deserializer = new StaticDeserializerBuilder(new AdapterYamlContext())
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .WithTypeConverter(new AdapterEnumYamlConverter())
        .WithDuplicateKeyChecking()
        .Build();

    /// <summary>
    /// Loads all <c>*.yaml</c>/<c>*.yml</c> manifests from <paramref name="builtInDir"/> recursively,
    /// overriding built-in adapters by matching <see cref="AdapterManifest.Id"/> from <paramref name="customDir"/>.
    /// </summary>
    public IReadOnlyList<AdapterManifest> LoadAll(string builtInDir, string? customDir = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(builtInDir);
        if (!Directory.Exists(builtInDir))
        {
            throw new DirectoryNotFoundException($"Built-in adapters directory '{builtInDir}' does not exist.");
        }

        var manifestsById = LoadDirectory(builtInDir);

        if (!string.IsNullOrWhiteSpace(customDir) && Directory.Exists(customDir))
        {
            foreach (var (id, manifest) in LoadDirectory(customDir))
            {
                manifestsById[id] = manifest;
            }
        }

        var ordered = manifestsById.Values.ToList();
        ordered.Sort(static (left, right) => StringComparer.Ordinal.Compare(left.Id, right.Id));
        return ordered.AsReadOnly();
    }

    /// <summary>
    /// Deserializes a single adapter YAML document into an immutable <see cref="AdapterManifest"/>.
    /// </summary>
    public AdapterManifest LoadFromYaml(string yamlContent, string sourcePath)
    {
        ArgumentNullException.ThrowIfNull(yamlContent);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);

        if (string.IsNullOrWhiteSpace(yamlContent))
        {
            throw new InvalidDataException($"Adapter YAML '{sourcePath}' is empty.");
        }

        YamlAdapterManifest? dto;
        try
        {
            dto = _deserializer.Deserialize<YamlAdapterManifest>(yamlContent);
        }
        catch (YamlException ex)
        {
            throw new YamlException(ex.Start, ex.End, $"Failed to parse adapter YAML '{sourcePath}': {ex.Message}", ex);
        }

        if (dto is null)
        {
            throw new InvalidDataException($"Adapter YAML '{sourcePath}' did not produce a manifest object.");
        }

        return MapManifest(dto, sourcePath);
    }

    private Dictionary<string, AdapterManifest> LoadDirectory(string directory)
    {
        var target = new Dictionary<string, AdapterManifest>(StringComparer.Ordinal);
        var files = Directory.EnumerateFiles(directory, "*.*", SearchOption.AllDirectories)
            .Where(static path =>
                path.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".yml", StringComparison.OrdinalIgnoreCase))
            .OrderBy(static path => path, StringComparer.OrdinalIgnoreCase);

        foreach (var filePath in files)
        {
            var yaml = File.ReadAllText(filePath);
            var manifest = LoadFromYaml(yaml, filePath);

            if (target.TryGetValue(manifest.Id, out var existing))
            {
                throw new InvalidDataException(
                    $"Duplicate adapter id '{manifest.Id}' found in '{filePath}' (already defined in '{existing.SourcePath}').");
            }

            target[manifest.Id] = manifest;
        }

        return target;
    }

    private static AdapterManifest MapManifest(YamlAdapterManifest dto, string sourcePath)
    {
        var channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal);
        if (dto.Channels is not null)
        {
            foreach (var (channelName, channelDto) in dto.Channels)
            {
                if (channelDto is null)
                {
                    throw new InvalidDataException($"Channel '{channelName}' in '{sourcePath}' cannot be null.");
                }

                channels[channelName] = new ChannelDefinition
                {
                    Detect = channelDto.Detect is null
                        ? null
                        : new ChannelDetectProbe
                        {
                            WingetId = channelDto.Detect.WingetId,
                            Paths = FreezeStrings(channelDto.Detect.Paths, $"channels.{channelName}.detect.paths", sourcePath),
                            RegistryKey = channelDto.Detect.RegistryKey,
                            PackageFamilyName = channelDto.Detect.PackageFamilyName
                        },
                    RootOverride = channelDto.RootOverride
                };
            }
        }

        var items = new List<AdapterItem>(dto.Items?.Count ?? 0);
        if (dto.Items is not null)
        {
            for (var index = 0; index < dto.Items.Count; index++)
            {
                var itemDto = dto.Items[index]
                    ?? throw new InvalidDataException($"Item at index {index} in '{sourcePath}' cannot be null.");

                items.Add(new AdapterItem
                {
                    Id = itemDto.Id ?? string.Empty,
                    Type = itemDto.Type ?? (PrimitiveType)(-1),
                    RestoreMode = itemDto.RestoreMode,
                    Path = itemDto.Path,
                    RegistryKey = itemDto.RegistryKey,
                    Include = FreezeStrings(itemDto.Include, $"items[{index}].include", sourcePath),
                    Exclude = FreezeStrings(itemDto.Exclude, $"items[{index}].exclude", sourcePath),
                    IncludeKeys = FreezeStrings(itemDto.IncludeKeys, $"items[{index}].includeKeys", sourcePath),
                    ExcludeKeys = FreezeStrings(itemDto.ExcludeKeys, $"items[{index}].excludeKeys", sourcePath),
                    ExcludeSections = FreezeStrings(itemDto.ExcludeSections, $"items[{index}].excludeSections", sourcePath),
                    ExcludeValues = FreezeStrings(itemDto.ExcludeValues, $"items[{index}].excludeValues", sourcePath),
            IncludeValues = FreezeStrings(itemDto.IncludeValues, $"items[{index}].includeValues", sourcePath),
                    XPaths = FreezeStrings(itemDto.XPaths, $"items[{index}].xpaths", sourcePath),
                    IncludeKeyPrefixes = FreezeStrings(itemDto.IncludeKeyPrefixes, $"items[{index}].includeKeyPrefixes", sourcePath),
                    ExcludeKeyPrefixes = FreezeStrings(itemDto.ExcludeKeyPrefixes, $"items[{index}].excludeKeyPrefixes", sourcePath),
                    Table = itemDto.Table,
                    Executable = itemDto.Executable,
                    Args = itemDto.Args,
                    RewritePaths = itemDto.RewritePaths,
                    AllowLargeAssets = itemDto.AllowLargeAssets,
                    HookId = itemDto.HookId
                });
            }
        }

        var rules = new List<CompatibilityRule>(dto.CompatibilityRules?.Count ?? 0);
        if (dto.CompatibilityRules is not null)
        {
            for (var index = 0; index < dto.CompatibilityRules.Count; index++)
            {
                var ruleDto = dto.CompatibilityRules[index]
                    ?? throw new InvalidDataException($"Compatibility rule at index {index} in '{sourcePath}' cannot be null.");

                rules.Add(new CompatibilityRule
                {
                    Kind = ruleDto.Kind ?? string.Empty,
                    Value = ruleDto.Value ?? string.Empty,
                    Severity = ruleDto.Severity ?? CompatibilitySeverity.Warning,
                    Message = ruleDto.Message
                });
            }
        }

        return new AdapterManifest
        {
            SchemaVersion = dto.SchemaVersion,
            Id = dto.Id ?? string.Empty,
            Name = dto.Name ?? string.Empty,
            Version = dto.Version,
            Category = dto.Category ?? (AdapterCategory)(-1),
            SupportLevel = dto.SupportLevel ?? (SupportLevel)(-1),
            ProcessesToClose = FreezeStrings(dto.ProcessesToClose, "processesToClose", sourcePath),
            RequiresElevation = dto.RequiresElevation,
            Channels = new ReadOnlyDictionary<string, ChannelDefinition>(channels),
            Items = items.ToArray().AsReadOnly(),
            CompatibilityRules = rules.ToArray().AsReadOnly(),
            PostRestoreNotes = FreezeStrings(dto.PostRestoreNotes, "postRestoreNotes", sourcePath),
            SourcePath = sourcePath
        };
    }

    private static IReadOnlyList<string> FreezeStrings(List<string>? values, string fieldName, string sourcePath)
    {
        if (values is not { Count: > 0 })
        {
            return [];
        }

        for (var index = 0; index < values.Count; index++)
        {
            if (values[index] is null)
            {
                throw new InvalidDataException($"Field '{fieldName}[{index}]' in '{sourcePath}' cannot be null.");
            }
        }

        return values.ToArray().AsReadOnly();
    }
}

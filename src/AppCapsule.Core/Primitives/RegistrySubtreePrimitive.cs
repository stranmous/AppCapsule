using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Primitives;

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(RegistryTreeSnapshot))]
[JsonSerializable(typeof(RegistryValueEntry))]
[JsonSerializable(typeof(IReadOnlyList<RegistryValueEntry>))]
[JsonSerializable(typeof(IReadOnlyDictionary<string, IReadOnlyList<RegistryValueEntry>>))]
internal sealed partial class RegistrySnapshotJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Captures and restores Windows Registry subtrees in deterministic JSON matching
/// <see cref="SemanticNormalizer"/>, scrubbing secrets and omitting scrub sentinels on merge restore.
/// </summary>
public sealed class RegistrySubtreePrimitive : IAdapterPrimitive
{
    private readonly ChannelResolver _channelResolver = new();
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.RegistrySubtree;

    public Task<PrimitiveCaptureResult> CaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(tokenization);
        ct.ThrowIfCancellationRequested();

        var rawKey = item.RegistryKey ?? item.Path;
        if (string.IsNullOrWhiteSpace(rawKey) || !TryParseRegistryTarget(rawKey, out var root, out var subKeyPath))
        {
            return Task.FromResult(new PrimitiveCaptureResult
            {
                Warnings = [$"Invalid or missing registry key '{rawKey}' on item '{item.Id}'."]
            });
        }

        string? msixFamily = null;
        if (manifest.Channels.Count > 0)
        {
            var resolution = _channelResolver.ResolveForCapture(manifest, source);
            if (resolution.Status == ChannelResolutionStatus.SkippedNotInstalled)
            {
                return Task.FromResult(new PrimitiveCaptureResult());
            }

            if (string.Equals(resolution.ChannelName, "msix", StringComparison.OrdinalIgnoreCase))
            {
                msixFamily = resolution.MsixPackageFamily;
            }
        }

        var snapshot = source.ReadRegistrySubtree(root, subKeyPath, msixFamily);
        if (snapshot is null)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var logicalPath = $"{FormatRootPrefix(root)}/{subKeyPath.Replace('\\', '/')}";
        var filtered = FilterSnapshot(snapshot, item);
        if (item.IncludeValues.Count > 0 && filtered.Keys.Count == 0)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var checklist = new List<string>();
        var (scrubbedSnapshot, containsSecrets) = ScrubSecretsInSnapshot(filtered, logicalPath, checklist);

        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var finalSnapshot = item.RewritePaths
            ? TokenizeSnapshotPaths(scrubbedSnapshot, tokenization, referencedVolumes, seenVolumes)
            : scrubbedSnapshot;

        var json = JsonSerializer.Serialize(finalSnapshot, RegistrySnapshotJsonContext.Default.RegistryTreeSnapshot);
        var payload = new CapturedPayload(
            item.Id,
            logicalPath,
            EntryKind.Registry,
            Encoding.UTF8.GetBytes(json),
            SemanticFormat.Registry,
            ContainsSecretsScrubbed: containsSecrets);

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = [payload],
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes.AsReadOnly()
        });
    }

    public Task<RestoreStageResult> StageRestoreAsync(
        AdapterManifest manifest,
        AdapterItem item,
        IReadOnlyList<CapturedPayload> payloads,
        ICaptureSource targetSource,
        IReadOnlyDictionary<string, string> volumeRoots,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(payloads);
        ArgumentNullException.ThrowIfNull(targetSource);
        ArgumentNullException.ThrowIfNull(volumeRoots);
        ct.ThrowIfCancellationRequested();

        var operations = new List<RegistryRestoreOperation>();
        var unresolvedVolumes = new List<string>();
        var warnings = new List<string>();

        if (manifest.Channels.Count > 0)
        {
            var resolution = _channelResolver.ResolveForRestore(manifest, targetSource, preseedMissing: true);
            if (resolution.RequiresPackageInstall)
            {
                warnings.Add(
                    $"Adapter '{manifest.Id}' requires MSIX package installation ({resolution.MsixPackageFamily ?? resolution.WingetId ?? "MSIX"}) before restoring registry keys.");
                return Task.FromResult(new RestoreStageResult { Warnings = warnings.AsReadOnly() });
            }
        }

        var targetFolders = PrimitiveSupport.GetKnownFoldersMap(targetSource);

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            var json = Encoding.UTF8.GetString(payload.ContentBytes);
            var snapshot = JsonSerializer.Deserialize(json, RegistrySnapshotJsonContext.Default.RegistryTreeSnapshot);
            if (snapshot is null)
            {
                warnings.Add($"Failed to deserialize registry payload '{payload.LogicalPath}'.");
                continue;
            }

            var targetKeySpec = item.RegistryKey ?? item.Path ?? snapshot.RootPath;
            if (!TryParseRegistryTarget(targetKeySpec, out var root, out var subKeyPath) &&
                !TryParseRegistryTarget(payload.LogicalPath, out root, out subKeyPath))
            {
                warnings.Add($"Could not determine registry root for payload '{payload.LogicalPath}'.");
                continue;
            }

            var restoredKeys = new Dictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
            foreach (var (subKey, entries) in snapshot.Keys)
            {
                var kept = new List<RegistryValueEntry>();
                foreach (var entry in entries)
                {
                    if (string.Equals(entry.ValueData, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var valueData = entry.ValueData;
                    if (item.RewritePaths)
                    {
                        PrimitiveSupport.CollectUnresolvedVolumeAliases(valueData, volumeRoots, unresolvedVolumes);
                        valueData = _volumeRemapper.DetokenizeText(
                            valueData,
                            targetFolders,
                            volumeRoots,
                            PathRepresentation.WindowsBackslash);
                    }

                    kept.Add(entry with { ValueData = valueData });
                }

                restoredKeys[subKey] = kept.AsReadOnly();
            }

            var restoredTree = new RegistryTreeSnapshot(snapshot.RootPath, restoredKeys);
            operations.Add(new RegistryRestoreOperation(root, subKeyPath, restoredTree, item.EffectiveRestoreMode));
        }

        return Task.FromResult(new RestoreStageResult
        {
            RegistryOperations = operations.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        });
    }

    internal static bool TryParseRegistryTarget(string rawKey, out RegistryRoot root, out string subKeyPath)
    {
        var normalized = rawKey.Trim().Replace('/', '\\').Trim('\\');
        var slashIdx = normalized.IndexOf('\\');
        var rootSegment = slashIdx >= 0 ? normalized[..slashIdx] : normalized;
        subKeyPath = slashIdx >= 0 ? normalized[(slashIdx + 1)..].Trim('\\') : string.Empty;

        if (rootSegment.Equals("HKCU", StringComparison.OrdinalIgnoreCase) ||
            rootSegment.Equals("HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hkcu;
            return !string.IsNullOrWhiteSpace(subKeyPath);
        }

        if (rootSegment.Equals("HKLM", StringComparison.OrdinalIgnoreCase) ||
            rootSegment.Equals("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hklm;
            return !string.IsNullOrWhiteSpace(subKeyPath);
        }

        root = default;
        subKeyPath = string.Empty;
        return false;
    }

    private static string FormatRootPrefix(RegistryRoot root) => root switch
    {
        RegistryRoot.Hkcu => "HKCU",
        RegistryRoot.Hklm => "HKLM",
        _ => throw new ArgumentOutOfRangeException(nameof(root), root, "Unsupported registry root.")
    };

    private static RegistryTreeSnapshot FilterSnapshot(RegistryTreeSnapshot snapshot, AdapterItem item)
    {
        var options = new SemanticNormalizationOptions(item.ExcludeKeys, item.ExcludeSections, item.ExcludeValues, item.IncludeValues);
        var normalizedModel = new SemanticNormalizer.RegistrySnapshotModel(
            snapshot.RootPath,
            snapshot.Keys.ToDictionary(
                static kv => SemanticNormalizer.NormalizeRegistrySubKeyPath(kv.Key),
                static kv => kv.Value
                    .Select(static e => new SemanticNormalizer.RegistryEntryModel(e.Name, e.Kind.ToString(), e.ValueData))
                    .ToList(),
                StringComparer.OrdinalIgnoreCase));

        var filteredModel = SemanticNormalizer.FilterRegistrySnapshot(normalizedModel, options);

        // Preserve original subKey casing where available and sort deterministically.
        var originalKeyLookup = snapshot.Keys.Keys
            .ToDictionary(SemanticNormalizer.NormalizeRegistrySubKeyPath, static k => k, StringComparer.OrdinalIgnoreCase);

        var originalEntryLookup = new Dictionary<(string SubKey, string Name), RegistryValueEntry>();
        foreach (var (subKey, entries) in snapshot.Keys)
        {
            var normSubKey = SemanticNormalizer.NormalizeRegistrySubKeyPath(subKey);
            foreach (var entry in entries)
            {
                originalEntryLookup[(normSubKey, entry.Name.ToUpperInvariant())] = entry;
            }
        }

        var resultKeys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (normSubKey, filteredEntries) in filteredModel.Keys)
        {
            var outputSubKey = originalKeyLookup.GetValueOrDefault(normSubKey) ?? normSubKey;
            var kept = new List<RegistryValueEntry>(filteredEntries.Count);
            foreach (var entryModel in filteredEntries)
            {
                if (originalEntryLookup.TryGetValue((normSubKey, entryModel.Name.ToUpperInvariant()), out var orig))
                {
                    kept.Add(orig);
                }
            }

            resultKeys[outputSubKey] = kept.AsReadOnly();
        }

        return new RegistryTreeSnapshot(snapshot.RootPath, resultKeys);
    }

    private (RegistryTreeSnapshot Snapshot, bool ContainsSecrets) ScrubSecretsInSnapshot(
        RegistryTreeSnapshot snapshot,
        string logicalPath,
        List<string> checklist)
    {
        // Project into { subKey: { valueName: valueData } } JSON so SecretScanner sees registry value names as keys.
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            foreach (var (subKey, entries) in snapshot.Keys)
            {
                writer.WritePropertyName(subKey);
                writer.WriteStartObject();
                foreach (var entry in entries)
                {
                    writer.WriteString(entry.Name, entry.ValueData);
                }

                writer.WriteEndObject();
            }

            writer.WriteEndObject();
        }

        var syntheticJson = Encoding.UTF8.GetString(ms.ToArray());
        var scanResult = _secretScanner.ScanAndScrubStructuredText(syntheticJson, SecretScanFormat.Json);
        if (!scanResult.WasModified)
        {
            return (snapshot, false);
        }

        PrimitiveSupport.AppendChecklistForSecrets(scanResult, logicalPath, checklist);

        using var scrubbedDoc = JsonDocument.Parse(scanResult.ScrubbedText);
        var updatedKeys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);

        foreach (var (subKey, entries) in snapshot.Keys)
        {
            var hasScrubbedSection = scrubbedDoc.RootElement.TryGetProperty(subKey, out var secEl) &&
                                     secEl.ValueKind == JsonValueKind.Object;

            var updatedEntries = new List<RegistryValueEntry>(entries.Count);
            foreach (var entry in entries)
            {
                var updatedValue = hasScrubbedSection &&
                                   secEl.TryGetProperty(entry.Name, out var valEl) &&
                                   valEl.ValueKind == JsonValueKind.String
                    ? valEl.GetString() ?? entry.ValueData
                    : entry.ValueData;

                updatedEntries.Add(entry with { ValueData = updatedValue });
            }

            updatedKeys[subKey] = updatedEntries.AsReadOnly();
        }

        return (new RegistryTreeSnapshot(snapshot.RootPath, updatedKeys), true);
    }

    private RegistryTreeSnapshot TokenizeSnapshotPaths(
        RegistryTreeSnapshot snapshot,
        TokenizationContext tokenization,
        List<VolumeAliasRecord> referencedVolumes,
        HashSet<string> seenVolumes)
    {
        var updatedKeys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (subKey, entries) in snapshot.Keys)
        {
            var updatedEntries = new List<RegistryValueEntry>(entries.Count);
            foreach (var entry in entries)
            {
                if (string.Equals(entry.ValueData, SecretScanner.ScrubSentinel, StringComparison.Ordinal) ||
                    entry.Kind is RegistryValueKind.DWord or RegistryValueKind.QWord or RegistryValueKind.Binary)
                {
                    updatedEntries.Add(entry);
                    continue;
                }

                var tokenized = _pathTokenizer.TokenizeText(entry.ValueData, tokenization);
                PrimitiveSupport.MergeVolumes(referencedVolumes, seenVolumes, tokenized.ReferencedVolumes);
                updatedEntries.Add(entry with { ValueData = tokenized.TokenizedContent });
            }

            updatedKeys[subKey] = updatedEntries.AsReadOnly();
        }

        return new RegistryTreeSnapshot(snapshot.RootPath, updatedKeys);
    }
}

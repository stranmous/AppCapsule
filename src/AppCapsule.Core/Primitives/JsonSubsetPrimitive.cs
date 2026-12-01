using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Captures filtered JSON/JSONC key subsets and restores them via comment/secret-preserving
/// <see cref="JsoncSpanPatcher"/> in <see cref="RestoreMode.Merge"/> mode.
/// </summary>
public sealed class JsonSubsetPrimitive : IAdapterPrimitive
{
    private static readonly JsonDocumentOptions JsoncOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private readonly ChannelResolver _channelResolver = new();
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.JsonSubset;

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

        if (!PrimitiveSupport.TryResolveItemSourcePath(
                manifest,
                item,
                source,
                _channelResolver,
                out var resolvedPath,
                out var channelResolution) ||
            !source.FileExists(resolvedPath))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        string rawText;
        using (var stream = source.OpenRead(resolvedPath))
        {
            rawText = PrimitiveSupport.ReadAllTextDetectEncoding(stream, out _);
        }

        var cleanText = rawText.Length > 0 && rawText[0] == '\uFEFF' ? rawText[1..] : rawText;
        if (string.IsNullOrWhiteSpace(cleanText))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        using var doc = JsonDocument.Parse(cleanText, JsoncOptions);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException($"Expected JSON object root in '{resolvedPath}'.");
        }

        var filteredJson = FilterJsonObject(doc.RootElement, item.IncludeKeys, item.ExcludeKeys);
        var logicalPath = PrimitiveSupport.BuildLogicalPath(
            manifest,
            channelResolution,
            resolvedPath,
            tokenization,
            _pathTokenizer);

        var checklist = new List<string>();
        var (processedText, containsSecrets, referencedVolumes) = PrimitiveSupport.ProcessCapturedStructuredText(
            filteredJson,
            SecretScanFormat.Json,
            logicalPath,
            item.RewritePaths,
            _secretScanner,
            _pathTokenizer,
            tokenization,
            checklist);

        var payload = new CapturedPayload(
            item.Id,
            logicalPath,
            EntryKind.File,
            Encoding.UTF8.GetBytes(processedText),
            SemanticFormat.Json,
            ContainsSecretsScrubbed: containsSecrets);

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = [payload],
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes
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

        var writes = new List<StagedFileWrite>();
        var unresolvedVolumes = new List<string>();
        var warnings = new List<string>();

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            if (!PrimitiveSupport.TryResolveTargetPath(
                    manifest,
                    item,
                    payload.LogicalPath,
                    targetSource,
                    _channelResolver,
                    _volumeRemapper,
                    volumeRoots,
                    unresolvedVolumes,
                    warnings,
                    out var targetPath))
            {
                continue;
            }

            var capturedJson = Encoding.UTF8.GetString(payload.ContentBytes);
            capturedJson = PrimitiveSupport.DetokenizeCapturedContentIfNeeded(
                capturedJson,
                item.RewritePaths,
                targetSource,
                _volumeRemapper,
                volumeRoots,
                unresolvedVolumes,
                PathRepresentation.JsonEscaped);

            string finalJson;
            if (item.EffectiveRestoreMode == RestoreMode.Merge && targetSource.FileExists(targetPath))
            {
                string targetJsonc;
                using (var stream = targetSource.OpenRead(targetPath))
                {
                    targetJsonc = PrimitiveSupport.ReadAllTextDetectEncoding(stream, out _);
                }

                finalJson = JsoncSpanPatcher.Patch(targetJsonc, capturedJson);
            }
            else
            {
                finalJson = JsoncSpanPatcher.StripScrubbedSentinels(capturedJson);
            }

            writes.Add(new StagedFileWrite(
                targetPath,
                Encoding.UTF8.GetBytes(finalJson),
                payload.LogicalPath,
                item.EffectiveRestoreMode));
        }

        return Task.FromResult(new RestoreStageResult
        {
            FileWrites = writes.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        });
    }

    private static string FilterJsonObject(
        JsonElement root,
        IReadOnlyList<string> includeKeys,
        IReadOnlyList<string> excludeKeys)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions
        {
            Indented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        }))
        {
            WriteFilteredObject(writer, root, string.Empty, includeKeys, excludeKeys, ancestorIncluded: includeKeys.Count == 0);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static bool WriteFilteredObject(
        Utf8JsonWriter writer,
        JsonElement obj,
        string currentPath,
        IReadOnlyList<string> includeKeys,
        IReadOnlyList<string> excludeKeys,
        bool ancestorIncluded)
    {
        var keptEntries = new List<(string Name, JsonElement Value, bool DirectInclude)>();

        foreach (var prop in obj.EnumerateObject())
        {
            var childPath = string.IsNullOrEmpty(currentPath) ? prop.Name : $"{currentPath}.{prop.Name}";
            if (IsPathExcluded(childPath, excludeKeys))
            {
                continue;
            }

            var isDirectlyIncluded = ancestorIncluded || IsPathIncluded(childPath, includeKeys);
            if (isDirectlyIncluded)
            {
                keptEntries.Add((prop.Name, prop.Value, true));
                continue;
            }

            if (prop.Value.ValueKind == JsonValueKind.Object &&
                HasMatchingDescendant(prop.Value, childPath, includeKeys, excludeKeys))
            {
                keptEntries.Add((prop.Name, prop.Value, false));
            }
        }

        writer.WriteStartObject();
        foreach (var (name, value, directInclude) in keptEntries)
        {
            var childPath = string.IsNullOrEmpty(currentPath) ? name : $"{currentPath}.{name}";
            writer.WritePropertyName(name);

            if (value.ValueKind == JsonValueKind.Object)
            {
                WriteFilteredObject(writer, value, childPath, includeKeys, excludeKeys, directInclude);
            }
            else
            {
                value.WriteTo(writer);
            }
        }

        writer.WriteEndObject();
        return keptEntries.Count > 0;
    }

    private static bool HasMatchingDescendant(
        JsonElement obj,
        string currentPath,
        IReadOnlyList<string> includeKeys,
        IReadOnlyList<string> excludeKeys)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            var childPath = $"{currentPath}.{prop.Name}";
            if (IsPathExcluded(childPath, excludeKeys))
            {
                continue;
            }

            if (IsPathIncluded(childPath, includeKeys))
            {
                return true;
            }

            if (prop.Value.ValueKind == JsonValueKind.Object &&
                HasMatchingDescendant(prop.Value, childPath, includeKeys, excludeKeys))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPathIncluded(string dottedPath, IReadOnlyList<string> includeKeys) =>
        includeKeys.Count == 0 || MatchesPathOrPrefix(dottedPath, includeKeys);

    private static bool IsPathExcluded(string dottedPath, IReadOnlyList<string> excludeKeys) =>
        excludeKeys.Count > 0 && MatchesPathOrPrefix(dottedPath, excludeKeys);

    private static bool MatchesPathOrPrefix(string dottedPath, IReadOnlyList<string> patterns)
    {
        if (GlobMatcher.MatchesAny(patterns, dottedPath, '.', StringComparison.Ordinal))
        {
            return true;
        }

        // Allow "editor" to match flat dotted keys such as "editor.fontSize".
        var start = 0;
        while (true)
        {
            var dotIdx = dottedPath.IndexOf('.', start);
            if (dotIdx < 0)
            {
                return false;
            }

            if (GlobMatcher.MatchesAny(patterns, dottedPath[..dotIdx], '.', StringComparison.Ordinal))
            {
                return true;
            }

            start = dotIdx + 1;
        }
    }
}

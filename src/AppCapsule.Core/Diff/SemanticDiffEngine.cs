using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using AppCapsule.Core.Security;

namespace AppCapsule.Core.Diff;

/// <summary>
/// Produces noise-filtered structured <see cref="DiffChange"/> lists with secret redaction
/// and LCS-based unified contextual line diffs for plain-text configuration files.
/// </summary>
public sealed partial class SemanticDiffEngine
{
    private readonly SemanticNormalizer _normalizer = new();
    private readonly SecretScanner _secretScanner = new();

    [GeneratedRegex(
        @"-----BEGIN [A-Z0-9 \-]*PRIVATE KEY(?: BLOCK)?-----",
        RegexOptions.CultureInvariant)]
    private static partial Regex PemPrivateKeyHeaderRegex();

    [GeneratedRegex(
        @"-----END [A-Z0-9 \-]*PRIVATE KEY(?: BLOCK)?-----",
        RegexOptions.CultureInvariant)]
    private static partial Regex PemPrivateKeyFooterRegex();

    /// <summary>
    /// Compares <paramref name="oldContent"/> and <paramref name="newContent"/> after applying
    /// <paramref name="options"/> exclusions for <paramref name="format"/>, redacting secrets and
    /// preserving <see cref="SecretScanner.ScrubSentinel"/> cleanly.
    /// </summary>
    public IReadOnlyList<DiffChange> DiffStructured(
        string oldContent,
        string newContent,
        SemanticFormat format,
        SemanticNormalizationOptions options)
    {
        SemanticNormalizer.ValidateInputs(oldContent, options);
        ArgumentNullException.ThrowIfNull(newContent);

        return format switch
        {
            SemanticFormat.Json => DiffJsonLike(oldContent, newContent, SemanticFormat.Json, options),
            SemanticFormat.SqliteKv => DiffJsonLike(oldContent, newContent, SemanticFormat.SqliteKv, options),
            SemanticFormat.Ini => DiffIni(oldContent, newContent, options),
            SemanticFormat.Xml => DiffXml(oldContent, newContent, options),
            SemanticFormat.Registry => DiffRegistry(oldContent, newContent, options),
            SemanticFormat.PlainText => DiffPlainTextAsStructured(oldContent, newContent),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unsupported semantic format.")
        };
    }

    /// <summary>
    /// Computes an LCS-based unified contextual diff across lines of <paramref name="oldText"/>
    /// and <paramref name="newText"/>. Returns an empty list when normalized line sequences match.
    /// </summary>
    public IReadOnlyList<string> DiffUnifiedLines(
        string oldText,
        string newText,
        int contextLines = 3)
    {
        ArgumentNullException.ThrowIfNull(oldText);
        ArgumentNullException.ThrowIfNull(newText);
        ArgumentOutOfRangeException.ThrowIfNegative(contextLines);

        var oldLines = SplitLinesForUnifiedDiff(oldText);
        var newLines = SplitLinesForUnifiedDiff(newText);

        var ops = ComputeEditOps(oldLines, newLines);
        if (!ops.Any(static op => op.Kind != EditOpKind.Equal))
        {
            return [];
        }

        return FormatUnifiedHunks(ops, oldLines, newLines, contextLines);
    }

    private IReadOnlyList<DiffChange> DiffJsonLike(
        string oldContent,
        string newContent,
        SemanticFormat format,
        SemanticNormalizationOptions options)
    {
        var oldNorm = _normalizer.Normalize(oldContent, format, options);
        var newNorm = _normalizer.Normalize(newContent, format, options);

        var oldLeaves = ExtractJsonLeaves(oldNorm, StringComparer.Ordinal);
        var newLeaves = ExtractJsonLeaves(newNorm, StringComparer.Ordinal);

        return CompareLeaves(oldLeaves, newLeaves, StringComparer.Ordinal, disambiguateJsonStringKind: true);
    }

    private Dictionary<string, NormalizedLeaf> ExtractJsonLeaves(
        string normalizedJson,
        StringComparer pathComparer)
    {
        var result = new Dictionary<string, NormalizedLeaf>(pathComparer);
        if (string.IsNullOrWhiteSpace(normalizedJson))
        {
            return result;
        }

        var scrubbedJson = _secretScanner
            .ScanAndScrubStructuredText(normalizedJson, SecretScanFormat.Json)
            .ScrubbedText;

        using var normDoc = JsonDocument.Parse(normalizedJson);
        using var scrubDoc = JsonDocument.Parse(scrubbedJson);

        FlattenJsonPair(normDoc.RootElement, scrubDoc.RootElement, string.Empty, result);
        return result;
    }

    private static void FlattenJsonPair(
        JsonElement normEl,
        JsonElement scrubEl,
        string path,
        Dictionary<string, NormalizedLeaf> output)
    {
        switch (normEl.ValueKind)
        {
            case JsonValueKind.Object:
            {
                var hasProps = false;
                foreach (var prop in normEl.EnumerateObject())
                {
                    hasProps = true;
                    var childPath = string.IsNullOrEmpty(path) ? prop.Name : $"{path}.{prop.Name}";
                    var scrubChild = scrubEl.ValueKind == JsonValueKind.Object &&
                                     scrubEl.TryGetProperty(prop.Name, out var found)
                        ? found
                        : prop.Value;

                    FlattenJsonPair(prop.Value, scrubChild, childPath, output);
                }

                if (!hasProps && !string.IsNullOrEmpty(path))
                {
                    output[path] = new NormalizedLeaf(path, "{}", "{}", "Object");
                }

                break;
            }

            case JsonValueKind.Array:
            {
                var normLen = normEl.GetArrayLength();
                if (normLen == 0)
                {
                    if (!string.IsNullOrEmpty(path))
                    {
                        output[path] = new NormalizedLeaf(path, "[]", "[]", "Array");
                    }

                    break;
                }

                for (var i = 0; i < normLen; i++)
                {
                    var normItem = normEl[i];
                    var scrubItem = scrubEl.ValueKind == JsonValueKind.Array && i < scrubEl.GetArrayLength()
                        ? scrubEl[i]
                        : normItem;

                    FlattenJsonPair(normItem, scrubItem, $"{path}[{i}]", output);
                }

                break;
            }

            default:
            {
                var key = string.IsNullOrEmpty(path) ? "$" : path;
                var rawVal = JsonScalarToString(normEl);
                var scrubVal = JsonScalarToString(scrubEl);
                output[key] = new NormalizedLeaf(key, rawVal, scrubVal, normEl.ValueKind.ToString());
                break;
            }
        }
    }

    private static string JsonScalarToString(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString() ?? string.Empty,
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        JsonValueKind.Null => "null",
        _ => element.GetRawText()
    };

    private IReadOnlyList<DiffChange> DiffIni(
        string oldContent,
        string newContent,
        SemanticNormalizationOptions options)
    {
        var oldNorm = _normalizer.Normalize(oldContent, SemanticFormat.Ini, options);
        var newNorm = _normalizer.Normalize(newContent, SemanticFormat.Ini, options);

        var oldLeaves = ExtractIniLeaves(oldNorm);
        var newLeaves = ExtractIniLeaves(newNorm);

        return CompareLeaves(oldLeaves, newLeaves, StringComparer.OrdinalIgnoreCase);
    }

    private Dictionary<string, NormalizedLeaf> ExtractIniLeaves(string normalizedIni)
    {
        var result = new Dictionary<string, NormalizedLeaf>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(normalizedIni))
        {
            return result;
        }

        var scrubbedIni = _secretScanner
            .ScanAndScrubStructuredText(normalizedIni, SecretScanFormat.Ini)
            .ScrubbedText;

        var normModel = SemanticNormalizer.ParseAndFilterIni(normalizedIni, SemanticNormalizationOptions.Empty);
        var scrubModel = SemanticNormalizer.ParseAndFilterIni(scrubbedIni, SemanticNormalizationOptions.Empty);

        var scrubLookup = BuildIniLookup(scrubModel);

        foreach (var entry in normModel.RootEntries)
        {
            var scrubVal = scrubLookup.TryGetValue(entry.Key, out var found) ? found : entry.Value;
            result[entry.Key] = new NormalizedLeaf(entry.Key, entry.Value, scrubVal);
        }

        foreach (var section in normModel.Sections)
        {
            foreach (var entry in section.Entries)
            {
                var path = $"{section.Name}.{entry.Key}";
                var scrubVal = scrubLookup.TryGetValue(path, out var found) ? found : entry.Value;
                result[path] = new NormalizedLeaf(path, entry.Value, scrubVal);
            }
        }

        return result;
    }

    private static Dictionary<string, string> BuildIniLookup(SemanticNormalizer.IniDocumentModel model)
    {
        var lookup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in model.RootEntries)
        {
            lookup[entry.Key] = entry.Value;
        }

        foreach (var section in model.Sections)
        {
            foreach (var entry in section.Entries)
            {
                lookup[$"{section.Name}.{entry.Key}"] = entry.Value;
            }
        }

        return lookup;
    }

    private IReadOnlyList<DiffChange> DiffXml(
        string oldContent,
        string newContent,
        SemanticNormalizationOptions options)
    {
        var oldNormXml = _normalizer.Normalize(oldContent, SemanticFormat.Xml, options);
        var newNormXml = _normalizer.Normalize(newContent, SemanticFormat.Xml, options);

        var oldScrubXml = string.IsNullOrWhiteSpace(oldNormXml)
            ? string.Empty
            : _secretScanner.ScanAndScrubStructuredText(oldNormXml, SecretScanFormat.Xml).ScrubbedText;
        var newScrubXml = string.IsNullOrWhiteSpace(newNormXml)
            ? string.Empty
            : _secretScanner.ScanAndScrubStructuredText(newNormXml, SecretScanFormat.Xml).ScrubbedText;

        var oldNormRoot = string.IsNullOrWhiteSpace(oldNormXml) ? null : XDocument.Parse(oldNormXml).Root;
        var oldScrubRoot = string.IsNullOrWhiteSpace(oldScrubXml) ? null : XDocument.Parse(oldScrubXml).Root;
        var newNormRoot = string.IsNullOrWhiteSpace(newNormXml) ? null : XDocument.Parse(newNormXml).Root;
        var newScrubRoot = string.IsNullOrWhiteSpace(newScrubXml) ? null : XDocument.Parse(newScrubXml).Root;

        var maxSiblingCounts = new Dictionary<(string ParentPath, string Ns, string LocalName), int>();
        CollectXmlSiblingTagCounts(oldNormRoot, parentPath: string.Empty, maxSiblingCounts);
        CollectXmlSiblingTagCounts(newNormRoot, parentPath: string.Empty, maxSiblingCounts);

        var oldLeaves = new Dictionary<string, NormalizedLeaf>(StringComparer.Ordinal);
        if (oldNormRoot is not null)
        {
            FlattenXmlElement(
                oldNormRoot,
                oldScrubRoot ?? oldNormRoot,
                oldNormRoot.Name.LocalName,
                oldNormRoot.Name.LocalName,
                maxSiblingCounts,
                oldLeaves);
        }

        var newLeaves = new Dictionary<string, NormalizedLeaf>(StringComparer.Ordinal);
        if (newNormRoot is not null)
        {
            FlattenXmlElement(
                newNormRoot,
                newScrubRoot ?? newNormRoot,
                newNormRoot.Name.LocalName,
                newNormRoot.Name.LocalName,
                maxSiblingCounts,
                newLeaves);
        }

        return CompareLeaves(oldLeaves, newLeaves, StringComparer.Ordinal);
    }

    private static void CollectXmlSiblingTagCounts(
        XElement? element,
        string parentPath,
        Dictionary<(string ParentPath, string Ns, string LocalName), int> maxCounts)
    {
        if (element is null)
        {
            return;
        }

        var elementPath = string.IsNullOrEmpty(parentPath)
            ? element.Name.LocalName
            : $"{parentPath}.{element.Name.LocalName}";

        var localCounts = new Dictionary<(string Ns, string LocalName), int>();
        foreach (var child in element.Elements())
        {
            var tagKey = (child.Name.NamespaceName, child.Name.LocalName);
            localCounts[tagKey] = localCounts.GetValueOrDefault(tagKey) + 1;
        }

        foreach (var (tagKey, count) in localCounts)
        {
            var fullKey = (elementPath, tagKey.Ns, tagKey.LocalName);
            if (!maxCounts.TryGetValue(fullKey, out var existing) || count > existing)
            {
                maxCounts[fullKey] = count;
            }
        }

        foreach (var child in element.Elements())
        {
            CollectXmlSiblingTagCounts(child, elementPath, maxCounts);
        }
    }

    private static void FlattenXmlElement(
        XElement normElement,
        XElement scrubElement,
        string currentPath,
        string structuralPath,
        Dictionary<(string ParentPath, string Ns, string LocalName), int> maxSiblingCounts,
        Dictionary<string, NormalizedLeaf> output)
    {
        var hasAttributes = false;
        foreach (var attr in normElement.Attributes())
        {
            if (attr.IsNamespaceDeclaration)
            {
                continue;
            }

            hasAttributes = true;
            var attrPath = $"{currentPath}.@{attr.Name.LocalName}";
            var scrubAttrVal = scrubElement.Attribute(attr.Name)?.Value ?? attr.Value;
            output[attrPath] = new NormalizedLeaf(attrPath, attr.Value, scrubAttrVal);
        }

        var normChildren = normElement.Elements().ToList();
        if (normChildren.Count == 0)
        {
            var normText = normElement.Value;
            var scrubText = scrubElement.Value;
            if (normText.Length > 0 || !hasAttributes)
            {
                output[currentPath] = new NormalizedLeaf(currentPath, normText, scrubText);
            }

            return;
        }

        var scrubChildren = scrubElement.Elements().ToList();

        // Group sibling indices and optional key/name/id attributes per tag name.
        var usedSegments = new HashSet<string>(StringComparer.Ordinal);
        var tagCounters = new Dictionary<(string Ns, string LocalName), int>();

        for (var i = 0; i < normChildren.Count; i++)
        {
            var child = normChildren[i];
            var scrubChild = i < scrubChildren.Count && scrubChildren[i].Name == child.Name
                ? scrubChildren[i]
                : child;

            var tagKey = (child.Name.NamespaceName, child.Name.LocalName);
            var index = tagCounters.GetValueOrDefault(tagKey);
            tagCounters[tagKey] = index + 1;

            var needsDisambiguation =
                maxSiblingCounts.TryGetValue((structuralPath, tagKey.NamespaceName, tagKey.LocalName), out var maxCount) &&
                maxCount > 1;

            string segment;
            if (!needsDisambiguation)
            {
                segment = child.Name.LocalName;
            }
            else
            {
                var qualifier = TryGetXmlQualifierAttribute(child);
                var candidate = qualifier is not null
                    ? $"{child.Name.LocalName}[{qualifier}]"
                    : $"{child.Name.LocalName}[{index}]";

                segment = usedSegments.Add(candidate)
                    ? candidate
                    : $"{child.Name.LocalName}[{index}]";
            }

            FlattenXmlElement(
                child,
                scrubChild,
                $"{currentPath}.{segment}",
                $"{structuralPath}.{child.Name.LocalName}",
                maxSiblingCounts,
                output);
        }
    }

    private static string? TryGetXmlQualifierAttribute(XElement element)
    {
        foreach (var candidateName in new[] { "key", "name", "id" })
        {
            var attr = element.Attributes().FirstOrDefault(a =>
                !a.IsNamespaceDeclaration &&
                string.Equals(a.Name.LocalName, candidateName, StringComparison.OrdinalIgnoreCase));

            if (attr is not null && !string.IsNullOrWhiteSpace(attr.Value))
            {
                return attr.Value;
            }
        }

        return null;
    }

    private IReadOnlyList<DiffChange> DiffRegistry(
        string oldContent,
        string newContent,
        SemanticNormalizationOptions options)
    {
        var oldLeaves = ExtractRegistryLeaves(oldContent, options);
        var newLeaves = ExtractRegistryLeaves(newContent, options);

        return CompareLeaves(oldLeaves, newLeaves, StringComparer.OrdinalIgnoreCase);
    }

    private Dictionary<string, NormalizedLeaf> ExtractRegistryLeaves(
        string content,
        SemanticNormalizationOptions options)
    {
        var result = new Dictionary<string, NormalizedLeaf>(StringComparer.OrdinalIgnoreCase);
        var cleaned = SemanticNormalizer.StripUtf8Bom(content);
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return result;
        }

        if (cleaned.TrimStart().StartsWith('{'))
        {
            using var doc = JsonDocument.Parse(cleaned, SemanticNormalizer.JsoncOptions);

            if (SemanticNormalizer.TryParseRegistrySnapshot(doc.RootElement, out var rawSnapshot))
            {
                var filtered = SemanticNormalizer.FilterRegistrySnapshot(rawSnapshot, options);
                var scrubbedMap = ScanRegistrySnapshotValues(filtered);

                foreach (var (subKey, entries) in filtered.Keys)
                {
                    var dotSubKey = subKey.Replace('\\', '.');
                    foreach (var entry in entries)
                    {
                        var path = string.IsNullOrEmpty(dotSubKey)
                            ? entry.Name
                            : $"{dotSubKey}.{entry.Name}";
                        var scrubVal = scrubbedMap.TryGetValue((subKey, entry.Name), out var found)
                            ? found
                            : entry.ValueData;

                        result[path] = new NormalizedLeaf(
                            path,
                            entry.ValueData,
                            scrubVal,
                            entry.Kind.ToLowerInvariant());
                    }
                }

                return result;
            }

            var normJson = SemanticNormalizer.NormalizeRegistry(cleaned, options, foldKeysToLowercase: false);
            return ExtractJsonLeaves(normJson, StringComparer.OrdinalIgnoreCase);
        }

        var normModel = SemanticNormalizer.ParseAndFilterRegText(cleaned, options);
        if (normModel.Keys.Count == 0)
        {
            return result;
        }

        var scrubbedReg = _secretScanner
            .ScanAndScrubStructuredText(cleaned, SecretScanFormat.Registry)
            .ScrubbedText;
        var scrubModel = SemanticNormalizer.ParseAndFilterRegText(scrubbedReg, options);

        var scrubLookup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (keyPath, values) in scrubModel.Keys)
        {
            var dotKey = keyPath.Replace('\\', '.');
            foreach (var (name, rawVal) in values)
            {
                scrubLookup[$"{dotKey}.{name}"] = UnwrapRegLeafValue(rawVal);
            }
        }

        foreach (var (keyPath, values) in normModel.Keys)
        {
            var dotKey = keyPath.Replace('\\', '.');
            foreach (var (name, rawVal) in values)
            {
                var path = $"{dotKey}.{name}";
                var unwrapped = UnwrapRegLeafValue(rawVal);
                var scrubVal = scrubLookup.TryGetValue(path, out var found) ? found : unwrapped;
                result[path] = new NormalizedLeaf(path, unwrapped, scrubVal);
            }
        }

        return result;
    }

    private static string UnwrapRegLeafValue(string rawValue)
    {
        if (rawValue.Length >= 2 && rawValue[0] == '"' && rawValue[^1] == '"')
        {
            return rawValue[1..^1]
                .Replace("\\\"", "\"", StringComparison.Ordinal)
                .Replace("\\\\", "\\", StringComparison.Ordinal);
        }

        return rawValue;
    }

    private Dictionary<(string SubKey, string Name), string> ScanRegistrySnapshotValues(
        SemanticNormalizer.RegistrySnapshotModel snapshot)
    {
        var result = new Dictionary<(string SubKey, string Name), string>(RegistryEntryKeyComparer.Instance);

        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = false }))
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

        var syntheticJson = Encoding.UTF8.GetString(stream.ToArray());
        var scrubbedJson = _secretScanner
            .ScanAndScrubStructuredText(syntheticJson, SecretScanFormat.Json)
            .ScrubbedText;

        using var doc = JsonDocument.Parse(scrubbedJson);
        foreach (var subKeyProp in doc.RootElement.EnumerateObject())
        {
            foreach (var entryProp in subKeyProp.Value.EnumerateObject())
            {
                result[(subKeyProp.Name, entryProp.Name)] = entryProp.Value.GetString() ?? string.Empty;
            }
        }

        return result;
    }

    private IReadOnlyList<DiffChange> DiffPlainTextAsStructured(string oldContent, string newContent)
    {
        var oldLines = SplitLinesForUnifiedDiff(oldContent);
        var newLines = SplitLinesForUnifiedDiff(newContent);
        var oldScrubLines = ScrubPlainTextLinesLineByLine(oldLines);
        var newScrubLines = ScrubPlainTextLinesLineByLine(newLines);

        var ops = ComputeEditOps(oldLines, newLines);
        var changes = new List<DiffChange>();

        for (var i = 0; i < ops.Count; i++)
        {
            if (ops[i].Kind == EditOpKind.Equal)
            {
                continue;
            }

            var deletes = new List<int>();
            var inserts = new List<int>();
            while (i < ops.Count && ops[i].Kind != EditOpKind.Equal)
            {
                if (ops[i].Kind == EditOpKind.Delete)
                {
                    deletes.Add(ops[i].OldIndex);
                }
                else
                {
                    inserts.Add(ops[i].NewIndex);
                }

                i++;
            }

            i--;

            var paired = Math.Min(deletes.Count, inserts.Count);
            for (var p = 0; p < paired; p++)
            {
                var oldIdx = deletes[p];
                var newIdx = inserts[p];
                var oldRaw = oldLines[oldIdx];
                var newRaw = newLines[newIdx];
                var oldScr = oldScrubLines[oldIdx];
                var newScr = newScrubLines[newIdx];

                var oldReported = RedactValueIfNeeded(oldRaw, oldScr);
                var newReported = RedactValueIfNeeded(newRaw, newScr);
                if (!AreSentinelEquivalent(oldRaw, oldScr, newRaw, newScr))
                {
                    changes.Add(new DiffChange($"line:{oldIdx + 1}", DiffChangeKind.Modified, oldReported, newReported));
                }
            }

            for (var p = paired; p < deletes.Count; p++)
            {
                var oldIdx = deletes[p];
                var oldRaw = oldLines[oldIdx];
                var oldScr = oldScrubLines[oldIdx];
                changes.Add(new DiffChange($"line:{oldIdx + 1}", DiffChangeKind.Removed, RedactValueIfNeeded(oldRaw, oldScr), null));
            }

            for (var p = paired; p < inserts.Count; p++)
            {
                var newIdx = inserts[p];
                var newRaw = newLines[newIdx];
                var newScr = newScrubLines[newIdx];
                changes.Add(new DiffChange($"line:{newIdx + 1}", DiffChangeKind.Added, null, RedactValueIfNeeded(newRaw, newScr)));
            }
        }

        return changes.AsReadOnly();
    }

    private string[] ScrubPlainTextLinesLineByLine(string[] lines)
    {
        var scrubbed = new string[lines.Length];
        var inPemBlock = false;

        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            if (PemPrivateKeyHeaderRegex().IsMatch(line))
            {
                scrubbed[i] = SecretScanner.ScrubSentinel;
                if (!PemPrivateKeyFooterRegex().IsMatch(line))
                {
                    inPemBlock = true;
                }

                continue;
            }

            if (inPemBlock)
            {
                scrubbed[i] = SecretScanner.ScrubSentinel;
                if (PemPrivateKeyFooterRegex().IsMatch(line))
                {
                    inPemBlock = false;
                }

                continue;
            }

            scrubbed[i] = string.IsNullOrWhiteSpace(line)
                ? line
                : _secretScanner.ScanAndScrubStructuredText(line, SecretScanFormat.PlainText).ScrubbedText;
        }

        return scrubbed;
    }

    private static IReadOnlyList<DiffChange> CompareLeaves(
        Dictionary<string, NormalizedLeaf> oldLeaves,
        Dictionary<string, NormalizedLeaf> newLeaves,
        StringComparer keyComparer,
        bool disambiguateJsonStringKind = false)
    {
        var changes = new List<DiffChange>();

        foreach (var (key, oldLeaf) in oldLeaves)
        {
            if (!newLeaves.TryGetValue(key, out var newLeaf))
            {
                var oldReported = RedactValueIfNeeded(oldLeaf.RawValue, oldLeaf.ScrubbedValue);
                changes.Add(new DiffChange(oldLeaf.Path, DiffChangeKind.Removed, oldReported, null));
                continue;
            }

            if (string.Equals(oldLeaf.RawValue, newLeaf.RawValue, StringComparison.Ordinal) &&
                string.Equals(oldLeaf.KindTag, newLeaf.KindTag, StringComparison.Ordinal))
            {
                continue;
            }

            if (AreSentinelEquivalent(oldLeaf.RawValue, oldLeaf.ScrubbedValue, newLeaf.RawValue, newLeaf.ScrubbedValue) &&
                string.Equals(oldLeaf.KindTag, newLeaf.KindTag, StringComparison.Ordinal))
            {
                continue;
            }

            var oldDisplay = RedactValueIfNeeded(oldLeaf.RawValue, oldLeaf.ScrubbedValue);
            var newDisplay = RedactValueIfNeeded(newLeaf.RawValue, newLeaf.ScrubbedValue);

            if (string.Equals(oldDisplay, newDisplay, StringComparison.Ordinal) &&
                !string.Equals(oldLeaf.KindTag, newLeaf.KindTag, StringComparison.Ordinal) &&
                oldDisplay != SecretScanner.ScrubSentinel)
            {
                if (disambiguateJsonStringKind)
                {
                    if (oldLeaf.KindTag == nameof(JsonValueKind.String))
                    {
                        oldDisplay = $"\"{oldDisplay}\"";
                    }

                    if (newLeaf.KindTag == nameof(JsonValueKind.String))
                    {
                        newDisplay = $"\"{newDisplay}\"";
                    }
                }
                else
                {
                    if (!string.IsNullOrEmpty(oldLeaf.KindTag))
                    {
                        oldDisplay = $"{oldLeaf.KindTag}:{oldDisplay}";
                    }

                    if (!string.IsNullOrEmpty(newLeaf.KindTag))
                    {
                        newDisplay = $"{newLeaf.KindTag}:{newDisplay}";
                    }
                }
            }

            changes.Add(new DiffChange(oldLeaf.Path, DiffChangeKind.Modified, oldDisplay, newDisplay));
        }

        foreach (var (key, newLeaf) in newLeaves)
        {
            if (oldLeaves.ContainsKey(key))
            {
                continue;
            }

            var newReported = RedactValueIfNeeded(newLeaf.RawValue, newLeaf.ScrubbedValue);
            changes.Add(new DiffChange(newLeaf.Path, DiffChangeKind.Added, null, newReported));
        }

        changes.Sort((left, right) =>
        {
            var cmp = keyComparer.Compare(left.Path, right.Path);
            return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(left.Path, right.Path);
        });

        return changes.AsReadOnly();
    }

    private static bool AreSentinelEquivalent(
        string oldRaw,
        string oldScrubbed,
        string newRaw,
        string newScrubbed)
    {
        var oldIsSentinel = oldRaw.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal);
        var newIsSentinel = newRaw.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal);
        if (!oldIsSentinel && !newIsSentinel)
        {
            return false;
        }

        var oldCanonical = NormalizeSentinelComparable(oldScrubbed);
        var newCanonical = NormalizeSentinelComparable(newScrubbed);
        if (!oldCanonical.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal) ||
            !newCanonical.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal))
        {
            return false;
        }

        return string.Equals(oldCanonical, newCanonical, StringComparison.Ordinal);
    }

    private static string NormalizeSentinelComparable(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Length >= 2 &&
            ((trimmed[0] == '"' && trimmed[^1] == '"') ||
             (trimmed[0] == '\'' && trimmed[^1] == '\'')))
        {
            return trimmed[1..^1];
        }

        const string doubleQuotedSentinel = $"\"{SecretScanner.ScrubSentinel}\"";
        const string singleQuotedSentinel = $"'{SecretScanner.ScrubSentinel}'";
        if (trimmed.EndsWith(doubleQuotedSentinel, StringComparison.Ordinal))
        {
            return string.Concat(trimmed.AsSpan(0, trimmed.Length - doubleQuotedSentinel.Length), SecretScanner.ScrubSentinel);
        }

        if (trimmed.EndsWith(singleQuotedSentinel, StringComparison.Ordinal))
        {
            return string.Concat(trimmed.AsSpan(0, trimmed.Length - singleQuotedSentinel.Length), SecretScanner.ScrubSentinel);
        }

        return trimmed;
    }

    private static string RedactValueIfNeeded(string rawValue, string scrubbedValue)
    {
        if (rawValue.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal) ||
            scrubbedValue.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal))
        {
            return SecretScanner.ScrubSentinel;
        }

        return rawValue;
    }

    private static string[] SplitLinesForUnifiedDiff(string text)
    {
        var normalized = SemanticNormalizer.NormalizeLineEndings(SemanticNormalizer.StripUtf8Bom(text));
        if (normalized.Length == 0)
        {
            return [];
        }

        if (normalized[^1] == '\n')
        {
            normalized = normalized[..^1];
            if (normalized.Length == 0)
            {
                return [string.Empty];
            }
        }

        return normalized.Split('\n');
    }

    private static List<EditOp> ComputeEditOps(string[] oldLines, string[] newLines)
    {
        var prefix = 0;
        var minLen = Math.Min(oldLines.Length, newLines.Length);
        while (prefix < minLen && string.Equals(oldLines[prefix], newLines[prefix], StringComparison.Ordinal))
        {
            prefix++;
        }

        var oldEnd = oldLines.Length;
        var newEnd = newLines.Length;
        while (oldEnd > prefix &&
               newEnd > prefix &&
               string.Equals(oldLines[oldEnd - 1], newLines[newEnd - 1], StringComparison.Ordinal))
        {
            oldEnd--;
            newEnd--;
        }

        var ops = new List<EditOp>(Math.Max(oldLines.Length, newLines.Length));
        for (var i = 0; i < prefix; i++)
        {
            ops.Add(new EditOp(EditOpKind.Equal, i, i));
        }

        var midOldLen = oldEnd - prefix;
        var midNewLen = newEnd - prefix;

        if (midOldLen == 0)
        {
            for (var j = prefix; j < newEnd; j++)
            {
                ops.Add(new EditOp(EditOpKind.Insert, -1, j));
            }
        }
        else if (midNewLen == 0)
        {
            for (var i = prefix; i < oldEnd; i++)
            {
                ops.Add(new EditOp(EditOpKind.Delete, i, -1));
            }
        }
        else if ((long)midOldLen * midNewLen <= 4_000_000)
        {
            AppendLcsDpOps(oldLines, newLines, prefix, midOldLen, midNewLen, ops);
        }
        else
        {
            AppendHirschbergOps(oldLines, newLines, prefix, oldEnd, prefix, newEnd, ops);
        }

        var suffixCount = oldLines.Length - oldEnd;
        for (var k = 0; k < suffixCount; k++)
        {
            ops.Add(new EditOp(EditOpKind.Equal, oldEnd + k, newEnd + k));
        }

        return ops;
    }

    private static void AppendLcsDpOps(
        string[] oldLines,
        string[] newLines,
        int offset,
        int m,
        int n,
        List<EditOp> ops)
    {
        var stride = n + 1;
        var dp = new int[(m + 1) * stride];

        for (var i = m - 1; i >= 0; i--)
        {
            var oldLine = oldLines[offset + i];
            var rowOffset = i * stride;
            var nextRowOffset = (i + 1) * stride;

            for (var j = n - 1; j >= 0; j--)
            {
                dp[rowOffset + j] = string.Equals(oldLine, newLines[offset + j], StringComparison.Ordinal)
                    ? dp[nextRowOffset + j + 1] + 1
                    : Math.Max(dp[nextRowOffset + j], dp[rowOffset + j + 1]);
            }
        }

        var x = 0;
        var y = 0;
        while (x < m && y < n)
        {
            if (string.Equals(oldLines[offset + x], newLines[offset + y], StringComparison.Ordinal))
            {
                ops.Add(new EditOp(EditOpKind.Equal, offset + x, offset + y));
                x++;
                y++;
            }
            else if (dp[(x + 1) * stride + y] >= dp[x * stride + (y + 1)])
            {
                ops.Add(new EditOp(EditOpKind.Delete, offset + x, -1));
                x++;
            }
            else
            {
                ops.Add(new EditOp(EditOpKind.Insert, -1, offset + y));
                y++;
            }
        }

        while (x < m)
        {
            ops.Add(new EditOp(EditOpKind.Delete, offset + x, -1));
            x++;
        }

        while (y < n)
        {
            ops.Add(new EditOp(EditOpKind.Insert, -1, offset + y));
            y++;
        }
    }

    private static void AppendHirschbergOps(
        string[] oldLines,
        string[] newLines,
        int oldStart,
        int oldEnd,
        int newStart,
        int newEnd,
        List<EditOp> ops)
    {
        var m = oldEnd - oldStart;
        var n = newEnd - newStart;

        if (m == 0)
        {
            for (var j = newStart; j < newEnd; j++)
            {
                ops.Add(new EditOp(EditOpKind.Insert, -1, j));
            }

            return;
        }

        if (n == 0)
        {
            for (var i = oldStart; i < oldEnd; i++)
            {
                ops.Add(new EditOp(EditOpKind.Delete, i, -1));
            }

            return;
        }

        if (m == 1)
        {
            var target = oldLines[oldStart];
            var matchIdx = -1;
            for (var j = newStart; j < newEnd; j++)
            {
                if (string.Equals(target, newLines[j], StringComparison.Ordinal))
                {
                    matchIdx = j;
                    break;
                }
            }

            if (matchIdx < 0)
            {
                ops.Add(new EditOp(EditOpKind.Delete, oldStart, -1));
                for (var j = newStart; j < newEnd; j++)
                {
                    ops.Add(new EditOp(EditOpKind.Insert, -1, j));
                }
            }
            else
            {
                for (var j = newStart; j < matchIdx; j++)
                {
                    ops.Add(new EditOp(EditOpKind.Insert, -1, j));
                }

                ops.Add(new EditOp(EditOpKind.Equal, oldStart, matchIdx));
                for (var j = matchIdx + 1; j < newEnd; j++)
                {
                    ops.Add(new EditOp(EditOpKind.Insert, -1, j));
                }
            }

            return;
        }

        var mid = oldStart + (m / 2);
        var forwardScores = ComputeLcsLastRowForward(oldLines, newLines, oldStart, mid, newStart, newEnd);
        var reverseScores = ComputeLcsLastRowReverse(oldLines, newLines, mid, oldEnd, newStart, newEnd);

        var bestSplit = 0;
        var bestScore = -1;
        for (var k = 0; k <= n; k++)
        {
            var score = forwardScores[k] + reverseScores[n - k];
            if (score > bestScore)
            {
                bestScore = score;
                bestSplit = k;
            }
        }

        var newMid = newStart + bestSplit;
        AppendHirschbergOps(oldLines, newLines, oldStart, mid, newStart, newMid, ops);
        AppendHirschbergOps(oldLines, newLines, mid, oldEnd, newMid, newEnd, ops);
    }

    private static int[] ComputeLcsLastRowForward(
        string[] oldLines,
        string[] newLines,
        int oldStart,
        int oldEnd,
        int newStart,
        int newEnd)
    {
        var n = newEnd - newStart;
        var prev = new int[n + 1];
        var curr = new int[n + 1];

        for (var i = oldStart; i < oldEnd; i++)
        {
            var oldLine = oldLines[i];
            for (var j = 1; j <= n; j++)
            {
                curr[j] = string.Equals(oldLine, newLines[newStart + j - 1], StringComparison.Ordinal)
                    ? prev[j - 1] + 1
                    : Math.Max(curr[j - 1], prev[j]);
            }

            (prev, curr) = (curr, prev);
            Array.Clear(curr);
        }

        return prev;
    }

    private static int[] ComputeLcsLastRowReverse(
        string[] oldLines,
        string[] newLines,
        int oldStart,
        int oldEnd,
        int newStart,
        int newEnd)
    {
        var n = newEnd - newStart;
        var prev = new int[n + 1];
        var curr = new int[n + 1];

        for (var i = oldEnd - 1; i >= oldStart; i--)
        {
            var oldLine = oldLines[i];
            for (var j = 1; j <= n; j++)
            {
                curr[j] = string.Equals(oldLine, newLines[newEnd - j], StringComparison.Ordinal)
                    ? prev[j - 1] + 1
                    : Math.Max(curr[j - 1], prev[j]);
            }

            (prev, curr) = (curr, prev);
            Array.Clear(curr);
        }

        return prev;
    }

    private static IReadOnlyList<string> FormatUnifiedHunks(
        List<EditOp> ops,
        string[] oldLines,
        string[] newLines,
        int contextLines)
    {
        var editIndices = new List<int>();
        for (var i = 0; i < ops.Count; i++)
        {
            if (ops[i].Kind != EditOpKind.Equal)
            {
                editIndices.Add(i);
            }
        }

        var output = new List<string>();
        var idx = 0;

        while (idx < editIndices.Count)
        {
            var firstEdit = editIndices[idx];
            var lastEdit = firstEdit;

            while (idx + 1 < editIndices.Count)
            {
                var nextEdit = editIndices[idx + 1];
                var equalBetween = nextEdit - lastEdit - 1;
                if (equalBetween <= 2 * contextLines)
                {
                    idx++;
                    lastEdit = nextEdit;
                }
                else
                {
                    break;
                }
            }

            var opStart = Math.Max(0, firstEdit - contextLines);
            var opEnd = Math.Min(ops.Count - 1, lastEdit + contextLines);

            var oldCursorBefore = 0;
            var newCursorBefore = 0;
            for (var k = 0; k < opStart; k++)
            {
                if (ops[k].Kind is EditOpKind.Equal or EditOpKind.Delete)
                {
                    oldCursorBefore++;
                }

                if (ops[k].Kind is EditOpKind.Equal or EditOpKind.Insert)
                {
                    newCursorBefore++;
                }
            }

            var oldCount = 0;
            var newCount = 0;
            for (var k = opStart; k <= opEnd; k++)
            {
                if (ops[k].Kind is EditOpKind.Equal or EditOpKind.Delete)
                {
                    oldCount++;
                }

                if (ops[k].Kind is EditOpKind.Equal or EditOpKind.Insert)
                {
                    newCount++;
                }
            }

            var oldStart = oldCount > 0 ? oldCursorBefore + 1 : oldCursorBefore;
            var newStart = newCount > 0 ? newCursorBefore + 1 : newCursorBefore;
            output.Add($"@@ -{oldStart},{oldCount} +{newStart},{newCount} @@");

            var kCursor = opStart;
            while (kCursor <= opEnd)
            {
                var op = ops[kCursor];
                if (op.Kind == EditOpKind.Equal)
                {
                    output.Add($" {oldLines[op.OldIndex]}");
                    kCursor++;
                    continue;
                }

                var pendingDeletes = new List<string>();
                var pendingInserts = new List<string>();
                while (kCursor <= opEnd && ops[kCursor].Kind != EditOpKind.Equal)
                {
                    var cur = ops[kCursor];
                    if (cur.Kind == EditOpKind.Delete)
                    {
                        pendingDeletes.Add($"-{oldLines[cur.OldIndex]}");
                    }
                    else
                    {
                        pendingInserts.Add($"+{newLines[cur.NewIndex]}");
                    }

                    kCursor++;
                }

                output.AddRange(pendingDeletes);
                output.AddRange(pendingInserts);
            }

            idx++;
        }

        return output.AsReadOnly();
    }

    private sealed record NormalizedLeaf(
        string Path,
        string RawValue,
        string ScrubbedValue,
        string? KindTag = null);

    private enum EditOpKind
    {
        Equal,
        Delete,
        Insert
    }

    private readonly record struct EditOp(EditOpKind Kind, int OldIndex, int NewIndex);

    private sealed class RegistryEntryKeyComparer : IEqualityComparer<(string SubKey, string Name)>
    {
        public static RegistryEntryKeyComparer Instance { get; } = new();

        public bool Equals((string SubKey, string Name) x, (string SubKey, string Name) y) =>
            string.Equals(x.SubKey, y.SubKey, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string SubKey, string Name) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.SubKey),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Name));
    }
}

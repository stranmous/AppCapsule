using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;

namespace AppCapsule.Core.Diff;

/// <summary>
/// Normalizes structured and plain-text configuration payloads into canonical, noise-filtered forms
/// and computes deterministic <c>normalized_sha256</c> digests for drift detection.
/// </summary>
public sealed class SemanticNormalizer
{
    internal static readonly JsonDocumentOptions JsoncOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    /// <summary>
    /// Strips noise keys/sections/values specified in <paramref name="options"/> and formats
    /// <paramref name="content"/> into a canonical, order-independent representation for <paramref name="format"/>.
    /// </summary>
    public string Normalize(
        string content,
        SemanticFormat format,
        SemanticNormalizationOptions options)
    {
        ValidateInputs(content, options);

        var cleaned = StripUtf8Bom(content);
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return format == SemanticFormat.PlainText ? NormalizeLineEndings(cleaned) : string.Empty;
        }

        return format switch
        {
            SemanticFormat.Json => NormalizeJson(cleaned, options),
            SemanticFormat.Ini => NormalizeIni(cleaned, options),
            SemanticFormat.Xml => NormalizeXml(cleaned, options),
            SemanticFormat.Registry => NormalizeRegistry(cleaned, options),
            SemanticFormat.SqliteKv => NormalizeSqliteKv(cleaned, options),
            SemanticFormat.PlainText => NormalizeLineEndings(cleaned),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unsupported semantic format.")
        };
    }

    /// <summary>
    /// Computes the lowercase 64-character hex SHA-256 digest of the canonicalized output produced by
    /// <see cref="Normalize"/>.
    /// </summary>
    public string ComputeNormalizedSha256(
        string content,
        SemanticFormat format,
        SemanticNormalizationOptions options)
    {
        var normalized = Normalize(content, format, options);
        var utf8Bytes = Encoding.UTF8.GetBytes(normalized);
        return Convert.ToHexStringLower(SHA256.HashData(utf8Bytes));
    }

    internal static void ValidateInputs(string content, SemanticNormalizationOptions options)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ExcludeKeys);
        ArgumentNullException.ThrowIfNull(options.ExcludeSections);
        ArgumentNullException.ThrowIfNull(options.ExcludeValues);
    }

    internal static string StripUtf8Bom(string content) =>
        content.Length > 0 && content[0] == '\uFEFF' ? content[1..] : content;

    internal static string NormalizeLineEndings(string text)
    {
        if (!text.Contains('\r', StringComparison.Ordinal))
        {
            return text;
        }

        return text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
    }

    internal static string NormalizeJson(string content, SemanticNormalizationOptions options)
    {
        using var doc = JsonDocument.Parse(content, JsoncOptions);
        var rootNode = BuildNormalizedJsonNode(
            doc.RootElement,
            currentPath: string.Empty,
            options.ExcludeKeys,
            additionalExcludePatterns: [],
            caseInsensitiveKeys: false,
            excludeByLeafName: [],
            isRoot: true);

        if (rootNode is null)
        {
            return "{}";
        }

        return WriteCanonicalJsonNode(rootNode);
    }

    internal static string NormalizeSqliteKv(string content, SemanticNormalizationOptions options)
    {
        using var doc = JsonDocument.Parse(content, JsoncOptions);

        if (doc.RootElement.ValueKind == JsonValueKind.Object)
        {
            var sorted = new SortedDictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (IsSqliteKeyExcluded(prop.Name, options))
                {
                    continue;
                }

                sorted[prop.Name] = prop.Value;
            }

            return WriteSortedSqliteKvMap(sorted, options);
        }

        if (doc.RootElement.ValueKind == JsonValueKind.Array)
        {
            var entries = new SortedDictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var element in doc.RootElement.EnumerateArray())
            {
                if (element.ValueKind == JsonValueKind.Object &&
                    TryGetPropertyIgnoreCase(element, "key", out var keyEl) &&
                    keyEl.ValueKind == JsonValueKind.String)
                {
                    var key = keyEl.GetString() ?? string.Empty;
                    if (IsSqliteKeyExcluded(key, options))
                    {
                        continue;
                    }

                    if (TryGetPropertyIgnoreCase(element, "value", out var valEl))
                    {
                        entries[key] = valEl;
                    }
                }
            }

            return WriteSortedSqliteKvMap(entries, options);
        }

        var scalarNode = BuildNormalizedJsonNode(
            doc.RootElement,
            string.Empty,
            options.ExcludeKeys,
            options.ExcludeValues,
            caseInsensitiveKeys: false,
            excludeByLeafName: [],
            isRoot: true);
        return WriteCanonicalJsonNode(scalarNode ?? JsonNodeValue.EmptyObject);
    }

    private static string WriteSortedSqliteKvMap(
        SortedDictionary<string, JsonElement> entries,
        SemanticNormalizationOptions options)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            foreach (var (key, val) in entries)
            {
                writer.WritePropertyName(key);
                var normalizedChild = BuildNormalizedJsonNode(
                    val,
                    currentPath: key,
                    options.ExcludeKeys,
                    options.ExcludeValues,
                    caseInsensitiveKeys: false,
                    excludeByLeafName: [],
                    isRoot: true);
                WriteJsonNode(writer, normalizedChild ?? JsonNodeValue.EmptyObject);
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    internal static string NormalizeIni(string content, SemanticNormalizationOptions options)
    {
        var model = ParseAndFilterIni(content, options);
        return RenderIni(model);
    }

    internal static IniDocumentModel ParseAndFilterIni(string content, SemanticNormalizationOptions options)
    {
        var normalizedNewlines = NormalizeLineEndings(content);
        var lines = normalizedNewlines.Split('\n');

        var rootEntries = new Dictionary<string, IniEntry>(StringComparer.OrdinalIgnoreCase);
        var sections = new Dictionary<string, IniSectionBuilder>(StringComparer.OrdinalIgnoreCase);
        IniSectionBuilder? currentSection = null;

        foreach (var rawLine in lines)
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed[0] is ';' or '#')
            {
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
            {
                var sectionName = trimmed[1..^1].Trim();
                if (!sections.TryGetValue(sectionName, out currentSection))
                {
                    currentSection = new IniSectionBuilder(sectionName);
                    sections[sectionName] = currentSection;
                }

                continue;
            }

            var eqIndex = rawLine.IndexOf('=');
            if (eqIndex > 0)
            {
                var key = rawLine[..eqIndex].Trim();
                var value = rawLine[(eqIndex + 1)..].Trim();
                if (currentSection is null)
                {
                    rootEntries[key] = new IniEntry(key, HasEquals: true, value);
                }
                else
                {
                    currentSection.HadOriginalEntries = true;
                    currentSection.Entries[key] = new IniEntry(key, HasEquals: true, value);
                }
            }
            else
            {
                if (currentSection is null)
                {
                    rootEntries[trimmed] = new IniEntry(trimmed, HasEquals: false, string.Empty);
                }
                else
                {
                    currentSection.HadOriginalEntries = true;
                    currentSection.Entries[trimmed] = new IniEntry(trimmed, HasEquals: false, string.Empty);
                }
            }
        }

        var filteredRoot = rootEntries.Values
            .Where(e => !IsIniKeyExcluded(sectionName: null, e.Key, options.ExcludeKeys))
            .OrderBy(static e => e.Key, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static e => e.Key, StringComparer.Ordinal)
            .ToList();

        var filteredSections = new List<IniSectionModel>();
        foreach (var section in sections.Values
                     .OrderBy(static s => s.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(static s => s.Name, StringComparer.Ordinal))
        {
            if (IsIniSectionExcluded(section.Name, options.ExcludeSections))
            {
                continue;
            }

            var keptEntries = section.Entries.Values
                .Where(e => !IsIniKeyExcluded(section.Name, e.Key, options.ExcludeKeys))
                .OrderBy(static e => e.Key, StringComparer.OrdinalIgnoreCase)
                .ThenBy(static e => e.Key, StringComparer.Ordinal)
                .ToList();

            if (section.HadOriginalEntries && keptEntries.Count == 0)
            {
                continue;
            }

            filteredSections.Add(new IniSectionModel(section.Name, keptEntries));
        }

        return new IniDocumentModel(filteredRoot, filteredSections);
    }

    private static string RenderIni(IniDocumentModel model)
    {
        var lines = new List<string>();
        foreach (var entry in model.RootEntries)
        {
            lines.Add(entry.HasEquals ? $"{entry.Key}={entry.Value}" : entry.Key);
        }

        foreach (var section in model.Sections)
        {
            lines.Add($"[{section.Name}]");
            foreach (var entry in section.Entries)
            {
                lines.Add(entry.HasEquals ? $"{entry.Key}={entry.Value}" : entry.Key);
            }
        }

        return string.Join('\n', lines);
    }

    internal static string NormalizeXml(string content, SemanticNormalizationOptions options)
    {
        var normalizedRoot = ParseAndNormalizeXmlRoot(content, options);
        if (normalizedRoot is null)
        {
            return string.Empty;
        }

        return RenderCanonicalXmlElement(normalizedRoot);
    }

    internal static XElement? ParseAndNormalizeXmlRoot(string content, SemanticNormalizationOptions options)
    {
        var doc = XDocument.Parse(content, LoadOptions.None);
        if (doc.Root is null)
        {
            return null;
        }

        return NormalizeXmlElement(doc.Root, parentDotPath: string.Empty, parentSlashPath: string.Empty, options);
    }

    internal static string RenderCanonicalXmlElement(XElement element)
    {
        var settings = new XmlWriterSettings
        {
            OmitXmlDeclaration = true,
            Indent = false,
            NewLineHandling = NewLineHandling.Replace,
            NewLineChars = "\n"
        };

        var sb = new StringBuilder();
        using (var writer = XmlWriter.Create(sb, settings))
        {
            element.Save(writer);
        }

        return sb.ToString();
    }

    private static XElement? NormalizeXmlElement(
        XElement element,
        string parentDotPath,
        string parentSlashPath,
        SemanticNormalizationOptions options)
    {
        var localName = element.Name.LocalName;
        var dotPath = string.IsNullOrEmpty(parentDotPath) ? localName : $"{parentDotPath}.{localName}";
        var slashPath = string.IsNullOrEmpty(parentSlashPath) ? localName : $"{parentSlashPath}/{localName}";

        if (IsXmlPathExcluded(dotPath, slashPath, options.ExcludeKeys) ||
            IsXmlPathExcluded(dotPath, slashPath, options.ExcludeSections))
        {
            return null;
        }

        var attrs = new List<XAttribute>();
        foreach (var attr in element.Attributes())
        {
            if (attr.IsNamespaceDeclaration)
            {
                attrs.Add(new XAttribute(attr.Name, attr.Value));
                continue;
            }

            var attrName = attr.Name.LocalName;
            var attrDot = $"{dotPath}.@{attrName}";
            var attrDotPlain = $"{dotPath}.{attrName}";
            var attrSlash = $"{slashPath}/@{attrName}";
            var attrSlashPlain = $"{slashPath}/{attrName}";

            if (IsXmlPathExcluded(attrDot, attrSlash, options.ExcludeKeys) ||
                IsXmlPathExcluded(attrDotPlain, attrSlashPlain, options.ExcludeKeys) ||
                IsXmlAttributeValueExcluded(attrName, attrDot, attrSlash, options.ExcludeValues))
            {
                continue;
            }

            attrs.Add(new XAttribute(attr.Name, attr.Value));
        }

        attrs.Sort(static (left, right) =>
        {
            var nsCmp = StringComparer.Ordinal.Compare(left.Name.NamespaceName, right.Name.NamespaceName);
            return nsCmp != 0
                ? nsCmp
                : StringComparer.Ordinal.Compare(left.Name.LocalName, right.Name.LocalName);
        });

        var originalChildren = element.Elements().ToList();
        var hadOriginalChildren = originalChildren.Count > 0;
        var normalizedChildren = new List<(XElement Element, string Rendered)>();

        foreach (var child in originalChildren)
        {
            var normalizedChild = NormalizeXmlElement(child, dotPath, slashPath, options);
            if (normalizedChild is not null)
            {
                normalizedChildren.Add((normalizedChild, RenderCanonicalXmlElement(normalizedChild)));
            }
        }

        var trimmedText = hadOriginalChildren
            ? string.Empty
            : GetConcatenatedTrimmedText(element);

        if (hadOriginalChildren &&
            normalizedChildren.Count == 0 &&
            attrs.Count == 0 &&
            trimmedText.Length == 0)
        {
            return null;
        }

        var result = new XElement(element.Name);
        foreach (var attr in attrs)
        {
            result.Add(attr);
        }

        if (normalizedChildren.Count > 0)
        {
            normalizedChildren.Sort(static (left, right) =>
            {
                var nsCmp = StringComparer.Ordinal.Compare(
                    left.Element.Name.NamespaceName,
                    right.Element.Name.NamespaceName);
                if (nsCmp != 0)
                {
                    return nsCmp;
                }

                var nameCmp = StringComparer.Ordinal.Compare(
                    left.Element.Name.LocalName,
                    right.Element.Name.LocalName);
                return nameCmp != 0
                    ? nameCmp
                    : StringComparer.Ordinal.Compare(left.Rendered, right.Rendered);
            });

            foreach (var (child, _) in normalizedChildren)
            {
                result.Add(child);
            }
        }
        else if (trimmedText.Length > 0)
        {
            result.Add(new XText(trimmedText));
        }

        return result;
    }

    private static string GetConcatenatedTrimmedText(XElement element)
    {
        var sb = new StringBuilder();
        foreach (var node in element.Nodes())
        {
            if (node is XText textNode)
            {
                sb.Append(textNode.Value);
            }
        }

        return sb.ToString().Trim();
    }

    internal static string NormalizeRegistry(
        string content,
        SemanticNormalizationOptions options,
        bool foldKeysToLowercase = true)
    {
        var trimmed = content.TrimStart();
        if (trimmed.StartsWith('{'))
        {
            using var doc = JsonDocument.Parse(content, JsoncOptions);
            if (TryParseRegistrySnapshot(doc.RootElement, out var snapshot))
            {
                var filtered = FilterRegistrySnapshot(snapshot, options);
                return RenderCanonicalRegistrySnapshotJson(filtered);
            }

            var rootNode = BuildNormalizedJsonNode(
                doc.RootElement,
                currentPath: string.Empty,
                options.ExcludeKeys,
                options.ExcludeSections,
                caseInsensitiveKeys: true,
                foldKeysToLowercase: foldKeysToLowercase,
                excludeByLeafName: options.ExcludeValues,
                isRoot: true,
                treatSeparatorsAsRegistry: true);

            return WriteCanonicalJsonNode(rootNode ?? JsonNodeValue.EmptyObject);
        }

        var regFile = ParseAndFilterRegText(content, options);
        return RenderCanonicalRegText(regFile);
    }

    internal static bool TryParseRegistrySnapshot(
        JsonElement root,
        out RegistrySnapshotModel snapshot)
    {
        if (root.ValueKind == JsonValueKind.Object &&
            TryGetPropertyIgnoreCase(root, "Keys", out var keysElement) &&
            keysElement.ValueKind == JsonValueKind.Object)
        {
            var rootPath = string.Empty;
            if (TryGetPropertyIgnoreCase(root, "RootPath", out var rootPathElement) &&
                rootPathElement.ValueKind == JsonValueKind.String)
            {
                rootPath = NormalizeRegistrySubKeyPath(rootPathElement.GetString() ?? string.Empty);
            }

            var keys = new Dictionary<string, List<RegistryEntryModel>>(StringComparer.OrdinalIgnoreCase);
            foreach (var subKeyProp in keysElement.EnumerateObject())
            {
                if (subKeyProp.Value.ValueKind != JsonValueKind.Array)
                {
                    snapshot = default!;
                    return false;
                }

                var subKey = NormalizeRegistrySubKeyPath(subKeyProp.Name);
                if (!keys.TryGetValue(subKey, out var entries))
                {
                    entries = [];
                    keys[subKey] = entries;
                }

                foreach (var entryEl in subKeyProp.Value.EnumerateArray())
                {
                    if (entryEl.ValueKind != JsonValueKind.Object)
                    {
                        snapshot = default!;
                        return false;
                    }

                    var name = TryGetPropertyIgnoreCase(entryEl, "Name", out var nameEl) &&
                               nameEl.ValueKind == JsonValueKind.String
                        ? nameEl.GetString() ?? string.Empty
                        : string.Empty;

                    var kind = TryGetPropertyIgnoreCase(entryEl, "Kind", out var kindEl) &&
                               kindEl.ValueKind == JsonValueKind.String
                        ? kindEl.GetString() ?? "String"
                        : "String";

                    var valueData = TryGetPropertyIgnoreCase(entryEl, "ValueData", out var valEl)
                        ? ExtractJsonElementAsString(valEl)
                        : string.Empty;

                    entries.Add(new RegistryEntryModel(name, kind, valueData));
                }
            }

            snapshot = new RegistrySnapshotModel(rootPath, keys);
            return true;
        }

        snapshot = default!;
        return false;
    }

    internal static RegistrySnapshotModel FilterRegistrySnapshot(
        RegistrySnapshotModel snapshot,
        SemanticNormalizationOptions options)
    {
        var filteredKeys = new Dictionary<string, List<RegistryEntryModel>>(StringComparer.OrdinalIgnoreCase);

        foreach (var (subKey, rawEntries) in snapshot.Keys
                     .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(static kv => kv.Key, StringComparer.Ordinal))
        {
            if (IsRegistrySubKeyExcluded(subKey, options))
            {
                continue;
            }

            var hadOriginalEntries = rawEntries.Count > 0;
            var deduped = new Dictionary<string, RegistryEntryModel>(StringComparer.OrdinalIgnoreCase);

            foreach (var entry in rawEntries)
            {
                if (!IsRegistryValueIncluded(snapshot.RootPath, subKey, entry.Name, options))
                {
                    continue;
                }

                deduped[entry.Name] = entry;
            }

            if ((options.EffectiveIncludeValues.Count > 0 || hadOriginalEntries) && deduped.Count == 0)
            {
                continue;
            }

            var sortedEntries = deduped.Values
                .OrderBy(static e => e.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(static e => e.Name, StringComparer.Ordinal)
                .ToList();

            filteredKeys[subKey] = sortedEntries;
        }

        return new RegistrySnapshotModel(snapshot.RootPath, filteredKeys);
    }

    private static string RenderCanonicalRegistrySnapshotJson(RegistrySnapshotModel snapshot)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("RootPath", snapshot.RootPath.ToLowerInvariant());
            writer.WritePropertyName("Keys");
            writer.WriteStartObject();

            foreach (var (subKey, entries) in snapshot.Keys
                         .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase))
            {
                writer.WritePropertyName(subKey.ToLowerInvariant());
                writer.WriteStartArray();
                foreach (var entry in entries)
                {
                    writer.WriteStartObject();
                    writer.WriteString("Name", entry.Name.ToLowerInvariant());
                    writer.WriteString("Kind", entry.Kind.ToLowerInvariant());
                    writer.WriteString("ValueData", entry.ValueData);
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    internal static RegTextModel ParseAndFilterRegText(string content, SemanticNormalizationOptions options)
    {
        var normalized = NormalizeLineEndings(content);
        var rawLines = normalized.Split('\n');

        var collapsedLines = new List<string>(rawLines.Length);
        for (var i = 0; i < rawLines.Length; i++)
        {
            var current = rawLines[i];
            while (current.TrimEnd().EndsWith('\\') && i + 1 < rawLines.Length)
            {
                var trimmedEnd = current.TrimEnd();
                current = trimmedEnd[..^1] + rawLines[++i].TrimStart();
            }

            collapsedLines.Add(current);
        }

        string? header = null;
        var keys = new Dictionary<string, Dictionary<string, (string Name, string RawValue)>>(StringComparer.OrdinalIgnoreCase);
        var keysHadOriginalEntries = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        string? currentKey = null;

        foreach (var line in collapsedLines)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] == ';')
            {
                continue;
            }

            if (header is null &&
                trimmed.StartsWith("Windows Registry Editor", StringComparison.OrdinalIgnoreCase))
            {
                header = trimmed;
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
            {
                currentKey = NormalizeRegistrySubKeyPath(trimmed[1..^1]);
                if (!keys.ContainsKey(currentKey))
                {
                    keys[currentKey] = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);
                    keysHadOriginalEntries[currentKey] = false;
                }

                continue;
            }

            if (currentKey is null)
            {
                continue;
            }

            var eqIndex = FindRegEqualsIndex(trimmed);
            if (eqIndex <= 0)
            {
                continue;
            }

            var rawLeft = trimmed[..eqIndex].Trim();
            var valueName = rawLeft == "@" ? "@" : UnescapeRegString(rawLeft.Trim('"'));
            var rawRight = trimmed[(eqIndex + 1)..].Trim();

            keysHadOriginalEntries[currentKey] = true;
            keys[currentKey][valueName] = (valueName, rawRight);
        }

        var filtered = new List<(string KeyPath, List<(string Name, string RawValue)> Values)>();
        foreach (var (keyPath, valuesMap) in keys
                     .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (IsRegistrySubKeyExcluded(keyPath, options))
            {
                continue;
            }

            var hasIncludeValues = options.EffectiveIncludeValues.Count > 0;
            var kept = valuesMap.Values
                .Where(v => IsRegistryValueIncluded(rootPath: null, keyPath, v.Name, options))
                .OrderBy(static v => v.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if ((hasIncludeValues || keysHadOriginalEntries[keyPath]) && kept.Count == 0)
            {
                continue;
            }

            filtered.Add((keyPath, kept));
        }

        return new RegTextModel(header, filtered);
    }

    private static string RenderCanonicalRegText(RegTextModel model)
    {
        var lines = new List<string>();
        if (!string.IsNullOrEmpty(model.Header))
        {
            lines.Add(model.Header);
        }

        foreach (var (keyPath, values) in model.Keys)
        {
            lines.Add($"[{keyPath.ToLowerInvariant()}]");
            foreach (var (name, rawValue) in values)
            {
                var formattedName = name == "@" ? "@" : $"\"{name.ToLowerInvariant()}\"";
                lines.Add($"{formattedName}={rawValue}");
            }
        }

        return string.Join('\n', lines);
    }

    private static int FindRegEqualsIndex(string line)
    {
        var inQuotes = false;
        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (ch == '\\' && inQuotes && i + 1 < line.Length)
            {
                i++;
                continue;
            }

            if (ch == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (ch == '=' && !inQuotes)
            {
                return i;
            }
        }

        return -1;
    }

    private static string UnescapeRegString(string text) =>
        text.Replace("\\\"", "\"", StringComparison.Ordinal)
            .Replace("\\\\", "\\", StringComparison.Ordinal);

    internal static JsonNodeValue? BuildNormalizedJsonNode(
        JsonElement element,
        string currentPath,
        IReadOnlyList<string> excludeKeys,
        IReadOnlyList<string> additionalExcludePatterns,
        bool caseInsensitiveKeys,
        IReadOnlyList<string> excludeByLeafName,
        bool isRoot,
        bool treatSeparatorsAsRegistry = false,
        bool foldKeysToLowercase = false)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
            {
                var comparer = caseInsensitiveKeys ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
                var map = new Dictionary<string, JsonElement>(comparer);
                var hadOriginalProps = false;

                foreach (var prop in element.EnumerateObject())
                {
                    hadOriginalProps = true;
                    map[prop.Name] = prop.Value;
                }

                var result = new SortedDictionary<string, JsonNodeValue>(comparer);
                foreach (var (rawKey, childVal) in map)
                {
                    var keyForOutput = foldKeysToLowercase ? rawKey.ToLowerInvariant() : rawKey;
                    var childPath = string.IsNullOrEmpty(currentPath)
                        ? rawKey
                        : $"{currentPath}.{rawKey}";

                    var excluded = treatSeparatorsAsRegistry
                        ? IsRegistryJsonPathExcluded(childPath, rawKey, excludeKeys, additionalExcludePatterns, excludeByLeafName)
                        : IsJsonPathOrPrefixExcluded(childPath, excludeKeys) ||
                          IsJsonPathOrPrefixExcluded(childPath, additionalExcludePatterns);

                    if (excluded)
                    {
                        continue;
                    }

                    var normalizedChild = BuildNormalizedJsonNode(
                        childVal,
                        childPath,
                        excludeKeys,
                        additionalExcludePatterns,
                        caseInsensitiveKeys,
                        excludeByLeafName,
                        isRoot: false,
                        treatSeparatorsAsRegistry,
                        foldKeysToLowercase);

                    if (normalizedChild is not null)
                    {
                        result[keyForOutput] = normalizedChild;
                    }
                }

                if (!isRoot && hadOriginalProps && result.Count == 0)
                {
                    return null;
                }

                return new JsonNodeValue(JsonValueKind.Object, ObjectEntries: result);
            }

            case JsonValueKind.Array:
            {
                var items = new List<JsonNodeValue>();
                var index = 0;
                foreach (var item in element.EnumerateArray())
                {
                    var itemPath = $"{currentPath}[{index}]";
                    var normalizedItem = BuildNormalizedJsonNode(
                        item,
                        itemPath,
                        excludeKeys,
                        additionalExcludePatterns,
                        caseInsensitiveKeys,
                        excludeByLeafName,
                        isRoot: true,
                        treatSeparatorsAsRegistry,
                        foldKeysToLowercase);

                    items.Add(normalizedItem ?? JsonNodeValue.EmptyObject);
                    index++;
                }

                return new JsonNodeValue(JsonValueKind.Array, ArrayItems: items);
            }

            case JsonValueKind.String:
                return new JsonNodeValue(JsonValueKind.String, StringValue: element.GetString() ?? string.Empty);

            case JsonValueKind.Number:
                return new JsonNodeValue(JsonValueKind.Number, RawNumberText: element.GetRawText());

            case JsonValueKind.True:
                return new JsonNodeValue(JsonValueKind.True);

            case JsonValueKind.False:
                return new JsonNodeValue(JsonValueKind.False);

            case JsonValueKind.Null:
            default:
                return new JsonNodeValue(JsonValueKind.Null);
        }
    }

    internal static string WriteCanonicalJsonNode(JsonNodeValue node)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = false }))
        {
            WriteJsonNode(writer, node);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static void WriteJsonNode(Utf8JsonWriter writer, JsonNodeValue node)
    {
        switch (node.Kind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                if (node.ObjectEntries is not null)
                {
                    foreach (var (key, val) in node.ObjectEntries)
                    {
                        writer.WritePropertyName(key);
                        WriteJsonNode(writer, val);
                    }
                }

                writer.WriteEndObject();
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                if (node.ArrayItems is not null)
                {
                    foreach (var item in node.ArrayItems)
                    {
                        WriteJsonNode(writer, item);
                    }
                }

                writer.WriteEndArray();
                break;

            case JsonValueKind.String:
                writer.WriteStringValue(node.StringValue ?? string.Empty);
                break;

            case JsonValueKind.Number:
                writer.WriteRawValue(node.RawNumberText ?? "0", skipInputValidation: true);
                break;

            case JsonValueKind.True:
                writer.WriteBooleanValue(true);
                break;

            case JsonValueKind.False:
                writer.WriteBooleanValue(false);
                break;

            case JsonValueKind.Null:
            default:
                writer.WriteNullValue();
                break;
        }
    }

    private static bool IsJsonPathOrPrefixExcluded(string dottedPath, IReadOnlyList<string> patterns)
    {
        if (patterns.Count == 0 || string.IsNullOrEmpty(dottedPath))
        {
            return false;
        }

        if (GlobMatcher.MatchesAny(patterns, dottedPath, '.', StringComparison.Ordinal))
        {
            return true;
        }

        // Check dotted prefix segments so flat keys like "window.zoomLevel" match "window" or "window.*".
        var start = 0;
        while (true)
        {
            var dotIdx = dottedPath.IndexOf('.', start);
            if (dotIdx < 0)
            {
                break;
            }

            var prefix = dottedPath[..dotIdx];
            if (GlobMatcher.MatchesAny(patterns, prefix, '.', StringComparison.Ordinal))
            {
                return true;
            }

            start = dotIdx + 1;
        }

        return false;
    }

    private static bool IsSqliteKeyExcluded(string key, SemanticNormalizationOptions options) =>
        MatchesSqlitePatternList(key, options.ExcludeKeys) ||
        MatchesSqlitePatternList(key, options.ExcludeValues);

    private static bool MatchesSqlitePatternList(string key, IReadOnlyList<string> patterns)
    {
        for (var i = 0; i < patterns.Count; i++)
        {
            var raw = patterns[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var pattern = raw.Trim();
            var separator = pattern.Contains('/', StringComparison.Ordinal) ? '/' : '.';
            if (GlobMatcher.Matches(pattern, key, separator, StringComparison.Ordinal))
            {
                return true;
            }

            // Check segment prefixes so "history.*" also excludes "history.mru.items".
            var start = 0;
            while (true)
            {
                var sepIdx = key.IndexOf(separator, start);
                if (sepIdx < 0)
                {
                    break;
                }

                if (GlobMatcher.Matches(pattern, key[..sepIdx], separator, StringComparison.Ordinal))
                {
                    return true;
                }

                start = sepIdx + 1;
            }
        }

        return false;
    }

    private static bool IsIniSectionExcluded(string sectionName, IReadOnlyList<string> excludeSections)
    {
        for (var i = 0; i < excludeSections.Count; i++)
        {
            var raw = excludeSections[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
            {
                trimmed = trimmed[1..^1].Trim();
            }

            if (GlobMatcher.Matches(trimmed, sectionName, '/', StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsIniKeyExcluded(
        string? sectionName,
        string key,
        IReadOnlyList<string> excludeKeys)
    {
        if (excludeKeys.Count == 0)
        {
            return false;
        }

        if (string.IsNullOrEmpty(sectionName))
        {
            return GlobMatcher.MatchesAny(excludeKeys, key, '/', StringComparison.OrdinalIgnoreCase) ||
                   GlobMatcher.MatchesAny(excludeKeys, key, '.', StringComparison.OrdinalIgnoreCase);
        }

        var slashPath = $"{sectionName}/{key}";
        var dotPath = $"{sectionName}.{key}";

        for (var i = 0; i < excludeKeys.Count; i++)
        {
            var raw = excludeKeys[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var pattern = raw.Trim();
            if (pattern.Contains('/', StringComparison.Ordinal))
            {
                if (GlobMatcher.Matches(pattern, slashPath, '/', StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            else if (pattern.Contains('.', StringComparison.Ordinal))
            {
                if (GlobMatcher.Matches(pattern, dotPath, '.', StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            else if (GlobMatcher.Matches(pattern, slashPath, '/', StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsXmlPathExcluded(
        string dotPath,
        string slashPath,
        IReadOnlyList<string> patterns)
    {
        for (var i = 0; i < patterns.Count; i++)
        {
            var raw = patterns[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var pattern = raw.Trim().TrimStart('/');
            if (pattern.Contains('/', StringComparison.Ordinal))
            {
                if (GlobMatcher.Matches(pattern, slashPath, '/', StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (GlobMatcher.Matches(pattern, dotPath, '.', StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsRegistryValueIncluded(
        string? rootPath,
        string subKey,
        string valueName,
        SemanticNormalizationOptions options)
    {
        if (IsRegistryValueExcluded(rootPath, subKey, valueName, options))
        {
            return false;
        }

        var includeValues = options.EffectiveIncludeValues;
        if (includeValues.Count == 0)
        {
            return true;
        }

        return MatchesRegistryValuePatternSet(rootPath, subKey, valueName, includeValues);
    }

    private static bool MatchesRegistryValuePatternSet(
        string? rootPath,
        string subKey,
        string valueName,
        IReadOnlyList<string> patterns)
    {
        if (patterns.Count == 0)
        {
            return false;
        }

        var cleanSubKey = NormalizeRegistrySubKeyPath(subKey);
        var fullPath = string.IsNullOrEmpty(cleanSubKey)
            ? valueName
            : $"{cleanSubKey}\\{valueName}";

        if (MatchesRegistryValuePatterns(fullPath, valueName, patterns))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(rootPath))
        {
            var cleanRoot = NormalizeRegistrySubKeyPath(rootPath);
            var rootedPath = string.IsNullOrEmpty(cleanSubKey)
                ? $"{cleanRoot}\\{valueName}"
                : $"{cleanRoot}\\{cleanSubKey}\\{valueName}";
            if (MatchesRegistryValuePatterns(rootedPath, valueName, patterns))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsXmlAttributeValueExcluded(
        string attrName,
        string attrDotPath,
        string attrSlashPath,
        IReadOnlyList<string> excludeValues)
    {
        if (excludeValues.Count == 0)
        {
            return false;
        }

        for (var i = 0; i < excludeValues.Count; i++)
        {
            var raw = excludeValues[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var pattern = raw.Trim().TrimStart('/');
            if (!pattern.Contains('.', StringComparison.Ordinal) &&
                !pattern.Contains('/', StringComparison.Ordinal))
            {
                var bareAttr = pattern.TrimStart('@');
                if (GlobMatcher.MatchSingleSegment(bareAttr.AsSpan(), attrName.AsSpan(), StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (pattern.Contains('/', StringComparison.Ordinal))
            {
                if (GlobMatcher.Matches(pattern, attrSlashPath, '/', StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (GlobMatcher.Matches(pattern, attrDotPath, '.', StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsRegistrySubKeyExcluded(
        string subKey,
        SemanticNormalizationOptions options)
    {
        var backslashKey = NormalizeRegistrySubKeyPath(subKey);
        return MatchesRegistryPathPatterns(backslashKey, options.ExcludeKeys) ||
               MatchesRegistryPathPatterns(backslashKey, options.ExcludeSections);
    }

    private static bool IsRegistryValueExcluded(
        string? rootPath,
        string subKey,
        string valueName,
        SemanticNormalizationOptions options)
    {
        var normalizedSubKey = NormalizeRegistrySubKeyPath(subKey);
        var fullPath = string.IsNullOrEmpty(normalizedSubKey)
            ? valueName
            : $"{normalizedSubKey}\\{valueName}";

        if (MatchesRegistryValuePatterns(fullPath, valueName, options.ExcludeValues) ||
            MatchesRegistryPathPatterns(fullPath, options.ExcludeKeys))
        {
            return true;
        }

        if (!string.IsNullOrEmpty(rootPath))
        {
            var rootedPath = $"{NormalizeRegistrySubKeyPath(rootPath)}\\{fullPath}";
            return MatchesRegistryValuePatterns(rootedPath, valueName, options.ExcludeValues) ||
                   MatchesRegistryPathPatterns(rootedPath, options.ExcludeKeys);
        }

        return false;
    }

    private static bool IsRegistryJsonPathExcluded(
        string dotPath,
        string leafKeyName,
        IReadOnlyList<string> excludeKeys,
        IReadOnlyList<string> excludeSections,
        IReadOnlyList<string> excludeValues)
    {
        var backslashPath = dotPath.Replace('.', '\\').Replace('/', '\\');
        return MatchesRegistryPathPatterns(backslashPath, excludeKeys) ||
               MatchesRegistryPathPatterns(backslashPath, excludeSections) ||
               MatchesRegistryValuePatterns(backslashPath, leafKeyName, excludeValues);
    }

    private static bool MatchesRegistryPathPatterns(
        string backslashPath,
        IReadOnlyList<string> patterns)
    {
        if (patterns.Count == 0 || string.IsNullOrEmpty(backslashPath))
        {
            return false;
        }

        for (var i = 0; i < patterns.Count; i++)
        {
            var raw = patterns[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var normalizedPattern = raw.Trim().Replace('/', '\\').Replace('.', '\\').Trim('\\');
            if (GlobMatcher.Matches(normalizedPattern, backslashPath, '\\', StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesRegistryValuePatterns(
        string fullBackslashPath,
        string valueName,
        IReadOnlyList<string> patterns)
    {
        for (var i = 0; i < patterns.Count; i++)
        {
            var raw = patterns[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var pattern = raw.Trim();
            var hasSeparator =
                pattern.Contains('\\', StringComparison.Ordinal) ||
                pattern.Contains('/', StringComparison.Ordinal) ||
                pattern.Contains('.', StringComparison.Ordinal);

            if (!hasSeparator)
            {
                if (GlobMatcher.MatchSingleSegment(pattern.AsSpan(), valueName.AsSpan(), StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            else
            {
                var normalizedPattern = pattern.Replace('/', '\\').Replace('.', '\\').Trim('\\');
                if (GlobMatcher.Matches(normalizedPattern, fullBackslashPath, '\\', StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static string NormalizeRegistrySubKeyPath(string path) =>
        path.Trim().Replace('/', '\\').Trim('\\');

    internal static bool TryGetPropertyIgnoreCase(
        JsonElement obj,
        string propertyName,
        out JsonElement value)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static string ExtractJsonElementAsString(JsonElement element) =>
        element.ValueKind == JsonValueKind.String
            ? element.GetString() ?? string.Empty
            : element.GetRawText();

    internal sealed record IniEntry(string Key, bool HasEquals, string Value);

    internal sealed record IniSectionModel(string Name, IReadOnlyList<IniEntry> Entries);

    internal sealed record IniDocumentModel(
        IReadOnlyList<IniEntry> RootEntries,
        IReadOnlyList<IniSectionModel> Sections);

    internal sealed class IniSectionBuilder(string name)
    {
        public string Name { get; } = name;
        public bool HadOriginalEntries { get; set; }
        public Dictionary<string, IniEntry> Entries { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    internal sealed record RegistryEntryModel(string Name, string Kind, string ValueData);

    internal sealed record RegistrySnapshotModel(
        string RootPath,
        IReadOnlyDictionary<string, List<RegistryEntryModel>> Keys);

    internal sealed record RegTextModel(
        string? Header,
        IReadOnlyList<(string KeyPath, List<(string Name, string RawValue)> Values)> Keys);

    internal sealed record JsonNodeValue(
        JsonValueKind Kind,
        SortedDictionary<string, JsonNodeValue>? ObjectEntries = null,
        List<JsonNodeValue>? ArrayItems = null,
        string? StringValue = null,
        string? RawNumberText = null)
    {
        public static JsonNodeValue EmptyObject { get; } =
            new(JsonValueKind.Object, ObjectEntries: new SortedDictionary<string, JsonNodeValue>(StringComparer.Ordinal));
    }
}

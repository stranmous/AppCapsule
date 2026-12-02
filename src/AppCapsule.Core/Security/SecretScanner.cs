using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace AppCapsule.Core.Security;

/// <summary>
/// Format hint guiding structured field-level secret scrubbing.
/// </summary>
public enum SecretScanFormat
{
    Json,
    Ini,
    Xml,
    Registry,
    PlainText
}

/// <summary>
/// Individual secret, DPAPI ciphertext, or raw private key finding produced by <see cref="SecretScanner"/>.
/// </summary>
public sealed record SecretFinding(string Location, string RuleName, string Description, bool IsRawPrivateKey);

/// <summary>
/// Outcome of scanning and scrubbing text or raw byte payloads for secrets and DPAPI blobs.
/// </summary>
public sealed record SecretScanResult(
    string ScrubbedText,
    bool WasModified,
    bool ContainsRawPrivateKey,
    IReadOnlyList<SecretFinding> Findings);

/// <summary>
/// Detects and scrubs Windows DPAPI blobs, Chromium/Electron <c>safeStorage</c> ciphertext,
/// PEM private keys, and sensitive credential fields while preserving sibling configuration state.
/// </summary>
public sealed partial class SecretScanner
{
    public const string ScrubSentinel = "[SCRUBBED_BY_APPCAPSULE]";

    private static ReadOnlySpan<byte> DpapiHeaderBytes =>
    [
        0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF,
        0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0,
        0x4F, 0xC2, 0x97, 0xEB
    ];

    private const string DpapiHeaderHexCompact = "01000000D08C9DDF0115D1118C7A00C04FC297EB";

    [GeneratedRegex(
        @"(token|secret|password|apikey|api_key|oauth|private_key|refresh_token)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SensitiveKeyNameRegex();

    [GeneratedRegex(
        @"-----BEGIN [A-Z0-9 \-]*PRIVATE KEY(?: BLOCK)?-----",
        RegexOptions.CultureInvariant)]
    private static partial Regex PemPrivateKeyHeaderRegex();

    [GeneratedRegex(
        @"-----BEGIN (?<label>[A-Z0-9 \-]*PRIVATE KEY(?: BLOCK)?)-----(?:[\s\S]*?-----END \k<label>-----|[\s\S]*$)",
        RegexOptions.CultureInvariant)]
    private static partial Regex PemPrivateKeyBlockRegex();

    [GeneratedRegex(
        @"(?<![A-Za-z0-9+/_-])(?:AQAAANCMnd8BFdERjHoAwE/Cl\+[stuv=]|AQAAANCMnd8BFdERjHoAwE_Cl-[stuv=]|RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6[wxyz0-9+/_-])[A-Za-z0-9+/=_-]*",
        RegexOptions.CultureInvariant)]
    private static partial Regex DpapiBase64Regex();

    [GeneratedRegex(
        @"(?:hex(?:\([0-9a-f]+\))?:|0x)?01[\s,:-]*00[\s,:-]*00[\s,:-]*00[\s,:-]*d0[\s,:-]*8c[\s,:-]*9d[\s,:-]*df[\s,:-]*01[\s,:-]*15[\s,:-]*d1[\s,:-]*11[\s,:-]*8c[\s,:-]*7a[\s,:-]*00[\s,:-]*c0[\s,:-]*4f[\s,:-]*c2[\s,:-]*97[\s,:-]*eb(?:[\s,:-]*[0-9a-f]{2})*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DpapiHexRegex();

    [GeneratedRegex(
        @"(?<![A-Za-z0-9+/_-])v(?:10|11|20)[A-Za-z0-9+/=_-]{8,}",
        RegexOptions.CultureInvariant)]
    private static partial Regex InlineChromiumTokenRegex();

    [GeneratedRegex(
        @"^(?<prefix>(?:export\s+)?)(?<key>[A-Za-z0-9_.-]+)(?<sep>\s*[:=]\s*)(?<rawVal>.*)$",
        RegexOptions.CultureInvariant)]
    private static partial Regex PlainTextKeyValueRegex();

    [GeneratedRegex(
        @"^<\?xml[^?]*\?>\r?\n?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XmlDeclarationRegex();

    /// <summary>
    /// Scans structured text in <paramref name="format"/> and scrubs sensitive keys, DPAPI blobs,
    /// Chromium <c>safeStorage</c> ciphertext, and PEM private keys to <see cref="ScrubSentinel"/>
    /// while leaving sibling keys and formatting intact.
    /// </summary>
    public SecretScanResult ScanAndScrubStructuredText(string content, SecretScanFormat format)
    {
        ArgumentNullException.ThrowIfNull(content);

        if (string.IsNullOrWhiteSpace(content))
        {
            return new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        var hasUtf8BomChar = content[0] == '\uFEFF';
        var cleanContent = hasUtf8BomChar ? content[1..] : content;
        if (string.IsNullOrWhiteSpace(cleanContent))
        {
            return new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        var result = format switch
        {
            SecretScanFormat.Json => ScanJson(cleanContent),
            SecretScanFormat.Ini => ScanIni(cleanContent),
            SecretScanFormat.Xml => ScanXml(cleanContent),
            SecretScanFormat.Registry => ScanRegistry(cleanContent),
            SecretScanFormat.PlainText => ScanPlainText(cleanContent, locationPrefix: string.Empty),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Unsupported secret scan format.")
        };

        if (!hasUtf8BomChar)
        {
            return result;
        }

        return result.WasModified
            ? result with { ScrubbedText = "\uFEFF" + result.ScrubbedText }
            : new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
    }

    /// <summary>
    /// Inspects raw bytes for binary DPAPI headers, Chromium <c>v10</c>/<c>v11</c>/<c>v20</c> prefixes,
    /// PEM private keys, and UTF-8 text secrets.
    /// </summary>
    public SecretScanResult ScanBytes(ReadOnlySpan<byte> rawBytes, string logicalPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(logicalPath);

        if (rawBytes.IsEmpty)
        {
            return new SecretScanResult(string.Empty, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        if (rawBytes.IndexOf(DpapiHeaderBytes) >= 0)
        {
            var finding = new SecretFinding(
                logicalPath,
                "DpapiBinaryBlob",
                "Raw Windows DPAPI ciphertext header detected.",
                IsRawPrivateKey: false);
            return new SecretScanResult(ScrubSentinel, WasModified: true, ContainsRawPrivateKey: false, [finding]);
        }

        if (TryDecodeStrictUtf8(rawBytes, out var utf8Text))
        {
            if (IsBinaryChromiumPrefix(rawBytes, utf8Text))
            {
                var finding = new SecretFinding(
                    logicalPath,
                    "ChromiumSafeStorage",
                    "Chromium/Electron safeStorage binary payload detected.",
                    IsRawPrivateKey: false);
                return new SecretScanResult(ScrubSentinel, WasModified: true, ContainsRawPrivateKey: false, [finding]);
            }

            if (TryInferStructuredFormat(logicalPath, out var inferredFormat))
            {
                var structuredResult = ScanAndScrubStructuredText(utf8Text, inferredFormat);
                if (!structuredResult.WasModified)
                {
                    return structuredResult;
                }

                var scopedFindings = structuredResult.Findings
                    .Select(f => f with
                    {
                        Location = string.IsNullOrWhiteSpace(f.Location)
                            ? logicalPath
                            : $"{logicalPath}:{f.Location}"
                    })
                    .ToList()
                    .AsReadOnly();
                return structuredResult with { Findings = scopedFindings };
            }

            return ScanPlainText(utf8Text, locationPrefix: logicalPath);
        }

        if (IsBinaryChromiumPrefix(rawBytes, text: null))
        {
            var finding = new SecretFinding(
                logicalPath,
                "ChromiumSafeStorage",
                "Chromium/Electron safeStorage binary payload detected.",
                IsRawPrivateKey: false);
            return new SecretScanResult(ScrubSentinel, WasModified: true, ContainsRawPrivateKey: false, [finding]);
        }

        var lossyText = Encoding.UTF8.GetString(rawBytes);
        if (PemPrivateKeyHeaderRegex().IsMatch(lossyText))
        {
            var scrubbed = PemPrivateKeyBlockRegex().Replace(lossyText, ScrubSentinel);
            var finding = new SecretFinding(
                logicalPath,
                "PemPrivateKey",
                "Raw PEM private key header detected.",
                IsRawPrivateKey: true);
            return new SecretScanResult(scrubbed, WasModified: true, ContainsRawPrivateKey: true, [finding]);
        }

        return new SecretScanResult(string.Empty, WasModified: false, ContainsRawPrivateKey: false, []);
    }

    private static SecretScanResult ScanJson(string content)
    {
        var hasUtf8BomChar = content.Length > 0 && content[0] == '\uFEFF';
        var jsonSlice = hasUtf8BomChar ? content[1..] : content;
        var utf8Bytes = Encoding.UTF8.GetBytes(jsonSlice);
        var options = new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        };

        var replacements = new List<(int Start, int Length)>();
        var findings = new List<SecretFinding>();
        var pathFrames = new List<JsonPathFrame>();
        string? pendingProperty = null;

        try
        {
            var reader = new Utf8JsonReader(utf8Bytes, options);
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        pathFrames.Add(new JsonPathFrame(IsArray: false, PropertyName: pendingProperty, ArrayIndex: 0));
                        pendingProperty = null;
                        break;

                    case JsonTokenType.EndObject:
                        if (pathFrames.Count > 0)
                        {
                            pathFrames.RemoveAt(pathFrames.Count - 1);
                        }

                        IncrementParentArrayIndex(pathFrames);
                        pendingProperty = null;
                        break;

                    case JsonTokenType.StartArray:
                        pathFrames.Add(new JsonPathFrame(IsArray: true, PropertyName: pendingProperty, ArrayIndex: 0));
                        pendingProperty = null;
                        break;

                    case JsonTokenType.EndArray:
                        if (pathFrames.Count > 0)
                        {
                            pathFrames.RemoveAt(pathFrames.Count - 1);
                        }

                        IncrementParentArrayIndex(pathFrames);
                        pendingProperty = null;
                        break;

                    case JsonTokenType.PropertyName:
                        pendingProperty = reader.GetString();
                        break;

                    case JsonTokenType.String:
                        var value = reader.GetString() ?? string.Empty;
                        var keyName = pendingProperty ??
                            (pathFrames.Count > 0 && pathFrames[^1].IsArray ? pathFrames[^1].PropertyName : null);
                        var location = BuildJsonLocation(pathFrames, pendingProperty);

                        if (TryClassifyValue(value, keyName, out var ruleName, out var description, out var isRawPrivateKey))
                        {
                            var start = checked((int)reader.TokenStartIndex);
                            var end = checked((int)reader.BytesConsumed);
                            replacements.Add((start, end - start));
                            findings.Add(new SecretFinding(location, ruleName, description, isRawPrivateKey));
                        }

                        IncrementParentArrayIndex(pathFrames);
                        pendingProperty = null;
                        break;

                    case JsonTokenType.Number:
                    case JsonTokenType.True:
                    case JsonTokenType.False:
                    case JsonTokenType.Null:
                        IncrementParentArrayIndex(pathFrames);
                        pendingProperty = null;
                        break;
                }
            }
        }
        catch (JsonException)
        {
            return ScanPlainText(content, locationPrefix: string.Empty);
        }

        if (replacements.Count == 0)
        {
            return new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        var scrubbedBytes = ApplyUtf8SpanReplacements(utf8Bytes, replacements, $"\"{ScrubSentinel}\"");
        var scrubbedText = Encoding.UTF8.GetString(scrubbedBytes);
        if (hasUtf8BomChar)
        {
            scrubbedText = "\uFEFF" + scrubbedText;
        }

        var hasRawPrivateKey = findings.Any(static f => f.IsRawPrivateKey);

        return new SecretScanResult(scrubbedText, WasModified: true, hasRawPrivateKey, findings.AsReadOnly());
    }

    private static SecretScanResult ScanIni(string content)
    {
        var lines = SplitLinesPreservingNewlines(content);
        var findings = new List<SecretFinding>();
        var builder = new StringBuilder(content.Length);
        var currentSection = string.Empty;
        var modified = false;

        foreach (var (lineText, newline) in lines)
        {
            var trimmed = lineText.Trim();
            if (trimmed.Length == 0 || trimmed[0] is ';' or '#')
            {
                builder.Append(lineText).Append(newline);
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
            {
                currentSection = trimmed[1..^1].Trim();
                builder.Append(lineText).Append(newline);
                continue;
            }

            var eqIndex = lineText.IndexOf('=');
            if (eqIndex <= 0)
            {
                if (TryScrubInlineSecrets(lineText, string.IsNullOrEmpty(currentSection) ? "<line>" : currentSection, findings, out var scrubbedLine))
                {
                    modified = true;
                    builder.Append(scrubbedLine).Append(newline);
                }
                else
                {
                    builder.Append(lineText).Append(newline);
                }

                continue;
            }

            var key = lineText[..eqIndex].Trim();
            var rawRight = lineText[(eqIndex + 1)..];
            var (leadingWs, innerVal, wasQuoted, quoteChar, trailingWs) = UnwrapQuotedValue(rawRight);
            var location = string.IsNullOrEmpty(currentSection) ? key : $"{currentSection}.{key}";

            if (TryClassifyValue(innerVal, key, includeContentPatterns: true, out var ruleName, out var description, out var isRawPrivateKey))
            {
                modified = true;
                findings.Add(new SecretFinding(location, ruleName, description, isRawPrivateKey));

                builder.Append(lineText, 0, eqIndex + 1);
                AppendScrubbedValue(builder, leadingWs, wasQuoted, quoteChar, trailingWs);
                builder.Append(newline);
            }
            else
            {
                builder.Append(lineText).Append(newline);
            }
        }

        if (!modified)
        {
            return new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        var hasRawPrivateKey = findings.Any(static f => f.IsRawPrivateKey);
        return new SecretScanResult(builder.ToString(), WasModified: true, hasRawPrivateKey, findings.AsReadOnly());
    }

    private static SecretScanResult ScanXml(string content)
    {
        XDocument doc;
        try
        {
            doc = XDocument.Parse(content, LoadOptions.PreserveWhitespace);
        }
        catch (XmlException)
        {
            return ScanPlainText(content, locationPrefix: string.Empty);
        }

        var findings = new List<SecretFinding>();
        var modified = false;

        foreach (var element in doc.Descendants())
        {
            var elementLocation = BuildXmlElementLocation(element);

            // Handle <add key="api_key" value="secret" /> pattern.
            var keyAttr = element.Attributes().FirstOrDefault(static a =>
                a.Name.LocalName.Equals("key", StringComparison.OrdinalIgnoreCase) ||
                a.Name.LocalName.Equals("name", StringComparison.OrdinalIgnoreCase));
            var valueAttr = element.Attributes().FirstOrDefault(static a =>
                a.Name.LocalName.Equals("value", StringComparison.OrdinalIgnoreCase));

            if (keyAttr is not null &&
                SensitiveKeyNameRegex().IsMatch(keyAttr.Value))
            {
                if (valueAttr is not null && !string.IsNullOrWhiteSpace(valueAttr.Value))
                {
                    if (TryClassifyValue(valueAttr.Value, keyAttr.Value, out var ruleName, out var description, out var isRawPrivateKey))
                    {
                        valueAttr.Value = ScrubSentinel;
                        modified = true;
                        findings.Add(new SecretFinding(
                            $"{elementLocation}[@{valueAttr.Name.LocalName}]",
                            ruleName,
                            description,
                            isRawPrivateKey));
                    }
                }
                else if (!element.HasElements && !string.IsNullOrWhiteSpace(element.Value))
                {
                    if (TryClassifyValue(element.Value, keyAttr.Value, out var ruleName, out var description, out var isRawPrivateKey))
                    {
                        element.Value = ScrubSentinel;
                        modified = true;
                        findings.Add(new SecretFinding(elementLocation, ruleName, description, isRawPrivateKey));
                    }
                }
            }

            foreach (var attr in element.Attributes())
            {
                if (ReferenceEquals(attr, valueAttr) && keyAttr is not null && SensitiveKeyNameRegex().IsMatch(keyAttr.Value))
                {
                    continue;
                }

                if (TryClassifyValue(attr.Value, attr.Name.LocalName, out var ruleName, out var description, out var isRawPrivateKey))
                {
                    attr.Value = ScrubSentinel;
                    modified = true;
                    findings.Add(new SecretFinding($"{elementLocation}/@{attr.Name.LocalName}", ruleName, description, isRawPrivateKey));
                }
            }

            if (!element.HasElements && !string.IsNullOrWhiteSpace(element.Value))
            {
                if (TryClassifyValue(element.Value, element.Name.LocalName, out var ruleName, out var description, out var isRawPrivateKey))
                {
                    element.Value = ScrubSentinel;
                    modified = true;
                    findings.Add(new SecretFinding(elementLocation, ruleName, description, isRawPrivateKey));
                }
            }
        }

        if (!modified)
        {
            return new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        var declarationPrefix = XmlDeclarationRegex().Match(content);
        var writerBuilder = new StringBuilder(content.Length);
        if (declarationPrefix.Success)
        {
            writerBuilder.Append(declarationPrefix.Value);
        }

        var settings = new XmlWriterSettings
        {
            OmitXmlDeclaration = true,
            Indent = false
        };

        using (var writer = XmlWriter.Create(writerBuilder, settings))
        {
            doc.Save(writer);
        }

        var hasRawPrivateKey = findings.Any(static f => f.IsRawPrivateKey);
        return new SecretScanResult(writerBuilder.ToString(), WasModified: true, hasRawPrivateKey, findings.AsReadOnly());
    }

    private static SecretScanResult ScanRegistry(string content)
    {
        var trimmed = content.TrimStart();
        if (trimmed.StartsWith('{'))
        {
            return ScanJson(content);
        }

        var lines = SplitLinesPreservingNewlines(content);
        var findings = new List<SecretFinding>();
        var builder = new StringBuilder(content.Length);
        var currentKey = string.Empty;
        var modified = false;

        for (var i = 0; i < lines.Count; i++)
        {
            var (lineText, newline) = lines[i];
            var trimmedLine = lineText.Trim();

            if (trimmedLine.Length == 0 || trimmedLine[0] == ';')
            {
                builder.Append(lineText).Append(newline);
                continue;
            }

            if (trimmedLine.StartsWith('[') && trimmedLine.EndsWith(']'))
            {
                currentKey = trimmedLine[1..^1];
                builder.Append(lineText).Append(newline);
                continue;
            }

            // Collect multi-line .reg continuation lines ending with '\'.
            var combinedValueBuilder = new StringBuilder(lineText);
            var endLineIndex = i;
            while (combinedValueBuilder.ToString().TrimEnd().EndsWith('\\') && endLineIndex + 1 < lines.Count)
            {
                endLineIndex++;
                combinedValueBuilder.Append(lines[endLineIndex].Newline).Append(lines[endLineIndex].Line);
            }

            var entryText = combinedValueBuilder.ToString();
            var eqIndex = FindRegistryEqualsIndex(entryText);
            if (eqIndex > 0)
            {
                var rawLeft = entryText[..eqIndex].Trim();
                var valueName = rawLeft == "@"
                    ? "@"
                    : rawLeft.Trim('"');
                var rawRight = entryText[(eqIndex + 1)..];
                var normalizedRight = CollapseRegContinuation(rawRight);
                var (_, innerVal, _, _, _) = UnwrapQuotedValue(normalizedRight);
                var location = string.IsNullOrEmpty(currentKey) ? valueName : $"{currentKey}\\{valueName}";

                if (TryClassifyValue(innerVal, valueName, out var ruleName, out var description, out var isRawPrivateKey))
                {
                    modified = true;
                    findings.Add(new SecretFinding(location, ruleName, description, isRawPrivateKey));

                    builder.Append(entryText, 0, eqIndex + 1);
                    builder.Append('"').Append(ScrubSentinel).Append('"');
                    builder.Append(lines[endLineIndex].Newline);
                    i = endLineIndex;
                    continue;
                }
            }

            for (var k = i; k <= endLineIndex; k++)
            {
                builder.Append(lines[k].Line).Append(lines[k].Newline);
            }

            i = endLineIndex;
        }

        if (!modified)
        {
            return new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        var hasRawPrivateKey = findings.Any(static f => f.IsRawPrivateKey);
        return new SecretScanResult(builder.ToString(), WasModified: true, hasRawPrivateKey, findings.AsReadOnly());
    }

    private static SecretScanResult ScanPlainText(string content, string locationPrefix)
    {
        var findings = new List<SecretFinding>();
        var current = content;
        var modified = false;

        if (PemPrivateKeyBlockRegex().IsMatch(current))
        {
            current = PemPrivateKeyBlockRegex().Replace(current, match =>
            {
                modified = true;
                findings.Add(new SecretFinding(
                    string.IsNullOrEmpty(locationPrefix) ? "PEM" : locationPrefix,
                    "PemPrivateKey",
                    "Raw PEM private key detected.",
                    IsRawPrivateKey: true));
                return ScrubSentinel;
            });
        }

        var lines = SplitLinesPreservingNewlines(current);
        var builder = new StringBuilder(current.Length);

        for (var lineIndex = 0; lineIndex < lines.Count; lineIndex++)
        {
            var (lineText, newline) = lines[lineIndex];
            var lineLocation = string.IsNullOrEmpty(locationPrefix)
                ? $"line:{lineIndex + 1}"
                : $"{locationPrefix}:line:{lineIndex + 1}";

            var kvMatch = PlainTextKeyValueRegex().Match(lineText);
            if (kvMatch.Success)
            {
                var key = kvMatch.Groups["key"].Value;
                var rawVal = kvMatch.Groups["rawVal"].Value;
                var (leadingWs, innerVal, wasQuoted, quoteChar, trailingWs) = UnwrapQuotedValue(rawVal);

                if (TryClassifyValue(innerVal, key, includeContentPatterns: false, out var ruleName, out var description, out var isRawPrivateKey))
                {
                    modified = true;
                    findings.Add(new SecretFinding(
                        string.IsNullOrEmpty(locationPrefix) ? key : $"{locationPrefix}:{key}",
                        ruleName,
                        description,
                        isRawPrivateKey));

                    builder.Append(kvMatch.Groups["prefix"].Value);
                    builder.Append(key);
                    builder.Append(kvMatch.Groups["sep"].Value);
                    AppendScrubbedValue(builder, leadingWs, wasQuoted, quoteChar, trailingWs);
                    builder.Append(newline);
                    continue;
                }
            }

            if (TryScrubInlineSecrets(lineText, lineLocation, findings, out var scrubbedLine))
            {
                modified = true;
                builder.Append(scrubbedLine).Append(newline);
            }
            else
            {
                builder.Append(lineText).Append(newline);
            }
        }

        if (!modified)
        {
            return new SecretScanResult(content, WasModified: false, ContainsRawPrivateKey: false, []);
        }

        var hasRawPrivateKey = findings.Any(static f => f.IsRawPrivateKey);
        return new SecretScanResult(builder.ToString(), WasModified: true, hasRawPrivateKey, findings.AsReadOnly());
    }

    private static bool TryScrubInlineSecrets(
        string line,
        string location,
        List<SecretFinding> findings,
        out string scrubbed)
    {
        var updated = line;
        var changed = false;

        if (DpapiBase64Regex().IsMatch(updated))
        {
            updated = DpapiBase64Regex().Replace(updated, _ =>
            {
                changed = true;
                findings.Add(new SecretFinding(location, "DpapiBase64", "DPAPI Base64 ciphertext detected.", IsRawPrivateKey: false));
                return ScrubSentinel;
            });
        }

        if (DpapiHexRegex().IsMatch(updated))
        {
            updated = DpapiHexRegex().Replace(updated, _ =>
            {
                changed = true;
                findings.Add(new SecretFinding(location, "DpapiHex", "DPAPI hex-encoded ciphertext detected.", IsRawPrivateKey: false));
                return ScrubSentinel;
            });
        }

        if (InlineChromiumTokenRegex().IsMatch(updated))
        {
            updated = InlineChromiumTokenRegex().Replace(updated, match =>
            {
                if (!IsChromiumSafeStorageString(match.Value))
                {
                    return match.Value;
                }

                changed = true;
                findings.Add(new SecretFinding(location, "ChromiumSafeStorage", "Chromium safeStorage token detected.", IsRawPrivateKey: false));
                return ScrubSentinel;
            });
        }

        scrubbed = updated;
        return changed;
    }

    private static bool TryClassifyValue(
        string value,
        string? keyName,
        out string ruleName,
        out string description,
        out bool isRawPrivateKey) =>
        TryClassifyValue(value, keyName, includeContentPatterns: true, out ruleName, out description, out isRawPrivateKey);

    private static bool TryClassifyValue(
        string value,
        string? keyName,
        bool includeContentPatterns,
        out string ruleName,
        out string description,
        out bool isRawPrivateKey)
    {
        var trimmed = value.Trim();
        if (trimmed.Length == 0 || string.Equals(trimmed, ScrubSentinel, StringComparison.Ordinal))
        {
            ruleName = string.Empty;
            description = string.Empty;
            isRawPrivateKey = false;
            return false;
        }

        if (PemPrivateKeyHeaderRegex().IsMatch(trimmed))
        {
            ruleName = "PemPrivateKey";
            description = "Raw PEM private key detected.";
            isRawPrivateKey = true;
            return true;
        }

        if (includeContentPatterns)
        {
            if (IsDpapiBase64(trimmed))
            {
                ruleName = "DpapiBase64";
                description = "DPAPI Base64 ciphertext detected.";
                isRawPrivateKey = false;
                return true;
            }

            if (IsDpapiHex(trimmed))
            {
                ruleName = "DpapiHex";
                description = "DPAPI hex-encoded ciphertext detected.";
                isRawPrivateKey = false;
                return true;
            }

            if (IsChromiumSafeStorageString(trimmed))
            {
                ruleName = "ChromiumSafeStorage";
                description = "Chromium/Electron safeStorage ciphertext detected.";
                isRawPrivateKey = false;
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(keyName) && SensitiveKeyNameRegex().IsMatch(keyName))
        {
            ruleName = "SensitiveKeyName";
            description = $"Sensitive key '{keyName}' scrubbed.";
            isRawPrivateKey = false;
            return true;
        }

        ruleName = string.Empty;
        description = string.Empty;
        isRawPrivateKey = false;
        return false;
    }

    private static void AppendScrubbedValue(
        StringBuilder builder,
        string leadingWs,
        bool wasQuoted,
        char quoteChar,
        string trailingWs)
    {
        builder.Append(leadingWs);
        if (wasQuoted)
        {
            builder.Append(quoteChar).Append(ScrubSentinel).Append(quoteChar);
        }
        else
        {
            builder.Append(ScrubSentinel);
        }

        builder.Append(trailingWs);
    }

    private static bool IsDpapiBase64(string value)
    {
        if (DpapiBase64Regex().IsMatch(value))
        {
            return true;
        }

        if (!TryDecodeBase64Flexible(value, minByteLength: DpapiHeaderBytes.Length, out var decoded))
        {
            return false;
        }

        var span = decoded.AsSpan();
        return span.StartsWith(DpapiHeaderBytes) ||
               (span.Length >= 5 + DpapiHeaderBytes.Length &&
                span.StartsWith("DPAPI"u8) &&
                span[5..].StartsWith(DpapiHeaderBytes));
    }

    private static bool IsDpapiHex(string value)
    {
        if (DpapiHexRegex().IsMatch(value))
        {
            return true;
        }

        var normalized = StripHexDecorations(value);
        return normalized.Length >= DpapiHeaderHexCompact.Length &&
               normalized.StartsWith(DpapiHeaderHexCompact, StringComparison.OrdinalIgnoreCase);
    }

    private static string StripHexDecorations(string value)
    {
        var start = 0;
        if (value.StartsWith("hex", StringComparison.OrdinalIgnoreCase))
        {
            var colonIndex = value.IndexOf(':');
            if (colonIndex >= 0)
            {
                start = colonIndex + 1;
            }
        }
        else if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            start = 2;
        }

        var builder = new StringBuilder(value.Length - start);
        for (var i = start; i < value.Length; i++)
        {
            var ch = value[i];
            if (char.IsAsciiHexDigit(ch))
            {
                builder.Append(ch);
            }
            else if (ch is not (' ' or ',' or ':' or '-' or '\\' or '\r' or '\n' or '\t'))
            {
                return string.Empty;
            }
        }

        return builder.ToString();
    }

    private static bool IsChromiumSafeStorageString(string value)
    {
        if ((value.StartsWith("v10", StringComparison.Ordinal) ||
             value.StartsWith("v11", StringComparison.Ordinal) ||
             value.StartsWith("v20", StringComparison.Ordinal)) &&
            IsChromiumPayloadSuffix(value.AsSpan(3)))
        {
            return true;
        }

        if (TryDecodeBase64Flexible(value, minByteLength: 10, out var decoded))
        {
            var span = decoded.AsSpan();
            if (span.StartsWith("v10"u8) || span.StartsWith("v11"u8) || span.StartsWith("v20"u8))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsChromiumPayloadSuffix(ReadOnlySpan<char> suffix)
    {
        if (suffix.Length < 10)
        {
            return false;
        }

        var hasPlusOrSlash = false;
        var hasDashOrUnderscore = false;
        var hasUppercase = false;
        var hasDigit = false;
        var hasSlash = false;
        var paddingCount = 0;

        for (var i = 0; i < suffix.Length; i++)
        {
            var ch = suffix[i];
            if (ch == '=')
            {
                paddingCount++;
                if (paddingCount > 2)
                {
                    return false;
                }

                continue;
            }

            if (paddingCount > 0)
            {
                return false;
            }

            if (char.IsAsciiLetterUpper(ch))
            {
                hasUppercase = true;
                continue;
            }

            if (char.IsAsciiDigit(ch))
            {
                hasDigit = true;
                continue;
            }

            if (char.IsAsciiLetterLower(ch))
            {
                continue;
            }

            if (ch is '+' or '/')
            {
                hasPlusOrSlash = true;
                if (ch == '/')
                {
                    hasSlash = true;
                }

                continue;
            }

            if (ch is '-' or '_')
            {
                hasDashOrUnderscore = true;
                continue;
            }

            return false;
        }

        // Reject mixed standard Base64 (+/) and Base64Url (-_) alphabets.
        if (hasPlusOrSlash && hasDashOrUnderscore)
        {
            return false;
        }

        if (hasSlash)
        {
            // When '/' appears, require strict RFC 4648 padded Base64 and non-prose entropy
            // so relative URL paths like "v10/api/v2/users" never trigger.
            if (suffix.Length < 16 || suffix.Length % 4 != 0)
            {
                return false;
            }

            if (!hasUppercase && !suffix.Contains('+') && paddingCount == 0)
            {
                return false;
            }

            var buffer = new byte[(suffix.Length / 4) * 3];
            return Convert.TryFromBase64Chars(suffix, buffer, out var bytesWritten) && bytesWritten >= 10;
        }

        // Reject lowercase kebab-case tags like "v10-release-notes" when no digits, uppercase, or '_' exist.
        if (suffix[0] == '-' && !hasUppercase && !hasDigit && !suffix.Contains('_'))
        {
            return false;
        }

        var candidate = suffix.ToString();
        return TryDecodeBase64Flexible(candidate, minByteLength: 7, out _);
    }

    private static bool IsBinaryChromiumPrefix(ReadOnlySpan<byte> rawBytes, string? text)
    {
        if (rawBytes.Length < 12)
        {
            return false;
        }

        if (!rawBytes.StartsWith("v10"u8) &&
            !rawBytes.StartsWith("v11"u8) &&
            !rawBytes.StartsWith("v20"u8))
        {
            return false;
        }

        if (text is null)
        {
            return true;
        }

        return IsChromiumSafeStorageString(text.Trim());
    }

    private static bool TryDecodeBase64Flexible(string value, int minByteLength, out byte[] decoded)
    {
        if (value.Length < 8 || value.Contains(' ') || value.Contains('\n'))
        {
            decoded = [];
            return false;
        }

        var candidate = value.Replace('-', '+').Replace('_', '/');
        var mod = candidate.Length % 4;
        if (mod == 1)
        {
            decoded = [];
            return false;
        }

        if (mod > 0)
        {
            candidate = candidate.PadRight(candidate.Length + (4 - mod), '=');
        }

        var buffer = new byte[(candidate.Length / 4) * 3];
        if (Convert.TryFromBase64String(candidate, buffer, out var bytesWritten) && bytesWritten >= minByteLength)
        {
            decoded = buffer.AsSpan(0, bytesWritten).ToArray();
            return true;
        }

        decoded = [];
        return false;
    }

    private static bool TryDecodeStrictUtf8(ReadOnlySpan<byte> bytes, out string text)
    {
        // Reject embedded NUL bytes as binary even though NUL is valid UTF-8.
        if (bytes.IndexOf((byte)0) >= 0)
        {
            text = string.Empty;
            return false;
        }

        try
        {
            var span = bytes;
            if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            {
                span = span[3..];
            }

            var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            text = utf8.GetString(span);
            if (text.Length > 0 && text[0] == '\uFEFF')
            {
                text = text[1..];
            }

            return true;
        }
        catch (DecoderFallbackException)
        {
            text = string.Empty;
            return false;
        }
    }

    private static bool TryInferStructuredFormat(string logicalPath, out SecretScanFormat format)
    {
        if (logicalPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ||
            logicalPath.EndsWith(".jsonc", StringComparison.OrdinalIgnoreCase))
        {
            format = SecretScanFormat.Json;
            return true;
        }

        if (logicalPath.EndsWith(".ini", StringComparison.OrdinalIgnoreCase) ||
            logicalPath.EndsWith(".cfg", StringComparison.OrdinalIgnoreCase) ||
            logicalPath.EndsWith(".conf", StringComparison.OrdinalIgnoreCase))
        {
            format = SecretScanFormat.Ini;
            return true;
        }

        if (logicalPath.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
        {
            format = SecretScanFormat.Xml;
            return true;
        }

        if (logicalPath.EndsWith(".reg", StringComparison.OrdinalIgnoreCase))
        {
            format = SecretScanFormat.Registry;
            return true;
        }

        format = default;
        return false;
    }

    private static byte[] ApplyUtf8SpanReplacements(
        byte[] originalUtf8,
        List<(int Start, int Length)> replacements,
        string replacementLiteral)
    {
        var replacementBytes = Encoding.UTF8.GetBytes(replacementLiteral);
        using var output = new MemoryStream(originalUtf8.Length);
        var cursor = 0;

        foreach (var (start, length) in replacements)
        {
            if (start < cursor)
            {
                continue;
            }

            output.Write(originalUtf8, cursor, start - cursor);
            output.Write(replacementBytes, 0, replacementBytes.Length);
            cursor = start + length;
        }

        if (cursor < originalUtf8.Length)
        {
            output.Write(originalUtf8, cursor, originalUtf8.Length - cursor);
        }

        return output.ToArray();
    }

    private static void IncrementParentArrayIndex(List<JsonPathFrame> frames)
    {
        if (frames.Count > 0 && frames[^1].IsArray)
        {
            frames[^1] = frames[^1] with { ArrayIndex = frames[^1].ArrayIndex + 1 };
        }
    }

    private static string BuildJsonLocation(List<JsonPathFrame> frames, string? currentProperty)
    {
        var builder = new StringBuilder("$");
        foreach (var frame in frames)
        {
            if (frame.PropertyName is { } prop)
            {
                builder.Append('.').Append(prop);
            }

            if (frame.IsArray)
            {
                builder.Append('[').Append(frame.ArrayIndex).Append(']');
            }
        }

        if (currentProperty is not null)
        {
            builder.Append('.').Append(currentProperty);
        }

        return builder.ToString();
    }

    private static string BuildXmlElementLocation(XElement element)
    {
        var segments = new Stack<string>();
        XElement? current = element;
        while (current is not null)
        {
            segments.Push(current.Name.LocalName);
            current = current.Parent;
        }

        return "/" + string.Join('/', segments);
    }

    private static int FindRegistryEqualsIndex(string entryText)
    {
        var inQuotes = false;
        for (var i = 0; i < entryText.Length; i++)
        {
            var ch = entryText[i];
            if (ch == '\\' && inQuotes && i + 1 < entryText.Length)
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

    private static string CollapseRegContinuation(string rawRight)
    {
        if (!rawRight.Contains('\\'))
        {
            return rawRight;
        }

        var collapsed = rawRight
            .Replace("\\\r\n", string.Empty, StringComparison.Ordinal)
            .Replace("\\\n", string.Empty, StringComparison.Ordinal);
        return collapsed;
    }

    private static (string LeadingWs, string InnerValue, bool WasQuoted, char QuoteChar, string TrailingWs) UnwrapQuotedValue(string rawValue)
    {
        var start = 0;
        while (start < rawValue.Length && char.IsWhiteSpace(rawValue[start]))
        {
            start++;
        }

        var end = rawValue.Length;
        while (end > start && char.IsWhiteSpace(rawValue[end - 1]))
        {
            end--;
        }

        var leadingWs = rawValue[..start];
        var trailingWs = rawValue[end..];
        var core = rawValue[start..end];

        if (core.Length >= 2 &&
            ((core[0] == '"' && core[^1] == '"') || (core[0] == '\'' && core[^1] == '\'')))
        {
            return (leadingWs, core[1..^1], WasQuoted: true, core[0], trailingWs);
        }

        return (leadingWs, core, WasQuoted: false, '\0', trailingWs);
    }

    private static List<(string Line, string Newline)> SplitLinesPreservingNewlines(string text)
    {
        var result = new List<(string, string)>();
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\r')
            {
                var line = text[start..i];
                if (i + 1 < text.Length && text[i + 1] == '\n')
                {
                    result.Add((line, "\r\n"));
                    i++;
                }
                else
                {
                    result.Add((line, "\r"));
                }

                start = i + 1;
            }
            else if (text[i] == '\n')
            {
                result.Add((text[start..i], "\n"));
                start = i + 1;
            }
        }

        if (start <= text.Length)
        {
            result.Add((text[start..], string.Empty));
        }

        return result;
    }

    private readonly record struct JsonPathFrame(bool IsArray, string? PropertyName, int ArrayIndex);
}

using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using AppCapsule.Core.Security;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Byte-span JSONC patcher using <see cref="Utf8JsonReader"/> to merge captured JSON subsets
/// into existing JSONC files while preserving comments, trailing commas, uncaptured keys,
/// and live target secrets omitted by <see cref="SecretScanner.ScrubSentinel"/>.
/// </summary>
public static class JsoncSpanPatcher
{
    private static readonly JsonReaderOptions JsoncReaderOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private static readonly JsonDocumentOptions JsoncDocumentOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    /// <summary>
    /// Merges <paramref name="capturedJsonSubset"/> into <paramref name="targetJsonc"/> in place.
    /// </summary>
    public static string Patch(string targetJsonc, string capturedJsonSubset)
    {
        ArgumentNullException.ThrowIfNull(targetJsonc);
        ArgumentNullException.ThrowIfNull(capturedJsonSubset);

        var hasBom = targetJsonc.Length > 0 && targetJsonc[0] == '\uFEFF';
        var targetSlice = hasBom ? targetJsonc[1..] : targetJsonc;

        var cleanSubset = StripBom(capturedJsonSubset);
        using var subsetDoc = JsonDocument.Parse(cleanSubset, JsoncDocumentOptions);
        if (subsetDoc.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException("Captured JSON subset root must be a JSON object.");
        }

        if (string.IsNullOrWhiteSpace(targetSlice))
        {
            var fresh = StripScrubbedSentinels(cleanSubset);
            return hasBom ? "\uFEFF" + fresh : fresh;
        }

        var targetBytes = Encoding.UTF8.GetBytes(targetSlice);
        var rootSpan = ParseTargetObject(targetBytes);

        var edits = new List<SpanEdit>();
        var newline = DetectNewline(targetBytes);
        CollectPatchEdits(targetBytes, rootSpan, subsetDoc.RootElement, parentIndent: string.Empty, newline, edits);

        if (edits.Count == 0)
        {
            return targetJsonc;
        }

        var patchedBytes = ApplyEdits(targetBytes, edits);
        var patchedText = Encoding.UTF8.GetString(patchedBytes);
        return hasBom ? "\uFEFF" + patchedText : patchedText;
    }

    /// <summary>
    /// Removes properties whose value equals <see cref="SecretScanner.ScrubSentinel"/> from a JSON payload
    /// so scrubbed sentinels are never written into newly created or replaced target files.
    /// </summary>
    internal static string StripScrubbedSentinels(string json)
    {
        var hasBom = json.Length > 0 && json[0] == '\uFEFF';
        var clean = hasBom ? json[1..] : json;
        if (string.IsNullOrWhiteSpace(clean))
        {
            return json;
        }

        using var doc = JsonDocument.Parse(clean, JsoncDocumentOptions);
        var bytes = SerializeFilteredElement(doc.RootElement, "\n", skipSentinels: true);
        if (bytes is null)
        {
            return hasBom ? "\uFEFF{}" : "{}";
        }

        var text = Encoding.UTF8.GetString(bytes);
        return hasBom ? "\uFEFF" + text : text;
    }

    private static void CollectPatchEdits(
        byte[] targetBytes,
        TargetObjectSpan targetObj,
        JsonElement capturedObj,
        string parentIndent,
        string newline,
        List<SpanEdit> edits)
    {
        var missing = new List<(string Name, JsonElement Value)>();

        foreach (var capturedProp in capturedObj.EnumerateObject())
        {
            if (IsScrubSentinelString(capturedProp.Value))
            {
                continue;
            }

            if (targetObj.ByName.TryGetValue(capturedProp.Name, out var targetProp))
            {
                if (capturedProp.Value.ValueKind == JsonValueKind.Object &&
                    targetProp.NestedObject is not null)
                {
                    var childIndent = DetectPropertyIndent(targetBytes, targetProp.NameStart, parentIndent);
                    CollectPatchEdits(targetBytes, targetProp.NestedObject, capturedProp.Value, childIndent, newline, edits);
                    continue;
                }

                if (capturedProp.Value.ValueKind == JsonValueKind.Array &&
                    targetProp.ArrayElements is not null &&
                    ArrayContainsScrubSentinel(capturedProp.Value))
                {
                    if (TryBuildSentinelPreservingArrayBytes(
                            targetBytes,
                            targetProp.ArrayElements,
                            capturedProp.Value,
                            out var mergedArrayBytes))
                    {
                        edits.Add(new SpanEdit(
                            targetProp.ValueStart,
                            targetProp.ValueEnd - targetProp.ValueStart,
                            mergedArrayBytes,
                            edits.Count));
                    }

                    continue;
                }

                var propIndent = DetectPropertyIndent(targetBytes, targetProp.NameStart, parentIndent);
                var replacement = SerializeValueForInsertion(capturedProp.Value, propIndent, newline);
                if (replacement is not null)
                {
                    edits.Add(new SpanEdit(
                        targetProp.ValueStart,
                        targetProp.ValueEnd - targetProp.ValueStart,
                        replacement,
                        edits.Count));
                }
            }
            else
            {
                if (IsEmptyAfterStrippingSentinels(capturedProp.Value))
                {
                    continue;
                }

                missing.Add((capturedProp.Name, capturedProp.Value));
            }
        }

        if (missing.Count == 0)
        {
            return;
        }

        AppendMissingProperties(targetBytes, targetObj, missing, parentIndent, newline, edits);
    }

    private static void AppendMissingProperties(
        byte[] targetBytes,
        TargetObjectSpan targetObj,
        List<(string Name, JsonElement Value)> missing,
        string parentIndent,
        string newline,
        List<SpanEdit> edits)
    {
        var isMultiLine = ContainsNewline(targetBytes.AsSpan(targetObj.OpenBraceEnd, targetObj.CloseBraceStart - targetObj.OpenBraceEnd));

        if (targetObj.Properties.Count == 0)
        {
            var propIndent = parentIndent + "  ";
            var sb = new StringBuilder();
            if (isMultiLine)
            {
                for (var i = 0; i < missing.Count; i++)
                {
                    var (name, value) = missing[i];
                    var valBytes = SerializeValueForInsertion(value, propIndent, newline);
                    if (valBytes is null)
                    {
                        continue;
                    }

                    sb.Append(propIndent)
                      .Append(EncodeJsonString(name))
                      .Append(": ")
                      .Append(Encoding.UTF8.GetString(valBytes));
                    if (i + 1 < missing.Count)
                    {
                        sb.Append(',');
                    }

                    sb.Append(newline);
                }

                var insertPos = FindLineIndentStartBeforeCloseBrace(targetBytes, targetObj.CloseBraceStart);
                if (insertPos == targetObj.CloseBraceStart)
                {
                    sb.Insert(0, newline);
                    sb.Append(parentIndent);
                }

                edits.Add(new SpanEdit(insertPos, 0, Encoding.UTF8.GetBytes(sb.ToString()), edits.Count));
            }
            else
            {
                sb.Append(' ');
                var wroteAny = false;
                for (var i = 0; i < missing.Count; i++)
                {
                    var (name, value) = missing[i];
                    var valBytes = SerializeValueForInsertion(value, string.Empty, newline, singleLine: true);
                    if (valBytes is null)
                    {
                        continue;
                    }

                    if (wroteAny)
                    {
                        sb.Append(", ");
                    }

                    sb.Append(EncodeJsonString(name))
                      .Append(": ")
                      .Append(Encoding.UTF8.GetString(valBytes));
                    wroteAny = true;
                }

                sb.Append(' ');
                if (wroteAny)
                {
                    edits.Add(new SpanEdit(targetObj.CloseBraceStart, 0, Encoding.UTF8.GetBytes(sb.ToString()), edits.Count));
                }
            }

            return;
        }

        var lastProp = targetObj.Properties[^1];
        var hasTrailingComma = HasCommaBetween(targetBytes, lastProp.ValueEnd, targetObj.CloseBraceStart);
        if (!hasTrailingComma)
        {
            edits.Add(new SpanEdit(lastProp.ValueEnd, 0, ","u8.ToArray(), edits.Count));
        }

        if (isMultiLine)
        {
            var propIndent = DetectPropertyIndent(targetBytes, targetObj.Properties[0].NameStart, parentIndent + "  ");
            var insertPos = FindLineIndentStartBeforeCloseBrace(targetBytes, targetObj.CloseBraceStart);
            var needsLeadingNewline = insertPos == targetObj.CloseBraceStart;

            var sb = new StringBuilder();
            if (needsLeadingNewline)
            {
                sb.Append(newline);
            }

            var renderedProps = new List<string>(missing.Count);
            foreach (var (name, value) in missing)
            {
                var valBytes = SerializeValueForInsertion(value, propIndent, newline);
                if (valBytes is null)
                {
                    continue;
                }

                renderedProps.Add($"{propIndent}{EncodeJsonString(name)}: {Encoding.UTF8.GetString(valBytes)}");
            }

            for (var i = 0; i < renderedProps.Count; i++)
            {
                sb.Append(renderedProps[i]);
                if (i + 1 < renderedProps.Count || hasTrailingComma)
                {
                    sb.Append(',');
                }

                sb.Append(newline);
            }

            if (needsLeadingNewline)
            {
                sb.Append(parentIndent);
            }

            if (renderedProps.Count > 0)
            {
                edits.Add(new SpanEdit(insertPos, 0, Encoding.UTF8.GetBytes(sb.ToString()), edits.Count));
            }
        }
        else
        {
            var sb = new StringBuilder();
            for (var i = 0; i < missing.Count; i++)
            {
                var (name, value) = missing[i];
                var valBytes = SerializeValueForInsertion(value, string.Empty, newline, singleLine: true);
                if (valBytes is null)
                {
                    continue;
                }

                if (i > 0 || !hasTrailingComma)
                {
                    sb.Append(' ');
                }

                sb.Append(EncodeJsonString(name))
                  .Append(": ")
                  .Append(Encoding.UTF8.GetString(valBytes));
                if (i + 1 < missing.Count)
                {
                    sb.Append(',');
                }
            }

            if (sb.Length > 0)
            {
                edits.Add(new SpanEdit(targetObj.CloseBraceStart, 0, Encoding.UTF8.GetBytes(sb.ToString()), edits.Count));
            }
        }
    }

    private static bool TryBuildSentinelPreservingArrayBytes(
        byte[] targetBytes,
        List<TargetArrayElementSpan> targetElements,
        JsonElement capturedArray,
        out byte[] resultBytes)
    {
        var capturedCount = capturedArray.GetArrayLength();
        var items = new List<string>(capturedCount);
        var changed = false;

        var idx = 0;
        foreach (var element in capturedArray.EnumerateArray())
        {
            if (IsScrubSentinelString(element))
            {
                if (idx < targetElements.Count)
                {
                    var span = targetElements[idx];
                    items.Add(Encoding.UTF8.GetString(targetBytes, span.Start, span.End - span.Start));
                }
            }
            else
            {
                var serialized = SerializeFilteredElement(element, "\n", skipSentinels: true);
                if (serialized is not null)
                {
                    items.Add(Encoding.UTF8.GetString(serialized));
                    changed = true;
                }
            }

            idx++;
        }

        if (!changed && targetElements.Count == capturedCount)
        {
            resultBytes = [];
            return false;
        }

        resultBytes = Encoding.UTF8.GetBytes("[" + string.Join(", ", items) + "]");
        return true;
    }

    private static TargetObjectSpan ParseTargetObject(byte[] utf8Bytes)
    {
        var reader = new Utf8JsonReader(utf8Bytes, JsoncReaderOptions);
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException("Target JSONC root must be a JSON object.");
        }

        return ReadObjectSpan(ref reader, utf8Bytes);
    }

    private static TargetObjectSpan ReadObjectSpan(ref Utf8JsonReader reader, byte[] utf8Bytes)
    {
        var obj = new TargetObjectSpan
        {
            OpenBraceEnd = checked((int)reader.BytesConsumed)
        };

        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                obj.CloseBraceStart = checked((int)reader.TokenStartIndex);
                return obj;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Unexpected JSON token '{reader.TokenType}' while reading object.");
            }

            var propName = reader.GetString() ?? string.Empty;
            var nameStart = checked((int)reader.TokenStartIndex);

            if (!reader.Read())
            {
                throw new JsonException($"Unexpected end of JSON after property '{propName}'.");
            }

            var valueStart = checked((int)reader.TokenStartIndex);
            var valueTokenType = reader.TokenType;
            TargetObjectSpan? nestedObj = null;
            List<TargetArrayElementSpan>? arrayElements = null;

            if (valueTokenType == JsonTokenType.StartObject)
            {
                nestedObj = ReadObjectSpan(ref reader, utf8Bytes);
            }
            else if (valueTokenType == JsonTokenType.StartArray)
            {
                arrayElements = ReadArrayElementSpans(ref reader);
            }

            var valueEnd = checked((int)reader.BytesConsumed);
            var propSpan = new TargetPropertySpan
            {
                Name = propName,
                NameStart = nameStart,
                ValueStart = valueStart,
                ValueEnd = valueEnd,
                ValueTokenType = valueTokenType,
                NestedObject = nestedObj,
                ArrayElements = arrayElements
            };

            obj.Properties.Add(propSpan);
            obj.ByName[propName] = propSpan;
        }

        throw new JsonException("Unterminated JSON object in target JSONC.");
    }

    private static List<TargetArrayElementSpan> ReadArrayElementSpans(ref Utf8JsonReader reader)
    {
        var elements = new List<TargetArrayElementSpan>();
        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndArray)
            {
                return elements;
            }

            var start = checked((int)reader.TokenStartIndex);
            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                reader.Skip();
            }

            var end = checked((int)reader.BytesConsumed);
            elements.Add(new TargetArrayElementSpan(start, end));
        }

        throw new JsonException("Unterminated JSON array in target JSONC.");
    }

    private static byte[]? SerializeValueForInsertion(
        JsonElement element,
        string baseIndent,
        string newline,
        bool singleLine = false)
    {
        var bytes = SerializeFilteredElement(
            element,
            newline,
            skipSentinels: true,
            indented: !singleLine);

        if (bytes is null || singleLine || string.IsNullOrEmpty(baseIndent))
        {
            return bytes;
        }

        var text = Encoding.UTF8.GetString(bytes);
        if (!text.Contains('\n', StringComparison.Ordinal))
        {
            return bytes;
        }

        var lines = text.Split(newline);
        if (lines.Length <= 1)
        {
            return bytes;
        }

        var sb = new StringBuilder(text.Length + (lines.Length * baseIndent.Length));
        sb.Append(lines[0]);
        for (var i = 1; i < lines.Length; i++)
        {
            sb.Append(newline).Append(baseIndent).Append(lines[i]);
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static byte[]? SerializeFilteredElement(
        JsonElement element,
        string newline,
        bool skipSentinels,
        bool indented = true)
    {
        if (skipSentinels && IsScrubSentinelString(element))
        {
            return null;
        }

        if (skipSentinels && element.ValueKind == JsonValueKind.Object && IsEmptyAfterStrippingSentinels(element))
        {
            return null;
        }

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions
        {
            Indented = indented,
            NewLine = newline,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        }))
        {
            WriteFilteredElement(writer, element, skipSentinels);
        }

        return ms.ToArray();
    }

    private static void WriteFilteredElement(Utf8JsonWriter writer, JsonElement element, bool skipSentinels)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject())
                {
                    if (skipSentinels &&
                        (IsScrubSentinelString(prop.Value) || IsEmptyAfterStrippingSentinels(prop.Value)))
                    {
                        continue;
                    }

                    writer.WritePropertyName(prop.Name);
                    WriteFilteredElement(writer, prop.Value, skipSentinels);
                }

                writer.WriteEndObject();
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    if (skipSentinels &&
                        (IsScrubSentinelString(item) || IsEmptyAfterStrippingSentinels(item)))
                    {
                        continue;
                    }

                    WriteFilteredElement(writer, item, skipSentinels);
                }

                writer.WriteEndArray();
                break;

            case JsonValueKind.String:
                writer.WriteStringValue(element.GetString());
                break;

            case JsonValueKind.Number:
                writer.WriteRawValue(element.GetRawText(), skipInputValidation: true);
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

    private static bool IsScrubSentinelString(JsonElement element) =>
        element.ValueKind == JsonValueKind.String &&
        string.Equals(element.GetString(), SecretScanner.ScrubSentinel, StringComparison.Ordinal);

    private static bool ArrayContainsScrubSentinel(JsonElement arrayElement)
    {
        foreach (var item in arrayElement.EnumerateArray())
        {
            if (IsScrubSentinelString(item))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsEmptyAfterStrippingSentinels(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var hadProps = false;
        foreach (var prop in element.EnumerateObject())
        {
            hadProps = true;
            if (!IsScrubSentinelString(prop.Value) && !IsEmptyAfterStrippingSentinels(prop.Value))
            {
                return false;
            }
        }

        return hadProps;
    }

    private static string EncodeJsonString(string value)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStringValue(value);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static byte[] ApplyEdits(byte[] source, List<SpanEdit> edits)
    {
        edits.Sort(static (a, b) =>
        {
            var startCmp = a.Start.CompareTo(b.Start);
            if (startCmp != 0)
            {
                return startCmp;
            }

            var lenCmp = b.Length.CompareTo(a.Length);
            return lenCmp != 0 ? lenCmp : a.Sequence.CompareTo(b.Sequence);
        });

        using var ms = new MemoryStream(source.Length + 256);
        var cursor = 0;

        foreach (var edit in edits)
        {
            if (edit.Start < cursor)
            {
                throw new InvalidOperationException("Overlapping JSONC span edits detected.");
            }

            if (edit.Start > cursor)
            {
                ms.Write(source, cursor, edit.Start - cursor);
            }

            if (edit.Replacement.Length > 0)
            {
                ms.Write(edit.Replacement, 0, edit.Replacement.Length);
            }

            cursor = edit.Start + edit.Length;
        }

        if (cursor < source.Length)
        {
            ms.Write(source, cursor, source.Length - cursor);
        }

        return ms.ToArray();
    }

    private static string DetectNewline(byte[] utf8Bytes)
    {
        for (var i = 0; i < utf8Bytes.Length - 1; i++)
        {
            if (utf8Bytes[i] == (byte)'\r' && utf8Bytes[i + 1] == (byte)'\n')
            {
                return "\r\n";
            }
        }

        return "\n";
    }

    private static bool ContainsNewline(ReadOnlySpan<byte> span) =>
        span.IndexOf((byte)'\n') >= 0;

    private static string DetectPropertyIndent(byte[] utf8Bytes, int propNameStart, string fallback)
    {
        var lineStart = propNameStart;
        while (lineStart > 0 && utf8Bytes[lineStart - 1] != (byte)'\n')
        {
            lineStart--;
        }

        for (var i = lineStart; i < propNameStart; i++)
        {
            if (utf8Bytes[i] is not ((byte)' ' or (byte)'\t'))
            {
                return fallback;
            }
        }

        return Encoding.UTF8.GetString(utf8Bytes, lineStart, propNameStart - lineStart);
    }

    private static int FindLineIndentStartBeforeCloseBrace(byte[] utf8Bytes, int closeBraceStart)
    {
        var pos = closeBraceStart;
        while (pos > 0 && utf8Bytes[pos - 1] is (byte)' ' or (byte)'\t')
        {
            pos--;
        }

        if (pos > 0 && utf8Bytes[pos - 1] == (byte)'\n')
        {
            return pos;
        }

        return closeBraceStart;
    }

    private static bool HasCommaBetween(byte[] utf8Bytes, int start, int end)
    {
        var i = start;
        while (i < end)
        {
            var b = utf8Bytes[i];
            if (b is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
            {
                i++;
                continue;
            }

            if (b == (byte)',' )
            {
                return true;
            }

            if (b == (byte)'/' && i + 1 < end)
            {
                if (utf8Bytes[i + 1] == (byte)'/')
                {
                    i += 2;
                    while (i < end && utf8Bytes[i] != (byte)'\n')
                    {
                        i++;
                    }

                    continue;
                }

                if (utf8Bytes[i + 1] == (byte)'*')
                {
                    i += 2;
                    while (i + 1 < end && !(utf8Bytes[i] == (byte)'*' && utf8Bytes[i + 1] == (byte)'/'))
                    {
                        i++;
                    }

                    i += 2;
                    continue;
                }
            }

            i++;
        }

        return false;
    }

    private static string StripBom(string text) =>
        text.Length > 0 && text[0] == '\uFEFF' ? text[1..] : text;

    private sealed class TargetObjectSpan
    {
        public int OpenBraceEnd { get; init; }
        public int CloseBraceStart { get; set; }
        public List<TargetPropertySpan> Properties { get; } = [];
        public Dictionary<string, TargetPropertySpan> ByName { get; } = new(StringComparer.Ordinal);
    }

    private sealed class TargetPropertySpan
    {
        public string Name { get; init; } = string.Empty;
        public int NameStart { get; init; }
        public int ValueStart { get; init; }
        public int ValueEnd { get; set; }
        public JsonTokenType ValueTokenType { get; init; }
        public TargetObjectSpan? NestedObject { get; set; }
        public List<TargetArrayElementSpan>? ArrayElements { get; set; }
    }

    private readonly record struct TargetArrayElementSpan(int Start, int End);

    private readonly record struct SpanEdit(int Start, int Length, byte[] Replacement, int Sequence);
}

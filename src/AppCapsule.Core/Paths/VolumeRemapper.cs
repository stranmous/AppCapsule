using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Paths;

/// <summary>
/// Resolves captured source volume aliases against target system volumes and detokenizes
/// canonical <c>{{TOKEN}}</c> placeholders back into target filesystem/URI paths without double-escaping.
/// </summary>
public sealed partial class VolumeRemapper
{
    [GeneratedRegex(
        @"\{\{(?<token>APPDATA|LOCALAPPDATA|USERPROFILE|PROGRAMDATA|PROGRAMFILES|PROGRAMFILESX86|WINDIR|VOLUME:(?<vol>[^}\r\n]+)|FOREIGN_VOLUME:(?<fvol>[^}\r\n]+))\}\}",
        RegexOptions.CultureInvariant)]
    private static partial Regex TokenRegex();

    [GeneratedRegex(
        @"""[^""\\]*(?:\\.[^""\\]*)*""\s*:\s*""[^""]*$",
        RegexOptions.CultureInvariant)]
    private static partial Regex JsonPropertyValuePrefixRegex();

    /// <summary>
    /// Matches each source volume alias to a target fixed volume in strict priority order:
    /// explicit override → NTFS volume label → volume serial → drive letter.
    /// </summary>
    public VolumeRemapPlan ResolveTargetVolumes(
        IReadOnlyList<VolumeAliasRecord> sourceVolumes,
        IReadOnlyList<KnownVolumeInfo> targetVolumes,
        IReadOnlyDictionary<string, string>? explicitOverrides = null)
    {
        ArgumentNullException.ThrowIfNull(sourceVolumes);
        ArgumentNullException.ThrowIfNull(targetVolumes);

        var resolvedRoots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var unresolvedAliases = new List<string>();
        var seenUnresolved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var source in sourceVolumes)
        {
            if (source is null)
            {
                throw new ArgumentNullException(nameof(sourceVolumes), "Source volume entry cannot be null.");
            }

            if (string.IsNullOrWhiteSpace(source.Alias))
            {
                throw new ArgumentException("Source volume alias must not be empty or whitespace.", nameof(sourceVolumes));
            }

            if (TryGetOverride(explicitOverrides, source.Alias, out var overridePath))
            {
                resolvedRoots[source.Alias] = NormalizeMappedVolumeRoot(overridePath);
                continue;
            }

            var matched = MatchTargetVolume(source, targetVolumes);
            if (matched is not null &&
                PathTokenConventions.TryExtractDriveLetter(matched.DriveLetter, out var targetLetter))
            {
                resolvedRoots[source.Alias] = PathTokenConventions.FormatDriveRoot(targetLetter);
                continue;
            }

            if (seenUnresolved.Add(source.Alias))
            {
                unresolvedAliases.Add(source.Alias);
            }
        }

        return new VolumeRemapPlan(resolvedRoots.AsReadOnly(), unresolvedAliases.AsReadOnly());
    }

    /// <summary>
    /// Expands <c>{{APPDATA}}</c>..<c>{{PROGRAMFILESX86}}</c>, <c>{{VOLUME:...}}</c>, and
    /// <c>{{FOREIGN_VOLUME:...}}</c> tokens into target paths using the requested or auto-detected representation.
    /// </summary>
    public string DetokenizeText(
        string tokenizedContent,
        IReadOnlyDictionary<KnownFolderToken, string> targetFolders,
        IReadOnlyDictionary<string, string> volumeRoots,
        PathRepresentation preserveStyle = PathRepresentation.AutoDetect)
    {
        ArgumentNullException.ThrowIfNull(tokenizedContent);
        ArgumentNullException.ThrowIfNull(targetFolders);
        ArgumentNullException.ThrowIfNull(volumeRoots);

        if (tokenizedContent.Length == 0)
        {
            return tokenizedContent;
        }

        var matches = TokenRegex().Matches(tokenizedContent);
        if (matches.Count == 0)
        {
            return tokenizedContent;
        }

        var output = new StringBuilder(tokenizedContent.Length + 64);
        var jsonContext = new LazyJsonStringLookup(tokenizedContent);
        var cursor = 0;

        foreach (Match match in matches)
        {
            if (match.Index < cursor)
            {
                continue;
            }

            if (!TryResolveReplacementRoot(match, targetFolders, volumeRoots, out var rawRoot))
            {
                output.Append(tokenizedContent, cursor, (match.Index + match.Length) - cursor);
                cursor = match.Index + match.Length;
                continue;
            }

            var hasFileUriPrefixBefore = HasFileUriPrefixBefore(tokenizedContent, match.Index);
            var afterTokenIndex = match.Index + match.Length;
            var style = preserveStyle == PathRepresentation.AutoDetect
                ? DetectStyle(tokenizedContent, match.Index, afterTokenIndex, hasFileUriPrefixBefore, ref jsonContext)
                : preserveStyle;

            output.Append(tokenizedContent, cursor, match.Index - cursor);

            var tailEnd = preserveStyle == PathRepresentation.AutoDetect
                ? afterTokenIndex
                : FindPathTailEnd(tokenizedContent, afterTokenIndex);

            var hasAttachedSeparator = HasPathSeparatorAt(tokenizedContent, afterTokenIndex, style == PathRepresentation.JsonEscaped);
            var formattedRoot = FormatRootForStyle(rawRoot, style, trimTrailingDriveSeparator: hasAttachedSeparator);

            if (style == PathRepresentation.FileUri && !hasFileUriPrefixBefore)
            {
                output.Append(formattedRoot.StartsWith("//", StringComparison.Ordinal)
                    ? "file:"
                    : PathTokenConventions.FileUriPrefix);
            }

            output.Append(formattedRoot);

            if (tailEnd > afterTokenIndex)
            {
                AppendReformattedTail(output, tokenizedContent.AsSpan(afterTokenIndex, tailEnd - afterTokenIndex), style);
                cursor = tailEnd;
            }
            else
            {
                cursor = afterTokenIndex;
            }
        }

        if (cursor < tokenizedContent.Length)
        {
            output.Append(tokenizedContent, cursor, tokenizedContent.Length - cursor);
        }

        return output.ToString();
    }

    private static bool TryGetOverride(
        IReadOnlyDictionary<string, string>? explicitOverrides,
        string alias,
        out string mappedPath)
    {
        if (explicitOverrides is null || explicitOverrides.Count == 0)
        {
            mappedPath = string.Empty;
            return false;
        }

        if (TryGetCaseInsensitiveValue(explicitOverrides, alias, out var value))
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(value, nameof(explicitOverrides));
            mappedPath = value;
            return true;
        }

        mappedPath = string.Empty;
        return false;
    }

    private static KnownVolumeInfo? MatchTargetVolume(
        VolumeAliasRecord source,
        IReadOnlyList<KnownVolumeInfo> targetVolumes)
    {
        if (!string.IsNullOrWhiteSpace(source.VolumeLabel))
        {
            var exactLabel = FindVolume(targetVolumes, source.VolumeLabel, static (t, expected) =>
                string.Equals(t.Label, expected, StringComparison.Ordinal));
            if (exactLabel is not null)
            {
                return exactLabel;
            }

            var caseInsensitiveLabel = FindVolume(targetVolumes, source.VolumeLabel, static (t, expected) =>
                string.Equals(t.Label, expected, StringComparison.OrdinalIgnoreCase));
            if (caseInsensitiveLabel is not null)
            {
                return caseInsensitiveLabel;
            }
        }

        if (!string.IsNullOrWhiteSpace(source.VolumeSerial))
        {
            var normalizedSourceSerial = NormalizeSerial(source.VolumeSerial);
            var serialMatch = FindVolume(targetVolumes, normalizedSourceSerial, static (t, expected) =>
                !string.IsNullOrWhiteSpace(t.Serial) &&
                string.Equals(NormalizeSerial(t.Serial), expected, StringComparison.OrdinalIgnoreCase));
            if (serialMatch is not null)
            {
                return serialMatch;
            }
        }

        if (PathTokenConventions.TryExtractDriveLetter(source.LastDriveLetter, out var sourceLetter))
        {
            foreach (var candidate in targetVolumes)
            {
                if (candidate is not null &&
                    PathTokenConventions.TryExtractDriveLetter(candidate.DriveLetter, out var targetLetter) &&
                    targetLetter == sourceLetter)
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    private static KnownVolumeInfo? FindVolume(
        IReadOnlyList<KnownVolumeInfo> volumes,
        string expected,
        Func<KnownVolumeInfo, string, bool> predicate)
    {
        foreach (var volume in volumes)
        {
            if (volume is not null && predicate(volume, expected))
            {
                return volume;
            }
        }

        return null;
    }

    private static string NormalizeSerial(string serial) =>
        serial.Trim().Replace("-", string.Empty, StringComparison.Ordinal);

    private static string NormalizeMappedVolumeRoot(string rawRoot)
    {
        var trimmed = rawRoot.Trim();
        if (PathTokenConventions.TryExtractDriveLetter(trimmed, out var letter))
        {
            return PathTokenConventions.FormatDriveRoot(letter);
        }

        return PathTokenConventions.NormalizeWindowsRoot(trimmed);
    }

    private static bool TryResolveReplacementRoot(
        Match match,
        IReadOnlyDictionary<KnownFolderToken, string> targetFolders,
        IReadOnlyDictionary<string, string> volumeRoots,
        out string root)
    {
        var tokenName = match.Groups["token"].Value;
        if (PathTokenConventions.TryParseKnownFolderToken(tokenName, out var knownFolder))
        {
            if (targetFolders.TryGetValue(knownFolder, out var folderPath) && !string.IsNullOrWhiteSpace(folderPath))
            {
                root = folderPath;
                return true;
            }

            root = string.Empty;
            return false;
        }

        if (match.Groups["vol"].Success)
        {
            var alias = match.Groups["vol"].Value;
            if (TryGetCaseInsensitiveValue(volumeRoots, alias, out var mapped) && !string.IsNullOrWhiteSpace(mapped))
            {
                root = mapped;
                return true;
            }

            root = string.Empty;
            return false;
        }

        if (match.Groups["fvol"].Success)
        {
            var letter = match.Groups["fvol"].Value;
            if ((TryGetCaseInsensitiveValue(volumeRoots, $"FOREIGN_VOLUME:{letter}", out var mapped) ||
                 TryGetCaseInsensitiveValue(volumeRoots, $"FOREIGN_{letter}", out mapped) ||
                 TryGetCaseInsensitiveValue(volumeRoots, letter, out mapped)) &&
                !string.IsNullOrWhiteSpace(mapped))
            {
                root = mapped;
                return true;
            }
        }

        root = string.Empty;
        return false;
    }

    private static bool TryGetCaseInsensitiveValue(
        IReadOnlyDictionary<string, string> dictionary,
        string key,
        out string value)
    {
        if (dictionary.TryGetValue(key, out var directValue))
        {
            value = directValue;
            return true;
        }

        foreach (var entry in dictionary)
        {
            if (string.Equals(entry.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                value = entry.Value;
                return true;
            }
        }

        value = string.Empty;
        return false;
    }

    private static bool HasFileUriPrefixBefore(string content, int index)
    {
        const string scheme = PathTokenConventions.FileUriPrefix;
        return index >= scheme.Length &&
               content.AsSpan(index - scheme.Length, scheme.Length).Equals(scheme, StringComparison.OrdinalIgnoreCase);
    }

    private static PathRepresentation DetectStyle(
        string content,
        int tokenStart,
        int afterTokenIndex,
        bool hasFileUriPrefixBefore,
        ref LazyJsonStringLookup jsonContext)
    {
        if (hasFileUriPrefixBefore)
        {
            return PathRepresentation.FileUri;
        }

        if (afterTokenIndex < content.Length)
        {
            var next = content[afterTokenIndex];
            if (next == '/')
            {
                return PathRepresentation.ForwardSlash;
            }

            if (next == '\\')
            {
                if (afterTokenIndex + 1 < content.Length && content[afterTokenIndex + 1] == '\\')
                {
                    return PathRepresentation.JsonEscaped;
                }

                if (afterTokenIndex + 1 >= content.Length || content[afterTokenIndex + 1] is not ('n' or 'r' or 't' or '"'))
                {
                    return PathRepresentation.WindowsBackslash;
                }
            }
        }

        if (tokenStart >= 2 && content[tokenStart - 1] == '\\' && content[tokenStart - 2] == '\\')
        {
            return PathRepresentation.JsonEscaped;
        }

        if (tokenStart >= 1)
        {
            var prev = content[tokenStart - 1];
            if (prev == '/')
            {
                return PathRepresentation.ForwardSlash;
            }

            if (prev == '\\')
            {
                return PathRepresentation.WindowsBackslash;
            }
        }

        if (jsonContext.IsInsideJsonStringLiteral(tokenStart))
        {
            return PathRepresentation.JsonEscaped;
        }

        var lineStart = content.LastIndexOf('\n', Math.Max(0, tokenStart - 1)) + 1;
        var lineEnd = content.IndexOf('\n', afterTokenIndex);
        if (lineEnd < 0)
        {
            lineEnd = content.Length;
        }

        var line = content.AsSpan(lineStart, lineEnd - lineStart);
        if (line.Contains(@"\\", StringComparison.Ordinal))
        {
            return PathRepresentation.JsonEscaped;
        }

        if (line.Contains('/'))
        {
            return PathRepresentation.ForwardSlash;
        }

        return PathRepresentation.WindowsBackslash;
    }

    private struct LazyJsonStringLookup(string content)
    {
        private bool _initialized;
        private int _bomOffset;
        private List<(int Start, int End)>? _documentStringSpans;

        public bool IsInsideJsonStringLiteral(int tokenStart)
        {
            EnsureInitialized();

            if (_documentStringSpans is not null)
            {
                if (tokenStart < _bomOffset)
                {
                    return false;
                }

                var byteOffset = Encoding.UTF8.GetByteCount(content.AsSpan(_bomOffset, tokenStart - _bomOffset));
                foreach (var (start, end) in _documentStringSpans)
                {
                    if (byteOffset > start && byteOffset < end)
                    {
                        return true;
                    }
                }

                return false;
            }

            var lineStart = content.LastIndexOf('\n', Math.Max(0, tokenStart - 1)) + 1;
            var lineEnd = content.IndexOf('\n', tokenStart);
            if (lineEnd < 0)
            {
                lineEnd = content.Length;
            }

            var beforeOnLine = content.AsSpan(lineStart, tokenStart - lineStart);
            var afterOnLine = content.AsSpan(tokenStart, lineEnd - tokenStart);

            if (!beforeOnLine.Contains('"') || !afterOnLine.Contains('"'))
            {
                return false;
            }

            if (JsonPropertyValuePrefixRegex().IsMatch(beforeOnLine))
            {
                return true;
            }

            var jsonCandidateOffset = beforeOnLine.IndexOfAny('{', '[');
            if (jsonCandidateOffset >= 0)
            {
                var lineSlice = content.AsSpan(lineStart + jsonCandidateOffset, lineEnd - (lineStart + jsonCandidateOffset));
                if (TryCollectJsonStringSpans(lineSlice, out var lineSpans))
                {
                    var localTokenOffset = tokenStart - (lineStart + jsonCandidateOffset);
                    var localByteOffset = Encoding.UTF8.GetByteCount(lineSlice[..localTokenOffset]);
                    foreach (var (start, end) in lineSpans)
                    {
                        if (localByteOffset > start && localByteOffset < end)
                        {
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        private void EnsureInitialized()
        {
            if (_initialized)
            {
                return;
            }

            _initialized = true;
            _bomOffset = content.Length > 0 && content[0] == '\uFEFF' ? 1 : 0;
            var slice = content.AsSpan(_bomOffset);
            if (TryCollectJsonStringSpans(slice, out var spans))
            {
                _documentStringSpans = spans;
            }
        }

        private static bool TryCollectJsonStringSpans(
            ReadOnlySpan<char> jsonChars,
            out List<(int Start, int End)> spans)
        {
            var trimmed = jsonChars.TrimStart();
            if (trimmed.IsEmpty || (trimmed[0] != '{' && trimmed[0] != '['))
            {
                spans = [];
                return false;
            }

            var utf8Bytes = Encoding.UTF8.GetBytes(jsonChars.ToArray());
            var options = new JsonReaderOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            };

            var collected = new List<(int Start, int End)>();
            try
            {
                var reader = new Utf8JsonReader(utf8Bytes, options);
                while (reader.Read())
                {
                    if (reader.TokenType == JsonTokenType.String)
                    {
                        collected.Add((checked((int)reader.TokenStartIndex), checked((int)reader.BytesConsumed)));
                    }
                }

                spans = collected;
                return collected.Count > 0;
            }
            catch (JsonException)
            {
                spans = [];
                return false;
            }
        }
    }

    private static bool HasPathSeparatorAt(string content, int index, bool checkJsonEscaped)
    {
        if (index >= content.Length)
        {
            return false;
        }

        var ch = content[index];
        if (ch == '/')
        {
            return true;
        }

        if (ch == '\\')
        {
            if (checkJsonEscaped &&
                index + 1 < content.Length &&
                content[index + 1] is 'n' or 'r' or 't' or '"')
            {
                return false;
            }

            return true;
        }

        return false;
    }

    private static int FindPathTailEnd(string content, int startIndex)
    {
        if (startIndex >= content.Length)
        {
            return startIndex;
        }

        var first = content[startIndex];
        if (first is not ('/' or '\\'))
        {
            return startIndex;
        }

        var isJsonEscapedTail = startIndex + 1 < content.Length &&
                                  content[startIndex] == '\\' &&
                                  content[startIndex + 1] == '\\';

        var index = startIndex;
        while (index < content.Length)
        {
            var ch = content[index];
            if (ch is '\r' or '\n' or '\t' or '"' or '\'' or ';' or '|' or '<' or '>' or ',' or '[' or ']' or '{' or '}')
            {
                break;
            }

            if (isJsonEscapedTail && ch == '\\')
            {
                if (index + 1 < content.Length && content[index + 1] == '\\')
                {
                    index += 2;
                    continue;
                }

                // A single backslash in a JSON-escaped tail introduces a JSON escape (e.g. \n, \r, \t, \").
                break;
            }

            if (ch == ' ' && !SpaceContinuesTail(content.AsSpan(index + 1), isJsonEscapedTail))
            {
                break;
            }

            index++;
        }

        return index;
    }

    private static bool SpaceContinuesTail(ReadOnlySpan<char> afterSpace, bool isJsonEscapedTail)
    {
        if (afterSpace.IsEmpty || afterSpace[0] == '-')
        {
            return false;
        }

        if (afterSpace.StartsWith("{{", StringComparison.Ordinal))
        {
            return false;
        }

        for (var i = 0; i < afterSpace.Length; i++)
        {
            var ch = afterSpace[i];
            if (ch is '\r' or '\n' or '\t' or '"' or '\'' or ';' or '|' or '<' or '>' or ',' or '[' or ']' or '{' or '}')
            {
                return false;
            }

            if (isJsonEscapedTail && ch == '\\')
            {
                if (i + 1 < afterSpace.Length && afterSpace[i + 1] == '\\')
                {
                    return true;
                }

                return false;
            }

            if (ch is '/' or '\\')
            {
                return true;
            }
        }

        return false;
    }

    private static string FormatRootForStyle(string rawRoot, PathRepresentation style, bool trimTrailingDriveSeparator)
    {
        var trimmed = rawRoot.Trim();
        var isDriveOnly = PathTokenConventions.TryExtractDriveLetter(trimmed, out var driveLetter);

        string normalized;
        if (isDriveOnly)
        {
            normalized = trimTrailingDriveSeparator
                ? PathTokenConventions.FormatDriveColon(driveLetter)
                : PathTokenConventions.FormatDriveRoot(driveLetter);
        }
        else
        {
            normalized = NormalizeTargetRootToWindowsBackslash(trimmed);
        }

        return style switch
        {
            PathRepresentation.WindowsBackslash => normalized,
            PathRepresentation.JsonEscaped => normalized.Replace(@"\", @"\\", StringComparison.Ordinal),
            PathRepresentation.ForwardSlash => normalized.Replace('\\', '/'),
            PathRepresentation.FileUri => normalized.Replace('\\', '/'),
            _ => normalized
        };
    }

    private static string NormalizeTargetRootToWindowsBackslash(string trimmed)
    {
        var isNativeUnc = !trimmed.StartsWith(@"\\\\", StringComparison.Ordinal) &&
                          (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
                           trimmed.StartsWith(@"//", StringComparison.Ordinal));

        var candidate = isNativeUnc
            ? trimmed
            : trimmed.Replace(@"\\", @"\", StringComparison.Ordinal);

        return PathTokenConventions.NormalizeSeparatorsToSingleBackslash(candidate).TrimEnd('\\');
    }

    private static void AppendReformattedTail(
        StringBuilder output,
        ReadOnlySpan<char> tail,
        PathRepresentation targetStyle)
    {
        var separator = targetStyle switch
        {
            PathRepresentation.JsonEscaped => @"\\",
            PathRepresentation.ForwardSlash => "/",
            PathRepresentation.FileUri => "/",
            _ => @"\"
        };

        for (var i = 0; i < tail.Length; i++)
        {
            var ch = tail[i];
            if (ch == '/')
            {
                output.Append(separator);
                continue;
            }

            if (ch == '\\')
            {
                if (i + 1 < tail.Length && tail[i + 1] == '\\')
                {
                    i++;
                }

                output.Append(separator);
                continue;
            }

            output.Append(ch);
        }
    }
}

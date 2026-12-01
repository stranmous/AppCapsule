using System.Text;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Paths;

/// <summary>
/// Normalizes Windows user, program, and non-system volume paths inside text and single path values
/// into canonical <c>{{TOKEN}}</c> placeholders across raw, JSON-escaped, forward-slash, and <c>file:///</c> forms.
/// </summary>
public sealed class PathTokenizer
{
    /// <summary>
    /// Replaces known folder roots (longest-prefix-first) and fixed volume drive roots inside
    /// <paramref name="content"/> while preserving each match's separator representation.
    /// </summary>
    public PathTokenizationResult TokenizeText(string content, TokenizationContext context)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(context.KnownFolders);
        ArgumentNullException.ThrowIfNull(context.FixedVolumes);

        if (content.Length == 0)
        {
            return new PathTokenizationResult(content, []);
        }

        var rules = BuildRules(context);
        if (rules.Count == 0)
        {
            return new PathTokenizationResult(content, []);
        }

        return TokenizeCore(content, rules, allowBareVolumeRoot: false);
    }

    /// <summary>
    /// Tokenizes a single filesystem or URI path into canonical forward-slash form (e.g.
    /// <c>{{VOLUME:Media}}/Assets/overlay.png</c>).
    /// </summary>
    public string TokenizePath(string path, TokenizationContext context)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(context.KnownFolders);
        ArgumentNullException.ThrowIfNull(context.FixedVolumes);

        if (string.IsNullOrWhiteSpace(path))
        {
            return path;
        }

        var rules = BuildRules(context);
        var tokenized = rules.Count == 0
            ? path
            : TokenizeCore(path, rules, allowBareVolumeRoot: true).TokenizedContent;

        return CanonicalizeSeparatorsToForwardSlash(tokenized);
    }

    private static PathTokenizationResult TokenizeCore(
        string content,
        List<ReplacementRule> rules,
        bool allowBareVolumeRoot)
    {
        var output = new StringBuilder(content.Length);
        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var index = 0;
        while (index < content.Length)
        {
            if (CanStartPathAt(content, index) &&
                TryMatchLongestRule(content, index, rules, allowBareVolumeRoot, out var rule, out var matchedLength))
            {
                output.Append(rule.TokenString);

                if (rule.VolumeRecord is { } volumeRecord)
                {
                    var key = $"{volumeRecord.Alias}\0{volumeRecord.LastDriveLetter}";
                    if (seenVolumeKeys.Add(key))
                    {
                        referencedVolumes.Add(volumeRecord);
                    }
                }

                index += matchedLength;
                continue;
            }

            output.Append(content[index]);
            index++;
        }

        return new PathTokenizationResult(output.ToString(), referencedVolumes.AsReadOnly());
    }

    private static List<ReplacementRule> BuildRules(TokenizationContext context)
    {
        var rules = new List<ReplacementRule>();

        foreach (var (token, rawRoot) in context.KnownFolders)
        {
            if (string.IsNullOrWhiteSpace(rawRoot))
            {
                continue;
            }

            var normalized = PathTokenConventions.NormalizeWindowsRoot(rawRoot);
            if (normalized.Length == 0)
            {
                continue;
            }

            rules.Add(new ReplacementRule(
                TokenString: PathTokenConventions.GetTokenString(token),
                NormalizedLength: normalized.Length,
                IsVolume: false,
                WindowsPattern: normalized,
                JsonEscapedPattern: normalized.Replace("\\", "\\\\", StringComparison.Ordinal),
                ForwardPattern: normalized.Replace('\\', '/'),
                VolumeRecord: null));
        }

        foreach (var volume in context.FixedVolumes)
        {
            if (volume is null ||
                string.IsNullOrWhiteSpace(volume.Alias) ||
                !PathTokenConventions.TryExtractDriveLetter(volume.DriveLetter, out var letter))
            {
                continue;
            }

            var driveColon = PathTokenConventions.FormatDriveColon(letter);
            var volumeRecord = new VolumeAliasRecord
            {
                Alias = volume.Alias.Trim(),
                VolumeLabel = volume.Label,
                VolumeSerial = volume.Serial,
                LastDriveLetter = driveColon
            };

            rules.Add(new ReplacementRule(
                TokenString: $"{PathTokenConventions.VolumeTokenPrefix}{volumeRecord.Alias}}}}}",
                NormalizedLength: driveColon.Length,
                IsVolume: true,
                WindowsPattern: driveColon,
                JsonEscapedPattern: driveColon,
                ForwardPattern: driveColon,
                VolumeRecord: volumeRecord));
        }

        rules.Sort(static (left, right) =>
        {
            var lengthCompare = right.NormalizedLength.CompareTo(left.NormalizedLength);
            if (lengthCompare != 0)
            {
                return lengthCompare;
            }

            var kindCompare = left.IsVolume.CompareTo(right.IsVolume);
            if (kindCompare != 0)
            {
                return kindCompare;
            }

            return StringComparer.Ordinal.Compare(left.TokenString, right.TokenString);
        });

        return rules;
    }

    private static bool CanStartPathAt(string content, int index)
    {
        if (index == 0)
        {
            return true;
        }

        var prev = content[index - 1];
        if (char.IsAsciiLetterOrDigit(prev) || prev == '_')
        {
            return false;
        }

        if (prev == '/')
        {
            return HasFileUriSchemeBefore(content, index);
        }

        if (prev == '\\')
        {
            // Reject paths nested inside another path (e.g. D:\foo\C:\bar), while allowing
            // UNC roots starting at the first backslash (which begin with '\\' at index).
            return false;
        }

        return true;
    }

    private static bool HasFileUriSchemeBefore(string content, int index)
    {
        const string scheme = PathTokenConventions.FileUriPrefix;
        if (index >= scheme.Length &&
            content.AsSpan(index - scheme.Length, scheme.Length).Equals(scheme, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        const string shortScheme = "file://";
        return index >= shortScheme.Length &&
               content.AsSpan(index - shortScheme.Length, shortScheme.Length).Equals(shortScheme, StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryMatchLongestRule(
        string content,
        int index,
        List<ReplacementRule> rules,
        bool allowBareVolumeRoot,
        out ReplacementRule matchedRule,
        out int matchedLength)
    {
        var remaining = content.AsSpan(index);

        foreach (var rule in rules)
        {
            if (rule.IsVolume)
            {
                if (remaining.StartsWith(rule.WindowsPattern, StringComparison.OrdinalIgnoreCase) &&
                    HasValidVolumeBoundary(remaining, rule.WindowsPattern.Length, allowBareVolumeRoot))
                {
                    matchedRule = rule;
                    matchedLength = rule.WindowsPattern.Length;
                    return true;
                }

                continue;
            }

            if (MatchesPatternWithBoundary(remaining, rule.JsonEscapedPattern, isJsonEscaped: true, out matchedLength) ||
                MatchesPatternWithBoundary(remaining, rule.WindowsPattern, isJsonEscaped: false, out matchedLength) ||
                MatchesPatternWithBoundary(remaining, rule.ForwardPattern, isJsonEscaped: false, out matchedLength))
            {
                matchedRule = rule;
                return true;
            }
        }

        matchedRule = default!;
        matchedLength = 0;
        return false;
    }

    private static bool MatchesPatternWithBoundary(
        ReadOnlySpan<char> remaining,
        string pattern,
        bool isJsonEscaped,
        out int matchedLength)
    {
        if (!remaining.StartsWith(pattern, StringComparison.OrdinalIgnoreCase))
        {
            matchedLength = 0;
            return false;
        }

        var afterIndex = pattern.Length;
        if (!HasValidKnownFolderBoundary(remaining, afterIndex, isJsonEscaped))
        {
            matchedLength = 0;
            return false;
        }

        matchedLength = pattern.Length;
        return true;
    }

    private static bool HasValidVolumeBoundary(ReadOnlySpan<char> remaining, int afterIndex, bool allowBareVolumeRoot)
    {
        if (afterIndex >= remaining.Length)
        {
            return allowBareVolumeRoot;
        }

        var next = remaining[afterIndex];
        return next == '\\' || next == '/';
    }

    private static bool HasValidKnownFolderBoundary(ReadOnlySpan<char> remaining, int afterIndex, bool isJsonEscaped)
    {
        if (afterIndex >= remaining.Length)
        {
            return true;
        }

        var next = remaining[afterIndex];
        if (next == '/')
        {
            return true;
        }

        if (next == '\\')
        {
            if (isJsonEscaped)
            {
                // Inside JSON strings, '\\' continues the path; '\n', '\r', '\t', '\"' end the path.
                return afterIndex + 1 >= remaining.Length ||
                       remaining[afterIndex + 1] is '\\' or 'n' or 'r' or 't' or '"';
            }

            return true;
        }

        if (next is '\r' or '\n' or '\t' or '"' or '\'' or ';' or ',' or '<' or '>' or '|' or ']' or '}' or ')')
        {
            return true;
        }

        if (next == ' ')
        {
            return !SpaceContinuesDirectorySegment(remaining[(afterIndex + 1)..]);
        }

        return false;
    }

    private static bool SpaceContinuesDirectorySegment(ReadOnlySpan<char> afterSpace)
    {
        if (afterSpace.IsEmpty || afterSpace[0] == '-')
        {
            return false;
        }

        // Another drive path like "C:\..." starts a separate argument rather than continuing this directory name.
        if (afterSpace.Length >= 3 &&
            char.IsAsciiLetter(afterSpace[0]) &&
            afterSpace[1] == ':' &&
            (afterSpace[2] == '\\' || afterSpace[2] == '/'))
        {
            return false;
        }

        for (var i = 0; i < afterSpace.Length; i++)
        {
            var ch = afterSpace[i];
            if (ch is '\r' or '\n' or '\t' or '"' or '\'' or ';' or '<' or '>' or '|')
            {
                return false;
            }

            if (ch == ' ' && i + 1 < afterSpace.Length && afterSpace[i + 1] is '-' or '/')
            {
                return false;
            }

            if (ch is '\\' or '/')
            {
                return true;
            }
        }

        return false;
    }

    private static string CanonicalizeSeparatorsToForwardSlash(string value)
    {
        var builder = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (ch == '\\')
            {
                if (i + 1 < value.Length && value[i + 1] == '\\')
                {
                    i++;
                }

                builder.Append('/');
            }
            else
            {
                builder.Append(ch);
            }
        }

        return builder.ToString();
    }

    private sealed record ReplacementRule(
        string TokenString,
        int NormalizedLength,
        bool IsVolume,
        string WindowsPattern,
        string JsonEscapedPattern,
        string ForwardPattern,
        VolumeAliasRecord? VolumeRecord);
}

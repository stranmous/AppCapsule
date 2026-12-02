namespace AppCapsule.Core.Diff;

/// <summary>
/// Configuration payload format handled by <see cref="SemanticNormalizer"/> and <see cref="SemanticDiffEngine"/>.
/// </summary>
public enum SemanticFormat
{
    Json,
    Ini,
    Xml,
    Registry,
    SqliteKv,
    PlainText
}

/// <summary>
/// Classification of a structured configuration difference.
/// </summary>
public enum DiffChangeKind
{
    Added,
    Removed,
    Modified
}

/// <summary>
/// Single structured difference record produced by <see cref="SemanticDiffEngine.DiffStructured"/>.
/// </summary>
public sealed record DiffChange(
    string Path,
    DiffChangeKind Kind,
    string? OldValue,
    string? NewValue);

/// <summary>
/// Adapter noise-filtering rules applied during canonical normalization and structured diffing.
/// </summary>
public sealed record SemanticNormalizationOptions(
    IReadOnlyList<string> ExcludeKeys,
    IReadOnlyList<string> ExcludeSections,
    IReadOnlyList<string> ExcludeValues,
    IReadOnlyList<string>? IncludeValues = null)
{
    /// <summary>
    /// Normalized non-null list of included registry value patterns (empty means include all non-excluded values).
    /// </summary>
    public IReadOnlyList<string> EffectiveIncludeValues => IncludeValues ?? [];

    /// <summary>
    /// Empty normalization options with no exclusions or include filters.
    /// </summary>
    public static SemanticNormalizationOptions Empty { get; } = new([], [], [], []);

    /// <summary>
    /// Initializes an instance with empty exclusion and include lists.
    /// </summary>
    public SemanticNormalizationOptions()
        : this([], [], [], [])
    {
    }
}

internal static class GlobMatcher
{
    internal static bool MatchesAny(
        IReadOnlyList<string> patterns,
        string path,
        char separator,
        StringComparison comparison)
    {
        for (var i = 0; i < patterns.Count; i++)
        {
            var pattern = patterns[i];
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            if (Matches(pattern.Trim(), path, separator, comparison))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool Matches(
        string pattern,
        string path,
        char separator,
        StringComparison comparison)
    {
        var patSegments = pattern.Split(separator);
        var pathSegments = path.Split(separator);

        if (MatchSegments(patSegments, pathSegments, comparison))
        {
            return true;
        }

        // Also allow "servers.*.lastPing" style patterns to match indexed segments like "servers[0].lastPing".
        if (path.Contains('[', StringComparison.Ordinal))
        {
            var expandedPath = ExpandBracketIndices(path, separator);
            if (!string.Equals(expandedPath, path, StringComparison.Ordinal))
            {
                var expandedSegments = expandedPath.Split(separator);
                if (MatchSegments(patSegments, expandedSegments, comparison))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string ExpandBracketIndices(string path, char separator)
    {
        var builder = new System.Text.StringBuilder(path.Length);
        for (var i = 0; i < path.Length; i++)
        {
            var ch = path[i];
            if (ch == '[')
            {
                var closeIdx = path.IndexOf(']', i + 1);
                if (closeIdx > i + 1)
                {
                    var inner = path.AsSpan(i + 1, closeIdx - i - 1);
                    if (IsAllAsciiDigits(inner))
                    {
                        builder.Append(separator).Append(inner);
                        i = closeIdx;
                        continue;
                    }
                }
            }

            builder.Append(ch);
        }

        return builder.ToString();
    }

    private static bool IsAllAsciiDigits(ReadOnlySpan<char> span)
    {
        for (var i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiDigit(span[i]))
            {
                return false;
            }
        }

        return span.Length > 0;
    }

    private static bool MatchSegments(
        string[] patternSegments,
        string[] pathSegments,
        StringComparison comparison)
    {
        var pCount = patternSegments.Length;
        var tCount = pathSegments.Length;
        var dp = new bool[pCount + 1, tCount + 1];
        dp[0, 0] = true;

        for (var p = 1; p <= pCount; p++)
        {
            if (patternSegments[p - 1] == "**")
            {
                dp[p, 0] = dp[p - 1, 0];
            }
        }

        for (var p = 1; p <= pCount; p++)
        {
            var patSeg = patternSegments[p - 1];
            var isDoubleStar = patSeg == "**";

            for (var t = 1; t <= tCount; t++)
            {
                if (isDoubleStar)
                {
                    dp[p, t] = dp[p - 1, t] || dp[p, t - 1];
                }
                else if (dp[p - 1, t - 1] &&
                         MatchSingleSegment(patSeg.AsSpan(), pathSegments[t - 1].AsSpan(), comparison))
                {
                    dp[p, t] = true;
                }
            }
        }

        return dp[pCount, tCount];
    }

    internal static bool MatchSingleSegment(
        ReadOnlySpan<char> pattern,
        ReadOnlySpan<char> text,
        StringComparison comparison)
    {
        var p = 0;
        var t = 0;
        var starIdx = -1;
        var matchIdx = 0;

        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                while (p < pattern.Length && pattern[p] == '*')
                {
                    p++;
                }

                starIdx = p - 1;
                matchIdx = t;
            }
            else if (p < pattern.Length &&
                     (pattern[p] == '?' || CharsEqual(pattern[p], text[t], comparison)))
            {
                p++;
                t++;
            }
            else if (starIdx != -1)
            {
                p = starIdx + 1;
                matchIdx++;
                t = matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }

    private static bool CharsEqual(char a, char b, StringComparison comparison)
    {
        if (a == b)
        {
            return true;
        }

        if (comparison is StringComparison.OrdinalIgnoreCase or StringComparison.InvariantCultureIgnoreCase or StringComparison.CurrentCultureIgnoreCase)
        {
            return char.ToUpperInvariant(a) == char.ToUpperInvariant(b);
        }

        return false;
    }
}

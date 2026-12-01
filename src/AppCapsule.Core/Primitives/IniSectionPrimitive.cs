using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Captures filtered INI sections/keys (UTF-8 or UTF-16LE) and merges them in-place on restore
/// while preserving comments, uncaptured sections/keys, and live target secrets.
/// </summary>
public sealed class IniSectionPrimitive : IAdapterPrimitive
{
    private readonly ChannelResolver _channelResolver = new();
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.IniSection;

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

        var filteredIni = FilterIniText(rawText, item.IncludeKeys, item.ExcludeSections, item.ExcludeKeys);
        var logicalPath = PrimitiveSupport.BuildLogicalPath(
            manifest,
            channelResolution,
            resolvedPath,
            tokenization,
            _pathTokenizer);

        var checklist = new List<string>();
        var (processedText, containsSecrets, referencedVolumes) = PrimitiveSupport.ProcessCapturedStructuredText(
            filteredIni,
            SecretScanFormat.Ini,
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
            SemanticFormat.Ini,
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

            var capturedIni = Encoding.UTF8.GetString(payload.ContentBytes);
            capturedIni = PrimitiveSupport.DetokenizeCapturedContentIfNeeded(
                capturedIni,
                item.RewritePaths,
                targetSource,
                _volumeRemapper,
                volumeRoots,
                unresolvedVolumes);

            byte[] outputBytes;
            if (item.EffectiveRestoreMode == RestoreMode.Merge && targetSource.FileExists(targetPath))
            {
                string targetIni;
                bool preferUtf16Le;
                using (var stream = targetSource.OpenRead(targetPath))
                {
                    targetIni = PrimitiveSupport.ReadAllTextDetectEncoding(stream, out preferUtf16Le);
                }

                var merged = MergeIniPreservingComments(targetIni, capturedIni);
                outputBytes = PrimitiveSupport.EncodeTargetText(merged, preferUtf16Le);
            }
            else
            {
                var stripped = StripScrubbedIniEntries(capturedIni);
                outputBytes = Encoding.UTF8.GetBytes(stripped);
            }

            writes.Add(new StagedFileWrite(
                targetPath,
                outputBytes,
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

    private static string FilterIniText(
        string content,
        IReadOnlyList<string> includeKeys,
        IReadOnlyList<string> excludeSections,
        IReadOnlyList<string> excludeKeys)
    {
        var parsed = ParseOrderedIni(content);
        var sb = new StringBuilder(content.Length);
        var wroteLine = false;

        foreach (var entry in parsed.RootEntries)
        {
            if (!ShouldKeepIniEntry(sectionName: null, entry.Key, includeKeys, excludeKeys))
            {
                continue;
            }

            sb.Append(entry.HasEquals ? $"{entry.Key}={entry.Value}" : entry.Key).Append('\n');
            wroteLine = true;
        }

        foreach (var section in parsed.Sections)
        {
            if (IsSectionExcluded(section.Name, excludeSections))
            {
                continue;
            }

            var kept = section.Entries
                .Where(e => ShouldKeepIniEntry(section.Name, e.Key, includeKeys, excludeKeys))
                .ToList();

            if (section.Entries.Count > 0 && kept.Count == 0)
            {
                continue;
            }

            if (wroteLine)
            {
                sb.Append('\n');
            }

            sb.Append('[').Append(section.Name).Append("]\n");
            foreach (var entry in kept)
            {
                sb.Append(entry.HasEquals ? $"{entry.Key}={entry.Value}" : entry.Key).Append('\n');
            }

            wroteLine = true;
        }

        return sb.ToString();
    }

    private static string MergeIniPreservingComments(string targetIni, string capturedIni)
    {
        var captured = ParseOrderedIni(capturedIni);
        var newline = targetIni.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = SplitLines(targetIni);

        var appliedRootKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var capturedRootLookup = BuildEntryLookup(captured.RootEntries, skipScrubSentinel: true);
        var capturedSectionLookups = new Dictionary<string, (string OriginalName, Dictionary<string, IniParsedEntry> Entries, List<IniParsedEntry> Ordered)>(
            StringComparer.OrdinalIgnoreCase);

        foreach (var sec in captured.Sections)
        {
            var lookup = BuildEntryLookup(sec.Entries, skipScrubSentinel: true);
            var ordered = sec.Entries.Where(e => !IsScrubSentinelValue(e.Value)).ToList();
            if (ordered.Count > 0 || sec.Entries.Count == 0)
            {
                capturedSectionLookups[sec.Name] = (sec.Name, lookup, ordered);
            }
        }

        var appliedSectionKeys = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var seenSections = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var outputLines = new List<string>(lines.Count + 16);
        string? currentSection = null;

        void FlushPendingForCurrentSection()
        {
            if (currentSection is null)
            {
                foreach (var rootEntry in captured.RootEntries)
                {
                    if (!IsScrubSentinelValue(rootEntry.Value) && appliedRootKeys.Add(rootEntry.Key))
                    {
                        outputLines.Add(FormatEntry(rootEntry));
                    }
                }

                return;
            }

            if (!capturedSectionLookups.TryGetValue(currentSection, out var capSec))
            {
                return;
            }

            if (!appliedSectionKeys.TryGetValue(currentSection, out var applied))
            {
                applied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                appliedSectionKeys[currentSection] = applied;
            }

            foreach (var entry in capSec.Ordered)
            {
                if (applied.Add(entry.Key))
                {
                    outputLines.Add(FormatEntry(entry));
                }
            }
        }

        foreach (var line in lines)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] is ';' or '#')
            {
                outputLines.Add(line);
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
            {
                FlushPendingForCurrentSection();
                currentSection = trimmed[1..^1].Trim();
                seenSections.Add(currentSection);
                outputLines.Add(line);
                continue;
            }

            var eqIndex = line.IndexOf('=');
            var key = eqIndex > 0 ? line[..eqIndex].Trim() : trimmed;

            if (currentSection is null)
            {
                if (capturedRootLookup.TryGetValue(key, out var replacement))
                {
                    appliedRootKeys.Add(key);
                    outputLines.Add(ReplaceIniLineValue(line, eqIndex, replacement));
                }
                else
                {
                    outputLines.Add(line);
                }

                continue;
            }

            if (capturedSectionLookups.TryGetValue(currentSection, out var capSection) &&
                capSection.Entries.TryGetValue(key, out var capEntry))
            {
                if (!appliedSectionKeys.TryGetValue(currentSection, out var applied))
                {
                    applied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    appliedSectionKeys[currentSection] = applied;
                }

                applied.Add(key);
                outputLines.Add(ReplaceIniLineValue(line, eqIndex, capEntry));
            }
            else
            {
                outputLines.Add(line);
            }
        }

        FlushPendingForCurrentSection();

        foreach (var sec in captured.Sections)
        {
            if (seenSections.Contains(sec.Name) ||
                !capturedSectionLookups.TryGetValue(sec.Name, out var capSec) ||
                (capSec.Ordered.Count == 0 && sec.Entries.Count > 0))
            {
                continue;
            }

            if (outputLines.Count > 0 && !string.IsNullOrEmpty(outputLines[^1]))
            {
                outputLines.Add(string.Empty);
            }

            outputLines.Add($"[{capSec.OriginalName}]");
            foreach (var entry in capSec.Ordered)
            {
                outputLines.Add(FormatEntry(entry));
            }
        }

        return string.Join(newline, outputLines) + (targetIni.EndsWith('\n') ? newline : string.Empty);
    }

    private static string StripScrubbedIniEntries(string capturedIni)
    {
        var parsed = ParseOrderedIni(capturedIni);
        var sb = new StringBuilder(capturedIni.Length);
        var wrote = false;

        foreach (var entry in parsed.RootEntries)
        {
            if (IsScrubSentinelValue(entry.Value))
            {
                continue;
            }

            sb.Append(FormatEntry(entry)).Append('\n');
            wrote = true;
        }

        foreach (var section in parsed.Sections)
        {
            var kept = section.Entries.Where(e => !IsScrubSentinelValue(e.Value)).ToList();
            if (section.Entries.Count > 0 && kept.Count == 0)
            {
                continue;
            }

            if (wrote)
            {
                sb.Append('\n');
            }

            sb.Append('[').Append(section.Name).Append("]\n");
            foreach (var entry in kept)
            {
                sb.Append(FormatEntry(entry)).Append('\n');
            }

            wrote = true;
        }

        return sb.ToString();
    }

    private static string ReplaceIniLineValue(string rawLine, int eqIndex, IniParsedEntry replacement)
    {
        if (eqIndex <= 0 || !replacement.HasEquals)
        {
            return FormatEntry(replacement);
        }

        var afterEq = rawLine[(eqIndex + 1)..];
        var leadingSpaces = 0;
        while (leadingSpaces < afterEq.Length && afterEq[leadingSpaces] is ' ' or '\t')
        {
            leadingSpaces++;
        }

        return rawLine[..(eqIndex + 1)] + afterEq[..leadingSpaces] + replacement.Value;
    }

    private static string FormatEntry(IniParsedEntry entry) =>
        entry.HasEquals ? $"{entry.Key}={entry.Value}" : entry.Key;

    private static bool IsScrubSentinelValue(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Length >= 2 &&
            ((trimmed[0] == '"' && trimmed[^1] == '"') || (trimmed[0] == '\'' && trimmed[^1] == '\'')))
        {
            trimmed = trimmed[1..^1].Trim();
        }

        return string.Equals(trimmed, SecretScanner.ScrubSentinel, StringComparison.Ordinal);
    }

    private static Dictionary<string, IniParsedEntry> BuildEntryLookup(
        IEnumerable<IniParsedEntry> entries,
        bool skipScrubSentinel)
    {
        var dict = new Dictionary<string, IniParsedEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in entries)
        {
            if (skipScrubSentinel && IsScrubSentinelValue(entry.Value))
            {
                continue;
            }

            dict[entry.Key] = entry;
        }

        return dict;
    }

    private static bool ShouldKeepIniEntry(
        string? sectionName,
        string key,
        IReadOnlyList<string> includeKeys,
        IReadOnlyList<string> excludeKeys)
    {
        if (IsIniKeyMatch(sectionName, key, excludeKeys))
        {
            return false;
        }

        return includeKeys.Count == 0 || IsIniKeyMatch(sectionName, key, includeKeys);
    }

    private static bool IsSectionExcluded(string sectionName, IReadOnlyList<string> excludeSections)
    {
        foreach (var raw in excludeSections)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var cleaned = raw.Trim();
            if (cleaned.StartsWith('[') && cleaned.EndsWith(']') && cleaned.Length >= 2)
            {
                cleaned = cleaned[1..^1].Trim();
            }

            if (GlobMatcher.Matches(cleaned, sectionName, '/', StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsIniKeyMatch(string? sectionName, string key, IReadOnlyList<string> patterns)
    {
        if (patterns.Count == 0)
        {
            return false;
        }

        if (string.IsNullOrEmpty(sectionName))
        {
            return GlobMatcher.MatchesAny(patterns, key, '/', StringComparison.OrdinalIgnoreCase) ||
                   GlobMatcher.MatchesAny(patterns, key, '.', StringComparison.OrdinalIgnoreCase);
        }

        var slashPath = $"{sectionName}/{key}";
        var dotPath = $"{sectionName}.{key}";

        foreach (var raw in patterns)
        {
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
            else if (GlobMatcher.Matches(pattern, key, '/', StringComparison.OrdinalIgnoreCase) ||
                     GlobMatcher.Matches(pattern, slashPath, '/', StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static OrderedIniDocument ParseOrderedIni(string content)
    {
        var rootEntries = new List<IniParsedEntry>();
        var rootIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var sections = new List<OrderedIniSection>();
        var sectionIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        OrderedIniSection? currentSection = null;

        foreach (var line in SplitLines(content))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] is ';' or '#')
            {
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
            {
                var name = trimmed[1..^1].Trim();
                if (!sectionIndex.TryGetValue(name, out var idx))
                {
                    idx = sections.Count;
                    sections.Add(new OrderedIniSection(name));
                    sectionIndex[name] = idx;
                }

                currentSection = sections[idx];
                continue;
            }

            var eqIndex = line.IndexOf('=');
            var entry = eqIndex > 0
                ? new IniParsedEntry(line[..eqIndex].Trim(), HasEquals: true, line[(eqIndex + 1)..].Trim())
                : new IniParsedEntry(trimmed, HasEquals: false, string.Empty);

            if (currentSection is null)
            {
                if (rootIndex.TryGetValue(entry.Key, out var existingIdx))
                {
                    rootEntries[existingIdx] = entry;
                }
                else
                {
                    rootIndex[entry.Key] = rootEntries.Count;
                    rootEntries.Add(entry);
                }
            }
            else
            {
                currentSection.SetEntry(entry);
            }
        }

        return new OrderedIniDocument(rootEntries, sections);
    }

    private static List<string> SplitLines(string text)
    {
        var normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        var list = normalized.Split('\n').ToList();
        if (list.Count > 0 && list[^1].Length == 0 && normalized.EndsWith('\n'))
        {
            list.RemoveAt(list.Count - 1);
        }

        return list;
    }

    private sealed record IniParsedEntry(string Key, bool HasEquals, string Value);

    private sealed class OrderedIniSection(string name)
    {
        private readonly Dictionary<string, int> _index = new(StringComparer.OrdinalIgnoreCase);
        public string Name { get; } = name;
        public List<IniParsedEntry> Entries { get; } = [];

        public void SetEntry(IniParsedEntry entry)
        {
            if (_index.TryGetValue(entry.Key, out var idx))
            {
                Entries[idx] = entry;
            }
            else
            {
                _index[entry.Key] = Entries.Count;
                Entries.Add(entry);
            }
        }
    }

    private sealed record OrderedIniDocument(
        List<IniParsedEntry> RootEntries,
        List<OrderedIniSection> Sections);
}

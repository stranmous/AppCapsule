using System.Text;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Microsoft.Extensions.FileSystemGlobbing;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Single captured configuration payload emitted by an <see cref="IAdapterPrimitive"/> or hook.
/// </summary>
public sealed record CapturedPayload(
    string ItemId,
    string LogicalPath,
    EntryKind EntryKind,
    byte[] ContentBytes,
    SemanticFormat SemanticFormat = SemanticFormat.PlainText,
    bool ContainsSecretsScrubbed = false,
    DateTimeOffset? ModifiedUtc = null);

/// <summary>
/// Result produced by <see cref="IAdapterPrimitive.CaptureAsync"/> for a single adapter item.
/// </summary>
public sealed record PrimitiveCaptureResult
{
    public IReadOnlyList<CapturedPayload> Payloads { get; init; } = [];
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> Checklist { get; init; } = [];
    public IReadOnlyList<VolumeAliasRecord> ReferencedVolumes { get; init; } = [];
    public bool IsPartial { get; init; }
    public bool SkippedOffline { get; init; }
}

/// <summary>
/// Planned atomic file write produced during restore staging.
/// </summary>
public sealed record StagedFileWrite(
    string TargetPath,
    byte[] ContentBytes,
    string SourceLogicalPath,
    RestoreMode Mode);

/// <summary>
/// Planned registry subtree patch produced during restore staging.
/// </summary>
public sealed record RegistryRestoreOperation(
    RegistryRoot Root,
    string SubKeyPath,
    RegistryTreeSnapshot Tree,
    RestoreMode Mode);

/// <summary>
/// Targeted SQLite key-value upsert instructions emitted by <see cref="SqliteKvPrimitive"/> in merge mode.
/// </summary>
public sealed record SqliteUpsertBatch(
    string DatabasePath,
    string TableName,
    IReadOnlyDictionary<string, string?> Entries,
    RestoreMode Mode);

/// <summary>
/// Aggregated restore instructions, unresolved volume checks, and warnings produced during restore staging.
/// </summary>
public sealed record RestoreStageResult
{
    public IReadOnlyList<StagedFileWrite> FileWrites { get; init; } = [];
    public IReadOnlyList<RegistryRestoreOperation> RegistryOperations { get; init; } = [];
    public IReadOnlyList<SqliteUpsertBatch> SqliteUpserts { get; init; } = [];
    public IReadOnlyList<string> UnresolvedVolumeAliases { get; init; } = [];
    public IReadOnlyList<string> MissingReferencedPaths { get; init; } = [];
    public IReadOnlyList<string> RecommendedCommands { get; init; } = [];
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> Checklist { get; init; } = [];
}

/// <summary>
/// Contract implemented by each of the 8 declarative adapter engine primitives.
/// </summary>
public interface IAdapterPrimitive
{
    PrimitiveType Type { get; }

    Task<PrimitiveCaptureResult> CaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        CancellationToken ct);

    Task<RestoreStageResult> StageRestoreAsync(
        AdapterManifest manifest,
        AdapterItem item,
        IReadOnlyList<CapturedPayload> payloads,
        ICaptureSource targetSource,
        IReadOnlyDictionary<string, string> volumeRoots,
        CancellationToken ct);
}

internal static partial class PrimitiveSupport
{
    internal const string ChannelRootPrefix = "{{CHANNEL_ROOT:";
    internal const string GenericChannelRootToken = "{{CHANNEL_ROOT}}";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    [GeneratedRegex(
        @"\{\{(?:VOLUME:(?<vol>[^}\r\n]+)|FOREIGN_VOLUME:(?<fvol>[^}\r\n]+))\}\}",
        RegexOptions.CultureInvariant)]
    private static partial Regex VolumeReferenceRegex();

    [GeneratedRegex(
        @"^(?!\s*[A-Za-z]:[\\/])(?!\s*[A-Za-z][A-Za-z0-9+.-]*://)(?<prefix>(?:export[ \t]+)?)(?<key>[A-Za-z0-9_.-]+)(?<sep>[ \t]*=[ \t]*|[ \t]*:(?=[ \t]+\S|[ \t]*$)[ \t]*)(?<rawVal>.*)$",
        RegexOptions.CultureInvariant)]
    private static partial Regex PlainTextKeyValueRegex();

    internal static string NormalizeWindowsPath(string path) =>
        PathTokenConventions.NormalizeSeparatorsToSingleBackslash(path.Trim());

    internal static bool TryDecodeStrictUtf8(ReadOnlySpan<byte> rawBytes, out string text)
    {
        // Reject embedded NUL bytes as binary even though NUL is valid UTF-8.
        if (rawBytes.IndexOf((byte)0) >= 0)
        {
            text = string.Empty;
            return false;
        }

        try
        {
            var span = rawBytes;
            if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            {
                span = span[3..];
            }

            text = StrictUtf8.GetString(span);
            return true;
        }
        catch (DecoderFallbackException)
        {
            text = string.Empty;
            return false;
        }
    }

    internal static bool TryReadFileUnderCap(
        ICaptureSource source,
        string filePath,
        string logicalPath,
        bool allowLargeAssets,
        long maxBytes,
        out byte[] bytes,
        out string? warning)
    {
        using var stream = source.OpenRead(filePath);
        if (!allowLargeAssets && stream.CanSeek && stream.Length > maxBytes)
        {
            bytes = [];
            warning =
                $"Skipped '{logicalPath}' ({stream.Length} bytes) because it exceeds the 50 MiB ({maxBytes} bytes) limit and allowLargeAssets is false.";
            return false;
        }

        using var ms = stream.CanSeek
            ? new MemoryStream(checked((int)Math.Min(stream.Length, int.MaxValue)))
            : new MemoryStream();

        var buffer = new byte[81920];
        long totalRead = 0;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            totalRead += read;
            if (!allowLargeAssets && totalRead > maxBytes)
            {
                bytes = [];
                warning =
                    $"Skipped '{logicalPath}' (exceeded {maxBytes} bytes / 50 MiB limit and allowLargeAssets is false).";
                return false;
            }

            ms.Write(buffer, 0, read);
        }

        bytes = ms.ToArray();
        warning = null;
        return true;
    }

    internal static IReadOnlyDictionary<KnownFolderToken, string> GetKnownFoldersMap(ICaptureSource source)
    {
        var map = new Dictionary<KnownFolderToken, string>();
        foreach (KnownFolderToken token in Enum.GetValues<KnownFolderToken>())
        {
            var resolved = source.ResolveKnownFolder(token);
            if (!string.IsNullOrWhiteSpace(resolved))
            {
                map[token] = resolved;
            }
        }

        if (!map.ContainsKey(KnownFolderToken.Windows))
        {
            var fallbackWinDir = ResolveWindowsDirectory(source);
            if (!string.IsNullOrWhiteSpace(fallbackWinDir))
            {
                map[KnownFolderToken.Windows] = fallbackWinDir;
            }
        }

        return map;
    }

    internal static string? ResolveWindowsDirectory(ICaptureSource source)
    {
        var explicitWindowsDir = source.ResolveKnownFolder(KnownFolderToken.Windows);
        if (!string.IsNullOrWhiteSpace(explicitWindowsDir))
        {
            return explicitWindowsDir;
        }

        var programData = source.ResolveKnownFolder(KnownFolderToken.ProgramData);
        if (!string.IsNullOrWhiteSpace(programData))
        {
            var root = Path.GetPathRoot(NormalizeWindowsPath(programData));
            if (!string.IsNullOrWhiteSpace(root))
            {
                return Path.Combine(root, "Windows");
            }
        }

        var programFiles = source.ResolveKnownFolder(KnownFolderToken.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            var root = Path.GetPathRoot(NormalizeWindowsPath(programFiles));
            if (!string.IsNullOrWhiteSpace(root))
            {
                return Path.Combine(root, "Windows");
            }
        }

        return source.SourceKind == SourceKind.Live
            ? Environment.GetFolderPath(Environment.SpecialFolder.Windows)
            : null;
    }

    internal static string ExpandPathVariables(
        string template,
        ICaptureSource source,
        string? channelRoot = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(template);

        var result = template.Trim();

        if (!string.IsNullOrWhiteSpace(channelRoot))
        {
            var cleanChannelRoot = NormalizeWindowsPath(channelRoot).TrimEnd('\\');
            result = ReplaceTokenIgnoreCase(result, "%CHANNEL_ROOT%", cleanChannelRoot);
            result = ReplaceTokenIgnoreCase(result, GenericChannelRootToken, cleanChannelRoot);
        }

        var replacements = new (string Token, string? Value)[]
        {
            ("%APPDATA%", source.ResolveKnownFolder(KnownFolderToken.AppData)),
            ("{{APPDATA}}", source.ResolveKnownFolder(KnownFolderToken.AppData)),
            ("%LOCALAPPDATA%", source.ResolveKnownFolder(KnownFolderToken.LocalAppData)),
            ("{{LOCALAPPDATA}}", source.ResolveKnownFolder(KnownFolderToken.LocalAppData)),
            ("%USERPROFILE%", source.ResolveKnownFolder(KnownFolderToken.UserProfile)),
            ("{{USERPROFILE}}", source.ResolveKnownFolder(KnownFolderToken.UserProfile)),
            ("%PROGRAMDATA%", source.ResolveKnownFolder(KnownFolderToken.ProgramData)),
            ("{{PROGRAMDATA}}", source.ResolveKnownFolder(KnownFolderToken.ProgramData)),
            ("%PROGRAMFILES(X86)%", source.ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("%PROGRAMFILESX86%", source.ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("{{PROGRAMFILESX86}}", source.ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("%PROGRAMFILES%", source.ResolveKnownFolder(KnownFolderToken.ProgramFiles)),
            ("{{PROGRAMFILES}}", source.ResolveKnownFolder(KnownFolderToken.ProgramFiles)),
            ("%WINDIR%", ResolveWindowsDirectory(source)),
            ("{{WINDIR}}", ResolveWindowsDirectory(source)),
            ("%SYSTEMROOT%", ResolveWindowsDirectory(source))
        };

        foreach (var (token, value) in replacements)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                result = ReplaceTokenIgnoreCase(result, token, NormalizeWindowsPath(value).TrimEnd('\\'));
            }
        }

        if (!string.IsNullOrWhiteSpace(channelRoot) && !IsRootedOrEnvPath(result))
        {
            var cleanChannelRoot = NormalizeWindowsPath(channelRoot).TrimEnd('\\');
            var cleanRelative = NormalizeWindowsPath(result).TrimStart('\\');
            result = string.IsNullOrEmpty(cleanRelative)
                ? cleanChannelRoot
                : $"{cleanChannelRoot}\\{cleanRelative}";
        }

        return NormalizeWindowsPath(result);
    }

    internal static bool TryResolveItemSourcePath(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        ChannelResolver channelResolver,
        out string resolvedPath,
        out ChannelResolutionResult channelResolution)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(source);

        channelResolution = channelResolver.ResolveForCapture(manifest, source);

        if (string.IsNullOrWhiteSpace(item.Path))
        {
            resolvedPath = string.Empty;
            return false;
        }

        if (manifest.Channels.Count > 0 && channelResolution.Status == ChannelResolutionStatus.SkippedNotInstalled)
        {
            resolvedPath = string.Empty;
            return false;
        }

        var expanded = ExpandPathVariables(item.Path, source, channelResolution.ChannelRoot);

        // Re-anchor paths written against another channel's default root (e.g., win32 %APPDATA%/app/...)
        // onto the active channel's root when a different channel (e.g., scoop rootOverride) was detected.
        if (!string.IsNullOrWhiteSpace(channelResolution.ChannelRoot) &&
            !IsUnderOrEqualPath(expanded, channelResolution.ChannelRoot))
        {
            var normalizedActiveRoot = NormalizeWindowsPath(channelResolution.ChannelRoot).TrimEnd('\\');
            foreach (var (otherChannelName, otherChannelDef) in manifest.Channels)
            {
                if (string.Equals(otherChannelName, channelResolution.ChannelName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (var candidateRoot in EnumerateChannelCandidateTemplates(otherChannelDef))
                {
                    var expandedOther = ExpandPathVariables(candidateRoot, source).TrimEnd('\\');
                    if (TryGetRelativeSubPath(expanded, expandedOther, out var relative))
                    {
                        resolvedPath = string.IsNullOrEmpty(relative)
                            ? normalizedActiveRoot
                            : $"{normalizedActiveRoot}\\{relative}";
                        return true;
                    }
                }
            }
        }

        resolvedPath = expanded;
        return !string.IsNullOrWhiteSpace(resolvedPath);
    }

    internal static string BuildLogicalPath(
        AdapterManifest manifest,
        ChannelResolutionResult channelResolution,
        string sourcePath,
        TokenizationContext tokenization,
        PathTokenizer pathTokenizer)
    {
        if (!string.IsNullOrWhiteSpace(channelResolution.ChannelRoot) &&
            TryGetRelativeSubPath(NormalizeWindowsPath(sourcePath), NormalizeWindowsPath(channelResolution.ChannelRoot), out var relative))
        {
            var tokenRoot = $"{ChannelRootPrefix}{manifest.Id}}}}}";
            var forwardRelative = relative.Replace('\\', '/');
            return string.IsNullOrEmpty(forwardRelative)
                ? tokenRoot
                : $"{tokenRoot}/{forwardRelative}";
        }

        return pathTokenizer.TokenizePath(sourcePath, tokenization);
    }

    internal static bool TryResolveTargetPath(
        AdapterManifest manifest,
        AdapterItem item,
        string logicalPath,
        ICaptureSource targetSource,
        ChannelResolver channelResolver,
        VolumeRemapper volumeRemapper,
        IReadOnlyDictionary<string, string> volumeRoots,
        List<string> unresolvedVolumes,
        List<string> warnings,
        out string targetPath)
    {
        if (string.IsNullOrWhiteSpace(logicalPath))
        {
            if (string.IsNullOrWhiteSpace(item.Path))
            {
                targetPath = string.Empty;
                return false;
            }

            logicalPath = item.Path;
        }

        var channelTokenPrefix = $"{ChannelRootPrefix}{manifest.Id}}}}}";
        var isChannelRelative =
            logicalPath.StartsWith(channelTokenPrefix, StringComparison.OrdinalIgnoreCase) ||
            logicalPath.StartsWith(GenericChannelRootToken, StringComparison.OrdinalIgnoreCase);

        if (isChannelRelative)
        {
            var resolution = channelResolver.ResolveForRestore(manifest, targetSource, preseedMissing: true);
            if (resolution.RequiresPackageInstall || string.IsNullOrWhiteSpace(resolution.ChannelRoot))
            {
                warnings.Add(
                    $"Adapter '{manifest.Id}' requires package installation ({resolution.MsixPackageFamily ?? resolution.WingetId ?? "MSIX"}) before restoring '{logicalPath}'.");
                targetPath = string.Empty;
                return false;
            }

            var matchedPrefix = logicalPath.StartsWith(channelTokenPrefix, StringComparison.OrdinalIgnoreCase)
                ? channelTokenPrefix
                : GenericChannelRootToken;
            var tail = logicalPath[matchedPrefix.Length..].TrimStart('/', '\\');
            var cleanRoot = NormalizeWindowsPath(resolution.ChannelRoot).TrimEnd('\\');
            targetPath = string.IsNullOrEmpty(tail)
                ? cleanRoot
                : $"{cleanRoot}\\{NormalizeWindowsPath(tail)}";
            return true;
        }

        CollectUnresolvedVolumeAliases(logicalPath, volumeRoots, unresolvedVolumes);

        var targetFolders = GetKnownFoldersMap(targetSource);
        var detokenized = volumeRemapper.DetokenizeText(
            logicalPath,
            targetFolders,
            volumeRoots,
            PathRepresentation.WindowsBackslash);

        if (detokenized.Contains('%', StringComparison.Ordinal))
        {
            detokenized = ExpandPathVariables(detokenized, targetSource);
        }

        targetPath = NormalizeWindowsPath(detokenized);
        return true;
    }

    internal static void CollectUnresolvedVolumeAliases(
        string text,
        IReadOnlyDictionary<string, string> volumeRoots,
        List<string> unresolved)
    {
        foreach (Match match in VolumeReferenceRegex().Matches(text))
        {
            if (match.Groups["vol"].Success)
            {
                var alias = match.Groups["vol"].Value;
                if (!ContainsIgnoreCase(volumeRoots, alias) &&
                    !unresolved.Contains(alias, StringComparer.OrdinalIgnoreCase))
                {
                    unresolved.Add(alias);
                }
            }
            else if (match.Groups["fvol"].Success)
            {
                var letter = match.Groups["fvol"].Value;
                var isResolved =
                    ContainsIgnoreCase(volumeRoots, $"FOREIGN_VOLUME:{letter}") ||
                    ContainsIgnoreCase(volumeRoots, $"FOREIGN_{letter}") ||
                    ContainsIgnoreCase(volumeRoots, letter);
                if (!isResolved)
                {
                    var key = $"FOREIGN_{letter}";
                    if (!unresolved.Contains(key, StringComparer.OrdinalIgnoreCase))
                    {
                        unresolved.Add(key);
                    }
                }
            }
        }
    }

    internal static IReadOnlyList<string> EnumerateMatchedFiles(
        ICaptureSource source,
        string resolvedPath,
        IReadOnlyList<string> includes,
        IReadOnlyList<string> excludes)
    {
        if (source.FileExists(resolvedPath) && includes.Count == 0)
        {
            return [NormalizeWindowsPath(resolvedPath)];
        }

        var effectiveIncludes = includes.Count > 0 ? includes : ["**/*"];
        var candidates = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var pattern in effectiveIncludes)
        {
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            foreach (var file in source.EnumerateFiles(resolvedPath, pattern))
            {
                if (!string.IsNullOrWhiteSpace(file))
                {
                    candidates.Add(NormalizeWindowsPath(file));
                }
            }
        }

        if (candidates.Count == 0 && source.FileExists(resolvedPath))
        {
            candidates.Add(NormalizeWindowsPath(resolvedPath));
        }

        var matcher = new Matcher(StringComparison.OrdinalIgnoreCase);
        matcher.AddIncludePatterns(effectiveIncludes);
        if (excludes.Count > 0)
        {
            matcher.AddExcludePatterns(excludes);
        }

        var normalizedRoot = NormalizeWindowsPath(resolvedPath).TrimEnd('\\');
        var matched = new List<string>();
        foreach (var candidate in candidates)
        {
            string relative;
            if (TryGetRelativeSubPath(candidate, normalizedRoot, out var rel))
            {
                relative = string.IsNullOrEmpty(rel) ? Path.GetFileName(candidate) : rel.Replace('\\', '/');
            }
            else
            {
                relative = Path.GetFileName(candidate);
            }

            if (matcher.Match(relative).HasMatches)
            {
                matched.Add(candidate);
            }
        }

        return matched;
    }

    internal static string ReadAllTextDetectEncoding(Stream stream, out bool wasUtf16Le)
    {
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        var bytes = ms.ToArray();
        wasUtf16Le = bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE;

        using var readMs = new MemoryStream(bytes, writable: false);
        using var reader = new StreamReader(readMs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    internal static byte[] EncodeTargetText(string text, bool preferUtf16Le)
    {
        if (preferUtf16Le)
        {
            var preamble = Encoding.Unicode.GetPreamble();
            var body = Encoding.Unicode.GetBytes(text);
            var combined = new byte[preamble.Length + body.Length];
            preamble.CopyTo(combined, 0);
            body.CopyTo(combined, preamble.Length);
            return combined;
        }

        return Encoding.UTF8.GetBytes(text);
    }

    internal static (string ProcessedText, bool ContainsSecrets, IReadOnlyList<VolumeAliasRecord> ReferencedVolumes)
        ProcessCapturedStructuredText(
            string rawText,
            SecretScanFormat scanFormat,
            string logicalPath,
            bool rewritePaths,
            SecretScanner secretScanner,
            PathTokenizer pathTokenizer,
            TokenizationContext tokenization,
            List<string> checklist)
    {
        var scanResult = secretScanner.ScanAndScrubStructuredText(rawText, scanFormat);
        var text = scanResult.ScrubbedText;

        if (scanResult.WasModified)
        {
            AppendChecklistForSecrets(scanResult, logicalPath, checklist);
        }

        IReadOnlyList<VolumeAliasRecord> referencedVolumes = [];
        if (rewritePaths)
        {
            var tokenized = pathTokenizer.TokenizeText(text, tokenization);
            text = tokenized.TokenizedContent;
            referencedVolumes = tokenized.ReferencedVolumes;
        }

        return (text, scanResult.WasModified, referencedVolumes);
    }

    internal static string DetokenizeCapturedContentIfNeeded(
        string content,
        bool rewritePaths,
        ICaptureSource targetSource,
        VolumeRemapper volumeRemapper,
        IReadOnlyDictionary<string, string> volumeRoots,
        List<string> unresolvedVolumes,
        PathRepresentation representation = PathRepresentation.AutoDetect)
    {
        if (!rewritePaths)
        {
            return content;
        }

        CollectUnresolvedVolumeAliases(content, volumeRoots, unresolvedVolumes);
        var targetFolders = GetKnownFoldersMap(targetSource);
        return volumeRemapper.DetokenizeText(content, targetFolders, volumeRoots, representation);
    }

    internal static void AppendChecklistForSecrets(
        SecretScanResult scanResult,
        string logicalPath,
        List<string> checklist)
    {
        foreach (var finding in scanResult.Findings)
        {
            var loc = string.IsNullOrWhiteSpace(finding.Location)
                ? logicalPath
                : $"{logicalPath}:{finding.Location}";
            checklist.Add($"Re-authenticate or supply secret for '{loc}' ({finding.RuleName}).");
        }
    }

    internal static SemanticFormat InferSemanticFormatFromPath(string path)
    {
        var ext = Path.GetExtension(path);
        return ext.ToLowerInvariant() switch
        {
            ".json" or ".jsonc" => SemanticFormat.Json,
            ".ini" or ".cfg" => SemanticFormat.Ini,
            ".xml" or ".config" => SemanticFormat.Xml,
            ".reg" => SemanticFormat.Registry,
            _ => SemanticFormat.PlainText
        };
    }

    internal static void MergeVolumes(
        List<VolumeAliasRecord> target,
        HashSet<string> seenKeys,
        IReadOnlyList<VolumeAliasRecord> additions)
    {
        foreach (var vol in additions)
        {
            var key = $"{vol.Alias}\0{vol.LastDriveLetter}";
            if (seenKeys.Add(key))
            {
                target.Add(vol);
            }
        }
    }

    internal static byte[] StageTextPayload(
        string capturedText,
        SemanticFormat hintFormat,
        string targetPath,
        ICaptureSource targetSource,
        RestoreMode mode)
    {
        var effectiveFormat = hintFormat == SemanticFormat.PlainText
            ? InferSemanticFormatFromPath(targetPath)
            : hintFormat;

        if (mode == RestoreMode.Merge && targetSource.FileExists(targetPath))
        {
            string targetText;
            bool preferUtf16Le;
            using (var stream = targetSource.OpenRead(targetPath))
            {
                targetText = ReadAllTextDetectEncoding(stream, out preferUtf16Le);
            }

            var merged = effectiveFormat switch
            {
                SemanticFormat.Json => MergeJsonPreservingNonObjects(targetText, capturedText),
                SemanticFormat.Ini => IniSectionPrimitive.MergeIniPreservingComments(targetText, capturedText),
                SemanticFormat.Xml => XmlXPathPrimitive.MergeXmlDocuments(targetText, capturedText, []),
                _ => MergePlainTextPreservingCommentsAndSecrets(targetText, capturedText)
            };

            return EncodeTargetText(merged, preferUtf16Le);
        }

        if (!capturedText.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal))
        {
            return Encoding.UTF8.GetBytes(capturedText);
        }

        var stripped = effectiveFormat switch
        {
            SemanticFormat.Json => StripJsonSentinelsIfValid(capturedText),
            SemanticFormat.Ini => IniSectionPrimitive.StripScrubbedIniEntries(capturedText),
            SemanticFormat.Xml => XmlXPathPrimitive.StripScrubbedSentinelsFromXml(capturedText),
            _ => StripScrubbedPlainTextLines(capturedText)
        };

        return Encoding.UTF8.GetBytes(stripped);
    }

    private static string MergeJsonPreservingNonObjects(string targetText, string capturedText)
    {
        if (string.IsNullOrWhiteSpace(targetText) ||
            !TryGetJsonRootKind(targetText, out var targetKind) ||
            !TryGetJsonRootKind(capturedText, out var capturedKind) ||
            targetKind != System.Text.Json.JsonValueKind.Object ||
            capturedKind != System.Text.Json.JsonValueKind.Object)
        {
            return capturedText.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal)
                ? StripJsonSentinelsIfValid(capturedText)
                : capturedText;
        }

        return JsoncSpanPatcher.Patch(targetText, capturedText);
    }

    private static string StripJsonSentinelsIfValid(string capturedText) =>
        TryGetJsonRootKind(capturedText, out _)
            ? JsoncSpanPatcher.StripScrubbedSentinels(capturedText)
            : StripScrubbedPlainTextLines(capturedText);

    private static bool TryGetJsonRootKind(string jsonc, out System.Text.Json.JsonValueKind rootKind)
    {
        var clean = jsonc.Length > 0 && jsonc[0] == '\uFEFF' ? jsonc[1..] : jsonc;
        if (string.IsNullOrWhiteSpace(clean))
        {
            rootKind = default;
            return false;
        }

        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(clean, new System.Text.Json.JsonDocumentOptions
            {
                CommentHandling = System.Text.Json.JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });
            rootKind = doc.RootElement.ValueKind;
            return true;
        }
        catch (System.Text.Json.JsonException)
        {
            rootKind = default;
            return false;
        }
    }

    private static string MergePlainTextPreservingCommentsAndSecrets(string targetText, string capturedText)
    {
        var newline = targetText.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var targetLines = SplitLinesPreservingEmpty(targetText);
        var capturedLines = SplitLinesPreservingEmpty(capturedText);

        var capturedKv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var orderedCapturedKvKeys = new List<string>();
        var scrubbedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var extraNonKvLines = new List<string>();

        foreach (var line in capturedLines)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] is '#' or ';')
            {
                continue;
            }

            var match = PlainTextKeyValueRegex().Match(line);
            if (match.Success)
            {
                var key = match.Groups["key"].Value;
                if (line.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                {
                    scrubbedKeys.Add(key);
                    capturedKv.Remove(key);
                    continue;
                }

                scrubbedKeys.Remove(key);
                if (!capturedKv.ContainsKey(key))
                {
                    orderedCapturedKvKeys.Add(key);
                }

                capturedKv[key] = line;
            }
            else if (!line.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal))
            {
                extraNonKvLines.Add(line);
            }
        }

        var appliedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var existingLines = new HashSet<string>(targetLines, StringComparer.Ordinal);
        var output = new List<string>(targetLines.Count + orderedCapturedKvKeys.Count);

        foreach (var line in targetLines)
        {
            var trimmed = line.Trim();
            if (trimmed.Length > 0 && trimmed[0] is not ('#' or ';'))
            {
                var match = PlainTextKeyValueRegex().Match(line);
                if (match.Success)
                {
                    var key = match.Groups["key"].Value;
                    if (!scrubbedKeys.Contains(key) && capturedKv.TryGetValue(key, out var replacementLine))
                    {
                        appliedKeys.Add(key);
                        output.Add(replacementLine);
                        continue;
                    }
                }
            }

            output.Add(line);
        }

        foreach (var key in orderedCapturedKvKeys)
        {
            if (appliedKeys.Add(key) && capturedKv.TryGetValue(key, out var line))
            {
                output.Add(line);
            }
        }

        foreach (var extraLine in extraNonKvLines)
        {
            if (!existingLines.Contains(extraLine))
            {
                output.Add(extraLine);
            }
        }

        var joined = string.Join(newline, output);
        return targetText.EndsWith('\n') ? joined + newline : joined;
    }

    private static string StripScrubbedPlainTextLines(string text)
    {
        var newline = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = SplitLinesPreservingEmpty(text);
        var kept = lines.Where(static line => !line.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal)).ToList();
        var joined = string.Join(newline, kept);
        return text.EndsWith('\n') && kept.Count > 0 ? joined + newline : joined;
    }

    private static List<string> SplitLinesPreservingEmpty(string text)
    {
        var normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        var list = normalized.Split('\n').ToList();
        if (list.Count > 0 && list[^1].Length == 0 && normalized.EndsWith('\n'))
        {
            list.RemoveAt(list.Count - 1);
        }

        return list;
    }

    private static IEnumerable<string> EnumerateChannelCandidateTemplates(ChannelDefinition def)
    {
        if (!string.IsNullOrWhiteSpace(def.RootOverride))
        {
            yield return def.RootOverride;
        }

        if (def.Detect is not null)
        {
            foreach (var p in def.Detect.Paths)
            {
                if (!string.IsNullOrWhiteSpace(p))
                {
                    yield return p;
                }
            }
        }
    }

    private static bool IsUnderOrEqualPath(string candidate, string root)
    {
        var cleanCandidate = NormalizeWindowsPath(candidate).TrimEnd('\\');
        var cleanRoot = NormalizeWindowsPath(root).TrimEnd('\\');
        return string.Equals(cleanCandidate, cleanRoot, StringComparison.OrdinalIgnoreCase) ||
               (cleanCandidate.Length > cleanRoot.Length &&
                cleanCandidate.StartsWith(cleanRoot, StringComparison.OrdinalIgnoreCase) &&
                cleanCandidate[cleanRoot.Length] == '\\');
    }

    private static bool TryGetRelativeSubPath(string candidate, string root, out string relative)
    {
        var cleanCandidate = candidate.TrimEnd('\\');
        var cleanRoot = root.TrimEnd('\\');

        if (string.Equals(cleanCandidate, cleanRoot, StringComparison.OrdinalIgnoreCase))
        {
            relative = string.Empty;
            return true;
        }

        if (cleanCandidate.Length > cleanRoot.Length &&
            cleanCandidate.StartsWith(cleanRoot, StringComparison.OrdinalIgnoreCase) &&
            cleanCandidate[cleanRoot.Length] == '\\')
        {
            relative = cleanCandidate[(cleanRoot.Length + 1)..];
            return true;
        }

        relative = string.Empty;
        return false;
    }

    private static bool IsRootedOrEnvPath(string path)
    {
        if (path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':')
        {
            return true;
        }

        return path.StartsWith(@"\\", StringComparison.Ordinal) ||
               path.StartsWith("//", StringComparison.Ordinal) ||
               path.StartsWith('%') ||
               path.StartsWith("{{", StringComparison.Ordinal);
    }

    private static string ReplaceTokenIgnoreCase(string input, string token, string replacement) =>
        input.Replace(token, replacement, StringComparison.OrdinalIgnoreCase);

    private static bool ContainsIgnoreCase(IReadOnlyDictionary<string, string> dict, string key)
    {
        if (dict.ContainsKey(key))
        {
            return true;
        }

        foreach (var k in dict.Keys)
        {
            if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

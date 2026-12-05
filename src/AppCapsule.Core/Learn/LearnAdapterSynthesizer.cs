using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;

namespace AppCapsule.Core.Learn;

/// <summary>
/// Platform-agnostic synthesizer that converts recorded <c>capsule learn</c> events into a ranked,
/// secret-hardened, schema-validated draft YAML <see cref="AdapterManifest"/> (Spec §8.6).
/// </summary>
public sealed partial class LearnAdapterSynthesizer
{
    private static readonly HashSet<string> ConfigExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".json", ".jsonc", ".ini", ".cfg", ".conf", ".xml", ".yaml", ".yml", ".toml", ".db", ".sqlite", ".vscdb", ".properties"
    };

    private readonly SecretScanner _secretScanner;
    private readonly PathTokenizer _pathTokenizer;

    public LearnAdapterSynthesizer(SecretScanner? secretScanner = null, PathTokenizer? pathTokenizer = null)
    {
        _secretScanner = secretScanner ?? new SecretScanner();
        _pathTokenizer = pathTokenizer ?? new PathTokenizer();
    }

    [GeneratedRegex(@"[^a-z0-9]+", RegexOptions.CultureInvariant)]
    private static partial Regex NonSlugCharsRegex();

    /// <summary>
    /// Filters noise, ranks touched folders and registry keys by proximity to the target app,
    /// scans touched files for secrets/DPAPI blobs to auto-populate exclusions, and emits a validated YAML draft.
    /// </summary>
    public LearnDraftResult Synthesize(LearnSessionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.AppName);
        ArgumentNullException.ThrowIfNull(request.Tokenization);
        ArgumentNullException.ThrowIfNull(request.Events);

        var slug = ToKebabSlug(request.AppName);
        var keywords = BuildProximityKeywords(request.AppName, request.ExecutablePath, request.CompanyName);

        var filteredNoiseCount = 0;
        var fileGroups = new Dictionary<string, FileDirBucket>(StringComparer.OrdinalIgnoreCase);
        var registryGroups = new Dictionary<string, RegistryBucket>(StringComparer.OrdinalIgnoreCase);

        foreach (var evt in request.Events)
        {
            if (evt is null || LearnNoiseFilter.IsNoise(evt))
            {
                filteredNoiseCount++;
                continue;
            }

            if (evt.Kind is LearnEventKind.FileDelete or LearnEventKind.RegistryDelete)
            {
                continue;
            }

            if (evt.Kind is LearnEventKind.RegistryValueSet or LearnEventKind.RegistryKeyCreate)
            {
                var regKey = NormalizeRegistryKeyPath(evt.Path);
                if (string.IsNullOrWhiteSpace(regKey))
                {
                    filteredNoiseCount++;
                    continue;
                }

                if (!registryGroups.TryGetValue(regKey, out var bucket))
                {
                    bucket = new RegistryBucket(regKey);
                    registryGroups[regKey] = bucket;
                }

                bucket.TouchCount++;
                if (!string.IsNullOrWhiteSpace(evt.ValueName))
                {
                    bucket.ValueNames.Add(evt.ValueName);
                }
            }
            else
            {
                var tokenized = _pathTokenizer.TokenizePath(evt.Path, request.Tokenization);
                var envPath = ConvertTokensToEnvSyntax(tokenized);
                var dirPath = GetParentForwardPath(envPath);
                var fileName = GetFileNameForwardPath(envPath);
                if (string.IsNullOrWhiteSpace(dirPath) || string.IsNullOrWhiteSpace(fileName))
                {
                    filteredNoiseCount++;
                    continue;
                }

                if (!fileGroups.TryGetValue(dirPath, out var bucket))
                {
                    bucket = new FileDirBucket(dirPath);
                    fileGroups[dirPath] = bucket;
                }

                bucket.TouchCount++;
                bucket.Files.Add((evt.Path, envPath, fileName));
            }
        }

        var ranked = new List<LearnRankedCandidate>();
        foreach (var bucket in fileGroups.Values)
        {
            var (score, reasons) = ScoreCandidate(bucket.EnvDirectoryPath, bucket.TouchCount, bucket.Files.Select(static f => f.FileName), keywords, isRegistry: false);
            ranked.Add(new LearnRankedCandidate(bucket.EnvDirectoryPath, IsRegistry: false, score, bucket.TouchCount, reasons));
        }

        foreach (var bucket in registryGroups.Values)
        {
            var (score, reasons) = ScoreCandidate(bucket.RegistryKeyPath, bucket.TouchCount, [], keywords, isRegistry: true);
            ranked.Add(new LearnRankedCandidate(bucket.RegistryKeyPath, IsRegistry: true, score, bucket.TouchCount, reasons));
        }

        ranked.Sort(static (a, b) =>
        {
            var scoreCmp = b.Score.CompareTo(a.Score);
            if (scoreCmp != 0)
            {
                return scoreCmp;
            }

            var touchCmp = b.TouchCount.CompareTo(a.TouchCount);
            return touchCmp != 0 ? touchCmp : StringComparer.OrdinalIgnoreCase.Compare(a.CanonicalPath, b.CanonicalPath);
        });

        var selectedCandidates = ranked.Take(Math.Max(1, request.MaxCandidates)).ToList();
        var items = new List<AdapterItem>();
        var detectPaths = new List<string>();
        var autoExcludedFiles = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var autoExcludedKeys = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var postRestoreNotes = new List<string>();
        var requiresElevation = false;
        var itemIndex = 1;

        foreach (var candidate in selectedCandidates)
        {
            if (candidate.IsRegistry)
            {
                if (candidate.CanonicalPath.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase))
                {
                    requiresElevation = true;
                }

                items.Add(new AdapterItem
                {
                    Id = $"reg-{itemIndex++}",
                    Type = PrimitiveType.RegistrySubtree,
                    RestoreMode = RestoreMode.Merge,
                    RegistryKey = candidate.CanonicalPath
                });
                continue;
            }

            var bucket = fileGroups[candidate.CanonicalPath];
            detectPaths.Add(candidate.CanonicalPath);

            var localExcludeFiles = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var localExcludeKeys = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

            if (request.FileContentProvider is not null)
            {
                foreach (var (rawPath, _, fileName) in bucket.Files)
                {
                    var bytes = request.FileContentProvider(rawPath);
                    if (bytes is null || bytes.Length == 0)
                    {
                        continue;
                    }

                    var scan = _secretScanner.ScanBytes(bytes, fileName);
                    if (!scan.WasModified)
                    {
                        continue;
                    }

                    if (scan.ContainsRawPrivateKey ||
                        string.Equals(scan.ScrubbedText, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                    {
                        localExcludeFiles.Add($"**/{fileName}");
                        autoExcludedFiles.Add($"**/{fileName}");
                    }
                    else
                    {
                        foreach (var finding in scan.Findings)
                        {
                            var keyLoc = StripFileNamePrefix(finding.Location, fileName);
                            if (!string.IsNullOrWhiteSpace(keyLoc))
                            {
                                localExcludeKeys.Add(keyLoc);
                                autoExcludedKeys.Add(keyLoc);
                            }
                        }
                    }
                }
            }

            var distinctFiles = bucket.Files.Select(static f => f.FileName).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (distinctFiles.Count == 1 &&
                (distinctFiles[0].EndsWith(".json", StringComparison.OrdinalIgnoreCase) ||
                 distinctFiles[0].EndsWith(".jsonc", StringComparison.OrdinalIgnoreCase)) &&
                !localExcludeFiles.Contains($"**/{distinctFiles[0]}"))
            {
                items.Add(new AdapterItem
                {
                    Id = $"json-{itemIndex++}",
                    Type = PrimitiveType.JsonSubset,
                    RestoreMode = RestoreMode.Merge,
                    Path = $"{candidate.CanonicalPath}/{distinctFiles[0]}",
                    ExcludeKeys = localExcludeKeys.ToList().AsReadOnly()
                });
            }
            else if (distinctFiles.Count == 1 &&
                     (distinctFiles[0].EndsWith(".ini", StringComparison.OrdinalIgnoreCase) ||
                      distinctFiles[0].EndsWith(".cfg", StringComparison.OrdinalIgnoreCase)) &&
                     !localExcludeFiles.Contains($"**/{distinctFiles[0]}"))
            {
                items.Add(new AdapterItem
                {
                    Id = $"ini-{itemIndex++}",
                    Type = PrimitiveType.IniSection,
                    RestoreMode = RestoreMode.Merge,
                    Path = $"{candidate.CanonicalPath}/{distinctFiles[0]}",
                    ExcludeKeys = localExcludeKeys.ToList().AsReadOnly()
                });
            }
            else
            {
                items.Add(new AdapterItem
                {
                    Id = $"files-{itemIndex++}",
                    Type = PrimitiveType.FileGlob,
                    RestoreMode = RestoreMode.Replace,
                    Path = candidate.CanonicalPath,
                    Include = ["**/*"],
                    Exclude = localExcludeFiles.ToList().AsReadOnly()
                });
            }
        }

        if (autoExcludedFiles.Count > 0 || autoExcludedKeys.Count > 0)
        {
            postRestoreNotes.Add(
                $"Review auto-excluded secrets ({autoExcludedFiles.Count} file(s), {autoExcludedKeys.Count} key(s)) and re-authenticate {request.AppName} after restore.");
        }

        var processesToClose = new List<string>();
        if (!string.IsNullOrWhiteSpace(request.ExecutablePath))
        {
            var exeName = Path.GetFileName(request.ExecutablePath.Replace('\\', '/'));
            if (!string.IsNullOrWhiteSpace(exeName))
            {
                processesToClose.Add(exeName);
            }
        }

        var channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal);
        if (detectPaths.Count > 0)
        {
            channels["win32"] = new ChannelDefinition
            {
                Detect = new ChannelDetectProbe { Paths = detectPaths.Take(3).ToList().AsReadOnly() }
            };
        }
        else if (items.FirstOrDefault(static i => i.Type == PrimitiveType.RegistrySubtree) is { RegistryKey: { } firstReg })
        {
            channels["win32"] = new ChannelDefinition
            {
                Detect = new ChannelDetectProbe { RegistryKey = firstReg }
            };
        }

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = slug,
            Name = request.AppName.Trim(),
            Version = "1.0.0",
            Category = request.Category,
            SupportLevel = items.Count > 0 ? SupportLevel.Partial : SupportLevel.InventoryOnly,
            ProcessesToClose = processesToClose.AsReadOnly(),
            RequiresElevation = requiresElevation,
            Channels = channels.AsReadOnly(),
            Items = items.AsReadOnly(),
            PostRestoreNotes = postRestoreNotes.AsReadOnly()
        };

        var validation = AdapterValidator.Validate(manifest);
        var yaml = RenderManifestYaml(manifest);

        return new LearnDraftResult
        {
            Manifest = manifest,
            YamlText = yaml,
            Validation = validation,
            RankedCandidates = ranked.AsReadOnly(),
            AutoExcludedFiles = autoExcludedFiles.ToList().AsReadOnly(),
            AutoExcludedKeys = autoExcludedKeys.ToList().AsReadOnly(),
            FilteredNoiseCount = filteredNoiseCount
        };
    }

    /// <summary>
    /// Deterministically renders an <see cref="AdapterManifest"/> to schema-valid YAML without runtime reflection.
    /// </summary>
    public static string RenderManifestYaml(AdapterManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        var sb = new StringBuilder(1024);
        sb.Append(CultureInfo.InvariantCulture, $"schemaVersion: {manifest.SchemaVersion}\n");
        sb.Append(CultureInfo.InvariantCulture, $"id: {manifest.Id}\n");
        sb.Append(CultureInfo.InvariantCulture, $"name: {YamlScalar(manifest.Name)}\n");
        if (!string.IsNullOrWhiteSpace(manifest.Version))
        {
            sb.Append(CultureInfo.InvariantCulture, $"version: {YamlScalar(manifest.Version)}\n");
        }

        sb.Append(CultureInfo.InvariantCulture, $"category: {FormatCategory(manifest.Category)}\n");
        sb.Append(CultureInfo.InvariantCulture, $"supportLevel: {FormatSupportLevel(manifest.SupportLevel)}\n");
        if (manifest.ProcessesToClose.Count > 0)
        {
            sb.Append("processesToClose:\n");
            foreach (var proc in manifest.ProcessesToClose)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  - {YamlScalar(proc)}\n");
            }
        }

        sb.Append(CultureInfo.InvariantCulture, $"requiresElevation: {(manifest.RequiresElevation ? "true" : "false")}\n");

        if (manifest.Channels.Count > 0)
        {
            sb.Append("\nchannels:\n");
            foreach (var (channelName, def) in manifest.Channels)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  {channelName}:\n");
                if (def.Detect is not null)
                {
                    sb.Append("    detect:\n");
                    if (!string.IsNullOrWhiteSpace(def.Detect.WingetId))
                    {
                        sb.Append(CultureInfo.InvariantCulture, $"      wingetId: {YamlScalar(def.Detect.WingetId)}\n");
                    }

                    if (!string.IsNullOrWhiteSpace(def.Detect.RegistryKey))
                    {
                        sb.Append(CultureInfo.InvariantCulture, $"      registryKey: {YamlScalar(def.Detect.RegistryKey)}\n");
                    }

                    if (!string.IsNullOrWhiteSpace(def.Detect.PackageFamilyName))
                    {
                        sb.Append(CultureInfo.InvariantCulture, $"      packageFamilyName: {YamlScalar(def.Detect.PackageFamilyName)}\n");
                    }

                    if (def.Detect.Paths.Count > 0)
                    {
                        sb.Append("      paths:\n");
                        foreach (var p in def.Detect.Paths)
                        {
                            sb.Append(CultureInfo.InvariantCulture, $"        - {YamlScalar(p)}\n");
                        }
                    }
                }
            }
        }

        if (manifest.Items.Count > 0)
        {
            sb.Append("\nitems:\n");
            foreach (var item in manifest.Items)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  - id: {item.Id}\n");
                sb.Append(CultureInfo.InvariantCulture, $"    type: {FormatPrimitiveType(item.Type)}\n");
                if (item.RestoreMode is { } mode)
                {
                    sb.Append(CultureInfo.InvariantCulture, $"    restoreMode: {(mode == RestoreMode.Replace ? "replace" : "merge")}\n");
                }

                if (!string.IsNullOrWhiteSpace(item.Path))
                {
                    sb.Append(CultureInfo.InvariantCulture, $"    path: {YamlScalar(item.Path)}\n");
                }

                if (!string.IsNullOrWhiteSpace(item.RegistryKey))
                {
                    sb.Append(CultureInfo.InvariantCulture, $"    registryKey: {YamlScalar(item.RegistryKey)}\n");
                }

                AppendYamlList(sb, "include", item.Include);
                AppendYamlList(sb, "exclude", item.Exclude);
                AppendYamlList(sb, "excludeKeys", item.ExcludeKeys);
            }
        }

        if (manifest.PostRestoreNotes.Count > 0)
        {
            sb.Append("\npostRestoreNotes:\n");
            foreach (var note in manifest.PostRestoreNotes)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  - {YamlScalar(note)}\n");
            }
        }

        return sb.ToString();
    }

    internal static string ToKebabSlug(string rawName)
    {
        var lower = rawName.Trim().ToLowerInvariant();
        var replaced = NonSlugCharsRegex().Replace(lower, "-").Trim('-');
        return string.IsNullOrEmpty(replaced) ? "learned-app" : replaced;
    }

    private static HashSet<string> BuildProximityKeywords(string appName, string? executablePath, string? companyName)
    {
        var keywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddTokens(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            var compact = NonSlugCharsRegex().Replace(raw.ToLowerInvariant(), string.Empty);
            if (compact.Length >= 3)
            {
                keywords.Add(compact);
            }

            foreach (var part in NonSlugCharsRegex().Split(raw.ToLowerInvariant()))
            {
                if (part.Length >= 3)
                {
                    keywords.Add(part);
                }
            }
        }

        AddTokens(appName);
        AddTokens(companyName);
        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            AddTokens(Path.GetFileNameWithoutExtension(executablePath.Replace('\\', '/')));
        }

        return keywords;
    }

    private static (int Score, IReadOnlyList<string> Reasons) ScoreCandidate(
        string canonicalPath,
        int touchCount,
        IEnumerable<string> fileNames,
        HashSet<string> keywords,
        bool isRegistry)
    {
        var score = Math.Min(touchCount * 5, 25);
        var reasons = new List<string> { $"touched {touchCount}x" };
        var lowerPath = canonicalPath.ToLowerInvariant();

        foreach (var kw in keywords)
        {
            if (lowerPath.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                score += 50;
                reasons.Add($"matches keyword '{kw}'");
                break;
            }
        }

        if (!isRegistry)
        {
            if (lowerPath.StartsWith("%appdata%/", StringComparison.OrdinalIgnoreCase) ||
                lowerPath.StartsWith("%localappdata%/", StringComparison.OrdinalIgnoreCase))
            {
                score += 15;
                reasons.Add("in AppData");
            }

            if (fileNames.Any(static f => ConfigExtensions.Contains(Path.GetExtension(f))))
            {
                score += 20;
                reasons.Add("contains config file extension");
            }
        }
        else if (lowerPath.StartsWith(@"hkcu\software\", StringComparison.OrdinalIgnoreCase))
        {
            score += 10;
            reasons.Add("under HKCU\\Software");
        }

        return (score, reasons.AsReadOnly());
    }

    private static string ConvertTokensToEnvSyntax(string tokenizedPath) =>
        tokenizedPath
            .Replace("{{APPDATA}}", "%APPDATA%", StringComparison.Ordinal)
            .Replace("{{LOCALAPPDATA}}", "%LOCALAPPDATA%", StringComparison.Ordinal)
            .Replace("{{USERPROFILE}}", "%USERPROFILE%", StringComparison.Ordinal)
            .Replace("{{PROGRAMDATA}}", "%PROGRAMDATA%", StringComparison.Ordinal)
            .Replace("{{PROGRAMFILES}}", "%PROGRAMFILES%", StringComparison.Ordinal)
            .Replace("{{PROGRAMFILESX86}}", "%PROGRAMFILES(X86)%", StringComparison.Ordinal)
            .Replace("{{WINDIR}}", "%WINDIR%", StringComparison.Ordinal);

    private static string NormalizeRegistryKeyPath(string rawPath)
    {
        var normalized = rawPath.Replace('/', '\\').Trim('\\');
        if (normalized.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKCU\" + normalized[@"HKEY_CURRENT_USER\".Length..];
        }

        if (normalized.StartsWith(@"HKEY_LOCAL_MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKLM\" + normalized[@"HKEY_LOCAL_MACHINE\".Length..];
        }

        return normalized;
    }

    private static string GetParentForwardPath(string forwardPath)
    {
        var clean = forwardPath.Replace('\\', '/').TrimEnd('/');
        var lastSlash = clean.LastIndexOf('/');
        return lastSlash > 0 ? clean[..lastSlash] : string.Empty;
    }

    private static string GetFileNameForwardPath(string forwardPath)
    {
        var clean = forwardPath.Replace('\\', '/').TrimEnd('/');
        var lastSlash = clean.LastIndexOf('/');
        return lastSlash >= 0 ? clean[(lastSlash + 1)..] : clean;
    }

    private static string StripFileNamePrefix(string location, string fileName)
    {
        var prefix = fileName + ":";
        var trimmed = location.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? location[prefix.Length..]
            : location;
        return trimmed.StartsWith("$.", StringComparison.Ordinal)
            ? trimmed[2..]
            : trimmed;
    }

    private static void AppendYamlList(StringBuilder sb, string key, IReadOnlyList<string> values)
    {
        if (values.Count == 0)
        {
            return;
        }

        sb.Append(CultureInfo.InvariantCulture, $"    {key}:\n");
        foreach (var val in values)
        {
            sb.Append(CultureInfo.InvariantCulture, $"      - {YamlScalar(val)}\n");
        }
    }

    private static string YamlScalar(string value)
    {
        var escaped = value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal)
            .Replace("\r", string.Empty, StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal);
        return $"\"{escaped}\"";
    }

    private static string FormatCategory(AdapterCategory category) => category switch
    {
        AdapterCategory.Dev => "dev",
        AdapterCategory.Creator => "creator",
        AdapterCategory.Utility => "utility",
        AdapterCategory.Browser => "browser",
        AdapterCategory.System => "system",
        AdapterCategory.Rescue => "rescue",
        _ => "utility"
    };

    private static string FormatSupportLevel(SupportLevel level) => level switch
    {
        SupportLevel.Verified => "verified",
        SupportLevel.Partial => "partial",
        SupportLevel.InventoryOnly => "inventory_only",
        SupportLevel.RescueOnly => "rescue_only",
        _ => "partial"
    };

    private static string FormatPrimitiveType(PrimitiveType type) => type switch
    {
        PrimitiveType.FileGlob => "file-glob",
        PrimitiveType.JsonSubset => "json-subset",
        PrimitiveType.IniSection => "ini-section",
        PrimitiveType.XmlXPath => "xml-xpath",
        PrimitiveType.RegistrySubtree => "registry-subtree",
        PrimitiveType.SqliteKv => "sqlite-kv",
        PrimitiveType.CliInventory => "cli-inventory",
        PrimitiveType.PathRewrite => "path-rewrite",
        PrimitiveType.CustomHook => "custom-hook",
        _ => "file-glob"
    };

    private sealed class FileDirBucket(string envDirectoryPath)
    {
        public string EnvDirectoryPath { get; } = envDirectoryPath;
        public int TouchCount { get; set; }
        public List<(string RawPath, string EnvPath, string FileName)> Files { get; } = [];
    }

    private sealed class RegistryBucket(string registryKeyPath)
    {
        public string RegistryKeyPath { get; } = registryKeyPath;
        public int TouchCount { get; set; }
        public HashSet<string> ValueNames { get; } = new(StringComparer.OrdinalIgnoreCase);
    }
}

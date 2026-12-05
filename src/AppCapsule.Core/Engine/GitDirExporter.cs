using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Security;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Exception thrown when a <c>--format git-dir</c> export encounters DPAPI-protected blobs,
/// raw private keys, or unscrubbed secrets and fails closed.
/// </summary>
public sealed class GitDirExportSecurityException : InvalidOperationException
{
    public GitDirExportSecurityException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Options controlling deterministic <c>--format git-dir</c> directory export (Spec §6).
/// </summary>
public sealed record GitDirExportOptions
{
    /// <summary>
    /// Optional manifest lookup used to identify <see cref="SupportLevel.RescueOnly"/> adapters
    /// (in addition to the <c>rescue-</c> ID prefix guardrail).
    /// </summary>
    public IReadOnlyDictionary<string, AdapterManifest>? AdaptersById { get; init; }

    /// <summary>
    /// When <c>true</c>, removes previously exported AppCapsule-managed files (<c>README.md</c>,
    /// <c>.gitignore</c>, <c>winget/</c>, <c>packages/</c>, <c>configs/</c>) before writing while
    /// preserving <c>.git/</c> and unrelated repository files.
    /// </summary>
    public bool CleanManagedPaths { get; init; } = true;
}

/// <summary>
/// Outcome summary returned by <see cref="GitDirExporter.ExportAsync"/>.
/// </summary>
public sealed record GitDirExportResult
{
    public string OutputDirectory { get; init; } = string.Empty;
    public string SnapshotId { get; init; } = string.Empty;
    public int ExportedEntryCount { get; init; }
    public bool HasWingetConfig { get; init; }
    public bool HasDevToolsInventory { get; init; }
    public IReadOnlyList<string> ExportedRelativePaths { get; init; } = [];
    public IReadOnlyList<string> SkippedRescueAdapterIds { get; init; } = [];
    public IReadOnlyList<string> UnresolvedVolumeTokens { get; init; } = [];
}

/// <summary>
/// Exports a vault snapshot to a deterministic, Git-friendly directory (<c>--format git-dir</c>)
/// containing <c>README.md</c>, <c>.gitignore</c>, <c>winget/config.winget</c>,
/// <c>packages/dev-tools.json</c>, and sorted/LF-normalized <c>configs/&lt;adapter_id&gt;/...</c>
/// with fail-closed DPAPI, private-key, and secret gating (Spec §6 &amp; §8.3).
/// </summary>
public sealed partial class GitDirExporter
{
    public const string ReadmeFileName = "README.md";
    public const string GitIgnoreFileName = ".gitignore";
    public const string WingetConfigRelativePath = "winget/config.winget";
    public const string DevToolsRelativePath = "packages/dev-tools.json";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly HashSet<string> JsonExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".json",
        ".jsonc"
    };

    private static readonly string DefaultGitIgnoreContent = string.Join(
        "\n",
        [
            "# AppCapsule git-dir safety ignores",
            "*.tmp",
            "*.secret",
            "*.key",
            "*.pem",
            "*.pfx",
            "*.p12",
            "*.local",
            "*.user",
            ".env",
            ""
        ]);

    private readonly SecretScanner _secretScanner;

    public GitDirExporter(SecretScanner? secretScanner = null)
    {
        _secretScanner = secretScanner ?? new SecretScanner();
    }

    [GeneratedRegex(@"\{\{(?:VOLUME|FOREIGN_VOLUME):[^}]+\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex VolumeTokenRegex();

    /// <summary>
    /// Exports <paramref name="bundle"/> into <paramref name="outputDirectory"/>.
    /// Fails closed before writing any files if DPAPI-protected blobs, raw private keys,
    /// or unscrubbed secrets are detected.
    /// </summary>
    public async Task<GitDirExportResult> ExportAsync(
        SnapshotBundle bundle,
        VaultRepository repository,
        BlobStore blobStore,
        string outputDirectory,
        GitDirExportOptions? options = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(blobStore);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        ct.ThrowIfCancellationRequested();

        options ??= new GitDirExportOptions();

        var orderedEntries = bundle.Entries
            .OrderBy(static e => e.AdapterId, StringComparer.Ordinal)
            .ThenBy(static e => e.ItemId, StringComparer.Ordinal)
            .ThenBy(static e => e.LogicalPath, StringComparer.Ordinal)
            .ToList();

        var stagedFiles = new List<(string RelativePath, byte[] Content)>();
        var usedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var skippedRescueAdapters = new HashSet<string>(StringComparer.Ordinal);
        var volumeTokens = new SortedSet<string>(StringComparer.Ordinal);

        var hasWingetConfig = false;
        var hasDevToolsInventory = false;
        var exportedEntryCount = 0;

        // Phase 1: Inspect, gate, and format every payload in memory so any security failure leaves disk untouched.
        foreach (var entry in orderedEntries)
        {
            ct.ThrowIfCancellationRequested();

            if (IsRescueOnlyAdapter(entry.AdapterId, options.AdaptersById))
            {
                skippedRescueAdapters.Add(entry.AdapterId);
                continue;
            }

            var normalizedSha = VaultValueCodec.NormalizeAndValidateSha256(entry.RawSha256);
            var blobMeta = await repository.GetBlobMetadataAsync(normalizedSha, ct).ConfigureAwait(false);
            if (blobMeta is { IsDpapiProtected: true })
            {
                throw new GitDirExportSecurityException(
                    $"Refusing to export DPAPI-protected private key blob '{entry.LogicalPath}' (adapter '{entry.AdapterId}') to plain --format git-dir.");
            }

            var rawBytes = await blobStore.GetAsync(normalizedSha, ct).ConfigureAwait(false);
            var scan = _secretScanner.ScanBytes(rawBytes, entry.LogicalPath);
            if (scan.ContainsRawPrivateKey)
            {
                throw new GitDirExportSecurityException(
                    $"Refusing to export raw private key detected in '{entry.LogicalPath}' (adapter '{entry.AdapterId}') to plain --format git-dir.");
            }

            if (scan.WasModified)
            {
                var summary = string.Join(", ", scan.Findings.Select(static f => $"{f.RuleName}@{f.Location}"));
                throw new GitDirExportSecurityException(
                    $"Refusing to export unscrubbed secret(s) in '{entry.LogicalPath}' (adapter '{entry.AdapterId}', ContainsSecretsScrubbed={entry.ContainsSecretsScrubbed}): {summary}.");
            }

            CollectVolumeTokens(entry.LogicalPath, volumeTokens);

            var relativePath = BuildExportRelativePath(entry, usedPaths);
            var formattedBytes = FormatDeterministicPayload(rawBytes, entry.LogicalPath, volumeTokens);

            if (string.Equals(relativePath, WingetConfigRelativePath, StringComparison.Ordinal))
            {
                hasWingetConfig = true;
            }
            else if (string.Equals(relativePath, DevToolsRelativePath, StringComparison.Ordinal))
            {
                hasDevToolsInventory = true;
            }

            stagedFiles.Add((relativePath, formattedBytes));
            exportedEntryCount++;
        }

        // Also record any rescue-only adapters that had adapter rows even if they had 0 entries.
        foreach (var adapter in bundle.Adapters)
        {
            if (IsRescueOnlyAdapter(adapter.AdapterId, options.AdaptersById))
            {
                skippedRescueAdapters.Add(adapter.AdapterId);
            }
        }

        var readmeContent = BuildReadmeMarkdown(
            bundle,
            skippedRescueAdapters,
            volumeTokens,
            hasWingetConfig,
            hasDevToolsInventory);

        stagedFiles.Add((ReadmeFileName, Utf8NoBom.GetBytes(readmeContent)));
        stagedFiles.Add((GitIgnoreFileName, Utf8NoBom.GetBytes(DefaultGitIgnoreContent)));

        // Phase 2: Write deterministically into outputDirectory while preserving .git/.
        var fullOutputDir = Path.GetFullPath(outputDirectory);
        Directory.CreateDirectory(fullOutputDir);

        if (options.CleanManagedPaths)
        {
            CleanManagedSubpaths(fullOutputDir);
        }

        var writtenPaths = new List<string>(stagedFiles.Count);
        foreach (var (relativePath, content) in stagedFiles.OrderBy(static f => f.RelativePath, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();

            var targetPath = Path.Combine(fullOutputDir, relativePath.Replace('/', Path.DirectorySeparatorChar));
            var targetParent = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(targetParent))
            {
                Directory.CreateDirectory(targetParent);
            }

            await File.WriteAllBytesAsync(targetPath, content, ct).ConfigureAwait(false);
            writtenPaths.Add(relativePath);
        }

        return new GitDirExportResult
        {
            OutputDirectory = fullOutputDir,
            SnapshotId = bundle.Snapshot.SnapshotId,
            ExportedEntryCount = exportedEntryCount,
            HasWingetConfig = hasWingetConfig,
            HasDevToolsInventory = hasDevToolsInventory,
            ExportedRelativePaths = writtenPaths.AsReadOnly(),
            SkippedRescueAdapterIds = skippedRescueAdapters.OrderBy(static id => id, StringComparer.Ordinal).ToList().AsReadOnly(),
            UnresolvedVolumeTokens = volumeTokens.ToList().AsReadOnly()
        };
    }

    private static bool IsRescueOnlyAdapter(
        string adapterId,
        IReadOnlyDictionary<string, AdapterManifest>? adaptersById)
    {
        if (adapterId.StartsWith("rescue-", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return adaptersById is not null &&
               adaptersById.TryGetValue(adapterId, out var manifest) &&
               manifest.SupportLevel == SupportLevel.RescueOnly;
    }

    private static byte[] FormatDeterministicPayload(
        byte[] rawBytes,
        string logicalPath,
        SortedSet<string> volumeTokens)
    {
        if (!TryDecodeUtf8Text(rawBytes, out var text))
        {
            return rawBytes;
        }

        CollectVolumeTokens(text, volumeTokens);

        var normalizedLf = NormalizeLineEndingsToLf(text);
        var ext = Path.GetExtension(logicalPath);
        if (JsonExtensions.Contains(ext) ||
            string.Equals(logicalPath.Replace('\\', '/'), DevToolsRelativePath, StringComparison.OrdinalIgnoreCase))
        {
            if (TryCanonicalizeJsonSortedKeys(normalizedLf, out var canonicalJson))
            {
                return Utf8NoBom.GetBytes(canonicalJson);
            }
        }

        return Utf8NoBom.GetBytes(normalizedLf);
    }

    private static bool TryCanonicalizeJsonSortedKeys(string jsonText, out string canonicalJson)
    {
        var trimmed = jsonText.TrimStart('\uFEFF').Trim();
        if (trimmed.Length == 0 || (trimmed[0] != '{' && trimmed[0] != '['))
        {
            canonicalJson = string.Empty;
            return false;
        }

        try
        {
            var docOptions = new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            };

            using var doc = JsonDocument.Parse(trimmed, docOptions);
            using var ms = new MemoryStream();
            var writerOptions = new JsonWriterOptions
            {
                Indented = true,
                NewLine = "\n"
            };

            using (var writer = new Utf8JsonWriter(ms, writerOptions))
            {
                WriteCanonicalJsonElement(writer, doc.RootElement);
            }

            canonicalJson = Encoding.UTF8.GetString(ms.ToArray()) + "\n";
            return true;
        }
        catch (JsonException)
        {
            canonicalJson = string.Empty;
            return false;
        }
    }

    private static void WriteCanonicalJsonElement(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                var properties = element.EnumerateObject()
                    .OrderBy(static p => p.Name, StringComparer.Ordinal);
                foreach (var prop in properties)
                {
                    writer.WritePropertyName(prop.Name);
                    WriteCanonicalJsonElement(writer, prop.Value);
                }

                writer.WriteEndObject();
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteCanonicalJsonElement(writer, item);
                }

                writer.WriteEndArray();
                break;

            default:
                element.WriteTo(writer);
                break;
        }
    }

    private static string BuildReadmeMarkdown(
        SnapshotBundle bundle,
        HashSet<string> skippedRescueAdapters,
        SortedSet<string> volumeTokens,
        bool hasWingetConfig,
        bool hasDevToolsInventory)
    {
        var sb = new StringBuilder();
        sb.Append("# AppCapsule Configuration Export\n\n");
        sb.Append(CultureInfo.InvariantCulture, $"- **Snapshot ID:** `{bundle.Snapshot.SnapshotId}`\n");
        sb.Append(CultureInfo.InvariantCulture, $"- **Kind:** `{bundle.Snapshot.Kind}`\n");
        if (!string.IsNullOrWhiteSpace(bundle.Snapshot.Label))
        {
            sb.Append(CultureInfo.InvariantCulture, $"- **Label:** {bundle.Snapshot.Label}\n");
        }

        sb.Append(CultureInfo.InvariantCulture, $"- **Captured (UTC):** `{bundle.Snapshot.CreatedUtc.ToUniversalTime():yyyy-MM-ddTHH:mm:ssZ}`\n");
        if (bundle.Machine is not null)
        {
            sb.Append(CultureInfo.InvariantCulture, $"- **Source Machine:** `{bundle.Machine.Hostname}` (`{bundle.Machine.Username}`, Windows `{bundle.Machine.WindowsVersion}`)\n");
        }

        if (hasWingetConfig)
        {
            sb.Append("- **WinGet DSC v3 Manifest:** `winget/config.winget`\n");
        }

        if (hasDevToolsInventory)
        {
            sb.Append("- **Developer Tools Inventory:** `packages/dev-tools.json`\n");
        }

        sb.Append("\n## Included Adapters\n\n");
        var exportedAdapters = bundle.Adapters
            .Where(a => !skippedRescueAdapters.Contains(a.AdapterId))
            .OrderBy(static a => a.AdapterId, StringComparer.Ordinal)
            .ToList();

        if (exportedAdapters.Count == 0)
        {
            sb.Append("*(none)*\n");
        }
        else
        {
            sb.Append("| Adapter | Channel | App Version | Status |\n");
            sb.Append("| --- | --- | --- | --- |\n");
            foreach (var adapter in exportedAdapters)
            {
                var version = string.IsNullOrWhiteSpace(adapter.AppVersion) ? "-" : adapter.AppVersion;
                sb.Append(CultureInfo.InvariantCulture, $"| `{adapter.AdapterId}` | `{adapter.Channel}` | `{version}` | `{adapter.Status}` |\n");
            }
        }

        if (skippedRescueAdapters.Count > 0)
        {
            sb.Append("\n## Excluded Rescue-Only Adapters\n\n");
            sb.Append("Excluded from plain `git-dir` export for safety (`supportLevel: rescue_only`):\n");
            foreach (var id in skippedRescueAdapters.OrderBy(static x => x, StringComparer.Ordinal))
            {
                sb.Append(CultureInfo.InvariantCulture, $"- `{id}`\n");
            }
        }

        if (bundle.Volumes.Count > 0 || volumeTokens.Count > 0)
        {
            sb.Append("\n## Volume Remapping Hints\n\n");
            foreach (var volume in bundle.Volumes.OrderBy(static v => v.Alias, StringComparer.Ordinal))
            {
                var label = string.IsNullOrWhiteSpace(volume.VolumeLabel) ? "-" : volume.VolumeLabel;
                var serial = string.IsNullOrWhiteSpace(volume.VolumeSerial) ? "-" : volume.VolumeSerial;
                sb.Append(CultureInfo.InvariantCulture, $"- `{{{{VOLUME:{volume.Alias}}}}}` — Last Drive: `{volume.LastDriveLetter}`, Label: `{label}`, Serial: `{serial}`\n");
            }

            foreach (var token in volumeTokens)
            {
                sb.Append(CultureInfo.InvariantCulture, $"- Referenced token: `{token}`\n");
            }
        }

        var checklist = exportedAdapters
            .SelectMany(static a => a.Checklist)
            .Where(static note => !string.IsNullOrWhiteSpace(note))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (checklist.Count > 0)
        {
            sb.Append("\n## Post-Restore Re-Auth Checklist\n\n");
            foreach (var note in checklist)
            {
                sb.Append(CultureInfo.InvariantCulture, $"- [ ] {note}\n");
            }
        }

        return sb.ToString();
    }

    private static string BuildExportRelativePath(
        SnapshotEntryRecord entry,
        HashSet<string> usedPaths)
    {
        var normalizedLogical = entry.LogicalPath.Replace('\\', '/').TrimStart('/');
        if (string.Equals(normalizedLogical, WingetConfigRelativePath, StringComparison.OrdinalIgnoreCase) &&
            usedPaths.Add(WingetConfigRelativePath))
        {
            return WingetConfigRelativePath;
        }

        if (string.Equals(normalizedLogical, DevToolsRelativePath, StringComparison.OrdinalIgnoreCase) &&
            usedPaths.Add(DevToolsRelativePath))
        {
            return DevToolsRelativePath;
        }

        var safeAdapter = SanitizeSegment(entry.AdapterId);
        var safeItem = SanitizeSegment(entry.ItemId);
        var safeLogical = EncodeLogicalPath(normalizedLogical);
        var candidate = $"configs/{safeAdapter}/{safeItem}/{safeLogical}";

        if (usedPaths.Add(candidate))
        {
            return candidate;
        }

        var suffix = 2;
        while (true)
        {
            var disambiguated = $"{candidate}__{suffix}";
            if (usedPaths.Add(disambiguated))
            {
                return disambiguated;
            }

            suffix++;
        }
    }

    private static string EncodeLogicalPath(string normalizedLogicalPath)
    {
        var segments = normalizedLogicalPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return "_root";
        }

        var encoded = new string[segments.Length];
        for (var i = 0; i < segments.Length; i++)
        {
            encoded[i] = SanitizeSegment(segments[i]);
        }

        return string.Join('/', encoded);
    }

    private static string SanitizeSegment(string segment)
    {
        if (segment is "." or "..")
        {
            return segment.Replace(".", "%2E", StringComparison.Ordinal);
        }

        var sb = new StringBuilder(segment.Length);
        foreach (var ch in segment)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')
            {
                sb.Append(ch);
            }
            else
            {
                sb.Append('%').Append(((int)ch).ToString("X2", CultureInfo.InvariantCulture));
            }
        }

        return sb.Length == 0 ? "_" : sb.ToString();
    }

    private static void CleanManagedSubpaths(string outputDir)
    {
        string[] managedDirs = ["configs", "winget", "packages"];
        foreach (var dirName in managedDirs)
        {
            var path = Path.Combine(outputDir, dirName);
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }

        string[] managedFiles = [ReadmeFileName, GitIgnoreFileName];
        foreach (var fileName in managedFiles)
        {
            var path = Path.Combine(outputDir, fileName);
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }

    private static void CollectVolumeTokens(string text, SortedSet<string> tokens)
    {
        foreach (Match match in VolumeTokenRegex().Matches(text))
        {
            tokens.Add(match.Value);
        }
    }

    private static bool TryDecodeUtf8Text(byte[] bytes, out string text)
    {
        if (bytes.Length == 0)
        {
            text = string.Empty;
            return true;
        }

        if (Array.IndexOf(bytes, (byte)0) >= 0)
        {
            text = string.Empty;
            return false;
        }

        try
        {
            text = Utf8NoBom.GetString(bytes);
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

    private static string NormalizeLineEndingsToLf(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace("\r", "\n", StringComparison.Ordinal);
}

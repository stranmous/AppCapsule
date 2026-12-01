using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Captures Windows User/System <c>Environment</c> registry trees and smart-merges semicolon-delimited
/// <c>PATH</c> entries case-insensitively with trailing-slash normalization without dropping existing segments.
/// </summary>
public sealed class WindowsEnvPathHook : ICustomAdapterHook
{
    private const string DefaultUserEnvSubKey = "Environment";

    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public string HookId => "windows-env-path";

    /// <summary>
    /// Merges <paramref name="capturedPath"/> segments into <paramref name="existingTargetPath"/> while
    /// preserving all existing segments first and deduplicating case-insensitively with trailing-slash normalization.
    /// </summary>
    public static string MergePathValues(string? existingTargetPath, string? capturedPath)
    {
        var merged = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        AppendDeduplicatedSegments(existingTargetPath, merged, seen);
        AppendDeduplicatedSegments(capturedPath, merged, seen);

        return string.Join(';', merged);
    }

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

        if (!TryResolveEnvTarget(item, out var root, out var subKeyPath))
        {
            return Task.FromResult(new PrimitiveCaptureResult
            {
                Warnings = [$"Invalid environment registry target '{item.RegistryKey ?? item.Path}' on item '{item.Id}'."]
            });
        }

        var snapshot = source.ReadRegistrySubtree(root, subKeyPath);
        if (snapshot is null)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var logicalPath = $"{FormatRootPrefix(root)}/{subKeyPath.Replace('\\', '/')}";
        var checklist = new List<string>();
        var (scrubbed, containsSecrets) = WindowsRegistryHelper.ScrubRegistrySecrets(
            snapshot,
            logicalPath,
            _secretScanner,
            checklist);

        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var finalSnapshot = item.RewritePaths
            ? WindowsRegistryHelper.TokenizeSnapshotPaths(
                scrubbed,
                _pathTokenizer,
                tokenization,
                referencedVolumes,
                seenVolumes)
            : scrubbed;

        var payload = new CapturedPayload(
            item.Id,
            logicalPath,
            EntryKind.Registry,
            WindowsRegistryHelper.SerializeSnapshotUtf8(finalSnapshot),
            SemanticFormat.Registry,
            ContainsSecretsScrubbed: containsSecrets);

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = [payload],
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes.AsReadOnly()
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

        var operations = new List<RegistryRestoreOperation>();
        var unresolvedVolumes = new List<string>();
        var warnings = new List<string>();

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            var captured = WindowsRegistryHelper.DeserializeSnapshot(payload.ContentBytes);
            if (captured is null)
            {
                warnings.Add($"Failed to deserialize environment registry payload '{payload.LogicalPath}'.");
                continue;
            }

            if (!TryResolveEnvTarget(item, payload.LogicalPath, captured.RootPath, out var root, out var subKeyPath))
            {
                warnings.Add($"Could not determine registry root for environment payload '{payload.LogicalPath}'.");
                continue;
            }

            var detokenized = WindowsRegistryHelper.DetokenizeSnapshotPaths(
                captured,
                item.RewritePaths,
                targetSource,
                _volumeRemapper,
                volumeRoots,
                unresolvedVolumes);

            var existingTarget = targetSource.ReadRegistrySubtree(root, subKeyPath);
            var existingPathEntry = FindPathEntry(existingTarget);

            var updatedKeys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
            foreach (var (subKey, entries) in detokenized.Keys)
            {
                var mergedEntries = new List<RegistryValueEntry>(entries.Count);
                foreach (var entry in entries)
                {
                    if (string.IsNullOrEmpty(subKey) &&
                        string.Equals(entry.Name, "Path", StringComparison.OrdinalIgnoreCase))
                    {
                        var mergedPath = MergePathValues(existingPathEntry?.ValueData, entry.ValueData);
                        var kind = (existingPathEntry?.Kind == RegistryValueKind.ExpandString ||
                                    entry.Kind == RegistryValueKind.ExpandString ||
                                    mergedPath.Contains('%', StringComparison.Ordinal))
                            ? RegistryValueKind.ExpandString
                            : RegistryValueKind.String;

                        mergedEntries.Add(new RegistryValueEntry(entry.Name, kind, mergedPath));
                        continue;
                    }

                    mergedEntries.Add(entry);
                }

                updatedKeys[subKey] = mergedEntries.AsReadOnly();
            }

            var mergedTree = new RegistryTreeSnapshot(detokenized.RootPath, updatedKeys);
            operations.Add(new RegistryRestoreOperation(root, subKeyPath, mergedTree, RestoreMode.Merge));
        }

        return Task.FromResult(new RestoreStageResult
        {
            RegistryOperations = operations.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        });
    }

    private static bool TryResolveEnvTarget(AdapterItem item, out RegistryRoot root, out string subKeyPath)
    {
        var raw = item.RegistryKey ?? item.Path;
        if (string.IsNullOrWhiteSpace(raw))
        {
            root = RegistryRoot.Hkcu;
            subKeyPath = DefaultUserEnvSubKey;
            return true;
        }

        return WindowsRegistryHelper.TryParseRegistryTarget(raw, out root, out subKeyPath);
    }

    private static bool TryResolveEnvTarget(
        AdapterItem item,
        string logicalPath,
        string snapshotRootPath,
        out RegistryRoot root,
        out string subKeyPath)
    {
        var raw = item.RegistryKey ?? item.Path;
        if (!string.IsNullOrWhiteSpace(raw) &&
            WindowsRegistryHelper.TryParseRegistryTarget(raw, out root, out subKeyPath))
        {
            return true;
        }

        if (WindowsRegistryHelper.TryParseRegistryTarget(logicalPath, out root, out subKeyPath))
        {
            return true;
        }

        return WindowsRegistryHelper.TryParseRegistryTarget(snapshotRootPath, out root, out subKeyPath);
    }

    private static RegistryValueEntry? FindPathEntry(RegistryTreeSnapshot? snapshot)
    {
        if (snapshot is null || !snapshot.Keys.TryGetValue(string.Empty, out var rootEntries))
        {
            return null;
        }

        return rootEntries.FirstOrDefault(static e =>
            string.Equals(e.Name, "Path", StringComparison.OrdinalIgnoreCase));
    }

    private static void AppendDeduplicatedSegments(
        string? rawPathList,
        List<string> output,
        HashSet<string> seenNormalized)
    {
        if (string.IsNullOrWhiteSpace(rawPathList))
        {
            return;
        }

        foreach (var rawSegment in rawPathList.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = rawSegment.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            var normalized = NormalizeSegmentForComparison(trimmed);
            if (normalized.Length > 0 && seenNormalized.Add(normalized))
            {
                output.Add(trimmed);
            }
        }
    }

    private static string NormalizeSegmentForComparison(string segment)
    {
        var trimmed = segment.Trim().Replace('/', '\\');
        var isUnc = trimmed.StartsWith(@"\\", StringComparison.Ordinal);

        var sb = new StringBuilder(trimmed.Length);
        if (isUnc)
        {
            sb.Append(@"\\");
        }

        var start = isUnc ? 2 : 0;
        var prevSlash = false;
        for (var i = start; i < trimmed.Length; i++)
        {
            var ch = trimmed[i];
            if (ch == '\\')
            {
                if (!prevSlash)
                {
                    sb.Append('\\');
                    prevSlash = true;
                }
            }
            else
            {
                sb.Append(ch);
                prevSlash = false;
            }
        }

        var collapsed = sb.ToString();
        // Preserve drive roots such as "C:\" while trimming trailing slashes on all deeper paths.
        if (collapsed.Length == 3 && char.IsAsciiLetter(collapsed[0]) && collapsed[1] == ':' && collapsed[2] == '\\')
        {
            return collapsed;
        }

        return collapsed.TrimEnd('\\');
    }

    private static string FormatRootPrefix(RegistryRoot root) => root switch
    {
        RegistryRoot.Hkcu => "HKCU",
        RegistryRoot.Hklm => "HKLM",
        _ => throw new ArgumentOutOfRangeException(nameof(root), root, "Unsupported registry root.")
    };
}

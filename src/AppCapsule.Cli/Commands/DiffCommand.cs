using System.CommandLine;
using System.Text;
using System.Text.Json;
using System.Xml;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Vault;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule diff &lt;snapA&gt; [snapB|live]</c>.
/// </summary>
internal static class DiffCommand
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var snapAArg = new Argument<string>("snapA")
        {
            Description = "Baseline snapshot ID."
        };
        var targetArg = new Argument<string?>("target")
        {
            Description = "Target snapshot ID or 'live' (default: live).",
            Arity = ArgumentArity.ZeroOrOne,
            DefaultValueFactory = static _ => "live"
        };

        var command = new Command("diff", "Run noise-filtered semantic diff between two snapshots or snapshot vs live machine.")
        {
            snapAArg,
            targetArg
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var snapA = parseResult.GetValue(snapAArg);
                    if (string.IsNullOrWhiteSpace(snapA))
                    {
                        throw new ArgumentException("Baseline snapshot ID <snapA> cannot be empty.");
                    }

                    var snapAId = snapA.Trim();
                    var rawTarget = parseResult.GetValue(targetArg);
                    var targetValue = string.IsNullOrWhiteSpace(rawTarget) ? "live" : rawTarget.Trim();

                    if (!File.Exists(root.VaultPaths.CatalogDbPath))
                    {
                        throw new KeyNotFoundException($"Snapshot '{snapAId}' was not found in vault '{root.VaultPaths.Root}'.");
                    }

                    await root.Repository.InitializeAsync(token).ConfigureAwait(false);
                    var bundleA = await root.Repository.GetSnapshotAsync(snapAId, token).ConfigureAwait(false)
                        ?? throw new KeyNotFoundException($"Snapshot '{snapAId}' was not found in vault '{root.VaultPaths.Root}'.");

                    var adapters = root.LoadAndValidateAdapters();
                    var itemLookup = BuildItemLookup(adapters);

                    Dictionary<SnapshotEntryKey, DiffTargetEntry> rightEntries;
                    string rightLabel;

                    if (string.Equals(targetValue, "live", StringComparison.OrdinalIgnoreCase))
                    {
                        rightLabel = "live";
                        var snapAAdapterIds = bundleA.Adapters
                            .Select(static a => a.AdapterId)
                            .ToHashSet(StringComparer.OrdinalIgnoreCase);

                        var targetAdapters = adapters
                            .Where(a => snapAAdapterIds.Contains(a.Id))
                            .ToList()
                            .AsReadOnly();

                        var livePreview = targetAdapters.Count == 0
                            ? new LiveCapturePreview { Machine = root.CaptureSource.GetMachineMetadata() }
                            : await root.CaptureOrchestrator.EvaluateLiveAsync(
                                new CaptureRequest
                                {
                                    Source = root.CaptureSource,
                                    Adapters = targetAdapters
                                },
                                token).ConfigureAwait(false);

                        rightEntries = BuildTargetLookupFromLive(livePreview.Entries);
                    }
                    else
                    {
                        rightLabel = targetValue;
                        var bundleB = await root.Repository.GetSnapshotAsync(targetValue, token).ConfigureAwait(false)
                            ?? throw new KeyNotFoundException($"Snapshot '{targetValue}' was not found in vault '{root.VaultPaths.Root}'.");

                        rightEntries = BuildTargetLookupFromSnapshot(bundleB.Entries);
                    }

                    var reports = await CompareEntriesAsync(
                        root,
                        bundleA.Entries,
                        rightEntries,
                        itemLookup,
                        token).ConfigureAwait(false);

                    ConsoleRenderers.RenderDiffReport(root.Console, snapAId, rightLabel, reports);
                    return ExitCodes.Success;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }

    private static async Task<IReadOnlyList<DiffEntryReport>> CompareEntriesAsync(
        CompositionRoot root,
        IReadOnlyList<SnapshotEntryRecord> leftEntries,
        Dictionary<SnapshotEntryKey, DiffTargetEntry> rightEntries,
        Dictionary<(string AdapterId, string ItemId), AdapterItem> itemLookup,
        CancellationToken ct)
    {
        var reports = new List<DiffEntryReport>();
        var matchedRightKeys = new HashSet<SnapshotEntryKey>(SnapshotEntryKeyComparer.Instance);

        foreach (var left in leftEntries)
        {
            ct.ThrowIfCancellationRequested();

            var key = new SnapshotEntryKey(left.AdapterId, left.ItemId, left.LogicalPath);
            itemLookup.TryGetValue((left.AdapterId, left.ItemId), out var itemDef);

            if (!rightEntries.TryGetValue(key, out var right))
            {
                var format = ResolveSemanticFormat(itemDef, left.EntryKind, left.LogicalPath, explicitLiveFormat: null);
                reports.Add(new DiffEntryReport(
                    left.AdapterId,
                    left.ItemId,
                    left.LogicalPath,
                    DiffEntryStatus.Removed,
                    format,
                    [],
                    []));
                continue;
            }

            matchedRightKeys.Add(key);
            var resolvedFormat = ResolveSemanticFormat(itemDef, left.EntryKind, left.LogicalPath, right.ExplicitFormat);

            if (string.Equals(left.NormalizedSha256, right.NormalizedSha256, StringComparison.Ordinal))
            {
                reports.Add(new DiffEntryReport(
                    left.AdapterId,
                    left.ItemId,
                    left.LogicalPath,
                    DiffEntryStatus.Unchanged,
                    resolvedFormat,
                    [],
                    []));
                continue;
            }

            var oldBytes = await root.BlobStore.GetAsync(left.RawSha256, ct).ConfigureAwait(false);
            var newBytes = right.ContentBytes ?? await root.BlobStore.GetAsync(right.RawSha256, ct).ConfigureAwait(false);

            if (!TryDecodeStrictUtf8(oldBytes, out var oldText) ||
                !TryDecodeStrictUtf8(newBytes, out var newText))
            {
                reports.Add(new DiffEntryReport(
                    left.AdapterId,
                    left.ItemId,
                    left.LogicalPath,
                    DiffEntryStatus.Modified,
                    resolvedFormat,
                    [],
                    [],
                    $"Binary content modified ({oldBytes.Length} B -> {newBytes.Length} B)"));
                continue;
            }

            if (resolvedFormat == SemanticFormat.PlainText)
            {
                var unified = root.DiffEngine.DiffUnifiedLines(oldText, newText);
                reports.Add(new DiffEntryReport(
                    left.AdapterId,
                    left.ItemId,
                    left.LogicalPath,
                    DiffEntryStatus.Modified,
                    resolvedFormat,
                    [],
                    unified,
                    unified.Count == 0 ? "Text encoding or trailing whitespace changed" : null));
                continue;
            }

            var options = itemDef is not null
                ? new SemanticNormalizationOptions(itemDef.ExcludeKeys, itemDef.ExcludeSections, itemDef.ExcludeValues, itemDef.IncludeValues)
                : SemanticNormalizationOptions.Empty;

            try
            {
                var changes = root.DiffEngine.DiffStructured(oldText, newText, resolvedFormat, options);
                reports.Add(new DiffEntryReport(
                    left.AdapterId,
                    left.ItemId,
                    left.LogicalPath,
                    changes.Count == 0 ? DiffEntryStatus.Unchanged : DiffEntryStatus.Modified,
                    resolvedFormat,
                    changes,
                    []));
            }
            catch (Exception ex) when (ex is JsonException or XmlException or InvalidDataException)
            {
                var fallbackUnified = root.DiffEngine.DiffUnifiedLines(oldText, newText);
                reports.Add(new DiffEntryReport(
                    left.AdapterId,
                    left.ItemId,
                    left.LogicalPath,
                    DiffEntryStatus.Modified,
                    resolvedFormat,
                    [],
                    fallbackUnified,
                    $"Structured parse fallback ({ex.GetType().Name})"));
            }
        }

        foreach (var (key, right) in rightEntries)
        {
            if (matchedRightKeys.Contains(key))
            {
                continue;
            }

            itemLookup.TryGetValue((right.AdapterId, right.ItemId), out var itemDef);
            var format = ResolveSemanticFormat(itemDef, right.EntryKind, right.LogicalPath, right.ExplicitFormat);
            reports.Add(new DiffEntryReport(
                right.AdapterId,
                right.ItemId,
                right.LogicalPath,
                DiffEntryStatus.Added,
                format,
                [],
                []));
        }

        reports.Sort(static (a, b) =>
        {
            var cmp = StringComparer.OrdinalIgnoreCase.Compare(a.AdapterId, b.AdapterId);
            if (cmp != 0)
            {
                return cmp;
            }

            cmp = StringComparer.OrdinalIgnoreCase.Compare(a.ItemId, b.ItemId);
            return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(a.LogicalPath, b.LogicalPath);
        });

        return reports.AsReadOnly();
    }

    private static Dictionary<(string AdapterId, string ItemId), AdapterItem> BuildItemLookup(
        IReadOnlyList<AdapterManifest> adapters)
    {
        var map = new Dictionary<(string AdapterId, string ItemId), AdapterItem>(AdapterItemKeyComparer.Instance);
        foreach (var adapter in adapters)
        {
            foreach (var item in adapter.Items)
            {
                map[(adapter.Id, item.Id)] = item;
            }
        }

        return map;
    }

    private static Dictionary<SnapshotEntryKey, DiffTargetEntry> BuildTargetLookupFromLive(IReadOnlyList<LiveCapturedEntry> entries)
    {
        var map = new Dictionary<SnapshotEntryKey, DiffTargetEntry>(SnapshotEntryKeyComparer.Instance);
        foreach (var entry in entries)
        {
            var key = new SnapshotEntryKey(entry.AdapterId, entry.ItemId, entry.LogicalPath);
            map[key] = new DiffTargetEntry(
                entry.AdapterId,
                entry.ItemId,
                entry.LogicalPath,
                entry.EntryKind,
                entry.SemanticFormat,
                entry.RawSha256,
                entry.NormalizedSha256,
                entry.ContentBytes);
        }

        return map;
    }

    private static Dictionary<SnapshotEntryKey, DiffTargetEntry> BuildTargetLookupFromSnapshot(IReadOnlyList<SnapshotEntryRecord> entries)
    {
        var map = new Dictionary<SnapshotEntryKey, DiffTargetEntry>(SnapshotEntryKeyComparer.Instance);
        foreach (var entry in entries)
        {
            var key = new SnapshotEntryKey(entry.AdapterId, entry.ItemId, entry.LogicalPath);
            map[key] = new DiffTargetEntry(
                entry.AdapterId,
                entry.ItemId,
                entry.LogicalPath,
                entry.EntryKind,
                ExplicitFormat: null,
                entry.RawSha256,
                entry.NormalizedSha256,
                ContentBytes: null);
        }

        return map;
    }

    private static SemanticFormat ResolveSemanticFormat(
        AdapterItem? item,
        EntryKind entryKind,
        string logicalPath,
        SemanticFormat? explicitLiveFormat)
    {
        if (explicitLiveFormat is { } liveFormat)
        {
            return liveFormat;
        }

        if (entryKind == EntryKind.Registry)
        {
            return SemanticFormat.Registry;
        }

        if (item is not null)
        {
            switch (item.Type)
            {
                case PrimitiveType.SqliteKv:
                    return SemanticFormat.SqliteKv;
                case PrimitiveType.JsonSubset:
                    return SemanticFormat.Json;
                case PrimitiveType.IniSection:
                    return SemanticFormat.Ini;
                case PrimitiveType.XmlXPath:
                    return SemanticFormat.Xml;
            }
        }

        return Path.GetExtension(logicalPath).ToLowerInvariant() switch
        {
            ".json" or ".jsonc" => SemanticFormat.Json,
            ".ini" or ".cfg" => SemanticFormat.Ini,
            ".xml" or ".config" => SemanticFormat.Xml,
            ".reg" => SemanticFormat.Registry,
            _ => SemanticFormat.PlainText
        };
    }

    private static bool TryDecodeStrictUtf8(ReadOnlySpan<byte> bytes, out string text)
    {
        try
        {
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            {
                bytes = bytes[3..];
            }

            text = StrictUtf8.GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            text = string.Empty;
            return false;
        }
    }

    private sealed record DiffTargetEntry(
        string AdapterId,
        string ItemId,
        string LogicalPath,
        EntryKind EntryKind,
        SemanticFormat? ExplicitFormat,
        string RawSha256,
        string NormalizedSha256,
        byte[]? ContentBytes);

    private sealed class AdapterItemKeyComparer : IEqualityComparer<(string AdapterId, string ItemId)>
    {
        public static readonly AdapterItemKeyComparer Instance = new();

        public bool Equals((string AdapterId, string ItemId) x, (string AdapterId, string ItemId) y) =>
            string.Equals(x.AdapterId, y.AdapterId, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.ItemId, y.ItemId, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string AdapterId, string ItemId) obj) => HashCode.Combine(
            StringComparer.OrdinalIgnoreCase.GetHashCode(obj.AdapterId),
            StringComparer.OrdinalIgnoreCase.GetHashCode(obj.ItemId));
    }
}

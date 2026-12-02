using System.CommandLine;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Vault;

namespace AppCapsule.Cli.Commands;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true)]
[JsonSerializable(typeof(DriftReportJson))]
internal sealed partial class CliJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Implements <c>capsule drift [--profile &lt;name&gt;] [--json]</c>.
/// </summary>
internal static class DriftCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var profileOption = new Option<string?>("--profile")
        {
            Description = "Check drift against the latest baseline snapshot for the named profile."
        };
        var jsonOption = new Option<bool>("--json")
        {
            Description = "Emit machine-readable JSON output to stdout with no ANSI formatting."
        };

        var command = new Command("drift", "Compare live normalized hashes against the latest baseline snapshot.")
        {
            profileOption,
            jsonOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var allAdapters = root.LoadAndValidateAdapters();
                    var profileSpecified = parseResult.GetResult(profileOption) is not null;
                    var (profile, profileAdapterIds) = await root.ResolveProfileAsync(
                        parseResult.GetValue(profileOption),
                        profileSpecified,
                        token).ConfigureAwait(false);

                    if (!File.Exists(root.VaultPaths.CatalogDbPath))
                    {
                        throw new KeyNotFoundException($"No baseline snapshot was found in vault '{root.VaultPaths.Root}'.");
                    }

                    await root.Repository.InitializeAsync(token).ConfigureAwait(false);
                    var snapshots = await root.Repository.ListSnapshotsAsync(
                        profileId: profile?.ProfileId,
                        kind: null,
                        token).ConfigureAwait(false);

                    var baseline = snapshots.FirstOrDefault(static s => s.Kind != SnapshotKind.PreRestoreUndo)
                        ?? throw new KeyNotFoundException(
                            profile is null
                                ? $"No baseline snapshot was found in vault '{root.VaultPaths.Root}'."
                                : $"No baseline snapshot was found for profile '{profile.Name}'.");

                    var baselineBundle = await root.Repository.GetSnapshotAsync(baseline.SnapshotId, token).ConfigureAwait(false)
                        ?? throw new KeyNotFoundException($"Baseline snapshot '{baseline.SnapshotId}' could not be loaded.");

                    var evaluatedAdapterIds = baselineBundle.Adapters
                        .Select(static a => a.AdapterId)
                        .Where(id => profileAdapterIds is null || profileAdapterIds.Contains(id))
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);

                    var targetAdapters = allAdapters
                        .Where(a => evaluatedAdapterIds.Contains(a.Id))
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

                    var report = BuildDriftReport(baselineBundle, profile?.Name, profileAdapterIds, livePreview);

                    if (parseResult.GetValue(jsonOption))
                    {
                        var json = JsonSerializer.Serialize(report, CliJsonContext.Default.DriftReportJson);
                        await root.StdOut.WriteLineAsync(json.AsMemory(), token).ConfigureAwait(false);
                        await root.StdOut.FlushAsync(token).ConfigureAwait(false);
                    }
                    else
                    {
                        ConsoleRenderers.RenderDriftReport(root.Console, report);
                    }

                    return ExitCodes.Success;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }

    private static DriftReportJson BuildDriftReport(
        SnapshotBundle baselineBundle,
        string? profileName,
        HashSet<string>? profileAdapterIds,
        LiveCapturePreview livePreview)
    {
        var liveMap = new Dictionary<SnapshotEntryKey, LiveCapturedEntry>(SnapshotEntryKeyComparer.Instance);
        foreach (var live in livePreview.Entries)
        {
            liveMap[new SnapshotEntryKey(live.AdapterId, live.ItemId, live.LogicalPath)] = live;
        }

        var entries = new List<DriftEntryJson>();
        var matchedLiveKeys = new HashSet<SnapshotEntryKey>(SnapshotEntryKeyComparer.Instance);
        var matchedCount = 0;
        var modifiedCount = 0;
        var missingCount = 0;
        var addedCount = 0;

        foreach (var baselineEntry in baselineBundle.Entries)
        {
            if (profileAdapterIds is not null && !profileAdapterIds.Contains(baselineEntry.AdapterId))
            {
                continue;
            }

            var key = new SnapshotEntryKey(baselineEntry.AdapterId, baselineEntry.ItemId, baselineEntry.LogicalPath);
            if (!liveMap.TryGetValue(key, out var liveEntry))
            {
                missingCount++;
                entries.Add(new DriftEntryJson
                {
                    AdapterId = baselineEntry.AdapterId,
                    ItemId = baselineEntry.ItemId,
                    LogicalPath = baselineEntry.LogicalPath,
                    EntryKind = baselineEntry.EntryKind.ToString(),
                    Status = "MissingOnTarget",
                    BaselineNormalizedSha256 = baselineEntry.NormalizedSha256,
                    LiveNormalizedSha256 = null
                });
                continue;
            }

            matchedLiveKeys.Add(key);
            var isMatched = string.Equals(
                baselineEntry.NormalizedSha256,
                liveEntry.NormalizedSha256,
                StringComparison.Ordinal);

            if (isMatched)
            {
                matchedCount++;
            }
            else
            {
                modifiedCount++;
            }

            entries.Add(new DriftEntryJson
            {
                AdapterId = baselineEntry.AdapterId,
                ItemId = baselineEntry.ItemId,
                LogicalPath = baselineEntry.LogicalPath,
                EntryKind = baselineEntry.EntryKind.ToString(),
                Status = isMatched ? "Matched" : "Modified",
                BaselineNormalizedSha256 = baselineEntry.NormalizedSha256,
                LiveNormalizedSha256 = liveEntry.NormalizedSha256
            });
        }

        foreach (var (key, liveEntry) in liveMap)
        {
            if (matchedLiveKeys.Contains(key))
            {
                continue;
            }

            addedCount++;
            entries.Add(new DriftEntryJson
            {
                AdapterId = liveEntry.AdapterId,
                ItemId = liveEntry.ItemId,
                LogicalPath = liveEntry.LogicalPath,
                EntryKind = liveEntry.EntryKind.ToString(),
                Status = "AddedOnTarget",
                BaselineNormalizedSha256 = null,
                LiveNormalizedSha256 = liveEntry.NormalizedSha256
            });
        }

        entries.Sort(static (a, b) =>
        {
            var cmp = StringComparer.OrdinalIgnoreCase.Compare(a.AdapterId, b.AdapterId);
            if (cmp != 0)
            {
                return cmp;
            }

            cmp = StringComparer.OrdinalIgnoreCase.Compare(a.ItemId, b.ItemId);
            return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(a.LogicalPath, b.LogicalPath);
        });

        var driftedCount = modifiedCount + missingCount + addedCount;

        return new DriftReportJson
        {
            BaselineSnapshotId = baselineBundle.Snapshot.SnapshotId,
            BaselineLabel = baselineBundle.Snapshot.Label,
            BaselineCreatedUtc = baselineBundle.Snapshot.CreatedUtc,
            ProfileName = profileName,
            EvaluatedUtc = DateTimeOffset.UtcNow,
            HasDrift = driftedCount > 0,
            TotalChecked = entries.Count,
            MatchedCount = matchedCount,
            ModifiedCount = modifiedCount,
            MissingOnTargetCount = missingCount,
            AddedOnTargetCount = addedCount,
            DriftedCount = driftedCount,
            Entries = entries.AsReadOnly()
        };
    }
}

using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Builds a dry-run preview and executable <see cref="RestorePlan"/> from a vault snapshot,
/// evaluating channels, volume mappings, compatibility rules, elevation requirements, and file locks.
/// </summary>
public sealed partial class RestorePlanner
{
    [GeneratedRegex(@"^v?(?<ver>\d+(?:\.\d+){0,3})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LeadingNumericVersionRegex();

    private readonly VaultRepository _repository;
    private readonly BlobStore _blobStore;
    private readonly IReadOnlyDictionary<string, ICustomAdapterHook> _hooks;
    private readonly IReadOnlyDictionary<PrimitiveType, IAdapterPrimitive> _primitives;
    private readonly IRestoreTarget? _restoreTarget;
    private readonly ChannelResolver _channelResolver = new();
    private readonly VolumeRemapper _volumeRemapper = new();

    public RestorePlanner(
        VaultRepository repository,
        BlobStore blobStore,
        IReadOnlyDictionary<string, ICustomAdapterHook>? hooks = null,
        IReadOnlyDictionary<PrimitiveType, IAdapterPrimitive>? primitives = null,
        IRestoreTarget? restoreTarget = null)
    {
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(blobStore);

        _repository = repository;
        _blobStore = blobStore;
        _hooks = hooks ?? new Dictionary<string, ICustomAdapterHook>(StringComparer.Ordinal);
        _primitives = EngineSupport.BuildPrimitiveMap(primitives);
        _restoreTarget = restoreTarget;
    }

    /// <summary>
    /// Computes a complete <see cref="RestorePlan"/> for <paramref name="request"/> without mutating the target system.
    /// </summary>
    public async Task<RestorePlan> PlanAsync(
        RestorePlanRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.SnapshotId);
        ArgumentNullException.ThrowIfNull(request.TargetSource);
        ArgumentNullException.ThrowIfNull(request.Adapters);
        ct.ThrowIfCancellationRequested();

        var bundle = await _repository.GetSnapshotAsync(request.SnapshotId, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Snapshot '{request.SnapshotId}' was not found in the vault.");

        var manifestsById = new Dictionary<string, AdapterManifest>(StringComparer.OrdinalIgnoreCase);
        foreach (var manifest in request.Adapters)
        {
            ArgumentNullException.ThrowIfNull(manifest);
            manifestsById[manifest.Id] = manifest;
        }

        var volumePlan = _volumeRemapper.ResolveTargetVolumes(
            bundle.Volumes,
            request.TargetSource.GetFixedVolumes(),
            request.VolumeOverrides);
        var effectiveVolumeRoots = BuildEffectiveVolumeRoots(volumePlan.ResolvedRoots, request.VolumeOverrides);

        var filterSet = EngineSupport.BuildFilterSet(request.AdapterFilter);
        var entriesByAdapter = GroupEntriesByAdapter(bundle.Entries);

        var plannedAdapters = new List<PlannedAdapterRestore>();
        var executableOps = new List<PlannedRestoreOperation>();
        var allFileWrites = new List<StagedFileWrite>();
        var allRegistryOps = new List<RegistryRestoreOperation>();
        var allSqliteUpserts = new List<SqliteUpsertBatch>();
        var unresolvedVolumes = new List<string>();
        var elevatedAdapterIds = new List<string>();
        var compatibilityIssues = new List<CompatibilityIssue>();
        var sourceBlobShas = new List<string>();
        var seenSourceShas = new HashSet<string>(StringComparer.Ordinal);
        var validationErrors = new List<string>();
        var missingPaths = new List<string>();
        var recommendedCommands = new List<string>();
        var warnings = new List<string>();
        var checklist = new List<string>();

        foreach (var snapAdapter in bundle.Adapters)
        {
            ct.ThrowIfCancellationRequested();

            if (filterSet is not null && !filterSet.Contains(snapAdapter.AdapterId))
            {
                continue;
            }

            entriesByAdapter.TryGetValue(snapAdapter.AdapterId, out var adapterEntries);
            adapterEntries ??= [];

            if (snapAdapter.Status == AdapterCaptureStatus.SkippedNotInstalled ||
                (adapterEntries.Count == 0 && snapAdapter.Status is not (AdapterCaptureStatus.Captured or AdapterCaptureStatus.Partial)))
            {
                plannedAdapters.Add(new PlannedAdapterRestore
                {
                    AdapterId = snapAdapter.AdapterId,
                    AdapterName = snapAdapter.AdapterId,
                    Status = PlannedAdapterStatus.SkippedNotInSnapshot,
                    SourceChannel = snapAdapter.Channel
                });
                continue;
            }

            if (!manifestsById.TryGetValue(snapAdapter.AdapterId, out var manifest))
            {
                var msg = $"Adapter manifest '{snapAdapter.AdapterId}' was not found; skipping {adapterEntries.Count} captured entries.";
                EngineSupport.AddUniqueStrings(warnings, [msg], StringComparer.Ordinal);
                plannedAdapters.Add(new PlannedAdapterRestore
                {
                    AdapterId = snapAdapter.AdapterId,
                    AdapterName = snapAdapter.AdapterId,
                    Status = PlannedAdapterStatus.MissingManifest,
                    SourceChannel = snapAdapter.Channel,
                    Warnings = [msg]
                });
                continue;
            }

            var resolution = _channelResolver.ResolveForRestore(manifest, request.TargetSource, request.PreseedMissing);
            if (resolution.Status == ChannelResolutionStatus.RequiresPackageInstall)
            {
                var installMsg =
                    $"Adapter '{manifest.Id}' requires MSIX package installation ({resolution.MsixPackageFamily ?? resolution.WingetId ?? "MSIX"}) before restoring.";
                var cmds = new List<string>();
                if (!string.IsNullOrWhiteSpace(resolution.WingetId))
                {
                    cmds.Add($"winget install --id {resolution.WingetId} --exact");
                }

                EngineSupport.AddUniqueStrings(warnings, [installMsg], StringComparer.Ordinal);
                EngineSupport.AddUniqueStrings(recommendedCommands, cmds, StringComparer.Ordinal);
                plannedAdapters.Add(new PlannedAdapterRestore
                {
                    AdapterId = manifest.Id,
                    AdapterName = manifest.Name,
                    Status = PlannedAdapterStatus.RequiresPackageInstall,
                    SourceChannel = snapAdapter.Channel,
                    TargetChannel = "msix",
                    WingetId = resolution.WingetId,
                    MsixPackageFamily = resolution.MsixPackageFamily,
                    RecommendedCommands = cmds.AsReadOnly(),
                    Warnings = [installMsg]
                });
                continue;
            }

            if (resolution.Status == ChannelResolutionStatus.SkippedNotInstalled)
            {
                var cmds = new List<string>();
                if (!string.IsNullOrWhiteSpace(resolution.WingetId))
                {
                    cmds.Add($"winget install --id {resolution.WingetId} --exact");
                }

                var skipMsg = string.IsNullOrWhiteSpace(resolution.WingetId)
                    ? $"Adapter '{manifest.Id}' is not installed on target; skipped (use --preseed-missing to pre-seed)."
                    : $"Adapter '{manifest.Id}' is not installed on target; skipped (install via 'winget install --id {resolution.WingetId} --exact' or use --preseed-missing).";

                EngineSupport.AddUniqueStrings(warnings, [skipMsg], StringComparer.Ordinal);
                EngineSupport.AddUniqueStrings(recommendedCommands, cmds, StringComparer.Ordinal);
                plannedAdapters.Add(new PlannedAdapterRestore
                {
                    AdapterId = manifest.Id,
                    AdapterName = manifest.Name,
                    Status = PlannedAdapterStatus.SkippedNotInstalled,
                    SourceChannel = snapAdapter.Channel,
                    WingetId = resolution.WingetId,
                    RecommendedCommands = cmds.AsReadOnly(),
                    Warnings = [skipMsg]
                });
                continue;
            }

            var targetChannel = manifest.Channels.Count == 0
                ? "system"
                : (resolution.ChannelName ?? "system");

            var staticRequiresElevation = manifest.RequiresElevation ||
                ManifestOrEntriesTargetHklm(manifest, adapterEntries);

            if (staticRequiresElevation)
            {
                EngineSupport.AddUniqueStrings(elevatedAdapterIds, [manifest.Id], StringComparer.OrdinalIgnoreCase);

                if (request.SkipElevated)
                {
                    var skipElevatedMsg = $"Skipped elevated adapter '{manifest.Id}' because --skip-elevated is enabled.";
                    EngineSupport.AddUniqueStrings(warnings, [skipElevatedMsg], StringComparer.Ordinal);
                    plannedAdapters.Add(CreateSkippedElevatedAdapter(manifest, snapAdapter, targetChannel, resolution, skipElevatedMsg));
                    continue;
                }
            }

            var adapterIssues = EvaluateCompatibilityRules(manifest, resolution, request.TargetSource);
            if (adapterIssues.Any(static i => i.Severity == CompatibilitySeverity.Blocking))
            {
                compatibilityIssues.AddRange(adapterIssues);
                foreach (var issue in adapterIssues)
                {
                    if (issue.Severity == CompatibilitySeverity.Blocking)
                    {
                        EngineSupport.AddUniqueStrings(validationErrors, [issue.Message], StringComparer.Ordinal);
                    }
                    else
                    {
                        EngineSupport.AddUniqueStrings(warnings, [issue.Message], StringComparer.Ordinal);
                    }
                }

                plannedAdapters.Add(new PlannedAdapterRestore
                {
                    AdapterId = manifest.Id,
                    AdapterName = manifest.Name,
                    Status = PlannedAdapterStatus.BlockedCompatibility,
                    SourceChannel = snapAdapter.Channel,
                    TargetChannel = targetChannel,
                    IsPreseeded = resolution.IsPreseeded,
                    WingetId = resolution.WingetId,
                    MsixPackageFamily = resolution.MsixPackageFamily,
                    Warnings = adapterIssues.Select(static i => i.Message).ToList().AsReadOnly()
                });
                continue;
            }

            var staged = await StageAdapterAsync(
                manifest,
                adapterEntries,
                request.TargetSource,
                effectiveVolumeRoots,
                ct).ConfigureAwait(false);

            var adapterRequiresElevation = staticRequiresElevation ||
                staged.RegistryOperations.Any(static op => op.Root == RegistryRoot.Hklm);

            if (adapterRequiresElevation)
            {
                EngineSupport.AddUniqueStrings(elevatedAdapterIds, [manifest.Id], StringComparer.OrdinalIgnoreCase);

                if (request.SkipElevated)
                {
                    var skipElevatedMsg = $"Skipped elevated adapter '{manifest.Id}' because --skip-elevated is enabled.";
                    EngineSupport.AddUniqueStrings(warnings, [skipElevatedMsg], StringComparer.Ordinal);
                    plannedAdapters.Add(CreateSkippedElevatedAdapter(manifest, snapAdapter, targetChannel, resolution, skipElevatedMsg));
                    continue;
                }
            }

            compatibilityIssues.AddRange(adapterIssues);
            foreach (var issue in adapterIssues)
            {
                EngineSupport.AddUniqueStrings(warnings, [issue.Message], StringComparer.Ordinal);
            }

            foreach (var sha in staged.SourceBlobShas)
            {
                if (seenSourceShas.Add(sha))
                {
                    sourceBlobShas.Add(sha);
                }
            }

            EngineSupport.AddUniqueStrings(validationErrors, staged.ValidationErrors, StringComparer.Ordinal);

            var adapterOps = staged.Operations
                .Select(op => op with { RequiresElevation = adapterRequiresElevation })
                .ToList()
                .AsReadOnly();

            var adapterChecklist = new List<string>();
            EngineSupport.AddUniqueStrings(adapterChecklist, staged.Checklist, StringComparer.Ordinal);
            EngineSupport.AddUniqueStrings(adapterChecklist, snapAdapter.Checklist, StringComparer.Ordinal);
            EngineSupport.AddUniqueStrings(adapterChecklist, manifest.PostRestoreNotes, StringComparer.Ordinal);

            executableOps.AddRange(adapterOps);
            allFileWrites.AddRange(staged.FileWrites);
            allRegistryOps.AddRange(staged.RegistryOperations);
            allSqliteUpserts.AddRange(staged.SqliteUpserts);
            EngineSupport.AddUniqueStrings(unresolvedVolumes, staged.UnresolvedVolumes, StringComparer.OrdinalIgnoreCase);
            EngineSupport.AddUniqueStrings(missingPaths, staged.MissingPaths, StringComparer.OrdinalIgnoreCase);
            EngineSupport.AddUniqueStrings(recommendedCommands, staged.RecommendedCommands, StringComparer.Ordinal);
            EngineSupport.AddUniqueStrings(warnings, staged.Warnings, StringComparer.Ordinal);
            EngineSupport.AddUniqueStrings(checklist, adapterChecklist, StringComparer.Ordinal);

            plannedAdapters.Add(new PlannedAdapterRestore
            {
                AdapterId = manifest.Id,
                AdapterName = manifest.Name,
                Status = PlannedAdapterStatus.Ready,
                SourceChannel = snapAdapter.Channel,
                TargetChannel = targetChannel,
                RequiresElevation = adapterRequiresElevation,
                IsPreseeded = resolution.IsPreseeded,
                WingetId = resolution.WingetId,
                MsixPackageFamily = resolution.MsixPackageFamily,
                ProcessesToClose = manifest.ProcessesToClose,
                FileWrites = staged.FileWrites.AsReadOnly(),
                RegistryOperations = staged.RegistryOperations.AsReadOnly(),
                SqliteUpserts = staged.SqliteUpserts.AsReadOnly(),
                Operations = adapterOps,
                MissingReferencedPaths = staged.MissingPaths.AsReadOnly(),
                RecommendedCommands = staged.RecommendedCommands.AsReadOnly(),
                Warnings = staged.Warnings.AsReadOnly(),
                Checklist = adapterChecklist.AsReadOnly()
            });
        }

        IReadOnlyList<RestoreTargetLockInfo> detectedLocks = [];
        if (_restoreTarget is not null)
        {
            var lockTargetPaths = CollectTargetFilePaths(executableOps);
            if (lockTargetPaths.Count > 0)
            {
                detectedLocks = _restoreTarget.InspectLocks(lockTargetPaths);
            }
        }

        return new RestorePlan
        {
            SourceSnapshotId = bundle.Snapshot.SnapshotId,
            PreseedMissing = request.PreseedMissing,
            SkipElevated = request.SkipElevated,
            CloseApps = request.CloseApps,
            Adapters = plannedAdapters.AsReadOnly(),
            Operations = executableOps.AsReadOnly(),
            FileWrites = allFileWrites.AsReadOnly(),
            RegistryOperations = allRegistryOps.AsReadOnly(),
            SqliteUpserts = allSqliteUpserts.AsReadOnly(),
            VolumePlan = volumePlan,
            EffectiveVolumeRoots = effectiveVolumeRoots,
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            ElevatedAdapterIds = elevatedAdapterIds.AsReadOnly(),
            CompatibilityIssues = compatibilityIssues.AsReadOnly(),
            DetectedLocks = detectedLocks,
            SourceBlobSha256s = sourceBlobShas.AsReadOnly(),
            ValidationErrors = validationErrors.AsReadOnly(),
            MissingReferencedPaths = missingPaths.AsReadOnly(),
            RecommendedCommands = recommendedCommands.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
        };
    }

    private async Task<AdapterStageAggregate> StageAdapterAsync(
        AdapterManifest manifest,
        IReadOnlyList<SnapshotEntryRecord> adapterEntries,
        ICaptureSource targetSource,
        IReadOnlyDictionary<string, string> volumeRoots,
        CancellationToken ct)
    {
        var aggregate = new AdapterStageAggregate();
        var seenLocalShas = new HashSet<string>(StringComparer.Ordinal);
        var entriesByItem = new Dictionary<string, List<SnapshotEntryRecord>>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in adapterEntries)
        {
            if (!entriesByItem.TryGetValue(entry.ItemId, out var list))
            {
                list = [];
                entriesByItem[entry.ItemId] = list;
            }

            list.Add(entry);
        }

        foreach (var item in manifest.Items)
        {
            ct.ThrowIfCancellationRequested();

            if (!entriesByItem.TryGetValue(item.Id, out var itemEntries) || itemEntries.Count == 0)
            {
                continue;
            }

            var payloads = new List<CapturedPayload>(itemEntries.Count);
            foreach (var entry in itemEntries)
            {
                ct.ThrowIfCancellationRequested();
                if (seenLocalShas.Add(entry.RawSha256))
                {
                    aggregate.SourceBlobShas.Add(entry.RawSha256);
                }

                byte[] contentBytes;
                try
                {
                    contentBytes = await _blobStore.GetAsync(entry.RawSha256, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException)
                {
                    EngineSupport.AddUniqueStrings(
                        aggregate.ValidationErrors,
                        [$"Blob integrity check failed for '{manifest.Id}' item '{item.Id}' ('{entry.LogicalPath}'): {ex.Message}"],
                        StringComparer.Ordinal);
                    continue;
                }

                payloads.Add(new CapturedPayload(
                    entry.ItemId,
                    entry.LogicalPath,
                    entry.EntryKind,
                    contentBytes,
                    InferSemanticFormat(item, entry),
                    entry.ContainsSecretsScrubbed,
                    entry.ModifiedUtc));
            }

            if (payloads.Count == 0)
            {
                continue;
            }

            RestoreStageResult stageResult;
            try
            {
                stageResult = await ExecuteItemStageAsync(manifest, item, payloads, targetSource, volumeRoots, ct)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or XmlException)
            {
                EngineSupport.AddUniqueStrings(
                    aggregate.ValidationErrors,
                    [$"Failed to stage '{manifest.Id}' item '{item.Id}': {ex.Message}"],
                    StringComparer.Ordinal);
                continue;
            }

            foreach (var fw in stageResult.FileWrites)
            {
                aggregate.FileWrites.Add(fw);
                aggregate.Operations.Add(new PlannedRestoreOperation
                {
                    AdapterId = manifest.Id,
                    ItemId = item.Id,
                    LogicalPath = fw.SourceLogicalPath,
                    Kind = PlannedOperationKind.FileWrite,
                    FileWrite = fw
                });
            }

            foreach (var reg in stageResult.RegistryOperations)
            {
                aggregate.RegistryOperations.Add(reg);
                aggregate.Operations.Add(new PlannedRestoreOperation
                {
                    AdapterId = manifest.Id,
                    ItemId = item.Id,
                    LogicalPath = EngineSupport.FormatRegistryLogicalPath(reg.Root, reg.SubKeyPath),
                    Kind = PlannedOperationKind.RegistryApply,
                    RegistryOperation = reg
                });
            }

            foreach (var sql in stageResult.SqliteUpserts)
            {
                aggregate.SqliteUpserts.Add(sql);
                aggregate.Operations.Add(new PlannedRestoreOperation
                {
                    AdapterId = manifest.Id,
                    ItemId = item.Id,
                    LogicalPath = sql.DatabasePath,
                    Kind = PlannedOperationKind.SqliteUpsert,
                    SqliteUpsert = sql
                });
            }

            EngineSupport.AddUniqueStrings(aggregate.UnresolvedVolumes, stageResult.UnresolvedVolumeAliases, StringComparer.OrdinalIgnoreCase);
            EngineSupport.AddUniqueStrings(aggregate.MissingPaths, stageResult.MissingReferencedPaths, StringComparer.OrdinalIgnoreCase);
            EngineSupport.AddUniqueStrings(aggregate.RecommendedCommands, stageResult.RecommendedCommands, StringComparer.Ordinal);
            EngineSupport.AddUniqueStrings(aggregate.Warnings, stageResult.Warnings, StringComparer.Ordinal);
            EngineSupport.AddUniqueStrings(aggregate.Checklist, stageResult.Checklist, StringComparer.Ordinal);
        }

        return aggregate;
    }

    private Task<RestoreStageResult> ExecuteItemStageAsync(
        AdapterManifest manifest,
        AdapterItem item,
        IReadOnlyList<CapturedPayload> payloads,
        ICaptureSource targetSource,
        IReadOnlyDictionary<string, string> volumeRoots,
        CancellationToken ct)
    {
        if (item.Type == PrimitiveType.CustomHook)
        {
            if (string.IsNullOrWhiteSpace(item.HookId) || !_hooks.TryGetValue(item.HookId, out var hook))
            {
                return Task.FromResult(new RestoreStageResult
                {
                    Warnings = [$"Custom hook '{item.HookId}' is not registered for adapter '{manifest.Id}' item '{item.Id}'."]
                });
            }

            return hook.StageRestoreAsync(manifest, item, payloads, targetSource, volumeRoots, ct);
        }

        if (!_primitives.TryGetValue(item.Type, out var primitive))
        {
            return Task.FromResult(new RestoreStageResult
            {
                Warnings = [$"Primitive type '{item.Type}' is not registered for adapter '{manifest.Id}' item '{item.Id}'."]
            });
        }

        return primitive.StageRestoreAsync(manifest, item, payloads, targetSource, volumeRoots, ct);
    }

    private static IReadOnlyDictionary<string, string> BuildEffectiveVolumeRoots(
        IReadOnlyDictionary<string, string> resolvedRoots,
        IReadOnlyDictionary<string, string>? overrides)
    {
        var merged = new Dictionary<string, string>(resolvedRoots, StringComparer.OrdinalIgnoreCase);
        if (overrides is not null)
        {
            foreach (var (alias, rawPath) in overrides)
            {
                if (!string.IsNullOrWhiteSpace(alias) && !string.IsNullOrWhiteSpace(rawPath) && !merged.ContainsKey(alias))
                {
                    merged[alias.Trim()] = NormalizeOverrideRoot(rawPath);
                }
            }
        }

        return merged.AsReadOnly();
    }

    private static string NormalizeOverrideRoot(string rawRoot)
    {
        var trimmed = rawRoot.Trim();
        if (PathTokenConventions.TryExtractDriveLetter(trimmed, out var letter))
        {
            return PathTokenConventions.FormatDriveRoot(letter);
        }

        return PathTokenConventions.NormalizeWindowsRoot(trimmed);
    }

    private static Dictionary<string, List<SnapshotEntryRecord>> GroupEntriesByAdapter(
        IReadOnlyList<SnapshotEntryRecord> entries)
    {
        var grouped = new Dictionary<string, List<SnapshotEntryRecord>>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in entries)
        {
            if (!grouped.TryGetValue(entry.AdapterId, out var list))
            {
                list = [];
                grouped[entry.AdapterId] = list;
            }

            list.Add(entry);
        }

        return grouped;
    }

    private static SemanticFormat InferSemanticFormat(AdapterItem item, SnapshotEntryRecord entry)
    {
        if (entry.EntryKind == EntryKind.Registry)
        {
            return SemanticFormat.Registry;
        }

        return item.Type switch
        {
            PrimitiveType.SqliteKv => SemanticFormat.SqliteKv,
            PrimitiveType.JsonSubset => SemanticFormat.Json,
            PrimitiveType.IniSection => SemanticFormat.Ini,
            PrimitiveType.XmlXPath => SemanticFormat.Xml,
            _ => PrimitiveSupport.InferSemanticFormatFromPath(entry.LogicalPath)
        };
    }

    private static List<CompatibilityIssue> EvaluateCompatibilityRules(
        AdapterManifest manifest,
        ChannelResolutionResult resolution,
        ICaptureSource targetSource)
    {
        var issues = new List<CompatibilityIssue>();
        if (manifest.CompatibilityRules.Count == 0)
        {
            return issues;
        }

        var machine = targetSource.GetMachineMetadata();
        foreach (var rule in manifest.CompatibilityRules)
        {
            var normalizedKind = rule.Kind.Trim().ToLowerInvariant();
            switch (normalizedKind)
            {
                case "min-app-version":
                case "min_app_version":
                    if (!string.IsNullOrWhiteSpace(resolution.DetectedVersion) &&
                        TryParseComparableVersion(resolution.DetectedVersion, out var detectedVer) &&
                        TryParseComparableVersion(rule.Value, out var minVer) &&
                        detectedVer < minVer)
                    {
                        var message = rule.Message ??
                            $"Adapter '{manifest.Id}' detected version '{resolution.DetectedVersion}' is lower than minimum supported version '{rule.Value}'.";
                        issues.Add(new CompatibilityIssue(manifest.Id, rule.Kind, rule.Value, rule.Severity, message));
                    }

                    break;

                case "max-app-version":
                case "max_app_version":
                    if (!string.IsNullOrWhiteSpace(resolution.DetectedVersion) &&
                        TryParseComparableVersion(resolution.DetectedVersion, out var actualVer) &&
                        TryParseComparableVersion(rule.Value, out var maxVer) &&
                        actualVer > maxVer)
                    {
                        var message = rule.Message ??
                            $"Adapter '{manifest.Id}' detected version '{resolution.DetectedVersion}' exceeds maximum supported version '{rule.Value}'.";
                        issues.Add(new CompatibilityIssue(manifest.Id, rule.Kind, rule.Value, rule.Severity, message));
                    }

                    break;

                case "min-windows-build":
                case "min_windows_build":
                    if (int.TryParse(rule.Value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var minBuild) &&
                        TryExtractWindowsBuild(machine.WindowsVersion, out var targetBuild) &&
                        targetBuild < minBuild)
                    {
                        var message = rule.Message ??
                            $"Target Windows build '{machine.WindowsVersion}' is below minimum required build '{minBuild}' for adapter '{manifest.Id}'.";
                        issues.Add(new CompatibilityIssue(manifest.Id, rule.Kind, rule.Value, rule.Severity, message));
                    }

                    break;
            }
        }

        return issues;
    }

    private static bool TryParseComparableVersion(string rawVersion, out Version version)
    {
        var match = LeadingNumericVersionRegex().Match(rawVersion.Trim());
        if (!match.Success)
        {
            version = new Version(0, 0);
            return false;
        }

        var core = match.Groups["ver"].Value;
        if (!core.Contains('.', StringComparison.Ordinal))
        {
            core += ".0";
        }

        return Version.TryParse(core, out version!);
    }

    private static bool TryExtractWindowsBuild(string windowsVersion, out int buildNumber)
    {
        var parts = windowsVersion.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length >= 3 &&
            int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out buildNumber))
        {
            return true;
        }

        buildNumber = 0;
        return false;
    }

    internal static IReadOnlyList<string> CollectTargetFilePaths(IEnumerable<PlannedRestoreOperation> operations)
    {
        var paths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var op in operations)
        {
            var candidate = op.Kind switch
            {
                PlannedOperationKind.FileWrite => op.FileWrite?.TargetPath,
                PlannedOperationKind.SqliteUpsert => op.SqliteUpsert?.DatabasePath,
                _ => null
            };

            if (!string.IsNullOrWhiteSpace(candidate) && seen.Add(candidate))
            {
                paths.Add(candidate);
            }
        }

        return paths.AsReadOnly();
    }

    private static bool ManifestOrEntriesTargetHklm(
        AdapterManifest manifest,
        IReadOnlyList<SnapshotEntryRecord> entries)
    {
        foreach (var item in manifest.Items)
        {
            if (item.Type == PrimitiveType.RegistrySubtree)
            {
                var rawKey = item.RegistryKey ?? item.Path;
                if (!string.IsNullOrWhiteSpace(rawKey) &&
                    RegistrySubtreePrimitive.TryParseRegistryTarget(rawKey, out var root, out _) &&
                    root == RegistryRoot.Hklm)
                {
                    return true;
                }
            }
        }

        foreach (var entry in entries)
        {
            if (entry.EntryKind == EntryKind.Registry &&
                RegistrySubtreePrimitive.TryParseRegistryTarget(entry.LogicalPath, out var root, out _) &&
                root == RegistryRoot.Hklm)
            {
                return true;
            }
        }

        return false;
    }

    private static PlannedAdapterRestore CreateSkippedElevatedAdapter(
        AdapterManifest manifest,
        SnapshotAdapterRecord snapAdapter,
        string targetChannel,
        ChannelResolutionResult resolution,
        string skipElevatedMessage) =>
        new()
        {
            AdapterId = manifest.Id,
            AdapterName = manifest.Name,
            Status = PlannedAdapterStatus.SkippedElevated,
            SourceChannel = snapAdapter.Channel,
            TargetChannel = targetChannel,
            RequiresElevation = true,
            IsPreseeded = resolution.IsPreseeded,
            WingetId = resolution.WingetId,
            MsixPackageFamily = resolution.MsixPackageFamily,
            Warnings = [skipElevatedMessage]
        };

    private sealed class AdapterStageAggregate
    {
        public List<StagedFileWrite> FileWrites { get; } = [];
        public List<RegistryRestoreOperation> RegistryOperations { get; } = [];
        public List<SqliteUpsertBatch> SqliteUpserts { get; } = [];
        public List<PlannedRestoreOperation> Operations { get; } = [];
        public List<string> SourceBlobShas { get; } = [];
        public List<string> ValidationErrors { get; } = [];
        public List<string> UnresolvedVolumes { get; } = [];
        public List<string> MissingPaths { get; } = [];
        public List<string> RecommendedCommands { get; } = [];
        public List<string> Warnings { get; } = [];
        public List<string> Checklist { get; } = [];
    }
}

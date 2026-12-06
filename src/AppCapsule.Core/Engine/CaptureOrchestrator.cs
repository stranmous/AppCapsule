using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Drives channel resolution, primitive/hook execution, secret scrubbing, canonical normalization,
/// CAS blob deduplication, and SQLite snapshot persistence.
/// </summary>
public sealed class CaptureOrchestrator
{
    private readonly VaultRepository _repository;
    private readonly BlobStore _blobStore;
    private readonly IReadOnlyDictionary<string, ICustomAdapterHook> _hooks;
    private readonly IReadOnlyDictionary<PrimitiveType, IAdapterPrimitive> _primitives;
    private readonly IVaultBlobProtector? _blobProtector;
    private readonly ChannelResolver _channelResolver = new();
    private readonly SemanticNormalizer _normalizer = new();

    public CaptureOrchestrator(
        VaultRepository repository,
        BlobStore blobStore,
        IReadOnlyDictionary<string, ICustomAdapterHook>? hooks = null,
        IReadOnlyDictionary<PrimitiveType, IAdapterPrimitive>? primitives = null,
        IVaultBlobProtector? blobProtector = null)
    {
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(blobStore);

        _repository = repository;
        _blobStore = blobStore;
        _hooks = hooks ?? new Dictionary<string, ICustomAdapterHook>(StringComparer.Ordinal);
        _primitives = EngineSupport.BuildPrimitiveMap(primitives);
        _blobProtector = blobProtector;
    }

    /// <summary>
    /// Probes <paramref name="source"/> for every adapter's active installation channel without mutating the vault.
    /// </summary>
    public IReadOnlyList<AdapterScanResult> Scan(
        ICaptureSource source,
        IReadOnlyList<AdapterManifest> adapters)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(adapters);

        var results = new List<AdapterScanResult>(adapters.Count);
        foreach (var manifest in adapters)
        {
            ArgumentNullException.ThrowIfNull(manifest);
            if (manifest.SupportLevel == SupportLevel.RescueOnly && source.SourceKind != SourceKind.OfflineDrive)
            {
                continue;
            }

            var resolution = _channelResolver.ResolveForCapture(manifest, source);
            var channel = resolution.Status == ChannelResolutionStatus.NoChannelsDefined
                ? "system"
                : resolution.ChannelName;

            var requiresElevation = manifest.RequiresElevation ||
                                    manifest.Items.Any(EngineSupport.ItemTargetsHklmRegistry);

            results.Add(new AdapterScanResult(
                manifest.Id,
                manifest.Name,
                manifest.Category,
                manifest.SupportLevel,
                resolution.Status,
                channel,
                resolution.ChannelRoot,
                resolution.DetectedVersion,
                resolution.WingetId,
                requiresElevation));
        }

        return results.AsReadOnly();
    }

    /// <summary>
    /// Captures all selected adapters from <paramref name="request"/> into the CAS vault and returns the saved bundle.
    /// </summary>
    public async Task<SnapshotBundle> CaptureAsync(
        CaptureRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Source);
        ArgumentNullException.ThrowIfNull(request.Adapters);
        ct.ThrowIfCancellationRequested();

        await _repository.InitializeAsync(ct).ConfigureAwait(false);

        var machine = request.Source.GetMachineMetadata();
        await _repository.UpsertMachineAsync(machine, ct).ConfigureAwait(false);

        var now = DateTimeOffset.UtcNow;
        var snapshotId = EngineSupport.GenerateSortableId();
        var evaluation = await EvaluateAdaptersCoreAsync(request, snapshotId, machine, persistBlobs: true, ct)
            .ConfigureAwait(false);

        var snapshotRecord = new SnapshotRecord
        {
            SnapshotId = snapshotId,
            ProfileId = request.ProfileId,
            MachineId = machine.MachineId,
            Kind = request.Kind,
            Label = request.Label ?? string.Empty,
            Pinned = request.Pin,
            ParentSnapshotId = request.ParentSnapshotId,
            SourceRoot = request.SourceRoot,
            CreatedUtc = now,
            TotalRawBytes = evaluation.TotalRawBytes,
            TotalStoredBytes = evaluation.TotalStoredBytes
        };

        await _repository.SaveSnapshotAsync(
            snapshotRecord,
            evaluation.Adapters,
            evaluation.SnapshotEntries,
            evaluation.Volumes,
            evaluation.Blobs,
            ct).ConfigureAwait(false);

        return new SnapshotBundle
        {
            Snapshot = snapshotRecord,
            Machine = machine,
            Adapters = evaluation.Adapters,
            Entries = evaluation.SnapshotEntries,
            Volumes = evaluation.Volumes
        };
    }

    /// <summary>
    /// Evaluates selected adapters from <paramref name="request"/> in memory using the exact capture, secret-scrubbing,
    /// and canonical normalization rules without creating or mutating vault tables or writing CAS blobs.
    /// </summary>
    public async Task<LiveCapturePreview> EvaluateLiveAsync(
        CaptureRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Source);
        ArgumentNullException.ThrowIfNull(request.Adapters);
        ct.ThrowIfCancellationRequested();

        var machine = request.Source.GetMachineMetadata();
        var evaluation = await EvaluateAdaptersCoreAsync(
            request,
            snapshotId: string.Empty,
            machine,
            persistBlobs: false,
            ct).ConfigureAwait(false);

        return new LiveCapturePreview
        {
            Machine = evaluation.Machine,
            Adapters = evaluation.Adapters,
            Entries = evaluation.LiveEntries,
            ReferencedVolumes = evaluation.Volumes
        };
    }

    private async Task<EvaluatedCaptureResult> EvaluateAdaptersCoreAsync(
        CaptureRequest request,
        string snapshotId,
        MachineRecord machine,
        bool persistBlobs,
        CancellationToken ct)
    {
        if (request.IncludePrivateKeys && persistBlobs && _blobProtector is null)
        {
            throw new InvalidOperationException(
                "Capturing with --include-private-keys requires a configured IVaultBlobProtector (Windows DPAPI CurrentUser).");
        }

        var tokenization = new TokenizationContext(
            PrimitiveSupport.GetKnownFoldersMap(request.Source),
            request.Source.GetFixedVolumes());

        var filterSet = EngineSupport.BuildFilterSet(request.AdapterFilter);

        var adapterRecords = new List<SnapshotAdapterRecord>();
        var entryRecords = new List<SnapshotEntryRecord>();
        var liveEntries = new List<LiveCapturedEntry>();
        var blobsBySha = new Dictionary<string, BlobRecord>(StringComparer.Ordinal);
        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long totalRawBytes = 0;

        foreach (var manifest in request.Adapters)
        {
            ArgumentNullException.ThrowIfNull(manifest);
            ct.ThrowIfCancellationRequested();

            if (filterSet is not null && !filterSet.Contains(manifest.Id))
            {
                continue;
            }

            if (manifest.SupportLevel == SupportLevel.RescueOnly && request.Source.SourceKind != SourceKind.OfflineDrive)
            {
                continue;
            }

            var resolution = _channelResolver.ResolveForCapture(manifest, request.Source);
            var adapterVersion = manifest.Version ?? $"{manifest.SchemaVersion}.0.0";

            if (resolution.Status == ChannelResolutionStatus.SkippedNotInstalled)
            {
                adapterRecords.Add(new SnapshotAdapterRecord
                {
                    SnapshotId = snapshotId,
                    AdapterId = manifest.Id,
                    AdapterVersion = adapterVersion,
                    Channel = "none",
                    AppVersion = null,
                    Status = AdapterCaptureStatus.SkippedNotInstalled,
                    Warnings = [],
                    Checklist = []
                });
                continue;
            }

            var channel = resolution.Status == ChannelResolutionStatus.NoChannelsDefined
                ? "system"
                : (resolution.ChannelName ?? "system");

            var adapterOutcome = await CaptureSingleAdapterAsync(
                snapshotId,
                manifest,
                channel,
                adapterVersion,
                resolution.DetectedVersion,
                request.Source,
                tokenization,
                request.IncludePrivateKeys,
                persistBlobs,
                blobsBySha,
                entryRecords,
                liveEntries,
                referencedVolumes,
                seenVolumeKeys,
                ct).ConfigureAwait(false);

            adapterRecords.Add(adapterOutcome.AdapterRecord);
            totalRawBytes += adapterOutcome.RawBytes;
        }

        long totalStoredBytes = 0;
        foreach (var blob in blobsBySha.Values)
        {
            totalStoredBytes += blob.CompressedSizeBytes;
        }

        return new EvaluatedCaptureResult(
            machine,
            adapterRecords.AsReadOnly(),
            entryRecords.AsReadOnly(),
            liveEntries.AsReadOnly(),
            referencedVolumes.AsReadOnly(),
            blobsBySha.Values.ToList().AsReadOnly(),
            totalRawBytes,
            totalStoredBytes);
    }

    private async Task<(SnapshotAdapterRecord AdapterRecord, long RawBytes)> CaptureSingleAdapterAsync(
        string snapshotId,
        AdapterManifest manifest,
        string channel,
        string adapterVersion,
        string? appVersion,
        ICaptureSource source,
        TokenizationContext tokenization,
        bool includePrivateKeys,
        bool persistBlobs,
        Dictionary<string, BlobRecord> blobsBySha,
        List<SnapshotEntryRecord> entryRecords,
        List<LiveCapturedEntry> liveEntries,
        List<VolumeAliasRecord> referencedVolumes,
        HashSet<string> seenVolumeKeys,
        CancellationToken ct)
    {
        var warnings = new List<string>();
        var checklist = new List<string>();
        var isPartial = false;
        var anyPayload = false;
        var anyOffline = false;
        var anyItemFailed = false;
        long adapterRawBytes = 0;

        foreach (var item in manifest.Items)
        {
            ct.ThrowIfCancellationRequested();

            PrimitiveCaptureResult itemResult;
            try
            {
                itemResult = await ExecuteItemCaptureAsync(manifest, item, source, tokenization, includePrivateKeys, ct)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or XmlException or ArgumentException or NotSupportedException or SqliteException)
            {
                anyItemFailed = true;
                isPartial = true;
                warnings.Add($"Adapter '{manifest.Id}' item '{item.Id}' failed: {ex.Message}");
                continue;
            }

            EngineSupport.AddUniqueStrings(warnings, itemResult.Warnings, StringComparer.Ordinal);
            EngineSupport.AddUniqueStrings(checklist, itemResult.Checklist, StringComparer.Ordinal);
            PrimitiveSupport.MergeVolumes(referencedVolumes, seenVolumeKeys, itemResult.ReferencedVolumes);

            if (itemResult.IsPartial)
            {
                isPartial = true;
            }

            if (itemResult.SkippedOffline)
            {
                anyOffline = true;
            }

            foreach (var rawPayload in itemResult.Payloads)
            {
                ct.ThrowIfCancellationRequested();
                anyPayload = true;
                var payload = rawPayload;

                if (source is OfflineDriveSource offlineSource &&
                    item.RewritePaths &&
                    !payload.RequiresDpapiProtection &&
                    PrimitiveSupport.TryDecodeStrictUtf8(payload.ContentBytes, out var offlineText))
                {
                    var tokenizedOffline = offlineSource.TokenizeOfflineText(offlineText);
                    if (!string.Equals(tokenizedOffline.TokenizedContent, offlineText, StringComparison.Ordinal))
                    {
                        payload = payload with { ContentBytes = Encoding.UTF8.GetBytes(tokenizedOffline.TokenizedContent) };
                    }
                }

                string rawSha256;
                string normalizedSha256;
                var rawSizeBytes = payload.ContentBytes.LongLength;

                if (payload.RequiresDpapiProtection)
                {
                    try
                    {
                        rawSha256 = Convert.ToHexStringLower(SHA256.HashData(payload.ContentBytes));
                        if (persistBlobs)
                        {
                            if (_blobProtector is null)
                            {
                                throw new InvalidOperationException(
                                    "Capturing DPAPI-protected private keys requires a configured IVaultBlobProtector.");
                            }

                            var existingMeta = await _repository.GetBlobMetadataAsync(rawSha256, ct).ConfigureAwait(false);
                            var existingIsProtected = existingMeta is { IsDpapiProtected: true };
                            var protectedBlob = await _blobStore.PutProtectedAsync(
                                payload.ContentBytes,
                                _blobProtector,
                                existingIsProtected,
                                ct).ConfigureAwait(false);
                            blobsBySha[protectedBlob.Sha256] = protectedBlob;
                            rawSha256 = protectedBlob.Sha256;
                        }

                        normalizedSha256 = rawSha256;
                    }
                    finally
                    {
                        if (persistBlobs)
                        {
                            CryptographicOperations.ZeroMemory(payload.ContentBytes);
                        }
                    }
                }
                else
                {
                    if (persistBlobs)
                    {
                        var blob = await _blobStore.PutAsync(payload.ContentBytes, isDpapiProtected: false, ct)
                            .ConfigureAwait(false);
                        blobsBySha.TryAdd(blob.Sha256, blob);
                        rawSha256 = blob.Sha256;
                    }
                    else
                    {
                        rawSha256 = Convert.ToHexStringLower(SHA256.HashData(payload.ContentBytes));
                    }

                    normalizedSha256 = ComputeNormalizedHash(
                        payload,
                        item,
                        rawSha256,
                        manifest.Id,
                        warnings);
                }

                if (persistBlobs)
                {
                    entryRecords.Add(new SnapshotEntryRecord
                    {
                        SnapshotId = snapshotId,
                        AdapterId = manifest.Id,
                        ItemId = payload.ItemId,
                        LogicalPath = payload.LogicalPath,
                        EntryKind = payload.EntryKind,
                        RawSha256 = rawSha256,
                        NormalizedSha256 = normalizedSha256,
                        RawSizeBytes = rawSizeBytes,
                        ContainsSecretsScrubbed = payload.ContainsSecretsScrubbed,
                        ModifiedUtc = payload.ModifiedUtc
                    });
                }
                else
                {
                    liveEntries.Add(new LiveCapturedEntry
                    {
                        AdapterId = manifest.Id,
                        ItemId = payload.ItemId,
                        LogicalPath = payload.LogicalPath,
                        EntryKind = payload.EntryKind,
                        SemanticFormat = payload.SemanticFormat,
                        RawSha256 = rawSha256,
                        NormalizedSha256 = normalizedSha256,
                        RawSizeBytes = rawSizeBytes,
                        ContainsSecretsScrubbed = payload.ContainsSecretsScrubbed,
                        ContentBytes = payload.ContentBytes
                    });
                }

                adapterRawBytes += rawSizeBytes;
            }
        }

        AdapterCaptureStatus status;
        if (anyItemFailed && !anyPayload)
        {
            status = AdapterCaptureStatus.Failed;
        }
        else if (anyOffline && !anyPayload && !anyItemFailed)
        {
            status = AdapterCaptureStatus.SkippedOffline;
        }
        else if (isPartial || anyOffline || anyItemFailed)
        {
            status = AdapterCaptureStatus.Partial;
        }
        else
        {
            status = AdapterCaptureStatus.Captured;
        }

        if (status is AdapterCaptureStatus.Captured or AdapterCaptureStatus.Partial)
        {
            EngineSupport.AddUniqueStrings(checklist, manifest.PostRestoreNotes, StringComparer.Ordinal);
        }

        var adapterRecord = new SnapshotAdapterRecord
        {
            SnapshotId = snapshotId,
            AdapterId = manifest.Id,
            AdapterVersion = adapterVersion,
            Channel = channel,
            AppVersion = appVersion,
            Status = status,
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
        };

        return (adapterRecord, adapterRawBytes);
    }

    private sealed record EvaluatedCaptureResult(
        MachineRecord Machine,
        IReadOnlyList<SnapshotAdapterRecord> Adapters,
        IReadOnlyList<SnapshotEntryRecord> SnapshotEntries,
        IReadOnlyList<LiveCapturedEntry> LiveEntries,
        IReadOnlyList<VolumeAliasRecord> Volumes,
        IReadOnlyList<BlobRecord> Blobs,
        long TotalRawBytes,
        long TotalStoredBytes);

    private Task<PrimitiveCaptureResult> ExecuteItemCaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        bool includePrivateKeys,
        CancellationToken ct)
    {
        if (item.Type == PrimitiveType.CustomHook)
        {
            if (string.IsNullOrWhiteSpace(item.HookId) || !_hooks.TryGetValue(item.HookId, out var hook))
            {
                return Task.FromResult(new PrimitiveCaptureResult
                {
                    IsPartial = true,
                    Warnings = [$"Custom hook '{item.HookId}' is not registered for adapter '{manifest.Id}' item '{item.Id}'."]
                });
            }

            if (hook is IPrivateKeyAwareCustomHook privateKeyHook)
            {
                return privateKeyHook.CaptureAsync(manifest, item, source, tokenization, includePrivateKeys, ct);
            }

            return hook.CaptureAsync(manifest, item, source, tokenization, ct);
        }

        if (!_primitives.TryGetValue(item.Type, out var primitive))
        {
            return Task.FromResult(new PrimitiveCaptureResult
            {
                IsPartial = true,
                Warnings = [$"Primitive type '{item.Type}' is not registered for adapter '{manifest.Id}' item '{item.Id}'."]
            });
        }

        return primitive.CaptureAsync(manifest, item, source, tokenization, ct);
    }

    private string ComputeNormalizedHash(
        CapturedPayload payload,
        AdapterItem item,
        string rawSha256,
        string adapterId,
        List<string> warnings)
    {
        if (payload.ContentBytes.Length == 0)
        {
            return rawSha256;
        }

        if (!PrimitiveSupport.TryDecodeStrictUtf8(payload.ContentBytes, out var utf8Text))
        {
            return rawSha256;
        }

        var options = new SemanticNormalizationOptions(
            item.ExcludeKeys,
            item.ExcludeSections,
            item.ExcludeValues,
            item.IncludeValues);

        try
        {
            return _normalizer.ComputeNormalizedSha256(utf8Text, payload.SemanticFormat, options);
        }
        catch (Exception ex) when (ex is JsonException or XmlException or InvalidDataException)
        {
            warnings.Add(
                $"Fallback plain-text normalization used for '{adapterId}' item '{payload.ItemId}' ('{payload.LogicalPath}'): {ex.Message}");
            return _normalizer.ComputeNormalizedSha256(utf8Text, SemanticFormat.PlainText, options);
        }
    }
}

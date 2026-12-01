using System.Security.Cryptography;
using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Captures and restores files matching include/exclude globs while enforcing the 50 MiB default file cap,
/// scanning for secrets/DPAPI blobs, and rewriting paths when configured.
/// </summary>
public sealed class FileGlobPrimitive : IAdapterPrimitive
{
    /// <summary>
    /// Default maximum per-file byte limit (50 MiB) unless <see cref="AdapterItem.AllowLargeAssets"/> is true.
    /// </summary>
    public const long MaxDefaultFileBytes = 52_428_800;

    private readonly ChannelResolver _channelResolver = new();
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.FileGlob;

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
                out var resolvedRoot,
                out var channelResolution))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var matchedFiles = PrimitiveSupport.EnumerateMatchedFiles(source, resolvedRoot, item.Include, item.Exclude);
        if (matchedFiles.Count == 0)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var payloads = new List<CapturedPayload>();
        var warnings = new List<string>();
        var checklist = new List<string>();
        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var isPartial = false;

        foreach (var filePath in matchedFiles)
        {
            ct.ThrowIfCancellationRequested();

            var logicalPath = PrimitiveSupport.BuildLogicalPath(
                manifest,
                channelResolution,
                filePath,
                tokenization,
                _pathTokenizer);

            if (!TryReadFileUnderCap(source, filePath, logicalPath, item.AllowLargeAssets, out var rawBytes, out var sizeWarning))
            {
                isPartial = true;
                if (!string.IsNullOrEmpty(sizeWarning))
                {
                    warnings.Add(sizeWarning);
                }

                continue;
            }

            var scanResult = _secretScanner.ScanBytes(rawBytes, logicalPath);
            if (scanResult.ContainsRawPrivateKey)
            {
                isPartial = true;
                var fingerprint = Convert.ToHexStringLower(SHA256.HashData(rawBytes));
                warnings.Add($"Excluded private key file '{logicalPath}' (SHA-256: {fingerprint}).");
                checklist.Add($"Manually restore private key '{logicalPath}' (SHA-256 fingerprint: {fingerprint}).");
                continue;
            }

            if (scanResult.WasModified &&
                string.Equals(scanResult.ScrubbedText, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
            {
                isPartial = true;
                warnings.Add($"Excluded binary DPAPI/safeStorage payload '{logicalPath}'.");
                PrimitiveSupport.AppendChecklistForSecrets(scanResult, logicalPath, checklist);
                continue;
            }

            byte[] outputBytes;
            if (scanResult.WasModified)
            {
                PrimitiveSupport.AppendChecklistForSecrets(scanResult, logicalPath, checklist);
                var processedText = scanResult.ScrubbedText;
                if (item.RewritePaths)
                {
                    var tokenized = _pathTokenizer.TokenizeText(processedText, tokenization);
                    processedText = tokenized.TokenizedContent;
                    PrimitiveSupport.MergeVolumes(referencedVolumes, seenVolumes, tokenized.ReferencedVolumes);
                }

                outputBytes = Encoding.UTF8.GetBytes(processedText);
            }
            else if (item.RewritePaths && PrimitiveSupport.TryDecodeStrictUtf8(rawBytes, out var utf8Text))
            {
                var tokenized = _pathTokenizer.TokenizeText(utf8Text, tokenization);
                PrimitiveSupport.MergeVolumes(referencedVolumes, seenVolumes, tokenized.ReferencedVolumes);
                outputBytes = Encoding.UTF8.GetBytes(tokenized.TokenizedContent);
            }
            else
            {
                outputBytes = rawBytes;
            }

            var semanticFormat = PrimitiveSupport.InferSemanticFormatFromPath(filePath);
            payloads.Add(new CapturedPayload(
                item.Id,
                logicalPath,
                EntryKind.File,
                outputBytes,
                semanticFormat,
                ContainsSecretsScrubbed: scanResult.WasModified));
        }

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = payloads.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes.AsReadOnly(),
            IsPartial = isPartial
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

            var outputBytes = payload.ContentBytes;
            if (PrimitiveSupport.TryDecodeStrictUtf8(payload.ContentBytes, out var text))
            {
                var processedText = item.RewritePaths
                    ? PrimitiveSupport.DetokenizeCapturedContentIfNeeded(
                        text,
                        rewritePaths: true,
                        targetSource,
                        _volumeRemapper,
                        volumeRoots,
                        unresolvedVolumes)
                    : text;

                outputBytes = PrimitiveSupport.StageTextPayload(
                    processedText,
                    payload.SemanticFormat,
                    targetPath,
                    targetSource,
                    item.EffectiveRestoreMode);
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

    private static bool TryReadFileUnderCap(
        ICaptureSource source,
        string filePath,
        string logicalPath,
        bool allowLargeAssets,
        out byte[] bytes,
        out string? warning)
    {
        using var stream = source.OpenRead(filePath);
        if (!allowLargeAssets && stream.CanSeek && stream.Length > MaxDefaultFileBytes)
        {
            bytes = [];
            warning =
                $"Skipped '{logicalPath}' ({stream.Length} bytes) because it exceeds the 50 MiB ({MaxDefaultFileBytes} bytes) limit and allowLargeAssets is false.";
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
            if (!allowLargeAssets && totalRead > MaxDefaultFileBytes)
            {
                bytes = [];
                warning =
                    $"Skipped '{logicalPath}' (exceeded {MaxDefaultFileBytes} bytes / 50 MiB limit and allowLargeAssets is false).";
                return false;
            }

            ms.Write(buffer, 0, read);
        }

        bytes = ms.ToArray();
        warning = null;
        return true;
    }
}

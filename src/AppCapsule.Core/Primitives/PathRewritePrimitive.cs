using System.Text;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Dedicated path-rewriting primitive that tokenizes file/drive references, registers volume aliases,
/// and validates referenced target asset existence during restore staging.
/// </summary>
public sealed partial class PathRewritePrimitive : IAdapterPrimitive
{
    [GeneratedRegex(
        @"\{\{(?:APPDATA|LOCALAPPDATA|USERPROFILE|PROGRAMDATA|PROGRAMFILES|PROGRAMFILESX86|WINDIR|VOLUME:[^}\r\n]+|FOREIGN_VOLUME:[^}\r\n]+)\}\}(?:[^""'\r\n<>|?*,\}\]]*)",
        RegexOptions.CultureInvariant)]
    private static partial Regex TokenizedPathReferenceRegex();

    private readonly ChannelResolver _channelResolver = new();
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.PathRewrite;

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
                out var channelResolution))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var matchedFiles = PrimitiveSupport.EnumerateMatchedFiles(source, resolvedPath, item.Include, item.Exclude);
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

            if (!PrimitiveSupport.TryReadFileUnderCap(
                    source,
                    filePath,
                    logicalPath,
                    item.AllowLargeAssets,
                    FileGlobPrimitive.MaxDefaultFileBytes,
                    out var rawBytes,
                    out var sizeWarning))
            {
                isPartial = true;
                if (!string.IsNullOrEmpty(sizeWarning))
                {
                    warnings.Add(sizeWarning);
                }

                continue;
            }

            if (!PrimitiveSupport.TryDecodeStrictUtf8(rawBytes, out var rawText))
            {
                isPartial = true;
                warnings.Add($"Skipped binary or non-UTF-8 file '{logicalPath}' during path-rewrite capture.");
                continue;
            }

            var format = PrimitiveSupport.InferSemanticFormatFromPath(filePath);
            var scanFormat = format switch
            {
                Diff.SemanticFormat.Json => SecretScanFormat.Json,
                Diff.SemanticFormat.Ini => SecretScanFormat.Ini,
                Diff.SemanticFormat.Xml => SecretScanFormat.Xml,
                Diff.SemanticFormat.Registry => SecretScanFormat.Registry,
                _ => SecretScanFormat.PlainText
            };

            var (processedText, containsSecrets, fileVolumes) = PrimitiveSupport.ProcessCapturedStructuredText(
                rawText,
                scanFormat,
                logicalPath,
                rewritePaths: true,
                _secretScanner,
                _pathTokenizer,
                tokenization,
                checklist);

            PrimitiveSupport.MergeVolumes(referencedVolumes, seenVolumes, fileVolumes);

            payloads.Add(new CapturedPayload(
                item.Id,
                logicalPath,
                EntryKind.File,
                Encoding.UTF8.GetBytes(processedText),
                format,
                ContainsSecretsScrubbed: containsSecrets));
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
        var missingPaths = new List<string>();
        var warnings = new List<string>();
        var targetFolders = PrimitiveSupport.GetKnownFoldersMap(targetSource);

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

            var tokenizedContent = Encoding.UTF8.GetString(payload.ContentBytes);
            PrimitiveSupport.CollectUnresolvedVolumeAliases(tokenizedContent, volumeRoots, unresolvedVolumes);

            var detokenized = _volumeRemapper.DetokenizeText(
                tokenizedContent,
                targetFolders,
                volumeRoots,
                PathRepresentation.AutoDetect);

            ValidateReferencedAssets(
                tokenizedContent,
                targetFolders,
                volumeRoots,
                targetSource,
                missingPaths,
                warnings);

            var outputBytes = PrimitiveSupport.StageTextPayload(
                detokenized,
                payload.SemanticFormat,
                targetPath,
                targetSource,
                item.EffectiveRestoreMode);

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
            MissingReferencedPaths = missingPaths.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        });
    }

    private void ValidateReferencedAssets(
        string tokenizedContent,
        IReadOnlyDictionary<KnownFolderToken, string> targetFolders,
        IReadOnlyDictionary<string, string> volumeRoots,
        ICaptureSource targetSource,
        List<string> missingPaths,
        List<string> warnings)
    {
        foreach (Match match in TokenizedPathReferenceRegex().Matches(tokenizedContent))
        {
            var tokenExpr = match.Value.TrimEnd();
            if (tokenExpr.Contains("{{VOLUME:", StringComparison.Ordinal) ||
                tokenExpr.Contains("{{FOREIGN_VOLUME:", StringComparison.Ordinal))
            {
                var unresolvedInExpr = new List<string>();
                PrimitiveSupport.CollectUnresolvedVolumeAliases(tokenExpr, volumeRoots, unresolvedInExpr);
                if (unresolvedInExpr.Count > 0)
                {
                    continue;
                }
            }

            var resolved = _volumeRemapper.DetokenizeText(
                tokenExpr,
                targetFolders,
                volumeRoots,
                PathRepresentation.WindowsBackslash);

            if (resolved.StartsWith("file:///", StringComparison.OrdinalIgnoreCase))
            {
                resolved = resolved["file:///".Length..];
            }

            resolved = PrimitiveSupport.NormalizeWindowsPath(resolved);

            // Check file-like referenced assets (has an extension or non-empty subpath under a volume/known folder).
            if (string.IsNullOrWhiteSpace(Path.GetExtension(resolved)))
            {
                continue;
            }

            if (!targetSource.FileExists(resolved) &&
                !missingPaths.Contains(resolved, StringComparer.OrdinalIgnoreCase))
            {
                missingPaths.Add(resolved);
                warnings.Add($"Referenced path '{resolved}' does not exist on target system.");
            }
        }
    }
}

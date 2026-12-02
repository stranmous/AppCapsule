using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Windows.Win32;
using Windows.Win32.Graphics.Gdi;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Captures per-user fonts in <c>%LOCALAPPDATA%\Microsoft\Windows\Fonts</c> and
/// <c>HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts</c>, stages non-elevated
/// file writes and registry entries, and exposes live <c>AddFontResourceEx</c> session registration.
/// </summary>
public sealed class WindowsFontsHook : ICustomAdapterHook
{
    private const string UserFontsSubKeyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts";
    private const string UserFontsLogicalPath = "HKCU/SOFTWARE/Microsoft/Windows NT/CurrentVersion/Fonts";

    private static readonly HashSet<string> FontExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ttf",
        ".otf",
        ".ttc",
        ".fon"
    };

    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public string HookId => "windows-fonts";

    /// <summary>
    /// Registers a user-scoped font file for the active Windows session via <c>AddFontResourceExW</c>
    /// without requiring elevation.
    /// </summary>
    public static int RegisterUserFont(string fontFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fontFilePath);
        if (!File.Exists(fontFilePath))
        {
            return 0;
        }

        return PInvoke.AddFontResourceEx(Path.GetFullPath(fontFilePath), (FONT_RESOURCE_CHARACTERISTICS)0);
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

        var payloads = new List<CapturedPayload>();
        var warnings = new List<string>();
        var checklist = new List<string>();
        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var isPartial = false;

        var localAppData = source.ResolveKnownFolder(KnownFolderToken.LocalAppData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var userFontsDir = Path.Combine(localAppData, "Microsoft", "Windows", "Fonts");
            foreach (var fontPath in source.EnumerateFiles(userFontsDir, "**/*"))
            {
                ct.ThrowIfCancellationRequested();

                var ext = Path.GetExtension(fontPath);
                if (!FontExtensions.Contains(ext))
                {
                    continue;
                }

                var logicalPath = _pathTokenizer.TokenizePath(fontPath, tokenization);
                if (!WindowsRegistryHelper.TryReadUnderCap(
                        source,
                        fontPath,
                        logicalPath,
                        item.AllowLargeAssets,
                        FileGlobPrimitive.MaxDefaultFileBytes,
                        out var bytes,
                        out var warning))
                {
                    isPartial = true;
                    if (!string.IsNullOrEmpty(warning))
                    {
                        warnings.Add(warning);
                    }

                    continue;
                }

                payloads.Add(new CapturedPayload(
                    item.Id,
                    logicalPath,
                    EntryKind.File,
                    bytes,
                    SemanticFormat.PlainText));
            }
        }

        var fontRegSnapshot = source.ReadRegistrySubtree(RegistryRoot.Hkcu, UserFontsSubKeyPath);
        if (fontRegSnapshot is not null &&
            fontRegSnapshot.Keys.TryGetValue(string.Empty, out var rootEntries) &&
            rootEntries.Count > 0)
        {
            var (scrubbed, containsSecrets) = WindowsRegistryHelper.ScrubRegistrySecrets(
                fontRegSnapshot,
                UserFontsLogicalPath,
                _secretScanner,
                checklist);

            var tokenized = WindowsRegistryHelper.TokenizeSnapshotPaths(
                scrubbed,
                _pathTokenizer,
                tokenization,
                referencedVolumes,
                seenVolumes);

            payloads.Add(new CapturedPayload(
                item.Id,
                UserFontsLogicalPath,
                EntryKind.Registry,
                WindowsRegistryHelper.SerializeSnapshotUtf8(tokenized),
                SemanticFormat.Registry,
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

        var fileWrites = new List<StagedFileWrite>();
        var registryOps = new List<RegistryRestoreOperation>();
        var unresolvedVolumes = new List<string>();
        var warnings = new List<string>();
        var checklist = new List<string>();
        var targetFolders = WindowsRegistryHelper.GetKnownFoldersMap(targetSource);

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            if (payload.EntryKind == EntryKind.File)
            {
                WindowsRegistryHelper.CollectUnresolvedVolumeAliases(payload.LogicalPath, volumeRoots, unresolvedVolumes);
                var targetPath = _volumeRemapper.DetokenizeText(
                    payload.LogicalPath,
                    targetFolders,
                    volumeRoots,
                    PathRepresentation.WindowsBackslash);

                if (string.IsNullOrWhiteSpace(targetPath))
                {
                    warnings.Add($"Could not resolve target font path for '{payload.LogicalPath}'.");
                    continue;
                }

                var normalizedTargetPath = targetPath.Replace('/', '\\');
                if (IsIdenticalTargetFile(targetSource, normalizedTargetPath, payload.ContentBytes))
                {
                    continue;
                }

                fileWrites.Add(new StagedFileWrite(
                    normalizedTargetPath,
                    payload.ContentBytes,
                    payload.LogicalPath,
                    item.EffectiveRestoreMode));

                static bool IsIdenticalTargetFile(ICaptureSource source, string path, byte[] expectedBytes)
                {
                    if (!source.FileExists(path))
                    {
                        return false;
                    }

                    try
                    {
                        using var existingStream = source.OpenRead(path);
                        var existingHash = System.Security.Cryptography.SHA256.HashData(existingStream);
                        var expectedHash = System.Security.Cryptography.SHA256.HashData(expectedBytes);
                        return existingHash.AsSpan().SequenceEqual(expectedHash);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        return false;
                    }
                }
            }
            else if (payload.EntryKind == EntryKind.Registry)
            {
                var snapshot = WindowsRegistryHelper.DeserializeSnapshot(payload.ContentBytes);
                if (snapshot is null)
                {
                    warnings.Add($"Failed to deserialize user fonts registry payload '{payload.LogicalPath}'.");
                    continue;
                }

                var detokenized = WindowsRegistryHelper.DetokenizeSnapshotPaths(
                    snapshot,
                    rewritePaths: true,
                    targetSource,
                    _volumeRemapper,
                    volumeRoots,
                    unresolvedVolumes);

                registryOps.Add(new RegistryRestoreOperation(
                    RegistryRoot.Hkcu,
                    UserFontsSubKeyPath,
                    detokenized,
                    RestoreMode.Merge));
            }
        }

        if (fileWrites.Count > 0)
        {
            checklist.Add($"Registered {fileWrites.Count} user font file(s) under %LOCALAPPDATA%\\Microsoft\\Windows\\Fonts (sign out/in or call AddFontResourceEx for running apps).");
        }

        return Task.FromResult(new RestoreStageResult
        {
            FileWrites = fileWrites.AsReadOnly(),
            RegistryOperations = registryOps.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
        });
    }
}

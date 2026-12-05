using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Captures Chromium <c>Bookmarks</c> and Firefox <c>places.sqlite</c>/<c>prefs.js</c> from an offline
/// dead drive (<c>rescue-browser-bookmarks</c>) for recovery only. Never overwrites live browser profiles.
/// </summary>
public sealed class BrowserBookmarksOfflineHook : ICustomAdapterHook
{
    private static readonly string[] ChromiumRelativeRoots =
    [
        "Google/Chrome/User Data",
        "Microsoft/Edge/User Data",
        "BraveSoftware/Brave-Browser/User Data",
        "Vivaldi/User Data"
    ];

    public string HookId => "browser-bookmarks-offline";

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

        if (source.SourceKind != SourceKind.OfflineDrive)
        {
            return Task.FromResult(new PrimitiveCaptureResult
            {
                Warnings = ["Skipped offline-only browser bookmarks hook on live source."]
            });
        }

        var payloads = new List<CapturedPayload>();
        var warnings = new List<string>();
        var checklist = new List<string>();

        var localAppData = source.ResolveKnownFolder(KnownFolderToken.LocalAppData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            foreach (var relBrowserRoot in ChromiumRelativeRoots)
            {
                ct.ThrowIfCancellationRequested();
                var fullBrowserRoot = Path.Combine(localAppData, relBrowserRoot.Replace('/', Path.DirectorySeparatorChar));
                var bookmarkFiles = source.EnumerateFiles(fullBrowserRoot, "**/Bookmarks")
                    .Where(static p => Path.GetFileName(p).Equals("Bookmarks", StringComparison.OrdinalIgnoreCase))
                    .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase);

                foreach (var fullPath in bookmarkFiles)
                {
                    ct.ThrowIfCancellationRequested();
                    var relFromLocal = Path.GetRelativePath(localAppData, fullPath).Replace('\\', '/');
                    var logicalPath = $"{{{{LOCALAPPDATA}}}}/{relFromLocal}";

                    if (!WindowsRegistryHelper.TryReadUnderCap(
                            source,
                            fullPath,
                            logicalPath,
                            item.AllowLargeAssets,
                            FileGlobPrimitive.MaxDefaultFileBytes,
                            out var rawBytes,
                            out var capWarn))
                    {
                        if (!string.IsNullOrEmpty(capWarn))
                        {
                            warnings.Add(capWarn);
                        }

                        continue;
                    }

                    payloads.Add(new CapturedPayload(
                        item.Id,
                        logicalPath,
                        EntryKind.File,
                        rawBytes,
                        SemanticFormat.Json));
                }
            }
        }

        var appData = source.ResolveKnownFolder(KnownFolderToken.AppData);
        if (!string.IsNullOrWhiteSpace(appData))
        {
            var firefoxProfilesRoot = Path.Combine(appData, "Mozilla", "Firefox", "Profiles");

            foreach (var sqlitePath in source.EnumerateFiles(firefoxProfilesRoot, "**/places.sqlite")
                         .Where(static p => Path.GetFileName(p).Equals("places.sqlite", StringComparison.OrdinalIgnoreCase))
                         .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase))
            {
                ct.ThrowIfCancellationRequested();
                var relFromAppData = Path.GetRelativePath(appData, sqlitePath).Replace('\\', '/');
                var logicalPath = $"{{{{APPDATA}}}}/{relFromAppData}";
                var sqliteBytes = source.ReadSqliteDatabaseBytes(sqlitePath);

                if (!item.AllowLargeAssets && sqliteBytes.LongLength > FileGlobPrimitive.MaxDefaultFileBytes)
                {
                    warnings.Add(
                        $"Skipped '{logicalPath}' ({sqliteBytes.LongLength} bytes) because it exceeds the {FileGlobPrimitive.MaxDefaultFileBytes} byte cap.");
                    continue;
                }

                payloads.Add(new CapturedPayload(
                    item.Id,
                    logicalPath,
                    EntryKind.File,
                    sqliteBytes,
                    SemanticFormat.PlainText));
            }

            foreach (var prefsPath in source.EnumerateFiles(firefoxProfilesRoot, "**/prefs.js")
                         .Where(static p => Path.GetFileName(p).Equals("prefs.js", StringComparison.OrdinalIgnoreCase))
                         .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase))
            {
                ct.ThrowIfCancellationRequested();
                var relFromAppData = Path.GetRelativePath(appData, prefsPath).Replace('\\', '/');
                var logicalPath = $"{{{{APPDATA}}}}/{relFromAppData}";

                if (!WindowsRegistryHelper.TryReadUnderCap(
                        source,
                        prefsPath,
                        logicalPath,
                        item.AllowLargeAssets,
                        FileGlobPrimitive.MaxDefaultFileBytes,
                        out var rawBytes,
                        out var capWarn))
                {
                    if (!string.IsNullOrEmpty(capWarn))
                    {
                        warnings.Add(capWarn);
                    }

                    continue;
                }

                payloads.Add(new CapturedPayload(
                    item.Id,
                    logicalPath,
                    EntryKind.File,
                    rawBytes,
                    SemanticFormat.PlainText));
            }
        }

        if (payloads.Count > 0)
        {
            foreach (var note in manifest.PostRestoreNotes)
            {
                if (!string.IsNullOrWhiteSpace(note) && !checklist.Contains(note, StringComparer.Ordinal))
                {
                    checklist.Add(note);
                }
            }
        }

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = payloads.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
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

        return Task.FromResult(new RestoreStageResult
        {
            Warnings = ["Browser bookmarks are rescue-only and never overwrite live browser profiles."],
            Checklist = manifest.PostRestoreNotes.ToList().AsReadOnly()
        });
    }
}

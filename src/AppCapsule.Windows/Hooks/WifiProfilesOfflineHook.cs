using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Captures offline Wi-Fi profile XML files from an unbootable drive (<c>rescue-wifi-profiles</c>)
/// for reference and <c>rescue-report</c> only. Never auto-imports profiles during <c>capsule restore</c>.
/// </summary>
public sealed class WifiProfilesOfflineHook : ICustomAdapterHook
{
    public string HookId => "wifi-profiles-offline";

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
                Warnings = ["Skipped offline-only Wi-Fi profiles hook on live source."]
            });
        }

        var programData = source.ResolveKnownFolder(KnownFolderToken.ProgramData);
        if (string.IsNullOrWhiteSpace(programData))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var interfacesDir = Path.Combine(programData, "Microsoft", "Wlansvc", "Profiles", "Interfaces");
        var files = source.EnumerateFiles(interfacesDir, "**/*.xml")
            .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (files.Count == 0)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var payloads = new List<CapturedPayload>(files.Count);
        var warnings = new List<string>();
        var checklist = new List<string>();

        foreach (var fullPath in files)
        {
            ct.ThrowIfCancellationRequested();

            var rel = Path.GetRelativePath(interfacesDir, fullPath).Replace('\\', '/');
            var logicalPath = $"{{{{PROGRAMDATA}}}}/Microsoft/Wlansvc/Profiles/Interfaces/{rel}";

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

            var xmlText = Encoding.UTF8.GetString(rawBytes);
            var isDpapiProtected = xmlText.Contains("<protected>true</protected>", StringComparison.OrdinalIgnoreCase);
            if (isDpapiProtected)
            {
                checklist.Add(
                    $"Re-enter DPAPI-protected Wi-Fi passphrase for profile '{rel}' (<protected>true</protected>) on the new Windows installation.");
            }
            else if (xmlText.Contains("<keyMaterial>", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"Wi-Fi profile '{rel}' contains non-DPAPI keyMaterial archived inside the rescue snapshot.");
            }

            payloads.Add(new CapturedPayload(
                item.Id,
                logicalPath,
                EntryKind.File,
                rawBytes,
                SemanticFormat.Xml,
                ContainsSecretsScrubbed: false));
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
            Warnings = ["Wi-Fi profiles are rescue-only and are never auto-imported via 'netsh wlan'."],
            Checklist = manifest.PostRestoreNotes.ToList().AsReadOnly()
        });
    }
}

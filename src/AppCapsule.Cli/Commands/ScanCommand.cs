using System.CommandLine;
using System.Diagnostics;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule scan [--profile &lt;name&gt;]</c>.
/// </summary>
internal static class ScanCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var profileOption = new Option<string?>("--profile")
        {
            Description = "Filter scan to adapters defined in a named workstation profile."
        };

        var command = new Command("scan", "Detect installed apps, active channels, support levels, and running locks.")
        {
            profileOption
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
                    var (_, profileAdapterIds) = await root.ResolveProfileAsync(
                        parseResult.GetValue(profileOption),
                        profileSpecified,
                        token).ConfigureAwait(false);

                    var selectedAdapters = profileAdapterIds is null
                        ? allAdapters
                        : allAdapters.Where(a => profileAdapterIds.Contains(a.Id)).ToList().AsReadOnly();

                    var scanResults = root.CaptureOrchestrator.Scan(root.CaptureSource, selectedAdapters);
                    var manifestsById = selectedAdapters.ToDictionary(static m => m.Id, StringComparer.OrdinalIgnoreCase);

                    var runningProcesses = InspectRunningProcesses(scanResults, manifestsById);
                    var lockProbePaths = CollectLockProbePaths(scanResults, manifestsById, root.CaptureSource);
                    var detectedLocks = lockProbePaths.Count > 0
                        ? root.RestoreTarget.InspectLocks(lockProbePaths)
                        : [];

                    ConsoleRenderers.RenderScanResults(root.Console, scanResults, runningProcesses, detectedLocks);
                    return ExitCodes.Success;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<string>> InspectRunningProcesses(
        IReadOnlyList<AdapterScanResult> scanResults,
        IReadOnlyDictionary<string, AdapterManifest> manifestsById)
    {
        var runningNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var processes = Process.GetProcesses();
        foreach (var proc in processes)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(proc.ProcessName))
                {
                    runningNames.Add(proc.ProcessName);
                }
            }
            catch
            {
                // Ignore transient process inspection failures.
            }
            finally
            {
                proc.Dispose();
            }
        }

        var result = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var scan in scanResults)
        {
            if (scan.Status is not (ChannelResolutionStatus.Detected or ChannelResolutionStatus.NoChannelsDefined) ||
                !manifestsById.TryGetValue(scan.AdapterId, out var manifest) ||
                manifest.ProcessesToClose.Count == 0)
            {
                continue;
            }

            var matched = new List<string>();
            foreach (var procName in manifest.ProcessesToClose)
            {
                var trimmed = procName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    ? procName[..^4]
                    : procName;
                if (runningNames.Contains(trimmed) || runningNames.Contains(procName))
                {
                    matched.Add(procName);
                }
            }

            if (matched.Count > 0)
            {
                result[scan.AdapterId] = matched.AsReadOnly();
            }
        }

        return result;
    }

    private static IReadOnlyList<string> CollectLockProbePaths(
        IReadOnlyList<AdapterScanResult> scanResults,
        IReadOnlyDictionary<string, AdapterManifest> manifestsById,
        ICaptureSource source)
    {
        var paths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var scan in scanResults)
        {
            if (scan.Status is not (ChannelResolutionStatus.Detected or ChannelResolutionStatus.NoChannelsDefined))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(scan.ChannelRoot) &&
                source.FileExists(scan.ChannelRoot) &&
                seen.Add(scan.ChannelRoot))
            {
                paths.Add(scan.ChannelRoot);
            }

            if (!manifestsById.TryGetValue(scan.AdapterId, out var manifest))
            {
                continue;
            }

            foreach (var item in manifest.Items)
            {
                if (string.IsNullOrWhiteSpace(item.Path) ||
                    item.Type == PrimitiveType.RegistrySubtree ||
                    item.Type == PrimitiveType.CliInventory ||
                    item.Type == PrimitiveType.CustomHook ||
                    item.Path.Contains('*', StringComparison.Ordinal) ||
                    item.Path.Contains('?', StringComparison.Ordinal))
                {
                    continue;
                }

                var expanded = ExpandSimpleVariables(item.Path, source, scan.ChannelRoot);
                if (!string.IsNullOrWhiteSpace(expanded) &&
                    source.FileExists(expanded) &&
                    seen.Add(expanded))
                {
                    paths.Add(expanded);
                }
            }
        }

        return paths;
    }

    private static string? ExpandSimpleVariables(string template, ICaptureSource source, string? channelRoot)
    {
        var result = template.Trim();
        if (!string.IsNullOrWhiteSpace(channelRoot))
        {
            var cleanRoot = channelRoot.Replace('/', '\\').TrimEnd('\\');
            result = result
                .Replace("%CHANNEL_ROOT%", cleanRoot, StringComparison.OrdinalIgnoreCase)
                .Replace("{{CHANNEL_ROOT}}", cleanRoot, StringComparison.OrdinalIgnoreCase);
        }

        var tokens = new (string Token, string? Value)[]
        {
            ("%APPDATA%", source.ResolveKnownFolder(KnownFolderToken.AppData)),
            ("{{APPDATA}}", source.ResolveKnownFolder(KnownFolderToken.AppData)),
            ("%LOCALAPPDATA%", source.ResolveKnownFolder(KnownFolderToken.LocalAppData)),
            ("{{LOCALAPPDATA}}", source.ResolveKnownFolder(KnownFolderToken.LocalAppData)),
            ("%USERPROFILE%", source.ResolveKnownFolder(KnownFolderToken.UserProfile)),
            ("{{USERPROFILE}}", source.ResolveKnownFolder(KnownFolderToken.UserProfile)),
            ("%PROGRAMDATA%", source.ResolveKnownFolder(KnownFolderToken.ProgramData)),
            ("{{PROGRAMDATA}}", source.ResolveKnownFolder(KnownFolderToken.ProgramData)),
            ("%PROGRAMFILES(X86)%", source.ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("%PROGRAMFILESX86%", source.ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("{{PROGRAMFILESX86}}", source.ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("%PROGRAMFILES%", source.ResolveKnownFolder(KnownFolderToken.ProgramFiles)),
            ("{{PROGRAMFILES}}", source.ResolveKnownFolder(KnownFolderToken.ProgramFiles)),
            ("%WINDIR%", source.ResolveKnownFolder(KnownFolderToken.Windows) ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)),
            ("{{WINDIR}}", source.ResolveKnownFolder(KnownFolderToken.Windows) ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)),
            ("%SYSTEMROOT%", source.ResolveKnownFolder(KnownFolderToken.Windows) ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows))
        };

        foreach (var (token, value) in tokens)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                result = result.Replace(token, value.Replace('/', '\\').TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
            }
        }

        result = result.Replace('/', '\\');
        return result.Contains('%', StringComparison.Ordinal) || result.Contains("{{", StringComparison.Ordinal)
            ? null
            : result;
    }
}

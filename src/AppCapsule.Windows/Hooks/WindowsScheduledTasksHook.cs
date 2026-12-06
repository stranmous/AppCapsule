using System.Text;
using System.Xml.Linq;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Exports user-authored (non-<c>\Microsoft\</c>) Windows Scheduled Tasks XML via <c>schtasks /query /xml ONE</c>,
/// scrubs secrets, and stages importable XML definitions with <c>schtasks /create</c> guidance on restore.
/// </summary>
public sealed class WindowsScheduledTasksHook : ICustomAdapterHook
{
    private const string LogicalPrefix = "tasks://";

    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public string HookId => "windows-scheduled-tasks";

    public async Task<PrimitiveCaptureResult> CaptureAsync(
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

        var cliResult = await source.RunCliAsync("schtasks", "/query /xml ONE", ct).ConfigureAwait(false);
        if (cliResult.SkippedOffline)
        {
            return new PrimitiveCaptureResult
            {
                SkippedOffline = true,
                Warnings = ["Skipped scheduled task capture during offline rescue."]
            };
        }

        if (cliResult.ExitCode != 0 || string.IsNullOrWhiteSpace(cliResult.StdOut))
        {
            return new PrimitiveCaptureResult
            {
                IsPartial = true,
                Warnings = [$"Failed to query scheduled tasks via schtasks (exit {cliResult.ExitCode}): {cliResult.StdErr.Trim()}"]
            };
        }

        XDocument doc;
        try
        {
            doc = XDocument.Parse(cliResult.StdOut, LoadOptions.None);
        }
        catch (Exception ex) when (ex is System.Xml.XmlException)
        {
            return new PrimitiveCaptureResult
            {
                IsPartial = true,
                Warnings = [$"Failed to parse schtasks XML output: {ex.Message}"]
            };
        }

        var payloads = new List<CapturedPayload>();
        var checklist = new List<string>();
        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (doc.Root is not null)
        {
            var seenTaskUris = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var taskElement in doc.Root.Elements().Where(static e => e.Name.LocalName == "Task"))
            {
                ct.ThrowIfCancellationRequested();

                var taskUri = ExtractTaskUri(taskElement);
                if (string.IsNullOrWhiteSpace(taskUri) || IsExcludedSystemOrVendorUpdaterTask(taskUri))
                {
                    continue;
                }

                if (!seenTaskUris.Add(taskUri))
                {
                    continue;
                }

                var relativePath = taskUri.TrimStart('\\').Replace('\\', '/');
                var logicalPath = $"{LogicalPrefix}{relativePath}.xml";
                var rawXml = taskElement.ToString(SaveOptions.None);

                var scanResult = _secretScanner.ScanAndScrubStructuredText(rawXml, SecretScanFormat.Xml);
                var processedXml = scanResult.ScrubbedText;

                if (scanResult.WasModified)
                {
                    foreach (var finding in scanResult.Findings)
                    {
                        checklist.Add($"Re-enter credential for scheduled task '{taskUri}' ({finding.RuleName}).");
                    }
                }

                if (item.RewritePaths)
                {
                    var tokenized = _pathTokenizer.TokenizeText(processedXml, tokenization);
                    processedXml = tokenized.TokenizedContent;
                    WindowsRegistryHelper.MergeVolumes(referencedVolumes, seenVolumes, tokenized.ReferencedVolumes);
                }

                payloads.Add(new CapturedPayload(
                    item.Id,
                    logicalPath,
                    EntryKind.CliInventory,
                    Encoding.UTF8.GetBytes(processedXml),
                    SemanticFormat.Xml,
                    ContainsSecretsScrubbed: scanResult.WasModified));
            }
        }

        return new PrimitiveCaptureResult
        {
            Payloads = payloads.AsReadOnly(),
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes.AsReadOnly()
        };
    }

    public async Task<RestoreStageResult> StageRestoreAsync(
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

        var existingTasks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var queryResult = await targetSource.RunCliAsync("schtasks", "/query /fo CSV /nh", ct).ConfigureAwait(false);
        if (!queryResult.SkippedOffline && queryResult.ExitCode == 0)
        {
            foreach (var name in ParseTaskNamesFromCsv(queryResult.StdOut))
            {
                existingTasks.Add(name);
            }
        }

        var localAppData = targetSource.ResolveKnownFolder(KnownFolderToken.LocalAppData);
        string? tasksExportRootFull = null;
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var tasksExportRoot = Path.Combine(localAppData, "AppCapsule", "tasks");
            tasksExportRootFull = Path.GetFullPath(tasksExportRoot);
            if (!tasksExportRootFull.EndsWith(Path.DirectorySeparatorChar))
            {
                tasksExportRootFull += Path.DirectorySeparatorChar;
            }
        }

        var targetFolders = WindowsRegistryHelper.GetKnownFoldersMap(targetSource);

        var fileWrites = new List<StagedFileWrite>();
        var unresolvedVolumes = new List<string>();
        var commands = new List<string>();
        var checklist = new List<string>();
        var warnings = new List<string>();

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            var relLogical = payload.LogicalPath.StartsWith(LogicalPrefix, StringComparison.OrdinalIgnoreCase)
                ? payload.LogicalPath[LogicalPrefix.Length..]
                : payload.LogicalPath;

            var relWithBackslashes = relLogical.Replace('/', '\\');
            if (relWithBackslashes.StartsWith(@"\\", StringComparison.Ordinal))
            {
                warnings.Add($"Skipped scheduled task payload '{payload.LogicalPath}' because UNC paths are not allowed.");
                continue;
            }

            var relWin = relWithBackslashes.TrimStart('\\');
            if (!IsValidRelativeTaskPath(relWin))
            {
                warnings.Add($"Skipped scheduled task payload '{payload.LogicalPath}' because its relative path is empty, rooted, or contains path traversal segments.");
                continue;
            }

            string? targetFile = null;
            if (tasksExportRootFull is not null)
            {
                try
                {
                    var candidate = Path.GetFullPath(Path.Combine(tasksExportRootFull, relWin));
                    if (!candidate.StartsWith(tasksExportRootFull, StringComparison.OrdinalIgnoreCase) ||
                        candidate.Length <= tasksExportRootFull.Length)
                    {
                        warnings.Add($"Skipped scheduled task payload '{payload.LogicalPath}' because its path escapes '{tasksExportRootFull}'.");
                        continue;
                    }

                    targetFile = candidate;
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    warnings.Add($"Skipped scheduled task payload '{payload.LogicalPath}' due to invalid path: {ex.Message}");
                    continue;
                }
            }

            var taskUri = "\\" + (relWin.EndsWith(".xml", StringComparison.OrdinalIgnoreCase)
                ? relWin[..^4]
                : relWin);

            var xmlText = Encoding.UTF8.GetString(payload.ContentBytes);
            if (item.RewritePaths)
            {
                WindowsRegistryHelper.CollectUnresolvedVolumeAliases(xmlText, volumeRoots, unresolvedVolumes);
                xmlText = _volumeRemapper.DetokenizeText(
                    xmlText,
                    targetFolders,
                    volumeRoots,
                    PathRepresentation.WindowsBackslash);
            }

            if (targetFile is not null)
            {
                fileWrites.Add(new StagedFileWrite(
                    targetFile,
                    Encoding.UTF8.GetBytes(xmlText),
                    payload.LogicalPath,
                    RestoreMode.Replace));

                if (!existingTasks.Contains(taskUri))
                {
                    var cmd = $"schtasks /create /tn \"{taskUri}\" /xml \"{targetFile}\"";
                    commands.Add(cmd);
                    checklist.Add($"Import scheduled task '{taskUri}': {cmd}");
                }
            }
            else if (!existingTasks.Contains(taskUri))
            {
                checklist.Add($"Recreate scheduled task '{taskUri}'.");
            }
        }

        return new RestoreStageResult
        {
            FileWrites = fileWrites.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            RecommendedCommands = commands.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
        };
    }

    private static bool IsValidRelativeTaskPath(string relWin)
    {
        if (string.IsNullOrWhiteSpace(relWin) ||
            Path.IsPathRooted(relWin) ||
            relWin.Contains(':', StringComparison.Ordinal))
        {
            return false;
        }

        var segments = relWin.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return false;
        }

        foreach (var segment in segments)
        {
            var trimmed = segment.Trim();
            if (trimmed.Length == 0 ||
                string.Equals(trimmed, ".", StringComparison.Ordinal) ||
                string.Equals(trimmed, "..", StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static string? ExtractTaskUri(XElement taskElement)
    {
        var regInfo = taskElement.Elements().FirstOrDefault(static e => e.Name.LocalName == "RegistrationInfo");
        var uri = regInfo?.Elements().FirstOrDefault(static e => e.Name.LocalName == "URI")?.Value;
        return string.IsNullOrWhiteSpace(uri) ? null : uri.Trim();
    }

    private static readonly string[] ExcludedVendorUpdaterTokens =
    [
        @"GoogleSystem\",
        "GoogleUpdate",
        "MicrosoftEdgeUpdate",
        "OneDrive",
        "Adobe",
        "BraveSoftwareUpdate",
        @"Mozilla\",
        "MozillaBackground",
        "Opera",
        "DropboxUpdate",
        "NvTm",
        "NvProfileUpdater",
        "NvDriverUpdate",
        "NvNode",
        "Nvidia",
        @"Intel\",
        "AMD",
        "ZoomUpdate",
        "CCleaner",
        "Wondershare",
        "S-1-5-"
    ];

    internal static bool IsExcludedSystemOrVendorUpdaterTask(string taskUri)
    {
        var normalized = taskUri.Trim().TrimStart('\\');
        if (normalized.Length == 0 ||
            normalized.StartsWith(@"Microsoft\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var token in ExcludedVendorUpdaterTokens)
        {
            if (normalized.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static IEnumerable<string> ParseTaskNamesFromCsv(string csvOutput)
    {
        var normalized = csvOutput.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        foreach (var rawLine in normalized.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed[0] != '"')
            {
                continue;
            }

            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
            {
                yield return trimmed[1..endQuote];
            }
        }
    }
}

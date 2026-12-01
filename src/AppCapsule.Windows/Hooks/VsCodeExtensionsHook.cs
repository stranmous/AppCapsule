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
/// Captures installed VS Code extensions via <c>code --list-extensions --show-versions</c>
/// and recommends missing <c>code --install-extension</c> commands on restore.
/// </summary>
public sealed class VsCodeExtensionsHook : ICustomAdapterHook
{
    public string HookId => "vscode-extensions";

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

        var executable = string.IsNullOrWhiteSpace(item.Executable) ? "code" : item.Executable.Trim();
        var args = string.IsNullOrWhiteSpace(item.Args) ? "--list-extensions --show-versions" : item.Args.Trim();

        var cliResult = await source.RunCliAsync(executable, args, ct).ConfigureAwait(false);
        if (cliResult.SkippedOffline)
        {
            return new PrimitiveCaptureResult
            {
                SkippedOffline = true,
                Warnings = ["Skipped VS Code extensions capture during offline rescue."]
            };
        }

        if (cliResult.ExitCode != 0)
        {
            return new PrimitiveCaptureResult
            {
                IsPartial = true,
                Warnings = [$"VS Code CLI '{executable} {args}' exited with code {cliResult.ExitCode}: {cliResult.StdErr.Trim()}"]
            };
        }

        var extensions = ParseExtensionLines(cliResult.StdOut);
        extensions.Sort(StringComparer.OrdinalIgnoreCase);

        var rendered = string.Join('\n', extensions);
        var payload = new CapturedPayload(
            item.Id,
            $"cli://{manifest.Id}/{item.Id}",
            EntryKind.CliInventory,
            Encoding.UTF8.GetBytes(rendered),
            SemanticFormat.PlainText);

        return new PrimitiveCaptureResult
        {
            Payloads = [payload]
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

        var executable = string.IsNullOrWhiteSpace(item.Executable) ? "code" : item.Executable.Trim();
        var args = string.IsNullOrWhiteSpace(item.Args) ? "--list-extensions --show-versions" : item.Args.Trim();

        var warnings = new List<string>();
        var targetResult = await targetSource.RunCliAsync(executable, args, ct).ConfigureAwait(false);
        if (targetResult.SkippedOffline)
        {
            warnings.Add("Target source is offline; skipped VS Code extension comparison.");
            return new RestoreStageResult { Warnings = warnings.AsReadOnly() };
        }

        var installedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (targetResult.ExitCode == 0)
        {
            foreach (var line in ParseExtensionLines(targetResult.StdOut))
            {
                installedIds.Add(StripVersionSuffix(line));
            }
        }
        else
        {
            warnings.Add($"Could not query installed VS Code extensions on target ('{executable}' exited with {targetResult.ExitCode}); listing all captured extensions.");
        }

        var commands = new List<string>();
        var checklist = new List<string>();
        var seenCommands = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();
            var content = Encoding.UTF8.GetString(payload.ContentBytes);
            foreach (var ext in ParseExtensionLines(content))
            {
                var baseId = StripVersionSuffix(ext);
                if (installedIds.Contains(baseId))
                {
                    continue;
                }

                var cmd = $"{executable} --install-extension {ext}";
                if (seenCommands.Add(cmd))
                {
                    commands.Add(cmd);
                    checklist.Add($"Install missing VS Code extension '{ext}': {cmd}");
                }
            }
        }

        return new RestoreStageResult
        {
            RecommendedCommands = commands.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
        };
    }

    private static List<string> ParseExtensionLines(string stdout)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalized = stdout.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');

        foreach (var rawLine in normalized.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            if (seen.Add(trimmed))
            {
                result.Add(trimmed);
            }
        }

        return result;
    }

    private static string StripVersionSuffix(string extensionEntry)
    {
        var atIdx = extensionEntry.IndexOf('@');
        return atIdx > 0 ? extensionEntry[..atIdx] : extensionEntry;
    }
}

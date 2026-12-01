using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Captures declarative CLI package/extension inventories and compares them against target systems on restore.
/// Cleanly reports <see cref="PrimitiveCaptureResult.SkippedOffline"/> on offline sources.
/// </summary>
public sealed class CliInventoryPrimitive : IAdapterPrimitive
{
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.CliInventory;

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

        if (string.IsNullOrWhiteSpace(item.Executable))
        {
            return new PrimitiveCaptureResult
            {
                Warnings = [$"CLI inventory item '{item.Id}' is missing 'executable'."]
            };
        }

        var args = item.Args ?? string.Empty;
        var commandLabel = string.IsNullOrWhiteSpace(args) ? item.Executable : $"{item.Executable} {args}";
        var result = await source.RunCliAsync(item.Executable, args, ct).ConfigureAwait(false);
        if (result.SkippedOffline)
        {
            return new PrimitiveCaptureResult
            {
                SkippedOffline = true,
                Warnings = [$"Skipped CLI inventory '{commandLabel}' during offline capture."]
            };
        }

        if (result.ExitCode != 0)
        {
            return new PrimitiveCaptureResult
            {
                IsPartial = true,
                Warnings =
                [
                    $"CLI inventory '{commandLabel}' exited with code {result.ExitCode}: {result.StdErr.Trim()}"
                ]
            };
        }

        var lines = ParseNormalizedLines(result.StdOut, item.Executable, args);
        var rendered = string.Join('\n', lines);
        var logicalPath = $"cli://{manifest.Id}/{item.Id}";

        var checklist = new List<string>();
        var (processedText, containsSecrets, referencedVolumes) = PrimitiveSupport.ProcessCapturedStructuredText(
            rendered,
            SecretScanFormat.PlainText,
            logicalPath,
            item.RewritePaths,
            _secretScanner,
            _pathTokenizer,
            tokenization,
            checklist);

        var payload = new CapturedPayload(
            item.Id,
            logicalPath,
            EntryKind.CliInventory,
            Encoding.UTF8.GetBytes(processedText),
            SemanticFormat.PlainText,
            ContainsSecretsScrubbed: containsSecrets);

        return new PrimitiveCaptureResult
        {
            Payloads = [payload],
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes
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

        var recommendedCommands = new List<string>();
        var warnings = new List<string>();
        var checklist = new List<string>();

        if (string.IsNullOrWhiteSpace(item.Executable))
        {
            return new RestoreStageResult
            {
                Warnings = [$"CLI inventory item '{item.Id}' is missing 'executable'."]
            };
        }

        var targetArgs = item.Args ?? string.Empty;
        var commandLabel = string.IsNullOrWhiteSpace(targetArgs) ? item.Executable : $"{item.Executable} {targetArgs}";
        var targetResult = await targetSource.RunCliAsync(item.Executable, targetArgs, ct).ConfigureAwait(false);
        if (targetResult.SkippedOffline)
        {
            warnings.Add($"Target source is offline; skipped CLI comparison for '{item.Executable}'.");
            return new RestoreStageResult { Warnings = warnings.AsReadOnly() };
        }

        var targetSet = targetResult.ExitCode == 0
            ? new HashSet<string>(
                ParseNormalizedLines(targetResult.StdOut, item.Executable, targetArgs),
                StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (targetResult.ExitCode != 0)
        {
            warnings.Add(
                $"Target CLI probe '{commandLabel}' exited with code {targetResult.ExitCode}; listing all captured entries for reinstall.");
        }

        foreach (var payload in payloads)
        {
            var capturedLines = ParseNormalizedLines(
                Encoding.UTF8.GetString(payload.ContentBytes),
                item.Executable,
                targetArgs);
            foreach (var entry in capturedLines)
            {
                if (targetSet.Contains(entry))
                {
                    continue;
                }

                var command = FormatInstallSuggestion(item.Executable, targetArgs, entry);
                recommendedCommands.Add(command);
                checklist.Add($"Install missing '{item.Executable}' item: {command}");
            }
        }

        return new RestoreStageResult
        {
            RecommendedCommands = recommendedCommands.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
        };
    }

    private static List<string> ParseNormalizedLines(string text, string executable, string args)
    {
        var cleaned = text
            .Replace("\0", string.Empty, StringComparison.Ordinal)
            .Replace("\uFEFF", string.Empty, StringComparison.Ordinal);

        var normalized = cleaned.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        if (IsWslListCommand(executable, args))
        {
            return ParseWslDistroLines(normalized);
        }

        var lines = new List<string>();
        foreach (var rawLine in normalized.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (!string.IsNullOrEmpty(trimmed))
            {
                lines.Add(trimmed);
            }
        }

        return lines;
    }

    private static List<string> ParseWslDistroLines(string normalized)
    {
        var distros = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawLine in normalized.Split('\n'))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 ||
                trimmed.Equals("Windows Subsystem for Linux Distributions:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (trimmed.StartsWith('*'))
            {
                trimmed = trimmed[1..].TrimStart();
                if (trimmed.Length == 0)
                {
                    continue;
                }
            }

            var tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0)
            {
                continue;
            }

            if (tokens.Length >= 2 &&
                tokens[0].Equals("NAME", StringComparison.OrdinalIgnoreCase) &&
                HasWslHeaderColumn(tokens))
            {
                continue;
            }

            var distroName = tokens[0];
            if (seen.Add(distroName))
            {
                distros.Add(distroName);
            }
        }

        distros.Sort(StringComparer.OrdinalIgnoreCase);
        return distros;
    }

    private static bool HasWslHeaderColumn(string[] tokens)
    {
        for (var i = 1; i < tokens.Length; i++)
        {
            if (tokens[i].Equals("STATE", StringComparison.OrdinalIgnoreCase) ||
                tokens[i].Equals("VERSION", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsWslListCommand(string executable, string args)
    {
        if (string.IsNullOrWhiteSpace(executable))
        {
            return false;
        }

        var exeName = Path.GetFileNameWithoutExtension(executable.Trim().Trim('"'));
        if (!exeName.Equals("wsl", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var token in args.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            if (token.Equals("-l", StringComparison.Ordinal) ||
                token.Equals("-lv", StringComparison.Ordinal) ||
                token.Equals("-lq", StringComparison.Ordinal) ||
                token.Equals("--list", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string FormatInstallSuggestion(string executable, string args, string entry)
    {
        if (executable.EndsWith("code", StringComparison.OrdinalIgnoreCase) ||
            executable.EndsWith("code.cmd", StringComparison.OrdinalIgnoreCase))
        {
            if (args.Contains("--list-extensions", StringComparison.OrdinalIgnoreCase))
            {
                return $"code --install-extension {entry}";
            }
        }

        if (IsWslListCommand(executable, args))
        {
            return $"wsl --install -d {entry}";
        }

        return $"{executable} install {entry}";
    }
}

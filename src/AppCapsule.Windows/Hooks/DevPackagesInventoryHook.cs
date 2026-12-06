using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Captures installed developer tool and package manager inventories (<c>winget</c>, <c>scoop</c>,
/// <c>choco</c>, <c>npm</c>, <c>pipx</c>, <c>cargo</c>, <c>dotnet</c>), gracefully skipping missing
/// package managers and emitting <c>packages/dev-tools.json</c> alongside <c>winget/config.winget</c>.
/// </summary>
public sealed partial class DevPackagesInventoryHook : ICustomAdapterHook
{
    public const string DevToolsLogicalPath = "packages/dev-tools.json";
    public const string WingetConfigLogicalPath = "winget/config.winget";

    [GeneratedRegex(@"^\s*(?:Chocolatey\s+v?|v)?(?<major>\d+)\.\d+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ChocoMajorVersionRegex();

    private static readonly TimeSpan DefaultWingetTimeout = TimeSpan.FromSeconds(20);
    private readonly TimeSpan _wingetTimeout;

    public DevPackagesInventoryHook()
        : this(DefaultWingetTimeout)
    {
    }

    internal DevPackagesInventoryHook(TimeSpan wingetTimeout)
    {
        if (wingetTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(wingetTimeout), "Winget timeout must be positive.");
        }

        _wingetTimeout = wingetTimeout;
    }

    public string HookId => "dev-packages-inventory";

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

        if (source.SourceKind == SourceKind.OfflineDrive)
        {
            return new PrimitiveCaptureResult
            {
                SkippedOffline = true,
                Warnings = ["Skipped developer package inventory during offline capture."]
            };
        }

        var warnings = new List<string>();
        var isPartial = false;

        var wingetResult = await ProbeWingetAsync(_wingetTimeout, source, ct).ConfigureAwait(false);
        if (wingetResult.SkippedOffline)
        {
            return new PrimitiveCaptureResult
            {
                SkippedOffline = true,
                Warnings = ["Skipped developer package inventory during offline capture."]
            };
        }

        if (!string.IsNullOrWhiteSpace(wingetResult.Warning))
        {
            warnings.Add(wingetResult.Warning);
        }

        if (wingetResult.TimedOut)
        {
            isPartial = true;
        }

        var scoopPackages = await ProbeScoopAsync(source, ct).ConfigureAwait(false);
        var chocoPackages = await ProbeChocoAsync(source, ct).ConfigureAwait(false);
        var npmPackages = await ProbeNpmAsync(source, ct).ConfigureAwait(false);
        var pipxPackages = await ProbePipxAsync(source, ct).ConfigureAwait(false);
        var cargoPackages = await ProbeCargoAsync(source, ct).ConfigureAwait(false);
        var dotnetTools = await ProbeDotnetToolsAsync(source, ct).ConfigureAwait(false);

        var inventory = new DevToolsInventory(
            WingetIds: wingetResult.Ids,
            Scoop: scoopPackages,
            Choco: chocoPackages,
            NpmGlobal: npmPackages,
            Pipx: pipxPackages,
            Cargo: cargoPackages,
            DotnetTools: dotnetTools);

        var devToolsJson = JsonSerializer.SerializeToUtf8Bytes(
            inventory,
            DevToolsJsonContext.Default.DevToolsInventory);

        var wingetYaml = WingetDscV3Exporter.GenerateDscV3Yaml(wingetResult.Ids);

        return new PrimitiveCaptureResult
        {
            Payloads =
            [
                new CapturedPayload(
                    item.Id,
                    DevToolsLogicalPath,
                    EntryKind.CliInventory,
                    devToolsJson,
                    SemanticFormat.Json),
                new CapturedPayload(
                    item.Id,
                    WingetConfigLogicalPath,
                    EntryKind.CliInventory,
                    Encoding.UTF8.GetBytes(wingetYaml),
                    SemanticFormat.PlainText)
            ],
            Warnings = warnings.AsReadOnly(),
            IsPartial = isPartial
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

        var commands = new List<string>();
        var checklist = new List<string>();
        var warnings = new List<string>();

        var inventoryPayload = payloads.FirstOrDefault(p =>
            string.Equals(p.LogicalPath, DevToolsLogicalPath, StringComparison.OrdinalIgnoreCase));
        var wingetConfigPayload = payloads.FirstOrDefault(p =>
            string.Equals(p.LogicalPath, WingetConfigLogicalPath, StringComparison.OrdinalIgnoreCase));

        DevToolsInventory? inventory = null;
        if (inventoryPayload is not null)
        {
            inventory = JsonSerializer.Deserialize(inventoryPayload.ContentBytes, DevToolsJsonContext.Default.DevToolsInventory);
        }

        string? wingetYaml = null;
        var hasWingetDscPackages = false;
        if (wingetConfigPayload is not null)
        {
            wingetYaml = Encoding.UTF8.GetString(wingetConfigPayload.ContentBytes);
            hasWingetDscPackages = wingetYaml.Contains("type: Microsoft.WinGet/Package", StringComparison.Ordinal);
        }

        if (inventory is not null)
        {
            if (inventory.Scoop.Count > 0)
            {
                var targetScoop = await ProbeScoopAsync(targetSource, ct).ConfigureAwait(false);
                AddToolCommands(commands, checklist, "scoop install", FilterMissingPackages(inventory.Scoop, targetScoop));
            }

            if (inventory.Choco.Count > 0)
            {
                var targetChoco = await ProbeChocoAsync(targetSource, ct).ConfigureAwait(false);
                AddToolCommands(commands, checklist, "choco install -y", FilterMissingPackages(inventory.Choco, targetChoco));
            }

            if (inventory.NpmGlobal.Count > 0)
            {
                var targetNpm = await ProbeNpmAsync(targetSource, ct).ConfigureAwait(false);
                AddToolCommands(commands, checklist, "npm install -g", FilterMissingPackages(inventory.NpmGlobal, targetNpm));
            }

            if (inventory.Pipx.Count > 0)
            {
                var targetPipx = await ProbePipxAsync(targetSource, ct).ConfigureAwait(false);
                AddToolCommands(commands, checklist, "pipx install", FilterMissingPackages(inventory.Pipx, targetPipx));
            }

            if (inventory.Cargo.Count > 0)
            {
                var targetCargo = await ProbeCargoAsync(targetSource, ct).ConfigureAwait(false);
                AddToolCommands(commands, checklist, "cargo install", FilterMissingPackages(inventory.Cargo, targetCargo));
            }

            if (inventory.DotnetTools.Count > 0)
            {
                var targetDotnet = await ProbeDotnetToolsAsync(targetSource, ct).ConfigureAwait(false);
                AddToolCommands(commands, checklist, "dotnet tool install -g", FilterMissingPackages(inventory.DotnetTools, targetDotnet));
            }
        }

        var capturedWingetIds = inventory?.WingetIds ?? [];
        if (capturedWingetIds.Count > 0 || hasWingetDscPackages)
        {
            var (targetWingetIds, wingetSkippedOffline, wingetTimedOut, wingetWarning) =
                await ProbeWingetAsync(_wingetTimeout, targetSource, ct).ConfigureAwait(false);

            if (wingetTimedOut)
            {
                if (!string.IsNullOrWhiteSpace(wingetWarning))
                {
                    warnings.Add(wingetWarning);
                }

                AddWingetInstallRecommendations(
                    commands,
                    checklist,
                    capturedWingetIds,
                    hasWingetDscPackages,
                    preferDscConfigure: hasWingetDscPackages);
            }
            else if (wingetSkippedOffline)
            {
                AddWingetInstallRecommendations(
                    commands,
                    checklist,
                    capturedWingetIds,
                    hasWingetDscPackages,
                    preferDscConfigure: hasWingetDscPackages);
            }
            else
            {
                var installedWinget = new HashSet<string>(targetWingetIds, StringComparer.OrdinalIgnoreCase);
                var effectiveIds = capturedWingetIds.Count > 0
                    ? capturedWingetIds
                    : ExtractDscWingetPackageIds(wingetYaml);

                if (effectiveIds.Count > 0)
                {
                    var missingWinget = effectiveIds
                        .Where(id => !installedWinget.Contains(id))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();

                    if (missingWinget.Count > 0)
                    {
                        var allMissing = missingWinget.Count == effectiveIds.Distinct(StringComparer.OrdinalIgnoreCase).Count();
                        AddWingetInstallRecommendations(
                            commands,
                            checklist,
                            missingWinget,
                            hasWingetDscPackages,
                            preferDscConfigure: hasWingetDscPackages && allMissing);
                    }
                }
                else if (hasWingetDscPackages)
                {
                    AddWingetInstallRecommendations(
                        commands,
                        checklist,
                        [],
                        hasWingetDscPackages: true,
                        preferDscConfigure: true);
                }
            }
        }

        if (commands.Count > 0)
        {
            const string summaryNote =
                "Apply exported winget packages with 'winget configure winget/config.winget' and review recommended scoop/choco/npm/pipx/cargo/dotnet install commands.";
            if (!checklist.Contains(summaryNote, StringComparer.Ordinal))
            {
                checklist.Add(summaryNote);
            }
        }

        return new RestoreStageResult
        {
            RecommendedCommands = commands.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly()
        };
    }

    private static IReadOnlyList<DevPackageEntry> FilterMissingPackages(
        IReadOnlyList<DevPackageEntry> captured,
        IReadOnlyList<DevPackageEntry> targetInstalled)
    {
        if (targetInstalled.Count == 0)
        {
            return captured;
        }

        var installedNames = new HashSet<string>(
            targetInstalled.Select(static p => p.Name),
            StringComparer.OrdinalIgnoreCase);

        return captured
            .Where(p => !installedNames.Contains(p.Name))
            .ToList();
    }

    private static void AddWingetInstallRecommendations(
        List<string> commands,
        List<string> checklist,
        IReadOnlyList<string> wingetIds,
        bool hasWingetDscPackages,
        bool preferDscConfigure)
    {
        if (hasWingetDscPackages && preferDscConfigure)
        {
            commands.Add("winget configure winget/config.winget");
            checklist.Add("Apply exported winget DSC v3 configuration: winget configure winget/config.winget");
            return;
        }

        foreach (var id in wingetIds)
        {
            var cmd = $"winget install --id {id} --exact --accept-package-agreements --accept-source-agreements";
            commands.Add(cmd);
            checklist.Add($"Install missing winget package '{id}': {cmd}");
        }
    }

    private static IReadOnlyList<string> ExtractDscWingetPackageIds(string? wingetYaml)
    {
        if (string.IsNullOrWhiteSpace(wingetYaml))
        {
            return [];
        }

        var ids = new List<string>();
        foreach (var line in SplitLines(wingetYaml))
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith("id:", StringComparison.OrdinalIgnoreCase))
            {
                var value = trimmed[3..].Trim().Trim('\'', '"');
                if (!string.IsNullOrWhiteSpace(value))
                {
                    ids.Add(value);
                }
            }
        }

        return ids;
    }

    private static async Task<(IReadOnlyList<string> Ids, bool SkippedOffline, bool TimedOut, string? Warning)> ProbeWingetAsync(
        TimeSpan wingetTimeout,
        ICaptureSource source,
        CancellationToken ct)
    {
        var tempExportPath = Path.Combine(Path.GetTempPath(), $"appcapsule-winget-{Guid.NewGuid():N}.json");
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(wingetTimeout);

        try
        {
            var args = $"export -s winget -o \"{tempExportPath}\" --accept-source-agreements --disable-interactivity";
            var res = await source.RunCliAsync("winget", args, timeoutCts.Token).ConfigureAwait(false);
            if (res.SkippedOffline)
            {
                return ([], true, false, null);
            }

            if (timeoutCts.IsCancellationRequested && !ct.IsCancellationRequested &&
                !File.Exists(tempExportPath) && res.ExitCode != 0)
            {
                return ([], false, true, BuildWingetTimeoutWarning(wingetTimeout));
            }

            if (File.Exists(tempExportPath))
            {
                var json = await File.ReadAllTextAsync(tempExportPath, ct).ConfigureAwait(false);
                var ids = ParseWingetIdsFromJsonOrText(json);
                return (ids, false, false, null);
            }

            if (res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StdOut))
            {
                return (ParseWingetIdsFromJsonOrText(res.StdOut), false, false, null);
            }

            return ([], false, false, null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return ([], false, true, BuildWingetTimeoutWarning(wingetTimeout));
        }
        finally
        {
            if (File.Exists(tempExportPath))
            {
                try
                {
                    File.Delete(tempExportPath);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    private static string BuildWingetTimeoutWarning(TimeSpan wingetTimeout)
    {
        var timeoutLabel = wingetTimeout.TotalSeconds >= 1
            ? $"{wingetTimeout.TotalSeconds:0.#}s"
            : $"{(int)Math.Max(1, wingetTimeout.TotalMilliseconds)}ms";
        return $"winget export timed out after {timeoutLabel}; winget package inventory is incomplete.";
    }

    private static async Task<IReadOnlyList<DevPackageEntry>> ProbeScoopAsync(ICaptureSource source, CancellationToken ct)
    {
        var res = await source.RunCliAsync("scoop", "export", ct).ConfigureAwait(false);
        if (res.SkippedOffline || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(res.StdOut);
            if (!doc.RootElement.TryGetProperty("apps", out var apps) || apps.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var list = new List<DevPackageEntry>();
            foreach (var app in apps.EnumerateArray())
            {
                if (app.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var name = app.TryGetProperty("Name", out var n) ? n.GetString() : null;
                var version = app.TryGetProperty("Version", out var v) ? v.GetString() : null;
                if (!string.IsNullOrWhiteSpace(name))
                {
                    list.Add(new DevPackageEntry(name.Trim(), version?.Trim()));
                }
            }

            return SortEntries(list);
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static async Task<IReadOnlyList<DevPackageEntry>> ProbeChocoAsync(ICaptureSource source, CancellationToken ct)
    {
        var versionRes = await source.RunCliAsync("choco", "--version", ct).ConfigureAwait(false);
        if (versionRes.SkippedOffline || versionRes.ExitCode != 0 || string.IsNullOrWhiteSpace(versionRes.StdOut))
        {
            return [];
        }

        if (!TryParseChocoMajorVersion(versionRes.StdOut, out var majorVersion))
        {
            return [];
        }

        var listArgs = majorVersion >= 2 ? "list" : "list --local-only";
        var res = await source.RunCliAsync("choco", listArgs, ct).ConfigureAwait(false);
        if (res.SkippedOffline || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return [];
        }

        var list = new List<DevPackageEntry>();
        foreach (var rawLine in SplitLines(res.StdOut))
        {
            if (rawLine.Contains("packages installed", StringComparison.OrdinalIgnoreCase) ||
                rawLine.StartsWith("Chocolatey", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var parts = rawLine.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                list.Add(new DevPackageEntry(parts[0], parts[1]));
            }
            else if (parts.Length == 1)
            {
                list.Add(new DevPackageEntry(parts[0], null));
            }
        }

        return SortEntries(list);
    }

    internal static bool TryParseChocoMajorVersion(string rawVersionOutput, out int majorVersion)
    {
        foreach (var line in SplitLines(rawVersionOutput))
        {
            var match = ChocoMajorVersionRegex().Match(line);
            if (match.Success &&
                int.TryParse(match.Groups["major"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out majorVersion))
            {
                return true;
            }
        }

        majorVersion = 0;
        return false;
    }

    private static async Task<IReadOnlyList<DevPackageEntry>> ProbeNpmAsync(ICaptureSource source, CancellationToken ct)
    {
        var res = await source.RunCliAsync("npm", "list -g --depth=0 --json", ct).ConfigureAwait(false);
        if (res.SkippedOffline || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(res.StdOut);
            if (!doc.RootElement.TryGetProperty("dependencies", out var deps) || deps.ValueKind != JsonValueKind.Object)
            {
                return [];
            }

            var list = new List<DevPackageEntry>();
            foreach (var prop in deps.EnumerateObject())
            {
                var version = prop.Value.ValueKind == JsonValueKind.Object &&
                              prop.Value.TryGetProperty("version", out var v) &&
                              v.ValueKind == JsonValueKind.String
                    ? v.GetString()
                    : null;
                list.Add(new DevPackageEntry(prop.Name, version));
            }

            return SortEntries(list);
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static async Task<IReadOnlyList<DevPackageEntry>> ProbePipxAsync(ICaptureSource source, CancellationToken ct)
    {
        var res = await source.RunCliAsync("pipx", "list --json", ct).ConfigureAwait(false);
        if (res.SkippedOffline || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(res.StdOut);
            if (!doc.RootElement.TryGetProperty("venvs", out var venvs) || venvs.ValueKind != JsonValueKind.Object)
            {
                return [];
            }

            var list = new List<DevPackageEntry>();
            foreach (var prop in venvs.EnumerateObject())
            {
                string? version = null;
                if (prop.Value.TryGetProperty("metadata", out var meta) &&
                    meta.TryGetProperty("main_package", out var mainPkg) &&
                    mainPkg.TryGetProperty("package_version", out var verEl) &&
                    verEl.ValueKind == JsonValueKind.String)
                {
                    version = verEl.GetString();
                }

                list.Add(new DevPackageEntry(prop.Name, version));
            }

            return SortEntries(list);
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static async Task<IReadOnlyList<DevPackageEntry>> ProbeCargoAsync(ICaptureSource source, CancellationToken ct)
    {
        var res = await source.RunCliAsync("cargo", "install --list", ct).ConfigureAwait(false);
        if (res.SkippedOffline || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return [];
        }

        var list = new List<DevPackageEntry>();
        var normalized = res.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        foreach (var rawLine in normalized.Split('\n'))
        {
            if (rawLine.Length == 0 || char.IsWhiteSpace(rawLine[0]))
            {
                continue;
            }

            var trimmed = rawLine.Trim().TrimEnd(':');
            var parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 1)
            {
                var version = parts.Length >= 2 ? parts[1].TrimStart('v') : null;
                list.Add(new DevPackageEntry(parts[0], version));
            }
        }

        return SortEntries(list);
    }

    private static async Task<IReadOnlyList<DevPackageEntry>> ProbeDotnetToolsAsync(ICaptureSource source, CancellationToken ct)
    {
        var res = await source.RunCliAsync("dotnet", "tool list -g", ct).ConfigureAwait(false);
        if (res.SkippedOffline || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return [];
        }

        var list = new List<DevPackageEntry>();
        var pastSeparator = false;
        foreach (var line in SplitLines(res.StdOut))
        {
            if (line.StartsWith("---", StringComparison.Ordinal))
            {
                pastSeparator = true;
                continue;
            }

            if (!pastSeparator)
            {
                continue;
            }

            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                list.Add(new DevPackageEntry(parts[0], parts[1]));
            }
        }

        return SortEntries(list);
    }

    private static IReadOnlyList<string> ParseWingetIdsFromJsonOrText(string raw)
    {
        var trimmed = raw.TrimStart();
        if (trimmed.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                var ids = new List<string>();
                if (doc.RootElement.TryGetProperty("Sources", out var sources) && sources.ValueKind == JsonValueKind.Array)
                {
                    foreach (var src in sources.EnumerateArray())
                    {
                        if (!src.TryGetProperty("Packages", out var pkgs) || pkgs.ValueKind != JsonValueKind.Array)
                        {
                            continue;
                        }

                        foreach (var pkg in pkgs.EnumerateArray())
                        {
                            if (pkg.TryGetProperty("PackageIdentifier", out var idEl) && idEl.ValueKind == JsonValueKind.String)
                            {
                                var id = idEl.GetString();
                                if (!string.IsNullOrWhiteSpace(id))
                                {
                                    ids.Add(id.Trim());
                                }
                            }
                        }
                    }
                }

                return ids.Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(static id => id, StringComparer.OrdinalIgnoreCase)
                    .ToList()
                    .AsReadOnly();
            }
            catch (JsonException)
            {
                // Fall back to line parsing below.
            }
        }

        return SplitLines(raw)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(static id => id, StringComparer.OrdinalIgnoreCase)
            .ToList()
            .AsReadOnly();
    }

    private static IReadOnlyList<DevPackageEntry> SortEntries(List<DevPackageEntry> entries) =>
        entries
            .OrderBy(static e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static e => e.Name, StringComparer.Ordinal)
            .ToList()
            .AsReadOnly();

    private static IEnumerable<string> SplitLines(string text)
    {
        var normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        foreach (var raw in normalized.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (trimmed.Length > 0)
            {
                yield return trimmed;
            }
        }
    }

    private static void AddToolCommands(
        List<string> commands,
        List<string> checklist,
        string prefix,
        IReadOnlyList<DevPackageEntry> entries)
    {
        foreach (var entry in entries)
        {
            var cmd = $"{prefix} {entry.Name}";
            commands.Add(cmd);
            checklist.Add($"Install package '{entry.Name}': {cmd}");
        }
    }
}

internal sealed record DevPackageEntry(string Name, string? Version);

internal sealed record DevToolsInventory(
    IReadOnlyList<string> WingetIds,
    IReadOnlyList<DevPackageEntry> Scoop,
    IReadOnlyList<DevPackageEntry> Choco,
    IReadOnlyList<DevPackageEntry> NpmGlobal,
    IReadOnlyList<DevPackageEntry> Pipx,
    IReadOnlyList<DevPackageEntry> Cargo,
    IReadOnlyList<DevPackageEntry> DotnetTools);

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(DevToolsInventory))]
[JsonSerializable(typeof(DevPackageEntry))]
internal sealed partial class DevToolsJsonContext : JsonSerializerContext
{
}

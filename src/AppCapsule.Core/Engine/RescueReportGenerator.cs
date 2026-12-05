using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Engine;

/// <summary>
/// Optional metadata enriching a Wedge B offline rescue report.
/// </summary>
public sealed record RescueReportOptions
{
    public string OriginalSystemDrive { get; init; } = "C:";
    public IReadOnlyList<string> AdditionalForeignVolumes { get; init; } = [];
    public IReadOnlyList<string> AdditionalWarnings { get; init; } = [];
    public DateTimeOffset? GeneratedUtc { get; init; }
}

/// <summary>
/// Structured model serialized to <c>rescue-report.json</c> and rendered into <c>rescue-report.html</c> (Spec §8.1).
/// </summary>
public sealed record RescueReportModel
{
    public int SchemaVersion { get; init; } = 1;
    public DateTimeOffset GeneratedUtc { get; init; } = DateTimeOffset.UtcNow;
    public string SnapshotId { get; init; } = string.Empty;
    public string? SourceRoot { get; init; }
    public string OriginalSystemDrive { get; init; } = "C:";
    public string Hostname { get; init; } = "OFFLINE-DRIVE";
    public string Username { get; init; } = string.Empty;
    public string WindowsVersion { get; init; } = "offline";
    public int TotalAdapters { get; init; }
    public int RecoveredAdapterCount { get; init; }
    public int SkippedOfflineAdapterCount { get; init; }
    public int TotalEntryCount { get; init; }
    public long TotalRawBytes { get; init; }
    public bool HasWingetReinstallManifest { get; init; }
    public bool HasDevToolsInventory { get; init; }
    public IReadOnlyList<RescueAdapterSummary> Adapters { get; init; } = [];
    public IReadOnlyList<string> UnresolvedForeignVolumes { get; init; } = [];
    public IReadOnlyList<string> PostRestoreReauthChecklist { get; init; } = [];
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> NextSteps { get; init; } = [];
}

/// <summary>
/// Per-adapter summary row inside <see cref="RescueReportModel"/>.
/// </summary>
public sealed record RescueAdapterSummary
{
    public string AdapterId { get; init; } = string.Empty;
    public string Channel { get; init; } = string.Empty;
    public string? AppVersion { get; init; }
    public AdapterCaptureStatus Status { get; init; }
    public int EntryCount { get; init; }
    public long RawBytes { get; init; }
    public bool HasScrubbedSecrets { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> Checklist { get; init; } = [];
}

/// <summary>
/// Output file paths produced by <see cref="RescueReportGenerator.WriteReportsAsync"/>.
/// </summary>
public sealed record RescueReportOutput(
    string HtmlPath,
    string JsonPath,
    RescueReportModel Report);

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(RescueReportModel))]
internal sealed partial class RescueReportJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Generates standalone offline <c>rescue-report.html</c> and <c>rescue-report.json</c> reports
/// summarizing recovered configs, DPAPI re-auth requirements, unresolved foreign volumes,
/// and missing binary reinstall steps (Spec §8.1).
/// </summary>
public sealed partial class RescueReportGenerator
{
    public const string HtmlFileName = "rescue-report.html";
    public const string JsonFileName = "rescue-report.json";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    [GeneratedRegex(@"\{\{(?:FOREIGN_VOLUME|VOLUME):[^}]+\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex VolumeTokenRegex();

    /// <summary>
    /// Builds a deterministic <see cref="RescueReportModel"/> from a rescue <see cref="SnapshotBundle"/>.
    /// </summary>
    public RescueReportModel BuildReport(SnapshotBundle bundle, RescueReportOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        options ??= new RescueReportOptions();

        var entriesByAdapter = bundle.Entries
            .GroupBy(static e => e.AdapterId, StringComparer.Ordinal)
            .ToDictionary(static g => g.Key, static g => g.ToList(), StringComparer.Ordinal);

        var adapterSummaries = bundle.Adapters
            .OrderBy(static a => a.AdapterId, StringComparer.Ordinal)
            .Select(a =>
            {
                var adapterEntries = entriesByAdapter.TryGetValue(a.AdapterId, out var list) ? list : [];
                return new RescueAdapterSummary
                {
                    AdapterId = a.AdapterId,
                    Channel = a.Channel,
                    AppVersion = a.AppVersion,
                    Status = a.Status,
                    EntryCount = adapterEntries.Count,
                    RawBytes = adapterEntries.Sum(static e => e.RawSizeBytes),
                    HasScrubbedSecrets = adapterEntries.Any(static e => e.ContainsSecretsScrubbed),
                    Warnings = a.Warnings,
                    Checklist = a.Checklist
                };
            })
            .ToList();

        var foreignVolumes = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var extra in options.AdditionalForeignVolumes)
        {
            if (!string.IsNullOrWhiteSpace(extra))
            {
                foreignVolumes.Add(extra.Trim());
            }
        }

        foreach (var entry in bundle.Entries)
        {
            foreach (Match match in VolumeTokenRegex().Matches(entry.LogicalPath))
            {
                foreignVolumes.Add(match.Value);
            }
        }

        var checklist = bundle.Adapters
            .SelectMany(static a => a.Checklist)
            .Where(static note => !string.IsNullOrWhiteSpace(note))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var warnings = bundle.Adapters
            .SelectMany(static a => a.Warnings)
            .Concat(options.AdditionalWarnings)
            .Where(static w => !string.IsNullOrWhiteSpace(w))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var hasWinget = bundle.Entries.Any(static e =>
            string.Equals(e.LogicalPath.Replace('\\', '/'), "winget/config.winget", StringComparison.OrdinalIgnoreCase));
        var hasDevTools = bundle.Entries.Any(static e =>
            string.Equals(e.LogicalPath.Replace('\\', '/'), "packages/dev-tools.json", StringComparison.OrdinalIgnoreCase));

        var nextSteps = new List<string>();
        if (hasWinget)
        {
            nextSteps.Add("Reinstall missing desktop applications on the target PC with: winget configure winget/config.winget");
        }
        else
        {
            nextSteps.Add("Reinstall your applications on the new Windows installation before running 'capsule restore' (or use '--preseed-missing' for Win32/Scoop/Portable apps).");
        }

        if (foreignVolumes.Count > 0)
        {
            nextSteps.Add($"Map unresolved dead-drive volumes during restore using '--map-volume': {string.Join(", ", foreignVolumes)}");
        }

        if (checklist.Count > 0)
        {
            nextSteps.Add($"Complete the {checklist.Count} Post-Restore Re-Auth Checklist item(s) below for DPAPI-bound credentials and OAuth tokens.");
        }

        return new RescueReportModel
        {
            SchemaVersion = 1,
            GeneratedUtc = (options.GeneratedUtc ?? DateTimeOffset.UtcNow).ToUniversalTime(),
            SnapshotId = bundle.Snapshot.SnapshotId,
            SourceRoot = bundle.Snapshot.SourceRoot,
            OriginalSystemDrive = options.OriginalSystemDrive,
            Hostname = bundle.Machine?.Hostname ?? "OFFLINE-DRIVE",
            Username = bundle.Machine?.Username ?? string.Empty,
            WindowsVersion = bundle.Machine?.WindowsVersion ?? "offline",
            TotalAdapters = adapterSummaries.Count,
            RecoveredAdapterCount = adapterSummaries.Count(static a => a.Status is AdapterCaptureStatus.Captured or AdapterCaptureStatus.Partial),
            SkippedOfflineAdapterCount = adapterSummaries.Count(static a => a.Status == AdapterCaptureStatus.SkippedOffline),
            TotalEntryCount = bundle.Entries.Count,
            TotalRawBytes = bundle.Entries.Sum(static e => e.RawSizeBytes),
            HasWingetReinstallManifest = hasWinget,
            HasDevToolsInventory = hasDevTools,
            Adapters = adapterSummaries.AsReadOnly(),
            UnresolvedForeignVolumes = foreignVolumes.ToList().AsReadOnly(),
            PostRestoreReauthChecklist = checklist.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            NextSteps = nextSteps.AsReadOnly()
        };
    }

    /// <summary>
    /// Serializes <paramref name="report"/> to deterministic UTF-8 JSON using AOT source generation.
    /// </summary>
    public string RenderJson(RescueReportModel report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var json = JsonSerializer.Serialize(report, RescueReportJsonContext.Default.RescueReportModel);
        return json.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
    }

    /// <summary>
    /// Renders <paramref name="report"/> to a self-contained, offline-readable HTML document with full HTML escaping.
    /// </summary>
    public string RenderHtml(RescueReportModel report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var sb = new StringBuilder(4096);
        sb.Append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
        sb.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        sb.Append(CultureInfo.InvariantCulture, $"<title>AppCapsule Offline Rescue Report — {Esc(report.SnapshotId)}</title>\n");
        sb.Append("""
            <style>
            :root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --border:#334155; }
            body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
            main { max-width:980px; margin:0 auto; padding:2rem 1.5rem; }
            h1,h2 { margin-top:0; }
            .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:1rem; margin:1.25rem 0; }
            .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:1rem 1.25rem; }
            .metric { font-size:1.5rem; font-weight:700; color:var(--accent); }
            .label { font-size:0.85rem; color:var(--muted); }
            table { width:100%; border-collapse:collapse; margin-top:0.75rem; }
            th,td { text-align:left; padding:0.6rem 0.75rem; border-bottom:1px solid var(--border); }
            th { color:var(--muted); font-size:0.85rem; text-transform:uppercase; letter-spacing:0.04em; }
            code { background:#0b1220; padding:0.15rem 0.35rem; border-radius:4px; font-size:0.9em; }
            ul { padding-left:1.25rem; }
            .badge-ok { color:var(--ok); font-weight:600; }
            .badge-warn { color:var(--warn); font-weight:600; }
            </style>
            </head>
            <body>
            <main>
            """);

        sb.Append("<h1>AppCapsule Offline Rescue Report</h1>\n");
        sb.Append(CultureInfo.InvariantCulture, $"<p class=\"label\">Snapshot <code>{Esc(report.SnapshotId)}</code> &middot; Source <code>{Esc(report.SourceRoot ?? "(unknown)")}</code> &middot; Original System Drive <code>{Esc(report.OriginalSystemDrive)}</code> &middot; Generated <code>{report.GeneratedUtc:yyyy-MM-ddTHH:mm:ssZ}</code></p>\n");

        sb.Append("<div class=\"grid\">\n");
        AppendMetricCard(sb, "Recovered User", $"{report.Username} ({report.Hostname})");
        AppendMetricCard(sb, "Recovered Adapters", $"{report.RecoveredAdapterCount} / {report.TotalAdapters}");
        AppendMetricCard(sb, "Recovered Entries", report.TotalEntryCount.ToString(CultureInfo.InvariantCulture));
        AppendMetricCard(sb, "Total Raw Size", FormatBytes(report.TotalRawBytes));
        sb.Append("</div>\n");

        sb.Append("<section class=\"card\"><h2>Recovered Adapters</h2>\n");
        sb.Append("<table><thead><tr><th>Adapter</th><th>Channel</th><th>Version</th><th>Status</th><th>Entries</th><th>Secrets Scrubbed</th></tr></thead><tbody>\n");
        foreach (var adapter in report.Adapters)
        {
            var statusClass = adapter.Status is AdapterCaptureStatus.Captured ? "badge-ok" : "badge-warn";
            sb.Append(CultureInfo.InvariantCulture,
                $"<tr><td><code>{Esc(adapter.AdapterId)}</code></td><td><code>{Esc(adapter.Channel)}</code></td><td>{Esc(adapter.AppVersion ?? "-")}</td><td class=\"{statusClass}\">{Esc(adapter.Status.ToString())}</td><td>{adapter.EntryCount}</td><td>{(adapter.HasScrubbedSecrets ? "Yes" : "No")}</td></tr>\n");
        }

        sb.Append("</tbody></table></section>\n");

        if (report.PostRestoreReauthChecklist.Count > 0)
        {
            sb.Append("<section class=\"card\" style=\"margin-top:1rem\"><h2>Post-Restore Re-Auth Checklist (DPAPI &amp; Credentials)</h2><ul>\n");
            foreach (var item in report.PostRestoreReauthChecklist)
            {
                sb.Append(CultureInfo.InvariantCulture, $"<li>{Esc(item)}</li>\n");
            }

            sb.Append("</ul></section>\n");
        }

        if (report.UnresolvedForeignVolumes.Count > 0)
        {
            sb.Append("<section class=\"card\" style=\"margin-top:1rem\"><h2>Unresolved Foreign Volumes</h2><ul>\n");
            foreach (var vol in report.UnresolvedForeignVolumes)
            {
                sb.Append(CultureInfo.InvariantCulture, $"<li><code>{Esc(vol)}</code></li>\n");
            }

            sb.Append("</ul></section>\n");
        }

        if (report.Warnings.Count > 0)
        {
            sb.Append("<section class=\"card\" style=\"margin-top:1rem\"><h2>Warnings</h2><ul>\n");
            foreach (var warning in report.Warnings)
            {
                sb.Append(CultureInfo.InvariantCulture, $"<li>{Esc(warning)}</li>\n");
            }

            sb.Append("</ul></section>\n");
        }

        if (report.NextSteps.Count > 0)
        {
            sb.Append("<section class=\"card\" style=\"margin-top:1rem\"><h2>Recommended Next Steps</h2><ol>\n");
            foreach (var step in report.NextSteps)
            {
                sb.Append(CultureInfo.InvariantCulture, $"<li>{Esc(step)}</li>\n");
            }

            sb.Append("</ol></section>\n");
        }

        sb.Append("</main>\n</body>\n</html>\n");
        return sb.ToString();
    }

    /// <summary>
    /// Writes both <c>rescue-report.html</c> and <c>rescue-report.json</c> into <paramref name="outputDirectory"/>.
    /// </summary>
    public async Task<RescueReportOutput> WriteReportsAsync(
        SnapshotBundle bundle,
        string outputDirectory,
        RescueReportOptions? options = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        ct.ThrowIfCancellationRequested();

        var fullDir = Path.GetFullPath(outputDirectory);
        Directory.CreateDirectory(fullDir);

        var report = BuildReport(bundle, options);
        var jsonPath = Path.Combine(fullDir, JsonFileName);
        var htmlPath = Path.Combine(fullDir, HtmlFileName);

        await File.WriteAllTextAsync(jsonPath, RenderJson(report), Utf8NoBom, ct).ConfigureAwait(false);
        await File.WriteAllTextAsync(htmlPath, RenderHtml(report), Utf8NoBom, ct).ConfigureAwait(false);

        return new RescueReportOutput(htmlPath, jsonPath, report);
    }

    private static void AppendMetricCard(StringBuilder sb, string label, string value)
    {
        sb.Append(CultureInfo.InvariantCulture,
            $"<div class=\"card\"><div class=\"label\">{Esc(label)}</div><div class=\"metric\">{Esc(value)}</div></div>\n");
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        if (bytes < 1024 * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KiB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0):F2} MiB");
    }

    private static string Esc(string value) => WebUtility.HtmlEncode(value);
}

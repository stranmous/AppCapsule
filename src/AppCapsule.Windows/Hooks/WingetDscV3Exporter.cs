using System.Text;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Generates standalone Microsoft DSC v3 configuration YAML (<c>winget/config.winget</c>)
/// adhering to <c>https://aka.ms/dsc/schemas/v3/bundled/config/document.json</c>.
/// </summary>
public static class WingetDscV3Exporter
{
    public const string SchemaUrl = "https://aka.ms/dsc/schemas/v3/bundled/config/document.json";

    /// <summary>
    /// Formats <paramref name="wingetIds"/> into a deterministic Microsoft DSC v3 <c>config.winget</c> document.
    /// </summary>
    public static string GenerateDscV3Yaml(IReadOnlyList<string> wingetIds)
    {
        ArgumentNullException.ThrowIfNull(wingetIds);

        var distinctIds = wingetIds
            .Where(static id => !string.IsNullOrWhiteSpace(id))
            .Select(static id => id.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(static id => id, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var sb = new StringBuilder();
        sb.AppendLine($"$schema: {SchemaUrl}");
        sb.AppendLine("metadata:");
        sb.AppendLine("  winget:");
        sb.AppendLine("    processor:");
        sb.AppendLine("      identifier: dscv3");

        if (distinctIds.Count == 0)
        {
            sb.AppendLine("resources: []");
            return sb.ToString();
        }

        sb.AppendLine("resources:");
        foreach (var id in distinctIds)
        {
            var scalar = FormatYamlScalar(id);
            sb.AppendLine($"  - name: {scalar}");
            sb.AppendLine("    type: Microsoft.WinGet/Package");
            sb.AppendLine("    properties:");
            sb.AppendLine($"      id: {scalar}");
            sb.AppendLine("      source: winget");
        }

        return sb.ToString();
    }

    private static string FormatYamlScalar(string value)
    {
        var needsQuotes = value.IndexOfAny([':', '#', '"', '\'', '{', '}', '[', ']', ',', '&', '*', '?', '|', '-', '<', '>', '=', '!', '%', '@', '`', '\r', '\n']) >= 0 ||
                          value.StartsWith(' ') ||
                          value.EndsWith(' ');

        if (!needsQuotes)
        {
            return value;
        }

        return "\"" + value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";
    }
}

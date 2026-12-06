using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AppCapsule.Core.Sandbox;

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(SandboxReport))]
[JsonSerializable(typeof(SandboxVerificationFailure))]
internal sealed partial class SandboxJsonContext : JsonSerializerContext
{
}

/// <summary>
/// AOT source-generated JSON serializer/validator for <c>sandbox-report.json</c> (Spec §8.8).
/// </summary>
public static class SandboxReportSerializer
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>
    /// Serializes <paramref name="report"/> to deterministic camelCase JSON using <see cref="SandboxJsonContext"/>.
    /// </summary>
    public static string Serialize(SandboxReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var json = JsonSerializer.Serialize(report, SandboxJsonContext.Default.SandboxReport);
        return json.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
    }

    /// <summary>
    /// Parses and validates a <c>sandbox-report.json</c> payload into a <see cref="SandboxReport"/>.
    /// </summary>
    public static SandboxReport Deserialize(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new InvalidDataException("Sandbox report JSON is empty.");
        }

        var cleanJson = json[0] == '\uFEFF' ? json[1..] : json;

        try
        {
            using var doc = JsonDocument.Parse(cleanJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Sandbox report JSON root must be a JSON object.");
            }

            if (!HasPropertyIgnoreCase(doc.RootElement, "passed"))
            {
                throw new InvalidDataException("Sandbox report JSON is missing required property 'passed'.");
            }

            var report = JsonSerializer.Deserialize(cleanJson, SandboxJsonContext.Default.SandboxReport)
                ?? throw new InvalidDataException("Sandbox report JSON deserialized to null.");

            if (report.DurationMs < 0)
            {
                throw new InvalidDataException($"Sandbox report 'durationMs' must be non-negative (got {report.DurationMs}).");
            }

            return report with
            {
                AdaptersVerified = report.AdaptersVerified ?? [],
                AdaptersSkippedMsix = report.AdaptersSkippedMsix ?? [],
                Failures = report.Failures ?? [],
                LogExcerpt = report.LogExcerpt ?? string.Empty
            };
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Malformed sandbox-report.json payload: {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Reads and validates a <see cref="SandboxReport"/> from disk.
    /// </summary>
    public static async Task<SandboxReport> ReadFromFileAsync(string reportJsonPath, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reportJsonPath);
        ct.ThrowIfCancellationRequested();

        if (!File.Exists(reportJsonPath))
        {
            throw new FileNotFoundException($"Sandbox report file was not found at '{reportJsonPath}'.", reportJsonPath);
        }

        var json = await File.ReadAllTextAsync(reportJsonPath, ct).ConfigureAwait(false);
        return Deserialize(json);
    }

    /// <summary>
    /// Serializes and writes <paramref name="report"/> to <paramref name="reportJsonPath"/>.
    /// </summary>
    public static async Task WriteToFileAsync(
        string reportJsonPath,
        SandboxReport report,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reportJsonPath);
        ArgumentNullException.ThrowIfNull(report);
        ct.ThrowIfCancellationRequested();

        var dir = Path.GetDirectoryName(reportJsonPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        await File.WriteAllTextAsync(reportJsonPath, Serialize(report), Utf8NoBom, ct).ConfigureAwait(false);
    }

    private static bool HasPropertyIgnoreCase(JsonElement obj, string propertyName)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Captures prefix-filtered key-value rows from live/offline SQLite databases (such as VS Code <c>state.vscdb</c>)
/// and stages targeted <see cref="SqliteUpsertBatch"/> instructions on merge restore without overwriting the target database.
/// </summary>
public sealed partial class SqliteKvPrimitive : IAdapterPrimitive
{
    public const string DefaultTableName = "ItemTable";

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidIdentifierRegex();

    private readonly ChannelResolver _channelResolver = new();
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.SqliteKv;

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

        if (!PrimitiveSupport.TryResolveItemSourcePath(
                manifest,
                item,
                source,
                _channelResolver,
                out var resolvedPath,
                out var channelResolution))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        byte[] dbBytes;
        try
        {
            dbBytes = source.ReadSqliteDatabaseBytes(resolvedPath);
        }
        catch (FileNotFoundException)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }
        catch (DirectoryNotFoundException)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        if (dbBytes.Length == 0)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var tableName = string.IsNullOrWhiteSpace(item.Table) ? DefaultTableName : item.Table.Trim();
        if (!ValidIdentifierRegex().IsMatch(tableName))
        {
            throw new ArgumentException($"Invalid SQLite table name '{tableName}' on item '{item.Id}'.");
        }

        var warnings = new List<string>();
        var rawRows = ReadRowsFromDatabaseBytes(dbBytes, tableName, warnings);
        if (rawRows is null)
        {
            return Task.FromResult(new PrimitiveCaptureResult
            {
                Warnings = warnings.AsReadOnly()
            });
        }

        var filtered = new SortedDictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (key, value) in rawRows)
        {
            if (MatchesFilters(key, item))
            {
                filtered[key] = value;
            }
        }

        var logicalPath = PrimitiveSupport.BuildLogicalPath(
            manifest,
            channelResolution,
            resolvedPath,
            tokenization,
            _pathTokenizer);

        var serializedMap = SerializeKvMap(filtered);
        var checklist = new List<string>();
        var (processedJson, containsSecrets, referencedVolumes) = PrimitiveSupport.ProcessCapturedStructuredText(
            serializedMap,
            SecretScanFormat.Json,
            logicalPath,
            item.RewritePaths,
            _secretScanner,
            _pathTokenizer,
            tokenization,
            checklist);

        var payload = new CapturedPayload(
            item.Id,
            logicalPath,
            EntryKind.File,
            Encoding.UTF8.GetBytes(processedJson),
            SemanticFormat.SqliteKv,
            ContainsSecretsScrubbed: containsSecrets);

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = [payload],
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes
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

        var batches = new List<SqliteUpsertBatch>();
        var unresolvedVolumes = new List<string>();
        var warnings = new List<string>();
        var tableName = string.IsNullOrWhiteSpace(item.Table) ? DefaultTableName : item.Table.Trim();
        var targetFolders = PrimitiveSupport.GetKnownFoldersMap(targetSource);

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            if (!PrimitiveSupport.TryResolveTargetPath(
                    manifest,
                    item,
                    payload.LogicalPath,
                    targetSource,
                    _channelResolver,
                    _volumeRemapper,
                    volumeRoots,
                    unresolvedVolumes,
                    warnings,
                    out var targetDbPath))
            {
                continue;
            }

            var json = Encoding.UTF8.GetString(payload.ContentBytes);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                warnings.Add($"Expected JSON object payload for SQLite KV item '{payload.ItemId}'.");
                continue;
            }

            var entries = new Dictionary<string, string?>(StringComparer.Ordinal);
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.Null)
                {
                    entries[prop.Name] = null;
                    continue;
                }

                var val = prop.Value.ValueKind == JsonValueKind.String
                    ? prop.Value.GetString()
                    : prop.Value.GetRawText();

                if (string.Equals(val, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                {
                    continue;
                }

                if (item.RewritePaths && val is not null)
                {
                    PrimitiveSupport.CollectUnresolvedVolumeAliases(val, volumeRoots, unresolvedVolumes);
                    val = _volumeRemapper.DetokenizeText(
                        val,
                        targetFolders,
                        volumeRoots,
                        PathRepresentation.AutoDetect);
                }

                entries[prop.Name] = val;
            }

            batches.Add(new SqliteUpsertBatch(
                targetDbPath,
                tableName,
                entries.AsReadOnly(),
                item.EffectiveRestoreMode));
        }

        return Task.FromResult(new RestoreStageResult
        {
            SqliteUpserts = batches.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        });
    }

    private static Dictionary<string, string?>? ReadRowsFromDatabaseBytes(
        byte[] dbBytes,
        string tableName,
        List<string> warnings)
    {
        var tempDbPath = Path.Combine(Path.GetTempPath(), $"appcapsule-sqlitekv-{Guid.NewGuid():N}.db");
        try
        {
            File.WriteAllBytes(tempDbPath, dbBytes);

            using var conn = new SqliteConnection($"Data Source={tempDbPath};Mode=ReadOnly;Pooling=False");
            conn.Open();

            using (var checkCmd = conn.CreateCommand())
            {
                checkCmd.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = @table;";
                checkCmd.Parameters.AddWithValue("@table", tableName);
                var count = Convert.ToInt64(checkCmd.ExecuteScalar());
                if (count == 0)
                {
                    warnings.Add($"Table '{tableName}' was not found in SQLite database.");
                    return null;
                }
            }

            var rows = new Dictionary<string, string?>(StringComparer.Ordinal);
            using var cmd = conn.CreateCommand();
            cmd.CommandText = $"SELECT key, value FROM [{tableName}];";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (reader.IsDBNull(0))
                {
                    continue;
                }

                var key = reader.GetString(0);
                string? val;
                if (reader.IsDBNull(1))
                {
                    val = null;
                }
                else if (reader.GetFieldType(1) == typeof(byte[]))
                {
                    var raw = reader.GetFieldValue<byte[]>(1);
                    val = PrimitiveSupport.TryDecodeStrictUtf8(raw, out var decoded)
                        ? decoded
                        : Convert.ToBase64String(raw);
                }
                else
                {
                    val = Convert.ToString(reader.GetValue(1), CultureInfo.InvariantCulture);
                }

                rows[key] = val;
            }

            return rows;
        }
        finally
        {
            if (File.Exists(tempDbPath))
            {
                File.Delete(tempDbPath);
            }
        }
    }

    private static bool MatchesFilters(string key, AdapterItem item)
    {
        if (item.IncludeKeyPrefixes.Count > 0 &&
            !item.IncludeKeyPrefixes.Any(prefix =>
                !string.IsNullOrEmpty(prefix) && key.StartsWith(prefix, StringComparison.Ordinal)))
        {
            return false;
        }

        if (item.ExcludeKeyPrefixes.Any(prefix =>
                !string.IsNullOrEmpty(prefix) && key.StartsWith(prefix, StringComparison.Ordinal)))
        {
            return false;
        }

        if (GlobMatcher.MatchesAny(item.ExcludeKeys, key, '.', StringComparison.Ordinal) ||
            GlobMatcher.MatchesAny(item.ExcludeValues, key, '.', StringComparison.Ordinal))
        {
            return false;
        }

        return true;
    }

    private static string SerializeKvMap(SortedDictionary<string, string?> map)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions
        {
            Indented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        }))
        {
            writer.WriteStartObject();
            foreach (var (key, value) in map)
            {
                if (value is null)
                {
                    writer.WriteNull(key);
                }
                else
                {
                    writer.WriteString(key, value);
                }
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }
}

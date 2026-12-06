using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Json;
using AppCapsule.Core.Sources;
using Registry;
using Registry.Abstractions;
using Registry.Cells;
using CoreRegistryValueKind = AppCapsule.Core.Sources.RegistryValueKind;

namespace AppCapsule.Windows.Rescue;

/// <summary>
/// Pure-managed Wedge B offline REGF hive reader backed by Eric Zimmerman's <c>Registry</c> library (Spec §8.1).
/// Copies the target hive and adjacent <c>.LOG1</c>/<c>.LOG2</c> transaction logs strictly read-only into an
/// ephemeral temp directory, replays dirty logs in memory, and caches parsed hives per rescue session.
/// Never opens source media for writing and never falls back to <c>RegLoadAppKey</c>.
/// </summary>
public sealed class ManagedRegfHiveReader : IOfflineRegistryHiveReader
{
    private readonly IOfflineFileSystem _fileSystem;
    private readonly Dictionary<string, RegistryHive?> _cache = new(StringComparer.OrdinalIgnoreCase);

    public ManagedRegfHiveReader(IOfflineFileSystem? fileSystem = null)
    {
        _fileSystem = fileSystem ?? StandardOfflineFileSystem.Instance;
    }

    public RegistryTreeSnapshot? ReadSubtree(
        string hiveFilePath,
        IReadOnlyList<string> transactionLogPaths,
        string registryRootName,
        string subKeyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hiveFilePath);
        ArgumentNullException.ThrowIfNull(transactionLogPaths);
        ArgumentException.ThrowIfNullOrWhiteSpace(registryRootName);
        ArgumentNullException.ThrowIfNull(subKeyPath);

        if (!_fileSystem.FileExists(hiveFilePath))
        {
            return null;
        }

        var hive = GetOrLoadHive(hiveFilePath, transactionLogPaths);
        if (hive is null)
        {
            return null;
        }

        var normalizedSubKey = subKeyPath.Replace('/', '\\').Trim('\\');
        RegistryKey? targetKey;
        if (string.IsNullOrEmpty(normalizedSubKey))
        {
            targetKey = hive.Root;
        }
        else
        {
            targetKey = hive.GetKey(normalizedSubKey);
            if (targetKey is null && hive.Root is not null && !string.IsNullOrEmpty(hive.Root.KeyName))
            {
                targetKey = hive.GetKey($"{hive.Root.KeyName}\\{normalizedSubKey}");
            }
        }

        if (targetKey is null)
        {
            return null;
        }

        var keys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
        CollectSubKeyRecursive(targetKey, relativePath: string.Empty, keys);

        var rootPath = string.IsNullOrEmpty(normalizedSubKey)
            ? registryRootName
            : $"{registryRootName}\\{normalizedSubKey}";

        return new RegistryTreeSnapshot(rootPath, keys);
    }

    private RegistryHive? GetOrLoadHive(string hiveFilePath, IReadOnlyList<string> transactionLogPaths)
    {
        var fullHivePath = Path.GetFullPath(hiveFilePath);
        if (_cache.TryGetValue(fullHivePath, out var cached))
        {
            return cached;
        }

        var tempDir = Path.Combine(Path.GetTempPath(), $"AppCapsule_Regf_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var hiveFileName = Path.GetFileName(fullHivePath);
            var tempHivePath = Path.Combine(tempDir, hiveFileName);
            CopyReadOnlyToTemp(fullHivePath, tempHivePath);

            var tempLogPaths = new List<string>(transactionLogPaths.Count);
            foreach (var logPath in transactionLogPaths)
            {
                if (string.IsNullOrWhiteSpace(logPath) || !_fileSystem.FileExists(logPath))
                {
                    continue;
                }

                var tempLogPath = Path.Combine(tempDir, Path.GetFileName(logPath));
                CopyReadOnlyToTemp(logPath, tempLogPath);
                tempLogPaths.Add(tempLogPath);
            }

            var hive = new RegistryHive(tempHivePath);
            if (hive.Header.PrimarySequenceNumber != hive.Header.SecondarySequenceNumber &&
                tempLogPaths.Count > 0)
            {
                hive.ProcessTransactionLogs(tempLogPaths, updateExistingData: true);
            }

            if (!hive.ParseHive())
            {
                _cache[fullHivePath] = null;
                return null;
            }

            _cache[fullHivePath] = hive;
            return hive;
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    private void CopyReadOnlyToTemp(string sourcePath, string destinationPath)
    {
        using var input = _fileSystem.OpenRead(sourcePath);
        using var output = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 81_920);
        input.CopyTo(output);
    }

    private static void CollectSubKeyRecursive(
        RegistryKey key,
        string relativePath,
        SortedDictionary<string, IReadOnlyList<RegistryValueEntry>> output)
    {
        var orderedValues = key.Values
            .OrderBy(static v => v.ValueName ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static v => v.ValueName ?? string.Empty, StringComparer.Ordinal)
            .ToList();

        var entries = new List<RegistryValueEntry>(orderedValues.Count);
        foreach (var kv in orderedValues)
        {
            if (TryConvertKeyValue(kv, out var entry))
            {
                entries.Add(entry);
            }
        }

        output[relativePath] = entries.AsReadOnly();

        var orderedSubKeys = key.SubKeys
            .OrderBy(static k => k.KeyName ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static k => k.KeyName ?? string.Empty, StringComparer.Ordinal);

        foreach (var child in orderedSubKeys)
        {
            if (string.IsNullOrEmpty(child.KeyName))
            {
                continue;
            }

            var childRelative = string.IsNullOrEmpty(relativePath)
                ? child.KeyName
                : $"{relativePath}\\{child.KeyName}";
            CollectSubKeyRecursive(child, childRelative, output);
        }
    }

    private static bool TryConvertKeyValue(KeyValue kv, out RegistryValueEntry entry)
    {
        var name = kv.ValueName ?? string.Empty;
        var raw = kv.ValueDataRaw ?? [];
        var dataType = kv.VkRecord?.DataType ?? VkCellRecord.DataTypeEnum.RegUnknown;

        switch (dataType)
        {
            case VkCellRecord.DataTypeEnum.RegSz:
                entry = new RegistryValueEntry(name, CoreRegistryValueKind.String, kv.ValueData ?? DecodeUtf16String(raw));
                return true;

            case VkCellRecord.DataTypeEnum.RegExpandSz:
                entry = new RegistryValueEntry(name, CoreRegistryValueKind.ExpandString, kv.ValueData ?? DecodeUtf16String(raw));
                return true;

            case VkCellRecord.DataTypeEnum.RegDword:
            {
                var dwordVal = raw.Length >= 4
                    ? BinaryPrimitives.ReadUInt32LittleEndian(raw)
                    : (uint.TryParse(kv.ValueData, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : 0U);
                entry = new RegistryValueEntry(name, CoreRegistryValueKind.DWord, dwordVal.ToString(CultureInfo.InvariantCulture));
                return true;
            }

            case VkCellRecord.DataTypeEnum.RegDwordBigEndian:
            {
                var dwordVal = raw.Length >= 4
                    ? BinaryPrimitives.ReadUInt32BigEndian(raw)
                    : 0U;
                entry = new RegistryValueEntry(name, CoreRegistryValueKind.DWord, dwordVal.ToString(CultureInfo.InvariantCulture));
                return true;
            }

            case VkCellRecord.DataTypeEnum.RegQword:
            {
                var qwordVal = raw.Length >= 8
                    ? BinaryPrimitives.ReadUInt64LittleEndian(raw)
                    : (ulong.TryParse(kv.ValueData, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : 0UL);
                entry = new RegistryValueEntry(name, CoreRegistryValueKind.QWord, qwordVal.ToString(CultureInfo.InvariantCulture));
                return true;
            }

            case VkCellRecord.DataTypeEnum.RegMultiSz:
            {
                var items = DecodeMultiSz(raw);
                var json = JsonSerializer.Serialize(items, WindowsCompactJsonContext.Default.StringArray);
                entry = new RegistryValueEntry(name, CoreRegistryValueKind.MultiString, json);
                return true;
            }

            case VkCellRecord.DataTypeEnum.RegBinary:
            case VkCellRecord.DataTypeEnum.RegNone:
            case VkCellRecord.DataTypeEnum.RegResourceList:
            case VkCellRecord.DataTypeEnum.RegFullResourceDescription:
            case VkCellRecord.DataTypeEnum.RegResourceRequirementsList:
                entry = new RegistryValueEntry(name, CoreRegistryValueKind.Binary, Convert.ToBase64String(raw));
                return true;

            default:
                if (raw.Length > 0)
                {
                    entry = new RegistryValueEntry(name, CoreRegistryValueKind.Binary, Convert.ToBase64String(raw));
                    return true;
                }

                if (kv.ValueData is not null)
                {
                    entry = new RegistryValueEntry(name, CoreRegistryValueKind.String, kv.ValueData);
                    return true;
                }

                entry = default!;
                return false;
        }
    }

    private static string DecodeUtf16String(byte[] raw)
    {
        if (raw.Length == 0)
        {
            return string.Empty;
        }

        var decoded = Encoding.Unicode.GetString(raw);
        var nul = decoded.IndexOf('\0');
        return nul >= 0 ? decoded[..nul] : decoded;
    }

    private static string[] DecodeMultiSz(byte[] raw)
    {
        if (raw.Length < 2)
        {
            return [];
        }

        var decoded = Encoding.Unicode.GetString(raw);
        var segments = decoded.Split('\0');

        var end = segments.Length;
        while (end > 0 && segments[end - 1].Length == 0)
        {
            end--;
        }

        return end == 0 ? [] : segments[..end];
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

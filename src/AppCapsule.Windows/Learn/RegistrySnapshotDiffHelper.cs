using System.Globalization;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using AppCapsule.Core.Learn;
using Microsoft.Win32;
using NativeRegistryValueKind = Microsoft.Win32.RegistryValueKind;
using Win32Registry = Microsoft.Win32.Registry;

namespace AppCapsule.Windows.Learn;

internal readonly record struct RegistryValueFingerprint(NativeRegistryValueKind Kind, string ValueSha256);

/// <summary>
/// Captures lightweight hashed snapshots of an <c>HKCU</c> subtree and computes
/// key/value diff events for non-elevated <c>capsule learn</c> sessions.
/// </summary>
internal static class RegistrySnapshotDiffHelper
{
    public static Dictionary<string, Dictionary<string, RegistryValueFingerprint>> CaptureHkcuSnapshot(
        string rootSubKey = "Software")
    {
        var cleanRoot = string.IsNullOrWhiteSpace(rootSubKey)
            ? "Software"
            : rootSubKey.Trim().Replace('/', '\\').Trim('\\');

        var snapshot = new Dictionary<string, Dictionary<string, RegistryValueFingerprint>>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var rootKey = Win32Registry.CurrentUser.OpenSubKey(cleanRoot, writable: false);
            if (rootKey is null)
            {
                return snapshot;
            }

            TraverseKey(rootKey, $@"HKCU\{cleanRoot}", snapshot);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Return partial/empty snapshot rather than crashing non-elevated learning on protected vendor keys.
        }

        return snapshot;
    }

    public static IReadOnlyList<LearnRecordedEvent> Diff(
        IReadOnlyDictionary<string, Dictionary<string, RegistryValueFingerprint>> before,
        IReadOnlyDictionary<string, Dictionary<string, RegistryValueFingerprint>> after,
        DateTimeOffset timestampUtc)
    {
        var events = new List<LearnRecordedEvent>();

        foreach (var (keyPath, afterValues) in after)
        {
            if (!before.TryGetValue(keyPath, out var beforeValues))
            {
                events.Add(new LearnRecordedEvent
                {
                    Kind = LearnEventKind.RegistryKeyCreate,
                    Path = keyPath,
                    TimestampUtc = timestampUtc
                });

                foreach (var valueName in afterValues.Keys)
                {
                    events.Add(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.RegistryValueSet,
                        Path = keyPath,
                        ValueName = valueName,
                        TimestampUtc = timestampUtc
                    });
                }

                continue;
            }

            foreach (var (valueName, afterFp) in afterValues)
            {
                if (!beforeValues.TryGetValue(valueName, out var beforeFp) || beforeFp != afterFp)
                {
                    events.Add(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.RegistryValueSet,
                        Path = keyPath,
                        ValueName = valueName,
                        TimestampUtc = timestampUtc
                    });
                }
            }

            foreach (var deletedValue in beforeValues.Keys)
            {
                if (!afterValues.ContainsKey(deletedValue))
                {
                    events.Add(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.RegistryDelete,
                        Path = keyPath,
                        ValueName = deletedValue,
                        TimestampUtc = timestampUtc
                    });
                }
            }
        }

        foreach (var deletedKey in before.Keys)
        {
            if (!after.ContainsKey(deletedKey))
            {
                events.Add(new LearnRecordedEvent
                {
                    Kind = LearnEventKind.RegistryDelete,
                    Path = deletedKey,
                    TimestampUtc = timestampUtc
                });
            }
        }

        return events;
    }

    private static void TraverseKey(
        RegistryKey key,
        string fullKeyPath,
        Dictionary<string, Dictionary<string, RegistryValueFingerprint>> snapshot)
    {
        var values = new Dictionary<string, RegistryValueFingerprint>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var valueName in key.GetValueNames())
            {
                var kind = key.GetValueKind(valueName);
                var rawValue = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                var displayName = string.IsNullOrEmpty(valueName) ? "(Default)" : valueName;
                values[displayName] = new RegistryValueFingerprint(kind, HashValue(kind, rawValue));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Skip unreadable values cleanly.
        }

        snapshot[fullKeyPath] = values;

        string[] subKeyNames;
        try
        {
            subKeyNames = key.GetSubKeyNames();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return;
        }

        foreach (var subKeyName in subKeyNames)
        {
            try
            {
                using var child = key.OpenSubKey(subKeyName, writable: false);
                if (child is not null)
                {
                    TraverseKey(child, $@"{fullKeyPath}\{subKeyName}", snapshot);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                // Skip protected subkeys cleanly.
            }
        }
    }

    private static string HashValue(NativeRegistryValueKind kind, object? rawValue)
    {
        var payload = rawValue switch
        {
            null => string.Empty,
            string s => s,
            string[] arr => string.Join("\0", arr),
            byte[] bytes => Convert.ToHexString(bytes),
            IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
            _ => rawValue.ToString() ?? string.Empty
        };

        var digest = SHA256.HashData(Encoding.UTF8.GetBytes($"{(int)kind}:{payload}"));
        return Convert.ToHexString(digest);
    }
}

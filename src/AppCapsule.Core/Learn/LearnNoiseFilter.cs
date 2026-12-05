namespace AppCapsule.Core.Learn;

/// <summary>
/// Filters out transient OS, cache, crash-dump, and browser-cache background noise from recorded
/// <c>capsule learn</c> filesystem and registry events (Spec §8.6).
/// </summary>
public static class LearnNoiseFilter
{
    private static readonly string[] NoiseFileSegments =
    [
        "/temp/",
        "/tmp/",
        "/cache/",
        "/cache_data/",
        "/code cache/",
        "/gpucache/",
        "/dawncache/",
        "/grshadercache/",
        "/shadercache/",
        "/d3dscache/",
        "/crashpad/",
        "/crashreports/",
        "/logs/",
        "/package cache/",
        "/microsoft/windows/explorer/",
        "/microsoft/windows/recent/",
        "/microsoft/windows/inetcache/",
        "/microsoft/windows/webcache/",
        "/microsoft/windows/caches/",
        "/google/chrome/user data/",
        "/microsoft/edge/user data/",
        "/bravesoftware/brave-browser/user data/",
        "/mozilla/firefox/profiles/"
    ];

    private static readonly string[] NoiseFileExtensions =
    [
        ".tmp",
        ".temp",
        ".log",
        ".lock",
        ".lck",
        ".bak",
        ".dmp",
        ".etl",
        ".wal",
        ".shm"
    ];

    private static readonly string[] NoiseFileSuffixes =
    [
        "-journal",
        "-wal",
        "-shm",
        "ntuser.dat",
        "usrclass.dat"
    ];

    private static readonly string[] NoiseRegistryPrefixes =
    [
        @"HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\EXPLORER",
        @"HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\CLOUDSTORE",
        @"HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\SEARCH",
        @"HKCU\SOFTWARE\CLASSES\LOCAL SETTINGS\MUICACHE",
        @"HKEY_CURRENT_USER\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\EXPLORER",
        @"HKEY_CURRENT_USER\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\CLOUDSTORE",
        @"HKEY_CURRENT_USER\SOFTWARE\CLASSES\LOCAL SETTINGS\MUICACHE"
    ];

    /// <summary>
    /// Returns <c>true</c> if <paramref name="evt"/> is OS/cache/browser noise that should be excluded
    /// from draft adapter synthesis.
    /// </summary>
    public static bool IsNoise(LearnRecordedEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        if (string.IsNullOrWhiteSpace(evt.Path))
        {
            return true;
        }

        return evt.Kind is LearnEventKind.RegistryValueSet or LearnEventKind.RegistryKeyCreate or LearnEventKind.RegistryDelete
            ? IsNoiseRegistryPath(evt.Path)
            : IsNoiseFilePath(evt.Path);
    }

    public static bool IsNoiseFilePath(string rawPath)
    {
        var normalized = "/" + rawPath.Replace('\\', '/').Trim('/').ToLowerInvariant() + "/";
        foreach (var segment in NoiseFileSegments)
        {
            if (normalized.Contains(segment, StringComparison.Ordinal))
            {
                return true;
            }
        }

        var fileName = Path.GetFileName(rawPath.Replace('\\', '/')).ToLowerInvariant();
        if (string.IsNullOrEmpty(fileName))
        {
            return true;
        }

        foreach (var suffix in NoiseFileSuffixes)
        {
            if (fileName.EndsWith(suffix, StringComparison.Ordinal) ||
                fileName.StartsWith("ntuser.dat.", StringComparison.Ordinal) ||
                fileName.StartsWith("usrclass.dat.", StringComparison.Ordinal))
            {
                return true;
            }
        }

        var ext = Path.GetExtension(fileName);
        foreach (var noiseExt in NoiseFileExtensions)
        {
            if (string.Equals(ext, noiseExt, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsNoiseRegistryPath(string rawRegistryPath)
    {
        var upper = rawRegistryPath.Replace('/', '\\').Trim('\\').ToUpperInvariant();
        foreach (var prefix in NoiseRegistryPrefixes)
        {
            if (upper.StartsWith(prefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}

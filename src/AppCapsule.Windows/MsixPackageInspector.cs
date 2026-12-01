using AppCapsule.Core.Sources;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;

namespace AppCapsule.Windows;

/// <summary>
/// Inspects installed MSIX/Store package containers under <c>%LOCALAPPDATA%\Packages</c> and reads
/// virtualized <c>SystemAppData\Helium\User.dat</c> application hives via <c>RegLoadAppKey</c>.
/// </summary>
public static class MsixPackageInspector
{
    private const uint KeyReadAccessMask = 0x00020019; // STANDARD_RIGHTS_READ | KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY
    private const uint RegProcessAppKeyOption = 0x00000001;

    /// <summary>
    /// Discovers MSIX package directories under <paramref name="localAppDataPackagesDir"/> that contain
    /// a <c>LocalState</c> directory or <c>SystemAppData\Helium\User.dat</c>.
    /// </summary>
    public static IReadOnlyList<InstalledChannelInfo> DiscoverPackages(string localAppDataPackagesDir)
    {
        if (string.IsNullOrWhiteSpace(localAppDataPackagesDir) || !Directory.Exists(localAppDataPackagesDir))
        {
            return [];
        }

        var packages = new List<InstalledChannelInfo>();
        IEnumerable<string> packageDirs;
        try
        {
            packageDirs = Directory.EnumerateDirectories(localAppDataPackagesDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }

        foreach (var pkgDir in packageDirs.OrderBy(static p => p, StringComparer.OrdinalIgnoreCase))
        {
            var pfn = Path.GetFileName(pkgDir);
            if (string.IsNullOrWhiteSpace(pfn))
            {
                continue;
            }

            var localStateDir = Path.Combine(pkgDir, "LocalState");
            if (Directory.Exists(localStateDir))
            {
                packages.Add(new InstalledChannelInfo(
                    ChannelName: "msix",
                    RootPath: Path.GetFullPath(localStateDir),
                    DetectedVersion: null,
                    MsixPackageFamily: pfn));
                continue;
            }

            var userDatPath = Path.Combine(pkgDir, "SystemAppData", "Helium", "User.dat");
            if (File.Exists(userDatPath))
            {
                packages.Add(new InstalledChannelInfo(
                    ChannelName: "msix",
                    RootPath: Path.GetFullPath(pkgDir),
                    DetectedVersion: null,
                    MsixPackageFamily: pfn));
            }
        }

        return packages.AsReadOnly();
    }

    /// <summary>
    /// Reads <paramref name="subKeyPath"/> from <c>&lt;packageRootDir&gt;\SystemAppData\Helium\User.dat</c>
    /// via <c>RegLoadAppKey</c> (falling back to a temp copy when the live hive file is locked), returning
    /// <c>null</c> cleanly if the hive or subkey is missing or unreadable.
    /// </summary>
    public static RegistryTreeSnapshot? ReadMsixRegistryDat(string packageRootDir, string subKeyPath)
    {
        ArgumentNullException.ThrowIfNull(packageRootDir);
        ArgumentNullException.ThrowIfNull(subKeyPath);

        if (string.IsNullOrWhiteSpace(packageRootDir))
        {
            return null;
        }

        var datPath = Path.Combine(packageRootDir, "SystemAppData", "Helium", "User.dat");
        return ReadRegistryDatFile(datPath, subKeyPath);
    }

    internal static RegistryTreeSnapshot? ReadRegistryDatFile(string datPath, string subKeyPath)
    {
        ArgumentNullException.ThrowIfNull(subKeyPath);
        return WithLoadedAppHive<RegistryTreeSnapshot?>(
            datPath,
            rootKey => ReadSubtreeFromAppHive(rootKey, subKeyPath),
            fallback: null);
    }

    internal static T WithLoadedAppHiveSubKey<T>(
        string datPath,
        string subKeyPath,
        Func<RegistryKey, T> reader,
        T fallback)
    {
        ArgumentNullException.ThrowIfNull(subKeyPath);
        ArgumentNullException.ThrowIfNull(reader);

        var normalizedSubKey = WindowsRegistryHelper.NormalizeSubKeyPath(subKeyPath);
        return WithLoadedAppHive(
            datPath,
            rootKey =>
            {
                if (string.IsNullOrEmpty(normalizedSubKey))
                {
                    return reader(rootKey);
                }

                using var subKey = OpenAppHiveSubKey(rootKey, normalizedSubKey);
                return subKey is null ? fallback : reader(subKey);
            },
            fallback);
    }

    private static T WithLoadedAppHive<T>(string datPath, Func<RegistryKey, T> reader, T fallback)
    {
        if (string.IsNullOrWhiteSpace(datPath) || !File.Exists(datPath))
        {
            return fallback;
        }

        try
        {
            if (new FileInfo(datPath).Length == 0)
            {
                return fallback;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return fallback;
        }

        SafeRegistryHandle? hiveHandle = null;
        string? tempDatPath = null;

        try
        {
            // Use dwOptions = 0 first so an already-loaded live MSIX/user hive can share its handle cleanly.
            var loadErr = PInvoke.RegLoadAppKey(datPath, out hiveHandle, KeyReadAccessMask, dwOptions: 0);
            if (loadErr != WIN32_ERROR.ERROR_SUCCESS)
            {
                hiveHandle.Dispose();
                hiveHandle = null;

                tempDatPath = TryCopyHiveToTemp(datPath);
                if (tempDatPath is null)
                {
                    return fallback;
                }

                loadErr = PInvoke.RegLoadAppKey(tempDatPath, out hiveHandle, KeyReadAccessMask, RegProcessAppKeyOption);
                if (loadErr != WIN32_ERROR.ERROR_SUCCESS)
                {
                    hiveHandle.Dispose();
                    hiveHandle = null;
                    return fallback;
                }
            }

            using var rootKey = RegistryKey.FromHandle(hiveHandle);
            hiveHandle = null; // Ownership transferred to rootKey.

            return reader(rootKey);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return fallback;
        }
        finally
        {
            hiveHandle?.Dispose();
            if (tempDatPath is not null)
            {
                CleanupTempHiveFiles(tempDatPath);
            }
        }
    }

    private static RegistryTreeSnapshot? ReadSubtreeFromAppHive(RegistryKey rootKey, string subKeyPath)
    {
        var normalizedSubKey = WindowsRegistryHelper.NormalizeSubKeyPath(subKeyPath);
        var formattedRootPath = string.IsNullOrEmpty(normalizedSubKey)
            ? "HKEY_CURRENT_USER"
            : $"HKEY_CURRENT_USER\\{normalizedSubKey}";

        if (string.IsNullOrEmpty(normalizedSubKey))
        {
            return WindowsRegistryHelper.ReadSubtreeFromKey(rootKey, formattedRootPath);
        }

        using var subKey = OpenAppHiveSubKey(rootKey, normalizedSubKey);
        return subKey is null ? null : WindowsRegistryHelper.ReadSubtreeFromKey(subKey, formattedRootPath);
    }

    private static RegistryKey? OpenAppHiveSubKey(RegistryKey rootKey, string normalizedSubKey)
    {
        var directSubKey = rootKey.OpenSubKey(normalizedSubKey, writable: false);
        if (directSubKey is not null)
        {
            return directSubKey;
        }

        // Desktop Bridge / Helium User.dat hives may nest virtualized HKCU under Registry\User\<SID>\<subKey>.
        if (!normalizedSubKey.StartsWith(@"Registry\", StringComparison.OrdinalIgnoreCase))
        {
            using var registryUserKey = rootKey.OpenSubKey(@"Registry\User", writable: false);
            if (registryUserKey is not null)
            {
                foreach (var sidName in registryUserKey.GetSubKeyNames())
                {
                    var sidSubKey = registryUserKey.OpenSubKey($"{sidName}\\{normalizedSubKey}", writable: false);
                    if (sidSubKey is not null)
                    {
                        return sidSubKey;
                    }
                }
            }
        }

        return null;
    }

    private static string? TryCopyHiveToTemp(string sourceDatPath)
    {
        var tempPath = Path.Combine(Path.GetTempPath(), $"appcapsule-msixhive-{Guid.NewGuid():N}.dat");
        try
        {
            using var sourceStream = new FileStream(
                sourceDatPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            using var destStream = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None);
            sourceStream.CopyTo(destStream);
            return tempPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            CleanupTempHiveFiles(tempPath);
            return null;
        }
    }

    private static void CleanupTempHiveFiles(string tempDatPath)
    {
        TryDeleteIfExists(tempDatPath);
        TryDeleteIfExists($"{tempDatPath}.LOG1");
        TryDeleteIfExists($"{tempDatPath}.LOG2");
    }

    private static void TryDeleteIfExists(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort cleanup of temp hive artifact.
        }
    }
}

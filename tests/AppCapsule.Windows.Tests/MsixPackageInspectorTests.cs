using System.Runtime.InteropServices;
using AppCapsule.Core.Sources;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using CoreRegistryValueKind = AppCapsule.Core.Sources.RegistryValueKind;

namespace AppCapsule.Windows.Tests;

public sealed class MsixPackageInspectorTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_MsixTests_{Guid.NewGuid():N}");

    public MsixPackageInspectorTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public void DiscoverPackages_FindsPackagesWithLocalState_AndIgnoresInvalidFolders()
    {
        var packagesDir = Path.Combine(_tempRoot, "Packages");
        var wtLocalState = Path.Combine(packagesDir, "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "LocalState");
        var customLocalState = Path.Combine(packagesDir, "Contoso.Editor_1a2b3c4d5e6f7", "LocalState");
        var emptyPkg = Path.Combine(packagesDir, "Empty.Package_1234567890abc");

        Directory.CreateDirectory(wtLocalState);
        Directory.CreateDirectory(customLocalState);
        Directory.CreateDirectory(emptyPkg);

        var discovered = MsixPackageInspector.DiscoverPackages(packagesDir);

        Assert.Equal(2, discovered.Count);
        Assert.Contains(discovered, p =>
            p.ChannelName == "msix" &&
            p.MsixPackageFamily == "Microsoft.WindowsTerminal_8wekyb3d8bbwe" &&
            string.Equals(p.RootPath, wtLocalState, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(discovered, p =>
            p.ChannelName == "msix" &&
            p.MsixPackageFamily == "Contoso.Editor_1a2b3c4d5e6f7" &&
            string.Equals(p.RootPath, customLocalState, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(discovered, p =>
            string.Equals(p.MsixPackageFamily, "Empty.Package_1234567890abc", StringComparison.OrdinalIgnoreCase));

        Assert.Empty(MsixPackageInspector.DiscoverPackages(Path.Combine(_tempRoot, "MissingPackages")));
    }

    [Fact]
    public void ReadMsixRegistryDat_ReturnsNull_WhenMissingOrInvalid()
    {
        var missingPkg = Path.Combine(_tempRoot, "MissingPkg");
        Directory.CreateDirectory(missingPkg);

        Assert.Null(MsixPackageInspector.ReadMsixRegistryDat(missingPkg, @"Software\Test"));

        var invalidPkg = Path.Combine(_tempRoot, "InvalidPkg");
        var heliumDir = Path.Combine(invalidPkg, "SystemAppData", "Helium");
        Directory.CreateDirectory(heliumDir);
        File.WriteAllBytes(Path.Combine(heliumDir, "User.dat"), "not-a-valid-registry-hive"u8.ToArray());

        Assert.Null(MsixPackageInspector.ReadMsixRegistryDat(invalidPkg, @"Software\Test"));
    }

    [Fact]
    public void ReadMsixRegistryDat_LoadsRealApplicationHiveViaRegLoadAppKey_AndReadsValues()
    {
        var pkgRoot = Path.Combine(_tempRoot, "RealHivePkg");
        var heliumDir = Path.Combine(pkgRoot, "SystemAppData", "Helium");
        Directory.CreateDirectory(heliumDir);
        var datPath = Path.Combine(heliumDir, "User.dat");

        // Create a genuine loadable Windows registry hive via RegLoadAppKey (standard-user compatible).
        const uint KEY_ALL_ACCESS = 0x000F003F;
        const uint REG_PROCESS_APPKEY = 0x00000001;
        var createErr = NativeHiveHelper.RegLoadAppKeyW(datPath, out var writeHandle, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0);
        Assert.Equal(0, createErr);

        using (writeHandle)
        using (var hiveRoot = RegistryKey.FromHandle(writeHandle))
        using (var appKey = hiveRoot.CreateSubKey(@"Software\AppCapsuleMsixTest\Settings", writable: true))
        {
            Assert.NotNull(appKey);
            appKey.SetValue("Theme", "Midnight", Microsoft.Win32.RegistryValueKind.String);
            appKey.SetValue("FontSize", 14, Microsoft.Win32.RegistryValueKind.DWord);
        }

        // Read back through MsixPackageInspector (must unload cleanly so temp folder can be deleted).
        var snapshot = MsixPackageInspector.ReadMsixRegistryDat(pkgRoot, @"Software\AppCapsuleMsixTest");
        Assert.NotNull(snapshot);
        Assert.True(snapshot.Keys.TryGetValue("Settings", out var entries));
        Assert.Contains(entries, e => e.Name == "Theme" && e.Kind == CoreRegistryValueKind.String && e.ValueData == "Midnight");
        Assert.Contains(entries, e => e.Name == "FontSize" && e.Kind == CoreRegistryValueKind.DWord && e.ValueData == "14");

        // Missing subkey inside valid hive returns null gracefully.
        Assert.Null(MsixPackageInspector.ReadMsixRegistryDat(pkgRoot, @"Software\DoesNotExist"));
    }

    [Fact]
    public void ReadMsixRegistryDat_HandlesAlreadyLoadedHive_AndTempCopyFallbackWithCleanup()
    {
        var pkgRoot = Path.Combine(_tempRoot, "LockedHivePkg");
        var heliumDir = Path.Combine(pkgRoot, "SystemAppData", "Helium");
        Directory.CreateDirectory(heliumDir);
        var datPath = Path.Combine(heliumDir, "User.dat");

        const uint KEY_ALL_ACCESS = 0x000F003F;
        const uint KEY_READ = 0x00020019;
        const uint REG_PROCESS_APPKEY = 0x00000001;
        var createErr = NativeHiveHelper.RegLoadAppKeyW(datPath, out var writeHandle, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0);
        Assert.Equal(0, createErr);

        using (writeHandle)
        using (var hiveRoot = RegistryKey.FromHandle(writeHandle))
        using (var appKey = hiveRoot.CreateSubKey(@"Software\LockedMsixApp", writable: true))
        {
            Assert.NotNull(appKey);
            appKey.SetValue("Mode", "Compact", Microsoft.Win32.RegistryValueKind.String);
        }

        // 1. When hive is already loaded by another handle (dwOptions = 0), ReadMsixRegistryDat shares access cleanly.
        var sharedErr = NativeHiveHelper.RegLoadAppKeyW(datPath, out var sharedHandle, KEY_READ, dwOptions: 0, 0);
        Assert.Equal(0, sharedErr);
        using (sharedHandle)
        {
            var sharedSnapshot = MsixPackageInspector.ReadMsixRegistryDat(pkgRoot, @"Software\LockedMsixApp");
            Assert.NotNull(sharedSnapshot);
            var modeEntry = Assert.Single(sharedSnapshot.Keys[""], e => e.Name == "Mode");
            Assert.Equal("Compact", modeEntry.ValueData);
        }

        // 2. When file sharing blocks direct RegLoadAppKey, ReadMsixRegistryDat falls back to temp copy and cleans up.
        var existingTempFiles = Directory.GetFiles(Path.GetTempPath(), "appcapsule-msixhive-*.dat")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        using (var lockStream = new FileStream(datPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var fallbackSnapshot = MsixPackageInspector.ReadMsixRegistryDat(pkgRoot, @"Software\LockedMsixApp");
            Assert.NotNull(fallbackSnapshot);
            var modeEntry = Assert.Single(fallbackSnapshot.Keys[""], e => e.Name == "Mode");
            Assert.Equal("Compact", modeEntry.ValueData);
        }

        var remainingTempFiles = Directory.GetFiles(Path.GetTempPath(), "appcapsule-msixhive-*.dat")
            .Where(f => !existingTempFiles.Contains(f))
            .ToList();
        Assert.Empty(remainingTempFiles);
    }

    [Fact]
    public void ReadMsixRegistryDat_ResolvesNestedRegistryUserSidSubtree_InGenuineAppHive()
    {
        var pkgRoot = Path.Combine(_tempRoot, "NestedHeliumPkg");
        var heliumDir = Path.Combine(pkgRoot, "SystemAppData", "Helium");
        Directory.CreateDirectory(heliumDir);
        var datPath = Path.Combine(heliumDir, "User.dat");

        const uint KEY_ALL_ACCESS = 0x000F003F;
        const uint REG_PROCESS_APPKEY = 0x00000001;
        var createErr = NativeHiveHelper.RegLoadAppKeyW(datPath, out var writeHandle, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0);
        Assert.Equal(0, createErr);

        using (writeHandle)
        using (var hiveRoot = RegistryKey.FromHandle(writeHandle))
        using (var nestedAppKey = hiveRoot.CreateSubKey(
            @"Registry\User\S-1-5-21-1000-2000-3000-1001\Software\Contoso\NestedApp",
            writable: true))
        {
            Assert.NotNull(nestedAppKey);
            nestedAppKey.SetValue("Profile", "HeliumNested", Microsoft.Win32.RegistryValueKind.String);
            nestedAppKey.SetValue("Enabled", 1, Microsoft.Win32.RegistryValueKind.DWord);
        }

        // Direct Software\Contoso\NestedApp does not exist at hive root; inspector must resolve Registry\User\<SID>\...
        var snapshot = MsixPackageInspector.ReadMsixRegistryDat(pkgRoot, @"Software\Contoso\NestedApp");
        Assert.NotNull(snapshot);
        Assert.Equal(@"HKEY_CURRENT_USER\Software\Contoso\NestedApp", snapshot.RootPath);
        Assert.True(snapshot.Keys.TryGetValue(string.Empty, out var rootEntries));
        Assert.Contains(rootEntries, e => e.Name == "Profile" && e.Kind == CoreRegistryValueKind.String && e.ValueData == "HeliumNested");
        Assert.Contains(rootEntries, e => e.Name == "Enabled" && e.Kind == CoreRegistryValueKind.DWord && e.ValueData == "1");
    }

    private static class NativeHiveHelper
    {
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        internal static extern int RegLoadAppKeyW(
            string lpFile,
            out SafeRegistryHandle phkResult,
            uint samDesired,
            uint dwOptions,
            uint reserved);
    }
}

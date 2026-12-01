using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Tests.Primitives;

public sealed class ChannelResolverTests
{
    [Fact]
    public void ResolveForRestore_NeverPreseedsMsixPackages_WhenUninstalled()
    {
        var resolver = new ChannelResolver();
        var targetSource = new StubChannelCaptureSource(
            new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.AppData] = @"C:\Target\AppData\Roaming",
                [KnownFolderToken.LocalAppData] = @"C:\Target\AppData\Local",
                [KnownFolderToken.UserProfile] = @"C:\Target"
            },
            installedChannels: []);

        var msixOnlyManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "msix-only-app",
            Name = "MSIX Only App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["msix"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe
                    {
                        WingetId = "9N0DX20HK701",
                        PackageFamilyName = "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
                        Paths = ["%LOCALAPPDATA%/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState"]
                    }
                }
            },
            Items =
            [
                new AdapterItem { Id = "cfg", Type = PrimitiveType.JsonSubset, Path = "settings.json" }
            ]
        };

        var msixResult = resolver.ResolveForRestore(msixOnlyManifest, targetSource, preseedMissing: true);
        Assert.True(msixResult.RequiresPackageInstall);
        Assert.False(msixResult.IsPreseeded);
        Assert.Null(msixResult.ChannelRoot);
        Assert.Equal(ChannelResolutionStatus.RequiresPackageInstall, msixResult.Status);
        Assert.Equal("9N0DX20HK701", msixResult.WingetId);

        var win32Manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "win32-app",
            Name = "Win32 App",
            Category = AdapterCategory.Creator,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["win32"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe
                    {
                        WingetId = "Example.Win32",
                        Paths = ["%APPDATA%/Win32App"]
                    }
                }
            },
            Items =
            [
                new AdapterItem { Id = "cfg", Type = PrimitiveType.IniSection, Path = "%APPDATA%/Win32App/config.ini" }
            ]
        };

        var win32Result = resolver.ResolveForRestore(win32Manifest, targetSource, preseedMissing: true);
        Assert.False(win32Result.RequiresPackageInstall);
        Assert.True(win32Result.IsPreseeded);
        Assert.Equal(ChannelResolutionStatus.Preseeded, win32Result.Status);
        Assert.Equal("win32", win32Result.ChannelName);
        Assert.Equal(@"C:\Target\AppData\Roaming\Win32App", win32Result.ChannelRoot);

        var scoopAndMsixManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "windows-terminal",
            Name = "Windows Terminal",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["msix"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe
                    {
                        PackageFamilyName = "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
                        Paths = ["%LOCALAPPDATA%/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState"]
                    }
                },
                ["scoop"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe
                    {
                        Paths = ["%USERPROFILE%/scoop/apps/windows-terminal/current/settings"]
                    },
                    RootOverride = "%USERPROFILE%/scoop/apps/windows-terminal/current/settings"
                }
            },
            Items =
            [
                new AdapterItem { Id = "settings", Type = PrimitiveType.JsonSubset, Path = "settings.json" }
            ]
        };

        var scoopResult = resolver.ResolveForRestore(scoopAndMsixManifest, targetSource, preseedMissing: true);
        Assert.False(scoopResult.RequiresPackageInstall);
        Assert.True(scoopResult.IsPreseeded);
        Assert.Equal("scoop", scoopResult.ChannelName);
        Assert.Equal(@"C:\Target\scoop\apps\windows-terminal\current\settings", scoopResult.ChannelRoot);

        var portableManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "portable-app",
            Name = "Portable App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["portable"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe
                    {
                        Paths = ["%USERPROFILE%/Tools/PortableApp"]
                    }
                }
            },
            Items =
            [
                new AdapterItem { Id = "cfg", Type = PrimitiveType.FileGlob, Path = "app.cfg" }
            ]
        };

        var portableResult = resolver.ResolveForRestore(portableManifest, targetSource, preseedMissing: true);
        Assert.False(portableResult.RequiresPackageInstall);
        Assert.True(portableResult.IsPreseeded);
        Assert.Equal("portable", portableResult.ChannelName);
        Assert.Equal(@"C:\Target\Tools\PortableApp", portableResult.ChannelRoot);
    }

    [Fact]
    public void ResolveForRestore_WhenPreseedMissingFalse_SkipsUninstalledNonMsixApp()
    {
        var resolver = new ChannelResolver();
        var targetSource = new StubChannelCaptureSource(
            new Dictionary<KnownFolderToken, string> { [KnownFolderToken.AppData] = @"C:\Target\AppData\Roaming" },
            installedChannels: []);

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "obs-studio",
            Name = "OBS Studio",
            Category = AdapterCategory.Creator,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["win32"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe
                    {
                        WingetId = "OBSProject.OBSStudio",
                        Paths = ["%APPDATA%/obs-studio"]
                    }
                }
            },
            Items =
            [
                new AdapterItem { Id = "global", Type = PrimitiveType.IniSection, Path = "%APPDATA%/obs-studio/global.ini" }
            ]
        };

        var result = resolver.ResolveForRestore(manifest, targetSource, preseedMissing: false);
        Assert.Equal(ChannelResolutionStatus.SkippedNotInstalled, result.Status);
        Assert.False(result.IsPreseeded);
        Assert.False(result.RequiresPackageInstall);
        Assert.Null(result.ChannelRoot);
        Assert.Equal("OBSProject.OBSStudio", result.WingetId);
    }

    [Fact]
    public void ResolveForCapture_And_InstalledMsixRestore_ResolveDetectedChannelAndRootOverride()
    {
        var resolver = new ChannelResolver();
        var source = new StubChannelCaptureSource(
            new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.LocalAppData] = @"C:\Users\Alice\AppData\Local",
                [KnownFolderToken.UserProfile] = @"C:\Users\Alice"
            },
            installedChannels:
            [
                new InstalledChannelInfo(
                    "msix",
                    @"C:\Users\Alice\AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState",
                    "1.21.0",
                    "Microsoft.WindowsTerminal_8wekyb3d8bbwe")
            ]);

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "windows-terminal",
            Name = "Windows Terminal",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["msix"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe
                    {
                        PackageFamilyName = "Microsoft.WindowsTerminal_8wekyb3d8bbwe"
                    }
                }
            },
            Items =
            [
                new AdapterItem { Id = "settings", Type = PrimitiveType.JsonSubset, Path = "settings.json" }
            ]
        };

        var captureResult = resolver.ResolveForCapture(manifest, source);
        Assert.Equal(ChannelResolutionStatus.Detected, captureResult.Status);
        Assert.Equal("msix", captureResult.ChannelName);
        Assert.Equal("1.21.0", captureResult.DetectedVersion);
        Assert.Equal("Microsoft.WindowsTerminal_8wekyb3d8bbwe", captureResult.MsixPackageFamily);
        Assert.Equal(
            @"C:\Users\Alice\AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState",
            captureResult.ChannelRoot);

        var restoreResult = resolver.ResolveForRestore(manifest, source, preseedMissing: false);
        Assert.Equal(ChannelResolutionStatus.Detected, restoreResult.Status);
        Assert.False(restoreResult.RequiresPackageInstall);
        Assert.Equal(captureResult.ChannelRoot, restoreResult.ChannelRoot);
    }

    private sealed class StubChannelCaptureSource(
        IReadOnlyDictionary<KnownFolderToken, string> folders,
        IReadOnlyList<InstalledChannelInfo> installedChannels) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m1", Hostname = "h1", WindowsVersion = "10.0", Username = "u1" };
        public IReadOnlyList<string> DiscoverUsers() => ["u1"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => folders.GetValueOrDefault(token);
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => false;
        public Stream OpenRead(string path) => throw new FileNotFoundException(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => throw new FileNotFoundException(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => installedChannels;
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Windows.Hooks;
using AppCapsule.Windows.Rescue;
using Microsoft.Data.Sqlite;
using CoreRegistryValueKind = AppCapsule.Core.Sources.RegistryValueKind;

namespace AppCapsule.Windows.Tests.Rescue;

public sealed class OfflineRescueWindowsTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_RescueWinTests_{Guid.NewGuid():N}");

    public OfflineRescueWindowsTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public void BackupPrivilegeOfflineFileSystem_ReadsSyntheticTree_AndHandlesNonElevatedPrivilegeAttempt()
    {
        var fs = new BackupPrivilegeOfflineFileSystem();
        _ = fs.TryEnableBackupPrivilege(); // Must never throw regardless of token privilege level

        var sampleFile = Path.Combine(_tempRoot, "sample.txt");
        File.WriteAllText(sampleFile, "offline-read-check");

        Assert.True(fs.FileExists(sampleFile));
        Assert.True(fs.DirectoryExists(_tempRoot));
        using var stream = fs.OpenRead(sampleFile);
        using var reader = new StreamReader(stream);
        Assert.Equal("offline-read-check", reader.ReadToEnd());
    }

    [Fact]
    public async Task ManagedRegfHiveReader_ReadsRealOffRegHive_AllSixValueKinds_WithoutMutatingSourceFile()
    {
        var ct = TestContext.Current.CancellationToken;
        var hivePath = Path.Combine(_tempRoot, "NTUSER.DAT");
        var binarySample = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };

        TestOffRegHiveBuilder.BuildHive(hivePath, hive =>
        {
            hive.SetString(@"Software\DemoApp", "Theme", "Dark");
            hive.SetExpandString(@"Software\DemoApp", "WorkspaceDir", @"%USERPROFILE%\Projects");
            hive.SetDword(@"Software\DemoApp", "FontSize", 16U);
            hive.SetQword(@"Software\DemoApp", "LargeCounter", 9_876_543_210UL);
            hive.SetMultiString(@"Software\DemoApp", "RecentItems", ["one", "two"]);
            hive.SetBinary(@"Software\DemoApp", "RawBytes", binarySample);
            hive.SetString(@"Software\DemoApp\Nested", "Channel", "Beta");
        });

        var shaBefore = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(hivePath, ct)));
        var mtimeBefore = File.GetLastWriteTimeUtc(hivePath);

        var reader = new ManagedRegfHiveReader();
        var tree = reader.ReadSubtree(hivePath, [], "HKEY_CURRENT_USER", @"Software\DemoApp");

        Assert.NotNull(tree);
        Assert.Equal(@"HKEY_CURRENT_USER\Software\DemoApp", tree.RootPath);

        var rootValues = tree.Keys[string.Empty].ToDictionary(static v => v.Name, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(CoreRegistryValueKind.String, rootValues["Theme"].Kind);
        Assert.Equal("Dark", rootValues["Theme"].ValueData);

        Assert.Equal(CoreRegistryValueKind.ExpandString, rootValues["WorkspaceDir"].Kind);
        Assert.Equal(@"%USERPROFILE%\Projects", rootValues["WorkspaceDir"].ValueData);

        Assert.Equal(CoreRegistryValueKind.DWord, rootValues["FontSize"].Kind);
        Assert.Equal("16", rootValues["FontSize"].ValueData);

        Assert.Equal(CoreRegistryValueKind.QWord, rootValues["LargeCounter"].Kind);
        Assert.Equal("9876543210", rootValues["LargeCounter"].ValueData);

        Assert.Equal(CoreRegistryValueKind.MultiString, rootValues["RecentItems"].Kind);
        Assert.Equal(["one", "two"], JsonSerializer.Deserialize<string[]>(rootValues["RecentItems"].ValueData)!);

        Assert.Equal(CoreRegistryValueKind.Binary, rootValues["RawBytes"].Kind);
        Assert.Equal(Convert.ToBase64String(binarySample), rootValues["RawBytes"].ValueData);

        var nestedValues = tree.Keys["Nested"];
        Assert.Single(nestedValues);
        Assert.Equal("Channel", nestedValues[0].Name);
        Assert.Equal("Beta", nestedValues[0].ValueData);

        // Cached second lookup & verified source hive was never mutated
        var missing = reader.ReadSubtree(hivePath, [], "HKEY_CURRENT_USER", @"Software\NonExistent");
        Assert.Null(missing);

        var shaAfter = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(hivePath, ct)));
        var mtimeAfter = File.GetLastWriteTimeUtc(hivePath);
        Assert.Equal(shaBefore, shaAfter);
        Assert.Equal(mtimeBefore, mtimeAfter);
    }

    [Fact]
    public async Task WifiProfilesOfflineHook_CapturesOfflineXmlAndNeverAutoRestores()
    {
        var ct = TestContext.Current.CancellationToken;
        var driveRoot = SeedSyntheticDrive("wifi-drive");
        var xmlPath = Path.Combine(driveRoot, "ProgramData", "Microsoft", "Wlansvc", "Profiles", "Interfaces", "{IFACE-1}", "HomeNet.xml");
        Directory.CreateDirectory(Path.GetDirectoryName(xmlPath)!);
        await File.WriteAllTextAsync(
            xmlPath,
            """
            <?xml version="1.0"?>
            <WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
              <name>HomeNet</name>
              <MSM><security><sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C</keyMaterial></sharedKey></security></MSM>
            </WLANProfile>
            """,
            ct);

        var offlineSource = new OfflineDriveSource(new OfflineDriveOptions { SourceRoot = driveRoot });
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "rescue-wifi-profiles",
            Name = "Offline Wi-Fi Profiles",
            Category = AdapterCategory.Rescue,
            SupportLevel = SupportLevel.RescueOnly,
            PostRestoreNotes = ["Re-enter Wi-Fi passwords manually."],
            Items = [new AdapterItem { Id = "wifi", Type = PrimitiveType.CustomHook, HookId = "wifi-profiles-offline" }]
        };

        var hook = new WifiProfilesOfflineHook();
        var tokenization = new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []);

        var capture = await hook.CaptureAsync(manifest, manifest.Items[0], offlineSource, tokenization, ct);
        var payload = Assert.Single(capture.Payloads);
        Assert.Equal("{{PROGRAMDATA}}/Microsoft/Wlansvc/Profiles/Interfaces/{IFACE-1}/HomeNet.xml", payload.LogicalPath);
        Assert.Equal(SemanticFormat.Xml, payload.SemanticFormat);
        Assert.Contains(capture.Checklist, c => c.Contains("<protected>true</protected>", StringComparison.Ordinal));

        var liveSkip = await hook.CaptureAsync(manifest, manifest.Items[0], new FakeLiveSource(), tokenization, ct);
        Assert.Empty(liveSkip.Payloads);
        Assert.NotEmpty(liveSkip.Warnings);

        var staged = await hook.StageRestoreAsync(manifest, manifest.Items[0], [payload], new FakeLiveSource(), new Dictionary<string, string>(), ct);
        Assert.Empty(staged.FileWrites);
        Assert.Contains(staged.Warnings, w => w.Contains("never auto-imported", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task BrowserBookmarksOfflineHook_CapturesChromiumAndFirefoxOfflineAndNeverAutoRestores()
    {
        var ct = TestContext.Current.CancellationToken;
        var driveRoot = SeedSyntheticDrive("bookmarks-drive");
        var chromeBookmarks = Path.Combine(driveRoot, "Users", "OldUser", "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Bookmarks");
        var firefoxPlaces = Path.Combine(driveRoot, "Users", "OldUser", "AppData", "Roaming", "Mozilla", "Firefox", "Profiles", "abcd.default-release", "places.sqlite");
        var firefoxPrefs = Path.Combine(driveRoot, "Users", "OldUser", "AppData", "Roaming", "Mozilla", "Firefox", "Profiles", "abcd.default-release", "prefs.js");

        Directory.CreateDirectory(Path.GetDirectoryName(chromeBookmarks)!);
        Directory.CreateDirectory(Path.GetDirectoryName(firefoxPlaces)!);

        await File.WriteAllTextAsync(chromeBookmarks, "{\"roots\":{\"bookmark_bar\":{\"children\":[]}}}", ct);
        await File.WriteAllTextAsync(firefoxPrefs, "user_pref(\"browser.startup.page\", 3);\n", ct);

        using (var conn = new SqliteConnection($"Data Source={firefoxPlaces};Pooling=False"))
        {
            await conn.OpenAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, title TEXT); INSERT INTO moz_bookmarks VALUES (1, 'Home');";
            await cmd.ExecuteNonQueryAsync(ct);
        }

        var offlineSource = new OfflineDriveSource(new OfflineDriveOptions { SourceRoot = driveRoot });
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "rescue-browser-bookmarks",
            Name = "Offline Browser Bookmarks",
            Category = AdapterCategory.Rescue,
            SupportLevel = SupportLevel.RescueOnly,
            PostRestoreNotes = ["Import bookmarks manually."],
            Items = [new AdapterItem { Id = "bookmarks", Type = PrimitiveType.CustomHook, HookId = "browser-bookmarks-offline" }]
        };

        var hook = new BrowserBookmarksOfflineHook();
        var tokenization = new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []);

        var capture = await hook.CaptureAsync(manifest, manifest.Items[0], offlineSource, tokenization, ct);
        Assert.Equal(3, capture.Payloads.Count);
        Assert.Contains(capture.Payloads, p => p.LogicalPath == "{{LOCALAPPDATA}}/Google/Chrome/User Data/Default/Bookmarks" && p.SemanticFormat == SemanticFormat.Json);
        Assert.Contains(capture.Payloads, p => p.LogicalPath == "{{APPDATA}}/Mozilla/Firefox/Profiles/abcd.default-release/places.sqlite");
        Assert.Contains(capture.Payloads, p => p.LogicalPath == "{{APPDATA}}/Mozilla/Firefox/Profiles/abcd.default-release/prefs.js" && p.SemanticFormat == SemanticFormat.PlainText);

        var liveSkip = await hook.CaptureAsync(manifest, manifest.Items[0], new FakeLiveSource(), tokenization, ct);
        Assert.Empty(liveSkip.Payloads);

        var staged = await hook.StageRestoreAsync(manifest, manifest.Items[0], capture.Payloads, new FakeLiveSource(), new Dictionary<string, string>(), ct);
        Assert.Empty(staged.FileWrites);
        Assert.Empty(staged.SqliteUpserts);
    }

    private string SeedSyntheticDrive(string name)
    {
        var root = Path.Combine(_tempRoot, name);
        Directory.CreateDirectory(Path.Combine(root, "Users", "OldUser", "AppData", "Roaming"));
        Directory.CreateDirectory(Path.Combine(root, "Users", "OldUser", "AppData", "Local"));
        Directory.CreateDirectory(Path.Combine(root, "ProgramData"));
        Directory.CreateDirectory(Path.Combine(root, "Windows", "System32", "config"));
        return root;
    }

    private sealed class FakeLiveSource : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "live", Hostname = "HOST", WindowsVersion = "10.0", Username = "u" };
        public IReadOnlyList<string> DiscoverUsers() => ["u"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => null;
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => false;
        public Stream OpenRead(string path) => throw new FileNotFoundException(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => [];
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }
}

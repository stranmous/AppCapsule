using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Sources;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using CoreRegistryValueKind = AppCapsule.Core.Sources.RegistryValueKind;
using Win32Registry = Microsoft.Win32.Registry;

namespace AppCapsule.Windows.Tests;

public sealed class LiveRegistryRoundTripTests : IDisposable
{
    private readonly string _testSubKeyPath = $@"Software\AppCapsule_Test_{Guid.NewGuid():N}";
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_LiveRegTests_{Guid.NewGuid():N}");

    public LiveRegistryRoundTripTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        Win32Registry.CurrentUser.DeleteSubKeyTree(_testSubKeyPath, throwOnMissingSubKey: false);
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task CaptureAndRestore_RoundTripsAllRegistryValueKinds_DefaultValue_AndMergeVsReplace()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new LiveWindowsSource();
        var target = new WindowsRestoreTarget();

        var binaryBytes = new byte[] { 0x00, 0x11, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF };
        var multiStrings = new[] { "First Line", @"C:\Path\With\Backslashes", "Third" };
        const uint highDword = 0x80000042u;
        const ulong highQword = 0xF000000000001234UL;

        using (var root = Win32Registry.CurrentUser.CreateSubKey(_testSubKeyPath, writable: true))
        {
            root.SetValue("", "DefaultRootValue", Microsoft.Win32.RegistryValueKind.String);
            root.SetValue("StringVal", "Hello Windows", Microsoft.Win32.RegistryValueKind.String);
            root.SetValue("ExpandVal", @"%USERPROFILE%\Tools", Microsoft.Win32.RegistryValueKind.ExpandString);
            root.SetValue("DWordVal", unchecked((int)highDword), Microsoft.Win32.RegistryValueKind.DWord);
            root.SetValue("QWordVal", unchecked((long)highQword), Microsoft.Win32.RegistryValueKind.QWord);
            root.SetValue("MultiVal", multiStrings, Microsoft.Win32.RegistryValueKind.MultiString);
            root.SetValue("BinaryVal", binaryBytes, Microsoft.Win32.RegistryValueKind.Binary);

            using var nested = root.CreateSubKey(@"Nested\Leaf", writable: true);
            nested.SetValue("Flag", 1, Microsoft.Win32.RegistryValueKind.DWord);
        }

        var captured = source.ReadRegistrySubtree(RegistryRoot.Hkcu, _testSubKeyPath);
        Assert.NotNull(captured);
        Assert.True(captured.Keys.TryGetValue("", out var rootEntries));
        Assert.Contains(rootEntries, e => e.Name == "" && e.Kind == CoreRegistryValueKind.String && e.ValueData == "DefaultRootValue");
        Assert.Contains(rootEntries, e => e.Name == "StringVal" && e.Kind == CoreRegistryValueKind.String && e.ValueData == "Hello Windows");
        Assert.Contains(rootEntries, e => e.Name == "ExpandVal" && e.Kind == CoreRegistryValueKind.ExpandString && e.ValueData == @"%USERPROFILE%\Tools");
        Assert.Contains(rootEntries, e => e.Name == "DWordVal" && e.Kind == CoreRegistryValueKind.DWord && e.ValueData == "2147483714");
        Assert.Contains(rootEntries, e => e.Name == "QWordVal" && e.Kind == CoreRegistryValueKind.QWord && e.ValueData == "17293822569102709300");
        Assert.Contains(rootEntries, e => e.Name == "BinaryVal" && e.Kind == CoreRegistryValueKind.Binary && e.ValueData == Convert.ToBase64String(binaryBytes));

        var multiEntry = Assert.Single(rootEntries, e => e.Name == "MultiVal");
        Assert.Equal(CoreRegistryValueKind.MultiString, multiEntry.Kind);
        Assert.Equal(multiStrings, JsonSerializer.Deserialize<string[]>(multiEntry.ValueData));

        Assert.True(captured.Keys.TryGetValue(@"Nested\Leaf", out var leafEntries));
        Assert.Contains(leafEntries, e => e.Name == "Flag" && e.Kind == CoreRegistryValueKind.DWord && e.ValueData == "1");

        // Delete original tree, then restore cleanly into an empty target.
        Win32Registry.CurrentUser.DeleteSubKeyTree(_testSubKeyPath, throwOnMissingSubKey: false);
        Assert.Null(source.ReadRegistrySubtree(RegistryRoot.Hkcu, _testSubKeyPath));

        await target.ApplyRegistryTreeAsync(RegistryRoot.Hkcu, _testSubKeyPath, captured, RestoreMode.Replace, ct);

        // Verify raw Win32 registry types & unexpanded REG_EXPAND_SZ match exactly.
        using (var restoredRoot = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false))
        {
            Assert.NotNull(restoredRoot);
            Assert.Equal("DefaultRootValue", restoredRoot.GetValue(""));
            Assert.Equal(Microsoft.Win32.RegistryValueKind.ExpandString, restoredRoot.GetValueKind("ExpandVal"));
            Assert.Equal(@"%USERPROFILE%\Tools", restoredRoot.GetValue("ExpandVal", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
            Assert.Equal(unchecked((int)highDword), restoredRoot.GetValue("DWordVal"));
            Assert.Equal(unchecked((long)highQword), restoredRoot.GetValue("QWordVal"));
            Assert.Equal(multiStrings, (string[]?)restoredRoot.GetValue("MultiVal"));
            Assert.Equal(binaryBytes, (byte[]?)restoredRoot.GetValue("BinaryVal"));
        }

        // Verify Merge preserves sibling values/subkeys while Replace overwrites them.
        using (var root = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: true)!)
        {
            root.SetValue("SiblingOnly", "KeepMe", Microsoft.Win32.RegistryValueKind.String);
            root.SetValue("StringVal", "ModifiedBeforeMerge", Microsoft.Win32.RegistryValueKind.String);
        }

        await target.ApplyRegistryTreeAsync(RegistryRoot.Hkcu, _testSubKeyPath, captured, RestoreMode.Merge, ct);
        using (var afterMerge = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false)!)
        {
            Assert.Equal("KeepMe", afterMerge.GetValue("SiblingOnly"));
            Assert.Equal("Hello Windows", afterMerge.GetValue("StringVal"));
        }

        await target.ApplyRegistryTreeAsync(RegistryRoot.Hkcu, _testSubKeyPath, captured, RestoreMode.Replace, ct);
        using (var afterReplace = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false)!)
        {
            Assert.Null(afterReplace.GetValue("SiblingOnly"));
        }

        // Verify RestoreRegistryFromSnapshotAsync restores previousTree cleanly (removing added values/subkeys).
        using (var mutateRoot = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: true)!)
        {
            mutateRoot.SetValue("StringVal", "MutatedBeforeUndo", Microsoft.Win32.RegistryValueKind.String);
            mutateRoot.SetValue("ExtraValue", "ShouldBeRemoved", Microsoft.Win32.RegistryValueKind.String);
            using var extraSub = mutateRoot.CreateSubKey("ExtraSubKey", writable: true);
            extraSub.SetValue("X", 99, Microsoft.Win32.RegistryValueKind.DWord);
        }

        await target.RestoreRegistryFromSnapshotAsync(RegistryRoot.Hkcu, _testSubKeyPath, captured, ct);
        using (var afterUndo = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false)!)
        {
            Assert.Equal("Hello Windows", afterUndo.GetValue("StringVal"));
            Assert.Null(afterUndo.GetValue("ExtraValue"));
            Assert.Null(afterUndo.OpenSubKey("ExtraSubKey"));
        }

        // Verify RestoreRegistryFromSnapshotAsync deletes subtree when previousTree is null.
        await target.RestoreRegistryFromSnapshotAsync(RegistryRoot.Hkcu, _testSubKeyPath, previousTree: null, ct);
        Assert.Null(source.ReadRegistrySubtree(RegistryRoot.Hkcu, _testSubKeyPath));
    }

    [Fact]
    public async Task UpsertSqliteKvAsync_SupportsDefaultAndCustomTables_PreservesSiblings_AndRejectsInvalidTableNames()
    {
        var ct = TestContext.Current.CancellationToken;
        var target = new WindowsRestoreTarget();
        var dbPath = Path.Combine(_tempRoot, "kv-target.vscdb");

        await target.UpsertSqliteKvAsync(
            dbPath,
            new Dictionary<string, string?>
            {
                ["a"] = "1",
                ["keep"] = "original"
            },
            ct);

        await target.UpsertSqliteKvAsync(
            dbPath,
            "ItemTable",
            new Dictionary<string, string?>
            {
                ["a"] = "2",
                ["b"] = null
            },
            ct);

        await target.UpsertSqliteKvAsync(
            dbPath,
            "CustomKv",
            new Dictionary<string, string?> { ["custom"] = "ok" },
            ct);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            target.UpsertSqliteKvAsync(dbPath, "ItemTable; DROP TABLE ItemTable;--", new Dictionary<string, string?> { ["k"] = "v" }, ct));

        var source = new LiveWindowsSource();
        var copiedBytes = source.ReadSqliteDatabaseBytes(dbPath);
        Assert.NotEmpty(copiedBytes);

        var verifyPath = Path.Combine(_tempRoot, "verify-kv.db");
        await File.WriteAllBytesAsync(verifyPath, copiedBytes, ct);
        using var conn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={verifyPath};Mode=ReadOnly;Pooling=False");
        await conn.OpenAsync(ct);

        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT key, value FROM ItemTable ORDER BY key;";
        var rows = new Dictionary<string, string?>(StringComparer.Ordinal);
        using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                rows[reader.GetString(0)] = reader.IsDBNull(1) ? null : reader.GetString(1);
            }
        }

        Assert.Equal("2", rows["a"]);
        Assert.Null(rows["b"]);
        Assert.Equal("original", rows["keep"]);
    }

    [Fact]
    public async Task LiveWindowsSource_ResolvesMetadataVolumesFilesCliAndChannels()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new LiveWindowsSource();

        Assert.Equal(SourceKind.Live, source.SourceKind);
        var meta = source.GetMachineMetadata();
        Assert.False(meta.IsOfflineSource);
        Assert.Equal(64, meta.MachineId.Length);
        Assert.False(string.IsNullOrWhiteSpace(meta.WindowsVersion));
        Assert.Equal(Environment.UserName, meta.Username);
        Assert.Single(source.DiscoverUsers());
        Assert.False(string.IsNullOrWhiteSpace(source.ResolveKnownFolder(Core.Paths.KnownFolderToken.AppData)));

        var sysDrive = Environment.SystemDirectory[..2];
        var fixedVolumes = source.GetFixedVolumes();
        Assert.DoesNotContain(fixedVolumes, v => string.Equals(v.DriveLetter, sysDrive, StringComparison.OrdinalIgnoreCase));

        var probeDir = Path.Combine(_tempRoot, "probe-app");
        Directory.CreateDirectory(probeDir);
        var cfgPath = Path.Combine(probeDir, "settings.json");
        await File.WriteAllTextAsync(cfgPath, "{\"ok\":true}", ct);

        Assert.True(source.FileExists(cfgPath));
        Assert.Single(source.EnumerateFiles(probeDir, "*.json"));
        using (var fs = source.OpenRead(cfgPath))
        {
            Assert.True(fs.Length > 0);
        }

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "probe-app",
            Name = "Probe App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["portable"] = new() { Detect = new ChannelDetectProbe { Paths = [probeDir] } }
            },
            Items = [new AdapterItem { Id = "cfg", Type = PrimitiveType.FileGlob, Path = cfgPath }]
        };

        var detected = source.DetectChannels(manifest);
        var portable = Assert.Single(detected);
        Assert.Equal("portable", portable.ChannelName);

        var cliOk = await source.RunCliAsync("cmd.exe", "/c echo appcapsule-live-ok", ct);
        Assert.Equal(0, cliOk.ExitCode);
        Assert.Contains("appcapsule-live-ok", cliOk.StdOut, StringComparison.Ordinal);

        var cliMissing = await source.RunCliAsync("nonexistent_appcapsule_tool_xyz", "--version", ct);
        Assert.NotEqual(0, cliMissing.ExitCode);
    }

    [Fact]
    public async Task WriteFileAtomicAsync_And_TryGracefulCloseAsync_WorkSafely()
    {
        var ct = TestContext.Current.CancellationToken;
        var target = new WindowsRestoreTarget();
        var filePath = Path.Combine(_tempRoot, "sub", "atomic.json");

        await target.WriteFileAtomicAsync(filePath, "{\"v\":1}"u8.ToArray(), ct);
        Assert.Equal("{\"v\":1}", await File.ReadAllTextAsync(filePath, ct));

        await target.WriteFileAtomicAsync(filePath, "{\"v\":2}"u8.ToArray(), ct);
        Assert.Equal("{\"v\":2}", await File.ReadAllTextAsync(filePath, ct));
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(filePath)!, "*.tmp"));

        // Passing current process ID must never kill itself.
        var closed = await target.TryGracefulCloseAsync([Environment.ProcessId], TimeSpan.FromMilliseconds(50), ct);
        Assert.True(closed);
    }

    [Fact]
    public void LiveWindowsSource_IsolatesHkcuForAlternateTargetUser_NeverFallingBackToCurrentUser()
    {
        string currentSid;
        using (var identity = WindowsIdentity.GetCurrent())
        {
            currentSid = identity.User?.Value ?? throw new InvalidOperationException("Current SID unavailable.");
        }

        var uninstallTestKeyName = $"AppCapsule_AltIsolation_{Guid.NewGuid():N}";
        var uninstallSubKeyPath = $@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{uninstallTestKeyName}";

        try
        {
            using (var cuTestKey = Win32Registry.CurrentUser.CreateSubKey(_testSubKeyPath, writable: true))
            {
                cuTestKey.SetValue("Origin", "CurrentUserHive", Microsoft.Win32.RegistryValueKind.String);
            }

            using (var cuUninstallKey = Win32Registry.CurrentUser.CreateSubKey(uninstallSubKeyPath, writable: true))
            {
                cuUninstallKey.SetValue("DisplayName", uninstallTestKeyName, Microsoft.Win32.RegistryValueKind.String);
                cuUninstallKey.SetValue("DisplayVersion", "1.0.0-cu", Microsoft.Win32.RegistryValueKind.String);
            }

            // 1. Mapped alternate user whose SID points to an accessible loaded hive under HKEY_USERS reads via HKEY_USERS\<SID>.
            var mappedProfileDir = Path.Combine(_tempRoot, "mapped-user");
            Directory.CreateDirectory(mappedProfileDir);
            var mappedSource = new LiveWindowsSource("alt-mapped-user", mappedProfileDir, currentSid);
            var mappedTree = mappedSource.ReadRegistrySubtree(RegistryRoot.Hkcu, _testSubKeyPath);
            Assert.NotNull(mappedTree);
            Assert.Contains(mappedTree.Keys[string.Empty], e => e.Name == "Origin" && e.ValueData == "CurrentUserHive");

            // 2. Unmapped alternate user without NTUSER.DAT MUST NEVER fall back to Registry.CurrentUser.
            var emptyProfileDir = Path.Combine(_tempRoot, "unmapped-user");
            Directory.CreateDirectory(emptyProfileDir);
            var unmappedSource = new LiveWindowsSource("alt-unmapped-user", emptyProfileDir, targetUserSid: null);
            Assert.Null(unmappedSource.ReadRegistrySubtree(RegistryRoot.Hkcu, _testSubKeyPath));

            var regOnlyManifest = new AdapterManifest
            {
                SchemaVersion = 1,
                Id = "hkcu-isolation-reg",
                Name = "HKCU Isolation Reg",
                Category = AdapterCategory.Utility,
                SupportLevel = SupportLevel.Verified,
                Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
                {
                    ["win32"] = new() { Detect = new ChannelDetectProbe { RegistryKey = $@"HKCU\{_testSubKeyPath}" } }
                },
                Items = [new AdapterItem { Id = "reg", Type = PrimitiveType.RegistrySubtree, RegistryKey = $@"HKCU\{_testSubKeyPath}" }]
            };
            Assert.Empty(unmappedSource.DetectChannels(regOnlyManifest));

            var uninstallOnlyManifest = new AdapterManifest
            {
                SchemaVersion = 1,
                Id = "hkcu-isolation-uninstall",
                Name = uninstallTestKeyName,
                Category = AdapterCategory.Utility,
                SupportLevel = SupportLevel.Verified,
                Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
                {
                    ["win32"] = new() { Detect = new ChannelDetectProbe { WingetId = uninstallTestKeyName } }
                },
                Items = [new AdapterItem { Id = "reg", Type = PrimitiveType.RegistrySubtree, RegistryKey = $@"HKCU\{_testSubKeyPath}" }]
            };
            Assert.Empty(unmappedSource.DetectChannels(uninstallOnlyManifest));

            // 3. Unloaded alternate user with NTUSER.DAT reads target user's NTUSER.DAT rather than Registry.CurrentUser.
            var ntUserProfileDir = Path.Combine(_tempRoot, "ntuser-profile");
            Directory.CreateDirectory(ntUserProfileDir);
            var ntUserDatPath = Path.Combine(ntUserProfileDir, "NTUSER.DAT");
            var altUninstallKeyName = $"AltUserOnlyPkg_{Guid.NewGuid():N}";

            const uint KEY_ALL_ACCESS = 0x000F003F;
            const uint REG_PROCESS_APPKEY = 0x00000001;
            var hiveErr = NativeRegistryHelper.RegLoadAppKeyW(ntUserDatPath, out var writeHandle, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0);
            Assert.Equal(0, hiveErr);

            using (writeHandle)
            using (var hiveRoot = RegistryKey.FromHandle(writeHandle))
            {
                using var altKey = hiveRoot.CreateSubKey(_testSubKeyPath, writable: true);
                Assert.NotNull(altKey);
                altKey.SetValue("Origin", "TargetNtUserDat", Microsoft.Win32.RegistryValueKind.String);

                using var altUninstall = hiveRoot.CreateSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{altUninstallKeyName}", writable: true);
                Assert.NotNull(altUninstall);
                altUninstall.SetValue("DisplayName", altUninstallKeyName, Microsoft.Win32.RegistryValueKind.String);
                altUninstall.SetValue("DisplayVersion", "9.9.9-alt", Microsoft.Win32.RegistryValueKind.String);
            }

            var ntUserSource = new LiveWindowsSource("alt-ntuser-user", ntUserProfileDir, "S-1-5-21-0-0-0-888888");
            var ntUserTree = ntUserSource.ReadRegistrySubtree(RegistryRoot.Hkcu, _testSubKeyPath);
            Assert.NotNull(ntUserTree);
            Assert.Contains(ntUserTree.Keys[string.Empty], e => e.Name == "Origin" && e.ValueData == "TargetNtUserDat");

            var detectedRegChannel = Assert.Single(ntUserSource.DetectChannels(regOnlyManifest));
            Assert.Equal("win32", detectedRegChannel.ChannelName);
            Assert.Empty(ntUserSource.DetectChannels(uninstallOnlyManifest));

            var altUninstallManifest = new AdapterManifest
            {
                SchemaVersion = 1,
                Id = "alt-ntuser-uninstall",
                Name = altUninstallKeyName,
                Category = AdapterCategory.Utility,
                SupportLevel = SupportLevel.Verified,
                Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
                {
                    ["win32"] = new() { Detect = new ChannelDetectProbe { WingetId = altUninstallKeyName } }
                },
                Items = [new AdapterItem { Id = "reg", Type = PrimitiveType.RegistrySubtree, RegistryKey = $@"HKCU\{_testSubKeyPath}" }]
            };
            var detectedAltUninstall = Assert.Single(ntUserSource.DetectChannels(altUninstallManifest));
            Assert.Equal("9.9.9-alt", detectedAltUninstall.DetectedVersion);
        }
        finally
        {
            Win32Registry.CurrentUser.DeleteSubKeyTree(uninstallSubKeyPath, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public void FindUninstallMatchInEntries_EnforcesTierPriority_PathBoundaries_AndStrictWingetOnlyMode()
    {
        var entries = new List<LiveWindowsSource.UninstallEntry>
        {
            new("{11111111}", "QR Code Scanner", "0.9.0", @"C:\Program Files\App"),
            new("{22222222}", "Visual Studio Code Insiders", "1.99.0-insiders", @"C:\Tools\App"),
            new("Microsoft.VisualStudioCode", "Microsoft Visual Studio Code", "1.98.2", @"C:\Users\User\AppData\Local\Programs\Microsoft VS Code")
        };

        // Tier 1 exact KeyName == wingetId wins even when appearing after earlier InstallLocation/DisplayName matches.
        var exactWinget = LiveWindowsSource.FindUninstallMatchInEntries(
            entries,
            appName: "Visual Studio Code",
            wingetId: "Microsoft.VisualStudioCode",
            expectedRoot: @"C:\Tools\App\bin");
        Assert.NotNull(exactWinget);
        Assert.Equal("1.98.2", exactWinget.DisplayVersion);

        // Tier 2 InstallLocation requires directory separator boundary (C:\Tools\App must NOT match C:\Tools\App2\bin).
        var boundaryOnlyEntries = new List<LiveWindowsSource.UninstallEntry>
        {
            new("PrefixCollision", "Other Tool", "1.0.0", @"C:\Tools\App"),
            new("ExactChild", "Real App", "2.5.0", @"C:\Tools\App2")
        };
        var boundaryMatch = LiveWindowsSource.FindUninstallMatchInEntries(
            boundaryOnlyEntries,
            appName: "NonMatchingName",
            wingetId: null,
            expectedRoot: @"C:\Tools\App2\bin");
        Assert.NotNull(boundaryMatch);
        Assert.Equal("2.5.0", boundaryMatch.DisplayVersion);

        // Strict winget-only detection (allowLooseMatch: false) rejects loose wingetLeaf substring "Code" in "QR Code Scanner".
        var falsePositiveEntries = new List<LiveWindowsSource.UninstallEntry>
        {
            new("{11111111}", "QR Code Scanner", "0.9.0", @"C:\Program Files\QR")
        };
        Assert.Null(LiveWindowsSource.FindUninstallMatchInEntries(
            falsePositiveEntries,
            appName: "VS Code",
            wingetId: "Microsoft.VisualStudioCode",
            expectedRoot: null,
            allowLooseMatch: false));
    }

    [Fact]
    public async Task WindowsRestoreTarget_AlternateTargetUser_FailsFastOnMissingOrUnloadedSid_AndUsesHkeyUsersWhenMapped()
    {
        var ct = TestContext.Current.CancellationToken;
        string currentSid;
        using (var identity = WindowsIdentity.GetCurrent())
        {
            currentSid = identity.User?.Value ?? throw new InvalidOperationException("Current SID unavailable.");
        }

        var sentinelTree = new RegistryTreeSnapshot(
            $@"HKEY_CURRENT_USER\{_testSubKeyPath}",
            new Dictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase)
            {
                [""] = [new RegistryValueEntry("Sentinel", CoreRegistryValueKind.String, "CurrentUserIntact")]
            });

        var altWriteTree = new RegistryTreeSnapshot(
            $@"HKEY_CURRENT_USER\{_testSubKeyPath}",
            new Dictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase)
            {
                [""] = [new RegistryValueEntry("Sentinel", CoreRegistryValueKind.String, "WrittenViaHkeyUsers")]
            });

        using (var cuKey = Win32Registry.CurrentUser.CreateSubKey(_testSubKeyPath, writable: true))
        {
            cuKey.SetValue("Sentinel", "CurrentUserIntact", Microsoft.Win32.RegistryValueKind.String);
        }

        // 1. Non-existent target user must NEVER touch Registry.CurrentUser on write or rollback.
        var nonExistentUser = $"AppCapsule_NonExistent_User_{Guid.NewGuid():N}";
        var missingUserTarget = new WindowsRestoreTarget(nonExistentUser);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            missingUserTarget.ApplyRegistryTreeAsync(RegistryRoot.Hkcu, _testSubKeyPath, altWriteTree, RestoreMode.Replace, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            missingUserTarget.RestoreRegistryFromSnapshotAsync(RegistryRoot.Hkcu, _testSubKeyPath, sentinelTree, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            missingUserTarget.RestoreRegistryFromSnapshotAsync(RegistryRoot.Hkcu, _testSubKeyPath, previousTree: null, ct));

        using (var verifyCu = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false))
        {
            Assert.NotNull(verifyCu);
            Assert.Equal("CurrentUserIntact", verifyCu.GetValue("Sentinel"));
        }

        // 2. Unloaded SID must also fail fast without touching Registry.CurrentUser.
        var unloadedSidTarget = new WindowsRestoreTarget("alt-unloaded-user", "S-1-5-21-0-0-0-999999");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            unloadedSidTarget.ApplyRegistryTreeAsync(RegistryRoot.Hkcu, _testSubKeyPath, altWriteTree, RestoreMode.Replace, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            unloadedSidTarget.RestoreRegistryFromSnapshotAsync(RegistryRoot.Hkcu, _testSubKeyPath, previousTree: null, ct));

        using (var verifyCuAfterUnloaded = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false))
        {
            Assert.NotNull(verifyCuAfterUnloaded);
            Assert.Equal("CurrentUserIntact", verifyCuAfterUnloaded.GetValue("Sentinel"));
        }

        // 3. Mapped alternate SID routes writes and rollbacks directly through HKEY_USERS\<currentUserSid>.
        var mappedTarget = new WindowsRestoreTarget("alt-mapped-user", currentSid);
        await mappedTarget.ApplyRegistryTreeAsync(RegistryRoot.Hkcu, _testSubKeyPath, altWriteTree, RestoreMode.Replace, ct);

        using (var usersRoot = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default))
        using (var sidKey = usersRoot.OpenSubKey($@"{currentSid}\{_testSubKeyPath}", writable: false))
        {
            Assert.NotNull(sidKey);
            Assert.Equal("WrittenViaHkeyUsers", sidKey.GetValue("Sentinel"));
        }

        await mappedTarget.RestoreRegistryFromSnapshotAsync(RegistryRoot.Hkcu, _testSubKeyPath, sentinelTree, ct);
        using (var restoredCu = Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false))
        {
            Assert.NotNull(restoredCu);
            Assert.Equal("CurrentUserIntact", restoredCu.GetValue("Sentinel"));
        }

        await mappedTarget.RestoreRegistryFromSnapshotAsync(RegistryRoot.Hkcu, _testSubKeyPath, previousTree: null, ct);
        Assert.Null(Win32Registry.CurrentUser.OpenSubKey(_testSubKeyPath, writable: false));
    }

    private static class NativeRegistryHelper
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

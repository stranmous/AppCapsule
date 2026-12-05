using System.Text.Json;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Tests.Sources;

public sealed class OfflineDriveSourceTests : IDisposable
{
    private readonly string _tempRoot;

    public OfflineDriveSourceTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"AppCapsule_OfflineTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task OfflineDriveSource_DiscoversUsersExcludesSystemDirsAndSkipsCliProbes()
    {
        var ct = TestContext.Current.CancellationToken;
        var driveRoot = SeedSyntheticWindowsDrive("dead-ssd-1", ["Public", "Default", "All Users", "Alice"]);

        var source = new OfflineDriveSource(new OfflineDriveOptions
        {
            SourceRoot = driveRoot,
            OriginalSystemDrive = "C:"
        });

        Assert.Equal(SourceKind.OfflineDrive, source.SourceKind);
        Assert.Equal("Alice", source.SelectedUser);
        Assert.Equal(["Alice"], source.DiscoverUsers());
        Assert.Empty(source.GetFixedVolumes());

        var cli = await source.RunCliAsync("winget", "list", ct);
        Assert.True(cli.SkippedOffline);
        Assert.Equal(0, cli.ExitCode);

        var meta = source.GetMachineMetadata();
        Assert.True(meta.IsOfflineSource);
        Assert.Equal("Alice", meta.Username);
        Assert.StartsWith("offline-", meta.MachineId, StringComparison.Ordinal);
    }

    [Fact]
    public void OfflineDriveSource_ResolvesHivesWithTransactionLogsForHkcuUsrClassHklmAndMsix()
    {
        var driveRoot = SeedSyntheticWindowsDrive("dead-ssd-hives", ["Bob"]);
        var userRoot = Path.Combine(driveRoot, "Users", "Bob");
        var ntuserPath = Path.Combine(userRoot, "NTUSER.DAT");
        var usrClassPath = Path.Combine(userRoot, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat");
        var softwarePath = Path.Combine(driveRoot, "Windows", "System32", "config", "SOFTWARE");
        var systemPath = Path.Combine(driveRoot, "Windows", "System32", "config", "SYSTEM");
        var msixPfn = "Microsoft.WindowsTerminal_8wekyb3d8bbwe";
        var msixHivePath = Path.Combine(userRoot, "AppData", "Local", "Packages", msixPfn, "SystemAppData", "Helium", "User.dat");

        CreateFile(ntuserPath, "regf");
        CreateFile(ntuserPath + ".LOG1", "log1");
        CreateFile(ntuserPath + ".LOG2", "log2");
        CreateFile(usrClassPath, "regf");
        CreateFile(softwarePath, "regf");
        CreateFile(softwarePath + ".LOG1", "log1");
        CreateFile(systemPath, "regf");
        CreateFile(msixHivePath, "regf");

        var recordingReader = new RecordingHiveReader();
        recordingReader.CannedResults[("HKEY_LOCAL_MACHINE", @"ControlSet001\Control\ComputerName\ComputerName")] =
            new RegistryTreeSnapshot(
                @"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\ComputerName\ComputerName",
                new Dictionary<string, IReadOnlyList<RegistryValueEntry>>
                {
                    [""] = [new RegistryValueEntry("ComputerName", RegistryValueKind.String, "OLD-WORKSTATION")]
                });
        recordingReader.CannedResults[("HKEY_LOCAL_MACHINE", @"Microsoft\Windows NT\CurrentVersion")] =
            new RegistryTreeSnapshot(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                new Dictionary<string, IReadOnlyList<RegistryValueEntry>>
                {
                    [""] =
                    [
                        new RegistryValueEntry("CurrentBuild", RegistryValueKind.String, "26100"),
                        new RegistryValueEntry("UBR", RegistryValueKind.DWord, "1742")
                    ]
                });

        var source = new OfflineDriveSource(new OfflineDriveOptions
        {
            SourceRoot = userRoot, // Direct Users/<OldUser> root
            RegistryHiveReader = recordingReader
        });

        var meta = source.GetMachineMetadata();
        Assert.Equal("OLD-WORKSTATION", meta.Hostname);
        Assert.Equal("10.0.26100.1742", meta.WindowsVersion);

        source.ReadRegistrySubtree(RegistryRoot.Hkcu, @"Software\7-Zip");
        source.ReadRegistrySubtree(RegistryRoot.Hkcu, @"Software\Classes\.txt");
        source.ReadRegistrySubtree(RegistryRoot.Hklm, @"SOFTWARE\Policies\Test");
        source.ReadRegistrySubtree(RegistryRoot.Hkcu, @"Software\Microsoft\Terminal", msixPackageFamily: msixPfn);

        // Verify NTUSER.DAT received both .LOG1 and .LOG2
        var ntuserCall = Assert.Single(recordingReader.Calls, c => c.HiveFilePath.EndsWith("NTUSER.DAT", StringComparison.Ordinal));
        Assert.Equal(2, ntuserCall.LogPaths.Count);
        Assert.Equal(@"Software\7-Zip", ntuserCall.SubKeyPath);

        // Verify UsrClass.dat used for Software\Classes
        var usrClassCall = Assert.Single(recordingReader.Calls, c => c.HiveFilePath.EndsWith("UsrClass.dat", StringComparison.Ordinal));
        Assert.Equal(".txt", usrClassCall.SubKeyPath);

        // Verify SOFTWARE hive stripped leading SOFTWARE\ and passed .LOG1
        var softwareCall = Assert.Single(recordingReader.Calls, c => c.SubKeyPath == @"Policies\Test");
        Assert.EndsWith("SOFTWARE", softwareCall.HiveFilePath, StringComparison.Ordinal);
        Assert.Single(softwareCall.LogPaths);

        // Verify MSIX Helium User.dat resolution
        var msixCall = Assert.Single(recordingReader.Calls, c => c.HiveFilePath.EndsWith("User.dat", StringComparison.Ordinal));
        Assert.Equal($"MSIX\\{msixPfn}", msixCall.RegistryRootName);
    }

    [Fact]
    public void OfflineDriveSource_TokenizesOriginalSystemDriveAndForeignVolumesAcrossRepresentations()
    {
        var driveRoot = SeedSyntheticWindowsDrive("dead-ssd-paths", ["Waqas"]);
        var source = new OfflineDriveSource(new OfflineDriveOptions
        {
            SourceRoot = driveRoot,
            OriginalSystemDrive = "C:"
        });

        const string sampleConfig = """
            {
              "profile": "C:\\Users\\Waqas\\AppData\\Roaming\\obs-studio\\global.ini",
              "overlay": "E:\\Assets\\Overlay.png",
              "clips": "F:/Recordings/intro.mp4",
              "uri": "file:///G:/Exports/scene.json"
            }
            """;

        var tokenized = source.TokenizeOfflineText(sampleConfig);

        Assert.Contains(@"{{APPDATA}}\\obs-studio\\global.ini", tokenized.TokenizedContent);
        Assert.Contains(@"{{FOREIGN_VOLUME:E}}\\Assets\\Overlay.png", tokenized.TokenizedContent);
        Assert.Contains("{{FOREIGN_VOLUME:F}}/Recordings/intro.mp4", tokenized.TokenizedContent);
        Assert.Contains("file:///{{FOREIGN_VOLUME:G}}/Exports/scene.json", tokenized.TokenizedContent);
        Assert.Equal(["{{FOREIGN_VOLUME:E}}", "{{FOREIGN_VOLUME:F}}", "{{FOREIGN_VOLUME:G}}"], tokenized.ForeignVolumeTokens);
    }

    [Fact]
    public void OfflineDriveSource_SurfacesOfflineAccessDeniedException_ForSeBackupPrivilegeEscalation()
    {
        var driveRoot = SeedSyntheticWindowsDrive("dead-ssd-acl", ["LockedUser"]);
        var lockedFile = Path.Combine(driveRoot, "Users", "LockedUser", "NTUSER.DAT");
        CreateFile(lockedFile, "regf");

        var throwingFs = new AccessDeniedTestFileSystem(lockedFile);
        var source = new OfflineDriveSource(new OfflineDriveOptions
        {
            SourceRoot = driveRoot,
            FileSystem = throwingFs
        });

        var ex = Assert.Throws<OfflineAccessDeniedException>(() => source.OpenRead(lockedFile));
        Assert.Equal(lockedFile, ex.BlockedPath);
        Assert.Contains("SeBackupPrivilege", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RescueReportGenerator_WritesValidJsonAndEscapedOfflineHtmlReport()
    {
        var ct = TestContext.Current.CancellationToken;
        var bundle = new SnapshotBundle
        {
            Snapshot = new SnapshotRecord
            {
                SnapshotId = "rescue-20261203-01",
                MachineId = "offline-1234567890abcdef",
                Kind = SnapshotKind.Rescue,
                Label = "Dead SSD Rescue",
                SourceRoot = @"D:\Users\Waqas",
                CreatedUtc = new DateTimeOffset(2026, 12, 3, 14, 0, 0, TimeSpan.Zero),
                TotalRawBytes = 4096,
                TotalStoredBytes = 1024
            },
            Machine = new MachineRecord
            {
                MachineId = "offline-1234567890abcdef",
                Hostname = "DEAD-PC<1>",
                Username = "Waqas",
                WindowsVersion = "10.0.26100.1742",
                IsOfflineSource = true
            },
            Adapters =
            [
                new SnapshotAdapterRecord
                {
                    SnapshotId = "rescue-20261203-01",
                    AdapterId = "obs-studio",
                    AdapterVersion = "1.0.0",
                    Channel = "offline",
                    Status = AdapterCaptureStatus.Captured,
                    Checklist = ["Re-authenticate OBS streaming key (DPAPI scrubbed)."]
                },
                new SnapshotAdapterRecord
                {
                    SnapshotId = "rescue-20261203-01",
                    AdapterId = "rescue-wifi-profiles",
                    AdapterVersion = "1.0.0",
                    Channel = "offline",
                    Status = AdapterCaptureStatus.Captured,
                    Checklist = ["Re-enter DPAPI-protected Wi-Fi passphrases."]
                },
                new SnapshotAdapterRecord
                {
                    SnapshotId = "rescue-20261203-01",
                    AdapterId = "system-dev-packages",
                    AdapterVersion = "1.0.0",
                    Channel = "offline",
                    Status = AdapterCaptureStatus.SkippedOffline,
                    Warnings = ["CLI inventory probes skipped in offline mode."]
                }
            ],
            Entries =
            [
                new SnapshotEntryRecord
                {
                    SnapshotId = "rescue-20261203-01",
                    AdapterId = "obs-studio",
                    ItemId = "scenes",
                    LogicalPath = "{{FOREIGN_VOLUME:E}}/Assets/scene.json",
                    EntryKind = EntryKind.File,
                    RawSha256 = new string('a', 64),
                    NormalizedSha256 = new string('a', 64),
                    RawSizeBytes = 2048,
                    ContainsSecretsScrubbed = true
                },
                new SnapshotEntryRecord
                {
                    SnapshotId = "rescue-20261203-01",
                    AdapterId = "rescue-wifi-profiles",
                    ItemId = "wifi-profiles",
                    LogicalPath = "rescue/wifi/home.xml",
                    EntryKind = EntryKind.File,
                    RawSha256 = new string('b', 64),
                    NormalizedSha256 = new string('b', 64),
                    RawSizeBytes = 2048
                }
            ]
        };

        var outDir = Path.Combine(_tempRoot, "rescue-report-out");
        var generator = new RescueReportGenerator();
        var output = await generator.WriteReportsAsync(
            bundle,
            outDir,
            new RescueReportOptions
            {
                OriginalSystemDrive = "C:",
                AdditionalForeignVolumes = ["{{FOREIGN_VOLUME:F}}"],
                GeneratedUtc = new DateTimeOffset(2026, 12, 3, 14, 5, 0, TimeSpan.Zero)
            },
            ct);

        Assert.True(File.Exists(output.HtmlPath));
        Assert.True(File.Exists(output.JsonPath));

        var jsonText = await File.ReadAllTextAsync(output.JsonPath, ct);
        using var parsedJson = JsonDocument.Parse(jsonText);
        Assert.Equal("rescue-20261203-01", parsedJson.RootElement.GetProperty("snapshotId").GetString());
        Assert.Equal(2, parsedJson.RootElement.GetProperty("recoveredAdapterCount").GetInt32());
        Assert.Equal(1, parsedJson.RootElement.GetProperty("skippedOfflineAdapterCount").GetInt32());

        var htmlText = await File.ReadAllTextAsync(output.HtmlPath, ct);
        Assert.Contains("<!DOCTYPE html>", htmlText);
        Assert.Contains("DEAD-PC&lt;1&gt;", htmlText); // HTML-escaped
        Assert.Contains("{{FOREIGN_VOLUME:E}}", htmlText);
        Assert.Contains("{{FOREIGN_VOLUME:F}}", htmlText);
        Assert.Contains("Re-authenticate OBS streaming key (DPAPI scrubbed).", htmlText);
        Assert.Contains("rescue-wifi-profiles", htmlText);
    }

    [Fact]
    public void NormalizeSourceRoot_PreservesWindowsDriveRootSlash()
    {
        if (Path.DirectorySeparatorChar == '\\')
        {
            Assert.Equal(@"D:\", OfflineDriveSource.NormalizeSourceRoot(@"D:\"));
            Assert.Equal(@"D:\Users\Old", OfflineDriveSource.NormalizeSourceRoot(@"D:\Users\Old\"));
            Assert.Equal(@"D:\Users\Old", OfflineDriveSource.NormalizeSourceRoot(@"D:\Users\Old"));
        }
        else
        {
            Assert.Equal("/", OfflineDriveSource.NormalizeSourceRoot("/"));
            Assert.Equal("/tmp/old", OfflineDriveSource.NormalizeSourceRoot("/tmp/old/"));
        }
    }

    [Fact]
    public void ReadRegistrySubtree_ClassesExtraRoutesToNtUserDatNotUsrClass()
    {
        var driveRoot = SeedSyntheticWindowsDrive("dead-ssd-reg-classes", ["Alice"]);
        var aliceDir = Path.Combine(driveRoot, "Users", "Alice");
        var ntUser = Path.Combine(aliceDir, "NTUSER.DAT");
        var usrClass = Path.Combine(aliceDir, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat");
        CreateFile(ntUser, "ntuser-placeholder");
        CreateFile(usrClass, "usrclass-placeholder");

        var hiveReader = new RecordingHiveReader();
        var source = new OfflineDriveSource(new OfflineDriveOptions
        {
            SourceRoot = driveRoot,
            RegistryHiveReader = hiveReader
        });

        _ = source.ReadRegistrySubtree(RegistryRoot.Hkcu, @"Software\ClassesExtra");
        _ = source.ReadRegistrySubtree(RegistryRoot.Hkcu, @"Software\Classes\CLSID");

        Assert.Collection(
            hiveReader.Calls,
            call1 =>
            {
                Assert.Equal(ntUser, call1.HiveFilePath);
                Assert.Equal(@"Software\ClassesExtra", call1.SubKeyPath);
            },
            call2 =>
            {
                Assert.Equal(usrClass, call2.HiveFilePath);
                Assert.Equal("CLSID", call2.SubKeyPath);
            });
    }

    [Fact]
    public async Task RescueOnlyManifests_AreSkippedOnLiveCaptureAndNeverAppliedOnRestore()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-rescue-guard"));
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);
        var blobs = new BlobStore(paths);

        var rescueManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "rescue-wifi-profiles",
            Name = "Offline Wi-Fi Profiles",
            Version = "1.0.0",
            Category = AdapterCategory.Rescue,
            SupportLevel = SupportLevel.RescueOnly,
            PostRestoreNotes = ["Re-enter Wi-Fi passphrases manually."],
            Items =
            [
                new AdapterItem
                {
                    Id = "wifi",
                    Type = PrimitiveType.CustomHook,
                    HookId = "wifi-profiles-offline",
                    Path = "%PROGRAMDATA%/Microsoft/Wlansvc/Profiles/Interfaces"
                }
            ]
        };

        var driveRoot = SeedSyntheticWindowsDrive("dead-ssd-guard", ["Alice"]);
        var offlineSource = new OfflineDriveSource(new OfflineDriveOptions { SourceRoot = driveRoot });
        var liveSource = new SyntheticLiveSource(driveRoot);

        var orchestrator = new CaptureOrchestrator(repo, blobs);

        // Scan on Live source skips RescueOnly adapters cleanly
        Assert.Empty(orchestrator.Scan(liveSource, [rescueManifest]));

        // EvaluateLive on Live source skips RescueOnly adapters cleanly
        var liveEval = await orchestrator.EvaluateLiveAsync(new CaptureRequest
        {
            Source = liveSource,
            Adapters = [rescueManifest]
        }, ct);
        Assert.Empty(liveEval.Adapters);

        // Seed a rescue snapshot that includes a captured rescue-only adapter
        var xmlBlob = await blobs.PutAsync("<WLANProfile><name>Home</name></WLANProfile>"u8.ToArray(), isDpapiProtected: false, ct);
        await repo.UpsertMachineAsync(offlineSource.GetMachineMetadata(), ct);
        var snap = new SnapshotRecord
        {
            SnapshotId = "snap-rescue-guard-01",
            MachineId = offlineSource.GetMachineMetadata().MachineId,
            Kind = SnapshotKind.Rescue,
            Label = "Rescue Test",
            CreatedUtc = DateTimeOffset.UtcNow,
            TotalRawBytes = xmlBlob.RawSizeBytes,
            TotalStoredBytes = xmlBlob.CompressedSizeBytes
        };

        await repo.SaveSnapshotAsync(
            snap,
            [new SnapshotAdapterRecord
            {
                SnapshotId = snap.SnapshotId,
                AdapterId = rescueManifest.Id,
                AdapterVersion = "1.0.0",
                Channel = "offline",
                Status = AdapterCaptureStatus.Captured,
                Checklist = rescueManifest.PostRestoreNotes
            }],
            [new SnapshotEntryRecord
            {
                SnapshotId = snap.SnapshotId,
                AdapterId = rescueManifest.Id,
                ItemId = "wifi",
                LogicalPath = "{{PROGRAMDATA}}/Microsoft/Wlansvc/Profiles/Interfaces/Home.xml",
                EntryKind = EntryKind.File,
                RawSha256 = xmlBlob.Sha256,
                NormalizedSha256 = xmlBlob.Sha256,
                RawSizeBytes = xmlBlob.RawSizeBytes
            }],
            [],
            [xmlBlob],
            ct);

        var planner = new RestorePlanner(repo, blobs);
        var plan = await planner.PlanAsync(new RestorePlanRequest
        {
            SnapshotId = snap.SnapshotId,
            TargetSource = liveSource,
            Adapters = [rescueManifest]
        }, ct);

        Assert.Empty(plan.Operations);
        Assert.Empty(plan.FileWrites);
        var plannedAdapter = Assert.Single(plan.Adapters);
        Assert.Equal(PlannedAdapterStatus.SkippedRescueOnly, plannedAdapter.Status);
        Assert.Contains("Re-enter Wi-Fi passphrases manually.", plan.Checklist);
    }

    private sealed class SyntheticLiveSource(string root) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = "live-test-01",
            Hostname = "LIVE-PC",
            WindowsVersion = "10.0.26300.9974",
            Username = "Alice"
        };

        public IReadOnlyList<string> DiscoverUsers() => ["Alice"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => root;
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => File.Exists(path);
        public Stream OpenRead(string path) => File.OpenRead(path);
        public IEnumerable<string> EnumerateFiles(string searchRoot, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot regRoot, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => [];
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, SkippedOffline: false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }

    private string SeedSyntheticWindowsDrive(string folderName, IReadOnlyList<string> userDirs)
    {
        var driveRoot = Path.Combine(_tempRoot, folderName);
        Directory.CreateDirectory(Path.Combine(driveRoot, "Windows", "System32", "config"));
        Directory.CreateDirectory(Path.Combine(driveRoot, "ProgramData"));
        Directory.CreateDirectory(Path.Combine(driveRoot, "Program Files"));
        Directory.CreateDirectory(Path.Combine(driveRoot, "Program Files (x86)"));

        foreach (var user in userDirs)
        {
            var userRoot = Path.Combine(driveRoot, "Users", user);
            Directory.CreateDirectory(Path.Combine(userRoot, "AppData", "Roaming"));
            Directory.CreateDirectory(Path.Combine(userRoot, "AppData", "Local"));
        }

        return driveRoot;
    }

    private static void CreateFile(string path, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
    }

    private sealed class RecordingHiveReader : IOfflineRegistryHiveReader
    {
        public List<(string HiveFilePath, IReadOnlyList<string> LogPaths, string RegistryRootName, string SubKeyPath)> Calls { get; } = [];
        public Dictionary<(string RootName, string SubKeyPath), RegistryTreeSnapshot> CannedResults { get; } = new();

        public RegistryTreeSnapshot? ReadSubtree(
            string hiveFilePath,
            IReadOnlyList<string> transactionLogPaths,
            string registryRootName,
            string subKeyPath)
        {
            Calls.Add((hiveFilePath, transactionLogPaths, registryRootName, subKeyPath));
            return CannedResults.TryGetValue((registryRootName, subKeyPath), out var tree) ? tree : null;
        }
    }

    private sealed class AccessDeniedTestFileSystem(string blockedPath) : IOfflineFileSystem
    {
        public bool FileExists(string path) => File.Exists(path);
        public bool DirectoryExists(string path) => Directory.Exists(path);
        public IEnumerable<string> EnumerateFiles(string directoryPath) => Directory.EnumerateFiles(directoryPath);
        public IEnumerable<string> EnumerateDirectories(string directoryPath) => Directory.EnumerateDirectories(directoryPath);

        public Stream OpenRead(string path)
        {
            if (string.Equals(path, blockedPath, StringComparison.OrdinalIgnoreCase))
            {
                throw new OfflineAccessDeniedException(path, new UnauthorizedAccessException("Simulated foreign-SID ACL denial."));
            }

            return File.OpenRead(path);
        }
    }
}

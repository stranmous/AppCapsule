using System.Text;
using System.Text.Json;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Tests.Engine;

public sealed class CaptureOrchestratorTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_CaptureOrchestratorTests_{Guid.NewGuid():N}");

    public CaptureOrchestratorTests()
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
    public async Task CaptureAsync_PopulatesRawAndNormalizedHashes_AndChecklist()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault"));
        var repo = new VaultRepository(paths);
        var blobStore = new BlobStore(paths);
        var orchestrator = new CaptureOrchestrator(repo, blobStore);

        var source = new InMemoryCaptureSource();
        const string settingsPath = @"C:\Source\AppData\Roaming\DemoEditor\settings.jsonc";
        const string authPath = @"C:\Source\AppData\Roaming\DemoEditor\auth.json";

        source.AddTextFile(
            settingsPath,
            """
            {
              // User comment
              "editor.fontSize": 14,
              "window.zoomLevel": 1,
              "workspacePath": "C:\\Source\\Users\\Alice\\projects",
            }
            """);
        source.AddTextFile(
            authPath,
            """
            {
              "api_key": "super-secret-token",
              "user": "alice"
            }
            """);

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "demo-editor",
            Name = "Demo Editor",
            Version = "2.1.0",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["win32"] = new()
                {
                    Detect = new ChannelDetectProbe
                    {
                        WingetId = "Demo.Editor",
                        Paths = ["%APPDATA%/DemoEditor"]
                    }
                }
            },
            Items =
            [
                new AdapterItem
                {
                    Id = "settings-jsonc",
                    Type = PrimitiveType.FileGlob,
                    Path = "%APPDATA%/DemoEditor/settings.jsonc",
                    ExcludeKeys = ["window.zoomLevel"],
                    RewritePaths = true
                },
                new AdapterItem
                {
                    Id = "auth-subset",
                    Type = PrimitiveType.JsonSubset,
                    Path = "%APPDATA%/DemoEditor/auth.json",
                    IncludeKeys = ["api_key", "user"]
                }
            ],
            PostRestoreNotes = ["Sign in again to Demo Cloud sync."]
        };

        source.AddInstalledChannel(new InstalledChannelInfo("win32", @"C:\Source\AppData\Roaming\DemoEditor", "2.1.0"));

        var bundle1 = await orchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = source,
                Adapters = [manifest],
                Kind = SnapshotKind.Manual,
                Label = "initial",
                Pin = true
            },
            ct);

        Assert.True(bundle1.Snapshot.Pinned);
        Assert.Equal("initial", bundle1.Snapshot.Label);
        Assert.Equal(SnapshotKind.Manual, bundle1.Snapshot.Kind);

        var adapter1 = Assert.Single(bundle1.Adapters);
        Assert.Equal("demo-editor", adapter1.AdapterId);
        Assert.Equal("win32", adapter1.Channel);
        Assert.Equal("2.1.0", adapter1.AppVersion);
        Assert.Equal(AdapterCaptureStatus.Captured, adapter1.Status);
        Assert.Contains(adapter1.Checklist, c => c.Contains("api_key", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("Sign in again to Demo Cloud sync.", adapter1.Checklist);

        var settingsEntry1 = Assert.Single(bundle1.Entries, e => e.ItemId == "settings-jsonc");
        var authEntry1 = Assert.Single(bundle1.Entries, e => e.ItemId == "auth-subset");

        Assert.False(settingsEntry1.ContainsSecretsScrubbed);
        Assert.True(authEntry1.ContainsSecretsScrubbed);

        var authPayload = Encoding.UTF8.GetString(await blobStore.GetAsync(authEntry1.RawSha256, ct));
        Assert.Contains(SecretScanner.ScrubSentinel, authPayload, StringComparison.Ordinal);
        Assert.DoesNotContain("super-secret-token", authPayload, StringComparison.Ordinal);

        // Changing only comments, key order, and excluded noise key must change RawSha256 while preserving NormalizedSha256.
        source.AddTextFile(
            settingsPath,
            """
            {
              "window.zoomLevel": 99,
              "workspacePath": "C:\\Source\\Users\\Alice\\projects",
              "editor.fontSize": 14
            }
            """);

        var bundle2 = await orchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = source,
                Adapters = [manifest],
                ParentSnapshotId = bundle1.Snapshot.SnapshotId
            },
            ct);

        var settingsEntry2 = Assert.Single(bundle2.Entries, e => e.ItemId == "settings-jsonc");
        Assert.NotEqual(settingsEntry1.RawSha256, settingsEntry2.RawSha256);
        Assert.Equal(settingsEntry1.NormalizedSha256, settingsEntry2.NormalizedSha256);

        var reloaded = await repo.GetSnapshotAsync(bundle1.Snapshot.SnapshotId, ct);
        Assert.NotNull(reloaded);
        Assert.Equal(2, reloaded.Entries.Count);
    }

    [Fact]
    public async Task CaptureAsync_SystemAdapterWithNoChannels_ExecutesUsingSystemChannel()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-system"));
        var repo = new VaultRepository(paths);
        var blobStore = new BlobStore(paths);
        var orchestrator = new CaptureOrchestrator(repo, blobStore);

        var source = new InMemoryCaptureSource();
        source.AddRegistryTree(
            RegistryRoot.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            new RegistryTreeSnapshot(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                new Dictionary<string, IReadOnlyList<RegistryValueEntry>>
                {
                    [""] = [new RegistryValueEntry("HideFileExt", RegistryValueKind.DWord, "0")]
                }));

        var systemManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-explorer-tweaks",
            Name = "Explorer Tweaks",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "explorer-advanced",
                    Type = PrimitiveType.RegistrySubtree,
                    RegistryKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
                }
            ]
        };

        var bundle = await orchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = source,
                Adapters = [systemManifest]
            },
            ct);

        var adapter = Assert.Single(bundle.Adapters);
        Assert.Equal("system", adapter.Channel);
        Assert.Equal(AdapterCaptureStatus.Captured, adapter.Status);

        var entry = Assert.Single(bundle.Entries);
        Assert.Equal(EntryKind.Registry, entry.EntryKind);
        Assert.Equal("HKCU/Software/Microsoft/Windows/CurrentVersion/Explorer/Advanced", entry.LogicalPath);
    }

    [Fact]
    public async Task CaptureAsync_UninstalledAdapter_RecordsSkippedNotInstalled_AndOfflineCliRecordsSkippedOffline()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-skipped"));
        var repo = new VaultRepository(paths);
        var blobStore = new BlobStore(paths);
        var orchestrator = new CaptureOrchestrator(repo, blobStore);

        var offlineSource = new InMemoryCaptureSource(sourceKind: SourceKind.OfflineDrive);

        var uninstalledApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "missing-app",
            Name = "Missing App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["win32"] = new()
                {
                    Detect = new ChannelDetectProbe { Paths = ["%APPDATA%/MissingApp"] }
                }
            },
            Items =
            [
                new AdapterItem { Id = "cfg", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/MissingApp" }
            ]
        };

        var cliSystemAdapter = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-dev-packages",
            Name = "Dev Packages",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.InventoryOnly,
            Items =
            [
                new AdapterItem { Id = "npm-global", Type = PrimitiveType.CliInventory, Executable = "npm", Args = "ls -g --depth=0" }
            ]
        };

        var bundle = await orchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = offlineSource,
                Adapters = [uninstalledApp, cliSystemAdapter],
                Kind = SnapshotKind.Rescue,
                SourceRoot = @"D:\Users\OldUser"
            },
            ct);

        var skippedMissing = Assert.Single(bundle.Adapters, a => a.AdapterId == "missing-app");
        Assert.Equal(AdapterCaptureStatus.SkippedNotInstalled, skippedMissing.Status);

        var offlineAdapter = Assert.Single(bundle.Adapters, a => a.AdapterId == "system-dev-packages");
        Assert.Equal("system", offlineAdapter.Channel);
        Assert.Equal(AdapterCaptureStatus.SkippedOffline, offlineAdapter.Status);
        Assert.Empty(bundle.Entries);
    }

    [Fact]
    public async Task CaptureAsync_CustomHookAndAdapterFilter_InvokesRegisteredHookAndFiltersAdapters()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-hooks"));
        var repo = new VaultRepository(paths);
        var blobStore = new BlobStore(paths);

        var hook = new StubHook("test-hook");
        var orchestrator = new CaptureOrchestrator(
            repo,
            blobStore,
            hooks: new Dictionary<string, ICustomAdapterHook>(StringComparer.Ordinal)
            {
                [hook.HookId] = hook
            });

        var source = new InMemoryCaptureSource(
            fixedVolumes: [new KnownVolumeInfo("Media", "WorkMedia", "1234-ABCD", "E:")]);

        var included = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "hook-app",
            Name = "Hook App",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem { Id = "hook-item", Type = PrimitiveType.CustomHook, HookId = "test-hook" }
            ]
        };

        var excluded = included with { Id = "ignored-app", Name = "Ignored App" };

        var bundle = await orchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = source,
                Adapters = [included, excluded],
                AdapterFilter = ["hook-app"]
            },
            ct);

        var captured = Assert.Single(bundle.Adapters);
        Assert.Equal("hook-app", captured.AdapterId);
        Assert.Equal(AdapterCaptureStatus.Captured, captured.Status);
        var entry = Assert.Single(bundle.Entries);
        Assert.Equal("hook://custom/data.json", entry.LogicalPath);
        var vol = Assert.Single(bundle.Volumes);
        Assert.Equal("Media", vol.Alias);
    }

    [Fact]
    public void Scan_ResolvesDetectedSystemAndUninstalledAdapters()
    {
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-scan"));
        var orchestrator = new CaptureOrchestrator(new VaultRepository(paths), new BlobStore(paths));

        var source = new InMemoryCaptureSource();
        source.AddInstalledChannel(new InstalledChannelInfo("win32", @"C:\Source\AppData\Roaming\Demo", "3.2.1"));

        var installed = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "demo-app",
            Name = "Demo App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["win32"] = new() { Detect = new ChannelDetectProbe { WingetId = "Demo.App", Paths = ["%APPDATA%/Demo"] } }
            },
            Items = [new AdapterItem { Id = "cfg", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/Demo" }]
        };

        var systemApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-hosts",
            Name = "Hosts",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            RequiresElevation = true,
            Items = [new AdapterItem { Id = "hosts", Type = PrimitiveType.FileGlob, Path = "%WINDIR%/System32/drivers/etc/hosts" }]
        };

        var missingApp = installed with
        {
            Id = "missing-app",
            Name = "Missing App",
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["scoop"] = new() { Detect = new ChannelDetectProbe { Paths = ["%USERPROFILE%/scoop/apps/missing"] } }
            }
        };

        var scanResults = orchestrator.Scan(source, [installed, systemApp, missingApp]);

        Assert.Equal(3, scanResults.Count);
        Assert.Equal(ChannelResolutionStatus.Detected, scanResults[0].Status);
        Assert.Equal("win32", scanResults[0].Channel);
        Assert.Equal("3.2.1", scanResults[0].DetectedVersion);

        Assert.Equal(ChannelResolutionStatus.NoChannelsDefined, scanResults[1].Status);
        Assert.Equal("system", scanResults[1].Channel);
        Assert.True(scanResults[1].RequiresElevation);

        Assert.Equal(ChannelResolutionStatus.SkippedNotInstalled, scanResults[2].Status);
        Assert.Null(scanResults[2].Channel);
    }

    [Fact]
    public async Task CaptureAsync_IsolatesSqliteExceptionInOneAdapter_WithoutCrashingSiblingAdapters()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, "vault-sqlite-isolation"));
        var repo = new VaultRepository(paths);
        var blobStore = new BlobStore(paths);
        var orchestrator = new CaptureOrchestrator(repo, blobStore);

        var source = new InMemoryCaptureSource();
        source.AddSqliteDb(@"C:\Source\AppData\Roaming\CorruptDbApp\state.vscdb", "not-a-valid-sqlite-database"u8.ToArray());
        source.AddTextFile(@"C:\Source\AppData\Roaming\HealthyApp\prefs.json", "{\"ok\":true}");

        var corruptManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "corrupt-sqlite-app",
            Name = "Corrupt SQLite App",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "state-db",
                    Type = PrimitiveType.SqliteKv,
                    Path = "%APPDATA%/CorruptDbApp/state.vscdb"
                }
            ]
        };

        var healthyManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "healthy-app",
            Name = "Healthy App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "prefs",
                    Type = PrimitiveType.FileGlob,
                    Path = "%APPDATA%/HealthyApp/prefs.json"
                }
            ]
        };

        var bundle = await orchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = source,
                Adapters = [corruptManifest, healthyManifest]
            },
            ct);

        var failedAdapter = Assert.Single(bundle.Adapters, a => a.AdapterId == "corrupt-sqlite-app");
        Assert.Equal(AdapterCaptureStatus.Failed, failedAdapter.Status);
        Assert.Contains(failedAdapter.Warnings, w => w.Contains("state-db", StringComparison.Ordinal));

        var healthyAdapter = Assert.Single(bundle.Adapters, a => a.AdapterId == "healthy-app");
        Assert.Equal(AdapterCaptureStatus.Captured, healthyAdapter.Status);
        Assert.Single(bundle.Entries, e => e.AdapterId == "healthy-app");
    }

    private sealed class StubHook(string hookId) : ICustomAdapterHook
    {
        public string HookId => hookId;

        public Task<PrimitiveCaptureResult> CaptureAsync(
            AdapterManifest manifest,
            AdapterItem item,
            ICaptureSource source,
            TokenizationContext tokenization,
            CancellationToken ct) =>
            Task.FromResult(new PrimitiveCaptureResult
            {
                Payloads =
                [
                    new CapturedPayload(
                        item.Id,
                        "hook://custom/data.json",
                        EntryKind.Metadata,
                        "{\"enabled\":true}"u8.ToArray(),
                        SemanticFormat.Json)
                ],
                ReferencedVolumes =
                [
                    new VolumeAliasRecord
                    {
                        Alias = "Media",
                        VolumeLabel = "WorkMedia",
                        VolumeSerial = "1234-ABCD",
                        LastDriveLetter = "E:"
                    }
                ]
            });

        public Task<RestoreStageResult> StageRestoreAsync(
            AdapterManifest manifest,
            AdapterItem item,
            IReadOnlyList<CapturedPayload> payloads,
            ICaptureSource targetSource,
            IReadOnlyDictionary<string, string> volumeRoots,
            CancellationToken ct) =>
            Task.FromResult(new RestoreStageResult());
    }

    private sealed class InMemoryCaptureSource(
        SourceKind sourceKind = SourceKind.Live,
        IReadOnlyList<KnownVolumeInfo>? fixedVolumes = null) : ICaptureSource
    {
        private readonly Dictionary<KnownFolderToken, string> _folders = new()
        {
            [KnownFolderToken.UserProfile] = @"C:\Source\Users\Alice",
            [KnownFolderToken.AppData] = @"C:\Source\AppData\Roaming",
            [KnownFolderToken.LocalAppData] = @"C:\Source\AppData\Local",
            [KnownFolderToken.ProgramData] = @"C:\ProgramData",
            [KnownFolderToken.ProgramFiles] = @"C:\Program Files",
            [KnownFolderToken.ProgramFilesX86] = @"C:\Program Files (x86)"
        };

        private readonly IReadOnlyList<KnownVolumeInfo> _fixedVolumes = fixedVolumes ?? [];
        private readonly Dictionary<string, byte[]> _files = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, byte[]> _sqliteDbs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<(RegistryRoot, string), RegistryTreeSnapshot> _registry = new();
        private readonly List<InstalledChannelInfo> _channels = [];

        public SourceKind SourceKind => sourceKind;

        public void AddTextFile(string path, string content) =>
            _files[NormalizePath(path)] = Encoding.UTF8.GetBytes(content);

        public void AddSqliteDb(string path, byte[] bytes) =>
            _sqliteDbs[NormalizePath(path)] = bytes;

        public void AddRegistryTree(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree) =>
            _registry[(root, subKeyPath.Trim('\\'))] = tree;

        public void AddInstalledChannel(InstalledChannelInfo channel) => _channels.Add(channel);

        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = "capture-test-machine",
            Hostname = "CAPTURE-HOST",
            WindowsVersion = "10.0.26300.9974",
            Username = "Alice",
            IsOfflineSource = sourceKind == SourceKind.OfflineDrive
        };

        public IReadOnlyList<string> DiscoverUsers() => ["Alice"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => _folders.GetValueOrDefault(token);
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => _fixedVolumes;
        public bool FileExists(string path) => _files.ContainsKey(NormalizePath(path));

        public Stream OpenRead(string path) =>
            _files.TryGetValue(NormalizePath(path), out var bytes)
                ? new MemoryStream(bytes, writable: false)
                : throw new FileNotFoundException(path);

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob)
        {
            var normalized = NormalizePath(root).TrimEnd('\\');
            if (_files.ContainsKey(normalized))
            {
                return [normalized];
            }

            var prefix = normalized + "\\";
            return _files.Keys.Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).OrderBy(k => k, StringComparer.OrdinalIgnoreCase);
        }

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) =>
            _registry.GetValueOrDefault((root, subKeyPath.Trim('\\')));

        public byte[] ReadSqliteDatabaseBytes(string dbPath) =>
            _sqliteDbs.TryGetValue(NormalizePath(dbPath), out var bytes)
                ? bytes
                : throw new FileNotFoundException(dbPath);

        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, sourceKind == SourceKind.OfflineDrive));

        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) =>
            _channels.Where(c => manifest.Channels.ContainsKey(c.ChannelName)).ToList().AsReadOnly();

        private static string NormalizePath(string path) => path.Replace('/', '\\');
    }
}

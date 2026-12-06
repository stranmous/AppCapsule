using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Tests.Adapters;

public sealed class ExpandedAdaptersRoundTripTests : IDisposable
{
    private readonly string _tempRoot;

    public ExpandedAdaptersRoundTripTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"AppCapsule_ExpandedAdapters_{Guid.NewGuid():N}");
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
    public async Task ExpandedEightAdapters_CaptureScrubSecretsExcludeCachesAndRestoreCleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var adaptersRoot = FindAdaptersRoot();
        var loader = new AdapterLoader();
        var allApps = loader.LoadAll(Path.Combine(adaptersRoot, "apps"))
            .ToDictionary(static m => m.Id, StringComparer.Ordinal);

        string[] newIds =
        [
            "alacritty",
            "autohotkey",
            "cursor",
            "flow-launcher",
            "oh-my-posh",
            "starship",
            "wezterm",
            "windsurf"
        ];
        var manifests = newIds.Select(id => allApps[id]).ToList();

        var srcProfile = Path.Combine(_tempRoot, "src-user");
        var srcAppData = Path.Combine(srcProfile, "AppData", "Roaming");
        var srcLocalAppData = Path.Combine(srcProfile, "AppData", "Local");
        var source = new VirtualCaptureSource(srcProfile, srcAppData, srcLocalAppData);

        // 1. Cursor IDE: settings with secret + snippet + excluded globalStorage/Cache
        source.AddText(Path.Combine(srcAppData, "Cursor", "User", "settings.json"), "{\"editor.fontSize\":15,\"api_key\":\"sk-cursor-secret-123\"}\n");
        source.AddText(Path.Combine(srcAppData, "Cursor", "User", "snippets", "csharp.json"), "{\"prop\":{\"prefix\":\"prop\"}}\n");
        source.AddText(Path.Combine(srcAppData, "Cursor", "User", "globalStorage", "state.vscdb"), "excluded-db");
        source.AddText(Path.Combine(srcAppData, "Cursor", "User", "Cache", "data_0"), "excluded-cache");
        source.AddChannel("cursor", "win32", Path.Combine(srcAppData, "Cursor", "User"));

        // 2. Windsurf IDE: settings with secret + keybindings + excluded workspaceStorage
        source.AddText(Path.Combine(srcAppData, "Windsurf", "User", "settings.json"), "{\"workbench.colorTheme\":\"Dark+\",\"oauth_token\":\"ws-secret-456\"}\n");
        source.AddText(Path.Combine(srcAppData, "Windsurf", "User", "keybindings.json"), "[{\"key\":\"ctrl+k\"}]\n");
        source.AddText(Path.Combine(srcAppData, "Windsurf", "User", "workspaceStorage", "ws.json"), "excluded-ws");
        source.AddChannel("windsurf", "win32", Path.Combine(srcAppData, "Windsurf", "User"));

        // 3. Starship Prompt
        source.AddText(Path.Combine(srcProfile, ".config", "starship.toml"), "[character]\nsuccess_symbol = \"[>](bold green)\"\n");
        source.AddChannel("starship", "win32", Path.Combine(srcProfile, ".config", "starship.toml"));

        // 4. Oh My Posh: theme + excluded cache
        source.AddText(Path.Combine(srcLocalAppData, "oh-my-posh", "themes", "custom.omp.json"), "{\"final_space\":true}\n");
        source.AddText(Path.Combine(srcLocalAppData, "oh-my-posh", "cache", "omp.cache"), "excluded-cache");
        source.AddChannel("oh-my-posh", "win32", Path.Combine(srcLocalAppData, "oh-my-posh"));

        // 5. AutoHotkey: .ahk script + excluded .log
        source.AddText(Path.Combine(srcProfile, "Documents", "AutoHotkey", "hotkeys.ahk"), "#Requires AutoHotkey v2.0\n^!t::Run \"wt.exe\"\n");
        source.AddText(Path.Combine(srcProfile, "Documents", "AutoHotkey", "debug.log"), "excluded-log");
        source.AddChannel("autohotkey", "win32", Path.Combine(srcProfile, "Documents", "AutoHotkey"));

        // 6. Flow Launcher: Settings.json with secret + plugin json + excluded QueryHistory.json
        source.AddText(Path.Combine(srcAppData, "FlowLauncher", "Settings", "Settings.json"), "{\"Hotkey\":\"Alt + Space\",\"api_key\":\"fl-secret-789\"}\n");
        source.AddText(Path.Combine(srcAppData, "FlowLauncher", "Settings", "Plugins", "Shell.json"), "{\"Shell\":\"pwsh\"}\n");
        source.AddText(Path.Combine(srcAppData, "FlowLauncher", "Settings", "QueryHistory.json"), "{\"Items\":[\"secret query\"]}\n");
        source.AddChannel("flow-launcher", "win32", Path.Combine(srcAppData, "FlowLauncher", "Settings"));

        // 7. Alacritty
        source.AddText(Path.Combine(srcAppData, "alacritty", "alacritty.toml"), "[font]\nsize = 12.0\n");
        source.AddText(Path.Combine(srcAppData, "alacritty", "alacritty.log"), "excluded-log");
        source.AddChannel("alacritty", "win32", Path.Combine(srcAppData, "alacritty"));

        // 8. WezTerm
        source.AddText(Path.Combine(srcProfile, ".wezterm.lua"), "local wezterm = require 'wezterm'\nreturn { font_size = 13.0 }\n");
        source.AddText(Path.Combine(srcProfile, ".config", "wezterm", "colors.lua"), "return { theme = 'nord' }\n");
        source.AddText(Path.Combine(srcProfile, ".config", "wezterm", "cache", "tmp.lua"), "excluded-cache");
        source.AddChannel("wezterm", "win32", Path.Combine(srcProfile, ".config", "wezterm"));

        // Capture into temp vault
        var vaultPaths = new VaultPaths(Path.Combine(_tempRoot, "vault"));
        var repo = new VaultRepository(vaultPaths);
        await repo.InitializeAsync(ct);
        var blobs = new BlobStore(vaultPaths);
        var orchestrator = new CaptureOrchestrator(repo, blobs);

        var bundle = await orchestrator.CaptureAsync(
            new CaptureRequest { Source = source, Adapters = manifests, Label = "M4-04 Expanded 8" },
            ct);

        // Every one of the 8 adapters must be captured cleanly
        foreach (var id in newIds)
        {
            var adapterRec = Assert.Single(bundle.Adapters, a => a.AdapterId == id);
            Assert.Equal(AdapterCaptureStatus.Captured, adapterRec.Status);
            Assert.Contains(bundle.Entries, e => e.AdapterId == id);
        }

        // Verify caches/storage/history/logs were excluded
        Assert.DoesNotContain(bundle.Entries, e => e.LogicalPath.Contains("globalStorage", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(bundle.Entries, e => e.LogicalPath.Contains("workspaceStorage", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(bundle.Entries, e => e.LogicalPath.Contains("QueryHistory", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(bundle.Entries, e => e.LogicalPath.EndsWith(".log", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(bundle.Entries, e => e.LogicalPath.EndsWith(".cache", StringComparison.OrdinalIgnoreCase));

        // Verify secrets were scrubbed in cursor, windsurf, and flow-launcher settings
        foreach (var secretApp in new[] { "cursor", "windsurf", "flow-launcher" })
        {
            var settingsEntry = Assert.Single(bundle.Entries, e => e.AdapterId == secretApp && e.LogicalPath.EndsWith("settings.json", StringComparison.OrdinalIgnoreCase));
            Assert.True(settingsEntry.ContainsSecretsScrubbed);
            var storedText = Encoding.UTF8.GetString(await blobs.GetAsync(settingsEntry.RawSha256, ct));
            Assert.Contains(SecretScanner.ScrubSentinel, storedText);
            Assert.DoesNotContain("sk-cursor-secret-123", storedText);
            Assert.DoesNotContain("ws-secret-456", storedText);
            Assert.DoesNotContain("fl-secret-789", storedText);
        }

        // Plan & Restore onto a fresh target user profile
        var dstProfile = Path.Combine(_tempRoot, "dst-user");
        var dstAppData = Path.Combine(dstProfile, "AppData", "Roaming");
        var dstLocalAppData = Path.Combine(dstProfile, "AppData", "Local");
        var targetSource = new VirtualCaptureSource(dstProfile, dstAppData, dstLocalAppData);
        var restoreTarget = new DiskRestoreTarget();

        var planner = new RestorePlanner(repo, blobs);
        var plan = await planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = bundle.Snapshot.SnapshotId,
                TargetSource = targetSource,
                Adapters = manifests,
                PreseedMissing = true
            },
            ct);

        Assert.False(plan.RequiresElevation);
        Assert.Empty(plan.ValidationErrors);

        var coordinator = new RestoreTransactionCoordinator(vaultPaths, repo, blobs, targetSource, restoreTarget);
        var result = await coordinator.ExecuteAsync(plan, ct);
        Assert.True(result.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, result.Status);
        Assert.True(result.AppliedFileCount >= 10);
    }

    private static string FindAdaptersRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "adapters");
            if (File.Exists(Path.Combine(candidate, "schema", "adapter.schema.json")))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository 'adapters/' directory.");
    }

    private sealed class VirtualCaptureSource : ICaptureSource
    {
        private readonly Dictionary<KnownFolderToken, string> _folders;
        private readonly Dictionary<string, byte[]> _files = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<InstalledChannelInfo>> _channels = new(StringComparer.OrdinalIgnoreCase);

        public VirtualCaptureSource(string userProfile, string appData, string localAppData)
        {
            _folders = new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.UserProfile] = userProfile,
                [KnownFolderToken.AppData] = appData,
                [KnownFolderToken.LocalAppData] = localAppData,
                [KnownFolderToken.ProgramData] = Path.Combine(userProfile, "ProgramData"),
                [KnownFolderToken.ProgramFiles] = Path.Combine(userProfile, "ProgramFiles"),
                [KnownFolderToken.ProgramFilesX86] = Path.Combine(userProfile, "ProgramFilesX86"),
                [KnownFolderToken.Windows] = Path.Combine(userProfile, "Windows")
            };
        }

        public SourceKind SourceKind => SourceKind.Live;
        public void AddText(string path, string content) => _files[Key(path)] = Encoding.UTF8.GetBytes(content);
        public void AddChannel(string adapterId, string channel, string root)
        {
            if (!_channels.TryGetValue(adapterId, out var list))
            {
                list = [];
                _channels[adapterId] = list;
            }

            list.Add(new InstalledChannelInfo(channel, root, "1.0.0"));
        }

        public MachineRecord GetMachineMetadata() => new() { MachineId = "m404-test", Hostname = "TEST", WindowsVersion = "10.0.26300", Username = "tester" };
        public IReadOnlyList<string> DiscoverUsers() => ["tester"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => _folders.GetValueOrDefault(token);
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => _files.ContainsKey(Key(path)) || File.Exists(Host(path));
        public Stream OpenRead(string path) => _files.TryGetValue(Key(path), out var b) ? new MemoryStream(b, false) : File.OpenRead(Host(path));

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob)
        {
            var norm = Key(root).TrimEnd('\\');
            var prefix = norm + "\\";
            return _files.Keys
                .Where(k => k.Equals(norm, StringComparison.OrdinalIgnoreCase) || k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Select(Host)
                .ToList();
        }

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => throw new FileNotFoundException(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) => Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) =>
            _channels.TryGetValue(manifest.Id, out var list) ? list.AsReadOnly() : [];

        private static string Key(string p) => p.Replace('/', '\\');
        private static string Host(string p) => Path.DirectorySeparatorChar == '/' ? p.Replace('\\', '/') : p.Replace('/', '\\');
    }

    private sealed class DiskRestoreTarget : IRestoreTarget
    {
        public bool IsCurrentProcessElevated() => false;
        public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths) => [];
        public Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct) => Task.FromResult(true);

        public async Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
        {
            var hostPath = Path.DirectorySeparatorChar == '/' ? targetPath.Replace('\\', '/') : targetPath.Replace('/', '\\');
            Directory.CreateDirectory(Path.GetDirectoryName(hostPath)!);
            await File.WriteAllBytesAsync(hostPath, bytes, ct);
        }

        public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct)
        {
            var hostPath = Path.DirectorySeparatorChar == '/' ? targetPath.Replace('\\', '/') : targetPath.Replace('/', '\\');
            if (File.Exists(hostPath))
            {
                File.Delete(hostPath);
            }

            return Task.CompletedTask;
        }

        public Task ApplyRegistryTreeAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree, RestoreMode mode, CancellationToken ct) => Task.CompletedTask;
        public Task RestoreRegistryFromSnapshotAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot? previousTree, CancellationToken ct) => Task.CompletedTask;
        public Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct) => Task.CompletedTask;
    }
}

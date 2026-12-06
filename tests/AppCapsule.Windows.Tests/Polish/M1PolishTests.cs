using System.Text;
using System.Text.Json;
using AppCapsule.Cli;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Windows.Hooks;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Polish;

public sealed class M1PolishTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_M1Polish_{Guid.NewGuid():N}");

    public M1PolishTests()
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
    public async Task DevPackagesInventoryHook_EmitsNoPostRestoreNoteWhenMatched_AndEmitsNoteWhenMissing()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new DevPackagesInventoryHook();
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-dev-packages",
            Name = "Developer Package Inventories",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.InventoryOnly
        };
        var item = new AdapterItem
        {
            Id = "dev-inventory",
            Type = PrimitiveType.CustomHook,
            HookId = "dev-packages-inventory"
        };

        var captured = new DevToolsInventory(
            WingetIds: [],
            Scoop: [new DevPackageEntry("git", "2.47.0")],
            Choco: [],
            NpmGlobal: [],
            Pipx: [],
            Cargo: [],
            DotnetTools: []);
        var payload = new CapturedPayload(
            item.Id,
            DevPackagesInventoryHook.DevToolsLogicalPath,
            EntryKind.CliInventory,
            JsonSerializer.SerializeToUtf8Bytes(captured, DevToolsJsonContext.Default.DevToolsInventory),
            SemanticFormat.Json);

        // When target already has Scoop package 'git' -> zero commands and zero checklist note
        var matchingSource = new CliStubSource(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["scoop"] = """{"apps":[{"Name":"git","Version":"2.47.0"}]}"""
        });
        var matchedStage = await hook.StageRestoreAsync(manifest, item, [payload], matchingSource, new Dictionary<string, string>(), ct);
        Assert.Empty(matchedStage.RecommendedCommands);
        Assert.Empty(matchedStage.Checklist);

        // When target is missing 'git' -> emits install command + conditional note
        var emptySource = new CliStubSource(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["scoop"] = """{"apps":[]}"""
        });
        var missingStage = await hook.StageRestoreAsync(manifest, item, [payload], emptySource, new Dictionary<string, string>(), ct);
        Assert.Single(missingStage.RecommendedCommands);
        Assert.Contains(missingStage.Checklist, c => c.Contains("winget configure", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task RestoreCommand_WithYes_DoesNotDuplicatePostRestoreChecklistOrLocksTable()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseDir = Path.Combine(_tempRoot, "restore-dedup");
        var vaultDir = Path.Combine(baseDir, "vault");
        var adaptersDir = Path.Combine(baseDir, "adapters");
        var userDir = Path.Combine(baseDir, "user");
        var appDataDir = Path.Combine(userDir, "AppData", "Roaming");
        Directory.CreateDirectory(adaptersDir);
        Directory.CreateDirectory(Path.Combine(appDataDir, "NoteApp"));

        await File.WriteAllTextAsync(
            Path.Combine(adaptersDir, "note-app.yaml"),
            """
            schemaVersion: 1
            id: note-app
            name: Note App
            category: utility
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths:
                    - "%APPDATA%/NoteApp"
            items:
              - id: cfg
                type: json-subset
                path: "%APPDATA%/NoteApp/config.json"
            postRestoreNotes:
              - UniqueNoteToken_RestartNoteApp
            """,
            ct);
        await File.WriteAllTextAsync(Path.Combine(appDataDir, "NoteApp", "config.json"), "{\"ok\":true}\n", ct);

        using var outCapture = new StringWriter();
        using var errCapture = new StringWriter();
        var capSource = new SimpleLiveSource(userDir, appDataDir, Path.Combine(userDir, "AppData", "Local"));
        var target = new SimpleRestoreTarget();

        var rootCmd = Program.BuildRootCommand((v, u) => new CompositionRoot(
            vaultRoot: v ?? vaultDir,
            targetUser: u,
            builtInAdaptersDir: adaptersDir,
            captureSource: capSource,
            restoreTarget: target,
            stdOut: outCapture,
            stdErr: errCapture,
            stdIn: new StringReader(string.Empty)));

        var capCode = await rootCmd.Parse(["capture", "--vault", vaultDir]).InvokeAsync(
            new System.CommandLine.InvocationConfiguration { Output = outCapture, Error = errCapture },
            ct);
        Assert.Equal(ExitCodes.Success, capCode);

        var snapId = (await new VaultRepository(new VaultPaths(vaultDir)).ListSnapshotsAsync(ct: ct))[0].SnapshotId;

        using var applyOut = new StringWriter();
        using var applyErr = new StringWriter();
        var applyCmd = Program.BuildRootCommand((v, u) => new CompositionRoot(
            vaultRoot: v ?? vaultDir,
            targetUser: u,
            builtInAdaptersDir: adaptersDir,
            captureSource: capSource,
            restoreTarget: target,
            stdOut: applyOut,
            stdErr: applyErr,
            stdIn: new StringReader(string.Empty)));

        var restoreCode = await applyCmd.Parse(["restore", snapId, "--vault", vaultDir, "--yes"]).InvokeAsync(
            new System.CommandLine.InvocationConfiguration { Output = applyOut, Error = applyErr },
            ct);

        Assert.Equal(ExitCodes.Success, restoreCode);
        var rendered = applyOut.ToString();
        Assert.Equal(1, CountOccurrences(rendered, "UniqueNoteToken_RestartNoteApp"));
        Assert.Equal(1, CountOccurrences(rendered, "Post-Restore Checklist:"));
    }

    [Fact]
    public void WindowsScheduledTasksHook_ExcludesVendorUpdaters_AndPreservesUserAuthoredTasks()
    {
        Assert.True(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\Microsoft\Windows\Defrag\ScheduledDefrag"));
        Assert.True(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\GoogleSystem\GoogleUpdater\GoogleUpdaterTaskSystem131"));
        Assert.True(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\MicrosoftEdgeUpdateTaskMachineCore"));
        Assert.True(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\OneDrive Standalone Update Task-S-1-5-21-1000"));
        Assert.True(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\Adobe Acrobat Update Task"));
        Assert.True(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\NvTmRep_CrashReport1_{B2FE1952}"));

        Assert.False(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\MyCustomBackupTask"));
        Assert.False(WindowsScheduledTasksHook.IsExcludedSystemOrVendorUpdaterTask(@"\Dev\NightlyRepoSync"));
    }

    [Fact]
    public void LiveWindowsSource_PowerShellVersionProbe_NormalizesMetadataAndResolvesHostVersion()
    {
        Assert.Equal("7.5.0", LiveWindowsSource.NormalizePowerShellVersion("7.5.0+e9c6102d73e"));
        Assert.Equal("5.1.26100.2161", LiveWindowsSource.NormalizePowerShellVersion("  5.1.26100.2161  "));
        Assert.Null(LiveWindowsSource.NormalizePowerShellVersion("   "));

        var hostVersion = LiveWindowsSource.TryResolvePowerShellVersion();
        Assert.False(string.IsNullOrWhiteSpace(hostVersion));
    }

    private static int CountOccurrences(string haystack, string needle)
    {
        var count = 0;
        var index = 0;
        while ((index = haystack.IndexOf(needle, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += needle.Length;
        }

        return count;
    }

    private sealed class CliStubSource(IReadOnlyDictionary<string, string> cliOutputs) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m", Hostname = "H", WindowsVersion = "10.0", Username = "U" };
        public IReadOnlyList<string> DiscoverUsers() => ["U"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => null;
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => false;
        public Stream OpenRead(string path) => throw new FileNotFoundException(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => [];
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(cliOutputs.TryGetValue(executable, out var stdout)
                ? new CliExecutionResult(0, stdout, string.Empty, false)
                : new CliExecutionResult(1, string.Empty, "not found", false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }

    private sealed class SimpleLiveSource(string userDir, string appData, string localAppData) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m1p", Hostname = "PC", WindowsVersion = "10.0", Username = "U" };
        public IReadOnlyList<string> DiscoverUsers() => ["U"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
        {
            KnownFolderToken.UserProfile => userDir,
            KnownFolderToken.AppData => appData,
            KnownFolderToken.LocalAppData => localAppData,
            _ => null
        };
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => File.Exists(path);
        public Stream OpenRead(string path) => File.OpenRead(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) =>
            Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories) : [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => [];
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) => Task.FromResult(new CliExecutionResult(0, "", "", false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [new InstalledChannelInfo("win32", Path.Combine(appData, "NoteApp"), null)];
    }

    private sealed class SimpleRestoreTarget : IRestoreTarget
    {
        public bool IsCurrentProcessElevated() => false;
        public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths) => [];
        public Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct) => Task.FromResult(true);
        public async Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
            await File.WriteAllBytesAsync(targetPath, bytes, ct);
        }
        public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct) => Task.CompletedTask;
        public Task ApplyRegistryTreeAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree, RestoreMode mode, CancellationToken ct) => Task.CompletedTask;
        public Task RestoreRegistryFromSnapshotAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot? previousTree, CancellationToken ct) => Task.CompletedTask;
        public Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct) => Task.CompletedTask;
    }
}

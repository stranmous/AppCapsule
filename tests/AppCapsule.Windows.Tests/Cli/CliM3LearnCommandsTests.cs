using System.Text;
using AppCapsule.Cli;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Windows.Learn;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Cli;

public sealed class CliM3LearnCommandsTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        AppContext.BaseDirectory,
        $"AppCapsule_CliM3LearnTests_{Guid.NewGuid():N}");

    public CliM3LearnCommandsTests()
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
    public async Task LearnCommand_StandardMode_WritesValidatedCustomAdapterYaml()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseDir = Path.Combine(_tempRoot, "std");
        var vaultDir = Path.Combine(baseDir, "vault");
        var userDir = Path.Combine(baseDir, "user");
        var appDataDir = Path.Combine(userDir, "AppData", "Roaming");
        var demoConfigDir = Path.Combine(appDataDir, "DemoTool");
        Directory.CreateDirectory(demoConfigDir);

        var configFile = Path.Combine(demoConfigDir, "preferences.json");
        await File.WriteAllTextAsync(
            configFile,
            """
            {
              "editorFontSize": 14,
              "oauth_token": "secret-123"
            }
            """,
            ct);

        var recorder = new StubRecorder(
        [
            new LearnRecordedEvent
            {
                Kind = LearnEventKind.FileWrite,
                Path = configFile
            },
            new LearnRecordedEvent
            {
                Kind = LearnEventKind.FileWrite,
                Path = Path.Combine(demoConfigDir, "Crashpad", "report.dmp")
            }
        ]);

        var (exitCode, stdOut, stdErr) = await InvokeCliAsync(
            ["learn", "--app", "Demo Tool", "--category", "dev", "--duration", "1", "--vault", vaultDir],
            vaultDir,
            userDir,
            appDataDir,
            standardRecorder: recorder,
            ct: ct);

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Equal(string.Empty, stdErr);
        Assert.Contains("Learn session complete", stdOut, StringComparison.OrdinalIgnoreCase);

        var expectedYamlPath = Path.Combine(vaultDir, "custom-adapters", "demo-tool.yaml");
        Assert.True(File.Exists(expectedYamlPath));
        var yaml = await File.ReadAllTextAsync(expectedYamlPath, ct);
        var loaded = new AdapterLoader().LoadFromYaml(yaml, expectedYamlPath);
        Assert.Equal("demo-tool", loaded.Id);
        Assert.Equal(AdapterCategory.Dev, loaded.Category);
        Assert.True(AdapterValidator.Validate(loaded).IsValid);
        Assert.Contains(
            loaded.Items,
            i => i.Type == PrimitiveType.JsonSubset &&
                 i.Path!.Contains("DemoTool/preferences.json", StringComparison.OrdinalIgnoreCase) &&
                 i.ExcludeKeys.Contains("oauth_token", StringComparer.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task LearnCommand_EtwMode_NonElevated_FailsFastWithExitCode5()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseDir = Path.Combine(_tempRoot, "etw-fail");
        var vaultDir = Path.Combine(baseDir, "vault");
        var userDir = Path.Combine(baseDir, "user");
        var appDataDir = Path.Combine(userDir, "AppData", "Roaming");
        Directory.CreateDirectory(appDataDir);

        var etwRecorder = new KernelEtwLearnRecorder(isElevatedCheck: static () => false);
        var (exitCode, _, stdErr) = await InvokeCliAsync(
            ["learn", "--app", "Demo Tool", "--etw", "--duration", "1", "--vault", vaultDir],
            vaultDir,
            userDir,
            appDataDir,
            etwRecorder: etwRecorder,
            ct: ct);

        Assert.Equal(ExitCodes.ElevationRequired, exitCode);
        Assert.Contains("Administrator", stdErr, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ElevatedWorkerCliFlag_InvalidPipeOrMissingToken_FailsWithExitCode2()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseDir = Path.Combine(_tempRoot, "worker-bad");
        var vaultDir = Path.Combine(baseDir, "vault");
        var userDir = Path.Combine(baseDir, "user");
        var appDataDir = Path.Combine(userDir, "AppData", "Roaming");
        Directory.CreateDirectory(appDataDir);

        var (badPipeCode, _, badPipeErr) = await InvokeCliAsync(
            ["--elevated-worker", "--pipe", "bad", "--vault", vaultDir],
            vaultDir,
            userDir,
            appDataDir,
            ct: ct);

        Assert.Equal(ExitCodes.ValidationFailed, badPipeCode);
        Assert.Contains("Invalid pipe name", badPipeErr, StringComparison.OrdinalIgnoreCase);

        var (missingTokCode, _, missingTokErr) = await InvokeCliAsync(
            ["--elevated-worker", "--pipe", "appcapsule-valid_pipe01", "--vault", vaultDir],
            vaultDir,
            userDir,
            appDataDir,
            ct: ct);

        Assert.Equal(ExitCodes.ValidationFailed, missingTokCode);
        Assert.Contains("--token-file", missingTokErr, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<(int ExitCode, string StdOut, string StdErr)> InvokeCliAsync(
        string[] args,
        string vaultDir,
        string userDir,
        string appDataDir,
        ILearnSessionRecorder? standardRecorder = null,
        ILearnSessionRecorder? etwRecorder = null,
        CancellationToken ct = default)
    {
        var adaptersDir = Path.Combine(_tempRoot, "adapters");
        Directory.CreateDirectory(adaptersDir);

        using var stdOut = new StringWriter();
        using var stdErr = new StringWriter();
        using var stdIn = new StringReader(string.Empty);

        var source = new StubCaptureSource(userDir, appDataDir, Path.Combine(userDir, "AppData", "Local"));
        var target = new StubRestoreTarget();

        var rootCommand = Program.BuildRootCommand((v, u) => new CompositionRoot(
            vaultRoot: v ?? vaultDir,
            targetUser: u,
            builtInAdaptersDir: adaptersDir,
            captureSource: source,
            restoreTarget: target,
            stdOut: stdOut,
            stdErr: stdErr,
            stdIn: stdIn,
            standardLearnRecorder: standardRecorder,
            etwLearnRecorder: etwRecorder));

        var exitCode = await rootCommand.Parse(args).InvokeAsync(
            new System.CommandLine.InvocationConfiguration { Output = stdOut, Error = stdErr },
            ct);

        return (exitCode, stdOut.ToString(), stdErr.ToString());
    }

    private sealed class StubRecorder(IReadOnlyList<LearnRecordedEvent> events) : ILearnSessionRecorder
    {
        public Task<IReadOnlyList<LearnRecordedEvent>> RecordAsync(LearnRecorderOptions options, CancellationToken ct) =>
            Task.FromResult(events);
    }

    private sealed class StubCaptureSource(string userDir, string appData, string localAppData) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m3-cli-test", Hostname = "M3-TEST", WindowsVersion = "10.0.26300", Username = "M3Tester" };
        public IReadOnlyList<string> DiscoverUsers() => ["M3Tester"];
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
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => [];
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) => Task.FromResult(new CliExecutionResult(0, "", "", false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }

    private sealed class StubRestoreTarget : IRestoreTarget
    {
        public bool IsCurrentProcessElevated() => false;
        public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths) => [];
        public Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct) => Task.FromResult(true);
        public Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct) => Task.CompletedTask;
        public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct) => Task.CompletedTask;
        public Task ApplyRegistryTreeAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree, RestoreMode mode, CancellationToken ct) => Task.CompletedTask;
        public Task RestoreRegistryFromSnapshotAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot? previousTree, CancellationToken ct) => Task.CompletedTask;
        public Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct) => Task.CompletedTask;
    }
}

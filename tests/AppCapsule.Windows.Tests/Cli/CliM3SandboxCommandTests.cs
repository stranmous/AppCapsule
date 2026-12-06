using AppCapsule.Cli;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Cli;

public sealed class CliM3SandboxCommandTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_CliM3SandboxTests_{Guid.NewGuid():N}");

    public CliM3SandboxCommandTests()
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
    public async Task VerifySandboxCommand_PassedFailedAndUnavailable_ReturnExpectedExitCodes()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseDir = Path.Combine(_tempRoot, "run");
        var vaultDir = Path.Combine(baseDir, "vault");
        var adaptersDir = Path.Combine(baseDir, "adapters");
        var userDir = Path.Combine(baseDir, "user");
        var appDataDir = Path.Combine(userDir, "AppData", "Roaming");
        var fakeExe = Path.Combine(baseDir, "capsule.exe");
        Directory.CreateDirectory(adaptersDir);
        Directory.CreateDirectory(Path.Combine(appDataDir, "NoteApp"));
        await File.WriteAllTextAsync(fakeExe, "exe", ct);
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
            """,
            ct);
        await File.WriteAllTextAsync(Path.Combine(appDataDir, "NoteApp", "config.json"), "{\"ok\":true}\n", ct);

        var paths = new VaultPaths(vaultDir);
        var repo = new VaultRepository(paths);
        var blobs = new BlobStore(paths);
        var capSource = new StubSource(userDir, appDataDir, Path.Combine(userDir, "AppData", "Local"));
        var cap = await new CaptureOrchestrator(repo, blobs, new Dictionary<string, Core.Hooks.ICustomAdapterHook>()).CaptureAsync(
            new CaptureRequest { Source = capSource, Adapters = new AdapterLoader().LoadAll(adaptersDir), Label = "cli-sbx" },
            ct);

        var passRunner = new FixedRunner(passed: true);
        var (passCode, passOut, _) = await InvokeAsync(
            ["verify-sandbox", cap.Snapshot.SnapshotId, "--vault", vaultDir],
            vaultDir, adaptersDir, capSource, passRunner, fakeExe, ct);
        Assert.Equal(ExitCodes.Success, passCode);
        Assert.Contains("Windows Sandbox Verification PASSED", passOut, StringComparison.Ordinal);

        var failRunner = new FixedRunner(passed: false);
        var (failCode, _, failErr) = await InvokeAsync(
            ["verify-sandbox", cap.Snapshot.SnapshotId, "--vault", vaultDir],
            vaultDir, adaptersDir, capSource, failRunner, fakeExe, ct);
        Assert.Equal(ExitCodes.ValidationFailed, failCode);
        Assert.Contains("Sandbox Verification Failures", failErr, StringComparison.Ordinal);

        var unavailRunner = new UnavailableRunner();
        var (unavailCode, _, unavailErr) = await InvokeAsync(
            ["verify-sandbox", cap.Snapshot.SnapshotId, "--vault", vaultDir],
            vaultDir, adaptersDir, capSource, unavailRunner, fakeExe, ct);
        Assert.Equal(ExitCodes.ValidationFailed, unavailCode);
        Assert.Contains("WindowsSandbox.exe", unavailErr, StringComparison.Ordinal);
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> InvokeAsync(
        string[] args,
        string vaultDir,
        string adaptersDir,
        ICaptureSource source,
        ISandboxProcessRunner runner,
        string fakeExePath,
        CancellationToken ct)
    {
        using var stdOut = new StringWriter();
        using var stdErr = new StringWriter();
        using var stdIn = new StringReader(string.Empty);

        var rootCommand = Program.BuildRootCommand((v, u) => new CompositionRoot(
            vaultRoot: v ?? vaultDir,
            targetUser: u,
            builtInAdaptersDir: adaptersDir,
            captureSource: source,
            restoreTarget: new StubTarget(),
            stdOut: stdOut,
            stdErr: stdErr,
            stdIn: stdIn,
            sandboxProcessRunner: runner,
            sandboxCapsuleExecutablePath: fakeExePath));

        var code = await rootCommand.Parse(args).InvokeAsync(
            new System.CommandLine.InvocationConfiguration { Output = stdOut, Error = stdErr },
            ct);
        return (code, stdOut.ToString(), stdErr.ToString());
    }

    private sealed class FixedRunner(bool passed) : ISandboxProcessRunner
    {
        public async Task<SandboxProcessResult> RunAsync(SandboxWorkspaceLayout layout, TimeSpan timeout, CancellationToken ct = default)
        {
            await SandboxReportSerializer.WriteToFileAsync(
                layout.ReportJsonPath,
                new SandboxReport
                {
                    Passed = passed,
                    AdaptersVerified = passed ? ["note-app"] : [],
                    Failures = passed ? [] : [new SandboxVerificationFailure { AdapterId = "note-app", Target = "config.json", Reason = "parse failed" }],
                    UndoVerified = passed,
                    DurationMs = 100,
                    ExitCode = passed ? 0 : 1
                },
                ct);
            return new SandboxProcessResult { ExitCode = passed ? 0 : 1, Elapsed = TimeSpan.FromMilliseconds(100) };
        }
    }

    private sealed class UnavailableRunner : ISandboxProcessRunner
    {
        public Task<SandboxProcessResult> RunAsync(SandboxWorkspaceLayout layout, TimeSpan timeout, CancellationToken ct = default) =>
            throw new NotSupportedException("WindowsSandbox.exe is not enabled.");
    }

    private sealed class StubSource(string userDir, string appData, string localAppData) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m", Hostname = "H", WindowsVersion = "10.0", Username = "U" };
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

    private sealed class StubTarget : IRestoreTarget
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

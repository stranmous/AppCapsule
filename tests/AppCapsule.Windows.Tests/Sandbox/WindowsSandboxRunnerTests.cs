using System.Diagnostics;
using System.Security.Cryptography;
using System.Xml.Linq;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Windows.Sandbox;
using AppCapsule.Windows.Security;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Sandbox;

public sealed class WindowsSandboxRunnerTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_SandboxWinTests_{Guid.NewGuid():N}");

    public WindowsSandboxRunnerTests()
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
    public void WindowsSandboxAvailability_Evaluate_ReportsClearGuidancePerEditionAndExePresence()
    {
        var homeMissing = WindowsSandboxAvailability.Evaluate(
            executableExists: false,
            executablePath: @"C:\Windows\System32\WindowsSandbox.exe",
            editionId: "Core");
        Assert.False(homeMissing.IsAvailable);
        Assert.Contains("Windows Home", homeMissing.UnavailableReason, StringComparison.Ordinal);

        var proDisabled = WindowsSandboxAvailability.Evaluate(
            executableExists: false,
            executablePath: @"C:\Windows\System32\WindowsSandbox.exe",
            editionId: "Professional");
        Assert.False(proDisabled.IsAvailable);
        Assert.Contains("Containers-DisposableClientVM", proDisabled.UnavailableReason, StringComparison.Ordinal);

        var proEnabled = WindowsSandboxAvailability.Evaluate(
            executableExists: true,
            executablePath: @"C:\Windows\System32\WindowsSandbox.exe",
            editionId: "Professional");
        Assert.True(proEnabled.IsAvailable);
        Assert.Null(proEnabled.UnavailableReason);
    }

    [Fact]
    public async Task VerificationService_StagesValidWsbAndPs51Script_ParsesReport_AndCleansTempWorkspace()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultDir = Path.Combine(_tempRoot, "vault");
        var builtInAdapters = Path.Combine(_tempRoot, "adapters");
        var userDir = Path.Combine(_tempRoot, "user");
        var appDataDir = Path.Combine(userDir, "AppData", "Roaming");
        var fakeExePath = Path.Combine(_tempRoot, "dummy-capsule.exe");
        Directory.CreateDirectory(builtInAdapters);
        Directory.CreateDirectory(Path.Combine(appDataDir, "DemoApp"));
        await File.WriteAllTextAsync(fakeExePath, "fake-capsule-binary", ct);

        await File.WriteAllTextAsync(
            Path.Combine(builtInAdapters, "demo-app.yaml"),
            """
            schemaVersion: 1
            id: demo-app
            name: Demo App
            category: dev
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths:
                    - "%APPDATA%/DemoApp"
            items:
              - id: settings
                type: json-subset
                path: "%APPDATA%/DemoApp/settings.json"
            """,
            ct);

        await File.WriteAllTextAsync(Path.Combine(appDataDir, "DemoApp", "settings.json"), "{\"theme\":\"dark\"}\n", ct);

        var paths = new VaultPaths(vaultDir);
        var repo = new VaultRepository(paths);
        var blobs = new BlobStore(paths);
        var loader = new AdapterLoader();
        var orchestrator = new CaptureOrchestrator(repo, blobs, new Dictionary<string, Core.Hooks.ICustomAdapterHook>());
        var source = new TempSource(userDir, appDataDir, Path.Combine(userDir, "AppData", "Local"));

        var captured = await orchestrator.CaptureAsync(
            new CaptureRequest
            {
                Source = source,
                Adapters = loader.LoadAll(builtInAdapters),
                Kind = SnapshotKind.Manual,
                Label = "sbx-src"
            },
            ct);

        string? observedRootDir = null;
        string? observedWsbXml = null;
        string? observedScript = null;
        var parserExitCode = -1;

        var fakeRunner = new DelegateSandboxRunner(async (layout, _, token) =>
        {
            observedRootDir = layout.RootDir;
            Assert.True(File.Exists(Path.Combine(layout.RoInputDir, "capsule.exe")));
            Assert.True(File.Exists(Path.Combine(layout.RoInputDir, "verification.capsule")));
            Assert.True(File.Exists(Path.Combine(layout.RoInputDir, "capsule.manifest.json")));
            Assert.True(File.Exists(Path.Combine(layout.RoInputDir, "adapters", "demo-app.yaml")));

            observedWsbXml = await File.ReadAllTextAsync(layout.WsbFilePath, token);
            observedScript = await File.ReadAllTextAsync(layout.VerifyScriptPath, token);

            // Parse rendered verify.ps1 using the real Windows PowerShell 5.1 AST parser.
            parserExitCode = await ParseWithWindowsPowerShell51Async(layout.VerifyScriptPath, token);

            await SandboxReportSerializer.WriteToFileAsync(
                layout.ReportJsonPath,
                new SandboxReport
                {
                    Passed = true,
                    AdaptersVerified = ["demo-app"],
                    AdaptersSkippedMsix = [],
                    Failures = [],
                    UndoVerified = true,
                    DurationMs = 1234,
                    ExitCode = 0,
                    LogExcerpt = "ok"
                },
                token);

            return new SandboxProcessResult { ExitCode = 0, TimedOut = false, Elapsed = TimeSpan.FromMilliseconds(200) };
        });

        var service = new WindowsSandboxVerificationService(
            repo,
            blobs,
            new CapsuleArchiveService(),
            new WindowsDpapiBlobProtector(),
            builtInAdapters,
            paths.CustomAdaptersDir,
            fakeRunner,
            fakeExePath);

        var result = await service.VerifyAsync(
            new SandboxRunOptions
            {
                SnapshotOrCapsulePath = captured.Snapshot.SnapshotId,
                InstallWinget = false
            },
            ct: ct);

        Assert.True(result.Report.Passed);
        Assert.Equal(["demo-app"], result.Report.AdaptersVerified);
        Assert.True(result.Report.UndoVerified);
        Assert.Equal(0, parserExitCode);

        Assert.NotNull(observedWsbXml);
        var doc = XDocument.Parse(observedWsbXml);
        Assert.Equal("Disable", doc.Root!.Element("Networking")?.Value);
        Assert.NotNull(observedScript);
        Assert.Contains("Invoke-NativeCommand", observedScript, StringComparison.Ordinal);

        // Temp staging directory is deleted immediately after run.
        Assert.NotNull(observedRootDir);
        Assert.False(Directory.Exists(observedRootDir));
    }

    [Fact]
    public async Task VerificationService_BlocksPrivateKeyArchiveWithoutOptIn_AndAllowsEncryptedWithEphemeralKeyfileCleanup()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultDir = Path.Combine(_tempRoot, "priv-vault");
        var keyArchivePath = Path.Combine(_tempRoot, "private.capsule");
        var keyfilePath = Path.Combine(_tempRoot, "user-export.key");
        await File.WriteAllBytesAsync(keyfilePath, RandomNumberGenerator.GetBytes(32), ct);

        var paths = new VaultPaths(vaultDir);
        var repo = new VaultRepository(paths);
        var blobs = new BlobStore(paths);
        var protector = new WindowsDpapiBlobProtector();
        await repo.InitializeAsync(ct);

        var rawSecretBytes = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"u8.ToArray();
        var rawSha = Convert.ToHexStringLower(SHA256.HashData(rawSecretBytes));
        var protectedBlob = await blobs.PutProtectedAsync(rawSecretBytes, protector, existingIsProtected: false, ct);

        var snapId = "snap-priv-1";
        var machine = new MachineRecord { MachineId = "m1", Hostname = "PC", WindowsVersion = "10.0.26300", Username = "U" };
        await repo.UpsertMachineAsync(machine, ct);
        await repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = snapId,
                MachineId = machine.MachineId,
                Kind = SnapshotKind.Manual,
                Label = "priv",
                CreatedUtc = DateTimeOffset.UtcNow,
                TotalRawBytes = rawSecretBytes.Length,
                TotalStoredBytes = protectedBlob.CompressedSizeBytes
            },
            [
                new SnapshotAdapterRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "system-ssh-safe",
                    AdapterVersion = "1.0.0",
                    Channel = "system",
                    Status = AdapterCaptureStatus.Captured
                }
            ],
            [new SnapshotEntryRecord { SnapshotId = snapId, AdapterId = "system-ssh-safe", ItemId = "keys", LogicalPath = "{{USERPROFILE}}/.ssh/id_ed25519", EntryKind = EntryKind.File, RawSha256 = rawSha, NormalizedSha256 = rawSha, RawSizeBytes = rawSecretBytes.Length }],
            [],
            [protectedBlob],
            ct);

        var bundle = (await repo.GetSnapshotAsync(snapId, ct))!;
        var archiveService = new CapsuleArchiveService();
        using var exportCreds = ArchiveCredentials.FromKeyfilePath(keyfilePath);
        await archiveService.ExportAsync(
            bundle,
            repo,
            blobs,
            keyArchivePath,
            new CapsuleExportOptions
            {
                Encryption = new ArchiveEncryptionOptions { Credentials = exportCreds },
                IncludePrivateKeys = true,
                BlobProtector = protector
            },
            ct);

        var fakeExe = Path.Combine(_tempRoot, "capsule.exe");
        await File.WriteAllTextAsync(fakeExe, "bin", ct);

        string? observedKeyfilePath = null;
        var runner = new DelegateSandboxRunner(async (layout, _, token) =>
        {
            var keyFiles = Directory.GetFiles(layout.RoInputDir, "*.key");
            observedKeyfilePath = Assert.Single(keyFiles);
            await SandboxReportSerializer.WriteToFileAsync(
                layout.ReportJsonPath,
                new SandboxReport { Passed = true, UndoVerified = true, DurationMs = 50, ExitCode = 0 },
                token);
            return new SandboxProcessResult { ExitCode = 0, Elapsed = TimeSpan.FromMilliseconds(50) };
        });

        var service = new WindowsSandboxVerificationService(
            repo,
            blobs,
            archiveService,
            protector,
            Path.Combine(_tempRoot, "adapters"),
            paths.CustomAdaptersDir,
            runner,
            fakeExe);

        using var verifyCreds = ArchiveCredentials.FromKeyfilePath(keyfilePath);

        // Without --allow-sandbox-secrets -> fail closed
        await Assert.ThrowsAsync<SandboxSecretPolicyException>(() =>
            service.VerifyAsync(
                new SandboxRunOptions
                {
                    SnapshotOrCapsulePath = keyArchivePath,
                    KeyFilePath = keyfilePath,
                    AllowSandboxSecrets = false
                },
                verifyCreds,
                ct));

        // With --allow-sandbox-secrets -> mounts ephemeral keyfile and removes it after run
        var allowed = await service.VerifyAsync(
            new SandboxRunOptions
            {
                SnapshotOrCapsulePath = keyArchivePath,
                KeyFilePath = keyfilePath,
                AllowSandboxSecrets = true
            },
            verifyCreds,
            ct);

        Assert.True(allowed.Report.Passed);
        Assert.NotNull(observedKeyfilePath);
        Assert.False(File.Exists(observedKeyfilePath));
    }

    [Fact]
    public async Task WindowsSandboxProcessRunner_ContinuesPollingAfterMsixStubExit0_WhenCompanionSessionIsActive()
    {
        var ct = TestContext.Current.CancellationToken;
        var root = Path.Combine(_tempRoot, "msix-stub-handoff");
        var layout = SandboxWorkspaceLayout.CreateUnder(root);
        Directory.CreateDirectory(layout.RoInputDir);
        Directory.CreateDirectory(layout.RwOutputDir);
        await File.WriteAllTextAsync(layout.WsbFilePath, "<Configuration />", ct);

        var polls = 0;
        var cleanupCalled = false;
        var runner = new WindowsSandboxProcessRunner(
            pollInterval: TimeSpan.FromMilliseconds(25),
            availabilityCheck: () => new SandboxAvailabilityStatus(
                true,
                Path.Combine(Environment.SystemDirectory, "attrib.exe"),
                "Professional",
                null),
            isCompanionSessionActive: () =>
            {
                polls++;
                if (polls == 3)
                {
                    File.WriteAllText(layout.ReportJsonPath, "{\"passed\":true,\"undoVerified\":true}");
                }

                return polls < 4;
            },
            cleanupCompanionProcesses: () => cleanupCalled = true);

        var result = await runner.RunAsync(layout, TimeSpan.FromSeconds(10), ct);

        Assert.False(result.TimedOut);
        Assert.Equal(0, result.ExitCode);
        Assert.True(polls >= 3);
        Assert.True(cleanupCalled);
    }

    private static async Task<int> ParseWithWindowsPowerShell51Async(string scriptPath, CancellationToken ct)
    {
        var escaped = scriptPath.Replace("'", "''", StringComparison.Ordinal);
        var cmd = $"$e = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$null, [ref]$e); if ($e -and $e.Count -gt 0) {{ $e | ForEach-Object {{ Write-Error $_.ToString() }}; exit 1 }}; exit 0";
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -NonInteractive -Command \"{cmd}\"",
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false
        })!;

        await proc.WaitForExitAsync(ct);
        return proc.ExitCode;
    }

    private sealed class DelegateSandboxRunner(
        Func<SandboxWorkspaceLayout, TimeSpan, CancellationToken, Task<SandboxProcessResult>> callback) : ISandboxProcessRunner
    {
        public Task<SandboxProcessResult> RunAsync(SandboxWorkspaceLayout layout, TimeSpan timeout, CancellationToken ct = default) =>
            callback(layout, timeout, ct);
    }

    private sealed class TempSource(string userDir, string appData, string localAppData) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "sbx-test", Hostname = "SBX", WindowsVersion = "10.0.26300", Username = "Tester" };
        public IReadOnlyList<string> DiscoverUsers() => ["Tester"];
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
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [new InstalledChannelInfo("win32", Path.Combine(appData, "DemoApp"), null)];
    }
}

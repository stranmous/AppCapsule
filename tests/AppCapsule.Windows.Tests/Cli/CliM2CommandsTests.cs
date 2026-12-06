using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppCapsule.Cli;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Windows.Tests.Rescue;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Cli;

public sealed class CliM2CommandsTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_CliM2Tests_{Guid.NewGuid():N}");

    public CliM2CommandsTests()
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
    public async Task Export_Unencrypted_PasswordStdin_Keyfile_And_GitDir_WorksCleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateHarness("export-formats");

        harness.WriteAdapterYaml(
            "demo-app.yaml",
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
            """);

        var appDir = Path.Combine(harness.AppDataDir, "DemoApp");
        Directory.CreateDirectory(appDir);
        await File.WriteAllTextAsync(Path.Combine(appDir, "settings.json"), "{ \"z\": 1, \"a\": 2 }\n", ct);

        var cap = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "export-src"], ct);
        Assert.Equal(ExitCodes.Success, cap.ExitCode);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var snapId = (await repo.ListSnapshotsAsync(ct: ct))[0].SnapshotId;

        var plainCapsule = Path.Combine(_tempRoot, "plain.capsule");
        var plainExport = await harness.InvokeAsync(
            ["export", snapId, "--vault", harness.VaultDir, "--format", "capsule", "--out", plainCapsule],
            ct);
        Assert.Equal(ExitCodes.Success, plainExport.ExitCode);
        Assert.True(File.Exists(plainCapsule));

        var passCapsule = Path.Combine(_tempRoot, "pass.capsule");
        var passExport = await harness.InvokeAsync(
            ["export", snapId, "--vault", harness.VaultDir, "--format", "capsule", "--out", passCapsule, "--encrypt", "--password-stdin"],
            ct,
            stdInText: "MyStrongTestPass!\n");
        Assert.Equal(ExitCodes.Success, passExport.ExitCode);
        Assert.True(ArchiveEnvelopeCrypto.HasAppCap01Magic((await File.ReadAllBytesAsync(passCapsule, ct)).AsSpan(0, 8)));

        var keyfilePath = Path.Combine(_tempRoot, "export.key");
        await File.WriteAllBytesAsync(keyfilePath, RandomNumberGenerator.GetBytes(32), ct);
        var keyCapsule = Path.Combine(_tempRoot, "key.capsule");
        var keyExport = await harness.InvokeAsync(
            ["export", snapId, "--vault", harness.VaultDir, "--format", "capsule", "--out", keyCapsule, "--encrypt", "--keyfile", keyfilePath],
            ct);
        Assert.Equal(ExitCodes.Success, keyExport.ExitCode);

        var gitDir = Path.Combine(_tempRoot, "git-export");
        var gitExport = await harness.InvokeAsync(
            ["export", snapId, "--vault", harness.VaultDir, "--format", "git-dir", "--out", gitDir],
            ct);
        Assert.Equal(ExitCodes.Success, gitExport.ExitCode);
        Assert.True(File.Exists(Path.Combine(gitDir, "README.md")));
        Assert.True(File.Exists(Path.Combine(gitDir, ".gitignore")));

        // Spec §8.3: --password flag must not exist / must fail parsing
        var forbiddenFlag = await harness.InvokeAsync(
            ["export", snapId, "--vault", harness.VaultDir, "--out", passCapsule, "--password", "leak"],
            ct);
        Assert.NotEqual(ExitCodes.Success, forbiddenFlag.ExitCode);
    }

    [Fact]
    public async Task CaptureWithPrivateKeys_RejectsUnencryptedExport_AndRestoresFromEncryptedCapsuleFile()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateHarness("ssh-private-keys");

        harness.WriteAdapterYaml(
            "system-ssh-safe.yaml",
            """
            schemaVersion: 1
            id: system-ssh-safe
            name: SSH Config & Public Fingerprints
            category: system
            supportLevel: verified
            items:
              - id: ssh-safe
                type: custom-hook
                hookId: ssh-fingerprint
            """);

        var sshDir = Path.Combine(harness.UserProfileDir, ".ssh");
        Directory.CreateDirectory(sshDir);
        const string keyContent = "-----BEGIN OPENSSH PRIVATE KEY-----\ncli-m2-key\n-----END OPENSSH PRIVATE KEY-----\n";
        await File.WriteAllTextAsync(Path.Combine(sshDir, "id_ed25519"), keyContent, ct);
        await File.WriteAllTextAsync(Path.Combine(sshDir, "id_ed25519.pub"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock cli@test\n", ct);

        var capture = await harness.InvokeAsync(
            ["capture", "--vault", harness.VaultDir, "--include-private-keys"],
            ct);
        Assert.Equal(ExitCodes.Success, capture.ExitCode);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var snapId = (await repo.ListSnapshotsAsync(ct: ct))[0].SnapshotId;

        var badCapsule = Path.Combine(_tempRoot, "unencrypted-bad.capsule");
        var unencExport = await harness.InvokeAsync(
            ["export", snapId, "--vault", harness.VaultDir, "--out", badCapsule],
            ct);
        Assert.Equal(ExitCodes.ValidationFailed, unencExport.ExitCode);
        Assert.False(File.Exists(badCapsule));

        var encCapsule = Path.Combine(_tempRoot, "encrypted-ssh.capsule");
        var encExport = await harness.InvokeAsync(
            ["export", snapId, "--vault", harness.VaultDir, "--out", encCapsule, "--encrypt", "--password-stdin", "--include-private-keys"],
            ct,
            stdInText: "SshVaultSecret!\n");
        Assert.Equal(ExitCodes.Success, encExport.ExitCode);

        // Restore encrypted .capsule directly into a brand new target harness + fresh vault
        var targetHarness = CreateHarness("ssh-private-keys-target");
        targetHarness.WriteAdapterYaml(
            "system-ssh-safe.yaml",
            """
            schemaVersion: 1
            id: system-ssh-safe
            name: SSH Config & Public Fingerprints
            category: system
            supportLevel: verified
            items:
              - id: ssh-safe
                type: custom-hook
                hookId: ssh-fingerprint
            """);

        var dryRun = await targetHarness.InvokeAsync(
            ["restore", encCapsule, "--vault", targetHarness.VaultDir, "--dry-run", "--password-stdin"],
            ct,
            stdInText: "SshVaultSecret!\n");
        Assert.Equal(ExitCodes.Success, dryRun.ExitCode);

        var apply = await targetHarness.InvokeAsync(
            ["restore", encCapsule, "--vault", targetHarness.VaultDir, "--yes", "--password-stdin"],
            ct,
            stdInText: "SshVaultSecret!\n");
        Assert.Equal(ExitCodes.Success, apply.ExitCode);

        var restoredKeyPath = Path.Combine(targetHarness.UserProfileDir, ".ssh", "id_ed25519");
        Assert.True(File.Exists(restoredKeyPath));
        Assert.Equal(keyContent, await File.ReadAllTextAsync(restoredKeyPath, ct));
    }

    [Fact]
    public async Task Gc_DryRun_And_Live_PrunesUnpinnedSnapshotsAndReclaimsBlobs()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateHarness("gc-cli");

        harness.WriteAdapterYaml(
            "notes.yaml",
            """
            schemaVersion: 1
            id: notes
            name: Notes
            category: utility
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths:
                    - "%APPDATA%/Notes"
            items:
              - id: data
                type: file-glob
                path: "%APPDATA%/Notes"
                include: ["note.txt"]
            """);

        var notesDir = Path.Combine(harness.AppDataDir, "Notes");
        Directory.CreateDirectory(notesDir);

        await File.WriteAllTextAsync(Path.Combine(notesDir, "note.txt"), "payload-1", ct);
        Assert.Equal(ExitCodes.Success, (await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "old-unpinned"], ct)).ExitCode);

        await Task.Delay(25, ct);
        await File.WriteAllTextAsync(Path.Combine(notesDir, "note.txt"), "payload-2", ct);
        Assert.Equal(ExitCodes.Success, (await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "mid-pinned", "--pin"], ct)).ExitCode);

        await Task.Delay(25, ct);
        await File.WriteAllTextAsync(Path.Combine(notesDir, "note.txt"), "payload-3", ct);
        Assert.Equal(ExitCodes.Success, (await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "latest"], ct)).ExitCode);

        var dry = await harness.InvokeAsync(["gc", "--vault", harness.VaultDir, "--keep-last", "1", "--dry-run"], ct);
        Assert.Equal(ExitCodes.Success, dry.ExitCode);
        var plainDryOut = System.Text.RegularExpressions.Regex.Replace(dry.StdOut, @"\x1B\[[0-9;]*m", string.Empty);
        Assert.Contains("Pruned snapshots: 1", plainDryOut, StringComparison.Ordinal);

        var live = await harness.InvokeAsync(["gc", "--vault", harness.VaultDir, "--keep-last", "1"], ct);
        Assert.Equal(ExitCodes.Success, live.ExitCode);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var remaining = await repo.ListSnapshotsAsync(ct: ct);
        Assert.Equal(2, remaining.Count);
        Assert.Contains(remaining, static s => s.Label == "mid-pinned" && s.Pinned);
        Assert.Contains(remaining, static s => s.Label == "latest");
    }

    [Fact]
    public async Task Rescue_SyntheticOfflineDriveWithRealRegfHives_GeneratesReportsAndEncryptedCapsule()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateHarness("rescue-cli");

        // Stage realistic adapters matching built-in schemas inside isolated harness
        harness.WriteAdapterYaml(
            "obs-studio.yaml",
            """
            schemaVersion: 1
            id: obs-studio
            name: OBS Studio
            category: creator
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths:
                    - "%APPDATA%/obs-studio"
            items:
              - id: scenes
                type: file-glob
                path: "%APPDATA%/obs-studio/basic/scenes"
                include: ["*.json"]
                rewritePaths: true
            """);

        harness.WriteAdapterYaml(
            "7zip.yaml",
            """
            schemaVersion: 1
            id: 7zip
            name: 7-Zip
            category: utility
            supportLevel: verified
            channels:
              portable:
                detect:
                  registryKey: "HKCU\\Software\\7-Zip"
            items:
              - id: prefs
                type: registry-subtree
                registryKey: "HKCU\\Software\\7-Zip"
            """);

        harness.WriteAdapterYaml(
            "rescue-wifi-profiles.yaml",
            """
            schemaVersion: 1
            id: rescue-wifi-profiles
            name: Offline Wi-Fi Profiles
            category: rescue
            supportLevel: rescue_only
            items:
              - id: wifi-profiles
                type: custom-hook
                hookId: wifi-profiles-offline
                path: "%PROGRAMDATA%/Microsoft/Wlansvc/Profiles/Interfaces"
            postRestoreNotes:
              - "Re-enter Wi-Fi passwords manually."
            """);

        var offlineDrive = Path.Combine(_tempRoot, "dead-drive");
        var oldUserDir = Path.Combine(offlineDrive, "Users", "OldUser");
        var obsScenesDir = Path.Combine(oldUserDir, "AppData", "Roaming", "obs-studio", "basic", "scenes");
        var wlanDir = Path.Combine(offlineDrive, "ProgramData", "Microsoft", "Wlansvc", "Profiles", "Interfaces", "{IFACE}");
        Directory.CreateDirectory(obsScenesDir);
        Directory.CreateDirectory(wlanDir);

        await File.WriteAllTextAsync(
            Path.Combine(obsScenesDir, "main.json"),
            """{"sources":[{"settings":{"file":"E:\\Assets\\overlay.png"}},{"settings":{"file":"C:\\Users\\OldUser\\notes.txt"}}]}""",
            ct);

        await File.WriteAllTextAsync(
            Path.Combine(wlanDir, "StudioWifi.xml"),
            "<WLANProfile><name>StudioWifi</name><protected>true</protected></WLANProfile>",
            ct);

        TestOffRegHiveBuilder.BuildHive(Path.Combine(oldUserDir, "NTUSER.DAT"), hive =>
        {
            hive.SetString(@"Software\7-Zip", "Lang", "en");
            hive.SetDword(@"Software\7-Zip\Options", "ShowGrid", 1U);
        });

        TestOffRegHiveBuilder.BuildHive(Path.Combine(offlineDrive, "Windows", "System32", "config", "SYSTEM"), hive =>
        {
            hive.SetString(@"ControlSet001\Control\ComputerName\ComputerName", "ComputerName", "DEAD-BOX");
        });

        TestOffRegHiveBuilder.BuildHive(Path.Combine(offlineDrive, "Windows", "System32", "config", "SOFTWARE"), hive =>
        {
            hive.SetString(@"Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "26100");
        });

        var reportDir = Path.Combine(_tempRoot, "rescue-report-out");
        var outCapsule = Path.Combine(_tempRoot, "rescued.capsule");
        var keyfilePath = Path.Combine(_tempRoot, "rescue.key");
        await File.WriteAllBytesAsync(keyfilePath, RandomNumberGenerator.GetBytes(32), ct);

        var res = await harness.InvokeAsync(
            [
                "rescue", offlineDrive,
                "--vault", harness.VaultDir,
                "--original-system-drive", "C:",
                "--report", reportDir,
                "--out", outCapsule,
                "--encrypt",
                "--keyfile", keyfilePath
            ],
            ct);

        Assert.Equal(ExitCodes.Success, res.ExitCode);
        Assert.True(File.Exists(Path.Combine(reportDir, "rescue-report.html")));
        Assert.True(File.Exists(Path.Combine(reportDir, "rescue-report.json")));
        Assert.True(File.Exists(outCapsule));
        Assert.True(ArchiveEnvelopeCrypto.HasAppCap01Magic((await File.ReadAllBytesAsync(outCapsule, ct)).AsSpan(0, 8)));

        var jsonReport = await File.ReadAllTextAsync(Path.Combine(reportDir, "rescue-report.json"), ct);
        using var parsed = JsonDocument.Parse(jsonReport);
        Assert.Equal("DEAD-BOX", parsed.RootElement.GetProperty("hostname").GetString());
        Assert.Equal("OldUser", parsed.RootElement.GetProperty("username").GetString());
        var foreignVolumes = parsed.RootElement.GetProperty("unresolvedForeignVolumes").EnumerateArray().Select(static x => x.GetString()).ToList();
        Assert.Contains("{{FOREIGN_VOLUME:E}}", foreignVolumes);

        var htmlReport = await File.ReadAllTextAsync(Path.Combine(reportDir, "rescue-report.html"), ct);
        Assert.Contains("7zip", htmlReport, StringComparison.Ordinal);
        Assert.Contains("obs-studio", htmlReport, StringComparison.Ordinal);
        Assert.Contains("rescue-wifi-profiles", htmlReport, StringComparison.Ordinal);
    }

    private Harness CreateHarness(string name)
    {
        var baseDir = Path.Combine(_tempRoot, name);
        var vaultDir = Path.Combine(baseDir, "vault");
        var adaptersDir = Path.Combine(baseDir, "adapters");
        var userProfileDir = Path.Combine(baseDir, "user");
        var appDataDir = Path.Combine(userProfileDir, "AppData", "Roaming");
        var localAppDataDir = Path.Combine(userProfileDir, "AppData", "Local");

        Directory.CreateDirectory(adaptersDir);
        Directory.CreateDirectory(appDataDir);
        Directory.CreateDirectory(localAppDataDir);

        return new Harness(vaultDir, adaptersDir, userProfileDir, appDataDir, localAppDataDir);
    }

    private sealed class Harness(
        string vaultDir,
        string adaptersDir,
        string userProfileDir,
        string appDataDir,
        string localAppDataDir)
    {
        public string VaultDir { get; } = vaultDir;
        public string AdaptersDir { get; } = adaptersDir;
        public string UserProfileDir { get; } = userProfileDir;
        public string AppDataDir { get; } = appDataDir;
        public string LocalAppDataDir { get; } = localAppDataDir;

        public void WriteAdapterYaml(string fileName, string yaml) =>
            File.WriteAllText(Path.Combine(AdaptersDir, fileName), yaml, Encoding.UTF8);

        public async Task<(int ExitCode, string StdOut, string StdErr)> InvokeAsync(
            string[] args,
            CancellationToken ct,
            string? stdInText = null)
        {
            using var stdOut = new StringWriter();
            using var stdErr = new StringWriter();
            using var stdIn = stdInText is null ? new StringReader(string.Empty) : new StringReader(stdInText);

            var source = new LiveHarnessSource(UserProfileDir, AppDataDir, LocalAppDataDir);
            var target = new LiveHarnessTarget();

            var rootCommand = Program.BuildRootCommand((v, u) => new CompositionRoot(
                vaultRoot: v,
                targetUser: u,
                builtInAdaptersDir: AdaptersDir,
                captureSource: source,
                restoreTarget: target,
                stdOut: stdOut,
                stdErr: stdErr,
                stdIn: stdIn));

            var exitCode = await rootCommand.Parse(args).InvokeAsync(
                new System.CommandLine.InvocationConfiguration { Output = stdOut, Error = stdErr },
                ct);

            return (exitCode, stdOut.ToString(), stdErr.ToString());
        }
    }

    private sealed class LiveHarnessSource(string userDir, string appData, string localAppData) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;

        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = "m2-cli-test-machine",
            Hostname = "M2-TEST-PC",
            WindowsVersion = "10.0.26300.9974",
            Username = "M2Tester"
        };

        public IReadOnlyList<string> DiscoverUsers() => ["M2Tester"];

        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
        {
            KnownFolderToken.UserProfile => userDir,
            KnownFolderToken.AppData => appData,
            KnownFolderToken.LocalAppData => localAppData,
            KnownFolderToken.ProgramData => Path.Combine(userDir, "ProgramData"),
            _ => null
        };

        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => File.Exists(path);
        public Stream OpenRead(string path) => File.OpenRead(path);

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) =>
            Directory.Exists(root)
                ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
                : [];

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => File.ReadAllBytes(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));

        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest)
        {
            foreach (var (channelName, definition) in manifest.Channels)
            {
                if (definition.Detect is null)
                {
                    continue;
                }

                foreach (var template in definition.Detect.Paths)
                {
                    var expanded = template
                        .Replace("%APPDATA%", appData, StringComparison.OrdinalIgnoreCase)
                        .Replace("%LOCALAPPDATA%", localAppData, StringComparison.OrdinalIgnoreCase)
                        .Replace("%USERPROFILE%", userDir, StringComparison.OrdinalIgnoreCase)
                        .Replace('/', '\\');

                    if (Directory.Exists(expanded) || File.Exists(expanded))
                    {
                        return [new InstalledChannelInfo(channelName, expanded, null)];
                    }
                }
            }

            return [];
        }
    }

    private sealed class LiveHarnessTarget : IRestoreTarget
    {
        public bool IsCurrentProcessElevated() => false;
        public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths) => [];
        public Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct) => Task.FromResult(true);

        public async Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
            await File.WriteAllBytesAsync(targetPath, bytes, ct);
        }

        public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct)
        {
            if (File.Exists(targetPath))
            {
                File.Delete(targetPath);
            }

            return Task.CompletedTask;
        }

        public Task ApplyRegistryTreeAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree, RestoreMode mode, CancellationToken ct) =>
            Task.CompletedTask;

        public Task RestoreRegistryFromSnapshotAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot? previousTree, CancellationToken ct) =>
            Task.CompletedTask;

        public Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct) =>
            Task.CompletedTask;
    }
}

using System.Text;
using System.Text.Json;
using AppCapsule.Cli;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Cli;

public sealed class CliCommandTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_CliTests_{Guid.NewGuid():N}");

    public CliCommandTests()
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
    public async Task Scan_And_CaptureWithPin_And_Snapshots_ExitZero_AndPrintDeduplicationSummary()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("scan-capture-snapshots");

        harness.WriteAdapterYaml(
            "demo-editor.yaml",
            """
            schemaVersion: 1
            id: demo-editor
            name: Demo Editor
            version: "2.4.0"
            category: dev
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths:
                    - "%APPDATA%/DemoEditor"
            items:
              - id: settings
                type: json-subset
                path: "%APPDATA%/DemoEditor/settings.json"
                includeKeys:
                  - theme
                  - fontSize
                  - padding
              - id: notes
                type: file-glob
                path: "%APPDATA%/DemoEditor/notes.txt"
            postRestoreNotes:
              - Restart Demo Editor after restore.
            """);

        harness.WriteAdapterYaml(
            "missing-app.yaml",
            """
            schemaVersion: 1
            id: missing-app
            name: Missing App
            category: utility
            supportLevel: verified
            channels:
              win32:
                detect:
                  paths:
                    - "%APPDATA%/MissingApp"
            items:
              - id: prefs
                type: file-glob
                path: "%APPDATA%/MissingApp/prefs.ini"
            """);

        var appDir = Path.Combine(harness.AppDataDir, "DemoEditor");
        Directory.CreateDirectory(appDir);
        await File.WriteAllTextAsync(
            Path.Combine(appDir, "settings.json"),
            """
            {
              "theme": "one-dark",
              "fontSize": 15,
              "padding": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
            """,
            ct);
        await File.WriteAllTextAsync(
            Path.Combine(appDir, "notes.txt"),
            string.Join('\n', Enumerable.Repeat("reproducible-config-line-for-compression", 25)),
            ct);

        harness.Source.AddInstalledChannel("demo-editor", new InstalledChannelInfo("win32", appDir, "2.4.0"));

        // 1. scan
        var scanRun = await harness.InvokeAsync(["scan", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, scanRun.ExitCode);
        Assert.Contains("demo-editor", scanRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("missing-app", scanRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Detected", scanRun.StdOut, StringComparison.OrdinalIgnoreCase);

        // 2. capture --pin --label
        var captureRun1 = await harness.InvokeAsync(
            ["capture", "--vault", harness.VaultDir, "--label", "initial-pin", "--pin"],
            ct);
        Assert.Equal(ExitCodes.Success, captureRun1.ExitCode);
        Assert.Contains("initial-pin", captureRun1.StdOut, StringComparison.Ordinal);
        Assert.Contains("Pinned", captureRun1.StdOut, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Raw", captureRun1.StdOut, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Stored", captureRun1.StdOut, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Restart Demo Editor after restore.", captureRun1.StdOut, StringComparison.Ordinal);

        // 3. second capture (identical content deduplicates blobs cleanly)
        var captureRun2 = await harness.InvokeAsync(
            ["capture", "--vault", harness.VaultDir, "--label", "second-copy", "--apps", "demo-editor"],
            ct);
        Assert.Equal(ExitCodes.Success, captureRun2.ExitCode);

        // 4. snapshots
        var snapshotsRun = await harness.InvokeAsync(["snapshots", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, snapshotsRun.ExitCode);
        Assert.Contains("initial-pin", snapshotsRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("second-copy", snapshotsRun.StdOut, StringComparison.Ordinal);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var snaps = await repo.ListSnapshotsAsync(ct: ct);
        Assert.Equal(2, snaps.Count);
        Assert.Contains(snaps, s => s.Label == "initial-pin" && s.Pinned);
        Assert.Contains(snaps, s => s.Label == "second-copy" && !s.Pinned);
        Assert.True(snaps[0].TotalStoredBytes < snaps[0].TotalRawBytes);
    }

    [Fact]
    public async Task Restore_NonElevatedTargetingElevatedItem_ExitsWithCode5()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("restore-elevation-gate");
        harness.RestoreTarget.IsElevated = false;

        harness.WriteAdapterYaml(
            "user-notes.yaml",
            """
            schemaVersion: 1
            id: user-notes
            name: User Notes
            category: utility
            supportLevel: verified
            items:
              - id: user-cfg
                type: file-glob
                path: "%APPDATA%/UserNotes/config.json"
            """);

        harness.WriteAdapterYaml(
            "system-elevated.yaml",
            """
            schemaVersion: 1
            id: system-elevated
            name: System Elevated
            category: system
            supportLevel: verified
            requiresElevation: true
            items:
              - id: hosts-cfg
                type: file-glob
                path: "%APPDATA%/SystemElevated/hosts.txt"
            """);

        var userCfgPath = Path.Combine(harness.AppDataDir, "UserNotes", "config.json");
        var elevatedCfgPath = Path.Combine(harness.AppDataDir, "SystemElevated", "hosts.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(userCfgPath)!);
        Directory.CreateDirectory(Path.GetDirectoryName(elevatedCfgPath)!);

        await File.WriteAllTextAsync(userCfgPath, "{\"mode\":\"captured\"}", ct);
        await File.WriteAllTextAsync(elevatedCfgPath, "127.0.0.1 app.local\n", ct);

        var capRun = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "elev-snap"], ct);
        Assert.Equal(ExitCodes.Success, capRun.ExitCode);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var snap = Assert.Single(await repo.ListSnapshotsAsync(ct: ct));

        // Mutate target files after capture to detect any unintended writes.
        await File.WriteAllTextAsync(userCfgPath, "{\"mode\":\"modified-before-restore\"}", ct);
        await File.WriteAllTextAsync(elevatedCfgPath, "127.0.0.1 modified.local\n", ct);

        // Non-elevated restore without --skip-elevated must fail fast with exit code 5 and zero mutations.
        var blockedRun = await harness.InvokeAsync(
            ["restore", snap.SnapshotId, "--vault", harness.VaultDir, "--yes"],
            ct);

        Assert.Equal(ExitCodes.ElevationRequired, blockedRun.ExitCode);
        Assert.Contains("system-elevated", blockedRun.StdErr, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(harness.RestoreTarget.WrittenFilePaths);
        Assert.Empty(harness.RestoreTarget.AppliedRegistryKeys);
        Assert.Null(await repo.GetLatestUndoSnapshotAsync(ct));
        Assert.Empty(await new TxJournal(new VaultPaths(harness.VaultDir)).ListAsync(ct));
        Assert.Equal("{\"mode\":\"modified-before-restore\"}", await File.ReadAllTextAsync(userCfgPath, ct));
        Assert.Equal("127.0.0.1 modified.local\n", await File.ReadAllTextAsync(elevatedCfgPath, ct));

        // Passing --skip-elevated --yes succeeds on user-scoped items and skips elevated items cleanly.
        var skipRun = await harness.InvokeAsync(
            ["restore", snap.SnapshotId, "--vault", harness.VaultDir, "--skip-elevated", "--yes"],
            ct);

        Assert.Equal(ExitCodes.Success, skipRun.ExitCode);
        Assert.Equal("{\"mode\":\"captured\"}", await File.ReadAllTextAsync(userCfgPath, ct));
        Assert.Equal("127.0.0.1 modified.local\n", await File.ReadAllTextAsync(elevatedCfgPath, ct));
        Assert.NotNull(await repo.GetLatestUndoSnapshotAsync(ct));
    }

    [Fact]
    public async Task Drift_JsonFlag_OutputsValidMachineReadableJson()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("drift-json");

        harness.WriteAdapterYaml(
            "demo-app.yaml",
            """
            schemaVersion: 1
            id: demo-app
            name: Demo App
            category: dev
            supportLevel: verified
            items:
              - id: config
                type: file-glob
                path: "%APPDATA%/DemoApp/config.json"
                excludeKeys:
                  - window.zoom
              - id: prefs
                type: file-glob
                path: "%APPDATA%/DemoApp/prefs.ini"
            """);

        var appDir = Path.Combine(harness.AppDataDir, "DemoApp");
        Directory.CreateDirectory(appDir);
        var configPath = Path.Combine(appDir, "config.json");
        var prefsPath = Path.Combine(appDir, "prefs.ini");

        await File.WriteAllTextAsync(
            configPath,
            """
            {
              "theme": "dark",
              "window.zoom": 1
            }
            """,
            ct);
        await File.WriteAllTextAsync(prefsPath, "[General]\nFontSize=12\n", ct);

        var capRun = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "baseline", "--pin"], ct);
        Assert.Equal(ExitCodes.Success, capRun.ExitCode);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var baseline = Assert.Single(await repo.ListSnapshotsAsync(ct: ct));

        // Noise-only change (excluded key + key reordering) must report zero drift.
        await File.WriteAllTextAsync(
            configPath,
            """
            {
              "window.zoom": 42,
              "theme": "dark"
            }
            """,
            ct);

        var cleanDriftRun = await harness.InvokeAsync(["drift", "--vault", harness.VaultDir, "--json"], ct);
        Assert.Equal(ExitCodes.Success, cleanDriftRun.ExitCode);
        Assert.DoesNotContain("\u001b[", cleanDriftRun.StdOut, StringComparison.Ordinal);

        using (var cleanDoc = JsonDocument.Parse(cleanDriftRun.StdOut))
        {
            Assert.False(cleanDoc.RootElement.GetProperty("hasDrift").GetBoolean());
            Assert.Equal(0, cleanDoc.RootElement.GetProperty("driftedCount").GetInt32());
            Assert.Equal(baseline.SnapshotId, cleanDoc.RootElement.GetProperty("baselineSnapshotId").GetString());
        }

        // Real modification + missing file must be detected cleanly without mutating vault snapshot count.
        await File.WriteAllTextAsync(
            configPath,
            """
            {
              "theme": "light",
              "window.zoom": 42
            }
            """,
            ct);
        File.Delete(prefsPath);

        var driftedRun = await harness.InvokeAsync(["drift", "--vault", harness.VaultDir, "--json"], ct);
        Assert.Equal(ExitCodes.Success, driftedRun.ExitCode);
        Assert.Empty(driftedRun.StdErr.Trim());
        Assert.DoesNotContain("\u001b[", driftedRun.StdOut, StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(driftedRun.StdOut);
        var rootEl = doc.RootElement;
        Assert.Equal(baseline.SnapshotId, rootEl.GetProperty("baselineSnapshotId").GetString());
        Assert.True(rootEl.GetProperty("hasDrift").GetBoolean());
        Assert.Equal(1, rootEl.GetProperty("modifiedCount").GetInt32());
        Assert.Equal(1, rootEl.GetProperty("missingOnTargetCount").GetInt32());
        Assert.Equal(2, rootEl.GetProperty("driftedCount").GetInt32());

        var entries = rootEl.GetProperty("entries").EnumerateArray().ToList();
        Assert.Contains(entries, e =>
            e.GetProperty("itemId").GetString() == "config" &&
            e.GetProperty("status").GetString() == "Modified");
        Assert.Contains(entries, e =>
            e.GetProperty("itemId").GetString() == "prefs" &&
            e.GetProperty("status").GetString() == "MissingOnTarget");

        // Vault snapshot count must remain unchanged (no hidden snapshot created).
        Assert.Single(await repo.ListSnapshotsAsync(ct: ct));
    }

    [Fact]
    public async Task Diff_SnapshotVsLive_And_SnapshotVsSnapshot_FiltersNoiseAndRendersChanges()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("diff-live-and-snap");

        harness.WriteAdapterYaml(
            "demo-diff.yaml",
            """
            schemaVersion: 1
            id: demo-diff
            name: Demo Diff
            category: dev
            supportLevel: verified
            items:
              - id: settings
                type: file-glob
                path: "%APPDATA%/DemoDiff/settings.json"
                excludeKeys:
                  - telemetry.lastPing
              - id: notes
                type: file-glob
                path: "%APPDATA%/DemoDiff/notes.txt"
            """);

        var appDir = Path.Combine(harness.AppDataDir, "DemoDiff");
        Directory.CreateDirectory(appDir);
        var settingsPath = Path.Combine(appDir, "settings.json");
        var notesPath = Path.Combine(appDir, "notes.txt");

        await File.WriteAllTextAsync(
            settingsPath,
            """
            {
              "theme": "dark",
              "telemetry": { "lastPing": "2026-01-01" }
            }
            """,
            ct);
        await File.WriteAllTextAsync(notesPath, "alpha\nbeta\n", ct);

        var cap1 = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "s1"], ct);
        Assert.Equal(ExitCodes.Success, cap1.ExitCode);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var snap1 = Assert.Single(await repo.ListSnapshotsAsync(ct: ct));

        // Noise-only live mutation
        await File.WriteAllTextAsync(
            settingsPath,
            """
            {
              "telemetry": { "lastPing": "2026-12-31" },
              "theme": "dark"
            }
            """,
            ct);

        var noDiffLive = await harness.InvokeAsync(["diff", snap1.SnapshotId, "live", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, noDiffLive.ExitCode);
        Assert.Contains("No semantic differences", noDiffLive.StdOut, StringComparison.OrdinalIgnoreCase);

        // Meaningful live mutations
        await File.WriteAllTextAsync(
            settingsPath,
            """
            {
              "theme": "nord",
              "telemetry": { "lastPing": "2026-12-31" }
            }
            """,
            ct);
        await File.WriteAllTextAsync(notesPath, "alpha\ngamma\n", ct);

        var diffLive = await harness.InvokeAsync(["diff", snap1.SnapshotId, "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, diffLive.ExitCode);
        Assert.Contains("theme", diffLive.StdOut, StringComparison.Ordinal);
        Assert.Contains("nord", diffLive.StdOut, StringComparison.Ordinal);
        Assert.Contains("-beta", diffLive.StdOut, StringComparison.Ordinal);
        Assert.Contains("+gamma", diffLive.StdOut, StringComparison.Ordinal);

        // Vault remains unmodified by live diff.
        Assert.Single(await repo.ListSnapshotsAsync(ct: ct));

        // Capture snap2 and verify diff <snap1> <snap2>
        var cap2 = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "s2"], ct);
        Assert.Equal(ExitCodes.Success, cap2.ExitCode);

        var allSnaps = await repo.ListSnapshotsAsync(ct: ct);
        Assert.Equal(2, allSnaps.Count);
        var snap2Id = allSnaps[0].SnapshotId;

        var diffSnaps = await harness.InvokeAsync(["diff", snap1.SnapshotId, snap2Id, "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, diffSnaps.ExitCode);
        Assert.Contains("theme", diffSnaps.StdOut, StringComparison.Ordinal);
        Assert.Contains("nord", diffSnaps.StdOut, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Restore_DryRun_And_Undo_WorkEndToEnd_AndMissingTxExitsWithCode2()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("dryrun-and-undo");

        harness.WriteAdapterYaml(
            "undo-app.yaml",
            """
            schemaVersion: 1
            id: undo-app
            name: Undo App
            category: utility
            supportLevel: verified
            items:
              - id: cfg
                type: file-glob
                path: "%APPDATA%/UndoApp/settings.json"
            """);

        var cfgPath = Path.Combine(harness.AppDataDir, "UndoApp", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);
        await File.WriteAllTextAsync(cfgPath, "{\"version\":1}", ct);

        var capRun = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--label", "v1"], ct);
        Assert.Equal(ExitCodes.Success, capRun.ExitCode);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        var snap = Assert.Single(await repo.ListSnapshotsAsync(ct: ct));

        await File.WriteAllTextAsync(cfgPath, "{\"version\":2}", ct);

        // 1. --dry-run must preview without mutating target file or creating undo snapshot.
        var dryRun = await harness.InvokeAsync(["restore", snap.SnapshotId, "--vault", harness.VaultDir, "--dry-run"], ct);
        Assert.Equal(ExitCodes.Success, dryRun.ExitCode);
        Assert.Contains("undo-app", dryRun.StdOut, StringComparison.Ordinal);
        Assert.Equal("{\"version\":2}", await File.ReadAllTextAsync(cfgPath, ct));
        Assert.Empty(harness.RestoreTarget.WrittenFilePaths);
        Assert.Null(await repo.GetLatestUndoSnapshotAsync(ct));

        // 2. Restore with --yes applies v1 and records pre_restore_undo of v2.
        var restoreRun = await harness.InvokeAsync(["restore", snap.SnapshotId, "--vault", harness.VaultDir, "--yes"], ct);
        Assert.Equal(ExitCodes.Success, restoreRun.ExitCode);
        Assert.Equal("{\"version\":1}", await File.ReadAllTextAsync(cfgPath, ct));
        Assert.NotNull(await repo.GetLatestUndoSnapshotAsync(ct));

        // 3. Undo reverts back to v2.
        var undoRun = await harness.InvokeAsync(["undo", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, undoRun.ExitCode);
        Assert.Equal("{\"version\":2}", await File.ReadAllTextAsync(cfgPath, ct));

        // 4. Subsequent undo with nothing left to rollback exits with ValidationFailed (2).
        var emptyUndoRun = await harness.InvokeAsync(["undo", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.ValidationFailed, emptyUndoRun.ExitCode);

        var missingTxUndo = await harness.InvokeAsync(["undo", "tx-does-not-exist", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.ValidationFailed, missingTxUndo.ExitCode);
    }

    [Fact]
    public async Task InvalidArguments_AndMissingEntities_ExitWithCode2()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("validation-errors");

        harness.WriteAdapterYaml(
            "valid-app.yaml",
            """
            schemaVersion: 1
            id: valid-app
            name: Valid App
            category: utility
            supportLevel: verified
            items:
              - id: cfg
                type: file-glob
                path: "%APPDATA%/ValidApp/cfg.json"
            """);

        var cfgPath = Path.Combine(harness.AppDataDir, "ValidApp", "cfg.json");
        Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);
        await File.WriteAllTextAsync(cfgPath, "{\"ok\":true}", ct);

        Assert.Equal(ExitCodes.ValidationFailed, (await harness.InvokeAsync(["scan", "--vault", harness.VaultDir, "--profile", "no-such-profile"], ct)).ExitCode);
        Assert.Equal(ExitCodes.ValidationFailed, (await harness.InvokeAsync(["snapshots", "--vault", harness.VaultDir, "--profile", "no-such-profile"], ct)).ExitCode);
        Assert.Equal(ExitCodes.ValidationFailed, (await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--apps", "unknown-app"], ct)).ExitCode);
        Assert.Equal(ExitCodes.ValidationFailed, (await harness.InvokeAsync(["capture", "--vault", harness.VaultDir, "--apps", "valid-app,,"], ct)).ExitCode);
        Assert.Equal(ExitCodes.ValidationFailed, (await harness.InvokeAsync(["diff", "missing-snap", "--vault", harness.VaultDir], ct)).ExitCode);

        var cap = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, cap.ExitCode);
        var snapId = Assert.Single(await new VaultRepository(new VaultPaths(harness.VaultDir)).ListSnapshotsAsync(ct: ct)).SnapshotId;

        var missingYes = await harness.InvokeAsync(["restore", snapId, "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.ValidationFailed, missingYes.ExitCode);
        Assert.Contains("--yes", missingYes.StdErr, StringComparison.Ordinal);

        var badVolumeMap = await harness.InvokeAsync(
            ["restore", snapId, "--vault", harness.VaultDir, "--map-volume", "INVALID_NO_EQUALS", "--dry-run"],
            ct);
        Assert.Equal(ExitCodes.ValidationFailed, badVolumeMap.ExitCode);
    }

    [Fact]
    public async Task CoreHelpers_EvaluateLiveAsync_And_GetProfileByNameAsync_WorkWithoutMutatingVault()
    {
        var ct = TestContext.Current.CancellationToken;
        var vaultDir = Path.Combine(_tempRoot, "core-helpers-vault");
        var paths = new VaultPaths(vaultDir);
        var repo = new VaultRepository(paths);
        var blobStore = new BlobStore(paths);
        var orchestrator = new CaptureOrchestrator(repo, blobStore);

        var appData = Path.Combine(_tempRoot, "core-appdata");
        var cfgPath = Path.Combine(appData, "LiveDemo", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);
        await File.WriteAllTextAsync(cfgPath, "{\"a\":1,\"noise\":99}", ct);

        var source = new CliTestCaptureSource(_tempRoot, appData, Path.Combine(_tempRoot, "core-localappdata"));
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "live-demo",
            Name = "Live Demo",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "settings",
                    Type = PrimitiveType.FileGlob,
                    Path = "%APPDATA%/LiveDemo/settings.json",
                    ExcludeKeys = ["noise"]
                }
            ]
        };

        // EvaluateLiveAsync must not create catalog.db or blobs directory.
        var preview = await orchestrator.EvaluateLiveAsync(
            new CaptureRequest { Source = source, Adapters = [manifest] },
            ct);

        Assert.False(File.Exists(paths.CatalogDbPath));
        Assert.False(Directory.Exists(paths.BlobsDir));
        var entry = Assert.Single(preview.Entries);
        Assert.Equal("live-demo", entry.AdapterId);
        Assert.Equal("settings", entry.ItemId);
        Assert.Equal(SemanticFormat.Json, entry.SemanticFormat);
        Assert.NotEmpty(entry.ContentBytes);
        Assert.Equal(64, entry.RawSha256.Length);
        Assert.Equal(64, entry.NormalizedSha256.Length);

        // VaultRepository.GetProfileByNameAsync
        await repo.InitializeAsync(ct);
        await Assert.ThrowsAnyAsync<ArgumentException>(() => repo.GetProfileByNameAsync("   ", ct));
        Assert.Null(await repo.GetProfileByNameAsync("dev", ct));

        var profile = new ProfileRecord
        {
            ProfileId = "prof-1",
            Name = "dev",
            Description = "Developer workstation"
        };
        await repo.UpsertProfileAsync(profile, ["live-demo"], ct);

        var loaded = await repo.GetProfileByNameAsync("dev", ct);
        Assert.NotNull(loaded);
        Assert.Equal("prof-1", loaded.ProfileId);
        Assert.Equal("dev", loaded.Name);
        Assert.Equal("Developer workstation", loaded.Description);
    }

    [Fact]
    public void CompositionRoot_DefaultBuiltInAdapters_LoadsAndValidatesAll22Adapters()
    {
        var vaultDir = Path.Combine(_tempRoot, "default-adapters-vault");
        using var stdOut = new StringWriter();
        using var stdErr = new StringWriter();
        var root = new CompositionRoot(
            vaultRoot: vaultDir,
            captureSource: new CliTestCaptureSource(_tempRoot, _tempRoot, _tempRoot),
            restoreTarget: new CliTestRestoreTarget(),
            stdOut: stdOut,
            stdErr: stdErr);

        var adapters = root.LoadAndValidateAdapters();
        Assert.Equal(22, adapters.Count);
    }

    [Fact]
    public async Task ProfileFiltering_ScanCaptureSnapshotsAndDrift_IsolateToProfileAdapters()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("profile-filtering");

        harness.WriteAdapterYaml(
            "alpha-app.yaml",
            """
            schemaVersion: 1
            id: alpha-app
            name: Alpha App
            category: dev
            supportLevel: verified
            items:
              - id: cfg
                type: file-glob
                path: "%APPDATA%/AlphaApp/cfg.json"
            """);

        harness.WriteAdapterYaml(
            "beta-app.yaml",
            """
            schemaVersion: 1
            id: beta-app
            name: Beta App
            category: utility
            supportLevel: verified
            items:
              - id: cfg
                type: file-glob
                path: "%APPDATA%/BetaApp/cfg.json"
            """);

        var alphaCfg = Path.Combine(harness.AppDataDir, "AlphaApp", "cfg.json");
        var betaCfg = Path.Combine(harness.AppDataDir, "BetaApp", "cfg.json");
        Directory.CreateDirectory(Path.GetDirectoryName(alphaCfg)!);
        Directory.CreateDirectory(Path.GetDirectoryName(betaCfg)!);
        await File.WriteAllTextAsync(alphaCfg, "{\"alpha\":1}", ct);
        await File.WriteAllTextAsync(betaCfg, "{\"beta\":1}", ct);

        var repo = new VaultRepository(new VaultPaths(harness.VaultDir));
        await repo.InitializeAsync(ct);
        await repo.UpsertProfileAsync(
            new ProfileRecord { ProfileId = "prof-dev", Name = "dev-only", Description = "Dev" },
            ["alpha-app"],
            ct);

        var scanRun = await harness.InvokeAsync(["scan", "--vault", harness.VaultDir, "--profile", "dev-only"], ct);
        Assert.Equal(ExitCodes.Success, scanRun.ExitCode);
        Assert.Contains("alpha-app", scanRun.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("beta-app", scanRun.StdOut, StringComparison.Ordinal);

        var capRun = await harness.InvokeAsync(
            ["capture", "--vault", harness.VaultDir, "--profile", "dev-only", "--label", "dev-snap"],
            ct);
        Assert.Equal(ExitCodes.Success, capRun.ExitCode);
        Assert.Contains("alpha-app", capRun.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("beta-app", capRun.StdOut, StringComparison.Ordinal);

        var snapsRun = await harness.InvokeAsync(["snapshots", "--vault", harness.VaultDir, "--profile", "dev-only"], ct);
        Assert.Equal(ExitCodes.Success, snapsRun.ExitCode);
        Assert.Contains("dev-snap", snapsRun.StdOut, StringComparison.Ordinal);

        // Mutating beta-app must NOT trigger drift on dev-only profile!
        await File.WriteAllTextAsync(betaCfg, "{\"beta\":999}", ct);
        var cleanDrift = await harness.InvokeAsync(
            ["drift", "--vault", harness.VaultDir, "--profile", "dev-only", "--json"],
            ct);
        Assert.Equal(ExitCodes.Success, cleanDrift.ExitCode);
        using (var doc = JsonDocument.Parse(cleanDrift.StdOut))
        {
            Assert.False(doc.RootElement.GetProperty("hasDrift").GetBoolean());
            Assert.Equal("dev-only", doc.RootElement.GetProperty("profileName").GetString());
        }
    }

    [Fact]
    public async Task Restore_BlockedByLocks_ExitsWithCode2_AndCloseAppsResolvesLock()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("restore-locks");

        harness.WriteAdapterYaml(
            "locked-app.yaml",
            """
            schemaVersion: 1
            id: locked-app
            name: Locked App
            category: utility
            supportLevel: verified
            items:
              - id: cfg
                type: file-glob
                path: "%APPDATA%/LockedApp/config.json"
            """);

        var cfgPath = Path.Combine(harness.AppDataDir, "LockedApp", "config.json");
        Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);
        await File.WriteAllTextAsync(cfgPath, "{\"v\":1}", ct);

        var cap = await harness.InvokeAsync(["capture", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.Success, cap.ExitCode);
        var snapId = Assert.Single(await new VaultRepository(new VaultPaths(harness.VaultDir)).ListSnapshotsAsync(ct: ct)).SnapshotId;

        await File.WriteAllTextAsync(cfgPath, "{\"v\":2}", ct);
        harness.RestoreTarget.ActiveLocks.Add(new RestoreTargetLockInfo(4242, "locked.exe", "Locked App", cfgPath));

        var blocked = await harness.InvokeAsync(["restore", snapId, "--vault", harness.VaultDir, "--yes"], ct);
        Assert.Equal(ExitCodes.ValidationFailed, blocked.ExitCode);
        Assert.Contains("4242", blocked.StdErr, StringComparison.Ordinal);
        Assert.Equal("{\"v\":2}", await File.ReadAllTextAsync(cfgPath, ct));

        // Simulate graceful close clearing the lock when --close-apps is passed.
        harness.RestoreTarget.OnTryGracefulClose = _ =>
        {
            harness.RestoreTarget.ActiveLocks.Clear();
            return true;
        };

        var unblocked = await harness.InvokeAsync(
            ["restore", snapId, "--vault", harness.VaultDir, "--close-apps", "--yes"],
            ct);
        Assert.Equal(ExitCodes.Success, unblocked.ExitCode);
        Assert.Equal("{\"v\":1}", await File.ReadAllTextAsync(cfgPath, ct));
    }

    [Fact]
    public async Task BuildRootCommand_DefaultFactory_HonorsAppCapsuleVaultEnvVar()
    {
        var ct = TestContext.Current.CancellationToken;
        var envVault = Path.Combine(_tempRoot, "env-vault-dir");
        var previous = Environment.GetEnvironmentVariable("APPCAPSULE_VAULT");
        try
        {
            Environment.SetEnvironmentVariable("APPCAPSULE_VAULT", envVault);
            using var stdOut = new StringWriter();
            using var stdErr = new StringWriter();

            var rootCmd = Program.BuildRootCommand();
            var exitCode = await rootCmd.Parse(["snapshots"]).InvokeAsync(
                new System.CommandLine.InvocationConfiguration { Output = stdOut, Error = stdErr },
                ct);

            Assert.Equal(ExitCodes.Success, exitCode);
            Assert.Contains("No snapshots found", stdOut.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable("APPCAPSULE_VAULT", previous);
        }
    }

    [Fact]
    public async Task Undo_WithCorruptTxJournalJson_ExitsWithValidationFailedCode2()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = CreateCliHarness("corrupt-tx-json");

        var txDir = new VaultPaths(harness.VaultDir).TxDir;
        Directory.CreateDirectory(txDir);
        await File.WriteAllTextAsync(Path.Combine(txDir, "tx-corrupt.json"), "{ invalid json !!!", ct);

        var undoRun = await harness.InvokeAsync(["undo", "--vault", harness.VaultDir], ct);
        Assert.Equal(ExitCodes.ValidationFailed, undoRun.ExitCode);
    }

    private CliTestHarness CreateCliHarness(string name)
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

        var source = new CliTestCaptureSource(userProfileDir, appDataDir, localAppDataDir);
        var target = new CliTestRestoreTarget();
        return new CliTestHarness(vaultDir, adaptersDir, appDataDir, source, target);
    }

    private sealed record CliInvocationOutput(int ExitCode, string StdOut, string StdErr);

    private sealed class CliTestHarness(
        string vaultDir,
        string adaptersDir,
        string appDataDir,
        CliTestCaptureSource source,
        CliTestRestoreTarget restoreTarget)
    {
        public string VaultDir { get; } = vaultDir;
        public string AdaptersDir { get; } = adaptersDir;
        public string AppDataDir { get; } = appDataDir;
        public CliTestCaptureSource Source { get; } = source;
        public CliTestRestoreTarget RestoreTarget { get; } = restoreTarget;

        public void WriteAdapterYaml(string fileName, string yamlContent) =>
            File.WriteAllText(Path.Combine(AdaptersDir, fileName), yamlContent, Encoding.UTF8);

        public async Task<CliInvocationOutput> InvokeAsync(string[] args, CancellationToken ct)
        {
            using var stdOut = new StringWriter();
            using var stdErr = new StringWriter();

            var rootCommand = Program.BuildRootCommand((vaultOpt, targetUserOpt) => new CompositionRoot(
                vaultRoot: vaultOpt,
                targetUser: targetUserOpt,
                builtInAdaptersDir: AdaptersDir,
                captureSource: Source,
                restoreTarget: RestoreTarget,
                stdOut: stdOut,
                stdErr: stdErr));

            var config = new System.CommandLine.InvocationConfiguration
            {
                Output = stdOut,
                Error = stdErr
            };

            var exitCode = await rootCommand.Parse(args).InvokeAsync(config, ct);
            return new CliInvocationOutput(exitCode, stdOut.ToString(), stdErr.ToString());
        }
    }

    private sealed class CliTestCaptureSource : ICaptureSource
    {
        private readonly Dictionary<KnownFolderToken, string> _folders;
        private readonly Dictionary<string, InstalledChannelInfo> _channelsByAdapter = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<(RegistryRoot, string), RegistryTreeSnapshot> _registry = new();

        public CliTestCaptureSource(string userProfile, string appData, string localAppData)
        {
            _folders = new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.UserProfile] = userProfile,
                [KnownFolderToken.AppData] = appData,
                [KnownFolderToken.LocalAppData] = localAppData,
                [KnownFolderToken.ProgramData] = Path.Combine(userProfile, "ProgramData"),
                [KnownFolderToken.ProgramFiles] = Path.Combine(userProfile, "ProgramFiles"),
                [KnownFolderToken.ProgramFilesX86] = Path.Combine(userProfile, "ProgramFilesX86")
            };
        }

        public SourceKind SourceKind => SourceKind.Live;

        public void AddInstalledChannel(string adapterId, InstalledChannelInfo channel) =>
            _channelsByAdapter[adapterId] = channel;

        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = "cli-test-machine",
            Hostname = "CLI-TEST-HOST",
            WindowsVersion = "10.0.26300.9974",
            Username = "CliTester",
            IsOfflineSource = false
        };

        public IReadOnlyList<string> DiscoverUsers() => ["CliTester"];

        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) =>
            _folders.GetValueOrDefault(token);

        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];

        public bool FileExists(string path) => !string.IsNullOrWhiteSpace(path) && File.Exists(path);

        public Stream OpenRead(string path) => File.OpenRead(path);

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob)
        {
            var normalized = root.Replace('/', '\\');
            if (File.Exists(normalized))
            {
                return [Path.GetFullPath(normalized)];
            }

            if (!Directory.Exists(normalized))
            {
                return [];
            }

            return Directory.EnumerateFiles(normalized, "*", SearchOption.AllDirectories)
                .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) =>
            _registry.GetValueOrDefault((root, subKeyPath.Trim('\\')));

        public byte[] ReadSqliteDatabaseBytes(string dbPath) => File.ReadAllBytes(dbPath);

        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));

        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest)
        {
            if (_channelsByAdapter.TryGetValue(manifest.Id, out var explicitChannel))
            {
                return [explicitChannel];
            }

            foreach (var (channelName, definition) in manifest.Channels)
            {
                if (definition.Detect is null)
                {
                    continue;
                }

                foreach (var template in definition.Detect.Paths)
                {
                    var expanded = template
                        .Replace("%APPDATA%", _folders[KnownFolderToken.AppData], StringComparison.OrdinalIgnoreCase)
                        .Replace("%LOCALAPPDATA%", _folders[KnownFolderToken.LocalAppData], StringComparison.OrdinalIgnoreCase)
                        .Replace("%USERPROFILE%", _folders[KnownFolderToken.UserProfile], StringComparison.OrdinalIgnoreCase)
                        .Replace('/', '\\');

                    if (Directory.Exists(expanded) || File.Exists(expanded))
                    {
                        return [new InstalledChannelInfo(channelName, expanded, DetectedVersion: null)];
                    }
                }
            }

            return [];
        }
    }

    private sealed class CliTestRestoreTarget : IRestoreTarget
    {
        public bool IsElevated { get; set; } = true;
        public List<RestoreTargetLockInfo> ActiveLocks { get; } = [];
        public Func<IReadOnlyList<int>, bool>? OnTryGracefulClose { get; set; }
        public List<string> WrittenFilePaths { get; } = [];
        public List<string> DeletedFilePaths { get; } = [];
        public List<(RegistryRoot Root, string SubKeyPath)> AppliedRegistryKeys { get; } = [];

        public bool IsCurrentProcessElevated() => IsElevated;

        public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths) =>
            ActiveLocks.Where(l => filePaths.Contains(l.LockedPath, StringComparer.OrdinalIgnoreCase)).ToList().AsReadOnly();

        public Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(OnTryGracefulClose?.Invoke(pids) ?? true);

        public async Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
        {
            WrittenFilePaths.Add(targetPath);
            var dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            await File.WriteAllBytesAsync(targetPath, bytes, ct);
        }

        public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct)
        {
            DeletedFilePaths.Add(targetPath);
            if (File.Exists(targetPath))
            {
                File.Delete(targetPath);
            }

            return Task.CompletedTask;
        }

        public Task ApplyRegistryTreeAsync(
            RegistryRoot root,
            string subKeyPath,
            RegistryTreeSnapshot tree,
            RestoreMode mode,
            CancellationToken ct)
        {
            AppliedRegistryKeys.Add((root, subKeyPath));
            return Task.CompletedTask;
        }

        public Task RestoreRegistryFromSnapshotAsync(
            RegistryRoot root,
            string subKeyPath,
            RegistryTreeSnapshot? previousTree,
            CancellationToken ct) => Task.CompletedTask;

        public Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct) =>
            Task.CompletedTask;
    }
}

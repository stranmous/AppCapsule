using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Tests.Engine;

public sealed class RestoreTransactionTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_RestoreTxTests_{Guid.NewGuid():N}");

    public RestoreTransactionTests()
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
    public async Task ExecuteAsync_WhenApplyFailsMidway_AutomaticallyRollsBackToPreRestoreUndo()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        // Source state to capture
        var srcAppData = Path.Combine(_tempRoot, "src-appdata");
        var file1Src = Path.Combine(srcAppData, "AppOne", "config.json");
        var file2Src = Path.Combine(srcAppData, "AppOne", "created-on-restore.txt");
        var file3Src = Path.Combine(srcAppData, "AppTwo", "settings.ini");
        harness.Source.AddTextFile(file1Src, "{\"theme\":\"dark\"}");
        harness.Source.AddTextFile(file2Src, "new-file-content");
        harness.Source.AddTextFile(file3Src, "[General]\nMode=fast\n");

        var newRegTree = CreateTree(
            @"HKEY_CURRENT_USER\Software\AppCapsule_Test_One",
            ("Theme", RegistryValueKind.String, "Dark"));
        var newCreatedRegTree = CreateTree(
            @"HKEY_CURRENT_USER\Software\AppCapsule_Test_One_New",
            ("Enabled", RegistryValueKind.DWord, "1"));
        harness.Source.AddRegistryTree(RegistryRoot.Hkcu, @"Software\AppCapsule_Test_One", newRegTree);
        harness.Source.AddRegistryTree(RegistryRoot.Hkcu, @"Software\AppCapsule_Test_One_New", newCreatedRegTree);

        var appOne = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "app-one",
            Name = "App One",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem { Id = "cfg-1", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/AppOne/config.json" },
                new AdapterItem { Id = "cfg-new", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/AppOne/created-on-restore.txt" },
                new AdapterItem { Id = "reg-existing", Type = PrimitiveType.RegistrySubtree, RegistryKey = @"HKCU\Software\AppCapsule_Test_One" },
                new AdapterItem { Id = "reg-new", Type = PrimitiveType.RegistrySubtree, RegistryKey = @"HKCU\Software\AppCapsule_Test_One_New" }
            ]
        };

        var appTwo = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "app-two",
            Name = "App Two",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem { Id = "cfg-3", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/AppTwo/settings.ini" }
            ]
        };

        var captured = await harness.CaptureAsync([appOne, appTwo], ct);

        // Pre-restore target state: file1 & file3 exist, file2 does NOT exist; reg-existing exists, reg-new does NOT exist.
        var targetAppData = Path.Combine(_tempRoot, "target-appdata");
        var file1Target = Path.Combine(targetAppData, "AppOne", "config.json");
        var file2Target = Path.Combine(targetAppData, "AppOne", "created-on-restore.txt");
        var file3Target = Path.Combine(targetAppData, "AppTwo", "settings.ini");

        Directory.CreateDirectory(Path.GetDirectoryName(file1Target)!);
        Directory.CreateDirectory(Path.GetDirectoryName(file3Target)!);
        await File.WriteAllTextAsync(file1Target, "{\"theme\":\"original-light\"}", ct);
        await File.WriteAllTextAsync(file3Target, "[General]\nMode=original\n", ct);

        var originalRegTree = CreateTree(
            @"HKEY_CURRENT_USER\Software\AppCapsule_Test_One",
            ("Theme", RegistryValueKind.String, "OriginalLight"));
        harness.TargetState.SetRegistryTree(RegistryRoot.Hkcu, @"Software\AppCapsule_Test_One", originalRegTree);

        // Fault injection: 1st & 2nd file writes succeed, registry mutates, 3rd file write throws IOException.
        var writeAttempts = 0;
        harness.RestoreTarget.OnWriteFile = path =>
        {
            writeAttempts++;
            if (writeAttempts == 3)
            {
                throw new IOException($"Simulated disk I/O failure writing '{path}'.");
            }
        };

        var plan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [appOne, appTwo]
            },
            ct);

        var result = await harness.Coordinator.ExecuteAsync(plan, ct);

        Assert.False(result.Succeeded);
        Assert.Equal(RestoreExecutionStatus.RolledBack, result.Status);
        Assert.NotNull(result.TxId);
        Assert.NotNull(result.PreRestoreUndoSnapshotId);
        Assert.Contains(result.Errors, e => e.Contains("Simulated disk I/O failure", StringComparison.Ordinal));

        // Files and registry reverted to exact pre-restore state.
        Assert.Equal("{\"theme\":\"original-light\"}", await File.ReadAllTextAsync(file1Target, ct));
        Assert.False(File.Exists(file2Target));
        Assert.Equal("[General]\nMode=original\n", await File.ReadAllTextAsync(file3Target, ct));
        Assert.Contains(file2Target, harness.RestoreTarget.DeletedFilePaths, StringComparer.OrdinalIgnoreCase);

        var regAfter = harness.TargetState.GetRegistryTree(RegistryRoot.Hkcu, @"Software\AppCapsule_Test_One");
        Assert.NotNull(regAfter);
        Assert.Equal("OriginalLight", Assert.Single(regAfter.Keys[""]).ValueData);
        Assert.Null(harness.TargetState.GetRegistryTree(RegistryRoot.Hkcu, @"Software\AppCapsule_Test_One_New"));

        // Journal reached TxStatus.RolledBack and staging dir was cleaned up.
        var journal = await new TxJournal(harness.Paths).ReadAsync(result.TxId, ct);
        Assert.NotNull(journal);
        Assert.Equal(TxStatus.RolledBack, journal.Status);
        Assert.False(Directory.Exists(Path.Combine(harness.Paths.StagingDir, result.TxId)));

        var undoSnapshot = await harness.Repository.GetSnapshotAsync(result.PreRestoreUndoSnapshotId, ct);
        Assert.NotNull(undoSnapshot);
        Assert.Equal(SnapshotKind.PreRestoreUndo, undoSnapshot.Snapshot.Kind);
    }

    [Fact]
    public async Task ExecuteAsync_NonElevatedWithElevatedAdapter_ThrowsElevationRequiredWithoutMutatingDisk()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);
        harness.RestoreTarget.IsElevated = false;

        var srcAppData = Path.Combine(_tempRoot, "src-appdata");
        harness.Source.AddTextFile(Path.Combine(srcAppData, "UserApp", "prefs.json"), "{\"font\":16}");
        harness.Source.AddTextFile(Path.Combine(srcAppData, "Hosts", "hosts"), "127.0.0.1 local.dev\n");
        harness.Source.AddRegistryTree(
            RegistryRoot.Hklm,
            @"SOFTWARE\Vendor\MachineConfig",
            CreateTree(@"HKEY_LOCAL_MACHINE\SOFTWARE\Vendor\MachineConfig", ("Flag", RegistryValueKind.DWord, "1")));

        var userApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "user-app",
            Name = "User App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "prefs", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/UserApp/prefs.json" }]
        };

        var hostsApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-hosts",
            Name = "System Hosts",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            RequiresElevation = true,
            Items = [new AdapterItem { Id = "hosts-file", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/Hosts/hosts" }]
        };

        // Even with RequiresElevation = false on manifest, HKLM registry ops must trigger elevation detection.
        var hklmApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "machine-reg-app",
            Name = "Machine Reg App",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            RequiresElevation = false,
            Items = [new AdapterItem { Id = "hklm-reg", Type = PrimitiveType.RegistrySubtree, RegistryKey = @"HKLM\SOFTWARE\Vendor\MachineConfig" }]
        };

        var captured = await harness.CaptureAsync([userApp, hostsApp, hklmApp], ct);
        Assert.Equal(3, captured.Entries.Count);

        var targetUserFile = Path.Combine(_tempRoot, "target-appdata", "UserApp", "prefs.json");
        Directory.CreateDirectory(Path.GetDirectoryName(targetUserFile)!);
        await File.WriteAllTextAsync(targetUserFile, "{\"font\":12}", ct);

        var blockingPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [userApp, hostsApp, hklmApp],
                SkipElevated = false
            },
            ct);

        Assert.True(blockingPlan.RequiresElevation);
        Assert.Contains("system-hosts", blockingPlan.ElevatedAdapterIds);
        Assert.Contains("machine-reg-app", blockingPlan.ElevatedAdapterIds);

        var ex = await Assert.ThrowsAsync<ElevationRequiredException>(() =>
            harness.Coordinator.ExecuteAsync(blockingPlan, ct));

        Assert.Contains("system-hosts", ex.ElevatedAdapterIds);
        Assert.Contains("machine-reg-app", ex.ElevatedAdapterIds);

        // Must fail fast in Phase 1 before pre_restore_undo, staging, tx journal, or disk/registry writes.
        Assert.Null(await harness.Repository.GetLatestUndoSnapshotAsync(ct));
        Assert.Empty(await new TxJournal(harness.Paths).ListAsync(ct));
        Assert.Empty(harness.RestoreTarget.WrittenFilePaths);
        Assert.Empty(harness.RestoreTarget.AppliedRegistryKeys);
        Assert.Equal("{\"font\":12}", await File.ReadAllTextAsync(targetUserFile, ct));

        // Now verify skipElevated: true proceeds cleanly with user-scoped items only.
        var skipPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [userApp, hostsApp, hklmApp],
                SkipElevated = true
            },
            ct);

        Assert.False(skipPlan.RequiresElevation);
        Assert.Contains(skipPlan.Adapters, a => a.AdapterId == "system-hosts" && a.Status == PlannedAdapterStatus.SkippedElevated);
        Assert.Contains(skipPlan.Adapters, a => a.AdapterId == "machine-reg-app" && a.Status == PlannedAdapterStatus.SkippedElevated);
        Assert.NotEmpty(skipPlan.Warnings);

        var skipResult = await harness.Coordinator.ExecuteAsync(skipPlan, ct);
        Assert.True(skipResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, skipResult.Status);
        Assert.Equal("{\"font\":16}", await File.ReadAllTextAsync(targetUserFile, ct));
        Assert.Null(harness.TargetState.GetRegistryTree(RegistryRoot.Hklm, @"SOFTWARE\Vendor\MachineConfig"));
    }

    [Fact]
    public async Task ExecuteAsync_LockedTargetWithoutCloseApps_AbortsWithLockList()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        var srcFile = Path.Combine(_tempRoot, "src-appdata", "Obs", "global.ini");
        harness.Source.AddTextFile(srcFile, "[General]\nTheme=Dark\n");

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "obs-studio",
            Name = "OBS Studio",
            Category = AdapterCategory.Creator,
            SupportLevel = SupportLevel.Verified,
            ProcessesToClose = ["obs64.exe"],
            Items = [new AdapterItem { Id = "global", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/Obs/global.ini" }]
        };

        var captured = await harness.CaptureAsync([manifest], ct);
        var targetFile = Path.Combine(_tempRoot, "target-appdata", "Obs", "global.ini");
        Directory.CreateDirectory(Path.GetDirectoryName(targetFile)!);
        await File.WriteAllTextAsync(targetFile, "[General]\nTheme=Light\n", ct);

        var lockInfo = new RestoreTargetLockInfo(4242, "obs64.exe", "OBS Studio", targetFile);
        harness.RestoreTarget.ActiveLocks.Add(lockInfo);

        var blockedPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [manifest],
                CloseApps = false
            },
            ct);

        var blockedResult = await harness.Coordinator.ExecuteAsync(blockedPlan, ct);

        Assert.False(blockedResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.BlockedByLocks, blockedResult.Status);
        var reportedLock = Assert.Single(blockedResult.BlockingLocks);
        Assert.Equal(4242, reportedLock.Pid);
        Assert.Equal("obs64.exe", reportedLock.ProcessName);
        Assert.Null(await harness.Repository.GetLatestUndoSnapshotAsync(ct));
        Assert.Empty(harness.RestoreTarget.WrittenFilePaths);
        Assert.Equal("[General]\nTheme=Light\n", await File.ReadAllTextAsync(targetFile, ct));

        // Now enable CloseApps and verify graceful close clears locks and succeeds.
        harness.RestoreTarget.OnTryGracefulClose = pids =>
        {
            Assert.Equal([4242], pids);
            harness.RestoreTarget.ActiveLocks.Clear();
            return true;
        };

        var closePlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [manifest],
                CloseApps = true
            },
            ct);

        var okResult = await harness.Coordinator.ExecuteAsync(closePlan, ct);
        Assert.True(okResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, okResult.Status);
        Assert.Equal("[General]\nTheme=Dark\n", await File.ReadAllTextAsync(targetFile, ct));
    }

    [Fact]
    public async Task ExecuteAsync_Phase1RejectsTamperedBlobAndUnresolvedVolume_BeforeUndoOrDiskMutation()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        harness.Source.AddFixedVolume(new KnownVolumeInfo("Media", "WorkMedia", "1122-3344", "E:"));
        harness.Source.AddTextFile(
            Path.Combine(_tempRoot, "src-appdata", "VideoApp", "paths.json"),
            """{"asset": "E:\\Media\\clip.mp4"}""");

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "video-app",
            Name = "Video App",
            Category = AdapterCategory.Creator,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "paths",
                    Type = PrimitiveType.FileGlob,
                    Path = "%APPDATA%/VideoApp/paths.json",
                    RewritePaths = true
                }
            ]
        };

        var captured = await harness.CaptureAsync([manifest], ct);

        // 1. Unresolved volume blocks restore before Phase 2.
        var unresolvedPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [manifest]
            },
            ct);

        Assert.Contains("Media", unresolvedPlan.UnresolvedVolumeAliases);
        var unresolvedResult = await harness.Coordinator.ExecuteAsync(unresolvedPlan, ct);
        Assert.False(unresolvedResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.ValidationFailed, unresolvedResult.Status);
        Assert.Null(await harness.Repository.GetLatestUndoSnapshotAsync(ct));

        // 2. Plan with volume mapped, then tamper blob on disk before ExecuteAsync.
        var mappedPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [manifest],
                VolumeOverrides = new Dictionary<string, string> { ["Media"] = @"F:\" }
            },
            ct);

        var entry = Assert.Single(captured.Entries);
        var blobPath = harness.BlobStore.GetBlobPath(entry.RawSha256);
        var blobBytes = await File.ReadAllBytesAsync(blobPath, ct);
        blobBytes[0] ^= 0xFF;
        await File.WriteAllBytesAsync(blobPath, blobBytes, ct);

        var tamperedResult = await harness.Coordinator.ExecuteAsync(mappedPlan, ct);
        Assert.False(tamperedResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.ValidationFailed, tamperedResult.Status);
        Assert.Null(await harness.Repository.GetLatestUndoSnapshotAsync(ct));
        Assert.Empty(harness.RestoreTarget.WrittenFilePaths);
    }

    [Fact]
    public async Task ExecuteAsync_And_ManualRollbackAsync_SupportsSystemChannelSqliteUpsertsAndMsixGuard()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        var srcDb = Path.Combine(_tempRoot, "src-appdata", "Code", "state.vscdb");
        Directory.CreateDirectory(Path.GetDirectoryName(srcDb)!);
        CreateSqliteDb(srcDb, "CustomItemTable", new Dictionary<string, string> { ["workbench.theme"] = "\"Monokai\"" });
        harness.Source.AddSqliteDb(srcDb, await File.ReadAllBytesAsync(srcDb, ct));

        var systemSqliteApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-code-kv",
            Name = "System Code KV",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "state-kv",
                    Type = PrimitiveType.SqliteKv,
                    Path = "%APPDATA%/Code/state.vscdb",
                    Table = "CustomItemTable",
                    IncludeKeyPrefixes = ["workbench."]
                }
            ]
        };

        var msixOnlyApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "msix-only-app",
            Name = "MSIX App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["msix"] = new()
                {
                    Detect = new ChannelDetectProbe
                    {
                        WingetId = "Microsoft.WindowsTerminal",
                        PackageFamilyName = "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
                        Paths = ["%LOCALAPPDATA%/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState"]
                    }
                }
            },
            Items =
            [
                new AdapterItem
                {
                    Id = "settings",
                    Type = PrimitiveType.FileGlob,
                    Path = "%LOCALAPPDATA%/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState/settings.json"
                }
            ]
        };

        harness.Source.AddInstalledChannel(
            new InstalledChannelInfo(
                "msix",
                Path.Combine(_tempRoot, "src-localappdata", "Packages", "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "LocalState"),
                "1.20.0",
                "Microsoft.WindowsTerminal_8wekyb3d8bbwe"));
        harness.Source.AddTextFile(
            Path.Combine(_tempRoot, "src-localappdata", "Packages", "Microsoft.WindowsTerminal_8wekyb3d8bbwe", "LocalState", "settings.json"),
            "{\"defaultProfile\":\"pwsh\"}");

        var captured = await harness.CaptureAsync([systemSqliteApp, msixOnlyApp], ct);

        // Target SQLite DB exists with prior value; MSIX app is NOT installed on target.
        var targetDb = Path.Combine(_tempRoot, "target-appdata", "Code", "state.vscdb");
        Directory.CreateDirectory(Path.GetDirectoryName(targetDb)!);
        CreateSqliteDb(targetDb, "CustomItemTable", new Dictionary<string, string>
        {
            ["workbench.theme"] = "\"OriginalLight\"",
            ["local.only"] = "\"keep\""
        });

        var plan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [systemSqliteApp, msixOnlyApp],
                PreseedMissing = true
            },
            ct);

        var sysPlanned = Assert.Single(plan.Adapters, a => a.AdapterId == "system-code-kv");
        Assert.Equal("system", sysPlanned.TargetChannel);
        Assert.Equal(PlannedAdapterStatus.Ready, sysPlanned.Status);

        var msixPlanned = Assert.Single(plan.Adapters, a => a.AdapterId == "msix-only-app");
        Assert.Equal(PlannedAdapterStatus.RequiresPackageInstall, msixPlanned.Status);
        Assert.False(Directory.Exists(Path.Combine(_tempRoot, "target-localappdata", "Packages", "Microsoft.WindowsTerminal_8wekyb3d8bbwe")));

        var execResult = await harness.Coordinator.ExecuteAsync(plan, ct);
        Assert.True(execResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, execResult.Status);
        Assert.Equal("CustomItemTable", harness.RestoreTarget.LastSqliteTableName);
        Assert.Equal("\"Monokai\"", ReadSqliteDb(targetDb, "CustomItemTable")["workbench.theme"]);
        Assert.Equal("\"keep\"", ReadSqliteDb(targetDb, "CustomItemTable")["local.only"]);

        // Now test manual rollback via RollbackAsync(null) (capsule undo).
        var undoResult = await harness.Coordinator.RollbackAsync(ct: ct);
        Assert.True(undoResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.RolledBack, undoResult.Status);
        Assert.Equal("\"OriginalLight\"", ReadSqliteDb(targetDb, "CustomItemTable")["workbench.theme"]);

        // Calling RollbackAsync(null) again must report NothingToRollback instead of re-applying undo snapshot.
        var secondUndoResult = await harness.Coordinator.RollbackAsync(ct: ct);
        Assert.False(secondUndoResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.NothingToRollback, secondUndoResult.Status);
    }

    [Fact]
    public async Task RollbackAsync_WithExplicitTxIdAfterCommittedRestore_DeletesNewlyCreatedFilesAndRestoresPriorFiles()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        var srcExisting = Path.Combine(_tempRoot, "src-appdata", "UndoApp", "existing.json");
        var srcCreated = Path.Combine(_tempRoot, "src-appdata", "UndoApp", "brand-new.txt");
        harness.Source.AddTextFile(srcExisting, "{\"version\":2}");
        harness.Source.AddTextFile(srcCreated, "brand-new-payload");

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "undo-app",
            Name = "Undo App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem { Id = "existing", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/UndoApp/existing.json" },
                new AdapterItem { Id = "created", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/UndoApp/brand-new.txt" }
            ]
        };

        var captured = await harness.CaptureAsync([manifest], ct);

        var targetExisting = Path.Combine(_tempRoot, "target-appdata", "UndoApp", "existing.json");
        var targetCreated = Path.Combine(_tempRoot, "target-appdata", "UndoApp", "brand-new.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(targetExisting)!);
        await File.WriteAllTextAsync(targetExisting, "{\"version\":1}", ct);
        Assert.False(File.Exists(targetCreated));

        var plan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [manifest]
            },
            ct);

        var exec = await harness.Coordinator.ExecuteAsync(plan, ct);
        Assert.True(exec.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, exec.Status);
        Assert.NotNull(exec.TxId);
        Assert.Equal("{\"version\":2}", await File.ReadAllTextAsync(targetExisting, ct));
        Assert.True(File.Exists(targetCreated));

        var rollback = await harness.Coordinator.RollbackAsync(exec.TxId, ct);
        Assert.True(rollback.Succeeded);
        Assert.Equal(RestoreExecutionStatus.RolledBack, rollback.Status);
        Assert.Equal("{\"version\":1}", await File.ReadAllTextAsync(targetExisting, ct));
        Assert.False(File.Exists(targetCreated));

        var journal = await new TxJournal(harness.Paths).ReadAsync(exec.TxId, ct);
        Assert.NotNull(journal);
        Assert.Equal(TxStatus.RolledBack, journal.Status);
    }

    [Fact]
    public async Task ExecuteAsync_FilteredRestore_IgnoresUnrelatedUnresolvedVaultVolumeAliases()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        // Historical snapshot #1 references an unmounted volume "DeadMedia" stored in vault-wide volume_aliases.
        harness.Source.AddFixedVolume(new KnownVolumeInfo("DeadMedia", "DeadDisk", "9988-7766", "E:"));
        harness.Source.AddTextFile(
            Path.Combine(_tempRoot, "src-appdata", "MediaApp", "scenes.json"),
            """{"clip": "E:\\Clips\\intro.mp4"}""");

        var mediaApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "media-app",
            Name = "Media App",
            Category = AdapterCategory.Creator,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "scenes",
                    Type = PrimitiveType.FileGlob,
                    Path = "%APPDATA%/MediaApp/scenes.json",
                    RewritePaths = true
                }
            ]
        };

        await harness.CaptureAsync([mediaApp], ct);

        // Snapshot #2 captures both "git" (no external volumes) and "media-app" (references DeadMedia).
        var gitConfigSrc = Path.Combine(_tempRoot, "src-user", ".gitconfig");
        harness.Source.AddTextFile(gitConfigSrc, "[user]\n\tname = Alice\n");

        var gitApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "git",
            Name = "Git",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "gitconfig",
                    Type = PrimitiveType.FileGlob,
                    Path = "%USERPROFILE%/.gitconfig"
                }
            ]
        };

        var snap2 = await harness.CaptureAsync([gitApp, mediaApp], ct);

        // Filtered restore for "--apps git" only (DeadMedia is NOT mounted and NOT mapped on target).
        var targetGitConfig = Path.Combine(_tempRoot, "target-user", ".gitconfig");
        var filteredPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = snap2.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [gitApp, mediaApp],
                AdapterFilter = ["git"]
            },
            ct);

        Assert.Empty(filteredPlan.UnresolvedVolumeAliases);

        var result = await harness.Coordinator.ExecuteAsync(filteredPlan, ct);
        Assert.True(result.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, result.Status);
        Assert.Equal("[user]\n\tname = Alice\n", await File.ReadAllTextAsync(targetGitConfig, ct));
    }

    [Fact]
    public async Task ExecuteAsync_SkipElevatedWithCorruptOrMissingElevatedBlobs_SucceedsForUserScopedAdapters()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);
        harness.RestoreTarget.IsElevated = false;

        var userSrc = Path.Combine(_tempRoot, "src-appdata", "UserNotes", "notes.json");
        var hostsSrc = Path.Combine(_tempRoot, "src-appdata", "HostsCfg", "hosts");
        harness.Source.AddTextFile(userSrc, "{\"zoom\":125}");
        harness.Source.AddTextFile(hostsSrc, "127.0.0.1 elevated.local\n");
        harness.Source.AddRegistryTree(
            RegistryRoot.Hklm,
            @"SOFTWARE\Vendor\BrokenElevated",
            CreateTree(@"HKEY_LOCAL_MACHINE\SOFTWARE\Vendor\BrokenElevated", ("Enabled", RegistryValueKind.DWord, "1")));

        var userApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "user-notes",
            Name = "User Notes",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "notes", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/UserNotes/notes.json" }]
        };

        var elevatedByFlag = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-hosts",
            Name = "System Hosts",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            RequiresElevation = true,
            Items = [new AdapterItem { Id = "hosts", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/HostsCfg/hosts" }]
        };

        var elevatedByHklm = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "hklm-broken",
            Name = "HKLM Broken",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            RequiresElevation = false,
            Items = [new AdapterItem { Id = "reg", Type = PrimitiveType.RegistrySubtree, RegistryKey = @"HKLM\SOFTWARE\Vendor\BrokenElevated" }]
        };

        var captured = await harness.CaptureAsync([userApp, elevatedByFlag, elevatedByHklm], ct);

        // Corrupt/delete the blobs belonging to BOTH skipped elevated adapters.
        var hostsEntry = Assert.Single(captured.Entries, e => e.AdapterId == "system-hosts");
        var hklmEntry = Assert.Single(captured.Entries, e => e.AdapterId == "hklm-broken");
        await harness.BlobStore.DeleteBlobFileAsync(hostsEntry.RawSha256, ct);
        await File.WriteAllBytesAsync(harness.BlobStore.GetBlobPath(hklmEntry.RawSha256), [0xFF, 0x00, 0xAA], ct);

        var targetUserFile = Path.Combine(_tempRoot, "target-appdata", "UserNotes", "notes.json");
        Directory.CreateDirectory(Path.GetDirectoryName(targetUserFile)!);
        await File.WriteAllTextAsync(targetUserFile, "{\"zoom\":100}", ct);

        var plan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [userApp, elevatedByFlag, elevatedByHklm],
                SkipElevated = true
            },
            ct);

        Assert.False(plan.RequiresElevation);
        Assert.Empty(plan.ValidationErrors);
        Assert.DoesNotContain(hostsEntry.RawSha256, plan.SourceBlobSha256s);
        Assert.DoesNotContain(hklmEntry.RawSha256, plan.SourceBlobSha256s);
        Assert.Contains(plan.Adapters, a => a.AdapterId == "system-hosts" && a.Status == PlannedAdapterStatus.SkippedElevated);
        Assert.Contains(plan.Adapters, a => a.AdapterId == "hklm-broken" && a.Status == PlannedAdapterStatus.SkippedElevated);

        var result = await harness.Coordinator.ExecuteAsync(plan, ct);
        Assert.True(result.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, result.Status);
        Assert.Equal("{\"zoom\":125}", await File.ReadAllTextAsync(targetUserFile, ct));
    }

    [Fact]
    public async Task ExecuteAsync_BlockingCompatibilityRuleAbortsInPhase1_WhileWarningCompatibilityAllowsApply()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        var srcFile = Path.Combine(_tempRoot, "src-appdata", "CompatApp", "config.json");
        harness.Source.AddTextFile(srcFile, "{\"mode\":\"pro\"}");
        harness.Source.AddInstalledChannel(new InstalledChannelInfo("win32", Path.Combine(_tempRoot, "src-appdata", "CompatApp"), "30.0.0"));

        var targetFile = Path.Combine(_tempRoot, "target-appdata", "CompatApp", "config.json");
        Directory.CreateDirectory(Path.GetDirectoryName(targetFile)!);
        await File.WriteAllTextAsync(targetFile, "{\"mode\":\"old\"}", ct);

        var blockingManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "compat-app",
            Name = "Compat App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["win32"] = new() { Detect = new ChannelDetectProbe { Paths = ["%APPDATA%/CompatApp"] } }
            },
            Items = [new AdapterItem { Id = "cfg", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/CompatApp/config.json" }],
            CompatibilityRules =
            [
                new CompatibilityRule
                {
                    Kind = "min-app-version",
                    Value = "29.0.0",
                    Severity = CompatibilitySeverity.Blocking
                }
            ]
        };

        var captured = await harness.CaptureAsync([blockingManifest], ct);

        harness.TargetSource.AddInstalledChannel(new InstalledChannelInfo("win32", Path.Combine(_tempRoot, "target-appdata", "CompatApp"), "28.5.0"));
        var blockedPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [blockingManifest]
            },
            ct);

        var blockedAdapter = Assert.Single(blockedPlan.Adapters);
        Assert.Equal(PlannedAdapterStatus.BlockedCompatibility, blockedAdapter.Status);
        var issue = Assert.Single(blockedPlan.CompatibilityIssues);
        Assert.Equal(CompatibilitySeverity.Blocking, issue.Severity);

        var blockedResult = await harness.Coordinator.ExecuteAsync(blockedPlan, ct);
        Assert.False(blockedResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.ValidationFailed, blockedResult.Status);
        Assert.Null(await harness.Repository.GetLatestUndoSnapshotAsync(ct));
        Assert.Equal("{\"mode\":\"old\"}", await File.ReadAllTextAsync(targetFile, ct));

        // Warning severity emits a warning in preview and proceeds with apply.
        var warningManifest = blockingManifest with
        {
            CompatibilityRules =
            [
                new CompatibilityRule
                {
                    Kind = "min-app-version",
                    Value = "29.0.0",
                    Severity = CompatibilitySeverity.Warning
                }
            ]
        };

        var warnPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [warningManifest]
            },
            ct);

        Assert.Single(warnPlan.CompatibilityIssues);
        Assert.NotEmpty(warnPlan.Warnings);
        var okResult = await harness.Coordinator.ExecuteAsync(warnPlan, ct);
        Assert.True(okResult.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, okResult.Status);
        Assert.Equal("{\"mode\":\"pro\"}", await File.ReadAllTextAsync(targetFile, ct));
    }

    [Fact]
    public async Task RollbackAsync_WhenNonElevatedAndTargetsElevatedTx_ThrowsBeforeMutatingTargetsOrJournal()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        var srcUserFile = Path.Combine(_tempRoot, "src-appdata", "MixedUser", "prefs.json");
        harness.Source.AddTextFile(srcUserFile, "{\"theme\":\"restored\"}");
        harness.Source.AddRegistryTree(
            RegistryRoot.Hkcu,
            @"Software\AppCapsule_RollbackGate_User",
            CreateTree(@"HKEY_CURRENT_USER\Software\AppCapsule_RollbackGate_User", ("Mode", RegistryValueKind.String, "Restored")));
        harness.Source.AddRegistryTree(
            RegistryRoot.Hklm,
            @"SOFTWARE\Vendor\RollbackGateMachine",
            CreateTree(@"HKEY_LOCAL_MACHINE\SOFTWARE\Vendor\RollbackGateMachine", ("Enabled", RegistryValueKind.DWord, "1")));

        var userApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "mixed-user",
            Name = "Mixed User",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem { Id = "prefs", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/MixedUser/prefs.json" },
                new AdapterItem { Id = "hkcu", Type = PrimitiveType.RegistrySubtree, RegistryKey = @"HKCU\Software\AppCapsule_RollbackGate_User" }
            ]
        };

        var machineApp = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "machine-gate",
            Name = "Machine Gate",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            RequiresElevation = true,
            Items =
            [
                new AdapterItem { Id = "hklm", Type = PrimitiveType.RegistrySubtree, RegistryKey = @"HKLM\SOFTWARE\Vendor\RollbackGateMachine" }
            ]
        };

        var captured = await harness.CaptureAsync([userApp, machineApp], ct);

        var targetUserFile = Path.Combine(_tempRoot, "target-appdata", "MixedUser", "prefs.json");
        Directory.CreateDirectory(Path.GetDirectoryName(targetUserFile)!);
        await File.WriteAllTextAsync(targetUserFile, "{\"theme\":\"original\"}", ct);
        harness.TargetState.SetRegistryTree(
            RegistryRoot.Hkcu,
            @"Software\AppCapsule_RollbackGate_User",
            CreateTree(@"HKEY_CURRENT_USER\Software\AppCapsule_RollbackGate_User", ("Mode", RegistryValueKind.String, "Original")));
        harness.TargetState.SetRegistryTree(
            RegistryRoot.Hklm,
            @"SOFTWARE\Vendor\RollbackGateMachine",
            CreateTree(@"HKEY_LOCAL_MACHINE\SOFTWARE\Vendor\RollbackGateMachine", ("Enabled", RegistryValueKind.DWord, "0")));

        var plan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [userApp, machineApp]
            },
            ct);

        harness.RestoreTarget.IsElevated = true;
        var execResult = await harness.Coordinator.ExecuteAsync(plan, ct);
        Assert.True(execResult.Succeeded);
        Assert.NotNull(execResult.TxId);
        Assert.Equal("{\"theme\":\"restored\"}", await File.ReadAllTextAsync(targetUserFile, ct));

        // Drop elevation before rollback: RollbackAsync must fail fast BEFORE mutating user file, HKCU, or journal.
        harness.RestoreTarget.IsElevated = false;
        harness.RestoreTarget.WrittenFilePaths.Clear();
        harness.RestoreTarget.AppliedRegistryKeys.Clear();

        var ex = await Assert.ThrowsAsync<ElevationRequiredException>(() =>
            harness.Coordinator.RollbackAsync(execResult.TxId, ct));
        Assert.Contains("machine-gate", ex.ElevatedAdapterIds);

        Assert.Equal("{\"theme\":\"restored\"}", await File.ReadAllTextAsync(targetUserFile, ct));
        var hkcuAfter = harness.TargetState.GetRegistryTree(RegistryRoot.Hkcu, @"Software\AppCapsule_RollbackGate_User");
        Assert.Equal("Restored", Assert.Single(hkcuAfter!.Keys[""]).ValueData);
        Assert.Empty(harness.RestoreTarget.WrittenFilePaths);
        var journal = await new TxJournal(harness.Paths).ReadAsync(execResult.TxId, ct);
        Assert.NotNull(journal);
        Assert.Equal(TxStatus.Committed, journal.Status);

        // Also verify fallback RollbackFromUndoSnapshotOnlyAsync gates on elevated HKLM/ProgramFiles entries.
        File.Delete(new TxJournal(harness.Paths).GetJournalPath(execResult.TxId));
        var fallbackEx = await Assert.ThrowsAsync<ElevationRequiredException>(() =>
            harness.Coordinator.RollbackAsync(ct: ct));
        Assert.Contains("machine-gate", fallbackEx.ElevatedAdapterIds);
        Assert.Equal("{\"theme\":\"restored\"}", await File.ReadAllTextAsync(targetUserFile, ct));
    }

    [Fact]
    public async Task RollbackAsync_DoesNotSkipNewerRollbackFailedTx_ToRollBackOlderCommittedTx()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        var file1Src = Path.Combine(_tempRoot, "src-appdata", "TxOne", "a.txt");
        var file2Src = Path.Combine(_tempRoot, "src-appdata", "TxTwo", "b.txt");
        harness.Source.AddTextFile(file1Src, "tx1-new");
        harness.Source.AddTextFile(file2Src, "tx2-new");

        var app1 = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "tx-one",
            Name = "Tx One",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "a", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/TxOne/a.txt" }]
        };
        var app2 = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "tx-two",
            Name = "Tx Two",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "b", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/TxTwo/b.txt" }]
        };

        var snap = await harness.CaptureAsync([app1, app2], ct);

        var file1Target = Path.Combine(_tempRoot, "target-appdata", "TxOne", "a.txt");
        var file2Target = Path.Combine(_tempRoot, "target-appdata", "TxTwo", "b.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(file1Target)!);
        Directory.CreateDirectory(Path.GetDirectoryName(file2Target)!);
        await File.WriteAllTextAsync(file1Target, "tx1-orig", ct);
        await File.WriteAllTextAsync(file2Target, "tx2-orig", ct);

        var plan1 = await harness.Planner.PlanAsync(
            new RestorePlanRequest { SnapshotId = snap.Snapshot.SnapshotId, TargetSource = harness.TargetSource, Adapters = [app1, app2], AdapterFilter = ["tx-one"] },
            ct);
        var exec1 = await harness.Coordinator.ExecuteAsync(plan1, ct);
        Assert.True(exec1.Succeeded);

        // Ensure tx2 has strictly newer timestamp/id than tx1.
        await Task.Delay(20, ct);

        var plan2 = await harness.Planner.PlanAsync(
            new RestorePlanRequest { SnapshotId = snap.Snapshot.SnapshotId, TargetSource = harness.TargetSource, Adapters = [app1, app2], AdapterFilter = ["tx-two"] },
            ct);
        var exec2 = await harness.Coordinator.ExecuteAsync(plan2, ct);
        Assert.True(exec2.Succeeded);

        // Force rollback of tx2 to fail once, leaving tx2 in TxStatus.RollbackFailed while tx1 is Committed.
        harness.RestoreTarget.OnWriteFile = path =>
        {
            if (path.EndsWith("b.txt", StringComparison.OrdinalIgnoreCase))
            {
                throw new IOException("Transient lock on b.txt");
            }
        };

        var failedRollback = await harness.Coordinator.RollbackAsync(exec2.TxId, ct);
        Assert.Equal(RestoreExecutionStatus.RollbackFailed, failedRollback.Status);

        var journalStore = new TxJournal(harness.Paths);
        var candidate = await journalStore.GetLatestRollbackCandidateAsync(ct);
        Assert.NotNull(candidate);
        Assert.Equal(exec2.TxId, candidate.TxId);
        Assert.Equal(TxStatus.RollbackFailed, candidate.Status);

        // Calling RollbackAsync(null) while tx2 still fails must NOT skip tx2 to roll back tx1!
        var secondFail = await harness.Coordinator.RollbackAsync(ct: ct);
        Assert.Equal(RestoreExecutionStatus.RollbackFailed, secondFail.Status);
        Assert.Equal(exec2.TxId, secondFail.TxId);
        Assert.Equal("tx1-new", await File.ReadAllTextAsync(file1Target, ct));
        Assert.Equal(TxStatus.Committed, (await journalStore.ReadAsync(exec1.TxId!, ct))!.Status);

        // Once transient fault clears, RollbackAsync(null) cleanly finishes rolling back tx2 without touching tx1.
        harness.RestoreTarget.OnWriteFile = null;
        var recovered = await harness.Coordinator.RollbackAsync(ct: ct);
        Assert.True(recovered.Succeeded);
        Assert.Equal(RestoreExecutionStatus.RolledBack, recovered.Status);
        Assert.Equal(exec2.TxId, recovered.TxId);
        Assert.Equal("tx2-orig", await File.ReadAllTextAsync(file2Target, ct));
        Assert.Equal("tx1-new", await File.ReadAllTextAsync(file1Target, ct));
        Assert.Equal(TxStatus.Committed, (await journalStore.ReadAsync(exec1.TxId!, ct))!.Status);
    }

    [Fact]
    public async Task ExecuteAsync_WhenPhase3StagingFails_LeavesNoOrphanPreRestoreUndoAndRollbackReturnsNothingToRollback()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);

        var srcFile = Path.Combine(_tempRoot, "src-appdata", "StageFailApp", "cfg.json");
        harness.Source.AddTextFile(srcFile, "{\"v\":2}");

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "stage-fail-app",
            Name = "Stage Fail App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "cfg", Type = PrimitiveType.FileGlob, Path = "%APPDATA%/StageFailApp/cfg.json" }]
        };

        var captured = await harness.CaptureAsync([manifest], ct);
        var targetFile = Path.Combine(_tempRoot, "target-appdata", "StageFailApp", "cfg.json");
        Directory.CreateDirectory(Path.GetDirectoryName(targetFile)!);
        await File.WriteAllTextAsync(targetFile, "{\"v\":1}", ct);

        var plan = await harness.Planner.PlanAsync(
            new RestorePlanRequest { SnapshotId = captured.Snapshot.SnapshotId, TargetSource = harness.TargetSource, Adapters = [manifest] },
            ct);

        // Block staging directory creation by replacing vault/staging with a file.
        if (Directory.Exists(harness.Paths.StagingDir))
        {
            Directory.Delete(harness.Paths.StagingDir, recursive: true);
        }
        await File.WriteAllTextAsync(harness.Paths.StagingDir, "blocking-file", ct);

        await Assert.ThrowsAnyAsync<IOException>(() => harness.Coordinator.ExecuteAsync(plan, ct));

        Assert.Null(await harness.Repository.GetLatestUndoSnapshotAsync(ct));
        Assert.Empty(await new TxJournal(harness.Paths).ListAsync(ct));
        Assert.Equal("{\"v\":1}", await File.ReadAllTextAsync(targetFile, ct));

        var undo = await harness.Coordinator.RollbackAsync(ct: ct);
        Assert.False(undo.Succeeded);
        Assert.Equal(RestoreExecutionStatus.NothingToRollback, undo.Status);
        Assert.Equal("{\"v\":1}", await File.ReadAllTextAsync(targetFile, ct));
    }

    [Fact]
    public async Task RestorePlanner_PlanAsync_IsolatesMalformedTargetXmlAndStageJsonExceptionIntoValidationErrors()
    {
        var ct = TestContext.Current.CancellationToken;
        var paths = new VaultPaths(Path.Combine(_tempRoot, $"vault-badstage-{Guid.NewGuid():N}"));
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);
        var blobStore = new BlobStore(paths);

        var source = new DiskBackedTestSource(
            Path.Combine(_tempRoot, "src-bad-user"),
            Path.Combine(_tempRoot, "src-bad-appdata"),
            Path.Combine(_tempRoot, "src-bad-localappdata"));
        var targetState = new TargetMutableState();
        var targetSource = new DiskBackedTestSource(
            Path.Combine(_tempRoot, "target-bad-user"),
            Path.Combine(_tempRoot, "target-bad-appdata"),
            Path.Combine(_tempRoot, "target-bad-localappdata"),
            targetState);
        var restoreTarget = new MockRestoreTarget(targetState);

        var hooks = new Dictionary<string, Hooks.ICustomAdapterHook>(StringComparer.Ordinal)
        {
            ["json-throwing-hook"] = new JsonThrowingStageHook()
        };

        var orchestrator = new CaptureOrchestrator(repo, blobStore, hooks);
        var planner = new RestorePlanner(repo, blobStore, hooks, restoreTarget: restoreTarget);
        var coordinator = new RestoreTransactionCoordinator(paths, repo, blobStore, targetSource, restoreTarget);

        source.AddTextFile(Path.Combine(_tempRoot, "src-bad-appdata", "BadTargetApp", "config.xml"), "<Config><Theme>Dark</Theme></Config>");

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "bad-target-app",
            Name = "Bad Target App",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "json-stage-err",
                    Type = PrimitiveType.CustomHook,
                    HookId = "json-throwing-hook"
                },
                new AdapterItem
                {
                    Id = "xml-merge",
                    Type = PrimitiveType.XmlXPath,
                    Path = "%APPDATA%/BadTargetApp/config.xml",
                    XPaths = ["/Config/Theme"]
                }
            ]
        };

        var captured = await orchestrator.CaptureAsync(
            new CaptureRequest { Source = source, Adapters = [manifest] },
            ct);

        var targetXml = Path.Combine(_tempRoot, "target-bad-appdata", "BadTargetApp", "config.xml");
        Directory.CreateDirectory(Path.GetDirectoryName(targetXml)!);
        await File.WriteAllTextAsync(targetXml, "<Config><Unclosed>", ct);

        var plan = await planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = targetSource,
                Adapters = [manifest]
            },
            ct);

        Assert.Equal(2, plan.ValidationErrors.Count);
        Assert.Contains(plan.ValidationErrors, e => e.Contains("json-stage-err", StringComparison.Ordinal));
        Assert.Contains(plan.ValidationErrors, e => e.Contains("xml-merge", StringComparison.Ordinal));

        var exec = await coordinator.ExecuteAsync(plan, ct);
        Assert.False(exec.Succeeded);
        Assert.Equal(RestoreExecutionStatus.ValidationFailed, exec.Status);
    }

    private sealed class JsonThrowingStageHook : Hooks.ICustomAdapterHook
    {
        public string HookId => "json-throwing-hook";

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
                    new CapturedPayload(item.Id, "hook://bad/data.json", EntryKind.Metadata, "{bad"u8.ToArray(), AppCapsule.Core.Diff.SemanticFormat.Json)
                ]
            });

        public Task<RestoreStageResult> StageRestoreAsync(
            AdapterManifest manifest,
            AdapterItem item,
            IReadOnlyList<CapturedPayload> payloads,
            ICaptureSource targetSource,
            IReadOnlyDictionary<string, string> volumeRoots,
            CancellationToken ct)
        {
            using var _ = System.Text.Json.JsonDocument.Parse("{bad");
            return Task.FromResult(new RestoreStageResult());
        }
    }

    private async Task<TestHarness> CreateHarnessAsync(CancellationToken ct)
    {
        var paths = new VaultPaths(Path.Combine(_tempRoot, $"vault-{Guid.NewGuid():N}"));
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);
        var blobStore = new BlobStore(paths);

        var source = new DiskBackedTestSource(
            Path.Combine(_tempRoot, "src-user"),
            Path.Combine(_tempRoot, "src-appdata"),
            Path.Combine(_tempRoot, "src-localappdata"));

        var targetState = new TargetMutableState();
        var targetSource = new DiskBackedTestSource(
            Path.Combine(_tempRoot, "target-user"),
            Path.Combine(_tempRoot, "target-appdata"),
            Path.Combine(_tempRoot, "target-localappdata"),
            targetState);
        var restoreTarget = new MockRestoreTarget(targetState);

        var orchestrator = new CaptureOrchestrator(repo, blobStore);
        var planner = new RestorePlanner(repo, blobStore, restoreTarget: restoreTarget);
        var coordinator = new RestoreTransactionCoordinator(paths, repo, blobStore, targetSource, restoreTarget);

        return new TestHarness(paths, repo, blobStore, source, targetState, targetSource, restoreTarget, orchestrator, planner, coordinator);
    }

    private static RegistryTreeSnapshot CreateTree(
        string rootPath,
        params (string Name, RegistryValueKind Kind, string ValueData)[] values) =>
        new(
            rootPath,
            new Dictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase)
            {
                [""] = values.Select(v => new RegistryValueEntry(v.Name, v.Kind, v.ValueData)).ToList().AsReadOnly()
            });

    private static void CreateSqliteDb(string dbPath, string tableName, IReadOnlyDictionary<string, string> rows)
    {
        using var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False");
        conn.Open();
        using (var create = conn.CreateCommand())
        {
            create.CommandText = $"CREATE TABLE IF NOT EXISTS [{tableName}] (key TEXT PRIMARY KEY, value BLOB);";
            create.ExecuteNonQuery();
        }

        foreach (var (key, value) in rows)
        {
            using var insert = conn.CreateCommand();
            insert.CommandText = $"INSERT OR REPLACE INTO [{tableName}] (key, value) VALUES (@k, @v);";
            insert.Parameters.AddWithValue("@k", key);
            insert.Parameters.AddWithValue("@v", Encoding.UTF8.GetBytes(value));
            insert.ExecuteNonQuery();
        }
    }

    private static Dictionary<string, string> ReadSqliteDb(string dbPath, string tableName)
    {
        var rows = new Dictionary<string, string>(StringComparer.Ordinal);
        using var conn = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly;Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT key, value FROM [{tableName}];";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            rows[reader.GetString(0)] = Encoding.UTF8.GetString(reader.GetFieldValue<byte[]>(1));
        }

        return rows;
    }

    private sealed record TestHarness(
        VaultPaths Paths,
        VaultRepository Repository,
        BlobStore BlobStore,
        DiskBackedTestSource Source,
        TargetMutableState TargetState,
        DiskBackedTestSource TargetSource,
        MockRestoreTarget RestoreTarget,
        CaptureOrchestrator Orchestrator,
        RestorePlanner Planner,
        RestoreTransactionCoordinator Coordinator)
    {
        public Task<SnapshotBundle> CaptureAsync(IReadOnlyList<AdapterManifest> adapters, CancellationToken ct) =>
            Orchestrator.CaptureAsync(new CaptureRequest { Source = Source, Adapters = adapters }, ct);
    }

    private sealed class TargetMutableState
    {
        private readonly Dictionary<(RegistryRoot, string), RegistryTreeSnapshot> _registry = new();

        public RegistryTreeSnapshot? GetRegistryTree(RegistryRoot root, string subKeyPath) =>
            _registry.GetValueOrDefault((root, subKeyPath.Trim('\\')));

        public void SetRegistryTree(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot? tree)
        {
            var key = (root, subKeyPath.Trim('\\'));
            if (tree is null)
            {
                _registry.Remove(key);
            }
            else
            {
                _registry[key] = tree;
            }
        }
    }

    private sealed class DiskBackedTestSource : ICaptureSource
    {
        private readonly Dictionary<KnownFolderToken, string> _folders;
        private readonly List<KnownVolumeInfo> _volumes = [];
        private readonly Dictionary<string, byte[]> _virtualFiles = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, byte[]> _sqliteDbs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<(RegistryRoot, string), RegistryTreeSnapshot> _localRegistry = new();
        private readonly List<InstalledChannelInfo> _channels = [];
        private readonly TargetMutableState? _sharedState;

        public DiskBackedTestSource(
            string userProfile,
            string appData,
            string localAppData,
            TargetMutableState? sharedState = null)
        {
            _sharedState = sharedState;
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

        public void AddTextFile(string path, string content) =>
            _virtualFiles[NormalizePath(path)] = Encoding.UTF8.GetBytes(content);

        public void AddRegistryTree(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree) =>
            _localRegistry[(root, subKeyPath.Trim('\\'))] = tree;

        public void AddFixedVolume(KnownVolumeInfo volume) => _volumes.Add(volume);
        public void AddInstalledChannel(InstalledChannelInfo channel) => _channels.Add(channel);
        public void AddSqliteDb(string dbPath, byte[] bytes) => _sqliteDbs[NormalizePath(dbPath)] = bytes;

        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = "test-machine-1",
            Hostname = "TEST-PC",
            WindowsVersion = "10.0.26300.9974",
            Username = "TestUser",
            IsOfflineSource = false
        };

        public IReadOnlyList<string> DiscoverUsers() => ["TestUser"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => _folders.GetValueOrDefault(token);
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => _volumes;

        public bool FileExists(string path)
        {
            var norm = NormalizePath(path);
            return _virtualFiles.ContainsKey(norm) || File.Exists(ToHostPath(path));
        }

        public Stream OpenRead(string path)
        {
            var norm = NormalizePath(path);
            if (_virtualFiles.TryGetValue(norm, out var bytes))
            {
                return new MemoryStream(bytes, writable: false);
            }

            return File.OpenRead(ToHostPath(path));
        }

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob)
        {
            var norm = NormalizePath(root).TrimEnd('\\');
            var hostRoot = ToHostPath(root).TrimEnd(Path.DirectorySeparatorChar);
            var results = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

            if (_virtualFiles.ContainsKey(norm))
            {
                results.Add(norm);
            }
            else
            {
                var prefix = norm + "\\";
                foreach (var k in _virtualFiles.Keys)
                {
                    if (k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        results.Add(k);
                    }
                }
            }

            if (File.Exists(hostRoot))
            {
                results.Add(NormalizePath(hostRoot));
            }
            else if (Directory.Exists(hostRoot))
            {
                foreach (var f in Directory.EnumerateFiles(hostRoot, "*", SearchOption.AllDirectories))
                {
                    results.Add(NormalizePath(f));
                }
            }

            return results.Select(ToHostPath).ToList();
        }

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) =>
            _sharedState is not null
                ? _sharedState.GetRegistryTree(root, subKeyPath)
                : _localRegistry.GetValueOrDefault((root, subKeyPath.Trim('\\')));

        public byte[] ReadSqliteDatabaseBytes(string dbPath)
        {
            var norm = NormalizePath(dbPath);
            if (_sqliteDbs.TryGetValue(norm, out var bytes))
            {
                return bytes;
            }

            var hostPath = ToHostPath(dbPath);
            if (File.Exists(hostPath))
            {
                return File.ReadAllBytes(hostPath);
            }

            throw new FileNotFoundException(dbPath);
        }

        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));

        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) =>
            _channels.Where(c => manifest.Channels.ContainsKey(c.ChannelName)).ToList().AsReadOnly();

        private static string NormalizePath(string path) => path.Replace('/', '\\');

        private static string ToHostPath(string path) =>
            Path.DirectorySeparatorChar == '/' ? path.Replace('\\', '/') : path.Replace('/', '\\');
    }

    private sealed class MockRestoreTarget(TargetMutableState state) : IRestoreTarget
    {
        public bool IsElevated { get; set; } = true;
        public List<RestoreTargetLockInfo> ActiveLocks { get; } = [];
        public Func<IReadOnlyList<int>, bool>? OnTryGracefulClose { get; set; }
        public Action<string>? OnWriteFile { get; set; }
        public List<string> WrittenFilePaths { get; } = [];
        public List<string> DeletedFilePaths { get; } = [];
        public List<(RegistryRoot Root, string SubKeyPath)> AppliedRegistryKeys { get; } = [];
        public string? LastSqliteTableName { get; private set; }

        public bool IsCurrentProcessElevated() => IsElevated;

        public IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths)
        {
            var normalizedTargets = filePaths.Select(ToHostPath).ToHashSet(StringComparer.OrdinalIgnoreCase);
            return ActiveLocks.Where(l => normalizedTargets.Contains(ToHostPath(l.LockedPath))).ToList().AsReadOnly();
        }

        public Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(OnTryGracefulClose?.Invoke(pids) ?? false);

        public async Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
        {
            var hostPath = ToHostPath(targetPath);
            OnWriteFile?.Invoke(hostPath);
            WrittenFilePaths.Add(hostPath);
            Directory.CreateDirectory(Path.GetDirectoryName(hostPath)!);
            await File.WriteAllBytesAsync(hostPath, bytes, ct);
        }

        public Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct)
        {
            var hostPath = ToHostPath(targetPath);
            DeletedFilePaths.Add(hostPath);
            if (File.Exists(hostPath))
            {
                File.Delete(hostPath);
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
            state.SetRegistryTree(root, subKeyPath, tree);
            return Task.CompletedTask;
        }

        public Task RestoreRegistryFromSnapshotAsync(
            RegistryRoot root,
            string subKeyPath,
            RegistryTreeSnapshot? previousTree,
            CancellationToken ct)
        {
            state.SetRegistryTree(root, subKeyPath, previousTree);
            return Task.CompletedTask;
        }

        public Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct) =>
            UpsertSqliteKvAsync(dbPath, SqliteKvPrimitive.DefaultTableName, entries, ct);

        public Task UpsertSqliteKvAsync(
            string dbPath,
            string tableName,
            IReadOnlyDictionary<string, string?> entries,
            CancellationToken ct)
        {
            LastSqliteTableName = tableName;
            var hostDbPath = ToHostPath(dbPath);
            using var conn = new SqliteConnection($"Data Source={hostDbPath};Pooling=False");
            conn.Open();
            using var tx = conn.BeginTransaction();
            foreach (var (key, value) in entries)
            {
                using var cmd = conn.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = $"INSERT OR REPLACE INTO [{tableName}] (key, value) VALUES (@k, @v);";
                cmd.Parameters.AddWithValue("@k", key);
                cmd.Parameters.AddWithValue("@v", value is null ? DBNull.Value : Encoding.UTF8.GetBytes(value));
                cmd.ExecuteNonQuery();
            }

            tx.Commit();
            return Task.CompletedTask;
        }

        private static string ToHostPath(string path) =>
            Path.DirectorySeparatorChar == '/' ? path.Replace('\\', '/') : path.Replace('/', '\\');
    }

    [Fact]
    public async Task ExecuteAsync_MixedHkcuAndHklmManifestWithRequiresElevationFalse_BlocksWithoutSkip_AndAppliesHkcuOnlyWithSkipElevated()
    {
        var ct = TestContext.Current.CancellationToken;
        var harness = await CreateHarnessAsync(ct);
        harness.RestoreTarget.IsElevated = false;

        harness.Source.AddRegistryTree(
            RegistryRoot.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            CreateTree(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                ("HideFileExt", RegistryValueKind.DWord, "0")));
        harness.Source.AddRegistryTree(
            RegistryRoot.Hklm,
            @"SYSTEM\CurrentControlSet\Control\FileSystem",
            CreateTree(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\FileSystem",
                ("LongPathsEnabled", RegistryValueKind.DWord, "1")));

        var mixedAdapter = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-explorer-tweaks",
            Name = "Explorer & System Tweaks",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            RequiresElevation = false,
            Items =
            [
                new AdapterItem
                {
                    Id = "explorer-advanced",
                    Type = PrimitiveType.RegistrySubtree,
                    RestoreMode = RestoreMode.Merge,
                    RegistryKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
                },
                new AdapterItem
                {
                    Id = "filesystem-long-paths",
                    Type = PrimitiveType.RegistrySubtree,
                    RestoreMode = RestoreMode.Merge,
                    RegistryKey = @"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
                    IncludeValues = ["LongPathsEnabled"]
                }
            ]
        };

        var captured = await harness.CaptureAsync([mixedAdapter], ct);
        Assert.Equal(2, captured.Entries.Count);

        // Without --skip-elevated: adapter is blocked, HKLM op is marked RequiresElevation = true, HKCU op = false.
        var blockingPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [mixedAdapter],
                SkipElevated = false
            },
            ct);

        Assert.True(blockingPlan.RequiresElevation);
        Assert.Contains("system-explorer-tweaks", blockingPlan.ElevatedAdapterIds);
        var hkcuOp = Assert.Single(blockingPlan.Operations, o => o.ItemId == "explorer-advanced");
        var hklmOp = Assert.Single(blockingPlan.Operations, o => o.ItemId == "filesystem-long-paths");
        Assert.False(hkcuOp.RequiresElevation);
        Assert.True(hklmOp.RequiresElevation);

        await Assert.ThrowsAsync<ElevationRequiredException>(() =>
            harness.Coordinator.ExecuteAsync(blockingPlan, ct));

        // With --skip-elevated: HKLM entry is skipped cleanly while HKCU item stays Ready and executes.
        var skipPlan = await harness.Planner.PlanAsync(
            new RestorePlanRequest
            {
                SnapshotId = captured.Snapshot.SnapshotId,
                TargetSource = harness.TargetSource,
                Adapters = [mixedAdapter],
                SkipElevated = true
            },
            ct);

        Assert.False(skipPlan.RequiresElevation);
        Assert.Empty(skipPlan.ElevatedAdapterIds);
        var planned = Assert.Single(skipPlan.Adapters);
        Assert.Equal(PlannedAdapterStatus.Ready, planned.Status);
        var onlyOp = Assert.Single(skipPlan.Operations);
        Assert.Equal("explorer-advanced", onlyOp.ItemId);
        Assert.False(onlyOp.RequiresElevation);
        Assert.Contains(skipPlan.Warnings, w => w.Contains("--skip-elevated", StringComparison.Ordinal));

        var result = await harness.Coordinator.ExecuteAsync(skipPlan, ct);
        Assert.True(result.Succeeded);
        Assert.Equal(RestoreExecutionStatus.Committed, result.Status);
        var restoredHkcu = harness.TargetState.GetRegistryTree(RegistryRoot.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced");
        Assert.NotNull(restoredHkcu);
        Assert.Contains(restoredHkcu.Keys[""], e => e.Name == "HideFileExt" && e.ValueData == "0");
        Assert.Null(harness.TargetState.GetRegistryTree(RegistryRoot.Hklm, @"SYSTEM\CurrentControlSet\Control\FileSystem"));
    }
}

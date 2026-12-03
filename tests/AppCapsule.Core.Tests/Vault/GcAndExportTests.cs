using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Security;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Tests.Vault;

public sealed class GcAndExportTests : IDisposable
{
    private readonly string _tempRoot;

    public GcAndExportTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"AppCapsule_GcExportTests_{Guid.NewGuid():N}");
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
    public async Task GitDirExporter_ExportsDeterministicSortedJsonLfFilesReadmeGitIgnoreAndPreservesDotGit()
    {
        var ct = TestContext.Current.CancellationToken;
        var (paths, repo, blobs) = await CreateVaultAsync("gitdir-deterministic", ct);
        await SeedMachineAsync(repo, ct);

        // Unsorted JSON with CRLF line endings + volume token + scrubbed secret sentinel (already scrubbed -> allowed!)
        var jsonPayload = Encoding.UTF8.GetBytes(
            "{\r\n  \"zebra\": 1,\r\n  \"api_key\": \"[SCRUBBED_BY_APPCAPSULE]\",\r\n  \"alpha\": \"{{VOLUME:Media}}/Clips\",\r\n  \"nested\": { \"z\": true, \"a\": false }\r\n}\r\n");
        var iniPayload = Encoding.UTF8.GetBytes("[General]\r\nTheme=Dark\r\n");
        var wingetPayload = Encoding.UTF8.GetBytes("$schema: https://aka.ms/dsc/schemas/v3/bundled/config/document.json\r\n");
        var devToolsPayload = Encoding.UTF8.GetBytes("{\"scoop\":[\"git\"],\"cargo\":[\"ripgrep\"]}\r\n");
        var rescuePayload = Encoding.UTF8.GetBytes("<WLANProfile><name>HomeWifi</name></WLANProfile>");

        var bJson = await blobs.PutAsync(jsonPayload, false, ct);
        var bIni = await blobs.PutAsync(iniPayload, false, ct);
        var bWinget = await blobs.PutAsync(wingetPayload, false, ct);
        var bDevTools = await blobs.PutAsync(devToolsPayload, false, ct);
        var bRescue = await blobs.PutAsync(rescuePayload, false, ct);

        var snapId = "snap-gitdir-01";
        await repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = snapId,
                MachineId = "machine-01",
                Kind = SnapshotKind.Manual,
                Label = "Clean Dev Snapshot",
                CreatedUtc = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero),
                TotalRawBytes = bJson.RawSizeBytes + bIni.RawSizeBytes + bWinget.RawSizeBytes + bDevTools.RawSizeBytes + bRescue.RawSizeBytes,
                TotalStoredBytes = bJson.CompressedSizeBytes + bIni.CompressedSizeBytes + bWinget.CompressedSizeBytes + bDevTools.CompressedSizeBytes + bRescue.CompressedSizeBytes
            },
            [
                new SnapshotAdapterRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "vscode",
                    AdapterVersion = "1.0.0",
                    Channel = "win32",
                    AppVersion = "1.95.0",
                    Status = AdapterCaptureStatus.Captured,
                    Checklist = ["Re-authenticate VS Code Settings Sync."]
                },
                new SnapshotAdapterRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "system-dev-packages",
                    AdapterVersion = "1.0.0",
                    Channel = "system",
                    Status = AdapterCaptureStatus.Captured
                },
                new SnapshotAdapterRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "rescue-wifi-profiles",
                    AdapterVersion = "1.0.0",
                    Channel = "offline",
                    Status = AdapterCaptureStatus.Captured
                }
            ],
            [
                new SnapshotEntryRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "vscode",
                    ItemId = "settings",
                    LogicalPath = "{{APPDATA}}/Code/User/settings.json",
                    EntryKind = EntryKind.File,
                    RawSha256 = bJson.Sha256,
                    NormalizedSha256 = bJson.Sha256,
                    RawSizeBytes = bJson.RawSizeBytes,
                    ContainsSecretsScrubbed = true
                },
                new SnapshotEntryRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "vscode",
                    ItemId = "extra-ini",
                    LogicalPath = "{{APPDATA}}/Code/User/custom.ini",
                    EntryKind = EntryKind.File,
                    RawSha256 = bIni.Sha256,
                    NormalizedSha256 = bIni.Sha256,
                    RawSizeBytes = bIni.RawSizeBytes
                },
                new SnapshotEntryRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "system-dev-packages",
                    ItemId = "dev-inventory",
                    LogicalPath = "winget/config.winget",
                    EntryKind = EntryKind.CliInventory,
                    RawSha256 = bWinget.Sha256,
                    NormalizedSha256 = bWinget.Sha256,
                    RawSizeBytes = bWinget.RawSizeBytes
                },
                new SnapshotEntryRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "system-dev-packages",
                    ItemId = "dev-inventory",
                    LogicalPath = "packages/dev-tools.json",
                    EntryKind = EntryKind.CliInventory,
                    RawSha256 = bDevTools.Sha256,
                    NormalizedSha256 = bDevTools.Sha256,
                    RawSizeBytes = bDevTools.RawSizeBytes
                },
                new SnapshotEntryRecord
                {
                    SnapshotId = snapId,
                    AdapterId = "rescue-wifi-profiles",
                    ItemId = "wifi-xml",
                    LogicalPath = "rescue/wifi/home.xml",
                    EntryKind = EntryKind.File,
                    RawSha256 = bRescue.Sha256,
                    NormalizedSha256 = bRescue.Sha256,
                    RawSizeBytes = bRescue.RawSizeBytes
                }
            ],
            [
                new VolumeAliasRecord
                {
                    Alias = "Media",
                    VolumeLabel = "Media",
                    VolumeSerial = "1122-3344",
                    LastDriveLetter = "E:"
                }
            ],
            [bJson, bIni, bWinget, bDevTools, bRescue],
            ct);

        var bundle = (await repo.GetSnapshotAsync(snapId, ct))!;
        var outDir = Path.Combine(_tempRoot, "git-export");
        var dotGitDir = Path.Combine(outDir, ".git");
        Directory.CreateDirectory(dotGitDir);
        await File.WriteAllTextAsync(Path.Combine(dotGitDir, "HEAD"), "ref: refs/heads/main\n", ct);

        var exporter = new GitDirExporter();
        var result = await exporter.ExportAsync(bundle, repo, blobs, outDir, ct: ct);

        Assert.Equal(4, result.ExportedEntryCount);
        Assert.True(result.HasWingetConfig);
        Assert.True(result.HasDevToolsInventory);
        Assert.Contains("rescue-wifi-profiles", result.SkippedRescueAdapterIds);
        Assert.Contains("{{VOLUME:Media}}", result.UnresolvedVolumeTokens);

        // .git/ preserved intact
        Assert.True(File.Exists(Path.Combine(dotGitDir, "HEAD")));

        // rescue-wifi-profiles must NOT be written under configs/
        Assert.False(Directory.Exists(Path.Combine(outDir, "configs", "rescue-wifi-profiles")));

        // Verify .gitignore, README.md, winget/config.winget, packages/dev-tools.json
        var gitIgnore = await File.ReadAllTextAsync(Path.Combine(outDir, ".gitignore"), ct);
        Assert.DoesNotContain("\r", gitIgnore);
        Assert.Contains("*.tmp", gitIgnore);
        Assert.Contains("*.secret", gitIgnore);
        Assert.Contains("*.key", gitIgnore);

        var readme = await File.ReadAllTextAsync(Path.Combine(outDir, "README.md"), ct);
        Assert.DoesNotContain("\r", readme);
        Assert.Contains("`vscode`", readme);
        Assert.Contains("`rescue-wifi-profiles`", readme);
        Assert.Contains("Re-authenticate VS Code Settings Sync.", readme);
        Assert.Contains("{{VOLUME:Media}}", readme);

        var wingetText = await File.ReadAllTextAsync(Path.Combine(outDir, "winget", "config.winget"), ct);
        Assert.DoesNotContain("\r", wingetText);

        var devToolsText = await File.ReadAllTextAsync(Path.Combine(outDir, "packages", "dev-tools.json"), ct);
        Assert.DoesNotContain("\r", devToolsText);
        // Sorted keys: "cargo" before "scoop"
        Assert.True(devToolsText.IndexOf("\"cargo\"", StringComparison.Ordinal) < devToolsText.IndexOf("\"scoop\"", StringComparison.Ordinal));

        // Verify JSON keys sorted and LF-normalized in configs/vscode/settings/...
        var exportedJsonRel = Assert.Single(result.ExportedRelativePaths, p => p.EndsWith("settings.json", StringComparison.Ordinal));
        var exportedJsonText = await File.ReadAllTextAsync(Path.Combine(outDir, exportedJsonRel.Replace('/', Path.DirectorySeparatorChar)), ct);
        Assert.DoesNotContain("\r", exportedJsonText);
        Assert.True(exportedJsonText.IndexOf("\"alpha\"", StringComparison.Ordinal) < exportedJsonText.IndexOf("\"api_key\"", StringComparison.Ordinal));
        Assert.True(exportedJsonText.IndexOf("\"api_key\"", StringComparison.Ordinal) < exportedJsonText.IndexOf("\"nested\"", StringComparison.Ordinal));
        Assert.True(exportedJsonText.IndexOf("\"nested\"", StringComparison.Ordinal) < exportedJsonText.IndexOf("\"zebra\"", StringComparison.Ordinal));
        Assert.True(exportedJsonText.IndexOf("\"a\"", StringComparison.Ordinal) < exportedJsonText.IndexOf("\"z\"", StringComparison.Ordinal));
        Assert.Contains(SecretScanner.ScrubSentinel, exportedJsonText);
    }

    [Fact]
    public async Task GitDirExporter_FailsClosed_OnDpapiBlobRawPrivateKeyOrUnscrubbedSecret_WithoutWritingDisk()
    {
        var ct = TestContext.Current.CancellationToken;
        var exporter = new GitDirExporter();

        // Case 1: DPAPI-protected blob
        {
            var (_, repo, blobs) = await CreateVaultAsync("gitdir-fail-dpapi", ct);
            await SeedMachineAsync(repo, ct);
            var payload = Encoding.UTF8.GetBytes("wrapped-private-key-bytes");
            var blob = await blobs.PutAsync(payload, isDpapiProtected: true, ct);
            await SaveSimpleSnapshotAsync(repo, "snap-dpapi", SnapshotKind.Manual, DateTimeOffset.UtcNow, pinned: false, parentId: null, blob, "{{USERPROFILE}}/.ssh/id_ed25519", ct);

            var bundle = (await repo.GetSnapshotAsync("snap-dpapi", ct))!;
            var outDir = Path.Combine(_tempRoot, "out-dpapi");
            await Assert.ThrowsAsync<GitDirExportSecurityException>(() =>
                exporter.ExportAsync(bundle, repo, blobs, outDir, ct: ct));
            Assert.False(Directory.Exists(outDir));
        }

        // Case 2: Raw PEM private key in payload
        {
            var (_, repo, blobs) = await CreateVaultAsync("gitdir-fail-pem", ct);
            await SeedMachineAsync(repo, ct);
            var payload = Encoding.UTF8.GetBytes("-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\n-----END OPENSSH PRIVATE KEY-----\n");
            var blob = await blobs.PutAsync(payload, isDpapiProtected: false, ct);
            await SaveSimpleSnapshotAsync(repo, "snap-pem", SnapshotKind.Manual, DateTimeOffset.UtcNow, pinned: false, parentId: null, blob, "{{USERPROFILE}}/.ssh/id_rsa", ct);

            var bundle = (await repo.GetSnapshotAsync("snap-pem", ct))!;
            var outDir = Path.Combine(_tempRoot, "out-pem");
            await Assert.ThrowsAsync<GitDirExportSecurityException>(() =>
                exporter.ExportAsync(bundle, repo, blobs, outDir, ct: ct));
            Assert.False(Directory.Exists(outDir));
        }

        // Case 3: Unscrubbed secret in JSON payload
        {
            var (_, repo, blobs) = await CreateVaultAsync("gitdir-fail-secret", ct);
            await SeedMachineAsync(repo, ct);
            var payload = Encoding.UTF8.GetBytes("{\"api_key\":\"sk-live-super-secret-value\"}\n");
            var blob = await blobs.PutAsync(payload, isDpapiProtected: false, ct);
            await SaveSimpleSnapshotAsync(repo, "snap-secret", SnapshotKind.Manual, DateTimeOffset.UtcNow, pinned: false, parentId: null, blob, "{{APPDATA}}/app/config.json", ct);

            var bundle = (await repo.GetSnapshotAsync("snap-secret", ct))!;
            var outDir = Path.Combine(_tempRoot, "out-secret");
            await Assert.ThrowsAsync<GitDirExportSecurityException>(() =>
                exporter.ExportAsync(bundle, repo, blobs, outDir, ct: ct));
            Assert.False(Directory.Exists(outDir));
        }
    }

    [Fact]
    public async Task VaultGarbageCollector_AppliesKeepLastKeepMonthlyPinnedImmunityUndoRetentionAndOrphanCleanup()
    {
        var ct = TestContext.Current.CancellationToken;
        var (paths, repo, blobs) = await CreateVaultAsync("gc-retention", ct);
        await SeedMachineAsync(repo, ct);

        var now = new DateTimeOffset(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);

        // Shared blob referenced by both pruned & retained snapshots -> must survive with decremented ref_count.
        var sharedBlob = await blobs.PutAsync(Encoding.UTF8.GetBytes("shared-config-payload"), false, ct);
        // Exclusive blobs to verify orphan deletion.
        var oldOctExclusive = await blobs.PutAsync(Encoding.UTF8.GetBytes("october-only-payload"), false, ct);
        var oldNovExclusive = await blobs.PutAsync(Encoding.UTF8.GetBytes("november-older-payload"), false, ct);
        var oldUndoExclusive = await blobs.PutAsync(Encoding.UTF8.GetBytes("old-undo-only-payload"), false, ct);
        var pinnedExclusive = await blobs.PutAsync(Encoding.UTF8.GetBytes("pinned-sep-payload"), false, ct);

        // 1. Sep 2026 (pinned -> MUST survive regardless of keep-last/keep-monthly)
        await SaveSimpleSnapshotAsync(repo, "snap-sep-pinned", SnapshotKind.Manual, new DateTimeOffset(2026, 9, 10, 12, 0, 0, TimeSpan.Zero), pinned: true, parentId: null, pinnedExclusive, "cfg/sep.json", ct);
        // 2. Oct 2026 (unpinned, older than keep-monthly=2 -> PRUNE)
        await SaveSimpleSnapshotAsync(repo, "snap-oct-1", SnapshotKind.Manual, new DateTimeOffset(2026, 10, 5, 12, 0, 0, TimeSpan.Zero), pinned: false, parentId: "snap-sep-pinned", oldOctExclusive, "cfg/oct.json", ct);
        // 3. Nov 2026 older (same month as snap-nov-2 -> PRUNE)
        await SaveSimpleSnapshotAsync(repo, "snap-nov-1", SnapshotKind.Scheduled, new DateTimeOffset(2026, 11, 2, 12, 0, 0, TimeSpan.Zero), pinned: false, parentId: "snap-oct-1", oldNovExclusive, "cfg/nov1.json", ct);
        // 4. Nov 2026 newer (kept by keep-monthly=2; references sharedBlob and has parent_snapshot_id pointing to pruned snap-nov-1!)
        await SaveSimpleSnapshotAsync(repo, "snap-nov-2", SnapshotKind.Scheduled, new DateTimeOffset(2026, 11, 20, 12, 0, 0, TimeSpan.Zero), pinned: false, parentId: "snap-nov-1", sharedBlob, "cfg/shared.json", ct);
        // 5. Dec 2026 #1 (kept by keep-last=2; also references sharedBlob)
        await SaveSimpleSnapshotAsync(repo, "snap-dec-1", SnapshotKind.Manual, new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero), pinned: false, parentId: "snap-nov-2", sharedBlob, "cfg/shared.json", ct);
        // 6. Dec 2026 #2 (newest, kept by keep-last=2 & keep-monthly=2)
        await SaveSimpleSnapshotAsync(repo, "snap-dec-2", SnapshotKind.Manual, new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero), pinned: false, parentId: "snap-dec-1", sharedBlob, "cfg/shared.json", ct);
        // 7. Old pre_restore_undo (15 days old > 7-day window -> PRUNE)
        await SaveSimpleSnapshotAsync(repo, "undo-old", SnapshotKind.PreRestoreUndo, now.AddDays(-15), pinned: false, parentId: null, oldUndoExclusive, "cfg/undo-old.json", ct);
        // 8. Recent pre_restore_undo (2 days old <= 7-day window -> RETAIN)
        await SaveSimpleSnapshotAsync(repo, "undo-recent", SnapshotKind.PreRestoreUndo, now.AddDays(-2), pinned: false, parentId: null, sharedBlob, "cfg/shared.json", ct);

        // Also plant an unindexed orphan .blob file on disk to verify sweep.
        var unindexedPath = Path.Combine(paths.BlobsDir, "ff", "ee", $"{new string('f', 64)}.blob");
        Directory.CreateDirectory(Path.GetDirectoryName(unindexedPath)!);
        await File.WriteAllBytesAsync(unindexedPath, [1, 2, 3, 4], ct);

        var gc = new VaultGarbageCollector(paths, blobs);
        var gcOptions = new VaultGcOptions
        {
            KeepLast = 2,
            KeepMonthly = 2,
            UndoRetentionWindow = TimeSpan.FromDays(7),
            NowUtc = now
        };

        // Dry run first: must predict exact pruning without deleting anything.
        var dryRun = await gc.CollectAsync(gcOptions with { DryRun = true }, ct);
        Assert.True(dryRun.WasDryRun);
        Assert.Equal(["snap-nov-1", "snap-oct-1", "undo-old"], dryRun.PrunedSnapshotIds.OrderBy(static x => x, StringComparer.Ordinal).ToArray());
        Assert.Contains("snap-sep-pinned", dryRun.RetainedSnapshotIds);
        Assert.Contains("snap-nov-2", dryRun.RetainedSnapshotIds);
        Assert.Contains("snap-dec-1", dryRun.RetainedSnapshotIds);
        Assert.Contains("snap-dec-2", dryRun.RetainedSnapshotIds);
        Assert.Contains("undo-recent", dryRun.RetainedSnapshotIds);
        Assert.Equal(3, dryRun.OrphanedBlobSha256s.Count);
        Assert.Single(dryRun.SweptUnindexedBlobFiles);
        Assert.True(File.Exists(blobs.GetBlobPath(oldOctExclusive.Sha256)));
        Assert.True(File.Exists(unindexedPath));

        // Execute GC
        var result = await gc.CollectAsync(gcOptions, ct);
        Assert.False(result.WasDryRun);
        Assert.Equal(dryRun.PrunedSnapshotIds, result.PrunedSnapshotIds);
        Assert.Equal(dryRun.OrphanedBlobSha256s, result.OrphanedBlobSha256s);
        Assert.True(result.ReclaimedCompressedBytes > 0);

        // Pruned snapshots and their exclusive blobs are gone from DB and disk.
        Assert.Null(await repo.GetSnapshotAsync("snap-oct-1", ct));
        Assert.Null(await repo.GetSnapshotAsync("snap-nov-1", ct));
        Assert.Null(await repo.GetSnapshotAsync("undo-old", ct));
        Assert.False(File.Exists(blobs.GetBlobPath(oldOctExclusive.Sha256)));
        Assert.False(File.Exists(blobs.GetBlobPath(oldNovExclusive.Sha256)));
        Assert.False(File.Exists(blobs.GetBlobPath(oldUndoExclusive.Sha256)));
        Assert.False(File.Exists(unindexedPath));

        // Retained snapshots survive, parent_snapshot_id to pruned parent was cleared cleanly.
        var nov2 = await repo.GetSnapshotAsync("snap-nov-2", ct);
        Assert.NotNull(nov2);
        Assert.Null(nov2.Snapshot.ParentSnapshotId);

        Assert.NotNull(await repo.GetSnapshotAsync("snap-sep-pinned", ct));
        Assert.NotNull(await repo.GetSnapshotAsync("undo-recent", ct));

        // Shared blob ref_count reconciled accurately to 4 (nov-2, dec-1, dec-2, undo-recent) and file intact.
        var sharedMeta = await repo.GetBlobMetadataAsync(sharedBlob.Sha256, ct);
        Assert.NotNull(sharedMeta);
        Assert.Equal(4, sharedMeta.RefCount);
        Assert.True(await blobs.VerifyIntegrityAsync(sharedBlob.Sha256, ct));
        Assert.True(await blobs.VerifyIntegrityAsync(pinnedExclusive.Sha256, ct));
    }

    private async Task<(VaultPaths Paths, VaultRepository Repo, BlobStore Blobs)> CreateVaultAsync(string name, CancellationToken ct)
    {
        var paths = new VaultPaths(Path.Combine(_tempRoot, name));
        var repo = new VaultRepository(paths);
        await repo.InitializeAsync(ct);
        return (paths, repo, new BlobStore(paths));
    }

    private static Task SeedMachineAsync(VaultRepository repo, CancellationToken ct) =>
        repo.UpsertMachineAsync(
            new MachineRecord
            {
                MachineId = "machine-01",
                Hostname = "DEV-BOX",
                WindowsVersion = "10.0.26300.9974",
                Username = "alice",
                IsOfflineSource = false,
                FirstSeenUtc = DateTimeOffset.UtcNow
            },
            ct);

    private static Task SaveSimpleSnapshotAsync(
        VaultRepository repo,
        string snapshotId,
        SnapshotKind kind,
        DateTimeOffset createdUtc,
        bool pinned,
        string? parentId,
        BlobRecord blob,
        string logicalPath,
        CancellationToken ct) =>
        repo.SaveSnapshotAsync(
            new SnapshotRecord
            {
                SnapshotId = snapshotId,
                MachineId = "machine-01",
                Kind = kind,
                Label = snapshotId,
                Pinned = pinned,
                ParentSnapshotId = parentId,
                CreatedUtc = createdUtc,
                TotalRawBytes = blob.RawSizeBytes,
                TotalStoredBytes = blob.CompressedSizeBytes
            },
            [
                new SnapshotAdapterRecord
                {
                    SnapshotId = snapshotId,
                    AdapterId = "app-test",
                    AdapterVersion = "1.0.0",
                    Channel = "win32",
                    Status = AdapterCaptureStatus.Captured
                }
            ],
            [
                new SnapshotEntryRecord
                {
                    SnapshotId = snapshotId,
                    AdapterId = "app-test",
                    ItemId = "cfg",
                    LogicalPath = logicalPath,
                    EntryKind = EntryKind.File,
                    RawSha256 = blob.Sha256,
                    NormalizedSha256 = blob.Sha256,
                    RawSizeBytes = blob.RawSizeBytes
                }
            ],
            [],
            [blob],
            ct);
}

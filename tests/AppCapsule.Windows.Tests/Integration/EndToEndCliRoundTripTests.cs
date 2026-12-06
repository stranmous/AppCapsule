using System.Text;
using System.Text.Json;
using AppCapsule.Cli;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Vault;
using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using Win32Registry = Microsoft.Win32.Registry;

namespace AppCapsule.Windows.Tests.Integration;

/// <summary>
/// Exercises the complete live CLI workflow (<c>scan → capture → snapshots → drift → diff → restore --dry-run → restore --yes → undo</c>)
/// against real <see cref="LiveWindowsSource"/>, <see cref="WindowsRestoreTarget"/>, CAS vault, JSONC comment/secret preservation, and HKCU registry.
/// </summary>
public sealed class EndToEndCliRoundTripTests : IDisposable
{
    private const string AdapterId = "e2e-roundtrip-app";
    private const string InitialSecret = "initial-live-secret-token";
    private const string RotatedSecret = "live-rotated-secret-value";

    private static readonly JsonDocumentOptions JsoncParseOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private static readonly JsonSerializerOptions CamelCaseJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_E2E_Tests_{Guid.NewGuid():N}");

    private readonly string _registrySubKeyPath = $@"Software\AppCapsule_E2E_{Guid.NewGuid():N}";

    public EndToEndCliRoundTripTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Win32Registry.CurrentUser.DeleteSubKeyTree(_registrySubKeyPath, throwOnMissingSubKey: false);
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task FullRoundTrip_ScanCaptureDriftDiffDryRunRestoreAndUndo_WorksEndToEndWithLiveWindowsAndJsoncSecrets()
    {
        var ct = TestContext.Current.CancellationToken;

        var vaultDir = Path.Combine(_tempRoot, "vault");
        var customAdaptersDir = Path.Combine(vaultDir, "custom-adapters");
        var appDir = Path.Combine(_tempRoot, "app-config");
        var settingsPath = Path.Combine(appDir, "settings.jsonc");

        Directory.CreateDirectory(customAdaptersDir);
        Directory.CreateDirectory(appDir);

        await WriteCustomAdapterAsync(customAdaptersDir, appDir, settingsPath, ct);

        // Seed initial JSONC config (comments, trailing commas, excluded noise, nested setting, and secret).
        var initialJsonc = $$"""
            {
              // Initial top-level JSONC comment
              "theme": "obsidian-dark",
              "editor": {
                // Keep nested editor comment
                "fontSize": 14,
                "tabSize": 4,
                "lastCursor": { "line": 12, "column": 3 },
              },
              "lastWindowGeometry": "100,100,1280,720",
              "apiToken": "{{InitialSecret}}",
            }
            """;
        await File.WriteAllTextAsync(settingsPath, initialJsonc, Encoding.UTF8, ct);

        WriteRegistryState(
            displayTheme: "Obsidian",
            fontSize: 14,
            profileMode: "Standard",
            expandPath: @"%USERPROFILE%\e2e",
            preRestoreTempValue: null);

        // 1. Live `scan` detects the custom adapter cleanly alongside the 20 built-in adapters.
        var scanRun = await InvokeCliAsync(["scan", "--vault", vaultDir], ct);
        Assert.Equal(ExitCodes.Success, scanRun.ExitCode);
        Assert.Contains(AdapterId, scanRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Detected", scanRun.StdOut, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("portable", scanRun.StdOut, StringComparison.OrdinalIgnoreCase);

        // 2. `capture --apps e2e-roundtrip-app` creates pinned Snapshot 1 and scrubs apiToken in CAS.
        var captureRun = await InvokeCliAsync(
            ["capture", "--vault", vaultDir, "--apps", AdapterId, "--label", "e2e-baseline", "--pin"],
            ct);
        Assert.Equal(ExitCodes.Success, captureRun.ExitCode);
        Assert.Contains("Captured snapshot", captureRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("e2e-baseline", captureRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Restart E2E RoundTrip App after restore.", captureRun.StdOut, StringComparison.Ordinal);

        var paths = new VaultPaths(vaultDir);
        var repo = new VaultRepository(paths);
        var blobStore = new BlobStore(paths);

        var snap1 = Assert.Single(await repo.ListSnapshotsAsync(ct: ct));
        Assert.True(snap1.Pinned);
        Assert.Equal("e2e-baseline", snap1.Label);
        Assert.Equal(SnapshotKind.Manual, snap1.Kind);
        Assert.Contains(snap1.SnapshotId, captureRun.StdOut, StringComparison.Ordinal);

        await AssertCapturedSnapshotAsync(repo, blobStore, snap1.SnapshotId, ct);

        // 3. `snapshots` lists Snapshot 1 as pinned.
        var snapshotsBeforeRun = await InvokeCliAsync(["snapshots", "--vault", vaultDir], ct);
        Assert.Equal(ExitCodes.Success, snapshotsBeforeRun.ExitCode);
        Assert.Contains(snap1.SnapshotId, snapshotsBeforeRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Pinned", snapshotsBeforeRun.StdOut, StringComparison.Ordinal);

        // 4. Edit ONLY JSONC comments, key order, and excluded noise keys -> `drift --json` must report 0 drift.
        var noiseEditedJsonc = $$"""
            {
              // Reordered comment and noise-only edit before drift check
              "lastWindowGeometry": "400,300,1920,1080",
              "apiToken": "{{InitialSecret}}",
              "editor": {
                "lastCursor": { "line": 99, "column": 88 }, // inline noise comment
                "tabSize": 4,
                "fontSize": 14
              },
              "theme": "obsidian-dark"
            }
            """;
        await File.WriteAllTextAsync(settingsPath, noiseEditedJsonc, Encoding.UTF8, ct);

        var cleanDrift = await InvokeDriftJsonAsync(vaultDir, ct);
        Assert.Equal(snap1.SnapshotId, cleanDrift.BaselineSnapshotId);
        Assert.False(cleanDrift.HasDrift);
        Assert.Equal(2, cleanDrift.TotalChecked);
        Assert.Equal(2, cleanDrift.MatchedCount);
        Assert.Equal(0, cleanDrift.ModifiedCount);
        Assert.Equal(0, cleanDrift.DriftedCount);

        // 5. Mutate real settings, rotate live secret, add uncaptured sibling key, and mutate HKCU registry subtree.
        var preRestoreJsonc = $$"""
            {
              // Live user comment preserved across restore
              "lastWindowGeometry": "400,300,1920,1080",
              "theme": "solarized-light",
              "editor": {
                /* Keep nested block comment */
                "fontSize": 22,
                "tabSize": 4,
                "lastCursor": { "line": 99, "column": 88 }
              },
              "localOnlyFlag": true,
              "apiToken": "{{RotatedSecret}}"
            }
            """;
        await File.WriteAllTextAsync(settingsPath, preRestoreJsonc, Encoding.UTF8, ct);

        WriteRegistryState(
            displayTheme: "Solarized",
            fontSize: 22,
            profileMode: "Compact",
            expandPath: null,
            preRestoreTempValue: "pre-restore-only");

        // `diff <snap1> live` reports the modified dotted JSON key + HKCU changes without leaking secrets or noise.
        var diffRun = await InvokeCliAsync(["diff", snap1.SnapshotId, "live", "--vault", vaultDir], ct);
        Assert.Equal(ExitCodes.Success, diffRun.ExitCode);
        Assert.Contains("editor.fontSize", diffRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("theme", diffRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("solarized-light", diffRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("DisplayTheme", diffRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("FontSize", diffRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Profile.Mode", diffRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("PreRestoreTempValue", diffRun.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("lastWindowGeometry", diffRun.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("lastCursor", diffRun.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("apiToken", diffRun.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(InitialSecret, diffRun.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(RotatedSecret, diffRun.StdOut, StringComparison.Ordinal);

        // 6. `restore <snap1> --dry-run` previews without mutating disk, HKCU registry, or undo history.
        var dryRun = await InvokeCliAsync(["restore", snap1.SnapshotId, "--vault", vaultDir, "--dry-run"], ct);
        Assert.Equal(ExitCodes.Success, dryRun.ExitCode);
        Assert.Contains("Restore Preview", dryRun.StdOut, StringComparison.Ordinal);
        Assert.Contains(AdapterId, dryRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Files: 1, Registry: 1", dryRun.StdOut, StringComparison.Ordinal);

        Assert.Equal(preRestoreJsonc, await File.ReadAllTextAsync(settingsPath, ct));
        AssertRegistryState(
            expectedTheme: "Solarized",
            expectedFontSize: 22,
            expectedProfileMode: "Compact",
            expectedExpandPath: @"%USERPROFILE%\e2e",
            expectedPreRestoreTempValue: "pre-restore-only");
        Assert.Null(await repo.GetLatestUndoSnapshotAsync(ct));
        Assert.Empty(await new TxJournal(paths).ListAsync(ct));

        // 7. `restore <snap1> --yes` restores exact Snapshot 1 values while preserving JSONC comments + live secret.
        var restoreRun = await InvokeCliAsync(["restore", snap1.SnapshotId, "--vault", vaultDir, "--yes"], ct);
        Assert.Equal(ExitCodes.Success, restoreRun.ExitCode);
        Assert.Contains("Restore committed", restoreRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Files=1, Registry=1", restoreRun.StdOut, StringComparison.Ordinal);
        Assert.Contains("Pre-Restore Undo:", restoreRun.StdOut, StringComparison.Ordinal);

        var restoredJsonc = await File.ReadAllTextAsync(settingsPath, ct);
        AssertRestoredJsoncPreservedCommentsAndSecret(restoredJsonc);

        AssertRegistryState(
            expectedTheme: "Obsidian",
            expectedFontSize: 14,
            expectedProfileMode: "Standard",
            expectedExpandPath: @"%USERPROFILE%\e2e",
            expectedPreRestoreTempValue: null);

        var undoSnapshot = await repo.GetLatestUndoSnapshotAsync(ct);
        Assert.NotNull(undoSnapshot);
        Assert.Equal(SnapshotKind.PreRestoreUndo, undoSnapshot.Kind);
        Assert.Equal(snap1.SnapshotId, undoSnapshot.ParentSnapshotId);

        var snapshotsAfterRestore = await InvokeCliAsync(["snapshots", "--vault", vaultDir], ct);
        Assert.Equal(ExitCodes.Success, snapshotsAfterRestore.ExitCode);
        Assert.Contains("pre_restore_undo", snapshotsAfterRestore.StdOut, StringComparison.Ordinal);

        var postRestoreDrift = await InvokeDriftJsonAsync(vaultDir, ct);
        Assert.False(postRestoreDrift.HasDrift);
        Assert.Equal(0, postRestoreDrift.DriftedCount);

        // 8. `undo` reverts both disk JSONC file and HKCU registry subtree cleanly to exact pre-restore state.
        var undoRun = await InvokeCliAsync(["undo", "--vault", vaultDir], ct);
        Assert.Equal(ExitCodes.Success, undoRun.ExitCode);
        Assert.Contains("Rollback complete", undoRun.StdOut, StringComparison.Ordinal);

        Assert.Equal(preRestoreJsonc, await File.ReadAllTextAsync(settingsPath, ct));
        AssertRegistryState(
            expectedTheme: "Solarized",
            expectedFontSize: 22,
            expectedProfileMode: "Compact",
            expectedExpandPath: @"%USERPROFILE%\e2e",
            expectedPreRestoreTempValue: "pre-restore-only");

        // Subsequent `undo` has nothing left to roll back and exits cleanly with ValidationFailed (2).
        var secondUndoRun = await InvokeCliAsync(["undo", "--vault", vaultDir], ct);
        Assert.Equal(ExitCodes.ValidationFailed, secondUndoRun.ExitCode);
    }

    private async Task WriteCustomAdapterAsync(
        string customAdaptersDir,
        string appDir,
        string settingsPath,
        CancellationToken ct)
    {
        var yamlAppDir = EscapeYamlDoubleQuoted(appDir.Replace('\\', '/'));
        var yamlSettingsPath = EscapeYamlDoubleQuoted(settingsPath.Replace('\\', '/'));
        var yamlRegKey = EscapeYamlDoubleQuoted($@"HKCU\{_registrySubKeyPath}");

        var adapterYaml = $"""
            schemaVersion: 1
            id: {AdapterId}
            name: E2E RoundTrip App
            version: "1.0.0"
            category: utility
            supportLevel: verified
            requiresElevation: false

            channels:
              portable:
                detect:
                  paths:
                    - "{yamlAppDir}"

            items:
              - id: settings
                type: json-subset
                restoreMode: merge
                path: "{yamlSettingsPath}"
                includeKeys:
                  - theme
                  - editor
                  - apiToken
                excludeKeys:
                  - lastWindowGeometry
                  - editor.lastCursor

              - id: reg-prefs
                type: registry-subtree
                restoreMode: replace
                registryKey: "{yamlRegKey}"

            postRestoreNotes:
              - Restart E2E RoundTrip App after restore.
            """;

        await File.WriteAllTextAsync(
            Path.Combine(customAdaptersDir, $"{AdapterId}.yaml"),
            adapterYaml,
            Encoding.UTF8,
            ct);
    }

    private static async Task AssertCapturedSnapshotAsync(
        VaultRepository repo,
        BlobStore blobStore,
        string snapshotId,
        CancellationToken ct)
    {
        var bundle = await repo.GetSnapshotAsync(snapshotId, ct);
        Assert.NotNull(bundle);
        Assert.Equal(2, bundle.Entries.Count);

        var settingsEntry = Assert.Single(bundle.Entries, static e => e.ItemId == "settings");
        Assert.True(settingsEntry.ContainsSecretsScrubbed);

        var capturedSettingsText = Encoding.UTF8.GetString(await blobStore.GetAsync(settingsEntry.RawSha256, ct));
        Assert.Contains("[SCRUBBED_BY_APPCAPSULE]", capturedSettingsText, StringComparison.Ordinal);
        Assert.DoesNotContain(InitialSecret, capturedSettingsText, StringComparison.Ordinal);
        Assert.DoesNotContain("lastWindowGeometry", capturedSettingsText, StringComparison.Ordinal);
        Assert.DoesNotContain("lastCursor", capturedSettingsText, StringComparison.Ordinal);

        using var capturedDoc = JsonDocument.Parse(capturedSettingsText);
        Assert.Equal("obsidian-dark", capturedDoc.RootElement.GetProperty("theme").GetString());
        Assert.Equal(14, capturedDoc.RootElement.GetProperty("editor").GetProperty("fontSize").GetInt32());
        Assert.Equal("[SCRUBBED_BY_APPCAPSULE]", capturedDoc.RootElement.GetProperty("apiToken").GetString());
    }

    private static void AssertRestoredJsoncPreservedCommentsAndSecret(string restoredJsonc)
    {
        Assert.Contains("// Live user comment preserved across restore", restoredJsonc, StringComparison.Ordinal);
        Assert.Contains("/* Keep nested block comment */", restoredJsonc, StringComparison.Ordinal);
        Assert.Contains($"\"apiToken\": \"{RotatedSecret}\"", restoredJsonc, StringComparison.Ordinal);
        Assert.DoesNotContain("[SCRUBBED_BY_APPCAPSULE]", restoredJsonc, StringComparison.Ordinal);
        Assert.DoesNotContain(InitialSecret, restoredJsonc, StringComparison.Ordinal);

        using var restoredDoc = JsonDocument.Parse(restoredJsonc, JsoncParseOptions);
        Assert.Equal("obsidian-dark", restoredDoc.RootElement.GetProperty("theme").GetString());
        Assert.Equal(14, restoredDoc.RootElement.GetProperty("editor").GetProperty("fontSize").GetInt32());
        Assert.Equal(4, restoredDoc.RootElement.GetProperty("editor").GetProperty("tabSize").GetInt32());
        Assert.Equal("400,300,1920,1080", restoredDoc.RootElement.GetProperty("lastWindowGeometry").GetString());
        Assert.True(restoredDoc.RootElement.GetProperty("localOnlyFlag").GetBoolean());
        Assert.Equal(RotatedSecret, restoredDoc.RootElement.GetProperty("apiToken").GetString());
    }

    private void WriteRegistryState(
        string displayTheme,
        int fontSize,
        string profileMode,
        string? expandPath,
        string? preRestoreTempValue)
    {
        using var rootKey = Win32Registry.CurrentUser.CreateSubKey(_registrySubKeyPath, writable: true);
        Assert.NotNull(rootKey);
        rootKey.SetValue("DisplayTheme", displayTheme, RegistryValueKind.String);
        rootKey.SetValue("FontSize", fontSize, RegistryValueKind.DWord);

        if (expandPath is not null)
        {
            rootKey.SetValue("ExpandPath", expandPath, RegistryValueKind.ExpandString);
        }

        if (preRestoreTempValue is not null)
        {
            rootKey.SetValue("PreRestoreTempValue", preRestoreTempValue, RegistryValueKind.String);
        }

        using var profileKey = rootKey.CreateSubKey("Profile", writable: true);
        Assert.NotNull(profileKey);
        profileKey.SetValue("Mode", profileMode, RegistryValueKind.String);
    }

    private void AssertRegistryState(
        string expectedTheme,
        int expectedFontSize,
        string expectedProfileMode,
        string expectedExpandPath,
        string? expectedPreRestoreTempValue)
    {
        using var rootKey = Win32Registry.CurrentUser.OpenSubKey(_registrySubKeyPath, writable: false);
        Assert.NotNull(rootKey);
        Assert.Equal(expectedTheme, rootKey.GetValue("DisplayTheme"));
        Assert.Equal(expectedFontSize, rootKey.GetValue("FontSize"));
        Assert.Equal(RegistryValueKind.ExpandString, rootKey.GetValueKind("ExpandPath"));
        Assert.Equal(
            expectedExpandPath,
            rootKey.GetValue("ExpandPath", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
        Assert.Equal(expectedPreRestoreTempValue, rootKey.GetValue("PreRestoreTempValue"));

        using var profileKey = rootKey.OpenSubKey("Profile", writable: false);
        Assert.NotNull(profileKey);
        Assert.Equal(expectedProfileMode, profileKey.GetValue("Mode"));
    }

    private static async Task<DriftReportJson> InvokeDriftJsonAsync(string vaultDir, CancellationToken ct)
    {
        var run = await InvokeCliAsync(["drift", "--vault", vaultDir, "--json"], ct);
        Assert.Equal(ExitCodes.Success, run.ExitCode);
        Assert.Empty(run.StdErr.Trim());
        Assert.DoesNotContain("\u001b[", run.StdOut, StringComparison.Ordinal);

        var report = JsonSerializer.Deserialize<DriftReportJson>(run.StdOut, CamelCaseJsonOptions);
        Assert.NotNull(report);
        return report;
    }

    private static async Task<CliRunResult> InvokeCliAsync(string[] args, CancellationToken ct)
    {
        using var stdOut = new StringWriter();
        using var stdErr = new StringWriter();

        var rootCommand = Program.BuildRootCommand();
        var exitCode = await rootCommand.Parse(args).InvokeAsync(
            new System.CommandLine.InvocationConfiguration
            {
                Output = stdOut,
                Error = stdErr
            },
            ct);

        return new CliRunResult(exitCode, stdOut.ToString(), stdErr.ToString());
    }

    private static string EscapeYamlDoubleQuoted(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("\"", "\\\"", StringComparison.Ordinal);

    private sealed record CliRunResult(int ExitCode, string StdOut, string StdErr);
}

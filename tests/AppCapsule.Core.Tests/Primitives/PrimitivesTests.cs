using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Core.Tests.Primitives;

public sealed class PrimitivesTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_PrimitivesTests_{Guid.NewGuid():N}");

    public PrimitivesTests()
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
    public async Task FileGlobPrimitive_RejectsFileOver50MiB_UnlessAllowLargeAssetsTrue()
    {
        var ct = TestContext.Current.CancellationToken;
        Assert.Equal(52_428_800L, FileGlobPrimitive.MaxDefaultFileBytes);

        var source = new InMemoryCaptureSource();
        source.AddVirtualSizedFile(@"C:\Source\AppData\Roaming\BigApp\small.json", "{\"ok\":true}"u8.ToArray(), 11);
        source.AddVirtualSizedFile(@"C:\Source\AppData\Roaming\BigApp\huge.bin", [1, 2, 3, 4], FileGlobPrimitive.MaxDefaultFileBytes + 1);

        var manifest = CreateManifest("big-app");
        var primitive = new FileGlobPrimitive();
        var tokenization = source.BuildTokenizationContext();

        var cappedItem = new AdapterItem
        {
            Id = "assets-capped",
            Type = PrimitiveType.FileGlob,
            Path = "%APPDATA%/BigApp",
            Include = ["**/*"],
            AllowLargeAssets = false
        };

        var cappedResult = await primitive.CaptureAsync(manifest, cappedItem, source, tokenization, ct);
        Assert.True(cappedResult.IsPartial);
        Assert.Single(cappedResult.Warnings);
        Assert.Contains("50 MiB", cappedResult.Warnings[0], StringComparison.OrdinalIgnoreCase);
        var onlySmall = Assert.Single(cappedResult.Payloads);
        Assert.EndsWith("/small.json", onlySmall.LogicalPath, StringComparison.Ordinal);

        // Now verify allowLargeAssets: true captures the oversized file without warning.
        var realLargeFile = Path.Combine(_tempRoot, "large-50mib.bin");
        await using (var fs = new FileStream(realLargeFile, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.SetLength(FileGlobPrimitive.MaxDefaultFileBytes + 1);
        }

        var largeSource = new InMemoryCaptureSource();
        largeSource.AddDiskBackedFile(@"C:\Source\AppData\Roaming\BigApp\huge.bin", realLargeFile);

        var allowedItem = cappedItem with { Id = "assets-allowed", AllowLargeAssets = true };
        var allowedResult = await primitive.CaptureAsync(manifest, allowedItem, largeSource, largeSource.BuildTokenizationContext(), ct);
        Assert.False(allowedResult.IsPartial);
        Assert.Empty(allowedResult.Warnings);
        var largePayload = Assert.Single(allowedResult.Payloads);
        Assert.Equal(FileGlobPrimitive.MaxDefaultFileBytes + 1, largePayload.ContentBytes.LongLength);
    }

    [Fact]
    public async Task FileGlobPrimitive_AppliesExcludeGlobs_ScrubsSecrets_AndRewritesPathsOnRestore()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\ObsApp\scenes\main.json",
            """
            {
              "scenePath": "C:\\Source\\AppData\\Roaming\\ObsApp\\media.png",
              "api_key": "sk-live-secret"
            }
            """);
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\ObsApp\profiles\service.json",
            """{"key": "live-stream-key"}""");

        var manifest = CreateManifest("obs-app");
        var item = new AdapterItem
        {
            Id = "configs",
            Type = PrimitiveType.FileGlob,
            Path = "%APPDATA%/ObsApp",
            Include = ["**/*"],
            Exclude = ["**/service.json"],
            RewritePaths = true
        };

        var primitive = new FileGlobPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var payload = Assert.Single(capture.Payloads);
        Assert.True(payload.ContainsSecretsScrubbed);
        Assert.NotEmpty(capture.Checklist);
        var capturedText = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.Contains("{{APPDATA}}", capturedText, StringComparison.Ordinal);
        Assert.Contains(SecretScanner.ScrubSentinel, capturedText, StringComparison.Ordinal);
        Assert.DoesNotContain("sk-live-secret", capturedText, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var write = Assert.Single(stage.FileWrites);
        Assert.Equal(@"C:\Target\AppData\Roaming\ObsApp\scenes\main.json", write.TargetPath);
        Assert.Equal(RestoreMode.Replace, write.Mode);
        var restoredText = Encoding.UTF8.GetString(write.ContentBytes);
        Assert.Contains(@"C:\\Target\\AppData\\Roaming\\ObsApp\\media.png", restoredText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SqliteKvPrimitive_MergeRestore_ProducesTargetedUpsertInstructionsAndPreservesLocalRows()
    {
        var ct = TestContext.Current.CancellationToken;
        var sourceDbPath = Path.Combine(_tempRoot, "source-state.vscdb");
        var targetDbPath = Path.Combine(_tempRoot, "target-state.vscdb");

        CreateKvDatabase(sourceDbPath, new Dictionary<string, string>
        {
            ["workbench.colorTheme"] = "\"Default Dark+\"",
            ["workbench.iconTheme"] = "\"vs-seti\"",
            ["history.recentlyOpened"] = "[\"C:/secret/project\"]",
            ["github.oauth_token"] = "gho_supersecret"
        });

        CreateKvDatabase(targetDbPath, new Dictionary<string, string>
        {
            ["workbench.colorTheme"] = "\"Default Light+\"",
            ["local.machineGuid"] = "\"machine-specific-keep-me\"",
            ["github.oauth_token"] = "gho_target_live_secret"
        });

        var source = new InMemoryCaptureSource();
        source.AddSqliteDb(@"C:\Source\AppData\Roaming\Code\User\globalStorage\state.vscdb", File.ReadAllBytes(sourceDbPath));

        var manifest = CreateManifest("vscode");
        var item = new AdapterItem
        {
            Id = "state-db",
            Type = PrimitiveType.SqliteKv,
            Path = "%APPDATA%/Code/User/globalStorage/state.vscdb",
            Table = "ItemTable",
            IncludeKeyPrefixes = ["workbench.", "github."],
            ExcludeKeyPrefixes = ["history."]
        };

        var primitive = new SqliteKvPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var payload = Assert.Single(capture.Payloads);
        Assert.Equal(EntryKind.File, payload.EntryKind);
        Assert.Equal(SemanticFormat.SqliteKv, payload.SemanticFormat);
        Assert.True(payload.ContainsSecretsScrubbed);

        var capturedJson = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.Contains("workbench.colorTheme", capturedJson, StringComparison.Ordinal);
        Assert.Contains("workbench.iconTheme", capturedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("history.recentlyOpened", capturedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("gho_supersecret", capturedJson, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");

        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        Assert.Empty(stage.FileWrites);
        var batch = Assert.Single(stage.SqliteUpserts);
        Assert.Equal(@"C:\Target\AppData\Roaming\Code\User\globalStorage\state.vscdb", batch.DatabasePath);
        Assert.Equal("ItemTable", batch.TableName);
        Assert.Equal(RestoreMode.Merge, batch.Mode);
        Assert.Equal("\"Default Dark+\"", batch.Entries["workbench.colorTheme"]);
        Assert.Equal("\"vs-seti\"", batch.Entries["workbench.iconTheme"]);
        Assert.False(batch.Entries.ContainsKey("github.oauth_token"));

        // Apply the staged upsert batch to the real target SQLite DB and verify local rows + secrets survive.
        ApplySqliteUpsertBatch(targetDbPath, batch);
        var targetRows = ReadKvDatabase(targetDbPath);
        Assert.Equal("\"Default Dark+\"", targetRows["workbench.colorTheme"]);
        Assert.Equal("\"vs-seti\"", targetRows["workbench.iconTheme"]);
        Assert.Equal("\"machine-specific-keep-me\"", targetRows["local.machineGuid"]);
        Assert.Equal("gho_target_live_secret", targetRows["github.oauth_token"]);
    }

    [Fact]
    public async Task IniSectionPrimitive_MergeRestore_PreservesCommentsAndUncapturedSections()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\ObsStudio\global.ini",
            """
            [General]
            Name=StudioProfile
            LastVersion=30.0.0
            [Video]
            BaseCX=1920
            [RecentFiles]
            File1=C:\temp\clip.mp4
            [Auth]
            oauth=ya29.source-secret
            """);

        var manifest = CreateManifest("obs-studio");
        var item = new AdapterItem
        {
            Id = "global-ini",
            Type = PrimitiveType.IniSection,
            Path = "%APPDATA%/ObsStudio/global.ini",
            ExcludeSections = ["RecentFiles"],
            ExcludeKeys = ["General/LastVersion"]
        };

        var primitive = new IniSectionPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var payload = Assert.Single(capture.Payloads);
        Assert.Equal(SemanticFormat.Ini, payload.SemanticFormat);
        Assert.True(payload.ContainsSecretsScrubbed);
        var capturedIni = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.DoesNotContain("RecentFiles", capturedIni, StringComparison.Ordinal);
        Assert.DoesNotContain("LastVersion", capturedIni, StringComparison.Ordinal);
        Assert.DoesNotContain("ya29.source-secret", capturedIni, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\ObsStudio\global.ini",
            """
            ; User header comment
            [General]
            Name=OldProfile
            LastVersion=31.0.0
            # Keep local key inside General
            CustomFlag=true

            [LocalMachineOnly]
            MonitorId=DISPLAY1

            [Auth]
            oauth=live-target-oauth
            """);

        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var write = Assert.Single(stage.FileWrites);
        var mergedIni = Encoding.UTF8.GetString(write.ContentBytes);

        Assert.Contains("; User header comment", mergedIni, StringComparison.Ordinal);
        Assert.Contains("# Keep local key inside General", mergedIni, StringComparison.Ordinal);
        Assert.Contains("Name=StudioProfile", mergedIni, StringComparison.Ordinal);
        Assert.Contains("LastVersion=31.0.0", mergedIni, StringComparison.Ordinal);
        Assert.Contains("CustomFlag=true", mergedIni, StringComparison.Ordinal);
        Assert.Contains("[LocalMachineOnly]", mergedIni, StringComparison.Ordinal);
        Assert.Contains("MonitorId=DISPLAY1", mergedIni, StringComparison.Ordinal);
        Assert.Contains("[Video]", mergedIni, StringComparison.Ordinal);
        Assert.Contains("BaseCX=1920", mergedIni, StringComparison.Ordinal);
        Assert.Contains("oauth=live-target-oauth", mergedIni, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, mergedIni, StringComparison.Ordinal);
    }

    [Fact]
    public async Task XmlXPathPrimitive_MergeRestore_UpdatesMatchedNodesWithoutWipingSiblings()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\Notepad++\config.xml",
            """
            <?xml version="1.0" encoding="utf-8"?>
            <NotepadPlus>
              <GUIConfigs>
                <GUIConfig name="DarkMode" enable="yes" colorTone="2" />
                <GUIConfig name="ScintillaPrimaryView" lineNumberMargin="show" />
                <GUIConfig name="AppPosition" x="10" y="20" />
              </GUIConfigs>
              <History nbMaxFile="10">
                <File filename="C:\source-only.txt" />
              </History>
            </NotepadPlus>
            """);

        var manifest = CreateManifest("notepadplusplus");
        var item = new AdapterItem
        {
            Id = "gui-config",
            Type = PrimitiveType.XmlXPath,
            Path = "%APPDATA%/Notepad++/config.xml",
            XPaths =
            [
                "/NotepadPlus/GUIConfigs/GUIConfig[@name='DarkMode']",
                "/NotepadPlus/GUIConfigs/GUIConfig[@name='ScintillaPrimaryView']"
            ]
        };

        var primitive = new XmlXPathPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var payload = Assert.Single(capture.Payloads);
        Assert.Equal(SemanticFormat.Xml, payload.SemanticFormat);
        var capturedXml = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.Contains("DarkMode", capturedXml, StringComparison.Ordinal);
        Assert.Contains("ScintillaPrimaryView", capturedXml, StringComparison.Ordinal);
        Assert.DoesNotContain("AppPosition", capturedXml, StringComparison.Ordinal);
        Assert.DoesNotContain("source-only.txt", capturedXml, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\Notepad++\config.xml",
            """
            <?xml version="1.0" encoding="utf-8"?>
            <NotepadPlus>
              <!-- Target comment -->
              <GUIConfigs>
                <GUIConfig name="DarkMode" enable="no" colorTone="0" />
                <GUIConfig name="AppPosition" x="400" y="300" />
              </GUIConfigs>
              <History nbMaxFile="5">
                <File filename="C:\target-local.txt" />
              </History>
            </NotepadPlus>
            """);

        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var write = Assert.Single(stage.FileWrites);
        var mergedXml = Encoding.UTF8.GetString(write.ContentBytes);
        Assert.Contains("<!-- Target comment -->", mergedXml, StringComparison.Ordinal);

        var doc = XDocument.Parse(mergedXml);
        var guiConfigs = doc.Root!.Element("GUIConfigs")!.Elements("GUIConfig").ToList();
        var darkMode = Assert.Single(guiConfigs, e => e.Attribute("name")?.Value == "DarkMode");
        Assert.Equal("yes", darkMode.Attribute("enable")?.Value);
        Assert.Equal("2", darkMode.Attribute("colorTone")?.Value);

        var scintilla = Assert.Single(guiConfigs, e => e.Attribute("name")?.Value == "ScintillaPrimaryView");
        Assert.Equal("show", scintilla.Attribute("lineNumberMargin")?.Value);

        var appPosition = Assert.Single(guiConfigs, e => e.Attribute("name")?.Value == "AppPosition");
        Assert.Equal("400", appPosition.Attribute("x")?.Value);

        var historyFile = doc.Root.Element("History")!.Element("File");
        Assert.Equal(@"C:\target-local.txt", historyFile!.Attribute("filename")?.Value);
    }

    [Fact]
    public async Task JsonSubsetPrimitive_CaptureAndMergeRestore_PreservesCommentsAndTargetSecrets()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\Code\User\settings.json",
            """
            {
              // source comment
              "editor.fontSize": 16,
              "window.zoomLevel": 2,
              "apiToken": "source-secret",
              "uncaptured": "skip-me"
            }
            """);

        var manifest = CreateManifest("vscode");
        var item = new AdapterItem
        {
            Id = "settings",
            Type = PrimitiveType.JsonSubset,
            Path = "%APPDATA%/Code/User/settings.json",
            IncludeKeys = ["editor.*", "apiToken"],
            ExcludeKeys = ["window.zoomLevel"]
        };

        var primitive = new JsonSubsetPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var payload = Assert.Single(capture.Payloads);
        Assert.Equal(SemanticFormat.Json, payload.SemanticFormat);
        Assert.True(payload.ContainsSecretsScrubbed);
        var capturedJson = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.DoesNotContain("source-secret", capturedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("uncaptured", capturedJson, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\Code\User\settings.json",
            """
            {
              // user target comment
              "editor.fontSize": 14,
              "apiToken": "live-target-secret",
              "localOnly": true,
            }
            """);

        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var write = Assert.Single(stage.FileWrites);
        var restored = Encoding.UTF8.GetString(write.ContentBytes);
        Assert.Contains("// user target comment", restored, StringComparison.Ordinal);
        Assert.Contains("\"apiToken\": \"live-target-secret\"", restored, StringComparison.Ordinal);
        Assert.Contains("\"editor.fontSize\": 16,", restored, StringComparison.Ordinal);
        Assert.Contains("\"localOnly\": true,", restored, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RegistrySubtreePrimitive_MatchesSemanticNormalizerSchema_AndSkipsScrubbedSecretsOnRestore()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddRegistryTree(
            RegistryRoot.Hkcu,
            @"Software\ExampleApp",
            new RegistryTreeSnapshot(
                @"HKCU\Software\ExampleApp",
                new Dictionary<string, IReadOnlyList<RegistryValueEntry>>
                {
                    [""] =
                    [
                        new RegistryValueEntry("Lang", RegistryValueKind.String, "en"),
                        new RegistryValueEntry("WindowWidth", RegistryValueKind.DWord, "1200"),
                        new RegistryValueEntry("RefreshToken", RegistryValueKind.String, "rt-source-secret"),
                        new RegistryValueEntry("LastOpened", RegistryValueKind.String, "2026-12-01")
                    ],
                    ["Paths"] =
                    [
                        new RegistryValueEntry("ExportDir", RegistryValueKind.ExpandString, @"C:\Source\Users\Alice\Exports")
                    ]
                }));

        var manifest = CreateManifest("example-app");
        var item = new AdapterItem
        {
            Id = "reg-settings",
            Type = PrimitiveType.RegistrySubtree,
            RegistryKey = @"HKCU\Software\ExampleApp",
            ExcludeValues = ["LastOpened"],
            RewritePaths = true
        };

        var primitive = new RegistrySubtreePrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var payload = Assert.Single(capture.Payloads);
        Assert.Equal(EntryKind.Registry, payload.EntryKind);
        Assert.Equal(SemanticFormat.Registry, payload.SemanticFormat);
        Assert.True(payload.ContainsSecretsScrubbed);

        var json = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.DoesNotContain("rt-source-secret", json, StringComparison.Ordinal);
        Assert.DoesNotContain("LastOpened", json, StringComparison.Ordinal);
        Assert.Contains("{{USERPROFILE}}", json, StringComparison.Ordinal);

        // Must match SemanticNormalizer.TryParseRegistrySnapshot schema cleanly.
        var normalizer = new SemanticNormalizer();
        var normalized = normalizer.Normalize(json, SemanticFormat.Registry, SemanticNormalizationOptions.Empty);
        Assert.Contains("\"RootPath\":\"hkcu\\\\software\\\\exampleapp\"", normalized, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var op = Assert.Single(stage.RegistryOperations);
        Assert.Equal(RegistryRoot.Hkcu, op.Root);
        Assert.Equal(@"Software\ExampleApp", op.SubKeyPath);
        Assert.Equal(RestoreMode.Merge, op.Mode);
        Assert.DoesNotContain(op.Tree.Keys[""], e => e.Name == "RefreshToken");
        var exportDir = Assert.Single(op.Tree.Keys["Paths"], e => e.Name == "ExportDir");
        Assert.Equal(@"C:\Target\Users\Bob\Exports", exportDir.ValueData);
    }

    [Fact]
    public async Task RegistrySubtreePrimitive_IncludeValues_CapturesOnlyWhitelistedValues_DropsEmptySubkeys_AndSkipsWhenAbsent()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddRegistryTree(
            RegistryRoot.Hklm,
            @"SYSTEM\CurrentControlSet\Control\FileSystem",
            new RegistryTreeSnapshot(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\FileSystem",
                new Dictionary<string, IReadOnlyList<RegistryValueEntry>>
                {
                    [""] =
                    [
                        new RegistryValueEntry("LongPathsEnabled", RegistryValueKind.DWord, "1"),
                        new RegistryValueEntry("NtfsDisableLastAccessUpdate", RegistryValueKind.DWord, "1"),
                        new RegistryValueEntry("FilterSupportedFeaturesMode", RegistryValueKind.DWord, "0")
                    ],
                    ["EmptyOrUnrelatedSubkey"] =
                    [
                        new RegistryValueEntry("OtherVal", RegistryValueKind.DWord, "2")
                    ]
                }));

        var manifest = CreateManifest("system-explorer-tweaks");
        var item = new AdapterItem
        {
            Id = "filesystem-long-paths",
            Type = PrimitiveType.RegistrySubtree,
            RestoreMode = RestoreMode.Merge,
            RegistryKey = @"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
            IncludeValues = ["LongPathsEnabled"]
        };

        var primitive = new RegistrySubtreePrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);
        var payload = Assert.Single(capture.Payloads);

        var json = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.Contains("LongPathsEnabled", json, StringComparison.Ordinal);
        Assert.DoesNotContain("NtfsDisableLastAccessUpdate", json, StringComparison.Ordinal);
        Assert.DoesNotContain("EmptyOrUnrelatedSubkey", json, StringComparison.Ordinal);

        // When none of the whitelisted includeValues exist on source, capture returns 0 payloads.
        var emptySource = new InMemoryCaptureSource();
        emptySource.AddRegistryTree(
            RegistryRoot.Hklm,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
            new RegistryTreeSnapshot(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
                new Dictionary<string, IReadOnlyList<RegistryValueEntry>>
                {
                    [""] = [new RegistryValueEntry("UnrelatedFlag", RegistryValueKind.DWord, "0")]
                }));
        var devItem = new AdapterItem
        {
            Id = "developer-mode",
            Type = PrimitiveType.RegistrySubtree,
            RestoreMode = RestoreMode.Merge,
            RegistryKey = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock",
            IncludeValues = ["AllowDevelopmentWithoutDevLicense", "AllowAllTrustedApps"]
        };

        var absentCapture = await primitive.CaptureAsync(manifest, devItem, emptySource, emptySource.BuildTokenizationContext(), ct);
        Assert.Empty(absentCapture.Payloads);
    }

    [Fact]
    public async Task CliInventoryPrimitive_SkipsOffline_AndComparesTargetOnRestore()
    {
        var ct = TestContext.Current.CancellationToken;
        var manifest = CreateManifest("vscode");
        var item = new AdapterItem
        {
            Id = "extensions",
            Type = PrimitiveType.CliInventory,
            Executable = "code",
            Args = "--list-extensions"
        };

        var primitive = new CliInventoryPrimitive();

        var offlineSource = new InMemoryCaptureSource(sourceKind: SourceKind.OfflineDrive);
        var offlineCapture = await primitive.CaptureAsync(manifest, item, offlineSource, offlineSource.BuildTokenizationContext(), ct);
        Assert.True(offlineCapture.SkippedOffline);
        Assert.Empty(offlineCapture.Payloads);

        var liveSource = new InMemoryCaptureSource(cliHandler: (_, _) =>
            new CliExecutionResult(0, "ms-dotnettools.csharp\nredhat.vscode-yaml\n", string.Empty, false));
        var liveCapture = await primitive.CaptureAsync(manifest, item, liveSource, liveSource.BuildTokenizationContext(), ct);
        Assert.False(liveCapture.SkippedOffline);
        var payload = Assert.Single(liveCapture.Payloads);
        Assert.Equal(EntryKind.CliInventory, payload.EntryKind);

        var targetSource = new InMemoryCaptureSource(cliHandler: (_, _) =>
            new CliExecutionResult(0, "ms-dotnettools.csharp\n", string.Empty, false));
        var stage = await primitive.StageRestoreAsync(manifest, item, liveCapture.Payloads, targetSource, new Dictionary<string, string>(), ct);
        var missing = Assert.Single(stage.RecommendedCommands);
        Assert.Contains("redhat.vscode-yaml", missing, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliInventoryPrimitive_WslListVerbose_StripsHeadersDefaultMarkerAndNulls_AndNormalizesStateDrift()
    {
        var ct = TestContext.Current.CancellationToken;
        var manifest = CreateManifest("system-wsl");
        var item = new AdapterItem
        {
            Id = "wsl-distros",
            Type = PrimitiveType.CliInventory,
            Executable = "wsl",
            Args = "--list --verbose"
        };

        var primitive = new CliInventoryPrimitive();

        const string sourceOutput =
            "\uFEFF  N\0A\0M\0E\0      S\0T\0A\0T\0E\0           V\0E\0R\0S\0I\0O\0N\0\r\n" +
            "* Ubuntu-24.04      Running         2\r\n" +
            "  Debian            Stopped         2\r\n";

        var source = new InMemoryCaptureSource(cliHandler: (_, _) =>
            new CliExecutionResult(0, sourceOutput, string.Empty, false));
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var payload = Assert.Single(capture.Payloads);
        var capturedText = Encoding.UTF8.GetString(payload.ContentBytes);
        Assert.DoesNotContain('\0', capturedText);
        Assert.DoesNotContain('\uFEFF', capturedText);
        Assert.DoesNotContain("NAME", capturedText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("*", capturedText, StringComparison.Ordinal);
        Assert.DoesNotContain("Running", capturedText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Stopped", capturedText, StringComparison.OrdinalIgnoreCase);

        var capturedLines = capturedText.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(["Debian", "Ubuntu-24.04"], capturedLines);

        // State/default-marker flip on an identical distro set produces identical normalized capture bytes (no drift).
        const string flippedStateOutput =
            "  NAME              STATE           VERSION\r\n" +
            "  Ubuntu-24.04      Stopped         2\r\n" +
            "* Debian            Running         2\r\n";

        var flippedSource = new InMemoryCaptureSource(cliHandler: (_, _) =>
            new CliExecutionResult(0, flippedStateOutput, string.Empty, false));
        var flippedCapture = await primitive.CaptureAsync(manifest, item, flippedSource, flippedSource.BuildTokenizationContext(), ct);
        Assert.Equal(capturedText, Encoding.UTF8.GetString(Assert.Single(flippedCapture.Payloads).ContentBytes));

        // Restore against target having only Ubuntu-24.04 (Stopped, no *) treats it as installed and suggests Debian.
        var targetWithUbuntuOnly = new InMemoryCaptureSource(cliHandler: (_, _) =>
            new CliExecutionResult(
                0,
                "  NAME              STATE           VERSION\r\n  Ubuntu-24.04      Stopped         2\r\n",
                string.Empty,
                false));

        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            targetWithUbuntuOnly,
            new Dictionary<string, string>(),
            ct);

        var recommended = Assert.Single(stage.RecommendedCommands);
        Assert.Equal("wsl --install -d Debian", recommended);
    }

    [Fact]
    public async Task PathRewritePrimitive_RegistersVolumeAliases_AndReportsUnresolvedOrMissingTargetPaths()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource(
            fixedVolumes: [new KnownVolumeInfo("Media", "WorkMedia", "ABCD-1234", "E:")]);
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\ObsStudio\scenes.json",
            """{"overlay": "E:\\Assets\\overlay.png"}""");

        var manifest = CreateManifest("obs-studio");
        var item = new AdapterItem
        {
            Id = "scene-paths",
            Type = PrimitiveType.PathRewrite,
            Path = "%APPDATA%/ObsStudio/scenes.json",
            RewritePaths = true
        };

        var primitive = new PathRewritePrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);
        var volume = Assert.Single(capture.ReferencedVolumes);
        Assert.Equal("Media", volume.Alias);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");

        // 1. Unmapped volume blocks / reports UnresolvedVolumeAliases.
        var blockedStage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);
        Assert.Contains("Media", blockedStage.UnresolvedVolumeAliases);

        // 2. Mapped volume resolves path, but missing target asset is flagged for Restore Preview.
        var missingAssetStage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string> { ["Media"] = @"F:\" },
            ct);
        Assert.Empty(missingAssetStage.UnresolvedVolumeAliases);
        Assert.Contains(@"F:\Assets\overlay.png", missingAssetStage.MissingReferencedPaths);
        var write = Assert.Single(missingAssetStage.FileWrites);
        Assert.Contains(@"F:\\Assets\\overlay.png", Encoding.UTF8.GetString(write.ContentBytes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CrossChannelCaptureAndRestore_CapturesFromScoopAndRestoresToWin32Target()
    {
        var ct = TestContext.Current.CancellationToken;
        var scoopChannelRoot = @"C:\Source\Users\Alice\scoop\apps\obs-studio\current\config\obs-studio";
        var source = new InMemoryCaptureSource(
            installedChannels: [new InstalledChannelInfo("scoop", scoopChannelRoot, "30.2.0")]);
        source.AddTextFile(
            $@"{scoopChannelRoot}\global.ini",
            """
            [General]
            Name=PortableStudio
            """);

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "obs-studio",
            Name = "OBS Studio",
            Category = AdapterCategory.Creator,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>(StringComparer.Ordinal)
            {
                ["win32"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe { Paths = ["%APPDATA%/obs-studio"] }
                },
                ["scoop"] = new ChannelDefinition
                {
                    Detect = new ChannelDetectProbe { Paths = ["%USERPROFILE%/scoop/apps/obs-studio/current/config/obs-studio"] },
                    RootOverride = "%USERPROFILE%/scoop/apps/obs-studio/current/config/obs-studio"
                }
            },
            Items =
            [
                new AdapterItem
                {
                    Id = "global-ini",
                    Type = PrimitiveType.IniSection,
                    Path = "%APPDATA%/obs-studio/global.ini"
                }
            ]
        };

        var primitive = new IniSectionPrimitive();
        var capture = await primitive.CaptureAsync(manifest, manifest.Items[0], source, source.BuildTokenizationContext(), ct);
        var payload = Assert.Single(capture.Payloads);
        Assert.Equal("{{CHANNEL_ROOT:obs-studio}}/global.ini", payload.LogicalPath);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local",
            installedChannels: [new InstalledChannelInfo("win32", @"C:\Target\AppData\Roaming\obs-studio", "30.2.0")]);

        var stage = await primitive.StageRestoreAsync(
            manifest,
            manifest.Items[0],
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var write = Assert.Single(stage.FileWrites);
        Assert.Equal(@"C:\Target\AppData\Roaming\obs-studio\global.ini", write.TargetPath);
        Assert.Contains("Name=PortableStudio", Encoding.UTF8.GetString(write.ContentBytes), StringComparison.Ordinal);
    }

    [Fact]
    public async Task IniAndXmlPrimitives_PreserveUtf16LeEncodingAndLiveSecretsOnMerge()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\Tool\app.ini",
            """
            [General]
            Theme=Dark
            api_key=sk-src
            """);

        var iniManifest = CreateManifest("tool");
        var iniItem = new AdapterItem { Id = "ini", Type = PrimitiveType.IniSection, Path = "%APPDATA%/Tool/app.ini" };
        var iniPrimitive = new IniSectionPrimitive();
        var iniCapture = await iniPrimitive.CaptureAsync(iniManifest, iniItem, source, source.BuildTokenizationContext(), ct);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        var utf16Bytes = Encoding.Unicode.GetPreamble()
            .Concat(Encoding.Unicode.GetBytes("[General]\r\nTheme=Light\r\napi_key=live-secret\r\n"))
            .ToArray();
        target.AddRawBytes(@"C:\Target\AppData\Roaming\Tool\app.ini", utf16Bytes);

        var iniStage = await iniPrimitive.StageRestoreAsync(iniManifest, iniItem, iniCapture.Payloads, target, new Dictionary<string, string>(), ct);
        var iniWrite = Assert.Single(iniStage.FileWrites);
        Assert.True(iniWrite.ContentBytes.Length >= 2 && iniWrite.ContentBytes[0] == 0xFF && iniWrite.ContentBytes[1] == 0xFE);
        var iniDecoded = Encoding.Unicode.GetString(iniWrite.ContentBytes, 2, iniWrite.ContentBytes.Length - 2);
        Assert.Contains("Theme=Dark", iniDecoded, StringComparison.Ordinal);
        Assert.Contains("api_key=live-secret", iniDecoded, StringComparison.Ordinal);

        // XML secret preservation on merge.
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\Tool\config.xml",
            """
            <Config>
              <Settings theme="dark" apiKey="src-secret" />
            </Config>
            """);
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\Tool\config.xml",
            """
            <Config>
              <Settings theme="light" apiKey="live-xml-secret" />
              <LocalOnly keep="true" />
            </Config>
            """);

        var xmlItem = new AdapterItem
        {
            Id = "xml",
            Type = PrimitiveType.XmlXPath,
            Path = "%APPDATA%/Tool/config.xml",
            XPaths = ["/Config/Settings"]
        };
        var xmlPrimitive = new XmlXPathPrimitive();
        var xmlCapture = await xmlPrimitive.CaptureAsync(iniManifest, xmlItem, source, source.BuildTokenizationContext(), ct);
        var xmlStage = await xmlPrimitive.StageRestoreAsync(iniManifest, xmlItem, xmlCapture.Payloads, target, new Dictionary<string, string>(), ct);
        var xmlWrite = Assert.Single(xmlStage.FileWrites);
        var mergedXml = Encoding.UTF8.GetString(xmlWrite.ContentBytes);
        Assert.Contains("theme=\"dark\"", mergedXml, StringComparison.Ordinal);
        Assert.Contains("apiKey=\"live-xml-secret\"", mergedXml, StringComparison.Ordinal);
        Assert.Contains("<LocalOnly keep=\"true\" />", mergedXml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PathRewritePrimitive_MergeMode_PreservesUncapturedKeysAndTargetSecrets_AndStripsSentinelWhenReplacing()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource(
            fixedVolumes: [new KnownVolumeInfo("Media", "WorkMedia", "ABCD-1234", "E:")]);

        source.AddTextFile(
            @"C:\Source\AppData\Roaming\RewriteApp\config.json",
            """
            {
              "assetPath": "E:\\Assets\\overlay.png",
              "apiToken": "src-json-secret"
            }
            """);
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\RewriteApp\settings.ini",
            """
            [Paths]
            Media=E:\Assets\clip.mp4
            [Auth]
            oauth=src-ini-secret
            """);
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\RewriteApp\session.xml",
            """
            <Session>
              <File path="E:\Assets\doc.txt" />
              <ApiKey>src-xml-secret</ApiKey>
            </Session>
            """);

        var manifest = CreateManifest("rewrite-app");
        var mergeItem = new AdapterItem
        {
            Id = "rewrites",
            Type = PrimitiveType.PathRewrite,
            Path = "%APPDATA%/RewriteApp",
            Include = ["**/*"],
            RewritePaths = true
        };
        Assert.Equal(RestoreMode.Merge, mergeItem.EffectiveRestoreMode);

        var primitive = new PathRewritePrimitive();
        var capture = await primitive.CaptureAsync(manifest, mergeItem, source, source.BuildTokenizationContext(), ct);
        Assert.Equal(3, capture.Payloads.Count);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\RewriteApp\config.json",
            """
            {
              // keep jsonc comment
              "assetPath": "C:\\old.png",
              "apiToken": "live-json-secret",
              "localFlag": true,
            }
            """);
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\RewriteApp\settings.ini",
            """
            ; keep ini comment
            [Paths]
            Media=C:\old.mp4
            LocalScratch=C:\scratch
            [Auth]
            oauth=live-ini-secret
            """);
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\RewriteApp\session.xml",
            """
            <Session>
              <!-- keep xml comment -->
              <File path="C:\old.txt" />
              <ApiKey>live-xml-secret</ApiKey>
              <LocalOnly>true</LocalOnly>
            </Session>
            """);

        var mergeStage = await primitive.StageRestoreAsync(
            manifest,
            mergeItem,
            capture.Payloads,
            target,
            new Dictionary<string, string> { ["Media"] = @"F:\" },
            ct);

        Assert.Equal(3, mergeStage.FileWrites.Count);
        var jsonWrite = Assert.Single(mergeStage.FileWrites, w => w.TargetPath.EndsWith("config.json", StringComparison.OrdinalIgnoreCase));
        var mergedJson = Encoding.UTF8.GetString(jsonWrite.ContentBytes);
        Assert.Contains("// keep jsonc comment", mergedJson, StringComparison.Ordinal);
        Assert.Contains(@"F:\\Assets\\overlay.png", mergedJson, StringComparison.Ordinal);
        Assert.Contains("\"apiToken\": \"live-json-secret\"", mergedJson, StringComparison.Ordinal);
        Assert.Contains("\"localFlag\": true,", mergedJson, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, mergedJson, StringComparison.Ordinal);

        var iniWrite = Assert.Single(mergeStage.FileWrites, w => w.TargetPath.EndsWith("settings.ini", StringComparison.OrdinalIgnoreCase));
        var mergedIni = Encoding.UTF8.GetString(iniWrite.ContentBytes);
        Assert.Contains("; keep ini comment", mergedIni, StringComparison.Ordinal);
        Assert.Contains(@"Media=F:\Assets\clip.mp4", mergedIni, StringComparison.Ordinal);
        Assert.Contains(@"LocalScratch=C:\scratch", mergedIni, StringComparison.Ordinal);
        Assert.Contains("oauth=live-ini-secret", mergedIni, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, mergedIni, StringComparison.Ordinal);

        var xmlWrite = Assert.Single(mergeStage.FileWrites, w => w.TargetPath.EndsWith("session.xml", StringComparison.OrdinalIgnoreCase));
        var mergedXml = Encoding.UTF8.GetString(xmlWrite.ContentBytes);
        Assert.Contains("<!-- keep xml comment -->", mergedXml, StringComparison.Ordinal);
        Assert.Contains(@"path=""F:\Assets\doc.txt""", mergedXml, StringComparison.Ordinal);
        Assert.Contains("<ApiKey>live-xml-secret</ApiKey>", mergedXml, StringComparison.Ordinal);
        Assert.Contains("<LocalOnly>true</LocalOnly>", mergedXml, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, mergedXml, StringComparison.Ordinal);

        // Replace mode and fresh targets must strip [SCRUBBED_BY_APPCAPSULE] rather than writing it to disk.
        var replaceItem = mergeItem with { RestoreMode = RestoreMode.Replace };
        var replaceStage = await primitive.StageRestoreAsync(
            manifest,
            replaceItem,
            capture.Payloads,
            target,
            new Dictionary<string, string> { ["Media"] = @"F:\" },
            ct);

        Assert.Equal(3, replaceStage.FileWrites.Count);
        foreach (var write in replaceStage.FileWrites)
        {
            var text = Encoding.UTF8.GetString(write.ContentBytes);
            Assert.DoesNotContain(SecretScanner.ScrubSentinel, text, StringComparison.Ordinal);
        }

        var freshTarget = new InMemoryCaptureSource(
            userProfile: @"C:\Fresh\Users\Bob",
            appData: @"C:\Fresh\AppData\Roaming",
            localAppData: @"C:\Fresh\AppData\Local");
        var freshStage = await primitive.StageRestoreAsync(
            manifest,
            mergeItem,
            capture.Payloads,
            freshTarget,
            new Dictionary<string, string> { ["Media"] = @"F:\" },
            ct);

        foreach (var write in freshStage.FileWrites)
        {
            var text = Encoding.UTF8.GetString(write.ContentBytes);
            Assert.DoesNotContain(SecretScanner.ScrubSentinel, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task FileGlobPrimitive_MergeModePreservesSecrets_AndReplaceModeStripsScrubSentinel()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\GlobApp\settings.json",
            """
            {
              "theme": "dark",
              "api_key": "src-secret"
            }
            """);
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\GlobApp\notes.env",
            """
            # environment
            MODE=prod
            SECRET_TOKEN=src-env-secret
            """);

        var manifest = CreateManifest("glob-app");
        var replaceItem = new AdapterItem
        {
            Id = "glob-replace",
            Type = PrimitiveType.FileGlob,
            Path = "%APPDATA%/GlobApp",
            Include = ["**/*"]
        };

        var primitive = new FileGlobPrimitive();
        var capture = await primitive.CaptureAsync(manifest, replaceItem, source, source.BuildTokenizationContext(), ct);
        Assert.Equal(2, capture.Payloads.Count);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\GlobApp\settings.json",
            """
            {
              // keep comment
              "theme": "light",
              "api_key": "live-target-secret",
              "local": 1
            }
            """);
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\GlobApp\notes.env",
            """
            # target comment
            MODE=dev
            SECRET_TOKEN=live-env-secret
            LOCAL_VAR=keep
            """);

        var replaceStage = await primitive.StageRestoreAsync(manifest, replaceItem, capture.Payloads, target, new Dictionary<string, string>(), ct);
        foreach (var write in replaceStage.FileWrites)
        {
            var text = Encoding.UTF8.GetString(write.ContentBytes);
            Assert.DoesNotContain(SecretScanner.ScrubSentinel, text, StringComparison.Ordinal);
        }

        var mergeItem = replaceItem with { RestoreMode = RestoreMode.Merge };
        var mergeStage = await primitive.StageRestoreAsync(manifest, mergeItem, capture.Payloads, target, new Dictionary<string, string>(), ct);

        var jsonWrite = Assert.Single(mergeStage.FileWrites, w => w.TargetPath.EndsWith("settings.json", StringComparison.OrdinalIgnoreCase));
        var mergedJson = Encoding.UTF8.GetString(jsonWrite.ContentBytes);
        Assert.Contains("// keep comment", mergedJson, StringComparison.Ordinal);
        Assert.Contains("\"theme\": \"dark\"", mergedJson, StringComparison.Ordinal);
        Assert.Contains("\"api_key\": \"live-target-secret\"", mergedJson, StringComparison.Ordinal);
        Assert.Contains("\"local\": 1", mergedJson, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, mergedJson, StringComparison.Ordinal);

        var envWrite = Assert.Single(mergeStage.FileWrites, w => w.TargetPath.EndsWith("notes.env", StringComparison.OrdinalIgnoreCase));
        var mergedEnv = Encoding.UTF8.GetString(envWrite.ContentBytes);
        Assert.Contains("# target comment", mergedEnv, StringComparison.Ordinal);
        Assert.Contains("MODE=prod", mergedEnv, StringComparison.Ordinal);
        Assert.Contains("SECRET_TOKEN=live-env-secret", mergedEnv, StringComparison.Ordinal);
        Assert.Contains("LOCAL_VAR=keep", mergedEnv, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, mergedEnv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task XmlXPathPrimitive_RepeatedMergeRestore_DoesNotDuplicateUnkeyedListElements_AndPatchesAllMatchedAttributes()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\ListXml\config.xml",
            """
            <?xml version="1.0" encoding="utf-8"?>
            <Config>
              <Entries>
                <Entry>first-updated</Entry>
                <Entry>second-updated</Entry>
              </Entries>
              <Items>
                <Item label="alpha" enabled="true" />
                <Item label="beta" enabled="true" />
              </Items>
            </Config>
            """);

        var manifest = CreateManifest("list-xml");
        var item = new AdapterItem
        {
            Id = "list-and-attrs",
            Type = PrimitiveType.XmlXPath,
            Path = "%APPDATA%/ListXml/config.xml",
            XPaths =
            [
                "/Config/Entries/Entry",
                "//Item/@enabled"
            ]
        };

        var primitive = new XmlXPathPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);
        var capturedXml = Encoding.UTF8.GetString(Assert.Single(capture.Payloads).ContentBytes);
        Assert.Contains("first-updated", capturedXml, StringComparison.Ordinal);
        Assert.Contains("second-updated", capturedXml, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        const string targetXmlPath = @"C:\Target\AppData\Roaming\ListXml\config.xml";
        target.AddTextFile(
            targetXmlPath,
            """
            <?xml version="1.0" encoding="utf-8"?>
            <Config>
              <Entries>
                <Entry>old-first</Entry>
                <Entry>old-second</Entry>
              </Entries>
              <Items>
                <Item label="alpha" enabled="false" />
                <Item label="beta" enabled="false" />
              </Items>
              <Other>keep-me</Other>
            </Config>
            """);

        // Run merge restore pass 1.
        var stage1 = await primitive.StageRestoreAsync(manifest, item, capture.Payloads, target, new Dictionary<string, string>(), ct);
        var xmlAfter1 = Encoding.UTF8.GetString(Assert.Single(stage1.FileWrites).ContentBytes);

        // Apply pass 1 output back onto target and run merge restore pass 2 (idempotency check).
        target.AddTextFile(targetXmlPath, xmlAfter1);
        var stage2 = await primitive.StageRestoreAsync(manifest, item, capture.Payloads, target, new Dictionary<string, string>(), ct);
        var xmlAfter2 = Encoding.UTF8.GetString(Assert.Single(stage2.FileWrites).ContentBytes);

        foreach (var mergedXml in new[] { xmlAfter1, xmlAfter2 })
        {
            var doc = XDocument.Parse(mergedXml);
            var entries = doc.Root!.Element("Entries")!.Elements("Entry").ToList();
            Assert.Equal(2, entries.Count);
            Assert.Equal("first-updated", entries[0].Value);
            Assert.Equal("second-updated", entries[1].Value);

            var items = doc.Root.Element("Items")!.Elements("Item").ToList();
            Assert.Equal(2, items.Count);
            Assert.Equal("true", items[0].Attribute("enabled")?.Value);
            Assert.Equal("true", items[1].Attribute("enabled")?.Value);
            Assert.Equal("alpha", items[0].Attribute("label")?.Value);
            Assert.Equal("beta", items[1].Attribute("label")?.Value);

            Assert.Equal("keep-me", doc.Root.Element("Other")?.Value);
        }
    }

    [Fact]
    public async Task XmlXPathPrimitive_RootMatchingXPath_PreservesAllRootAttributesAndChildNodes()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\RootXml\config.xml",
            """
            <?xml version="1.0" encoding="utf-8"?>
            <Config version="2" theme="dark">
              <Editor fontSize="16" />
              <Plugins>
                <Plugin name="lint" enabled="true" />
              </Plugins>
            </Config>
            """);

        var manifest = CreateManifest("root-xml");
        var item = new AdapterItem
        {
            Id = "root-config",
            Type = PrimitiveType.XmlXPath,
            Path = "%APPDATA%/RootXml/config.xml",
            XPaths = ["/Config"]
        };

        var primitive = new XmlXPathPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);
        var payload = Assert.Single(capture.Payloads);
        var capturedXml = Encoding.UTF8.GetString(payload.ContentBytes);

        var capDoc = XDocument.Parse(capturedXml);
        Assert.Equal("2", capDoc.Root!.Attribute("version")?.Value);
        Assert.Equal("dark", capDoc.Root.Attribute("theme")?.Value);
        Assert.Equal("16", capDoc.Root.Element("Editor")!.Attribute("fontSize")?.Value);
        Assert.Equal("lint", capDoc.Root.Element("Plugins")!.Element("Plugin")!.Attribute("name")?.Value);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\RootXml\config.xml",
            """
            <?xml version="1.0" encoding="utf-8"?>
            <Config version="1" theme="light">
              <Editor fontSize="12" />
              <LocalOnly keep="yes" />
            </Config>
            """);

        var stage = await primitive.StageRestoreAsync(manifest, item, capture.Payloads, target, new Dictionary<string, string>(), ct);
        var mergedXml = Encoding.UTF8.GetString(Assert.Single(stage.FileWrites).ContentBytes);
        var mergedDoc = XDocument.Parse(mergedXml);
        Assert.Equal("2", mergedDoc.Root!.Attribute("version")?.Value);
        Assert.Equal("dark", mergedDoc.Root.Attribute("theme")?.Value);
        Assert.Equal("16", mergedDoc.Root.Element("Editor")!.Attribute("fontSize")?.Value);
        Assert.Equal("lint", mergedDoc.Root.Element("Plugins")!.Element("Plugin")!.Attribute("name")?.Value);
        Assert.Equal("yes", mergedDoc.Root.Element("LocalOnly")!.Attribute("keep")?.Value);
    }

    [Fact]
    public async Task PathRewritePrimitive_MergeMode_OnPlainTextPathsAndUrls_PreservesAllLinesWithoutDriveOrSchemeCollision()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource(
            fixedVolumes:
            [
                new KnownVolumeInfo("Media", "WorkMedia", "ABCD-1234", "E:"),
                new KnownVolumeInfo("Archive", "ArchiveDisk", "EFGH-5678", "F:")
            ]);

        source.AddTextFile(
            @"C:\Source\AppData\Roaming\PlaylistApp\bookmarks.txt",
            """
            # Source paths and URLs
            E:\Assets\clip1.mp4
            E:\Assets\clip2.mp4
            F:\Archive\movie1.mkv
            F:\Archive\movie2.mkv
            https://example.com/feed1
            https://example.com/feed2
            """);

        var manifest = CreateManifest("playlist-app");
        var item = new AdapterItem
        {
            Id = "bookmarks",
            Type = PrimitiveType.PathRewrite,
            Path = "%APPDATA%/PlaylistApp/bookmarks.txt",
            RewritePaths = true
        };

        var primitive = new PathRewritePrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\PlaylistApp\bookmarks.txt",
            """
            # Target existing list
            G:\Local\existing1.mp4
            https://local.example/stream
            """);
        target.AddTextFile(@"G:\Assets\clip1.mp4", "1");
        target.AddTextFile(@"G:\Assets\clip2.mp4", "2");
        target.AddTextFile(@"H:\Archive\movie1.mkv", "3");
        target.AddTextFile(@"H:\Archive\movie2.mkv", "4");

        var stage = await primitive.StageRestoreAsync(
            manifest,
            item,
            capture.Payloads,
            target,
            new Dictionary<string, string>
            {
                ["Media"] = @"G:\",
                ["Archive"] = @"H:\"
            },
            ct);

        var write = Assert.Single(stage.FileWrites);
        var merged = Encoding.UTF8.GetString(write.ContentBytes);

        Assert.Contains(@"G:\Local\existing1.mp4", merged, StringComparison.Ordinal);
        Assert.Contains("https://local.example/stream", merged, StringComparison.Ordinal);
        Assert.Contains(@"G:\Assets\clip1.mp4", merged, StringComparison.Ordinal);
        Assert.Contains(@"G:\Assets\clip2.mp4", merged, StringComparison.Ordinal);
        Assert.Contains(@"H:\Archive\movie1.mkv", merged, StringComparison.Ordinal);
        Assert.Contains(@"H:\Archive\movie2.mkv", merged, StringComparison.Ordinal);
        Assert.Contains("https://example.com/feed1", merged, StringComparison.Ordinal);
        Assert.Contains("https://example.com/feed2", merged, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PathRewriteAndFileGlob_MergeMode_OnArrayRootedJsonc_SucceedsWithoutThrowingJsonException()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource(
            fixedVolumes: [new KnownVolumeInfo("Tools", "ToolDrive", "1111-2222", "E:")]);

        source.AddTextFile(
            @"C:\Source\AppData\Roaming\Code\User\keybindings.json",
            """
            [
              // Custom keybindings
              {
                "key": "ctrl+k",
                "command": "workbench.action.terminal.runSelectedText",
                "args": "E:\\Scripts\\run.ps1",
                "api_key": "src-secret"
              }
            ]
            """);

        var manifest = CreateManifest("vscode");
        var pathRewriteItem = new AdapterItem
        {
            Id = "keybindings-rewrite",
            Type = PrimitiveType.PathRewrite,
            Path = "%APPDATA%/Code/User/keybindings.json",
            RewritePaths = true
        };
        var fileGlobItem = new AdapterItem
        {
            Id = "keybindings-glob",
            Type = PrimitiveType.FileGlob,
            RestoreMode = RestoreMode.Merge,
            Path = "%APPDATA%/Code/User/keybindings.json",
            RewritePaths = true
        };

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(
            @"C:\Target\AppData\Roaming\Code\User\keybindings.json",
            """
            [
              { "key": "ctrl+b", "command": "workbench.action.toggleSidebarVisibility" }
            ]
            """);
        target.AddTextFile(@"F:\Scripts\run.ps1", "Write-Host ok");

        var rewritePrimitive = new PathRewritePrimitive();
        var rewriteCapture = await rewritePrimitive.CaptureAsync(manifest, pathRewriteItem, source, source.BuildTokenizationContext(), ct);
        var rewriteStage = await rewritePrimitive.StageRestoreAsync(
            manifest,
            pathRewriteItem,
            rewriteCapture.Payloads,
            target,
            new Dictionary<string, string> { ["Tools"] = @"F:\" },
            ct);

        var rewriteText = Encoding.UTF8.GetString(Assert.Single(rewriteStage.FileWrites).ContentBytes);
        Assert.Contains(@"F:\\Scripts\\run.ps1", rewriteText, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, rewriteText, StringComparison.Ordinal);
        using (var doc = JsonDocument.Parse(rewriteText, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }))
        {
            Assert.Equal(JsonValueKind.Array, doc.RootElement.ValueKind);
            Assert.Equal("ctrl+k", doc.RootElement[0].GetProperty("key").GetString());
        }

        var globPrimitive = new FileGlobPrimitive();
        var globCapture = await globPrimitive.CaptureAsync(manifest, fileGlobItem, source, source.BuildTokenizationContext(), ct);
        var globStage = await globPrimitive.StageRestoreAsync(
            manifest,
            fileGlobItem,
            globCapture.Payloads,
            target,
            new Dictionary<string, string> { ["Tools"] = @"F:\" },
            ct);

        var globText = Encoding.UTF8.GetString(Assert.Single(globStage.FileWrites).ContentBytes);
        Assert.Contains(@"F:\\Scripts\\run.ps1", globText, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, globText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task JsonSubsetPrimitive_StageRestore_PreservesFileUriSlashesViaAutoDetect()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\UriApp\config.json",
            """
            {
              "uri": "file:///C:/Source/AppData/Roaming/UriApp/foo.txt",
              "winPath": "C:\\Source\\AppData\\Roaming\\UriApp\\bar.txt"
            }
            """);

        var manifest = CreateManifest("uri-app");
        var item = new AdapterItem
        {
            Id = "cfg",
            Type = PrimitiveType.JsonSubset,
            Path = "%APPDATA%/UriApp/config.json",
            IncludeKeys = ["uri", "winPath"],
            RewritePaths = true,
            RestoreMode = RestoreMode.Replace
        };

        var primitive = new JsonSubsetPrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);
        var capturedText = Encoding.UTF8.GetString(Assert.Single(capture.Payloads).ContentBytes);
        Assert.Contains("file:///{{APPDATA}}/UriApp/foo.txt", capturedText, StringComparison.Ordinal);

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");

        var stage = await primitive.StageRestoreAsync(manifest, item, capture.Payloads, target, new Dictionary<string, string>(), ct);
        var restored = Encoding.UTF8.GetString(Assert.Single(stage.FileWrites).ContentBytes);

        Assert.Contains("\"uri\": \"file:///C:/Target/AppData/Roaming/UriApp/foo.txt\"", restored, StringComparison.Ordinal);
        Assert.Contains("\"winPath\": \"C:\\\\Target\\\\AppData\\\\Roaming\\\\UriApp\\\\bar.txt\"", restored, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PathRewritePrimitive_Enforces50MiBCap_SkipsBinaryNonUtf8Files_AndDoesNotSwallowClosingBrace()
    {
        var ct = TestContext.Current.CancellationToken;
        var source = new InMemoryCaptureSource();

        source.AddVirtualSizedFile(
            @"C:\Source\AppData\Roaming\RewriteChecks\huge.txt",
            "C:\\Source\\AppData\\Roaming\\RewriteChecks\\ref.txt\n"u8.ToArray(),
            FileGlobPrimitive.MaxDefaultFileBytes + 1);
        source.AddRawBytes(
            @"C:\Source\AppData\Roaming\RewriteChecks\binary.png",
            [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D]);
        source.AddRawBytes(
            @"C:\Source\AppData\Roaming\RewriteChecks\invalid.bin",
            [0xFF, 0xFE, 0xFD, 0x80]);
        source.AddTextFile(
            @"C:\Source\AppData\Roaming\RewriteChecks\template.txt",
            "{asset:C:\\Source\\AppData\\Roaming\\RewriteChecks\\asset.txt}");

        var manifest = CreateManifest("rewrite-checks");
        var item = new AdapterItem
        {
            Id = "files",
            Type = PrimitiveType.PathRewrite,
            Path = "%APPDATA%/RewriteChecks",
            Include = ["**/*"],
            RewritePaths = true,
            AllowLargeAssets = false
        };

        var primitive = new PathRewritePrimitive();
        var capture = await primitive.CaptureAsync(manifest, item, source, source.BuildTokenizationContext(), ct);

        Assert.True(capture.IsPartial);
        Assert.Contains(capture.Warnings, w => w.Contains("50 MiB", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(capture.Warnings, w => w.Contains("binary.png", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(capture.Warnings, w => w.Contains("invalid.bin", StringComparison.OrdinalIgnoreCase));

        var templatePayload = Assert.Single(capture.Payloads);
        Assert.EndsWith("/template.txt", templatePayload.LogicalPath, StringComparison.Ordinal);
        Assert.Equal("{asset:{{APPDATA}}\\RewriteChecks\\asset.txt}", Encoding.UTF8.GetString(templatePayload.ContentBytes));

        var target = new InMemoryCaptureSource(
            userProfile: @"C:\Target\Users\Bob",
            appData: @"C:\Target\AppData\Roaming",
            localAppData: @"C:\Target\AppData\Local");
        target.AddTextFile(@"C:\Target\AppData\Roaming\RewriteChecks\asset.txt", "ok");

        var stage = await primitive.StageRestoreAsync(manifest, item, capture.Payloads, target, new Dictionary<string, string>(), ct);
        Assert.Empty(stage.MissingReferencedPaths);
        var write = Assert.Single(stage.FileWrites);
        Assert.Equal(@"{asset:C:\Target\AppData\Roaming\RewriteChecks\asset.txt}", Encoding.UTF8.GetString(write.ContentBytes));
    }

    private static AdapterManifest CreateManifest(string id) => new()
    {
        SchemaVersion = 1,
        Id = id,
        Name = id,
        Category = AdapterCategory.Dev,
        SupportLevel = SupportLevel.Verified,
        Items = [new AdapterItem { Id = "placeholder", Type = PrimitiveType.FileGlob, Path = "%APPDATA%" }]
    };

    private static void CreateKvDatabase(string dbPath, IReadOnlyDictionary<string, string> rows)
    {
        using var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False");
        conn.Open();
        using (var create = conn.CreateCommand())
        {
            create.CommandText = "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);";
            create.ExecuteNonQuery();
        }

        foreach (var (key, value) in rows)
        {
            using var insert = conn.CreateCommand();
            insert.CommandText = "INSERT INTO ItemTable (key, value) VALUES (@k, @v);";
            insert.Parameters.AddWithValue("@k", key);
            insert.Parameters.AddWithValue("@v", Encoding.UTF8.GetBytes(value));
            insert.ExecuteNonQuery();
        }
    }

    private static void ApplySqliteUpsertBatch(string dbPath, SqliteUpsertBatch batch)
    {
        using var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False");
        conn.Open();
        using var tx = conn.BeginTransaction();
        foreach (var (key, value) in batch.Entries)
        {
            using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = $"INSERT OR REPLACE INTO [{batch.TableName}] (key, value) VALUES (@k, @v);";
            cmd.Parameters.AddWithValue("@k", key);
            cmd.Parameters.AddWithValue("@v", value is null ? DBNull.Value : Encoding.UTF8.GetBytes(value));
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    private static Dictionary<string, string> ReadKvDatabase(string dbPath)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        using var conn = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly;Pooling=False");
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT key, value FROM ItemTable;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var key = reader.GetString(0);
            var val = reader.IsDBNull(1)
                ? string.Empty
                : reader.GetFieldValue<byte[]>(1) is { } bytes
                    ? Encoding.UTF8.GetString(bytes)
                    : string.Empty;
            result[key] = val;
        }

        return result;
    }

    private sealed class InMemoryCaptureSource : ICaptureSource
    {
        private readonly Dictionary<KnownFolderToken, string> _folders;
        private readonly IReadOnlyList<KnownVolumeInfo> _fixedVolumes;
        private readonly Dictionary<string, Func<Stream>> _files = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<(RegistryRoot, string), RegistryTreeSnapshot> _registry = new();
        private readonly Dictionary<string, byte[]> _sqliteDbs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Func<string, string, CliExecutionResult> _cliHandler;
        private readonly IReadOnlyList<InstalledChannelInfo> _installedChannels;

        public InMemoryCaptureSource(
            SourceKind sourceKind = SourceKind.Live,
            string userProfile = @"C:\Source\Users\Alice",
            string appData = @"C:\Source\AppData\Roaming",
            string localAppData = @"C:\Source\AppData\Local",
            IReadOnlyList<KnownVolumeInfo>? fixedVolumes = null,
            Func<string, string, CliExecutionResult>? cliHandler = null,
            IReadOnlyList<InstalledChannelInfo>? installedChannels = null)
        {
            SourceKind = sourceKind;
            _folders = new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.UserProfile] = userProfile,
                [KnownFolderToken.AppData] = appData,
                [KnownFolderToken.LocalAppData] = localAppData,
                [KnownFolderToken.ProgramData] = @"C:\ProgramData",
                [KnownFolderToken.ProgramFiles] = @"C:\Program Files",
                [KnownFolderToken.ProgramFilesX86] = @"C:\Program Files (x86)"
            };
            _fixedVolumes = fixedVolumes ?? [];
            _cliHandler = cliHandler ?? ((_, _) => new CliExecutionResult(0, string.Empty, string.Empty, sourceKind == SourceKind.OfflineDrive));
            _installedChannels = installedChannels ?? [];
        }

        public SourceKind SourceKind { get; }

        public TokenizationContext BuildTokenizationContext() => new(_folders, _fixedVolumes);

        public void AddTextFile(string path, string content)
        {
            var bytes = Encoding.UTF8.GetBytes(content);
            _files[NormalizePath(path)] = () => new MemoryStream(bytes, writable: false);
        }

        public void AddRawBytes(string path, byte[] bytes)
        {
            _files[NormalizePath(path)] = () => new MemoryStream(bytes, writable: false);
        }

        public void AddVirtualSizedFile(string path, byte[] backingSample, long reportedLength)
        {
            _files[NormalizePath(path)] = () => new VirtualLengthStream(backingSample, reportedLength);
        }

        public void AddDiskBackedFile(string path, string diskFilePath)
        {
            _files[NormalizePath(path)] = () => File.OpenRead(diskFilePath);
        }

        public void AddRegistryTree(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree)
        {
            _registry[(root, subKeyPath.Trim('\\'))] = tree;
        }

        public void AddSqliteDb(string dbPath, byte[] bytes)
        {
            _sqliteDbs[NormalizePath(dbPath)] = bytes;
        }

        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = "test-machine",
            Hostname = "TESTPC",
            WindowsVersion = "10.0.26300",
            Username = "Alice",
            IsOfflineSource = SourceKind == SourceKind.OfflineDrive
        };

        public IReadOnlyList<string> DiscoverUsers() => ["Alice"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => _folders.GetValueOrDefault(token);
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => _fixedVolumes;
        public bool FileExists(string path) => _files.ContainsKey(NormalizePath(path));

        public Stream OpenRead(string path)
        {
            var normalized = NormalizePath(path);
            return _files.TryGetValue(normalized, out var factory)
                ? factory()
                : throw new FileNotFoundException($"File not found: {path}");
        }

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob)
        {
            var normalizedRoot = NormalizePath(root).TrimEnd('\\') + "\\";
            return _files.Keys.Where(k => k.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase)).OrderBy(k => k, StringComparer.OrdinalIgnoreCase);
        }

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) =>
            _registry.GetValueOrDefault((root, subKeyPath.Trim('\\')));

        public byte[] ReadSqliteDatabaseBytes(string dbPath) =>
            _sqliteDbs.TryGetValue(NormalizePath(dbPath), out var bytes)
                ? bytes
                : throw new FileNotFoundException($"SQLite DB not found: {dbPath}");

        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(SourceKind == SourceKind.OfflineDrive
                ? new CliExecutionResult(0, string.Empty, string.Empty, SkippedOffline: true)
                : _cliHandler(executable, args));

        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => _installedChannels;

        private static string NormalizePath(string path) => path.Replace('/', '\\');

        private sealed class VirtualLengthStream(byte[] sample, long reportedLength) : Stream
        {
            private long _position;
            public override bool CanRead => true;
            public override bool CanSeek => true;
            public override bool CanWrite => false;
            public override long Length => reportedLength;
            public override long Position
            {
                get => _position;
                set => _position = value;
            }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count)
            {
                if (_position >= reportedLength || count == 0)
                {
                    return 0;
                }

                var toCopy = (int)Math.Min(count, reportedLength - _position);
                for (var i = 0; i < toCopy; i++)
                {
                    buffer[offset + i] = sample[(_position + i) % sample.Length];
                }

                _position += toCopy;
                return toCopy;
            }
            public override long Seek(long offset, SeekOrigin origin) => _position = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => reportedLength + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }
}

using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Windows.Hooks;

namespace AppCapsule.Windows.Tests;

public sealed class WingetDscV3ExporterTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_DscV3Tests_{Guid.NewGuid():N}");

    public WingetDscV3ExporterTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public void GenerateDscV3Yaml_ContainsRequiredSchemaProcessorAndWingetPackageResources()
    {
        var yaml = WingetDscV3Exporter.GenerateDscV3Yaml(
        [
            "Microsoft.VisualStudioCode",
            "Git.Git",
            "microsoft.visualstudiocode",
            "  ",
            "OBSProject.OBSStudio"
        ]);

        Assert.Contains("$schema: https://aka.ms/dsc/schemas/v3/bundled/config/document.json", yaml, StringComparison.Ordinal);
        Assert.Contains("identifier: dscv3", yaml, StringComparison.Ordinal);
        Assert.Contains("type: Microsoft.WinGet/Package", yaml, StringComparison.Ordinal);
        Assert.Contains("id: Git.Git", yaml, StringComparison.Ordinal);
        Assert.Contains("id: Microsoft.VisualStudioCode", yaml, StringComparison.Ordinal);
        Assert.Contains("id: OBSProject.OBSStudio", yaml, StringComparison.Ordinal);

        // Deduplicated case-insensitively (3 unique packages, not 4).
        var occurrences = yaml.Split("type: Microsoft.WinGet/Package", StringSplitOptions.None).Length - 1;
        Assert.Equal(3, occurrences);
    }

    [Fact]
    public void WindowsHookRegistry_CreateDefault_RegistersExactEightHooks()
    {
        var registry = WindowsHookRegistry.CreateDefault();

        Assert.Equal(8, registry.Count);
        Assert.True(registry.ContainsKey("vscode-extensions"));
        Assert.True(registry.ContainsKey("windows-fonts"));
        Assert.True(registry.ContainsKey("windows-env-path"));
        Assert.True(registry.ContainsKey("windows-scheduled-tasks"));
        Assert.True(registry.ContainsKey("ssh-fingerprint"));
        Assert.True(registry.ContainsKey("dev-packages-inventory"));
        Assert.True(registry.ContainsKey("wifi-profiles-offline"));
        Assert.True(registry.ContainsKey("browser-bookmarks-offline"));
    }

    [Fact]
    public async Task DevPackagesInventoryHook_SkipsMissingManagersGracefully_AndEmitsDevToolsAndWingetDscV3()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new DevPackagesInventoryHook();

        var source = new FakeCliSource(new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["winget"] = new(0, "Git.Git\nMicrosoft.WindowsTerminal\n", string.Empty, false),
            ["dotnet"] = new(0, "Package Id      Version      Commands\n----------------------------------------\ndotnet-ef       10.0.0       dotnet-ef\n", string.Empty, false),
            ["scoop"] = new(127, string.Empty, "not found", false),
            ["choco"] = new(127, string.Empty, "not found", false),
            ["npm"] = new(0, "{\"dependencies\":{\"typescript\":{\"version\":\"5.8.0\"}}}", string.Empty, false),
            ["pipx"] = new(127, string.Empty, "not found", false),
            ["cargo"] = new(127, string.Empty, "not found", false)
        });

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-dev-packages",
            Name = "Dev Packages",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.InventoryOnly,
            Items = [new AdapterItem { Id = "inventory", Type = Core.Adapters.PrimitiveType.CustomHook, HookId = "dev-packages-inventory" }]
        };

        var result = await hook.CaptureAsync(
            manifest,
            manifest.Items[0],
            source,
            new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []),
            ct);

        Assert.False(result.SkippedOffline);
        var devToolsPayload = Assert.Single(result.Payloads, p => p.LogicalPath == "packages/dev-tools.json");
        var wingetPayload = Assert.Single(result.Payloads, p => p.LogicalPath == "winget/config.winget");

        var devToolsJson = Encoding.UTF8.GetString(devToolsPayload.ContentBytes);
        Assert.Contains("dotnet-ef", devToolsJson, StringComparison.Ordinal);
        Assert.Contains("typescript", devToolsJson, StringComparison.Ordinal);

        var wingetYaml = Encoding.UTF8.GetString(wingetPayload.ContentBytes);
        Assert.Contains("$schema: https://aka.ms/dsc/schemas/v3/bundled/config/document.json", wingetYaml, StringComparison.Ordinal);
        Assert.Contains("Git.Git", wingetYaml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DevPackagesInventoryHook_SurfacesWarningAndMarksPartial_WhenWingetTimesOut()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new DevPackagesInventoryHook(TimeSpan.FromMilliseconds(40));

        var source = new DelayedWingetFakeSource(new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["scoop"] = new(0, """{"apps":[{"Name":"jq","Version":"1.7.1"}]}""", string.Empty, false)
        });

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "dev-packages-inventory",
            Name = "Developer Packages",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.InventoryOnly,
            Items = [new AdapterItem { Id = "inventory", Type = Core.Adapters.PrimitiveType.CustomHook, HookId = "dev-packages-inventory" }]
        };

        var result = await hook.CaptureAsync(
            manifest,
            manifest.Items[0],
            source,
            new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []),
            ct);

        Assert.False(result.SkippedOffline);
        Assert.True(result.IsPartial);
        Assert.Contains(result.Warnings, w => w.Contains("timed out", StringComparison.OrdinalIgnoreCase));

        var devToolsPayload = Assert.Single(result.Payloads, p => p.LogicalPath == DevPackagesInventoryHook.DevToolsLogicalPath);
        Assert.Contains("jq", Encoding.UTF8.GetString(devToolsPayload.ContentBytes), StringComparison.Ordinal);
        Assert.Contains(result.Payloads, p => p.LogicalPath == DevPackagesInventoryHook.WingetConfigLogicalPath);
    }

    [Fact]
    public async Task SshFingerprintHook_NeverCapturesRawPrivateKeys_AndCapturesPublicKeysAndManifest()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new SshFingerprintHook();

        var sourceProfile = Path.Combine(_tempRoot, "src-user");
        var sourceSsh = Path.Combine(sourceProfile, ".ssh");
        Directory.CreateDirectory(sourceSsh);

        const string fakePrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nPRIVATE-SECRET-DO-NOT-CAPTURE\n-----END OPENSSH PRIVATE KEY-----\n";
        const string fakePubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@workstation\n";
        await File.WriteAllTextAsync(Path.Combine(sourceSsh, "id_ed25519"), fakePrivateKey, ct);
        await File.WriteAllTextAsync(Path.Combine(sourceSsh, "id_ed25519.pub"), fakePubKey, ct);
        await File.WriteAllTextAsync(Path.Combine(sourceSsh, "config"), "Host github.com\n  IdentityFile ~/.ssh/id_ed25519\n", ct);
        await File.WriteAllTextAsync(Path.Combine(sourceSsh, "known_hosts"), "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n", ct);

        var source = new DiskBackedFakeSource(sourceProfile, new Dictionary<string, CliExecutionResult>());
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-ssh-safe",
            Name = "SSH Safe",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "ssh", Type = PrimitiveType.CustomHook, HookId = "ssh-fingerprint" }]
        };

        var capture = await hook.CaptureAsync(
            manifest,
            manifest.Items[0],
            source,
            new TokenizationContext(new Dictionary<KnownFolderToken, string> { [KnownFolderToken.UserProfile] = sourceProfile }, []),
            ct);

        Assert.Contains(capture.Payloads, p => p.LogicalPath == "{{USERPROFILE}}/.ssh/config");
        Assert.Contains(capture.Payloads, p => p.LogicalPath == "{{USERPROFILE}}/.ssh/known_hosts");
        Assert.Contains(capture.Payloads, p => p.LogicalPath == "{{USERPROFILE}}/.ssh/id_ed25519.pub");
        var metaPayload = Assert.Single(capture.Payloads, p => p.EntryKind == EntryKind.Metadata);

        foreach (var p in capture.Payloads)
        {
            var text = Encoding.UTF8.GetString(p.ContentBytes);
            Assert.DoesNotContain("PRIVATE-SECRET-DO-NOT-CAPTURE", text, StringComparison.Ordinal);
            Assert.DoesNotContain("OPENSSH PRIVATE KEY", text, StringComparison.Ordinal);
        }

        var metaText = Encoding.UTF8.GetString(metaPayload.ContentBytes);
        Assert.Contains("id_ed25519", metaText, StringComparison.Ordinal);
        Assert.Contains("SHA256:", metaText, StringComparison.Ordinal);

        var targetProfile = Path.Combine(_tempRoot, "target-user");
        Directory.CreateDirectory(targetProfile);
        var target = new DiskBackedFakeSource(targetProfile, new Dictionary<string, CliExecutionResult>());

        var stage = await hook.StageRestoreAsync(
            manifest,
            manifest.Items[0],
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        Assert.Equal(3, stage.FileWrites.Count);
        Assert.Contains(stage.MissingReferencedPaths, p => p.EndsWith("id_ed25519", StringComparison.OrdinalIgnoreCase));
        Assert.NotEmpty(stage.Checklist);
    }

    [Fact]
    public async Task SshFingerprintHook_AddsChecklistForScrubbedConfigSecrets_StripsSentinelsOnStage_AndRecordsConfigDirPrivateKeys()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new SshFingerprintHook();

        var sourceProfile = Path.Combine(_tempRoot, "src-secret-user");
        var sourceSsh = Path.Combine(sourceProfile, ".ssh");
        var sourceConfigD = Path.Combine(sourceSsh, "config.d");
        Directory.CreateDirectory(sourceConfigD);

        const string fakeConfigPem = "-----BEGIN OPENSSH PRIVATE KEY-----\nCONFIGD-PRIVATE-KEY-NEVER-CAPTURE\n-----END OPENSSH PRIVATE KEY-----\n";
        const string fakeConfigPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl configd@workstation\n";
        await File.WriteAllTextAsync(
            Path.Combine(sourceSsh, "config"),
            "Host devbox\n  User alice\n  ProxyCommand gateway --token AQAAANCMnd8BFdERjHoAwE/Cl+sAAAAAA==\n",
            ct);
        await File.WriteAllTextAsync(Path.Combine(sourceConfigD, "01-custom.conf"), fakeConfigPem, ct);
        await File.WriteAllTextAsync(Path.Combine(sourceConfigD, "01-custom.conf.pub"), fakeConfigPub, ct);

        var source = new DiskBackedFakeSource(sourceProfile, new Dictionary<string, CliExecutionResult>());
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-ssh-safe",
            Name = "SSH Safe",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "ssh", Type = PrimitiveType.CustomHook, HookId = "ssh-fingerprint" }]
        };

        var capture = await hook.CaptureAsync(
            manifest,
            manifest.Items[0],
            source,
            new TokenizationContext(new Dictionary<KnownFolderToken, string> { [KnownFolderToken.UserProfile] = sourceProfile }, []),
            ct);

        var configPayload = Assert.Single(capture.Payloads, p => p.LogicalPath == "{{USERPROFILE}}/.ssh/config");
        Assert.True(configPayload.ContainsSecretsScrubbed);
        Assert.Contains("[SCRUBBED_BY_APPCAPSULE]", Encoding.UTF8.GetString(configPayload.ContentBytes), StringComparison.Ordinal);

        // Checklist records scrubbed config secret AND private key placed under config.d/ without a key filename.
        Assert.Contains(capture.Checklist, c => c.Contains("{{USERPROFILE}}/.ssh/config", StringComparison.Ordinal));
        Assert.Contains(capture.Checklist, c => c.Contains("01-custom.conf", StringComparison.Ordinal));

        // 01-custom.conf under config.d/ is excluded from File payloads and recorded in ssh-fingerprints.json.
        Assert.DoesNotContain(capture.Payloads, p =>
            p.EntryKind == EntryKind.File &&
            p.LogicalPath.EndsWith("/01-custom.conf", StringComparison.OrdinalIgnoreCase));

        var metaPayload = Assert.Single(capture.Payloads, p => p.EntryKind == EntryKind.Metadata);
        var metaJson = Encoding.UTF8.GetString(metaPayload.ContentBytes);
        Assert.Contains("config.d/01-custom.conf", metaJson, StringComparison.Ordinal);
        Assert.DoesNotContain("CONFIGD-PRIVATE-KEY-NEVER-CAPTURE", metaJson, StringComparison.Ordinal);

        var targetProfile = Path.Combine(_tempRoot, "target-secret-user");
        Directory.CreateDirectory(targetProfile);
        var target = new DiskBackedFakeSource(targetProfile, new Dictionary<string, CliExecutionResult>());

        var stage = await hook.StageRestoreAsync(
            manifest,
            manifest.Items[0],
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var stagedConfig = Assert.Single(stage.FileWrites, w => w.SourceLogicalPath == "{{USERPROFILE}}/.ssh/config");
        var stagedConfigText = Encoding.UTF8.GetString(stagedConfig.ContentBytes);
        Assert.DoesNotContain("[SCRUBBED_BY_APPCAPSULE]", stagedConfigText, StringComparison.Ordinal);
        Assert.Contains("Host devbox", stagedConfigText, StringComparison.Ordinal);
        Assert.Contains("User alice", stagedConfigText, StringComparison.Ordinal);
        Assert.Contains(stage.MissingReferencedPaths, p => p.EndsWith("01-custom.conf", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(stage.Checklist, c => c.Contains("01-custom.conf", StringComparison.Ordinal));
    }

    [Fact]
    public async Task VsCodeExtensions_WindowsScheduledTasks_And_WindowsFontsHooks_WorkEndToEnd()
    {
        var ct = TestContext.Current.CancellationToken;

        // 1. VsCodeExtensionsHook
        var vscodeHook = new VsCodeExtensionsHook();
        var vsManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "vscode",
            Name = "VS Code",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "ext", Type = PrimitiveType.CustomHook, HookId = "vscode-extensions" }]
        };
        var vsSource = new FakeCliSource(new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["code"] = new(0, "ms-dotnettools.csharp@2.50.0\nesbenp.prettier-vscode@11.0.0\n", string.Empty, false)
        });
        var vsTarget = new FakeCliSource(new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["code"] = new(0, "ms-dotnettools.csharp@2.40.0\n", string.Empty, false)
        });

        var vsCapture = await vscodeHook.CaptureAsync(vsManifest, vsManifest.Items[0], vsSource, new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []), ct);
        var vsStage = await vscodeHook.StageRestoreAsync(vsManifest, vsManifest.Items[0], vsCapture.Payloads, vsTarget, new Dictionary<string, string>(), ct);
        var installCmd = Assert.Single(vsStage.RecommendedCommands);
        Assert.Equal("code --install-extension esbenp.prettier-vscode@11.0.0", installCmd);

        // 2. WindowsScheduledTasksHook (filters out \Microsoft\ tasks)
        var tasksHook = new WindowsScheduledTasksHook();
        const string tasksXml = """
            <Tasks>
              <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
                <RegistrationInfo><URI>\Microsoft\Windows\UpdateOrchestrator\Schedule</URI></RegistrationInfo>
              </Task>
              <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
                <RegistrationInfo><URI>\MyTools\DailySync</URI></RegistrationInfo>
              </Task>
            </Tasks>
            """;
        var taskProfile = Path.Combine(_tempRoot, "task-user");
        Directory.CreateDirectory(taskProfile);
        var taskSource = new DiskBackedFakeSource(taskProfile, new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["schtasks"] = new(0, tasksXml, string.Empty, false)
        });
        var taskManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-startup-tasks",
            Name = "Startup Tasks",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "tasks", Type = PrimitiveType.CustomHook, HookId = "windows-scheduled-tasks" }]
        };

        var taskCapture = await tasksHook.CaptureAsync(taskManifest, taskManifest.Items[0], taskSource, new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []), ct);
        var taskPayload = Assert.Single(taskCapture.Payloads);
        Assert.Equal("tasks://MyTools/DailySync.xml", taskPayload.LogicalPath);

        var taskTarget = new DiskBackedFakeSource(taskProfile, new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["schtasks"] = new(0, string.Empty, string.Empty, false)
        });
        var taskStage = await tasksHook.StageRestoreAsync(taskManifest, taskManifest.Items[0], taskCapture.Payloads, taskTarget, new Dictionary<string, string>(), ct);
        Assert.Single(taskStage.FileWrites);
        Assert.Contains(taskStage.RecommendedCommands, c => c.Contains("schtasks /create /tn \"\\MyTools\\DailySync\"", StringComparison.Ordinal));

        // 3. WindowsFontsHook (non-elevated helper + capture/stage)
        Assert.Equal(0, WindowsFontsHook.RegisterUserFont(Path.Combine(_tempRoot, "missing.ttf")));
        var fontProfile = Path.Combine(_tempRoot, "font-user");
        var fontsDir = Path.Combine(fontProfile, "AppData", "Local", "Microsoft", "Windows", "Fonts");
        Directory.CreateDirectory(fontsDir);
        await File.WriteAllBytesAsync(Path.Combine(fontsDir, "Demo.ttf"), [0x00, 0x01, 0x00, 0x00], ct);

        var fontSource = new DiskBackedFakeSource(fontProfile, new Dictionary<string, CliExecutionResult>());
        var fontManifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-fonts",
            Name = "User Fonts",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "fonts", Type = PrimitiveType.CustomHook, HookId = "windows-fonts" }]
        };
        var fontHook = new WindowsFontsHook();
        var fontCapture = await fontHook.CaptureAsync(
            fontManifest,
            fontManifest.Items[0],
            fontSource,
            new TokenizationContext(
                new Dictionary<KnownFolderToken, string>
                {
                    [KnownFolderToken.UserProfile] = fontProfile,
                    [KnownFolderToken.LocalAppData] = Path.Combine(fontProfile, "AppData", "Local")
                },
                []),
            ct);
        var fontFilePayload = Assert.Single(fontCapture.Payloads, p => p.EntryKind == EntryKind.File);
        Assert.Equal("{{LOCALAPPDATA}}/Microsoft/Windows/Fonts/Demo.ttf", fontFilePayload.LogicalPath);

        // Same target with identical bytes must NOT restage font FileWrites (avoids PID 4 System.exe file locks).
        var identicalTargetStage = await fontHook.StageRestoreAsync(fontManifest, fontManifest.Items[0], fontCapture.Payloads, fontSource, new Dictionary<string, string>(), ct);
        Assert.Empty(identicalTargetStage.FileWrites);
        Assert.Empty(identicalTargetStage.Checklist);

        // Fresh empty target (missing Demo.ttf) must stage the font write and checklist.
        var freshFontProfile = Path.Combine(_tempRoot, "font-fresh-user");
        Directory.CreateDirectory(freshFontProfile);
        var freshFontTarget = new DiskBackedFakeSource(freshFontProfile, new Dictionary<string, CliExecutionResult>());
        var freshFontStage = await fontHook.StageRestoreAsync(fontManifest, fontManifest.Items[0], fontCapture.Payloads, freshFontTarget, new Dictionary<string, string>(), ct);
        Assert.Single(freshFontStage.FileWrites);
        Assert.Single(freshFontStage.Checklist);

        // Modified target font with different bytes must also stage the update.
        var modifiedFontProfile = Path.Combine(_tempRoot, "font-modified-user");
        var modifiedFontsDir = Path.Combine(modifiedFontProfile, "AppData", "Local", "Microsoft", "Windows", "Fonts");
        Directory.CreateDirectory(modifiedFontsDir);
        await File.WriteAllBytesAsync(Path.Combine(modifiedFontsDir, "Demo.ttf"), [0xFF, 0xFE, 0xFD, 0xFC], ct);
        var modifiedFontTarget = new DiskBackedFakeSource(modifiedFontProfile, new Dictionary<string, CliExecutionResult>());
        var modifiedFontStage = await fontHook.StageRestoreAsync(fontManifest, fontManifest.Items[0], fontCapture.Payloads, modifiedFontTarget, new Dictionary<string, string>(), ct);
        Assert.Single(modifiedFontStage.FileWrites);
    }

    [Fact]
    public async Task WindowsScheduledTasksHook_RejectsPathTraversalPayloads_WithWarningAndZeroFileWrites()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new WindowsScheduledTasksHook();
        var profileDir = Path.Combine(_tempRoot, "tasks-traversal-user");
        Directory.CreateDirectory(profileDir);

        var targetSource = new DiskBackedFakeSource(profileDir, new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["schtasks"] = new(0, string.Empty, string.Empty, false)
        });

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-startup-tasks",
            Name = "Startup Tasks",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items = [new AdapterItem { Id = "tasks", Type = PrimitiveType.CustomHook, HookId = "windows-scheduled-tasks" }]
        };

        var payloads = new[]
        {
            new Core.Primitives.CapturedPayload("tasks", "tasks://../../escape.xml", EntryKind.CliInventory, "<Task />"u8.ToArray(), Core.Diff.SemanticFormat.Xml),
            new Core.Primitives.CapturedPayload("tasks", "tasks://sub/../../escape2.xml", EntryKind.CliInventory, "<Task />"u8.ToArray(), Core.Diff.SemanticFormat.Xml),
            new Core.Primitives.CapturedPayload("tasks", "tasks://C:/Windows/System32/evil.xml", EntryKind.CliInventory, "<Task />"u8.ToArray(), Core.Diff.SemanticFormat.Xml),
            new Core.Primitives.CapturedPayload("tasks", @"tasks://\\server\share\evil.xml", EntryKind.CliInventory, "<Task />"u8.ToArray(), Core.Diff.SemanticFormat.Xml),
            new Core.Primitives.CapturedPayload("tasks", "tasks://MyTools/Safe.xml", EntryKind.CliInventory, "<Task />"u8.ToArray(), Core.Diff.SemanticFormat.Xml)
        };

        var stage = await hook.StageRestoreAsync(manifest, manifest.Items[0], payloads, targetSource, new Dictionary<string, string>(), ct);

        Assert.Equal(4, stage.Warnings.Count);
        var validWrite = Assert.Single(stage.FileWrites);
        Assert.EndsWith(Path.Combine("AppCapsule", "tasks", "MyTools", "Safe.xml"), validWrite.TargetPath, StringComparison.OrdinalIgnoreCase);
        Assert.Single(stage.RecommendedCommands);
    }

    [Fact]
    public async Task DevPackagesInventoryHook_StageRestore_DiffsLiveTargetPackages_AndFallsBackOnWingetTimeout()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new DevPackagesInventoryHook(TimeSpan.FromMilliseconds(40));

        var source = new FakeCliSource(new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["winget"] = new(0, "Git.Git\nMicrosoft.WindowsTerminal\n", string.Empty, false),
            ["dotnet"] = new(0, "Package Id      Version      Commands\n----------------------------------------\ndotnet-ef       10.0.0       dotnet-ef\n", string.Empty, false),
            ["scoop"] = new(127, string.Empty, "not found", false),
            ["choco"] = new(127, string.Empty, "not found", false),
            ["npm"] = new(0, "{\"dependencies\":{\"typescript\":{\"version\":\"5.8.0\"},\"eslint\":{\"version\":\"9.0.0\"}}}", string.Empty, false),
            ["pipx"] = new(127, string.Empty, "not found", false),
            ["cargo"] = new(127, string.Empty, "not found", false)
        });

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-dev-packages",
            Name = "Developer Packages",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.InventoryOnly,
            Items = [new AdapterItem { Id = "inventory", Type = Core.Adapters.PrimitiveType.CustomHook, HookId = "dev-packages-inventory" }]
        };

        var capture = await hook.CaptureAsync(
            manifest,
            manifest.Items[0],
            source,
            new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []),
            ct);

        // 1. Same installed packages on live target -> 0 recommended commands and 0 warnings.
        var identicalStage = await hook.StageRestoreAsync(
            manifest,
            manifest.Items[0],
            capture.Payloads,
            source,
            new Dictionary<string, string>(),
            ct);
        Assert.Empty(identicalStage.RecommendedCommands);
        Assert.Empty(identicalStage.Warnings);

        // 2. Partial target (Git.Git & dotnet-ef & typescript installed; Microsoft.WindowsTerminal & eslint missing)
        var partialTarget = new FakeCliSource(new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["winget"] = new(0, "Git.Git\n", string.Empty, false),
            ["dotnet"] = new(0, "Package Id      Version      Commands\n----------------------------------------\ndotnet-ef       10.0.0       dotnet-ef\n", string.Empty, false),
            ["npm"] = new(0, "{\"dependencies\":{\"typescript\":{\"version\":\"5.8.0\"}}}", string.Empty, false),
            ["scoop"] = new(127, string.Empty, "not found", false),
            ["choco"] = new(127, string.Empty, "not found", false),
            ["pipx"] = new(127, string.Empty, "not found", false),
            ["cargo"] = new(127, string.Empty, "not found", false)
        });

        var partialStage = await hook.StageRestoreAsync(
            manifest,
            manifest.Items[0],
            capture.Payloads,
            partialTarget,
            new Dictionary<string, string>(),
            ct);

        Assert.Equal(2, partialStage.RecommendedCommands.Count);
        Assert.Contains(partialStage.RecommendedCommands, c => c.Contains("--id Microsoft.WindowsTerminal", StringComparison.Ordinal));
        Assert.Contains("npm install -g eslint", partialStage.RecommendedCommands);
        Assert.DoesNotContain(partialStage.RecommendedCommands, c => c.Contains("Git.Git", StringComparison.Ordinal));
        Assert.DoesNotContain(partialStage.RecommendedCommands, c => c.Contains("dotnet-ef", StringComparison.Ordinal));
        Assert.DoesNotContain("winget configure winget/config.winget", partialStage.RecommendedCommands);

        // 3. Winget timeout on target -> falls back to `winget configure winget/config.winget` + timeout warning.
        var timeoutTarget = new DelayedWingetFakeSource(new Dictionary<string, CliExecutionResult>(StringComparer.OrdinalIgnoreCase)
        {
            ["dotnet"] = new(0, "Package Id      Version      Commands\n----------------------------------------\ndotnet-ef       10.0.0       dotnet-ef\n", string.Empty, false),
            ["npm"] = new(0, "{\"dependencies\":{\"typescript\":{\"version\":\"5.8.0\"},\"eslint\":{\"version\":\"9.0.0\"}}}", string.Empty, false)
        });

        var timeoutStage = await hook.StageRestoreAsync(
            manifest,
            manifest.Items[0],
            capture.Payloads,
            timeoutTarget,
            new Dictionary<string, string>(),
            ct);

        Assert.Contains(timeoutStage.Warnings, w => w.Contains("timed out", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("winget configure winget/config.winget", timeoutStage.RecommendedCommands);
    }

    [Fact]
    public async Task DevPackagesInventoryHook_ProbesChocoVersion_AndSelectsV2ListOrV1LocalOnly()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new DevPackagesInventoryHook();
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-dev-packages",
            Name = "Dev Packages",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.InventoryOnly,
            Items = [new AdapterItem { Id = "inventory", Type = PrimitiveType.CustomHook, HookId = "dev-packages-inventory" }]
        };

        // 1. Chocolatey v2.x uses `choco list` (no `--local-only`).
        var v2Source = new RecordingCliSource((exe, args) =>
        {
            if (!exe.Equals("choco", StringComparison.OrdinalIgnoreCase))
            {
                return new CliExecutionResult(127, string.Empty, "missing", false);
            }

            return args switch
            {
                "--version" => new CliExecutionResult(0, "2.3.0\n", string.Empty, false),
                "list" => new CliExecutionResult(0, "Chocolatey v2.3.0\ngit 2.47.0\n1 packages installed.\n", string.Empty, false),
                _ => new CliExecutionResult(1, string.Empty, $"unexpected args: {args}", false)
            };
        });

        var v2Result = await hook.CaptureAsync(manifest, manifest.Items[0], v2Source, new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []), ct);
        var v2Json = Encoding.UTF8.GetString(Assert.Single(v2Result.Payloads, p => p.LogicalPath == DevPackagesInventoryHook.DevToolsLogicalPath).ContentBytes);
        Assert.Contains("git", v2Json, StringComparison.Ordinal);
        Assert.Contains("2.47.0", v2Json, StringComparison.Ordinal);
        Assert.Contains(("choco", "--version"), v2Source.Invocations);
        Assert.Contains(("choco", "list"), v2Source.Invocations);
        Assert.DoesNotContain(("choco", "list --local-only"), v2Source.Invocations);

        // 2. Chocolatey v1.x uses `choco list --local-only`.
        var v1Source = new RecordingCliSource((exe, args) =>
        {
            if (!exe.Equals("choco", StringComparison.OrdinalIgnoreCase))
            {
                return new CliExecutionResult(127, string.Empty, "missing", false);
            }

            return args switch
            {
                "--version" => new CliExecutionResult(0, "1.4.0\n", string.Empty, false),
                "list --local-only" => new CliExecutionResult(0, "Chocolatey v1.4.0\n7zip 24.8.0\n1 packages installed.\n", string.Empty, false),
                _ => new CliExecutionResult(1, string.Empty, $"unexpected args: {args}", false)
            };
        });

        var v1Result = await hook.CaptureAsync(manifest, manifest.Items[0], v1Source, new TokenizationContext(new Dictionary<KnownFolderToken, string>(), []), ct);
        var v1Json = Encoding.UTF8.GetString(Assert.Single(v1Result.Payloads, p => p.LogicalPath == DevPackagesInventoryHook.DevToolsLogicalPath).ContentBytes);
        Assert.Contains("7zip", v1Json, StringComparison.Ordinal);
        Assert.Contains(("choco", "--version"), v1Source.Invocations);
        Assert.Contains(("choco", "list --local-only"), v1Source.Invocations);
        Assert.DoesNotContain(("choco", "list"), v1Source.Invocations);
    }

    private sealed class DiskBackedFakeSource(
        string userProfile,
        IReadOnlyDictionary<string, CliExecutionResult> responses) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m", Hostname = "h", WindowsVersion = "10.0", Username = "u" };
        public IReadOnlyList<string> DiscoverUsers() => ["u"];

        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
        {
            KnownFolderToken.UserProfile => userProfile,
            KnownFolderToken.AppData => Path.Combine(userProfile, "AppData", "Roaming"),
            KnownFolderToken.LocalAppData => Path.Combine(userProfile, "AppData", "Local"),
            _ => null
        };

        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => File.Exists(path);
        public Stream OpenRead(string path) => File.OpenRead(path);

        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) =>
            Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories) : [];

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => throw new FileNotFoundException(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(responses.TryGetValue(executable, out var r)
                ? r
                : new CliExecutionResult(127, string.Empty, "missing", false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }

    private sealed class DelayedWingetFakeSource(IReadOnlyDictionary<string, CliExecutionResult> responses) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m", Hostname = "h", WindowsVersion = "10.0", Username = "u" };
        public IReadOnlyList<string> DiscoverUsers() => ["u"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => null;
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => false;
        public Stream OpenRead(string path) => throw new FileNotFoundException(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => throw new FileNotFoundException(dbPath);

        public async Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct)
        {
            if (string.Equals(executable, "winget", StringComparison.OrdinalIgnoreCase))
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct).ConfigureAwait(false);
            }

            return responses.TryGetValue(executable, out var r)
                ? r
                : new CliExecutionResult(127, string.Empty, "missing", false);
        }

        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }

    private sealed class FakeCliSource(IReadOnlyDictionary<string, CliExecutionResult> responses) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m", Hostname = "h", WindowsVersion = "10.0", Username = "u" };
        public IReadOnlyList<string> DiscoverUsers() => ["u"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => null;
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => false;
        public Stream OpenRead(string path) => throw new FileNotFoundException(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => throw new FileNotFoundException(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(responses.TryGetValue(executable, out var r)
                ? r
                : new CliExecutionResult(127, string.Empty, "missing", false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }

    private sealed class RecordingCliSource(Func<string, string, CliExecutionResult> handler) : ICaptureSource
    {
        public List<(string Executable, string Args)> Invocations { get; } = [];

        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m", Hostname = "h", WindowsVersion = "10.0", Username = "u" };
        public IReadOnlyList<string> DiscoverUsers() => ["u"];
        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => null;
        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => false;
        public Stream OpenRead(string path) => throw new FileNotFoundException(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => throw new FileNotFoundException(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct)
        {
            Invocations.Add((executable, args));
            return Task.FromResult(handler(executable, args));
        }

        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }
}

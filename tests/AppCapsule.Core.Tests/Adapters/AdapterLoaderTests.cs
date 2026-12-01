using AppCapsule.Core.Adapters;
using YamlDotNet.Core;

namespace AppCapsule.Core.Tests.Adapters;

public sealed class AdapterLoaderTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_AdapterTests_{Guid.NewGuid():N}");

    public AdapterLoaderTests()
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
    public void LoadAll_CustomAdapterOverridesBuiltInById_AndResolvesDefaultRestoreMode()
    {
        var builtInDir = Path.Combine(_tempRoot, "builtin");
        var builtInAppsDir = Path.Combine(builtInDir, "apps");
        var builtInSystemDir = Path.Combine(builtInDir, "system");
        var customDir = Path.Combine(_tempRoot, "custom");

        Directory.CreateDirectory(builtInAppsDir);
        Directory.CreateDirectory(builtInSystemDir);
        Directory.CreateDirectory(customDir);

        File.WriteAllText(Path.Combine(builtInAppsDir, "obs-studio.yaml"), """
            schemaVersion: 1
            id: obs-studio
            name: OBS Studio Built-In
            category: creator
            supportLevel: verified
            items:
              - id: scenes
                type: file-glob
                path: "%APPDATA%/obs-studio/basic/scenes"
                include: ["*.json"]
            """);

        File.WriteAllText(Path.Combine(builtInSystemDir, "system-fonts.yaml"), """
            schemaVersion: 1
            id: system-fonts
            name: Windows User Fonts
            category: system
            supportLevel: verified
            items:
              - id: user-fonts
                type: custom-hook
                hookId: windows-fonts
            """);

        File.WriteAllText(Path.Combine(customDir, "obs-override.yaml"), """
            schemaVersion: 1
            id: obs-studio
            name: custom-override
            category: creator
            supportLevel: partial
            items:
              - id: global-ini
                type: ini-section
                path: "%APPDATA%/obs-studio/global.ini"
                excludeSections: ["RecentFiles"]
                excludeKeys: ["General/LastVersion"]
              - id: scenes
                type: file-glob
                path: "%APPDATA%/obs-studio/basic/scenes"
                include: ["*.json"]
            """);

        var loaded = new AdapterLoader().LoadAll(builtInDir, customDir);

        Assert.Equal(2, loaded.Count);

        var obs = Assert.Single(loaded, m => m.Id == "obs-studio");
        Assert.Equal("custom-override", obs.Name);
        Assert.Equal(SupportLevel.Partial, obs.SupportLevel);
        Assert.Equal(Path.Combine(customDir, "obs-override.yaml"), obs.SourcePath);
        Assert.Equal(2, obs.Items.Count);
        Assert.Equal(RestoreMode.Merge, obs.Items[0].EffectiveRestoreMode);
        Assert.Equal(RestoreMode.Replace, obs.Items[1].EffectiveRestoreMode);

        var fonts = Assert.Single(loaded, m => m.Id == "system-fonts");
        Assert.Equal(AdapterCategory.System, fonts.Category);
        Assert.Equal(RestoreMode.Merge, fonts.Items[0].EffectiveRestoreMode);
    }

    [Fact]
    public void LoadAll_MissingCustomDirectory_LoadsBuiltInOnly()
    {
        var builtInDir = Path.Combine(_tempRoot, "builtin-only");
        Directory.CreateDirectory(builtInDir);

        File.WriteAllText(Path.Combine(builtInDir, "git.yaml"), """
            schemaVersion: 1
            id: git
            name: Git
            category: dev
            supportLevel: verified
            items:
              - id: gitconfig
                type: path-rewrite
                path: "%USERPROFILE%/.gitconfig"
                rewritePaths: true
            """);

        var loaded = new AdapterLoader().LoadAll(builtInDir, Path.Combine(_tempRoot, "does-not-exist"));

        var git = Assert.Single(loaded);
        Assert.Equal("git", git.Id);
        Assert.True(git.Items[0].RewritePaths);
        Assert.Equal(RestoreMode.Merge, git.Items[0].EffectiveRestoreMode);
    }

    [Fact]
    public void LoadAll_DuplicateIdsWithinBuiltIn_ThrowsInvalidDataException()
    {
        var builtInDir = Path.Combine(_tempRoot, "dup-builtin");
        Directory.CreateDirectory(builtInDir);

        const string yaml = """
            schemaVersion: 1
            id: dup-app
            name: Duplicate App
            category: utility
            supportLevel: verified
            items:
              - id: cfg
                type: json-subset
                path: "%APPDATA%/dup/config.json"
            """;

        File.WriteAllText(Path.Combine(builtInDir, "a.yaml"), yaml);
        File.WriteAllText(Path.Combine(builtInDir, "b.yml"), yaml);

        Assert.Throws<InvalidDataException>(() => new AdapterLoader().LoadAll(builtInDir));
    }

    [Fact]
    public void LoadFromYaml_MapsAllPrimitivesChannelsAndSpecKeysWithoutReflection()
    {
        const string yaml = """
            schemaVersion: 1
            id: full-featured-app
            name: Full Featured App
            version: "1.2.0"
            category: browser
            supportLevel: rescue_only
            processesToClose: ["app.exe", "helper.exe"]
            requiresElevation: true
            channels:
              win32:
                detect:
                  wingetId: Example.FullApp
                  paths: ["%APPDATA%/FullApp"]
              msix:
                detect:
                  packageFamilyName: Example.FullApp_8wekyb3d8bbwe
                  paths: ["%LOCALAPPDATA%/Packages/Example.FullApp_8wekyb3d8bbwe/LocalState"]
              scoop:
                detect:
                  paths: ["%USERPROFILE%/scoop/apps/fullapp/current"]
                rootOverride: "%USERPROFILE%/scoop/apps/fullapp/current/config"
              portable:
                detect:
                  registryKey: "HKCU\\Software\\FullApp"
            items:
              - id: assets
                type: file-glob
                restoreMode: merge
                path: "%APPDATA%/FullApp/assets"
                include: ["**/*"]
                exclude: ["**/secret.json"]
                rewritePaths: true
                allowLargeAssets: true
              - id: settings
                type: json-subset
                restoreMode: replace
                path: "%APPDATA%/FullApp/settings.json"
                includeKeys: ["editor.*"]
                excludeKeys: ["telemetry.id"]
              - id: legacy-ini
                type: ini-section
                path: "%APPDATA%/FullApp/legacy.ini"
                excludeSections: ["Recent"]
                excludeKeys: ["Window/Pos"]
              - id: xml-cfg
                type: xml-xpath
                path: "%APPDATA%/FullApp/config.xml"
                xpaths: ["/Config/Theme", "/Config/Shortcuts"]
              - id: reg-tree
                type: registry-subtree
                registryKey: "HKCU\\Software\\FullApp\\Settings"
                excludeValues: ["InstallTimestamp"]
              - id: kv-db
                type: sqlite-kv
                path: "%APPDATA%/FullApp/state.vscdb"
                table: ItemTable
                includeKeyPrefixes: ["workbench."]
                excludeKeyPrefixes: ["workbench.last"]
              - id: cli-list
                type: cli-inventory
                executable: "fullapp.exe"
                args: "--list-plugins --json"
              - id: path-item
                type: path-rewrite
                path: "%APPDATA%/FullApp/paths.txt"
                rewritePaths: true
              - id: custom-step
                type: custom-hook
                hookId: browser-bookmarks-offline
            compatibilityRules:
              - kind: min-app-version
                value: "2.0.0"
                severity: blocking
                message: "Requires FullApp 2.0 or newer."
            postRestoreNotes:
              - "Sign back in after restore."
            """;

        var manifest = new AdapterLoader().LoadFromYaml(yaml, "full-featured-app.yaml");

        Assert.Equal(1, manifest.SchemaVersion);
        Assert.Equal("full-featured-app", manifest.Id);
        Assert.Equal("Full Featured App", manifest.Name);
        Assert.Equal("1.2.0", manifest.Version);
        Assert.Equal(AdapterCategory.Browser, manifest.Category);
        Assert.Equal(SupportLevel.RescueOnly, manifest.SupportLevel);
        Assert.Equal(["app.exe", "helper.exe"], manifest.ProcessesToClose);
        Assert.True(manifest.RequiresElevation);
        Assert.Equal("full-featured-app.yaml", manifest.SourcePath);

        Assert.Equal(4, manifest.Channels.Count);
        Assert.Equal("Example.FullApp", manifest.Channels["win32"].Detect?.WingetId);
        Assert.Equal("Example.FullApp_8wekyb3d8bbwe", manifest.Channels["msix"].Detect?.PackageFamilyName);
        Assert.Equal("%USERPROFILE%/scoop/apps/fullapp/current/config", manifest.Channels["scoop"].RootOverride);
        Assert.Equal(@"HKCU\Software\FullApp", manifest.Channels["portable"].Detect?.RegistryKey);

        Assert.Equal(9, manifest.Items.Count);
        Assert.Equal(PrimitiveType.FileGlob, manifest.Items[0].Type);
        Assert.Equal(RestoreMode.Merge, manifest.Items[0].EffectiveRestoreMode);
        Assert.True(manifest.Items[0].AllowLargeAssets);
        Assert.True(manifest.Items[0].RewritePaths);
        Assert.Equal(["**/secret.json"], manifest.Items[0].Exclude);

        Assert.Equal(PrimitiveType.JsonSubset, manifest.Items[1].Type);
        Assert.Equal(RestoreMode.Replace, manifest.Items[1].EffectiveRestoreMode);
        Assert.Equal(["editor.*"], manifest.Items[1].IncludeKeys);

        Assert.Equal(PrimitiveType.IniSection, manifest.Items[2].Type);
        Assert.Equal(["Recent"], manifest.Items[2].ExcludeSections);

        Assert.Equal(PrimitiveType.XmlXPath, manifest.Items[3].Type);
        Assert.Equal(["/Config/Theme", "/Config/Shortcuts"], manifest.Items[3].XPaths);

        Assert.Equal(PrimitiveType.RegistrySubtree, manifest.Items[4].Type);
        Assert.Equal(@"HKCU\Software\FullApp\Settings", manifest.Items[4].RegistryKey);
        Assert.Equal(["InstallTimestamp"], manifest.Items[4].ExcludeValues);

        Assert.Equal(PrimitiveType.SqliteKv, manifest.Items[5].Type);
        Assert.Equal("ItemTable", manifest.Items[5].Table);
        Assert.Equal(["workbench."], manifest.Items[5].IncludeKeyPrefixes);
        Assert.Equal(["workbench.last"], manifest.Items[5].ExcludeKeyPrefixes);

        Assert.Equal(PrimitiveType.CliInventory, manifest.Items[6].Type);
        Assert.Equal("fullapp.exe", manifest.Items[6].Executable);
        Assert.Equal("--list-plugins --json", manifest.Items[6].Args);

        Assert.Equal(PrimitiveType.PathRewrite, manifest.Items[7].Type);
        Assert.Equal(PrimitiveType.CustomHook, manifest.Items[8].Type);
        Assert.Equal("browser-bookmarks-offline", manifest.Items[8].HookId);

        var rule = Assert.Single(manifest.CompatibilityRules);
        Assert.Equal("min-app-version", rule.Kind);
        Assert.Equal("2.0.0", rule.Value);
        Assert.Equal(CompatibilitySeverity.Blocking, rule.Severity);
        Assert.Equal("Requires FullApp 2.0 or newer.", rule.Message);

        Assert.Equal(["Sign back in after restore."], manifest.PostRestoreNotes);

        var validation = AdapterValidator.Validate(
            manifest,
            new HashSet<string> { "browser-bookmarks-offline" });
        Assert.True(validation.IsValid);
        Assert.Empty(validation.Errors);
    }

    [Fact]
    public void LoadFromYaml_InvalidEnumValue_ThrowsYamlException()
    {
        const string yaml = """
            schemaVersion: 1
            id: invalid-enum
            name: Invalid Enum
            category: dev
            supportLevel: unsupported_tier
            items: []
            """;

        Assert.Throws<YamlException>(() => new AdapterLoader().LoadFromYaml(yaml, "bad.yaml"));
    }

    [Fact]
    public void Validate_RejectsUppercaseId_MissingHookId_AndInvalidSchemaVersion()
    {
        var badManifest = new AdapterManifest
        {
            SchemaVersion = 2,
            Id = "Obs_Studio",
            Name = "",
            Category = AdapterCategory.Creator,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "Bad_Item",
                    Type = PrimitiveType.CustomHook,
                    HookId = null
                },
                new AdapterItem
                {
                    Id = "unknown-hook-item",
                    Type = PrimitiveType.CustomHook,
                    HookId = "missing-hook"
                }
            ]
        };

        var result = AdapterValidator.Validate(badManifest, new HashSet<string> { "valid-hook" });

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("kebab-case", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("schemaVersion", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("name", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("hookId", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("missing-hook", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Validate_AllowsEmptyItemsOnlyWhenSupportLevelIsInventoryOnly()
    {
        var inventoryOnly = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "dev-inventory",
            Name = "Dev Inventory",
            Category = AdapterCategory.Dev,
            SupportLevel = SupportLevel.InventoryOnly,
            Items = []
        };

        var verifiedEmpty = inventoryOnly with { SupportLevel = SupportLevel.Verified };

        Assert.True(AdapterValidator.Validate(inventoryOnly).IsValid);

        var invalidResult = AdapterValidator.Validate(verifiedEmpty);
        Assert.False(invalidResult.IsValid);
        Assert.Contains(invalidResult.Errors, e => e.Contains("item", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Validate_RejectsInvalidChannelKey_EmptyDetectProbe_AndDuplicateItemIds()
    {
        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "bad-channels",
            Name = "Bad Channels",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            Channels = new Dictionary<string, ChannelDefinition>
            {
                ["chocolatey"] = new ChannelDefinition { Detect = new ChannelDetectProbe { WingetId = "Foo.Bar" } },
                ["win32"] = new ChannelDefinition { Detect = new ChannelDetectProbe() }
            },
            Items =
            [
                new AdapterItem { Id = "cfg", Type = PrimitiveType.JsonSubset, Path = "%APPDATA%/a.json" },
                new AdapterItem { Id = "cfg", Type = PrimitiveType.IniSection, Path = "%APPDATA%/a.ini" }
            ]
        };

        var result = AdapterValidator.Validate(manifest);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("chocolatey", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("win32", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("duplicate", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void LoadFromYaml_DuplicateKeysAndEmptyYaml_FailExplicitly()
    {
        const string duplicateKeyYaml = """
            schemaVersion: 1
            id: dup-key
            id: dup-key-2
            name: Dup Key
            category: dev
            supportLevel: verified
            items: []
            """;

        Assert.Throws<YamlException>(() => new AdapterLoader().LoadFromYaml(duplicateKeyYaml, "dup.yaml"));
        Assert.Throws<InvalidDataException>(() => new AdapterLoader().LoadFromYaml("   ", "empty.yaml"));
        Assert.Throws<DirectoryNotFoundException>(() => new AdapterLoader().LoadAll(Path.Combine(_tempRoot, "missing-dir")));
    }

    [Fact]
    public void Validate_MissingCategoryOrSupportLevelFromYaml_ReportsInvalidEnumErrors()
    {
        const string yaml = """
            schemaVersion: 1
            id: missing-enums
            name: Missing Enums
            items:
              - id: cfg
                type: json-subset
                path: "%APPDATA%/app/config.json"
            """;

        var manifest = new AdapterLoader().LoadFromYaml(yaml, "missing-enums.yaml");
        var result = AdapterValidator.Validate(manifest);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("category", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("supportLevel", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void AdapterSchemaJson_ExistsAndDefinesSpecPrimitivesAndChannels()
    {
        var schemaPath = FindSchemaPath();
        Assert.True(File.Exists(schemaPath), $"Expected schema file at '{schemaPath}'.");

        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(schemaPath));
        var root = doc.RootElement;

        var channels = root.GetProperty("properties").GetProperty("channels").GetProperty("properties");
        Assert.True(channels.TryGetProperty("win32", out _));
        Assert.True(channels.TryGetProperty("msix", out _));
        Assert.True(channels.TryGetProperty("scoop", out _));
        Assert.True(channels.TryGetProperty("portable", out _));

        var primitives = root
            .GetProperty("$defs")
            .GetProperty("adapterItem")
            .GetProperty("properties")
            .GetProperty("type")
            .GetProperty("enum")
            .EnumerateArray()
            .Select(static e => e.GetString())
            .ToHashSet(StringComparer.Ordinal);

        Assert.Equal(
            [
                "file-glob",
                "json-subset",
                "ini-section",
                "xml-xpath",
                "registry-subtree",
                "sqlite-kv",
                "cli-inventory",
                "path-rewrite",
                "custom-hook"
            ],
            primitives);
    }

    [Theory]
    [InlineData("processesToClose: [null]")]
    [InlineData("postRestoreNotes: [null]")]
    [InlineData("channels:\n  win32:\n    detect:\n      paths: [null, \"%APPDATA%/foo\"]")]
    [InlineData("items:\n  - id: files\n    type: file-glob\n    path: \"%APPDATA%/foo\"\n    include: [null]")]
    [InlineData("items:\n  - id: cfg\n    type: json-subset\n    path: \"%APPDATA%/foo.json\"\n    excludeKeys: [null]")]
    public void LoadFromYaml_NullElementInStringLists_ThrowsInvalidDataException(string fragment)
    {
        var yaml = $"""
            schemaVersion: 1
            id: null-list-entry
            name: Null List Entry
            category: utility
            supportLevel: verified
            {(fragment.StartsWith("items:", StringComparison.Ordinal) ? fragment : fragment + "\nitems:\n  - id: cfg\n    type: json-subset\n    path: \"%APPDATA%/foo.json\"")}
            """;

        Assert.Throws<InvalidDataException>(() => new AdapterLoader().LoadFromYaml(yaml, "null-list.yaml"));
    }

    [Fact]
    public void Validate_RejectsBlankStringListElements_AndBlankOptionalStrings()
    {
        const string yaml = """
            schemaVersion: 1
            id: blank-strings
            name: Blank Strings
            version: "   "
            category: utility
            supportLevel: verified
            processesToClose: ["app.exe", ""]
            postRestoreNotes: ["   "]
            channels:
              win32:
                rootOverride: "  "
                detect:
                  wingetId: " "
                  paths: ["", "%APPDATA%/foo"]
            items:
              - id: files
                type: file-glob
                path: "%APPDATA%/foo"
                include: [""]
                exclude: [" "]
              - id: json
                type: json-subset
                path: "%APPDATA%/foo.json"
                includeKeys: [""]
                excludeKeys: ["  "]
              - id: ini
                type: ini-section
                path: "%APPDATA%/foo.ini"
                excludeSections: [""]
              - id: reg
                type: registry-subtree
                registryKey: "HKCU\\Software\\Foo"
                excludeValues: [" "]
              - id: sqlite
                type: sqlite-kv
                path: "%APPDATA%/state.vscdb"
                table: "   "
                includeKeyPrefixes: [""]
                excludeKeyPrefixes: [" "]
            compatibilityRules:
              - kind: min-app-version
                value: "1.0.0"
                message: "  "
            """;

        var manifest = new AdapterLoader().LoadFromYaml(yaml, "blank-strings.yaml");
        var result = AdapterValidator.Validate(manifest);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("version", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("processesToClose", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("postRestoreNotes", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("rootOverride", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("wingetId", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("detect.paths", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("include", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("exclude", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("includeKeys", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("excludeKeys", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("excludeSections", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("excludeValues", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("table", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("includeKeyPrefixes", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("excludeKeyPrefixes", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Errors, e => e.Contains("message", StringComparison.OrdinalIgnoreCase));

        var directWithNull = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "direct-null",
            Name = "Direct Null",
            Category = AdapterCategory.Utility,
            SupportLevel = SupportLevel.Verified,
            ProcessesToClose = [null!],
            Items = [new AdapterItem { Id = "cfg", Type = PrimitiveType.JsonSubset, Path = "%APPDATA%/a.json" }]
        };
        var directResult = AdapterValidator.Validate(directWithNull);
        Assert.False(directResult.IsValid);
        Assert.Contains(directResult.Errors, e => e.Contains("processesToClose", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void CompatibilityRuleSeverity_WhenOmitted_DefaultsToWarningAndMatchesSchema()
    {
        const string yaml = """
            schemaVersion: 1
            id: compat-default
            name: Compat Default
            category: dev
            supportLevel: verified
            items:
              - id: cfg
                type: json-subset
                path: "%APPDATA%/app/settings.json"
            compatibilityRules:
              - kind: min-app-version
                value: "1.2.3"
            """;

        var manifest = new AdapterLoader().LoadFromYaml(yaml, "compat-default.yaml");
        var rule = Assert.Single(manifest.CompatibilityRules);
        Assert.Equal(CompatibilitySeverity.Warning, rule.Severity);
        Assert.True(AdapterValidator.Validate(manifest).IsValid);

        var schemaPath = FindSchemaPath();
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(schemaPath));
        var compatRule = doc.RootElement.GetProperty("$defs").GetProperty("compatibilityRule");
        var required = compatRule.GetProperty("required").EnumerateArray().Select(static e => e.GetString()).ToList();

        Assert.DoesNotContain("severity", required);
        Assert.Equal("warning", compatRule.GetProperty("properties").GetProperty("severity").GetProperty("default").GetString());
    }

    private static string FindSchemaPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "adapters", "schema", "adapter.schema.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new FileNotFoundException("Could not locate adapters/schema/adapter.schema.json from test output directory.");
    }
}

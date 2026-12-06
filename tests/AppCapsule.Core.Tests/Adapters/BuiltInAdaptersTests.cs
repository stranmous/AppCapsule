using AppCapsule.Core.Adapters;

namespace AppCapsule.Core.Tests.Adapters;

public sealed class BuiltInAdaptersTests
{
    private static readonly HashSet<string> RegisteredWindowsHookIds = new(StringComparer.Ordinal)
    {
        "vscode-extensions",
        "windows-fonts",
        "windows-env-path",
        "windows-scheduled-tasks",
        "ssh-fingerprint",
        "dev-packages-inventory",
        "wifi-profiles-offline",
        "browser-bookmarks-offline"
    };

    private static readonly string[] ExpectedAppIds =
    [
        "7zip",
        "alacritty",
        "autohotkey",
        "cursor",
        "equalizer-apo",
        "everything",
        "flow-launcher",
        "git",
        "notepadplusplus",
        "obs-studio",
        "oh-my-posh",
        "powershell",
        "powertoys",
        "putty",
        "sharex",
        "starship",
        "vscode",
        "wezterm",
        "windows-terminal",
        "windsurf"
    ];

    private static readonly string[] ExpectedSystemIds =
    [
        "system-dev-packages",
        "system-env-path",
        "system-explorer-tweaks",
        "system-fonts",
        "system-hosts",
        "system-ssh-safe",
        "system-startup-tasks",
        "system-wsl"
    ];

    private static readonly string[] ExpectedRescueIds =
    [
        "rescue-browser-bookmarks",
        "rescue-wifi-profiles"
    ];

    [Fact]
    public void BuiltInAdapters_LoadAll30Manifests_AndPassSchemaAndHookValidation()
    {
        var adaptersRoot = FindAdaptersRoot();
        var appsDir = Path.Combine(adaptersRoot, "apps");
        var systemDir = Path.Combine(adaptersRoot, "system");
        var rescueDir = Path.Combine(adaptersRoot, "rescue");

        Assert.True(Directory.Exists(appsDir), $"Expected apps directory at '{appsDir}'.");
        Assert.True(Directory.Exists(systemDir), $"Expected system directory at '{systemDir}'.");
        Assert.True(Directory.Exists(rescueDir), $"Expected rescue directory at '{rescueDir}'.");

        var loader = new AdapterLoader();
        var appManifests = loader.LoadAll(appsDir);
        var systemManifests = loader.LoadAll(systemDir);
        var rescueManifests = loader.LoadAll(rescueDir);
        var allManifests = loader.LoadAll(adaptersRoot);

        Assert.Equal(20, appManifests.Count);
        Assert.Equal(8, systemManifests.Count);
        Assert.Equal(2, rescueManifests.Count);
        Assert.Equal(30, allManifests.Count);

        Assert.Equal(ExpectedAppIds, appManifests.Select(static m => m.Id).OrderBy(static id => id, StringComparer.Ordinal).ToArray());
        Assert.Equal(ExpectedSystemIds, systemManifests.Select(static m => m.Id).OrderBy(static id => id, StringComparer.Ordinal).ToArray());
        Assert.Equal(ExpectedRescueIds, rescueManifests.Select(static m => m.Id).OrderBy(static id => id, StringComparer.Ordinal).ToArray());
        Assert.All(rescueManifests, static m =>
        {
            Assert.Equal(AdapterCategory.Rescue, m.Category);
            Assert.Equal(SupportLevel.RescueOnly, m.SupportLevel);
        });

        foreach (var manifest in allManifests)
        {
            Assert.NotNull(manifest.SourcePath);
            Assert.Equal(".yaml", Path.GetExtension(manifest.SourcePath), StringComparer.OrdinalIgnoreCase);

            var stem = Path.GetFileNameWithoutExtension(manifest.SourcePath);
            Assert.Equal(stem, manifest.Id);

            var validation = AdapterValidator.Validate(manifest, RegisteredWindowsHookIds);
            Assert.True(
                validation.IsValid,
                $"Manifest '{manifest.Id}' failed validation: {string.Join("; ", validation.Errors)}");
        }
    }

    [Fact]
    public void BuiltInAdapters_EnforcePinnedRulesAndSecurityExclusions()
    {
        var loader = new AdapterLoader();
        var manifests = loader.LoadAll(FindAdaptersRoot())
            .ToDictionary(static m => m.Id, StringComparer.Ordinal);

        // obs-studio excludes **/service.json
        var obs = manifests["obs-studio"];
        Assert.Contains(
            obs.Items,
            item => item.Type == PrimitiveType.FileGlob &&
                    item.Exclude.Contains("**/service.json", StringComparer.Ordinal));

        // sharex excludes UploadersConfig.json and does not use scoop/persist fallback in scoop detect.paths
        var sharex = manifests["sharex"];
        Assert.Contains(
            sharex.Items,
            item => item.Type == PrimitiveType.FileGlob &&
                    item.Exclude.Any(pattern => pattern.Contains("UploadersConfig.json", StringComparison.OrdinalIgnoreCase)));
        Assert.True(sharex.Channels.TryGetValue("scoop", out var sharexScoop));
        Assert.DoesNotContain(
            sharexScoop.Detect!.Paths,
            path => path.Contains("scoop/persist", StringComparison.OrdinalIgnoreCase));

        // windows-terminal declares both msix and scoop channels, targets channel-relative settings.json,
        // and does not use scoop/persist fallback in scoop detect.paths
        var wt = manifests["windows-terminal"];
        Assert.True(wt.Channels.ContainsKey("msix"));
        Assert.True(wt.Channels.ContainsKey("scoop"));
        Assert.DoesNotContain(
            wt.Channels["scoop"].Detect!.Paths,
            path => path.Contains("scoop/persist", StringComparison.OrdinalIgnoreCase));
        Assert.False(string.IsNullOrWhiteSpace(wt.Channels["msix"].Detect?.PackageFamilyName));
        Assert.Contains(
            wt.Items,
            item => item.Type == PrimitiveType.JsonSubset &&
                    string.Equals(item.Path, "settings.json", StringComparison.OrdinalIgnoreCase) &&
                    item.RewritePaths);

        // git uses RestoreMode.Replace on gitconfig and xdg-git-config
        var git = manifests["git"];
        var gitConfigItem = Assert.Single(git.Items, item => item.Id == "gitconfig");
        Assert.Equal(RestoreMode.Replace, gitConfigItem.EffectiveRestoreMode);
        Assert.Equal(RestoreMode.Replace, gitConfigItem.RestoreMode);
        var xdgGitItem = Assert.Single(git.Items, item => item.Id == "xdg-git-config");
        Assert.Equal(RestoreMode.Replace, xdgGitItem.EffectiveRestoreMode);
        Assert.Equal(RestoreMode.Replace, xdgGitItem.RestoreMode);

        // system-hosts and equalizer-apo require elevation
        var hosts = manifests["system-hosts"];
        Assert.True(hosts.RequiresElevation);
        Assert.NotEmpty(hosts.PostRestoreNotes);
        var hostsItem = Assert.Single(hosts.Items);
        Assert.Equal(PrimitiveType.FileGlob, hostsItem.Type);
        Assert.Equal("%WINDIR%/System32/drivers/etc/hosts", hostsItem.Path);
        Assert.Equal(RestoreMode.Merge, hostsItem.EffectiveRestoreMode);

        var equalizer = manifests["equalizer-apo"];
        Assert.True(equalizer.RequiresElevation);

        // 7zip & putty registry targets
        var sevenZip = manifests["7zip"];
        Assert.Contains(
            sevenZip.Items,
            item => item.Type == PrimitiveType.RegistrySubtree &&
                    string.Equals(item.RegistryKey, @"HKCU\Software\7-Zip", StringComparison.OrdinalIgnoreCase));

        var putty = manifests["putty"];
        Assert.Contains(
            putty.Items,
            item => item.Type == PrimitiveType.RegistrySubtree &&
                    string.Equals(item.RegistryKey, @"HKCU\Software\SimonTatham\PuTTY\Sessions", StringComparison.OrdinalIgnoreCase));

        // system-env-path uses windows-env-path on HKCU\Environment without elevation
        var envPath = manifests["system-env-path"];
        Assert.False(envPath.RequiresElevation);
        Assert.Contains(
            envPath.Items,
            item => item.Type == PrimitiveType.CustomHook &&
                    item.HookId == "windows-env-path" &&
                    string.Equals(item.RegistryKey, @"HKCU\Environment", StringComparison.OrdinalIgnoreCase));

        // powershell uses %USERPROFILE% Documents paths instead of unexpanded $PROFILE
        var powershell = manifests["powershell"];
        Assert.Contains(
            powershell.Items,
            item => string.Equals(item.Path, "%USERPROFILE%/Documents/PowerShell", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(
            powershell.Items,
            item => string.Equals(item.Path, "%USERPROFILE%/Documents/WindowsPowerShell", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("$PROFILE", File.ReadAllText(powershell.SourcePath!), StringComparison.OrdinalIgnoreCase);

        // system-explorer-tweaks covers Explorer Advanced + LongPathsEnabled + classic Win11 context menu / Dev Mode
        var explorer = manifests["system-explorer-tweaks"];
        Assert.False(explorer.RequiresElevation);
        var fileSystemItem = Assert.Single(
            explorer.Items,
            item => item.Type == PrimitiveType.RegistrySubtree &&
                    (item.RegistryKey ?? string.Empty).EndsWith(@"Control\FileSystem", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("LongPathsEnabled", fileSystemItem.IncludeValues, StringComparer.OrdinalIgnoreCase);

        var devModeItem = Assert.Single(
            explorer.Items,
            item => item.Type == PrimitiveType.RegistrySubtree &&
                    (item.RegistryKey ?? string.Empty).EndsWith(@"AppModelUnlock", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("AllowDevelopmentWithoutDevLicense", devModeItem.IncludeValues, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("AllowAllTrustedApps", devModeItem.IncludeValues, StringComparer.OrdinalIgnoreCase);

        Assert.Contains(
            explorer.Items,
            item => item.Type == PrimitiveType.RegistrySubtree &&
                    (item.RegistryKey ?? string.Empty).EndsWith(@"Explorer\Advanced", StringComparison.OrdinalIgnoreCase));

        // vscode state.vscdb captures portable workbench/panel/activity keys without self-excluding them
        var vscode = manifests["vscode"];
        var stateDbItem = Assert.Single(
            vscode.Items,
            item => item.Type == PrimitiveType.SqliteKv &&
                    (item.Path ?? string.Empty).EndsWith("state.vscdb", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("workbench.activity.pinnedViewlets", stateDbItem.IncludeKeyPrefixes, StringComparer.Ordinal);
        Assert.Contains("colorThemeData", stateDbItem.IncludeKeyPrefixes, StringComparer.Ordinal);
        Assert.DoesNotContain("workbench.activity.", stateDbItem.ExcludeKeyPrefixes, StringComparer.Ordinal);
        Assert.DoesNotContain("workbench.panel.", stateDbItem.ExcludeKeyPrefixes, StringComparer.Ordinal);
    }

    private static string FindAdaptersRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "adapters");
            if (File.Exists(Path.Combine(candidate, "schema", "adapter.schema.json")))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository 'adapters/' directory.");
    }
}

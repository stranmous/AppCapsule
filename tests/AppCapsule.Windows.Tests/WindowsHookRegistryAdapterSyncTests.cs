using AppCapsule.Core.Adapters;

namespace AppCapsule.Windows.Tests;

public sealed class WindowsHookRegistryAdapterSyncTests
{
    [Fact]
    public void BuiltInAdapters_ValidateAgainstWindowsHookRegistry_AndAreCopiedToCliOutput()
    {
        var repoRoot = FindRepoRoot();
        var repoAdaptersDir = Path.Combine(repoRoot, "adapters");
        var registeredHooks = WindowsHookRegistry.CreateDefault().Keys.ToHashSet(StringComparer.Ordinal);

        var loader = new AdapterLoader();
        var sourceManifests = loader.LoadAll(repoAdaptersDir);
        Assert.Equal(22, sourceManifests.Count);

        foreach (var manifest in sourceManifests)
        {
            var result = AdapterValidator.Validate(manifest, registeredHooks);
            Assert.True(
                result.IsValid,
                $"Manifest '{manifest.Id}' failed validation against WindowsHookRegistry: {string.Join("; ", result.Errors)}");
        }

        // Verify AppCapsule.Cli output directory contains all 22 copied YAML files.
        var configuration =
#if DEBUG
            "Debug";
#else
            "Release";
#endif
        var cliAdaptersDir = Path.Combine(
            repoRoot,
            "src",
            "AppCapsule.Cli",
            "bin",
            configuration,
            "net10.0-windows10.0.19041.0",
            "adapters");

        Assert.True(Directory.Exists(cliAdaptersDir), $"Expected copied adapters directory at '{cliAdaptersDir}'.");

        var copiedManifests = loader.LoadAll(cliAdaptersDir);
        Assert.Equal(22, copiedManifests.Count);
        Assert.Equal(
            sourceManifests.Select(static m => m.Id),
            copiedManifests.Select(static m => m.Id));

        Assert.Equal(12, Directory.EnumerateFiles(Path.Combine(cliAdaptersDir, "apps"), "*.yaml").Count());
        Assert.Equal(8, Directory.EnumerateFiles(Path.Combine(cliAdaptersDir, "system"), "*.yaml").Count());
        Assert.Equal(2, Directory.EnumerateFiles(Path.Combine(cliAdaptersDir, "rescue"), "*.yaml").Count());

        // Also ensure test/referencing output directory received the copied adapters.
        var localOutputAdaptersDir = Path.Combine(AppContext.BaseDirectory, "adapters");
        Assert.True(Directory.Exists(localOutputAdaptersDir), $"Expected referenced adapters directory at '{localOutputAdaptersDir}'.");
        Assert.Equal(22, loader.LoadAll(localOutputAdaptersDir).Count);
    }

    [Fact]
    public void LiveWindowsSource_CreateProcessStartInfo_SetsWslUtf8ForWslExecutables()
    {
        var wslExePsi = LiveWindowsSource.CreateProcessStartInfo(@"C:\Windows\System32\wsl.exe", "--list --verbose");
        Assert.True(wslExePsi.Environment.TryGetValue("WSL_UTF8", out var wslExeValue));
        Assert.Equal("1", wslExeValue);

        var wslCmdPsi = LiveWindowsSource.CreateProcessStartInfo(@"C:\Tools\wsl.cmd", "--list --verbose");
        Assert.True(wslCmdPsi.Environment.TryGetValue("WSL_UTF8", out var wslCmdValue));
        Assert.Equal("1", wslCmdValue);

        var otherPsi = LiveWindowsSource.CreateProcessStartInfo(@"C:\Windows\System32\whoami.exe", string.Empty);
        Assert.False(otherPsi.Environment.ContainsKey("WSL_UTF8"));
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "AppCapsule.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate AppCapsule.slnx repository root.");
    }
}

using System.Text;
using System.Text.Json;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Windows.Hooks;

namespace AppCapsule.Windows.Tests;

public sealed class WindowsEnvPathHookTests
{
    [Fact]
    public void MergePathValues_DeduplicatesCaseInsensitivelyAndNormalizesTrailingSlashes_WithoutDroppingExisting()
    {
        const string existingTargetPath = @"C:\Windows\System32;C:\Tools\Git\cmd\;D:\ExistingCustom\bin";
        const string capturedPath = @"c:\tools\git\cmd;C:\Tools\Git\cmd/;D:\existingcustom\bin\;E:\NewSdk\bin\;%USERPROFILE%\.dotnet\tools;C:\";

        var merged = WindowsEnvPathHook.MergePathValues(existingTargetPath, capturedPath);
        var segments = merged.Split(';', StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal(
        [
            @"C:\Windows\System32",
            @"C:\Tools\Git\cmd\",
            @"D:\ExistingCustom\bin",
            @"E:\NewSdk\bin\",
            @"%USERPROFILE%\.dotnet\tools",
            @"C:\"
        ], segments);
    }

    [Fact]
    public async Task StageRestoreAsync_StagesSafeMergeRegistryOperation_PreservingTargetPathSegments()
    {
        var ct = TestContext.Current.CancellationToken;
        var hook = new WindowsEnvPathHook();
        Assert.Equal("windows-env-path", hook.HookId);

        var source = new StubEnvSource(
            userProfile: @"C:\Users\Alice",
            pathKind: RegistryValueKind.ExpandString,
            pathValue: @"C:\Users\Alice\.cargo\bin;C:\SharedTools\bin\");

        var target = new StubEnvSource(
            userProfile: @"C:\Users\Bob",
            pathKind: RegistryValueKind.ExpandString,
            pathValue: @"C:\LocalOnly\bin;C:\SharedTools\bin;C:\Users\Bob\.dotnet\tools");

        var manifest = new AdapterManifest
        {
            SchemaVersion = 1,
            Id = "system-env-path",
            Name = "Environment PATH",
            Category = AdapterCategory.System,
            SupportLevel = SupportLevel.Verified,
            Items =
            [
                new AdapterItem
                {
                    Id = "user-env",
                    Type = PrimitiveType.CustomHook,
                    HookId = "windows-env-path",
                    RegistryKey = @"HKCU\Environment",
                    RewritePaths = true
                }
            ]
        };

        var tokenization = new TokenizationContext(
            new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.UserProfile] = @"C:\Users\Alice"
            },
            []);

        var capture = await hook.CaptureAsync(manifest, manifest.Items[0], source, tokenization, ct);
        var payload = Assert.Single(capture.Payloads);
        Assert.Equal(EntryKind.Registry, payload.EntryKind);

        var stage = await hook.StageRestoreAsync(
            manifest,
            manifest.Items[0],
            capture.Payloads,
            target,
            new Dictionary<string, string>(),
            ct);

        var op = Assert.Single(stage.RegistryOperations);
        Assert.Equal(RegistryRoot.Hkcu, op.Root);
        Assert.Equal("Environment", op.SubKeyPath);
        Assert.Equal(RestoreMode.Merge, op.Mode);

        var pathEntry = Assert.Single(op.Tree.Keys[""], e => string.Equals(e.Name, "Path", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(RegistryValueKind.ExpandString, pathEntry.Kind);

        var mergedSegments = pathEntry.ValueData.Split(';', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(
        [
            @"C:\LocalOnly\bin",
            @"C:\SharedTools\bin",
            @"C:\Users\Bob\.dotnet\tools",
            @"C:\Users\Bob\.cargo\bin"
        ], mergedSegments);
    }

    private sealed class StubEnvSource(string userProfile, RegistryValueKind pathKind, string pathValue) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;
        public MachineRecord GetMachineMetadata() => new() { MachineId = "m1", Hostname = "HOST", WindowsVersion = "10.0.26300", Username = "user" };
        public IReadOnlyList<string> DiscoverUsers() => ["user"];

        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
        {
            KnownFolderToken.UserProfile => userProfile,
            KnownFolderToken.AppData => Path.Combine(userProfile, "AppData", "Roaming"),
            KnownFolderToken.LocalAppData => Path.Combine(userProfile, "AppData", "Local"),
            _ => null
        };

        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => false;
        public Stream OpenRead(string path) => throw new FileNotFoundException(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];

        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null)
        {
            if (root == RegistryRoot.Hkcu && string.Equals(subKeyPath.Trim('\\'), "Environment", StringComparison.OrdinalIgnoreCase))
            {
                return new RegistryTreeSnapshot(
                    @"HKEY_CURRENT_USER\Environment",
                    new Dictionary<string, IReadOnlyList<RegistryValueEntry>>
                    {
                        [""] = [new RegistryValueEntry("Path", pathKind, pathValue)]
                    });
            }

            return null;
        }

        public byte[] ReadSqliteDatabaseBytes(string dbPath) => throw new FileNotFoundException(dbPath);
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }
}

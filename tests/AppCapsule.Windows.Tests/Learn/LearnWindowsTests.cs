using System.Security.Principal;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Windows.Learn;
using Microsoft.Win32;
using Win32Registry = Microsoft.Win32.Registry;

namespace AppCapsule.Windows.Tests.Learn;

public sealed class LearnWindowsTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        AppContext.BaseDirectory,
        $"AppCapsule_LearnTests_{Guid.NewGuid():N}");

    private readonly string _testRegSubKey = $@"Software\AppCapsule_Test_Learn_{Guid.NewGuid():N}";

    public LearnWindowsTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        Win32Registry.CurrentUser.DeleteSubKeyTree(_testRegSubKey, throwOnMissingSubKey: false);
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task StandardLearnService_CapturesRealFswAndHkcuDiff_FiltersNoise_ScrubsSecrets_AndWritesValidYaml()
    {
        var ct = TestContext.Current.CancellationToken;
        var userRoot = Path.Combine(_tempRoot, "user");
        var appDataDir = Path.Combine(userRoot, "AppData", "Roaming");
        var vaultDir = Path.Combine(_tempRoot, "vault");
        var targetAppDir = Path.Combine(appDataDir, "AcmeStudio");
        var noisyCacheDir = Path.Combine(targetAppDir, "GPUCache");

        Directory.CreateDirectory(targetAppDir);
        Directory.CreateDirectory(noisyCacheDir);

        var source = new TempFolderCaptureSource(userRoot, appDataDir, Path.Combine(userRoot, "AppData", "Local"));
        var service = new WindowsLearnService(source, new VaultPaths(vaultDir));

        var configSeenTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stopCts.CancelAfter(TimeSpan.FromSeconds(10));

        var settingsPath = Path.Combine(targetAppDir, "settings.json");
        var cachePath = Path.Combine(noisyCacheDir, "index.dat");

        var learnTask = service.LearnAsync(
            new WindowsLearnRequest
            {
                AppOrExecutable = "Acme Studio",
                CompanyName = "Acme",
                Category = AdapterCategory.Creator,
                WatchDirectories = [appDataDir],
                RegistryRootSubKey = _testRegSubKey,
                OnEvent = evt =>
                {
                    if (evt.Path.EndsWith("settings.json", StringComparison.OrdinalIgnoreCase))
                    {
                        configSeenTcs.TrySetResult();
                    }
                }
            },
            stopCts.Token);

        await Task.Delay(150, ct);

        await File.WriteAllTextAsync(
            settingsPath,
            """
            {
              "theme": "midnight",
              "api_token": "super-secret-oauth-token-12345"
            }
            """,
            ct);
        await File.WriteAllTextAsync(cachePath, "transient-gpu-cache-blob", ct);

        using (var regKey = Win32Registry.CurrentUser.CreateSubKey($@"{_testRegSubKey}\AcmeStudio", writable: true))
        {
            regKey.SetValue("LastProject", "demo.acme", Microsoft.Win32.RegistryValueKind.String);
        }

        await configSeenTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await Task.Delay(150, ct);
        stopCts.Cancel();

        var outcome = await learnTask;

        Assert.True(File.Exists(outcome.OutputPath));
        Assert.Equal("acme-studio", outcome.Draft.Manifest.Id);
        Assert.True(outcome.Draft.Validation.IsValid, string.Join("; ", outcome.Draft.Validation.Errors));
        Assert.True(outcome.Draft.FilteredNoiseCount >= 1);
        Assert.Contains("api_token", outcome.Draft.AutoExcludedKeys, StringComparer.OrdinalIgnoreCase);

        Assert.Contains(
            outcome.RecordedEvents,
            e => e.Kind is LearnEventKind.RegistryKeyCreate or LearnEventKind.RegistryValueSet &&
                 e.Path.Contains("AcmeStudio", StringComparison.OrdinalIgnoreCase));

        var loaded = new AdapterLoader().LoadFromYaml(await File.ReadAllTextAsync(outcome.OutputPath, ct), outcome.OutputPath);
        var validation = AdapterValidator.Validate(loaded);
        Assert.True(validation.IsValid, string.Join("; ", validation.Errors));
        Assert.Contains(loaded.Items, i => i.Type == PrimitiveType.JsonSubset && i.Path!.Contains("AcmeStudio/settings.json", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(loaded.Items, i => i.Type == PrimitiveType.RegistrySubtree && i.RegistryKey!.Contains("AcmeStudio", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void KernelEtwHelpers_PidTreeTracker_And_NtPathNormalizer_BehaveCorrectly()
    {
        var tracker = new PidTreeTracker(@"C:\Tools\MyEditor.exe", initialPids: [100]);

        Assert.True(tracker.IsTracked(100));
        Assert.True(tracker.OnProcessStart(200, 100, @"C:\Tools\helper.exe"));
        Assert.True(tracker.OnProcessStart(300, 200, @"C:\Tools\worker.exe"));
        Assert.False(tracker.OnProcessStart(999, 1, @"C:\Windows\System32\svchost.exe"));
        Assert.True(tracker.OnProcessStart(450, 888, @"D:\Portable\MyEditor.exe"));

        tracker.OnProcessStop(200);
        // Trailing ETW events flushed for pid 200 remain tracked; new unrelated children of stopped pid are rejected.
        Assert.True(tracker.IsTracked(200));
        Assert.True(tracker.IsTracked(300));
        Assert.False(tracker.OnProcessStart(201, 200, @"C:\Tools\other.exe"));

        var sid = WindowsIdentity.GetCurrent().User?.Value ?? "S-1-5-21-1000-2000-3000-1001";
        Assert.Equal(
            @"HKCU\Software\Acme\Settings",
            NtPathNormalizer.NormalizeNtRegistryPath($@"\REGISTRY\USER\{sid}\Software\Acme\Settings", sid));
        Assert.Equal(
            @"HKCU\Software\Classes\demo",
            NtPathNormalizer.NormalizeNtRegistryPath($@"\REGISTRY\USER\{sid}\Software\Classes\demo", sid));
        Assert.Equal(
            @"HKLM\SOFTWARE\Acme\App",
            NtPathNormalizer.NormalizeNtRegistryPath(@"\REGISTRY\MACHINE\SOFTWARE\Acme\App", sid));

        var deviceMap = NtPathNormalizer.BuildDeviceToDriveMap();
        var sysDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
        var fakeEntry = new Dictionary<string, string>(deviceMap, StringComparer.OrdinalIgnoreCase)
        {
            [@"\Device\HarddiskVolume99"] = "Z:"
        };
        Assert.Equal(
            @"Z:\Users\Tester\AppData\Roaming\App\cfg.json",
            NtPathNormalizer.TranslateNtDevicePath(@"\Device\HarddiskVolume99\Users\Tester\AppData\Roaming\App\cfg.json", fakeEntry));
        Assert.Contains(sysDrive, deviceMap.Values, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task KernelEtwLearnRecorder_WhenNotElevated_ThrowsElevationRequiredException()
    {
        var ct = TestContext.Current.CancellationToken;
        var recorder = new KernelEtwLearnRecorder(isElevatedCheck: static () => false);

        var ex = await Assert.ThrowsAsync<ElevationRequiredException>(() =>
            recorder.RecordAsync(
                new LearnRecorderOptions
                {
                    AppName = "DemoApp",
                    Mode = LearnRecordingMode.ElevatedKernelEtw
                },
                ct));

        Assert.Contains("Administrator", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class TempFolderCaptureSource(string userRoot, string appData, string localAppData) : ICaptureSource
    {
        public SourceKind SourceKind => SourceKind.Live;

        public MachineRecord GetMachineMetadata() => new()
        {
            MachineId = "learn-test-machine",
            Hostname = "LEARN-TEST",
            WindowsVersion = "10.0.26300.9974",
            Username = "LearnTester"
        };

        public IReadOnlyList<string> DiscoverUsers() => ["LearnTester"];

        public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
        {
            KnownFolderToken.UserProfile => userRoot,
            KnownFolderToken.AppData => appData,
            KnownFolderToken.LocalAppData => localAppData,
            _ => null
        };

        public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];
        public bool FileExists(string path) => File.Exists(path);
        public Stream OpenRead(string path) => File.OpenRead(path);
        public IEnumerable<string> EnumerateFiles(string root, string includeGlob) => [];
        public RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null) => null;
        public byte[] ReadSqliteDatabaseBytes(string dbPath) => [];
        public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct) =>
            Task.FromResult(new CliExecutionResult(0, string.Empty, string.Empty, false));
        public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest) => [];
    }
}

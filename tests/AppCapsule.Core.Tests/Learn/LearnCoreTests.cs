using System.Text;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Paths;

namespace AppCapsule.Core.Tests.Learn;

public sealed class LearnCoreTests
{
    private static TokenizationContext CreateSampleTokenization() =>
        new(
            new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.UserProfile] = @"C:\Users\Alice",
                [KnownFolderToken.AppData] = @"C:\Users\Alice\AppData\Roaming",
                [KnownFolderToken.LocalAppData] = @"C:\Users\Alice\AppData\Local",
                [KnownFolderToken.ProgramData] = @"C:\ProgramData",
                [KnownFolderToken.ProgramFiles] = @"C:\Program Files",
                [KnownFolderToken.ProgramFilesX86] = @"C:\Program Files (x86)",
                [KnownFolderToken.Windows] = @"C:\Windows"
            },
            []);

    [Fact]
    public void LearnNoiseFilter_RejectsCachesCrashpadTempBrowserAndExplorerRegistryNoise()
    {
        Assert.True(LearnNoiseFilter.IsNoise(new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Local\MyApp\GPUCache\data_0" }));
        Assert.True(LearnNoiseFilter.IsNoise(new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Roaming\MyApp\Crashpad\reports\a.dmp" }));
        Assert.True(LearnNoiseFilter.IsNoise(new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Local\Temp\scratch.tmp" }));
        Assert.True(LearnNoiseFilter.IsNoise(new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\History" }));
        Assert.True(LearnNoiseFilter.IsNoise(new LearnRecordedEvent { Kind = LearnEventKind.RegistryValueSet, Path = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" }));

        Assert.False(LearnNoiseFilter.IsNoise(new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Roaming\MySynth\settings.json" }));
        Assert.False(LearnNoiseFilter.IsNoise(new LearnRecordedEvent { Kind = LearnEventKind.RegistryValueSet, Path = @"HKCU\Software\AcmeAudio\MySynth" }));
    }

    [Fact]
    public void LearnAdapterSynthesizer_RanksAppMatchesAutoExcludesSecretsAndRoundTripsThroughAdapterLoader()
    {
        const string settingsPath = @"C:\Users\Alice\AppData\Roaming\AcmeSynth\config.json";
        const string keyPath = @"C:\Users\Alice\AppData\Roaming\AcmeSynth\presets\device.key";
        const string presetPath = @"C:\Users\Alice\AppData\Roaming\AcmeSynth\presets\lead.json";

        var fileContents = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
        {
            [settingsPath] = Encoding.UTF8.GetBytes("{\"theme\":\"dark\",\"api_key\":\"sk-secret-12345\"}\n"),
            [keyPath] = Encoding.UTF8.GetBytes("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"),
            [presetPath] = Encoding.UTF8.GetBytes("{\"osc\":\"saw\"}\n")
        };

        var request = new LearnSessionRequest
        {
            AppName = "Acme Synth",
            ExecutablePath = @"C:\Program Files\Acme\AcmeSynth.exe",
            CompanyName = "AcmeAudio",
            Category = AdapterCategory.Creator,
            Mode = LearnRecordingMode.ElevatedKernelEtw,
            Tokenization = CreateSampleTokenization(),
            FileContentProvider = p => fileContents.GetValueOrDefault(p),
            Events =
            [
                // Noise events (must be filtered out)
                new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Roaming\AcmeSynth\Code Cache\js\1.bin" },
                new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Roaming\AcmeSynth\session.tmp" },
                new LearnRecordedEvent { Kind = LearnEventKind.RegistryValueSet, Path = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs" },

                // Real app writes
                new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = settingsPath },
                new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = keyPath },
                new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = presetPath },
                new LearnRecordedEvent { Kind = LearnEventKind.RegistryValueSet, Path = @"HKEY_CURRENT_USER\Software\AcmeAudio\AcmeSynth", ValueName = "AudioDriver" },

                // Unrelated lower-ranked write
                new LearnRecordedEvent { Kind = LearnEventKind.FileWrite, Path = @"C:\Users\Alice\AppData\Local\UnrelatedTool\state.dat" }
            ]
        };

        var synthesizer = new LearnAdapterSynthesizer();
        var draft = synthesizer.Synthesize(request);

        Assert.Equal(3, draft.FilteredNoiseCount);
        Assert.Equal("acme-synth", draft.Manifest.Id);
        Assert.Equal(AdapterCategory.Creator, draft.Manifest.Category);
        Assert.Equal(SupportLevel.Partial, draft.Manifest.SupportLevel);
        Assert.Contains("AcmeSynth.exe", draft.Manifest.ProcessesToClose);

        // Proximity ranking puts AcmeSynth folders/registry above UnrelatedTool
        Assert.True(draft.RankedCandidates.Count >= 4);
        Assert.DoesNotContain("UnrelatedTool", draft.RankedCandidates[0].CanonicalPath, StringComparison.OrdinalIgnoreCase);

        // SecretScanner auto-exclusions populated
        Assert.Contains("**/device.key", draft.AutoExcludedFiles);
        Assert.Contains("api_key", draft.AutoExcludedKeys);
        Assert.NotEmpty(draft.Manifest.PostRestoreNotes);

        // Manifest passes schema validation
        Assert.True(draft.Validation.IsValid, string.Join("; ", draft.Validation.Errors));

        // Emitted YAML round-trips cleanly through AOT AdapterLoader + AdapterValidator!
        var loader = new AdapterLoader();
        var reparsed = loader.LoadFromYaml(draft.YamlText, sourcePath: "acme-synth.yaml");
        var revalidation = AdapterValidator.Validate(reparsed);
        Assert.True(revalidation.IsValid, string.Join("; ", revalidation.Errors));
        Assert.Equal("acme-synth", reparsed.Id);
        Assert.Contains(reparsed.Items, static i => i.Type == PrimitiveType.JsonSubset && i.ExcludeKeys.Contains("api_key", StringComparer.OrdinalIgnoreCase));
        Assert.Contains(reparsed.Items, static i => i.Type == PrimitiveType.FileGlob && i.Exclude.Contains("**/device.key", StringComparer.OrdinalIgnoreCase));
        Assert.Contains(reparsed.Items, static i => i.Type == PrimitiveType.RegistrySubtree && i.RegistryKey == @"HKCU\Software\AcmeAudio\AcmeSynth");
    }
}

using System.Xml.Linq;
using AppCapsule.Core.Sandbox;

namespace AppCapsule.Core.Tests.Sandbox;

public sealed class SandboxCoreTests : IDisposable
{
    private readonly string _tempRoot;

    public SandboxCoreTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"AppCapsule_SandboxTests_{Guid.NewGuid():N}");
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
    public void SandboxRunOptions_UsesSpecDefaultTimeouts_Offline180AndWinget600()
    {
        var offline = new SandboxRunOptions { SnapshotOrCapsulePath = "snap-1", InstallWinget = false };
        var winget = new SandboxRunOptions { SnapshotOrCapsulePath = "snap-1", InstallWinget = true };
        var custom = new SandboxRunOptions { SnapshotOrCapsulePath = "snap-1", InstallWinget = false, TimeoutSeconds = 90 };

        Assert.Equal(180, offline.EffectiveTimeoutSeconds);
        Assert.Equal(600, winget.EffectiveTimeoutSeconds);
        Assert.Equal(90, custom.EffectiveTimeoutSeconds);
    }

    [Fact]
    public void SandboxWsbGenerator_EmitsValidXmlWithEscapedPathsOfflineAndWingetNetworking()
    {
        var generator = new SandboxWsbGenerator();
        var trickyRoot = Path.Combine(_tempRoot, "User & Co <Test>");
        var layout = SandboxWorkspaceLayout.CreateUnder(trickyRoot);

        // Offline mode -> Networking Disable
        var offlineXml = generator.GenerateXml(
            layout,
            new SandboxRunOptions { SnapshotOrCapsulePath = "snap-1", InstallWinget = false });

        Assert.Contains("&amp;", offlineXml);
        Assert.Contains("&lt;Test&gt;", offlineXml);

        var doc = XDocument.Parse(offlineXml);
        var root = doc.Root!;
        Assert.Equal("Configuration", root.Name.LocalName);
        Assert.Equal("Disable", root.Element("Networking")?.Value);
        Assert.Equal("Disable", root.Element("AudioInput")?.Value);
        Assert.Equal("Disable", root.Element("VideoInput")?.Value);
        Assert.Equal("Enable", root.Element("ProtectedClient")?.Value);
        Assert.Equal(SandboxWsbGenerator.LogonCommandLine, root.Element("LogonCommand")?.Element("Command")?.Value);

        var folders = root.Element("MappedFolders")!.Elements("MappedFolder").ToList();
        Assert.Equal(2, folders.Count);
        Assert.Equal(layout.RoInputDir, folders[0].Element("HostFolder")?.Value);
        Assert.Equal(SandboxWorkspaceLayout.SandboxRoInputPath, folders[0].Element("SandboxFolder")?.Value);
        Assert.Equal("true", folders[0].Element("ReadOnly")?.Value);

        Assert.Equal(layout.RwOutputDir, folders[1].Element("HostFolder")?.Value);
        Assert.Equal(SandboxWorkspaceLayout.SandboxRwOutputPath, folders[1].Element("SandboxFolder")?.Value);
        Assert.Equal("false", folders[1].Element("ReadOnly")?.Value);

        // Winget mode -> Networking Enable
        var wingetXml = generator.GenerateXml(
            layout,
            new SandboxRunOptions { SnapshotOrCapsulePath = "snap-1", InstallWinget = true });
        var wingetDoc = XDocument.Parse(wingetXml);
        Assert.Equal("Enable", wingetDoc.Root!.Element("Networking")?.Value);
    }

    [Fact]
    public void SandboxVerifyScriptRenderer_RendersPs51CompatibleScriptWithSingleQuoteEscapingAndInjectionGuards()
    {
        var renderer = new SandboxVerifyScriptRenderer();
        var options = new SandboxRunOptions
        {
            SnapshotOrCapsulePath = "snap-1",
            InstallWinget = false,
            IncludeWingetConfig = false,
            KeyFilePath = @"C:\temp\my-verify.key",
            VolumeMappings = new Dictionary<string, string>
            {
                ["Media"] = @"D:\Bob's $(Calc) Media"
            }
        };

        var script = renderer.Render(options);

        // Must NOT contain PowerShell 7-only pipeline chain or null-coalescing operators
        Assert.DoesNotContain("&&", script);
        Assert.DoesNotContain("??", script);

        // Single-quoted literal doubles embedded apostrophe and keeps $(Calc) inert
        Assert.Contains("'Media=D:\\Bob''s $(Calc) Media'", script);
        Assert.Contains("'--preseed-missing'", script);
        Assert.Contains("'--keyfile'", script);
        Assert.Contains("'my-verify.key'", script);
        Assert.Contains("capsule.exe", script);
        Assert.Contains("Invoke-NativeCommand", script);
        Assert.Contains("'undo', '--vault', $sandboxVault", script);
        Assert.DoesNotContain("'undo' '--vault' $sandboxVault '--yes'", script);
        Assert.Contains("$beforeRestoreUtc", script);
        Assert.Contains("$adaptersVerified.ToArray()", script);
        Assert.Contains("sandbox-report.json", script);

        // Reject newline/control character injection in volume mapping value
        var injectedOptions = new SandboxRunOptions
        {
            SnapshotOrCapsulePath = "snap-1",
            VolumeMappings = new Dictionary<string, string>
            {
                ["Media"] = "D:\\Safe\nInvoke-Expression 'whoami'"
            }
        };
        Assert.Throws<ArgumentException>(() => renderer.Render(injectedOptions));

        // Reject unsafe volume mapping key
        var badKeyOptions = new SandboxRunOptions
        {
            SnapshotOrCapsulePath = "snap-1",
            VolumeMappings = new Dictionary<string, string>
            {
                ["Media;calc"] = @"D:\Media"
            }
        };
        Assert.Throws<ArgumentException>(() => renderer.Render(badKeyOptions));

        // Reject path traversal in staged keyfile name
        Assert.Throws<ArgumentException>(() => renderer.Render(options, stagedKeyFileName: @"..\evil.key"));
    }

    [Fact]
    public async Task SandboxReportSerializer_RoundTripsCamelCaseJsonAndRejectsMalformedPayloads()
    {
        var ct = TestContext.Current.CancellationToken;
        var report = new SandboxReport
        {
            Passed = false,
            AdaptersVerified = ["vscode", "git"],
            AdaptersSkippedMsix = ["windows-terminal"],
            Failures =
            [
                new SandboxVerificationFailure
                {
                    AdapterId = "obs-studio",
                    Target = @"C:\Users\WDAGUtilityAccount\AppData\Roaming\obs-studio\global.ini",
                    Reason = "Unresolved token {{FOREIGN_VOLUME:E}}"
                }
            ],
            UndoVerified = true,
            DurationMs = 42_510,
            ExitCode = 1,
            LogExcerpt = "[2026-12-06T11:00:00Z] restore complete"
        };

        var json = SandboxReportSerializer.Serialize(report);

        // Verify Spec §8.8 camelCase property names
        Assert.Contains("\"passed\": false", json);
        Assert.Contains("\"adaptersVerified\"", json);
        Assert.Contains("\"adaptersSkippedMsix\"", json);
        Assert.Contains("\"failures\"", json);
        Assert.Contains("\"undoVerified\": true", json);
        Assert.Contains("\"durationMs\": 42510", json);
        Assert.Contains("\"exitCode\": 1", json);
        Assert.Contains("\"logExcerpt\"", json);

        var reportFile = Path.Combine(_tempRoot, "sandbox-report.json");
        await SandboxReportSerializer.WriteToFileAsync(reportFile, report, ct);
        var loaded = await SandboxReportSerializer.ReadFromFileAsync(reportFile, ct);

        Assert.Equal(report.Passed, loaded.Passed);
        Assert.Equal(report.AdaptersVerified, loaded.AdaptersVerified);
        Assert.Equal(report.AdaptersSkippedMsix, loaded.AdaptersSkippedMsix);
        Assert.Equal(report.UndoVerified, loaded.UndoVerified);
        Assert.Equal(report.DurationMs, loaded.DurationMs);
        Assert.Equal(report.ExitCode, loaded.ExitCode);
        Assert.Equal(report.LogExcerpt, loaded.LogExcerpt);
        var failure = Assert.Single(loaded.Failures);
        Assert.Equal("obs-studio", failure.AdapterId);

        // Reject malformed or incomplete JSON
        Assert.Throws<InvalidDataException>(() => SandboxReportSerializer.Deserialize(""));
        Assert.Throws<InvalidDataException>(() => SandboxReportSerializer.Deserialize("{ not valid json"));
        Assert.Throws<InvalidDataException>(() => SandboxReportSerializer.Deserialize("[]"));
        Assert.Throws<InvalidDataException>(() => SandboxReportSerializer.Deserialize("{\"durationMs\": 10}"));
        Assert.Throws<InvalidDataException>(() => SandboxReportSerializer.Deserialize("{\"passed\": true, \"durationMs\": -5}"));
    }

    [Fact]
    public void SandboxSecretPolicy_FailsClosedOnPrivateKeysWithoutOptIn_AndCleansEphemeralKeyfile()
    {
        var defaultOpts = new SandboxRunOptions
        {
            SnapshotOrCapsulePath = "snap-1",
            AllowSandboxSecrets = false
        };

        // Private keys without opt-in -> fail closed
        Assert.Throws<SandboxSecretPolicyException>(() =>
            SandboxSecretPolicy.EnsureAllowed(defaultOpts, archiveContainsPrivateKeys: true, archiveIsEncrypted: true));

        // Private keys in unencrypted archive -> fail closed even with AllowSandboxSecrets
        var allowOpts = defaultOpts with { AllowSandboxSecrets = true };
        Assert.Throws<SandboxSecretPolicyException>(() =>
            SandboxSecretPolicy.EnsureAllowed(allowOpts, archiveContainsPrivateKeys: true, archiveIsEncrypted: false));

        // Encrypted private-key capsule WITH AllowSandboxSecrets -> allowed
        var allowedPrivate = SandboxSecretPolicy.EnsureAllowed(allowOpts, archiveContainsPrivateKeys: true, archiveIsEncrypted: true);
        Assert.True(allowedPrivate.Allowed);
        Assert.True(allowedPrivate.MountsPrivateKeys);
        Assert.True(allowedPrivate.RequiresEphemeralKeyfile);

        // Scrubbed unencrypted capsule -> allowed
        var scrubbed = SandboxSecretPolicy.EnsureAllowed(defaultOpts, archiveContainsPrivateKeys: false, archiveIsEncrypted: false);
        Assert.True(scrubbed.Allowed);
        Assert.False(scrubbed.MountsPrivateKeys);

        // Ephemeral keyfile creation and zeroing deletion on Dispose
        string createdPath;
        using (var ephemeral = SandboxSecretPolicy.CreateEphemeralKeyfile(_tempRoot, [0x11, 0x22, 0x33, 0x44]))
        {
            createdPath = ephemeral.FilePath;
            Assert.True(File.Exists(createdPath));
        }

        Assert.False(File.Exists(createdPath));
    }
}

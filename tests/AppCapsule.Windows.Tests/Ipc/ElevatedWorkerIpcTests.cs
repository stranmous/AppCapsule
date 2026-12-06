using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using AppCapsule.Core.Learn;
using AppCapsule.Windows.Ipc;
using AppCapsule.Windows.Learn;

namespace AppCapsule.Windows.Tests.Ipc;

public sealed class ElevatedWorkerIpcTests
{
    [Fact]
    public async Task ElevatedWorkerServer_And_Client_AuthenticateStreamLearnEvents_AndShutdownCleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        var pipeName = ElevatedWorkerProtocol.GeneratePipeName();
        var token = ElevatedWorkerProtocol.GenerateHandshakeToken();
        var fakeRecorder = new FakeStreamRecorder();

        var server = new ElevatedWorkerServer(
            pipeName,
            token,
            allowedUserSid: WindowsIdentity.GetCurrent().User?.Value,
            etwRecorder: fakeRecorder,
            connectTimeout: TimeSpan.FromSeconds(10));

        var serverTask = server.RunAsync(ct);

        await using var client = await ElevatedWorkerClient.ConnectAsync(pipeName, token, TimeSpan.FromSeconds(5), ct);
        await client.PingAsync(ct);

        var streamedLive = new List<LearnRecordedEvent>();
        var finalEvents = await client.StreamLearnEtwAsync(
            new LearnRecorderOptions
            {
                AppName = "DemoApp",
                ExecutablePath = @"C:\Tools\DemoApp.exe",
                Mode = LearnRecordingMode.ElevatedKernelEtw
            },
            evt => streamedLive.Add(evt),
            ct);

        await client.ShutdownAsync(ct);
        await serverTask;

        Assert.Equal(2, streamedLive.Count);
        Assert.Equal(2, finalEvents.Count);
        Assert.Equal(LearnEventKind.FileWrite, finalEvents[0].Kind);
        Assert.Equal(@"C:\Users\Tester\AppData\Roaming\DemoApp\config.json", finalEvents[0].Path);
        Assert.Equal(LearnEventKind.RegistryValueSet, finalEvents[1].Kind);
    }

    [Fact]
    public async Task ElevatedWorkerServer_RejectsInvalidHandshakeToken()
    {
        var ct = TestContext.Current.CancellationToken;
        var pipeName = ElevatedWorkerProtocol.GeneratePipeName();
        var expectedToken = ElevatedWorkerProtocol.GenerateHandshakeToken();
        var wrongToken = ElevatedWorkerProtocol.GenerateHandshakeToken();

        var server = new ElevatedWorkerServer(pipeName, expectedToken, connectTimeout: TimeSpan.FromSeconds(5));
        var serverTask = server.RunAsync(ct);

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            ElevatedWorkerClient.ConnectAsync(pipeName, wrongToken, TimeSpan.FromSeconds(5), ct));

        await serverTask;
    }

    [Fact]
    public void ElevatedWorker_PipeSecurityDacl_AllowsOnlyTargetUserAdminsAndSystem()
    {
        var targetSid = new SecurityIdentifier("S-1-5-21-1000-2000-3000-1001");
        var security = ElevatedWorkerPipeSecurity.BuildPipeSecurity(targetSid.Value);

        Assert.True(security.AreAccessRulesProtected);

        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .Cast<PipeAccessRule>()
            .ToList();

        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var everyoneSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);

        Assert.Equal(3, rules.Count);
        Assert.Contains(rules, r => r.IdentityReference.Equals(targetSid) && r.AccessControlType == AccessControlType.Allow);
        Assert.Contains(rules, r => r.IdentityReference.Equals(adminSid) && r.AccessControlType == AccessControlType.Allow);
        Assert.Contains(rules, r => r.IdentityReference.Equals(systemSid) && r.AccessControlType == AccessControlType.Allow);
        Assert.DoesNotContain(rules, r => r.IdentityReference.Equals(everyoneSid));
    }

    [Fact]
    public void ElevatedWorker_ValidatePipeName_And_OneTimeTokenFile_WorkSafely()
    {
        Assert.Throws<ArgumentException>(() => ElevatedWorkerProtocol.ValidatePipeName("short"));
        Assert.Throws<ArgumentException>(() => ElevatedWorkerProtocol.ValidatePipeName(@"..\badpipe"));
        Assert.Equal("appcapsule-valid_pipe.01", ElevatedWorkerProtocol.ValidatePipeName("appcapsule-valid_pipe.01"));

        var token = ElevatedWorkerProtocol.GenerateHandshakeToken();
        var tokenFile = ElevatedWorkerProtocol.WriteOneTimeTokenFile(token);
        Assert.True(File.Exists(tokenFile));

        var readToken = ElevatedWorkerProtocol.ReadAndDeleteOneTimeTokenFile(tokenFile);
        Assert.Equal(token, readToken);
        Assert.False(File.Exists(tokenFile));
    }

    private sealed class FakeStreamRecorder : ILearnSessionRecorder
    {
        public Task<IReadOnlyList<LearnRecordedEvent>> RecordAsync(LearnRecorderOptions options, CancellationToken ct)
        {
            var e1 = new LearnRecordedEvent
            {
                Kind = LearnEventKind.FileWrite,
                Path = @"C:\Users\Tester\AppData\Roaming\DemoApp\config.json",
                ProcessId = 4242,
                ProcessName = "DemoApp"
            };
            var e2 = new LearnRecordedEvent
            {
                Kind = LearnEventKind.RegistryValueSet,
                Path = @"HKCU\Software\DemoApp",
                ValueName = "Theme",
                ProcessId = 4242,
                ProcessName = "DemoApp"
            };

            options.OnEvent?.Invoke(e1);
            options.OnEvent?.Invoke(e2);
            return Task.FromResult<IReadOnlyList<LearnRecordedEvent>>([e1, e2]);
        }
    }
}

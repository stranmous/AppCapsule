using System.Text.RegularExpressions;
using AppCapsule.Cli;
using AppCapsule.Core.Sources;
using AppCapsule.Windows.Scheduling;
using Microsoft.Data.Sqlite;

namespace AppCapsule.Windows.Tests.Scheduling;

public sealed class WindowsTaskSchedulerTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_ScheduleTests_{Guid.NewGuid():N}");

    public WindowsTaskSchedulerTests()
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
    public async Task ConfigureAsync_DriftCheckHourly_BuildsExpectedSchtasksArguments()
    {
        var ct = TestContext.Current.CancellationToken;
        string? capturedExe = null;
        string? capturedArgs = null;
        var exePath = Path.Combine(_tempRoot, "capsule.exe");
        var vaultPath = Path.Combine(_tempRoot, "vault");

        var service = new WindowsTaskSchedulerService((exe, args, _) =>
        {
            capturedExe = exe;
            capturedArgs = args;
            return Task.FromResult(new CliExecutionResult(0, "SUCCESS", string.Empty, false));
        });

        var result = await service.ConfigureAsync(
            new ScheduleOptions
            {
                Mode = ScheduleMode.DriftCheck,
                IntervalHours = 6,
                Enable = true,
                CapsuleExecutablePath = exePath,
                VaultRoot = vaultPath,
                ProfileName = "Work"
            },
            ct);

        Assert.True(result.Succeeded);
        Assert.True(result.Enabled);
        Assert.Equal("schtasks.exe", capturedExe);
        Assert.Equal(@"\AppCapsule\DriftCheck", result.TaskName);
        Assert.NotNull(capturedArgs);
        Assert.Contains("/create /f /tn \"\\AppCapsule\\DriftCheck\"", capturedArgs);
        Assert.Contains("/sc HOURLY /mo 6", capturedArgs);
        Assert.Contains("--vault", capturedArgs);
        Assert.Contains("drift --profile", capturedArgs);
        Assert.Contains("Work", capturedArgs);
    }

    [Fact]
    public async Task ConfigureAsync_AutoSnapshotDailyAndCustomXmlInterval_GeneratesAndCleansUpXml()
    {
        var ct = TestContext.Current.CancellationToken;
        var exePath = Path.Combine(_tempRoot, "capsule.exe");

        // 1. Exact multiple of 24h -> /sc DAILY /mo D
        string? dailyArgs = null;
        var dailyService = new WindowsTaskSchedulerService((_, args, _) =>
        {
            dailyArgs = args;
            return Task.FromResult(new CliExecutionResult(0, "SUCCESS", string.Empty, false));
        });

        var dailyResult = await dailyService.ConfigureAsync(
            new ScheduleOptions
            {
                Mode = ScheduleMode.AutoSnapshot,
                IntervalHours = 48,
                Enable = true,
                CapsuleExecutablePath = exePath
            },
            ct);

        Assert.True(dailyResult.Succeeded);
        Assert.Equal(@"\AppCapsule\AutoSnapshot", dailyResult.TaskName);
        Assert.Contains("/sc DAILY /mo 2", dailyArgs);
        Assert.Contains("capture --label", dailyArgs);

        // 2. Non-multiple of 24h > 23 (e.g. 36h) -> /xml <temp> with PT36H and cleanup
        string? capturedXmlPath = null;
        string? capturedXmlContent = null;
        var xmlService = new WindowsTaskSchedulerService(async (_, args, token) =>
        {
            var match = Regex.Match(args, @"/xml ""([^""]+)""");
            Assert.True(match.Success, $"Expected /xml argument in: {args}");
            capturedXmlPath = match.Groups[1].Value;
            capturedXmlContent = await File.ReadAllTextAsync(capturedXmlPath, token);
            return new CliExecutionResult(0, "SUCCESS", string.Empty, false);
        });

        var xmlResult = await xmlService.ConfigureAsync(
            new ScheduleOptions
            {
                Mode = ScheduleMode.AutoSnapshot,
                IntervalHours = 36,
                Enable = true,
                CapsuleExecutablePath = exePath
            },
            ct);

        Assert.True(xmlResult.Succeeded);
        Assert.NotNull(capturedXmlPath);
        Assert.False(File.Exists(capturedXmlPath), "Temporary Task Scheduler XML file should be deleted after registration.");
        Assert.NotNull(capturedXmlContent);
        Assert.Contains("<Interval>PT36H</Interval>", capturedXmlContent);
        Assert.Contains($"<Command>{Path.GetFullPath(exePath)}</Command>", capturedXmlContent);
        Assert.Contains("<Arguments>capture --label \"Scheduled snapshot\"</Arguments>", capturedXmlContent);
    }

    [Fact]
    public async Task ConfigureAsync_Disable_HandlesPresentAndMissingTaskGracefully()
    {
        var ct = TestContext.Current.CancellationToken;
        var absentService = new WindowsTaskSchedulerService((_, args, _) =>
        {
            Assert.Equal("/delete /tn \"\\AppCapsule\\DriftCheck\" /f", args);
            return Task.FromResult(new CliExecutionResult(1, string.Empty, "ERROR: The system cannot find the file specified.", false));
        });

        var result = await absentService.ConfigureAsync(
            new ScheduleOptions
            {
                Mode = ScheduleMode.DriftCheck,
                Enable = false
            },
            ct);

        Assert.True(result.Succeeded);
        Assert.False(result.Enabled);
        Assert.Contains("already disabled", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ConfigureAsync_Validation_RejectsOutOfRangeIntervalAndUnsafeCharacters()
    {
        var ct = TestContext.Current.CancellationToken;
        var service = new WindowsTaskSchedulerService((_, _, _) =>
            throw new InvalidOperationException("Should never execute schtasks on invalid input."));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.ConfigureAsync(
            new ScheduleOptions { Mode = ScheduleMode.DriftCheck, IntervalHours = 0 }, ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.ConfigureAsync(
            new ScheduleOptions { Mode = ScheduleMode.AutoSnapshot, IntervalHours = 169 }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ConfigureAsync(
            new ScheduleOptions { Mode = ScheduleMode.DriftCheck, IntervalHours = 12, ProfileName = "Work; calc.exe" }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ConfigureAsync(
            new ScheduleOptions { Mode = ScheduleMode.DriftCheck, IntervalHours = 12, CapsuleExecutablePath = "C:\\bad\"path\\capsule.exe" }, ct));
    }

    [Fact]
    public async Task Cli_ScheduleCommand_DriftCheckAndAutoSnapshot_RoundTripsViaCompositionRoot()
    {
        var ct = TestContext.Current.CancellationToken;
        var calls = new List<string>();
        var scheduler = new WindowsTaskSchedulerService((_, args, _) =>
        {
            calls.Add(args);
            return Task.FromResult(new CliExecutionResult(0, "SUCCESS", string.Empty, false));
        });

        var vaultDir = Path.Combine(_tempRoot, "cli-vault");
        var adaptersDir = Path.Combine(_tempRoot, "cli-adapters");
        var fakeExe = Path.Combine(_tempRoot, "capsule.exe");
        Directory.CreateDirectory(adaptersDir);

        using var stdOut = new StringWriter();
        using var stdErr = new StringWriter();

        var rootCommand = Program.BuildRootCommand((v, u) => new CompositionRoot(
            vaultRoot: v ?? vaultDir,
            targetUser: u,
            builtInAdaptersDir: adaptersDir,
            stdOut: stdOut,
            stdErr: stdErr,
            taskSchedulerService: scheduler,
            scheduledCapsuleExecutablePath: fakeExe));

        var code1 = await rootCommand
            .Parse(["--vault", vaultDir, "schedule", "drift-check", "--every", "12", "--profile", "Dev"])
            .InvokeAsync(new System.CommandLine.InvocationConfiguration { Output = stdOut, Error = stdErr }, ct);

        var code2 = await rootCommand
            .Parse(["schedule", "auto-snapshot", "--every", "24", "--disable"])
            .InvokeAsync(new System.CommandLine.InvocationConfiguration { Output = stdOut, Error = stdErr }, ct);

        Assert.Equal(ExitCodes.Success, code1);
        Assert.Equal(ExitCodes.Success, code2);
        Assert.Equal(2, calls.Count);
        Assert.Contains("/sc HOURLY /mo 12", calls[0]);
        Assert.Contains("/delete /tn \"\\AppCapsule\\AutoSnapshot\" /f", calls[1]);
        Assert.Contains(@"\AppCapsule\DriftCheck", stdOut.ToString());
    }
}

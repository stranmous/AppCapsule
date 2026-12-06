using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Xml.Linq;
using AppCapsule.Core.Sources;

namespace AppCapsule.Windows.Scheduling;

/// <summary>
/// Supported Windows Task Scheduler background automation modes (Spec §8.9).
/// </summary>
public enum ScheduleMode
{
    DriftCheck,
    AutoSnapshot
}

/// <summary>
/// Parameters for registering, updating, or disabling an AppCapsule Windows Scheduled Task.
/// </summary>
public sealed record ScheduleOptions
{
    public required ScheduleMode Mode { get; init; }

    public int IntervalHours { get; init; } = 24;

    public bool Enable { get; init; } = true;

    public string? CapsuleExecutablePath { get; init; }

    public string? VaultRoot { get; init; }

    public string? ProfileName { get; init; }
}

/// <summary>
/// Outcome of registering, updating, or disabling a Windows Scheduled Task.
/// </summary>
public sealed record ScheduleResult(
    bool Succeeded,
    bool Enabled,
    ScheduleMode Mode,
    string TaskName,
    int IntervalHours,
    string TaskRunCommand,
    string SchtasksArguments,
    string Message);

/// <summary>
/// Manages standard-user Windows Task Scheduler entries (<c>\AppCapsule\DriftCheck</c> and
/// <c>\AppCapsule\AutoSnapshot</c>) via <c>schtasks.exe</c> with bounded intervals (1–168 hours).
/// </summary>
public sealed class WindowsTaskSchedulerService
{
    public const string DriftCheckTaskName = @"\AppCapsule\DriftCheck";
    public const string AutoSnapshotTaskName = @"\AppCapsule\AutoSnapshot";

    private static readonly char[] ForbiddenGeneralChars = ['\0', '\r', '\n', '"'];
    private static readonly char[] ForbiddenProfileChars = ['\0', '\r', '\n', '"', ';', '&', '|', '<', '>', '`', '$'];

    private readonly Func<string, string, CancellationToken, Task<CliExecutionResult>> _runProcessAsync;

    public WindowsTaskSchedulerService(
        Func<string, string, CancellationToken, Task<CliExecutionResult>>? runProcessAsync = null)
    {
        _runProcessAsync = runProcessAsync ?? ExecuteProcessAsync;
    }

    public static string GetTaskName(ScheduleMode mode) => mode switch
    {
        ScheduleMode.DriftCheck => DriftCheckTaskName,
        ScheduleMode.AutoSnapshot => AutoSnapshotTaskName,
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unsupported schedule mode.")
    };

    public async Task<ScheduleResult> ConfigureAsync(ScheduleOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        ct.ThrowIfCancellationRequested();

        if (options.IntervalHours is < 1 or > 168)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                options.IntervalHours,
                "IntervalHours must be between 1 and 168 hours.");
        }

        var taskName = GetTaskName(options.Mode);
        if (!options.Enable)
        {
            var deleteArgs = $"/delete /tn \"{taskName}\" /f";
            var deleteResult = await _runProcessAsync("schtasks.exe", deleteArgs, ct).ConfigureAwait(false);
            var combined = $"{deleteResult.StdOut}\n{deleteResult.StdErr}";
            if (deleteResult.ExitCode == 0)
            {
                return new ScheduleResult(
                    Succeeded: true,
                    Enabled: false,
                    Mode: options.Mode,
                    TaskName: taskName,
                    IntervalHours: options.IntervalHours,
                    TaskRunCommand: string.Empty,
                    SchtasksArguments: deleteArgs,
                    Message: $"Disabled scheduled task '{taskName}'.");
            }

            if (combined.Contains("cannot find", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
            {
                return new ScheduleResult(
                    Succeeded: true,
                    Enabled: false,
                    Mode: options.Mode,
                    TaskName: taskName,
                    IntervalHours: options.IntervalHours,
                    TaskRunCommand: string.Empty,
                    SchtasksArguments: deleteArgs,
                    Message: $"Scheduled task '{taskName}' is already disabled.");
            }

            var deleteError = string.IsNullOrWhiteSpace(deleteResult.StdErr)
                ? deleteResult.StdOut.Trim()
                : deleteResult.StdErr.Trim();
            return new ScheduleResult(
                Succeeded: false,
                Enabled: true,
                Mode: options.Mode,
                TaskName: taskName,
                IntervalHours: options.IntervalHours,
                TaskRunCommand: string.Empty,
                SchtasksArguments: deleteArgs,
                Message: $"Failed to disable scheduled task '{taskName}' (exit {deleteResult.ExitCode}): {deleteError}");
        }

        var exePath = ResolveExecutablePath(options.CapsuleExecutablePath);
        var cliArgs = BuildCapsuleArguments(options);
        var taskRunCommand = $"\"{exePath}\" {cliArgs}";

        string? tempXmlPath = null;
        try
        {
            string schtasksArgs;
            if (options.IntervalHours <= 23)
            {
                schtasksArgs = $"/create /f /tn \"{taskName}\" /tr \"{EscapeForSchtasksArg(taskRunCommand)}\" /sc HOURLY /mo {options.IntervalHours.ToString(CultureInfo.InvariantCulture)}";
            }
            else if (options.IntervalHours % 24 == 0)
            {
                var days = options.IntervalHours / 24;
                schtasksArgs = $"/create /f /tn \"{taskName}\" /tr \"{EscapeForSchtasksArg(taskRunCommand)}\" /sc DAILY /mo {days.ToString(CultureInfo.InvariantCulture)}";
            }
            else
            {
                tempXmlPath = Path.Combine(Path.GetTempPath(), $"appcapsule-task-{Guid.NewGuid():N}.xml");
                var xml = BuildTaskSchedulerXml(exePath, cliArgs, options.IntervalHours);
                await File.WriteAllTextAsync(tempXmlPath, xml, Encoding.Unicode, ct).ConfigureAwait(false);
                schtasksArgs = $"/create /f /tn \"{taskName}\" /xml \"{tempXmlPath}\"";
            }

            var createResult = await _runProcessAsync("schtasks.exe", schtasksArgs, ct).ConfigureAwait(false);
            if (createResult.ExitCode == 0)
            {
                return new ScheduleResult(
                    Succeeded: true,
                    Enabled: true,
                    Mode: options.Mode,
                    TaskName: taskName,
                    IntervalHours: options.IntervalHours,
                    TaskRunCommand: taskRunCommand,
                    SchtasksArguments: schtasksArgs,
                    Message: $"Scheduled task '{taskName}' every {options.IntervalHours.ToString(CultureInfo.InvariantCulture)} hour(s).");
            }

            var errorDetail = string.IsNullOrWhiteSpace(createResult.StdErr)
                ? createResult.StdOut.Trim()
                : createResult.StdErr.Trim();
            return new ScheduleResult(
                Succeeded: false,
                Enabled: false,
                Mode: options.Mode,
                TaskName: taskName,
                IntervalHours: options.IntervalHours,
                TaskRunCommand: taskRunCommand,
                SchtasksArguments: schtasksArgs,
                Message: $"Failed to schedule task '{taskName}' (exit {createResult.ExitCode}): {errorDetail}");
        }
        finally
        {
            if (tempXmlPath is not null && File.Exists(tempXmlPath))
            {
                try
                {
                    File.Delete(tempXmlPath);
                }
                catch
                {
                    // Best-effort cleanup of temp Task Scheduler XML definition.
                }
            }
        }
    }

    internal static string ResolveExecutablePath(string? candidatePath)
    {
        if (!string.IsNullOrWhiteSpace(candidatePath))
        {
            ValidateNoForbiddenChars(candidatePath, nameof(ScheduleOptions.CapsuleExecutablePath), ForbiddenGeneralChars);
            return Path.GetFullPath(candidatePath.Trim());
        }

        var sideBySide = Path.Combine(AppContext.BaseDirectory, "capsule.exe");
        if (File.Exists(sideBySide))
        {
            return Path.GetFullPath(sideBySide);
        }

        if (!string.IsNullOrWhiteSpace(Environment.ProcessPath) &&
            Environment.ProcessPath.EndsWith("capsule.exe", StringComparison.OrdinalIgnoreCase))
        {
            return Path.GetFullPath(Environment.ProcessPath);
        }

        return Path.GetFullPath(sideBySide);
    }

    internal static string BuildCapsuleArguments(ScheduleOptions options)
    {
        var args = new List<string>();
        if (!string.IsNullOrWhiteSpace(options.VaultRoot))
        {
            ValidateNoForbiddenChars(options.VaultRoot, nameof(ScheduleOptions.VaultRoot), ForbiddenGeneralChars);
            args.Add($"--vault \"{Path.GetFullPath(options.VaultRoot.Trim())}\"");
        }

        switch (options.Mode)
        {
            case ScheduleMode.DriftCheck:
                args.Add("drift");
                break;
            case ScheduleMode.AutoSnapshot:
                args.Add("capture");
                args.Add("--label \"Scheduled snapshot\"");
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(options), options.Mode, "Unsupported schedule mode.");
        }

        if (!string.IsNullOrWhiteSpace(options.ProfileName))
        {
            var profile = options.ProfileName.Trim();
            ValidateNoForbiddenChars(profile, nameof(ScheduleOptions.ProfileName), ForbiddenProfileChars);
            args.Add($"--profile \"{profile}\"");
        }

        return string.Join(' ', args);
    }

    internal static string BuildTaskSchedulerXml(string executablePath, string arguments, int intervalHours)
    {
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        var startBoundary = DateTimeOffset.Now.AddMinutes(5).ToString("yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture);
        var durationHours = string.Create(CultureInfo.InvariantCulture, $"PT{intervalHours}H");

        var doc = new XDocument(
            new XDeclaration("1.0", "utf-16", null),
            new XElement(
                ns + "Task",
                new XAttribute("version", "1.2"),
                new XElement(
                    ns + "RegistrationInfo",
                    new XElement(ns + "Description", "AppCapsule scheduled background automation task.")),
                new XElement(
                    ns + "Triggers",
                    new XElement(
                        ns + "TimeTrigger",
                        new XElement(
                            ns + "Repetition",
                            new XElement(ns + "Interval", durationHours),
                            new XElement(ns + "StopAtDurationEnd", "false")),
                        new XElement(ns + "StartBoundary", startBoundary),
                        new XElement(ns + "Enabled", "true"))),
                new XElement(
                    ns + "Settings",
                    new XElement(ns + "MultipleInstancesPolicy", "IgnoreNew"),
                    new XElement(ns + "DisallowStartIfOnBatteries", "false"),
                    new XElement(ns + "StopIfGoingOnBatteries", "false"),
                    new XElement(ns + "StartWhenAvailable", "true"),
                    new XElement(ns + "Enabled", "true")),
                new XElement(
                    ns + "Actions",
                    new XAttribute("Context", "Author"),
                    new XElement(
                        ns + "Exec",
                        new XElement(ns + "Command", executablePath),
                        new XElement(ns + "Arguments", arguments)))));

        using var writer = new StringWriter(CultureInfo.InvariantCulture);
        doc.Save(writer);
        return writer.ToString();
    }

    private static void ValidateNoForbiddenChars(string value, string paramName, char[] forbiddenChars)
    {
        if (value.IndexOfAny(forbiddenChars) >= 0)
        {
            throw new ArgumentException($"'{paramName}' contains unsupported or unsafe control/quote characters.", paramName);
        }
    }

    private static string EscapeForSchtasksArg(string value) =>
        value.Replace("\"", "\\\"", StringComparison.Ordinal);

    private static async Task<CliExecutionResult> ExecuteProcessAsync(
        string fileName,
        string arguments,
        CancellationToken ct)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            }
        };

        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start '{fileName}'.");
        }

        var stdOutTask = process.StandardOutput.ReadToEndAsync(ct);
        var stdErrTask = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct).ConfigureAwait(false);
        var stdOut = await stdOutTask.ConfigureAwait(false);
        var stdErr = await stdErrTask.ConfigureAwait(false);

        return new CliExecutionResult(process.ExitCode, stdOut, stdErr, SkippedOffline: false);
    }
}

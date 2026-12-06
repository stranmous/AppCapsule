using System.Diagnostics;
using AppCapsule.Core.Sandbox;

namespace AppCapsule.Windows.Sandbox;

/// <summary>
/// Launches <c>WindowsSandbox.exe</c> with a generated <c>.wsb</c> workspace and polls for
/// <c>rw-output\sandbox-report.json</c> up to the configured timeout (Spec §8.8).
/// </summary>
public sealed class WindowsSandboxProcessRunner : ISandboxProcessRunner
{
    private readonly TimeSpan _pollInterval;
    private readonly Func<SandboxAvailabilityStatus> _availabilityCheck;

    public WindowsSandboxProcessRunner(
        TimeSpan? pollInterval = null,
        Func<SandboxAvailabilityStatus>? availabilityCheck = null)
    {
        _pollInterval = pollInterval ?? TimeSpan.FromMilliseconds(500);
        _availabilityCheck = availabilityCheck ?? WindowsSandboxAvailability.CheckHost;
    }

    public async Task<SandboxProcessResult> RunAsync(
        SandboxWorkspaceLayout layout,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ct.ThrowIfCancellationRequested();

        var availability = _availabilityCheck();
        if (!availability.IsAvailable || string.IsNullOrWhiteSpace(availability.ExecutablePath))
        {
            throw new NotSupportedException(
                availability.UnavailableReason ?? "Windows Sandbox is unavailable on this host.");
        }

        var stopwatch = Stopwatch.StartNew();
        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = availability.ExecutablePath,
            Arguments = $"\"{layout.WsbFilePath}\"",
            UseShellExecute = false
        }) ?? throw new InvalidOperationException("Failed to start WindowsSandbox.exe.");

        var timedOut = false;
        try
        {
            while (stopwatch.Elapsed < timeout)
            {
                ct.ThrowIfCancellationRequested();

                if (File.Exists(layout.ReportJsonPath))
                {
                    var info = new FileInfo(layout.ReportJsonPath);
                    if (info.Length > 0)
                    {
                        break;
                    }
                }

                if (process.HasExited)
                {
                    break;
                }

                var remaining = timeout - stopwatch.Elapsed;
                if (remaining <= TimeSpan.Zero)
                {
                    break;
                }

                await Task.Delay(remaining < _pollInterval ? remaining : _pollInterval, ct).ConfigureAwait(false);
            }

            if (!File.Exists(layout.ReportJsonPath) && stopwatch.Elapsed >= timeout && !process.HasExited)
            {
                timedOut = true;
            }
        }
        finally
        {
            stopwatch.Stop();
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Best-effort termination when WindowsSandbox.exe already exited or closed.
            }
        }

        return new SandboxProcessResult
        {
            ExitCode = process.HasExited ? process.ExitCode : (timedOut ? -1 : 0),
            TimedOut = timedOut,
            Elapsed = stopwatch.Elapsed
        };
    }
}

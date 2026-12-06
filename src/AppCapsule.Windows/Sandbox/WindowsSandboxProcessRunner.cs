using System.Diagnostics;
using AppCapsule.Core.Sandbox;

namespace AppCapsule.Windows.Sandbox;

/// <summary>
/// Launches <c>WindowsSandbox.exe</c> with a generated <c>.wsb</c> workspace and polls for
/// <c>rw-output\sandbox-report.json</c> up to the configured timeout (Spec §8.8).
/// </summary>
public sealed class WindowsSandboxProcessRunner : ISandboxProcessRunner
{
    private static readonly string[] CompanionProcessNames =
    [
        "WindowsSandboxClient",
        "WindowsSandboxRemoteSession"
    ];

    private static readonly TimeSpan StubHandoffGrace = TimeSpan.FromSeconds(3);

    private readonly TimeSpan _pollInterval;
    private readonly Func<SandboxAvailabilityStatus> _availabilityCheck;
    private readonly Func<bool> _isCompanionSessionActive;
    private readonly Action _cleanupCompanionProcesses;

    public WindowsSandboxProcessRunner(
        TimeSpan? pollInterval = null,
        Func<SandboxAvailabilityStatus>? availabilityCheck = null,
        Func<bool>? isCompanionSessionActive = null,
        Action? cleanupCompanionProcesses = null)
    {
        _pollInterval = pollInterval ?? TimeSpan.FromMilliseconds(500);
        _availabilityCheck = availabilityCheck ?? WindowsSandboxAvailability.CheckHost;
        _isCompanionSessionActive = isCompanionSessionActive ?? HasActiveCompanionProcess;
        _cleanupCompanionProcesses = cleanupCompanionProcesses ?? TerminateCompanionProcesses;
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
                    // Windows 11 24H2+ WindowsSandbox.exe is an MSIX launcher stub that exits 0
                    // after handing off to WindowsSandboxClient / WindowsSandboxRemoteSession.
                    if (process.ExitCode != 0)
                    {
                        break;
                    }

                    if (!_isCompanionSessionActive() && stopwatch.Elapsed >= StubHandoffGrace)
                    {
                        break;
                    }
                }

                var remaining = timeout - stopwatch.Elapsed;
                if (remaining <= TimeSpan.Zero)
                {
                    break;
                }

                await Task.Delay(remaining < _pollInterval ? remaining : _pollInterval, ct).ConfigureAwait(false);
            }

            if (!File.Exists(layout.ReportJsonPath) &&
                stopwatch.Elapsed >= timeout &&
                (!process.HasExited || _isCompanionSessionActive()))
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

            _cleanupCompanionProcesses();
        }

        return new SandboxProcessResult
        {
            ExitCode = process.HasExited ? process.ExitCode : (timedOut ? -1 : 0),
            TimedOut = timedOut,
            Elapsed = stopwatch.Elapsed
        };
    }

    private static bool HasActiveCompanionProcess()
    {
        foreach (var name in CompanionProcessNames)
        {
            var procs = Process.GetProcessesByName(name);
            var any = procs.Length > 0;
            foreach (var proc in procs)
            {
                proc.Dispose();
            }

            if (any)
            {
                return true;
            }
        }

        return false;
    }

    private static void TerminateCompanionProcesses()
    {
        foreach (var name in CompanionProcessNames)
        {
            foreach (var proc in Process.GetProcessesByName(name))
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        if (proc.CloseMainWindow())
                        {
                            proc.WaitForExit(2000);
                        }

                        if (!proc.HasExited)
                        {
                            proc.Kill(entireProcessTree: true);
                        }
                    }
                }
                catch
                {
                    // Best-effort cleanup of packaged Windows Sandbox UI session processes.
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
    }
}

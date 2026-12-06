using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace AppCapsule.Windows.Learn;

/// <summary>
/// Thread-safe PID tree tracker filtering ETW kernel events to the target application and all spawned descendants.
/// </summary>
internal sealed class PidTreeTracker
{
    private readonly ConcurrentDictionary<int, byte> _activePids = new();
    private readonly ConcurrentDictionary<int, byte> _seenPids = new();
    private readonly string? _targetImageName;

    public PidTreeTracker(string? executablePath = null, IEnumerable<int>? initialPids = null)
    {
        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            var fileName = Path.GetFileName(executablePath.Replace('\\', '/'));
            _targetImageName = string.IsNullOrWhiteSpace(fileName) ? null : fileName;
        }

        if (initialPids is not null)
        {
            foreach (var pid in initialPids)
            {
                SeedRootPid(pid);
            }
        }
    }

    public void SeedRootPid(int pid)
    {
        if (pid > 0)
        {
            _activePids[pid] = 1;
            _seenPids[pid] = 1;
        }
    }

    public bool OnProcessStart(int processId, int parentProcessId, string? imageFileName)
    {
        if (processId <= 0)
        {
            return false;
        }

        var matchedParent = parentProcessId > 0 && _activePids.ContainsKey(parentProcessId);
        var matchedImage = false;
        if (!matchedParent && !string.IsNullOrWhiteSpace(_targetImageName) && !string.IsNullOrWhiteSpace(imageFileName))
        {
            var candidate = Path.GetFileName(imageFileName.Replace('\\', '/'));
            matchedImage = string.Equals(candidate, _targetImageName, StringComparison.OrdinalIgnoreCase);
        }

        if (matchedParent || matchedImage)
        {
            _activePids[processId] = 1;
            _seenPids[processId] = 1;
            return true;
        }

        return false;
    }

    public void OnProcessStop(int processId)
    {
        // Remove from active parentage tracking while keeping in _seenPids so trailing flushed ETW events still match.
        _activePids.TryRemove(processId, out _);
    }

    public bool IsTracked(int processId) =>
        processId > 0 && (_activePids.ContainsKey(processId) || _seenPids.ContainsKey(processId));
}

/// <summary>
/// Translates NT kernel device file paths and <c>\REGISTRY\...</c> paths emitted by ETW into DOS/Win32 paths.
/// </summary>
internal static partial class NtPathNormalizer
{
    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial uint QueryDosDevice(string lpDeviceName, char* lpTargetPath, uint ucchMax);

    public static IReadOnlyDictionary<string, string> BuildDeviceToDriveMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            var letter = drive.Name.TrimEnd('\\');
            if (letter.Length != 2 || letter[1] != ':')
            {
                continue;
            }

            if (TryQueryDosDevice(letter, out var deviceTarget))
            {
                map[deviceTarget] = letter;
            }
        }

        return map;
    }

    public static string TranslateNtDevicePath(string ntPath, IReadOnlyDictionary<string, string> deviceToDriveMap)
    {
        if (string.IsNullOrWhiteSpace(ntPath))
        {
            return string.Empty;
        }

        var trimmed = ntPath.Trim();
        foreach (var (devicePrefix, driveLetter) in deviceToDriveMap)
        {
            if (trimmed.Equals(devicePrefix, StringComparison.OrdinalIgnoreCase))
            {
                return driveLetter + "\\";
            }

            if (trimmed.StartsWith(devicePrefix + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return driveLetter + trimmed[devicePrefix.Length..];
            }
        }

        return trimmed;
    }

    public static string NormalizeNtRegistryPath(string rawKeyName, string? currentUserSid)
    {
        if (string.IsNullOrWhiteSpace(rawKeyName))
        {
            return string.Empty;
        }

        var normalized = rawKeyName.Trim().Replace('/', '\\').TrimStart('\\');
        if (normalized.StartsWith(@"REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            return @"HKLM\" + normalized[@"REGISTRY\MACHINE\".Length..];
        }

        if (normalized.StartsWith(@"REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
        {
            var remainder = normalized[@"REGISTRY\USER\".Length..];
            var slashIdx = remainder.IndexOf('\\');
            if (slashIdx <= 0)
            {
                return $@"HKEY_USERS\{remainder}";
            }

            var sid = remainder[..slashIdx];
            var subKey = remainder[(slashIdx + 1)..];
            if (!string.IsNullOrWhiteSpace(currentUserSid) &&
                string.Equals(sid, currentUserSid, StringComparison.OrdinalIgnoreCase))
            {
                if (subKey.StartsWith("Software\\Classes\\", StringComparison.OrdinalIgnoreCase))
                {
                    return $@"HKCU\Software\Classes\{subKey["Software\\Classes\\".Length..]}";
                }

                return $@"HKCU\{subKey}";
            }

            return $@"HKEY_USERS\{sid}\{subKey}";
        }

        return rawKeyName.Trim().Replace('/', '\\');
    }

    private static unsafe bool TryQueryDosDevice(string dosDrive, out string devicePath)
    {
        Span<char> buffer = stackalloc char[1024];
        fixed (char* ptr = buffer)
        {
            var len = QueryDosDevice(dosDrive, ptr, (uint)buffer.Length);
            if (len == 0)
            {
                devicePath = string.Empty;
                return false;
            }

            var span = buffer[..(int)len];
            var nul = span.IndexOf('\0');
            if (nul >= 0)
            {
                span = span[..nul];
            }

            devicePath = span.ToString();
            return !string.IsNullOrWhiteSpace(devicePath);
        }
    }
}

/// <summary>
/// Elevated Kernel ETW (<c>Process | FileIO | FileIOInit | Registry</c>) recorder using <c>TraceEvent</c> (Spec §8.6).
/// </summary>
public sealed class KernelEtwLearnRecorder : ILearnSessionRecorder
{
    private readonly Func<bool> _isElevatedCheck;

    public KernelEtwLearnRecorder(Func<bool>? isElevatedCheck = null)
    {
        _isElevatedCheck = isElevatedCheck ?? (static () => TraceEventSession.IsElevated() == true);
    }

    public async Task<IReadOnlyList<LearnRecordedEvent>> RecordAsync(LearnRecorderOptions options, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.AppName);
        ct.ThrowIfCancellationRequested();

        if (!_isElevatedCheck())
        {
            throw new ElevationRequiredException(
                [],
                "Kernel ETW deep tracing (--etw) requires Administrator privileges (or Performance Log Users). Re-run elevated or omit --etw for standard non-elevated recording.");
        }

        var currentUserSid = WindowsRegistryHelper.TryGetCurrentUserSid();
        var deviceMap = NtPathNormalizer.BuildDeviceToDriveMap();
        var seedPids = FindRunningProcessIds(options.ExecutablePath ?? options.AppName);
        var pidTracker = new PidTreeTracker(options.ExecutablePath, seedPids);

        var gate = new object();
        var events = new List<LearnRecordedEvent>();
        var sessionName = $"AppCapsule-Learn-{Guid.NewGuid():N}"[..32];

        void Emit(LearnRecordedEvent evt)
        {
            lock (gate)
            {
                events.Add(evt);
            }

            options.OnEvent?.Invoke(evt);
        }

        try
        {
            using var session = new TraceEventSession(sessionName)
            {
                StopOnDispose = true
            };

            session.EnableKernelProvider(
                KernelTraceEventParser.Keywords.Process
                | KernelTraceEventParser.Keywords.FileIO
                | KernelTraceEventParser.Keywords.FileIOInit
                | KernelTraceEventParser.Keywords.Registry);

            var kernel = session.Source.Kernel;
            kernel.ProcessStart += data => pidTracker.OnProcessStart(data.ProcessID, data.ParentID, data.ImageFileName);
            kernel.ProcessStop += data => pidTracker.OnProcessStop(data.ProcessID);

            kernel.FileIOWrite += data =>
            {
                if (!pidTracker.IsTracked(data.ProcessID))
                {
                    return;
                }

                var dosPath = NtPathNormalizer.TranslateNtDevicePath(data.FileName, deviceMap);
                if (!string.IsNullOrWhiteSpace(dosPath))
                {
                    Emit(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.FileWrite,
                        Path = dosPath,
                        TimestampUtc = data.TimeStamp.ToUniversalTime(),
                        ProcessId = data.ProcessID,
                        ProcessName = data.ProcessName
                    });
                }
            };

            kernel.FileIORename += data =>
            {
                if (!pidTracker.IsTracked(data.ProcessID))
                {
                    return;
                }

                var dosPath = NtPathNormalizer.TranslateNtDevicePath(data.FileName, deviceMap);
                if (!string.IsNullOrWhiteSpace(dosPath))
                {
                    Emit(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.FileRename,
                        Path = dosPath,
                        TimestampUtc = data.TimeStamp.ToUniversalTime(),
                        ProcessId = data.ProcessID,
                        ProcessName = data.ProcessName
                    });
                }
            };

            kernel.FileIODelete += data =>
            {
                if (!pidTracker.IsTracked(data.ProcessID))
                {
                    return;
                }

                var dosPath = NtPathNormalizer.TranslateNtDevicePath(data.FileName, deviceMap);
                if (!string.IsNullOrWhiteSpace(dosPath))
                {
                    Emit(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.FileDelete,
                        Path = dosPath,
                        TimestampUtc = data.TimeStamp.ToUniversalTime(),
                        ProcessId = data.ProcessID,
                        ProcessName = data.ProcessName
                    });
                }
            };

            kernel.RegistrySetValue += data =>
            {
                if (!pidTracker.IsTracked(data.ProcessID))
                {
                    return;
                }

                var keyPath = NtPathNormalizer.NormalizeNtRegistryPath(data.KeyName, currentUserSid);
                if (!string.IsNullOrWhiteSpace(keyPath))
                {
                    Emit(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.RegistryValueSet,
                        Path = keyPath,
                        ValueName = string.IsNullOrWhiteSpace(data.ValueName) ? "(Default)" : data.ValueName,
                        TimestampUtc = data.TimeStamp.ToUniversalTime(),
                        ProcessId = data.ProcessID,
                        ProcessName = data.ProcessName
                    });
                }
            };

            kernel.RegistryCreate += data =>
            {
                if (!pidTracker.IsTracked(data.ProcessID))
                {
                    return;
                }

                var keyPath = NtPathNormalizer.NormalizeNtRegistryPath(data.KeyName, currentUserSid);
                if (!string.IsNullOrWhiteSpace(keyPath))
                {
                    Emit(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.RegistryKeyCreate,
                        Path = keyPath,
                        TimestampUtc = data.TimeStamp.ToUniversalTime(),
                        ProcessId = data.ProcessID,
                        ProcessName = data.ProcessName
                    });
                }
            };

            kernel.RegistryDelete += data =>
            {
                if (!pidTracker.IsTracked(data.ProcessID))
                {
                    return;
                }

                var keyPath = NtPathNormalizer.NormalizeNtRegistryPath(data.KeyName, currentUserSid);
                if (!string.IsNullOrWhiteSpace(keyPath))
                {
                    Emit(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.RegistryDelete,
                        Path = keyPath,
                        TimestampUtc = data.TimeStamp.ToUniversalTime(),
                        ProcessId = data.ProcessID,
                        ProcessName = data.ProcessName
                    });
                }
            };

            kernel.RegistryDeleteValue += data =>
            {
                if (!pidTracker.IsTracked(data.ProcessID))
                {
                    return;
                }

                var keyPath = NtPathNormalizer.NormalizeNtRegistryPath(data.KeyName, currentUserSid);
                if (!string.IsNullOrWhiteSpace(keyPath))
                {
                    Emit(new LearnRecordedEvent
                    {
                        Kind = LearnEventKind.RegistryDelete,
                        Path = keyPath,
                        ValueName = string.IsNullOrWhiteSpace(data.ValueName) ? "(Default)" : data.ValueName,
                        TimestampUtc = data.TimeStamp.ToUniversalTime(),
                        ProcessId = data.ProcessID,
                        ProcessName = data.ProcessName
                    });
                }
            };

            var processTask = Task.Factory.StartNew(
                () => session.Source.Process(),
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);

            Process? launched = null;
            try
            {
                if (options.LaunchExecutable &&
                    !string.IsNullOrWhiteSpace(options.ExecutablePath) &&
                    File.Exists(options.ExecutablePath))
                {
                    launched = Process.Start(new ProcessStartInfo
                    {
                        FileName = options.ExecutablePath,
                        UseShellExecute = true
                    });

                    if (launched is not null)
                    {
                        pidTracker.SeedRootPid(launched.Id);
                    }
                }

                if (launched is not null && options.Duration is { } timedLaunch)
                {
                    using var durationCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    durationCts.CancelAfter(timedLaunch);
                    try
                    {
                        await launched.WaitForExitAsync(durationCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Normal stop via duration timeout or caller stop signal.
                    }
                }
                else if (launched is not null)
                {
                    try
                    {
                        await launched.WaitForExitAsync(ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Normal stop signal.
                    }
                }
                else if (options.Duration is { } duration)
                {
                    try
                    {
                        await Task.Delay(duration, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Normal early stop signal.
                    }
                }
                else
                {
                    var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    using var reg = ct.Register(static state => ((TaskCompletionSource)state!).TrySetResult(), tcs);
                    await tcs.Task.ConfigureAwait(false);
                }
            }
            finally
            {
                launched?.Dispose();
                session.Stop(noThrow: true);
                try
                {
                    await processTask.WaitAsync(TimeSpan.FromSeconds(3), CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Session dispose closes processing stream cleanly if still unwinding.
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or COMException)
        {
            throw new ElevationRequiredException(
                [],
                $"Kernel ETW session failed ({ex.Message}). Run elevated or omit --etw for standard recording.");
        }

        lock (gate)
        {
            events.Sort(static (a, b) => a.TimestampUtc.CompareTo(b.TimestampUtc));
            return events.ToArray();
        }
    }

    private static IEnumerable<int> FindRunningProcessIds(string targetHint)
    {
        var baseName = Path.GetFileNameWithoutExtension(targetHint.Replace('\\', '/'));
        if (string.IsNullOrWhiteSpace(baseName))
        {
            return [];
        }

        var pids = new List<int>();
        foreach (var proc in Process.GetProcessesByName(baseName))
        {
            using (proc)
            {
                pids.Add(proc.Id);
            }
        }

        return pids;
    }
}

using System.ComponentModel;
using System.Diagnostics;
using AppCapsule.Core.Engine;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.RestartManager;

namespace AppCapsule.Windows;

/// <summary>
/// Queries Windows Restart Manager (<c>rstrtmgr.dll</c>) to identify processes holding open locks
/// on target paths slated for restore.
/// </summary>
public static class RestartManagerLockInspector
{
    private const int SessionKeyBufferLength = 33; // CCH_RM_SESSION_KEY (32) + null terminator
    private const int MaxResizeAttempts = 8;

    /// <summary>
    /// Inspects active file locks on <paramref name="filePaths"/> using Windows Restart Manager.
    /// Nonexistent paths are ignored cleanly.
    /// </summary>
    public static IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths)
    {
        ArgumentNullException.ThrowIfNull(filePaths);

        var existingPaths = NormalizeExistingPaths(filePaths);
        if (existingPaths.Count == 0)
        {
            return [];
        }

        // Fast path: check all existing paths together in a single RM session first.
        var batchLocks = QueryRestartManager(existingPaths);
        if (batchLocks.Count == 0 || existingPaths.Count == 1)
        {
            return existingPaths.Count == 1
                ? batchLocks.Select(p => ToLockInfo(p, existingPaths[0])).ToList().AsReadOnly()
                : [];
        }

        // When multiple files were registered and at least one lock exists, query per file so each
        // RestoreTargetLockInfo reports the exact LockedPath rather than guessing across the batch.
        var results = new List<RestoreTargetLockInfo>();
        var seen = new HashSet<(int Pid, string Path)>(PidPathComparer.Instance);

        foreach (var path in existingPaths)
        {
            foreach (var proc in QueryRestartManager([path]))
            {
                var info = ToLockInfo(proc, path);
                if (seen.Add((info.Pid, info.LockedPath)))
                {
                    results.Add(info);
                }
            }
        }

        return results.AsReadOnly();
    }

    private static List<string> NormalizeExistingPaths(IReadOnlyList<string> filePaths)
    {
        var list = new List<string>(filePaths.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawPath in filePaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            var fullPath = Path.GetFullPath(rawPath);
            if (File.Exists(fullPath) && seen.Add(fullPath))
            {
                list.Add(fullPath);
            }
        }

        return list;
    }

    private static List<RM_PROCESS_INFO> QueryRestartManager(IReadOnlyList<string> existingPaths)
    {
        Span<char> sessionKey = stackalloc char[SessionKeyBufferLength];
        sessionKey.Clear();

        var startResult = PInvoke.RmStartSession(out var sessionHandle, sessionKey);
        if (startResult != WIN32_ERROR.ERROR_SUCCESS)
        {
            throw new Win32Exception(
                unchecked((int)startResult),
                $"RmStartSession failed with Win32 error {startResult} ({(uint)startResult}).");
        }

        try
        {
            var pathArray = existingPaths as string[] ?? [.. existingPaths];
            var registerResult = PInvoke.RmRegisterResources(
                sessionHandle,
                pathArray,
                rgApplications: default,
                rgsServiceNames: default);

            if (registerResult == WIN32_ERROR.ERROR_FILE_NOT_FOUND ||
                registerResult == WIN32_ERROR.ERROR_PATH_NOT_FOUND)
            {
                return [];
            }

            if (registerResult != WIN32_ERROR.ERROR_SUCCESS)
            {
                throw new Win32Exception(
                    unchecked((int)registerResult),
                    $"RmRegisterResources failed with Win32 error {registerResult} ({(uint)registerResult}).");
            }

            uint procInfoNeeded = 0;
            uint procInfoCount = 0;
            RM_PROCESS_INFO[] processInfos = [];
            WIN32_ERROR listResult;
            var attempts = 0;

            do
            {
                listResult = PInvoke.RmGetList(
                    sessionHandle,
                    out procInfoNeeded,
                    ref procInfoCount,
                    processInfos.AsSpan(),
                    out _);

                if (listResult == WIN32_ERROR.ERROR_MORE_DATA)
                {
                    processInfos = procInfoNeeded > 0 ? new RM_PROCESS_INFO[procInfoNeeded] : [];
                    procInfoCount = procInfoNeeded;
                    attempts++;
                }
            }
            while (listResult == WIN32_ERROR.ERROR_MORE_DATA && attempts < MaxResizeAttempts);

            if (listResult != WIN32_ERROR.ERROR_SUCCESS)
            {
                throw new Win32Exception(
                    unchecked((int)listResult),
                    $"RmGetList failed with Win32 error {listResult} ({(uint)listResult}).");
            }

            var count = checked((int)Math.Min(procInfoCount, (uint)processInfos.Length));
            var matches = new List<RM_PROCESS_INFO>(count);
            for (var i = 0; i < count; i++)
            {
                matches.Add(processInfos[i]);
            }

            return matches;
        }
        finally
        {
            _ = PInvoke.RmEndSession(sessionHandle);
        }
    }

    private static RestoreTargetLockInfo ToLockInfo(RM_PROCESS_INFO info, string lockedPath)
    {
        var pid = unchecked((int)info.Process.dwProcessId);
        var rawAppName = info.strAppName.ToString().TrimEnd('\0').Trim();
        var serviceShortName = info.strServiceShortName.ToString().TrimEnd('\0').Trim();
        var processName = ResolveProcessName(pid, serviceShortName, rawAppName);
        var appName = !string.IsNullOrWhiteSpace(rawAppName) ? rawAppName : processName;

        return new RestoreTargetLockInfo(pid, processName, appName, lockedPath);
    }

    private static string ResolveProcessName(int pid, string serviceShortName, string fallbackAppName)
    {
        if (pid > 0)
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
                try
                {
                    var moduleName = proc.MainModule?.ModuleName;
                    if (!string.IsNullOrWhiteSpace(moduleName))
                    {
                        return moduleName;
                    }
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
                {
                    // Elevation or WoW64 boundary prevents MainModule inspection; ProcessName remains accessible.
                }

                if (!string.IsNullOrWhiteSpace(proc.ProcessName))
                {
                    return proc.ProcessName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        ? proc.ProcessName
                        : $"{proc.ProcessName}.exe";
                }
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
            {
                // Process may have exited after RmGetList returned.
            }
        }

        if (!string.IsNullOrWhiteSpace(serviceShortName))
        {
            return serviceShortName;
        }

        return !string.IsNullOrWhiteSpace(fallbackAppName) ? fallbackAppName : $"PID {pid}";
    }

    private sealed class PidPathComparer : IEqualityComparer<(int Pid, string Path)>
    {
        public static readonly PidPathComparer Instance = new();

        public bool Equals((int Pid, string Path) x, (int Pid, string Path) y) =>
            x.Pid == y.Pid && string.Equals(x.Path, y.Path, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((int Pid, string Path) obj) =>
            HashCode.Combine(obj.Pid, StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Path));
    }
}

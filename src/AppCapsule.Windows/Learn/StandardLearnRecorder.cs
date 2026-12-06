using System.Diagnostics;
using AppCapsule.Core.Learn;

namespace AppCapsule.Windows.Learn;

/// <summary>
/// Non-elevated <c>FileSystemWatcher</c> + <c>HKCU\Software</c> before/after diff recorder (Spec §8.6).
/// </summary>
public sealed class StandardLearnRecorder : ILearnSessionRecorder
{
    private static readonly TimeSpan BurstDeduplicationWindow = TimeSpan.FromMilliseconds(100);

    public async Task<IReadOnlyList<LearnRecordedEvent>> RecordAsync(LearnRecorderOptions options, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.AppName);
        ct.ThrowIfCancellationRequested();

        var beforeRegistry = RegistrySnapshotDiffHelper.CaptureHkcuSnapshot(options.RegistryRootSubKey);

        var gate = new object();
        var events = new List<LearnRecordedEvent>();
        var lastSeenByKey = new Dictionary<(LearnEventKind Kind, string Path), DateTimeOffset>();
        var watchers = new List<FileSystemWatcher>();

        void RecordFileEvent(LearnEventKind kind, string? fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath))
            {
                return;
            }

            // Ignore directory metadata churn for created/modified events so only real config files are ranked.
            if (kind == LearnEventKind.FileWrite && Directory.Exists(fullPath))
            {
                return;
            }

            var now = DateTimeOffset.UtcNow;
            var evt = new LearnRecordedEvent
            {
                Kind = kind,
                Path = fullPath,
                TimestampUtc = now
            };

            lock (gate)
            {
                var key = (kind, fullPath.ToUpperInvariant());
                if (lastSeenByKey.TryGetValue(key, out var previous) && (now - previous) < BurstDeduplicationWindow)
                {
                    return;
                }

                lastSeenByKey[key] = now;
                events.Add(evt);
            }

            options.OnEvent?.Invoke(evt);
        }

        try
        {
            foreach (var (dir, recursive) in ResolveWatchRoots(options.WatchDirectories))
            {
                if (!Directory.Exists(dir))
                {
                    continue;
                }

                var watcher = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = recursive,
                    InternalBufferSize = 65536,
                    NotifyFilter = NotifyFilters.FileName
                                 | NotifyFilters.DirectoryName
                                 | NotifyFilters.LastWrite
                                 | NotifyFilters.Size
                                 | NotifyFilters.CreationTime
                };

                watcher.Created += (_, e) => RecordFileEvent(LearnEventKind.FileWrite, e.FullPath);
                watcher.Changed += (_, e) => RecordFileEvent(LearnEventKind.FileWrite, e.FullPath);
                watcher.Renamed += (_, e) => RecordFileEvent(LearnEventKind.FileRename, e.FullPath);
                watcher.Deleted += (_, e) => RecordFileEvent(LearnEventKind.FileDelete, e.FullPath);
                watcher.EnableRaisingEvents = true;
                watchers.Add(watcher);
            }

            await WaitForSessionEndAsync(options, ct).ConfigureAwait(false);
        }
        finally
        {
            foreach (var watcher in watchers)
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }
        }

        var afterRegistry = RegistrySnapshotDiffHelper.CaptureHkcuSnapshot(options.RegistryRootSubKey);
        var registryDiffs = RegistrySnapshotDiffHelper.Diff(beforeRegistry, afterRegistry, DateTimeOffset.UtcNow);
        foreach (var regEvt in registryDiffs)
        {
            lock (gate)
            {
                events.Add(regEvt);
            }

            options.OnEvent?.Invoke(regEvt);
        }

        lock (gate)
        {
            events.Sort(static (a, b) => a.TimestampUtc.CompareTo(b.TimestampUtc));
            return events.ToArray();
        }
    }

    internal static IReadOnlyList<(string Directory, bool Recursive)> ResolveWatchRoots(
        IReadOnlyList<string>? explicitWatchDirectories)
    {
        if (explicitWatchDirectories is { Count: > 0 })
        {
            return explicitWatchDirectories
                .Where(static d => !string.IsNullOrWhiteSpace(d))
                .Select(static d => (Path.GetFullPath(d.Trim()), true))
                .DistinctBy(static entry => entry.Item1, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        var result = new List<(string Directory, bool Recursive)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? path, bool recursive)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            var full = Path.GetFullPath(path.Trim()).TrimEnd(Path.DirectorySeparatorChar);
            if (Directory.Exists(full) && seen.Add($"{full}|{recursive}"))
            {
                result.Add((full, recursive));
            }
        }

        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // LocalAppData recursive watcher already covers %LOCALAPPDATA%\Packages, avoiding duplicate events.
        TryAdd(appData, recursive: true);
        TryAdd(localAppData, recursive: true);
        TryAdd(programData, recursive: true);
        // Watch top-level %USERPROFILE% dotfiles non-recursively so AppData/Documents do not 3x-duplicate events.
        TryAdd(userProfile, recursive: false);

        return result;
    }

    internal static async Task WaitForSessionEndAsync(LearnRecorderOptions options, CancellationToken ct)
    {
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
        }
    }
}

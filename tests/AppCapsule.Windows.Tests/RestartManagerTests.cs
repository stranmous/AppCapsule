using System.Diagnostics;

namespace AppCapsule.Windows.Tests;

public sealed class RestartManagerTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(
        Path.GetTempPath(),
        $"AppCapsule_RestartManagerTests_{Guid.NewGuid():N}");

    public RestartManagerTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public void InspectLocks_DetectsCurrentProcessHoldingExclusiveFileLock_AndIgnoresNonexistentFiles()
    {
        var lockedPath = Path.Combine(_tempRoot, "locked-config.json");
        var unlockedPath = Path.Combine(_tempRoot, "unlocked-config.json");
        var missingPath = Path.Combine(_tempRoot, "does-not-exist.json");

        File.WriteAllText(unlockedPath, "{\"ok\":true}");

        using (var exclusiveStream = new FileStream(lockedPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            exclusiveStream.Write("{\"locked\":true}"u8);
            exclusiveStream.Flush();

            var locks = RestartManagerLockInspector.InspectLocks([missingPath, unlockedPath, lockedPath]);

            var lockInfo = Assert.Single(locks, l => l.Pid == Environment.ProcessId);
            Assert.Equal(Path.GetFullPath(lockedPath), Path.GetFullPath(lockInfo.LockedPath), StringComparer.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(lockInfo.ProcessName));
            Assert.False(string.IsNullOrWhiteSpace(lockInfo.AppName));
        }

        // Once the exclusive stream is closed, no locks should remain.
        Assert.Empty(RestartManagerLockInspector.InspectLocks([missingPath, unlockedPath, lockedPath]));
    }

    [Fact]
    public void InspectLocks_WhenAllPathsAreMissingOrEmpty_ReturnsEmpty()
    {
        Assert.Empty(RestartManagerLockInspector.InspectLocks([]));
        Assert.Empty(RestartManagerLockInspector.InspectLocks([Path.Combine(_tempRoot, "nonexistent.txt")]));
    }
}

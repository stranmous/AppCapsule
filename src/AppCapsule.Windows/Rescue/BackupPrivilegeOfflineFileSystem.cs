using System.Diagnostics;
using System.Runtime.InteropServices;
using AppCapsule.Core.Sources;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Storage.FileSystem;

namespace AppCapsule.Windows.Rescue;

/// <summary>
/// Read-only <see cref="IOfflineFileSystem"/> implementation for Wedge B offline rescue.
/// Opens files via standard read-only handles by default, and when <see cref="TryEnableBackupPrivilege"/>
/// has enabled <c>SeBackupPrivilege</c>, falls back on <see cref="UnauthorizedAccessException"/> to
/// <c>CreateFile(..., FILE_FLAG_BACKUP_SEMANTICS)</c> without modifying NTFS ACLs or taking ownership (Spec §8.1).
/// </summary>
public sealed class BackupPrivilegeOfflineFileSystem : IOfflineFileSystem
{
    private const uint GenericRead = 0x80000000U;
    private const string SeBackupPrivilegeName = "SeBackupPrivilege";

    public bool IsBackupPrivilegeEnabled { get; private set; }

    /// <summary>
    /// Attempts to enable <c>SeBackupPrivilege</c> on the current process token.
    /// Returns <c>true</c> if assigned (elevated), or <c>false</c> cleanly when running non-elevated.
    /// </summary>
    public unsafe bool TryEnableBackupPrivilege()
    {
        if (IsBackupPrivilegeEnabled)
        {
            return true;
        }

        using var process = Process.GetCurrentProcess();
        if (!PInvoke.OpenProcessToken(
                process.SafeHandle,
                TOKEN_ACCESS_MASK.TOKEN_ADJUST_PRIVILEGES | TOKEN_ACCESS_MASK.TOKEN_QUERY,
                out var tokenHandle))
        {
            return false;
        }

        var refAdded = false;
        try
        {
            if (!PInvoke.LookupPrivilegeValue(null, SeBackupPrivilegeName, out var luid))
            {
                return false;
            }

            var privileges = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Privileges = new VariableLengthInlineArray<LUID_AND_ATTRIBUTES>
                {
                    e0 = new LUID_AND_ATTRIBUTES
                    {
                        Luid = luid,
                        Attributes = TOKEN_PRIVILEGES_ATTRIBUTES.SE_PRIVILEGE_ENABLED
                    }
                }
            };

            tokenHandle.DangerousAddRef(ref refAdded);
            if (!PInvoke.AdjustTokenPrivileges(
                    new HANDLE(tokenHandle.DangerousGetHandle()),
                    false,
                    &privileges,
                    0,
                    null,
                    null))
            {
                return false;
            }

            var lastError = Marshal.GetLastWin32Error();
            if (lastError != 0 && lastError != (int)WIN32_ERROR.ERROR_SUCCESS)
            {
                // ERROR_NOT_ALL_ASSIGNED (1300) occurs cleanly when running non-elevated.
                return false;
            }

            IsBackupPrivilegeEnabled = true;
            return true;
        }
        finally
        {
            if (refAdded)
            {
                tokenHandle.DangerousRelease();
            }

            tokenHandle.Dispose();
        }
    }

    public bool FileExists(string path)
    {
        try
        {
            return File.Exists(path);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new OfflineAccessDeniedException(path, ex);
        }
    }

    public bool DirectoryExists(string path)
    {
        try
        {
            return Directory.Exists(path);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new OfflineAccessDeniedException(path, ex);
        }
    }

    public Stream OpenRead(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (UnauthorizedAccessException ex)
        {
            if (IsBackupPrivilegeEnabled)
            {
                var backupStream = TryOpenReadWithBackupSemantics(path);
                if (backupStream is not null)
                {
                    return backupStream;
                }
            }

            throw new OfflineAccessDeniedException(path, ex);
        }
    }

    public IEnumerable<string> EnumerateFiles(string directoryPath)
    {
        try
        {
            return Directory.EnumerateFiles(directoryPath).ToList();
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new OfflineAccessDeniedException(directoryPath, ex);
        }
    }

    public IEnumerable<string> EnumerateDirectories(string directoryPath)
    {
        try
        {
            return Directory.EnumerateDirectories(directoryPath).ToList();
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new OfflineAccessDeniedException(directoryPath, ex);
        }
    }

    private static Stream? TryOpenReadWithBackupSemantics(string path)
    {
        var handle = PInvoke.CreateFile(
            path,
            GenericRead,
            FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE,
            null,
            FILE_CREATION_DISPOSITION.OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_SEQUENTIAL_SCAN,
            null);

        if (handle.IsInvalid)
        {
            handle.Dispose();
            return null;
        }

        try
        {
            return new FileStream(handle, FileAccess.Read);
        }
        catch
        {
            handle.Dispose();
            return null;
        }
    }
}

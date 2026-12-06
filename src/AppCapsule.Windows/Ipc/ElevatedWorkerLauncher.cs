using System.ComponentModel;
using System.Diagnostics;

namespace AppCapsule.Windows.Ipc;

/// <summary>
/// Builds and launches UAC-elevated <c>capsule.exe --elevated-worker</c> processes with
/// one-time ACL-protected handshake token files (never exposing tokens on the command line).
/// </summary>
public static class ElevatedWorkerLauncher
{
    public static ProcessStartInfo BuildElevatedWorkerStartInfo(
        string capsuleExecutablePath,
        string pipeName,
        string targetUserSid,
        string vaultPath,
        string tokenFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(capsuleExecutablePath);
        var validPipe = ElevatedWorkerProtocol.ValidatePipeName(pipeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetUserSid);
        ArgumentException.ThrowIfNullOrWhiteSpace(vaultPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenFilePath);

        return new ProcessStartInfo
        {
            FileName = Path.GetFullPath(capsuleExecutablePath),
            Arguments =
                $"--elevated-worker --pipe \"{validPipe}\" --target-user-sid \"{targetUserSid.Trim()}\" " +
                $"--vault \"{Path.GetFullPath(vaultPath)}\" --token-file \"{Path.GetFullPath(tokenFilePath)}\"",
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden
        };
    }

    public static async Task<(Process WorkerProcess, ElevatedWorkerClient Client)> LaunchAndConnectAsync(
        string capsuleExecutablePath,
        string vaultPath,
        string targetUserSid,
        TimeSpan? connectTimeout = null,
        CancellationToken ct = default)
    {
        var pipeName = ElevatedWorkerProtocol.GeneratePipeName();
        var token = ElevatedWorkerProtocol.GenerateHandshakeToken();
        var tokenFilePath = ElevatedWorkerProtocol.WriteOneTimeTokenFile(token, targetUserSid);
        var psi = BuildElevatedWorkerStartInfo(capsuleExecutablePath, pipeName, targetUserSid, vaultPath, tokenFilePath);

        Process? process;
        try
        {
            process = Process.Start(psi)
                ?? throw new InvalidOperationException("Failed to start elevated worker process.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            try
            {
                if (File.Exists(tokenFilePath))
                {
                    File.Delete(tokenFilePath);
                }
            }
            catch
            {
                // Ignore cleanup failure after UAC cancel.
            }

            throw new OperationCanceledException("UAC elevation prompt was cancelled by the user.", ex, ct);
        }
        catch
        {
            try
            {
                if (File.Exists(tokenFilePath))
                {
                    File.Delete(tokenFilePath);
                }
            }
            catch
            {
                // Best-effort cleanup.
            }

            throw;
        }

        try
        {
            var client = await ElevatedWorkerClient.ConnectAsync(
                pipeName,
                token,
                connectTimeout ?? TimeSpan.FromSeconds(15),
                ct).ConfigureAwait(false);
            return (process, client);
        }
        catch
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore kill failure during error unwinding.
            }

            process.Dispose();
            throw;
        }
    }
}

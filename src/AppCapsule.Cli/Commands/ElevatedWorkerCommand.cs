using AppCapsule.Windows.Ipc;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements the hidden <c>capsule --elevated-worker --pipe &lt;name&gt; --target-user-sid &lt;sid&gt; --vault &lt;path&gt;</c>
/// server mode used by <c>AppCapsule.Desktop</c> for authenticated elevated operations (Spec §3, §8.9).
/// </summary>
internal static class ElevatedWorkerCommand
{
    public const string TokenEnvironmentVariable = "APPCAPSULE_IPC_TOKEN";

    public static async Task<int> RunAsync(
        CompositionRoot root,
        string? pipeName,
        string? targetUserSid,
        string? tokenFilePath,
        CancellationToken ct)
    {
        var validPipe = ElevatedWorkerProtocol.ValidatePipeName(pipeName);
        var token = ResolveHandshakeToken(tokenFilePath);

        var server = new ElevatedWorkerServer(
            validPipe,
            token,
            targetUserSid,
            etwRecorder: root.EtwLearnRecorder);

        await server.RunAsync(ct).ConfigureAwait(false);
        return ExitCodes.Success;
    }

    private static string ResolveHandshakeToken(string? tokenFilePath)
    {
        if (!string.IsNullOrWhiteSpace(tokenFilePath))
        {
            return ElevatedWorkerProtocol.ReadAndDeleteOneTimeTokenFile(tokenFilePath);
        }

        var fromEnv = Environment.GetEnvironmentVariable(TokenEnvironmentVariable);
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            Environment.SetEnvironmentVariable(TokenEnvironmentVariable, null);
            var trimmed = fromEnv.Trim();
            if (trimmed.Length < 32)
            {
                throw new ArgumentException("IPC handshake token is shorter than 128 bits.");
            }

            return trimmed;
        }

        throw new ArgumentException(
            $"--elevated-worker requires --token-file <path> or {TokenEnvironmentVariable}.");
    }
}

using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule verify-sandbox &lt;snap|file.capsule&gt; [--install-winget] [--timeout 180] [--map-volume K=V] [--password-stdin | --keyfile &lt;p&gt;] [--allow-sandbox-secrets]</c> (Spec §8.8, §8.9).
/// </summary>
internal static class VerifySandboxCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var targetArg = new Argument<string>("target")
        {
            Description = "Snapshot ID in the vault or path to a .capsule archive file to verify."
        };
        var installWingetOption = new Option<bool>("--install-winget")
        {
            Description = "Enable sandbox networking and run winget configure before capsule restore (default timeout: 600 s)."
        };
        var timeoutOption = new Option<int?>("--timeout")
        {
            Description = "Maximum verification timeout in seconds (defaults to 180 s offline or 600 s with --install-winget)."
        };
        var mapVolumeOption = new Option<string[]?>("--map-volume")
        {
            Description = "Volume remap passed into sandboxed capsule restore using '<Alias>=<TargetPath>'."
        };
        var passwordStdinOption = new Option<bool>("--password-stdin")
        {
            Description = "Read decryption passphrase from standard input when verifying an encrypted .capsule archive."
        };
        var keyfileOption = new Option<string?>("--keyfile")
        {
            Description = "Path to keyfile when verifying an encrypted .capsule archive."
        };
        var allowSecretsOption = new Option<bool>("--allow-sandbox-secrets")
        {
            Description = "Explicitly allow mounting an encrypted archive containing private keys into Windows Sandbox."
        };

        var command = new Command("verify-sandbox", "Verify restore and undo end-to-end inside a disposable Windows Sandbox (.wsb).")
        {
            targetArg,
            installWingetOption,
            timeoutOption,
            mapVolumeOption,
            passwordStdinOption,
            keyfileOption,
            allowSecretsOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var rawTarget = parseResult.GetValue(targetArg);
                    if (string.IsNullOrWhiteSpace(rawTarget))
                    {
                        throw new ArgumentException("Snapshot ID or .capsule archive path <target> cannot be empty.");
                    }

                    var target = rawTarget.Trim();
                    var installWinget = parseResult.GetValue(installWingetOption);
                    var timeoutSec = parseResult.GetValue(timeoutOption);
                    if (timeoutSec is <= 0)
                    {
                        throw new ArgumentException("Option --timeout must be a positive integer number of seconds.");
                    }

                    var volumeOverrides = RestoreCommand.ParseVolumeOverrides(parseResult.GetValue(mapVolumeOption))
                        ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

                    var passwordStdin = parseResult.GetValue(passwordStdinOption);
                    var keyfile = parseResult.GetValue(keyfileOption);
                    var keyfileSpecified = parseResult.GetResult(keyfileOption) is not null;
                    var allowSecrets = parseResult.GetValue(allowSecretsOption);

                    ArchiveCredentials? credentials = null;
                    try
                    {
                        var isExistingFile = File.Exists(target);
                        var isEncryptedArchive = isExistingFile && IsAppCap01Header(target);
                        if (isEncryptedArchive || passwordStdin || keyfileSpecified)
                        {
                            if (!isExistingFile && (passwordStdin || keyfileSpecified))
                            {
                                throw new ArgumentException(
                                    "--password-stdin and --keyfile apply when verifying an encrypted .capsule archive file.");
                            }

                            if (isEncryptedArchive)
                            {
                                credentials = CredentialPromptHelper.ResolveCredentials(
                                    root,
                                    passwordStdin,
                                    keyfile,
                                    keyfileSpecified,
                                    $"Enter decryption passphrase for '{Path.GetFileName(target)}': ");
                            }
                        }

                        var runOptions = new SandboxRunOptions
                        {
                            SnapshotOrCapsulePath = target,
                            InstallWinget = installWinget,
                            TimeoutSeconds = timeoutSec,
                            AllowSandboxSecrets = allowSecrets,
                            VolumeMappings = volumeOverrides,
                            KeyFilePath = string.IsNullOrWhiteSpace(keyfile) ? null : keyfile.Trim(),
                            IncludeWingetConfig = installWinget
                        };

                        var result = await root.SandboxVerificationService.VerifyAsync(
                            runOptions,
                            credentials,
                            token).ConfigureAwait(false);

                        ConsoleRenderers.RenderSandboxReport(root.Console, root.ErrorConsole, result.Report);
                        return result.Report.Passed ? ExitCodes.Success : ExitCodes.ValidationFailed;
                    }
                    finally
                    {
                        credentials?.Dispose();
                    }
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }

    private static bool IsAppCap01Header(string path)
    {
        Span<byte> header = stackalloc byte[8];
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return fs.Read(header) == 8 && ArchiveEnvelopeCrypto.HasAppCap01Magic(header);
    }
}

using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Vault.Archive;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule export &lt;snap&gt; --format &lt;capsule|git-dir&gt; --out &lt;path&gt; [--encrypt] [--password-stdin | --keyfile &lt;p&gt;] [--include-private-keys]</c>.
/// </summary>
internal static class ExportCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var snapArg = new Argument<string>("snap")
        {
            Description = "Snapshot ID to export."
        };
        var formatOption = new Option<string>("--format")
        {
            Description = "Export format: 'capsule' (portable ZIP or APPCAP01 encrypted) or 'git-dir' (plain Git-friendly directory).",
            DefaultValueFactory = _ => "capsule"
        };
        var outOption = new Option<string?>("--out")
        {
            Description = "Destination .capsule file path or git-dir output directory."
        };
        var encryptOption = new Option<bool>("--encrypt")
        {
            Description = "Encrypt .capsule output using APPCAP01 (Argon2id + HKDF-SHA256 + 64 KiB AES-256-GCM)."
        };
        var passwordStdinOption = new Option<bool>("--password-stdin")
        {
            Description = "Read encryption passphrase from standard input (no trailing newline)."
        };
        var keyfileOption = new Option<string?>("--keyfile")
        {
            Description = "Path to keyfile used for HKDF-SHA256 encryption."
        };
        var includePrivateKeysOption = new Option<bool>("--include-private-keys")
        {
            Description = "Include DPAPI-protected private keys inside an encrypted .capsule export (requires --encrypt)."
        };

        var command = new Command("export", "Export a captured snapshot to a portable .capsule archive or git-dir directory.")
        {
            snapArg,
            formatOption,
            outOption,
            encryptOption,
            passwordStdinOption,
            keyfileOption,
            includePrivateKeysOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var rawSnap = parseResult.GetValue(snapArg);
                    if (string.IsNullOrWhiteSpace(rawSnap))
                    {
                        throw new ArgumentException("Snapshot ID <snap> cannot be empty.");
                    }

                    var snapId = rawSnap.Trim();
                    var rawFormat = parseResult.GetValue(formatOption)?.Trim().ToLowerInvariant();
                    if (rawFormat is not ("capsule" or "git-dir"))
                    {
                        throw new ArgumentException($"Unsupported --format '{rawFormat}'. Expected 'capsule' or 'git-dir'.");
                    }

                    var rawOut = parseResult.GetValue(outOption);
                    if (string.IsNullOrWhiteSpace(rawOut))
                    {
                        throw new ArgumentException("Destination --out <path> is required and cannot be empty.");
                    }

                    var outPath = rawOut.Trim();
                    var encrypt = parseResult.GetValue(encryptOption);
                    var passwordStdin = parseResult.GetValue(passwordStdinOption);
                    var keyfile = parseResult.GetValue(keyfileOption);
                    var keyfileSpecified = parseResult.GetResult(keyfileOption) is not null;
                    var includePrivateKeys = parseResult.GetValue(includePrivateKeysOption);

                    if (!File.Exists(root.VaultPaths.CatalogDbPath))
                    {
                        throw new KeyNotFoundException($"Snapshot '{snapId}' was not found in vault '{root.VaultPaths.Root}'.");
                    }

                    await root.Repository.InitializeAsync(token).ConfigureAwait(false);
                    var bundle = await root.Repository.GetSnapshotAsync(snapId, token).ConfigureAwait(false)
                        ?? throw new KeyNotFoundException($"Snapshot '{snapId}' was not found in vault '{root.VaultPaths.Root}'.");

                    if (rawFormat == "git-dir")
                    {
                        if (encrypt || passwordStdin || keyfileSpecified || includePrivateKeys)
                        {
                            throw new GitDirExportSecurityException(
                                "--format git-dir does not allow encryption credentials or --include-private-keys; use '--format capsule --encrypt' instead.");
                        }

                        var adapters = root.LoadAndValidateAdapters()
                            .ToDictionary(static m => m.Id, StringComparer.OrdinalIgnoreCase);

                        var gitResult = await root.GitDirExporter.ExportAsync(
                            bundle,
                            root.Repository,
                            root.BlobStore,
                            outPath,
                            new GitDirExportOptions { AdaptersById = adapters },
                            token).ConfigureAwait(false);

                        ConsoleRenderers.RenderGitDirExportResult(root.Console, gitResult);
                        return ExitCodes.Success;
                    }

                    var needsEncryption = encrypt || passwordStdin || keyfileSpecified;
                    ArchiveCredentials? credentials = null;
                    try
                    {
                        ArchiveEncryptionOptions? encryptionOptions = null;
                        if (needsEncryption)
                        {
                            credentials = CredentialPromptHelper.ResolveCredentials(
                                root,
                                passwordStdin,
                                keyfile,
                                keyfileSpecified,
                                "Enter encryption passphrase for .capsule export: ");
                            encryptionOptions = new ArchiveEncryptionOptions { Credentials = credentials };
                        }

                        var exportResult = await root.ArchiveService.ExportAsync(
                            bundle,
                            root.Repository,
                            root.BlobStore,
                            outPath,
                            new CapsuleExportOptions
                            {
                                Encryption = encryptionOptions,
                                IncludePrivateKeys = includePrivateKeys,
                                BlobProtector = root.BlobProtector
                            },
                            token).ConfigureAwait(false);

                        ConsoleRenderers.RenderCapsuleExportResult(root.Console, exportResult);
                        return ExitCodes.Success;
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
}

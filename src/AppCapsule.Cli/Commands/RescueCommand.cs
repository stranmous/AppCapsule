using System.CommandLine;
using System.Text;
using System.Text.RegularExpressions;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Windows.Rescue;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule rescue &lt;sourceRoot&gt; [--user &lt;name&gt;] [--original-system-drive C:] [--include-private-keys] [--out &lt;path&gt;] [--report &lt;path&gt;]</c>.
/// </summary>
internal static partial class RescueCommand
{
    [GeneratedRegex(@"\{\{FOREIGN_VOLUME:[^}\r\n]+\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex ForeignVolumeTokenRegex();

    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var sourceRootArg = new Argument<string>("sourceRoot")
        {
            Description = "Mounted offline Windows root (e.g. D:\\) or extracted user profile path (e.g. D:\\Users\\OldUser)."
        };
        var userOption = new Option<string?>("--user")
        {
            Description = "Target username under <Drive>\\Users\\ when multiple profiles exist."
        };
        var originalSystemDriveOption = new Option<string>("--original-system-drive")
        {
            Description = "Original system drive letter of the offline Windows install (default: C:).",
            DefaultValueFactory = _ => "C:"
        };
        var includePrivateKeysOption = new Option<bool>("--include-private-keys")
        {
            Description = "Protect and store offline SSH private keys at rest using Windows DPAPI (CurrentUser)."
        };
        var outOption = new Option<string?>("--out")
        {
            Description = "Optional destination path to export the rescued snapshot (.capsule or git-dir)."
        };
        var formatOption = new Option<string>("--format")
        {
            Description = "Export format when --out is specified: 'capsule' (default) or 'git-dir'.",
            DefaultValueFactory = _ => "capsule"
        };
        var encryptOption = new Option<bool>("--encrypt")
        {
            Description = "Encrypt exported .capsule archive using APPCAP01."
        };
        var passwordStdinOption = new Option<bool>("--password-stdin")
        {
            Description = "Read encryption passphrase from standard input."
        };
        var keyfileOption = new Option<string?>("--keyfile")
        {
            Description = "Path to keyfile used for HKDF-SHA256 encryption."
        };
        var reportOption = new Option<string?>("--report")
        {
            Description = "Optional output file path or directory for rescue-report.html and rescue-report.json."
        };
        var labelOption = new Option<string?>("--label")
        {
            Description = "Human-readable label for the rescue snapshot."
        };

        var command = new Command("rescue", "Extract configs, offline registry hives, Wi-Fi profiles, and browser bookmarks read-only from a dead Windows drive.")
        {
            sourceRootArg,
            userOption,
            originalSystemDriveOption,
            includePrivateKeysOption,
            outOption,
            formatOption,
            encryptOption,
            passwordStdinOption,
            keyfileOption,
            reportOption,
            labelOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var rawSourceRoot = parseResult.GetValue(sourceRootArg);
                    if (string.IsNullOrWhiteSpace(rawSourceRoot))
                    {
                        throw new ArgumentException("Offline <sourceRoot> cannot be empty.");
                    }

                    var rawFormat = parseResult.GetValue(formatOption)?.Trim().ToLowerInvariant();
                    if (rawFormat is not ("capsule" or "git-dir"))
                    {
                        throw new ArgumentException($"Unsupported --format '{rawFormat}'. Expected 'capsule' or 'git-dir'.");
                    }

                    var outPath = parseResult.GetValue(outOption)?.Trim();
                    var reportArg = parseResult.GetValue(reportOption)?.Trim();
                    var encrypt = parseResult.GetValue(encryptOption);
                    var passwordStdin = parseResult.GetValue(passwordStdinOption);
                    var keyfile = parseResult.GetValue(keyfileOption);
                    var keyfileSpecified = parseResult.GetResult(keyfileOption) is not null;
                    var includePrivateKeys = parseResult.GetValue(includePrivateKeysOption);

                    if (!string.IsNullOrWhiteSpace(outPath) && rawFormat == "git-dir" &&
                        (encrypt || passwordStdin || keyfileSpecified || includePrivateKeys))
                    {
                        throw new GitDirExportSecurityException(
                            "--format git-dir does not allow encryption credentials or --include-private-keys; use '--format capsule --encrypt' instead.");
                    }

                    ArchiveCredentials? credentials = null;
                    try
                    {
                        ArchiveEncryptionOptions? encryptionOptions = null;
                        if (!string.IsNullOrWhiteSpace(outPath) &&
                            rawFormat == "capsule" &&
                            (encrypt || passwordStdin || keyfileSpecified))
                        {
                            credentials = CredentialPromptHelper.ResolveCredentials(
                                root,
                                passwordStdin,
                                keyfile,
                                keyfileSpecified,
                                "Enter encryption passphrase for rescued .capsule archive: ");
                            encryptionOptions = new ArchiveEncryptionOptions { Credentials = credentials };
                        }

                        var offlineFs = root.OfflineFileSystem ?? CreateDefaultOfflineFileSystem();
                        var hiveReader = root.OfflineHiveReaderFactory is not null
                            ? root.OfflineHiveReaderFactory(offlineFs)
                            : new ManagedRegfHiveReader(offlineFs);

                        var effectiveUser = parseResult.GetValue(userOption) ?? root.TargetUser;
                        var originalSystemDrive = parseResult.GetValue(originalSystemDriveOption)?.Trim() ?? "C:";

                        var offlineSource = new OfflineDriveSource(new OfflineDriveOptions
                        {
                            SourceRoot = rawSourceRoot.Trim(),
                            TargetUser = effectiveUser,
                            OriginalSystemDrive = originalSystemDrive,
                            FileSystem = offlineFs,
                            RegistryHiveReader = hiveReader
                        });

                        var adapters = root.LoadAndValidateAdapters();
                        var label = parseResult.GetValue(labelOption)
                            ?? $"Rescue {offlineSource.SelectedUser} ({offlineSource.OriginalSystemDrive})";

                        var bundle = await root.CaptureOrchestrator.CaptureAsync(
                            new CaptureRequest
                            {
                                Source = offlineSource,
                                Adapters = adapters,
                                Kind = SnapshotKind.Rescue,
                                Label = label,
                                SourceRoot = offlineSource.DriveRoot,
                                IncludePrivateKeys = includePrivateKeys
                            },
                            token).ConfigureAwait(false);

                        ConsoleRenderers.RenderCaptureSummary(root.Console, bundle, profileName: null);

                        if (!string.IsNullOrWhiteSpace(reportArg))
                        {
                            var reportDir = ResolveReportDirectory(reportArg);
                            var extraForeignVolumes = await CollectForeignVolumesAsync(
                                bundle,
                                root.Repository,
                                root.BlobStore,
                                token).ConfigureAwait(false);

                            var reportOutput = await root.RescueReportGenerator.WriteReportsAsync(
                                bundle,
                                reportDir,
                                new RescueReportOptions
                                {
                                    OriginalSystemDrive = offlineSource.OriginalSystemDrive,
                                    AdditionalForeignVolumes = extraForeignVolumes
                                },
                                token).ConfigureAwait(false);

                            ConsoleRenderers.RenderRescueReportOutput(root.Console, reportOutput);
                        }

                        if (!string.IsNullOrWhiteSpace(outPath))
                        {
                            if (rawFormat == "git-dir")
                            {
                                var adaptersById = adapters.ToDictionary(static m => m.Id, StringComparer.OrdinalIgnoreCase);
                                var gitResult = await root.GitDirExporter.ExportAsync(
                                    bundle,
                                    root.Repository,
                                    root.BlobStore,
                                    outPath,
                                    new GitDirExportOptions { AdaptersById = adaptersById },
                                    token).ConfigureAwait(false);
                                ConsoleRenderers.RenderGitDirExportResult(root.Console, gitResult);
                            }
                            else
                            {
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
                            }
                        }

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

    private static IOfflineFileSystem CreateDefaultOfflineFileSystem()
    {
        var fs = new BackupPrivilegeOfflineFileSystem();
        _ = fs.TryEnableBackupPrivilege();
        return fs;
    }

    private static string ResolveReportDirectory(string rawReportPath)
    {
        if (rawReportPath.EndsWith(".html", StringComparison.OrdinalIgnoreCase) ||
            rawReportPath.EndsWith(".htm", StringComparison.OrdinalIgnoreCase) ||
            rawReportPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
        {
            return Path.GetDirectoryName(Path.GetFullPath(rawReportPath)) ?? Directory.GetCurrentDirectory();
        }

        return Path.GetFullPath(rawReportPath);
    }

    private static async Task<IReadOnlyList<string>> CollectForeignVolumesAsync(
        SnapshotBundle bundle,
        VaultRepository repository,
        BlobStore blobStore,
        CancellationToken ct)
    {
        var tokens = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var entry in bundle.Entries)
        {
            ct.ThrowIfCancellationRequested();

            foreach (Match m in ForeignVolumeTokenRegex().Matches(entry.LogicalPath))
            {
                tokens.Add(m.Value);
            }

            var meta = await repository.GetBlobMetadataAsync(entry.RawSha256, ct).ConfigureAwait(false);
            if (meta is { IsDpapiProtected: true })
            {
                continue;
            }

            var bytes = await blobStore.GetAsync(entry.RawSha256, ct).ConfigureAwait(false);
            if (Array.IndexOf(bytes, (byte)0) >= 0)
            {
                continue;
            }

            var text = Encoding.UTF8.GetString(bytes);
            foreach (Match m in ForeignVolumeTokenRegex().Matches(text))
            {
                tokens.Add(m.Value);
            }
        }

        return tokens.ToList().AsReadOnly();
    }
}

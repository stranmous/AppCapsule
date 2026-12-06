using System.CommandLine;
using AppCapsule.Cli.Commands;

namespace AppCapsule.Cli;

/// <summary>
/// Entry point and <see cref="RootCommand"/> builder for <c>capsule.exe</c>.
/// </summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        return await BuildRootCommand().Parse(args).InvokeAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Builds the <c>capsule.exe</c> <see cref="RootCommand"/> with global <c>--vault</c> / <c>--target-user</c>
    /// options and the 7 Milestone 1 subcommands.
    /// </summary>
    public static RootCommand BuildRootCommand(Func<string?, string?, CompositionRoot>? factory = null)
    {
        var vaultOption = new Option<string?>("--vault")
        {
            Description = "Path to the AppCapsule vault root (defaults to APPCAPSULE_VAULT or %LOCALAPPDATA%\\AppCapsule\\vault).",
            Recursive = true
        };

        var targetUserOption = new Option<string?>("--target-user")
        {
            Description = "Target Windows user profile name (for Over-The-Shoulder UAC runs).",
            Recursive = true
        };

        var elevatedWorkerOption = new Option<bool>("--elevated-worker")
        {
            Description = "Internal: start authenticated elevated named-pipe worker.",
            Hidden = true
        };
        var pipeOption = new Option<string?>("--pipe")
        {
            Description = "Internal: named pipe for --elevated-worker.",
            Hidden = true
        };
        var targetUserSidOption = new Option<string?>("--target-user-sid")
        {
            Description = "Internal: allowed user SID for --elevated-worker ACLs.",
            Hidden = true
        };
        var tokenFileOption = new Option<string?>("--token-file")
        {
            Description = "Internal: path to one-time 256-bit IPC handshake token file.",
            Hidden = true
        };

        CompositionRoot CreateRoot(string? vaultPath, string? targetUser, ParseResult parseResult)
        {
            if (parseResult.GetResult(vaultOption) is not null && string.IsNullOrWhiteSpace(vaultPath))
            {
                throw new ArgumentException("Option --vault cannot be empty or whitespace.");
            }

            if (parseResult.GetResult(targetUserOption) is not null && string.IsNullOrWhiteSpace(targetUser))
            {
                throw new ArgumentException("Option --target-user cannot be empty or whitespace.");
            }

            return factory is not null
                ? factory(vaultPath, targetUser)
                : new CompositionRoot(
                    vaultRoot: vaultPath,
                    targetUser: targetUser,
                    stdOut: parseResult.InvocationConfiguration.Output,
                    stdErr: parseResult.InvocationConfiguration.Error);
        }

        var rootCommand = new RootCommand("AppCapsule — Reproducible Windows workstation configuration manager.")
        {
            vaultOption,
            targetUserOption,
            elevatedWorkerOption,
            pipeOption,
            targetUserSidOption,
            tokenFileOption
        };

        rootCommand.SetAction(async (parseResult, ct) =>
        {
            if (!parseResult.GetValue(elevatedWorkerOption))
            {
                return await rootCommand.Parse(["--help"]).InvokeAsync(parseResult.InvocationConfiguration, ct)
                    .ConfigureAwait(false);
            }

            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => CreateRoot(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                (root, token) => ElevatedWorkerCommand.RunAsync(
                    root,
                    parseResult.GetValue(pipeOption),
                    parseResult.GetValue(targetUserSidOption),
                    parseResult.GetValue(tokenFileOption),
                    token),
                errWriter,
                ct).ConfigureAwait(false);
        });

        rootCommand.Add(ScanCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(CaptureCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(SnapshotsCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(DiffCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(RestoreCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(UndoCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(DriftCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(ExportCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(GcCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(RescueCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(LearnCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(VerifySandboxCommand.Create(vaultOption, targetUserOption, CreateRoot));
        rootCommand.Add(ScheduleCommand.Create(vaultOption, targetUserOption, CreateRoot));

        return rootCommand;
    }
}

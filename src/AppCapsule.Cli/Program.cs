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
            targetUserOption
        };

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

        return rootCommand;
    }
}

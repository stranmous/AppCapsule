using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Windows.Scheduling;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule schedule &lt;drift-check|auto-snapshot&gt; [--every &lt;hours&gt;] [--profile &lt;name&gt;] [--disable]</c> (Spec §8.9).
/// </summary>
internal static class ScheduleCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var command = new Command("schedule", "Configure Windows Task Scheduler automation for drift checks and auto-snapshots.");
        command.Add(BuildSubcommand("drift-check", "Schedule periodic drift detection (capsule drift).", ScheduleMode.DriftCheck, vaultOption, targetUserOption, rootFactory));
        command.Add(BuildSubcommand("auto-snapshot", "Schedule automatic CAS vault snapshots (capsule capture).", ScheduleMode.AutoSnapshot, vaultOption, targetUserOption, rootFactory));
        return command;
    }

    private static Command BuildSubcommand(
        string name,
        string description,
        ScheduleMode mode,
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var everyOption = new Option<int>("--every")
        {
            Description = "Recurrence interval in hours (1–168). Defaults to 24.",
            DefaultValueFactory = _ => 24
        };
        var profileOption = new Option<string?>("--profile")
        {
            Description = "Optional workstation profile name passed to scheduled runs."
        };
        var disableOption = new Option<bool>("--disable")
        {
            Description = "Disable and remove this scheduled task from Windows Task Scheduler."
        };

        var subcommand = new Command(name, description)
        {
            everyOption,
            profileOption,
            disableOption
        };

        subcommand.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var vaultExplicit = parseResult.GetResult(vaultOption) is not null;
                    var result = await root.TaskSchedulerService.ConfigureAsync(
                        new ScheduleOptions
                        {
                            Mode = mode,
                            IntervalHours = parseResult.GetValue(everyOption),
                            Enable = !parseResult.GetValue(disableOption),
                            VaultRoot = vaultExplicit ? root.VaultPaths.Root : null,
                            ProfileName = parseResult.GetValue(profileOption),
                            CapsuleExecutablePath = root.ScheduledCapsuleExecutablePath
                        },
                        token).ConfigureAwait(false);

                    ConsoleRenderers.RenderScheduleResult(root.Console, result);
                    return result.Succeeded ? ExitCodes.Success : ExitCodes.Error;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return subcommand;
    }
}

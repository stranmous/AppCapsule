using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Vault;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule gc [--keep-last &lt;N&gt;] [--keep-monthly &lt;M&gt;] [--undo-retention-days &lt;D&gt;] [--dry-run]</c>.
/// </summary>
internal static class GcCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var keepLastOption = new Option<int?>("--keep-last")
        {
            Description = "Number of most recent unpinned non-undo snapshots to retain."
        };
        var keepMonthlyOption = new Option<int?>("--keep-monthly")
        {
            Description = "Number of most recent calendar months (UTC) for which the newest unpinned snapshot is retained."
        };
        var undoRetentionDaysOption = new Option<int>("--undo-retention-days")
        {
            Description = "Days to retain pre_restore_undo snapshots before pruning (default: 7).",
            DefaultValueFactory = _ => 7
        };
        var dryRunOption = new Option<bool>("--dry-run")
        {
            Description = "Preview pruned snapshots and reclaimed CAS blobs without modifying catalog.db or deleting blobs."
        };

        var command = new Command("gc", "Prune unpinned snapshots beyond retention rules and reclaim orphaned CAS blobs.")
        {
            keepLastOption,
            keepMonthlyOption,
            undoRetentionDaysOption,
            dryRunOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var keepLast = parseResult.GetValue(keepLastOption);
                    var keepMonthly = parseResult.GetValue(keepMonthlyOption);
                    var undoDays = parseResult.GetValue(undoRetentionDaysOption);
                    var dryRun = parseResult.GetValue(dryRunOption);

                    if (keepLast is < 0)
                    {
                        throw new ArgumentException("Option --keep-last must be non-negative.");
                    }

                    if (keepMonthly is < 0)
                    {
                        throw new ArgumentException("Option --keep-monthly must be non-negative.");
                    }

                    if (undoDays < 0)
                    {
                        throw new ArgumentException("Option --undo-retention-days must be non-negative.");
                    }

                    var result = await root.GarbageCollector.CollectAsync(
                        new VaultGcOptions
                        {
                            KeepLast = keepLast,
                            KeepMonthly = keepMonthly,
                            UndoRetentionWindow = TimeSpan.FromDays(undoDays),
                            DryRun = dryRun
                        },
                        token).ConfigureAwait(false);

                    ConsoleRenderers.RenderGcResult(root.Console, result);
                    return ExitCodes.Success;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }
}

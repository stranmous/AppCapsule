using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Engine;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule undo [txId]</c>.
/// </summary>
internal static class UndoCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var txIdArg = new Argument<string?>("txId")
        {
            Description = "Optional restore transaction ID to roll back (defaults to latest).",
            Arity = ArgumentArity.ZeroOrOne
        };

        var command = new Command("undo", "Roll back the latest or specified restore transaction using its pre_restore_undo snapshot.")
        {
            txIdArg
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var rawTxId = parseResult.GetValue(txIdArg);
                    if (rawTxId is not null && string.IsNullOrWhiteSpace(rawTxId))
                    {
                        throw new ArgumentException("Transaction ID [txId] cannot be whitespace.");
                    }

                    var hasDb = File.Exists(root.VaultPaths.CatalogDbPath);
                    var hasJournals = Directory.Exists(root.VaultPaths.TxDir) &&
                                      Directory.EnumerateFiles(root.VaultPaths.TxDir, "*.json").Any();

                    if (!hasDb && !hasJournals)
                    {
                        ConsoleRenderers.RenderError(
                            root.ErrorConsole,
                            "No committed restore transaction or pre_restore_undo snapshot was found.");
                        return ExitCodes.ValidationFailed;
                    }

                    if (hasDb)
                    {
                        await root.Repository.InitializeAsync(token).ConfigureAwait(false);
                    }

                    var result = await root.RestoreCoordinator.RollbackAsync(rawTxId?.Trim(), token).ConfigureAwait(false);
                    ConsoleRenderers.RenderUndoResult(root.Console, root.ErrorConsole, result);

                    return result.Status switch
                    {
                        RestoreExecutionStatus.RolledBack => ExitCodes.Success,
                        RestoreExecutionStatus.NothingToRollback => ExitCodes.ValidationFailed,
                        _ => ExitCodes.Error
                    };
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }
}

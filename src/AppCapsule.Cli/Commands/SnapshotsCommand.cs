using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Vault;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule snapshots [--profile &lt;name&gt;]</c>.
/// </summary>
internal static class SnapshotsCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var profileOption = new Option<string?>("--profile")
        {
            Description = "Filter snapshots to those associated with a named profile."
        };

        var command = new Command("snapshots", "List snapshot history, pin flags, sizes, and kinds.")
        {
            profileOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var profileSpecified = parseResult.GetResult(profileOption) is not null;
                    var (profile, _) = await root.ResolveProfileAsync(
                        parseResult.GetValue(profileOption),
                        profileSpecified,
                        token).ConfigureAwait(false);

                    IReadOnlyList<SnapshotRecord> snapshots = [];
                    if (File.Exists(root.VaultPaths.CatalogDbPath))
                    {
                        await root.Repository.InitializeAsync(token).ConfigureAwait(false);
                        snapshots = await root.Repository.ListSnapshotsAsync(
                            profileId: profile?.ProfileId,
                            kind: null,
                            token).ConfigureAwait(false);
                    }

                    ConsoleRenderers.RenderSnapshots(root.Console, snapshots, profile?.Name);
                    return ExitCodes.Success;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }
}

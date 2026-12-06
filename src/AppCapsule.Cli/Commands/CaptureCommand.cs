using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Vault;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule capture [--profile &lt;name&gt;] [--apps a,b] [--label "..."] [--pin] [--include-private-keys]</c>.
/// </summary>
internal static class CaptureCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var profileOption = new Option<string?>("--profile")
        {
            Description = "Named workstation profile to associate and filter captured adapters."
        };
        var appsOption = new Option<string?>("--apps")
        {
            Description = "Comma-separated list of adapter IDs to capture."
        };
        var labelOption = new Option<string?>("--label")
        {
            Description = "Human-readable snapshot label."
        };
        var pinOption = new Option<bool>("--pin")
        {
            Description = "Pin snapshot so GC retention pruning preserves it."
        };
        var includePrivateKeysOption = new Option<bool>("--include-private-keys")
        {
            Description = "Protect and store raw SSH private keys at rest in the vault using Windows DPAPI (CurrentUser)."
        };

        var command = new Command("capture", "Capture live configurations into the CAS vault.")
        {
            profileOption,
            appsOption,
            labelOption,
            pinOption,
            includePrivateKeysOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var allAdapters = root.LoadAndValidateAdapters();
                    var validIds = allAdapters
                        .Select(static a => a.Id)
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);

                    var (profile, profileAdapterIds) = await root.ResolveProfileAsync(
                        parseResult.GetValue(profileOption),
                        parseResult.GetResult(profileOption) is not null,
                        token).ConfigureAwait(false);

                    var appsFilter = CompositionRoot.ParseAppsFilter(
                        parseResult.GetValue(appsOption),
                        parseResult.GetResult(appsOption) is not null,
                        validIds);

                    var targetAdapters = allAdapters;
                    if (profileAdapterIds is not null)
                    {
                        targetAdapters = targetAdapters
                            .Where(a => profileAdapterIds.Contains(a.Id))
                            .ToList()
                            .AsReadOnly();
                    }

                    if (appsFilter is not null)
                    {
                        var appSet = appsFilter.ToHashSet(StringComparer.OrdinalIgnoreCase);
                        targetAdapters = targetAdapters
                            .Where(a => appSet.Contains(a.Id))
                            .ToList()
                            .AsReadOnly();
                    }

                    var label = parseResult.GetValue(labelOption) ?? string.Empty;
                    var pin = parseResult.GetValue(pinOption);
                    var includePrivateKeys = parseResult.GetValue(includePrivateKeysOption);

                    var bundle = await root.CaptureOrchestrator.CaptureAsync(
                        new CaptureRequest
                        {
                            Source = root.CaptureSource,
                            Adapters = targetAdapters,
                            Kind = SnapshotKind.Manual,
                            Label = label,
                            Pin = pin,
                            ProfileId = profile?.ProfileId,
                            IncludePrivateKeys = includePrivateKeys
                        },
                        token).ConfigureAwait(false);

                    ConsoleRenderers.RenderCaptureSummary(root.Console, bundle, profile?.Name);
                    return ExitCodes.Success;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }
}

using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Engine;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule restore &lt;snap&gt; [--dry-run] [--apps a,b] [--preseed-missing] [--skip-elevated] [--map-volume K=V] [--close-apps] [--yes]</c>.
/// </summary>
internal static class RestoreCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var snapArg = new Argument<string>("snap")
        {
            Description = "Snapshot ID to restore."
        };
        var dryRunOption = new Option<bool>("--dry-run")
        {
            Description = "Preview restore plan, volume mappings, locks, and compatibility without mutating disk or registry."
        };
        var appsOption = new Option<string?>("--apps")
        {
            Description = "Comma-separated list of adapter IDs to restore."
        };
        var preseedMissingOption = new Option<bool>("--preseed-missing")
        {
            Description = "Pre-seed non-MSIX app configs even if not currently detected on target."
        };
        var skipElevatedOption = new Option<bool>("--skip-elevated")
        {
            Description = "Skip adapters requiring Administrator elevation instead of failing with exit code 5."
        };
        var mapVolumeOption = new Option<string[]?>("--map-volume")
        {
            Description = "Map unresolved volume alias using '<Alias>=<TargetPath>' (repeatable)."
        };
        var closeAppsOption = new Option<bool>("--close-apps")
        {
            Description = "Request graceful WM_CLOSE shutdown for processes locking restore targets."
        };
        var yesOption = new Option<bool>("--yes")
        {
            Description = "Confirm and apply the restore transaction."
        };

        var command = new Command("restore", "Preview and transactionally restore a snapshot onto the target machine.")
        {
            snapArg,
            dryRunOption,
            appsOption,
            preseedMissingOption,
            skipElevatedOption,
            mapVolumeOption,
            closeAppsOption,
            yesOption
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
                    var volumeOverrides = ParseVolumeOverrides(parseResult.GetValue(mapVolumeOption));

                    if (!File.Exists(root.VaultPaths.CatalogDbPath))
                    {
                        throw new KeyNotFoundException($"Snapshot '{snapId}' was not found in vault '{root.VaultPaths.Root}'.");
                    }

                    await root.Repository.InitializeAsync(token).ConfigureAwait(false);
                    var snapshotBundle = await root.Repository.GetSnapshotAsync(snapId, token).ConfigureAwait(false)
                        ?? throw new KeyNotFoundException($"Snapshot '{snapId}' was not found in vault '{root.VaultPaths.Root}'.");

                    var adapters = root.LoadAndValidateAdapters();
                    var validIds = new HashSet<string>(
                        adapters.Select(static a => a.Id),
                        StringComparer.OrdinalIgnoreCase);
                    foreach (var snapAdapter in snapshotBundle.Adapters)
                    {
                        validIds.Add(snapAdapter.AdapterId);
                    }

                    var appFilter = CompositionRoot.ParseAppsFilter(
                        parseResult.GetValue(appsOption),
                        parseResult.GetResult(appsOption) is not null,
                        validIds);

                    var dryRun = parseResult.GetValue(dryRunOption);
                    var preseedMissing = parseResult.GetValue(preseedMissingOption);
                    var skipElevated = parseResult.GetValue(skipElevatedOption);
                    var closeApps = parseResult.GetValue(closeAppsOption);
                    var yes = parseResult.GetValue(yesOption);

                    var plan = await root.RestorePlanner.PlanAsync(
                        new RestorePlanRequest
                        {
                            SnapshotId = snapId,
                            TargetSource = root.CaptureSource,
                            Adapters = adapters,
                            AdapterFilter = appFilter,
                            PreseedMissing = preseedMissing,
                            SkipElevated = skipElevated,
                            CloseApps = closeApps,
                            VolumeOverrides = volumeOverrides
                        },
                        token).ConfigureAwait(false);

                    ConsoleRenderers.RenderRestorePreview(root.Console, plan);

                    if (dryRun)
                    {
                        if (plan.RequiresElevation && !root.RestoreTarget.IsCurrentProcessElevated())
                        {
                            ConsoleRenderers.RenderNote(
                                root.Console,
                                $"Administrator elevation will be required for adapter(s): {string.Join(", ", plan.ElevatedAdapterIds)} (or pass --skip-elevated).");
                        }

                        return ExitCodes.Success;
                    }

                    if (!yes)
                    {
                        ConsoleRenderers.RenderError(root.ErrorConsole, "Pass --yes to confirm restore (or --dry-run to preview).");
                        return ExitCodes.ValidationFailed;
                    }

                    var execution = await root.RestoreCoordinator.ExecuteAsync(plan, token).ConfigureAwait(false);
                    ConsoleRenderers.RenderRestoreExecutionResult(root.Console, root.ErrorConsole, execution);

                    return execution.Status switch
                    {
                        RestoreExecutionStatus.Committed => ExitCodes.Success,
                        RestoreExecutionStatus.ValidationFailed => ExitCodes.ValidationFailed,
                        RestoreExecutionStatus.BlockedByLocks => ExitCodes.ValidationFailed,
                        _ => ExitCodes.Error
                    };
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }

    private static Dictionary<string, string>? ParseVolumeOverrides(string[]? rawMappings)
    {
        if (rawMappings is null || rawMappings.Length == 0)
        {
            return null;
        }

        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in rawMappings)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new ArgumentException("Volume mapping passed to --map-volume cannot be empty.");
            }

            var eqIdx = raw.IndexOf('=', StringComparison.Ordinal);
            if (eqIdx <= 0 || eqIdx == raw.Length - 1)
            {
                throw new ArgumentException(
                    $"Invalid --map-volume mapping '{raw}'. Expected '<Alias>=<TargetPath>' (e.g., Media=F:\\).");
            }

            var key = raw[..eqIdx].Trim();
            var value = raw[(eqIdx + 1)..].Trim();
            if (string.IsNullOrEmpty(key) || string.IsNullOrEmpty(value))
            {
                throw new ArgumentException(
                    $"Invalid --map-volume mapping '{raw}'. Both volume alias and target path must be non-empty.");
            }

            map[key] = value;
        }

        return map;
    }
}

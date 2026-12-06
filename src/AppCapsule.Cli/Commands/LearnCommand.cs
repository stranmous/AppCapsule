using System.CommandLine;
using AppCapsule.Cli.Rendering;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Learn;
using AppCapsule.Windows.Learn;
using Spectre.Console;

namespace AppCapsule.Cli.Commands;

/// <summary>
/// Implements <c>capsule learn --app &lt;exePath|AppName&gt; [--etw] [--out &lt;slug.yaml&gt;]</c> (Spec §8.6, §8.9).
/// </summary>
internal static class LearnCommand
{
    public static Command Create(
        Option<string?> vaultOption,
        Option<string?> targetUserOption,
        Func<string?, string?, ParseResult, CompositionRoot> rootFactory)
    {
        var appOption = new Option<string>("--app")
        {
            Description = "Target application name or executable path to learn.",
            Required = true
        };
        var nameOption = new Option<string?>("--name")
        {
            Description = "Optional display name override for the generated adapter."
        };
        var companyOption = new Option<string?>("--company")
        {
            Description = "Optional vendor/company keyword override to improve folder/registry ranking."
        };
        var categoryOption = new Option<string>("--category")
        {
            Description = "Adapter category: dev | creator | utility | browser | system.",
            DefaultValueFactory = _ => "utility"
        };
        var etwOption = new Option<bool>("--etw")
        {
            Description = "Use elevated Kernel ETW (Process + FileIO + Registry) PID-tree filtering."
        };
        var launchOption = new Option<bool>("--launch")
        {
            Description = "Launch --app when it resolves to an existing executable."
        };
        var durationOption = new Option<int?>("--duration")
        {
            Description = "Fixed recording duration in seconds (otherwise press Enter to stop)."
        };
        var outOption = new Option<string?>("--out")
        {
            Description = "Output YAML file path (defaults to <vault>/custom-adapters/<slug>.yaml)."
        };

        var command = new Command("learn", "Record unsupported app config writes to synthesize a draft YAML adapter.")
        {
            appOption,
            nameOption,
            companyOption,
            categoryOption,
            etwOption,
            launchOption,
            durationOption,
            outOption
        };

        command.SetAction(async (parseResult, ct) =>
        {
            var errWriter = parseResult.InvocationConfiguration.Error;
            return await CompositionRoot.ExecuteSafelyAsync(
                () => rootFactory(parseResult.GetValue(vaultOption), parseResult.GetValue(targetUserOption), parseResult),
                async (root, token) =>
                {
                    var app = parseResult.GetValue(appOption);
                    if (string.IsNullOrWhiteSpace(app))
                    {
                        throw new ArgumentException("Option --app cannot be empty.");
                    }

                    var durationSec = parseResult.GetValue(durationOption);
                    if (durationSec is <= 0)
                    {
                        throw new ArgumentException("Option --duration must be a positive integer number of seconds.");
                    }

                    var category = ParseCategory(parseResult.GetValue(categoryOption));
                    var useEtw = parseResult.GetValue(etwOption);
                    var mode = useEtw
                        ? LearnRecordingMode.ElevatedKernelEtw
                        : LearnRecordingMode.StandardFileSystemWatcher;

                    var modeLabel = useEtw ? "Elevated Kernel ETW" : "Standard FileSystemWatcher + HKCU diff";
                    root.Console.MarkupLine(
                        durationSec is { } secs
                            ? $"Recording [bold]{modeLabel}[/] for [cyan]{Spectre.Console.Markup.Escape(app)}[/] ({secs}s)..."
                            : $"Recording [bold]{modeLabel}[/] for [cyan]{Spectre.Console.Markup.Escape(app)}[/]. Press ENTER to finish...");

                    using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    Task? stopWaitTask = null;
                    if (durationSec is null)
                    {
                        stopWaitTask = Task.Run(
                            () =>
                            {
                                try
                                {
                                    _ = root.StdIn.ReadLine();
                                    stopCts.Cancel();
                                }
                                catch
                                {
                                    stopCts.Cancel();
                                }
                            },
                            CancellationToken.None);
                    }

                    var outcome = await root.LearnService.LearnAsync(
                        new WindowsLearnRequest
                        {
                            AppOrExecutable = app,
                            DisplayName = parseResult.GetValue(nameOption),
                            CompanyName = parseResult.GetValue(companyOption),
                            Category = category,
                            Mode = mode,
                            LaunchExecutable = parseResult.GetValue(launchOption),
                            Duration = durationSec is { } s ? TimeSpan.FromSeconds(s) : null,
                            OutputPath = parseResult.GetValue(outOption)
                        },
                        stopCts.Token).ConfigureAwait(false);

                    if (stopWaitTask is not null && stopWaitTask.IsCompleted)
                    {
                        await stopWaitTask.ConfigureAwait(false);
                    }

                    ConsoleRenderers.RenderLearnSummary(root.Console, outcome, mode);
                    return outcome.Draft.Validation.IsValid ? ExitCodes.Success : ExitCodes.ValidationFailed;
                },
                errWriter,
                ct).ConfigureAwait(false);
        });

        return command;
    }

    private static AdapterCategory ParseCategory(string? raw)
    {
        var value = raw?.Trim().ToLowerInvariant();
        return value switch
        {
            null or "" or "utility" => AdapterCategory.Utility,
            "dev" => AdapterCategory.Dev,
            "creator" => AdapterCategory.Creator,
            "browser" => AdapterCategory.Browser,
            "system" => AdapterCategory.System,
            _ => throw new ArgumentException(
                $"Invalid --category '{raw}'. Expected dev | creator | utility | browser | system.")
        };
    }
}

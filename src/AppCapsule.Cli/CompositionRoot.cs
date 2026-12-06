using System.Security;
using System.Text.Json;
using System.Xml;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Sandbox;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using AppCapsule.Core.Vault.Archive;
using AppCapsule.Windows;
using AppCapsule.Windows.Learn;
using AppCapsule.Windows.Rescue;
using AppCapsule.Windows.Sandbox;
using AppCapsule.Windows.Scheduling;
using AppCapsule.Windows.Security;
using Microsoft.Data.Sqlite;
using Spectre.Console;
using YamlDotNet.Core;

namespace AppCapsule.Cli;

/// <summary>
/// Composes Core, Windows, and Spectre.Console dependencies for CLI commands with full test isolation.
/// </summary>
public sealed class CompositionRoot
{
    public CompositionRoot(
        string? vaultRoot = null,
        string? targetUser = null,
        string? builtInAdaptersDir = null,
        ICaptureSource? captureSource = null,
        IRestoreTarget? restoreTarget = null,
        TextWriter? stdOut = null,
        TextWriter? stdErr = null,
        IAnsiConsole? ansiConsole = null,
        IReadOnlyDictionary<string, ICustomAdapterHook>? hooks = null,
        IVaultBlobProtector? blobProtector = null,
        TextReader? stdIn = null,
        IOfflineFileSystem? offlineFileSystem = null,
        Func<IOfflineFileSystem, IOfflineRegistryHiveReader>? offlineHiveReaderFactory = null,
        ILearnSessionRecorder? standardLearnRecorder = null,
        ILearnSessionRecorder? etwLearnRecorder = null,
        Func<bool>? isElevatedOverride = null,
        ISandboxProcessRunner? sandboxProcessRunner = null,
        string? sandboxCapsuleExecutablePath = null,
        WindowsTaskSchedulerService? taskSchedulerService = null,
        string? scheduledCapsuleExecutablePath = null)
    {
        VaultPaths = string.IsNullOrWhiteSpace(vaultRoot)
            ? VaultPaths.Default()
            : new VaultPaths(vaultRoot);

        TargetUser = string.IsNullOrWhiteSpace(targetUser) ? null : targetUser.Trim();
        BuiltInAdaptersDir = string.IsNullOrWhiteSpace(builtInAdaptersDir)
            ? Path.Combine(AppContext.BaseDirectory, "adapters")
            : Path.GetFullPath(builtInAdaptersDir);

        StdOut = stdOut ?? System.Console.Out;
        StdErr = stdErr ?? System.Console.Error;
        StdIn = stdIn ?? System.Console.In;
        Console = ansiConsole ?? CreateAnsiConsole(StdOut, isStdOut: true);
        ErrorConsole = CreateAnsiConsole(StdErr, isStdOut: false);

        Hooks = hooks ?? WindowsHookRegistry.CreateDefault();
        BlobProtector = blobProtector ?? new WindowsDpapiBlobProtector();
        OfflineFileSystem = offlineFileSystem;
        OfflineHiveReaderFactory = offlineHiveReaderFactory;
        CaptureSource = captureSource ?? new LiveWindowsSource(TargetUser);
        RestoreTarget = restoreTarget ?? new WindowsRestoreTarget(TargetUser);

        Repository = new VaultRepository(VaultPaths);
        BlobStore = new BlobStore(VaultPaths);
        AdapterLoader = new AdapterLoader();
        CaptureOrchestrator = new CaptureOrchestrator(Repository, BlobStore, Hooks, blobProtector: BlobProtector);
        RestorePlanner = new RestorePlanner(Repository, BlobStore, Hooks, restoreTarget: RestoreTarget, blobProtector: BlobProtector);
        RestoreCoordinator = new RestoreTransactionCoordinator(
            VaultPaths,
            Repository,
            BlobStore,
            CaptureSource,
            RestoreTarget,
            BlobProtector);
        DiffEngine = new SemanticDiffEngine();
        ArchiveService = new CapsuleArchiveService();
        GitDirExporter = new GitDirExporter();
        GarbageCollector = new VaultGarbageCollector(VaultPaths, BlobStore);
        RescueReportGenerator = new RescueReportGenerator();
        StandardLearnRecorder = standardLearnRecorder ?? new StandardLearnRecorder();
        EtwLearnRecorder = etwLearnRecorder ?? new KernelEtwLearnRecorder(isElevatedOverride);
        LearnService = new WindowsLearnService(CaptureSource, VaultPaths, StandardLearnRecorder, EtwLearnRecorder);
        SandboxVerificationService = new WindowsSandboxVerificationService(
            Repository,
            BlobStore,
            ArchiveService,
            BlobProtector,
            BuiltInAdaptersDir,
            VaultPaths.CustomAdaptersDir,
            sandboxProcessRunner,
            sandboxCapsuleExecutablePath);
        TaskSchedulerService = taskSchedulerService ?? new WindowsTaskSchedulerService();
        ScheduledCapsuleExecutablePath = scheduledCapsuleExecutablePath;
    }

    public VaultPaths VaultPaths { get; }

    public string? TargetUser { get; }

    public string BuiltInAdaptersDir { get; }

    public VaultRepository Repository { get; }

    public BlobStore BlobStore { get; }

    public AdapterLoader AdapterLoader { get; }

    public IReadOnlyDictionary<string, ICustomAdapterHook> Hooks { get; }

    public ICaptureSource CaptureSource { get; }

    public IRestoreTarget RestoreTarget { get; }

    public CaptureOrchestrator CaptureOrchestrator { get; }

    public RestorePlanner RestorePlanner { get; }

    public RestoreTransactionCoordinator RestoreCoordinator { get; }

    public SemanticDiffEngine DiffEngine { get; }

    public IVaultBlobProtector BlobProtector { get; }

    public CapsuleArchiveService ArchiveService { get; }

    public GitDirExporter GitDirExporter { get; }

    public VaultGarbageCollector GarbageCollector { get; }

    public RescueReportGenerator RescueReportGenerator { get; }

    public ILearnSessionRecorder StandardLearnRecorder { get; }

    public ILearnSessionRecorder EtwLearnRecorder { get; }

    public WindowsLearnService LearnService { get; }

    public WindowsSandboxVerificationService SandboxVerificationService { get; }

    public WindowsTaskSchedulerService TaskSchedulerService { get; }

    public string? ScheduledCapsuleExecutablePath { get; }

    public IOfflineFileSystem? OfflineFileSystem { get; }

    public Func<IOfflineFileSystem, IOfflineRegistryHiveReader>? OfflineHiveReaderFactory { get; }

    public TextReader StdIn { get; }

    public TextWriter StdOut { get; }

    public TextWriter StdErr { get; }

    public IAnsiConsole Console { get; }

    public IAnsiConsole ErrorConsole { get; }

    /// <summary>
    /// Loads built-in adapters merged with <c>vault/custom-adapters</c> and validates each manifest against registered hooks.
    /// </summary>
    public IReadOnlyList<AdapterManifest> LoadAndValidateAdapters()
    {
        var manifests = AdapterLoader.LoadAll(BuiltInAdaptersDir, VaultPaths.CustomAdaptersDir);
        var registeredHooks = Hooks.Keys.ToHashSet(StringComparer.Ordinal);
        var errors = new List<string>();

        foreach (var manifest in manifests)
        {
            var validation = AdapterValidator.Validate(manifest, registeredHooks);
            if (!validation.IsValid)
            {
                foreach (var error in validation.Errors)
                {
                    errors.Add($"[{manifest.Id}] {error}");
                }
            }
        }

        if (errors.Count > 0)
        {
            throw new InvalidDataException(
                $"Adapter validation failed:{Environment.NewLine} - {string.Join(Environment.NewLine + " - ", errors)}");
        }

        return manifests;
    }

    internal async Task<(ProfileRecord? Profile, HashSet<string>? AdapterIds)> ResolveProfileAsync(
        string? profileName,
        bool optionSpecified,
        CancellationToken ct)
    {
        if (!optionSpecified && profileName is null)
        {
            return (null, null);
        }

        if (string.IsNullOrWhiteSpace(profileName))
        {
            throw new ArgumentException("Profile name passed to --profile cannot be empty or whitespace.");
        }

        var trimmed = profileName.Trim();
        if (!File.Exists(VaultPaths.CatalogDbPath))
        {
            throw new KeyNotFoundException($"Profile '{trimmed}' was not found in vault '{VaultPaths.Root}'.");
        }

        await Repository.InitializeAsync(ct).ConfigureAwait(false);
        var profile = await Repository.GetProfileByNameAsync(trimmed, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Profile '{trimmed}' was not found in vault '{VaultPaths.Root}'.");

        var adapterIds = await Repository.GetProfileAdaptersAsync(trimmed, ct).ConfigureAwait(false);
        return (profile, adapterIds.ToHashSet(StringComparer.OrdinalIgnoreCase));
    }

    internal static IReadOnlyList<string>? ParseAppsFilter(
        string? rawApps,
        bool optionSpecified,
        IReadOnlySet<string> validAdapterIds)
    {
        if (!optionSpecified && rawApps is null)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(rawApps))
        {
            throw new ArgumentException("--apps requires at least one comma-separated adapter ID.");
        }

        var parts = rawApps.Split(',');
        var parsed = new List<string>(parts.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var part in parts)
        {
            var token = part.Trim();
            if (string.IsNullOrEmpty(token))
            {
                throw new ArgumentException($"Invalid --apps value '{rawApps}': empty adapter ID token.");
            }

            if (!validAdapterIds.Contains(token))
            {
                throw new ArgumentException($"Unknown adapter ID '{token}' in --apps.");
            }

            if (seen.Add(token))
            {
                parsed.Add(token);
            }
        }

        return parsed.AsReadOnly();
    }

    internal static async Task<int> ExecuteSafelyAsync(
        Func<CompositionRoot> createRoot,
        Func<CompositionRoot, CancellationToken, Task<int>> handler,
        TextWriter fallbackErrorWriter,
        CancellationToken ct)
    {
        CompositionRoot? root = null;
        try
        {
            root = createRoot();
            return await handler(root, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (ElevationRequiredException ex)
        {
            WriteError(root, fallbackErrorWriter, ex.Message);
            return ExitCodes.ElevationRequired;
        }
        catch (OfflineAccessDeniedException ex)
        {
            WriteError(root, fallbackErrorWriter, ex.Message);
            return ExitCodes.ElevationRequired;
        }
        catch (Exception ex) when (
            ex is CapsuleArchiveSecurityException
                or GitDirExportSecurityException
                or SandboxSecretPolicyException
                or System.Security.Cryptography.CryptographicException
                or DirectoryNotFoundException
                or InvalidDataException
                or YamlException
                or JsonException
                or XmlException
                or KeyNotFoundException
                or FormatException
                or ArgumentException
                or NotSupportedException
                or PathTooLongException)
        {
            WriteError(root, fallbackErrorWriter, ex.Message);
            return ExitCodes.ValidationFailed;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or SqliteException)
        {
            WriteError(root, fallbackErrorWriter, ex.Message);
            return ExitCodes.Error;
        }
        catch (Exception ex)
        {
            WriteError(root, fallbackErrorWriter, $"Unexpected error: {ex.Message}");
            return ExitCodes.Error;
        }
    }

    private static void WriteError(CompositionRoot? root, TextWriter fallbackWriter, string message)
    {
        if (root is not null)
        {
            Rendering.ConsoleRenderers.RenderError(root.ErrorConsole, message);
        }
        else
        {
            fallbackWriter.WriteLine($"Error: {message}");
        }
    }

    private static IAnsiConsole CreateAnsiConsole(TextWriter writer, bool isStdOut)
    {
        var isLiveConsole = isStdOut
            ? ReferenceEquals(writer, System.Console.Out)
            : ReferenceEquals(writer, System.Console.Error);

        var console = AnsiConsole.Create(new AnsiConsoleSettings
        {
            Ansi = isLiveConsole ? AnsiSupport.Detect : AnsiSupport.No,
            ColorSystem = isLiveConsole ? ColorSystemSupport.Detect : ColorSystemSupport.NoColors,
            Interactive = InteractionSupport.No,
            Out = new AnsiConsoleOutput(writer)
        });

        var isRedirected = isStdOut ? System.Console.IsOutputRedirected : System.Console.IsErrorRedirected;
        if (!isLiveConsole || isRedirected)
        {
            console.Profile.Width = Math.Max(console.Profile.Width, 200);
        }

        return console;
    }
}

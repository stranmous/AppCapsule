using System.Diagnostics;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Learn;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Windows.Learn;

/// <summary>
/// Options for <see cref="WindowsLearnService.LearnAsync"/>.
/// </summary>
public sealed record WindowsLearnRequest
{
    public required string AppOrExecutable { get; init; }
    public string? DisplayName { get; init; }
    public string? CompanyName { get; init; }
    public AdapterCategory Category { get; init; } = AdapterCategory.Utility;
    public LearnRecordingMode Mode { get; init; } = LearnRecordingMode.StandardFileSystemWatcher;
    public bool LaunchExecutable { get; init; }
    public TimeSpan? Duration { get; init; }
    public IReadOnlyList<string>? WatchDirectories { get; init; }
    public string RegistryRootSubKey { get; init; } = "Software";
    public string? OutputPath { get; init; }
    public Action<LearnRecordedEvent>? OnEvent { get; init; }
}

/// <summary>
/// Completed Windows <c>capsule learn</c> result containing the synthesized draft manifest,
/// written YAML path, and raw recorded events.
/// </summary>
public sealed record WindowsLearnOutcome(
    LearnDraftResult Draft,
    string OutputPath,
    IReadOnlyList<LearnRecordedEvent> RecordedEvents);

/// <summary>
/// Coordinates Windows Learn App recording (<see cref="StandardLearnRecorder"/> / <see cref="KernelEtwLearnRecorder"/>),
/// <see cref="LearnAdapterSynthesizer"/>, and custom adapter YAML persistence.
/// </summary>
public sealed class WindowsLearnService
{
    private const long MaxSecretScanFileBytes = 1024 * 1024;

    private readonly ICaptureSource _source;
    private readonly VaultPaths _vaultPaths;
    private readonly ILearnSessionRecorder _standardRecorder;
    private readonly ILearnSessionRecorder _etwRecorder;
    private readonly LearnAdapterSynthesizer _synthesizer;

    public WindowsLearnService(
        ICaptureSource source,
        VaultPaths vaultPaths,
        ILearnSessionRecorder? standardRecorder = null,
        ILearnSessionRecorder? etwRecorder = null,
        LearnAdapterSynthesizer? synthesizer = null)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _vaultPaths = vaultPaths ?? throw new ArgumentNullException(nameof(vaultPaths));
        _standardRecorder = standardRecorder ?? new StandardLearnRecorder();
        _etwRecorder = etwRecorder ?? new KernelEtwLearnRecorder();
        _synthesizer = synthesizer ?? new LearnAdapterSynthesizer();
    }

    public async Task<WindowsLearnOutcome> LearnAsync(WindowsLearnRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.AppOrExecutable);

        var (appName, executablePath, companyName) = ResolveTargetMetadata(
            request.AppOrExecutable,
            request.DisplayName,
            request.CompanyName);

        var recorder = request.Mode == LearnRecordingMode.ElevatedKernelEtw
            ? _etwRecorder
            : _standardRecorder;

        var events = await recorder.RecordAsync(
            new LearnRecorderOptions
            {
                AppName = appName,
                ExecutablePath = executablePath,
                CompanyName = companyName,
                Mode = request.Mode,
                WatchDirectories = request.WatchDirectories,
                RegistryRootSubKey = request.RegistryRootSubKey,
                LaunchExecutable = request.LaunchExecutable,
                Duration = request.Duration,
                OnEvent = request.OnEvent
            },
            ct).ConfigureAwait(false);

        var tokenization = BuildTokenizationContext(_source);
        var draft = _synthesizer.Synthesize(new LearnSessionRequest
        {
            AppName = appName,
            ExecutablePath = executablePath,
            CompanyName = companyName,
            Category = request.Category,
            Mode = request.Mode,
            Tokenization = tokenization,
            Events = events,
            FileContentProvider = ReadFileBytesSafely
        });

        var outputPath = ResolveOutputPath(request.OutputPath, draft.Manifest.Id);
        var parentDir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        // Recording cancellation signals stop-of-capture rather than aborting synthesis/output persistence.
        await File.WriteAllTextAsync(outputPath, draft.YamlText, CancellationToken.None).ConfigureAwait(false);
        return new WindowsLearnOutcome(draft, outputPath, events);
    }

    private static (string AppName, string? ExecutablePath, string? CompanyName) ResolveTargetMetadata(
        string appOrExecutable,
        string? explicitDisplayName,
        string? explicitCompany)
    {
        var trimmed = appOrExecutable.Trim();
        var looksLikeExe = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            || trimmed.Contains('\\', StringComparison.Ordinal)
            || trimmed.Contains('/', StringComparison.Ordinal);

        string? executablePath = looksLikeExe ? trimmed : null;
        string? companyName = string.IsNullOrWhiteSpace(explicitCompany) ? null : explicitCompany.Trim();
        string? productName = null;

        if (executablePath is not null && File.Exists(executablePath))
        {
            executablePath = Path.GetFullPath(executablePath);
            try
            {
                var versionInfo = FileVersionInfo.GetVersionInfo(executablePath);
                if (string.IsNullOrWhiteSpace(companyName) && !string.IsNullOrWhiteSpace(versionInfo.CompanyName))
                {
                    companyName = versionInfo.CompanyName.Trim();
                }

                if (!string.IsNullOrWhiteSpace(versionInfo.ProductName))
                {
                    productName = versionInfo.ProductName.Trim();
                }
            }
            catch
            {
                // Ignore unreadable PE version metadata.
            }
        }

        var appName = !string.IsNullOrWhiteSpace(explicitDisplayName)
            ? explicitDisplayName.Trim()
            : !string.IsNullOrWhiteSpace(productName)
                ? productName
                : looksLikeExe
                    ? Path.GetFileNameWithoutExtension(trimmed.Replace('\\', '/'))
                    : trimmed;

        return (appName, executablePath, companyName);
    }

    private string ResolveOutputPath(string? explicitOutPath, string adapterId)
    {
        if (!string.IsNullOrWhiteSpace(explicitOutPath))
        {
            return Path.GetFullPath(explicitOutPath.Trim());
        }

        return Path.Combine(_vaultPaths.CustomAdaptersDir, $"{adapterId}.yaml");
    }

    private static TokenizationContext BuildTokenizationContext(ICaptureSource source)
    {
        var folders = new Dictionary<KnownFolderToken, string>();
        foreach (KnownFolderToken token in Enum.GetValues<KnownFolderToken>())
        {
            var resolved = source.ResolveKnownFolder(token);
            if (!string.IsNullOrWhiteSpace(resolved))
            {
                folders[token] = resolved;
            }
        }

        return new TokenizationContext(folders, source.GetFixedVolumes());
    }

    private static byte[]? ReadFileBytesSafely(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                return null;
            }

            var info = new FileInfo(path);
            if (info.Length == 0 || info.Length > MaxSecretScanFileBytes)
            {
                return null;
            }

            return File.ReadAllBytes(path);
        }
        catch
        {
            return null;
        }
    }
}

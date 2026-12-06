namespace AppCapsule.Core.Sandbox;

/// <summary>
/// Options controlling a Windows Sandbox (<c>.wsb</c>) verification run (Spec §8.8).
/// </summary>
public sealed record SandboxRunOptions
{
    public const int DefaultOfflineTimeoutSeconds = 180;
    public const int DefaultWingetTimeoutSeconds = 600;

    /// <summary>
    /// Snapshot ID or path to a <c>.capsule</c> archive to verify inside Windows Sandbox.
    /// </summary>
    public required string SnapshotOrCapsulePath { get; init; }

    /// <summary>
    /// When <c>true</c>, enables sandbox networking and runs <c>winget configure</c> before restore
    /// (extended default timeout: <c>600 s</c>). When <c>false</c>, runs offline (<c>180 s</c>).
    /// </summary>
    public bool InstallWinget { get; init; }

    /// <summary>
    /// Optional explicit timeout in seconds. Defaults to <c>180</c> offline or <c>600</c> when
    /// <see cref="InstallWinget"/> is <c>true</c>.
    /// </summary>
    public int? TimeoutSeconds { get; init; }

    /// <summary>
    /// Effective timeout in seconds derived from <see cref="TimeoutSeconds"/> and <see cref="InstallWinget"/>.
    /// </summary>
    public int EffectiveTimeoutSeconds =>
        TimeoutSeconds ?? (InstallWinget ? DefaultWingetTimeoutSeconds : DefaultOfflineTimeoutSeconds);

    /// <summary>
    /// Effective timeout as a <see cref="TimeSpan"/>.
    /// </summary>
    public TimeSpan EffectiveTimeout => TimeSpan.FromSeconds(EffectiveTimeoutSeconds);

    /// <summary>
    /// Explicit opt-in required before mounting a capsule/keyfile containing private keys into Windows Sandbox.
    /// </summary>
    public bool AllowSandboxSecrets { get; init; }

    /// <summary>
    /// Optional <c>--map-volume K=V</c> overrides forwarded to <c>capsule.exe restore</c> inside the sandbox.
    /// </summary>
    public IReadOnlyDictionary<string, string> VolumeMappings { get; init; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Optional host path to an encryption keyfile (or ephemeral test keyfile) for decrypting an encrypted <c>.capsule</c>.
    /// </summary>
    public string? KeyFilePath { get; init; }

    /// <summary>
    /// When <c>true</c>, indicates a <c>winget/config.winget</c> manifest is staged in <c>ro-input</c>
    /// for <see cref="InstallWinget"/> mode.
    /// </summary>
    public bool IncludeWingetConfig { get; init; }

    public void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(SnapshotOrCapsulePath);

        if (EffectiveTimeoutSeconds <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(TimeoutSeconds),
                EffectiveTimeoutSeconds,
                "Sandbox timeout must be greater than zero seconds.");
        }
    }
}

/// <summary>
/// Deterministic host workspace layout staged for a Windows Sandbox verification run (Spec §8.8).
/// </summary>
public sealed record SandboxWorkspaceLayout
{
    public const string SandboxDesktopRoot = @"C:\Users\WDAGUtilityAccount\Desktop";
    public const string SandboxRoInputPath = @"C:\Users\WDAGUtilityAccount\Desktop\ro-input";
    public const string SandboxRwOutputPath = @"C:\Users\WDAGUtilityAccount\Desktop\rw-output";

    public const string WsbFileName = "verify.wsb";
    public const string VerifyScriptFileName = "verify.ps1";
    public const string ReportJsonFileName = "sandbox-report.json";
    public const string LogFileName = "verify.log";

    public required string RootDir { get; init; }
    public required string RoInputDir { get; init; }
    public required string RwOutputDir { get; init; }
    public required string WsbFilePath { get; init; }
    public required string VerifyScriptPath { get; init; }
    public required string ReportJsonPath { get; init; }
    public required string LogFilePath { get; init; }

    /// <summary>
    /// Builds the standard Spec §8.8 workspace layout rooted under <paramref name="rootDir"/>.
    /// </summary>
    public static SandboxWorkspaceLayout CreateUnder(string rootDir)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootDir);

        var roInput = Path.Combine(rootDir, "ro-input");
        var rwOutput = Path.Combine(rootDir, "rw-output");

        return new SandboxWorkspaceLayout
        {
            RootDir = rootDir,
            RoInputDir = roInput,
            RwOutputDir = rwOutput,
            WsbFilePath = Path.Combine(rootDir, WsbFileName),
            VerifyScriptPath = Path.Combine(roInput, VerifyScriptFileName),
            ReportJsonPath = Path.Combine(rwOutput, ReportJsonFileName),
            LogFilePath = Path.Combine(rwOutput, LogFileName)
        };
    }
}

/// <summary>
/// Individual semantic, parse, secret-hygiene, or undo assertion failure emitted inside Windows Sandbox.
/// </summary>
public sealed record SandboxVerificationFailure
{
    public required string AdapterId { get; init; }
    public required string Target { get; init; }
    public required string Reason { get; init; }
}

/// <summary>
/// Structured verification verdict persisted to <c>rw-output\sandbox-report.json</c> (Spec §8.8).
/// </summary>
public sealed record SandboxReport
{
    public bool Passed { get; init; }
    public IReadOnlyList<string> AdaptersVerified { get; init; } = [];
    public IReadOnlyList<string> AdaptersSkippedMsix { get; init; } = [];
    public IReadOnlyList<SandboxVerificationFailure> Failures { get; init; } = [];
    public bool UndoVerified { get; init; }
    public long DurationMs { get; init; }
    public int ExitCode { get; init; }
    public string LogExcerpt { get; init; } = string.Empty;
}

/// <summary>
/// Process-level outcome returned by <see cref="ISandboxProcessRunner.RunAsync"/>.
/// </summary>
public sealed record SandboxProcessResult
{
    public int ExitCode { get; init; }
    public bool TimedOut { get; init; }
    public TimeSpan Elapsed { get; init; }
    public string? StdOut { get; init; }
    public string? StdErr { get; init; }
}

/// <summary>
/// Platform-agnostic process runner seam so <c>AppCapsule.Windows</c> (<c>M3-02B</c>) can launch
/// <c>WindowsSandbox.exe</c> and await <c>sandbox-report.json</c> without coupling <c>AppCapsule.Core</c> to Win32.
/// </summary>
public interface ISandboxProcessRunner
{
    Task<SandboxProcessResult> RunAsync(
        SandboxWorkspaceLayout layout,
        TimeSpan timeout,
        CancellationToken ct = default);
}

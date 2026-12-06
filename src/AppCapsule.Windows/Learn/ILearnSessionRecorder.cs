using AppCapsule.Core.Learn;

namespace AppCapsule.Windows.Learn;

/// <summary>
/// Options controlling a Windows <c>capsule learn</c> recording session.
/// </summary>
public sealed record LearnRecorderOptions
{
    public required string AppName { get; init; }
    public string? ExecutablePath { get; init; }
    public string? CompanyName { get; init; }
    public LearnRecordingMode Mode { get; init; } = LearnRecordingMode.StandardFileSystemWatcher;
    public IReadOnlyList<string>? WatchDirectories { get; init; }
    public string RegistryRootSubKey { get; init; } = "Software";
    public bool LaunchExecutable { get; init; }
    public TimeSpan? Duration { get; init; }
    public Action<LearnRecordedEvent>? OnEvent { get; init; }
}

/// <summary>
/// Records live Windows filesystem and registry mutations during a <c>capsule learn</c> session.
/// </summary>
public interface ILearnSessionRecorder
{
    Task<IReadOnlyList<LearnRecordedEvent>> RecordAsync(LearnRecorderOptions options, CancellationToken ct);
}

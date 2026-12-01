using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Sources;

/// <summary>
/// Origin mode of an <see cref="ICaptureSource"/> implementation.
/// </summary>
public enum SourceKind
{
    Live,
    OfflineDrive
}

/// <summary>
/// Windows Registry hive root supported by declarative adapters.
/// </summary>
public enum RegistryRoot
{
    Hkcu,
    Hklm
}

/// <summary>
/// Typed Windows Registry value representation stored in captured snapshots.
/// </summary>
public enum RegistryValueKind
{
    String,
    ExpandString,
    DWord,
    QWord,
    MultiString,
    Binary
}

/// <summary>
/// Individual registry value entry within a subkey.
/// </summary>
public sealed record RegistryValueEntry(string Name, RegistryValueKind Kind, string ValueData);

/// <summary>
/// Captured registry subtree mapping relative subkey paths to their ordered value entries.
/// </summary>
public sealed record RegistryTreeSnapshot(
    string RootPath,
    IReadOnlyDictionary<string, IReadOnlyList<RegistryValueEntry>> Keys);

/// <summary>
/// Detected installation channel metadata for an application manifest.
/// </summary>
public sealed record InstalledChannelInfo(
    string ChannelName,
    string RootPath,
    string? DetectedVersion,
    string? MsixPackageFamily = null);

/// <summary>
/// Result of executing an external CLI inventory command on a capture or restore source.
/// </summary>
public sealed record CliExecutionResult(
    int ExitCode,
    string StdOut,
    string StdErr,
    bool SkippedOffline);

/// <summary>
/// Platform-agnostic abstraction over a live Windows host or an offline dead-drive rescue tree.
/// </summary>
public interface ICaptureSource
{
    SourceKind SourceKind { get; }

    MachineRecord GetMachineMetadata();

    IReadOnlyList<string> DiscoverUsers();

    string? ResolveKnownFolder(KnownFolderToken token, string? channel = null);

    IReadOnlyList<KnownVolumeInfo> GetFixedVolumes();

    bool FileExists(string path);

    Stream OpenRead(string path);

    IEnumerable<string> EnumerateFiles(string root, string includeGlob);

    RegistryTreeSnapshot? ReadRegistrySubtree(
        RegistryRoot root,
        string subKeyPath,
        string? msixPackageFamily = null);

    byte[] ReadSqliteDatabaseBytes(string dbPath);

    Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct);

    IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest);
}

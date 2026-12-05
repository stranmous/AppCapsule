using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Vault;
using Microsoft.Extensions.FileSystemGlobbing;
using Microsoft.Extensions.FileSystemGlobbing.Abstractions;

namespace AppCapsule.Core.Sources;

/// <summary>
/// Exception raised when reading a foreign-SID file or directory on an offline dead drive fails with
/// access denied, instructing the caller/CLI to re-run elevated with <c>SeBackupPrivilege</c>
/// (<c>FILE_FLAG_BACKUP_SEMANTICS</c>) without mutating NTFS ownership on the dead drive (Spec §8.1).
/// </summary>
public sealed class OfflineAccessDeniedException : UnauthorizedAccessException
{
    public OfflineAccessDeniedException(string blockedPath, Exception? innerException = null)
        : base(
            $"Access denied reading offline path '{blockedPath}'. Re-run elevated so AppCapsule can enable SeBackupPrivilege (FILE_FLAG_BACKUP_SEMANTICS) to read foreign-SID files read-only without modifying the source drive.",
            innerException)
    {
        BlockedPath = blockedPath;
    }

    public string BlockedPath { get; }
}

/// <summary>
/// Platform-agnostic read-only file accessor for <see cref="OfflineDriveSource"/>.
/// <c>M2-04</c> (<c>AppCapsule.Windows</c>) plugs in a <c>SeBackupPrivilege</c> implementation
/// without breaking <c>AppCapsule.Core</c>'s NativeAOT boundary.
/// </summary>
public interface IOfflineFileSystem
{
    bool FileExists(string path);

    bool DirectoryExists(string path);

    Stream OpenRead(string path);

    IEnumerable<string> EnumerateFiles(string directoryPath);

    IEnumerable<string> EnumerateDirectories(string directoryPath);
}

/// <summary>
/// Default pure-managed read-only <see cref="IOfflineFileSystem"/> backed by <see cref="System.IO"/>,
/// surfacing <see cref="UnauthorizedAccessException"/> as <see cref="OfflineAccessDeniedException"/>.
/// </summary>
public sealed class StandardOfflineFileSystem : IOfflineFileSystem
{
    public static StandardOfflineFileSystem Instance { get; } = new();

    public bool FileExists(string path) => File.Exists(path);

    public bool DirectoryExists(string path) => Directory.Exists(path);

    public Stream OpenRead(string path)
    {
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new OfflineAccessDeniedException(path, ex);
        }
    }

    public IEnumerable<string> EnumerateFiles(string directoryPath)
    {
        try
        {
            return Directory.EnumerateFiles(directoryPath).ToList();
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new OfflineAccessDeniedException(directoryPath, ex);
        }
    }

    public IEnumerable<string> EnumerateDirectories(string directoryPath)
    {
        try
        {
            return Directory.EnumerateDirectories(directoryPath).ToList();
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new OfflineAccessDeniedException(directoryPath, ex);
        }
    }
}

/// <summary>
/// Platform-agnostic offline REGF registry hive reader abstraction.
/// <c>M2-04</c> (<c>AppCapsule.Windows</c>) implements this using Eric Zimmerman's <c>Registry</c>
/// library with in-memory <c>.LOG1</c>/<c>.LOG2</c> transaction log replay (Spec §8.1).
/// </summary>
public interface IOfflineRegistryHiveReader
{
    /// <summary>
    /// Reads a registry subtree from an offline hive file and any discovered sidecar transaction logs
    /// (<c>.LOG1</c>, <c>.LOG2</c>) strictly read-only without mutating the source drive.
    /// </summary>
    RegistryTreeSnapshot? ReadSubtree(
        string hiveFilePath,
        IReadOnlyList<string> transactionLogPaths,
        string registryRootName,
        string subKeyPath);
}

/// <summary>
/// No-op <see cref="IOfflineRegistryHiveReader"/> used when no REGF parser implementation is supplied.
/// </summary>
public sealed class NullOfflineRegistryHiveReader : IOfflineRegistryHiveReader
{
    public static NullOfflineRegistryHiveReader Instance { get; } = new();

    public RegistryTreeSnapshot? ReadSubtree(
        string hiveFilePath,
        IReadOnlyList<string> transactionLogPaths,
        string registryRootName,
        string subKeyPath) => null;
}

/// <summary>
/// Configuration for creating an <see cref="OfflineDriveSource"/> targeting an unbootable Windows drive
/// or extracted user profile tree (Wedge B, Spec §8.1 &amp; §8.2).
/// </summary>
public sealed record OfflineDriveOptions
{
    /// <summary>
    /// Mounted offline Windows root (e.g. <c>D:\</c>) or direct user profile root (e.g. <c>D:\Users\OldUser</c>).
    /// </summary>
    public required string SourceRoot { get; init; }

    /// <summary>
    /// Target username under <c>Users\</c>. Optional when <see cref="SourceRoot"/> points directly to a user profile
    /// or when exactly one non-system user directory exists.
    /// </summary>
    public string? TargetUser { get; init; }

    /// <summary>
    /// Original system drive letter of the dead Windows installation (default <c>C:</c>; <c>--original-system-drive</c>).
    /// </summary>
    public string OriginalSystemDrive { get; init; } = "C:";

    public string? HostnameOverride { get; init; }

    public string? WindowsVersionOverride { get; init; }

    public IOfflineFileSystem? FileSystem { get; init; }

    public IOfflineRegistryHiveReader? RegistryHiveReader { get; init; }
}

/// <summary>
/// Result of offline path tokenization including any discovered <c>{{FOREIGN_VOLUME:&lt;Letter&gt;}}</c> letters.
/// </summary>
public sealed record OfflineTokenizationResult(
    string TokenizedContent,
    IReadOnlyList<string> ForeignVolumeTokens);

/// <summary>
/// Read-only Wedge B <see cref="ICaptureSource"/> implementation for offline dead-SSD Windows rescue.
/// Never mutates the source drive, never calls host <see cref="DriveInfo"/>, replays offline REGF hives
/// through <see cref="IOfflineRegistryHiveReader"/>, and tokenizes non-system drive letters as
/// <c>{{FOREIGN_VOLUME:&lt;Letter&gt;}}</c> (Spec §8.1 &amp; §8.2).
/// </summary>
public sealed partial class OfflineDriveSource : ICaptureSource
{
    private static readonly HashSet<string> ExcludedUserDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "Public",
        "Default",
        "Default User",
        "All Users",
        "defaultuser0"
    };

    private readonly string _driveRoot;
    private readonly string _userProfileRoot;
    private readonly string _selectedUser;
    private readonly char _originalSystemDriveLetter;
    private readonly string? _hostnameOverride;
    private readonly string? _windowsVersionOverride;
    private readonly IOfflineFileSystem _fileSystem;
    private readonly IOfflineRegistryHiveReader _registryHiveReader;
    private readonly PathTokenizer _pathTokenizer = new();

    public OfflineDriveSource(OfflineDriveOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.SourceRoot);

        if (!PathTokenConventions.TryExtractDriveLetter(options.OriginalSystemDrive, out _originalSystemDriveLetter))
        {
            throw new ArgumentException(
                $"OriginalSystemDrive '{options.OriginalSystemDrive}' must be a valid single drive letter (e.g. 'C:').",
                nameof(options));
        }

        _fileSystem = options.FileSystem ?? StandardOfflineFileSystem.Instance;
        _registryHiveReader = options.RegistryHiveReader ?? NullOfflineRegistryHiveReader.Instance;
        _hostnameOverride = options.HostnameOverride;
        _windowsVersionOverride = options.WindowsVersionOverride;

        var fullSource = NormalizeSourceRoot(options.SourceRoot);
        if (!_fileSystem.DirectoryExists(fullSource))
        {
            throw new DirectoryNotFoundException($"Offline rescue source root '{fullSource}' does not exist.");
        }

        (_driveRoot, _selectedUser, _userProfileRoot) = ResolveRootsAndUser(fullSource, options.TargetUser, _fileSystem);
    }

    public static string NormalizeSourceRoot(string sourceRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceRoot);
        var full = Path.GetFullPath(sourceRoot);
        var trimmed = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (trimmed.Length == 0)
        {
            return Path.DirectorySeparatorChar.ToString();
        }

        if (trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return trimmed + Path.DirectorySeparatorChar;
        }

        return trimmed;
    }

    public SourceKind SourceKind => SourceKind.OfflineDrive;

    public string DriveRoot => _driveRoot;

    public string SelectedUser => _selectedUser;

    public char OriginalSystemDriveLetter => _originalSystemDriveLetter;

    public string OriginalSystemDrive => PathTokenConventions.FormatDriveColon(_originalSystemDriveLetter);

    [GeneratedRegex(
        @"(?<![A-Za-z0-9_])(?<letter>[A-Za-z]):(?=(?:\\\\|\\|/))",
        RegexOptions.CultureInvariant)]
    private static partial Regex ForeignDrivePrefixRegex();

    public MachineRecord GetMachineMetadata()
    {
        var hostname = _hostnameOverride;
        if (string.IsNullOrWhiteSpace(hostname))
        {
            var computerNameTree = ReadRegistrySubtree(
                RegistryRoot.Hklm,
                @"SYSTEM\ControlSet001\Control\ComputerName\ComputerName");
            hostname = TryGetRegistryValue(computerNameTree, "ComputerName") ?? "OFFLINE-DRIVE";
        }

        var windowsVersion = _windowsVersionOverride;
        if (string.IsNullOrWhiteSpace(windowsVersion))
        {
            var ntVersionTree = ReadRegistrySubtree(
                RegistryRoot.Hklm,
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            var build = TryGetRegistryValue(ntVersionTree, "CurrentBuild")
                ?? TryGetRegistryValue(ntVersionTree, "CurrentBuildNumber");
            var ubr = TryGetRegistryValue(ntVersionTree, "UBR");
            windowsVersion = !string.IsNullOrWhiteSpace(build)
                ? (!string.IsNullOrWhiteSpace(ubr) ? $"10.0.{build}.{ubr}" : $"10.0.{build}")
                : "offline";
        }

        var identityInput = $"offline:{_driveRoot.ToLowerInvariant()}:{_selectedUser.ToLowerInvariant()}";
        var machineId = $"offline-{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(identityInput)))[..16]}";

        return new MachineRecord
        {
            MachineId = machineId,
            Hostname = hostname,
            WindowsVersion = windowsVersion,
            Username = _selectedUser,
            IsOfflineSource = true,
            FirstSeenUtc = DateTimeOffset.UtcNow
        };
    }

    public IReadOnlyList<string> DiscoverUsers()
    {
        var usersDir = Path.Combine(_driveRoot, "Users");
        if (!_fileSystem.DirectoryExists(usersDir))
        {
            return [_selectedUser];
        }

        var users = new List<string>();
        foreach (var dir in _fileSystem.EnumerateDirectories(usersDir))
        {
            var name = Path.GetFileName(dir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (string.IsNullOrWhiteSpace(name) || ExcludedUserDirectories.Contains(name))
            {
                continue;
            }

            users.Add(name);
        }

        users.Sort(StringComparer.OrdinalIgnoreCase);
        return users.AsReadOnly();
    }

    public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) => token switch
    {
        KnownFolderToken.UserProfile => _userProfileRoot,
        KnownFolderToken.AppData => Path.Combine(_userProfileRoot, "AppData", "Roaming"),
        KnownFolderToken.LocalAppData => Path.Combine(_userProfileRoot, "AppData", "Local"),
        KnownFolderToken.ProgramData => Path.Combine(_driveRoot, "ProgramData"),
        KnownFolderToken.ProgramFiles => Path.Combine(_driveRoot, "Program Files"),
        KnownFolderToken.ProgramFilesX86 => Path.Combine(_driveRoot, "Program Files (x86)"),
        KnownFolderToken.Windows => Path.Combine(_driveRoot, "Windows"),
        _ => null
    };

    /// <summary>
    /// Always returns an empty list — offline rescue must never query host <see cref="DriveInfo"/> (Spec §8.2).
    /// </summary>
    public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes() => [];

    public bool FileExists(string path) => _fileSystem.FileExists(NormalizeLocalPath(path));

    public Stream OpenRead(string path) => _fileSystem.OpenRead(NormalizeLocalPath(path));

    public IEnumerable<string> EnumerateFiles(string root, string includeGlob)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentException.ThrowIfNullOrWhiteSpace(includeGlob);

        var normalizedRoot = NormalizeLocalPath(root);
        if (!_fileSystem.DirectoryExists(normalizedRoot))
        {
            return [];
        }

        var allRelative = new List<string>();
        CollectRelativeFilesRecursive(normalizedRoot, normalizedRoot, allRelative);

        var matcher = new Matcher(StringComparison.OrdinalIgnoreCase);
        matcher.AddInclude(includeGlob.Replace('\\', '/'));

        var matchResult = matcher.Match(allRelative);
        return matchResult.Files
            .Select(f => Path.Combine(normalizedRoot, f.Path.Replace('/', Path.DirectorySeparatorChar)))
            .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public RegistryTreeSnapshot? ReadRegistrySubtree(
        RegistryRoot root,
        string subKeyPath,
        string? msixPackageFamily = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKeyPath);

        var normalizedSubKey = subKeyPath.Replace('/', '\\').Trim('\\');
        string hiveFilePath;
        string registryRootName;
        string targetSubKey;

        if (!string.IsNullOrWhiteSpace(msixPackageFamily))
        {
            var localAppData = ResolveKnownFolder(KnownFolderToken.LocalAppData)!;
            var packageRoot = Path.Combine(localAppData, "Packages", msixPackageFamily);
            var heliumHive = Path.Combine(packageRoot, "SystemAppData", "Helium", "User.dat");
            var legacyHive = Path.Combine(packageRoot, "Settings", "settings.dat");
            var registryDat = Path.Combine(packageRoot, "Registry.dat");

            hiveFilePath = _fileSystem.FileExists(heliumHive)
                ? heliumHive
                : (_fileSystem.FileExists(registryDat) ? registryDat : legacyHive);
            registryRootName = $"MSIX\\{msixPackageFamily}";
            targetSubKey = normalizedSubKey;
        }
        else if (root == RegistryRoot.Hkcu)
        {
            if (normalizedSubKey.Equals(@"Software\Classes", StringComparison.OrdinalIgnoreCase) ||
                normalizedSubKey.StartsWith(@"Software\Classes\", StringComparison.OrdinalIgnoreCase))
            {
                var localAppData = ResolveKnownFolder(KnownFolderToken.LocalAppData)!;
                hiveFilePath = Path.Combine(localAppData, "Microsoft", "Windows", "UsrClass.dat");
                registryRootName = "HKEY_CURRENT_USER";
                targetSubKey = normalizedSubKey.Length > @"Software\Classes".Length
                    ? normalizedSubKey[@"Software\Classes\".Length..]
                    : string.Empty;
            }
            else
            {
                hiveFilePath = Path.Combine(_userProfileRoot, "NTUSER.DAT");
                registryRootName = "HKEY_CURRENT_USER";
                targetSubKey = normalizedSubKey;
            }
        }
        else
        {
            var windowsDir = ResolveKnownFolder(KnownFolderToken.Windows)!;
            var configDir = Path.Combine(windowsDir, "System32", "config");
            var firstSlash = normalizedSubKey.IndexOf('\\');
            var hiveName = firstSlash >= 0 ? normalizedSubKey[..firstSlash] : normalizedSubKey;
            targetSubKey = firstSlash >= 0 ? normalizedSubKey[(firstSlash + 1)..] : string.Empty;
            registryRootName = "HKEY_LOCAL_MACHINE";

            hiveFilePath = hiveName.ToUpperInvariant() switch
            {
                "SOFTWARE" => Path.Combine(configDir, "SOFTWARE"),
                "SYSTEM" => Path.Combine(configDir, "SYSTEM"),
                "SAM" => Path.Combine(configDir, "SAM"),
                "SECURITY" => Path.Combine(configDir, "SECURITY"),
                _ => Path.Combine(configDir, hiveName.ToUpperInvariant())
            };
        }

        if (!_fileSystem.FileExists(hiveFilePath))
        {
            return null;
        }

        var logPaths = DiscoverTransactionLogs(hiveFilePath);
        return _registryHiveReader.ReadSubtree(hiveFilePath, logPaths, registryRootName, targetSubKey);
    }

    public byte[] ReadSqliteDatabaseBytes(string dbPath)
    {
        using var stream = OpenRead(dbPath);
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    public Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(new CliExecutionResult(
            ExitCode: 0,
            StdOut: string.Empty,
            StdErr: $"Skipped CLI probe '{executable}' in offline dead-drive rescue mode.",
            SkippedOffline: true));
    }

    public IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        var detected = new List<InstalledChannelInfo>();
        foreach (var (channelName, definition) in manifest.Channels)
        {
            var probe = definition.Detect;
            if (probe is null)
            {
                continue;
            }

            if (string.Equals(channelName, "msix", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(probe.PackageFamilyName))
            {
                var localAppData = ResolveKnownFolder(KnownFolderToken.LocalAppData)!;
                var pkgDir = Path.Combine(localAppData, "Packages", probe.PackageFamilyName);
                if (_fileSystem.DirectoryExists(pkgDir))
                {
                    var root = string.IsNullOrWhiteSpace(definition.RootOverride)
                        ? Path.Combine(pkgDir, "LocalState")
                        : ExpandOfflineEnvTokens(definition.RootOverride);
                    detected.Add(new InstalledChannelInfo(channelName, root, DetectedVersion: null, MsixPackageFamily: probe.PackageFamilyName));
                    continue;
                }
            }

            var matchedPath = probe.Paths
                .Select(ExpandOfflineEnvTokens)
                .FirstOrDefault(p => _fileSystem.DirectoryExists(p) || _fileSystem.FileExists(p));

            if (!string.IsNullOrWhiteSpace(matchedPath))
            {
                var root = string.IsNullOrWhiteSpace(definition.RootOverride)
                    ? matchedPath
                    : ExpandOfflineEnvTokens(definition.RootOverride);
                detected.Add(new InstalledChannelInfo(channelName, root, DetectedVersion: null));
                continue;
            }

            if (!string.IsNullOrWhiteSpace(probe.RegistryKey) &&
                TryParseRegistryKey(probe.RegistryKey, out var regRoot, out var subKey) &&
                ReadRegistrySubtree(regRoot, subKey) is not null)
            {
                var root = string.IsNullOrWhiteSpace(definition.RootOverride)
                    ? _userProfileRoot
                    : ExpandOfflineEnvTokens(definition.RootOverride);
                detected.Add(new InstalledChannelInfo(channelName, root, DetectedVersion: null));
            }
        }

        return detected.AsReadOnly();
    }

    /// <summary>
    /// Builds a <see cref="TokenizationContext"/> representing the dead OS's original system drive
    /// (<c>--original-system-drive</c>, default <c>C:</c>) with zero host volumes.
    /// </summary>
    public TokenizationContext BuildOriginalOsTokenizationContext()
    {
        var sys = OriginalSystemDrive;
        var userRoot = $@"{sys}\Users\{_selectedUser}";
        var knownFolders = new Dictionary<KnownFolderToken, string>
        {
            [KnownFolderToken.AppData] = $@"{userRoot}\AppData\Roaming",
            [KnownFolderToken.LocalAppData] = $@"{userRoot}\AppData\Local",
            [KnownFolderToken.UserProfile] = userRoot,
            [KnownFolderToken.ProgramData] = $@"{sys}\ProgramData",
            [KnownFolderToken.ProgramFiles] = $@"{sys}\Program Files",
            [KnownFolderToken.ProgramFilesX86] = $@"{sys}\Program Files (x86)",
            [KnownFolderToken.Windows] = $@"{sys}\Windows"
        };

        return new TokenizationContext(knownFolders, []);
    }

    /// <summary>
    /// Tokenizes configuration text from the offline dead drive: replaces dead-OS system-drive paths
    /// with canonical <c>{{KNOWN_FOLDER}}</c> tokens and any other drive letters with
    /// <c>{{FOREIGN_VOLUME:&lt;Letter&gt;}}</c> (Spec §8.2).
    /// </summary>
    public OfflineTokenizationResult TokenizeOfflineText(string content)
    {
        ArgumentNullException.ThrowIfNull(content);

        if (content.Length == 0)
        {
            return new OfflineTokenizationResult(content, []);
        }

        // Pass 1: Replace dead-OS original system drive well-known paths (longest-prefix-first).
        var pass1 = _pathTokenizer.TokenizeText(content, BuildOriginalOsTokenizationContext()).TokenizedContent;

        // Pass 2: Replace any remaining non-system drive letter prefixes with {{FOREIGN_VOLUME:<Letter>}}.
        var foreignTokens = new SortedSet<string>(StringComparer.Ordinal);
        var pass2 = ForeignDrivePrefixRegex().Replace(pass1, match =>
        {
            var letter = char.ToUpperInvariant(match.Groups["letter"].Value[0]);
            if (letter == _originalSystemDriveLetter)
            {
                return match.Value;
            }

            var token = $"{PathTokenConventions.ForeignVolumeTokenPrefix}{letter}}}}}";
            foreignTokens.Add(token);
            return token;
        });

        return new OfflineTokenizationResult(pass2, foreignTokens.ToList().AsReadOnly());
    }

    /// <summary>
    /// Tokenizes a single path from the offline dead drive into canonical forward-slash form.
    /// </summary>
    public OfflineTokenizationResult TokenizeOfflinePath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var result = TokenizeOfflineText(path);
        var canonical = result.TokenizedContent.Replace("\\\\", "/", StringComparison.Ordinal).Replace('\\', '/');
        return result with { TokenizedContent = canonical };
    }

    /// <summary>
    /// Discovers existing sidecar transaction log files (<c>.LOG1</c>, <c>.LOG2</c>) adjacent to an offline hive.
    /// </summary>
    public IReadOnlyList<string> DiscoverTransactionLogs(string hiveFilePath)
    {
        var logs = new List<string>(2);
        var log1 = hiveFilePath + ".LOG1";
        var log2 = hiveFilePath + ".LOG2";

        if (_fileSystem.FileExists(log1))
        {
            logs.Add(log1);
        }

        if (_fileSystem.FileExists(log2))
        {
            logs.Add(log2);
        }

        return logs.AsReadOnly();
    }

    private static (string DriveRoot, string SelectedUser, string UserProfileRoot) ResolveRootsAndUser(
        string fullSource,
        string? explicitTargetUser,
        IOfflineFileSystem fileSystem)
    {
        // Case A: SourceRoot points directly to <Drive>\Users\<Username>
        var parentDir = Path.GetDirectoryName(fullSource);
        var parentName = parentDir is not null ? Path.GetFileName(parentDir) : null;
        if (string.Equals(parentName, "Users", StringComparison.OrdinalIgnoreCase))
        {
            var inferredUser = Path.GetFileName(fullSource);
            var driveRoot = Path.GetDirectoryName(parentDir!) ?? fullSource;
            var user = string.IsNullOrWhiteSpace(explicitTargetUser) ? inferredUser : explicitTargetUser.Trim();
            var profileRoot = Path.Combine(driveRoot, "Users", user);
            if (!fileSystem.DirectoryExists(profileRoot))
            {
                throw new DirectoryNotFoundException($"Offline user profile directory '{profileRoot}' does not exist.");
            }

            return (driveRoot, user, profileRoot);
        }

        // Case B: SourceRoot is a drive/Windows root containing Users/<Username>
        var usersDir = Path.Combine(fullSource, "Users");
        if (!string.IsNullOrWhiteSpace(explicitTargetUser))
        {
            var trimmedUser = explicitTargetUser.Trim();
            var profileRoot = Path.Combine(usersDir, trimmedUser);
            if (!fileSystem.DirectoryExists(profileRoot))
            {
                throw new DirectoryNotFoundException($"Offline user profile '{trimmedUser}' was not found at '{profileRoot}'.");
            }

            return (fullSource, trimmedUser, profileRoot);
        }

        if (fileSystem.DirectoryExists(usersDir))
        {
            var candidates = fileSystem.EnumerateDirectories(usersDir)
                .Select(d => Path.GetFileName(d.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)))
                .Where(n => !string.IsNullOrWhiteSpace(n) && !ExcludedUserDirectories.Contains(n))
                .OrderBy(static n => n, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (candidates.Count == 1)
            {
                var onlyUser = candidates[0];
                return (fullSource, onlyUser, Path.Combine(usersDir, onlyUser));
            }

            if (candidates.Count > 1)
            {
                throw new InvalidOperationException(
                    $"Multiple offline user profiles found under '{usersDir}': {string.Join(", ", candidates)}. Specify TargetUser (--target-user) explicitly.");
            }
        }

        throw new DirectoryNotFoundException(
            $"Could not locate a user profile under '{fullSource}'. Pass a drive root containing 'Users\\<Username>' or point directly to 'Users\\<Username>'.");
    }

    private void CollectRelativeFilesRecursive(string baseRoot, string currentDir, List<string> results)
    {
        foreach (var file in _fileSystem.EnumerateFiles(currentDir))
        {
            var rel = Path.GetRelativePath(baseRoot, file).Replace('\\', '/');
            results.Add(rel);
        }

        foreach (var subDir in _fileSystem.EnumerateDirectories(currentDir))
        {
            CollectRelativeFilesRecursive(baseRoot, subDir, results);
        }
    }

    private string ExpandOfflineEnvTokens(string rawPath)
    {
        var expanded = rawPath
            .Replace("%APPDATA%", ResolveKnownFolder(KnownFolderToken.AppData)!, StringComparison.OrdinalIgnoreCase)
            .Replace("%LOCALAPPDATA%", ResolveKnownFolder(KnownFolderToken.LocalAppData)!, StringComparison.OrdinalIgnoreCase)
            .Replace("%USERPROFILE%", ResolveKnownFolder(KnownFolderToken.UserProfile)!, StringComparison.OrdinalIgnoreCase)
            .Replace("%PROGRAMDATA%", ResolveKnownFolder(KnownFolderToken.ProgramData)!, StringComparison.OrdinalIgnoreCase)
            .Replace("%PROGRAMFILES%", ResolveKnownFolder(KnownFolderToken.ProgramFiles)!, StringComparison.OrdinalIgnoreCase)
            .Replace("%PROGRAMFILES(X86)%", ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)!, StringComparison.OrdinalIgnoreCase)
            .Replace("%WINDIR%", ResolveKnownFolder(KnownFolderToken.Windows)!, StringComparison.OrdinalIgnoreCase);

        return NormalizeLocalPath(expanded);
    }

    private static string NormalizeLocalPath(string path) =>
        Path.DirectorySeparatorChar == '/'
            ? path.Replace('\\', '/')
            : path.Replace('/', '\\');

    private static bool TryParseRegistryKey(string rawKey, out RegistryRoot root, out string subKey)
    {
        var normalized = rawKey.Replace('/', '\\').Trim('\\');
        if (normalized.StartsWith(@"HKCU\", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hkcu;
            subKey = normalized[@"HKCU\".Length..];
            return true;
        }

        if (normalized.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hkcu;
            subKey = normalized[@"HKEY_CURRENT_USER\".Length..];
            return true;
        }

        if (normalized.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hklm;
            subKey = normalized[@"HKLM\".Length..];
            return true;
        }

        if (normalized.StartsWith(@"HKEY_LOCAL_MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hklm;
            subKey = normalized[@"HKEY_LOCAL_MACHINE\".Length..];
            return true;
        }

        root = default;
        subKey = string.Empty;
        return false;
    }

    private static string? TryGetRegistryValue(RegistryTreeSnapshot? tree, string valueName)
    {
        if (tree is null)
        {
            return null;
        }

        foreach (var entries in tree.Keys.Values)
        {
            var match = entries.FirstOrDefault(e => string.Equals(e.Name, valueName, StringComparison.OrdinalIgnoreCase));
            if (match is not null && !string.IsNullOrWhiteSpace(match.ValueData))
            {
                return match.ValueData;
            }
        }

        return null;
    }
}

using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;
using Microsoft.Extensions.FileSystemGlobbing;
using Microsoft.Win32;
using CoreRegistryValueKind = AppCapsule.Core.Sources.RegistryValueKind;
using NativeRegistryValueKind = Microsoft.Win32.RegistryValueKind;
using Win32Registry = Microsoft.Win32.Registry;

[assembly: InternalsVisibleTo("AppCapsule.Windows.Tests")]

namespace AppCapsule.Windows;

/// <summary>
/// Live Windows 10/11 implementation of <see cref="ICaptureSource"/> supporting standard-user capture
/// as well as explicit <c>--target-user</c> profile resolution under Over-The-Shoulder UAC.
/// </summary>
public sealed class LiveWindowsSource : ICaptureSource
{
    private readonly string _effectiveUsername;
    private readonly string? _targetUserSid;
    private readonly bool _isTargetDifferentUser;
    private readonly IReadOnlyDictionary<KnownFolderToken, string> _knownFolders;
    private readonly Lazy<IReadOnlyList<InstalledChannelInfo>> _discoveredMsixPackages;
    private readonly Lazy<IReadOnlyList<UninstallEntry>> _uninstallEntries;

    public LiveWindowsSource(string? targetUsername = null)
    {
        var currentUser = Environment.UserName;
        var currentProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var currentAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var currentLocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        if (string.IsNullOrWhiteSpace(targetUsername) ||
            string.Equals(targetUsername.Trim(), currentUser, StringComparison.OrdinalIgnoreCase))
        {
            _effectiveUsername = currentUser;
            _targetUserSid = WindowsRegistryHelper.TryGetCurrentUserSid();
            _isTargetDifferentUser = false;
            _knownFolders = BuildKnownFolders(currentProfile, currentAppData, currentLocalAppData);
        }
        else
        {
            var requestedUser = targetUsername.Trim();
            var (profilePath, userSid) = ResolveTargetUserProfile(requestedUser, currentProfile);
            _effectiveUsername = requestedUser;
            _targetUserSid = userSid;
            _isTargetDifferentUser = true;
            _knownFolders = BuildKnownFolders(
                profilePath,
                Path.Combine(profilePath, "AppData", "Roaming"),
                Path.Combine(profilePath, "AppData", "Local"));
        }

        _discoveredMsixPackages = CreateMsixPackagesLazy();
        _uninstallEntries = new Lazy<IReadOnlyList<UninstallEntry>>(LoadUninstallEntries);
    }

    internal LiveWindowsSource(string targetUsername, string profilePath, string? targetUserSid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetUsername);
        ArgumentException.ThrowIfNullOrWhiteSpace(profilePath);

        _effectiveUsername = targetUsername.Trim();
        _targetUserSid = string.IsNullOrWhiteSpace(targetUserSid) ? null : targetUserSid.Trim();
        _isTargetDifferentUser = !string.Equals(_effectiveUsername, Environment.UserName, StringComparison.OrdinalIgnoreCase);
        _knownFolders = BuildKnownFolders(
            profilePath,
            Path.Combine(profilePath, "AppData", "Roaming"),
            Path.Combine(profilePath, "AppData", "Local"));

        _discoveredMsixPackages = CreateMsixPackagesLazy();
        _uninstallEntries = new Lazy<IReadOnlyList<UninstallEntry>>(LoadUninstallEntries);
    }

    private Lazy<IReadOnlyList<InstalledChannelInfo>> CreateMsixPackagesLazy() => new(() =>
    {
        var localAppData = ResolveKnownFolder(KnownFolderToken.LocalAppData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            return [];
        }

        return MsixPackageInspector.DiscoverPackages(Path.Combine(localAppData, "Packages"));
    });

    public SourceKind SourceKind => SourceKind.Live;

    public MachineRecord GetMachineMetadata()
    {
        var hostname = Environment.MachineName;
        var windowsVersion = ReadWindowsVersionString();
        var machineGuid = ReadMachineGuid() ?? hostname;
        var identitySeed = $"{machineGuid}|{_targetUserSid ?? _effectiveUsername}";
        var machineId = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(identitySeed)));

        return new MachineRecord
        {
            MachineId = machineId,
            Hostname = hostname,
            WindowsVersion = windowsVersion,
            Username = _effectiveUsername,
            IsOfflineSource = false,
            FirstSeenUtc = DateTimeOffset.UtcNow
        };
    }

    public IReadOnlyList<string> DiscoverUsers() => [_effectiveUsername];

    public string? ResolveKnownFolder(KnownFolderToken token, string? channel = null) =>
        _knownFolders.TryGetValue(token, out var path) ? path : null;

    public IReadOnlyList<KnownVolumeInfo> GetFixedVolumes()
    {
        var systemDriveLetter = TryGetSystemDriveLetter();
        var result = new List<KnownVolumeInfo>();
        var usedAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.DriveType != DriveType.Fixed || !drive.IsReady)
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(drive.Name) || !char.IsAsciiLetter(drive.Name[0]))
            {
                continue;
            }

            var letter = char.ToUpperInvariant(drive.Name[0]);
            if (systemDriveLetter is { } sysLetter && letter == sysLetter)
            {
                continue;
            }

            string? label = null;
            try
            {
                if (!string.IsNullOrWhiteSpace(drive.VolumeLabel))
                {
                    label = drive.VolumeLabel.Trim();
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                label = null;
            }

            var baseAlias = SanitizeVolumeAlias(label, letter);
            var alias = usedAliases.Add(baseAlias) ? baseAlias : $"{baseAlias}_{letter}";
            result.Add(new KnownVolumeInfo(alias, label, Serial: null, $"{letter}:"));
        }

        return result.AsReadOnly();
    }

    public bool FileExists(string path) =>
        !string.IsNullOrWhiteSpace(path) && File.Exists(path);

    public Stream OpenRead(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    }

    public IEnumerable<string> EnumerateFiles(string root, string includeGlob)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            return [];
        }

        var pattern = string.IsNullOrWhiteSpace(includeGlob) ? "**/*" : includeGlob.Trim();

        if (File.Exists(root))
        {
            var fullFile = Path.GetFullPath(root);
            var matcher = new Matcher(StringComparison.OrdinalIgnoreCase);
            matcher.AddInclude(pattern);
            return matcher.Match(Path.GetFileName(fullFile)).HasMatches ? [fullFile] : [];
        }

        if (!Directory.Exists(root))
        {
            return [];
        }

        var fullRoot = Path.GetFullPath(root);
        var dirMatcher = new Matcher(StringComparison.OrdinalIgnoreCase);
        dirMatcher.AddInclude(pattern);

        var matched = new List<string>();
        try
        {
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true
            };

            foreach (var file in Directory.EnumerateFiles(fullRoot, "*", options))
            {
                var rel = Path.GetRelativePath(fullRoot, file).Replace('\\', '/');
                if (dirMatcher.Match(rel).HasMatches)
                {
                    matched.Add(file);
                }
            }
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or UnauthorizedAccessException or IOException)
        {
            return [];
        }

        matched.Sort(StringComparer.OrdinalIgnoreCase);
        return matched.AsReadOnly();
    }

    public RegistryTreeSnapshot? ReadRegistrySubtree(
        RegistryRoot root,
        string subKeyPath,
        string? msixPackageFamily = null)
    {
        ArgumentNullException.ThrowIfNull(subKeyPath);

        if (root == RegistryRoot.Hkcu && !string.IsNullOrWhiteSpace(msixPackageFamily))
        {
            var localAppData = ResolveKnownFolder(KnownFolderToken.LocalAppData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                var pkgRoot = Path.Combine(localAppData, "Packages", msixPackageFamily);
                var msixTree = MsixPackageInspector.ReadMsixRegistryDat(pkgRoot, subKeyPath);
                if (msixTree is not null)
                {
                    return msixTree;
                }
            }
        }

        if (root == RegistryRoot.Hklm)
        {
            return WindowsRegistryHelper.ReadSubtree(RegistryRoot.Hklm, subKeyPath);
        }

        var normalizedSubKey = WindowsRegistryHelper.NormalizeSubKeyPath(subKeyPath);
        if (string.IsNullOrWhiteSpace(normalizedSubKey))
        {
            return null;
        }

        return ReadFromTargetHkcuSubKey<RegistryTreeSnapshot?>(
            normalizedSubKey,
            key => WindowsRegistryHelper.ReadSubtreeFromKey(key, $"HKEY_CURRENT_USER\\{normalizedSubKey}"),
            fallback: null);
    }

    public byte[] ReadSqliteDatabaseBytes(string dbPath) =>
        SqliteOnlineBackupHelper.BackupDatabaseToBytes(dbPath);

    public async Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executable);
        ArgumentNullException.ThrowIfNull(args);
        ct.ThrowIfCancellationRequested();

        var resolvedExe = ResolveExecutableOnPath(executable.Trim());
        if (resolvedExe is null)
        {
            return new CliExecutionResult(
                ExitCode: 127,
                StdOut: string.Empty,
                StdErr: $"Executable '{executable}' was not found.",
                SkippedOffline: false);
        }

        var psi = CreateProcessStartInfo(resolvedExe, args);
        using var process = new Process { StartInfo = psi };

        try
        {
            if (!process.Start())
            {
                return new CliExecutionResult(1, string.Empty, $"Failed to start '{resolvedExe}'.", SkippedOffline: false);
            }
        }
        catch (Win32Exception ex)
        {
            return new CliExecutionResult(
                ExitCode: ex.NativeErrorCode != 0 ? ex.NativeErrorCode : 127,
                StdOut: string.Empty,
                StdErr: ex.Message,
                SkippedOffline: false);
        }

        var stdoutTask = process.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = process.StandardError.ReadToEndAsync(ct);

        try
        {
            await process.WaitForExitAsync(ct).ConfigureAwait(false);
            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            if (IsWslExecutable(resolvedExe))
            {
                stdout = CleanWslOutput(stdout);
                stderr = CleanWslOutput(stderr);
            }

            return new CliExecutionResult(process.ExitCode, stdout, stderr, SkippedOffline: false);
        }
        catch (OperationCanceledException)
        {
            TryKillProcessTree(process);
            throw;
        }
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

            if (string.Equals(channelName, "msix", StringComparison.OrdinalIgnoreCase))
            {
                var msixMatch = TryDetectMsixChannel(manifest, definition, probe);
                if (msixMatch is not null)
                {
                    detected.Add(msixMatch);
                }

                continue;
            }

            var matchedChannel = TryDetectStandardChannel(manifest, channelName, definition, probe);
            if (matchedChannel is not null)
            {
                detected.Add(matchedChannel);
            }
        }

        return detected.AsReadOnly();
    }

    private InstalledChannelInfo? TryDetectMsixChannel(
        AdapterManifest manifest,
        ChannelDefinition definition,
        ChannelDetectProbe probe)
    {
        InstalledChannelInfo? matchedPkg = null;
        if (!string.IsNullOrWhiteSpace(probe.PackageFamilyName))
        {
            matchedPkg = _discoveredMsixPackages.Value.FirstOrDefault(p =>
                string.Equals(p.MsixPackageFamily, probe.PackageFamilyName, StringComparison.OrdinalIgnoreCase));
        }

        string? matchedPath = FindFirstExistingExpandedPath(probe.Paths);
        if (matchedPkg is null && matchedPath is null)
        {
            return null;
        }

        var rootPath = ExpandOptionalPath(definition.RootOverride)
            ?? matchedPkg?.RootPath
            ?? matchedPath
            ?? string.Empty;

        var pfn = matchedPkg?.MsixPackageFamily ?? probe.PackageFamilyName;
        var version = TryResolveMsixPackageVersion(pfn) ?? TryResolveInstalledVersion(manifest, probe, rootPath);

        return new InstalledChannelInfo("msix", rootPath, version, pfn);
    }

    private InstalledChannelInfo? TryDetectStandardChannel(
        AdapterManifest manifest,
        string channelName,
        ChannelDefinition definition,
        ChannelDetectProbe probe)
    {
        var matchedPath = FindFirstExistingExpandedPath(probe.Paths);
        var matchedReg = !string.IsNullOrWhiteSpace(probe.RegistryKey) && RegistrySubkeyExists(probe.RegistryKey);

        UninstallEntry? wingetMatch = null;
        if (matchedPath is null && !matchedReg &&
            probe.Paths.Count == 0 &&
            string.IsNullOrWhiteSpace(probe.RegistryKey) &&
            !string.IsNullOrWhiteSpace(probe.WingetId))
        {
            wingetMatch = FindUninstallMatch(manifest.Name, probe.WingetId, expectedRoot: null, allowLooseMatch: false);
        }

        if (matchedPath is null && !matchedReg && wingetMatch is null)
        {
            return null;
        }

        var rootPath = ExpandOptionalPath(definition.RootOverride)
            ?? matchedPath
            ?? ExpandFirstPath(probe.Paths)
            ?? wingetMatch?.InstallLocation
            ?? string.Empty;

        var version = wingetMatch?.DisplayVersion ?? TryResolveInstalledVersion(manifest, probe, rootPath);
        return new InstalledChannelInfo(channelName, rootPath, version);
    }

    private string? FindFirstExistingExpandedPath(IReadOnlyList<string> templates)
    {
        foreach (var template in templates)
        {
            var expanded = ExpandKnownVariables(template);
            if (expanded is not null && (Directory.Exists(expanded) || File.Exists(expanded)))
            {
                return expanded;
            }
        }

        return null;
    }

    private string? ExpandFirstPath(IReadOnlyList<string> templates)
    {
        foreach (var template in templates)
        {
            var expanded = ExpandKnownVariables(template);
            if (expanded is not null)
            {
                return expanded;
            }
        }

        return null;
    }

    private string? ExpandOptionalPath(string? template) =>
        string.IsNullOrWhiteSpace(template) ? null : ExpandKnownVariables(template);

    private string? ExpandKnownVariables(string template)
    {
        var result = template.Trim();
        var pairs = new (string Token, string? Value)[]
        {
            ("%APPDATA%", ResolveKnownFolder(KnownFolderToken.AppData)),
            ("{{APPDATA}}", ResolveKnownFolder(KnownFolderToken.AppData)),
            ("%LOCALAPPDATA%", ResolveKnownFolder(KnownFolderToken.LocalAppData)),
            ("{{LOCALAPPDATA}}", ResolveKnownFolder(KnownFolderToken.LocalAppData)),
            ("%USERPROFILE%", ResolveKnownFolder(KnownFolderToken.UserProfile)),
            ("{{USERPROFILE}}", ResolveKnownFolder(KnownFolderToken.UserProfile)),
            ("%PROGRAMDATA%", ResolveKnownFolder(KnownFolderToken.ProgramData)),
            ("{{PROGRAMDATA}}", ResolveKnownFolder(KnownFolderToken.ProgramData)),
            ("%PROGRAMFILES(X86)%", ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("%PROGRAMFILESX86%", ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("{{PROGRAMFILESX86}}", ResolveKnownFolder(KnownFolderToken.ProgramFilesX86)),
            ("%PROGRAMFILES%", ResolveKnownFolder(KnownFolderToken.ProgramFiles)),
            ("{{PROGRAMFILES}}", ResolveKnownFolder(KnownFolderToken.ProgramFiles)),
            ("%WINDIR%", ResolveKnownFolder(KnownFolderToken.Windows) ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)),
            ("{{WINDIR}}", ResolveKnownFolder(KnownFolderToken.Windows) ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows)),
            ("%SYSTEMROOT%", ResolveKnownFolder(KnownFolderToken.Windows) ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows))
        };

        foreach (var (token, value) in pairs)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                result = result.Replace(token, value.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase);
            }
        }

        result = result.Replace('/', '\\');
        return result.Contains('%', StringComparison.Ordinal) ? null : result;
    }

    private bool RegistrySubkeyExists(string rawKey)
    {
        if (!WindowsRegistryHelper.TryParseRegistryTarget(rawKey, out var root, out var subKeyPath))
        {
            return false;
        }

        if (root == RegistryRoot.Hklm)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
                using var subKey = baseKey.OpenSubKey(subKeyPath, writable: false);
                return subKey is not null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                return false;
            }
        }

        return ReadFromTargetHkcuSubKey(subKeyPath, static _ => true, fallback: false);
    }

    private string? TryResolveInstalledVersion(AdapterManifest manifest, ChannelDetectProbe probe, string? rootPath)
    {
        var match = FindUninstallMatch(manifest.Name, probe.WingetId, rootPath, allowLooseMatch: true);
        if (!string.IsNullOrWhiteSpace(match?.DisplayVersion))
        {
            return match.DisplayVersion;
        }

        if (!string.IsNullOrWhiteSpace(rootPath) && File.Exists(rootPath))
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(rootPath);
                if (!string.IsNullOrWhiteSpace(info.ProductVersion))
                {
                    return info.ProductVersion;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }

        if (string.Equals(manifest.Id, "powershell", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(probe.WingetId, "Microsoft.PowerShell", StringComparison.OrdinalIgnoreCase))
        {
            return TryResolvePowerShellVersion();
        }

        return null;
    }

    internal static string? TryResolvePowerShellVersion()
    {
        var candidatePaths = new List<string>();
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(pf))
        {
            candidatePaths.Add(Path.Combine(pf, "PowerShell", "7", "pwsh.exe"));
        }

        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv))
        {
            foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    candidatePaths.Add(Path.Combine(dir, "pwsh.exe"));
                }
            }
        }

        foreach (var candidate in candidatePaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!File.Exists(candidate))
            {
                continue;
            }

            try
            {
                var info = FileVersionInfo.GetVersionInfo(candidate);
                var normalized = NormalizePowerShellVersion(info.ProductVersion)
                    ?? NormalizePowerShellVersion(info.FileVersion);
                if (!string.IsNullOrWhiteSpace(normalized))
                {
                    return normalized;
                }
            }
            catch
            {
                // Fall back cleanly if pwsh.exe version metadata cannot be read.
            }
        }

        try
        {
            using var engine3 = Win32Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine", writable: false);
            var ps5Version = NormalizePowerShellVersion(engine3?.GetValue("PowerShellVersion") as string);
            if (!string.IsNullOrWhiteSpace(ps5Version))
            {
                return ps5Version;
            }

            using var engine1 = Win32Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine", writable: false);
            return NormalizePowerShellVersion(engine1?.GetValue("PowerShellVersion") as string);
        }
        catch
        {
            return null;
        }
    }

    internal static string? NormalizePowerShellVersion(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        var plusIdx = trimmed.IndexOf('+', StringComparison.Ordinal);
        if (plusIdx > 0)
        {
            trimmed = trimmed[..plusIdx].Trim();
        }

        var spaceIdx = trimmed.IndexOf(' ', StringComparison.Ordinal);
        if (spaceIdx > 0)
        {
            trimmed = trimmed[..spaceIdx].Trim();
        }

        return string.IsNullOrWhiteSpace(trimmed) ? null : trimmed;
    }

    internal UninstallEntry? FindUninstallMatch(
        string appName,
        string? wingetId,
        string? expectedRoot,
        bool allowLooseMatch = true) =>
        FindUninstallMatchInEntries(_uninstallEntries.Value, appName, wingetId, expectedRoot, allowLooseMatch);

    internal static UninstallEntry? FindUninstallMatchInEntries(
        IReadOnlyList<UninstallEntry> entries,
        string appName,
        string? wingetId,
        string? expectedRoot,
        bool allowLooseMatch = true)
    {
        // Tier 1: Exact Uninstall key name matching winget ID.
        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            var trimmedWingetId = wingetId.Trim();
            foreach (var entry in entries)
            {
                if (string.Equals(entry.KeyName, trimmedWingetId, StringComparison.OrdinalIgnoreCase))
                {
                    return entry;
                }
            }
        }

        // Tier 2: Path-boundary-safe InstallLocation prefix match.
        if (!string.IsNullOrWhiteSpace(expectedRoot))
        {
            var normalizedExpected = NormalizeDirectoryForPrefixMatch(expectedRoot);
            if (!string.IsNullOrEmpty(normalizedExpected))
            {
                foreach (var entry in entries)
                {
                    if (string.IsNullOrWhiteSpace(entry.InstallLocation))
                    {
                        continue;
                    }

                    var normalizedInstall = NormalizeDirectoryForPrefixMatch(entry.InstallLocation);
                    if (string.IsNullOrEmpty(normalizedInstall) ||
                        (normalizedInstall.Length == 2 && normalizedInstall[1] == ':'))
                    {
                        continue;
                    }

                    if (string.Equals(normalizedExpected, normalizedInstall, StringComparison.OrdinalIgnoreCase) ||
                        (normalizedExpected.Length > normalizedInstall.Length &&
                         normalizedExpected.StartsWith(normalizedInstall, StringComparison.OrdinalIgnoreCase) &&
                         normalizedExpected[normalizedInstall.Length] == '\\'))
                    {
                        return entry;
                    }
                }
            }
        }

        // Tier 3: Exact DisplayName match against manifest Name (or explicit WingetId).
        var trimmedAppName = appName?.Trim();
        if (!string.IsNullOrWhiteSpace(trimmedAppName))
        {
            foreach (var entry in entries)
            {
                if (!string.IsNullOrWhiteSpace(entry.DisplayName) &&
                    string.Equals(entry.DisplayName.Trim(), trimmedAppName, StringComparison.OrdinalIgnoreCase))
                {
                    return entry;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            var trimmedWingetId = wingetId.Trim();
            foreach (var entry in entries)
            {
                if (!string.IsNullOrWhiteSpace(entry.DisplayName) &&
                    string.Equals(entry.DisplayName.Trim(), trimmedWingetId, StringComparison.OrdinalIgnoreCase))
                {
                    return entry;
                }
            }
        }

        if (!allowLooseMatch)
        {
            return null;
        }

        // Tier 4: Word-bounded DisplayName match on manifest Name (after path/registry already matched).
        if (!string.IsNullOrWhiteSpace(trimmedAppName) && trimmedAppName.Length >= 3)
        {
            foreach (var entry in entries)
            {
                if (!string.IsNullOrWhiteSpace(entry.DisplayName) &&
                    ContainsBoundedTerm(entry.DisplayName, trimmedAppName))
                {
                    return entry;
                }
            }
        }

        // Tier 5: Word-bounded DisplayName match on trailing winget ID segment (never used as sole install proof).
        var wingetLeaf = string.IsNullOrWhiteSpace(wingetId)
            ? null
            : wingetId.Split('.', StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
        if (!string.IsNullOrWhiteSpace(wingetLeaf) && wingetLeaf.Length >= 4)
        {
            foreach (var entry in entries)
            {
                if (!string.IsNullOrWhiteSpace(entry.DisplayName) &&
                    ContainsBoundedTerm(entry.DisplayName, wingetLeaf))
                {
                    return entry;
                }
            }
        }

        return null;
    }

    private static string NormalizeDirectoryForPrefixMatch(string rawPath)
    {
        var unquoted = rawPath.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
        if (string.IsNullOrWhiteSpace(unquoted))
        {
            return string.Empty;
        }

        try
        {
            if (Path.IsPathRooted(unquoted))
            {
                return Path.GetFullPath(unquoted).TrimEnd('\\');
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            // Fall back to string normalization below.
        }

        return unquoted;
    }

    private static bool ContainsBoundedTerm(string text, string term)
    {
        var trimmedTerm = term.Trim();
        if (trimmedTerm.Length == 0)
        {
            return false;
        }

        var startIndex = 0;
        while (startIndex <= text.Length - trimmedTerm.Length)
        {
            var idx = text.IndexOf(trimmedTerm, startIndex, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            var leftOk = idx == 0 || !char.IsLetterOrDigit(text[idx - 1]);
            var endIdx = idx + trimmedTerm.Length;
            var rightOk = endIdx == text.Length || !char.IsLetterOrDigit(text[endIdx]);
            if (leftOk && rightOk)
            {
                return true;
            }

            startIndex = idx + 1;
        }

        return false;
    }

    private string? TryResolveMsixPackageVersion(string? packageFamilyName)
    {
        if (string.IsNullOrWhiteSpace(packageFamilyName))
        {
            return null;
        }

        var underscore = packageFamilyName.LastIndexOf('_');
        if (underscore <= 0)
        {
            return null;
        }

        var pkgNamePrefix = packageFamilyName[..underscore] + "_";
        var pkgPublisherSuffix = "_" + packageFamilyName[(underscore + 1)..];

        const string classesRepoSubKey = @"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        const string hkcuRepoSubKey = @"Software\Classes\" + classesRepoSubKey;

        try
        {
            if (!_isTargetDifferentUser)
            {
                using var repoKey = Win32Registry.CurrentUser.OpenSubKey(hkcuRepoSubKey, writable: false);
                return FindMatchingMsixPackageVersion(repoKey, pkgNamePrefix, pkgPublisherSuffix);
            }

            if (!string.IsNullOrWhiteSpace(_targetUserSid))
            {
                using var classesRoot = TryOpenLoadedUserRoot($"{_targetUserSid}_Classes");
                if (classesRoot is not null)
                {
                    using var repoKey = classesRoot.OpenSubKey(classesRepoSubKey, writable: false);
                    var version = FindMatchingMsixPackageVersion(repoKey, pkgNamePrefix, pkgPublisherSuffix);
                    if (version is not null)
                    {
                        return version;
                    }
                }

                using var loadedUserRoot = TryOpenLoadedUserRoot(_targetUserSid);
                if (loadedUserRoot is not null)
                {
                    using var repoKey = loadedUserRoot.OpenSubKey(hkcuRepoSubKey, writable: false);
                    return FindMatchingMsixPackageVersion(repoKey, pkgNamePrefix, pkgPublisherSuffix);
                }
            }

            var localAppData = ResolveKnownFolder(KnownFolderToken.LocalAppData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                var usrClassDat = Path.Combine(localAppData, "Microsoft", "Windows", "UsrClass.dat");
                var usrVersion = MsixPackageInspector.WithLoadedAppHiveSubKey<string?>(
                    usrClassDat,
                    classesRepoSubKey,
                    key => FindMatchingMsixPackageVersion(key, pkgNamePrefix, pkgPublisherSuffix),
                    fallback: null);
                if (usrVersion is not null)
                {
                    return usrVersion;
                }
            }

            var ntUserDat = GetTargetNtUserDatPath();
            if (ntUserDat is not null)
            {
                return MsixPackageInspector.WithLoadedAppHiveSubKey<string?>(
                    ntUserDat,
                    hkcuRepoSubKey,
                    key => FindMatchingMsixPackageVersion(key, pkgNamePrefix, pkgPublisherSuffix),
                    fallback: null);
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return null;
        }
    }

    private static string? FindMatchingMsixPackageVersion(
        RegistryKey? repoKey,
        string pkgNamePrefix,
        string pkgPublisherSuffix)
    {
        if (repoKey is null)
        {
            return null;
        }

        foreach (var fullName in repoKey.GetSubKeyNames())
        {
            if (fullName.StartsWith(pkgNamePrefix, StringComparison.OrdinalIgnoreCase) &&
                fullName.EndsWith(pkgPublisherSuffix, StringComparison.OrdinalIgnoreCase))
            {
                var rest = fullName[pkgNamePrefix.Length..^pkgPublisherSuffix.Length];
                var firstSegEnd = rest.IndexOf('_');
                if (firstSegEnd > 0)
                {
                    return rest[..firstSegEnd];
                }
            }
        }

        return null;
    }

    private IReadOnlyList<UninstallEntry> LoadUninstallEntries()
    {
        const string uninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        const string wowUninstallPath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

        var entries = new List<UninstallEntry>();
        var machineRoots = new[] { uninstallPath, wowUninstallPath };

        foreach (var subKeyPath in machineRoots)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
                using var uninstallKey = baseKey.OpenSubKey(subKeyPath, writable: false);
                if (uninstallKey is not null)
                {
                    ReadUninstallEntriesFromKey(uninstallKey, entries);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                // Ignore inaccessible HKLM uninstall subkeys.
            }
        }

        // Per-user uninstall hive strictly follows the target user (never HKCU when targeting another user).
        ReadFromTargetHkcuSubKey(
            uninstallPath,
            key =>
            {
                ReadUninstallEntriesFromKey(key, entries);
                return true;
            },
            fallback: false);

        return entries.AsReadOnly();
    }

    private static void ReadUninstallEntriesFromKey(RegistryKey uninstallKey, List<UninstallEntry> entries)
    {
        foreach (var childName in uninstallKey.GetSubKeyNames())
        {
            using var child = uninstallKey.OpenSubKey(childName, writable: false);
            if (child is null)
            {
                continue;
            }

            var displayName = child.GetValue("DisplayName") as string;
            var displayVersion = child.GetValue("DisplayVersion") as string;
            var installLocation = child.GetValue("InstallLocation") as string;

            if (!string.IsNullOrWhiteSpace(displayName) || !string.IsNullOrWhiteSpace(displayVersion))
            {
                entries.Add(new UninstallEntry(childName, displayName, displayVersion, installLocation));
            }
        }
    }

    private T ReadFromTargetHkcuSubKey<T>(string subKeyPath, Func<RegistryKey, T> reader, T fallback)
    {
        var normalizedSubKey = WindowsRegistryHelper.NormalizeSubKeyPath(subKeyPath);
        if (string.IsNullOrWhiteSpace(normalizedSubKey))
        {
            return fallback;
        }

        try
        {
            if (!_isTargetDifferentUser)
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
                using var subKey = baseKey.OpenSubKey(normalizedSubKey, writable: false);
                return subKey is null ? fallback : reader(subKey);
            }

            using var loadedUserRoot = TryOpenLoadedUserRoot(_targetUserSid);
            if (loadedUserRoot is not null)
            {
                using var subKey = loadedUserRoot.OpenSubKey(normalizedSubKey, writable: false);
                return subKey is null ? fallback : reader(subKey);
            }

            var ntUserDatPath = GetTargetNtUserDatPath();
            if (ntUserDatPath is null)
            {
                return fallback;
            }

            return MsixPackageInspector.WithLoadedAppHiveSubKey(ntUserDatPath, normalizedSubKey, reader, fallback);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return fallback;
        }
    }

    private static RegistryKey? TryOpenLoadedUserRoot(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid))
        {
            return null;
        }

        try
        {
            using var usersBase = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
            return usersBase.OpenSubKey(sid, writable: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return null;
        }
    }

    private string? GetTargetNtUserDatPath()
    {
        var profilePath = ResolveKnownFolder(KnownFolderToken.UserProfile);
        return string.IsNullOrWhiteSpace(profilePath)
            ? null
            : Path.Combine(profilePath, "NTUSER.DAT");
    }

    private static Dictionary<KnownFolderToken, string> BuildKnownFolders(
        string userProfile,
        string appData,
        string localAppData) => new()
    {
        [KnownFolderToken.UserProfile] = userProfile,
        [KnownFolderToken.AppData] = appData,
        [KnownFolderToken.LocalAppData] = localAppData,
        [KnownFolderToken.ProgramData] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        [KnownFolderToken.ProgramFiles] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        [KnownFolderToken.ProgramFilesX86] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        [KnownFolderToken.Windows] = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
    };

    private static (string ProfilePath, string? Sid) ResolveTargetUserProfile(
        string targetUsername,
        string currentProfilePath)
    {
        var profileMatch = WindowsRegistryHelper.TryFindProfileInRegistry(targetUsername, requireExistingDirectory: true);
        if (profileMatch is not null)
        {
            return profileMatch.Value;
        }

        var usersRoot = Path.GetDirectoryName(currentProfilePath.TrimEnd('\\')) ?? @"C:\Users";
        var candidate = Path.Combine(usersRoot, targetUsername);
        if (Directory.Exists(candidate))
        {
            return (candidate, WindowsRegistryHelper.TryTranslateUsernameToSid(targetUsername));
        }

        throw new DirectoryNotFoundException($"Target Windows user profile for '{targetUsername}' was not found.");
    }

    private static string ReadWindowsVersionString()
    {
        try
        {
            using var cv = Win32Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", writable: false);
            if (cv is not null)
            {
                var major = cv.GetValue("CurrentMajorVersionNumber");
                var minor = cv.GetValue("CurrentMinorVersionNumber");
                var build = cv.GetValue("CurrentBuildNumber") as string;
                var ubr = cv.GetValue("UBR");

                if (major is int maj && minor is int min && !string.IsNullOrWhiteSpace(build))
                {
                    return ubr is int rev
                        ? $"{maj}.{min}.{build}.{rev}"
                        : $"{maj}.{min}.{build}";
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Fall back to OSVersion below.
        }

        return Environment.OSVersion.Version.ToString();
    }

    private static string? ReadMachineGuid()
    {
        try
        {
            using var key = Win32Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: false);
            return key?.GetValue("MachineGuid") as string;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return null;
        }
    }

    private static char? TryGetSystemDriveLetter()
    {
        var sysDir = Environment.SystemDirectory;
        return !string.IsNullOrWhiteSpace(sysDir) && char.IsAsciiLetter(sysDir[0])
            ? char.ToUpperInvariant(sysDir[0])
            : null;
    }

    private static string SanitizeVolumeAlias(string? label, char driveLetter)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return $"Drive_{driveLetter}";
        }

        var builder = new StringBuilder(label.Length);
        foreach (var ch in label.Trim())
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.')
            {
                builder.Append(ch);
            }
            else if (char.IsWhiteSpace(ch))
            {
                builder.Append('_');
            }
        }

        return builder.Length > 0 ? builder.ToString() : $"Drive_{driveLetter}";
    }

    private static string? ResolveExecutableOnPath(string executable)
    {
        var unquoted = executable.Trim().Trim('"');
        if (Path.IsPathRooted(unquoted))
        {
            return File.Exists(unquoted) ? unquoted : null;
        }

        var hasExtension = Path.HasExtension(unquoted);
        var pathExtRaw = Environment.GetEnvironmentVariable("PATHEXT") ?? ".COM;.EXE;.BAT;.CMD";
        var extensions = hasExtension
            ? [string.Empty]
            : pathExtRaw.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var rawDir in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var dir = rawDir.Trim('"');
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            {
                continue;
            }

            foreach (var ext in extensions)
            {
                var candidate = Path.Combine(dir, hasExtension ? unquoted : unquoted + ext);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    internal static ProcessStartInfo CreateProcessStartInfo(string resolvedExecutable, string args)
    {
        var ext = Path.GetExtension(resolvedExecutable);
        var isBatchScript =
            ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".bat", StringComparison.OrdinalIgnoreCase);

        var fileName = isBatchScript
            ? Environment.GetEnvironmentVariable("ComSpec") ?? "cmd.exe"
            : resolvedExecutable;

        var arguments = isBatchScript
            ? (string.IsNullOrWhiteSpace(args)
                ? $"/d /s /c \"\"{resolvedExecutable}\"\""
                : $"/d /s /c \"\"{resolvedExecutable}\" {args}\"")
            : args;

        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true
        };

        if (IsWslExecutable(resolvedExecutable))
        {
            psi.Environment["WSL_UTF8"] = "1";
        }

        return psi;
    }

    private static bool IsWslExecutable(string executablePath) =>
        Path.GetFileNameWithoutExtension(executablePath.Trim().Trim('"'))
            .Equals("wsl", StringComparison.OrdinalIgnoreCase);

    private static string CleanWslOutput(string text) =>
        text.Replace("\0", string.Empty, StringComparison.Ordinal)
            .Replace("\uFEFF", string.Empty, StringComparison.Ordinal);

    private static void TryKillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            // Process exited concurrently.
        }
    }

    internal sealed record UninstallEntry(
        string KeyName,
        string? DisplayName,
        string? DisplayVersion,
        string? InstallLocation);
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(RegistryTreeSnapshot))]
[JsonSerializable(typeof(RegistryValueEntry))]
[JsonSerializable(typeof(IReadOnlyList<RegistryValueEntry>))]
[JsonSerializable(typeof(IReadOnlyDictionary<string, IReadOnlyList<RegistryValueEntry>>))]
internal sealed partial class WindowsRegistryJsonContext : JsonSerializerContext
{
}

[JsonSourceGenerationOptions(WriteIndented = false)]
[JsonSerializable(typeof(string[]))]
internal sealed partial class WindowsCompactJsonContext : JsonSerializerContext
{
}

internal static partial class WindowsRegistryHelper
{
    [GeneratedRegex(
        @"\{\{(?:VOLUME:(?<vol>[^}\r\n]+)|FOREIGN_VOLUME:(?<fvol>[^}\r\n]+))\}\}",
        RegexOptions.CultureInvariant)]
    private static partial Regex VolumeReferenceRegex();

    internal static void CollectUnresolvedVolumeAliases(
        string text,
        IReadOnlyDictionary<string, string> volumeRoots,
        List<string> unresolved)
    {
        foreach (Match match in VolumeReferenceRegex().Matches(text))
        {
            if (match.Groups["vol"].Success)
            {
                var alias = match.Groups["vol"].Value;
                if (!ContainsIgnoreCase(volumeRoots, alias) &&
                    !unresolved.Contains(alias, StringComparer.OrdinalIgnoreCase))
                {
                    unresolved.Add(alias);
                }
            }
            else if (match.Groups["fvol"].Success)
            {
                var letter = match.Groups["fvol"].Value;
                var isResolved =
                    ContainsIgnoreCase(volumeRoots, $"FOREIGN_VOLUME:{letter}") ||
                    ContainsIgnoreCase(volumeRoots, $"FOREIGN_{letter}") ||
                    ContainsIgnoreCase(volumeRoots, letter);
                if (!isResolved)
                {
                    var key = $"FOREIGN_{letter}";
                    if (!unresolved.Contains(key, StringComparer.OrdinalIgnoreCase))
                    {
                        unresolved.Add(key);
                    }
                }
            }
        }
    }

    private static bool ContainsIgnoreCase(IReadOnlyDictionary<string, string> dict, string key)
    {
        if (dict.ContainsKey(key))
        {
            return true;
        }

        foreach (var k in dict.Keys)
        {
            if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static string NormalizeSubKeyPath(string subKeyPath) =>
        subKeyPath.Trim().Replace('/', '\\').Trim('\\');

    internal static bool TryParseRegistryTarget(string rawKey, out RegistryRoot root, out string subKeyPath)
    {
        var normalized = NormalizeSubKeyPath(rawKey);
        var slashIdx = normalized.IndexOf('\\');
        var rootSegment = slashIdx >= 0 ? normalized[..slashIdx] : normalized;
        subKeyPath = slashIdx >= 0 ? normalized[(slashIdx + 1)..].Trim('\\') : string.Empty;

        if (rootSegment.Equals("HKCU", StringComparison.OrdinalIgnoreCase) ||
            rootSegment.Equals("HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hkcu;
            return !string.IsNullOrWhiteSpace(subKeyPath);
        }

        if (rootSegment.Equals("HKLM", StringComparison.OrdinalIgnoreCase) ||
            rootSegment.Equals("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase))
        {
            root = RegistryRoot.Hklm;
            return !string.IsNullOrWhiteSpace(subKeyPath);
        }

        root = default;
        subKeyPath = string.Empty;
        return false;
    }

    internal static RegistryTreeSnapshot? ReadSubtree(RegistryRoot root, string subKeyPath)
    {
        var normalizedSubKey = NormalizeSubKeyPath(subKeyPath);
        if (string.IsNullOrWhiteSpace(normalizedSubKey))
        {
            return null;
        }

        var hive = root == RegistryRoot.Hkcu ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
        var rootPrefix = root == RegistryRoot.Hkcu ? "HKEY_CURRENT_USER" : "HKEY_LOCAL_MACHINE";

        using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
        using var subKey = baseKey.OpenSubKey(normalizedSubKey, writable: false);
        if (subKey is null)
        {
            return null;
        }

        return ReadSubtreeFromKey(subKey, $"{rootPrefix}\\{normalizedSubKey}");
    }

    internal static RegistryTreeSnapshot ReadSubtreeFromKey(RegistryKey rootSubKey, string rootPath)
    {
        var keys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
        CollectSubKeyRecursive(rootSubKey, relativePath: string.Empty, keys);
        return new RegistryTreeSnapshot(rootPath, keys);
    }

    internal static (bool IsTargetDifferentUser, string? TargetUserSid) ResolveTargetUserContext(string? targetUsername)
    {
        var currentUser = Environment.UserName;
        if (string.IsNullOrWhiteSpace(targetUsername) ||
            string.Equals(targetUsername.Trim(), currentUser, StringComparison.OrdinalIgnoreCase))
        {
            return (false, TryGetCurrentUserSid());
        }

        var requestedUser = targetUsername.Trim();
        var profileMatch = TryFindProfileInRegistry(requestedUser, requireExistingDirectory: false);
        var sid = profileMatch?.Sid ?? TryTranslateUsernameToSid(requestedUser);
        return (true, sid);
    }

    internal static (string ProfilePath, string? Sid)? TryFindProfileInRegistry(
        string targetUsername,
        bool requireExistingDirectory)
    {
        try
        {
            using var profileList = Win32Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
                writable: false);
            if (profileList is not null)
            {
                foreach (var sid in profileList.GetSubKeyNames())
                {
                    using var entry = profileList.OpenSubKey(sid, writable: false);
                    var rawPath = entry?.GetValue("ProfileImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if (string.IsNullOrWhiteSpace(rawPath))
                    {
                        continue;
                    }

                    var expanded = Environment.ExpandEnvironmentVariables(rawPath).TrimEnd('\\');
                    var leaf = Path.GetFileName(expanded);
                    if (string.Equals(leaf, targetUsername, StringComparison.OrdinalIgnoreCase) &&
                        (!requireExistingDirectory || Directory.Exists(expanded)))
                    {
                        return (expanded, sid);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Fall through when ProfileList is inaccessible.
        }

        return null;
    }

    internal static string? TryGetCurrentUserSid()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or Win32Exception)
        {
            return null;
        }
    }

    internal static string? TryTranslateUsernameToSid(string targetUsername)
    {
        try
        {
            var account = new NTAccount(targetUsername);
            return account.Translate(typeof(SecurityIdentifier)).Value;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }

    internal static void ApplySubtree(
        RegistryRoot root,
        string subKeyPath,
        RegistryTreeSnapshot tree,
        RestoreMode mode,
        bool skipScrubSentinel = true,
        bool isTargetDifferentUser = false,
        string? targetUserSid = null)
    {
        ArgumentNullException.ThrowIfNull(tree);
        var normalizedSubKey = NormalizeSubKeyPath(subKeyPath);
        if (string.IsNullOrWhiteSpace(normalizedSubKey))
        {
            throw new ArgumentException("Target registry subkey path must not be empty.", nameof(subKeyPath));
        }

        using var baseKey = OpenTargetRegistryBaseKey(root, isTargetDifferentUser, targetUserSid);

        if (mode == RestoreMode.Replace)
        {
            baseKey.DeleteSubKeyTree(normalizedSubKey, throwOnMissingSubKey: false);
        }

        using var rootKey = baseKey.CreateSubKey(normalizedSubKey, writable: true)
            ?? throw new InvalidOperationException($"Failed to create or open registry key '{normalizedSubKey}'.");

        foreach (var (rawRelPath, entries) in tree.Keys)
        {
            var relPath = NormalizeSubKeyPath(rawRelPath);
            if (string.IsNullOrEmpty(relPath))
            {
                WriteEntriesToKey(rootKey, entries, skipScrubSentinel);
                continue;
            }

            using var childKey = rootKey.CreateSubKey(relPath, writable: true)
                ?? throw new InvalidOperationException($"Failed to create or open registry subkey '{relPath}'.");
            WriteEntriesToKey(childKey, entries, skipScrubSentinel);
        }
    }

    internal static void RestoreFromSnapshot(
        RegistryRoot root,
        string subKeyPath,
        RegistryTreeSnapshot? previousTree,
        bool isTargetDifferentUser = false,
        string? targetUserSid = null)
    {
        var normalizedSubKey = NormalizeSubKeyPath(subKeyPath);
        if (string.IsNullOrWhiteSpace(normalizedSubKey))
        {
            throw new ArgumentException("Target registry subkey path must not be empty.", nameof(subKeyPath));
        }

        if (previousTree is null)
        {
            using var baseKey = OpenTargetRegistryBaseKey(root, isTargetDifferentUser, targetUserSid);
            baseKey.DeleteSubKeyTree(normalizedSubKey, throwOnMissingSubKey: false);
            return;
        }

        ApplySubtree(
            root,
            normalizedSubKey,
            previousTree,
            RestoreMode.Replace,
            skipScrubSentinel: false,
            isTargetDifferentUser: isTargetDifferentUser,
            targetUserSid: targetUserSid);
    }

    private static RegistryKey OpenTargetRegistryBaseKey(
        RegistryRoot root,
        bool isTargetDifferentUser,
        string? targetUserSid)
    {
        if (root == RegistryRoot.Hklm)
        {
            return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
        }

        if (!isTargetDifferentUser)
        {
            return RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        }

        if (string.IsNullOrWhiteSpace(targetUserSid))
        {
            throw new InvalidOperationException(
                "Cannot write or roll back HKCU registry keys for alternate --target-user because the target user SID could not be resolved; refusing to fall back to HKEY_CURRENT_USER.");
        }

        var trimmedSid = targetUserSid.Trim();
        try
        {
            using var usersBase = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
            var userRoot = usersBase.OpenSubKey(trimmedSid, writable: true);
            if (userRoot is null)
            {
                throw new InvalidOperationException(
                    $"Target user registry hive 'HKEY_USERS\\{trimmedSid}' is not mounted or cannot be opened writable; refusing to fall back to HKEY_CURRENT_USER.");
            }

            return userRoot;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            throw new InvalidOperationException(
                $"Failed to open writable target user registry hive 'HKEY_USERS\\{trimmedSid}': {ex.Message}; refusing to fall back to HKEY_CURRENT_USER.",
                ex);
        }
    }

    internal static byte[] SerializeSnapshotUtf8(RegistryTreeSnapshot snapshot) =>
        JsonSerializer.SerializeToUtf8Bytes(snapshot, WindowsRegistryJsonContext.Default.RegistryTreeSnapshot);

    internal static RegistryTreeSnapshot? DeserializeSnapshot(byte[] utf8Bytes) =>
        JsonSerializer.Deserialize(utf8Bytes, WindowsRegistryJsonContext.Default.RegistryTreeSnapshot);

    internal static IReadOnlyDictionary<KnownFolderToken, string> GetKnownFoldersMap(ICaptureSource source)
    {
        var map = new Dictionary<KnownFolderToken, string>();
        foreach (var token in Enum.GetValues<KnownFolderToken>())
        {
            var resolved = source.ResolveKnownFolder(token);
            if (!string.IsNullOrWhiteSpace(resolved))
            {
                map[token] = resolved;
            }
        }

        if (!map.ContainsKey(KnownFolderToken.Windows))
        {
            var probe = source.ResolveKnownFolder(KnownFolderToken.ProgramData) ??
                        source.ResolveKnownFolder(KnownFolderToken.ProgramFiles);
            var root = !string.IsNullOrWhiteSpace(probe)
                ? Path.GetPathRoot(probe.Trim().Replace('/', '\\'))
                : null;
            var fallbackWin = !string.IsNullOrWhiteSpace(root)
                ? Path.Combine(root, "Windows")
                : (source.SourceKind == SourceKind.Live ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : null);
            if (!string.IsNullOrWhiteSpace(fallbackWin))
            {
                map[KnownFolderToken.Windows] = fallbackWin;
            }
        }

        return map;
    }

    internal static void MergeVolumes(
        List<VolumeAliasRecord> target,
        HashSet<string> seenKeys,
        IReadOnlyList<VolumeAliasRecord> additions)
    {
        foreach (var vol in additions)
        {
            var key = $"{vol.Alias}\0{vol.LastDriveLetter}";
            if (seenKeys.Add(key))
            {
                target.Add(vol);
            }
        }
    }

    internal static bool TryReadUnderCap(
        ICaptureSource source,
        string filePath,
        string logicalPath,
        bool allowLargeAssets,
        long maxBytes,
        out byte[] bytes,
        out string? warning)
    {
        using var stream = source.OpenRead(filePath);
        if (!allowLargeAssets && stream.CanSeek && stream.Length > maxBytes)
        {
            bytes = [];
            warning = $"Skipped '{logicalPath}' ({stream.Length} bytes) because it exceeds the {maxBytes} byte cap.";
            return false;
        }

        using var ms = stream.CanSeek
            ? new MemoryStream(checked((int)Math.Min(stream.Length, int.MaxValue)))
            : new MemoryStream();

        var buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            total += read;
            if (!allowLargeAssets && total > maxBytes)
            {
                bytes = [];
                warning = $"Skipped '{logicalPath}' because it exceeded the {maxBytes} byte cap.";
                return false;
            }

            ms.Write(buffer, 0, read);
        }

        bytes = ms.ToArray();
        warning = null;
        return true;
    }

    internal static (RegistryTreeSnapshot Snapshot, bool ContainsSecrets) ScrubRegistrySecrets(
        RegistryTreeSnapshot snapshot,
        string logicalPath,
        SecretScanner secretScanner,
        List<string> checklist)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            foreach (var (subKey, entries) in snapshot.Keys)
            {
                writer.WritePropertyName(subKey);
                writer.WriteStartObject();
                foreach (var entry in entries)
                {
                    writer.WriteString(entry.Name, entry.ValueData);
                }

                writer.WriteEndObject();
            }

            writer.WriteEndObject();
        }

        var scanResult = secretScanner.ScanAndScrubStructuredText(Encoding.UTF8.GetString(ms.ToArray()), SecretScanFormat.Json);
        if (!scanResult.WasModified)
        {
            return (snapshot, false);
        }

        foreach (var finding in scanResult.Findings)
        {
            var loc = string.IsNullOrWhiteSpace(finding.Location)
                ? logicalPath
                : $"{logicalPath}:{finding.Location}";
            checklist.Add($"Re-authenticate or supply secret for '{loc}' ({finding.RuleName}).");
        }

        using var scrubbedDoc = JsonDocument.Parse(scanResult.ScrubbedText);
        var updatedKeys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (subKey, entries) in snapshot.Keys)
        {
            var hasSection = scrubbedDoc.RootElement.TryGetProperty(subKey, out var secEl) &&
                             secEl.ValueKind == JsonValueKind.Object;

            var updatedEntries = new List<RegistryValueEntry>(entries.Count);
            foreach (var entry in entries)
            {
                var updatedVal = hasSection &&
                                 secEl.TryGetProperty(entry.Name, out var valEl) &&
                                 valEl.ValueKind == JsonValueKind.String
                    ? valEl.GetString() ?? entry.ValueData
                    : entry.ValueData;

                updatedEntries.Add(entry with { ValueData = updatedVal });
            }

            updatedKeys[subKey] = updatedEntries.AsReadOnly();
        }

        return (new RegistryTreeSnapshot(snapshot.RootPath, updatedKeys), true);
    }

    internal static RegistryTreeSnapshot TokenizeSnapshotPaths(
        RegistryTreeSnapshot snapshot,
        PathTokenizer pathTokenizer,
        TokenizationContext tokenization,
        List<VolumeAliasRecord> referencedVolumes,
        HashSet<string> seenVolumeKeys)
    {
        var updatedKeys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (subKey, entries) in snapshot.Keys)
        {
            var updatedEntries = new List<RegistryValueEntry>(entries.Count);
            foreach (var entry in entries)
            {
                if (string.Equals(entry.ValueData, SecretScanner.ScrubSentinel, StringComparison.Ordinal) ||
                    entry.Kind is CoreRegistryValueKind.DWord or CoreRegistryValueKind.QWord or CoreRegistryValueKind.Binary)
                {
                    updatedEntries.Add(entry);
                    continue;
                }

                var tokenized = pathTokenizer.TokenizeText(entry.ValueData, tokenization);
                MergeVolumes(referencedVolumes, seenVolumeKeys, tokenized.ReferencedVolumes);

                updatedEntries.Add(entry with { ValueData = tokenized.TokenizedContent });
            }

            updatedKeys[subKey] = updatedEntries.AsReadOnly();
        }

        return new RegistryTreeSnapshot(snapshot.RootPath, updatedKeys);
    }

    internal static RegistryTreeSnapshot DetokenizeSnapshotPaths(
        RegistryTreeSnapshot snapshot,
        bool rewritePaths,
        ICaptureSource targetSource,
        VolumeRemapper volumeRemapper,
        IReadOnlyDictionary<string, string> volumeRoots,
        List<string>? unresolvedVolumes = null)
    {
        var targetFolders = GetKnownFoldersMap(targetSource);
        var updatedKeys = new SortedDictionary<string, IReadOnlyList<RegistryValueEntry>>(StringComparer.OrdinalIgnoreCase);

        foreach (var (subKey, entries) in snapshot.Keys)
        {
            var kept = new List<RegistryValueEntry>(entries.Count);
            foreach (var entry in entries)
            {
                if (string.Equals(entry.ValueData, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                {
                    continue;
                }

                var valueData = entry.ValueData;
                if (rewritePaths &&
                    entry.Kind is not (CoreRegistryValueKind.DWord or CoreRegistryValueKind.QWord or CoreRegistryValueKind.Binary))
                {
                    if (unresolvedVolumes is not null)
                    {
                        CollectUnresolvedVolumeAliases(valueData, volumeRoots, unresolvedVolumes);
                    }

                    valueData = volumeRemapper.DetokenizeText(
                        valueData,
                        targetFolders,
                        volumeRoots,
                        PathRepresentation.WindowsBackslash);
                }

                kept.Add(entry with { ValueData = valueData });
            }

            updatedKeys[subKey] = kept.AsReadOnly();
        }

        return new RegistryTreeSnapshot(snapshot.RootPath, updatedKeys);
    }

    private static void CollectSubKeyRecursive(
        RegistryKey key,
        string relativePath,
        SortedDictionary<string, IReadOnlyList<RegistryValueEntry>> output)
    {
        var valueNames = key.GetValueNames()
            .OrderBy(static n => n, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static n => n, StringComparer.Ordinal)
            .ToArray();

        var entries = new List<RegistryValueEntry>(valueNames.Length);
        foreach (var valueName in valueNames)
        {
            if (TryReadValueEntry(key, valueName, out var entry))
            {
                entries.Add(entry);
            }
        }

        output[relativePath] = entries.AsReadOnly();

        var childNames = key.GetSubKeyNames()
            .OrderBy(static n => n, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static n => n, StringComparer.Ordinal);

        foreach (var childName in childNames)
        {
            using var childKey = key.OpenSubKey(childName, writable: false);
            if (childKey is null)
            {
                continue;
            }

            var childRelative = string.IsNullOrEmpty(relativePath)
                ? childName
                : $"{relativePath}\\{childName}";
            CollectSubKeyRecursive(childKey, childRelative, output);
        }
    }

    private static bool TryReadValueEntry(RegistryKey key, string valueName, out RegistryValueEntry entry)
    {
        var nativeKind = key.GetValueKind(valueName);
        var rawValue = key.GetValue(valueName, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);

        switch (nativeKind)
        {
            case NativeRegistryValueKind.String:
                entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.String, rawValue as string ?? string.Empty);
                return true;

            case NativeRegistryValueKind.ExpandString:
                entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.ExpandString, rawValue as string ?? string.Empty);
                return true;

            case NativeRegistryValueKind.DWord:
            {
                var intVal = rawValue is int i ? i : Convert.ToInt32(rawValue, CultureInfo.InvariantCulture);
                var uintVal = unchecked((uint)intVal);
                entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.DWord, uintVal.ToString(CultureInfo.InvariantCulture));
                return true;
            }

            case NativeRegistryValueKind.QWord:
            {
                var longVal = rawValue is long l ? l : Convert.ToInt64(rawValue, CultureInfo.InvariantCulture);
                var ulongVal = unchecked((ulong)longVal);
                entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.QWord, ulongVal.ToString(CultureInfo.InvariantCulture));
                return true;
            }

            case NativeRegistryValueKind.MultiString:
            {
                var arr = rawValue as string[] ?? [];
                var json = JsonSerializer.Serialize(arr, WindowsCompactJsonContext.Default.StringArray);
                entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.MultiString, json);
                return true;
            }

            case NativeRegistryValueKind.Binary:
            {
                var bytes = rawValue as byte[] ?? [];
                entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.Binary, Convert.ToBase64String(bytes));
                return true;
            }

            default:
                if (rawValue is byte[] fallbackBytes)
                {
                    entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.Binary, Convert.ToBase64String(fallbackBytes));
                    return true;
                }

                if (rawValue is string fallbackString)
                {
                    entry = new RegistryValueEntry(valueName, CoreRegistryValueKind.String, fallbackString);
                    return true;
                }

                entry = default!;
                return false;
        }
    }

    private static void WriteEntriesToKey(
        RegistryKey targetKey,
        IReadOnlyList<RegistryValueEntry> entries,
        bool skipScrubSentinel)
    {
        foreach (var entry in entries)
        {
            if (skipScrubSentinel &&
                string.Equals(entry.ValueData, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
            {
                continue;
            }

            var (value, kind) = DecodeEntryForWrite(entry);
            targetKey.SetValue(entry.Name, value, kind);
        }
    }

    private static (object Value, NativeRegistryValueKind Kind) DecodeEntryForWrite(RegistryValueEntry entry) =>
        entry.Kind switch
        {
            CoreRegistryValueKind.String => (entry.ValueData, NativeRegistryValueKind.String),
            CoreRegistryValueKind.ExpandString => (entry.ValueData, NativeRegistryValueKind.ExpandString),
            CoreRegistryValueKind.DWord => (
                unchecked((int)uint.Parse(entry.ValueData, CultureInfo.InvariantCulture)),
                NativeRegistryValueKind.DWord),
            CoreRegistryValueKind.QWord => (
                unchecked((long)ulong.Parse(entry.ValueData, CultureInfo.InvariantCulture)),
                NativeRegistryValueKind.QWord),
            CoreRegistryValueKind.MultiString => (
                JsonSerializer.Deserialize(entry.ValueData, WindowsCompactJsonContext.Default.StringArray) ?? [],
                NativeRegistryValueKind.MultiString),
            CoreRegistryValueKind.Binary => (
                Convert.FromBase64String(entry.ValueData),
                NativeRegistryValueKind.Binary),
            _ => throw new ArgumentOutOfRangeException(nameof(entry), entry.Kind, "Unsupported registry value kind.")
        };
}

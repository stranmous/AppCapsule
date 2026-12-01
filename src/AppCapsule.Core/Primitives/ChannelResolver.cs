using AppCapsule.Core.Adapters;
using AppCapsule.Core.Sources;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Outcome of resolving an adapter's installation channel for capture or restore.
/// </summary>
public enum ChannelResolutionStatus
{
    Detected,
    Preseeded,
    SkippedNotInstalled,
    RequiresPackageInstall,
    NoChannelsDefined
}

/// <summary>
/// Resolved channel state, canonical root path, and MSIX/preseed guard flags for an adapter.
/// </summary>
public sealed record ChannelResolutionResult(
    ChannelResolutionStatus Status,
    string? ChannelName,
    string? ChannelRoot,
    string? DetectedVersion,
    string? MsixPackageFamily,
    string? WingetId,
    bool IsPreseeded,
    bool RequiresPackageInstall,
    IReadOnlyList<InstalledChannelInfo> DetectedChannels);

/// <summary>
/// Resolves cross-channel application roots (<c>win32</c>, <c>msix</c>, <c>scoop</c>, <c>portable</c>)
/// for capture and restore while strictly guarding against fabricating uninstalled MSIX directories.
/// </summary>
public sealed class ChannelResolver
{
    private static readonly string[] ChannelPriority = ["win32", "msix", "scoop", "portable"];
    private static readonly string[] PreseedPriority = ["win32", "scoop", "portable"];

    /// <summary>
    /// Resolves the active installed channel for capturing <paramref name="manifest"/> from <paramref name="source"/>.
    /// </summary>
    public ChannelResolutionResult ResolveForCapture(AdapterManifest manifest, ICaptureSource source)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(source);

        if (manifest.Channels.Count == 0)
        {
            return NoChannelsDefinedResult();
        }

        var detected = source.DetectChannels(manifest);
        var selected = SelectDetectedChannel(manifest, detected);
        if (selected is null)
        {
            return new ChannelResolutionResult(
                ChannelResolutionStatus.SkippedNotInstalled,
                ChannelName: null,
                ChannelRoot: null,
                DetectedVersion: null,
                MsixPackageFamily: null,
                WingetId: FindFirstWingetId(manifest),
                IsPreseeded: false,
                RequiresPackageInstall: false,
                DetectedChannels: detected);
        }

        var definition = GetChannelDefinition(manifest, selected.ChannelName);
        var root = ResolveDetectedRoot(selected, definition, source);
        return new ChannelResolutionResult(
            ChannelResolutionStatus.Detected,
            selected.ChannelName,
            root,
            selected.DetectedVersion,
            selected.MsixPackageFamily ?? definition?.Detect?.PackageFamilyName,
            definition?.Detect?.WingetId ?? FindFirstWingetId(manifest),
            IsPreseeded: false,
            RequiresPackageInstall: false,
            DetectedChannels: detected);
    }

    /// <summary>
    /// Resolves the target channel for restoring <paramref name="manifest"/> onto <paramref name="targetSource"/>.
    /// Never fabricates package directories for uninstalled MSIX-only apps even when <paramref name="preseedMissing"/> is true.
    /// </summary>
    public ChannelResolutionResult ResolveForRestore(
        AdapterManifest manifest,
        ICaptureSource targetSource,
        bool preseedMissing)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(targetSource);

        if (manifest.Channels.Count == 0)
        {
            return NoChannelsDefinedResult();
        }

        var detected = targetSource.DetectChannels(manifest);
        var selected = SelectDetectedChannel(manifest, detected);
        if (selected is not null)
        {
            var definition = GetChannelDefinition(manifest, selected.ChannelName);
            var root = ResolveDetectedRoot(selected, definition, targetSource);
            return new ChannelResolutionResult(
                ChannelResolutionStatus.Detected,
                selected.ChannelName,
                root,
                selected.DetectedVersion,
                selected.MsixPackageFamily ?? definition?.Detect?.PackageFamilyName,
                definition?.Detect?.WingetId ?? FindFirstWingetId(manifest),
                IsPreseeded: false,
                RequiresPackageInstall: false,
                DetectedChannels: detected);
        }

        var msixChannel = GetChannelDefinition(manifest, "msix");
        var isMsixOnly = manifest.Channels.Keys.All(static k =>
            string.Equals(k, "msix", StringComparison.OrdinalIgnoreCase));

        if (isMsixOnly)
        {
            return new ChannelResolutionResult(
                ChannelResolutionStatus.RequiresPackageInstall,
                ChannelName: "msix",
                ChannelRoot: null,
                DetectedVersion: null,
                MsixPackageFamily: msixChannel?.Detect?.PackageFamilyName,
                WingetId: msixChannel?.Detect?.WingetId,
                IsPreseeded: false,
                RequiresPackageInstall: true,
                DetectedChannels: detected);
        }

        if (!preseedMissing)
        {
            return new ChannelResolutionResult(
                ChannelResolutionStatus.SkippedNotInstalled,
                ChannelName: null,
                ChannelRoot: null,
                DetectedVersion: null,
                MsixPackageFamily: null,
                WingetId: FindFirstWingetId(manifest),
                IsPreseeded: false,
                RequiresPackageInstall: false,
                DetectedChannels: detected);
        }

        foreach (var candidateName in PreseedPriority)
        {
            var def = GetChannelDefinition(manifest, candidateName);
            if (def is null)
            {
                continue;
            }

            var defaultRoot = ResolveDefaultRoot(def, targetSource);
            return new ChannelResolutionResult(
                ChannelResolutionStatus.Preseeded,
                ChannelName: candidateName,
                ChannelRoot: defaultRoot,
                DetectedVersion: null,
                MsixPackageFamily: null,
                WingetId: def.Detect?.WingetId ?? FindFirstWingetId(manifest),
                IsPreseeded: true,
                RequiresPackageInstall: false,
                DetectedChannels: detected);
        }

        return new ChannelResolutionResult(
            ChannelResolutionStatus.SkippedNotInstalled,
            ChannelName: null,
            ChannelRoot: null,
            DetectedVersion: null,
            MsixPackageFamily: null,
            WingetId: FindFirstWingetId(manifest),
            IsPreseeded: false,
            RequiresPackageInstall: false,
            DetectedChannels: detected);
    }

    private static ChannelResolutionResult NoChannelsDefinedResult() => new(
        ChannelResolutionStatus.NoChannelsDefined,
        ChannelName: null,
        ChannelRoot: null,
        DetectedVersion: null,
        MsixPackageFamily: null,
        WingetId: null,
        IsPreseeded: false,
        RequiresPackageInstall: false,
        DetectedChannels: []);

    private static InstalledChannelInfo? SelectDetectedChannel(
        AdapterManifest manifest,
        IReadOnlyList<InstalledChannelInfo> detected)
    {
        if (detected.Count == 0)
        {
            return null;
        }

        foreach (var preferred in ChannelPriority)
        {
            var match = detected.FirstOrDefault(c =>
                string.Equals(c.ChannelName, preferred, StringComparison.OrdinalIgnoreCase) &&
                GetChannelDefinition(manifest, c.ChannelName) is not null);
            if (match is not null)
            {
                return match;
            }
        }

        return detected[0];
    }

    private static ChannelDefinition? GetChannelDefinition(AdapterManifest manifest, string channelName)
    {
        if (manifest.Channels.TryGetValue(channelName, out var exact))
        {
            return exact;
        }

        foreach (var (key, value) in manifest.Channels)
        {
            if (string.Equals(key, channelName, StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }
        }

        return null;
    }

    private static string? ResolveDetectedRoot(
        InstalledChannelInfo info,
        ChannelDefinition? definition,
        ICaptureSource source)
    {
        if (definition is not null && !string.IsNullOrWhiteSpace(definition.RootOverride))
        {
            var expandedOverride = TryExpand(definition.RootOverride, source);
            if (!string.IsNullOrWhiteSpace(expandedOverride))
            {
                return expandedOverride;
            }
        }

        if (!string.IsNullOrWhiteSpace(info.RootPath))
        {
            return PrimitiveSupport.NormalizeWindowsPath(info.RootPath);
        }

        return definition is null ? null : ResolveDefaultRoot(definition, source);
    }

    private static string? ResolveDefaultRoot(ChannelDefinition definition, ICaptureSource source)
    {
        if (!string.IsNullOrWhiteSpace(definition.RootOverride))
        {
            var expandedOverride = TryExpand(definition.RootOverride, source);
            if (!string.IsNullOrWhiteSpace(expandedOverride))
            {
                return expandedOverride;
            }
        }

        var firstPath = definition.Detect?.Paths.FirstOrDefault(static p => !string.IsNullOrWhiteSpace(p));
        return string.IsNullOrWhiteSpace(firstPath) ? null : TryExpand(firstPath, source);
    }

    private static string? TryExpand(string template, ICaptureSource source)
    {
        var expanded = PrimitiveSupport.ExpandPathVariables(template, source);
        return expanded.Contains('%', StringComparison.Ordinal) ? null : expanded;
    }

    private static string? FindFirstWingetId(AdapterManifest manifest)
    {
        foreach (var channelName in ChannelPriority)
        {
            var def = GetChannelDefinition(manifest, channelName);
            if (!string.IsNullOrWhiteSpace(def?.Detect?.WingetId))
            {
                return def.Detect.WingetId;
            }
        }

        foreach (var def in manifest.Channels.Values)
        {
            if (!string.IsNullOrWhiteSpace(def.Detect?.WingetId))
            {
                return def.Detect.WingetId;
            }
        }

        return null;
    }
}

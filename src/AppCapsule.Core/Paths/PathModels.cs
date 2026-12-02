using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Paths;

/// <summary>
/// Canonical placeholder tokens representing well-known Windows directories.
/// </summary>
public enum KnownFolderToken
{
    AppData,
    LocalAppData,
    UserProfile,
    ProgramData,
    ProgramFiles,
    ProgramFilesX86,
    Windows
}

/// <summary>
/// String encoding style used when rendering or detecting filesystem paths in configuration payloads.
/// </summary>
public enum PathRepresentation
{
    AutoDetect,
    WindowsBackslash,
    JsonEscaped,
    ForwardSlash,
    FileUri
}

/// <summary>
/// Metadata describing a fixed filesystem volume used during path tokenization and target volume matching.
/// </summary>
public sealed record KnownVolumeInfo(string Alias, string? Label, string? Serial, string DriveLetter);

/// <summary>
/// Known folder roots and fixed volumes supplied by an <c>ICaptureSource</c> for canonical path tokenization.
/// </summary>
public sealed record TokenizationContext(
    IReadOnlyDictionary<KnownFolderToken, string> KnownFolders,
    IReadOnlyList<KnownVolumeInfo> FixedVolumes);

/// <summary>
/// Result of tokenizing configuration text, including all non-system volume aliases referenced in the content.
/// </summary>
public sealed record PathTokenizationResult(
    string TokenizedContent,
    IReadOnlyList<VolumeAliasRecord> ReferencedVolumes);

/// <summary>
/// Volume resolution plan mapping source volume aliases to target roots and listing any unresolved aliases.
/// </summary>
public sealed record VolumeRemapPlan(
    IReadOnlyDictionary<string, string> ResolvedRoots,
    IReadOnlyList<string> UnresolvedAliases);

internal static class PathTokenConventions
{
    internal const string FileUriPrefix = "file:///";
    internal const string VolumeTokenPrefix = "{{VOLUME:";
    internal const string ForeignVolumeTokenPrefix = "{{FOREIGN_VOLUME:";

    internal static string GetTokenString(KnownFolderToken token) => token switch
    {
        KnownFolderToken.AppData => "{{APPDATA}}",
        KnownFolderToken.LocalAppData => "{{LOCALAPPDATA}}",
        KnownFolderToken.UserProfile => "{{USERPROFILE}}",
        KnownFolderToken.ProgramData => "{{PROGRAMDATA}}",
        KnownFolderToken.ProgramFiles => "{{PROGRAMFILES}}",
        KnownFolderToken.ProgramFilesX86 => "{{PROGRAMFILESX86}}",
        KnownFolderToken.Windows => "{{WINDIR}}",
        _ => throw new ArgumentOutOfRangeException(nameof(token), token, "Unsupported known folder token.")
    };

    internal static bool TryParseKnownFolderToken(string tokenName, out KnownFolderToken token)
    {
        switch (tokenName)
        {
            case "APPDATA":
                token = KnownFolderToken.AppData;
                return true;
            case "LOCALAPPDATA":
                token = KnownFolderToken.LocalAppData;
                return true;
            case "USERPROFILE":
                token = KnownFolderToken.UserProfile;
                return true;
            case "PROGRAMDATA":
                token = KnownFolderToken.ProgramData;
                return true;
            case "PROGRAMFILES":
                token = KnownFolderToken.ProgramFiles;
                return true;
            case "PROGRAMFILESX86":
                token = KnownFolderToken.ProgramFilesX86;
                return true;
            case "WINDIR":
                token = KnownFolderToken.Windows;
                return true;
            default:
                token = default;
                return false;
        }
    }

    internal static bool TryExtractDriveLetter(string? value, out char driveLetter)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            driveLetter = default;
            return false;
        }

        var trimmed = value.Trim();
        if (!char.IsAsciiLetter(trimmed[0]))
        {
            driveLetter = default;
            return false;
        }

        if (trimmed.Length == 1 ||
            (trimmed.Length == 2 && trimmed[1] == ':') ||
            (trimmed.Length == 3 && trimmed[1] == ':' && (trimmed[2] == '\\' || trimmed[2] == '/')))
        {
            driveLetter = char.ToUpperInvariant(trimmed[0]);
            return true;
        }

        driveLetter = default;
        return false;
    }

    internal static string FormatDriveColon(char driveLetter) =>
        $"{char.ToUpperInvariant(driveLetter)}:";

    internal static string FormatDriveRoot(char driveLetter) =>
        $"{char.ToUpperInvariant(driveLetter)}:\\";

    internal static string NormalizeWindowsRoot(string rawPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawPath);

        var trimmed = rawPath.Trim();
        if (TryExtractDriveLetter(trimmed, out var driveLetter))
        {
            return FormatDriveColon(driveLetter);
        }

        var normalized = NormalizeSeparatorsToSingleBackslash(trimmed);
        return normalized.TrimEnd('\\');
    }

    internal static string NormalizeSeparatorsToSingleBackslash(string rawPath)
    {
        var replaced = rawPath.Replace('/', '\\');
        var isUnc = replaced.StartsWith(@"\\", StringComparison.Ordinal);

        var builder = new System.Text.StringBuilder(replaced.Length);
        if (isUnc)
        {
            builder.Append(@"\\");
        }

        var start = isUnc ? 2 : 0;
        var prevBackslash = false;
        for (var i = start; i < replaced.Length; i++)
        {
            var ch = replaced[i];
            if (ch == '\\')
            {
                if (!prevBackslash)
                {
                    builder.Append('\\');
                    prevBackslash = true;
                }
            }
            else
            {
                builder.Append(ch);
                prevBackslash = false;
            }
        }

        return builder.ToString();
    }
}

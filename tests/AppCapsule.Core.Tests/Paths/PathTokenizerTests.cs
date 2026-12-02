using AppCapsule.Core.Paths;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Tests.Paths;

public sealed class PathTokenizerTests
{
    private static TokenizationContext CreateSampleContext() => new(
        KnownFolders: new Dictionary<KnownFolderToken, string>
        {
            [KnownFolderToken.UserProfile] = @"C:\Users\Old",
            [KnownFolderToken.AppData] = @"C:\Users\Old\AppData\Roaming",
            [KnownFolderToken.LocalAppData] = @"C:\Users\Old\AppData\Local",
            [KnownFolderToken.ProgramData] = @"C:\ProgramData",
            [KnownFolderToken.ProgramFiles] = @"C:\Program Files",
            [KnownFolderToken.ProgramFilesX86] = @"C:\Program Files (x86)"
        },
        FixedVolumes:
        [
            new KnownVolumeInfo("Media", "WorkMedia", "ABCD-1234", "E:"),
            new KnownVolumeInfo("Scratch", "FastScratch", "EFGH-5678", @"G:\")
        ]);

    private static IReadOnlyDictionary<KnownFolderToken, string> CreateTargetFolders() =>
        new Dictionary<KnownFolderToken, string>
        {
            [KnownFolderToken.UserProfile] = @"C:\Users\New",
            [KnownFolderToken.AppData] = @"C:\Users\New\AppData\Roaming",
            [KnownFolderToken.LocalAppData] = @"C:\Users\New\AppData\Local",
            [KnownFolderToken.ProgramData] = @"C:\ProgramData",
            [KnownFolderToken.ProgramFiles] = @"D:\Apps",
            [KnownFolderToken.ProgramFilesX86] = @"D:\Apps (x86)"
        };

    [Fact]
    public void TokenizeAndDetokenize_HandlesAllFourPathRepresentations_WithoutDoubleEscaping()
    {
        var tokenizer = new PathTokenizer();
        var remapper = new VolumeRemapper();
        var context = CreateSampleContext();
        var targetFolders = CreateTargetFolders();
        var volumeRoots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Media"] = @"F:\"
        };

        // 1. Canonical TokenizePath checks longest-prefix ordering and secondary volume normalization.
        Assert.Equal(
            "{{APPDATA}}/App/a.txt",
            tokenizer.TokenizePath(@"C:\Users\Old\AppData\Roaming\App\a.txt", context));
        Assert.Equal(
            "{{LOCALAPPDATA}}/Cache/b.json",
            tokenizer.TokenizePath(@"C:\Users\Old\AppData\Local\Cache\b.json", context));
        Assert.Equal(
            "{{USERPROFILE}}/.gitconfig",
            tokenizer.TokenizePath(@"C:\Users\Old\.gitconfig", context));
        Assert.Equal(
            "{{PROGRAMFILESX86}}/Tool/tool.exe",
            tokenizer.TokenizePath(@"C:\Program Files (x86)\Tool\tool.exe", context));
        Assert.Equal(
            "{{VOLUME:Media}}/Assets/overlay.png",
            tokenizer.TokenizePath(@"E:\Assets\overlay.png", context));

        // 2. All four representations in text plus E:\Assets\overlay.png.
        const string input = """
            win=C:\Users\Old\AppData\Roaming\App\a.txt
            json={"p":"C:\\Users\\Old\\AppData\\Roaming\\App\\a.txt","media":"E:\\Assets\\overlay.png","bare":"C:\\Users\\Old\\AppData\\Roaming"}
            fwd=C:/Users/Old/AppData/Roaming/App/a.txt
            uri=file:///C:/Users/Old/AppData/Roaming/App/a.txt
            media=E:\Assets\overlay.png
            x86=C:\Program Files (x86)\Legacy\run.exe
            """;

        var tokenized = tokenizer.TokenizeText(input, context);

        Assert.DoesNotContain(@"C:\Users\Old", tokenized.TokenizedContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"C:\\Users\\Old", tokenized.TokenizedContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("C:/Users/Old", tokenized.TokenizedContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("{{USERPROFILE}}", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains(@"win={{APPDATA}}\App\a.txt", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("\"p\":\"{{APPDATA}}\\\\App\\\\a.txt\"", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("\"media\":\"{{VOLUME:Media}}\\\\Assets\\\\overlay.png\"", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("\"bare\":\"{{APPDATA}}\"", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("fwd={{APPDATA}}/App/a.txt", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("uri=file:///{{APPDATA}}/App/a.txt", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains(@"media={{VOLUME:Media}}\Assets\overlay.png", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains(@"x86={{PROGRAMFILESX86}}\Legacy\run.exe", tokenized.TokenizedContent, StringComparison.Ordinal);

        var referenced = Assert.Single(tokenized.ReferencedVolumes);
        Assert.Equal("Media", referenced.Alias);
        Assert.Equal("WorkMedia", referenced.VolumeLabel);
        Assert.Equal("ABCD-1234", referenced.VolumeSerial);
        Assert.Equal("E:", referenced.LastDriveLetter);

        var detokenized = remapper.DetokenizeText(
            tokenized.TokenizedContent,
            targetFolders,
            volumeRoots,
            PathRepresentation.AutoDetect);

        Assert.Contains(@"win=C:\Users\New\AppData\Roaming\App\a.txt", detokenized, StringComparison.Ordinal);
        Assert.Contains(
            "\"p\":\"C:\\\\Users\\\\New\\\\AppData\\\\Roaming\\\\App\\\\a.txt\"",
            detokenized,
            StringComparison.Ordinal);
        Assert.Contains(
            "\"media\":\"F:\\\\Assets\\\\overlay.png\"",
            detokenized,
            StringComparison.Ordinal);
        Assert.Contains(
            "\"bare\":\"C:\\\\Users\\\\New\\\\AppData\\\\Roaming\"",
            detokenized,
            StringComparison.Ordinal);
        Assert.Contains("fwd=C:/Users/New/AppData/Roaming/App/a.txt", detokenized, StringComparison.Ordinal);
        Assert.Contains("uri=file:///C:/Users/New/AppData/Roaming/App/a.txt", detokenized, StringComparison.Ordinal);
        Assert.Contains(@"media=F:\Assets\overlay.png", detokenized, StringComparison.Ordinal);
        Assert.Contains(@"x86=D:\Apps (x86)\Legacy\run.exe", detokenized, StringComparison.Ordinal);

        // Must never double-escape backslashes or double-prefix file:///.
        Assert.DoesNotContain(@"\\\\\\", detokenized, StringComparison.Ordinal);
        Assert.DoesNotContain(@"C:\\\\Users", detokenized, StringComparison.Ordinal);
        Assert.DoesNotContain("file:///file:///", detokenized, StringComparison.Ordinal);
    }

    [Fact]
    public void DetokenizeText_ExplicitRepresentations_ConvertCanonicalTokensWithoutDoubleEscaping()
    {
        var remapper = new VolumeRemapper();
        var targetFolders = CreateTargetFolders();
        var volumeRoots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Media"] = @"F:\MappedMedia",
            ["FOREIGN_E"] = @"D:\"
        };

        const string canonical = "{{APPDATA}}/App/a.txt|{{VOLUME:Media}}/Assets/overlay.png|{{FOREIGN_VOLUME:E}}/Raw/clip.mp4";

        Assert.Equal(
            @"C:\Users\New\AppData\Roaming\App\a.txt|F:\MappedMedia\Assets\overlay.png|D:\Raw\clip.mp4",
            remapper.DetokenizeText(canonical, targetFolders, volumeRoots, PathRepresentation.WindowsBackslash));

        Assert.Equal(
            @"C:\\Users\\New\\AppData\\Roaming\\App\\a.txt|F:\\MappedMedia\\Assets\\overlay.png|D:\\Raw\\clip.mp4",
            remapper.DetokenizeText(canonical, targetFolders, volumeRoots, PathRepresentation.JsonEscaped));

        Assert.Equal(
            "C:/Users/New/AppData/Roaming/App/a.txt|F:/MappedMedia/Assets/overlay.png|D:/Raw/clip.mp4",
            remapper.DetokenizeText(canonical, targetFolders, volumeRoots, PathRepresentation.ForwardSlash));

        Assert.Equal(
            "file:///C:/Users/New/AppData/Roaming/App/a.txt|file:///F:/MappedMedia/Assets/overlay.png|file:///D:/Raw/clip.mp4",
            remapper.DetokenizeText(canonical, targetFolders, volumeRoots, PathRepresentation.FileUri));

        Assert.Equal(
            "file:///C:/Users/New/AppData/Roaming/App/a.txt",
            remapper.DetokenizeText("file:///{{APPDATA}}/App/a.txt", targetFolders, volumeRoots, PathRepresentation.FileUri));

        // JSON escape boundary (\n) after JSON-escaped tail must not be rewritten into /n.
        Assert.Equal(
            """{"cmd":"C:/Users/New/AppData/Roaming/App/a.txt\n","keep":"{{UNKNOWN_VAR}}"}""",
            remapper.DetokenizeText(
                """{"cmd":"{{APPDATA}}\\App\\a.txt\n","keep":"{{UNKNOWN_VAR}}"}""",
                targetFolders,
                volumeRoots,
                PathRepresentation.ForwardSlash));
    }

    [Fact]
    public void TokenizeText_RespectsSegmentBoundariesAndCaseInsensitivity()
    {
        var tokenizer = new PathTokenizer();
        var context = new TokenizationContext(
            KnownFolders: new Dictionary<KnownFolderToken, string>
            {
                [KnownFolderToken.UserProfile] = @"C:\Users\Old",
                [KnownFolderToken.ProgramFiles] = @"C:\Program Files"
            },
            FixedVolumes: []);

        const string input = """
            match=c:\users\old\Config.ini
            partialUser=C:\Users\OldBackup\Config.ini
            partialProg=C:\Program Files (x86)\App\bin.exe
            embedded=myC:\Users\Old\Config.ini
            """;

        var result = tokenizer.TokenizeText(input, context);

        Assert.Contains(@"match={{USERPROFILE}}\Config.ini", result.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains(@"partialUser=C:\Users\OldBackup\Config.ini", result.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains(@"partialProg=C:\Program Files (x86)\App\bin.exe", result.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains(@"embedded=myC:\Users\Old\Config.ini", result.TokenizedContent, StringComparison.Ordinal);
    }

    [Fact]
    public void ResolveTargetVolumes_BlocksUnresolvedVolumesUntilExplicitlyMapped()
    {
        var remapper = new VolumeRemapper();

        var sourceVolumes = new[]
        {
            new VolumeAliasRecord
            {
                Alias = "Media",
                VolumeLabel = "WorkMedia",
                VolumeSerial = "AAAA-1111",
                LastDriveLetter = "E:"
            },
            new VolumeAliasRecord
            {
                Alias = "Projects",
                VolumeLabel = "OldProjects",
                VolumeSerial = "BBBB-2222",
                LastDriveLetter = "D:"
            },
            new VolumeAliasRecord
            {
                Alias = "Games",
                VolumeLabel = "UnlabeledMismatch",
                VolumeSerial = "CCCC-3333",
                LastDriveLetter = "G:"
            },
            new VolumeAliasRecord
            {
                Alias = "Archive",
                VolumeLabel = "ColdArchive",
                VolumeSerial = "DDDD-4444",
                LastDriveLetter = "H:"
            }
        };

        var targetVolumes = new[]
        {
            // Should match Media by NTFS Label ("WorkMedia"), NOT drive letter E: (which belongs to DecoyDrive).
            new KnownVolumeInfo("Decoy", "OtherLabel", "9999-9999", "E:"),
            new KnownVolumeInfo("TargetMedia", "WorkMedia", "7777-7777", "M:"),
            // Should match Projects by Volume Serial ("BBBB-2222") even though label & letter changed.
            new KnownVolumeInfo("TargetProjects", "NewProjects", "bbbb-2222", "P:"),
            // Should match Games by Drive Letter ("G:") when label & serial don't match.
            new KnownVolumeInfo("TargetGames", "DifferentGames", "8888-8888", "G:")
        };

        var unresolvedPlan = remapper.ResolveTargetVolumes(sourceVolumes, targetVolumes);

        Assert.Equal(@"M:\", unresolvedPlan.ResolvedRoots["Media"]);
        Assert.Equal(@"P:\", unresolvedPlan.ResolvedRoots["Projects"]);
        Assert.Equal(@"G:\", unresolvedPlan.ResolvedRoots["Games"]);
        Assert.False(unresolvedPlan.ResolvedRoots.ContainsKey("Archive"));
        Assert.Equal(["Archive"], unresolvedPlan.UnresolvedAliases);

        var overrides = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Archive"] = @"Z:\RestoredArchive",
            ["Games"] = @"X:\"
        };

        var resolvedPlan = remapper.ResolveTargetVolumes(sourceVolumes, targetVolumes, overrides);

        Assert.Empty(resolvedPlan.UnresolvedAliases);
        Assert.Equal(@"M:\", resolvedPlan.ResolvedRoots["Media"]);
        Assert.Equal(@"P:\", resolvedPlan.ResolvedRoots["Projects"]);
        Assert.Equal(@"X:\", resolvedPlan.ResolvedRoots["Games"]);
        Assert.Equal(@"Z:\RestoredArchive", resolvedPlan.ResolvedRoots["Archive"]);
    }

    [Fact]
    public void DetokenizeText_UncVolumeRoot_PreservesLeadingDoubleBackslashAcrossStyles()
    {
        var remapper = new VolumeRemapper();
        var targetFolders = CreateTargetFolders();
        var uncRoots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Media"] = @"\\nas\Media"
        };

        Assert.Equal(
            @"\\nas\Media\Assets\overlay.png",
            remapper.DetokenizeText(@"{{VOLUME:Media}}\Assets\overlay.png", targetFolders, uncRoots, PathRepresentation.AutoDetect));

        Assert.Equal(
            @"\\nas\Media\Assets\overlay.png",
            remapper.DetokenizeText("{{VOLUME:Media}}/Assets/overlay.png", targetFolders, uncRoots, PathRepresentation.WindowsBackslash));

        Assert.Equal(
            @"\\\\nas\\Media\\Assets\\overlay.png",
            remapper.DetokenizeText("{{VOLUME:Media}}/Assets/overlay.png", targetFolders, uncRoots, PathRepresentation.JsonEscaped));

        Assert.Equal(
            "//nas/Media/Assets/overlay.png",
            remapper.DetokenizeText("{{VOLUME:Media}}/Assets/overlay.png", targetFolders, uncRoots, PathRepresentation.ForwardSlash));

        Assert.Equal(
            "file://nas/Media/Assets/overlay.png",
            remapper.DetokenizeText("{{VOLUME:Media}}/Assets/overlay.png", targetFolders, uncRoots, PathRepresentation.FileUri));

        // JSON-escaped UNC root input must also normalize cleanly without quadruple backslashes.
        var jsonEscapedUncRoots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Media"] = @"\\\\nas\\Media"
        };
        Assert.Equal(
            @"\\nas\Media\Assets\overlay.png",
            remapper.DetokenizeText("{{VOLUME:Media}}/Assets/overlay.png", targetFolders, jsonEscapedUncRoots, PathRepresentation.WindowsBackslash));
    }

    [Fact]
    public void DetokenizeText_IniWithSectionHeaderAndQuotedToken_DetectsWindowsBackslashNotJsonEscaped()
    {
        var remapper = new VolumeRemapper();
        var targetFolders = CreateTargetFolders();
        var volumeRoots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Media"] = @"F:\"
        };

        const string ini = """
            [Paths]
            profile="{{USERPROFILE}}"
            assets="{{VOLUME:Media}}\Assets\overlay.png"
            """;

        var detokenizedIni = remapper.DetokenizeText(ini, targetFolders, volumeRoots, PathRepresentation.AutoDetect);

        Assert.Contains("profile=\"C:\\Users\\New\"", detokenizedIni, StringComparison.Ordinal);
        Assert.DoesNotContain("C:\\\\Users\\\\New", detokenizedIni, StringComparison.Ordinal);
        Assert.Contains("assets=\"F:\\Assets\\overlay.png\"", detokenizedIni, StringComparison.Ordinal);

        // Actual JSON array documents must still auto-detect as JsonEscaped.
        const string jsonArray = """
            [
              "{{USERPROFILE}}"
            ]
            """;
        var detokenizedJsonArray = remapper.DetokenizeText(jsonArray, targetFolders, volumeRoots, PathRepresentation.AutoDetect);
        Assert.Contains("\"C:\\\\Users\\\\New\"", detokenizedJsonArray, StringComparison.Ordinal);
    }

    [Fact]
    public void TokenizeAndDetokenize_WindowsDirectoryToken_RoundTripsAllFourFormats()
    {
        var tokenizer = new PathTokenizer();
        var remapper = new VolumeRemapper();
        var sourceFolders = new Dictionary<KnownFolderToken, string>
        {
            [KnownFolderToken.UserProfile] = @"C:\Users\Old",
            [KnownFolderToken.AppData] = @"C:\Users\Old\AppData\Roaming",
            [KnownFolderToken.LocalAppData] = @"C:\Users\Old\AppData\Local",
            [KnownFolderToken.ProgramData] = @"C:\ProgramData",
            [KnownFolderToken.ProgramFiles] = @"C:\Program Files",
            [KnownFolderToken.ProgramFilesX86] = @"C:\Program Files (x86)",
            [KnownFolderToken.Windows] = @"C:\Windows"
        };
        var context = new TokenizationContext(sourceFolders, []);

        Assert.Equal(
            "{{WINDIR}}/System32/drivers/etc/hosts",
            tokenizer.TokenizePath(@"C:\Windows\System32\drivers\etc\hosts", context));

        const string input = """
            win=C:\Windows\System32\drivers\etc\hosts
            json={"hosts":"C:\\Windows\\System32\\drivers\\etc\\hosts"}
            fwd=C:/Windows/System32/drivers/etc/hosts
            uri=file:///C:/Windows/System32/drivers/etc/hosts
            """;

        var tokenized = tokenizer.TokenizeText(input, context);
        Assert.Contains(@"win={{WINDIR}}\System32\drivers\etc\hosts", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("\"hosts\":\"{{WINDIR}}\\\\System32\\\\drivers\\\\etc\\\\hosts\"", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("fwd={{WINDIR}}/System32/drivers/etc/hosts", tokenized.TokenizedContent, StringComparison.Ordinal);
        Assert.Contains("uri=file:///{{WINDIR}}/System32/drivers/etc/hosts", tokenized.TokenizedContent, StringComparison.Ordinal);

        var targetFolders = new Dictionary<KnownFolderToken, string>(sourceFolders)
        {
            [KnownFolderToken.Windows] = @"D:\WinOS"
        };

        var detokenized = remapper.DetokenizeText(
            tokenized.TokenizedContent,
            targetFolders,
            new Dictionary<string, string>(),
            PathRepresentation.AutoDetect);

        Assert.Contains(@"win=D:\WinOS\System32\drivers\etc\hosts", detokenized, StringComparison.Ordinal);
        Assert.Contains("\"hosts\":\"D:\\\\WinOS\\\\System32\\\\drivers\\\\etc\\\\hosts\"", detokenized, StringComparison.Ordinal);
        Assert.Contains("fwd=D:/WinOS/System32/drivers/etc/hosts", detokenized, StringComparison.Ordinal);
        Assert.Contains("uri=file:///D:/WinOS/System32/drivers/etc/hosts", detokenized, StringComparison.Ordinal);
    }
}

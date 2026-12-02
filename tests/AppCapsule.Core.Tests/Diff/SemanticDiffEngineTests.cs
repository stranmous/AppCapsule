using AppCapsule.Core.Diff;
using AppCapsule.Core.Security;

namespace AppCapsule.Core.Tests.Diff;

public sealed class SemanticDiffEngineTests
{
    [Fact]
    public void ComputeNormalizedSha256_IgnoresExcludedNoiseKeysAndKeyReordering()
    {
        var normalizer = new SemanticNormalizer();
        var options = new SemanticNormalizationOptions(
            ExcludeKeys: ["window.zoomLevel", "telemetry.*", "**.lastOpened"],
            ExcludeSections: [],
            ExcludeValues: []);

        const string jsoncA = """
            {
              // User preference comment
              "editor": {
                "fontSize": 15,
                "tabSize": 4,
              },
              "window": {
                "zoomLevel": 1.25,
                "title": "${activeEditorShort}",
              },
              "telemetry": {
                "machineId": "abc-123",
                "nested": {
                  "sessionId": "sess-1"
                }
              },
              "workbench": {
                "colorTheme": "Default Dark+",
                "state": {
                  "lastOpened": "2026-11-30T10:00:00Z"
                }
              },
            }
            """;

        const string jsoncB = """
            {
              /* Reordered keys, no comments, different whitespace and excluded noise values */
              "workbench": {
                "state": {
                  "lastOpened": "2026-12-01T08:30:00Z"
                },
                "colorTheme": "Default Dark+"
              },
              "window": {
                "title": "${activeEditorShort}",
                "zoomLevel": -0.5
              },
              "editor": {
                "tabSize": 4,
                "fontSize": 15
              }
            }
            """;

        var hashA = normalizer.ComputeNormalizedSha256(jsoncA, SemanticFormat.Json, options);
        var hashB = normalizer.ComputeNormalizedSha256(jsoncB, SemanticFormat.Json, options);

        Assert.Equal(64, hashA.Length);
        Assert.Equal(hashA, hashB);

        var normalizedA = normalizer.Normalize(jsoncA, SemanticFormat.Json, options);
        var normalizedB = normalizer.Normalize(jsoncB, SemanticFormat.Json, options);
        Assert.Equal(normalizedA, normalizedB);
        Assert.DoesNotContain("zoomLevel", normalizedA, StringComparison.Ordinal);
        Assert.DoesNotContain("telemetry", normalizedA, StringComparison.Ordinal);
        Assert.DoesNotContain("lastOpened", normalizedA, StringComparison.Ordinal);

        // Flat dotted VS Code style keys ("window.zoomLevel") must also match exclusion rules.
        const string flatA = """
            {
              "window.zoomLevel": 2,
              "editor.fontSize": 14,
            }
            """;
        const string flatB = """
            {
              "editor.fontSize": 14,
              "window.zoomLevel": 0
            }
            """;

        Assert.Equal(
            normalizer.ComputeNormalizedSha256(flatA, SemanticFormat.Json, options),
            normalizer.ComputeNormalizedSha256(flatB, SemanticFormat.Json, options));
    }

    [Fact]
    public void DiffStructured_ReportsAddedModifiedRemovedKeys_RedactingScrubSentinel()
    {
        var engine = new SemanticDiffEngine();
        var options = new SemanticNormalizationOptions(
            ExcludeKeys: ["window.zoomLevel"],
            ExcludeSections: [],
            ExcludeValues: []);

        string oldJson = $$"""
            {
              "theme": "light",
              "window": {
                "zoomLevel": 1,
                "title": "OldTitle"
              },
              "legacyFlag": true,
              "unchangedSecret": "{{SecretScanner.ScrubSentinel}}",
              "removedSecret": "{{SecretScanner.ScrubSentinel}}",
              "api_key": "raw-old-secret",
              "dpapiSample": "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAu0u+0/00000="
            }
            """;

        string newJson = $$"""
            {
              "theme": "dark",
              "window": {
                "zoomLevel": 3,
                "title": "OldTitle"
              },
              "addedFeature": "enabled",
              "unchangedSecret": "{{SecretScanner.ScrubSentinel}}",
              "addedScrubbed": "{{SecretScanner.ScrubSentinel}}",
              "api_key": "raw-new-secret",
              "oauth_token": "live-oauth-token-999",
              "dpapiSample": "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAu0u+0/00000="
            }
            """;

        var changes = engine.DiffStructured(oldJson, newJson, SemanticFormat.Json, options);

        // Excluded key and unchanged secrets must not produce diff noise.
        Assert.DoesNotContain(changes, static c => c.Path.Contains("zoomLevel", StringComparison.Ordinal));
        Assert.DoesNotContain(changes, static c => c.Path == "window.title");
        Assert.DoesNotContain(changes, static c => c.Path == "unchangedSecret");
        Assert.DoesNotContain(changes, static c => c.Path == "dpapiSample");

        Assert.Contains(
            new DiffChange("theme", DiffChangeKind.Modified, "light", "dark"),
            changes);
        Assert.Contains(
            new DiffChange("legacyFlag", DiffChangeKind.Removed, "true", null),
            changes);
        Assert.Contains(
            new DiffChange("addedFeature", DiffChangeKind.Added, null, "enabled"),
            changes);
        Assert.Contains(
            new DiffChange("removedSecret", DiffChangeKind.Removed, SecretScanner.ScrubSentinel, null),
            changes);
        Assert.Contains(
            new DiffChange("addedScrubbed", DiffChangeKind.Added, null, SecretScanner.ScrubSentinel),
            changes);
        Assert.Contains(
            new DiffChange("api_key", DiffChangeKind.Modified, SecretScanner.ScrubSentinel, SecretScanner.ScrubSentinel),
            changes);
        Assert.Contains(
            new DiffChange("oauth_token", DiffChangeKind.Added, null, SecretScanner.ScrubSentinel),
            changes);

        foreach (var change in changes)
        {
            Assert.DoesNotContain("raw-old-secret", change.OldValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("raw-new-secret", change.NewValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("live-oauth-token-999", change.NewValue ?? string.Empty, StringComparison.Ordinal);
        }

        // Comparing a scrubbed snapshot against live secret on the same key must not fabricate drift or leak secrets.
        string scrubbedOld = $$"""{"api_key":"{{SecretScanner.ScrubSentinel}}","theme":"light"}""";
        const string liveNew = """{"api_key":"actual-live-secret","theme":"dark"}""";
        var liveChanges = engine.DiffStructured(scrubbedOld, liveNew, SemanticFormat.Json, SemanticNormalizationOptions.Empty);
        Assert.Single(liveChanges);
        Assert.Equal(new DiffChange("theme", DiffChangeKind.Modified, "light", "dark"), liveChanges[0]);
    }

    [Fact]
    public void DiffUnifiedLines_ProducesContextualHunks_ForPlainTextConfigs()
    {
        var engine = new SemanticDiffEngine();

        const string oldGitConfig = """
            [core]
            	autocrlf = input
            	editor = code --wait
            [user]
            	name = Alice
            	email = alice@example.com
            [alias]
            	st = status
            	co = checkout
            	br = branch
            	ci = commit
            	lg = log --oneline
            [pull]
            	rebase = false
            [push]
            	default = simple
            """;

        const string newGitConfig = """
            [core]
            	autocrlf = false
            	editor = code --wait
            [user]
            	name = Alice
            	email = alice@example.com
            [alias]
            	st = status
            	co = checkout
            	br = branch
            	ci = commit
            	lg = log --oneline
            [pull]
            	rebase = true
            [push]
            	default = current
            """;

        var lines = engine.DiffUnifiedLines(oldGitConfig, newGitConfig, contextLines: 2);

        Assert.NotEmpty(lines);
        // Edits in [core] (line 2) and [pull]/[push] (lines 13 & 15) are separated by > 4 unchanged lines -> 2 hunks.
        var hunkHeaders = lines.Where(static l => l.StartsWith("@@ ", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, hunkHeaders.Count);
        Assert.Equal("@@ -1,4 +1,4 @@", hunkHeaders[0]);
        Assert.Contains("-\tautocrlf = input", lines);
        Assert.Contains("+\tautocrlf = false", lines);
        Assert.Contains(" [core]", lines);
        Assert.Contains("-\trebase = false", lines);
        Assert.Contains("+\trebase = true", lines);
        Assert.Contains("-\tdefault = simple", lines);
        Assert.Contains("+\tdefault = current", lines);

        // Identical files with CRLF vs LF differences yield no unified diff hunks regardless of checkout EOL.
        var lfVersion = oldGitConfig.Replace("\r\n", "\n", StringComparison.Ordinal);
        var crlfVersion = lfVersion.Replace("\n", "\r\n", StringComparison.Ordinal);
        Assert.Empty(engine.DiffUnifiedLines(lfVersion, crlfVersion));

        // Zero context lines emits only hunk headers and +/- lines.
        var zeroContext = engine.DiffUnifiedLines("a\nb\nc\n", "a\nx\nc\n", contextLines: 0);
        Assert.Equal(["@@ -2,1 +2,1 @@", "-b", "+x"], zeroContext);
    }

    [Fact]
    public void NormalizeAndDiff_Ini_HandlesSortedSectionsKeysAndExclusions()
    {
        var normalizer = new SemanticNormalizer();
        var engine = new SemanticDiffEngine();
        var options = new SemanticNormalizationOptions(
            ExcludeKeys: ["General/LastVersion", "BasicWindow/geometry"],
            ExcludeSections: ["RecentFiles"],
            ExcludeValues: []);

        const string iniA = """
            ; OBS global config
            [RecentFiles]
            File1=C:\video1.mkv

            [General]
            Name = Studio
            LastVersion = 30.0.0

            [BasicWindow]
            geometry = AdnQywADAAAAAA...
            ShowToolbar = true
            """;

        const string iniB = """
            [BasicWindow]
            ShowToolbar=true
            geometry=DIFFERENT_GEOMETRY

            [General]
            LastVersion=31.0.0
            Name=Studio

            [RecentFiles]
            File1=D:\other.mkv
            File2=D:\second.mkv
            """;

        Assert.Equal(
            normalizer.ComputeNormalizedSha256(iniA, SemanticFormat.Ini, options),
            normalizer.ComputeNormalizedSha256(iniB, SemanticFormat.Ini, options));

        const string iniC = """
            [BasicWindow]
            ShowToolbar=false
            NewOption=42

            [General]
            Name=Studio
            """;

        var changes = engine.DiffStructured(iniB, iniC, SemanticFormat.Ini, options);
        Assert.Contains(new DiffChange("BasicWindow.ShowToolbar", DiffChangeKind.Modified, "true", "false"), changes);
        Assert.Contains(new DiffChange("BasicWindow.NewOption", DiffChangeKind.Added, null, "42"), changes);
        Assert.DoesNotContain(changes, static c => c.Path.Contains("RecentFiles", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(changes, static c => c.Path.Contains("LastVersion", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void NormalizeAndDiff_Xml_SortsAttributesAndElements_AndExcludesPaths()
    {
        var normalizer = new SemanticNormalizer();
        var engine = new SemanticDiffEngine();
        var options = new SemanticNormalizationOptions(
            ExcludeKeys: ["Config.Session.LastOpened"],
            ExcludeSections: [],
            ExcludeValues: []);

        const string xmlA = """
            <?xml version="1.0" encoding="utf-8"?>
            <Config z="last" a="first">
              <!-- comment -->
              <Session>
                <LastOpened>2026-11-30</LastOpened>
                <ActiveTab>1</ActiveTab>
              </Session>
              <Settings>
                <add key="beta" value="2" />
                <add key="alpha" value="1" />
                <Empty></Empty>
              </Settings>
            </Config>
            """;

        const string xmlB = """
            <Config a="first" z="last">
              <Settings>
                <Empty />
                <add value="1" key="alpha" />
                <add key="beta" value="2" />
              </Settings>
              <Session>
                <ActiveTab>1</ActiveTab>
                <LastOpened>2026-12-01</LastOpened>
              </Session>
            </Config>
            """;

        Assert.Equal(
            normalizer.ComputeNormalizedSha256(xmlA, SemanticFormat.Xml, options),
            normalizer.ComputeNormalizedSha256(xmlB, SemanticFormat.Xml, options));

        const string xmlC = """
            <Config a="first" z="changed">
              <Settings>
                <Empty />
                <add key="alpha" value="1" />
                <add key="beta" value="99" />
              </Settings>
              <Session>
                <ActiveTab>1</ActiveTab>
                <Mode>Dark</Mode>
              </Session>
            </Config>
            """;

        var changes = engine.DiffStructured(xmlB, xmlC, SemanticFormat.Xml, options);
        Assert.Contains(new DiffChange("Config.@z", DiffChangeKind.Modified, "last", "changed"), changes);
        Assert.Contains(new DiffChange("Config.Settings.add[beta].@value", DiffChangeKind.Modified, "2", "99"), changes);
        Assert.Contains(new DiffChange("Config.Session.Mode", DiffChangeKind.Added, null, "Dark"), changes);
        Assert.DoesNotContain(changes, static c => c.Path.Contains("LastOpened", StringComparison.Ordinal));
    }

    [Fact]
    public void NormalizeAndDiff_RegistryAndSqliteKv_ExcludesNoiseValuesAndSortsDeterministically()
    {
        var normalizer = new SemanticNormalizer();
        var engine = new SemanticDiffEngine();

        var regOptions = new SemanticNormalizationOptions(
            ExcludeKeys: [],
            ExcludeSections: [],
            ExcludeValues: ["LastDir", "FM\\PanelPath*"]);

        const string regJsonA = """
            {
              "RootPath": "HKCU\\Software\\7-Zip",
              "Keys": {
                "FM": [
                  { "Name": "ShowDots", "Kind": "DWord", "ValueData": "1" },
                  { "Name": "PanelPath0", "Kind": "String", "ValueData": "C:\\TempA" },
                  { "Name": "LastDir", "Kind": "String", "ValueData": "D:\\Old" }
                ],
                "": [
                  { "Name": "Lang", "Kind": "String", "ValueData": "en" }
                ]
              }
            }
            """;

        const string regJsonB = """
            {
              "RootPath": "HKCU\\Software\\7-Zip",
              "Keys": {
                "": [
                  { "Name": "Lang", "Kind": "String", "ValueData": "en" }
                ],
                "fm": [
                  { "Name": "LastDir", "Kind": "String", "ValueData": "E:\\New" },
                  { "Name": "PanelPath0", "Kind": "String", "ValueData": "C:\\TempB" },
                  { "Name": "showdots", "Kind": "DWord", "ValueData": "1" }
                ]
              }
            }
            """;

        Assert.Equal(
            normalizer.ComputeNormalizedSha256(regJsonA, SemanticFormat.Registry, regOptions),
            normalizer.ComputeNormalizedSha256(regJsonB, SemanticFormat.Registry, regOptions));

        const string regJsonC = """
            {
              "RootPath": "HKCU\\Software\\7-Zip",
              "Keys": {
                "": [
                  { "Name": "Lang", "Kind": "String", "ValueData": "fr" }
                ],
                "FM": [
                  { "Name": "ShowDots", "Kind": "DWord", "ValueData": "1" },
                  { "Name": "ApiSecret", "Kind": "String", "ValueData": "secret-val" }
                ]
              }
            }
            """;

        var regChanges = engine.DiffStructured(regJsonA, regJsonC, SemanticFormat.Registry, regOptions);
        Assert.Contains(new DiffChange("Lang", DiffChangeKind.Modified, "en", "fr"), regChanges);
        Assert.Contains(new DiffChange("FM.ApiSecret", DiffChangeKind.Added, null, SecretScanner.ScrubSentinel), regChanges);

        var sqliteOptions = new SemanticNormalizationOptions(
            ExcludeKeys: ["history.*", "telemetry/*"],
            ExcludeSections: [],
            ExcludeValues: []);

        const string sqliteA = """
            {
              "workbench.colorTheme": "Default Dark+",
              "history.recentlyOpenedPathsList": "{\"entries\":[\"a\"]}",
              "telemetry/lastRun": "2026-11-30"
            }
            """;

        const string sqliteB = """
            {
              "telemetry/lastRun": "2026-12-01",
              "history.recentlyOpenedPathsList": "{\"entries\":[\"b\"]}",
              "workbench.colorTheme": "Default Dark+"
            }
            """;

        Assert.Equal(
            normalizer.ComputeNormalizedSha256(sqliteA, SemanticFormat.SqliteKv, sqliteOptions),
            normalizer.ComputeNormalizedSha256(sqliteB, SemanticFormat.SqliteKv, sqliteOptions));

        const string sqliteC = """
            {
              "workbench.colorTheme": "Monokai",
              "editor.fontSize": "15"
            }
            """;

        var sqliteChanges = engine.DiffStructured(sqliteA, sqliteC, SemanticFormat.SqliteKv, sqliteOptions);
        Assert.Contains(new DiffChange("workbench.colorTheme", DiffChangeKind.Modified, "Default Dark+", "Monokai"), sqliteChanges);
        Assert.Contains(new DiffChange("editor.fontSize", DiffChangeKind.Added, null, "15"), sqliteChanges);
        Assert.DoesNotContain(sqliteChanges, static c => c.Path.StartsWith("history.", StringComparison.Ordinal));
    }

    [Fact]
    public void NormalizeAndDiff_HandlesJsonEdgeCasesRegTextAndLargeUnifiedDiff()
    {
        var normalizer = new SemanticNormalizer();
        var engine = new SemanticDiffEngine();

        // 1. JSON array globs, emptied-object pruning vs explicit empty {}, and string/number disambiguation.
        var jsonOpts = new SemanticNormalizationOptions(["servers[*].lastPing", "ephemeral.temp"], [], []);
        const string jsonOld = """
            {
              "emptyExplicit": {},
              "ephemeral": { "temp": 123 },
              "port": 8080,
              "servers": [
                { "host": "a.local", "lastPing": 10 },
                { "host": "b.local", "lastPing": 20 }
              ]
            }
            """;
        const string jsonNew = """
            {
              "emptyExplicit": {},
              "port": "8080",
              "servers": [
                { "host": "b.local", "lastPing": 99 },
                { "host": "a.local", "lastPing": 88 }
              ]
            }
            """;
        const string jsonSameOrder = """
            {
              "emptyExplicit": {},
              "port": 8080,
              "servers": [
                { "host": "a.local", "lastPing": 999 },
                { "host": "b.local", "lastPing": 888 }
              ]
            }
            """;

        Assert.Equal(
            normalizer.ComputeNormalizedSha256(jsonOld, SemanticFormat.Json, jsonOpts),
            normalizer.ComputeNormalizedSha256(jsonSameOrder, SemanticFormat.Json, jsonOpts));

        var portChanges = engine.DiffStructured(jsonOld, jsonNew, SemanticFormat.Json, jsonOpts);
        Assert.Contains(new DiffChange("port", DiffChangeKind.Modified, "8080", "\"8080\""), portChanges);

        // 2. Windows .reg text format normalization & diffing.
        var regOpts = new SemanticNormalizationOptions([], [], ["MRU*"]);
        const string regOld = """
            Windows Registry Editor Version 5.00

            [HKEY_CURRENT_USER\Software\Example]
            "Theme"="Light"
            "MRU0"="file1.txt"
            "ApiToken"="secret-reg-1"
            """;
        const string regNew = """
            Windows Registry Editor Version 5.00

            [HKEY_CURRENT_USER\Software\Example]
            "MRU0"="file2.txt"
            "Theme"="Dark"
            "ApiToken"="secret-reg-2"
            """;

        var regDiff = engine.DiffStructured(regOld, regNew, SemanticFormat.Registry, regOpts);
        Assert.Contains(
            new DiffChange("HKEY_CURRENT_USER.Software.Example.Theme", DiffChangeKind.Modified, "Light", "Dark"),
            regDiff);
        Assert.Contains(
            new DiffChange(
                "HKEY_CURRENT_USER.Software.Example.ApiToken",
                DiffChangeKind.Modified,
                SecretScanner.ScrubSentinel,
                SecretScanner.ScrubSentinel),
            regDiff);
        Assert.DoesNotContain(regDiff, static c => c.Path.Contains("MRU", StringComparison.OrdinalIgnoreCase));

        // 3. Large plain-text diff (> 2050 differing lines) exercises Hirschberg linear-space LCS fallback.
        var largeOld = string.Join('\n', Enumerable.Range(1, 2100).Select(i => $"old-line-{i}"));
        var largeNew = string.Join('\n', Enumerable.Range(1, 2100).Select(i => i == 1050 ? "shared-anchor" : $"new-line-{i}"));
        var largeDiff = engine.DiffUnifiedLines(largeOld, largeNew, contextLines: 1);
        Assert.NotEmpty(largeDiff);
        Assert.Contains("-old-line-1", largeDiff);
        Assert.Contains("+shared-anchor", largeDiff);

        // 4. PlainText normalization strips BOM and normalizes CRLF -> LF.
        Assert.Equal(
            "line1\nline2\nline3",
            normalizer.Normalize("\uFEFFline1\r\nline2\rline3", SemanticFormat.PlainText, SemanticNormalizationOptions.Empty));

        // 5. Empty-to-nonempty and nonempty-to-empty unified diffs.
        Assert.Equal(["@@ -0,0 +1,2 @@", "+first", "+second"], engine.DiffUnifiedLines("", "first\nsecond\n"));
        Assert.Equal(["@@ -1,2 +0,0 @@", "-first", "-second"], engine.DiffUnifiedLines("first\nsecond\n", ""));
    }

    [Fact]
    public void DiffStructured_PlainText_RedactsMultilinePemPrivateKeyAndTrailingSecrets_WithoutLineMisalignment()
    {
        var engine = new SemanticDiffEngine();

        const string oldPlain = """
            host = example.com
            user = alice
            """;

        const string newPlain = """
            host = example.com
            -----BEGIN OPENSSH PRIVATE KEY-----
            b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
            QyNTUxOQAAACBExampleSecretKeyMaterialLine2AAAAAAAAAAAAAAAAAAAAAAAAAAAA
            AAAACkFsaWNlQGhvc3QBAg==
            -----END OPENSSH PRIVATE KEY-----
            api_key = second-secret
            user = bob
            """;

        var changes = engine.DiffStructured(oldPlain, newPlain, SemanticFormat.PlainText, SemanticNormalizationOptions.Empty);

        Assert.NotEmpty(changes);
        Assert.Contains(
            new DiffChange("line:2", DiffChangeKind.Modified, "user = alice", SecretScanner.ScrubSentinel),
            changes);
        Assert.Contains(
            new DiffChange("line:8", DiffChangeKind.Added, null, "user = bob"),
            changes);

        foreach (var change in changes)
        {
            Assert.DoesNotContain("BEGIN OPENSSH PRIVATE KEY", change.NewValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("END OPENSSH PRIVATE KEY", change.NewValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("b3BlbnNzaC1rZXktdjE", change.NewValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("ExampleSecretKeyMaterialLine2", change.NewValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("AAAACkFsaWNlQGhvc3QBAg==", change.NewValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("second-secret", change.NewValue ?? string.Empty, StringComparison.Ordinal);
        }

        // Also verify removal of a multi-line PEM + trailing secret never leaks raw lines via OldValue.
        var removalChanges = engine.DiffStructured(newPlain, oldPlain, SemanticFormat.PlainText, SemanticNormalizationOptions.Empty);
        Assert.NotEmpty(removalChanges);
        foreach (var change in removalChanges)
        {
            Assert.DoesNotContain("BEGIN OPENSSH PRIVATE KEY", change.OldValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("END OPENSSH PRIVATE KEY", change.OldValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("b3BlbnNzaC1rZXktdjE", change.OldValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("ExampleSecretKeyMaterialLine2", change.OldValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("AAAACkFsaWNlQGhvc3QBAg==", change.OldValue ?? string.Empty, StringComparison.Ordinal);
            Assert.DoesNotContain("second-secret", change.OldValue ?? string.Empty, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void DiffStructured_QuotedIniAndPlainTextScrubbedSnapshots_DoNotEmitSpuriousDriftAgainstLiveSecrets()
    {
        var engine = new SemanticDiffEngine();

        // Quoted INI scrubbed snapshot vs active live secret.
        string oldQuotedIni = $"""
            [Auth]
            api_key="{SecretScanner.ScrubSentinel}"
            theme="light"
            """;
        const string newLiveIni = """
            [Auth]
            api_key="live-tok"
            theme="dark"
            """;

        var iniChanges = engine.DiffStructured(oldQuotedIni, newLiveIni, SemanticFormat.Ini, SemanticNormalizationOptions.Empty);
        var iniChange = Assert.Single(iniChanges);
        Assert.Equal(new DiffChange("Auth.theme", DiffChangeKind.Modified, "\"light\"", "\"dark\""), iniChange);

        // Unquoted/different-secret INI still reports Modified (redacted) when neither side is ScrubSentinel.
        const string oldRawIni = """
            [Auth]
            api_key="raw-secret-a"
            """;
        const string newRawIni = """
            [Auth]
            api_key="raw-secret-b"
            """;
        var rawIniChanges = engine.DiffStructured(oldRawIni, newRawIni, SemanticFormat.Ini, SemanticNormalizationOptions.Empty);
        Assert.Equal(
            [new DiffChange("Auth.api_key", DiffChangeKind.Modified, SecretScanner.ScrubSentinel, SecretScanner.ScrubSentinel)],
            rawIniChanges);

        // PlainText scrubbed snapshot vs active live secret.
        string oldPlain = $"""
            api_key = {SecretScanner.ScrubSentinel}
            theme = light
            """;
        const string newPlain = """
            api_key = live-tok
            theme = dark
            """;

        var plainChanges = engine.DiffStructured(oldPlain, newPlain, SemanticFormat.PlainText, SemanticNormalizationOptions.Empty);
        var plainChange = Assert.Single(plainChanges);
        Assert.Equal(new DiffChange("line:2", DiffChangeKind.Modified, "theme = light", "theme = dark"), plainChange);

        // Two distinct un-scrubbed raw secrets in PlainText still report Modified (redacted).
        var rawPlainChanges = engine.DiffStructured(
            "api_key = secret-A\n",
            "api_key = secret-B\n",
            SemanticFormat.PlainText,
            SemanticNormalizationOptions.Empty);
        Assert.Equal(
            [new DiffChange("line:1", DiffChangeKind.Modified, SecretScanner.ScrubSentinel, SecretScanner.ScrubSentinel)],
            rawPlainChanges);
    }
}

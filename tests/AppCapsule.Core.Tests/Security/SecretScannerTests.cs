using System.Text;
using AppCapsule.Core.Security;

namespace AppCapsule.Core.Tests.Security;

public sealed class SecretScannerTests
{
    [Fact]
    public void ScanAndScrubStructuredText_ReplacesDpapiHexBase64ChromiumAndTokenKeys_PreservingSiblings()
    {
        const string jsonc = """
            {
              // Preserve user comment and trailing commas
              "theme": "dark",
              "version": "v10.2.1",
              "use_oauth": false,
              "empty_token": "",
              "dpapiBase64": "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAu0u+0/00000=",
              "dpapiAltByte20": "AQAAANCMnd8BFdERjHoAwE/Cl+tBAAAAu0u+0/00000=",
              "dpapiHex": "01000000D08C9DDF0115D1118C7A00C04FC297EB01000000",
              "os_crypt": {
                "encrypted_key": "RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6wEAAAA="
              },
              "safeStorage": "v10AbCdEfGhIjKlMnOpQr==",
              "safeStorageV20": "v20ZyXwVuTsRqPoNmLkJi==",
              "api_key": "sk-live-secret-12345",
              "nested": {
                "refresh_token": "rt-99999",
                "fontSize": 15,
              },
              "oauth": {
                "enabled": false,
                "label": "WorkAccount",
              },
              "tokens": ["tok-1", "tok-2"],
            }
            """;

        var result = new SecretScanner().ScanAndScrubStructuredText(jsonc, SecretScanFormat.Json);

        Assert.True(result.WasModified);
        Assert.False(result.ContainsRawPrivateKey);
        Assert.Equal(10, result.Findings.Count);

        // Scrubbed fields contain the exact sentinel.
        Assert.Contains($"\"dpapiBase64\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"dpapiAltByte20\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"dpapiHex\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"encrypted_key\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"safeStorage\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"safeStorageV20\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"api_key\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"refresh_token\": \"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"tokens\": [\"{SecretScanner.ScrubSentinel}\", \"{SecretScanner.ScrubSentinel}\"]", result.ScrubbedText, StringComparison.Ordinal);

        // Sibling keys, comments, booleans, empty strings, nested non-secret labels, and semver values remain intact.
        Assert.Contains("// Preserve user comment and trailing commas", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"theme\": \"dark\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"version\": \"v10.2.1\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"use_oauth\": false", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"empty_token\": \"\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"fontSize\": 15,", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"label\": \"WorkAccount\"", result.ScrubbedText, StringComparison.Ordinal);

        // Idempotent on already-scrubbed content.
        var rescan = new SecretScanner().ScanAndScrubStructuredText(result.ScrubbedText, SecretScanFormat.Json);
        Assert.False(rescan.WasModified);
        Assert.Empty(rescan.Findings);
    }

    [Fact]
    public void ScanAndScrubStructuredText_HandlesIniXmlRegistryAndPlainTextFormats()
    {
        var scanner = new SecretScanner();

        const string ini = """
            ; keep comment
            [Auth]
            oauth=ya29.secret-token
            empty_secret=
            user=alice
            [Crypto]
            blob=AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA
            """;

        var iniResult = scanner.ScanAndScrubStructuredText(ini, SecretScanFormat.Ini);
        Assert.True(iniResult.WasModified);
        Assert.Contains("; keep comment", iniResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"oauth={SecretScanner.ScrubSentinel}", iniResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("empty_secret=", iniResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("user=alice", iniResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"blob={SecretScanner.ScrubSentinel}", iniResult.ScrubbedText, StringComparison.Ordinal);

        const string xml = """
            <?xml version="1.0" encoding="utf-8"?>
            <Config>
              <!-- keep xml comment -->
              <Theme>Dark</Theme>
              <ApiKey>secret-xml-key</ApiKey>
              <add key="password" value="p@ssw0rd!" />
              <EmptySecret></EmptySecret>
            </Config>
            """;

        var xmlResult = scanner.ScanAndScrubStructuredText(xml, SecretScanFormat.Xml);
        Assert.True(xmlResult.WasModified);
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"utf-8\"?>", xmlResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("<!-- keep xml comment -->", xmlResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("<Theme>Dark</Theme>", xmlResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"<ApiKey>{SecretScanner.ScrubSentinel}</ApiKey>", xmlResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"value=\"{SecretScanner.ScrubSentinel}\"", xmlResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("<EmptySecret></EmptySecret>", xmlResult.ScrubbedText, StringComparison.Ordinal);

        const string reg = """
            Windows Registry Editor Version 5.00

            [HKEY_CURRENT_USER\Software\ExampleApp]
            "DisplayName"="Example App"
            "RefreshToken"="rt-reg-123"
            "ProtectedBlob"=hex:01,00,00,00,d0,8c,9d,df,01,15,d1,11,8c,7a,00,c0,\
              4f,c2,97,eb,01,00,00,00
            """;

        var regResult = scanner.ScanAndScrubStructuredText(reg, SecretScanFormat.Registry);
        Assert.True(regResult.WasModified);
        Assert.Contains("\"DisplayName\"=\"Example App\"", regResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"RefreshToken\"=\"{SecretScanner.ScrubSentinel}\"", regResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"ProtectedBlob\"=\"{SecretScanner.ScrubSentinel}\"", regResult.ScrubbedText, StringComparison.Ordinal);
        Assert.DoesNotContain("4f,c2,97,eb", regResult.ScrubbedText, StringComparison.OrdinalIgnoreCase);

        const string plainText = """
            HOST=example.com
            API_KEY=plain-secret-value
            note: see AQAAANCMnd8BFdERjHoAwE/Cl+sAAAA for old blob
            """;

        var plainResult = scanner.ScanAndScrubStructuredText(plainText, SecretScanFormat.PlainText);
        Assert.True(plainResult.WasModified);
        Assert.Contains("HOST=example.com", plainResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"API_KEY={SecretScanner.ScrubSentinel}", plainResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"note: see {SecretScanner.ScrubSentinel} for old blob", plainResult.ScrubbedText, StringComparison.Ordinal);

        const string bomJson = "\uFEFF{\"password\":\"hunter2\",\"safe\":\"ok\"}";
        var bomResult = scanner.ScanAndScrubStructuredText(bomJson, SecretScanFormat.Json);
        Assert.True(bomResult.WasModified);
        Assert.Equal($"\uFEFF{{\"password\":\"{SecretScanner.ScrubSentinel}\",\"safe\":\"ok\"}}", bomResult.ScrubbedText);
    }

    [Fact]
    public void ScanBytes_FlagsPemPrivateKey_AsRawPrivateKey()
    {
        var scanner = new SecretScanner();

        var pemBytes = Encoding.UTF8.GetBytes("""
            -----BEGIN OPENSSH PRIVATE KEY-----
            b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
            -----END OPENSSH PRIVATE KEY-----
            """);

        var pemResult = scanner.ScanBytes(pemBytes, "{{USERPROFILE}}/.ssh/id_ed25519");
        Assert.True(pemResult.WasModified);
        Assert.True(pemResult.ContainsRawPrivateKey);
        var pemFinding = Assert.Single(pemResult.Findings);
        Assert.True(pemFinding.IsRawPrivateKey);
        Assert.Equal("{{USERPROFILE}}/.ssh/id_ed25519", pemFinding.Location);
        Assert.Contains(SecretScanner.ScrubSentinel, pemResult.ScrubbedText, StringComparison.Ordinal);
        Assert.DoesNotContain("b3BlbnNzaC1rZXktdjE", pemResult.ScrubbedText, StringComparison.Ordinal);

        // Public keys must NOT be flagged as private keys.
        var pubBytes = Encoding.UTF8.GetBytes("""
            -----BEGIN PUBLIC KEY-----
            MCowBQYDK2VwAyEA1234567890
            -----END PUBLIC KEY-----
            """);
        var pubResult = scanner.ScanBytes(pubBytes, "{{USERPROFILE}}/.ssh/id_ed25519.pub");
        Assert.False(pubResult.WasModified);
        Assert.False(pubResult.ContainsRawPrivateKey);
        Assert.Empty(pubResult.Findings);

        // Raw DPAPI binary header & Chromium v11 binary blob.
        byte[] dpapiRaw =
        [
            0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF,
            0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0,
            0x4F, 0xC2, 0x97, 0xEB, 0x01, 0x00, 0x00, 0x00
        ];
        var dpapiResult = scanner.ScanBytes(dpapiRaw, "vault/secret.bin");
        Assert.True(dpapiResult.WasModified);
        Assert.False(dpapiResult.ContainsRawPrivateKey);
        Assert.Equal(SecretScanner.ScrubSentinel, dpapiResult.ScrubbedText);
        Assert.Single(dpapiResult.Findings);

        byte[] v11Raw = [.. "v11"u8, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
        var v11Result = scanner.ScanBytes(v11Raw, "app/token.bin");
        Assert.True(v11Result.WasModified);
        Assert.False(v11Result.ContainsRawPrivateKey);
        Assert.Equal(SecretScanner.ScrubSentinel, v11Result.ScrubbedText);
        Assert.Single(v11Result.Findings);

        // Benign binary bytes must pass cleanly.
        byte[] pngHeader = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D];
        var pngResult = scanner.ScanBytes(pngHeader, "assets/icon.png");
        Assert.False(pngResult.WasModified);
        Assert.False(pngResult.ContainsRawPrivateKey);
        Assert.Empty(pngResult.Findings);
    }

    [Fact]
    public void ScanAndScrubStructuredText_XmlKeyValueWithPemPrivateKey_FlagsIsRawPrivateKey()
    {
        const string xml = """
            <Config>
              <add key="private_key" value="-----BEGIN OPENSSH PRIVATE KEY-----&#10;b3BlbnNzaC1rZXktdjE=-----END OPENSSH PRIVATE KEY-----" />
              <Setting name="private_key">-----BEGIN RSA PRIVATE KEY-----
            MIIEowIBAAKCAQEA
            -----END RSA PRIVATE KEY-----</Setting>
            </Config>
            """;

        var result = new SecretScanner().ScanAndScrubStructuredText(xml, SecretScanFormat.Xml);

        Assert.True(result.WasModified);
        Assert.True(result.ContainsRawPrivateKey);
        Assert.Equal(2, result.Findings.Count);
        Assert.All(result.Findings, finding =>
        {
            Assert.True(finding.IsRawPrivateKey);
            Assert.Equal("PemPrivateKey", finding.RuleName);
        });
        Assert.Contains($"value=\"{SecretScanner.ScrubSentinel}\"", result.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"<Setting name=\"private_key\">{SecretScanner.ScrubSentinel}</Setting>", result.ScrubbedText, StringComparison.Ordinal);
    }

    [Fact]
    public void ScanAndScrubStructuredText_PreservesNonBase64V10PathsAndUrls_WhileScrubbingChromiumTokens()
    {
        var scanner = new SecretScanner();

        const string json = """
            {
              "relPath": "v10\\settings.json",
              "apiRoute": "v10/api/users",
              "apiV2Route": "v10/api/v2/users",
              "apiV2ListRoute": "v10/api/v2/users/lists/",
              "apiLongRoute": "v10/api/users/list",
              "apiLowerRoute": "v10/api/users/list/",
              "kebabTag": "v10-release-notes",
              "realV10": "v10AbCdEfGhIjKlMnOpQr==",
              "realV11": "v11AbCdEfGhIjKlMnOpQr==",
              "realV20": "v20ZyXwVuTsRqPoNmLkJi==",
              "realV10Slash": "v10/9fK2mP8qR1sT4uV7wXyzA==",
              "realV10Url": "v10_aB-cDeFgHiJkLmNoPqR",
              "b64Wrapped": "djEwAQIDBAUGBwgJCgsMDQ=="
            }
            """;

        var jsonResult = scanner.ScanAndScrubStructuredText(json, SecretScanFormat.Json);

        Assert.True(jsonResult.WasModified);
        Assert.Equal(6, jsonResult.Findings.Count);
        Assert.Contains("\"relPath\": \"v10\\\\settings.json\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"apiRoute\": \"v10/api/users\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"apiV2Route\": \"v10/api/v2/users\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"apiV2ListRoute\": \"v10/api/v2/users/lists/\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"apiLongRoute\": \"v10/api/users/list\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"apiLowerRoute\": \"v10/api/users/list/\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("\"kebabTag\": \"v10-release-notes\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"realV10\": \"{SecretScanner.ScrubSentinel}\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"realV11\": \"{SecretScanner.ScrubSentinel}\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"realV20\": \"{SecretScanner.ScrubSentinel}\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"realV10Slash\": \"{SecretScanner.ScrubSentinel}\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"realV10Url\": \"{SecretScanner.ScrubSentinel}\"", jsonResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"b64Wrapped\": \"{SecretScanner.ScrubSentinel}\"", jsonResult.ScrubbedText, StringComparison.Ordinal);

        const string plain = """
            route=v10/api/users
            path=v10\settings.json
            cipher=v10AbCdEfGhIjKlMnOpQr==
            dpapi=AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA
            """;
        var plainResult = scanner.ScanAndScrubStructuredText(plain, SecretScanFormat.PlainText);
        Assert.True(plainResult.WasModified);
        Assert.Equal(2, plainResult.Findings.Count);
        Assert.Contains("route=v10/api/users", plainResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains(@"path=v10\settings.json", plainResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"cipher={SecretScanner.ScrubSentinel}", plainResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"dpapi={SecretScanner.ScrubSentinel}", plainResult.ScrubbedText, StringComparison.Ordinal);
    }

    [Fact]
    public void SecretScanner_ScrubsAllDpapiPrefixedBase64Nibbles_AndHandlesUtf8BomXmlAndReg()
    {
        var scanner = new SecretScanner();

        // Test all 16 byte-25 low-2-bit symbols (wxyz0-9+/_-) in inline DPAPI-prefixed Base64 blobs.
        var suffixes = new[] { 'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/', '-', '_' };
        foreach (var sym in suffixes)
        {
            var blob = $"RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6{sym}EAAAA=";
            var plain = $"token_blob={blob}\ninline=see {blob} end\n";
            var res = scanner.ScanAndScrubStructuredText(plain, SecretScanFormat.PlainText);
            Assert.True(res.WasModified, $"Failed to scrub DPAPI-prefixed Base64 blob with char '{sym}'.");
            Assert.DoesNotContain(blob, res.ScrubbedText, StringComparison.Ordinal);
            Assert.Equal(2, res.Findings.Count);
        }

        // UTF-8 BOM-prefixed XML bytes must parse via ScanXml (preserving Theme & comments, scrubbing ApiKey).
        const string rawXml = """
            <?xml version="1.0" encoding="utf-8"?>
            <Config>
              <!-- keep comment -->
              <Theme>Dark</Theme>
              <ApiKey>bom-xml-secret</ApiKey>
              <add key="password" value="bom-xml-pw" />
            </Config>
            """;
        var bomXmlBytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(rawXml)).ToArray();
        var xmlByteResult = scanner.ScanBytes(bomXmlBytes, "{{APPDATA}}/BomApp/config.xml");

        Assert.True(xmlByteResult.WasModified);
        Assert.Equal(2, xmlByteResult.Findings.Count);
        Assert.Contains(xmlByteResult.Findings, f => f.Location == "{{APPDATA}}/BomApp/config.xml:/Config/ApiKey");
        Assert.Contains("<Theme>Dark</Theme>", xmlByteResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains("<!-- keep comment -->", xmlByteResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"<ApiKey>{SecretScanner.ScrubSentinel}</ApiKey>", xmlByteResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"value=\"{SecretScanner.ScrubSentinel}\"", xmlByteResult.ScrubbedText, StringComparison.Ordinal);
        Assert.DoesNotContain("bom-xml-secret", xmlByteResult.ScrubbedText, StringComparison.Ordinal);
        _ = System.Xml.Linq.XDocument.Parse(xmlByteResult.ScrubbedText);

        // UTF-8 BOM-prefixed .reg bytes must parse cleanly and scrub RefreshToken.
        const string rawReg = """
            Windows Registry Editor Version 5.00

            [HKEY_CURRENT_USER\Software\BomApp]
            "DisplayName"="Bom App"
            "RefreshToken"="bom-reg-secret"
            """;
        var bomRegBytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(rawReg)).ToArray();
        var regByteResult = scanner.ScanBytes(bomRegBytes, "{{APPDATA}}/BomApp/settings.reg");
        Assert.True(regByteResult.WasModified);
        Assert.Contains("\"DisplayName\"=\"Bom App\"", regByteResult.ScrubbedText, StringComparison.Ordinal);
        Assert.Contains($"\"RefreshToken\"=\"{SecretScanner.ScrubSentinel}\"", regByteResult.ScrubbedText, StringComparison.Ordinal);
    }
}

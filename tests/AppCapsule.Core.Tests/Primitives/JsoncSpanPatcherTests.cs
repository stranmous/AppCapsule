using System.Text.Json;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;

namespace AppCapsule.Core.Tests.Primitives;

public sealed class JsoncSpanPatcherTests
{
    [Fact]
    public void Patch_PreservesJsoncCommentsTrailingCommasAndTargetSecrets_WhenValueIsScrubSentinel()
    {
        const string targetJsonc = """
            {
              // user comment
              "editor.fontSize": 14,
              /* preserve block comment */
              "apiToken": "live-secret",
              "localOnlyFlag": true,
            }
            """;

        string capturedSubset = $$"""
            {
              "editor.fontSize": 16,
              "apiToken": "{{SecretScanner.ScrubSentinel}}",
              "workbench.colorTheme": "Default Dark+"
            }
            """;

        var patched = JsoncSpanPatcher.Patch(targetJsonc, capturedSubset);

        Assert.Contains("// user comment", patched, StringComparison.Ordinal);
        Assert.Contains("/* preserve block comment */", patched, StringComparison.Ordinal);
        Assert.Contains("\"apiToken\": \"live-secret\"", patched, StringComparison.Ordinal);
        Assert.Contains("\"localOnlyFlag\": true,", patched, StringComparison.Ordinal);
        Assert.Contains("\"editor.fontSize\": 16,", patched, StringComparison.Ordinal);
        Assert.Contains("\"workbench.colorTheme\": \"Default Dark+\"", patched, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, patched, StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(
            patched,
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        Assert.Equal(16, doc.RootElement.GetProperty("editor.fontSize").GetInt32());
        Assert.Equal("live-secret", doc.RootElement.GetProperty("apiToken").GetString());
        Assert.True(doc.RootElement.GetProperty("localOnlyFlag").GetBoolean());
        Assert.Equal("Default Dark+", doc.RootElement.GetProperty("workbench.colorTheme").GetString());
    }

    [Fact]
    public void Patch_NestedObjects_PreservesInnerCommentsUncapturedKeysAndSecrets()
    {
        const string targetJsonc = """
            {
              "editor": {
                // Keep inner editor comment
                "fontSize": 14,
                "tabSize": 4, // inline comment
              },
              "auth": {
                "apiKey": "live-nested-secret",
                "endpoint": "https://old.example"
              }
            }
            """;

        string capturedSubset = $$"""
            {
              "editor": {
                "fontSize": 18,
                "wordWrap": "on"
              },
              "auth": {
                "apiKey": "{{SecretScanner.ScrubSentinel}}",
                "endpoint": "https://new.example"
              }
            }
            """;

        var patched = JsoncSpanPatcher.Patch(targetJsonc, capturedSubset);

        Assert.Contains("// Keep inner editor comment", patched, StringComparison.Ordinal);
        Assert.Contains("// inline comment", patched, StringComparison.Ordinal);
        Assert.Contains("\"apiKey\": \"live-nested-secret\"", patched, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, patched, StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(
            patched,
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        var editor = doc.RootElement.GetProperty("editor");
        Assert.Equal(18, editor.GetProperty("fontSize").GetInt32());
        Assert.Equal(4, editor.GetProperty("tabSize").GetInt32());
        Assert.Equal("on", editor.GetProperty("wordWrap").GetString());

        var auth = doc.RootElement.GetProperty("auth");
        Assert.Equal("live-nested-secret", auth.GetProperty("apiKey").GetString());
        Assert.Equal("https://new.example", auth.GetProperty("endpoint").GetString());
    }

    [Fact]
    public void Patch_InsertsMissingKeysIntoEmptyAndSingleLineObjects_WithoutInsertingScrubSentinels()
    {
        string capturedSubset = $$"""
            {
              "theme": "dark",
              "secretToken": "{{SecretScanner.ScrubSentinel}}",
              "nested": {
                "enabled": true,
                "oauth": "{{SecretScanner.ScrubSentinel}}"
              }
            }
            """;

        var patchedEmpty = JsoncSpanPatcher.Patch("{}", capturedSubset);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, patchedEmpty, StringComparison.Ordinal);
        using (var doc = JsonDocument.Parse(patchedEmpty))
        {
            Assert.Equal("dark", doc.RootElement.GetProperty("theme").GetString());
            Assert.False(doc.RootElement.TryGetProperty("secretToken", out _));
            Assert.True(doc.RootElement.GetProperty("nested").GetProperty("enabled").GetBoolean());
            Assert.False(doc.RootElement.GetProperty("nested").TryGetProperty("oauth", out _));
        }

        var patchedSingleLine = JsoncSpanPatcher.Patch("{\"existing\": 1}", "{\"added\": 2}");
        using (var doc = JsonDocument.Parse(patchedSingleLine))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("existing").GetInt32());
            Assert.Equal(2, doc.RootElement.GetProperty("added").GetInt32());
        }
    }

    [Fact]
    public void Patch_PreservesUtf8BomAndTargetArray_WhenCapturedArrayContainsScrubSentinel()
    {
        const string targetWithBom = "\uFEFF{\n  // keep comment\n  \"tokens\": [\"live-a\", \"live-b\"],\n  \"font\": \"Cascadia\"\n}";
        string captured = $$"""
            {
              "tokens": ["{{SecretScanner.ScrubSentinel}}", "{{SecretScanner.ScrubSentinel}}"],
              "font": "JetBrains Mono"
            }
            """;

        var patched = JsoncSpanPatcher.Patch(targetWithBom, captured);

        Assert.StartsWith("\uFEFF", patched, StringComparison.Ordinal);
        Assert.Contains("// keep comment", patched, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretScanner.ScrubSentinel, patched, StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(
            patched[1..],
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        Assert.Equal("JetBrains Mono", doc.RootElement.GetProperty("font").GetString());
        var tokens = doc.RootElement.GetProperty("tokens");
        Assert.Equal("live-a", tokens[0].GetString());
        Assert.Equal("live-b", tokens[1].GetString());
    }
}

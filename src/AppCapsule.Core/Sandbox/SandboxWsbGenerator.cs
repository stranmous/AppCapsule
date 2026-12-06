using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace AppCapsule.Core.Sandbox;

/// <summary>
/// Generates AOT-safe Windows Sandbox (<c>.wsb</c>) XML configuration files using
/// <see cref="XDocument"/> with proper XML escaping (Spec §8.8).
/// </summary>
public sealed class SandboxWsbGenerator
{
    public const string LogonCommandLine =
        @"powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""C:\Users\WDAGUtilityAccount\Desktop\ro-input\verify.ps1""";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>
    /// Builds the <c>.wsb</c> XML document for <paramref name="layout"/> and <paramref name="options"/>.
    /// </summary>
    public XDocument BuildDocument(SandboxWorkspaceLayout layout, SandboxRunOptions options)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        ValidateHostFolderPath(layout.RoInputDir, nameof(layout.RoInputDir));
        ValidateHostFolderPath(layout.RwOutputDir, nameof(layout.RwOutputDir));

        var networking = options.InstallWinget ? "Enable" : "Disable";

        var config = new XElement(
            "Configuration",
            new XElement("VGpu", "Default"),
            new XElement("Networking", networking),
            new XElement("AudioInput", "Disable"),
            new XElement("VideoInput", "Disable"),
            new XElement("ProtectedClient", "Enable"),
            new XElement(
                "MappedFolders",
                new XElement(
                    "MappedFolder",
                    new XElement("HostFolder", layout.RoInputDir),
                    new XElement("SandboxFolder", SandboxWorkspaceLayout.SandboxRoInputPath),
                    new XElement("ReadOnly", "true")),
                new XElement(
                    "MappedFolder",
                    new XElement("HostFolder", layout.RwOutputDir),
                    new XElement("SandboxFolder", SandboxWorkspaceLayout.SandboxRwOutputPath),
                    new XElement("ReadOnly", "false"))),
            new XElement(
                "LogonCommand",
                new XElement("Command", LogonCommandLine)));

        return new XDocument(config);
    }

    /// <summary>
    /// Renders the <c>.wsb</c> XML string with deterministic indentation and LF line endings.
    /// </summary>
    public string GenerateXml(SandboxWorkspaceLayout layout, SandboxRunOptions options)
    {
        var doc = BuildDocument(layout, options);
        var sb = new StringBuilder(512);
        var settings = new XmlWriterSettings
        {
            OmitXmlDeclaration = true,
            Indent = true,
            IndentChars = "  ",
            NewLineChars = "\n",
            NewLineHandling = NewLineHandling.Replace
        };

        using (var writer = XmlWriter.Create(sb, settings))
        {
            doc.Save(writer);
        }

        sb.Append('\n');
        return sb.ToString();
    }

    /// <summary>
    /// Writes the generated <c>.wsb</c> XML to <see cref="SandboxWorkspaceLayout.WsbFilePath"/>.
    /// </summary>
    public async Task WriteWsbFileAsync(
        SandboxWorkspaceLayout layout,
        SandboxRunOptions options,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentException.ThrowIfNullOrWhiteSpace(layout.WsbFilePath);
        ct.ThrowIfCancellationRequested();

        var xml = GenerateXml(layout, options);
        var dir = Path.GetDirectoryName(layout.WsbFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        await File.WriteAllTextAsync(layout.WsbFilePath, xml, Utf8NoBom, ct).ConfigureAwait(false);
    }

    private static void ValidateHostFolderPath(string path, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path, paramName);

        foreach (var ch in path)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException(
                    $"Host folder path for '{paramName}' must not contain control characters.",
                    paramName);
            }
        }
    }
}

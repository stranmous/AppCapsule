using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Hooks;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Windows.Hooks;

/// <summary>
/// Captures <c>~/.ssh/config</c>, <c>~/.ssh/known_hosts</c>, <c>*.pub</c> public keys, and a JSON manifest
/// of private key filenames + SHA-256 public-key fingerprints without ever capturing raw private keys.
/// </summary>
public sealed class SshFingerprintHook : IPrivateKeyAwareCustomHook
{
    private const string ManifestLogicalPath = "metadata://system-ssh-safe/ssh-fingerprints.json";

    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public string HookId => "ssh-fingerprint";

    public Task<PrimitiveCaptureResult> CaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        CancellationToken ct) =>
        CaptureAsync(manifest, item, source, tokenization, includePrivateKeys: false, ct);

    public Task<PrimitiveCaptureResult> CaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        bool includePrivateKeys,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(tokenization);
        ct.ThrowIfCancellationRequested();

        var userProfile = source.ResolveKnownFolder(KnownFolderToken.UserProfile);
        if (string.IsNullOrWhiteSpace(userProfile))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var sshDir = Path.Combine(userProfile, ".ssh");
        var files = source.EnumerateFiles(sshDir, "**/*").ToList();
        if (files.Count == 0)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        files.Sort(StringComparer.OrdinalIgnoreCase);

        var payloads = new List<CapturedPayload>();
        var warnings = new List<string>();
        var checklist = new List<string>();
        var referencedVolumes = new List<VolumeAliasRecord>();
        var seenVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var pubFingerprintsByBaseName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var publicKeys = new List<SshPublicKeyRecord>();
        var privateKeyEntries = new List<SshPrivateKeyRecord>();

        // First pass: capture safe public files and collect .pub fingerprints.
        var nonPublicFiles = new List<(string FullPath, string RelativePath, string LogicalPath)>();

        foreach (var fullPath in files)
        {
            ct.ThrowIfCancellationRequested();

            var rel = Path.GetRelativePath(sshDir, fullPath).Replace('\\', '/');
            var fileName = Path.GetFileName(fullPath);
            var logicalPath = $"{{{{USERPROFILE}}}}/.ssh/{rel}";

            if (rel.EndsWith(".pub", StringComparison.OrdinalIgnoreCase))
            {
                if (!WindowsRegistryHelper.TryReadUnderCap(
                        source,
                        fullPath,
                        logicalPath,
                        item.AllowLargeAssets,
                        FileGlobPrimitive.MaxDefaultFileBytes,
                        out var rawBytes,
                        out var capWarn))
                {
                    if (!string.IsNullOrEmpty(capWarn))
                    {
                        warnings.Add(capWarn);
                    }

                    continue;
                }

                var pubText = Encoding.UTF8.GetString(rawBytes);
                var scan = ScanSshBytes(rawBytes, logicalPath);
                if (scan.ContainsRawPrivateKey)
                {
                    warnings.Add($"Skipped '{logicalPath}' because it contained private key material.");
                    nonPublicFiles.Add((fullPath, rel, logicalPath));
                    continue;
                }

                var fingerprint = ComputePublicKeySha256Fingerprint(pubText, rawBytes);
                var baseName = rel[..^4]; // Strip ".pub"
                pubFingerprintsByBaseName[baseName] = fingerprint;
                publicKeys.Add(new SshPublicKeyRecord(rel, fingerprint));

                payloads.Add(new CapturedPayload(
                    item.Id,
                    logicalPath,
                    EntryKind.File,
                    rawBytes,
                    SemanticFormat.PlainText));
                continue;
            }

            if (IsSafeSshConfigFile(rel, fileName))
            {
                if (!WindowsRegistryHelper.TryReadUnderCap(
                        source,
                        fullPath,
                        logicalPath,
                        item.AllowLargeAssets,
                        FileGlobPrimitive.MaxDefaultFileBytes,
                        out var rawBytes,
                        out var capWarn))
                {
                    if (!string.IsNullOrEmpty(capWarn))
                    {
                        warnings.Add(capWarn);
                    }

                    continue;
                }

                var scan = ScanSshBytes(rawBytes, logicalPath);
                if (scan.ContainsRawPrivateKey)
                {
                    warnings.Add($"Excluded private key material detected in '{logicalPath}'.");
                    nonPublicFiles.Add((fullPath, rel, logicalPath));
                    continue;
                }

                byte[] outputBytes;
                if (scan.WasModified)
                {
                    foreach (var finding in scan.Findings)
                    {
                        var loc = string.IsNullOrWhiteSpace(finding.Location)
                            ? logicalPath
                            : finding.Location.StartsWith(logicalPath, StringComparison.Ordinal)
                                ? finding.Location
                                : $"{logicalPath}:{finding.Location}";
                        checklist.Add($"Re-authenticate or supply secret for '{loc}' ({finding.RuleName}).");
                    }

                    if (scan.Findings.Count == 0)
                    {
                        checklist.Add($"Re-authenticate or supply secret for '{logicalPath}'.");
                    }

                    var text = scan.ScrubbedText;
                    if (item.RewritePaths)
                    {
                        var tokenized = _pathTokenizer.TokenizeText(text, tokenization);
                        text = tokenized.TokenizedContent;
                        WindowsRegistryHelper.MergeVolumes(referencedVolumes, seenVolumes, tokenized.ReferencedVolumes);
                    }

                    outputBytes = Encoding.UTF8.GetBytes(text);
                }
                else if (item.RewritePaths)
                {
                    var text = Encoding.UTF8.GetString(rawBytes);
                    var tokenized = _pathTokenizer.TokenizeText(text, tokenization);
                    WindowsRegistryHelper.MergeVolumes(referencedVolumes, seenVolumes, tokenized.ReferencedVolumes);
                    outputBytes = Encoding.UTF8.GetBytes(tokenized.TokenizedContent);
                }
                else
                {
                    outputBytes = rawBytes;
                }

                payloads.Add(new CapturedPayload(
                    item.Id,
                    logicalPath,
                    EntryKind.File,
                    outputBytes,
                    SemanticFormat.PlainText,
                    ContainsSecretsScrubbed: scan.WasModified));
                continue;
            }

            nonPublicFiles.Add((fullPath, rel, logicalPath));
        }

        // Second pass: inspect private/other files for metadata fingerprints ONLY (unless includePrivateKeys opts in to DPAPI at-rest wrap).
        foreach (var (fullPath, rel, logicalPath) in nonPublicFiles)
        {
            ct.ThrowIfCancellationRequested();

            if (!WindowsRegistryHelper.TryReadUnderCap(
                    source,
                    fullPath,
                    logicalPath,
                    allowLargeAssets: false,
                    FileGlobPrimitive.MaxDefaultFileBytes,
                    out var rawBytes,
                    out _))
            {
                continue;
            }

            try
            {
                var scan = ScanSshBytes(rawBytes, logicalPath);
                var isPrivateKey = scan.ContainsRawPrivateKey ||
                                   pubFingerprintsByBaseName.ContainsKey(rel) ||
                                   LooksLikePrivateKeyFilename(Path.GetFileName(fullPath));

                if (!isPrivateKey)
                {
                    continue;
                }

                pubFingerprintsByBaseName.TryGetValue(rel, out var publicFingerprint);
                privateKeyEntries.Add(new SshPrivateKeyRecord(rel, publicFingerprint));

                if (includePrivateKeys)
                {
                    payloads.Add(new CapturedPayload(
                        item.Id,
                        logicalPath,
                        EntryKind.File,
                        rawBytes,
                        SemanticFormat.PlainText,
                        ContainsSecretsScrubbed: false,
                        RequiresDpapiProtection: true));
                    rawBytes = []; // Ownership transferred to CaptureOrchestrator (which wraps via DPAPI & zeroes).
                }
                else
                {
                    checklist.Add(publicFingerprint is not null
                        ? $"Restore SSH private key '{logicalPath}' (matching public fingerprint: {publicFingerprint}) from your password manager."
                        : $"Restore SSH private key '{logicalPath}' from your password manager.");
                }
            }
            finally
            {
                if (rawBytes.Length > 0)
                {
                    CryptographicOperations.ZeroMemory(rawBytes);
                }
            }
        }

        if (publicKeys.Count > 0 || privateKeyEntries.Count > 0)
        {
            var manifestModel = new SshFingerprintManifest(
                publicKeys.AsReadOnly(),
                privateKeyEntries.AsReadOnly());

            var manifestJson = JsonSerializer.SerializeToUtf8Bytes(
                manifestModel,
                SshHookJsonContext.Default.SshFingerprintManifest);

            payloads.Add(new CapturedPayload(
                item.Id,
                ManifestLogicalPath,
                EntryKind.Metadata,
                manifestJson,
                SemanticFormat.Json));
        }

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = payloads.AsReadOnly(),
            Warnings = warnings.AsReadOnly(),
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes.AsReadOnly()
        });
    }

    public Task<RestoreStageResult> StageRestoreAsync(
        AdapterManifest manifest,
        AdapterItem item,
        IReadOnlyList<CapturedPayload> payloads,
        ICaptureSource targetSource,
        IReadOnlyDictionary<string, string> volumeRoots,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(payloads);
        ArgumentNullException.ThrowIfNull(targetSource);
        ArgumentNullException.ThrowIfNull(volumeRoots);
        ct.ThrowIfCancellationRequested();

        var fileWrites = new List<StagedFileWrite>();
        var unresolvedVolumes = new List<string>();
        var missingPaths = new List<string>();
        var checklist = new List<string>();
        var warnings = new List<string>();
        var targetFolders = WindowsRegistryHelper.GetKnownFoldersMap(targetSource);
        var userProfile = targetSource.ResolveKnownFolder(KnownFolderToken.UserProfile);
        var stagedTargetPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var metadataPayloads = new List<CapturedPayload>();

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            if (payload.EntryKind == EntryKind.Metadata)
            {
                metadataPayloads.Add(payload);
                continue;
            }

            if (payload.EntryKind != EntryKind.File)
            {
                continue;
            }

            WindowsRegistryHelper.CollectUnresolvedVolumeAliases(payload.LogicalPath, volumeRoots, unresolvedVolumes);
            var targetPath = _volumeRemapper.DetokenizeText(
                payload.LogicalPath,
                targetFolders,
                volumeRoots,
                PathRepresentation.WindowsBackslash).Replace('/', '\\');

            if (string.IsNullOrWhiteSpace(targetPath))
            {
                warnings.Add($"Could not resolve target SSH path for '{payload.LogicalPath}'.");
                continue;
            }

            var contentBytes = payload.ContentBytes;
            if (!payload.RequiresDpapiProtection)
            {
                var containsScrubSentinel = payload.ContainsSecretsScrubbed || ContainsScrubSentinel(contentBytes);
                if (item.RewritePaths || containsScrubSentinel)
                {
                    var text = Encoding.UTF8.GetString(contentBytes);
                    if (item.RewritePaths)
                    {
                        WindowsRegistryHelper.CollectUnresolvedVolumeAliases(text, volumeRoots, unresolvedVolumes);
                        text = _volumeRemapper.DetokenizeText(
                            text,
                            targetFolders,
                            volumeRoots,
                            PathRepresentation.AutoDetect);
                    }

                    if (text.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                    {
                        text = StripScrubbedLines(text);
                    }

                    contentBytes = Encoding.UTF8.GetBytes(text);
                }
            }

            stagedTargetPaths.Add(targetPath);
            fileWrites.Add(new StagedFileWrite(
                targetPath,
                contentBytes,
                payload.LogicalPath,
                item.EffectiveRestoreMode));
        }

        foreach (var metaPayload in metadataPayloads)
        {
            var doc = JsonSerializer.Deserialize(metaPayload.ContentBytes, SshHookJsonContext.Default.SshFingerprintManifest);
            if (doc is null || string.IsNullOrWhiteSpace(userProfile))
            {
                continue;
            }

            foreach (var keyEntry in doc.PrivateKeys)
            {
                var targetKeyPath = Path.Combine(userProfile, ".ssh", keyEntry.RelativePath.Replace('/', '\\'));
                if (!stagedTargetPaths.Contains(targetKeyPath) && !targetSource.FileExists(targetKeyPath))
                {
                    missingPaths.Add(targetKeyPath);
                    checklist.Add(keyEntry.PublicKeySha256 is not null
                        ? $"Restore missing SSH private key '{targetKeyPath}' (expected public fingerprint: {keyEntry.PublicKeySha256})."
                        : $"Restore missing SSH private key '{targetKeyPath}'.");
                }
            }
        }

        return Task.FromResult(new RestoreStageResult
        {
            FileWrites = fileWrites.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            MissingReferencedPaths = missingPaths.AsReadOnly(),
            Checklist = checklist.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        });
    }

    private SecretScanResult ScanSshBytes(byte[] rawBytes, string logicalPath)
    {
        var scan = _secretScanner.ScanBytes(rawBytes, logicalPath);
        if (scan.ContainsRawPrivateKey)
        {
            return scan;
        }

        // OpenSSH config.d files (e.g., *.conf) are not INI files; always verify PEM/plaintext secret rules too.
        if (logicalPath.EndsWith(".conf", StringComparison.OrdinalIgnoreCase) ||
            logicalPath.EndsWith(".cfg", StringComparison.OrdinalIgnoreCase) ||
            logicalPath.EndsWith(".ini", StringComparison.OrdinalIgnoreCase))
        {
            var text = Encoding.UTF8.GetString(rawBytes);
            var plainScan = _secretScanner.ScanAndScrubStructuredText(text, SecretScanFormat.PlainText);
            if (plainScan.ContainsRawPrivateKey || (plainScan.WasModified && !scan.WasModified))
            {
                return plainScan;
            }
        }

        return scan;
    }

    private static bool ContainsScrubSentinel(byte[] bytes) =>
        bytes.AsSpan().IndexOf("[SCRUBBED_BY_APPCAPSULE]"u8) >= 0;

    private static string StripScrubbedLines(string text)
    {
        var newline = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        var lines = normalized.Split('\n').ToList();
        if (lines.Count > 0 && lines[^1].Length == 0 && normalized.EndsWith('\n'))
        {
            lines.RemoveAt(lines.Count - 1);
        }

        var kept = lines.Where(static line => !line.Contains(SecretScanner.ScrubSentinel, StringComparison.Ordinal)).ToList();
        var joined = string.Join(newline, kept);
        return text.EndsWith('\n') && kept.Count > 0 ? joined + newline : joined;
    }

    internal static string ComputePublicKeySha256Fingerprint(string pubText, byte[] rawBytes)
    {
        foreach (var rawLine in pubText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed[0] == '#')
            {
                continue;
            }

            var parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                try
                {
                    var keyBlob = Convert.FromBase64String(parts[1]);
                    var hash = SHA256.HashData(keyBlob);
                    return $"SHA256:{Convert.ToBase64String(hash).TrimEnd('=')}";
                }
                catch (FormatException)
                {
                    // Fall through to raw-byte SHA-256 fingerprint.
                }
            }
        }

        return $"SHA256:{Convert.ToBase64String(SHA256.HashData(rawBytes)).TrimEnd('=')}";
    }

    private static bool IsSafeSshConfigFile(string relativePath, string fileName) =>
        fileName.Equals("config", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("known_hosts", StringComparison.OrdinalIgnoreCase) ||
        fileName.Equals("authorized_keys", StringComparison.OrdinalIgnoreCase) ||
        (relativePath.StartsWith("config.d/", StringComparison.OrdinalIgnoreCase) &&
         !LooksLikePrivateKeyFilename(fileName));

    private static bool LooksLikePrivateKeyFilename(string fileName) =>
        fileName.StartsWith("id_", StringComparison.OrdinalIgnoreCase) ||
        fileName.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) ||
        fileName.EndsWith(".ppk", StringComparison.OrdinalIgnoreCase) ||
        fileName.EndsWith(".key", StringComparison.OrdinalIgnoreCase);
}

internal sealed record SshPublicKeyRecord(string RelativePath, string Sha256Fingerprint);

internal sealed record SshPrivateKeyRecord(string RelativePath, string? PublicKeySha256);

internal sealed record SshFingerprintManifest(
    IReadOnlyList<SshPublicKeyRecord> PublicKeys,
    IReadOnlyList<SshPrivateKeyRecord> PrivateKeys);

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(SshFingerprintManifest))]
[JsonSerializable(typeof(SshPublicKeyRecord))]
[JsonSerializable(typeof(SshPrivateKeyRecord))]
internal sealed partial class SshHookJsonContext : JsonSerializerContext
{
}

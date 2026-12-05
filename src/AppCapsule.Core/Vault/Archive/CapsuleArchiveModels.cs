using System.Text.Json.Serialization;

namespace AppCapsule.Core.Vault.Archive;

/// <summary>
/// Exception thrown when an export or import violates secret-hygiene or DPAPI protection invariants.
/// </summary>
public sealed class CapsuleArchiveSecurityException : InvalidOperationException
{
    public CapsuleArchiveSecurityException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Manifest persisted at <c>capsule.manifest.json</c> inside every <c>.capsule</c> archive (Spec §6).
/// </summary>
public sealed record CapsuleManifest
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;
    public DateTimeOffset ExportedUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool IncludesPrivateKeys { get; init; }
    public SnapshotRecord Snapshot { get; init; } = new();
    public MachineRecord? Machine { get; init; }
    public IReadOnlyList<SnapshotAdapterRecord> Adapters { get; init; } = [];
    public IReadOnlyList<VolumeAliasRecord> Volumes { get; init; } = [];
    public IReadOnlyList<CapsuleManifestEntry> Entries { get; init; } = [];
    public IReadOnlyList<string> PostRestoreChecklist { get; init; } = [];
}

/// <summary>
/// Individual payload entry metadata recorded inside <see cref="CapsuleManifest"/>.
/// </summary>
public sealed record CapsuleManifestEntry
{
    public string AdapterId { get; init; } = string.Empty;
    public string ItemId { get; init; } = string.Empty;
    public string LogicalPath { get; init; } = string.Empty;
    public string ArchivePath { get; init; } = string.Empty;
    public EntryKind EntryKind { get; init; }
    public string RawSha256 { get; init; } = string.Empty;
    public string NormalizedSha256 { get; init; } = string.Empty;
    public long RawSizeBytes { get; init; }
    public bool ContainsSecretsScrubbed { get; init; }
    public bool IsPrivateKey { get; init; }
    public DateTimeOffset? ModifiedUtc { get; init; }
}

/// <summary>
/// Options controlling <c>.capsule</c> export behavior.
/// </summary>
public sealed record CapsuleExportOptions
{
    /// <summary>
    /// Optional encryption settings. When <c>null</c>, exports an unencrypted standard ZIP <c>.capsule</c>.
    /// </summary>
    public ArchiveEncryptionOptions? Encryption { get; init; }

    /// <summary>
    /// When <c>true</c>, unwraps DPAPI-protected private key blobs into an encrypted <c>.capsule</c>.
    /// Requires <see cref="Encryption"/> and <see cref="BlobProtector"/>; fails closed otherwise.
    /// </summary>
    public bool IncludePrivateKeys { get; init; }

    /// <summary>
    /// Optional DPAPI blob protector used to unwrap <c>BlobRecord.IsDpapiProtected</c> blobs during encrypted export.
    /// </summary>
    public IVaultBlobProtector? BlobProtector { get; init; }
}

/// <summary>
/// Summary returned by <see cref="CapsuleArchiveService.ExportAsync"/>.
/// </summary>
public sealed record CapsuleExportResult
{
    public string OutputPath { get; init; } = string.Empty;
    public string SnapshotId { get; init; } = string.Empty;
    public bool IsEncrypted { get; init; }
    public ArchiveCipherSuite? CipherSuite { get; init; }
    public int EntryCount { get; init; }
    public int IncludedPrivateKeyCount { get; init; }
    public long TotalRawBytes { get; init; }
    public long ArchiveSizeBytes { get; init; }
    public bool HasWingetConfig { get; init; }
    public bool HasDevToolsInventory { get; init; }
}

/// <summary>
/// Summary returned by <see cref="CapsuleArchiveService.ImportToVaultAsync"/>.
/// </summary>
public sealed record CapsuleImportResult
{
    public string ArchivePath { get; init; } = string.Empty;
    public string SnapshotId { get; init; } = string.Empty;
    public bool IsEncrypted { get; init; }
    public int ImportedEntryCount { get; init; }
    public int ImportedPrivateKeyCount { get; init; }
    public CapsuleManifest Manifest { get; init; } = new();
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(CapsuleManifest))]
internal sealed partial class CapsuleArchiveJsonContext : JsonSerializerContext
{
}

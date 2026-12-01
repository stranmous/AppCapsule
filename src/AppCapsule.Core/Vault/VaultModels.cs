using System.Globalization;
using System.Text.Json.Serialization;

namespace AppCapsule.Core.Vault;

/// <summary>
/// Origin or lifecycle purpose of a vault snapshot.
/// </summary>
public enum SnapshotKind
{
    Manual,
    Scheduled,
    PreRestoreUndo,
    Rescue
}

/// <summary>
/// Capture outcome status for an individual adapter within a snapshot.
/// </summary>
public enum AdapterCaptureStatus
{
    Captured,
    Partial,
    SkippedNotInstalled,
    SkippedOffline,
    Failed
}

/// <summary>
/// Storage category for a single captured snapshot entry.
/// </summary>
public enum EntryKind
{
    File,
    Registry,
    CliInventory,
    Metadata
}

/// <summary>
/// Source machine metadata persisted in the <c>machines</c> catalog table.
/// </summary>
public sealed record MachineRecord
{
    public string MachineId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string WindowsVersion { get; init; } = string.Empty;
    public string Username { get; init; } = string.Empty;
    public bool IsOfflineSource { get; init; }
    public DateTimeOffset FirstSeenUtc { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Named workstation profile persisted in the <c>profiles</c> catalog table.
/// </summary>
public sealed record ProfileRecord
{
    public string ProfileId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public DateTimeOffset CreatedUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedUtc { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Top-level snapshot record persisted in the <c>snapshots</c> catalog table.
/// </summary>
public sealed record SnapshotRecord
{
    public string SnapshotId { get; init; } = string.Empty;
    public string? ProfileId { get; init; }
    public string MachineId { get; init; } = string.Empty;
    public SnapshotKind Kind { get; init; }
    public string Label { get; init; } = string.Empty;
    public bool Pinned { get; init; }
    public string? ParentSnapshotId { get; init; }
    public string? SourceRoot { get; init; }
    public DateTimeOffset CreatedUtc { get; init; } = DateTimeOffset.UtcNow;
    public long TotalRawBytes { get; init; }
    public long TotalStoredBytes { get; init; }
}

/// <summary>
/// Per-adapter capture outcome persisted in the <c>snapshot_adapters</c> catalog table.
/// </summary>
public sealed record SnapshotAdapterRecord
{
    public string SnapshotId { get; init; } = string.Empty;
    public string AdapterId { get; init; } = string.Empty;
    public string AdapterVersion { get; init; } = string.Empty;
    public string Channel { get; init; } = string.Empty;
    public string? AppVersion { get; init; }
    public AdapterCaptureStatus Status { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyList<string> Checklist { get; init; } = [];
}

/// <summary>
/// Individual captured item entry persisted in the <c>snapshot_entries</c> catalog table.
/// </summary>
public sealed record SnapshotEntryRecord
{
    public long EntryId { get; init; }
    public string SnapshotId { get; init; } = string.Empty;
    public string AdapterId { get; init; } = string.Empty;
    public string ItemId { get; init; } = string.Empty;
    public string LogicalPath { get; init; } = string.Empty;
    public EntryKind EntryKind { get; init; }
    public string RawSha256 { get; init; } = string.Empty;
    public string NormalizedSha256 { get; init; } = string.Empty;
    public long RawSizeBytes { get; init; }
    public bool ContainsSecretsScrubbed { get; init; }
    public DateTimeOffset? ModifiedUtc { get; init; }
}

/// <summary>
/// Content-addressable blob metadata persisted in the <c>blobs</c> catalog table.
/// </summary>
public sealed record BlobRecord
{
    public string Sha256 { get; init; } = string.Empty;
    public long CompressedSizeBytes { get; init; }
    public long RawSizeBytes { get; init; }
    public string Compression { get; init; } = "brotli";
    public bool IsDpapiProtected { get; init; }
    public int RefCount { get; init; } = 1;
    public DateTimeOffset CreatedUtc { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Non-system volume alias mapping persisted in the <c>volume_aliases</c> catalog table.
/// </summary>
public sealed record VolumeAliasRecord
{
    public string Alias { get; init; } = string.Empty;
    public string? VolumeLabel { get; init; }
    public string? VolumeSerial { get; init; }
    public string LastDriveLetter { get; init; } = string.Empty;
}

/// <summary>
/// Complete hydrated snapshot record along with its adapters, entries, volume aliases, and machine info.
/// </summary>
public sealed record SnapshotBundle
{
    public SnapshotRecord Snapshot { get; init; } = new();
    public MachineRecord? Machine { get; init; }
    public IReadOnlyList<SnapshotAdapterRecord> Adapters { get; init; } = [];
    public IReadOnlyList<SnapshotEntryRecord> Entries { get; init; } = [];
    public IReadOnlyList<VolumeAliasRecord> Volumes { get; init; } = [];
}

[JsonSourceGenerationOptions(WriteIndented = false)]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
internal sealed partial class VaultJsonContext : JsonSerializerContext
{
}

internal static class VaultValueCodec
{
    private const string UtcFormat = "yyyy-MM-ddTHH:mm:ss.fffffffZ";

    internal static string NormalizeAndValidateSha256(string sha256, string paramName = "sha256")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sha256, paramName);

        if (sha256.Length != 64)
        {
            throw new ArgumentException("SHA-256 digest must be exactly 64 hexadecimal characters.", paramName);
        }

        for (var i = 0; i < sha256.Length; i++)
        {
            if (!char.IsAsciiHexDigit(sha256[i]))
            {
                throw new ArgumentException("SHA-256 digest must contain only hexadecimal characters.", paramName);
            }
        }

        return sha256.ToLowerInvariant();
    }

    internal static string FormatUtc(DateTimeOffset value) =>
        value.ToUniversalTime().ToString(UtcFormat, CultureInfo.InvariantCulture);

    internal static DateTimeOffset ParseUtc(string value) =>
        DateTimeOffset.Parse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    internal static string FormatSnapshotKind(SnapshotKind kind) => kind switch
    {
        SnapshotKind.Manual => "manual",
        SnapshotKind.Scheduled => "scheduled",
        SnapshotKind.PreRestoreUndo => "pre_restore_undo",
        SnapshotKind.Rescue => "rescue",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported snapshot kind.")
    };

    internal static SnapshotKind ParseSnapshotKind(string value) => value switch
    {
        "manual" => SnapshotKind.Manual,
        "scheduled" => SnapshotKind.Scheduled,
        "pre_restore_undo" => SnapshotKind.PreRestoreUndo,
        "rescue" => SnapshotKind.Rescue,
        _ => throw new InvalidDataException($"Unknown snapshot kind '{value}' in vault catalog.")
    };

    internal static string FormatAdapterStatus(AdapterCaptureStatus status) => status switch
    {
        AdapterCaptureStatus.Captured => "captured",
        AdapterCaptureStatus.Partial => "partial",
        AdapterCaptureStatus.SkippedNotInstalled => "skipped_not_installed",
        AdapterCaptureStatus.SkippedOffline => "skipped_offline",
        AdapterCaptureStatus.Failed => "failed",
        _ => throw new ArgumentOutOfRangeException(nameof(status), status, "Unsupported adapter capture status.")
    };

    internal static AdapterCaptureStatus ParseAdapterStatus(string value) => value switch
    {
        "captured" => AdapterCaptureStatus.Captured,
        "partial" => AdapterCaptureStatus.Partial,
        "skipped_not_installed" => AdapterCaptureStatus.SkippedNotInstalled,
        "skipped_offline" => AdapterCaptureStatus.SkippedOffline,
        "failed" => AdapterCaptureStatus.Failed,
        _ => throw new InvalidDataException($"Unknown adapter capture status '{value}' in vault catalog.")
    };

    internal static string FormatEntryKind(EntryKind entryKind) => entryKind switch
    {
        EntryKind.File => "file",
        EntryKind.Registry => "registry",
        EntryKind.CliInventory => "cli_inventory",
        EntryKind.Metadata => "metadata",
        _ => throw new ArgumentOutOfRangeException(nameof(entryKind), entryKind, "Unsupported entry kind.")
    };

    internal static EntryKind ParseEntryKind(string value) => value switch
    {
        "file" => EntryKind.File,
        "registry" => EntryKind.Registry,
        "cli_inventory" => EntryKind.CliInventory,
        "metadata" => EntryKind.Metadata,
        _ => throw new InvalidDataException($"Unknown entry kind '{value}' in vault catalog.")
    };
}

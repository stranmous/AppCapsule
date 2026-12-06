using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using AppCapsule.Core.Learn;

namespace AppCapsule.Windows.Ipc;

public static partial class ElevatedWorkerProtocol
{
    public const string CmdHandshake = "handshake";
    public const string CmdPing = "ping";
    public const string CmdStartLearnEtw = "start_learn_etw";
    public const string CmdStopLearnEtw = "stop_learn_etw";
    public const string CmdApplyElevatedRestore = "apply_elevated_restore";
    public const string CmdShutdown = "shutdown";

    public const string KindAck = "ack";
    public const string KindPong = "pong";
    public const string KindLearnEvent = "learn_event";
    public const string KindLearnCompleted = "learn_completed";
    public const string KindRestoreCompleted = "restore_completed";
    public const string KindError = "error";
    public const string KindBye = "bye";

    [GeneratedRegex(@"^[A-Za-z0-9._-]{8,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidPipeNameRegex();

    public static string ValidatePipeName(string? pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            throw new ArgumentException("Named pipe name cannot be empty.", nameof(pipeName));
        }

        var trimmed = pipeName.Trim();
        if (!ValidPipeNameRegex().IsMatch(trimmed))
        {
            throw new ArgumentException(
                $"Invalid pipe name '{trimmed}'. Pipe names must be 8–128 characters using [A-Za-z0-9._-] only.",
                nameof(pipeName));
        }

        return trimmed;
    }

    public static string GeneratePipeName() =>
        $"appcapsule-elev-{Guid.NewGuid():N}";

    public static string GenerateHandshakeToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToHexStringLower(bytes);
    }

    public static string WriteOneTimeTokenFile(string token, string? allowedUserSid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);

        var path = Path.Combine(
            Path.GetTempPath(),
            $"appcapsule-ipc-{Guid.NewGuid():N}.tok");

        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in ElevatedWorkerPipeSecurity.ResolveAllowedSids(allowedUserSid))
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        var fileInfo = new FileInfo(path);
        using (var fs = fileInfo.Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.None, security))
        {
            var bytes = Encoding.UTF8.GetBytes(token);
            fs.Write(bytes, 0, bytes.Length);
            CryptographicOperations.ZeroMemory(bytes);
            fs.Flush();
        }

        return path;
    }

    public static string ReadAndDeleteOneTimeTokenFile(string tokenFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenFilePath);
        var fullPath = Path.GetFullPath(tokenFilePath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"One-time IPC token file '{fullPath}' was not found.", fullPath);
        }

        try
        {
            var bytes = File.ReadAllBytes(fullPath);
            try
            {
                var token = Encoding.UTF8.GetString(bytes).Trim();
                if (token.Length < 32)
                {
                    throw new InvalidDataException("IPC handshake token is malformed or shorter than 128 bits.");
                }

                return token;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        finally
        {
            TryOverwriteAndDelete(fullPath);
        }
    }

    internal static bool FixedTimeTokenEquals(string expectedToken, string? providedToken)
    {
        if (string.IsNullOrEmpty(expectedToken) || string.IsNullOrEmpty(providedToken))
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(expectedToken);
        var providedBytes = Encoding.UTF8.GetBytes(providedToken);
        try
        {
            return expectedBytes.Length == providedBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expectedBytes);
            CryptographicOperations.ZeroMemory(providedBytes);
        }
    }

    private static void TryOverwriteAndDelete(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            var length = (int)Math.Min(new FileInfo(path).Length, 4096);
            if (length > 0)
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                Span<byte> zeros = stackalloc byte[length];
                zeros.Clear();
                fs.Write(zeros);
                fs.Flush();
            }

            File.Delete(path);
        }
        catch
        {
            try
            {
                File.Delete(path);
            }
            catch
            {
                // Best-effort cleanup only.
            }
        }
    }
}

public sealed record ElevatedWorkerEventDto
{
    public LearnEventKind Kind { get; init; }
    public string Path { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public int? ProcessId { get; init; }
    public string? ProcessName { get; init; }
    public string? ValueName { get; init; }

    public static ElevatedWorkerEventDto FromDomain(LearnRecordedEvent evt) => new()
    {
        Kind = evt.Kind,
        Path = evt.Path,
        TimestampUtc = evt.TimestampUtc,
        ProcessId = evt.ProcessId,
        ProcessName = evt.ProcessName,
        ValueName = evt.ValueName
    };

    public LearnRecordedEvent ToDomain() => new()
    {
        Kind = Kind,
        Path = Path,
        TimestampUtc = TimestampUtc,
        ProcessId = ProcessId,
        ProcessName = ProcessName,
        ValueName = ValueName
    };
}

public sealed record ElevatedWorkerRequest
{
    public required string Command { get; init; }
    public string? Token { get; init; }
    public string? AppName { get; init; }
    public string? ExecutablePath { get; init; }
    public string? CompanyName { get; init; }
    public bool LaunchExecutable { get; init; }
    public int? DurationSeconds { get; init; }
    public string? PayloadJson { get; init; }
}

public sealed record ElevatedWorkerResponse
{
    public required string Kind { get; init; }
    public bool Ok { get; init; } = true;
    public string? ErrorMessage { get; init; }
    public ElevatedWorkerEventDto? LearnEvent { get; init; }
    public IReadOnlyList<ElevatedWorkerEventDto>? LearnEvents { get; init; }
    public string? PayloadJson { get; init; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ElevatedWorkerRequest))]
[JsonSerializable(typeof(ElevatedWorkerResponse))]
[JsonSerializable(typeof(ElevatedWorkerEventDto))]
internal sealed partial class ElevatedWorkerJsonContext : JsonSerializerContext;

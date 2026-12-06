using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using AppCapsule.Core.Learn;
using AppCapsule.Windows.Learn;

namespace AppCapsule.Windows.Ipc;

/// <summary>
/// Client for communicating with an elevated <c>capsule --elevated-worker</c> process over
/// an authenticated named pipe (Spec §3, §8.6).
/// </summary>
public sealed class ElevatedWorkerClient : IAsyncDisposable
{
    private readonly string _pipeName;
    private readonly NamedPipeClientStream _pipe;
    private readonly StreamReader _reader;
    private readonly StreamWriter _writer;
    private bool _disposed;

    private ElevatedWorkerClient(string pipeName, NamedPipeClientStream pipe)
    {
        _pipeName = pipeName;
        _pipe = pipe;
        var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        _reader = new StreamReader(pipe, encoding, detectEncodingFromByteOrderMarks: false, bufferSize: 8192, leaveOpen: true);
        _writer = new StreamWriter(pipe, encoding, bufferSize: 8192, leaveOpen: true) { AutoFlush = true };
    }

    public static async Task<ElevatedWorkerClient> ConnectAsync(
        string pipeName,
        string handshakeToken,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        var validPipe = ElevatedWorkerProtocol.ValidatePipeName(pipeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(handshakeToken);

        var pipe = new NamedPipeClientStream(".", validPipe, PipeDirection.InOut, PipeOptions.Asynchronous);
        ElevatedWorkerClient? client = null;

        try
        {
            var timeoutMs = checked((int)(timeout ?? TimeSpan.FromSeconds(10)).TotalMilliseconds);
            await pipe.ConnectAsync(timeoutMs, ct).ConfigureAwait(false);

            client = new ElevatedWorkerClient(validPipe, pipe);

            await client.SendRequestAsync(
                new ElevatedWorkerRequest
                {
                    Command = ElevatedWorkerProtocol.CmdHandshake,
                    Token = handshakeToken
                },
                ct).ConfigureAwait(false);

            var reply = await client.ReadResponseAsync(ct).ConfigureAwait(false);
            if (!reply.Ok || !string.Equals(reply.Kind, ElevatedWorkerProtocol.KindAck, StringComparison.Ordinal))
            {
                throw new UnauthorizedAccessException(reply.ErrorMessage ?? "Elevated worker rejected handshake.");
            }

            return client;
        }
        catch
        {
            if (client is not null)
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
            }

            throw;
        }
    }

    public async Task PingAsync(CancellationToken ct = default)
    {
        EnsureNotDisposed();
        await SendRequestAsync(new ElevatedWorkerRequest { Command = ElevatedWorkerProtocol.CmdPing }, ct)
            .ConfigureAwait(false);

        var reply = await ReadResponseAsync(ct).ConfigureAwait(false);
        if (!reply.Ok || !string.Equals(reply.Kind, ElevatedWorkerProtocol.KindPong, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(reply.ErrorMessage ?? "Ping failed.");
        }
    }

    public async Task<IReadOnlyList<LearnRecordedEvent>> StreamLearnEtwAsync(
        LearnRecorderOptions options,
        Action<LearnRecordedEvent>? onEvent = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        EnsureNotDisposed();

        await SendRequestAsync(
            new ElevatedWorkerRequest
            {
                Command = ElevatedWorkerProtocol.CmdStartLearnEtw,
                AppName = options.AppName,
                ExecutablePath = options.ExecutablePath,
                CompanyName = options.CompanyName,
                LaunchExecutable = options.LaunchExecutable,
                DurationSeconds = options.Duration is { } d ? Math.Max(1, (int)Math.Ceiling(d.TotalSeconds)) : null
            },
            ct).ConfigureAwait(false);

        var ack = await ReadResponseAsync(ct).ConfigureAwait(false);
        if (!ack.Ok || !string.Equals(ack.Kind, ElevatedWorkerProtocol.KindAck, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(ack.ErrorMessage ?? "Failed to start Learn ETW session.");
        }

        var streamedEvents = new List<LearnRecordedEvent>();
        while (true)
        {
            var frame = await ReadResponseAsync(ct).ConfigureAwait(false);
            if (string.Equals(frame.Kind, ElevatedWorkerProtocol.KindLearnEvent, StringComparison.Ordinal) &&
                frame.LearnEvent is not null)
            {
                var domain = frame.LearnEvent.ToDomain();
                streamedEvents.Add(domain);
                onEvent?.Invoke(domain);
                continue;
            }

            if (string.Equals(frame.Kind, ElevatedWorkerProtocol.KindLearnCompleted, StringComparison.Ordinal))
            {
                return frame.LearnEvents is { Count: > 0 } finalEvents
                    ? finalEvents.Select(static e => e.ToDomain()).ToArray()
                    : streamedEvents.ToArray();
            }

            if (!frame.Ok || string.Equals(frame.Kind, ElevatedWorkerProtocol.KindError, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(frame.ErrorMessage ?? "Elevated Learn ETW session failed.");
            }
        }
    }

    public async Task ShutdownAsync(CancellationToken ct = default)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            await SendRequestAsync(new ElevatedWorkerRequest { Command = ElevatedWorkerProtocol.CmdShutdown }, ct)
                .ConfigureAwait(false);

            var reply = await ReadResponseAsync(ct).ConfigureAwait(false);
            if (!reply.Ok && !string.Equals(reply.Kind, ElevatedWorkerProtocol.KindBye, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(reply.ErrorMessage ?? "Worker failed to shut down cleanly.");
            }
        }
        finally
        {
            await DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task SendRequestAsync(ElevatedWorkerRequest request, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(request, ElevatedWorkerJsonContext.Default.ElevatedWorkerRequest);
        await _writer.WriteLineAsync(json.AsMemory(), ct).ConfigureAwait(false);
    }

    private async Task<ElevatedWorkerResponse> ReadResponseAsync(CancellationToken ct)
    {
        var line = await _reader.ReadLineAsync(ct).ConfigureAwait(false)
            ?? throw new EndOfStreamException($"Named pipe '{_pipeName}' closed unexpectedly.");

        return JsonSerializer.Deserialize(line, ElevatedWorkerJsonContext.Default.ElevatedWorkerResponse)
            ?? throw new InvalidDataException($"Null IPC response received from pipe '{_pipeName}'.");
    }

    private void EnsureNotDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _writer.Dispose();
        _reader.Dispose();
        await _pipe.DisposeAsync().ConfigureAwait(false);
    }
}

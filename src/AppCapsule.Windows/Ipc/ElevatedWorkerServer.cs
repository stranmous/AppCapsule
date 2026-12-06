using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using AppCapsule.Core.Engine;
using AppCapsule.Core.Learn;
using AppCapsule.Windows.Learn;

namespace AppCapsule.Windows.Ipc;

/// <summary>
/// Single-connection authenticated named-pipe server hosted inside <c>capsule --elevated-worker</c>
/// for live Kernel ETW streaming and elevated machine mutations (Spec §3, §8.5, §8.6).
/// </summary>
public sealed class ElevatedWorkerServer
{
    private readonly string _pipeName;
    private readonly string _expectedToken;
    private readonly string? _allowedUserSid;
    private readonly ILearnSessionRecorder _etwRecorder;
    private readonly Func<ElevatedWorkerRequest, CancellationToken, Task<ElevatedWorkerResponse>>? _restoreHandler;
    private readonly TimeSpan _connectTimeout;

    public ElevatedWorkerServer(
        string pipeName,
        string expectedToken,
        string? allowedUserSid = null,
        ILearnSessionRecorder? etwRecorder = null,
        Func<ElevatedWorkerRequest, CancellationToken, Task<ElevatedWorkerResponse>>? restoreHandler = null,
        TimeSpan? connectTimeout = null)
    {
        _pipeName = ElevatedWorkerProtocol.ValidatePipeName(pipeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedToken);
        _expectedToken = expectedToken;
        _allowedUserSid = string.IsNullOrWhiteSpace(allowedUserSid) ? null : allowedUserSid.Trim();
        _etwRecorder = etwRecorder ?? new KernelEtwLearnRecorder();
        _restoreHandler = restoreHandler;
        _connectTimeout = connectTimeout ?? TimeSpan.FromSeconds(30);
    }

    public async Task RunAsync(CancellationToken ct)
    {
        using var pipe = ElevatedWorkerPipeSecurity.CreateServerStream(_pipeName, _allowedUserSid);
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(_connectTimeout);
        await pipe.WaitForConnectionAsync(connectCts.Token).ConfigureAwait(false);

        using var reader = new StreamReader(pipe, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), detectEncodingFromByteOrderMarks: false, bufferSize: 8192, leaveOpen: true);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), bufferSize: 8192, leaveOpen: true)
        {
            AutoFlush = true
        };
        using var writeLock = new SemaphoreSlim(1, 1);

        async Task SendAsync(ElevatedWorkerResponse response, CancellationToken sendCt)
        {
            var json = JsonSerializer.Serialize(response, ElevatedWorkerJsonContext.Default.ElevatedWorkerResponse);
            await writeLock.WaitAsync(sendCt).ConfigureAwait(false);
            try
            {
                await writer.WriteLineAsync(json.AsMemory(), sendCt).ConfigureAwait(false);
            }
            finally
            {
                writeLock.Release();
            }
        }

        // First frame must be handshake with matching 256-bit token.
        var firstLine = await reader.ReadLineAsync(ct).ConfigureAwait(false);
        if (firstLine is null)
        {
            return;
        }

        ElevatedWorkerRequest? handshake;
        try
        {
            handshake = JsonSerializer.Deserialize(firstLine, ElevatedWorkerJsonContext.Default.ElevatedWorkerRequest);
        }
        catch (JsonException)
        {
            await SendAsync(
                new ElevatedWorkerResponse
                {
                    Kind = ElevatedWorkerProtocol.KindError,
                    Ok = false,
                    ErrorMessage = "Malformed handshake frame."
                },
                ct).ConfigureAwait(false);
            return;
        }

        if (handshake is null ||
            !string.Equals(handshake.Command, ElevatedWorkerProtocol.CmdHandshake, StringComparison.Ordinal) ||
            !ElevatedWorkerProtocol.FixedTimeTokenEquals(_expectedToken, handshake.Token))
        {
            await SendAsync(
                new ElevatedWorkerResponse
                {
                    Kind = ElevatedWorkerProtocol.KindError,
                    Ok = false,
                    ErrorMessage = "Unauthorized IPC client: handshake token rejected."
                },
                ct).ConfigureAwait(false);
            return;
        }

        await SendAsync(new ElevatedWorkerResponse { Kind = ElevatedWorkerProtocol.KindAck, Ok = true }, ct)
            .ConfigureAwait(false);

        CancellationTokenSource? activeLearnCts = null;
        Task? activeLearnTask = null;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                ElevatedWorkerRequest? request;
                try
                {
                    request = JsonSerializer.Deserialize(line, ElevatedWorkerJsonContext.Default.ElevatedWorkerRequest);
                }
                catch (JsonException ex)
                {
                    await SendAsync(
                        new ElevatedWorkerResponse
                        {
                            Kind = ElevatedWorkerProtocol.KindError,
                            Ok = false,
                            ErrorMessage = $"Malformed IPC request: {ex.Message}"
                        },
                        ct).ConfigureAwait(false);
                    continue;
                }

                if (request is null)
                {
                    continue;
                }

                switch (request.Command)
                {
                    case ElevatedWorkerProtocol.CmdPing:
                        await SendAsync(new ElevatedWorkerResponse { Kind = ElevatedWorkerProtocol.KindPong, Ok = true }, ct)
                            .ConfigureAwait(false);
                        break;

                    case ElevatedWorkerProtocol.CmdStartLearnEtw:
                        if (activeLearnTask is { IsCompleted: false })
                        {
                            await SendAsync(
                                new ElevatedWorkerResponse
                                {
                                    Kind = ElevatedWorkerProtocol.KindError,
                                    Ok = false,
                                    ErrorMessage = "A Learn ETW recording session is already active."
                                },
                                ct).ConfigureAwait(false);
                            break;
                        }

                        if (string.IsNullOrWhiteSpace(request.AppName))
                        {
                            await SendAsync(
                                new ElevatedWorkerResponse
                                {
                                    Kind = ElevatedWorkerProtocol.KindError,
                                    Ok = false,
                                    ErrorMessage = "start_learn_etw requires AppName."
                                },
                                ct).ConfigureAwait(false);
                            break;
                        }

                        activeLearnCts?.Dispose();
                        activeLearnCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        var learnToken = activeLearnCts.Token;

                        await SendAsync(new ElevatedWorkerResponse { Kind = ElevatedWorkerProtocol.KindAck, Ok = true }, ct)
                            .ConfigureAwait(false);

                        activeLearnTask = Task.Run(
                            async () =>
                            {
                                try
                                {
                                    var options = new LearnRecorderOptions
                                    {
                                        AppName = request.AppName,
                                        ExecutablePath = request.ExecutablePath,
                                        CompanyName = request.CompanyName,
                                        Mode = LearnRecordingMode.ElevatedKernelEtw,
                                        LaunchExecutable = request.LaunchExecutable,
                                        Duration = request.DurationSeconds is > 0
                                            ? TimeSpan.FromSeconds(request.DurationSeconds.Value)
                                            : null,
                                        OnEvent = evt =>
                                        {
                                            var frame = new ElevatedWorkerResponse
                                            {
                                                Kind = ElevatedWorkerProtocol.KindLearnEvent,
                                                Ok = true,
                                                LearnEvent = ElevatedWorkerEventDto.FromDomain(evt)
                                            };

                                            try
                                            {
                                                SendAsync(frame, ct).GetAwaiter().GetResult();
                                            }
                                            catch
                                            {
                                                // Client closed pipe during streaming.
                                            }
                                        }
                                    };

                                    var recorded = await _etwRecorder.RecordAsync(options, learnToken).ConfigureAwait(false);
                                    await SendAsync(
                                        new ElevatedWorkerResponse
                                        {
                                            Kind = ElevatedWorkerProtocol.KindLearnCompleted,
                                            Ok = true,
                                            LearnEvents = recorded.Select(ElevatedWorkerEventDto.FromDomain).ToArray()
                                        },
                                        ct).ConfigureAwait(false);
                                }
                                catch (ElevationRequiredException ex)
                                {
                                    await SafeSendErrorAsync(ex.Message).ConfigureAwait(false);
                                }
                                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                                {
                                    // Pipe shutting down.
                                }
                                catch (Exception ex)
                                {
                                    await SafeSendErrorAsync(ex.Message).ConfigureAwait(false);
                                }
                            },
                            CancellationToken.None);
                        break;

                    case ElevatedWorkerProtocol.CmdStopLearnEtw:
                        activeLearnCts?.Cancel();
                        if (activeLearnTask is not null)
                        {
                            try
                            {
                                await activeLearnTask.ConfigureAwait(false);
                            }
                            catch
                            {
                                // Reported on worker task.
                            }
                        }

                        await SendAsync(new ElevatedWorkerResponse { Kind = ElevatedWorkerProtocol.KindAck, Ok = true }, ct)
                            .ConfigureAwait(false);
                        break;

                    case ElevatedWorkerProtocol.CmdApplyElevatedRestore:
                        if (_restoreHandler is null)
                        {
                            await SendAsync(
                                new ElevatedWorkerResponse
                                {
                                    Kind = ElevatedWorkerProtocol.KindError,
                                    Ok = false,
                                    ErrorMessage = "No elevated restore handler configured in this worker instance."
                                },
                                ct).ConfigureAwait(false);
                        }
                        else
                        {
                            var restoreResponse = await _restoreHandler(request, ct).ConfigureAwait(false);
                            await SendAsync(restoreResponse, ct).ConfigureAwait(false);
                        }

                        break;

                    case ElevatedWorkerProtocol.CmdShutdown:
                        activeLearnCts?.Cancel();
                        if (activeLearnTask is not null)
                        {
                            try
                            {
                                await activeLearnTask.WaitAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
                            }
                            catch
                            {
                                // Best effort drain before bye.
                            }
                        }

                        await SendAsync(new ElevatedWorkerResponse { Kind = ElevatedWorkerProtocol.KindBye, Ok = true }, ct)
                            .ConfigureAwait(false);
                        return;

                    default:
                        await SendAsync(
                            new ElevatedWorkerResponse
                            {
                                Kind = ElevatedWorkerProtocol.KindError,
                                Ok = false,
                                ErrorMessage = $"Unknown IPC command '{request.Command}'."
                            },
                            ct).ConfigureAwait(false);
                        break;
                }
            }
        }
        finally
        {
            activeLearnCts?.Cancel();
            if (activeLearnTask is not null)
            {
                try
                {
                    await activeLearnTask.WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore teardown wait timeout.
                }
            }

            activeLearnCts?.Dispose();
        }

        async Task SafeSendErrorAsync(string message)
        {
            try
            {
                await SendAsync(
                    new ElevatedWorkerResponse
                    {
                        Kind = ElevatedWorkerProtocol.KindError,
                        Ok = false,
                        ErrorMessage = message
                    },
                    CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Ignore if pipe already disconnected.
            }
        }
    }
}

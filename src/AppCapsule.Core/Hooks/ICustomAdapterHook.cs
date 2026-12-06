using AppCapsule.Core.Adapters;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Primitives;
using AppCapsule.Core.Sources;

namespace AppCapsule.Core.Hooks;

/// <summary>
/// Escape-hatch extension point for non-declarative Windows configuration capture and restore logic.
/// </summary>
public interface ICustomAdapterHook
{
    string HookId { get; }

    Task<PrimitiveCaptureResult> CaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        CancellationToken ct);

    Task<RestoreStageResult> StageRestoreAsync(
        AdapterManifest manifest,
        AdapterItem item,
        IReadOnlyList<CapturedPayload> payloads,
        ICaptureSource targetSource,
        IReadOnlyDictionary<string, string> volumeRoots,
        CancellationToken ct);
}

/// <summary>
/// Optional extension of <see cref="ICustomAdapterHook"/> supporting explicit opt-in
/// capture of DPAPI-protected raw private keys (<c>--include-private-keys</c>).
/// </summary>
public interface IPrivateKeyAwareCustomHook : ICustomAdapterHook
{
    Task<PrimitiveCaptureResult> CaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        bool includePrivateKeys,
        CancellationToken ct);
}

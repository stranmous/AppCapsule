# `M3-01`: Dual-Mode "Learn App" Windows Recorder, Kernel ETW & Authenticated `--elevated-worker` Named-Pipe IPC

## Who & When

- **Task ID:** `M3-01`
- **Agent:** `antigravity`
- **Branch:** `antigravity/M3-01-learn-etw-ipc`
- **Commit Hash(es):** `pending-commit` *(recorded in branch commit history)*
- **Date/Time (UTC):** `2026-12-06T11:17:00Z`

## Where

- **Added:**
  - `src/AppCapsule.Windows/Learn/ILearnSessionRecorder.cs`
  - `src/AppCapsule.Windows/Learn/RegistrySnapshotDiffHelper.cs`
  - `src/AppCapsule.Windows/Learn/StandardLearnRecorder.cs`
  - `src/AppCapsule.Windows/Learn/KernelEtwLearnRecorder.cs`
  - `src/AppCapsule.Windows/Learn/WindowsLearnService.cs`
  - `src/AppCapsule.Windows/Ipc/ElevatedWorkerProtocol.cs`
  - `src/AppCapsule.Windows/Ipc/ElevatedWorkerPipeSecurity.cs`
  - `src/AppCapsule.Windows/Ipc/ElevatedWorkerServer.cs`
  - `src/AppCapsule.Windows/Ipc/ElevatedWorkerClient.cs`
  - `src/AppCapsule.Windows/Ipc/ElevatedWorkerLauncher.cs`
  - `src/AppCapsule.Cli/Commands/LearnCommand.cs`
  - `src/AppCapsule.Cli/Commands/ElevatedWorkerCommand.cs`
  - `tests/AppCapsule.Windows.Tests/Learn/LearnWindowsTests.cs`
  - `tests/AppCapsule.Windows.Tests/Ipc/ElevatedWorkerIpcTests.cs`
  - `tests/AppCapsule.Windows.Tests/Cli/CliM3LearnCommandsTests.cs`
  - `docs/agent-logs/2026-12-06_M3-01_antigravity_learn-etw-ipc.md`
- **Modified:**
  - `Directory.Packages.props` *(pinned `Microsoft.Diagnostics.Tracing.TraceEvent` `4.0.2` [MIT])*
  - `src/AppCapsule.Windows/AppCapsule.Windows.csproj` *(added `<PackageReference Include="Microsoft.Diagnostics.Tracing.TraceEvent" />`)*
  - `src/AppCapsule.Cli/CompositionRoot.cs` *(added Learn recorder / elevation seams and `WindowsLearnService`)*
  - `src/AppCapsule.Cli/Program.cs` *(registered `learn` subcommand and hidden `--elevated-worker` options)*
  - `src/AppCapsule.Cli/Rendering/ConsoleRenderers.cs` *(added `RenderLearnSummary`)*
  - `TASK_BOARD.md` *(marked `M3-01` `Done`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **Standard Non-Elevated Learn Recorder (`StandardLearnRecorder` + `RegistrySnapshotDiffHelper`):**
  - Captures lightweight hashed snapshots (`SHA256`) of `HKCU\Software` (without retaining large values), watches `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%` recursively plus top-level `%USERPROFILE%` non-recursively (avoiding triple duplicate events across AppData), deduplicates rapid file write bursts (`100 ms`), diffs before/after registry keys & values, and feeds recorded events into `M3-01A`'s `LearnAdapterSynthesizer` + `SecretScanner`.
- **Elevated Kernel ETW Recorder (`KernelEtwLearnRecorder`):**
  - Fails fast with `ElevationRequiredException` (CLI exit `5`) when `TraceEventSession.IsElevated() != true`.
  - When elevated, opens `TraceEventSession` enabling `KernelTraceEventParser.Keywords.Process | FileIO | FileIOInit | Registry`, filters events via `PidTreeTracker` (root + descendants + trailing flushed events), and normalizes NT device paths (`QueryDosDeviceW`) and `\REGISTRY\...` keys (`NtPathNormalizer`).
- **Authenticated `--elevated-worker` Named-Pipe IPC (`ElevatedWorkerServer` / `ElevatedWorkerClient` / `ElevatedWorkerLauncher`):**
  - Protects named pipes and one-time token files with explicit non-inherited ACLs allowing only the target/launching user SID, `BUILTIN\Administrators`, and `SYSTEM` (never `Everyone`), validates pipe names, verifies 256-bit handshake tokens in fixed time (`CryptographicOperations.FixedTimeEquals`), overwrites and deletes the one-time token file immediately on read, and streams live `learn_event` frames over NDJSON using `System.Text.Json` source generation.
- **Zero overlap with parallel `M3-02A`:** Zero files touched in `src/AppCapsule.Core/**` or `tests/AppCapsule.Core.Tests/**`.

## Why (Decisions & Trade-offs)

- **Separate `WindowsLearnService` file-save cancellation from recording stop signal:** Stopping a capture loop via Enter (`CancellationToken`) must finish synthesizing and persisting `<vault>/custom-adapters/<slug>.yaml` cleanly instead of throwing `TaskCanceledException`.
- **`NamedPipeServerStreamAcl.Create` without `PipeOptions.CurrentUserOnly` + explicit SID DACL:** Allows Over-The-Shoulder UAC elevation (standard user spawning a separate Admin account) while still locking out arbitrary local processes.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Full Solution Build | `dotnet build AppCapsule.slnx --no-restore` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Windows + Core Suite | `dotnet test AppCapsule.slnx --no-build` | **Passed** (`198 / 198`, `0` failed, `0` skipped) |
| Core Release AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| `PublishSingleFile` + CLI Smoke | `dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m3` + `.\artifacts\publish-m3\capsule.exe learn --help` | **Passed** (`TraceEvent` `4.0.2` bundled cleanly; `learn --help` exited `0`; output folder removed after check) |

- **Deferred / Environment Limits:**
  - Live elevated Kernel ETW session (`TraceEventSession.EnableKernelProvider`) requires an interactive Admin/UAC host session; non-elevated fail-fast (`ExitCodes.ElevationRequired` = `5`), `PidTreeTracker`, `NtPathNormalizer`, real `StandardLearnRecorder` + `HKCU` diff, and authenticated named-pipe streaming IPC (with an injected test recorder) were executed and verified locally.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified client pipe connects before `StreamWriter` (`AutoFlush = true`) construction so `ConnectAsync` never throws `Pipe hasn't been connected yet`.
  - Verified Learn tests isolate user profile roots outside `%TEMP%` (which matches `LearnNoiseFilter`'s `/temp/` segment filter) and clean up temp dirs + isolated `HKCU\Software\AppCapsule_Test_Learn_*` subkeys in `Dispose`.
- **Follow-up Items:**
  - Audit and merge Cloud Gemini's parallel PR #8 (`M3-02A`), then proceed with `M3-02B` (`WindowsSandboxRunner`) / `M1P-01` / `M4-01`.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T11:17:00Z`
- **Verification on Target Host:** `Windows 10/11 x64 (.NET 10.0.404): dotnet build AppCapsule.slnx (0W/0E), dotnet test AppCapsule.slnx (198/198 passed), Core Release AOT analyzer (0W/0E), win-x64 PublishSingleFile + capsule.exe learn --help smoke test passed.`
- **Sign-off Notes:** `Audited and verified locally on Windows; merging M3-01 into main alongside Cloud PR #8 review.`

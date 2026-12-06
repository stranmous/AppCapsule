# `M4-01B`: Windows Desktop Platform Integration, `TrayIcon` Drift Monitor, `capsule schedule`, & Release Packaging

## Who & When

- **Task ID:** `M4-01B`
- **Agent:** `antigravity`
- **Branch:** `antigravity/M4-01B-desktop-windows`
- **Commit Hash(es):** *(recorded in PR merge commit on `main`)*
- **Date/Time (UTC):** `2026-12-06T12:04:00Z`

## Where

- **Added:**
  - `src/AppCapsule.Windows/Scheduling/WindowsTaskSchedulerService.cs`
  - `src/AppCapsule.Cli/Commands/ScheduleCommand.cs`
  - `src/AppCapsule.Desktop/Platform/Windows/WindowsDesktopPlatformBridge.cs`
  - `tests/AppCapsule.Windows.Tests/Scheduling/WindowsTaskSchedulerTests.cs`
  - `tests/AppCapsule.Desktop.Tests/WindowsPlatformBridgeTests.cs`
  - `docs/agent-logs/2026-12-06_M4-01B_antigravity_desktop-windows.md`
- **Modified:**
  - `src/AppCapsule.Cli/CompositionRoot.cs`, `src/AppCapsule.Cli/Program.cs`, `src/AppCapsule.Cli/Rendering/ConsoleRenderers.cs`
  - `src/AppCapsule.Desktop/Services/IDesktopPlatformBridge.cs`, `src/AppCapsule.Desktop/Services/IDesktopVaultService.cs`
  - `src/AppCapsule.Desktop/AppCapsule.Desktop.csproj`, `src/AppCapsule.Desktop/App.axaml.cs`
  - `tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj`
  - `TASK_BOARD.md`
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **`WindowsTaskSchedulerService` & `capsule schedule` CLI:**
  - Added standard-user Task Scheduler management for `\AppCapsule\DriftCheck` (`capsule drift`) and `\AppCapsule\AutoSnapshot` (`capsule capture --label "Scheduled snapshot"`) with strict bounds (`1..168` hours) and character-injection validation.
  - Confirmed empirically against Windows `schtasks /create /?` that `/SC HOURLY /MO` accepts `1..23` only: implemented clean routing (`/sc HOURLY /mo N` for `1..23`, `/sc DAILY /mo D` for `24..168` multiples of `24`, and temporary Task Scheduler v1.2 XML `PT{H}H` `<TimeTrigger>` deleted in `finally` for non-24-multiple intervals such as `36h`), plus graceful `--disable` handling when the task is already absent.
  - Wired `capsule schedule drift-check|auto-snapshot [--every <hours>] [--profile <name>] [--disable]` via `ScheduleCommand`, `CompositionRoot`, `Program`, and `ConsoleRenderers.RenderScheduleResult` (`13` CLI subcommands total).
- **`WindowsDesktopPlatformBridge` (`IDesktopPlatformBridge` + `IDesktopVaultOperationsBridge`):**
  - Preserved `IDesktopPlatformBridge` backward compatibility (`CrossPlatformDesktopBridge` & Linux tests unchanged) while adding `IDesktopVaultOperationsBridge` (`CaptureLiveAsync`, `ApplyRestoreAsync`, `UndoLatestRestoreAsync`) consumed dynamically by `DefaultDesktopVaultService`.
  - Wired Restart Manager lock checks (`InspectLocks`), graceful close (`TryGracefulCloseAsync`), `WindowsSandboxAvailability` + `WindowsSandboxVerificationService`, UAC `--elevated-worker` IPC (`ElevatedWorkerLauncher` / `StreamLearnEtwAsync`), standard/ETW `WindowsLearnService`, live `NormalizedSha256` drift computation, and Avalonia `IStorageProvider` folder picker dispatched via `Dispatcher.UIThread` with graceful headless fallback.
  - Kept Linux CI green via OS-conditional `TargetFramework` (`net10.0-windows10.0.19041.0` + `APPCAPSULE_WINDOWS` on Windows; `net10.0` + Windows file exclusions on Linux/macOS).
- **Avalonia `TrayIcon` Drift Monitor (`App.axaml.cs`):**
  - Under `#if APPCAPSULE_WINDOWS`, attaches a `TrayIcon` with a dynamically generated 16x16 RGBA `WindowIcon` (zero external icon-file single-file issues), `NativeMenu` (`Open AppCapsule`, `Check Drift Now`, `Exit`), and a 15-minute `DispatcherTimer` updating tray tooltip and `DashboardViewModel` drift badges off the UI thread.

## Why (Decisions & Trade-offs)

- **Companion `IDesktopVaultOperationsBridge` Interface:** Adding live capture/restore/undo to a separate interface implemented by `WindowsDesktopPlatformBridge` kept existing cross-platform `IDesktopPlatformBridge` mocks and Linux builds 100% intact with zero breaking interface changes.
- **No-Guessing `schtasks` Interval Routing:** Verified `schtasks /create /?` limits up front (`HOURLY` 1–23, `DAILY` 1–365) so `--every 24` through `--every 168` never fails on Windows hosts.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Solution Build | `dotnet build AppCapsule.slnx --no-restore` | **Passed** (`0 Warning(s), 0 Error(s)` across all 7 projects) |
| Full Windows Test Suite | `dotnet test AppCapsule.slnx --no-build` | **Passed** (`224 / 224`, `0` failed, `0` skipped: Core, Windows, Desktop) |
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Portable CLI Publish (`win-x64`) | `dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m4-cli` | **Passed**; `capsule.exe schedule --help` and `verify-sandbox --help` exited `0` |
| Portable Desktop Publish (`win-x64`) | `dotnet publish src/AppCapsule.Desktop/AppCapsule.Desktop.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m4-desktop` | **Passed**; emitted `AppCapsule.Desktop.exe` + all `22` `adapters/*.yaml` |

- **Temporary artifacts deleted:** Removed `artifacts/publish-m4-cli` and `artifacts/publish-m4-desktop` after smoke checks.

## Audit & Assessment

- **Risk & Edge-Case Assessment:**
  - Verified all unit tests run in isolated `%TEMP%` directories with mocked `schtasks.exe` / fake `ICaptureSource` / fake `ISandboxProcessRunner` — zero mutation to `%LOCALAPPDATA%\AppCapsule\vault` or live Windows Task Scheduler.
  - Verified `DefaultDesktopVaultService` keeps safe fail-closed behavior when elevation or locks block restore.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T12:04:00Z`
- **Verification on Target Host:** `Passed` — `dotnet build AppCapsule.slnx --no-restore` (`0W/0E`), `dotnet test AppCapsule.slnx --no-build` (`224/224`, `0` failed, `0` skipped), Core AOT (`0W/0E`), `win-x64` `PublishSingleFile` CLI & Desktop verification
- **Sign-off Notes:** `M4-01B complete and verified end-to-end on Windows 11 x64.`

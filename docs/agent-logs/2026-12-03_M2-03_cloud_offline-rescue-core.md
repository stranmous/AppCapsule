# `M2-03`: Wedge B `OfflineDriveSource` Core, Rescue Adapters & `rescue-report` Generator

## Who & When

- **Task ID:** `M2-03`
- **Agent:** `cloud`
- **Branch:** `cloud/M2-03-offline-rescue-core`
- **Commit Hash(es):** `d205c20` *(plus audit-log & `TASK_BOARD.md` commit on this branch)*
- **Date/Time (UTC):** `2026-12-03T15:27:22Z`

## Where

- **Added:**
  - `src/AppCapsule.Core/Sources/OfflineDriveSource.cs`
  - `src/AppCapsule.Core/Engine/RescueReportGenerator.cs`
  - `adapters/rescue/rescue-wifi-profiles.yaml`
  - `adapters/rescue/rescue-browser-bookmarks.yaml`
  - `tests/AppCapsule.Core.Tests/Sources/OfflineDriveSourceTests.cs`
  - `docs/agent-logs/2026-12-03_M2-03_cloud_offline-rescue-core.md`
- **Modified:**
  - `tests/AppCapsule.Core.Tests/Adapters/BuiltInAdaptersTests.cs` *(updated built-in manifest count `20 -> 22`, added `ExpectedRescueIds` assertions, and registered `wifi-profiles-offline` + `browser-bookmarks-offline` hook IDs)*
  - `TASK_BOARD.md` *(updated `M2-03` owner to `cloud` and status to `In Review (PR)`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- Implemented `OfflineDriveSource` (`src/AppCapsule.Core/Sources/OfflineDriveSource.cs`) implementing `ICaptureSource` for Wedge B dead-drive rescue (Spec §8.1 & §8.2):
  - Resolves either a mounted drive root (`D:\`) or a direct user profile path (`D:\Users\OldUser`), excludes Windows system directories (`Public`, `Default`, `Default User`, `All Users`, `defaultuser0`), and fails clearly if multiple user profiles exist without explicit `TargetUser`.
  - Never calls host `DriveInfo` (`GetFixedVolumes()` always returns `[]`) and returns `SkippedOffline = true` for all `RunCliAsync` probes.
  - Resolves offline REGF hives + sidecar `.LOG1`/`.LOG2` transaction logs read-only for `HKCU` (`NTUSER.DAT`), `HKCU\Software\Classes` (`UsrClass.dat`), `HKLM\SOFTWARE` (`SOFTWARE`), `HKLM\SYSTEM` (`SYSTEM`), and MSIX (`SystemAppData/Helium/User.dat` with `Registry.dat`/`settings.dat` fallbacks), delegating parsing to `IOfflineRegistryHiveReader`.
  - Introduces `IOfflineFileSystem` + `StandardOfflineFileSystem` + `OfflineAccessDeniedException` (prompting elevation with `SeBackupPrivilege` / `FILE_FLAG_BACKUP_SEMANTICS` when foreign-SID NTFS ACLs deny access) so `M2-04` can plug in Windows backup-privilege reads without breaking `AppCapsule.Core`'s NativeAOT boundary.
  - Provides `BuildOriginalOsTokenizationContext()`, `TokenizeOfflineText()`, and `TokenizeOfflinePath()` honoring `--original-system-drive` (default `C:`) and rewriting any non-system drive letter across raw backslash, JSON-escaped, forward-slash, and `file:///` URI forms to `{{FOREIGN_VOLUME:<Letter>}}`.
- Added the two Spec §5 & §7 offline rescue-only manifests (`category: rescue`, `supportLevel: rescue_only`):
  - `adapters/rescue/rescue-wifi-profiles.yaml` (`hookId: wifi-profiles-offline`)
  - `adapters/rescue/rescue-browser-bookmarks.yaml` (`hookId: browser-bookmarks-offline`)
- Implemented `RescueReportGenerator` (`src/AppCapsule.Core/Engine/RescueReportGenerator.cs`):
  - Produces `rescue-report.json` via AOT source-generated `RescueReportJsonContext` (`[JsonSerializable(typeof(RescueReportModel))]`, zero reflection).
  - Produces a standalone, offline-readable, HTML-escaped `rescue-report.html` summarizing recovered adapters/entries, DPAPI Post-Restore Re-Auth Checklist, unresolved `{{FOREIGN_VOLUME:...}}` tokens, warnings, and `winget configure` / reinstall next steps.
- Zero new NuGet packages added (`Registry` remains in `AppCapsule.Windows` per Spec §5).

## Why (Decisions & Trade-offs)

- **Keeping Eric Zimmerman's `Registry` out of `AppCapsule.Core`:** Spec §5 assigns `Registry` (`netstandard2.0`, depends on `Serilog`) to `AppCapsule.Windows`. Defining `IOfflineRegistryHiveReader` in `AppCapsule.Core` preserves `EnableAotAnalyzer=true` (`0` warnings) and lets `M2-04` (`antigravity`) wire `Registry` + `ProcessTransactionLogs` in `AppCapsule.Windows`.
- **`IOfflineFileSystem` + `OfflineAccessDeniedException`:** Keeps `AppCapsule.Core` 100% OS-agnostic while giving `M2-04` a single clean seam to inject `SeBackupPrivilege` + `CreateFile(..., FILE_FLAG_BACKUP_SEMANTICS)` without touching `OfflineDriveSource`.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| M2-03 Offline Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj -- --filter-class AppCapsule.Core.Tests.Sources.OfflineDriveSourceTests` | **Passed** (`5 / 5`, `0` failed, `0` skipped) |
| Built-In Adapter Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj -- --filter-class AppCapsule.Core.Tests.Adapters.BuiltInAdaptersTests` | **Passed** (`2 / 2`, all `22` manifests validated) |
| Full Core Suite (Linux) | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | `103 / 114` passed (`11` pre-existing Linux path-separator failures in `RestoreTransactionTests`; `0` failures in all other suites) |
| Full Solution Cross-Compile | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | **Passed** (`0 Warning(s), 0 Error(s)` across all 5 projects) |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | **Deferred (Cloud Linux)** — verify locally on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity`):**
  - Run `dotnet test AppCapsule.slnx` on Windows (`Core.Tests` + `Windows.Tests`) and record sign-off before merging PR to `main`.
  - Reconcile `TASK_BOARD.md` row updates when merging PR #1 (`M2-01`), PR #2 (`M2-02`), and PR #3 (`M2-03`) sequentially into `main`.
  - In `M2-04` (`AppCapsule.Windows` + `AppCapsule.Cli`):
    1. Implement `ManagedRegfHiveReader : IOfflineRegistryHiveReader` using Eric Zimmerman's `Registry` NuGet (`ProcessTransactionLogs` in-memory on temp copies of `NTUSER.DAT` + `.LOG1`/`.LOG2`).
    2. Implement `BackupPrivilegeOfflineFileSystem : IOfflineFileSystem` using `SeBackupPrivilege` + `CreateFile(..., FILE_FLAG_BACKUP_SEMANTICS)`.
    3. Implement the `wifi-profiles-offline` and `browser-bookmarks-offline` `ICustomAdapterHook` handlers and wire `capsule rescue <sourceRoot> [--original-system-drive C:]`.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified user discovery excludes system directories, supports both drive-root and direct `Users/<OldUser>` roots, and never queries host `DriveInfo`.
  - Verified hive path resolution + `.LOG1`/`.LOG2` discovery across `NTUSER.DAT`, `UsrClass.dat`, `SOFTWARE`, `SYSTEM`, and MSIX `Helium/User.dat`.
  - Verified `--original-system-drive` + `{{FOREIGN_VOLUME:<Letter>}}` tokenization across Windows backslash, JSON-escaped, forward-slash, and `file:///` URI formats.
  - Verified `OfflineAccessDeniedException` propagation and XSS-safe HTML escaping in `RescueReportGenerator`.
- **Follow-up Items:**
  - All three cloud-ready M2 tasks (`M2-01`, `M2-02`, `M2-03`) are now complete in PRs #1–#3, unblocking `M2-04` on Windows once `antigravity` verifies and merges them.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-05T23:16:30Z`
- **Verification on Target Host:** `dotnet build AppCapsule.slnx --no-restore` (`0 Warning(s), 0 Error(s)`), `dotnet test AppCapsule.slnx` (`175 / 175` passed, `0` failed, `0` skipped), `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` (`0 Warning(s), 0 Error(s)`).
- **Sign-off Notes:** `Reconciled TASK_BOARD.md (M2-01..M2-03 Done, M2-04 Ready Local); applied 4 Windows audit fixes: (1) OfflineDriveSource.NormalizeSourceRoot preserving trailing slash on 2-char Windows drive roots + exact Software\Classes\ boundary check, (2) SupportLevel.RescueOnly guards across CaptureOrchestrator/EngineModels/RestorePlanner/ConsoleRenderers, (3) WifiProfilesOfflineHook + BrowserBookmarksOfflineHook registered in WindowsHookRegistry (8 hooks), and (4) updated built-in adapter/hook count assertions (20->22, 6->8) plus 3 regression tests in OfflineDriveSourceTests; approved and merged to main.`

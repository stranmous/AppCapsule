# `M4-03`: Desktop UI Polish & Missing GUI Workflows (`AppCapsule.Desktop`)

## Who & When

- **Task ID:** `M4-03`
- **Agent:** `cloud`
- **Branch:** `cloud/M4-03-desktop-ui-polish`
- **Commit Hash(es):** `dd7c627` *(plus audit-log commit on this branch)*
- **Date/Time (UTC):** `2026-12-06T15:16:12Z`

## Where

- **Added:**
  - `src/AppCapsule.Desktop/ViewModels/ScheduleViewModel.cs`
  - `src/AppCapsule.Desktop/Views/ScheduleView.axaml`
  - `src/AppCapsule.Desktop/Views/ScheduleView.axaml.cs`
  - `tests/AppCapsule.Desktop.Tests/DesktopPolishAndWorkflowTests.cs`
  - `docs/agent-logs/2026-12-06_M4-03_cloud_desktop-ui-polish.md`
- **Modified:**
  - `src/AppCapsule.Desktop/App.axaml`
  - `src/AppCapsule.Desktop/Services/{DesktopModels.cs, IDesktopPlatformBridge.cs, IDesktopVaultService.cs}`
  - `src/AppCapsule.Desktop/ViewModels/{ViewModelBase.cs, MainWindowViewModel.cs, DashboardViewModel.cs, WorkstationViewModel.cs, SnapshotsViewModel.cs, RestoreWizardViewModel.cs, RescueLearnViewModel.cs}`
  - `src/AppCapsule.Desktop/Views/{MainWindow.axaml, MainWindow.axaml.cs, DashboardView.axaml, WorkstationView.axaml, SnapshotsView.axaml, RestoreWizardView.axaml, RescueLearnView.axaml}`
  - `tests/AppCapsule.Desktop.Tests/DesktopViewModelsTests.cs`
- **Deleted:**
  - *(none — `TASK_BOARD.md`, `AppCapsule.slnx`, `Directory.Packages.props`, `*.csproj`, `App.axaml.cs`, `Platform/Windows/**`, `AppCapsule.Core`, `AppCapsule.Windows`, and `AppCapsule.Cli` left untouched)*

## What & How (Implementation Notes)

- **Theme-Aware Styling & Dark/Light Switcher (`App.axaml`, `MainWindow.axaml`, `MainWindowViewModel.cs`, all `Views/*.axaml`):**
  - Replaced all hardcoded dark-only hex colors with `ThemeDictionaries` (`Dark` and `Light`) in `App.axaml` (`{DynamicResource ...}`) and added `Button.nav-btn` / `Button.nav-btn.active` styles.
  - Added `ToggleThemeCommand` on `MainWindowViewModel` safely updating `Application.Current.RequestedThemeVariant` when non-null.
- **Active Navigation Highlight & Auto-Load (`MainWindow.axaml(.cs)`, `MainWindowViewModel.cs`):**
  - Added `IsDashboardActive`..`IsScheduleActive` flags bound to `Classes.active` on sidebar buttons.
  - Wired `MainWindow.Opened` to `InitializeOnOpenedAsync()` (loading Dashboard immediately on startup) plus lazy first-visit refresh when navigating to `Workstation`, `Snapshots`, or `Schedule`.
- **Non-Breaking Schedule Seam & 6th View (`IDesktopScheduleBridge`, `ScheduleView.axaml`, `ScheduleViewModel.cs`):**
  - Preserved all existing signatures on `IDesktopPlatformBridge` and `IDesktopVaultOperationsBridge` (verified via full solution cross-compile against `WindowsDesktopPlatformBridge`).
  - Added optional companion `IDesktopScheduleBridge` implemented on `CrossPlatformDesktopBridge`, and built `ScheduleView`/`ScheduleViewModel` managing `\AppCapsule\DriftCheck` and `\AppCapsule\AutoSnapshot` with `1..168` hour validation and optional profile names.
- **Inline Snapshot Export (`IDesktopVaultService.ExportSnapshotAsync`, `DefaultDesktopVaultService`, `SnapshotsView`/`SnapshotsViewModel`):**
  - Added `.capsule` (standard ZIP or `APPCAP01` passphrase-encrypted via `CapsuleArchiveService`) and `--format git-dir` (`GitDirExporter`) export directly inside `SnapshotsView` with `Browse...` (`PickFolderAsync`) support.
- **UX Polish & Error Resilience:**
  - Added `ViewModelBase.RunSafeAsync` + `ErrorMessage` / `HasError` banner and `ProgressBar IsIndeterminate="True" IsVisible="{Binding IsBusy}"` across all 6 views so async exceptions never crash the UI.
  - Upgraded `SnapshotsView` with `SnapshotTimelineItem` (`PINNED` badge, formatted UTC timestamp, label, raw/stored size summary), color-coded diff badges (`ADDED`/`MODIFIED`/`REMOVED`/`NOISE`), and empty-state banners.
  - Added `Browse...` folder buttons (`PickFolderAsync`) in `SnapshotsView`, `RestoreWizardView` (volume remap target), and `RescueLearnView` (Source Root & Report Output Directory).

## Why (Decisions & Trade-offs)

- **Optional companion `IDesktopScheduleBridge`:** Avoids breaking `WindowsDesktopPlatformBridge` on `main` while letting `antigravity` implement `IDesktopScheduleBridge` via `WindowsTaskSchedulerService` with a single interface addition.
- **`RunSafeAsync` in `ViewModelBase`:** Centralizes busy-state toggling, error clearing, cancellation handling, and exception surfacing across all async `[RelayCommand]` handlers without duplicated boilerplate.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Desktop Build | `dotnet build src/AppCapsule.Desktop/AppCapsule.Desktop.csproj` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Desktop Tests | `dotnet test tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj` | **Passed** (`10 / 10`, `0` failed, `0` skipped) |
| Core Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | **Passed** (`139 / 139`, `0` failed, `0` skipped) |
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Solution Cross-Compile | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | **Passed** (`0 Warning(s), 0 Error(s)` across all 7 projects including `WindowsDesktopPlatformBridge`) |
| Full Windows Suite & Visual Render | `dotnet test AppCapsule.slnx` + GUI Dark/Light launch on Windows | **Deferred (Cloud Linux)** — verify on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity`):**
  - Run `dotnet test AppCapsule.slnx` on Windows and visually inspect Dark & Light themes across all 6 views.
  - Implement `IDesktopScheduleBridge` on `WindowsDesktopPlatformBridge` backed by `WindowsTaskSchedulerService`.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified compiled XAML bindings (`x:CompileBindings="True"`) across all 7 `.axaml` views (`0` warnings under `TreatWarningsAsErrors=true`).
  - Verified encrypted `.capsule` (decrypted back via `CapsuleArchiveService.ReadManifestAsync`) and `--format git-dir` export round-trips against a real temp SQLite+Brotli vault in `DesktopPolishAndWorkflowTests`.
  - Verified `ScheduleViewModel` rejects `0` and `169` hours, `MainWindowViewModel` toggles themes safely without `Application.Current` and lazy-loads each tab once, and throwing vault services surface clean error banners without unhandled exceptions.
- **Follow-up Items:**
  - Wire `IDesktopScheduleBridge` on `WindowsDesktopPlatformBridge` on Windows.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T15:36:00Z`
- **Verification on Target Host:** `Passed` — Wired `IDesktopScheduleBridge` onto `WindowsDesktopPlatformBridge` + added `ResolveVaultPaths` (`--vault`) in `App.axaml.cs` + widened `SnapshotsView.axaml` passphrase `TextBox` (`Width="300"`), ran `dotnet build AppCapsule.slnx --no-restore` (`0W/0E`), `dotnet test AppCapsule.slnx --no-build` (`229/229` passed), Core AOT (`0W/0E`), and live visual inspection via `cua-driver` across all 6 views + Dark/Light themes.
- **Sign-off Notes:** `Clean MVVM polish, non-breaking IDesktopScheduleBridge seam, and crisp Dark/Light rendering across all 6 views. Approved and merged to main.`

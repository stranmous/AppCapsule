# `M4-06`: `Desktop ViewModel UI-Thread Synchronization & QuickCapture Drift Fix`

## Who & When

- **Task ID:** `M4-06`
- **Agent:** `antigravity`
- **Branch:** `antigravity/M4-06-desktop-ui-thread-fix`
- **Date/Time (UTC):** `2026-12-06T17:32:00Z`

## Where

- **Added:**
  - `docs/agent-logs/2026-12-06_M4-06_antigravity_desktop-ui-thread-fix.md`
- **Modified:**
  - `src/AppCapsule.Desktop/ViewModels/ViewModelBase.cs`
  - `src/AppCapsule.Desktop/ViewModels/MainWindowViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/DashboardViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/WorkstationViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/SnapshotsViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/RestoreWizardViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/RescueLearnViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/ScheduleViewModel.cs`
  - `tests/AppCapsule.Desktop.Tests/DesktopRedesignTests.cs`
  - `TASK_BOARD.md`
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **UI-Thread Continuation (`ViewModels/*.cs`):** During live mock-user testing of the published `AppCapsule.Desktop.exe`, clicking `Quick Capture` caused `RecentSnapshots` (`ObservableCollection<SnapshotTimelineItem>`) to render duplicate cards because `.ConfigureAwait(false)` resumed async continuations on ThreadPool threads instead of Avalonia's `AvaloniaSynchronizationContext`. Removed `.ConfigureAwait(false)` across all ViewModel awaits so `ObservableCollection` mutations and `ObservableProperty` notifications always execute on the UI thread (retaining `.ConfigureAwait(false)` inside `Services/**` and `Platform/**`).
- **Live Drift Refresh (`DashboardViewModel.QuickCaptureAsync`):** Updated `QuickCaptureAsync` to also assign `DriftChangeCount`, `DriftBadgeText`, and `HasDrift` from `LoadDashboardAsync`.
- **Regression Test:** Added `DashboardViewModel_QuickCaptureAsync_RefreshesSnapshotsWithoutDuplicatesAndUpdatesDrift` in `tests/AppCapsule.Desktop.Tests/DesktopRedesignTests.cs`.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Full Solution Build | `dotnet build AppCapsule.slnx --no-restore` | `0 Warning(s), 0 Error(s)` |
| Full Windows Test Suite | `dotnet test AppCapsule.slnx --no-build` | `Passed (237/237)` |
| Core Release AOT | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | `0 Warning(s), 0 Error(s)` |
| Live Published GUI Re-Test | Published `AppCapsule.Desktop.exe` against isolated mock vault | `Passed (zero duplicates)` |

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T17:34:00Z`
- **Verification on Target Host:** `Passed (237/237 tests, 0W/0E, Core AOT 0W/0E)`
- **Sign-off Notes:** Verified root cause and live post-fix behavior on Windows 11.

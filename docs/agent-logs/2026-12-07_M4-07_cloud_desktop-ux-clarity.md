# `M4-07`: `Plain-English & User-Friendly Desktop UX Overhaul`

## Who & When

- **Task ID:** `M4-07`
- **Agent:** `cloud`
- **Branch:** `cloud/M4-07-desktop-ux-clarity`
- **Commit Hash(es):** `17b3432` (implementation + tests), followed by audit log commit
- **Date/Time (UTC):** `2026-12-06T19:42:00Z`

## Where

- **Added:**
  - `tests/AppCapsule.Desktop.Tests/DesktopUxClarityTests.cs`
  - `docs/agent-logs/2026-12-07_M4-07_cloud_desktop-ux-clarity.md`
- **Modified:**
  - `src/AppCapsule.Desktop/App.axaml`
  - `src/AppCapsule.Desktop/Services/IDesktopVaultService.cs`
  - `src/AppCapsule.Desktop/ViewModels/ViewModelBase.cs`
  - `src/AppCapsule.Desktop/ViewModels/MainWindowViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/DashboardViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/WorkstationViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/SnapshotsViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/RestoreWizardViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/RescueLearnViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/ScheduleViewModel.cs`
  - `src/AppCapsule.Desktop/Views/MainWindow.axaml`
  - `src/AppCapsule.Desktop/Views/DashboardView.axaml`
  - `src/AppCapsule.Desktop/Views/WorkstationView.axaml`
  - `src/AppCapsule.Desktop/Views/SnapshotsView.axaml`
  - `src/AppCapsule.Desktop/Views/RestoreWizardView.axaml`
  - `src/AppCapsule.Desktop/Views/RescueLearnView.axaml`
  - `src/AppCapsule.Desktop/Views/ScheduleView.axaml`
  - `tests/AppCapsule.Desktop.Tests/DesktopViewModelsTests.cs`
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **Plain-English 6-Screen Sidebar (`MainWindow.axaml`):** Renamed navigation labels to `Dashboard`, `Tracked Apps`, `Save Points & Export`, `Restore & Sandbox`, `Dead-PC Rescue & Learn`, and `Auto-Backups`, with descriptive hover tooltips on every sidebar destination and capability pill.
- **Option 2 Safety Signaling (`App.axaml` + all 6 Views):** Added `Border.badge-safe` (green `Read-Only / Safe` badges on non-destructive actions like `Scan PC`, `Compare Changes`, `Preview Changes`, `Test in Windows Sandbox`, `Inspect Offline Drive`, and `Preview Disk Space`) and `Border.badge-write` (amber `Modifies PC • Auto-Undo Protected` / `Updates Scheduler` badges on write actions), plus plain-English `ToolTip.Tip` explanations on every primary button, badge, toggle, filter chip, and section action.
- **In-Page Guidance & Human-First Hierarchy:**
  - Added shared `ShowGuide` (default `true`), `GuideToggleLabel`, and `ToggleGuideCommand` on `ViewModelBase`, wired to a `? Show Guide` / `Hide Guide` button and sky-blue `Border.guide-banner` on all 6 screens.
  - Added a dismissible 3-step `"Quick Start — New to AppCapsule?"` card on `DashboardView` (`ShowQuickStart` / `ToggleQuickStartCommand`) with 3 horizontal action cards (`1. Save Your Setup`, `2. Export for a New PC`, `3. Test Safely in Sandbox`).
  - Added `SnapshotTimelineItem.DisplayTitle` (shows human label if present, otherwise `Workstation Backup` / `Scheduled Save Point` / `Auto-Undo Safety Backup` / `Dead-PC Rescue Backup`) rendered as bold primary text in Recent Save Points, Save Points A/B timelines, and the Dashboard `LATEST SAVE POINT` KPI card, with raw `SnapshotId` moved to subtle monospace secondary text.
  - Replaced engine jargon across all views (`SPACE SAVED` with `MinWidth="0" HorizontalAlignment="Stretch"` on `ProgressBar`, `Older Save Point (A)` / `Newer Save Point (B)`, `Password-Protect Backup (.capsule)`, `Clean Git Folder (Secrets Stripped)`, `Standard Recorder (No Admin Needed)`, `Deep System Recorder (Admin / Kernel ETW)`).
- **Three Functional UX Improvements:**
  1. **Optional Backup Label on Dashboard:** Added `DashboardViewModel.CaptureLabel` + compact `TextBox` beside `Save Backup Now`, backed by a non-breaking default interface method `IDesktopVaultService.TriggerQuickCaptureAsync(string? profileName, string? label, CancellationToken ct)` implemented in `DefaultDesktopVaultService` (updates the newly captured snapshot's `label` in SQLite and clears `CaptureLabel` on success).
  2. **One-Click `Save to My Adapters` in Learn App:** Added non-breaking default interface method `IDesktopVaultService.SaveCustomAdapterAsync(string appName, string yamlContent, CancellationToken ct)` implemented in `DefaultDesktopVaultService` (parses via `AdapterLoader.LoadFromYaml`, validates via `AdapterValidator.Validate`, sanitizes slug, writes UTF-8 without BOM to `_vaultPaths.CustomAdaptersDir/<slug>.yaml`), wired to `RescueLearnViewModel.SaveCustomAdapterCommand` and a callback in `MainWindowViewModel` that refreshes `Tracked Apps` immediately.
  3. **Collapsible Vault Cleanup (`Expander`):** Wrapped the retention/GC preview panel in `SnapshotsView.axaml` inside a closed-by-default `<Expander Header="Free Up Vault Disk Space (Retention Cleanup)" IsExpanded="False">`.
- **Encoding & UI-Thread Hygiene:** Replaced all mojibake characters (`â€¢`, `â€”`, `Â§`) with explicit Unicode escapes (`\u2022`, `\u2014`) and clean UTF-8, and preserved zero `.ConfigureAwait(false)` calls across all `src/AppCapsule.Desktop/ViewModels/*.cs` files (M4-06 invariant).

## Why (Decisions & Trade-offs)

- Placed `ShowGuide` and `ToggleGuideCommand` on `ViewModelBase` so every screen gets consistent collapsible guidance without duplicating boilerplate across 6 ViewModels.
- Used C# default interface methods on `IDesktopVaultService` for `TriggerQuickCaptureAsync(profile, label)` and `SaveCustomAdapterAsync` so existing test doubles and `WindowsDesktopPlatformBridge` remain 100% source-compatible with zero changes outside the allowed file scope.
- Kept Option 2 (color-coded safety pills + rich tooltips) instead of modal confirmation dialogs so power users keep 1-click speed while newcomers immediately see which actions are read-only vs. Auto-Undo protected.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | `Passed (140/140)` |
| Desktop Tests | `dotnet test tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj` | `Passed (21/21)` |
| AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | `0 Warning(s), 0 Error(s)` |
| Full Solution Build | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | `0 Warning(s), 0 Error(s)` |
| Guardrails | Zero `ConfigureAwait(false)` in ViewModels; zero mojibake in `AppCapsule.Desktop` | `Passed` |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | `Deferred (Cloud Linux)` |

- **Deferred / Environment Limits:** Live Windows visual rendering across Dark & Light themes (hover tooltips, `Expander` collapse/expand, `Quick Start` card wrapping, `ProgressBar` responsiveness, and live Windows `Save Backup Now` with custom label) is deferred to the local Windows host (`antigravity`).

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified zero breaking changes to `IDesktopPlatformBridge`, `IDesktopVaultOperationsBridge`, `IDesktopScheduleBridge`, and `IDesktopVaultService` by compiling all 7 projects in `AppCapsule.slnx` with `-p:EnableWindowsTargeting=true` (`0W/0E`).
  - Verified `SaveCustomAdapterAsync` rejects malformed YAML and schema-invalid manifests before touching disk and sanitizes adapter slugs to `[a-z0-9-]` preventing path traversal.
  - Verified `CaptureLabel` is cleared only on successful capture so users don't lose typed text if a capture fails.
- **Follow-up Items:** Live Windows screenshot verification across all 6 screens in Dark and Light themes by `antigravity` before merging.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T20:08:00Z`
- **Verification on Target Host:** `Passed` — `dotnet build AppCapsule.slnx --no-restore` (`0W/0E`), `dotnet test AppCapsule.slnx --no-build` (`242/242` passed: Core 140, Windows 81, Desktop 21), `AppCapsule.Core` Release AOT (`0W/0E`), and live Windows 11 6-screen GUI audit (Dark + Light themes, collapsible `How This Works` guide, `Quick Start` card, `Read-Only` / `Modifies PC` badges + hover tips, collapsed `Free Up Vault Disk Space` expander, and live `Save Backup Now` with custom label `"My Friendly Backup"` persisted and rendered as primary title with zero duplicates).
- **Sign-off Notes:** Approved cleanly with zero local code fixes required.

# `M4-05`: `Classy, Interactive Fluent Desktop UI Overhaul`

## Who & When

- **Task ID:** `M4-05`
- **Agent:** `cloud`
- **Branch:** `cloud/M4-05-desktop-ui-redesign`
- **Commit Hash(es):** `210d3f2` (implementation + tests), followed by audit log commit
- **Date/Time (UTC):** `2026-12-06T16:50:00Z`

## Where

- **Added:**
  - `tests/AppCapsule.Desktop.Tests/DesktopRedesignTests.cs`
  - `docs/agent-logs/2026-12-06_M4-05_cloud_desktop-ui-redesign.md`
- **Modified:**
  - `src/AppCapsule.Desktop/App.axaml`
  - `src/AppCapsule.Desktop/ViewModels/MainWindowViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/DashboardViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/WorkstationViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/SnapshotsViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/RestoreWizardViewModel.cs`
  - `src/AppCapsule.Desktop/ViewModels/ScheduleViewModel.cs`
  - `src/AppCapsule.Desktop/Views/MainWindow.axaml`
  - `src/AppCapsule.Desktop/Views/DashboardView.axaml`
  - `src/AppCapsule.Desktop/Views/WorkstationView.axaml`
  - `src/AppCapsule.Desktop/Views/SnapshotsView.axaml`
  - `src/AppCapsule.Desktop/Views/RestoreWizardView.axaml`
  - `src/AppCapsule.Desktop/Views/RescueLearnView.axaml`
  - `src/AppCapsule.Desktop/Views/RescueLearnView.axaml.cs`
  - `src/AppCapsule.Desktop/Views/ScheduleView.axaml`
  - `tests/AppCapsule.Desktop.Tests/DesktopPolishAndWorkflowTests.cs`
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **Design System (`App.axaml`):** Added layered Dark & Light `ThemeDictionaries` (`AppSidebarBg`, `AppSurfaceBg`, `AppCardBg`, `AppCardHoverBg`, `AppSubtleBg`, `AppBorderBrush`, semantic accent/success/warning/danger/noise tokens), 10 crisp `StreamGeometry` vector `PathIcon` resources, elevated `Border.card` / `Border.kpi-card` containers with subtle `BoxShadow`, custom `ListBox.capsule-list` + `ListBoxItem` hover/selected accent styles (eliminating Avalonia's default flat gray ListBox background), and semantic buttons (`Button.nav-btn`, `Button.primary`, `Button.secondary`, `Button.danger`, `Button.pill` + `.active`).
- **Shell (`MainWindow.axaml` / `MainWindowViewModel.cs`):** Added Fluent brand header (`IconShield` `PathIcon`, `AppCapsule`, `.NET 10 • M4`, live Sandbox/Elevation capability pill), vector icons on all 6 sidebar navigation items, dismissible top notification toast banner (`ToastMessage`, `HasToast`, `DismissToastCommand`), and cross-view jump coordinators (`JumpToSnapshotDiffAsync`, `JumpToSnapshotRestoreAsync`).
- **Interactive Dashboard (`DashboardView.axaml` / `DashboardViewModel.cs`):** Added hero header with `Quick Capture` (`Button.primary`), `Refresh Vault`, and `Quick Scan`; 4 elevated KPI cards with `PathIcon`s, CAS deduplication `ProgressBar`, and color-coded Live Drift pill (`In Sync` green vs `{N} Changes` amber); two-column workspace below with Recent Snapshots (up to 5) offering one-click `Diff`, `Restore`, and `Sandbox` jump buttons plus Adapter Catalog Summary (Apps/System/Rescue) and Quick Launch cards.
- **Workstation Master-Detail (`WorkstationView.axaml` / `WorkstationViewModel.cs`):** Added category filter chips (`All`, `Dev`, `Creator`, `Utility`, `System`, `Offline`), channel filter, keyword search, profile selector with `"Default Workstation"` fallback when empty, `Clear Filters` + `Capture All` actions, styled `ListBox.capsule-list`, and a right-hand elevated Adapter Inspector panel showing category, channel, support tier, version, and UAC elevation policy.
- **Snapshots & Export Studio (`SnapshotsView.axaml` / `SnapshotsViewModel.cs`):** Upgraded A/B snapshot timelines to `ListBox.capsule-list` cards with `PINNED` badges, UTC timestamps, size summaries, and one-click `Open in Restore`; added Export Studio with segmented `Capsule (.capsule)` / `Git-Dir` toggle pills, `ToggleSwitch` for `Encrypt (APPCAP01)`, `Width="320"` passphrase field, and `Browse...`; added diff path search `TextBox`, summary pill counts (`+N Added`, `~N Modified`, `-N Removed`, `N Noise`), and color-coded diff cards.
- **Restore & Sandbox Wizard (`RestoreWizardView.axaml` / `RestoreWizardViewModel.cs`):** Added Vault Snapshot Picker `ComboBox` (`AvailableSnapshots` syncing `TargetSnapshotId`) alongside manual `.capsule` path + `Browse...`, a 4-step readiness indicator bar (`Target`, `Volumes`, `Locks`, `Sandbox/Apply`), prominent `Apply Restore` (`Button.primary`) + `Test in Windows Sandbox` CTAs, and lazy first-visit snapshot loading on tab entry.
- **Rescue & Learn Tools (`RescueLearnView.axaml` / `RescueLearnView.axaml.cs`):** Styled both tools as elevated cards with `PathIcon`s, folder `Browse...` buttons, discovered user profile pills, monospace YAML preview, and a `Copy YAML` button using `TopLevel.GetTopLevel(this)?.Clipboard?.SetTextAsync(...)` (`Avalonia.Input.Platform`) with a safe headless fallback.
- **Schedule & Automation (`ScheduleView.axaml` / `ScheduleViewModel.cs`):** Added `ACTIVE` (green) / `PAUSED` (muted) status badges and quick interval preset chips (`6h`, `12h`, `24h Daily`, `168h Weekly`) synced bidirectionally with `NumericUpDown`.
- **Non-Breaking DI Seam:** Preserved all existing signatures on `IDesktopPlatformBridge`, `IDesktopVaultOperationsBridge`, and `IDesktopScheduleBridge` with zero modifications to `App.axaml.cs`, `Platform/Windows/**`, `AppCapsule.Core`, `AppCapsule.Windows`, or `AppCapsule.Cli`.

## Why (Decisions & Trade-offs)

- Used pure Avalonia `StreamGeometry` `PathIcon` resources instead of external icon font packages or bitmap assets to keep `Directory.Packages.props` untouched and maintain crisp vector rendering across DPI scales and Dark/Light themes.
- Kept `x:CompileBindings="True"` and explicit `x:DataType` across all 7 views and `DataTemplate`s so every binding is verified at compile time under `TreatWarningsAsErrors=true`.
- Updated `DesktopPolishAndWorkflowTests.MainWindowViewModel_TogglesThemeTracksActiveNavAndLazyLoadsEachTabOnce` to assert per-tab delta loads (`+1` on first visit, `+0` on repeat visit) because the redesigned `DashboardViewModel.RefreshAsync` now loads Recent Snapshots and Adapter Catalog Summary counts on startup.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | `Passed (140/140)` |
| Desktop Tests | `dotnet test tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj` | `Passed (15/15)` |
| AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | `0 Warning(s), 0 Error(s)` |
| Full Solution Build | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | `0 Warning(s), 0 Error(s)` |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | `Deferred (Cloud Linux)` |

- **Deferred / Environment Limits:** Live Windows Fluent visual inspection (Dark & Light theme rendering, `BoxShadow`, `PathIcon` alignment, clipboard `Copy YAML` on Win32, and `AppCapsule.Windows.Tests` execution) is deferred to the local Windows host (`antigravity`).

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified zero breaking changes to `WindowsDesktopPlatformBridge` by compiling the entire 7-project `AppCapsule.slnx` with `-p:EnableWindowsTargeting=true` (`0 Warning(s), 0 Error(s)`).
  - Verified `CopyYaml_Click` in `RescueLearnView.axaml.cs` catches clipboard unavailability gracefully on headless hosts and surfaces a clear status message instead of throwing.
  - Verified `WorkstationViewModel` falls back to `"Default Workstation"` when `LoadProfileNamesAsync` returns empty and preserves selected adapter across filter refreshes when still present.
- **Follow-up Items:** Live Windows GUI screenshot pass by `antigravity` across all 6 views in Dark and Light themes to validate visual spacing and contrast before merging.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T17:10:00Z`
- **Verification on Target Host:** `Passed` — `dotnet build AppCapsule.slnx --no-restore` (`0W/0E`), `dotnet test AppCapsule.slnx --no-build` (`236/236` passed: Core 140, Windows 81, Desktop 15), and live Windows 11 visual + interactive GUI audit via `cua-driver` across all 6 views (Dashboard, Workstation & Adapters, Snapshots & Diff, Restore & Sandbox, Rescue & Learn Tools, Schedule & Automation) in Dark and Light themes against an isolated seeded vault.
- **Sign-off Notes:** Approved. During the live Windows GUI audit, fixed 4 targeted polish issues: (1) `DashboardView.axaml` responsive wrapping/stacking for narrow widths (`Workstation Dashboard` header, `ProgressBar` `MinWidth="0"` + `Stretch`, `Recent Snapshots` action pills on their own row, and `Quick Launch` `Grid` text wrapping), (2) `SnapshotsView.axaml` header `ColumnSpacing="12"` + subtitle `TextWrapping="Wrap"`, (3) `ScheduleView.axaml` header/card subtitle `TextWrapping="Wrap"`, and (4) `RescueLearnView.axaml.cs` removing `.ConfigureAwait(false)` on `clipboard.SetTextAsync(...)` so `StatusMessage` resumes safely on the Avalonia UI thread.

# `M4-01A`: Cross-Platform Avalonia Desktop MVVM Core & 5-View Fluent UI Shell (`AppCapsule.Desktop`)

## Who & When

- **Task ID:** `M4-01A`
- **Agent:** `cloud`
- **Branch:** `cloud/M4-01A-desktop-mvvm`
- **Commit Hash(es):** `d894bbb` *(plus audit-log commit on this branch)*
- **Date/Time (UTC):** `2026-12-06T11:34:43Z`

## Where

- **Added:**
  - `src/AppCapsule.Desktop/AppCapsule.Desktop.csproj`
  - `src/AppCapsule.Desktop/Program.cs`, `App.axaml`, `App.axaml.cs`
  - `src/AppCapsule.Desktop/Services/{DesktopModels.cs, IDesktopPlatformBridge.cs, IDesktopVaultService.cs}`
  - `src/AppCapsule.Desktop/ViewModels/{ViewModelBase.cs, MainWindowViewModel.cs, DashboardViewModel.cs, WorkstationViewModel.cs, SnapshotsViewModel.cs, RestoreWizardViewModel.cs, RescueLearnViewModel.cs}`
  - `src/AppCapsule.Desktop/Views/{MainWindow, DashboardView, WorkstationView, SnapshotsView, RestoreWizardView, RescueLearnView}.axaml(.cs)`
  - `tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj`
  - `tests/AppCapsule.Desktop.Tests/DesktopViewModelsTests.cs`
  - `docs/agent-logs/2026-12-06_M4-01A_cloud_desktop-mvvm.md`
- **Modified:**
  - `Directory.Packages.props` *(added MIT-licensed `Avalonia`, `Avalonia.Desktop`, `Avalonia.Fonts.Inter`, `Avalonia.Themes.Fluent` pinned to `12.2.1`, and `CommunityToolkit.Mvvm` pinned to `8.4.2`; zero existing package versions altered)*
- **Deleted:**
  - *(none — `TASK_BOARD.md`, `AppCapsule.slnx`, `src/AppCapsule.Core/**`, `src/AppCapsule.Windows/**`, and `src/AppCapsule.Cli/**` left untouched per scope)*

## What & How (Implementation Notes)

- **`AppCapsule.Desktop` (`net10.0`, `<OutputType>WinExe</OutputType>`, `<AvaloniaUseCompiledBindingsByDefault>true</AvaloniaUseCompiledBindingsByDefault>`):**
  - Uses Avalonia `12.2.1` FluentTheme + Inter font + `CommunityToolkit.Mvvm` `8.4.2` (`[ObservableProperty]`, `[RelayCommand]`) with zero Win32 P/Invoke and `x:CompileBindings="True"` + explicit `x:DataType` on every AXAML view.
- **DI Seams (`Services/`):**
  - `IDesktopPlatformBridge` + `CrossPlatformDesktopBridge`: clean seam for tray drift status, Windows Sandbox launch (`SandboxRunOptions` -> `SandboxReport`), Restart Manager lock inspection + graceful process close, UAC `--elevated-worker` status, folder picker, and Learn App session recording (`LearnRecordingMode` -> `LearnDraftResult`).
  - `IDesktopVaultService` + `DefaultDesktopVaultService`: backed directly by `AppCapsule.Core` (`VaultRepository`, `BlobStore`, `AdapterLoader`, `VaultGarbageCollector`, `OfflineDriveSource`, `RescueReportGenerator`) with mockable interface for tests.
- **5 Fluent Sidebar Views & ViewModels (`Views/`, `ViewModels/`):**
  1. **Dashboard (`DashboardView` / `DashboardViewModel`):** Active profile, last snapshot UTC/ID, CAS deduplication ratio %, live drift badge, and Refresh/Scan/Capture commands.
  2. **Workstation & Adapters (`WorkstationView` / `WorkstationViewModel`):** Adapter cards with channel pills (`win32`/`msix`/`scoop`/`portable`/`system`/`offline`), support tiers (`Verified`/`Partial`/`InventoryOnly`/`RescueOnly`), live search filter, channel filter, and profile selector.
  3. **Snapshots & Semantic Diff (`SnapshotsView` / `SnapshotsViewModel`):** Snapshot timeline (`manual`/`scheduled`/`rescue`/`pre_restore_undo`), pin toggle, GC dry-run preview, and structured semantic diff viewer with `IncludeNoise` toggle.
  4. **Restore & Sandbox Wizard (`RestoreWizardView` / `RestoreWizardViewModel`):** Target inspection, compatibility warnings, interactive `EditableVolumeRemapViewModel` rows with blocking `HasUnresolvedVolumes` validation, Restart Manager `LockingProcesses` alert + `CloseLockingAppsCommand`, `TestInSandboxCommand`, UAC elevation notice + `SkipElevated` toggle, apply & undo triggers.
  5. **Rescue & Learn Tools (`RescueLearnView` / `RescueLearnViewModel`):** Dead-SSD Rescue workflow (source root, original system drive, discovered users, recoverable adapters, rescue report export) + Learn App recorder toggle (Standard FSW vs Elevated ETW) with validated YAML draft preview.
- **Tests (`tests/AppCapsule.Desktop.Tests`):** Uses `xunit.v3` + `xunit.v3.mtp-v2` (`<OutputType>Exe</OutputType>`, `<UseMicrosoftTestingPlatformRunner>true</UseMicrosoftTestingPlatformRunner>`) with 6 comprehensive tests covering `MainWindowViewModel` navigation and all 5 ViewModels.

## Why (Decisions & Trade-offs)

- **Pinned Avalonia `12.2.1` (MIT) & `CommunityToolkit.Mvvm` `8.4.2` (MIT):** Latest stable releases verified on NuGet; updated `TextBox.Watermark` to Avalonia 12's `PlaceholderText` so builds pass with `0` warnings under `TreatWarningsAsErrors=true`.
- **Clean DI Seams (`IDesktopPlatformBridge` & `IDesktopVaultService`):** Keeps `AppCapsule.Desktop` 100% buildable and testable on headless Linux while letting `M4-01B` (`antigravity`) plug in `AppCapsule.Windows` implementations (tray monitor, `WindowsSandboxRunner`, `ElevatedWorkerClient`, `WindowsLearnService`, `LiveWindowsSource`, `RestoreTransactionCoordinator`) without modifying any View or ViewModel.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Desktop Build | `dotnet build src/AppCapsule.Desktop/AppCapsule.Desktop.csproj` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Desktop Tests | `dotnet test tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj` | **Passed** (`6 / 6`, `0` failed, `0` skipped) |
| Core Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | **Passed** (`139 / 139`, `0` failed, `0` skipped) |
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Windows Suite & Visual Render | `dotnet test AppCapsule.slnx` + GUI launch on Windows | **Deferred (Cloud Linux)** — verify on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity` / `M4-01B`):**
  - Add `src/AppCapsule.Desktop/AppCapsule.Desktop.csproj` and `tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj` to `AppCapsule.slnx` on merge, update `TASK_BOARD.md`, and run `dotnet test AppCapsule.slnx`.
  - In `M4-01B`: wire Windows `IDesktopPlatformBridge` (tray drift monitor, `WindowsSandboxRunner`, Restart Manager, `--elevated-worker` pipe, `WindowsLearnService`, native folder picker), `capsule schedule` Task Scheduler integration, and self-contained `win-x64` desktop publish.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified compiled XAML bindings (`x:CompileBindings="True"`) across all 6 `.axaml` files with `0` warnings (`AVLN5001`/`AVLN2000` resolved cleanly).
  - Verified `RestoreWizardViewModel.CanApplyRestore` remains `false` while unresolved volumes or locking processes exist, and `ApplyRestoreAsync` refuses execution even if invoked programmatically while blocked.
  - Verified `DefaultDesktopVaultService` uses `VaultRepository`, `BlobStore`, `AdapterLoader`, `VaultGarbageCollector`, `OfflineDriveSource`, and `RescueReportGenerator` directly without duplicating core logic.
- **Follow-up Items:**
  - `M4-01B` (`antigravity`) to wire Windows platform bridge, visual polish on live Windows host, Task Scheduler, and release packaging.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T11:52:00Z`
- **Verification on Target Host:** `Passed` — `dotnet restore AppCapsule.slnx`, `dotnet build AppCapsule.slnx --no-restore` (`0W/0E` across all 7 projects), `dotnet test AppCapsule.slnx --no-build` (`217/217` passed, `0` failed, `0` skipped: Core, Desktop, Windows), `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` (`0W/0E`)
- **Sign-off Notes:** `Clean MVVM + DI seam architecture (Avalonia 12.2.1 + CommunityToolkit.Mvvm 8.4.2, compiled bindings, zero warnings under TreatWarningsAsErrors). Wired AppCapsule.Desktop and AppCapsule.Desktop.Tests into AppCapsule.slnx, reconciled TASK_BOARD.md (M4-01A Done, queued M4-02A & M4-01B), and approved for merge to main.`

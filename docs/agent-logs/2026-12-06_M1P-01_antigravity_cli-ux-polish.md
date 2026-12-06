# `M1P-01`: Milestone 1 CLI UX & Noise Polish

## Who & When

- **Task ID:** `M1P-01`
- **Agent:** `antigravity`
- **Branch:** `antigravity/M1P-01-cli-ux-polish`
- **Commit Hash(es):** `pending-commit` *(recorded in branch commit history)*
- **Date/Time (UTC):** `2026-12-06T11:46:00Z`

## Where

- **Added:**
  - `tests/AppCapsule.Windows.Tests/Polish/M1PolishTests.cs`
  - `docs/agent-logs/2026-12-06_M1P-01_antigravity_cli-ux-polish.md`
- **Modified:**
  - `adapters/system/system-dev-packages.yaml` *(removed unconditional static `postRestoreNotes`)*
  - `src/AppCapsule.Windows/Hooks/DevPackagesInventoryHook.cs` *(emit conditional winget/dev-tools summary note only when `RecommendedCommands.Count > 0`)*
  - `src/AppCapsule.Cli/Rendering/ConsoleRenderers.cs` *(added `compactForApply` flag to `RenderRestorePreview`)*
  - `src/AppCapsule.Cli/Commands/RestoreCommand.cs` *(passed `compactForApply: yes && !dryRun` so `Post-Restore Checklist:` / locks / warnings print once on `restore --yes`)*
  - `src/AppCapsule.Windows/Hooks/WindowsScheduledTasksHook.cs` *(added `IsExcludedSystemOrVendorUpdaterTask` filtering `\Microsoft\*`, Chrome/Edge/OneDrive/Adobe/NVIDIA/Intel/AMD/Zoom/Brave/Opera/Dropbox/CCleaner/Wondershare updaters while preserving user tasks)*
  - `src/AppCapsule.Windows/LiveWindowsSource.cs` *(added `TryResolvePowerShellVersion` probing `pwsh.exe` and `PowerShell\3\PowerShellEngine` + `NormalizePowerShellVersion`)*
  - `TASK_BOARD.md` *(marked `M1P-01` `Done`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **Conditional `system-dev-packages` note:** Moved the note from static YAML `postRestoreNotes` into `DevPackagesInventoryHook.StageRestoreAsync` gated on `commands.Count > 0`, eliminating false-positive checklist output when all packages already match the target machine.
- **Deduplicated `capsule restore --yes` output:** `RenderRestorePreview(..., compactForApply: true)` omits the lock table, warnings, and `Post-Restore Checklist:` when applying directly with `--yes`, leaving `RenderRestoreExecutionResult` as the single post-apply source.
- **Vendor updater scheduled-task filter:** Replaced `IsBuiltInMicrosoftTask` with `IsExcludedSystemOrVendorUpdaterTask` while keeping arbitrary user-authored scheduled tasks intact.
- **PowerShell version probe:** Falls back to `pwsh.exe` (`ProductVersion` with `+commitSha` stripped) and `HKLM\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine` when Uninstall keys do not report PowerShell.

## Why (Decisions & Trade-offs)

- Kept `RenderRestorePreview`'s default `compactForApply = false` so `--dry-run` and unconfirmed `restore` previews retain full lock tables, warnings, and checklist inspection before confirmation.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Full Solution Build | `dotnet build AppCapsule.slnx --no-restore` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Windows + Core Suite | `dotnet test AppCapsule.slnx --no-build` | **Passed** (`211 / 211`, `0` failed, `0` skipped — includes `4 / 4` new `M1PolishTests`) |
| Core Release AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |

- **Deferred / Environment Limits:** None (`system-dev-packages`, `restore --yes`, scheduled task exclusion filter, and live host PowerShell version probe all verified on Windows).

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:** Confirmed removing static `postRestoreNotes` from `system-dev-packages.yaml` does not break `BuiltInAdaptersTests` and `compactForApply` leaves `--dry-run` output unchanged.
- **Follow-up Items:** Audit, integrate, verify, and merge Cloud Gemini's `M4-01A` PR (`AppCapsule.Desktop`) once opened.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T11:46:00Z`
- **Verification on Target Host:** `Windows 10/11 x64 (.NET 10.0.404): dotnet build AppCapsule.slnx (0W/0E), dotnet test AppCapsule.slnx (211/211 passed), Core Release AOT analyzer (0W/0E).`
- **Sign-off Notes:** `Audited and verified locally on Windows; merging M1P-01 into main.`

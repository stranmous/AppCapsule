# TASK_BOARD.md — Live Multi-Agent Ownership & Work Queue

Active coordination board for **AppCapsule** Milestones 2–4 and Milestone 1 polish, derived from [the Design Specification](docs/superpowers/specs/2026-11-30-appcapsule-design.md#9-phased-delivery-roadmap).

## Claiming & Conflict-Free Rules

1. **Pick only `Ready` tasks** whose `Environment` matches your runtime (`Cloud` for headless Linux; `Local` or `Cloud` for Windows host).
2. **Respect `File Scope`:** Never edit files outside your claimed task's `File Scope` or overlapping any `In Progress` task.
3. **Branch & Log:** Create `<agent>/<TaskID>-<slug>`, prefix commits with `[<agent>]`, and add `docs/agent-logs/YYYY-MM-DD_<TaskID>_<agent>_<slug>.md` from [TEMPLATE.md](docs/agent-logs/TEMPLATE.md) before opening a PR.
4. **Reconciling `TASK_BOARD.md`:** `antigravity` updates statuses in `TASK_BOARD.md` when reviewing/merging PRs so parallel `cloud/*` branches never merge-conflict on this file.

---

## Ready for Headless Cloud Agent (`cloud`) Immediately

These tasks live inside cross-platform `net10.0` projects with **zero overlap** against active local Windows tasks:

| Task ID | Task | Owner | File Scope | Branch | Status | Environment (Cloud / Local) |
|---|---|---|---|---|---|---|
| **M3-02A** | Windows Sandbox (`.wsb`) core planner, `verify.ps1` renderer, `sandbox-report.json` schema/parser & semantic assertion helpers (platform-agnostic `net10.0` AOT-clean) | `cloud` | `src/AppCapsule.Core/Sandbox/**`, `tests/AppCapsule.Core.Tests/Sandbox/**` | `cloud/M3-02A-sandbox-core` | `Ready (Cloud)` | `Cloud` |
| **M4-01A** | Avalonia Desktop MVVM core & cross-platform UI shell (`AppCapsule.Desktop` 5 views + ViewModels bound to Core interfaces; Windows tray/UAC/scheduler left as DI seams) | `unassigned` | `src/AppCapsule.Desktop/**`, `tests/AppCapsule.Desktop.Tests/**` | `cloud/M4-01A-desktop-mvvm` | `Planned (Cloud — after M3-02A)` | `Cloud` |

---

## Remaining Project Queue (Local Windows)

| Task ID | Task | Owner | File Scope | Branch | Status | Environment (Cloud / Local) |
|---|---|---|---|---|---|---|
| **M1P-01** | Milestone 1 CLI UX & noise polish (conditional `system-dev-packages` note, deduplicate `Post-Restore Checklist:` / lock table on `--yes`, vendor updater filter in `system-startup-tasks`, PowerShell version probe) | `unassigned` | `src/AppCapsule.Cli/Commands/RestoreCommand.cs`, `src/AppCapsule.Cli/Rendering/**`, `src/AppCapsule.Windows/Hooks/WindowsScheduledTasksHook.cs`, `src/AppCapsule.Windows/LiveWindowsSource.cs`, `tests/AppCapsule.Windows.Tests/**` | `antigravity/M1P-01-cli-ux-polish` | `Ready (Local)` | `Local` |
| **M3-01** | Dual-mode "Learn App" Windows recorder (Standard `FileSystemWatcher` + `HKCU\Software` diff; Elevated `TraceEvent` ETW) & `--elevated-worker` named-pipe IPC wired into `M3-01A` `LearnAdapterSynthesizer` | `unassigned` | `src/AppCapsule.Windows/Learn/**`, `src/AppCapsule.Windows/Ipc/**`, `src/AppCapsule.Cli/Commands/LearnCommand.cs`, `tests/AppCapsule.Windows.Tests/**` | `antigravity/M3-01-learn-etw-ipc` | `Ready (Local)` | `Local` |
| **M3-02B** | `WindowsSandboxRunner` process launcher (`WindowsSandbox.exe` / edition check, temp staging/keyfile cleanup), `capsule verify-sandbox` CLI & `AppCapsule.Sandbox.Tests` wired into `M3-02A` | `unassigned` | `src/AppCapsule.Windows/Sandbox/**`, `src/AppCapsule.Cli/Commands/VerifySandboxCommand.cs`, `tests/AppCapsule.Sandbox.Tests/**` | `antigravity/M3-02B-wsb-runner` | `Planned (Local — after M3-02A)` | `Local` |
| **M4-01B** | Windows Desktop integration (system tray drift monitor, UAC `--elevated-worker` handoff, `capsule schedule` Task Scheduler integration, Windows release packaging & `README.md`) | `unassigned` | `src/AppCapsule.Windows/Scheduling/**`, `src/AppCapsule.Cli/Commands/ScheduleCommand.cs`, `src/AppCapsule.Desktop/Platform/Windows/**`, `README.md` | `antigravity/M4-01B-desktop-windows` | `Planned (Local — after M4-01A)` | `Local` |

---

## Completed Tasks (Merged to `main`)

| Task ID | Task | Owner | PR / Branch | Status | Environment |
|---|---|---|---|---|---|
| **M1P-02** | Headless Linux Core & Adapter test parity fixes | `cloud` | PR #4 (`cloud/M1P-02-linux-core-tests`) | `Done` | `Cloud` |
| **M2-01** | Streaming `APPCAP01` `.capsule` archive encryption (`Argon2id` + `HKDF-SHA256` + 64 KiB `AES-256-GCM`) & pack/unpack engine | `cloud` | PR #1 (`cloud/M2-01-archive-crypto`) | `Done` | `Cloud` |
| **M2-02** | `--format git-dir` deterministic exporter & `capsule gc` retention/ref-count cleanup engine | `cloud` | PR #2 (`cloud/M2-02-gitdir-and-gc`) | `Done` | `Cloud` |
| **M2-03** | Wedge B `OfflineDriveSource` core REGF replay, `adapters/rescue/**`, & `rescue-report` HTML/JSON generator | `cloud` | PR #3 (`cloud/M2-03-offline-rescue-core`) | `Done` | `Cloud` |
| **M3-01A** | Platform-agnostic "Learn App" noise filter, secret scanner integration & YAML draft synthesizer (`src/AppCapsule.Core/Learn/**`) | `cloud` | PR #5 (`cloud/M3-01A-learn-core`) | `Done` | `Cloud` |
| **M2-04** | Windows DPAPI `CurrentUser` at-rest protection, managed REGF + `SeBackupPrivilege` rescue, Milestone 2 CLI wiring & offline publish verification | `antigravity` | PR #6 (`antigravity/M2-04-dpapi-sebackup-cli`) | `Done` | `Local` |

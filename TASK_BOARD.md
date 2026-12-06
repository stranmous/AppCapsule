# TASK_BOARD.md — Live Multi-Agent Ownership & Work Queue

Active coordination board for **AppCapsule** Milestones 2–4 and Milestone 1 polish, derived from [the Design Specification](docs/superpowers/specs/2026-11-30-appcapsule-design.md#9-phased-delivery-roadmap).

## Claiming & Conflict-Free Rules

1. **Pick only `Ready` tasks** whose `Environment` matches your runtime (`Cloud` for headless Linux; `Local` or `Cloud` for Windows host).
2. **Respect `File Scope`:** Never edit files outside your claimed task's `File Scope` or overlapping any `In Progress` task.
3. **Branch & Log:** Create `<agent>/<TaskID>-<slug>`, prefix commits with `[<agent>]`, and add `docs/agent-logs/YYYY-MM-DD_<TaskID>_<agent>_<slug>.md` from [TEMPLATE.md](docs/agent-logs/TEMPLATE.md) before opening a PR.

---

## Ready for Headless Cloud Agent (`cloud`) Immediately

These three tasks live inside platform-agnostic `src/AppCapsule.Core/`, `tests/AppCapsule.Core.Tests/`, and `adapters/rescue/` with **zero overlap** against active local Windows tasks:

| Task ID | Task | Owner | File Scope | Branch | Status | Environment (Cloud / Local) |
|---|---|---|---|---|---|---|
| **M2-01** | Streaming `APPCAP01` `.capsule` archive encryption (`Argon2id` + `HKDF-SHA256` + 64 KiB `AES-256-GCM`) & pack/unpack engine | `cloud` | `src/AppCapsule.Core/Vault/Archive/**`, `tests/AppCapsule.Core.Tests/Vault/ArchiveTests.cs`, `Directory.Packages.props`, `src/AppCapsule.Core/AppCapsule.Core.csproj` | `cloud/M2-01-archive-crypto` | `Done` | `Cloud` |
| **M2-02** | `--format git-dir` deterministic exporter & `capsule gc` retention/ref-count cleanup engine | `cloud` | `src/AppCapsule.Core/Engine/GitDirExporter.cs`, `src/AppCapsule.Core/Vault/VaultGarbageCollector.cs`, `tests/AppCapsule.Core.Tests/Vault/GcAndExportTests.cs` | `cloud/M2-02-gitdir-and-gc` | `Done` | `Cloud` |
| **M2-03** | Wedge B `OfflineDriveSource` core REGF replay (`--original-system-drive`, `{{FOREIGN_VOLUME:<Letter>}}`), `adapters/rescue/**`, & `rescue-report` HTML/JSON generator | `cloud` | `src/AppCapsule.Core/Sources/OfflineDriveSource.cs`, `src/AppCapsule.Core/Engine/RescueReportGenerator.cs`, `adapters/rescue/**`, `tests/AppCapsule.Core.Tests/Sources/OfflineDriveSourceTests.cs`, `tests/AppCapsule.Core.Tests/Adapters/BuiltInAdaptersTests.cs` | `cloud/M2-03-offline-rescue-core` | `Done` | `Cloud` |

---

## Remaining Project Queue (Local / Mixed / Upcoming)

| Task ID | Task | Owner | File Scope | Branch | Status | Environment (Cloud / Local) |
|---|---|---|---|---|---|---|
| **M1P-01** | Milestone 1 CLI UX & noise polish (conditional `system-dev-packages` note, deduplicate `Post-Restore Checklist:` / lock table on `--yes`, vendor updater filter in `system-startup-tasks`, PowerShell version probe) | `unassigned` | `src/AppCapsule.Cli/Commands/RestoreCommand.cs`, `src/AppCapsule.Cli/Rendering/**`, `src/AppCapsule.Windows/Hooks/WindowsScheduledTasksHook.cs`, `src/AppCapsule.Windows/LiveWindowsSource.cs`, `tests/AppCapsule.Windows.Tests/**` | `antigravity/M1P-01-cli-ux-polish` | `Ready (Local)` | `Local` |
| **M2-04** | Windows DPAPI `CurrentUser` at-rest protection (`--include-private-keys`), `SeBackupPrivilege` read helper, CLI wiring for `--password-stdin`/`--keyfile`/`gc`/`export`, & offline Windows tree publish verification | `antigravity` | `src/AppCapsule.Core/Vault/BlobStore.cs`, `src/AppCapsule.Core/Engine/**`, `src/AppCapsule.Core/Hooks/**`, `src/AppCapsule.Core/Primitives/**`, `src/AppCapsule.Windows/Security/**`, `src/AppCapsule.Windows/Rescue/**`, `src/AppCapsule.Windows/Hooks/SshFingerprintHook.cs`, `src/AppCapsule.Windows/LiveWindowsSource.cs`, `src/AppCapsule.Cli/**`, `tests/AppCapsule.Windows.Tests/**`, `Directory.Packages.props`, `src/AppCapsule.Windows/AppCapsule.Windows.csproj` | `antigravity/M2-04-dpapi-sebackup-cli` | `Done` | `Local` |
| **M3-01** | Dual-mode "Learn App" recorder (Standard `FileSystemWatcher` + `HKCU\Software` diff; Elevated `TraceEvent` ETW) & `--elevated-worker` named-pipe IPC | `unassigned` | `src/AppCapsule.Core/Learn/**`, `src/AppCapsule.Windows/Learn/**`, `src/AppCapsule.Windows/Ipc/**`, `src/AppCapsule.Cli/Commands/LearnCommand.cs` | `antigravity/M3-01-learn-etw-ipc` | `Planned` | `Local` |
| **M3-02** | `WindowsSandboxRunner` (`.wsb` generator, offline semantic + `undo` verification, `--install-winget` mode) & `AppCapsule.Sandbox.Tests` | `unassigned` | `src/AppCapsule.Windows/Sandbox/**`, `src/AppCapsule.Cli/Commands/VerifySandboxCommand.cs`, `tests/AppCapsule.Sandbox.Tests/**` | `antigravity/M3-02-wsb-sandbox` | `Planned` | `Local` |
| **M4-01** | Avalonia Desktop UI (`AppCapsule.Desktop`), tray drift monitor, `capsule schedule` Task Scheduler integration, & release packaging | `unassigned` | `src/AppCapsule.Desktop/**`, `src/AppCapsule.Windows/Scheduling/**`, `src/AppCapsule.Cli/Commands/ScheduleCommand.cs`, `README.md` | `antigravity/M4-01-desktop-ui` | `Planned` | `Local` |

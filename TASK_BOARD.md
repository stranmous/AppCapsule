# TASK_BOARD.md — Live Multi-Agent Ownership & Work Queue

Active coordination board for **AppCapsule** Milestones 2–4 and Milestone 1 polish, derived from [the Design Specification](docs/superpowers/specs/2026-11-30-appcapsule-design.md#9-phased-delivery-roadmap).

## Claiming & Conflict-Free Rules

1. **Pick only `Ready` tasks** whose `Environment` matches your runtime (`Cloud` for headless Linux; `Local` or `Cloud` for Windows host).
2. **Respect `File Scope`:** Never edit files outside your claimed task's `File Scope` or overlapping any `In Progress` task.
3. **Branch & Log:** Create `<agent>/<TaskID>-<slug>`, prefix commits with `[<agent>]`, and add `docs/agent-logs/YYYY-MM-DD_<TaskID>_<agent>_<slug>.md` from [TEMPLATE.md](docs/agent-logs/TEMPLATE.md) before opening a PR.
4. **Reconciling `TASK_BOARD.md`:** `antigravity` updates statuses in `TASK_BOARD.md` when reviewing/merging PRs so parallel `cloud/*` branches never merge-conflict on this file.

---

## Ready for Headless Cloud Agent (`cloud`) Immediately

| Task ID | Task | Owner | File Scope | Branch | Status | Environment (Cloud / Local) |
|---|---|---|---|---|---|---|
| *(empty — all planned Milestone 1–4 Cloud tasks completed)* | — | — | — | — | — | — |

---

## Remaining Project Queue (Local Windows)

| Task ID | Task | Owner | File Scope | Branch | Status | Environment (Cloud / Local) |
|---|---|---|---|---|---|---|
| *(empty — all planned Milestone 1–4 engineering tasks completed)* | — | — | — | — | — | — |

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
| **M3-00** | `GEMINI.md` parallel delegation workflow & `TASK_BOARD.md` Cloud splits | `antigravity` | PR #7 (`antigravity/M3-00-gemini-md-and-cloud-splits`) | `Done` | `Local` |
| **M3-01** | Dual-mode "Learn App" Windows recorder (FSW + `HKCU\Software` diff, `TraceEvent` Kernel ETW), authenticated `--elevated-worker` named-pipe IPC, and `capsule learn` CLI | `antigravity` | PR #9 (`antigravity/M3-01-learn-etw-ipc`) | `Done` | `Local` |
| **M3-02A** | Windows Sandbox (`.wsb`) core planner, `verify.ps1` renderer, `sandbox-report.json` serializer/validator & secret policy (`src/AppCapsule.Core/Sandbox/**`) | `cloud` | PR #8 (`cloud/M3-02A-sandbox-core`) | `Done` | `Cloud` |
| **M3-02B** | `WindowsSandboxProcessRunner`, `WindowsSandboxAvailability`, `WindowsSandboxVerificationService` & `capsule verify-sandbox` CLI | `antigravity` | PR #10 (`antigravity/M3-02B-wsb-runner`) | `Done` | `Local` |
| **M1P-01** | Milestone 1 CLI UX & noise polish (conditional `system-dev-packages` note, deduplicated `Post-Restore Checklist:` / locks on `--yes`, vendor task filter, PowerShell version probe) | `antigravity` | PR #12 (`antigravity/M1P-01-cli-ux-polish`) | `Done` | `Local` |
| **M4-01A** | Avalonia Desktop MVVM core & cross-platform UI shell (`AppCapsule.Desktop` 5 views + ViewModels bound to Core interfaces; DI seams) | `cloud` | PR #11 (`cloud/M4-01A-desktop-mvvm`) | `Done` | `Cloud` |
| **M4-01B** | Windows Desktop integration (system tray drift monitor, UAC `--elevated-worker` handoff, `capsule schedule` Task Scheduler integration, `WindowsDesktopPlatformBridge`, & `win-x64` release publish verification) | `antigravity` | PR #13 (`antigravity/M4-01B-desktop-windows`) | `Done` | `Local` |
| **M4-02A** | Portfolio `README.md`, `docs/README.md`, and `docs/architecture.md` alignment across M1–M4 | `cloud` | PR #14 (`cloud/M4-02A-portfolio-docs`) | `Done` | `Cloud` |
| **M4-03** | Desktop UI polish, Dark/Light theme switcher, inline snapshot export, `ScheduleView`, `IDesktopScheduleBridge`, and live GUI visual audit | `cloud` + `antigravity` | PR #15 (`cloud/M4-03-desktop-ui-polish`) | `Done` | `Cloud` + `Local` |
| **M4-04** | Built-in adapter catalog expansion (+8 dev/utility app adapters -> 30 total) + round-trip & secret-scrub tests | `cloud` | PR #16 (`cloud/M4-04-adapter-expansion`) | `Done` | `Cloud` |
| **M4-05S** | Windows 11 24H2+ MSIX `WindowsSandbox.exe` companion-process handoff fix + `LogExcerpt` CLI failure output | `antigravity` | PR #17 (`antigravity/M4-05S-sandbox-live-fix`) | `Done` | `Local` |
| **M4-05** | Classy, Interactive Fluent Desktop UI Overhaul + live 6-view Dark/Light Windows GUI audit & responsive polish | `cloud` + `antigravity` | PR #18 (`cloud/M4-05-desktop-ui-redesign`) | `Done` | `Cloud` + `Local` |
| **M4-06** | Desktop ViewModel UI-thread continuation (`ConfigureAwait(false)` removal) & `QuickCaptureAsync` drift refresh fix | `antigravity` | `antigravity/M4-06-desktop-ui-thread-fix` | `Done` | `Local` |
| **M4-07** | Plain-English & User-Friendly Desktop UX Overhaul (plain-English nav/copy, safety badges + tooltips, Quick Start + `?` guides, custom capture label, `Save to My Adapters`, collapsible GC) | `cloud` + `antigravity` | PR #20 (`cloud/M4-07-desktop-ux-clarity`) | `Done` | `Cloud` + `Local` |

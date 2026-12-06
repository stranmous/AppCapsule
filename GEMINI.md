# GEMINI.md — Antigravity Lead & Parallel Gemini Desktop Workflow

Repo-wide runtime versions, build/test commands, AOT/safety guardrails, Git rules, and Cloud vs. Local boundaries live in [`AGENTS.md`](AGENTS.md), [`docs/agents/README.md`](docs/agents/README.md), and [`TASK_BOARD.md`](TASK_BOARD.md). This file records the AppCapsule-specific multi-agent delegation workflow for Antigravity sessions.

## Roles & Authority

- **Lead Engineer (`antigravity`, Local Windows Host):** Owns architecture, final code-quality judgment, full Windows verification (`AppCapsule.Windows`, `AppCapsule.Cli`, `AppCapsule.Desktop`, live/hardware checks), and all merges to `main`. Keep tiny fixes, overlapping edits, and Windows-only APIs local.
- **Parallel Worker (`cloud`, Gemini Desktop App / Neon + Remote Linux VM):** Runs on separate quota with a fine-grained AppCapsule PAT. Offload heavy, self-contained, Linux-safe tasks (`net10.0` `AppCapsule.Core`, `tests/AppCapsule.Core.Tests`, `adapters/**`, and cross-platform Avalonia MVVM slices) whose `File Scope` has zero overlap with active local work.

## Delegation & Sync Protocol

1. **Sync Prerequisites First:** Ensure any commits `cloud` depends on (including `TASK_BOARD.md` task splits) are pushed and merged to `origin/main` before dispatching so `cloud` branches from an up-to-date `main`.
2. **Dispatch via `cua-driver` (No GUI Polling):**
   - Locate `Gemini.exe` via `list_windows({app: "Gemini"})` and call `get_window_state`.
   - **Verify the active Document title** is the pinned AppCapsule chat (`"Cloud Gemini Project Collaboration"`) before sending input.
   - Stage multi-line briefs with `clipboard_write` -> click `Edit "Enter a prompt for Gemini"` -> `hotkey ["ctrl", "v"]` (pass `foreground_fallback: true` only if background delivery is refused/ineffective) so embedded newlines do not submit early. Confirm the pasted text landed, click `Send message` (or press `return`), and **detach immediately** — never poll the Gemini Desktop UI.
3. **Mandatory Contents of Every Brief:**
   - Exact base branch (`main`) and current `HEAD` SHA to pull.
   - Dedicated branch name `cloud/<TaskID>-<slug>` (never push directly to `main`), `[cloud]` commit prefix, and strict `File Scope` boundaries.
   - Explicit instruction **not** to edit `TASK_BOARD.md` (reconciled by `antigravity` on merge to avoid parallel branch conflicts).
   - Mandatory per-task agent log `docs/agent-logs/YYYY-MM-DD_<TaskID>_cloud_<slug>.md` using [`docs/agent-logs/TEMPLATE.md`](docs/agent-logs/TEMPLATE.md).
   - Exact Linux verification commands to run before opening the PR:
     - `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj`
     - `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental`
   - Instruction to open a GitHub PR against `main` with a summary and test results.
4. **Audit, Verify & Merge:** Check `gh pr list` at natural checkpoints, fetch and inspect the PR diff thoroughly, run full Windows verification (`dotnet build AppCapsule.slnx --no-restore`, `dotnet test AppCapsule.slnx`, Core Release AOT analyzer), send follow-ups via `cua-driver` if fixes are needed (or apply Windows-only adjustments locally), fill in `Reviewer Sign-off` in the PR's agent log and update `TASK_BOARD.md`, then merge to `main`.
5. **Proactive Checkpoint Loop:** After every run or milestone checkpoint, automatically inspect `gh pr list` (and Gemini Desktop state if attention is needed), audit and merge completed `cloud` PRs on Windows, dispatch the next Cloud-safe task via `cua-driver`, and proceed with local Windows work without waiting to be reminded.

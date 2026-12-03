# AGENTS.md — AppCapsule Contributor & Agent Guide

AppCapsule is a reproducible Windows workstation configuration manager and offline dead-drive rescue engine built on **.NET 10 LTS (C# 14)**.

## Quick Start & Documentation Map

Read these docs before making changes:
- **[Documentation Index](docs/README.md)** — Overview of all project, architecture, and agent docs.
- **[Live Task Board](TASK_BOARD.md)** — Active ownership, cloud-ready tasks, branch reservations, and non-overlapping file scopes.
- **[Agent Log Template](docs/agent-logs/TEMPLATE.md)** — Mandatory per-task implementation, audit, and reviewer sign-off log (`YYYY-MM-DD_<TaskID>_<agent>_<slug>.md`).
- **[Environment Example](.env.example)** — Optional local environment variable overrides (dummy values only).
- **[Agent Onboarding Guide](docs/agents/README.md)** — Repository layout, Cloud vs. Local boundary, global constraints, SDD/TDD workflow, and OS-specific gotchas.
- **[Coding Standards](docs/agents/coding-standards.md)** — C# 14, NativeAOT rules for `AppCapsule.Core`, DPAPI/secret hygiene, and elevation safety rules.
- **[System Architecture](docs/architecture.md)** — Core/Windows/CLI/Desktop design, CAS vault, 8 primitives, transactional rollback, and Wedge B rescue.
- **[Adapter Authoring Guide](docs/adapters-authoring.md)** — Declarative YAML manifest schema, channels (`win32`/`msix`/`scoop`/`portable`), and `merge`/`replace` semantics.
- **[Design Specification](docs/superpowers/specs/2026-11-30-appcapsule-design.md)** — Authoritative product & engineering spec.
- **[Milestone 1 Plan](docs/superpowers/plans/2026-11-30-milestone-1-core-cli-mvp.md)** — Completed M1 TDD implementation plan.

## Runtime & Toolchain Versions

- **.NET SDK:** `.NET 10.0 LTS` (`global.json` pins `10.0.404` with `"rollForward": "latestFeature"`), **C# 14** (`TreatWarningsAsErrors=true`, `Nullable=enable`).
- **Test Runner:** `xunit.v3` (`4.0.3`) + `Microsoft.Testing.Platform` (`xunit.v3.mtp-v2`).
- **Target Frameworks:** `AppCapsule.Core` & `AppCapsule.Core.Tests` target `net10.0` (cross-platform); `AppCapsule.Windows`, `AppCapsule.Cli`, and `AppCapsule.Windows.Tests` target `net10.0-windows10.0.19041.0`.

## Essential Commands

```powershell
# Restore & build (Windows full solution; warnings treated as errors)
dotnet restore AppCapsule.slnx
dotnet build AppCapsule.slnx --no-restore

# Run all tests on Windows (Core + Windows + CLI)
dotnet test AppCapsule.slnx

# Headless Linux / Cloud CI commands (Core + Core.Tests only)
dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj

# Lint / AOT & trimming analyzer verification on AppCapsule.Core (runs on Linux & Windows)
dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental

# Publish self-contained single-file portable CLI (Windows host)
dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m1
```

## Multi-Agent Git & Collaboration Rules

See [docs/agents/README.md](docs/agents/README.md#cloud-vs-local-boundary) for the full **Cloud vs. Local Boundary** matrix.

1. **Never commit directly to `main`:** Always branch from `main` using `antigravity/<TaskID>-<slug>`, `cloud/<TaskID>-<slug>`, or `codex/<TaskID>-<slug>`.
2. **Commit Prefix:** Prefix every commit message with `[antigravity]`, `[cloud]`, or `[codex]` (e.g., `[cloud] feat(core): add APPCAP01 streaming encryption`).
3. **Claim Before Coding:** Check [TASK_BOARD.md](TASK_BOARD.md) before starting work and never modify files scoped to another `In Progress` task.
4. **Mandatory Agent Log per PR:** No branch/PR is complete without creating its dedicated log file in `docs/agent-logs/YYYY-MM-DD_<TaskID>_<agent>_<slug>.md` using [docs/agent-logs/TEMPLATE.md](docs/agent-logs/TEMPLATE.md).

## Non-Negotiable Guardrails

1. **AOT Boundary:** `src/AppCapsule.Core` (`net10.0`, `<IsAotCompatible>true</IsAotCompatible>`) must use zero unannotated runtime reflection (`YamlDotNet` `[YamlStaticContext]` and `System.Text.Json` source generation only) and zero direct Win32 P/Invoke calls.
2. **Safety & Undo First:** Never overwrite target files/registry trees without a restore preview (`RestorePlanner`) and an automatic `pre_restore_undo` snapshot (`RestoreTransactionCoordinator`).
3. **Secret Hygiene:** Never write DPAPI blobs (`CryptProtectData`), Chromium `v10`/`v11`/`v20` tokens, or raw private keys into unencrypted captures/exports (`[SCRUBBED_BY_APPCAPSULE]`).
4. **Elevation Discipline:** Standard-user execution by default. Non-elevated CLI restores touching elevated targets fail fast with exit code `5` unless `--skip-elevated` is passed.
5. **Windows Bash Gotcha:** `bash.exe` on `PATH` may point to WSL (`C:\WINDOWS\system32\bash.exe`). Always invoke SDD helper scripts explicitly via `"C:\Program Files\Git\bin\bash.exe"`.

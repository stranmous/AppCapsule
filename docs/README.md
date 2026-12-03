# AppCapsule Documentation

Welcome to the documentation hub for **AppCapsule**—a reproducible Windows 10/11 workstation configuration manager and offline dead-drive rescue engine built on .NET 10 LTS.

## Human & Contributor Docs

- **[System Architecture](architecture.md)** — Solution boundaries (`Core`, `Windows`, `Cli`, `Desktop`), CAS vault (`SQLite` + `Brotli`), 8 engine primitives, 5-phase transactional restore, Wedge B dead-SSD rescue, and cross-privilege elevation IPC.
- **[Adapter Authoring Guide](adapters-authoring.md)** — Writing and testing declarative YAML manifests across `win32`, `msix`, `scoop`, and `portable` channels.

## Agent & Engineering Workflow Docs

- **[Repository Root Entry Point](../AGENTS.md)** — High-level guardrails, runtime versions, Git rules, and quick commands.
- **[Live Task Board](../TASK_BOARD.md)** — Multi-agent task ownership, branch reservations, and Cloud vs. Local queues.
- **[Agent Log Template & Logs](agent-logs/TEMPLATE.md)** — Mandatory per-task implementation, verification, and sign-off records.
- **[Agent Onboarding & Workflow Guide](agents/README.md)** — Project layout, Cloud vs. Local boundary, Global Constraints, TDD/SDD workflow, and verified Windows toolchain notes.
- **[Coding & Security Standards](agents/coding-standards.md)** — C# 14 / .NET 10 rules, AOT boundaries, DPAPI/secret scrubbing invariants, and test isolation standards.

## Specs & Implementation Plans

- **[AppCapsule Design Specification](superpowers/specs/2026-11-30-appcapsule-design.md)** — Binding architecture specification across Milestones 1–4.
- **[Milestone 1 Implementation Plan](superpowers/plans/2026-11-30-milestone-1-core-cli-mvp.md)** — Step-by-step TDD tasks for Core Engine, Safety Layer, Starter Adapters, and `capsule.exe` CLI MVP.

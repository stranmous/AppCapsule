# AGENTS.md — AppCapsule Contributor & Agent Guide

AppCapsule is a reproducible Windows workstation configuration manager and offline dead-drive rescue engine built on **.NET 10 LTS (C# 14)**.

## Quick Start & Documentation Map

Read these docs before making changes:
- **[Documentation Index](docs/README.md)** — Overview of all project, architecture, and agent docs.
- **[Agent Onboarding Guide](docs/agents/README.md)** — Repository layout, global constraints, SDD/TDD workflow, and Windows-specific gotchas.
- **[Coding Standards](docs/agents/coding-standards.md)** — C# 14, NativeAOT rules for `AppCapsule.Core`, DPAPI/secret hygiene, and elevation safety rules.
- **[System Architecture](docs/architecture.md)** — Core/Windows/CLI/Desktop design, CAS vault, 8 primitives, transactional rollback, and Wedge B rescue.
- **[Adapter Authoring Guide](docs/adapters-authoring.md)** — Declarative YAML manifest schema, channels (`win32`/`msix`/`scoop`/`portable`), and `merge`/`replace` semantics.
- **[Design Specification](docs/superpowers/specs/2026-11-30-appcapsule-design.md)** — Authoritative product & engineering spec.
- **[Milestone 1 Plan](docs/superpowers/plans/2026-11-30-milestone-1-core-cli-mvp.md)** — Active TDD implementation plan.

## Essential Commands (PowerShell)

```powershell
# Build entire solution (warnings treated as errors)
dotnet build AppCapsule.slnx

# Run all unit & integration tests (Microsoft.Testing.Platform + xunit.v3)
dotnet test AppCapsule.slnx

# Verify AOT analyzer compliance on AppCapsule.Core
dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true

# Publish self-contained single-file portable CLI
dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m1
```

## Non-Negotiable Guardrails

1. **AOT Boundary:** `src/AppCapsule.Core` (`net10.0`, `<IsAotCompatible>true</IsAotCompatible>`) must use zero unannotated runtime reflection (`YamlDotNet` `[YamlStaticContext]` and `System.Text.Json` source generation only) and zero direct Win32 P/Invoke calls.
2. **Safety & Undo First:** Never overwrite target files/registry trees without a restore preview (`RestorePlanner`) and an automatic `pre_restore_undo` snapshot (`RestoreTransactionCoordinator`).
3. **Secret Hygiene:** Never write DPAPI blobs (`CryptProtectData`), Chromium `v10`/`v11`/`v20` tokens, or raw private keys into unencrypted captures/exports (`[SCRUBBED_BY_APPCAPSULE]`).
4. **Elevation Discipline:** Standard-user execution by default. Non-elevated CLI restores touching elevated targets fail fast with exit code `5` unless `--skip-elevated` is passed.
5. **Windows Bash Gotcha:** `bash.exe` on `PATH` may point to WSL (`C:\WINDOWS\system32\bash.exe`). Always invoke SDD helper scripts explicitly via `"C:\Program Files\Git\bin\bash.exe"`.

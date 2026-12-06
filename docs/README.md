# AppCapsule Documentation

Welcome to the documentation hub for **AppCapsule** — a reproducible Windows 10/11 workstation backup and offline dead-drive rescue engine built on **.NET 10 LTS (C# 14)**.

- **[Project Overview & Walkthrough](../README.md)** — Quick start, visual GUI walkthrough, real-world scenarios, 30 built-in adapters, and `capsule.exe` CLI reference.
- **[System Architecture](architecture.md)** — Solution boundaries (`Core`, `Windows`, `Cli`, `Desktop`), CAS vault (`SQLite` + `Brotli`), `APPCAP01` streaming encryption, 8 engine primitives, 5-phase transactional restore, offline REGF rescue, Learn App ETW/IPC, Windows Sandbox `.wsb` verification, and Avalonia 12 Desktop MVVM seams.
- **[Adapter Authoring Guide](adapters-authoring.md)** — Writing and validating declarative YAML adapters across `win32`, `msix`, `scoop`, `portable`, `system`, and `rescue` categories.
- **[Changelog](../CHANGELOG.md)** — Release history and highlights.
- **[License](../LICENSE)** — PolyForm Noncommercial License 1.0.0.

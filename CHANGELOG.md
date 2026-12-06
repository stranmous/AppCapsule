# Changelog

All notable changes to **AppCapsule** are documented in this file.

## [1.0.0] — 2026-12-07

First public release of **AppCapsule**, a reproducible Windows 10/11 workstation configuration manager and offline dead-drive rescue engine built on **.NET 10 LTS (C# 14)**.

### Highlights
- **Desktop App (`AppCapsule.Desktop.exe`):** Fluent Dark & Light UI built on Avalonia 12 with 6 plain-English screens (`Dashboard`, `Tracked Apps`, `Save Points & Export`, `Restore & Sandbox`, `Dead-PC Rescue & Learn`, `Auto-Backups`), 3-step Quick Start onboarding, collapsible `How This Works` guides, color-coded Read-Only vs. Modifies-PC safety badges, rich hover tooltips, optional save point naming, one-click `Save to My Adapters`, and a system tray drift monitor.
- **Portable CLI (`capsule.exe`):** Self-contained single-file CLI with 13 commands (`scan`, `capture`, `snapshots`, `diff`, `restore`, `undo`, `drift`, `export`, `gc`, `rescue`, `learn`, `verify-sandbox`, `schedule`).
- **Deduplicated Vault & Strong Encryption:** SQLite WAL catalog + Brotli-compressed content-addressed blobs, Windows DPAPI (`CurrentUser`) at-rest protection, portable `APPCAP01` archives (`Argon2id` / `HKDF-SHA256` + 64 KiB `AES-256-GCM`), and deterministic secret-free `--format git-dir` export.
- **30 Built-In YAML Adapters:** 20 developer, creator, and utility apps (`git`, `vscode`, `cursor`, `windsurf`, `powershell`, `windows-terminal`, `alacritty`, `wezterm`, `oh-my-posh`, `starship`, `notepadplusplus`, `putty`, `7zip`, `everything`, `flow-launcher`, `autohotkey`, `powertoys`, `obs-studio`, `equalizer-apo`, `sharex`), 8 Windows system/package adapters, and 2 offline rescue adapters.
- **Safety-First Restore & Windows Sandbox Verification:** Pre-flight dry-run planner, automatic `pre_restore_undo` snapshots before every write, Restart Manager open-file lock detection, drive-letter remapping, standard-user elevation discipline (fail-fast exit code `5` unless `--skip-elevated`), and end-to-end restore + undo testing inside a disposable Windows Sandbox (`.wsb`).
- **Dead-PC Offline Rescue & Learn App:** Read-only extraction from unbootable Windows drives (`NTUSER.DAT` REGF + `.LOG1`/`.LOG2` replay, `SeBackupPrivilege` fallback, HTML/JSON rescue reports) and dual-mode YAML adapter recording (Standard FileSystemWatcher + HKCU diff, or Elevated Kernel ETW).
- **Scheduled Automation:** Background Windows Task Scheduler integration (`\AppCapsule\DriftCheck` and `\AppCapsule\AutoSnapshot`) on configurable `1–168` hour intervals.

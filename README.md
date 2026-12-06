# AppCapsule

**Reproducible Windows 10/11 workstation configuration manager ("time machine") and offline dead-drive rescue engine**, built on **.NET 10 LTS (C# 14)** with a NativeAOT-compatible core engine (`AppCapsule.Core`), Win32/ETW/REGF systems layer (`AppCapsule.Windows`), portable single-file CLI (`capsule.exe`), and cross-platform Avalonia 12 Fluent Desktop UI (`AppCapsule.Desktop`).

- **Wedge A — Workstation Time Machine:** Capture, deduplicate, semantically diff, validate, export, and transactionally restore desktop app configs, Windows OS tweaks, and multi-ecosystem developer tool inventories with automatic `pre_restore_undo` rollback and zero vendor lock-in.
- **Wedge B — Offline Dead-SSD Rescue:** Extract user configs, offline `NTUSER.DAT`/`UsrClass.dat`/`SOFTWARE`/`SYSTEM` and MSIX hives (via pure-managed REGF + `.LOG1`/`.LOG2` replay), Wi-Fi profiles, browser bookmarks, and standalone HTML/JSON rescue reports from unbootable secondary Windows drives without mutating the dead drive.

## Capabilities (Milestones 1–4)

- **Content-Addressable Snapshot Vault (`SQLite` WAL + `Brotli`):** SHA-256 deduplicated payload storage (`%LOCALAPPDATA%\AppCapsule\vault\`), dual raw + noise-stripped semantic hashing (`raw_sha256` / `normalized_sha256`), pinned snapshot immunity, and transactional garbage collection (`capsule gc`).
- **8 Declarative Engine Primitives + Custom Hooks:** `file-glob` (`50 MiB` default guardrail), `json-subset` (comment-preserving JSONC span patching), `ini-section`, `xml-xpath`, `registry-subtree` (`includeValues`/`excludeValues` + MSIX `Registry.dat`), `sqlite-kv` (online WAL `BackupDatabase`), `cli-inventory`, and `path-rewrite`, driven by hot-reloadable YAML manifests across `win32`, `msix`, `scoop`, and `portable` channels.
- **Streaming `APPCAP01` Encryption & Dual Export:** Portable `.capsule` archives (standard ZIP or 64 KiB chunked `AES-256-GCM` with `Argon2id` password KDF / `HKDF-SHA256` keyfile KDF and authenticated `0xFFFFFFFF` EOF framing) plus deterministic `--format git-dir` exports (sorted JSON keys, LF normalization, `winget/config.winget` DSC v3, and `packages/dev-tools.json`).
- **Transactional Safety & Secret Hygiene:** Pre-flight Restart Manager lock inspection (`RmGetList`), automatic `pre_restore_undo` snapshots + rollback on Phase 4 failure, canonical path tokenization (`{{APPDATA}}`, `{{WINDIR}}`, `{{VOLUME:<Alias>}}`, `{{FOREIGN_VOLUME:<Letter>}}`), field-level DPAPI/Chromium/PEM secret scrubbing to `[SCRUBBED_BY_APPCAPSULE]`, and Windows DPAPI `CurrentUser` at-rest wrapping for opt-in `--include-private-keys`.
- **Wedge B Offline Dead-Drive Rescue:** `OfflineDriveSource` with Eric Zimmerman's managed `Registry` REGF + `.LOG1`/`.LOG2` replay, opt-in `SeBackupPrivilege` (`FILE_FLAG_BACKUP_SEMANTICS`) read-only bypass for foreign-SID NTFS ACLs, `rescue_only` Wi-Fi/bookmark adapters, and standalone `rescue-report.html` + `rescue-report.json`.
- **Dual-Mode "Learn App" Recorder & Authenticated IPC:** Non-elevated `FileSystemWatcher` + `HKCU\Software` diff and elevated Kernel ETW (`TraceEvent` PID-tree filtering) piped through a DACL + one-time 256-bit token authenticated `--elevated-worker` named pipe, synthesizing schema-validated draft YAML adapters.
- **Automated Windows Sandbox Verification (`.wsb`):** `capsule verify-sandbox` stages an isolated disposable Windows Sandbox VM (`ro-input` read-only / `rw-output` read-write), runs offline (`180 s`) or `--install-winget` (`600 s`) restore + semantic assertions + `capsule undo --yes`, and parses `sandbox-report.json`.
- **Avalonia 12 Fluent Desktop Shell & Tray Drift Monitor (`AppCapsule.Desktop`):** 5-view compiled-binding MVVM UI (`Dashboard`, `Workstation & Adapters`, `Snapshots & Semantic Diff`, `Restore & Sandbox Wizard`, `Rescue & Learn Tools`) backed by `IDesktopVaultService` and `WindowsDesktopPlatformBridge` (`TrayIcon` periodic drift monitor, Restart Manager lock close, Windows Sandbox `.wsb` launch, live capture/restore/undo, UAC `--elevated-worker` ETW IPC, and Avalonia folder picker), plus `capsule schedule` Windows Task Scheduler automation.

## CLI Reference (`capsule.exe`)

Global options: `--vault <path>` (overrides `APPCAPSULE_VAULT` / `%LOCALAPPDATA%\AppCapsule\vault`), `--target-user <username>` (Over-The-Shoulder UAC support).

| Command | Source | Purpose |
|---|---|---|
| `capsule scan` | `src/AppCapsule.Cli/Commands/ScanCommand.cs` | Detect installed apps, channels (`win32`/`msix`/`scoop`/`portable`), versions, and elevation requirements. |
| `capsule capture` | `src/AppCapsule.Cli/Commands/CaptureCommand.cs` | Capture live configs into the CAS vault (`--profile`, `--apps`, `--label`, `--pin`, `--include-private-keys`). |
| `capsule snapshots` | `src/AppCapsule.Cli/Commands/SnapshotsCommand.cs` | List snapshot history, kind (`manual`/`scheduled`/`rescue`/`pre_restore_undo`), pin state, and dedup sizes. |
| `capsule diff` | `src/AppCapsule.Cli/Commands/DiffCommand.cs` | Run noise-filtered semantic diff between two snapshots or snapshot vs. live system. |
| `capsule restore` | `src/AppCapsule.Cli/Commands/RestoreCommand.cs` | Preview (`--dry-run`) and transactionally restore (`--preseed-missing`, `--skip-elevated`, `--map-volume`, `--close-apps`, `--keyfile`, `--password-stdin`, `--yes`). |
| `capsule undo` | `src/AppCapsule.Cli/Commands/UndoCommand.cs` | Roll back the latest (or specified `txId`) restore using its automatic `pre_restore_undo` snapshot. |
| `capsule drift` | `src/AppCapsule.Cli/Commands/DriftCommand.cs` | Compare live `normalized_sha256` hashes against a baseline snapshot (`--json` supported). |
| `capsule export` | `src/AppCapsule.Cli/Commands/ExportCommand.cs` | Export `--format capsule` (ZIP or `APPCAP01` encrypted via `--encrypt` + `--keyfile`/`--password-stdin`) or `--format git-dir`. |
| `capsule gc` | `src/AppCapsule.Cli/Commands/GcCommand.cs` | Prune unpinned snapshots (`--keep-last`, `--keep-monthly`, `--dry-run`) and delete orphaned zero-ref CAS blobs. |
| `capsule rescue` | `src/AppCapsule.Cli/Commands/RescueCommand.cs` | Wedge B offline dead-SSD extraction (`--original-system-drive`, `--user`, `--include-private-keys`, `--out`, `--report`). |
| `capsule learn` | `src/AppCapsule.Cli/Commands/LearnCommand.cs` | Record unsupported app config writes (FSW + Registry diff or Kernel ETW `--etw`) and emit a draft YAML adapter. |
| `capsule verify-sandbox` | `src/AppCapsule.Cli/Commands/VerifySandboxCommand.cs` | Launch a disposable Windows Sandbox (`.wsb`) VM to verify restore + semantic hygiene + `undo` end-to-end. |
| `capsule schedule` | `src/AppCapsule.Cli/Commands/ScheduleCommand.cs` | Configure Windows Task Scheduler (`drift-check`, `auto-snapshot`) with `1–168` hour intervals (`--every`, `--profile`, `--disable`). |

*(Internal hidden mode: `capsule --elevated-worker --pipe <name> --target-user-sid <sid> --token-file <path>` in `src/AppCapsule.Cli/Commands/ElevatedWorkerCommand.cs`.)*

## Built-In Adapter Inventory (30 Manifests)

All built-in manifests live under `adapters/` and validate against [adapters/schema/adapter.schema.json](adapters/schema/adapter.schema.json):

- **20 Applications (`adapters/apps/`):** `7zip`, `alacritty`, `autohotkey`, `cursor`, `equalizer-apo`, `everything`, `flow-launcher`, `git`, `notepadplusplus`, `obs-studio`, `oh-my-posh`, `powershell`, `powertoys`, `putty`, `sharex`, `starship`, `vscode`, `wezterm`, `windows-terminal`, `windsurf`.
- **8 Windows System & Dev Inventories (`adapters/system/`):** `system-dev-packages` (`winget/config.winget` DSC v3 + `packages/dev-tools.json`), `system-env-path`, `system-explorer-tweaks`, `system-fonts`, `system-hosts`, `system-ssh-safe`, `system-startup-tasks`, `system-wsl`.
- **2 Offline Rescue-Only (`adapters/rescue/`):** `rescue-browser-bookmarks`, `rescue-wifi-profiles` (`supportLevel: rescue_only` — excluded from plain `git-dir` exports and never auto-applied on `capsule restore`).

## Solution Layout

- `src/AppCapsule.Core/` — Platform-agnostic engine (`net10.0`, `IsAotCompatible=true`, zero P/Invoke, zero runtime reflection)
- `src/AppCapsule.Windows/` — Win32 Registry, MSIX, CsWin32 Restart Manager, DPAPI, managed REGF + `SeBackupPrivilege`, ETW, named-pipe IPC, Windows Sandbox runner (`net10.0-windows10.0.19041.0`)
- `src/AppCapsule.Cli/` — `capsule.exe` CLI (`System.CommandLine 2.0` + `Spectre.Console`, `PublishSingleFile=true`)
- `src/AppCapsule.Desktop/` — Avalonia `12.2.1` Fluent Desktop UI (`CommunityToolkit.Mvvm`, `x:CompileBindings="True"`), cross-platform `net10.0` shell on Linux/macOS and `net10.0-windows10.0.19041.0` (`WindowsDesktopPlatformBridge` + `TrayIcon`) on Windows
- `tests/AppCapsule.Core.Tests/`, `tests/AppCapsule.Desktop.Tests/`, `tests/AppCapsule.Windows.Tests/` — `xunit.v3` + `Microsoft.Testing.Platform` test suites (`224` passing tests on Windows x64)

## Build, Test & Verification

Requires **.NET 10.0 LTS SDK** (`global.json` pins `10.0.404` with `rollForward: latestFeature`).

```powershell
# Full Windows build & test suite (Core + Desktop + Windows + CLI)
dotnet restore AppCapsule.slnx
dotnet build AppCapsule.slnx --no-restore
dotnet test AppCapsule.slnx

# Headless Linux / cross-platform CI checks (Core + Desktop)
dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj
dotnet test tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj

# NativeAOT & trimming analyzer verification on AppCapsule.Core (must pass with 0 warnings)
dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental

# Publish portable single-file CLI & self-contained Desktop app (Windows host)
dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-cli
dotnet publish src/AppCapsule.Desktop/AppCapsule.Desktop.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-desktop
```

## Security & Privacy Guarantees

- **Standard-User by Default:** Daily scans, captures, diffs, and user-scoped restores require zero UAC elevation. Non-elevated restores targeting `HKLM`/`hosts`/System `PATH` fail fast with exit code `5` unless `--skip-elevated` is passed.
- **No Unencrypted Secret Leaks:** DPAPI blobs, Chromium `v10`/`v11`/`v20` tokens, PEM private keys, and sensitive credential fields are scrubbed to `[SCRUBBED_BY_APPCAPSULE]` during capture and blocked fail-closed from unencrypted `.capsule`, `--format git-dir`, and Windows Sandbox mounts unless explicitly opted in.
- **Zero Non-Interactive Password Flags:** Encrypted operations accept `--password-stdin`, `--keyfile <path>`, or masked interactive console prompts—never `--password <value>` on command lines.
- **Zero Vendor Lock-In:** Every snapshot exports to standard plain files plus Microsoft WinGet DSC v3 YAML (`winget/config.winget`).

## Documentation

- [Documentation Index](docs/README.md)
- [System Architecture](docs/architecture.md)
- [Adapter Authoring Guide](docs/adapters-authoring.md)
- [Design Specification](docs/superpowers/specs/2026-11-30-appcapsule-design.md)
- [Contributor & Agent Guide](AGENTS.md) and [Live Task Board](TASK_BOARD.md)

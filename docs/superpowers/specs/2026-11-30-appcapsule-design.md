# AppCapsule Design Specification

- **Date:** `2026-11-30`
- **Status:** `Draft — Pending Approval`
- **License Target:** `MIT` (personal open-source & portfolio Windows systems-engineering project)
- **Target Platform:** Windows 10 (`19041+`) and Windows 11 (`22H2–26H2`), x64

---

## 1. Intent & Why

AppCapsule is a reproducible Windows workstation configuration manager and offline dead-drive rescue engine built in C# / .NET 10. It gives power users, developers, and creators a single local-first system to capture, version, semantically diff, validate, export, and transactionally restore application configurations, Windows OS tweaks, and multi-ecosystem developer inventories—plus extract them from unbootable Windows drives after hardware or OS failure.

It targets the engineering gap left by existing tools:
- **`winget configure` / Microsoft DSC v3:** Handles package installation and select system settings, but does not capture deep creator/GUI application state, semantic diffs, path remapping, or offline recovery.
- **`chezmoi`:** Strong for cross-platform shell dotfiles, but lacks native Windows GUI/creator app adapters, MSIX virtualized registry handling, Restart Manager lock detection, Windows Sandbox verification, or offline `NTUSER.DAT` extraction.
- **`CloneApp` / `Appcopier`:** Copy `.ini`/files/registry paths ad hoc, but lack content-addressable deduplicated snapshots, noise-filtered semantic diffing, canonical path tokenization, DPAPI secret scrubbing, transactional rollback, or ETW-backed adapter discovery.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Content-Addressable Snapshot Vault + Dual Export:** Deduplicate captured payloads by SHA-256 in a local SQLite + Brotli vault, exporting either portable encrypted `.capsule` archives (`Argon2id` / `HKDF` + chunked `AES-256-GCM`) or plain Git-friendly directories alongside standard `config.winget` (DSC v3) manifests.
2. **Declarative YAML Adapter Engine + Channel Resolver:** Drive capture/validation/restore for Windows applications via hot-reloadable YAML manifests across `win32`, `msix` (Store), `scoop`, and `portable` channels, backed by 8 reusable engine primitives (`merge`/`replace` semantics) and a minimal custom-hook escape hatch.
3. **Windows Internals Safety Layer (including Wedge B Offline Dead-SSD Rescue):**
   - Extract full capsules and rescue reports from an unbootable secondary drive (`D:\Users\<OldUser>`) via a pure-managed REGF + `.LOG1`/`.LOG2` hive parser (never mutating the dead drive, with opt-in `SeBackupPrivilege` read-only elevation when foreign-SID NTFS ACLs deny access).
   - Rewrite machine/user/volume paths canonically and remap missing volumes interactively on restore.
   - Detect and scrub DPAPI-encrypted blobs (`CryptProtectData`), Chromium/Electron encrypted keys, and raw private keys while emitting a Post-Restore Re-Auth Checklist.
   - Inspect file locks via Windows Restart Manager (`RmStartSession` / `RmGetList`) and perform transactional restores with an automatic `pre_restore_undo` snapshot and full rollback.
4. **Dual-Mode "Learn App" Adapter Recorder:** Record writes for unsupported apps using either non-elevated `FileSystemWatcher` + registry diffing or elevated Kernel ETW (`Microsoft-Windows-Kernel-Registry` + `FileIO`) filtered to the target PID tree, emitting a draft YAML adapter.
5. **Windows System Capsule + Multi-Ecosystem Package Inventory:** Capture/merge custom fonts, User/System `PATH`, Explorer/OS tweaks, `.wslconfig`/WSL distro inventory, `hosts` overrides, Startup/user Scheduled Tasks, safe SSH metadata/public keys, and `winget` DSC v3 + `scoop`/`choco`/`npm -g`/`pipx`/`cargo`/`dotnet tool` inventories.
6. **Automated Windows Sandbox (`.wsb`) Verification:** Launch a disposable Windows Sandbox VM to test-restore and semantically validate a capsule before touching a live system.
7. **Avalonia Desktop UI + Passive Drift & Schedule Monitor:** Provide a clean Fluent-styled desktop app with semantic diff inspection, restore/sandbox wizards, rescue/learn workflows, scheduled snapshot/retention GC support, and a low-noise tray/Task-Scheduler drift detector.

### Non-Goals
- Cloning installed program binaries, device drivers, COM registrations, or Windows Services.
- Full disk imaging or backing up bulk user documents, photos, or video media libraries.
- Cloud SaaS hosting, user telemetry, commercial licensing/DRM, or Windows Authenticode EV signing infrastructure.
- macOS or Linux capture/restore engines in v1.
- Cracking or migrating machine/SID-bound local DPAPI ciphertext across clean Windows installations.

### Anti-Goals
- **Never** overwrite target configs without an explicit preview and an automatic `pre_restore_undo` snapshot.
- **Never** write DPAPI blobs, stream keys, or unencrypted SSH/GPG private keys into unencrypted `.capsule` or `git-dir` exports.
- **Never** emit noisy drift alerts caused by window coordinates, MRU lists, timestamps, or telemetry GUID churn.
- **Never** create proprietary lock-in: every snapshot can be exported as plain files + standard `config.winget` DSC v3 YAML usable without AppCapsule.
- **Never** require UAC elevation for everyday live user capture, diffing, or user-accessible offline rescue (elevation is strictly opt-in when targeting `HKLM`/System `PATH`/`hosts`, Kernel ETW `--etw`, or foreign-SID NTFS ACL bypass via `SeBackupPrivilege`).

---

## 3. Constraints & Environment

- **Verified Host Dev Machine:** Windows Pro build `26300.9974` (`26H2`), x64; `git`, `winget`, `wsl`, `node`, `python`, and `dotnet.exe` runtime present; **`.NET 10 SDK` is not yet installed** and will be installed via `winget` only after this design is approved.
- **Dependencies & Licensing:** All NuGet packages must carry permissive OSI-approved licenses (MIT, Apache-2.0, BSD-2/3-Clause, or Public Domain). No GPL/AGPL dependencies.
- **Elevation & Cross-Privilege Model:** Standard-user execution by default. Elevation is requested strictly on demand for:
  - Writing to `HKLM`, System `PATH`, or `%WINDIR%\System32\drivers\etc\hosts`
  - Registering machine-wide fonts (user-scoped fonts in `%LOCALAPPDATA%\Microsoft\Windows\Fonts` + `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts` work without elevation)
  - Running Kernel ETW deep tracing (`--etw` mode in Learn App)
  - Enabling `SeBackupPrivilege` (`FILE_FLAG_BACKUP_SEMANTICS`) to read untouched foreign-SID NTFS files during Wedge B offline dead-SSD rescue when `ERROR_ACCESS_DENIED` occurs
  - **CLI vs. Desktop Elevation Strategy:**
    - `capsule.exe` fails fast with exit code `5` (`ElevationRequired`) and prints the exact elevated items when invoked non-elevated for an admin target or `--etw` (offering `--skip-elevated` to apply user-scoped items without UAC). When run elevated (including Over-The-Shoulder UAC under a separate Admin account), CLI accepts explicit `--target-user <username>` and `--vault <path>` so user paths never resolve to the Admin account's profile.
    - `AppCapsule.Desktop` always runs non-elevated and spawns `capsule.exe --elevated-worker --pipe <pipeName> --target-user-sid <sid> --vault <path>` via `ShellExecuteEx("runas")` for elevated apply steps or live ETW event streaming. The named pipe enforces a strict DACL (launching user SID + `BUILTIN\Administrators` + `SYSTEM`) plus a one-time 256-bit handshake token.
- **AOT & Portable Single-File Readiness:**
  - **`AppCapsule.Core`** enforces `<IsAotCompatible>true</IsAotCompatible>` (100% reflection-free: `YamlDotNet` static AOT context, `System.Text.Json` source generators, pure managed `Isopoh.Cryptography.Argon2`) with `TreatWarningsAsErrors=true`.
  - **`AppCapsule.Cli` (`capsule.exe`)** ships as a **self-contained CoreCLR `PublishSingleFile=true`** (`IncludeNativeLibrariesForSelfExtract=true`) portable binary—requiring zero preinstalled `.NET` runtime on a USB rescue stick while retaining full compatibility with `Microsoft.Diagnostics.Tracing.TraceEvent` (which uses dynamic/reflection-based ETW parsing incompatible with `PublishAot`).
  - **`AppCapsule.Desktop`** ships as a self-contained portable Avalonia build (`x:CompileBindings="True"`, bundling SkiaSharp native assets cleanly).

---

## 4. Approaches Considered & Selected

Other runtimes were filtered out upfront: Electron/Node was dropped due to bundle bloat and awkward Win32/ETW interop; Python was dropped due to weak single-binary portability and P/Invoke friction for Win32 Registry/hive parsing, Restart Manager, and ETW. Three viable systems architectures were evaluated:

| Criterion | Approach 1: .NET 10 + `CsWin32` + `TraceEvent` + CLI + Avalonia UI *(Selected)* | Approach 2: .NET 10 + `CsWin32` + `TraceEvent` + CLI + WinUI 3 | Approach 3: Rust (`windows-rs` + `ferrisetw`) + Tauri v2 (React/TS) |
| :--- | :--- | :--- | :--- |
| **Language & IPC** | Single C# 14 codebase; zero IPC overhead in core/UI | Single C# 14 codebase; zero IPC overhead | Dual language (Rust + TypeScript) + Tauri command IPC |
| **Win32 & Kernel ETW** | First-class (`CsWin32` + `TraceEvent` + managed REGF `Registry`) | First-class (`CsWin32` + `TraceEvent` + managed REGF `Registry`) | `windows-rs` strong; `ferrisetw` lower-level & fewer examples |
| **Portable USB Rescue (`capsule.exe`)** | Clean self-contained `PublishSingleFile` CLI (`AppCapsule.Core` AOT-strict) | Clean CLI, heavier desktop Windows App Runtime/MSIX | Tiny ~5–15 MB native binary |
| **UI & Packaging** | Avalonia Fluent theme, predictable self-contained deployment | Native Windows 11 Mica/HWND, documented C++/WinRT AOT friction | WebView2 + Monaco/CodeMirror easy rich diff UI |
| **Dev Setup on Host** | Install `.NET 10 SDK` via `winget` | Install `.NET 10 SDK` + Windows App SDK workload | Install `rustup` + multi-GB MSVC C++ Build Tools |

**Decision:** **Approach 1** is selected. It maximizes systems-engineering depth (ETW, offline REGF + `.LOG1`/`.LOG2` replay, `SeBackupPrivilege`, Restart Manager, MSIX containers, `.wsb` automation) with a single modern toolchain, predictable single-file `capsule.exe` portability for USB dead-drive rescue, and clean Avalonia desktop rendering.

---

## 5. Solution Architecture & Project Layout

### Repository Directory Layout

```text
AppCapsule/
├── AppCapsule.slnx
├── Directory.Build.props             # net10.0, C# 14, Nullable=enable, TreatWarningsAsErrors=true
├── Directory.Packages.props          # Central Package Management (pinned versions)
├── docs/
│   └── superpowers/specs/
│       └── 2026-11-30-appcapsule-design.md
├── adapters/
│   ├── schema/
│   │   └── adapter.schema.json       # JSON Schema for validating all YAML manifests
│   ├── apps/                         # 12 starter application manifests
│   │   ├── obs-studio.yaml
│   │   ├── notepadplusplus.yaml
│   │   ├── powertoys.yaml
│   │   ├── windows-terminal.yaml
│   │   ├── git.yaml
│   │   ├── vscode.yaml
│   │   ├── powershell.yaml
│   │   ├── 7zip.yaml
│   │   ├── everything.yaml
│   │   ├── sharex.yaml
│   │   ├── equalizer-apo.yaml
│   │   └── putty.yaml
│   ├── system/                       # 8 Windows OS & dev inventory manifests
│   │   ├── system-fonts.yaml
│   │   ├── system-env-path.yaml
│   │   ├── system-explorer-tweaks.yaml
│   │   ├── system-wsl.yaml
│   │   ├── system-hosts.yaml
│   │   ├── system-startup-tasks.yaml
│   │   ├── system-ssh-safe.yaml
│   │   └── system-dev-packages.yaml
│   └── rescue/                       # Offline rescue-report-only manifests (`supportLevel: rescue_only`)
│       ├── rescue-wifi-profiles.yaml
│       └── rescue-browser-bookmarks.yaml
├── src/
│   ├── AppCapsule.Core/              # Pure .NET 10 engine (`IsAotCompatible=true`, no P/Invoke)
│   ├── AppCapsule.Windows/           # Win32, Registry/REGF, MSIX, DPAPI, ETW, Rescue, Sandbox, IPC
│   ├── AppCapsule.Cli/               # System.CommandLine 2.0 + Spectre.Console (`capsule.exe`, PublishSingleFile)
│   └── AppCapsule.Desktop/           # Avalonia UI (Fluent theme + MVVM + Tray Drift Monitor)
└── tests/
    ├── AppCapsule.Core.Tests/        # xUnit unit & round-trip engine tests
    ├── AppCapsule.Windows.Tests/     # xUnit Windows API integration tests (hive, locks, FSW, IPC)
    └── AppCapsule.Sandbox.Tests/     # Opt-in Windows Sandbox `.wsb` E2E verification tests
```

### Core Interfaces & Assembly Boundaries

`AppCapsule.Core` defines platform-agnostic abstractions so core logic (CAS vault, tokenizer, secret scanner, semantic diff, archive crypto, restore planner) is 100% unit-testable in memory and on temp directories without touching live Windows state:

- **`ICaptureSource`** (implemented in `AppCapsule.Windows` by `LiveWindowsSource` and `OfflineDriveSource`):
  - `SourceKind` (`Live` | `OfflineDrive`)
  - `MachineMetadata GetMachineMetadata()`
  - `IEnumerable<string> DiscoverUsers()` (returns current or `--target-user` on live; enumerates `<Drive>:\Users\*` excluding `Public`/`Default*`/`All Users` on offline)
  - `string? ResolveKnownFolder(KnownFolderToken token, string? channel = null)`
  - `bool FileExists(string path)` / `Stream OpenRead(string path)` / `IEnumerable<string> EnumerateFiles(string root, string glob)`
  - `RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null)`
  - `Task<CliExecutionResult?> RunCliAsync(string executable, string args, CancellationToken ct)` (returns `SkippedOffline` on `OfflineDriveSource`)
  - `IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest)`
- **`IAdapterPrimitive`**: Executes `CaptureAsync(...)`, `Normalize(...)`, `ValidateCompatibility(...)`, and `StageRestore(...)` for each of the 8 declarative item types (`merge` or `replace` per primitive).
- **`ICustomAdapterHook`**: Escape hatch resolved by `hookId` from a compile-time registry in `AppCapsule.Core` / `AppCapsule.Windows` for imperative rules (`vscode-extensions`, `windows-fonts`, `windows-env-path`, `windows-scheduled-tasks`, `ssh-fingerprints`, `dev-packages-inventory`, `wifi-profiles-offline`, `browser-bookmarks-offline`).
- **`IRestoreTarget` / `IRestoreTransaction`**: Handles lock inspection, auto-undo snapshot capture, staged writes, split-privilege coordination via elevated worker pipe when needed, atomic file/registry apply, and full rollback.

### Approved NuGet Dependencies & `NativeMethods.txt`

| Package | Project(s) | Purpose | License |
| :--- | :--- | :--- | :--- |
| `YamlDotNet` (static AOT context) | `Core` | YAML adapter parsing & Learn-App serialization | MIT |
| `Microsoft.Data.Sqlite` | `Core`, `Windows` | Vault catalog DB + SQLite online `BackupDatabase` | MIT |
| `Isopoh.Cryptography.Argon2` (v2.0+) | `Core` | Pure managed, NativeAOT-compatible Argon2id KDF | MIT |
| `System.IO.Hashing` | `Core` | Fast checksum helpers alongside `SHA256` | MIT |
| `Registry` (Eric Zimmerman) | `Windows` | Pure-managed offline REGF + `.LOG1`/`.LOG2` hive parser | MIT |
| `Microsoft.Windows.CsWin32` | `Windows` | Compile-time Win32 P/Invoke source generation | MIT |
| `Microsoft.Diagnostics.Tracing.TraceEvent` | `Windows` | Elevated Kernel ETW session (`FileIO` + `Registry`) | MIT |
| `System.CommandLine` (2.0.0 stable) | `Cli` | Verb/option parsing, completions, help | MIT |
| `Spectre.Console` | `Cli` | Rich diff tables, trees, progress bars | MIT |
| `Avalonia` + `Avalonia.Themes.Fluent` | `Desktop` | Skia-rendered Fluent UI (`x:CompileBindings="True"`) | MIT |
| `CommunityToolkit.Mvvm` | `Desktop` | Source-generated MVVM `[ObservableProperty]` / `[RelayCommand]` | MIT |
| `xunit.v3` | `Tests` | Test runner & assertions | Apache-2.0 |

**`AppCapsule.Windows/NativeMethods.txt` Win32 APIs:**
`RmStartSession`, `RmRegisterResources`, `RmGetList`, `RmEndSession`, `AddFontResourceEx`, `OpenProcessToken`, `LookupPrivilegeValue`, `AdjustTokenPrivileges`, `CreateFile`, `RegLoadAppKey` *(optional live MSIX inspection only; offline dead-drive rescue uses managed `Registry`)*, `ShellExecuteEx`.

*(Note: Standard .NET BCL provides `System.Security.Cryptography.AESGcm`, `HKDF`, `ProtectedData`, `SHA256`, `System.IO.Compression.BrotliStream`, `System.IO.Compression.ZipArchive`, `System.Text.Json` source generation, and `System.Xml.Linq`.)*

---

## 6. Core Data Model, Vault & Export Formats

### Local Content-Addressable Vault

Default vault root: `%LOCALAPPDATA%\AppCapsule\vault\` (overridable via `--vault <path>` or `APPCAPSULE_VAULT`).

```text
%LOCALAPPDATA%\AppCapsule\vault\
├── catalog.db                 # SQLite (WAL mode) metadata & snapshot index
├── blobs/
│   └── <aa>/<bb>/<sha256>.blob  # Brotli-compressed deduplicated payload blobs
├── custom-adapters/           # User & Learn-App YAML manifests (override built-in by `id`)
├── tx/                        # Write-ahead JSON journals for active/completed restores
└── staging/                   # Temporary restore staging workspaces (cleaned on commit/rollback)
```

### SQLite Schema (`catalog.db`)

`PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;`

```sql
CREATE TABLE machines (
    machine_id       TEXT PRIMARY KEY,          -- Deterministic hash of MachineGuid + SID (or offline drive UUID)
    hostname         TEXT NOT NULL,
    windows_version  TEXT NOT NULL,             -- e.g. "10.0.26300.9974"
    username         TEXT NOT NULL,
    is_offline_source INTEGER NOT NULL DEFAULT 0,
    first_seen_utc   TEXT NOT NULL
);

CREATE TABLE profiles (
    profile_id       TEXT PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,      -- e.g. "AI Developer", "Creator Studio"
    description      TEXT NOT NULL DEFAULT '',
    created_utc      TEXT NOT NULL,
    updated_utc      TEXT NOT NULL
);

CREATE TABLE profile_adapters (
    profile_id       TEXT NOT NULL REFERENCES profiles(profile_id) ON DELETE CASCADE,
    adapter_id       TEXT NOT NULL,
    PRIMARY KEY (profile_id, adapter_id)
);

CREATE TABLE snapshots (
    snapshot_id      TEXT PRIMARY KEY,          -- ULID / sortable timestamp + short guid
    profile_id       TEXT REFERENCES profiles(profile_id) ON DELETE SET NULL,
    machine_id       TEXT NOT NULL REFERENCES machines(machine_id),
    kind             TEXT NOT NULL CHECK (kind IN ('manual','scheduled','pre_restore_undo','rescue')),
    label            TEXT NOT NULL DEFAULT '',
    pinned           INTEGER NOT NULL DEFAULT 0, -- Pinned snapshots are immune to GC retention pruning
    parent_snapshot_id TEXT REFERENCES snapshots(snapshot_id),
    source_root      TEXT,                      -- NULL for live; e.g. 'D:\Users\Waqas' for rescue
    created_utc      TEXT NOT NULL,
    total_raw_bytes  INTEGER NOT NULL,
    total_stored_bytes INTEGER NOT NULL
);

CREATE TABLE snapshot_adapters (
    snapshot_id      TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
    adapter_id       TEXT NOT NULL,
    adapter_version  TEXT NOT NULL,
    channel          TEXT NOT NULL,             -- win32 | msix | scoop | portable | system | offline
    app_version      TEXT,
    status           TEXT NOT NULL CHECK (status IN ('captured','partial','skipped_not_installed','skipped_offline','failed')),
    warnings_json    TEXT NOT NULL DEFAULT '[]',
    checklist_json   TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (snapshot_id, adapter_id)
);

CREATE TABLE snapshot_entries (
    entry_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id      TEXT NOT NULL REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
    adapter_id       TEXT NOT NULL,
    item_id          TEXT NOT NULL,
    logical_path     TEXT NOT NULL,             -- Canonical tokenized path, e.g. "{{APPDATA}}/Code/User/settings.json"
    entry_kind       TEXT NOT NULL CHECK (entry_kind IN ('file','registry','cli_inventory','metadata')),
    raw_sha256       TEXT NOT NULL REFERENCES blobs(sha256),
    normalized_sha256 TEXT NOT NULL,            -- Hash after noise-key stripping & canonical formatting
    raw_size_bytes   INTEGER NOT NULL,
    contains_secrets_scrubbed INTEGER NOT NULL DEFAULT 0,
    modified_utc     TEXT
);

CREATE TABLE blobs (
    sha256           TEXT PRIMARY KEY,          -- SHA-256 of plaintext payload before compression/DPAPI wrap
    compressed_size_bytes INTEGER NOT NULL,
    raw_size_bytes   INTEGER NOT NULL,
    compression      TEXT NOT NULL DEFAULT 'brotli',
    is_dpapi_protected INTEGER NOT NULL DEFAULT 0, -- 1 for raw private keys protected at rest via DPAPI CurrentUser
    ref_count        INTEGER NOT NULL DEFAULT 1,
    created_utc      TEXT NOT NULL
);

CREATE TABLE volume_aliases (
    alias            TEXT NOT NULL,             -- e.g. "Media"
    volume_label     TEXT,
    volume_serial    TEXT,
    last_drive_letter TEXT NOT NULL,            -- e.g. "D:"
    PRIMARY KEY (alias, last_drive_letter)
);
```

- **GC & Retention:** `capsule gc [--keep-last <N>] [--keep-monthly <M>]` prunes unpinned non-undo snapshots (and `pre_restore_undo` snapshots older than the retention window), decrements `blobs.ref_count`, and deletes orphaned `blobs/` reaching `0`.

### Portable `.capsule` Archive Format (v1)

**Unencrypted `.capsule`:** Standard ZIP file:
```text
Workstation-20261130.capsule (ZIP)
├── capsule.manifest.json       # Version, source machine, adapter results, volume aliases, entry checksums, checklist
├── winget/
│   └── config.winget           # Standard Microsoft DSC v3 YAML generated alongside snapshot
├── packages/
│   └── dev-tools.json          # Scoop, Choco, npm-g, pipx, cargo, dotnet global tools, WSL distros
└── payload/
    └── <adapter_id>/<item_id>/<encoded_relative_or_canonical_path>
```

**Encrypted `.capsule` (`APPCAP01` Envelope):**
When encrypted, the ZIP payload stream is encrypted in **64 KiB streaming AEAD chunks** so arbitrarily large capsules do not buffer entirely in RAM:

| Offset | Field | Size | Details |
| :--- | :--- | :--- | :--- |
| `0` | `Magic` | 8 B | ASCII `APPCAP01` |
| `8` | `FormatVersion` | 2 B | `uint16` little-endian (`1`) |
| `10` | `CipherSuiteId` | 1 B | `1` = Argon2id (password) + AES-256-GCM-64K; `2` = HKDF-SHA256 (keyfile) + AES-256-GCM-64K |
| `11` | `MemoryKiB` | 4 B | `uint32` LE (`65536` for suite `1`, `0` for suite `2`) |
| `15` | `Iterations` | 4 B | `uint32` LE (`3` for suite `1`, `0` for suite `2`) |
| `19` | `Parallelism` | 1 B | `uint8` (`4` for suite `1`, `0` for suite `2`) |
| `20` | `Salt` | 16 B | CSPRNG salt |
| `36` | `BaseNonce` | 12 B | CSPRNG 96-bit base nonce |
| `48` | `ChunkStream` | variable | Sequence of encrypted frames |

Each chunk `i` (`0, 1, ...`) encodes frame:
- `ChunkLength` (`uint32` LE plaintext length, `0..65536`; `0xFFFFFFFF` marks explicit end-of-stream sentinel frame to defeat truncation attacks)
- `Ciphertext` (`ChunkLength` bytes; `0` bytes for EOF sentinel)
- `GcmTag` (16 bytes)
- **Per-chunk Nonce (`12 B`):** `BaseNonce[0..3] || (uint64_le(BaseNonce[4..11]) ^ uint64_le(chunkIndex))`, supporting `2^64` chunks without nonce reuse.
- **AAD:** `Header[0..48] || uint64_le(chunkIndex) || uint32_le(ChunkLength)` so reordering, splicing, truncating, or tampering with KDF header parameters fails AEAD tag verification immediately.

### Git-Friendly Directory Export (`--format git-dir`)

Exports a clean directory suitable for direct `git commit`:
- `README.md` — Generated summary of included apps, detected versions, unresolved volume hints, and Post-Restore Re-Auth Checklist.
- `winget/config.winget` — Standalone DSC v3 installation YAML.
- `packages/dev-tools.json` — Global tool inventories.
- `configs/<adapter_id>/...` — Unpacked, deterministically formatted (sorted JSON keys, normalized LF line endings) tokenized files with all DPAPI/secret items scrubbed (export fails closed if raw private keys or unscrubbed secrets are present).
- `.gitignore` — Ignores `*.tmp`, `*.secret`, `*.key`, and local machine overrides.

---

## 7. Declarative YAML Adapter Schema & 8 Engine Primitives

### Adapter YAML Schema (`adapters/schema/adapter.schema.json`)

```yaml
schemaVersion: 1
id: obs-studio                          # kebab-case unique ID
name: OBS Studio
category: creator                       # dev | creator | utility | browser | system | rescue
supportLevel: verified                  # verified | partial | inventory_only | rescue_only
processesToClose: ["obs64.exe", "obs32.exe"]
requiresElevation: false

channels:
  win32:
    detect:
      wingetId: OBSProject.OBSStudio
      paths: ["%APPDATA%/obs-studio"]
  scoop:
    detect:
      paths: ["%USERPROFILE%/scoop/apps/obs-studio/current/config/obs-studio"]
    rootOverride: "%USERPROFILE%/scoop/apps/obs-studio/current/config/obs-studio"
  portable:
    detect:
      registryKey: "HKCU\\Software\\OBS Studio"

items:
  - id: global-ini
    type: ini-section                   # One of 8 primitives (or custom-hook)
    restoreMode: merge                  # Default per primitive; explicit override allowed (merge | replace)
    path: "%APPDATA%/obs-studio/global.ini"
    excludeSections: ["RecentFiles"]
    excludeKeys: ["General/LastVersion", "BasicWindow/geometry"]

  - id: scenes
    type: file-glob
    restoreMode: replace
    path: "%APPDATA%/obs-studio/basic/scenes"
    include: ["*.json"]
    rewritePaths: true
    allowLargeAssets: false             # Enforces 50 MiB per-file guardrail

  - id: profiles
    type: file-glob
    path: "%APPDATA%/obs-studio/basic/profiles"
    include: ["**/*"]
    exclude: ["**/service.json"]        # Excludes stream keys & OAuth tokens by default

compatibilityRules:
  - kind: min-app-version
    value: "29.0.0"
    severity: warning

postRestoreNotes:
  - "Re-authenticate streaming OAuth account or enter stream key in Settings -> Stream."
```

### Cross-Channel Capture & Restore Resolution
- Each item path defaults to the detected channel's canonical root (`%APPDATA%\obs-studio`, `%LOCALAPPDATA%\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState`, etc.).
- During capture, files are stored relative to `channelRoot` with a canonical logical path (e.g., `{{CHANNEL_ROOT:windows-terminal}}/settings.json`).
- **Restore Behavior on Uninstalled Target Apps:**
  - By default, if no channel for an app is detected on the target machine, `capsule restore` **skips** that app in Restore Preview with an actionable note listing its `winget` ID (`winget configure winget/config.winget`), preventing orphaned config clutter.
  - Passing **`--preseed-missing`** allows pre-seeding **Win32, Scoop, and Portable** configs into their default channel roots before installing the applications.
  - **MSIX Package Guard:** Apps whose target channel is **MSIX** (e.g., Store `Windows Terminal`) **never** fabricate `%LOCALAPPDATA%\Packages\<PFN>` directories prior to MSIX registration; they are always flagged `requires_package_install` until the MSIX package exists on the target.

### The 8 Engine Primitives (+ Custom Hook Escape Hatch)

Each primitive supports an optional YAML `restoreMode: merge | replace` property with safe format-aware defaults:

| Primitive Type | Default `restoreMode` | Capture, Normalization & Restore Mechanics |
| :--- | :--- | :--- |
| `file-glob` | `replace` | Matches include/exclude globs (`Microsoft.Extensions.FileSystemGlobbing`). Rejects files > **50 MiB** unless `allowLargeAssets: true`. Applies path tokenization + DPAPI/secret scanning. Restores via atomic file swap. |
| `json-subset` | `merge` | Parses JSON/JSONC (`CommentHandling.Skip`, trailing commas allowed), filters `includeKeys`/`excludeKeys`, emits canonical sorted JSON for `normalized_sha256`. On restore into an existing JSON/JSONC target, uses a **comment/formatting-preserving JSONC span patcher** that updates captured keys while preserving comments, uncaptured keys, and existing target secrets omitted by `[SCRUBBED_BY_APPCAPSULE]`. |
| `ini-section` | `merge` | Parses `.ini`/`.cfg` sections/keys cleanly (UTF-8 / UTF-16LE), strips `excludeSections`/`excludeKeys`. On restore, patches captured sections/keys in-place while preserving comments and uncaptured sections/keys. |
| `xml-xpath` | `merge` | Extracts/merges specific XPath nodes (`System.Xml.Linq`), allowing targeted restore inside monolithic XML configs like Notepad++ `config.xml` or ShareX XML without wiping machine paths. |
| `registry-subtree` | `merge` | Exports/imports `HKCU` or `HKLM` subkeys into deterministic JSON/YAML value trees (`REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_MULTI_SZ`, `REG_BINARY`), supporting `excludeValues` noise filtering and MSIX `Registry.dat` redirect. On restore, sets/updates captured values without deleting uncaptured siblings unless `restoreMode: replace`. |
| `sqlite-kv` | `merge` | Opens live SQLite DBs (e.g., VS Code `state.vscdb`) using `SqliteConnection.BackupDatabase` into a temp snapshot file first (safe under WAL mode & active writers), extracts configured key prefixes (`includeKeyPrefixes` / `excludeKeyPrefixes`). On restore, executes transactional `INSERT OR REPLACE` strictly for captured keys, preserving local machine/workspace rows. |
| `cli-inventory` | `merge` | Runs declarative tool command (`executable` + `args`) to capture package/extension list (e.g. `code --list-extensions --show-versions`) and compares against target on restore, generating reinstall commands or DSC entries. Automatically returns `skipped_offline` in Wedge B rescue. |
| `path-rewrite` | `merge` | Dedicated path-rewriting pass for structured configs containing file references or drive letters (`OBS scenes`, `Notepad++ session.xml`, `Git includeIf`) to register volume aliases and validate target path existence on Restore Preview. |
| `custom-hook` | `merge` | Escape hatch (`hookId`) for non-declarative Windows logic: user/system `PATH` deduplicated merge, Windows font registration (`AddFontResourceEx` + `HKCU\...\Fonts`), User Task Scheduler XML export/import, SSH fingerprint manifest generation, and `rescue_only` offline WLAN/bookmark extractors. |

### 12 Starter App Adapters + 8 System Adapters + 2 Rescue Adapters

- **Apps (`adapters/apps/`):** `obs-studio`, `notepadplusplus`, `powertoys`, `windows-terminal`, `git`, `vscode`, `powershell` (PS7 + PS5.1 `$PROFILE`), `7zip` (Registry `HKCU\Software\7-Zip`), `everything` (`Everything.ini` + `Bookmarks.csv` + `Filters.csv`), `sharex` (`ApplicationConfig.json` / `HotkeysConfig.json` excluding `UploadersConfig.json` API keys), `equalizer-apo` (config + Peace GUI `.ini` presets), `putty` (`HKCU\Software\SimonTatham\PuTTY\Sessions`).
- **System (`adapters/system/`):** `system-fonts`, `system-env-path`, `system-explorer-tweaks`, `system-wsl`, `system-hosts`, `system-startup-tasks`, `system-ssh-safe`, `system-dev-packages`.
- **Rescue (`adapters/rescue/`, `supportLevel: rescue_only`):** `rescue-wifi-profiles` (extracts `<Drive>:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\**\*.xml` into `.capsule` + `rescue-report.html`; never auto-imported via `netsh wlan` during `capsule restore`) and `rescue-browser-bookmarks` (extracts Chromium `Bookmarks` JSON + Firefox `places.sqlite`/`prefs.js` into `.capsule` + `rescue-report.html`; never overwrites live browser profiles on `capsule restore`).

---

## 8. Detailed Subsystem Designs

### 8.1 Wedge B: Offline Dead-SSD Rescue (`OfflineDriveSource`)

Triggered via `capsule rescue <sourceRoot>` (e.g. `D:\` or `D:\Users\OldUser`) or the Desktop **Rescue** view:
1. **Managed Offline REGF Hive Parsing (`Registry` NuGet):**
   - Resolves `<OldUser>\NTUSER.DAT`, `<OldUser>\AppData\Local\Microsoft\Windows\UsrClass.dat`, and any MSIX `<OldUser>\AppData\Local\Packages\*\SystemAppData\Helium\User.dat` (`Registry.dat`).
   - Uses **Eric Zimmerman's pure-managed `Registry` library** instead of Win32 `RegLoadAppKeyW` to avoid registry DACL rejections against foreign user SIDs.
   - **Read-Only Dirty-Hive Protection:** Copies `NTUSER.DAT` plus sidecar transaction logs (`.LOG1`, `.LOG2`) into a temp directory when logs are present or source media is read-only, replays dirty transaction logs **in-memory** (`ProcessTransactionLogs`), and parses every subkey without touching the dead drive.
   - **Foreign NTFS ACL Handling:** Runs non-elevated whenever the user has read access (e.g. local copy, same SID, or user-granted drive access). If reading an untouched foreign-SID `D:\Users\<OldUser>` directory fails with `ERROR_ACCESS_DENIED`, `capsule rescue` fails fast with a clear prompt to re-run elevated (where it enables **`SeBackupPrivilege`** + `CreateFile(..., FILE_FLAG_BACKUP_SEMANTICS)` to read locked files read-only **without** taking NTFS ownership or modifying the dead drive).
2. **Offline Rescue Adapters & Extras:**
   - Captures `rescue-wifi-profiles` (noting `<keyMaterial>` status—plaintext vs DPAPI-protected) and `rescue-browser-bookmarks` (`supportLevel: rescue_only`).
   - Captures `<OldUser>\AppData\Local\Microsoft\Windows\Fonts`, `~/.ssh/config`, `*.pub`, and private key SHA-256 fingerprints (or DPAPI-wrapped private keys if `--include-private-keys` is passed).
   - `cli-inventory` probes cleanly record `skipped_offline`.
3. **Output:** Stores a `kind = 'rescue'` snapshot in the vault, optionally exports a `.capsule` / `git-dir`, and generates a standalone **`rescue-report.html` + `rescue-report.json`** detailing everything recovered, what requires re-authentication due to DPAPI, and missing binary reinstall steps (`config.winget`).

### 8.2 Canonical Path Tokenizer & Volume Remapper

During capture, text-based items marked `rewritePaths: true` undergo deterministic path normalization in four representations (raw `C:\Users\Alice`, JSON-escaped `C:\\Users\\Alice`, forward-slash `C:/Users/Alice`, and URI `file:///C:/Users/Alice`):
1. **Live (`LiveWindowsSource`):** Well-known roots are replaced longest-prefix-first (`{{APPDATA}}`, `{{LOCALAPPDATA}}`, `{{USERPROFILE}}`, `{{PROGRAMDATA}}`, `{{PROGRAMFILES}}`, `{{PROGRAMFILESX86}}`). Non-system fixed volumes (e.g., `E:\Assets\Overlay.png`) query host `DriveInfo` and tokenize as `{{VOLUME:<Alias>}}/Assets/Overlay.png`, recording label/serial/letter metadata in `capsule.manifest.json` and `volume_aliases`.
2. **Offline (`OfflineDriveSource`):** **Never calls host `DriveInfo`** (which reflects the rescue PC, not the dead PC). Instead, uses `--original-system-drive <letter>` (default `C:`) to match dead OS user/program prefixes (`C:\Users\<OldUser>` → `{{USERPROFILE}}`), and tokenizes any other drive letter (`E:\Assets\Overlay.png`) as an unresolved **`{{FOREIGN_VOLUME:E}}/Assets/Overlay.png`**.
3. **Restore Resolution:** On target restore, `VolumeRemapper` matches each `{{VOLUME:<Alias>}}` by (a) exact NTFS Volume Label, then (b) Volume Serial, then (c) matching drive letter if same volume type. Any unresolved `{{VOLUME:...}}` or `{{FOREIGN_VOLUME:...}}` or missing asset path is surfaced in **Restore Preview** as a blocking mapping choice (`--map-volume Media=F:\` / `--map-volume FOREIGN_E=D:\` in CLI or folder picker in UI) before apply.

### 8.3 DPAPI & Secret Hygiene Engine & Credential Contract

Two-layer protection prevents dead ciphertext or leaked secrets from entering portable backups:
1. **Layer 1 (Declarative Exclusions):** Adapters explicitly omit known secret files (`service.json`, `UploadersConfig.json`, Chromium `Cookies`/`Login Data`) and secret JSON/INI keys.
2. **Layer 2 (Content Scanner):** Inspects captured bytes and structured key-value pairs for:
   - Windows DPAPI blob headers (`01 00 00 00 D0 8C 9D DF 01 15 D1 11 8C 7A 00 C0 4F C2 97 EB` raw hex or Base64 `AQAAANCMnd8BFdERjHoAwE/Cl+s...`)
   - Chromium/Electron `safeStorage` prefixes (`v10`, `v11`, `v20` base64/binary blobs in `Local State` or app config JSON)
   - PEM private keys (`-----BEGIN ... PRIVATE KEY-----`)
   - Sensitive key names matching `/(token|secret|password|apikey|api_key|oauth|private_key|refresh_token)/i` with non-empty values.
3. **Policy Enforcement & Vault At-Rest Protection:**
   - Detected secret/DPAPI keys inside structured configs (`JSON`/`INI`/`XML`/`Registry`) are **scrubbed at the field level** (`[SCRUBBED_BY_APPCAPSULE]` sentinel omitted on restore, leaving sibling keys intact under `merge` mode) and added to the snapshot's **Post-Restore Re-Auth Checklist**.
   - Standalone secret files or raw SSH private keys are **excluded by default** (recording only SHA-256 fingerprints).
   - Passing `--include-private-keys` on **`capsule capture` or `capsule rescue`** stores raw private keys encrypted at rest in `vault/blobs/` using Windows DPAPI (`ProtectedData.Protect(..., DataProtectionScope.CurrentUser)`) with `blobs.is_dpapi_protected = 1`.
   - `capsule export <snap> --include-private-keys` **requires `--encrypt`** (failing closed on unencrypted `.capsule` or `--format git-dir`) and fails fast if `<snap>` was not captured with `--include-private-keys` (never silently substituting live host files for a historical snapshot).
4. **Non-Interactive Encryption Credential Contract:**
   - Encrypted `export`, `restore`, and `verify-sandbox` accept **`--password-stdin`** OR **`--keyfile <path>`** OR an interactive masked console prompt (never a `--password <value>` flag that leaks secrets into process lists/shell history).

### 8.4 Semantic Noise-Filtered Diff & Drift Engine

- Every entry computes two hashes:
  - `raw_sha256`: exact tokenized payload bytes (used for faithful restore).
  - `normalized_sha256`: canonicalized tree after stripping adapter noise rules (`excludeKeys`, `excludeSections`, volatile timestamps/geometry) and sorting keys/sections.
- Drift checks (`capsule drift` / tray monitor) compare live `normalized_sha256` against the pinned baseline snapshot—eliminating false positives when an app rewrites `lastWindowPos` or `recentFiles` on exit.
- `capsule diff <snapA> <snapB>` produces:
  - Structured `DiffChange` records (`Added`, `Removed`, `Modified`, with dotted key paths and redacted secret values) for JSON, INI, XML, Registry, and SQLite entries.
  - Unified line-by-line contextual diff for plain-text configs (`.gitconfig`, `.ps1`, `hosts`, `.wslconfig`).

### 8.5 Restart Manager Lock Inspector & Transactional Atomic Restore

1. **Pre-Flight Lock Check:** Collects all target file paths slated for overwrite and queries Windows Restart Manager (`RmStartSession` → `RmRegisterResources` → `RmGetList` → `RmEndSession`).
   - If any target file is held open by a running process (`RM_PROCESS_INFO` returns PID, app name, service status), **Restore Preview** lists the exact locking processes.
   - Default behavior: refuse write to locked paths and prompt user to close the listed apps (`--close-apps` sends graceful `WM_CLOSE` first and waits up to 5 s, never force-terminating silently).
2. **Transactional Apply (`tx/<txId>.json`):**
   - **Phase 1 — Validate:** Verify capsule/chunk AEAD tags or blob SHA-256s, check elevation prerequisites, run compatibility checks, confirm volume mappings, confirm no locks remain.
   - **Phase 2 — Auto-Undo Snapshot:** Capture all existing target files and registry subtrees about to be touched into a vault snapshot with `kind = 'pre_restore_undo'`. Flush to SQLite.
   - **Phase 3 — Stage:** Materialize detokenized/merged outputs to `vault/staging/<txId>/` and verify staged checksums.
   - **Phase 4 — Apply:** Write journal state `Applying`. Apply user-scoped mutations (`Phase 4a`) and, when Desktop invokes `--elevated-worker` for `HKLM`/`hosts`/System `PATH` (`Phase 4b`), coordinate machine undo snapshot + elevated mutations over the authenticated named pipe. Swap files atomically (`File.Replace` / `MoveFileEx`) and apply registry patches.
   - **Phase 5 — Commit / Auto-Rollback:** Mark journal `Committed` and clean staging on success. On *any* exception during Phase 4a or 4b, automatically invoke `RollbackAsync(txId)` (rolling back elevated machine mutations first if started, then user mutations via the `pre_restore_undo` snapshot) and mark `RolledBack`. `capsule undo` also exposes manual 1-click rollback to the latest `pre_restore_undo` snapshot at any time.

### 8.6 Dual-Mode "Learn App" Adapter Recorder

Allows users to generate new YAML adapters for any unsupported Windows app (`capsule learn --app <exePath|AppName>`):

1. **Standard Mode (Non-Elevated):**
   - Takes a baseline recursive snapshot of `HKCU\Software` values + timestamps.
   - Starts `FileSystemWatcher` across `%APPDATA%`, `%LOCALAPPDATA%`, `%LOCALAPPDATA%\Packages`, `%PROGRAMDATA%`, and `%USERPROFILE%`.
   - User launches/configures the target app, toggles a setting, and stops recording (or exits the app).
   - Diffs `HKCU\Software` after recording, filters out noise paths (`Temp`, `Cache`, `GPUCache`, `Code Cache`, `Crashpad`, `Microsoft\Windows\Explorer`, browser caches), ranks touched folders/keys by proximity to executable/company name, runs the DPAPI/Secret scanner to auto-populate `excludeFiles`/`excludeKeys`, and outputs a validated YAML draft into `vault/custom-adapters/<slug>.yaml`.
2. **Deep Trace Mode (`--etw`, Requires Admin / Performance Log Users):**
   - Opens a real-time `TraceEventSession` enabling `KernelTraceEventParser.Keywords.Process | FileIO | FileIOInit | Registry` (run directly in elevated CLI, or streamed back to Desktop via `--elevated-worker` named pipe).
   - Tracks the target executable's initial PID plus all child PIDs spawned via `ProcessStart`/`ProcessStop`.
   - Records only `FileIOWrite`/`FileIORename`/`FileIODelete` and `RegistryValueSet`/`RegistryCreate`/`RegistryDelete` emitted by tracked PIDs—eliminating background OS/browser cross-talk completely.
   - Resolves exact config paths written and emits a high-precision YAML draft ready for `capsule capture`.

### 8.7 Windows System Capsule & Multi-Ecosystem Package Inventory

- **`system-fonts`:** Captures non-built-in `.ttf`/`.otf`/`.ttc` files from `%LOCALAPPDATA%\Microsoft\Windows\Fonts` (and optional `C:\Windows\Fonts` non-Microsoft user installs); restores to user fonts dir + `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts` + `AddFontResourceEx` (zero Admin UAC needed).
- **`system-env-path`:** Captures `HKCU\Environment` and `HKLM\...\Environment`. On restore, **deduplicates and smart-merges** `PATH` segments (case-insensitive, normalized trailing slashes, skips already-present entries) rather than blindly overwriting system `PATH`.
- **`system-explorer-tweaks`:** Curated safe registry subset: show file extensions (`HideFileExt`), show hidden files (`Hidden`), Developer Mode, Win32 long paths (`LongPathsEnabled`), Win11 classic context menu CLSID, mouse pointer precision (`MouseSpeed`/`MouseThreshold*`), dark mode preference.
- **`system-wsl`:** Captures `%USERPROFILE%\.wslconfig`, `/etc/wsl.conf` via `wsl` if running, and inventories `wsl -l -v` distros/versions.
- **`system-hosts`:** Extracts only user-added non-default host mappings from `%WINDIR%\System32\drivers\etc\hosts` inside managed `# >>> AppCapsule` fences; merges on restore (elevated).
- **`system-startup-tasks`:** Captures `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` shortcuts + user-authored Task Scheduler XML exports (`schtasks` / `TaskService` under non-Microsoft folders).
- **`system-ssh-safe`:** Captures `~/.ssh/config`, `~/.ssh/known_hosts`, `*.pub` keys, and a JSON manifest of private key filenames + SHA-256 public-key fingerprints so Restore Preview verifies key restoration from a password manager.
- **`system-dev-packages`:** Emits:
  - Standard **`winget/config.winget`** adhering to Microsoft DSC v3 schema (`$schema: https://aka.ms/dsc/schemas/v3/bundled/config/document.json`, `metadata.winget.processor.identifier: dscv3`) for one-command `winget configure` replay.
  - **`packages/dev-tools.json`** capturing installed package IDs + versions across `scoop export`, `choco list --local-only`, `npm list -g --depth=0 --json`, `pipx list --json`, `cargo install --list`, and `dotnet tool list -g`.

### 8.8 Automated Windows Sandbox (`.wsb`) Verification Harness

Triggered via `capsule verify-sandbox <snapshotId|capsulePath>` or Desktop **Verify in Sandbox**:
1. Checks availability of `WindowsSandbox.exe` (requires Windows Pro/Enterprise + Virtualization enabled; prints clear actionable error on Windows Home or disabled feature).
2. Creates a clean temp directory containing:
   - `ro-input\`: portable `capsule.exe`, a temporary verification `.capsule` scrubbed of private keys (or if verifying an encrypted `.capsule` with `--keyfile` / `--password-stdin`, an ephemeral one-time test keyfile mounted only if `--allow-sandbox-secrets` is set when private keys are present), built-in + custom `adapters/`, and `verify.ps1`.
   - `rw-output\`: writable folder for logs and JSON test verdict.
3. Generates `verify.wsb` mapping `ro-input` as `ReadOnly` and `rw-output` as `ReadWrite`, with `<LogonCommand>` launching `verify.ps1`:
   - **Fast Offline Verification Mode (default, `< 60 s`):** Networking disabled in `.wsb`. Runs real System adapters (`system-fonts`, `system-env-path`, `system-explorer-tweaks`, `system-ssh-safe`, `system-startup-tasks`) plus all Win32/Scoop/Portable app adapters with **`--preseed-missing --yes --map-volume ...`**; flags MSIX-only adapters as `skipped_msix_uninstalled` rather than fabricating package directories.
   - **Optional Live Package Mode (`--install-winget`):** Enables Sandbox networking and extended timeout (`--timeout 600`), runs `winget configure` for selected target packages, then runs `capsule restore` including MSIX channels.
   - **Semantic Assertions & Undo Check:** `verify.ps1` verifies **semantic equivalence** (all restored files exist, pass JSON/JSONC/INI/XML/SQLite parsing, contain every expected detokenized key/value, contain zero unresolved `{{...}}` tokens or DPAPI/secret leaks, and expected registry keys are readable), then executes `capsule undo --yes` and confirms reverted state cleanly.
   - Writes `rw-output\sandbox-report.json` (`passed`, `adaptersVerified`, `adaptersSkippedMsix`, `failures[]`, `undoVerified`, `durationMs`).
4. Host waits for `sandbox-report.json` (default timeout `180 s` offline / `600 s` with `--install-winget`), parses result, displays summary table, and cleans temp files/keyfiles immediately.

### 8.9 CLI Surface & Avalonia Desktop UI

#### CLI (`capsule.exe`)

| Command | Purpose & Key Flags |
| :--- | :--- |
| `capsule scan [--profile <name>]` | Detect installed apps, channels, support levels, and running locks. |
| `capsule capture [--profile <name>] [--apps a,b] [--label "..."] [--pin] [--include-private-keys]` | Capture live configs into CAS vault; print deduplication savings. |
| `capsule snapshots [--profile <name>]` | List snapshot history, pin flags, sizes, and kinds (`manual`, `scheduled`, `rescue`, `pre_restore_undo`). |
| `capsule diff <snapA> [snapB\|live]` | Run noise-filtered semantic diff between two snapshots or snapshot vs live machine. |
| `capsule restore <snap\|file.capsule> [--dry-run] [--apps a,b] [--preseed-missing] [--skip-elevated] [--target-user <u>] [--map-volume K=V] [--close-apps] [--password-stdin \| --keyfile <p>] [--yes]` | Preview compatibility/locks/remaps (`--dry-run`) and perform transactional atomic restore. Fails with exit code `5` if elevated items require Admin without `--skip-elevated`. |
| `capsule undo [txId]` | Roll back the latest (or named) restore using its `pre_restore_undo` snapshot. |
| `capsule export <snap> --format <capsule\|git-dir> --out <path> [--encrypt] [--password-stdin \| --keyfile <p>] [--include-private-keys]` | Export portable `.capsule` (optionally Argon2id/HKDF+AES-GCM encrypted) or unpacked Git directory. |
| `capsule rescue <sourceRoot> [--user <name>] [--original-system-drive C:] [--include-private-keys] [--out <path>] [--report <htmlPath>]` | Wedge B offline dead-SSD extraction via managed `Registry` REGF parser (`SeBackupPrivilege` on elevated run) + HTML/JSON report. |
| `capsule learn --app <exePath> [--etw] [--out <slug.yaml>]` | Record unsupported app writes (FSW+Reg snapshot, or Kernel ETW with `--etw`) to draft YAML. |
| `capsule verify-sandbox <snap\|file.capsule> [--install-winget] [--timeout 180] [--password-stdin \| --keyfile <p>]` | Launch disposable `.wsb` VM to verify restore + undo end-to-end. |
| `capsule drift [--profile <name>] [--json]` | Compare live system `normalized_sha256` hashes against latest baseline snapshot. |
| `capsule schedule --mode <drift-check\|auto-snapshot> [--interval-hours 24] [--disable]` | Configure Windows Task Scheduler for background drift notifications or scheduled snapshots. |
| `capsule gc [--keep-last 10] [--keep-monthly 3] [--dry-run]` | Prune unpinned snapshots beyond retention policy and delete zero-`ref_count` CAS blobs. |

*(Internal hidden verb: `capsule --elevated-worker --pipe <name> --target-user-sid <sid> --vault <path>` used by `AppCapsule.Desktop` for UAC-isolated machine writes and live ETW streaming.)*

#### Avalonia Desktop UI (`AppCapsule.Desktop`)

Fluent theme (`x:CompileBindings="True"`, `CommunityToolkit.Mvvm`), 5 primary sidebar views + optional system tray icon:
1. **Dashboard:** Active workstation profile, last snapshot timestamp, CAS deduplication ratio, live drift badge (*"4 meaningful changes detected"*), and quick actions.
2. **Workstation & Adapters:** Detected apps with channel pills (`Win32` / `MSIX` / `Scoop`), support tiers (`Verified` / `Partial` / `Inventory` / `Rescue-Only`), system adapters, and profile selector.
3. **Snapshots & Semantic Diff:** Timeline of manual/scheduled/rescue/undo snapshots (with pin toggle & GC preview) + structured side-by-side semantic tree & text diff viewer (filtering out ignored noise keys with a toggle to inspect raw).
4. **Restore & Sandbox Wizard:** Target inspection, compatibility warnings, interactive missing-volume folder picker, Restart Manager locking-process alert with one-click *"Close Locking Apps"*, *"Test in Windows Sandbox"* button, UAC prompt handoff for elevated items, and atomic apply + undo button.
5. **Rescue & Learn Tools:** Dedicated **Dead-SSD Rescue** workflow (pick `D:\` drive & discovered user profile → preview recoverable apps/Wi-Fi/fonts/bookmarks → elevate read-only via `SeBackupPrivilege` only if NTFS denies access → export capsule & HTML report) and **Learn App** recorder toggle (Standard vs Elevated ETW live event stream via named-pipe worker → YAML editor preview).
- **Passive Drift & Schedule Monitor:** Configured via `capsule schedule` or tray toggle (`drift-check` toast alerts on `normalized_sha256` drift, or `auto-snapshot` + retention GC).

---

## 9. Phased Delivery Roadmap

### Milestone 1: Core Engine, Safety Layer, CLI & Starter Adapters (`MVP Foundation`)
- Install `.NET 10 SDK` via `winget`, initialize solution (`AppCapsule.slnx`, CPM, `TreatWarningsAsErrors`).
- Implement `AppCapsule.Core` (`IsAotCompatible=true`): YAML manifest loader/schema validator, SQLite + Brotli CAS vault, canonical path tokenizer & volume remapper, DPAPI/secret content scanner, semantic normalizer & diff engine, format-aware `merge`/`replace` primitives (including JSONC span patcher), and transactional restore coordinator (`IRestoreTransaction`).
- Implement `AppCapsule.Windows` (`LiveWindowsSource`, Win32 Registry, MSIX package + `Registry.dat` reader, Restart Manager `RmGetList`, SQLite online backup).
- Author the 12 app adapters + 8 system adapters (`config.winget` DSC v3 + multi-package inventory).
- Build `AppCapsule.Cli` (`scan`, `capture`, `snapshots`, `diff`, `restore --dry-run/--preseed-missing/--skip-elevated`, `undo`, `drift`) + comprehensive `AppCapsule.Core.Tests` & `AppCapsule.Windows.Tests`.

### Milestone 2: Wedge B Offline Dead-SSD Rescue, Encryption & Dual Export
- Implement `OfflineDriveSource` using Eric Zimmerman's managed `Registry` REGF + `.LOG1`/`.LOG2` replay + opt-in elevated `SeBackupPrivilege` read helper, `--original-system-drive` & `{{FOREIGN_VOLUME:<Letter>}}` tokenization, and `adapters/rescue/` (`rescue-wifi-profiles`, `rescue-browser-bookmarks`) + `rescue-report.html` / `.json` generator.
- Implement DPAPI `CurrentUser` at-rest protection for `--include-private-keys` vault blobs, `APPCAP01` streaming encryption (`Argon2id` + `HKDF-SHA256` + chunked 64 KiB `AES-256-GCM`, `--password-stdin` / `--keyfile`), `--format git-dir` export, and `capsule gc`.
- Verify self-contained `PublishSingleFile` `capsule.exe` on a simulated offline Windows user tree.

### Milestone 3: Dual-Mode "Learn App" Recorder, Elevation Worker & Windows Sandbox Verification
- Implement Standard `FileSystemWatcher` + `HKCU\Software` diff recorder, Elevated `TraceEvent` Kernel ETW recorder (`Process | FileIO | FileIOInit | Registry`) with PID-tree filtering, and `--elevated-worker` authenticated named-pipe IPC protocol.
- Implement `WindowsSandboxRunner` (`.wsb` generator, offline semantic + `undo` verification, optional `--install-winget` mode, JSON verdict parser) + `AppCapsule.Sandbox.Tests`.

### Milestone 4: Avalonia Desktop UI, Scheduled Automation & Release Polish
- Build `AppCapsule.Desktop` (all 5 views, semantic diff tree viewer, interactive volume remapper, sandbox & rescue wizards, tray passive drift monitor, `capsule schedule` Windows Task Scheduler integration + retention GC).
- Verify `IsAotCompatible` build on `AppCapsule.Core` and self-contained portable release builds for `capsule.exe` and `AppCapsule.Desktop`; complete portfolio documentation (`README.md`, architecture diagrams, adapter authoring guide).

---

## 10. What's Left to the Builder

The builder has freedom to structure internal implementation details within the defined project boundaries and public interfaces:
- Exact internal class/namespace decomposition inside `AppCapsule.Core` and `AppCapsule.Windows`.
- SQLite lightweight schema migration numbering/runner helper.
- Unit test fixture factories, synthetic REGF/config builders, and mock `ICaptureSource` implementations.
- Avalonia XAML styling details, spacing tokens, icon set choice (e.g. Fluent icons), and view-model navigation plumbing.
- `Spectre.Console` table formatting and progress layout in `AppCapsule.Cli`.

---

## 11. Design Calls Made on Behalf of the User

The following technical choices were decided for this specification and can be overridden anytime before planning:

1. **SHA-256 + Built-in Brotli for CAS Vault:** Uses BCL `SHA256` and `BrotliStream` instead of pulling native C/Rust `blake3`/`zstd` interop packages—keeping `AppCapsule.Core` 100% reflection/native-free and AOT-compatible.
2. **Managed REGF Parser (`Registry`) + Opt-In `SeBackupPrivilege` for Wedge B:** Uses Eric Zimmerman's MIT-licensed `Registry` library (with `.LOG1`/`.LOG2` replay) instead of Win32 `RegLoadAppKeyW` for offline hives so foreign-SID registry DACLs never fail; falls back to opt-in UAC `SeBackupPrivilege` read-only file access only when NTFS denies reading `D:\Users\<OldUser>`.
3. **Self-Contained `PublishSingleFile` CLI + `IsAotCompatible` Core:** Enforces NativeAOT compatibility strictly on `AppCapsule.Core` while shipping `capsule.exe` (`AppCapsule.Cli`) as a self-contained CoreCLR single-file executable so `TraceEvent` ETW works seamlessly inside one portable USB binary without `IL2026`/`IL3050` trimming failures.
4. **Argon2id / HKDF-SHA256 + Chunked 64 KiB AES-256-GCM (`APPCAP01`):** Pure managed KDF (`64 MiB`, `3` iterations, `4` lanes for passwords; `HKDF-SHA256` for `--keyfile`) paired with streaming AEAD frames and `--password-stdin` / `--keyfile` non-interactive input (no `--password` CLI flag).
5. **DPAPI At-Rest Protection for Optional Private Keys:** Raw private keys captured via `--include-private-keys` are encrypted at rest in `vault/blobs/` using Windows DPAPI (`CurrentUser`) and export strictly to encrypted `.capsule` archives.
6. **Format-Aware `merge` Defaults & JSONC Span Patching:** Subset primitives (`json-subset`, `ini-section`, `xml-xpath`, `registry-subtree`, `sqlite-kv`) default to `merge` mode (preserving comments, uncaptured settings, and existing target secrets omitted by `[SCRUBBED_BY_APPCAPSULE]`), while whole-file `file-glob` defaults to `replace`.
7. **Default-Skip Uninstalled Apps + Fast Offline Sandbox Verification:** `capsule restore` skips uninstalled target apps unless `--preseed-missing` is set and never fabricates MSIX package folders; `capsule verify-sandbox` defaults to `< 60 s` offline semantic + `undo` verification (with `--install-winget` opt-in for full MSIX E2E runs).
8. **Fail-Fast CLI Elevation + Desktop Authenticated Named-Pipe Worker:** `capsule.exe` exits with code `5` (`ElevationRequired`) unless run elevated or passed `--skip-elevated` (supporting `--target-user` under Over-The-Shoulder UAC), while `AppCapsule.Desktop` coordinates mixed `HKCU`/`HKLM` transactions and live `--etw` streaming via a DACL/token-authenticated `--elevated-worker` pipe.
9. **Offline System-Drive Override (`--original-system-drive C:`) & `{{FOREIGN_VOLUME:<Letter>}}`:** `OfflineDriveSource` never queries the rescue host's `DriveInfo` for dead-PC drive letters.
10. **Rescue-Only Wi-Fi/Bookmark Adapters & Scheduled GC:** Wi-Fi profiles and browser bookmarks (`adapters/rescue/`) are captured strictly for `rescue-report` / `.capsule` export (`supportLevel: rescue_only`), while `capsule schedule` and `capsule gc` provide background drift/snapshot automation and retention cleanup.
11. **50 MiB Per-Item `file-glob` Guardrail:** Prevents accidental backup of multi-GB media/cache folders unless an adapter explicitly sets `allowLargeAssets: true`.
12. **12 Starter Apps + 8 System Adapters + 2 Rescue Adapters:** Prioritizes high-pain Windows/creator/utility apps without good built-in sync (`OBS Studio`, `Equalizer APO + Peace`, `ShareX`, `Notepad++`, `Everything`, `PuTTY`, `7-Zip`) alongside developer staples (`VS Code`, `Git`, `Windows Terminal`, `PowerToys`, `PowerShell`).
13. **CLI-First Build Order, Avalonia UI in Milestone 4:** Delivers a testable, portable `capsule.exe` engine early (ready for dead-SSD USB rescue and `.wsb` sandbox tests) before layering the desktop GUI on top.
14. **`System.CommandLine` 2.0.0 Stable:** Adopted over pre-release parsers because 2.0.0 shipped alongside .NET 10 with AOT compatibility.

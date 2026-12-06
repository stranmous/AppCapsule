# AppCapsule Architecture

For complete schemas, wire formats, and milestone breakdowns, see [2026-11-30-appcapsule-design.md](superpowers/specs/2026-11-30-appcapsule-design.md).

## 1. Layered Solution Structure (`AppCapsule.slnx`)

```text
AppCapsule.Desktop (`net10.0` cross-platform / `net10.0-windows10.0.19041.0` on Windows, Avalonia 12.2.1 + CommunityToolkit.Mvvm)
        │   Services: IDesktopPlatformBridge (`WindowsDesktopPlatformBridge` + `TrayIcon`), IDesktopVaultService
        │   Views: Dashboard, Workstation, Snapshots & Diff, Restore & Sandbox, Rescue & Learn
        │
AppCapsule.Cli (`net10.0-windows10.0.19041.0`, `capsule.exe`, System.CommandLine 2.0 + Spectre.Console)
        │   13 subcommands + hidden `--elevated-worker` IPC entrypoint (`PublishSingleFile=true`)
        │
        ├──▶ AppCapsule.Windows (`net10.0-windows10.0.19041.0`)
        │      LiveWindowsSource, Win32 Registry, MSIX + Registry.dat, CsWin32 Restart Manager,
        │      SQLite Online WAL Backup, WindowsDpapiBlobProtector, ManagedRegfHiveReader (`Registry`),
        │      BackupPrivilegeOfflineFileSystem (`SeBackupPrivilege`), 8 Custom Hooks,
        │      FSW + Kernel ETW (`TraceEvent`) Learn Recorders, Authenticated Named-Pipe IPC,
        │      WindowsSandboxAvailability / ProcessRunner / VerificationService, WindowsTaskSchedulerService
        │
        └──▶ AppCapsule.Core (`net10.0`, `IsAotCompatible=true`, pure managed, zero P/Invoke)
               Adapters (`[YamlStaticContext]`), CAS Vault + GC, `APPCAP01` Streaming Crypto,
               `GitDirExporter`, Path Tokenizer & Volume Remapper, `SecretScanner`,
               Semantic Normalizer & Diff, 8 Primitives, 5-Phase Transactional Restore,
               `OfflineDriveSource` + `RescueReportGenerator`, `LearnAdapterSynthesizer`,
               `SandboxWsbGenerator` / `SandboxVerifyScriptRenderer` / `SandboxReportSerializer`
```

**Test Projects (`xunit.v3` + `Microsoft.Testing.Platform`):**
- `tests/AppCapsule.Core.Tests` (`net10.0`) — Cross-platform engine, archive crypto, GC, offline rescue, learn core, and sandbox core tests.
- `tests/AppCapsule.Desktop.Tests` (`net10.0` cross-platform / `net10.0-windows10.0.19041.0` on Windows) — Cross-platform MVVM navigation/ViewModel tests + Windows `WindowsDesktopPlatformBridge` integration tests.
- `tests/AppCapsule.Windows.Tests` (`net10.0-windows10.0.19041.0`) — Win32 Registry, DPAPI, REGF offline hive, Restart Manager, Learn FSW/ETW, named-pipe IPC, Windows Sandbox runner, and CLI end-to-end integration tests.

**Key Boundary Rules:**
- `AppCapsule.Core` enforces `<IsAotCompatible>true</IsAotCompatible>` and `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` with zero unannotated runtime reflection (`YamlDotNet` `[YamlStaticContext]` + `System.Text.Json` `JsonSerializerContext`) and zero Win32 P/Invoke. Platform capabilities flow inward via interfaces (`ICaptureSource`, `IRestoreTarget`, `ICustomAdapterHook`, `IVaultBlobProtector`, `IOfflineFileSystem`, `IOfflineRegistryHiveReader`, `ISandboxProcessRunner`).
- `AppCapsule.Desktop` builds as `net10.0` on Linux/macOS and `net10.0-windows10.0.19041.0` (`APPCAPSULE_WINDOWS`) on Windows, wiring `WindowsDesktopPlatformBridge` (`IDesktopPlatformBridge` + `IDesktopVaultOperationsBridge`) and `TrayIcon` drift monitoring cleanly without duplicating views or ViewModels.
- `AppCapsule.Cli` ships as a self-contained CoreCLR `PublishSingleFile=true` executable (`capsule.exe`) for zero-install USB rescue portability while retaining full `TraceEvent` ETW compatibility.

## 2. Content-Addressable Vault, Archive Crypto & Dual Export

Default vault root: `%LOCALAPPDATA%\AppCapsule\vault\` (overridable via `--vault` or `APPCAPSULE_VAULT`):

- **`catalog.db`** (SQLite WAL mode, `PRAGMA foreign_keys = ON`): Tracks `machines`, `profiles`, `profile_adapters`, `snapshots` (`manual`, `scheduled`, `pre_restore_undo`, `rescue`, `pinned`), `snapshot_adapters`, `snapshot_entries` (`raw_sha256` + noise-stripped `normalized_sha256`), `blobs` (`ref_count`, `is_dpapi_protected`), and `volume_aliases`.
- **`blobs/<aa>/<bb>/<sha256>.blob`**: Brotli-compressed deduplicated payloads. Optional raw private keys (`--include-private-keys`) are wrapped at rest via Windows DPAPI `CurrentUser` (`WindowsDpapiBlobProtector : IVaultBlobProtector`) with `is_dpapi_protected = 1`.
- **`VaultGarbageCollector` (`capsule gc`):** Evaluates `--keep-last`, `--keep-monthly`, and `pre_restore_undo` age windows while respecting `pinned = 1` immunity; transactionally unlinks `parent_snapshot_id`, cascades deleted snapshots, recomputes exact `blobs.ref_count`, and deletes zero-ref + unindexed orphan `.blob` files.
- **Portable `.capsule` Archives (`AppCapsule.Core.Vault.Archive`):**
  - Unencrypted: standard ZIP (`capsule.manifest.json`, promoted `winget/config.winget` and `packages/dev-tools.json`, `payload/<adapter>/<item>/...`).
  - Encrypted (`APPCAP01`): 48-byte binary header (`Argon2id` Suite `1`: `65536` KiB / `3` iter / `4` lanes via `Isopoh.Cryptography.Argon2`; or `HKDF-SHA256` keyfile Suite `2`) + streaming 64 KiB `AES-256-GCM` frames with `BaseNonce` XOR per-chunk nonce, 60-byte header+index+length AAD, and explicit `0xFFFFFFFF` EOF sentinel.
- **Deterministic Git Directory Export (`GitDirExporter`, `--format git-dir`):** Emits `README.md`, `.gitignore`, `winget/config.winget`, `packages/dev-tools.json`, and sorted-key/LF-normalized `configs/<adapter_id>/...`, preserving `.git/` and failing closed on DPAPI blobs, raw private keys, unscrubbed secrets, or `rescue_only` adapters.

## 3. Declarative Primitives, Secret Hygiene & 5-Phase Transactional Restore

1. **30 Built-In YAML Adapters (`adapters/`):** 20 apps (`adapters/apps/`), 8 Windows system & dev inventory adapters (`adapters/system/`), and 2 offline rescue-only adapters (`adapters/rescue/`), backed by 8 reusable primitives (`file-glob`, `json-subset` with `JsoncSpanPatcher`, `ini-section`, `xml-xpath`, `registry-subtree` with `includeValues`/`excludeValues`, `sqlite-kv` with online WAL backup, `cli-inventory`, `path-rewrite`) plus `custom-hook` (8 Windows hooks in `WindowsHookRegistry`).
2. **Canonical Path Tokenizer & Volume Remapper:** Rewrites `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%`, `%PROGRAMDATA%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%WINDIR%`, non-system live volumes (`{{VOLUME:<Alias>}}`), and offline dead-drive volumes (`{{FOREIGN_VOLUME:<Letter>}}`) across raw backslash, JSON-escaped, forward-slash, and `file:///` URI formats.
3. **Two-Layer Secret Hygiene:** Declarative adapter exclusions plus `SecretScanner` (DPAPI headers/Base64/hex, Chromium `v10`/`v11`/`v20`, PEM private keys, sensitive key names -> `[SCRUBBED_BY_APPCAPSULE]` + `PostRestoreChecklist`).
4. **5-Phase Transactional Restore (`RestorePlanner` + `RestoreTransactionCoordinator`):**
   1. **Validate:** Verify checksums, compatibility rules, volume mappings, Restart Manager locks (`RmGetList`), and elevation prerequisites (non-elevated runs fail fast with exit code `5` unless `--skip-elevated` filters elevated ops per-item).
   2. **Auto-Undo Snapshot:** Persist a `SnapshotKind.PreRestoreUndo` snapshot of all target files and registry trees about to be modified.
   3. **Stage:** Materialize detokenized/merged outputs into `vault/staging/<txId>/`.
   4. **Apply:** Write `tx/<txId>.json` (`Applying`) and perform atomic file swaps, registry updates, and SQLite KV upserts.
   5. **Commit / Auto-Rollback:** Mark `Committed` and clean staging—or automatically execute `RollbackAsync` (`RolledBack`) on any Phase 4 error.

## 4. Wedge B Offline Rescue, Learn App ETW/IPC & Windows Sandbox

- **Wedge B Offline Dead-SSD Rescue (`OfflineDriveSource` + `RescueReportGenerator`):** Reads `NTUSER.DAT`, `UsrClass.dat`, `SOFTWARE`, `SYSTEM`, and MSIX `User.dat` hives + sidecar `.LOG1`/`.LOG2` logs strictly read-only via `ManagedRegfHiveReader` (Eric Zimmerman's `Registry` + `ProcessTransactionLogs`), escalates read-only via `BackupPrivilegeOfflineFileSystem` (`SeBackupPrivilege` + `FILE_FLAG_BACKUP_SEMANTICS`) only when foreign-SID NTFS ACLs deny access, and emits `rescue-report.html` + `rescue-report.json`.
- **Dual-Mode "Learn App" & Elevated Worker IPC (`AppCapsule.Core.Learn`, `AppCapsule.Windows.Learn`, `AppCapsule.Windows.Ipc`):** Supports non-elevated `StandardLearnRecorder` (`FileSystemWatcher` + `HKCU\Software` diff) and elevated `KernelEtwLearnRecorder` (`TraceEvent` PID-tree filtering), with `ElevatedWorkerServer`/`ElevatedWorkerClient` enforcing a strict pipe DACL (launching user SID + Administrators + SYSTEM) and one-time 256-bit handshake token; `LearnAdapterSynthesizer` filters noise, ranks candidates, auto-excludes secrets, and emits validated YAML.
- **Windows Sandbox & Scheduled Automation (`AppCapsule.Core.Sandbox`, `AppCapsule.Windows.Sandbox`, `AppCapsule.Windows.Scheduling`):** `SandboxWsbGenerator` builds `.wsb` XML (`ro-input` read-only, `rw-output` read-write, offline networking disabled by default or enabled for `--install-winget`), `SandboxVerifyScriptRenderer` renders hardened PowerShell 5.1 `verify.ps1`, `SandboxSecretPolicy` blocks private keys without `--allow-sandbox-secrets`, and `WindowsSandboxVerificationService` + `WindowsSandboxProcessRunner` execute `WindowsSandbox.exe` and parse `sandbox-report.json` via `SandboxReportSerializer`. `WindowsTaskSchedulerService` (`capsule schedule`) manages standard-user `\AppCapsule\DriftCheck` and `\AppCapsule\AutoSnapshot` recurring tasks (`1–168` hours).

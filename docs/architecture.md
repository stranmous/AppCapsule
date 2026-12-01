# AppCapsule Architecture

For complete schemas, wire formats, and milestone breakdowns, see [2026-11-30-appcapsule-design.md](superpowers/specs/2026-11-30-appcapsule-design.md).

## 1. Layered Solution Structure

```text
AppCapsule.Desktop (Avalonia Fluent UI, Milestone 4)
        │
AppCapsule.Cli (`capsule.exe`, System.CommandLine 2.0 + Spectre.Console)
        │
        ├──▶ AppCapsule.Windows (`net10.0-windows10.0.19041.0`)
        │      Win32 Registry, MSIX + Registry.dat, CsWin32 Restart Manager,
        │      SQLite Online WAL Backup, System Hooks, Offline REGF Rescue, ETW, .wsb
        │
        └──▶ AppCapsule.Core (`net10.0`, `IsAotCompatible=true`, pure managed)
               YAML Adapter Loader, CAS Vault, Path Tokenizer, Secret Scanner,
               Semantic Normalizer & Diff, 8 Primitives, Transactional Restore Planner
```

- **`AppCapsule.Core`** has zero P/Invoke calls and zero unannotated reflection. Platform dependencies flow inward through `ICaptureSource`, `IRestoreTarget`, and `ICustomAdapterHook`.
- **`AppCapsule.Cli`** ships as a self-contained `PublishSingleFile=true` executable (`capsule.exe`) for zero-install USB rescue portability while keeping `TraceEvent` ETW support cleanly working in CoreCLR.

## 2. Content-Addressable Vault (`%LOCALAPPDATA%\AppCapsule\vault\`)

- **`catalog.db`** (SQLite WAL mode): Tracks `machines`, `profiles`, `snapshots` (`manual`, `scheduled`, `pre_restore_undo`, `rescue`, `pinned`), `snapshot_adapters`, `snapshot_entries` (storing both `raw_sha256` and noise-stripped `normalized_sha256`), `blobs` (`ref_count`, `is_dpapi_protected`), and `volume_aliases`.
- **`blobs/<aa>/<bb>/<sha256>.blob`**: Brotli-compressed deduplicated payloads.
- **`custom-adapters/`**: User-authored or Learn-App YAML manifests that override built-in manifests by `id`.
- **`tx/` & `staging/`**: Write-ahead restore journals and temporary detokenized staging workspaces.

## 3. Declarative Primitives & Safety Layer

1. **8 Engine Primitives (`restoreMode: merge | replace`):** `file-glob` (`replace` default, `50 MiB` cap unless `allowLargeAssets: true`), `json-subset` (JSONC span-preserving `merge`), `ini-section` (`merge`), `xml-xpath` (`merge`), `registry-subtree` (`merge`), `sqlite-kv` (`merge`), `cli-inventory`, and `path-rewrite`, plus `custom-hook`.
2. **Canonical Path Tokenizer:** Rewrites `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%`, `%PROGRAMDATA%`, `%PROGRAMFILES%`, and non-system volumes (`{{VOLUME:<Alias>}}`) across raw backslash, JSON-escaped `\\`, forward-slash, and `file:///` URI formats.
3. **DPAPI & Secret Hygiene:** Strips/scrubs DPAPI headers, Chromium `v10`/`v11`/`v20` blobs, PEM private keys, and sensitive keys to `[SCRUBBED_BY_APPCAPSULE]` while populating `PostRestoreChecklist`.
4. **5-Phase Transactional Restore:**
   1. Validate checksums, volume mappings, Restart Manager locks (`RmGetList`), compatibility, and elevation requirements.
   2. Capture automatic `pre_restore_undo` snapshot.
   3. Stage detokenized/merged payloads in `vault/staging/<txId>/`.
   4. Apply atomic file swaps, registry updates, and SQLite KV upserts (`TxStatus.Applying`).
   5. Commit (`TxStatus.Committed`) and clean staging—or automatically call `RollbackAsync` (`TxStatus.RolledBack`) on any Phase 4 error.

## 4. Planned Milestone 2–4 Extensions

- **Milestone 2:** Wedge B offline dead-SSD rescue (`OfflineDriveSource` via Eric Zimmerman's managed `Registry` REGF + `.LOG1`/`.LOG2` replay and opt-in `SeBackupPrivilege`), `APPCAP01` streaming encryption (`Argon2id` / `HKDF-SHA256` + 64 KiB `AES-256-GCM`), `--format git-dir` export, and `capsule gc`.
- **Milestone 3:** Dual-mode "Learn App" recorder (`FileSystemWatcher` + elevated Kernel ETW via `TraceEvent`), authenticated `--elevated-worker` named-pipe IPC, and Windows Sandbox `.wsb` verification.
- **Milestone 4:** Avalonia Desktop UI (5 views), passive drift monitor, and `capsule schedule` Task Scheduler integration.

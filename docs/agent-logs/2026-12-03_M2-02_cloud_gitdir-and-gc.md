# `M2-02`: `--format git-dir` Deterministic Exporter & `capsule gc` Cleanup Engine

## Who & When

- **Task ID:** `M2-02`
- **Agent:** `cloud`
- **Branch:** `cloud/M2-02-gitdir-and-gc`
- **Commit Hash(es):** `d0b57f3` *(plus audit-log & `TASK_BOARD.md` commit on this branch)*
- **Date/Time (UTC):** `2026-12-03T12:40:31Z`

## Where

- **Added:**
  - `src/AppCapsule.Core/Engine/GitDirExporter.cs`
  - `src/AppCapsule.Core/Vault/VaultGarbageCollector.cs`
  - `tests/AppCapsule.Core.Tests/Vault/GcAndExportTests.cs`
  - `docs/agent-logs/2026-12-03_M2-02_cloud_gitdir-and-gc.md`
- **Modified:**
  - `TASK_BOARD.md` *(updated `M2-02` owner to `cloud` and status to `In Review (PR)`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- Implemented `GitDirExporter` (`src/AppCapsule.Core/Engine/GitDirExporter.cs`) for deterministic `--format git-dir` exports (Spec §6 & §8.3):
  - Generates `README.md` (snapshot metadata, included adapters table, excluded `rescue_only` adapters, volume alias + referenced `{{VOLUME:...}}`/`{{FOREIGN_VOLUME:...}}` hints, and deduplicated Post-Restore Re-Auth Checklist), `.gitignore` (`*.tmp`, `*.secret`, `*.key`, `*.pem`, `*.pfx`, `*.p12`, `*.local`, `*.user`, `.env`), promoted `winget/config.winget`, promoted `packages/dev-tools.json`, and `configs/<adapter_id>/<item_id>/<encoded_path>`.
  - Formats all exported JSON/JSONC payloads deterministically with sorted keys and `\n` (LF) line endings via `JsonDocument` + `Utf8JsonWriter` (100% reflection-free / AOT-safe), normalizes UTF-8 text files to LF, and preserves existing `.git/` directories when refreshing an existing repo (`CleanManagedPaths = true`).
  - Enforces **fail-closed secret & rescue gating** in Phase 1 (in-memory, before touching disk):
    - Excludes `rescue_only` / `rescue-*` adapters (`adapters/rescue/**`) from plain `git-dir` exports and lists them in `SkippedRescueAdapterIds` + `README.md`.
    - Throws `GitDirExportSecurityException` if any exported entry references a blob with `BlobRecord.IsDpapiProtected == true`, contains a raw PEM private key, or triggers `SecretScanner.ScanBytes(...)` (`WasModified == true`, indicating unscrubbed secrets, DPAPI blobs, or Chromium `v10`/`v11`/`v20` tokens). Already-scrubbed `[SCRUBBED_BY_APPCAPSULE]` entries pass cleanly.
- Implemented `VaultGarbageCollector` (`src/AppCapsule.Core/Vault/VaultGarbageCollector.cs`) for `capsule gc` (Spec §6):
  - Evaluates retention rules (`KeepLast`, `KeepMonthly` across distinct `YYYY-MM` UTC calendar months, and `UndoRetentionWindow` for `pre_restore_undo` snapshots) while guaranteeing **pinned snapshots (`pinned = 1`) are always immune**.
  - Supports `DryRun = true` to preview exact `PrunedSnapshotIds`, `RetainedSnapshotIds`, `OrphanedBlobSha256s`, `SweptUnindexedBlobFiles`, and `ReclaimedCompressedBytes` without mutating SQLite or disk.
  - Executes cleanup transactionally on `catalog.db`: clears `parent_snapshot_id` references pointing to pruned snapshots (preserving FK integrity), deletes pruned `snapshots` rows (`ON DELETE CASCADE` cleans `snapshot_adapters` & `snapshot_entries`), recomputes exact `blobs.ref_count` from remaining `snapshot_entries`, removes `ref_count <= 0` rows, commits SQLite, and only then deletes orphaned `.blob` files on disk (plus optional unindexed orphan `.blob` sweep).
- Zero new NuGet packages added; zero modifications to existing M1 files outside `M2-02` scope.

## Why (Decisions & Trade-offs)

- **Self-contained GC SQLite access in `VaultGarbageCollector`:** Avoided modifying `VaultRepository.cs` so `M2-02` stays strictly inside its `TASK_BOARD.md` file scope with zero conflict risk against parallel branches.
- **Recomputing `blobs.ref_count` from `snapshot_entries` inside the GC transaction:** Strictly safer than incremental subtraction because it guarantees exact ref-count consistency even if an interrupted prior run left drift.
- **Nulling `parent_snapshot_id` before deleting pruned snapshots:** Required because `snapshots.parent_snapshot_id REFERENCES snapshots(snapshot_id)` has no `ON DELETE SET NULL` clause in `CatalogMigrations.cs`.
- **Two-phase `GitDirExporter` (validate all in memory before writing disk):** Ensures a fail-closed security rejection never leaves partial files in `outputDirectory`.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| M2-02 GC & Export Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj -- --filter-class AppCapsule.Core.Tests.Vault.GcAndExportTests` | **Passed** (`3 / 3`, `0` failed, `0` skipped) |
| Full Core Suite (Linux) | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | `101 / 112` passed (`11` pre-existing Linux path-separator failures in `RestoreTransactionTests`; `0` failures in all other suites) |
| Full Solution Cross-Compile | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | **Passed** (`0 Warning(s), 0 Error(s)` across all 5 projects) |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | **Deferred (Cloud Linux)** — verify locally on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity`):**
  - Run `dotnet test AppCapsule.slnx` on Windows (`Core.Tests` + `Windows.Tests`) before merging PR to `main`.
  - Wire CLI verbs/flags (`capsule export --format git-dir` and `capsule gc --keep-last <N> --keep-monthly <M> [--dry-run]`) in `M2-04`.
  - Resolve minor `TASK_BOARD.md` table merge when merging PR #1 (`M2-01`) and PR #2 (`M2-02`) sequentially into `main`.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified deterministic JSON key ordering (including nested objects), LF normalization across CRLF inputs, `.git/` preservation on re-export, and `rescue_only` adapter exclusion.
  - Verified fail-closed behavior (zero files written to disk) for DPAPI-protected blobs, raw PEM private keys, and unscrubbed JSON secrets.
  - Verified GC dry-run parity with live execution, pinned snapshot immunity, `KeepLast` + `KeepMonthly` union, `pre_restore_undo` retention window, `parent_snapshot_id` unlinking when a parent is pruned, shared blob `ref_count` reconciliation, and unindexed `.blob` file sweeping.
- **Follow-up Items:**
  - `M2-04` (`antigravity/M2-04-dpapi-sebackup-cli`) to wire `GitDirExporter` and `VaultGarbageCollector` into `AppCapsule.Cli`.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-05T23:11:30Z`
- **Verification on Target Host:** `dotnet build AppCapsule.slnx --no-restore` (`0 Warning(s), 0 Error(s)`), `dotnet test AppCapsule.slnx` (`167 / 167` passed, `0` failed, `0` skipped), `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` (`0 Warning(s), 0 Error(s)`).
- **Sign-off Notes:** `Reconciled TASK_BOARD.md conflict cleanly; audited GitDirExporter and VaultGarbageCollector (verified sorted JSON/LF, JSONC comment stripping noted for deterministic git-dir, fail-closed gating, and pinned/FK-safe GC); approved and merged to main.`

# `BASELINE`: Milestone 1 MVP & Live-Evaluation Remediation Baseline

## Who & When

- **Task ID:** `BASELINE` (Milestone 1 MVP + Live Evaluation v2 Fixes)
- **Agent:** `antigravity`
- **Branch:** `main` *(pre-collaboration bootstrap baseline)*
- **Commit Hash(es):** `59adb11` (HEAD before collaboration setup)
- **Date/Time (UTC):** `2026-12-03T10:05:00Z`

## Where

- **Core Engine & Primitives (`src/AppCapsule.Core/`):** YAML manifest loader/validator (`AdapterLoader`, `AdapterValidator`, `[YamlStaticContext]`), SQLite + Brotli CAS vault (`VaultRepository`, `BlobStore`), path tokenizer & volume remapper (`KnownFolderToken.Windows` `{{WINDIR}}`, 4-format detokenization), `SecretScanner` + `[SCRUBBED_BY_APPCAPSULE]`, `SemanticNormalizer` & `SemanticDiffEngine` (with `includeValues` support), all 8 primitives including `JsoncSpanPatcher`, `CaptureOrchestrator`, `RestorePlanner` (per-op HKCU/HKLM split under `--skip-elevated`), and `RestoreTransactionCoordinator` (`pre_restore_undo` + automatic rollback).
- **Windows Platform & Hooks (`src/AppCapsule.Windows/`):** `LiveWindowsSource`, Win32 Registry, MSIX `Registry.dat`, Restart Manager (`RmGetList`), SQLite online backup, plus 6 built-in hooks (`vscode-extensions`, `windows-fonts` SHA-256 unchanged skip, `windows-env-path`, `windows-scheduled-tasks`, `ssh-fingerprint`, `dev-packages-inventory` live target diff + 20s timeout fallback).
- **CLI & Starters (`src/AppCapsule.Cli/`, `adapters/`):** `capsule.exe` (`scan`, `capture`, `snapshots`, `diff`, `restore`, `undo`, `drift`), 12 starter app manifests + 8 system adapters.

## What & How (Implementation Notes)

- Completed Milestone 1 MVP end-to-end on `.NET 10.0 LTS` (C# 14) with `TreatWarningsAsErrors=true` and `IsAotCompatible=true` enforced on `AppCapsule.Core`.
- Resolved all 5 real-world issues discovered in v1 live testing on `STRANMOUS`:
  1. `WindowsFontsHook` hashes existing target fonts with SHA-256 to eliminate `PID 4 System.exe` Restart Manager locks on unchanged fonts.
  2. `DevPackagesInventoryHook` probes only non-empty captured ecosystems on target and emits commands only for missing packages.
  3. `adapters/apps/vscode.yaml` captures 9 portable `state.vscdb` UI/trust keys instead of self-excluding workbench prefixes.
  4. `system-explorer-tweaks.yaml` + `RestorePlanner` + `CaptureOrchestrator` separate `HKCU` and `HKLM` operations so `--skip-elevated` restores `HKCU` tweaks cleanly.
  5. Added `includeValues` allow-listing for `RegistrySubtree` (`LongPathsEnabled`, `AllowDevelopmentWithoutDevLicense`, `AllowAllTrustedApps`) and `KnownFolderToken.Windows` (`{{WINDIR}}`) tokenization.

## Why (Decisions & Trade-offs)

- Kept `AppCapsule.Core` strictly `net10.0` + AOT-compatible (`BrotliStream`, `System.Text.Json` source gen, `YamlDotNet` static context, `Microsoft.Data.Sqlite`) so headless Linux cloud agents can build and test core logic (`M2-01`, `M2-02`, `M2-03`) natively without Windows SDK packs.
- Kept `AppCapsule.Cli` as a self-contained single-file CoreCLR binary for Milestone 1 to preserve full WinRT/COM/ETW compatibility in Milestones 3–4.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s)`, `0 Error(s)`) |
| Full Solution Build | `dotnet build AppCapsule.slnx --no-restore` | **Passed** (`0 Warning(s)`, `0 Error(s)`) |
| Full Automated Suite | `dotnet test AppCapsule.slnx` | **Passed** (`152 / 152`: `Core.Tests` + `Windows.Tests`, `0` failed, `0` skipped) |
| Live Laptop Track A & B | Isolated temp vaults + `HKCU\Software\AppCapsule_LiveEval_*` on `STRANMOUS` | **Passed** (`0` `PID 4` locks, `0` leaked secrets across 105 blobs, `105/105` CAS dedup, `B1`–`B5` adversarial gauntlet green) |

- **Environment Limits:** Linux cloud sandboxes cannot execute `AppCapsule.Windows.Tests`, Win32 Registry, DPAPI, Restart Manager, or MSIX `Registry.dat` checks; those remain `Local` Windows host gates.

## Audit & Assessment

- **Known Non-Blocking Milestone 1 Polish Items (Queued as `M1P-01`):**
  1. `system-dev-packages.yaml` static `postRestoreNotes` still prints `"Apply exported winget packages..."` even when `0` missing packages exist.
  2. `Post-Restore Checklist:` header prints twice on committed `restore --yes` (preview + summary), and Restart Manager lock table prints to both STDOUT and STDERR on abort.
  3. `system-startup-tasks` captures third-party vendor updaters (`BraveSoftwareUpdateTaskUser*`, `GoogleUpdaterTaskUser*`, `Ubisoft Connect Background Update`).
  4. `powershell` adapter displays `-` for Version in `scan`/`capture` tables.
  5. Single-file `capsule.exe` size is `104,186,816 B` (`~99.4 MiB`); live `winget list` adds ~5s latency when probing packages.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity` (Baseline Verified)
- **Review Date (UTC):** `2026-12-03T10:05:00Z`
- **Verification on Target Host:** `Passed on STRANMOUS (win-x64)`
- **Sign-off Notes:** Baseline clean and ready for GitHub push and parallel Cloud/Local Milestone 2 execution.

# `M3-01A`: Platform-Agnostic "Learn App" Core Engine (`src/AppCapsule.Core/Learn/**`)

## Who & When

- **Task ID:** `M3-01A` *(cloud-safe Core slice pre-built for `M3-01`)*
- **Agent:** `cloud`
- **Branch:** `cloud/M3-01A-learn-core`
- **Commit Hash(es):** *(recorded in PR #5 commit history)*
- **Date/Time (UTC):** `2026-12-03T16:50:00Z`

## Where

- **Added:**
  - `src/AppCapsule.Core/Learn/LearnModels.cs`
  - `src/AppCapsule.Core/Learn/LearnNoiseFilter.cs`
  - `src/AppCapsule.Core/Learn/LearnAdapterSynthesizer.cs`
  - `tests/AppCapsule.Core.Tests/Learn/LearnCoreTests.cs`
  - `docs/agent-logs/2026-12-03_M3-01A_cloud_learn-core.md`
- **Modified:**
  - *(none — left `TASK_BOARD.md` untouched so `M3-01` remains queued for `antigravity` Windows ETW/FSW/IPC wiring without merge conflicts)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- Implemented the platform-agnostic Core slice of Spec §8.6 ("Dual-Mode Learn App Adapter Recorder"):
  - **`LearnModels.cs`:** Defines `LearnRecordingMode` (`StandardFileSystemWatcher`, `ElevatedKernelEtw`), `LearnEventKind`, `LearnRecordedEvent`, `LearnSessionRequest`, `LearnRankedCandidate`, and `LearnDraftResult`.
  - **`LearnNoiseFilter.cs`:** Filters OS/cache/browser noise paths (`Temp`, `Cache`, `Code Cache`, `GPUCache`, `DawnCache`, `Crashpad`, `Logs`, `Microsoft\Windows\Explorer`, Chrome/Edge/Brave/Firefox caches, `*.tmp`/`*.log`/`*.wal`/`*.shm`, `NTUSER.DAT*`, and volatile `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer`/`CloudStore`/`MuiCache` keys).
  - **`LearnAdapterSynthesizer.cs`:**
    - Groups and ranks touched file directories and registry subkeys by proximity to `AppName`, executable stem, `CompanyName`, touch frequency, AppData location, and config file extensions.
    - Runs `SecretScanner.ScanBytes` over recorded files (via injected `FileContentProvider`) to auto-populate `exclude` globs for standalone private keys/binary DPAPI payloads and `excludeKeys` (stripping `$.` JSONPath prefixes to match `JsonSubsetPrimitive`) plus `postRestoreNotes` for structured secrets.
    - Emits a schema-validated `AdapterManifest` (`AdapterValidator.Validate`) and deterministic, 100% reflection-free YAML (`RenderManifestYaml`) verified via full `AdapterLoader.LoadFromYaml` round-trip tests.

## Why (Decisions & Trade-offs)

- **Clean Core vs. Windows split:** Pre-building `src/AppCapsule.Core/Learn/**` in headless Linux unblocks `M3-01` so `antigravity` only has to implement the Windows capture backends (`FileSystemWatcher` + `HKCU\Software` diff, `TraceEvent` Kernel ETW, `--elevated-worker` named-pipe IPC) and feed `LearnRecordedEvent` records into `LearnAdapterSynthesizer.Synthesize(...)`.
- **Deterministic reflection-free YAML emitter:** Keeps `AppCapsule.Core` 100% AOT-clean (`0` warnings) without requiring runtime serializer reflection.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| M3-01A Learn Core Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj -- --filter-class AppCapsule.Core.Tests.Learn.LearnCoreTests` | **Passed** (`2 / 2`, `0` failed, `0` skipped) |
| Full Solution Cross-Compile | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | **Passed** (`0 Warning(s), 0 Error(s)` across all 5 projects) |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | **Deferred (Cloud Linux)** — verify on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity`):**
  - Run `dotnet test AppCapsule.slnx` on Windows before merging PR #5 to `main`.
  - In `M3-01` (`AppCapsule.Windows` + `AppCapsule.Cli`), implement `FileSystemWatcher` + `HKCU\Software` diff, Kernel ETW `TraceEventSession` (`--etw`), `--elevated-worker` named-pipe IPC, and `capsule learn --app <exePath|AppName>` feeding `LearnAdapterSynthesizer`.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified noise filtering against cache/temp/browser/Explorer registry churn.
  - Verified proximity ranking prioritizes app/company matches over unrelated background writes.
  - Verified `SecretScanner` auto-exclusions (`**/device.key` in `exclude`, `api_key` in `excludeKeys`, and `postRestoreNotes` populated).
  - Verified generated YAML round-trips cleanly through `AdapterLoader.LoadFromYaml` and passes `AdapterValidator.Validate` with `0` errors.
- **Follow-up Items:**
  - `antigravity` to wire Windows capture backends in `M3-01`.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-05T23:17:30Z`
- **Verification on Target Host:** `dotnet build AppCapsule.slnx --no-restore` (`0 Warning(s), 0 Error(s)`), `dotnet test AppCapsule.slnx` (`177 / 177` passed, `0` failed, `0` skipped), `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` (`0 Warning(s), 0 Error(s)`).
- **Sign-off Notes:** `Audited LearnModels, LearnNoiseFilter, and LearnAdapterSynthesizer (clean reflection-free YAML synthesis, SecretScanner exclusions, AdapterValidator round-trip); approved and merged to main.`

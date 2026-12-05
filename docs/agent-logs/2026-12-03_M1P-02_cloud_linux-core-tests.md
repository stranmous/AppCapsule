# `M1P-02`: Linux Path-Separator Compatibility Fix for `AppCapsule.Core.Tests`

## Who & When

- **Task ID:** `M1P-02` *(optional cloud-safe Linux CI polish)*
- **Agent:** `cloud`
- **Branch:** `cloud/M1P-02-linux-core-tests`
- **Commit Hash(es):** *(recorded in PR #4 commit history)*
- **Date/Time (UTC):** `2026-12-03T16:33:00Z`

## Where

- **Added:**
  - `docs/agent-logs/2026-12-03_M1P-02_cloud_linux-core-tests.md`
- **Modified:**
  - `src/AppCapsule.Core/Primitives/IAdapterPrimitive.cs` *(recognized single leading `/` or `\` in `IsRootedOrEnvPath` so POSIX-rooted temp paths are not double-prefixed with `channelRoot` on Linux)*
  - `tests/AppCapsule.Core.Tests/Engine/RestoreTransactionTests.cs` *(added `ToHostPath` conversion in `DiskBackedTestSource` and `MockRestoreTarget` so `System.IO` and SQLite calls use native path separators on Linux while keeping Windows behavior identical)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- Diagnosed all 11 baseline `RestoreTransactionTests` failures on headless Linux (`net10.0`):
  1. `DiskBackedTestSource` and `MockRestoreTarget` passed backslash-normalized paths (`\tmp\...`) directly to `System.IO.File`, `Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!)`, and `SqliteConnection`. On Linux, `Path.GetDirectoryName` returns `""` for backslash-only strings, causing `Directory.CreateDirectory("")` to throw `ArgumentException`.
  2. `PrimitiveSupport.IsRootedOrEnvPath` only recognized `X:`, `\\`, `//`, `%`, and `{{`, so POSIX-rooted paths (`/tmp/...` normalized to `\tmp\...`) were treated as relative and double-prefixed with `channelRoot`.
- Fixed both cleanly without changing Windows semantics (`ToHostPath` is a no-op on Windows).

## Why (Decisions & Trade-offs)

- Enables `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` to pass **100% (`109 / 109`)** on headless Linux cloud agents and Linux GitHub Actions runners without weakening any Windows path assertions.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Full Core Test Suite (Linux) | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | **Passed** (`109 / 109`, `0` failed, `0` skipped) |
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Solution Cross-Compile | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | **Passed** (`0 Warning(s), 0 Error(s)` across all 5 projects) |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | **Deferred (Cloud Linux)** — verify on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity`):**
  - Run `dotnet test AppCapsule.slnx` on Windows before merging to confirm zero regression on Windows paths (`Core.Tests` + `Windows.Tests`).

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Checked that `IsRootedOrEnvPath` returning `true` for leading `\` or `/` does not break any relative YAML item path (all relative paths in `adapters/**` begin with a folder/filename, never `/` or `\`).
  - All 109 Core tests pass cleanly on Linux.
- **Follow-up Items:**
  - *(none)*

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-05T23:08:00Z`
- **Verification on Target Host:** `dotnet restore AppCapsule.slnx`, `dotnet build AppCapsule.slnx --no-restore` (`0 Warning(s), 0 Error(s)`), `dotnet test AppCapsule.slnx` (`152 / 152` passed: `109` Core + `43` Windows, `0` failed, `0` skipped), `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` (`0 Warning(s), 0 Error(s)`).
- **Sign-off Notes:** `Verified zero leading '/' or '\\' paths across adapters/**/*.yaml via Select-String; approved and merged to main.`

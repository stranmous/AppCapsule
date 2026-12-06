# `M3-02A`: Windows Sandbox (`.wsb`) Core Planner, `verify.ps1` Renderer & `sandbox-report.json` Serializer/Validator

## Who & When

- **Task ID:** `M3-02A`
- **Agent:** `cloud`
- **Branch:** `cloud/M3-02A-sandbox-core`
- **Commit Hash(es):** `0bd5a8b` *(plus audit-log commit on this branch)*
- **Date/Time (UTC):** `2026-12-06T11:05:33Z`

## Where

- **Added:**
  - `src/AppCapsule.Core/Sandbox/SandboxModels.cs`
  - `src/AppCapsule.Core/Sandbox/SandboxWsbGenerator.cs`
  - `src/AppCapsule.Core/Sandbox/SandboxVerifyScriptRenderer.cs`
  - `src/AppCapsule.Core/Sandbox/SandboxReportSerializer.cs`
  - `src/AppCapsule.Core/Sandbox/SandboxSecretPolicy.cs`
  - `tests/AppCapsule.Core.Tests/Sandbox/SandboxCoreTests.cs`
  - `docs/agent-logs/2026-12-06_M3-02A_cloud_sandbox-core.md`
- **Modified:**
  - *(none — strictly inside `M3-02A` file scope; `TASK_BOARD.md`, `.csproj`, `Directory.Packages.props`, `AppCapsule.Windows`, and `AppCapsule.Cli` left untouched for `antigravity`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **`SandboxModels.cs`:** Implemented `SandboxRunOptions` (`EffectiveTimeoutSeconds` defaulting to `180 s` offline / `600 s` with `InstallWinget == true`), `SandboxWorkspaceLayout` (with `CreateUnder(rootDir)` and standard `WDAGUtilityAccount\Desktop\{ro-input,rw-output}` constants), `SandboxVerificationFailure`, `SandboxReport`, `SandboxProcessResult`, and `ISandboxProcessRunner` seam for `M3-02B`.
- **`SandboxWsbGenerator.cs`:** Generates Windows Sandbox `.wsb` XML via `System.Xml.Linq.XDocument` (100% AOT-safe, proper XML escaping of `&`, `<`, `>`, quotes) mapping `ro-input` (`ReadOnly=true`) and `rw-output` (`ReadOnly=false`), toggling `<Networking>` (`Disable` offline / `Enable` when `InstallWinget == true`), locking down `AudioInput`/`VideoInput`/`ProtectedClient`, and emitting the exact `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Users\WDAGUtilityAccount\Desktop\ro-input\verify.ps1"` logon command.
- **`SandboxVerifyScriptRenderer.cs`:** Emits **Windows PowerShell 5.1** compatible `verify.ps1` (zero PS7-only `&&` or `??` operators):
  - Enforces strict single-quoted literal escaping (`QuotePowerShellSingleLiteral`, doubling `'` -> `''`) and rejects control/newline characters, unsafe volume mapping keys, and path traversal in staged filenames.
  - Supports offline mode (`--preseed-missing --yes`, `--map-volume K=V`, optional `--keyfile`) and `--install-winget` mode (`winget configure`).
  - Performs semantic assertions (JSON/JSONC comment+trailing-comma parsing, XML parsing, INI syntax checks, unresolved `{{...}}` token scan, and PEM/DPAPI secret-leak scan), executes `capsule.exe undo --yes`, and always emits `rw-output\sandbox-report.json` + `rw-output\verify.log` inside a `finally` block.
- **`SandboxReportSerializer.cs`:** Source-generated `SandboxJsonContext` (`[JsonSerializable(typeof(SandboxReport))]`, `[JsonSerializable(typeof(SandboxVerificationFailure))]`, camelCase naming matching Spec §8.8: `passed`, `adaptersVerified`, `adaptersSkippedMsix`, `failures`, `undoVerified`, `durationMs`, `exitCode`, `logExcerpt`) with strict validation on deserialize (rejecting empty, non-object, missing `passed`, malformed JSON, or negative `durationMs`).
- **`SandboxSecretPolicy.cs`:** Fails closed (`SandboxSecretPolicyException`) when mounting capsules containing private keys unless `AllowSandboxSecrets == true` (and never permits unencrypted private-key capsules), plus `EphemeralSandboxKeyfile` disposable scope that overwrites ephemeral keyfiles with zeros before deletion.

## Why (Decisions & Trade-offs)

- **Pure `System.Xml.Linq` + `System.Text.Json` source generation:** Preserves `IsAotCompatible=true` with `0` warnings and zero new NuGet packages.
- **PowerShell 5.1 single-quoted splatting (`& $capsuleExe @restoreArgs`):** Avoids `Invoke-Expression` and prevents `$()`/backtick subexpression evaluation when volume paths contain apostrophes or special characters.
- **`finally`-wrapped report emission in `verify.ps1`:** Guarantees `rw-output\sandbox-report.json` and `rw-output\verify.log` are written even on early fatal errors so the host `WindowsSandboxRunner` (`M3-02B`) does not stall until timeout.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Core Test Suite (Linux) | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | **Passed** (`139 / 139`, `0` failed, `0` skipped — includes `5 / 5` new `SandboxCoreTests`) |
| Full Solution Cross-Compile | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | **Passed** (`0 Warning(s), 0 Error(s)` across all 5 projects) |
| Full Windows Suite & Live Sandbox | `dotnet test AppCapsule.slnx` + `WindowsSandbox.exe` E2E | **Deferred (Cloud Linux)** — verify locally on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity` / `M3-02B`):**
  - Run `dotnet test AppCapsule.slnx` on Windows before merging and update `TASK_BOARD.md`.
  - In `M3-02B`: implement `WindowsSandboxRunner : ISandboxProcessRunner` (`WindowsSandbox.exe` availability check, temp workspace staging + ephemeral keyfile cleanup, polling `sandbox-report.json` with timeout) and wire `capsule verify-sandbox` CLI + `AppCapsule.Sandbox.Tests`.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified `.wsb` XML escaping with special characters (`&`, `<`, `>`) and networking toggle (`Disable` vs `Enable`).
  - Verified PS 5.1 compatibility (zero `&&`/`??`), single-quote escaping (`'` -> `''`), and injection rejection (newlines, semicolons in keys, `..` in filenames).
  - Verified `SandboxReport` camelCase JSON round-trip and malformed/incomplete payload rejection.
  - Verified `SandboxSecretPolicy` fail-closed matrix and `EphemeralSandboxKeyfile` zeroing + deletion on dispose.
  - **Note for `M3-02B` live PS 5.1 verification:** Test `verify.ps1` inside real `WindowsSandbox.exe` (Windows PowerShell 5.1) to confirm `Get-ChildItem` scan scope under `$env:APPDATA`/`$env:LOCALAPPDATA` does not trigger false positives on unrelated built-in Windows Sandbox OS files (consider restricting semantic scan to paths listed in `ro-input\capsule.manifest.json` if OS files under `LocalAppData` contain non-standard `.ini`/`.xml`).
- **Follow-up Items:**
  - `M3-02B` (`antigravity`) to wire `WindowsSandboxRunner` and `VerifySandboxCommand`.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T11:27:00Z`
- **Verification on Target Host:** `Windows 10/11 x64 (.NET 10.0.404): dotnet build AppCapsule.slnx (0W/0E), dotnet test AppCapsule.slnx (203/203 passed), Core Release AOT analyzer (0W/0E).`
- **Sign-off Notes:** `Audited and merged after applying 4 PS 5.1 fixes in SandboxVerifyScriptRenderer.cs (Invoke-NativeCommand stderr handling under ErrorActionPreference=Stop, undo flag parity without --yes, $sandboxVault / pre-restore timestamp exclusion in semantic scan, and explicit .ToArray() JSON serialization for arrays).`

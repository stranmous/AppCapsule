# `M3-02B`: `WindowsSandboxRunner`, Staging Service & `capsule verify-sandbox` CLI

## Who & When

- **Task ID:** `M3-02B`
- **Agent:** `antigravity`
- **Branch:** `antigravity/M3-02B-wsb-runner`
- **Commit Hash(es):** `pending-commit` *(recorded in branch commit history)*
- **Date/Time (UTC):** `2026-12-06T11:35:00Z`

## Where

- **Added:**
  - `src/AppCapsule.Windows/Sandbox/WindowsSandboxAvailability.cs`
  - `src/AppCapsule.Windows/Sandbox/WindowsSandboxProcessRunner.cs`
  - `src/AppCapsule.Windows/Sandbox/WindowsSandboxVerificationService.cs`
  - `src/AppCapsule.Cli/Commands/VerifySandboxCommand.cs`
  - `tests/AppCapsule.Windows.Tests/Sandbox/WindowsSandboxRunnerTests.cs`
  - `tests/AppCapsule.Windows.Tests/Cli/CliM3SandboxCommandTests.cs`
  - `docs/agent-logs/2026-12-06_M3-02B_antigravity_wsb-runner.md`
- **Modified:**
  - `src/AppCapsule.Cli/Commands/RestoreCommand.cs` *(shared `internal static ParseVolumeOverrides` helper)*
  - `src/AppCapsule.Cli/CompositionRoot.cs` *(wired `WindowsSandboxVerificationService` + optional runner/exe seams + `SandboxSecretPolicyException` -> exit `2`)*
  - `src/AppCapsule.Cli/Program.cs` *(registered `verify-sandbox` command)*
  - `src/AppCapsule.Cli/Rendering/ConsoleRenderers.cs` *(added `RenderSandboxReport`)*
  - `TASK_BOARD.md` *(marked `M3-02B` `Done`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **`WindowsSandboxAvailability` & `WindowsSandboxProcessRunner`:**
  - Inspects `WindowsSandbox.exe` presence (`%SystemRoot%\System32\WindowsSandbox.exe`) and Windows edition (`EditionID` under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`), emitting clear Home vs Pro-disabled guidance (`Enable-WindowsOptionalFeature -FeatureName "Containers-DisposableClientVM" -All -Online`).
  - Launches `WindowsSandbox.exe "<layout.WsbFilePath>"`, polls `rw-output\sandbox-report.json` up to the configured timeout, terminates the sandbox process cleanly on exit/timeout, and handles missing/timed-out reports safely.
- **`WindowsSandboxVerificationService`:**
  - Accepts either a vault snapshot ID (automatically scrubbing DPAPI private-key entries unless `--allow-sandbox-secrets` is explicitly passed) or an existing `.capsule` file (unencrypted or `APPCAP01` encrypted, re-wrapping password-encrypted archives in an isolated temporary subvault with a one-time `EphemeralSandboxKeyfile` when needed).
  - Extracts `capsule.manifest.json` (and `winget/config.winget` when `--install-winget` is enabled) from the staged ZIP into `ro-input\`, stages `capsule.exe`, `adapters\`, `verify.ps1`, and `verify.wsb`, enforces `SandboxSecretPolicy`, and guarantees ephemeral keyfile zeroing + full temp workspace deletion in `finally`.
- **CLI Wiring (`verify-sandbox`):**
  - Wired `capsule verify-sandbox <target> [--install-winget] [--timeout] [--map-volume K=V] [--password-stdin | --keyfile <p>] [--allow-sandbox-secrets]` using shared `CredentialPromptHelper` and `RestoreCommand.ParseVolumeOverrides`.
- **Zero overlap with parallel `M4-01A`:** Zero edits in `Directory.Packages.props`, `AppCapsule.slnx`, `src/AppCapsule.Core/**`, `tests/AppCapsule.Core.Tests/**`, or `src/AppCapsule.Desktop/**`.

## Why (Decisions & Trade-offs)

- **Extract `capsule.manifest.json` directly from the staged ZIP instead of accessing `internal` `CapsuleArchiveJsonContext`:** Keeps `AppCapsule.Core` untouched while `M4-01A` runs on Cloud Gemini and preserves exact manifest fidelity.
- **Automated PowerShell 5.1 AST parsing in `WindowsSandboxRunnerTests`:** Validates rendered `verify.ps1` syntax against real `powershell.exe` `System.Management.Automation.Language.Parser` without launching an interactive Windows Sandbox VM in CI.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Full Solution Build | `dotnet build AppCapsule.slnx --no-restore` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Windows + Core Suite | `dotnet test AppCapsule.slnx --no-build` | **Passed** (`207 / 207`, `0` failed, `0` skipped — includes `4 / 4` new M3-02B tests + live PS 5.1 `Parser::ParseFile` check) |
| Core Release AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |

- **Deferred / Environment Limits:**
  - Spawning a live interactive `WindowsSandbox.exe` Hyper-V micro-VM container (`WindowsSandboxProcessRunner`) was not executed in automated tests (verified availability checks, staging, PS 5.1 AST syntax, secret policy fail-closed + ephemeral keyfile cleanup, report parsing, and CLI exit codes with an injected `ISandboxProcessRunner`).

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified `ArchiveCredentials` keyfile handles are disposed cleanly with `using`, `EphemeralSandboxKeyfile` is zeroed/deleted first in `finally`, and temporary staging workspaces are deleted regardless of pass/fail/exception.
- **Follow-up Items:**
  - Check `gh pr list` for Cloud Gemini's parallel `M4-01A` PR, wire `AppCapsule.Desktop` into `AppCapsule.slnx` on review, and proceed with `M4-01B` / `M1P-01`.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T11:35:00Z`
- **Verification on Target Host:** `Windows 10/11 x64 (.NET 10.0.404): dotnet build AppCapsule.slnx (0W/0E), dotnet test AppCapsule.slnx (207/207 passed), Core Release AOT analyzer (0W/0E).`
- **Sign-off Notes:** `Audited and verified locally on Windows; merging M3-02B into main to complete Milestone 3.`

# `M2-04`: Windows DPAPI At-Rest Protection, Managed REGF + `SeBackupPrivilege` Rescue & Milestone 2 CLI Wiring

## Who & When

- **Task ID:** `M2-04`
- **Agent:** `antigravity`
- **Branch:** `antigravity/M2-04-dpapi-sebackup-cli`
- **Commit Hash(es):** `26d99a9`
- **Date/Time (UTC):** `2026-12-06T09:59:00Z`

## Where

- **Added:**
  - `src/AppCapsule.Windows/Security/WindowsDpapiBlobProtector.cs`
  - `src/AppCapsule.Windows/Rescue/BackupPrivilegeOfflineFileSystem.cs`
  - `src/AppCapsule.Windows/Rescue/ManagedRegfHiveReader.cs`
  - `src/AppCapsule.Cli/Commands/CredentialPromptHelper.cs`
  - `src/AppCapsule.Cli/Commands/ExportCommand.cs`
  - `src/AppCapsule.Cli/Commands/GcCommand.cs`
  - `src/AppCapsule.Cli/Commands/RescueCommand.cs`
  - `tests/AppCapsule.Windows.Tests/Rescue/TestOffRegHiveBuilder.cs`
  - `tests/AppCapsule.Windows.Tests/Rescue/OfflineRescueWindowsTests.cs`
  - `tests/AppCapsule.Windows.Tests/Security/WindowsDpapiBlobProtectorTests.cs`
  - `tests/AppCapsule.Windows.Tests/Cli/CliM2CommandsTests.cs`
  - `docs/agent-logs/2026-12-06_M2-04_antigravity_dpapi-sebackup-cli.md`
- **Modified:**
  - `Directory.Packages.props` *(pinned `Registry` `2026.10.1` [MIT] and `System.Security.Cryptography.ProtectedData` `10.0.15` [MIT])*
  - `src/AppCapsule.Windows/AppCapsule.Windows.csproj` *(added `<PackageReference Include="Registry" />` and `<PackageReference Include="System.Security.Cryptography.ProtectedData" />`)*
  - `src/AppCapsule.Core/Vault/BlobStore.cs` *(added `PutProtectedAsync`, `GetProtectedAsync`, and `VerifyProtectedIntegrityAsync`)*
  - `src/AppCapsule.Core/Primitives/IAdapterPrimitive.cs` *(added `bool RequiresDpapiProtection = false` on `CapturedPayload`)*
  - `src/AppCapsule.Core/Hooks/ICustomAdapterHook.cs` *(added `IPrivateKeyAwareCustomHook`)*
  - `src/AppCapsule.Core/Engine/EngineModels.cs` *(added `CaptureRequest.IncludePrivateKeys`)*
  - `src/AppCapsule.Core/Engine/CaptureOrchestrator.cs` *(wired `IVaultBlobProtector`, `IncludePrivateKeys`, `OfflineDriveSource.TokenizeOfflineText` pass, and plaintext key buffer zeroing)*
  - `src/AppCapsule.Core/Engine/RestorePlanner.cs` *(added DPAPI blob unwrapping + validation check via `IVaultBlobProtector`)*
  - `src/AppCapsule.Core/Engine/RestoreTransactionCoordinator.cs` *(added Phase 1 integrity verification for `IsDpapiProtected` blobs)*
  - `src/AppCapsule.Windows/Hooks/SshFingerprintHook.cs` *(implemented `IPrivateKeyAwareCustomHook` for opt-in `--include-private-keys` DPAPI at-rest protection and restore staging)*
  - `src/AppCapsule.Windows/LiveWindowsSource.cs` *(added `Win32Registry` alias to disambiguate `Microsoft.Win32.Registry` vs `Registry` NuGet namespace)*
  - `src/AppCapsule.Cli/CompositionRoot.cs` *(wired `WindowsDpapiBlobProtector`, M2 services, optional test `StdIn`/offline seams, and `OfflineAccessDeniedException` -> exit `5` / security & crypto failures -> exit `2`)*
  - `src/AppCapsule.Cli/Commands/CaptureCommand.cs` *(added `--include-private-keys`)*
  - `src/AppCapsule.Cli/Commands/RestoreCommand.cs` *(added `.capsule` auto-import/decrypt via `--password-stdin` / `--keyfile`)*
  - `src/AppCapsule.Cli/Program.cs` *(registered `export`, `gc`, and `rescue` subcommands)*
  - `src/AppCapsule.Cli/Rendering/ConsoleRenderers.cs` *(added Spectre renderers for `.capsule` export, `git-dir` export, `gc`, and rescue reports)*
  - `tests/AppCapsule.Windows.Tests/LiveRegistryRoundTripTests.cs` *(added `Win32Registry` alias)*
  - `tests/AppCapsule.Windows.Tests/Integration/EndToEndCliRoundTripTests.cs` *(added `Win32Registry` alias)*
  - `TASK_BOARD.md` *(marked `M2-04` `Done`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- **Windows DPAPI Private Key Protection (`--include-private-keys`):**
  - `WindowsDpapiBlobProtector` wraps and unwraps vault blobs using `ProtectedData.Protect`/`Unprotect` (`DataProtectionScope.CurrentUser`) with `AppCapsule.Vault.DPAPI.v1` entropy and zeroes temporary plaintext copies in `finally`.
  - `BlobStore.PutProtectedAsync` stores DPAPI ciphertext Brotli-compressed keyed by plaintext SHA-256 (`blobs.is_dpapi_protected = 1`); `GetProtectedAsync` and `VerifyProtectedIntegrityAsync` unwrap and verify plaintext SHA-256 before returning or failing closed.
  - `SshFingerprintHook` implements `IPrivateKeyAwareCustomHook` so private keys remain fingerprint-only by default and are DPAPI-protected at rest only when `--include-private-keys` is passed, while avoiding false missing-key warnings when restoring a captured private key.
- **Managed Offline REGF & Read-Only `SeBackupPrivilege` Rescue:**
  - `BackupPrivilegeOfflineFileSystem` opens files read-only by default, enables `SeBackupPrivilege` on demand when elevated via CsWin32 `OpenProcessToken` + `LookupPrivilegeValue` + `AdjustTokenPrivileges`, falls back to `CreateFile(..., FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN)` on `UnauthorizedAccessException`, and raises `OfflineAccessDeniedException` (CLI exit code `5`) if foreign NTFS ACLs deny access without privilege.
  - `ManagedRegfHiveReader` copies target hives and adjacent `.LOG1`/`.LOG2` files strictly read-only to ephemeral temp storage, replays dirty logs via Eric Zimmerman's `RegistryHive.ProcessTransactionLogs(..., updateExistingData: true)` + `ParseHive()`, caches parsed hives per session, cleans up temp copies immediately, and decodes all 6 Windows value kinds (`REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_MULTI_SZ` as JSON string array, `REG_BINARY` as Base64) to match `LiveWindowsSource`.
- **Milestone 2 CLI & Credential Contract:**
  - Wired `capsule capture --include-private-keys`, `capsule export` (`capsule` / `git-dir`, `--encrypt`, `--password-stdin`, `--keyfile`, `--include-private-keys`), `capsule gc`, `capsule rescue`, and `capsule restore <file.capsule>` (never exposing any `--password` CLI flag).

## Why (Decisions & Trade-offs)

- **Kept `Registry` & `ProtectedData` strictly in `AppCapsule.Windows`:** Preserves `AppCapsule.Core`'s `net10.0` + `<IsAotCompatible>true</IsAotCompatible>` guarantee (`0` AOT/trimming warnings) and Linux testability.
- **`offreg.dll` (`TestOffRegHiveBuilder`) in `AppCapsule.Windows.Tests`:** Verified `reg.exe save` requires `SeBackupPrivilege` and fails non-elevated with error `1`. Using native Windows `offreg.dll` generates authentic Windows REGF binary hives cleanly in non-elevated test runs without modifying live `HKCU`/`HKLM` hives.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Full Solution Build | `dotnet build AppCapsule.slnx --no-restore` | **Passed** (`0 Warning(s), 0 Error(s)` across all 5 projects) |
| Full Windows + Core Tests | `dotnet test AppCapsule.slnx` | **Passed** (`188 / 188`, `0` failed, `0` skipped) |
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Self-Contained Publish + Offline Tree Smoke | `dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m2` + `capsule.exe rescue` (real `offreg.dll` REGF `NTUSER.DAT`/`SOFTWARE`/`SYSTEM`, OBS `E:\Assets\overlay.png`, WLAN XML, Chrome `Bookmarks`, `--encrypt --keyfile`) + `capsule.exe gc --dry-run` | **Passed** (`capsule.exe` `105,069,126` B, exit `0`, `rescue-report.html`/`.json` verified with `{{FOREIGN_VOLUME:E}}` and `SMOKE-DEAD-PC`, `APPCAP01` encrypted `.capsule` verified) |

- **Deferred / Environment Limits:**
  - Foreign-SID NTFS ACL bypass via elevated `SeBackupPrivilege` (`CreateFile` with `FILE_FLAG_BACKUP_SEMANTICS`) and elevated Kernel ETW (`M3-01`) require an elevated/foreign-SID drive environment; non-elevated behavior (`TryEnableBackupPrivilege()` returning `false` cleanly and `OfflineAccessDeniedException` -> exit code `5`) is verified locally.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified plain `.blob` files on disk do not leak `--include-private-keys` PEM content, unencrypted `.capsule` / `git-dir` exports fail closed with exit `2`, and wrong passphrases / missing non-interactive credentials fail closed.
  - Verified `ManagedRegfHiveReader` never modifies source REGF hive SHA-256 or mtime.
- **Follow-up Items:**
  - Ready for PR / merge to `main`, after which Milestone 3 (`M3-01` Learn App FSW/ETW/IPC wired into existing `M3-01A`, `M3-02` Windows Sandbox `.wsb` runner) and/or `M1P-01` polish can begin.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T10:50:00Z`
- **Verification on Target Host:** `Windows 10/11 x64 (.NET 10.0.404): dotnet build AppCapsule.slnx (0W/0E), dotnet test AppCapsule.slnx (188/188 passed), Core Release AOT analyzer (0W/0E), win-x64 PublishSingleFile offline rescue + gc smoke test passed.`
- **Sign-off Notes:** `Audited and verified locally on Windows; merging M2-04 into main to complete Milestone 2.`

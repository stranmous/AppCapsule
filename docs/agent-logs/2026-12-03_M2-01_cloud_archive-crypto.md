# `M2-01`: Streaming `APPCAP01` `.capsule` Archive Encryption & Pack/Unpack Engine

## Who & When

- **Task ID:** `M2-01`
- **Agent:** `cloud`
- **Branch:** `cloud/M2-01-archive-crypto`
- **Commit Hash(es):** `47897fe` *(plus log/task-board commit on this branch)*
- **Date/Time (UTC):** `2026-12-03T12:23:00Z`

## Where

- **Added:**
  - `src/AppCapsule.Core/Vault/Archive/IVaultBlobProtector.cs`
  - `src/AppCapsule.Core/Vault/Archive/ArchiveCryptoModels.cs`
  - `src/AppCapsule.Core/Vault/Archive/ArchiveEnvelopeCrypto.cs`
  - `src/AppCapsule.Core/Vault/Archive/CapsuleArchiveModels.cs`
  - `src/AppCapsule.Core/Vault/Archive/CapsuleArchiveService.cs`
  - `tests/AppCapsule.Core.Tests/Vault/ArchiveTests.cs`
  - `docs/agent-logs/2026-12-03_M2-01_cloud_archive-crypto.md`
- **Modified:**
  - `Directory.Packages.props` *(pinned `Isopoh.Cryptography.Argon2` `2.0.0`, MIT — user-approved)*
  - `src/AppCapsule.Core/AppCapsule.Core.csproj` *(added `<PackageReference Include="Isopoh.Cryptography.Argon2" />`)*
  - `TASK_BOARD.md` *(updated `M2-01` owner to `cloud` and status to `In Review (PR)`)*
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- Implemented the `APPCAP01` streaming AEAD envelope (`ArchiveEnvelopeHeader`, `ArchiveCredentials`, `ArchiveEncryptionOptions`, `ArchiveEnvelopeCrypto`) matching Spec §6 byte-for-byte:
  - Fixed 48-byte header (`APPCAP01` magic, `FormatVersion=1` LE, `CipherSuiteId` `1` = Argon2id / `2` = HKDF-SHA256, `MemoryKiB=65536`, `Iterations=3`, `Parallelism=4` for suite `1` and `0/0/0` for suite `2`, 16-byte CSPRNG salt, 12-byte CSPRNG `BaseNonce`).
  - Streaming 64 KiB (`65_536` B) `AES-256-GCM` frames with per-chunk nonce `BaseNonce[0..3] || (uint64_le(BaseNonce[4..11]) ^ chunkIndex)`, 60-byte AAD (`Header[0..48] || chunkIndex || chunkLength`), and an explicit authenticated `0xFFFFFFFF` EOF sentinel frame to defeat truncation and trailing-byte splicing.
  - Zeroes derived AES key bytes, plaintext chunk buffers, and password copies in `finally` blocks via `CryptographicOperations.ZeroMemory`.
- Implemented `CapsuleArchiveService` for packing and unpacking portable `.capsule` archives:
  - Unencrypted `.capsule` writes a standard ZIP (`capsule.manifest.json`, promoted `winget/config.winget` and `packages/dev-tools.json`, and `payload/<adapter_id>/<item_id>/<encoded_path>`).
  - Encrypted `.capsule` builds the ZIP payload in memory (zeroed on exit so decrypted private keys never touch disk unencrypted) and streams it through `ArchiveEnvelopeCrypto.EncryptStreamAsync` atomically via `.tmp` + `File.Move`.
  - Unpack/import verifies every payload entry's SHA-256 digest against `capsule.manifest.json` before persisting blobs and catalog rows into `VaultRepository`.
- Added source-generated `CapsuleArchiveJsonContext` (`[JsonSerializable(typeof(CapsuleManifest))]`) keeping `AppCapsule.Core` 100% reflection-free (`IsAotCompatible=true`).
- Added `IVaultBlobProtector` (and fail-closed `UnsupportedVaultBlobProtector`) so `M2-04` (`antigravity`) can plug in Windows DPAPI `CurrentUser` (`ProtectedData`) without introducing Win32 dependencies into `AppCapsule.Core`.

## Why (Decisions & Trade-offs)

- **Pure-managed `Isopoh.Cryptography.Argon2` (`2.0.0`, MIT):** Pre-approved in Spec §5, verified on `.NET 10.0.404` Linux with `EnableAotAnalyzer=true` producing `0` warnings, avoiding native DLL bundling issues.
- **Span-based `HKDF.DeriveKey` (`SHA256`):** Used BCL `HKDF.DeriveKey` with explicit domain separation (`APPCAP01-KEYFILE-AES256GCM-V1`) for Suite `2` keyfiles.
- **Fail-closed DPAPI policy:** Any snapshot containing `BlobRecord.IsDpapiProtected == true` fails closed on unencrypted export, fails closed on encrypted export unless `IncludePrivateKeys = true` with an `IVaultBlobProtector`, and fails fast if `IncludePrivateKeys = true` is requested on a snapshot with zero DPAPI blobs (Spec §8.3).
- **In-memory ZIP staging for encrypted exports:** Avoids writing temporary unencrypted ZIP files containing unwrapped private keys to disk before `APPCAP01` encryption.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| M2-01 Archive Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj -- --filter-class AppCapsule.Core.Tests.Vault.ArchiveTests` | **Passed** (`11 / 11`, `0` failed, `0` skipped) |
| Full Core Suite (Linux) | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | `109 / 120` passed (`11` pre-existing Linux path-separator failures in `RestoreTransactionTests`; `0` failures in all other suites) |
| Full Solution Cross-Compile | `dotnet build AppCapsule.slnx -p:EnableWindowsTargeting=true` | **Passed** (`0 Warning(s), 0 Error(s)` across all 5 projects) |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | **Deferred (Cloud Linux)** — verify locally on Windows host (`antigravity`) |

- **Deferred / Environment Limits:**
  - Full `dotnet test AppCapsule.slnx` (including `AppCapsule.Windows.Tests` and `RestoreTransactionTests` on Windows paths) must be verified by `antigravity` on the Windows host before merging to `main`.
  - Live Windows DPAPI `ProtectedData.Protect`/`Unprotect` (`CurrentUser`) implementation of `IVaultBlobProtector` and CLI `--password-stdin`/`--keyfile` wiring are tracked under `M2-04`.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Checked empty (`0` B), 1-byte, exact 64 KiB (`65_536` B), `65_537` B, and multi-chunk (`200_000` B) streaming boundaries.
  - Verified AEAD authentication rejects wrong password, wrong keyfile, cipher suite mismatch, header salt/param tampering, ciphertext bit flips, chunk reordering, missing EOF sentinel (truncation), and trailing bytes after EOF.
  - Verified SHA-256 payload tamper detection on unencrypted ZIP import and all 5 DPAPI fail-closed paths.
  - Verified atomic file output (`*.tmp` + `File.Move(..., overwrite: true)`) with temp cleanup on error, and safe ZIP entry path encoding preventing `..` traversal.
  - **Pre-existing Linux baseline note:** 11 tests in `RestoreTransactionTests` fail on Linux due to `MockCaptureSource.NormalizePath` rewriting `/` to `\` before `Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!)`; untouched as out-of-scope for `M2-01`.
- **Follow-up Items:**
  - `M2-02` (`cloud/M2-02-gitdir-and-gc`) can mirror the same `IsDpapiProtected` fail-closed check for `--format git-dir`.
  - `M2-04` (`antigravity/M2-04-dpapi-sebackup-cli`) should implement `WindowsDpapiBlobProtector : IVaultBlobProtector` and wire `capsule export` / `capsule import` CLI options (`--encrypt`, `--password-stdin`, `--keyfile`, `--include-private-keys`).

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-05T23:10:00Z`
- **Verification on Target Host:** `dotnet restore AppCapsule.slnx`, `dotnet build AppCapsule.slnx --no-restore` (`0 Warning(s), 0 Error(s)`), `dotnet test AppCapsule.slnx` (`164 / 164` passed, `0` failed, `0` skipped), `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` (`0 Warning(s), 0 Error(s)`), and `dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m2-check` (exit `0`, verifying `Isopoh.Cryptography.Argon2` `2.0.0` single-file bundling).
- **Sign-off Notes:** `Applied 3 audit fixes in CapsuleArchiveService.cs (zeroed decrypted ZIP MemoryStream via ZeroMemoryStream, nulled missing foreign ProfileId/ParentSnapshotId on cross-machine import to satisfy SQLite FKs, and hardened StoreProtectedBlobAsync overwrite check when an existing blob is not DPAPI-protected) plus regression test in ArchiveTests.cs; approved and merged to main.`

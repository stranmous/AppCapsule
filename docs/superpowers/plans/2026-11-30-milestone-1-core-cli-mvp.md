# AppCapsule Milestone 1 (Core Engine, Safety Layer & CLI MVP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and verify the Milestone 1 MVP of AppCapsule: declarative YAML adapter engine, SQLite + Brotli CAS vault, canonical path tokenizer & volume remapper, DPAPI/secret scanner, semantic noise-filtered diff/drift engine, 8 format-aware merge/replace primitives, transactional atomic restore with auto-undo, live Windows platform integration, 12 starter app + 8 system adapters, and `capsule.exe`. *(Milestones 2 [Wedge B Dead-SSD Rescue, `APPCAP01` Encryption, `git-dir`, `gc`], 3 [Learn App, `--elevated-worker`, Windows Sandbox `.wsb`], and 4 [Avalonia Desktop UI, `schedule`] will get their own follow-on plans once Milestone 1 passes.)*

**Architecture:** `AppCapsule.Core` (`net10.0`, AOT-strict) owns all platform-agnostic schemas, CAS storage, path tokenization, secret hygiene, semantic normalization/diffing, 8 primitives, and restore transaction coordination behind `ICaptureSource`, `IRestoreTarget`, and `ICustomAdapterHook`. `AppCapsule.Windows` (`net10.0-windows10.0.19041.0`) implements Win32 Registry, MSIX package & `Registry.dat` inspection, `CsWin32` Restart Manager lock inspection, SQLite online WAL backup, and Windows system hooks; `AppCapsule.Cli` wires them into a self-contained single-file `capsule.exe`.

**Tech Stack:** C# 14 / .NET 10 LTS (`Microsoft.DotNet.SDK.10` `10.0.404`), `YamlDotNet` (`18.1.0`, `[YamlStaticContext]`), `Microsoft.Data.Sqlite` (`10.0.15`), `Microsoft.Extensions.FileSystemGlobbing` (`10.0.15`), `Microsoft.Windows.CsWin32` (`0.3.371`), `System.CommandLine` (`2.0.0`), `Spectre.Console` (`0.57.2`), `xunit.v3` + `xunit.v3.mtp-v2` (`4.0.3`, Microsoft.Testing.Platform).

**Spec:** `docs/superpowers/specs/2026-11-30-appcapsule-design.md`

## Global Constraints

- Target OS: Windows 10 (`19041+`) and Windows 11 (`22H2–26H2`), x64.
- Compiler & SDK: `.NET 10 LTS`, C# 14, `<Nullable>enable</Nullable>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.
- AOT & packaging boundary: `<IsAotCompatible>true</IsAotCompatible>` on `AppCapsule.Core` (zero unannotated runtime reflection; static `YamlDotNet` + `System.Text.Json` source generators); self-contained `PublishSingleFile=true` (`IncludeNativeLibrariesForSelfExtract=true`) for `AppCapsule.Cli`.
- Permissive OSI licenses only (MIT, Apache-2.0, BSD-2/3-Clause, Public Domain); no GPL/AGPL packages.
- File size guardrail: `50 MiB` (`52_428_800` bytes) default cap per `file-glob` item unless `allowLargeAssets: true`.
- Elevation: Standard-user default; non-elevated `capsule restore` touching elevated targets must fail fast with exit code `5` (`ElevationRequired`) unless `--skip-elevated` is passed; never overwrite target configs before preview + `pre_restore_undo` snapshot.
- Secret hygiene: Never emit DPAPI blobs (`01 00 00 00 D0 8C 9D DF 01 15 D1 11 8C 7A 00 C0 4F C2 97 EB` raw/Base64), Chromium `v10`/`v11`/`v20`, or raw PEM private keys into unencrypted captures; scrub structured secrets to `[SCRUBBED_BY_APPCAPSULE]` and record `PostRestoreChecklist` entries.
- Test runner: `xunit.v3` + `xunit.v3.mtp-v2` (`<OutputType>Exe</OutputType>`, `<UseMicrosoftTestingPlatformRunner>true</UseMicrosoftTestingPlatformRunner>`, `global.json` `"test": { "runner": "Microsoft.Testing.Platform" }`).

## Review Focus

1. **JSONC comments, trailing commas, and `[SCRUBBED_BY_APPCAPSULE]` preservation during `json-subset` merge** — restoring a `settings.json` containing `//` comments and a live target secret must preserve both comments and the target secret without corrupting JSONC syntax. *(Pinned in Task 6)*
2. **Four-format path tokenization round-trip & unresolved volume blocking** — `C:\Users\Old`, `C:\\Users\\Old`, `C:/Users/Old`, and `file:///C:/Users/Old` plus secondary drive `E:\Assets` must tokenize/detokenize without double-escaping, and missing volumes must block restore until mapped. *(Pinned in Task 4)*
3. **Live SQLite WAL database capture + prefix-scoped `sqlite-kv` restore** — capturing an open WAL-mode `state.vscdb` with uncommitted `.db-wal` pages via `SqliteConnection.BackupDatabase` must succeed cleanly, and `sqlite-kv` `merge` restore must upsert only captured prefixes while preserving local rows. *(Pinned in Task 6 & Task 8)*
4. **Mid-apply fault transactional rollback** — an injected failure midway through Phase 4 (after mutating files and registry values) must automatically run `RollbackAsync` from `pre_restore_undo`, restore prior disk/registry state, and mark the TX journal `RolledBack`. *(Pinned in Task 7)*
5. **Mixed `HKCU`/`HKLM` elevation gating & MSIX container protection** — non-elevated `capsule restore` targeting `HKLM`/`hosts` must exit `5` without mutating disk (while `--skip-elevated` applies user-scoped items), and `--preseed-missing` must never fabricate `%LOCALAPPDATA%\Packages\<PFN>` folders for uninstalled MSIX apps. *(Pinned in Task 7 & Task 10)*

---

### Task 1: .NET 10 SDK Setup, Solution Scaffold & Central Package Management

**Files:**
- Create: `global.json`
- Create: `Directory.Build.props`
- Create: `Directory.Packages.props`
- Create: `AppCapsule.slnx`
- Create: `src/AppCapsule.Core/AppCapsule.Core.csproj`
- Create: `src/AppCapsule.Core/CoreAssemblyMarker.cs`
- Create: `src/AppCapsule.Windows/AppCapsule.Windows.csproj`
- Create: `src/AppCapsule.Windows/WindowsAssemblyMarker.cs`
- Create: `src/AppCapsule.Windows/NativeMethods.txt`
- Create: `src/AppCapsule.Cli/AppCapsule.Cli.csproj`
- Create: `src/AppCapsule.Cli/Program.cs`
- Create: `tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj`
- Create: `tests/AppCapsule.Core.Tests/SmokeTests.cs`
- Create: `tests/AppCapsule.Windows.Tests/AppCapsule.Windows.Tests.csproj`
- Create: `tests/AppCapsule.Windows.Tests/WindowsSmokeTests.cs`

**Interfaces:**
- Produces: Clean `.slnx` solution building all 5 projects under `TreatWarningsAsErrors=true` and `IsAotCompatible=true` on `AppCapsule.Core`.

- [ ] **Step 1: Check and install `.NET 10 SDK` if missing**

Run:
```powershell
if (-not (dotnet --list-sdks 2>$null | Select-String '^10\.')) {
    winget install --id Microsoft.DotNet.SDK.10 --exact --accept-package-agreements --accept-source-agreements
}
dotnet --list-sdks
```
Expected: Output shows a `10.0.*` SDK installed.

- [ ] **Step 2: Write failing `SmokeTests.cs` and `WindowsSmokeTests.cs` first**

```csharp
// tests/AppCapsule.Core.Tests/SmokeTests.cs
namespace AppCapsule.Core.Tests;

public sealed class SmokeTests
{
    [Fact]
    public void SolutionScaffold_BuildsAndExecutesUnderMtp()
    {
        Assert.Equal("AppCapsule.Core", typeof(AppCapsule.Core.CoreAssemblyMarker).Assembly.GetName().Name);
    }
}
```
Write `WindowsSmokeTests.cs` asserting `typeof(AppCapsule.Windows.WindowsAssemblyMarker).Assembly.GetName().Name == "AppCapsule.Windows"`.

- [ ] **Step 3: Create `global.json`, `Directory.Build.props`, `Directory.Packages.props`, `.csproj` files, `NativeMethods.txt`, assembly markers, placeholder `Program.cs`, and `AppCapsule.slnx`**

- `global.json`: `{ "sdk": { "version": "10.0.404", "rollForward": "latestFeature" }, "test": { "runner": "Microsoft.Testing.Platform" } }` (match installed `10.0.*` SDK version).
- `Directory.Build.props`: `<LangVersion>14</LangVersion>`, `<Nullable>enable</Nullable>`, `<ImplicitUsings>enable</ImplicitUsings>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>`.
- `Directory.Packages.props`: Pin `YamlDotNet` (`18.1.0`), `Microsoft.Data.Sqlite` (`10.0.15`), `Microsoft.Extensions.FileSystemGlobbing` (`10.0.15`), `Microsoft.Windows.CsWin32` (`0.3.371`), `System.CommandLine` (`2.0.0`), `Spectre.Console` (`0.57.2`), `xunit.v3` (`4.0.3`), `xunit.v3.mtp-v2` (`4.0.3`).
- `src/AppCapsule.Core/AppCapsule.Core.csproj`: `<TargetFramework>net10.0</TargetFramework>`, `<IsAotCompatible>true</IsAotCompatible>`, referencing `YamlDotNet`, `Microsoft.Data.Sqlite`, `Microsoft.Extensions.FileSystemGlobbing`.
- `src/AppCapsule.Windows/AppCapsule.Windows.csproj`: `<TargetFramework>net10.0-windows10.0.19041.0</TargetFramework>`, referencing `AppCapsule.Core` + `Microsoft.Windows.CsWin32`.
- `src/AppCapsule.Windows/NativeMethods.txt`: `RmStartSession`, `RmRegisterResources`, `RmGetList`, `RmEndSession`, `AddFontResourceEx`, `OpenProcessToken`, `LookupPrivilegeValue`, `AdjustTokenPrivileges`, `CreateFile`, `RegLoadAppKey`, `ShellExecuteEx`.
- `src/AppCapsule.Cli/AppCapsule.Cli.csproj`: `<OutputType>Exe</OutputType>`, `<AssemblyName>capsule</AssemblyName>`, `<TargetFramework>net10.0-windows10.0.19041.0</TargetFramework>`, referencing `AppCapsule.Core`, `AppCapsule.Windows`, `System.CommandLine`, `Spectre.Console`.
- Test `.csproj` files: `<OutputType>Exe</OutputType>`, `<UseMicrosoftTestingPlatformRunner>true</UseMicrosoftTestingPlatformRunner>`, referencing `xunit.v3` and `xunit.v3.mtp-v2`.

- [ ] **Step 4: Build and run smoke tests**

Run: `dotnet test AppCapsule.slnx`
Expected: Build succeeds with `0` warnings and `2` smoke tests pass.

- [ ] **Step 5: Commit**

```powershell
git add global.json Directory.Build.props Directory.Packages.props AppCapsule.slnx src/ tests/
git commit -m "chore: scaffold .NET 10 solution, central packages, and test runner"
```

---

### Task 2: Declarative YAML Adapter Models, Static AOT Context & Validator

**Files:**
- Create: `src/AppCapsule.Core/Adapters/AdapterModels.cs`
- Create: `src/AppCapsule.Core/Adapters/AdapterYamlContext.cs`
- Create: `src/AppCapsule.Core/Adapters/AdapterLoader.cs`
- Create: `src/AppCapsule.Core/Adapters/AdapterValidator.cs`
- Create: `adapters/schema/adapter.schema.json`
- Test: `tests/AppCapsule.Core.Tests/Adapters/AdapterLoaderTests.cs`

**Interfaces:**
- Consumes: Task 1 project scaffold (`YamlDotNet` static AOT context).
- Produces:
  - Enums: `AdapterCategory` (`Dev`, `Creator`, `Utility`, `Browser`, `System`, `Rescue`), `SupportLevel` (`Verified`, `Partial`, `InventoryOnly`, `RescueOnly`), `PrimitiveType` (`FileGlob`, `JsonSubset`, `IniSection`, `XmlXPath`, `RegistrySubtree`, `SqliteKv`, `CliInventory`, `PathRewrite`, `CustomHook`), `RestoreMode` (`Merge`, `Replace`), `CompatibilitySeverity` (`Info`, `Warning`, `Blocking`).
  - Records: `AdapterManifest`, `ChannelDefinition`, `ChannelDetectProbe`, `AdapterItem`, `CompatibilityRule`, `ValidationResult(bool IsValid, IReadOnlyList<string> Errors)`.
  - `AdapterLoader`: `IReadOnlyList<AdapterManifest> LoadAll(string builtInDir, string? customDir = null)` (custom overrides built-in by `id`), `AdapterManifest LoadFromYaml(string yamlContent, string sourcePath)`.
  - `AdapterValidator`: `static ValidationResult Validate(AdapterManifest manifest, IReadOnlySet<string>? registeredHookIds = null)`.

- [ ] **Step 1: Write failing tests in `AdapterLoaderTests.cs`**

```csharp
[Fact]
public void LoadAll_CustomAdapterOverridesBuiltInById_AndResolvesDefaultRestoreMode()
{
    // Temp builtInDir + customDir both defining id: "obs-studio"
    var loaded = new AdapterLoader().LoadAll(builtInDir, customDir);
    var obs = Assert.Single(loaded, m => m.Id == "obs-studio");
    Assert.Equal("custom-override", obs.Name);
    Assert.Equal(RestoreMode.Merge, obs.Items[0].EffectiveRestoreMode);
}

[Fact]
public void Validate_RejectsUppercaseId_MissingHookId_AndInvalidSchemaVersion()
{
    var result = AdapterValidator.Validate(badManifest, new HashSet<string> { "valid-hook" });
    Assert.False(result.IsValid);
    Assert.Contains(result.Errors, e => e.Contains("kebab-case", StringComparison.OrdinalIgnoreCase));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Adapters.AdapterLoaderTests`
Expected: FAIL — `AdapterLoader` / `AdapterValidator` not defined.

- [ ] **Step 3: Implement `AdapterModels.cs`, `AdapterYamlContext.cs`, `AdapterLoader.cs`, `AdapterValidator.cs`, and `adapter.schema.json`**

- Decorate `AdapterYamlContext : StaticContext` with `[YamlStaticContext]` and `[YamlSerializable(typeof(...))]` for every manifest model type; build `StaticDeserializerBuilder(new AdapterYamlContext()).WithNamingConvention(CamelCaseNamingConvention.Instance)` with zero runtime reflection.
- Compute `EffectiveRestoreMode`: `RestoreMode.Replace` when `Type == PrimitiveType.FileGlob` and `RestoreMode.Merge` otherwise unless YAML sets `restoreMode`.
- Validate `SchemaVersion == 1`, kebab-case `Id` (`^[a-z0-9]+(-[a-z0-9]+)*$`), non-empty `Items` (unless `SupportLevel == InventoryOnly`), and valid `HookId` against `registeredHookIds` when `Type == CustomHook`.
- Emit `adapters/schema/adapter.schema.json` matching Spec §7.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Adapters.AdapterLoaderTests`
Expected: PASS (`0` AOT/trimming warnings).

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Core/Adapters/ adapters/schema/adapter.schema.json tests/AppCapsule.Core.Tests/Adapters/
git commit -m "feat(core): add AOT-safe declarative YAML adapter loader and validator"
```

---

### Task 3: Content-Addressable Snapshot Vault (SQLite WAL Catalog + Brotli Blob Store)

**Files:**
- Create: `src/AppCapsule.Core/Vault/VaultPaths.cs`
- Create: `src/AppCapsule.Core/Vault/VaultModels.cs`
- Create: `src/AppCapsule.Core/Vault/BlobStore.cs`
- Create: `src/AppCapsule.Core/Vault/CatalogMigrations.cs`
- Create: `src/AppCapsule.Core/Vault/VaultRepository.cs`
- Test: `tests/AppCapsule.Core.Tests/Vault/VaultRepositoryTests.cs`

**Interfaces:**
- Consumes: Task 1 SQLite dependency (`Microsoft.Data.Sqlite`).
- Produces:
  - `VaultPaths(string Root)` (`CatalogDbPath`, `BlobsDir`, `CustomAdaptersDir`, `TxDir`, `StagingDir`, `static VaultPaths Default()`)
  - Enums: `SnapshotKind` (`Manual`, `Scheduled`, `PreRestoreUndo`, `Rescue`), `AdapterCaptureStatus` (`Captured`, `Partial`, `SkippedNotInstalled`, `SkippedOffline`, `Failed`), `EntryKind` (`File`, `Registry`, `CliInventory`, `Metadata`)
  - Records: `MachineRecord`, `ProfileRecord`, `SnapshotRecord`, `SnapshotAdapterRecord`, `SnapshotEntryRecord`, `BlobRecord`, `VolumeAliasRecord`, `SnapshotBundle`
  - `BlobStore`: `Task<BlobRecord> PutAsync(ReadOnlyMemory<byte> plaintext, bool isDpapiProtected = false, CancellationToken ct = default)`, `Task<byte[]> GetAsync(string sha256, CancellationToken ct = default)`, `Task<bool> VerifyIntegrityAsync(string sha256, CancellationToken ct = default)`, `Task DeleteBlobFileAsync(string sha256, CancellationToken ct = default)`
  - `VaultRepository`: `Task InitializeAsync(CancellationToken ct = default)`, `Task UpsertMachineAsync(MachineRecord machine, CancellationToken ct = default)`, `Task UpsertProfileAsync(ProfileRecord profile, IReadOnlyList<string> adapterIds, CancellationToken ct = default)`, `Task<IReadOnlyList<string>> GetProfileAdaptersAsync(string profileName, CancellationToken ct = default)`, `Task SaveSnapshotAsync(SnapshotRecord snapshot, IReadOnlyList<SnapshotAdapterRecord> adapters, IReadOnlyList<SnapshotEntryRecord> entries, IReadOnlyList<VolumeAliasRecord> volumes, CancellationToken ct = default)`, `Task<SnapshotBundle?> GetSnapshotAsync(string snapshotId, CancellationToken ct = default)`, `Task<IReadOnlyList<SnapshotRecord>> ListSnapshotsAsync(string? profileId = null, SnapshotKind? kind = null, CancellationToken ct = default)`, `Task<SnapshotRecord?> GetLatestUndoSnapshotAsync(CancellationToken ct = default)`, `Task<BlobRecord?> GetBlobMetadataAsync(string sha256, CancellationToken ct = default)`

- [ ] **Step 1: Write failing tests in `VaultRepositoryTests.cs`**

```csharp
[Fact]
public async Task SaveSnapshot_DeduplicatesIdenticalBlobsAndIncrementsRefCount()
{
    var payload = "hello-config"u8.ToArray();
    var blob1 = await blobStore.PutAsync(payload);
    var blob2 = await blobStore.PutAsync(payload);
    Assert.Equal(blob1.Sha256, blob2.Sha256);

    await repo.UpsertMachineAsync(testMachine);
    await repo.SaveSnapshotAsync(snap1, [adapter1], [entryWithBlob1], []);
    await repo.SaveSnapshotAsync(snap2, [adapter2], [entryWithBlob1], []);

    var blobMeta = await repo.GetBlobMetadataAsync(blob1.Sha256);
    Assert.Equal(2, blobMeta!.RefCount);
    Assert.True(await blobStore.VerifyIntegrityAsync(blob1.Sha256));
}

[Fact]
public async Task BlobStore_DetectsTamperedCompressedBlobOnVerify()
{
    var rec = await blobStore.PutAsync("sensitive-config"u8.ToArray());
    // Flip 1 byte in blobs/<aa>/<bb>/<sha256>.blob
    Assert.False(await blobStore.VerifyIntegrityAsync(rec.Sha256));
    await Assert.ThrowsAsync<InvalidDataException>(() => blobStore.GetAsync(rec.Sha256));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Vault.VaultRepositoryTests`
Expected: FAIL — Vault classes missing.

- [ ] **Step 3: Implement `VaultPaths`, `VaultModels`, `BlobStore`, `CatalogMigrations`, and `VaultRepository`**

- `CatalogMigrations`: executes `PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;` and creates the exact 8 tables from Spec §6 (`machines`, `profiles`, `profile_adapters`, `snapshots` with `pinned`, `snapshot_adapters`, `snapshot_entries`, `blobs` with `is_dpapi_protected`, `volume_aliases`).
- `BlobStore`: computes lowercase hex `SHA256`, writes `BrotliStream` atomically via temp file + move under `blobs/<aa>/<bb>/<sha256>.blob`, verifies decompressed `SHA256` on `GetAsync` and `VerifyIntegrityAsync` (throwing `InvalidDataException` on mismatch).
- `VaultRepository`: upserts `blobs` (`ON CONFLICT(sha256) DO UPDATE SET ref_count = ref_count + 1` per saved snapshot entry) and inserts snapshot metadata inside a single `SqliteTransaction`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Vault.VaultRepositoryTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Core/Vault/ tests/AppCapsule.Core.Tests/Vault/
git commit -m "feat(core): add SQLite WAL catalog and Brotli CAS blob vault"
```

---

### Task 4: Canonical Path Tokenizer, Volume Remapper & DPAPI/Secret Hygiene Scanner

**Files:**
- Create: `src/AppCapsule.Core/Paths/PathModels.cs`
- Create: `src/AppCapsule.Core/Paths/PathTokenizer.cs`
- Create: `src/AppCapsule.Core/Paths/VolumeRemapper.cs`
- Create: `src/AppCapsule.Core/Security/SecretScanner.cs`
- Test: `tests/AppCapsule.Core.Tests/Paths/PathTokenizerTests.cs`
- Test: `tests/AppCapsule.Core.Tests/Security/SecretScannerTests.cs`

**Interfaces:**
- Consumes: `VolumeAliasRecord` (Task 3).
- Produces:
  - Enums: `KnownFolderToken` (`AppData`, `LocalAppData`, `UserProfile`, `ProgramData`, `ProgramFiles`, `ProgramFilesX86`), `PathRepresentation` (`AutoDetect`, `WindowsBackslash`, `JsonEscaped`, `ForwardSlash`, `FileUri`), `SecretScanFormat` (`Json`, `Ini`, `Xml`, `Registry`, `PlainText`).
  - Records: `KnownVolumeInfo(string Alias, string? Label, string? Serial, string DriveLetter)`, `TokenizationContext(IReadOnlyDictionary<KnownFolderToken, string> KnownFolders, IReadOnlyList<KnownVolumeInfo> FixedVolumes)`, `PathTokenizationResult(string TokenizedContent, IReadOnlyList<VolumeAliasRecord> ReferencedVolumes)`, `VolumeRemapPlan(IReadOnlyDictionary<string, string> ResolvedRoots, IReadOnlyList<string> UnresolvedAliases)`, `SecretFinding(string Location, string RuleName, string Description, bool IsRawPrivateKey)`, `SecretScanResult(string ScrubbedText, bool WasModified, bool ContainsRawPrivateKey, IReadOnlyList<SecretFinding> Findings)`.
  - `PathTokenizer`: `PathTokenizationResult TokenizeText(string content, TokenizationContext context)`, `string TokenizePath(string path, TokenizationContext context)`.
  - `VolumeRemapper`: `VolumeRemapPlan ResolveTargetVolumes(IReadOnlyList<VolumeAliasRecord> sourceVolumes, IReadOnlyList<KnownVolumeInfo> targetVolumes, IReadOnlyDictionary<string, string>? explicitOverrides = null)`, `string DetokenizeText(string tokenizedContent, IReadOnlyDictionary<KnownFolderToken, string> targetFolders, IReadOnlyDictionary<string, string> volumeRoots, PathRepresentation preserveStyle = PathRepresentation.AutoDetect)`.
  - `SecretScanner`: `const string ScrubSentinel = "[SCRUBBED_BY_APPCAPSULE]";`, `SecretScanResult ScanAndScrubStructuredText(string content, SecretScanFormat format)`, `SecretScanResult ScanBytes(ReadOnlySpan<byte> rawBytes, string logicalPath)`.

- [ ] **Step 1: Write failing tests pinning Review Focus #2 and DPAPI/secret rules**

In `PathTokenizerTests.cs`:
- `TokenizeAndDetokenize_HandlesAllFourPathRepresentations_WithoutDoubleEscaping`: tests `C:\Users\Old\AppData\Roaming\App\a.txt`, `C:\\Users\\Old\\AppData\\Roaming\\App\\a.txt`, `C:/Users/Old/AppData/Roaming/App/a.txt`, `file:///C:/Users/Old/AppData/Roaming/App/a.txt`, plus `E:\Assets\overlay.png` → `{{VOLUME:Media}}/Assets/overlay.png`, and verifies longest-prefix ordering (`AppData\Roaming` → `{{APPDATA}}` rather than `{{USERPROFILE}}/AppData/Roaming`).
- `ResolveTargetVolumes_BlocksUnresolvedVolumesUntilExplicitlyMapped`: verifies matching order (NTFS Label → Volume Serial → Drive Letter) and verifies missing volumes populate `UnresolvedAliases`.

In `SecretScannerTests.cs`:
- `ScanAndScrubStructuredText_ReplacesDpapiHexBase64ChromiumAndTokenKeys_PreservingSiblings`: verifies DPAPI Base64 `AQAAANCMnd8BFdERjHoAwE/Cl+s...`, `v10`/`v20` `safeStorage`, and `api_key` keys become `[SCRUBBED_BY_APPCAPSULE]` while sibling keys remain intact.
- `ScanBytes_FlagsPemPrivateKey_AsRawPrivateKey`.

- [ ] **Step 2: Run tests to verify failure**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class "AppCapsule.Core.Tests.Paths.PathTokenizerTests|AppCapsule.Core.Tests.Security.SecretScannerTests"`
Expected: FAIL.

- [ ] **Step 3: Implement `PathModels.cs`, `PathTokenizer.cs`, `VolumeRemapper.cs`, and `SecretScanner.cs`**

- Order known-folder replacements longest-prefix-first (`%APPDATA%` & `%LOCALAPPDATA%` before `%USERPROFILE%`, `%PROGRAMFILESX86%` before `%PROGRAMFILES%`), preserving style metadata or detecting line/value style during `DetokenizeText` (`\\` for JSON-escaped, `/` for forward-slash/URI, `\` for native Windows).
- Implement DPAPI header detection (raw bytes `01 00 00 00 D0 8C 9D DF 01 15 D1 11 8C 7A 00 C0 4F C2 97 EB` and Base64 prefix), Chromium `v10`/`v11`/`v20` prefix, PEM header regex, and key-name regex `/(token|secret|password|apikey|api_key|oauth|private_key|refresh_token)/i`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class "AppCapsule.Core.Tests.Paths.PathTokenizerTests|AppCapsule.Core.Tests.Security.SecretScannerTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Core/Paths/ src/AppCapsule.Core/Security/ tests/AppCapsule.Core.Tests/Paths/ tests/AppCapsule.Core.Tests/Security/
git commit -m "feat(core): add canonical path tokenizer, volume remapper, and secret scanner"
```

---

### Task 5: Semantic Normalizer & Noise-Filtered Diff / Drift Engine

**Files:**
- Create: `src/AppCapsule.Core/Diff/DiffModels.cs`
- Create: `src/AppCapsule.Core/Diff/SemanticNormalizer.cs`
- Create: `src/AppCapsule.Core/Diff/SemanticDiffEngine.cs`
- Test: `tests/AppCapsule.Core.Tests/Diff/SemanticDiffEngineTests.cs`

**Interfaces:**
- Consumes: `SecretScanner.ScrubSentinel` (Task 4).
- Produces:
  - `SemanticFormat` (`Json`, `Ini`, `Xml`, `Registry`, `SqliteKv`, `PlainText`)
  - `DiffChangeKind` (`Added`, `Removed`, `Modified`)
  - `DiffChange(string Path, DiffChangeKind Kind, string? OldValue, string? NewValue)`
  - `SemanticNormalizationOptions(IReadOnlyList<string> ExcludeKeys, IReadOnlyList<string> ExcludeSections, IReadOnlyList<string> ExcludeValues)`
  - `SemanticNormalizer`: `string Normalize(string content, SemanticFormat format, SemanticNormalizationOptions options)`, `string ComputeNormalizedSha256(string content, SemanticFormat format, SemanticNormalizationOptions options)`
  - `SemanticDiffEngine`: `IReadOnlyList<DiffChange> DiffStructured(string oldContent, string newContent, SemanticFormat format, SemanticNormalizationOptions options)`, `IReadOnlyList<string> DiffUnifiedLines(string oldText, string newText, int contextLines = 3)`

- [ ] **Step 1: Write failing tests in `SemanticDiffEngineTests.cs`**

- `ComputeNormalizedSha256_IgnoresExcludedNoiseKeysAndKeyReordering`: two JSONC payloads differing only in comments, whitespace, key order, and excluded `window.zoomLevel` yield identical `normalized_sha256`.
- `DiffStructured_ReportsAddedModifiedRemovedKeys_RedactingScrubSentinel`.
- `DiffUnifiedLines_ProducesContextualHunks_ForPlainTextConfigs`.

- [ ] **Step 2: Run test to verify failure**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Diff.SemanticDiffEngineTests`
Expected: FAIL.

- [ ] **Step 3: Implement `DiffModels.cs`, `SemanticNormalizer.cs`, and `SemanticDiffEngine.cs`**

- Parse JSONC (`JsonDocumentOptions` allowing comments/trailing commas), strip `ExcludeKeys` glob/dotted paths, recursively sort object keys for canonical output.
- Normalize `.ini` (sorted sections/keys excluding `ExcludeSections` and `Section/Key` patterns), `.xml` (canonical sorted attributes/elements), Registry JSON trees (excluding `ExcludeValues`), and SQLite KV JSON maps.
- Compute LCS-based unified contextual diff for `PlainText`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Diff.SemanticDiffEngineTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Core/Diff/ tests/AppCapsule.Core.Tests/Diff/
git commit -m "feat(core): add noise-filtered semantic normalizer and diff engine"
```

---

### Task 6: Core Source/Hook Contracts, Channel Resolver & 8 Engine Primitives (with JSONC Span Patcher)

**Files:**
- Create: `src/AppCapsule.Core/Sources/ICaptureSource.cs`
- Create: `src/AppCapsule.Core/Hooks/ICustomAdapterHook.cs`
- Create: `src/AppCapsule.Core/Primitives/IAdapterPrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/ChannelResolver.cs`
- Create: `src/AppCapsule.Core/Primitives/FileGlobPrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/JsoncSpanPatcher.cs`
- Create: `src/AppCapsule.Core/Primitives/JsonSubsetPrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/IniSectionPrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/XmlXPathPrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/RegistrySubtreePrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/SqliteKvPrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/CliInventoryPrimitive.cs`
- Create: `src/AppCapsule.Core/Primitives/PathRewritePrimitive.cs`
- Test: `tests/AppCapsule.Core.Tests/Primitives/JsoncSpanPatcherTests.cs`
- Test: `tests/AppCapsule.Core.Tests/Primitives/ChannelResolverTests.cs`
- Test: `tests/AppCapsule.Core.Tests/Primitives/PrimitivesTests.cs`

**Interfaces:**
- Consumes: `AdapterManifest`, `AdapterItem`, `RestoreMode` (Task 2); `PathTokenizer`, `VolumeRemapper`, `KnownFolderToken`, `KnownVolumeInfo`, `SecretScanner` (Task 4); `SemanticNormalizer` (Task 5).
- Produces:
  - `SourceKind` (`Live`, `OfflineDrive`), `RegistryRoot` (`Hkcu`, `Hklm`), `RegistryValueKind` (`String`, `ExpandString`, `DWord`, `QWord`, `MultiString`, `Binary`), `RegistryValueEntry(string Name, RegistryValueKind Kind, string ValueData)`
  - `RegistryTreeSnapshot(string RootPath, IReadOnlyDictionary<string, IReadOnlyList<RegistryValueEntry>> Keys)`
  - `InstalledChannelInfo(string ChannelName, string RootPath, string? DetectedVersion, string? MsixPackageFamily = null)`
  - `CliExecutionResult(int ExitCode, string StdOut, string StdErr, bool SkippedOffline)`
  - `ICaptureSource`: `SourceKind`, `MachineRecord GetMachineMetadata()`, `IReadOnlyList<string> DiscoverUsers()`, `string? ResolveKnownFolder(KnownFolderToken token, string? channel = null)`, `IReadOnlyList<KnownVolumeInfo> GetFixedVolumes()`, `bool FileExists(string path)`, `Stream OpenRead(string path)`, `IEnumerable<string> EnumerateFiles(string root, string includeGlob)`, `RegistryTreeSnapshot? ReadRegistrySubtree(RegistryRoot root, string subKeyPath, string? msixPackageFamily = null)`, `byte[] ReadSqliteDatabaseBytes(string dbPath)`, `Task<CliExecutionResult> RunCliAsync(string executable, string args, CancellationToken ct)`, `IReadOnlyList<InstalledChannelInfo> DetectChannels(AdapterManifest manifest)`
  - `ICustomAdapterHook`: `string HookId { get; }`, `Task<PrimitiveCaptureResult> CaptureAsync(AdapterManifest manifest, AdapterItem item, ICaptureSource source, TokenizationContext tokenization, CancellationToken ct)`, `Task<RestoreStageResult> StageRestoreAsync(AdapterManifest manifest, AdapterItem item, IReadOnlyList<CapturedPayload> payloads, ICaptureSource targetSource, IReadOnlyDictionary<string, string> volumeRoots, CancellationToken ct)`
  - `IAdapterPrimitive`: `PrimitiveType Type { get; }`, `Task<PrimitiveCaptureResult> CaptureAsync(...)`, `Task<RestoreStageResult> StageRestoreAsync(...)`
  - `ChannelResolver`: `ChannelResolutionResult ResolveForCapture(AdapterManifest manifest, ICaptureSource source)`, `ChannelResolutionResult ResolveForRestore(AdapterManifest manifest, ICaptureSource targetSource, bool preseedMissing)`
  - `JsoncSpanPatcher`: `static string Patch(string targetJsonc, string capturedJsonSubset)`
  - `FileGlobPrimitive.MaxDefaultFileBytes = 52_428_800`

- [ ] **Step 1: Write failing tests pinning Review Focus #1, Review Focus #3, `50 MiB` cap, and MSIX guard**

- `JsoncSpanPatcherTests.Patch_PreservesJsoncCommentsTrailingCommasAndTargetSecrets_WhenValueIsScrubSentinel`: verifies `// user comment`, trailing commas, uncaptured keys, and an existing `"apiToken": "live-secret"` survive when patched with a subset containing `"apiToken": "[SCRUBBED_BY_APPCAPSULE]"` and updated `"editor.fontSize": 16`.
- `ChannelResolverTests.ResolveForRestore_NeverPreseedsMsixPackages_WhenUninstalled`: verifies `preseedMissing: true` resolves default roots for Win32/Scoop/Portable while flagging MSIX-only apps `RequiresPackageInstall = true`.
- `PrimitivesTests`:
  - `FileGlobPrimitive_RejectsFileOver50MiB_UnlessAllowLargeAssetsTrue`
  - `SqliteKvPrimitive_MergeRestore_ProducesTargetedUpsertInstructionsAndPreservesLocalRows`
  - `IniSectionPrimitive_MergeRestore_PreservesCommentsAndUncapturedSections`
  - `XmlXPathPrimitive_MergeRestore_UpdatesMatchedNodesWithoutWipingSiblings`

- [ ] **Step 2: Run tests to verify failure**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class "AppCapsule.Core.Tests.Primitives.JsoncSpanPatcherTests|AppCapsule.Core.Tests.Primitives.ChannelResolverTests|AppCapsule.Core.Tests.Primitives.PrimitivesTests"`
Expected: FAIL.

- [ ] **Step 3: Implement contracts, `ChannelResolver`, `JsoncSpanPatcher`, and all 8 primitives**

- Implement `JsoncSpanPatcher` using `Utf8JsonReader` (`CommentHandling.Skip`, `AllowTrailingCommas = true`) to record exact UTF-8 byte spans for every property in `targetJsonc`; update matched non-sentinel spans in-place, skip properties whose captured value is `SecretScanner.ScrubSentinel`, and insert missing properties before the closing `}` preserving surrounding formatting/comments.
- `FileGlobPrimitive` logs a `Partial` warning and skips files exceeding `52_428_800` bytes unless `allowLargeAssets: true`.
- `SqliteKvPrimitive` calls `source.ReadSqliteDatabaseBytes(dbPath)` and exports configured key prefixes; on restore in `merge` mode, emits targeted `SqliteUpsertBatch` instructions rather than overwriting the target `.db`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class "AppCapsule.Core.Tests.Primitives.JsoncSpanPatcherTests|AppCapsule.Core.Tests.Primitives.ChannelResolverTests|AppCapsule.Core.Tests.Primitives.PrimitivesTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Core/Sources/ src/AppCapsule.Core/Hooks/ src/AppCapsule.Core/Primitives/ tests/AppCapsule.Core.Tests/Primitives/
git commit -m "feat(core): add source/hook contracts, channel resolver, JSONC patcher, and 8 primitives"
```

---

### Task 7: Capture Orchestrator, Restore Planner & Transactional Atomic Restore (`IRestoreTransaction`)

**Files:**
- Create: `src/AppCapsule.Core/Engine/EngineModels.cs`
- Create: `src/AppCapsule.Core/Engine/IRestoreTarget.cs`
- Create: `src/AppCapsule.Core/Engine/TxJournal.cs`
- Create: `src/AppCapsule.Core/Engine/CaptureOrchestrator.cs`
- Create: `src/AppCapsule.Core/Engine/RestorePlanner.cs`
- Create: `src/AppCapsule.Core/Engine/RestoreTransactionCoordinator.cs`
- Test: `tests/AppCapsule.Core.Tests/Engine/CaptureOrchestratorTests.cs`
- Test: `tests/AppCapsule.Core.Tests/Engine/RestoreTransactionTests.cs`

**Interfaces:**
- Consumes: `AdapterManifest` (Task 2), `VaultRepository`, `BlobStore`, `SnapshotBundle` (Task 3), `VolumeRemapper`, `SecretScanner` (Task 4), `SemanticDiffEngine` (Task 5), `ICaptureSource`, `ICustomAdapterHook`, `IAdapterPrimitive`, `ChannelResolver` (Task 6).
- Produces:
  - `RestoreTargetLockInfo(int Pid, string ProcessName, string AppName, string LockedPath)`
  - `IRestoreTarget`: `bool IsCurrentProcessElevated()`, `IReadOnlyList<RestoreTargetLockInfo> InspectLocks(IReadOnlyList<string> filePaths)`, `Task<bool> TryGracefulCloseAsync(IReadOnlyList<int> pids, TimeSpan timeout, CancellationToken ct)`, `Task WriteFileAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)`, `Task DeleteFileIfExistsAsync(string targetPath, CancellationToken ct)`, `Task ApplyRegistryTreeAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot tree, RestoreMode mode, CancellationToken ct)`, `Task RestoreRegistryFromSnapshotAsync(RegistryRoot root, string subKeyPath, RegistryTreeSnapshot? previousTree, CancellationToken ct)`, `Task UpsertSqliteKvAsync(string dbPath, IReadOnlyDictionary<string, string?> entries, CancellationToken ct)`
  - `ElevationRequiredException(IReadOnlyList<string> ElevatedAdapterIds)`
  - `CaptureOrchestrator`: `Task<SnapshotBundle> CaptureAsync(CaptureRequest request, CancellationToken ct = default)`
  - `RestorePlanner`: `Task<RestorePlan> PlanAsync(RestorePlanRequest request, CancellationToken ct = default)`
  - `RestoreTransactionCoordinator`: `Task<RestoreExecutionResult> ExecuteAsync(RestorePlan plan, CancellationToken ct = default)`, `Task<RestoreExecutionResult> RollbackAsync(string? txId = null, CancellationToken ct = default)`

- [ ] **Step 1: Write failing tests pinning Review Focus #4 & Review Focus #5**

- `RestoreTransactionTests.ExecuteAsync_WhenApplyFailsMidway_AutomaticallyRollsBackToPreRestoreUndo`: mocks `IRestoreTarget` so the 2nd file write succeeds, a registry tree mutates, and the 3rd write throws `IOException`; asserts `RollbackAsync` runs automatically, files/registry revert to exact pre-restore contents, and `tx/<txId>.json` ends in `TxStatus.RolledBack`.
- `RestoreTransactionTests.ExecuteAsync_NonElevatedWithElevatedAdapter_ThrowsElevationRequiredWithoutMutatingDisk`: verifies `ElevationRequiredException` is thrown before `pre_restore_undo` or disk writes, and `skipElevated: true` proceeds with user-scoped items cleanly.
- `RestoreTransactionTests.ExecuteAsync_LockedTargetWithoutCloseApps_AbortsWithLockList`.
- `CaptureOrchestratorTests.CaptureAsync_PopulatesRawAndNormalizedHashes_AndChecklist`.

- [ ] **Step 2: Run tests to verify failure**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class "AppCapsule.Core.Tests.Engine.CaptureOrchestratorTests|AppCapsule.Core.Tests.Engine.RestoreTransactionTests"`
Expected: FAIL.

- [ ] **Step 3: Implement `EngineModels`, `IRestoreTarget`, `TxJournal`, `CaptureOrchestrator`, `RestorePlanner`, and `RestoreTransactionCoordinator`**

- Enforce the exact 5-phase restore lifecycle from Spec §8.5:
  1. Validate blob checksums, unresolved volumes, locks (`InspectLocks`), elevation requirements, and compatibility warnings.
  2. Capture `SnapshotKind.PreRestoreUndo` snapshot of every existing target file/registry tree before touching disk.
  3. Stage detokenized/merged bytes into `vault/staging/<txId>/` and verify staged SHA-256s.
  4. Write `TxStatus.Applying` journal → execute atomic file swaps, registry updates, and SQLite KV upserts.
  5. Mark `TxStatus.Committed` and clean staging dir; on *any* error in Phase 4, run `RollbackAsync(txId)` automatically and mark `TxStatus.RolledBack`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class "AppCapsule.Core.Tests.Engine.CaptureOrchestratorTests|AppCapsule.Core.Tests.Engine.RestoreTransactionTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Core/Engine/ tests/AppCapsule.Core.Tests/Engine/
git commit -m "feat(core): add capture orchestrator, restore planner, and transactional rollback"
```

---

### Task 8: `AppCapsule.Windows` Live Platform Layer & System Hooks

**Files:**
- Create: `src/AppCapsule.Windows/LiveWindowsSource.cs`
- Create: `src/AppCapsule.Windows/WindowsRestoreTarget.cs`
- Create: `src/AppCapsule.Windows/RestartManagerLockInspector.cs`
- Create: `src/AppCapsule.Windows/MsixPackageInspector.cs`
- Create: `src/AppCapsule.Windows/SqliteOnlineBackupHelper.cs`
- Create: `src/AppCapsule.Windows/WindowsHookRegistry.cs`
- Create: `src/AppCapsule.Windows/Hooks/VsCodeExtensionsHook.cs`
- Create: `src/AppCapsule.Windows/Hooks/WindowsFontsHook.cs`
- Create: `src/AppCapsule.Windows/Hooks/WindowsEnvPathHook.cs`
- Create: `src/AppCapsule.Windows/Hooks/WindowsScheduledTasksHook.cs`
- Create: `src/AppCapsule.Windows/Hooks/SshFingerprintHook.cs`
- Create: `src/AppCapsule.Windows/Hooks/DevPackagesInventoryHook.cs`
- Create: `src/AppCapsule.Windows/Hooks/WingetDscV3Exporter.cs`
- Test: `tests/AppCapsule.Windows.Tests/RestartManagerTests.cs`
- Test: `tests/AppCapsule.Windows.Tests/MsixPackageInspectorTests.cs`
- Test: `tests/AppCapsule.Windows.Tests/SqliteOnlineBackupTests.cs`
- Test: `tests/AppCapsule.Windows.Tests/LiveRegistryRoundTripTests.cs`
- Test: `tests/AppCapsule.Windows.Tests/WindowsEnvPathHookTests.cs`
- Test: `tests/AppCapsule.Windows.Tests/WingetDscV3ExporterTests.cs`

**Interfaces:**
- Consumes: `ICaptureSource`, `ICustomAdapterHook` (Task 6), `IRestoreTarget` (Task 7), `CsWin32` APIs (`NativeMethods.txt`).
- Produces:
  - `LiveWindowsSource(string? targetUsername = null)` implementing `ICaptureSource`
  - `WindowsRestoreTarget` implementing `IRestoreTarget`
  - `MsixPackageInspector`: `IReadOnlyList<InstalledChannelInfo> DiscoverPackages(string localAppDataPackagesDir)`, `RegistryTreeSnapshot? ReadMsixRegistryDat(string packageRootDir, string subKeyPath)`
  - `SqliteOnlineBackupHelper.BackupDatabaseToBytes(string dbPath) -> byte[]`
  - `WindowsHookRegistry.CreateDefault() -> IReadOnlyDictionary<string, ICustomAdapterHook>`
  - `WingetDscV3Exporter.GenerateDscV3Yaml(IReadOnlyList<string> wingetIds) -> string`

- [ ] **Step 1: Write failing Windows integration tests**

- `RestartManagerTests`: opens an exclusive `FileStream` on a temp file in the current process and asserts `RestartManagerLockInspector.InspectLocks` detects `Environment.ProcessId`.
- `MsixPackageInspectorTests`: verifies discovering synthetic/live `%LOCALAPPDATA%\Packages\<PFN>\LocalState` folders and verifies `ReadMsixRegistryDat` returns `null` gracefully when `Helium\User.dat` is absent or inaccessible, and reads keys when present via `RegLoadAppKey`.
- `SqliteOnlineBackupTests` *(pins Review Focus #3)*: creates a live WAL-mode SQLite DB, writes uncommitted WAL transactions while holding an open connection, runs `SqliteOnlineBackupHelper.BackupDatabaseToBytes`, opens the copied DB cleanly, and verifies all rows match.
- `LiveRegistryRoundTripTests`: captures and restores an isolated `HKCU\Software\AppCapsule_Test_<guid>` key (deleted in `finally`/`Dispose`), testing `REG_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_MULTI_SZ`, and `REG_BINARY`.
- `WindowsEnvPathHookTests`: verifies case-insensitive, trailing-slash-normalized deduplicated `PATH` merge without dropping existing segments.
- `WingetDscV3ExporterTests`: asserts output contains `$schema: https://aka.ms/dsc/schemas/v3/bundled/config/document.json`, `identifier: dscv3`, and `type: Microsoft.WinGet/Package`.

- [ ] **Step 2: Run tests to verify failure**

Run: `dotnet test tests/AppCapsule.Windows.Tests`
Expected: FAIL.

- [ ] **Step 3: Implement `AppCapsule.Windows` live platform services and all 7 hooks**

- `RestartManagerLockInspector`: `PInvoke.RmStartSession` / `RmRegisterResources` / `RmGetList` / `RmEndSession`.
- `MsixPackageInspector`: inspects `%LOCALAPPDATA%\Packages\*` + `SystemAppData\Helium\User.dat` via `PInvoke.RegLoadAppKey(..., REG_SAM_FLAGS.KEY_READ, REG_CREATE_DISPOSITION / REG_PROCESS_APPKEY, 0)` on a temp copy when needed.
- `WindowsFontsHook`: `%LOCALAPPDATA%\Microsoft\Windows\Fonts` + `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts` + `PInvoke.AddFontResourceEx` (no elevation required).
- `SshFingerprintHook`: captures `~/.ssh/config`, `~/.ssh/known_hosts`, `*.pub`, and SHA-256 public-key fingerprints without storing raw private keys in Milestone 1.
- `DevPackagesInventoryHook`: gracefully skips missing package managers (`scoop`, `choco`, `npm`, `pipx`, `cargo`, `dotnet`) and emits `packages/dev-tools.json` + `winget/config.winget`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Windows.Tests`
Expected: PASS (`0` compiler warnings).

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Windows/ tests/AppCapsule.Windows.Tests/
git commit -m "feat(windows): implement live source, Restart Manager, MSIX, WAL backup, and hooks"
```

---

### Task 9: Starter Adapters (12 Apps + 8 System Manifests) & Verification Suite

**Files:**
- Create: `adapters/apps/obs-studio.yaml`, `notepadplusplus.yaml`, `powertoys.yaml`, `windows-terminal.yaml`, `git.yaml`, `vscode.yaml`, `powershell.yaml`, `7zip.yaml`, `everything.yaml`, `sharex.yaml`, `equalizer-apo.yaml`, `putty.yaml`
- Create: `adapters/system/system-fonts.yaml`, `system-env-path.yaml`, `system-explorer-tweaks.yaml`, `system-wsl.yaml`, `system-hosts.yaml`, `system-startup-tasks.yaml`, `system-ssh-safe.yaml`, `system-dev-packages.yaml`
- Modify: `src/AppCapsule.Cli/AppCapsule.Cli.csproj`
- Test: `tests/AppCapsule.Core.Tests/Adapters/BuiltInAdaptersTests.cs`

**Interfaces:**
- Consumes: `AdapterLoader`, `AdapterValidator` (Task 2), registered `HookId` set (Task 8).
- Produces: Validated `adapters/apps/` (`12` manifests) and `adapters/system/` (`8` manifests) copied to `AppCapsule.Cli` output (`PreserveNewest`).

- [ ] **Step 1: Write failing test `BuiltInAdaptersTests.cs`**

Asserts `AdapterLoader.LoadAll(builtInDir)` loads `12` app manifests + `8` system manifests, every manifest passes `AdapterValidator.Validate` against registered hook IDs, `obs-studio` excludes `**/service.json`, `sharex` excludes `UploadersConfig.json`, `windows-terminal` declares both `msix` and `scoop` channels, and `system-hosts` / `equalizer-apo` mark `requiresElevation: true`.

- [ ] **Step 2: Run test to verify failure**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Adapters.BuiltInAdaptersTests`
Expected: FAIL — adapter YAML files missing.

- [ ] **Step 3: Author the 20 declarative YAML manifests and configure `.csproj` copy rule**

Follow Spec §7 schema and §8.7 system definitions (`$PROFILE` for PowerShell, `HKCU\Software\7-Zip`, `HKCU\Software\SimonTatham\PuTTY\Sessions`, Explorer tweaks `HideFileExt`/`Hidden`/`LongPathsEnabled`), and include `<None Include="..\..\adapters\**\*.yaml" CopyToOutputDirectory="PreserveNewest" LinkBase="adapters" />` in `AppCapsule.Cli.csproj`.

- [ ] **Step 4: Run test to verify pass**

Run: `dotnet test tests/AppCapsule.Core.Tests --filter-class AppCapsule.Core.Tests.Adapters.BuiltInAdaptersTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add adapters/ src/AppCapsule.Cli/AppCapsule.Cli.csproj tests/AppCapsule.Core.Tests/Adapters/BuiltInAdaptersTests.cs
git commit -m "feat(adapters): add 12 starter app manifests and 8 Windows system adapters"
```

---

### Task 10: `AppCapsule.Cli` (`capsule.exe`) Commands (`System.CommandLine 2.0` + `Spectre.Console`)

**Files:**
- Create: `src/AppCapsule.Cli/ExitCodes.cs`
- Create: `src/AppCapsule.Cli/CompositionRoot.cs`
- Create: `src/AppCapsule.Cli/Rendering/ConsoleRenderers.cs`
- Create: `src/AppCapsule.Cli/Commands/ScanCommand.cs`
- Create: `src/AppCapsule.Cli/Commands/CaptureCommand.cs`
- Create: `src/AppCapsule.Cli/Commands/SnapshotsCommand.cs`
- Create: `src/AppCapsule.Cli/Commands/DiffCommand.cs`
- Create: `src/AppCapsule.Cli/Commands/RestoreCommand.cs`
- Create: `src/AppCapsule.Cli/Commands/UndoCommand.cs`
- Create: `src/AppCapsule.Cli/Commands/DriftCommand.cs`
- Modify: `src/AppCapsule.Cli/Program.cs`
- Test: `tests/AppCapsule.Windows.Tests/Cli/CliCommandTests.cs`

**Interfaces:**
- Consumes: `CaptureOrchestrator`, `RestorePlanner`, `RestoreTransactionCoordinator`, `ElevationRequiredException` (Task 7); `LiveWindowsSource`, `WindowsRestoreTarget`, `WindowsHookRegistry` (Task 8); built-in `adapters/` (Task 9).
- Produces:
  - `ExitCodes` (`Success = 0`, `Error = 1`, `ValidationFailed = 2`, `ElevationRequired = 5`)
  - `Program.BuildRootCommand(Func<string?, string?, CompositionRoot>? factory = null) -> RootCommand` supporting global `--vault` (`APPCAPSULE_VAULT`) and `--target-user`, plus the 7 Milestone 1 verbs:
    - `scan [--profile <name>]`
    - `capture [--profile <name>] [--apps a,b] [--label "..."] [--pin]`
    - `snapshots [--profile <name>]`
    - `diff <snapA> [snapB|live]`
    - `restore <snap> [--dry-run] [--apps a,b] [--preseed-missing] [--skip-elevated] [--map-volume K=V] [--close-apps] [--yes]`
    - `undo [txId]`
    - `drift [--profile <name>] [--json]`

- [ ] **Step 1: Write failing CLI tests in `CliCommandTests.cs` (referencing `AppCapsule.Cli`)**

Tests `RootCommand.Parse(...).InvokeAsync()` with an isolated `--vault <tempDir>`:
- `Scan_And_CaptureWithPin_And_Snapshots_ExitZero_AndPrintDeduplicationSummary`
- `Restore_NonElevatedTargetingElevatedItem_ExitsWithCode5` *(pins Review Focus #5 CLI gate)*
- `Drift_JsonFlag_OutputsValidMachineReadableJson`

- [ ] **Step 2: Run tests to verify failure**

Run: `dotnet test tests/AppCapsule.Windows.Tests --filter-class AppCapsule.Windows.Tests.Cli.CliCommandTests`
Expected: FAIL.

- [ ] **Step 3: Implement `ExitCodes`, `CompositionRoot`, `ConsoleRenderers`, 7 command handlers, and `Program.cs`**

Use `System.CommandLine` `2.0.0` `Option<T>` / `Argument<T>` + `SetAction(async (parseResult, ct) => ...)` and `parseResult.GetValue(...)`, rendering `Spectre.Console` tables cleanly (and clean JSON stdout under `--json`). Catch `ElevationRequiredException` in `RestoreCommand` and return `ExitCodes.ElevationRequired` (`5`).

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test tests/AppCapsule.Windows.Tests --filter-class AppCapsule.Windows.Tests.Cli.CliCommandTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/AppCapsule.Cli/ tests/AppCapsule.Windows.Tests/Cli/
git commit -m "feat(cli): implement capsule.exe commands with System.CommandLine 2.0 and Spectre.Console"
```

---

### Task 11: End-to-End MVP Round-Trip Test & Single-File Portable Publish Verification

**Files:**
- Create: `.gitignore`
- Create: `tests/AppCapsule.Windows.Tests/Integration/EndToEndCliRoundTripTests.cs`

**Interfaces:**
- Consumes: Complete `AppCapsule.Core`, `AppCapsule.Windows`, `AppCapsule.Cli` (Tasks 1–10).
- Produces: Verified end-to-end Milestone 1 MVP (`scan → capture → noise-edit drift (0) → semantic-edit diff → restore --dry-run → restore --yes → undo`) and verified self-contained portable single-file `capsule.exe`.

- [ ] **Step 1: Write E2E test `EndToEndCliRoundTripTests.cs`**

Uses a temp vault, temp custom adapter targeting a temp JSONC config (with comments + secret-eligible key) + isolated `HKCU\Software\AppCapsule_E2E_<guid>` key (deleted in `finally`). Verifies:
1. `capture` creates snapshot 1.
2. Changing only an excluded noise key + JSONC comment leaves `drift` reporting `0` drifted entries.
3. Changing a real setting causes `diff <snap1> live` to report the exact modified dotted key.
4. `restore <snap1> --dry-run` does not mutate disk/registry.
5. `restore <snap1> --yes` restores exact snapshot 1 values while preserving JSONC comments and creates a `pre_restore_undo` snapshot.
6. `undo` restores the pre-restore state cleanly.

- [ ] **Step 2: Run full solution test suite**

Run: `dotnet test AppCapsule.slnx`
Expected: ALL tests in `AppCapsule.Core.Tests` and `AppCapsule.Windows.Tests` pass with `0` skipped assertions.

- [ ] **Step 3: Verify AOT analyzer build (`Core`) & portable single-file `capsule.exe` publish**

Run:
```powershell
dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true
dotnet publish src/AppCapsule.Cli/AppCapsule.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o artifacts/publish-m1
./artifacts/publish-m1/capsule.exe --help
```
Expected: `AppCapsule.Core` reports `0` trimming/AOT warnings; `artifacts/publish-m1/capsule.exe --help` exits `0` cleanly (`artifacts/`, `bin/`, `obj/` excluded by `.gitignore`).

- [ ] **Step 4: Commit final E2E test and `.gitignore`**

```powershell
git add .gitignore tests/AppCapsule.Windows.Tests/Integration/EndToEndCliRoundTripTests.cs
git commit -m "test(e2e): verify full Milestone 1 capture/diff/restore/undo cycle and single-file publish"
```

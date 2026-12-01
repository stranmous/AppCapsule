# Coding & Security Standards

## C# 14 & .NET 10 Conventions

- **Warnings as Errors:** `Directory.Build.props` sets `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` and `<Nullable>enable</Nullable>`. Resolve all compiler, nullability, and AOT/trimming warnings cleanly—never suppress warnings without an explicit technical justification.
- **Central Package Management:** All NuGet versions live in `Directory.Packages.props`. Project `.csproj` files list `<PackageReference Include="..." />` without `Version="..."`.
- **Single-Responsibility Files:** Keep files focused with small, shallow-nested helpers and early returns. Never duplicate parsing, normalization, or path-rewriting logic across primitives.
- **No Swallowed Exceptions:** Handle expected I/O, lock, or format errors explicitly—surface structured `warnings` / `ValidationResult` / `ElevationRequiredException` or roll back the restore transaction cleanly.

## `AppCapsule.Core` AOT Rules

- **Zero Win32 / OS Coupling:** Never reference `Microsoft.Win32.Registry`, `CsWin32`, or `System.Windows.*` inside `AppCapsule.Core`. Use `ICaptureSource`, `IRestoreTarget`, and `ICustomAdapterHook`.
- **Source-Generated Serialization Only:**
  - YAML: `[YamlStaticContext]` + `StaticDeserializerBuilder` / `StaticSerializerBuilder`.
  - JSON: `[JsonSerializable]` + `JsonSerializerContext` or `Utf8JsonReader`/`Utf8JsonWriter`. Never call reflection-based `JsonSerializer.Serialize<T>(obj)` without a `JsonTypeInfo<T>` or `JsonSerializerContext`.

## Restore, Elevation & Secret Invariants

- **Atomic File Writes:** Stage into temp files on the target volume before swapping (`File.Replace` / `File.Move(..., overwrite: true)`). Never partially truncate a live config file.
- **Pre-Restore Snapshot:** `RestoreTransactionCoordinator` must persist a complete `SnapshotKind.PreRestoreUndo` snapshot before Phase 4 mutations begin, and automatically roll back on any Phase 4 exception.
- **Registry Cleanup in Tests:** Any test creating registry keys in `HKCU` must isolate under `HKCU\Software\AppCapsule_*_<Guid>` and remove the subtree unconditionally on teardown.
- **TDD Discipline:** Every behavioral change starts with a failing xUnit v3 test (`RED`), minimal implementation (`GREEN`), refactor, and focused verification before full-suite run (`dotnet test AppCapsule.slnx`).

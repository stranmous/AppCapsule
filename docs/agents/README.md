# Agent Onboarding & Workflow Guide

This guide orients coding and review subagents working in `AppCapsule`.

## Global Constraints (Authoritative)

- **Target OS:** Windows 10 (`19041+`) and Windows 11 (`22H2–26H2`), x64.
- **Compiler & SDK:** `.NET 10 LTS`, C# 14, `<Nullable>enable</Nullable>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.
- **AOT & Packaging Boundary:** `<IsAotCompatible>true</IsAotCompatible>` on `src/AppCapsule.Core` (zero unannotated runtime reflection; static `YamlDotNet` `[YamlStaticContext]` + `System.Text.Json` source generators); self-contained `PublishSingleFile=true` (`IncludeNativeLibrariesForSelfExtract=true`) for `src/AppCapsule.Cli`.
- **Dependencies:** Permissive OSI licenses only (MIT, Apache-2.0, BSD-2/3-Clause, Public Domain); no GPL/AGPL packages. Pin versions centrally in `Directory.Packages.props`.
- **File Size Guardrail:** `50 MiB` (`52_428_800` bytes) default cap per `file-glob` item unless `allowLargeAssets: true`.
- **Elevation:** Standard-user default; non-elevated `capsule restore` touching elevated targets must fail fast with exit code `5` (`ElevationRequired`) unless `--skip-elevated` is passed; never overwrite targets without preview + `pre_restore_undo` snapshot.
- **Secret Hygiene:** Never emit DPAPI blobs (`01 00 00 00 D0 8C 9D DF 01 15 D1 11 8C 7A 00 C0 4F C2 97 EB` raw/Base64), Chromium `v10`/`v11`/`v20`, or raw PEM private keys into unencrypted captures; scrub structured secrets to `[SCRUBBED_BY_APPCAPSULE]` and emit `PostRestoreChecklist` entries.
- **Test Runner:** `xunit.v3` + `xunit.v3.mtp-v2` (`<OutputType>Exe</OutputType>`, `<UseMicrosoftTestingPlatformRunner>true</UseMicrosoftTestingPlatformRunner>`, `global.json` `"test": { "runner": "Microsoft.Testing.Platform" }`).

## Repository Layout

- `src/AppCapsule.Core/` — Platform-agnostic engine (`net10.0`, AOT-strict)
- `src/AppCapsule.Windows/` — Windows internals & hooks (`net10.0-windows10.0.19041.0`)
- `src/AppCapsule.Cli/` — `capsule.exe` CLI (`System.CommandLine 2.0` + `Spectre.Console`)
- `adapters/schema/`, `adapters/apps/`, `adapters/system/` — Declarative YAML manifests
- `tests/AppCapsule.Core.Tests/`, `tests/AppCapsule.Windows.Tests/` — xUnit v3 test suites
- `docs/` — Architecture, adapter authoring, specs, implementation plans, and agent docs

## Verified Windows & .NET 10 Pitfalls

1. **Git Bash vs. WSL `bash`:** `C:\WINDOWS\system32\bash.exe` invokes WSL. Always call `"C:\Program Files\Git\bin\bash.exe"` when running bash scripts in `.gemini/config/plugins/superpowers/...`.
2. **System.CommandLine `2.0.0` API:** `.Handler` is removed in `2.0.0`. Use `command.SetAction(parseResult => ...)` or `command.SetAction(async (parseResult, ct) => ...)` and retrieve values via `parseResult.GetValue(optionOrArg)`.
3. **xunit.v3 + Microsoft.Testing.Platform:** Test `.csproj` files are standalone executables (`<OutputType>Exe</OutputType>`) referencing `xunit.v3` + `xunit.v3.mtp-v2`—do **not** add `Microsoft.NET.Test.Sdk` or `xunit.runner.visualstudio`.
4. **YamlDotNet Static AOT:** Register every YAML-deserialized class/record/enum inside a `partial class` decorated with `[YamlStaticContext]` and `[YamlSerializable(typeof(...))]` inheriting `YamlDotNet.Serialization.StaticContext`, and deserialize via `StaticDeserializerBuilder`.
5. **Isolated Windows Tests:** Registry tests must target unique keys under `HKCU\Software\AppCapsule_Test_*` and delete them in `Dispose`/`finally`. File/vault tests must use unique temp directories cleaned on teardown.

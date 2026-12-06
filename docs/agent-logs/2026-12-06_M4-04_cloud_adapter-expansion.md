# `M4-04`: Built-In Adapter Catalog Expansion (+8 Apps -> 30 Total)

## Who & When

- **Task ID:** `M4-04`
- **Agent:** `cloud`
- **Branch:** `cloud/M4-04-adapter-expansion`
- **Commit Hash(es):** `dffd801` *(plus audit-log commit on this branch)*
- **Date/Time (UTC):** `2026-12-06T15:42:55Z`

## Where

- **Added:**
  - `adapters/apps/alacritty.yaml`
  - `adapters/apps/autohotkey.yaml`
  - `adapters/apps/cursor.yaml`
  - `adapters/apps/flow-launcher.yaml`
  - `adapters/apps/oh-my-posh.yaml`
  - `adapters/apps/starship.yaml`
  - `adapters/apps/wezterm.yaml`
  - `adapters/apps/windsurf.yaml`
  - `tests/AppCapsule.Core.Tests/Adapters/ExpandedAdaptersRoundTripTests.cs`
  - `docs/agent-logs/2026-12-06_M4-04_cloud_adapter-expansion.md`
- **Modified:**
  - `tests/AppCapsule.Core.Tests/Adapters/BuiltInAdaptersTests.cs` *(updated counts `12 -> 20` apps and `22 -> 30` total built-in manifests)*
  - `README.md` *(updated built-in adapter inventory to `30 Manifests` / `20 Applications`)*
  - `docs/architecture.md` *(updated built-in adapter count to `30 Built-In YAML Adapters` / `20 apps`)*
- **Deleted:**
  - *(none — `TASK_BOARD.md`, `AppCapsule.slnx`, and `src/**` left untouched)*

## What & How (Implementation Notes)

- Added 8 declarative YAML app adapters under `adapters/apps/` using strictly existing built-in engine primitives (`json-subset` with `merge` and `file-glob` with `replace`), zero new custom hooks, `requiresElevation: false`, and strict cache/history/credential exclusions:
  1. `cursor.yaml` (`Cursor IDE`, `win32`/`portable`): `%APPDATA%/Cursor/User/settings.json` (`json-subset` merge) + `keybindings.json`, `tasks.json`, `mcp.json`, `snippets/**/*`, `profiles/**/*` excluding `globalStorage`, `workspaceStorage`, `History`, `Cache`, `CachedData`, `*token*`, `*secret*`.
  2. `windsurf.yaml` (`Windsurf IDE`, `win32`/`portable`): `%APPDATA%/Windsurf/User/settings.json` (`json-subset` merge) + `keybindings.json`, `tasks.json`, `snippets/**/*`, `profiles/**/*` excluding storage/caches/tokens/secrets.
  3. `starship.yaml` (`Starship Prompt`, `win32`/`scoop`/`portable`): `%USERPROFILE%/.config/starship.toml` and `%APPDATA%/starship.toml`.
  4. `oh-my-posh.yaml` (`Oh My Posh`, `win32`/`msix`/`scoop`): `%LOCALAPPDATA%/oh-my-posh` (`*.omp.json`, `*.omp.yaml`, `*.omp.toml`, `themes/**/*`), excluding caches/logs/tmp.
  5. `autohotkey.yaml` (`AutoHotkey`, `win32`/`scoop`/`portable`): `%USERPROFILE%/Documents/AutoHotkey` (`**/*.ahk`, `**/*.ini`), excluding logs/tmp/Cache.
  6. `flow-launcher.yaml` (`Flow Launcher`, `win32`/`scoop`/`portable`): `%APPDATA%/FlowLauncher/Settings/Settings.json` (`json-subset` merge) + plugin `**/*.json` excluding `Logs`, `Cache`, `QueryHistory.json`, `TopMostRecord.json`, `*Token*`, `*Secret*`.
  7. `alacritty.yaml` (`Alacritty`, `win32`/`scoop`/`portable`): `%APPDATA%/alacritty` (`alacritty.toml`, `alacritty.yml`, `**/*.toml`, `**/*.yml`), excluding logs/tmp.
  8. `wezterm.yaml` (`WezTerm`, `win32`/`scoop`/`portable`): `%USERPROFILE%/.wezterm.lua` and `%USERPROFILE%/.config/wezterm` (`**/*.lua`, `**/*.toml`), excluding logs/tmp/cache.
- Updated `BuiltInAdaptersTests.cs` (`30` total: `20` apps, `8` system, `2` rescue) and added `ExpandedAdaptersRoundTripTests.cs` verifying end-to-end `CaptureOrchestrator` capture, cache/history/storage exclusion, `[SCRUBBED_BY_APPCAPSULE]` secret scrubbing on `cursor`/`windsurf`/`flow-launcher`, and `RestorePlanner` + `RestoreTransactionCoordinator` preseed restore for all 8 adapters.

## Why (Decisions & Trade-offs)

- Used purely declarative `json-subset` and `file-glob` primitives so all 8 adapters work immediately across CLI, Desktop UI, offline Wedge B rescue, and Windows Sandbox verification with zero new C# code or hooks.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | **Passed** (`140 / 140`, `0` failed, `0` skipped — all `30` manifests validated + full 8-adapter round-trip) |
| Desktop Tests | `dotnet test tests/AppCapsule.Desktop.Tests/AppCapsule.Desktop.Tests.csproj` | **Passed** (`10 / 10`, `0` failed, `0` skipped) |
| Core AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | **Passed** (`0 Warning(s), 0 Error(s)`) |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | **Deferred (Cloud Linux)** — verify on Windows host (`antigravity`) |

- **Deferred / Environment Limits (Tracked for `antigravity`):**
  - Run `dotnet test AppCapsule.slnx` on Windows (especially `WindowsHookRegistryAdapterSyncTests` to confirm all 30 manifests sync cleanly on Windows) and reconcile `TASK_BOARD.md` on merge.

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:**
  - Verified every manifest filename stem matches its kebab-case `id` and passes `AdapterValidator.Validate` with `0` errors.
  - Verified `globalStorage`, `workspaceStorage`, `QueryHistory.json`, `.log`, and `.cache` files are excluded during capture, and API keys/OAuth tokens inside `cursor`, `windsurf`, and `flow-launcher` `settings.json` are scrubbed to `[SCRUBBED_BY_APPCAPSULE]`.
- **Follow-up Items:**
  - *(none)*

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `antigravity`
- **Review Date (UTC):** `2026-12-06T15:54:00Z`
- **Verification on Target Host:** `Passed` — Audited all 8 new YAML app manifests (`cursor`, `windsurf`, `starship`, `oh-my-posh`, `autohotkey`, `flow-launcher`, `alacritty`, `wezterm`), updated Windows built-in adapter count assertions (`22 -> 30`, `12 -> 20` apps) in `WindowsHookRegistryAdapterSyncTests.cs` and `CliCommandTests.cs`, and verified full Windows `AppCapsule.slnx` suite + Core Release AOT.
- **Sign-off Notes:** `All 30 built-in manifests validate cleanly against WindowsHookRegistry and AdapterValidator with strict secret/cache exclusions. Approved and merged to main.`

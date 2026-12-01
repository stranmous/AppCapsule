# Declarative Adapter Authoring Guide

AppCapsule adapters live in `adapters/apps/` (application configs), `adapters/system/` (Windows OS & dev toolchains), and `adapters/rescue/` (offline-only extractors, Milestone 2). Custom user overrides placed in `%LOCALAPPDATA%\AppCapsule\vault\custom-adapters\` override built-in adapters by matching `id`.

All manifests validate against `adapters/schema/adapter.schema.json` using `AdapterValidator`.

## Manifest Structure

```yaml
schemaVersion: 1
id: obs-studio                          # Required: unique kebab-case identifier
name: OBS Studio
category: creator                       # dev | creator | utility | browser | system | rescue
supportLevel: verified                  # verified | partial | inventory_only | rescue_only
processesToClose: ["obs64.exe", "obs32.exe"]
requiresElevation: false

channels:
  win32:
    detect:
      wingetId: OBSProject.OBSStudio
      paths: ["%APPDATA%/obs-studio"]
  scoop:
    detect:
      paths: ["%USERPROFILE%/scoop/apps/obs-studio/current/config/obs-studio"]
    rootOverride: "%USERPROFILE%/scoop/apps/obs-studio/current/config/obs-studio"
  portable:
    detect:
      registryKey: "HKCU\\Software\\OBS Studio"

items:
  - id: global-ini
    type: ini-section                   # file-glob | json-subset | ini-section | xml-xpath | registry-subtree | sqlite-kv | cli-inventory | path-rewrite | custom-hook
    restoreMode: merge                  # Default: replace for file-glob, merge for all others
    path: "%APPDATA%/obs-studio/global.ini"
    excludeSections: ["RecentFiles"]
    excludeKeys: ["General/LastVersion", "BasicWindow/geometry"]

  - id: scenes
    type: file-glob
    restoreMode: replace
    path: "%APPDATA%/obs-studio/basic/scenes"
    include: ["*.json"]
    rewritePaths: true
    allowLargeAssets: false             # 50 MiB (52,428,800 bytes) per-file guardrail

  - id: profiles
    type: file-glob
    path: "%APPDATA%/obs-studio/basic/profiles"
    include: ["**/*"]
    exclude: ["**/service.json"]        # Never capture stream keys or OAuth tokens

compatibilityRules:
  - kind: min-app-version
    value: "29.0.0"
    severity: warning

postRestoreNotes:
  - "Re-authenticate streaming OAuth account or enter stream key in Settings -> Stream."
```

## Authoring Rules & Best Practices

1. **Always filter noisy UI/MRU state:** Use `excludeKeys`, `excludeSections`, or `excludeValues` for window geometry, `lastOpened`, timestamps, and telemetry GUIDs so `normalized_sha256` drift checks stay noise-free.
2. **Never capture secrets:** Exclude token/session files via `exclude` globs; `SecretScanner` will still scrub DPAPI blobs, Chromium `v10`/`v11`/`v20` tokens, and sensitive key names (`token`, `secret`, `password`, `apikey`, `oauth`, `private_key`) to `[SCRUBBED_BY_APPCAPSULE]`.
3. **Respect channel portability:** Define `win32`, `msix`, `scoop`, and `portable` probes cleanly. Never fabricate `%LOCALAPPDATA%\Packages\<PFN>` directories for uninstalled MSIX apps.
4. **Keep `file-glob` lean:** Do not set `allowLargeAssets: true` unless large binaries/assets are explicitly intentional and safely bounded.
5. **Preserve comments & live secrets:** Prefer `json-subset` (`restoreMode: merge`), `ini-section`, `xml-xpath`, `registry-subtree`, or `sqlite-kv` over raw `file-glob` replacement when only a subset of keys belongs in the capsule.

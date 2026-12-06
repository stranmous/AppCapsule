# AppCapsule

[![CI](https://github.com/stranmous/AppCapsule/actions/workflows/ci.yml/badge.svg)](https://github.com/stranmous/AppCapsule/actions/workflows/ci.yml)
![.NET 10 LTS](https://img.shields.io/badge/.NET-10%20LTS-512BD4)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)
![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-orange)

**AppCapsule** is a "Time Machine" for your Windows 10/11 apps, dotfiles, and system settings—plus an offline rescue tool for recovering setups from dead Windows drives.

Save your entire workstation configuration into a deduplicated local vault, compare changes over time, export password-protected `.capsule` files (or secret-free Git folders) for a new PC, dry-run restores inside a throwaway **Windows Sandbox** VM, and roll back any change in one click.

![AppCapsule Workstation Dashboard](docs/images/dashboard-dark.png)

---

## Built-In Safety Guarantees

You never have to guess whether clicking a button will modify your PC:

- **100% Read-Only Exploration:** Scanning, comparing save points, previewing restores, inspecting offline drives, and testing in Windows Sandbox **never** modify your live Windows setup.
- **Automatic Undo Before Every Restore:** Every restore automatically saves a `pre_restore_undo` backup of your current files and registry keys first, so you can roll back in one click (`Undo Latest Restore` or `capsule undo latest`).
- **Automatic Secret Scrubbing:** Windows DPAPI blobs, Chromium tokens (`v10`/`v11`/`v20`), and private keys are automatically replaced with `[SCRUBBED_BY_APPCAPSULE]` during unencrypted captures and Git exports.
- **Windows Sandbox Dry-Runs:** Rehearse an entire restore + undo inside an isolated Windows Sandbox VM before touching your real PC.
- **Standard-User Safe:** Runs without Administrator privileges by default. Restores touching admin-only targets (like `HKLM` or `hosts`) are clearly flagged and can be skipped with one checkbox (`--skip-elevated`).

---

## Quick Start

### Option 1: Download Portable Release (No .NET Install Required)
1. Download **`AppCapsule-v1.0.0-win-x64-desktop.zip`** (GUI + bundled CLI) or **`AppCapsule-v1.0.0-win-x64-cli.zip`** (CLI only) from the **[Releases](https://github.com/stranmous/AppCapsule/releases)** page.
2. Extract the ZIP anywhere (even onto a USB rescue drive).
3. Launch **`AppCapsule.Desktop.exe`** for the graphical app, or run **`capsule.exe --help`** in PowerShell / Windows Terminal.

### Option 2: Build from Source
Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) on Windows 10/11 (version 19041+):

```powershell
git clone https://github.com/stranmous/AppCapsule.git
cd AppCapsule
dotnet restore AppCapsule.slnx
dotnet test AppCapsule.slnx
dotnet run --project src/AppCapsule.Desktop/AppCapsule.Desktop.csproj
```

---

## Visual Feature Walkthrough

### 1. Dashboard — One-Click Save Points & Live Status
Give your backup an optional friendly name (like `before-windows-update`), click **Save Backup Now**, and watch space savings, latest save point, and live config drift at a glance. New users get a dismissible 3-step **Quick Start** guide right at the top.

![Dashboard](docs/images/dashboard-dark.png)

### 2. Tracked Apps — Browse & Inspect 30 Built-In Rules
Filter all supported apps, Windows settings, and offline rescue rules by category (`Dev`, `Creator`, `Utility`, `System`, `Offline`) or install method (`Win32`, `MSIX`, `Scoop`, `Portable`). Click any item to inspect its install channel and whether restoring it needs Administrator permissions.

![Tracked Apps](docs/images/tracked-apps-dark.png)

### 3. Save Points & Export — Compare History & Pack Portable Backups
Pick an **Older Save Point (A)** and a **Newer Save Point (B)** to see exactly which settings changed (noisy cache files are hidden automatically). In **Export Portable Backup**, pack any save point into a password-protected **`.capsule`** file (`Argon2id` + `AES-256-GCM`) for a new PC, or export a **Clean Git Folder** with secrets stripped.

![Save Points & Export](docs/images/save-points-export-dark.png)

### 4. Restore & Sandbox — Preview, Remap Drives & Dry-Run Safely
Select any vault save point or external `.capsule` file and click **Preview Changes** (read-only) to inspect affected files, mismatched drive letters (e.g., `G:` → `C:\`), and any open apps locking files. Click **Test in Windows Sandbox** to verify the restore + undo inside a disposable VM before clicking **Apply Restore**.

![Restore & Sandbox](docs/images/restore-sandbox-dark.png)

### 5. Dead-PC Rescue & Learn — Recover Old SSDs or Add New Apps
- **Dead-PC Offline Drive Rescue:** Plug an SSD from an unbootable PC into a USB enclosure, point AppCapsule at it (100% read-only), extract user configs, `NTUSER.DAT` registry settings, Wi-Fi profiles, and browser bookmarks, and generate an HTML/JSON rescue report.
- **Teach AppCapsule a New App:** Record where an unsupported app writes its settings and click **Save to My Adapters** so it immediately appears in **Tracked Apps**.

![Dead-PC Rescue & Learn](docs/images/rescue-learn-dark.png)

### 6. Auto-Backups — Set-and-Forget Windows Task Scheduler (Dark & Light Themes)
Enable background **Settings Drift Check** or **Automatic Save Points** (`6h`, `12h`, `24h Daily`, `168h Weekly`, or custom `1–168h`) using standard Windows Task Scheduler jobs, and switch between Dark and Light themes anytime.

![Auto-Backups Light Theme](docs/images/auto-backups-light.png)

---

## Real-World Scenarios

<details>
<summary><strong>1. Moving your setup to a brand-new Windows PC</strong></summary>

- **Old PC (GUI):** **Dashboard** → **Save Backup Now** → **Save Points & Export** → select the save point → enter `D:\Backups\my-pc.capsule`, toggle **Password-Protect Backup (.capsule)**, enter a passphrase, and click **Export Backup**.
- **New PC (GUI):** **Restore & Sandbox** → browse `D:\Backups\my-pc.capsule` → **Preview Changes** → remap any mismatched drive letters → **Test in Windows Sandbox** → **Apply Restore**.
- **CLI equivalent:**
  ```powershell
  capsule capture --label "old-pc-final" --pin
  capsule export <snapshotId> --format capsule --out D:\Backups\my-pc.capsule --encrypt
  # On new PC:
  capsule verify-sandbox D:\Backups\my-pc.capsule
  capsule restore D:\Backups\my-pc.capsule --yes
  ```
</details>

<details>
<summary><strong>2. Creating a quick save point before risky tweaks or updates</strong></summary>

- **GUI:** Type `before-powershell-tweak` in the optional name box on **Dashboard** → **Save Backup Now**. If something breaks, open **Restore & Sandbox** → select `before-powershell-tweak` → **Apply Restore** (or **Undo Latest Restore** to reverse a restore).
- **CLI equivalent:**
  ```powershell
  capsule capture --apps powershell,windows-terminal,oh-my-posh --label "before-powershell-tweak"
  capsule diff <snapshotId> live
  capsule restore <snapshotId> --yes
  # Or roll back the restore itself:
  capsule undo latest
  ```
</details>

<details>
<summary><strong>3. Rescuing settings from an unbootable laptop's SSD</strong></summary>

- **GUI:** Connect the old SSD via USB (`E:\`) → open **Dead-PC Rescue & Learn** → enter `E:\` and original drive `C:` → **Inspect Offline Drive** → pick your old username → **Export Rescue Report**.
- **CLI equivalent:**
  ```powershell
  capsule rescue E:\ --user Alice --original-system-drive C: --report .\rescue-report --out rescued.capsule --encrypt --label "old-ssd"
  ```
</details>

<details>
<summary><strong>4. Tracking dotfiles in Git without leaking passwords or tokens</strong></summary>

- **GUI:** **Save Points & Export** → choose **Clean Git Folder (Secrets Stripped)** → pick your repo folder → **Export Backup**.
- **CLI equivalent:**
  ```powershell
  capsule capture --label "monthly-dotfiles"
  capsule export <snapshotId> --format git-dir --out C:\Repos\my-windows-dotfiles
  ```
</details>

<details>
<summary><strong>5. Adding support for an app not in the 30 built-in rules</strong></summary>

- **GUI:** **Dead-PC Rescue & Learn** → enter the app name (e.g., `Obsidian`) → **Record & Generate Rule** → **Save to My Adapters**.
- **CLI equivalent:**
  ```powershell
  capsule learn --app "C:\Path\To\App.exe" --name "Obsidian" --category utility --launch --duration 20
  # Add --etw for Elevated Kernel ETW deep tracing of child processes / HKLM writes
  ```
</details>

<details>
<summary><strong>6. Automated background drift alerts & vault cleanup</strong></summary>

- **GUI:** **Auto-Backups** → pick `12h` or `Daily (24h)` → **Enable Drift Check** / **Enable Auto-Backups**. To reclaim disk space later, open **Save Points & Export** → expand **Free Up Vault Disk Space (Retention Cleanup)** → **Run Disk Space Preview**.
- **CLI equivalent:**
  ```powershell
  capsule schedule drift-check --every 12
  capsule schedule auto-snapshot --every 168
  capsule gc --keep-last 10 --keep-monthly 3 --dry-run
  ```
</details>

---

## Built-In Adapters (30) & CLI Reference

- **Apps (20):** `7zip`, `alacritty`, `autohotkey`, `cursor`, `equalizer-apo`, `everything`, `flow-launcher`, `git`, `notepadplusplus`, `obs-studio`, `oh-my-posh`, `powershell`, `powertoys`, `putty`, `sharex`, `starship`, `vscode`, `wezterm`, `windows-terminal`, `windsurf`
- **Windows System (8):** `system-dev-packages`, `system-env-path`, `system-fonts`, `system-hosts`, `system-ssh-safe`, `system-startup-tasks`, `system-windows-settings`, `system-wsl`
- **Offline Rescue (2):** `wifi-profiles`, `browser-bookmarks`

| Command | Purpose |
|---|---|
| `capsule scan` | Detect installed apps, install channels, versions, and open file locks |
| `capsule capture` | Capture live configs into the deduplicated CAS vault |
| `capsule snapshots` | List saved backups, labels, pin status, and sizes |
| `capsule diff <snapA> <target>` | Noise-filtered semantic diff (`live` or second snapshot ID) |
| `capsule restore <snap>` | Preview (`--dry-run`) or apply a transactional restore (`--yes`, `--skip-elevated`) |
| `capsule undo <txId>` | Roll back `latest` or a specific restore transaction |
| `capsule drift` | Check live settings against the latest baseline snapshot |
| `capsule export <snap>` | Export to encrypted/plain `.capsule` or secret-free `git-dir` |
| `capsule gc` | Prune unpinned save points beyond retention rules and reclaim orphan blobs |
| `capsule rescue <sourceRoot>` | Read-only extraction from an offline Windows drive (`NTUSER.DAT` + files) |
| `capsule learn` | Record app writes (FSW+HKCU or `--etw`) and generate a YAML adapter |
| `capsule verify-sandbox <target>` | Verify restore + undo inside a disposable Windows Sandbox VM |
| `capsule schedule` | Manage `\AppCapsule\DriftCheck` and `\AppCapsule\AutoSnapshot` tasks |

---

## Documentation

- **[Documentation Index](docs/README.md)**
- **[System Architecture](docs/architecture.md)** — Core/Windows/CLI/Desktop design, CAS vault, `APPCAP01` crypto, 8 primitives, and 5-phase transactional restore.
- **[Adapter Authoring Guide](docs/adapters-authoring.md)** — Write custom YAML adapters in `adapters/` or `custom-adapters/`.
- **[Changelog](CHANGELOG.md)**

---

## License

AppCapsule is licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** — free for personal, educational, research, and non-commercial use. Commercial use or resale requires explicit permission from the author.

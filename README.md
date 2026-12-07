<a id="top"></a>

<div align="center">
  <img src="assets/logo.svg" width="144" alt="winclean logo">
</div>

<h1 align="center">winclean</h1>

<p align="center"><strong>Safe, rule-driven Windows disk cache analyzer, clean app uninstaller, and reversible quarantine — built in Rust.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.100%2B-EA580C?style=for-the-badge&logo=rust&logoColor=white&labelColor=0F172A" alt="Rust">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0284C7?style=for-the-badge&logo=windows&logoColor=white&labelColor=0F172A" alt="Windows 10/11">
  <img src="https://img.shields.io/badge/UI-CLI%20%2B%20egui%20Desktop-38BDF8?style=for-the-badge&labelColor=0F172A" alt="CLI and egui Desktop">
  <img src="https://img.shields.io/badge/Locale-English%20%C2%B7%20Espa%C3%B1ol-22C55E?style=for-the-badge&labelColor=0F172A" alt="Bilingual ES/EN">
  <img src="https://img.shields.io/badge/License-MIT-94A3B8?style=for-the-badge&labelColor=0F172A" alt="MIT License">
</p>

<p align="center">
  <strong>English</strong>
  &nbsp;·&nbsp;
  <a href="docs/README.md">Español</a>
</p>

<p align="center">
  <strong>
    <a href="#installation">Installation</a>
    &nbsp;·&nbsp;
    <a href="#cli-quickstart">CLI Quickstart</a>
    &nbsp;·&nbsp;
    <a href="#desktop-app">Desktop App</a>
    &nbsp;·&nbsp;
    <a href="#safety-guarantees">Safety</a>
    &nbsp;·&nbsp;
    <a href="#architecture">Architecture</a>
    &nbsp;·&nbsp;
    <a href="#customizing-rules">Custom Rules</a>
  </strong>
</p>

<br>

`winclean` solves two real Windows storage problems without risking your system:

1. **Cache & Junk Cleanup**: Scans temporary folders, Squirrel multi-version updaters, GPU shader caches, and developer package caches (`Gradle`, `Maven`, `NuGet`, `Go`, `npm`, `pnpm`, `Unity`, `Playwright`, `Pub`) using declarative TOML rules — without following NTFS junctions or hydrating OneDrive cloud-only files.
2. **Clean App Uninstaller + Reversible Quarantine**: Inventories installed apps across `HKLM`, `WOW6432Node`, and `HKCU`, resolves NTFS junction targets to report real physical disk usage and drive letter (`C:`, `D:`, `E:`), launches official uninstallers, detects confidence-scored leftovers, and moves them into a reversible quarantine (`D:\.winclean-quarantine`) with automatic `.reg` backups.

---

<a id="installation"></a>

## Installation

### Prerequisites

- **Windows 10 / 11** (64-bit)
- **Rust toolchain** (`cargo` & `rustc` via [`rustup`](https://rustup.rs/), MSVC or `x86_64-pc-windows-gnullvm` with LLVM-MinGW)

### Build from source

```powershell
git clone https://github.com/C0n1j/winclean.git
cd winclean
cargo build --release --workspace
```

This produces two standalone binaries in `target\release\`:

| Binary | Purpose |
|---|---|
| `target\release\winclean.exe` | Terminal CLI (`scan`, `clean`, `apps`, `quarantine`) |
| `target\release\winclean-gui.exe` | Native desktop GUI (no console window) |

> **Tip**: Copy both `.exe` files into a folder on your `PATH` (for example `D:\tools\winclean\`) to run `winclean` from any terminal or launch `winclean-gui` from Start Menu / Desktop.

<p align="right"><a href="#top">Back to top ↑</a></p>

---

<a id="cli-quickstart"></a>

## CLI Quickstart

All destructive CLI commands default to **`--dry-run`** so nothing is modified unless you pass `--yes`.

### 1. Cache analyzer & cleaner

```powershell
# Scan all default rules and print recoverable local space
winclean scan

# Preview cleanup without deleting anything (default)
winclean clean

# Execute cleanup for specific categories or all ready rules
winclean clean --category temp,updaters --yes
winclean clean --yes
```

### 2. Installed apps & leftover scanner

```powershell
# List installed apps sorted by real on-disk size (resolves NTFS junctions)
winclean apps list --limit 25

# Filter by physical drive letter (e.g. C: or E:) or name
winclean apps list --drive C:
winclean apps list --drive E: --filter adobe

# Preview official uninstaller + leftovers (dry-run)
winclean apps uninstall "HitPaw Video Enhancer"

# Launch official uninstaller and scan post-uninstall leftovers
winclean apps uninstall "HitPaw Video Enhancer" --yes
```

### 3. Reversible quarantine

```powershell
# Preview high-confidence leftovers (add --include-medium for AppData/ProgramData/HKCU)
winclean apps clean-leftovers "HitPaw Video Enhancer"
winclean apps clean-leftovers "HitPaw Video Enhancer" --include-medium --yes

# List, restore, or permanently purge quarantine bundles
winclean quarantine list
winclean quarantine restore <BUNDLE_ID>
winclean quarantine purge <BUNDLE_ID> --yes
```

<p align="right"><a href="#top">Back to top ↑</a></p>

---

<a id="desktop-app"></a>

## Desktop App (`winclean-gui`)

Launch `winclean-gui.exe` (or run `cargo run -p winclean-gui --release`) for the native `egui` desktop interface with instant **English / Español** switching:

- **Caches tab**: Scan all built-in rules, filter by category, inspect locked apps, and open **Review cleanup…** to confirm exact paths before deletion.
- **Apps tab**: Inventory installed apps across all drives, filter by name/publisher or physical drive (`C:`, `D:`, `E:`), see `NTFS Junction` relocations, run official uninstallers, and review `[HIGH]` / `[MEDIUM]` leftovers with checkboxes before moving them to quarantine.
- **Quarantine tab**: Inspect quarantined bundles in `D:\.winclean-quarantine`, restore files and `.reg` backups with one click, or purge permanently after confirmation.

<p align="right"><a href="#top">Back to top ↑</a></p>

---

<a id="safety-guarantees"></a>

## Safety Guarantees

| Hazard | Built-in Protection |
|---|---|
| **Critical Windows paths** | Hardcoded rejection of drive roots, `Windows\Installer`, `WinSxS`, `System32`, `SysWOW64`, `Program Files`, `AppData` roots, `WinGet\Packages`, and `..` traversal |
| **Protected sibling binaries** | Bidirectional overlap guard protects configured paths (`go\bin`, `Unity\licenses`, `pnpm\global`) and rejects ancestor wipes |
| **Shared vendor folders** | Uninstaller leftover scanner blocks shared roots (`Microsoft`, `Adobe`, `Google`, `SteamLibrary`, `steamapps`, `Common Files`) so removing one app never harms sibling apps |
| **NTFS junctions (`mklink /J`)** | Scanner, cleaner, and quarantine inspect `FILE_ATTRIBUTE_REPARSE_POINT` via `symlink_metadata` and never descend into or delete through linked targets |
| **OneDrive Files On-Demand** | Skips `OFFLINE`, `RECALL_ON_OPEN`, and `RECALL_ON_DATA_ACCESS` placeholders without triggering cloud downloads |
| **Read-only caches (`go\pkg\mod`)** | Prefers native tool commands (`go clean -modcache`, `npm.cmd`, `pnpm.cmd`, `dotnet`) and clears `READONLY` attributes on fallback |
| **Squirrel multi-version apps** | `keep = "newest"` compares numeric semver segments (`3.10.0 > 3.7.1 > 3.10.0-beta.1`) so the active version is preserved |
| **Registry backups** | Registry leftovers are exported via `reg.exe export` and verified non-empty before `reg.exe delete` runs |

<p align="right"><a href="#top">Back to top ↑</a></p>

---

<a id="architecture"></a>

## Architecture

`winclean` follows a clean hexagonal workspace layout so all domain rules, path guards, and planners are unit-tested without touching the host filesystem or Registry:

| Crate / File | Responsibility |
|---|---|
| `crates/core` | Pure domain models (`rules`, `safety`, `planner`, `apps`, `quarantine`) with zero OS syscalls |
| `crates/platform-win` | Win32 `ToolHelp` process snapshot, `GetDiskFreeSpaceExW`, parallel `rayon` cloud-aware scanner, Registry `Uninstall` reader, and `.reg` quarantine |
| `crates/cli` | `clap` CLI (`scan`, `clean`, `apps`, `quarantine`) and end-to-end binary tests |
| `crates/gui` | Native `eframe` / `egui` desktop app (`Caches`, `Apps`, `Quarantine` tabs, bilingual ES/EN) |
| `rules/default.toml` | Declarative cache rule catalog embedded at compile time (overrideable via `--rules <FILE>`) |

<p align="right"><a href="#top">Back to top ↑</a></p>

---

<a id="customizing-rules"></a>

## Customizing Rules

Pass `--rules path\to\custom.toml` to test or extend cache rules without recompiling:

```toml
[[rule]]
id = "go-modcache"
name = "Go Module Cache"
category = "dev"
risk = "safe"
paths = ["%USERPROFILE%\\go\\pkg\\mod"]
protect = ["%USERPROFILE%\\go\\bin"]
command = { program = "go", args = ["clean", "-modcache"] }
mode = "delete-dir"
```

## Development & Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

<p align="center">
  <sub>Built in Rust for Windows — safe by default, reversible by design.</sub>
</p>

<p align="center">
  <a href="https://www.ko-fi.com/c0nij" title="Ko-fi" style="display: inline-flex; align-items: center; gap: 6px;">
    <span>Buy me a coffee</span>
    <svg style="vertical-align: middle;" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 640 640" fill="currentColor"><path d="M313.8 139C403.6 139 426.8 140.1 460.1 143.4C538.2 151.2 583.7 199.4 583.7 268.6L583.7 277.5C583.7 341.8 536.6 394.4 472.9 399.9C467.9 416.5 460.1 433.1 449.6 449.8C425.2 487.5 376.5 535.1 286.7 535.1L269 535.1C195.9 535.1 139.3 503.5 105.5 445.9C75.6 395.5 71.7 339.5 71.7 264.7C71.7 191 116.1 151.1 168.1 144.5C207.4 139.5 256.2 139 313.8 139zM313.8 180.6C253.4 180.6 210.2 181.1 177.5 186.1C131.5 192.8 113.2 218.8 113.2 265.3L113.4 291C114.6 348.3 120.5 388.1 140.9 425.5C167.5 474.8 215.7 493.7 270.6 493.7L287.8 493.7C359.8 493.7 394.8 458.8 414.1 428.3C423.5 412.8 431.8 395.6 436.3 374L439.6 360.2L459.5 360.2C503.8 360.2 542.1 324.2 542.1 278.2L542.1 269.9C542.1 218.4 509.9 191.2 454 184.6C422.4 181.8 403.6 180.7 313.8 180.7zM331 233.2C369.2 233.2 395.8 264.8 395.8 300.2C395.8 332.9 377.5 361.2 353.7 383.3C338.7 398.3 314.4 413.8 297.8 423.8C293.4 426.6 287.8 428.2 281.1 428.2C275.6 428.2 270.6 426.5 265.6 423.8C249 413.8 224.6 398.3 209.1 383.3C187.3 362.5 169.9 336.4 167.8 306.3L167.6 300.2C167.6 264.7 193.1 233.2 231.9 233.2C254.6 233.2 270.7 244.8 281.2 260.9C292.8 244.8 308.4 233.2 331.1 233.2zM453.5 229.3C481.8 229.3 497.3 245.9 497.3 272.5C497.3 299.1 481.8 315.2 453.5 315.2C444.6 315.2 439.7 310.2 439.7 303.5L439.7 240.9C439.7 234.2 444.7 229.3 453.5 229.3z"></path></svg>
  </a>
</p>

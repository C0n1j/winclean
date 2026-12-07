# Feature: Phase 2 (Delivery 2.1) — Clean App Uninstaller & Leftover Scanner (`winclean`)
Branch: `feat/phase2-app-uninstaller` | Delivery: `ask-on-risk` | Runner: `cargo test --workspace`
Forecast: ~650 authored lines across `core`, `platform-win`, `cli`, and `gui`

## Specs

- **S1 (App Inventory & Real On-Disk Size)**: Read Windows Uninstall registry hives (`HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`, `HKLM\Software\WOW6432Node\...\Uninstall`, `HKCU\Software\...\Uninstall`), skip `SystemComponent == 1`, deduplicate entries (normalizing name/version/hive), and measure real local on-disk size of `InstallLocation` (resolving NTFS junction target when `InstallLocation` is a reparse point, without descending into child reparse points or hydrating cloud-only files).
- **S2 (Official Uninstaller Launch)**: Support launching the app's official uninstaller (`QuietUninstallString` or `UninstallString`, plus `msiexec /x` handling when applicable) from CLI and GUI, and re-scanning leftovers after uninstallation completes.
- **S3 (Leftover Scanner with Confidence & Shared-Vendor Protection)**: Scan for leftovers associated with an uninstalled or selected application and classify them by confidence:
  - **High confidence**: `InstallLocation` (and its resolved NTFS junction target if applicable), orphaned `Uninstall` registry key, and broken `.lnk` shortcuts in Start Menu / Desktop pointing to `InstallLocation`.
  - **Medium confidence**: app-specific subdirectories in `%LOCALAPPDATA%`, `%APPDATA%`, `%LOCALAPPDATA%Low`, `%ProgramData%`, and `HKCU\Software\<Publisher>\<App>` / `<App>`.
  - **Safety guard**: Strictly block shared vendor root directories (e.g. `Microsoft`, `Google`, `Adobe`, `Windows`, `Common Files`) and any path rejected by `validate_target_path` so uninstalling one app never flags or deletes sibling vendor apps' data.
- **S4 (CLI & GUI Surface for Delivery 2.1)**:
  - **CLI**: `winclean apps list [--sort size|name] [--filter <text>]` and `winclean apps uninstall <query> [--yes]` (dry-run preview by default showing official uninstaller + detected leftovers; `--yes` launches official uninstaller and reports post-uninstall leftovers ready for Delivery 2.2 quarantine).
  - **GUI**: Top tab bar `Caches | Apps` (`Cachés | Aplicaciones`) in `winclean-gui` with search filter, real-size sorting, junction target indicator, official uninstall action, and leftover preview panel with confidence badges (bilingual ES/EN).

## Tasks

- [x] **T1** (`S1`, `S3`, route: `inline`, risk: `medium`) — Implement `apps` domain module in `winclean-core` (`InstalledApp`, `RegistryHive`, `LeftoverItem`, `LeftoverKind`, `Confidence`, deduplication, vendor-root protection, leftover matching) with RED/GREEN unit tests. Commit: pending (batched with Delivery 2.1).
- [x] **T2** (`S1`, `S2`, `S3`, route: `inline`, risk: `high: item 1/3 Windows Registry & process execution`) — Implement Registry `Uninstall` reader, junction target resolver (`GetFinalPathNameByHandleW`), `.lnk` target/broken-shortcut scanner, `AppData`/`ProgramData` & `HKCU\Software` leftover scanner, and official uninstaller runner in `winclean-platform-win` with isolated temp-dir tests. Commit: pending (batched with Delivery 2.1).
- [x] **T3** (`S4`, route: `inline`, risk: `medium`) — Add `winclean apps list` & `winclean apps uninstall` to `crates/cli` with E2E tests, and add the bilingual `Apps` (`Aplicaciones`) tab to `crates/gui` with state unit tests. Commit: pending (batched with Delivery 2.1).
- [x] **T4** (`S1-S4`, route: `inline`, risk: `high: spot-checked`) — Ran `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (35/35 green), and real-host `winclean.exe apps list --limit 15` + `winclean.exe apps uninstall "HitPaw Video Enhancer"` dry-run; added `steamlibrary`/`steamapps`/`common` to `SHARED_VENDOR_ROOTS` after real-host check.

## Log

- **L1 (2026-12-07)**: User authorized Delivery 2.1 (`"ya quedo todo implementado, me gustaria poder añadir tambien lo de la \"parte 2\", que ne dices"` -> `"ok dale pues"`).
- **L2 (2026-12-07)**: Created `odd/tasks/phase2-app-uninstaller.md` on branch `feat/phase2-app-uninstaller` (from `ba2a759`). Delivery 2.2 (quarantine in `D:\.winclean-quarantine` + `.reg` export + restore/purge) will follow in the next phase after Delivery 2.1 is verified.

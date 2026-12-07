# Feature: Phase 2 (Delivery 2.2) — Reversible Quarantine, `.reg` Export & Restore (`winclean`)
Branch: `feat/phase2-app-uninstaller` | Delivery: `ask-on-risk` | Runner: `cargo test --workspace`
Forecast: ~550 authored lines across `core`, `platform-win`, `cli`, and `gui`

## Specs

- **S1 (Quarantine Manifest & Domain)**: Define `QuarantineManifest`, `QuarantinedItem`, `QuarantineEntryKind`, and deterministic ID/path helpers in `winclean-core` (`serde_json` serialization), defaulting the quarantine root to `D:\.winclean-quarantine` (or `%LOCALAPPDATA%\winclean\quarantine` if `D:\` is absent, overrideable via `--quarantine-dir`).
- **S2 (Reversible Move + `.reg` Export + Restore + Purge)**:
  - Move selected leftover directories/files to `<quarantine_root>\<id>\files\` (supporting cross-volume `C:\ -> D:\` copy+remove with `ReadOnly` clearing, never following NTFS junctions or deleting OneDrive cloud-only placeholders, and re-checking `is_safe_leftover_path`).
  - Export `RegistryKey` leftovers via `reg.exe export ... /y` into `<quarantine_root>\<id>\reg\` before deleting via `reg.exe delete ... /f`, only deleting if the `.reg` export succeeded and is non-empty.
  - Implement `restore_quarantine` (restoring files/dirs and running `reg.exe import`) and `purge_quarantine` (deleting the quarantine bundle cleanly).
- **S3 (CLI & GUI Surface)**:
  - **CLI**: `winclean apps clean-leftovers <query> [--include-medium] [--yes]`, `winclean quarantine list`, `winclean quarantine restore <id>`, `winclean quarantine purge <id> [--yes]` (dry-run by default).
  - **GUI**: Checkboxes per leftover item in the `Apps` tab (`High` preselected, `Medium` unchecked) + `Move to quarantine…` confirmation modal, and a 3rd **`Quarantine` / `Cuarentena`** tab with `Restore` and `Purge` (with confirmation modal).

## Tasks

- [x] **T1** (`S1`, route: `inline`, risk: `medium`) — Add `serde_json` to workspace, implement `crates/core/src/quarantine.rs` with RED/GREEN unit tests. Commit: pending (batched with Delivery 2.2).
- [x] **T2** (`S2`, route: `inline`, risk: `high: item 1 file/registry mutation`) — Implement `crates/platform-win/src/quarantine.rs` (cross-volume safe move, `.reg` export/delete/import, restore, purge) with isolated temp-dir tests. Commit: pending (batched with Delivery 2.2).
- [x] **T3** (`S3`, route: `inline`, risk: `medium`) — Wire `apps clean-leftovers` & `quarantine` CLI commands + E2E tests, and add leftover checkboxes + `Quarantine` tab in `winclean-gui` with state tests. Commit: pending (batched with Delivery 2.2).
- [x] **T4** (`S1-S3`, route: `inline`, risk: `high: spot-checked`) — Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--release` build, and Engram save. Evidence: pending.

## Log

- **L1 (2026-12-07)**: User authorized Delivery 2.2: `"dale, (no te olvides de guardarlo en engram lo que haces)"`.

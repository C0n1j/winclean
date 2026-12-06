# Feature: Desktop cache cleaner
Branch: `feat/phase1-cache-cleaner` | Delivery: `ask-on-risk` | Runner: `cargo test --locked --offline --workspace`
Forecast: ~400 authored lines, excluding the existing generated lockfile change.

## Specs

- **S1**: Continue the unfinished Windows GUI from the worktree: analyze the built-in cache catalog, show category, risk, blockers and estimated recoverable bytes, and let users select visible results.
- **S2**: `Limpieza con confirmación (Recommended)`: show the selected cache paths and estimated size before executing; cancelling or closing the confirmation must not delete anything. Recheck the selected rules against current scan results and use the existing protected Windows filesystem cleanup without invoking external commands that might affect unlisted paths. Report outcomes and require a new scan after cleaning.

## Tasks

- [x] **T1** (`S1-S2`, route: `inline`, risk: `item 1: a new UI path to file deletion`) — Desktop window, tests and usage docs. Observed RED → GREEN; workspace 25/25; strict Clippy passed.
- [x] **T2** (`S1-S2`, route: `delegated`, risk: `item 1`) — Independent build and native launch, then isolated recheck: command-only rows, Escape, and confirmed cleanup all passed. Native modal button clicks were not exercised.

## Log

- **L1 (2026-12-06)**: `mira en engram que fue lo ultimo y continua`
- **L2 (2026-12-06)**: `Limpieza con confirmación (Recommended)`. The existing GUI state and fixed-drive stubs are green (20 workspace tests); the window entry point is still empty.
- **L3 (2026-12-06)**: Independent verification exposed a missing command-only finding. Now those findings are visible but read-only. Independent recheck passed three focused probes, including a 5-byte fixture deletion with an unchanged outside sentinel and rescan required. Native window launch and no-click close passed. No host caches scanned or deleted by the GUI.

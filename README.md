# winclean — Safe, Rule-Driven Windows Cache Analyzer & Cleaner

`winclean` scans Windows temporary directories, residual app updaters, and developer package caches using declarative TOML rules, reporting real local disk usage without following NTFS junctions or hydrating OneDrive cloud-only files. Cleanup defaults to `--dry-run` so nothing is deleted unless explicitly confirmed.

## Quick path

1. Inspect recoverable space across all default rules:
   ```powershell
   cargo run -p winclean -- scan
   ```
2. Preview cleanup safely (default mode — modifies nothing):
   ```powershell
   cargo run -p winclean -- clean
   ```
3. Execute cleanup (optionally scoped by category or rule ID):
   ```powershell
   cargo run -p winclean -- clean --category temp,updaters --yes
   cargo run -p winclean -- clean --yes
   ```

## Desktop app

Run `cargo run -p winclean-gui`, then choose **Scan caches**. Select the rows you want to clean and open **Review cleanup** to see the estimate and target paths. Nothing is deleted until you choose **Delete selected caches**. Cancel or press Esc to return to the results without changing any files.

Use **English** or **Español** at the top right to translate the dashboard, findings, and confirmation without losing your current selection. The dashboard shows the estimated space for the visible selection, the number of visible cache groups, and the free space on fixed drives.

The desktop app only uses the built-in catalog and cleans the reviewed paths directly. It never runs external cleanup commands, and it skips rules whose targets or process blockers have changed. Scan again after cleanup to refresh the estimate.

## Safety guarantees

| Hazard | Built-in Protection |
|--------|---------------------|
| Critical Windows folders | Hardcoded rejection of `C:\Windows\Installer`, `WinSxS`, `System32`, `Program Files`, drive roots, and `AppData` roots |
| Protected sibling/child binaries | Bidirectional overlap guard protects configured paths (e.g., `go\bin`, `Unity\licenses`, `pnpm\global`, `WinGet\Packages`) and rejects ancestor wipes |
| NTFS junctions (`mklink /J`) | Scanner and cleaner check `FILE_ATTRIBUTE_REPARSE_POINT` via `symlink_metadata` and never descend into linked targets |
| OneDrive Files On-Demand | Skips `OFFLINE`, `RECALL_ON_OPEN`, and `RECALL_ON_DATA_ACCESS` placeholders without triggering cloud hydration |
| Read-only caches (`go\pkg\mod`) | Prefers native tool commands (`go clean -modcache`, `npm.cmd`, `pnpm.cmd`, `dotnet`) and clears `READONLY` attributes on fallback |
| Squirrel multi-version apps | `keep = "newest"` compares numeric version segments (`app-3.10.0 > app-3.7.1`) so the active version is never removed |
| Running applications | Rules declaring `requires_closed` automatically skip execution while matching `.exe` processes are active |

## Architecture

| Path | Responsibility |
|------|----------------|
| `crates/core` | Pure domain models, TOML rule catalog, bidirectional path safety guards, and cleanup planner (zero OS syscalls) |
| `crates/platform-win` | Win32 `ToolHelp` process snapshot, `GetDiskFreeSpaceExW`, parallel `rayon` cloud-aware scanner, and junction-safe cleaner |
| `crates/cli` | `clap` command-line interface (`scan`, `clean`) and end-to-end binary integration tests |
| `crates/gui` | Windows desktop scanner, selection, and explicit cleanup confirmation |
| `rules/default.toml` | Declarative rule definitions embedded at compile time (overrideable at runtime via `--rules <FILE>`) |

## Customizing rules

Pass `--rules path\to\custom.toml` to test or extend rules without recompiling:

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

## Verification

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

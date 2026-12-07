use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, ContentArrangement, Table};
use std::fs;
use std::path::PathBuf;
use winclean_core::{
    build_clean_plan, format_bytes, scan_catalog, Category, CleanFilter, CleanPlan, Confidence,
    InstalledApp, LeftoverItem, QuarantineManifest, RuleCatalog,
};
use winclean_platform_win::apps::{
    launch_official_uninstaller, list_installed_apps, scan_app_leftovers,
};
use winclean_platform_win::quarantine::{
    default_quarantine_root, list_quarantines, purge_quarantine, quarantine_leftovers,
    restore_quarantine,
};
use winclean_platform_win::{execute_planned_action, query_drive_space, WindowsSystemProbe};

#[derive(Debug, Parser)]
#[command(
    name = "winclean",
    version,
    about = "Safe, rule-driven Windows cache analyzer and cleaner"
)]
struct Cli {
    /// Optional path to a custom TOML rules file (uses embedded default catalog when omitted)
    #[arg(long, global = true, value_name = "FILE")]
    rules: Option<PathBuf>,

    /// Optional quarantine root directory (defaults to D:\.winclean-quarantine)
    #[arg(long, global = true, value_name = "DIR")]
    quarantine_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Args)]
struct FilterArgs {
    /// Filter by category (temp, updaters, gpu, dev)
    #[arg(
        short,
        long = "category",
        visible_alias = "only",
        value_delimiter = ','
    )]
    categories: Vec<Category>,

    /// Filter by specific rule ID(s)
    #[arg(short, long = "rule", value_delimiter = ',')]
    rule_ids: Vec<String>,
}

impl From<FilterArgs> for CleanFilter {
    fn from(value: FilterArgs) -> Self {
        Self {
            categories: value.categories,
            rule_ids: value.rule_ids,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Analyze matching cache rules and report recoverable disk space
    Scan {
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Clean matching caches (defaults to safe --dry-run unless --yes is passed)
    Clean {
        /// Preview actions without deleting any files (enabled by default unless --yes is passed)
        #[arg(long)]
        dry_run: bool,

        /// Execute cleanup actions on disk
        #[arg(short = 'y', long = "yes", visible_alias = "execute")]
        yes: bool,

        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Inspect installed Windows applications and leftover files/registry keys
    Apps {
        #[command(subcommand)]
        command: AppsCommands,
    },
    /// Manage quarantined application leftovers (list, restore, purge)
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommands,
    },
}

#[derive(Debug, Subcommand)]
enum QuarantineCommands {
    /// List quarantined leftover bundles
    List,
    /// Restore a quarantined bundle back to its original paths and registry keys
    Restore {
        /// Quarantine bundle ID
        id: String,
    },
    /// Permanently delete a quarantined bundle (defaults to dry-run preview unless --yes is passed)
    Purge {
        /// Quarantine bundle ID
        id: String,

        /// Permanently delete the quarantine bundle
        #[arg(short = 'y', long = "yes", visible_alias = "execute")]
        yes: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AppSort {
    Size,
    Name,
}

#[derive(Debug, Subcommand)]
enum AppsCommands {
    /// List installed applications with real on-disk size (resolving NTFS junctions)
    List {
        /// Sort order
        #[arg(long, value_enum, default_value_t = AppSort::Size)]
        sort: AppSort,

        /// Filter applications by case-insensitive substring
        #[arg(long)]
        filter: Option<String>,

        /// Filter applications by physical drive letter (e.g. C: or E:)
        #[arg(long)]
        drive: Option<String>,

        /// Maximum number of rows to display (0 = unlimited)
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
    /// Preview leftovers or run official uninstaller + post-uninstall leftover scan
    Uninstall {
        /// Application name (or substring) to match
        query: String,

        /// Actually launch the official uninstaller (defaults to dry-run preview)
        #[arg(short = 'y', long = "yes", visible_alias = "execute")]
        yes: bool,
    },
    /// Move leftover files/registry keys for an app into reversible quarantine
    CleanLeftovers {
        /// Application name (or substring) to match
        query: String,

        /// Also include medium-confidence leftovers (AppData / ProgramData / HKCU)
        #[arg(long)]
        include_medium: bool,

        /// Execute quarantine move (defaults to dry-run preview)
        #[arg(short = 'y', long = "yes", visible_alias = "execute")]
        yes: bool,
    },
}

fn load_catalog(custom_path: Option<&PathBuf>) -> Result<RuleCatalog> {
    match custom_path {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("failed to read rules file '{}'", path.display()))?;
            RuleCatalog::from_toml_str(&raw)
                .with_context(|| format!("invalid rules in '{}'", path.display()))
        }
        None => RuleCatalog::default_catalog().context("invalid embedded default rules"),
    }
}

fn print_drive_header() {
    if let Some(space) = query_drive_space(r"C:\") {
        let used = space.total_bytes.saturating_sub(space.free_bytes);
        let pct = (space.free_bytes as f64 / space.total_bytes as f64) * 100.0;
        println!(
            "Drive C:\\ — Total: {} | Used: {} | Free: {} ({:.1}%)",
            format_bytes(space.total_bytes),
            format_bytes(used),
            format_bytes(space.free_bytes),
            pct
        );
    }
}

fn render_plan_table(plan: &CleanPlan) {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            "Rule ID", "Name", "Category", "Risk", "Status", "Size",
        ]);

    for action in &plan.actions {
        let status = if action.is_blocked() {
            format!("LOCKED ({})", action.running_blockers.join(", "))
        } else {
            "READY".to_string()
        };
        let total_files: u64 = action.targets.iter().map(|t| t.file_count).sum();
        let size_col = format!(
            "{} ({} files)",
            format_bytes(action.total_bytes),
            total_files
        );

        table.add_row(vec![
            Cell::new(&action.rule_id),
            Cell::new(&action.rule_name),
            Cell::new(action.category.to_string()),
            Cell::new(action.risk.to_string()),
            Cell::new(status),
            Cell::new(size_col),
        ]);
    }

    println!("{table}");
    println!(
        "Recoverable now: {} | Blocked by open apps: {}",
        format_bytes(plan.total_recoverable_bytes),
        format_bytes(plan.total_blocked_bytes)
    );
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let catalog = load_catalog(cli.rules.as_ref())?;
    let probe = WindowsSystemProbe::new();

    match cli.command {
        Commands::Scan { filter } => {
            print_drive_header();
            let findings = scan_catalog(&catalog, &probe)?;
            let plan = build_clean_plan(&findings, &filter.into());
            if plan.actions.is_empty() {
                println!("No cleanable cache items matched the current filter.");
                return Ok(());
            }
            render_plan_table(&plan);
        }
        Commands::Clean {
            dry_run,
            yes,
            filter,
        } => {
            let is_dry_run = dry_run || !yes;
            print_drive_header();

            let findings = scan_catalog(&catalog, &probe)?;
            let plan = build_clean_plan(&findings, &filter.into());
            if plan.actions.is_empty() {
                println!("Nothing to clean for the selected filter.");
                return Ok(());
            }

            if is_dry_run {
                println!("[DRY-RUN] Preview only — no files were modified.");
                render_plan_table(&plan);
                println!("Run `winclean clean --yes` to execute these cleanup actions.");
                return Ok(());
            }

            let c_before = query_drive_space(r"C:\").map(|s| s.free_bytes);
            let mut result_table = Table::new();
            result_table
                .load_preset(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(vec![
                    "Rule ID",
                    "Name",
                    "Before",
                    "Freed",
                    "Remaining",
                    "Notes",
                ]);

            let mut total_freed = 0u64;

            for action in &plan.actions {
                if action.is_blocked() {
                    result_table.add_row(vec![
                        Cell::new(&action.rule_id),
                        Cell::new(&action.rule_name),
                        Cell::new(format_bytes(action.total_bytes)),
                        Cell::new("0 B"),
                        Cell::new(format_bytes(action.total_bytes)),
                        Cell::new(format!(
                            "Skipped: close {} first",
                            action.running_blockers.join(", ")
                        )),
                    ]);
                    continue;
                }

                let outcome = execute_planned_action(action, &probe)?;
                let freed = outcome.bytes_freed();
                total_freed = total_freed.saturating_add(freed);

                let mut notes = Vec::new();
                if outcome.command_ran {
                    notes.push("native CLI".to_string());
                }
                if outcome.skipped_locked_files > 0 {
                    notes.push(format!("{} locked skipped", outcome.skipped_locked_files));
                }
                for w in &outcome.warnings {
                    notes.push(w.clone());
                }
                let note_text = if notes.is_empty() {
                    "OK".to_string()
                } else {
                    notes.join("; ")
                };

                result_table.add_row(vec![
                    Cell::new(&outcome.rule_id),
                    Cell::new(&outcome.rule_name),
                    Cell::new(format_bytes(outcome.bytes_before)),
                    Cell::new(format_bytes(freed)),
                    Cell::new(format_bytes(outcome.bytes_after)),
                    Cell::new(note_text),
                ]);
            }

            println!("{result_table}");
            println!(
                "Total space reclaimed by rules: {}",
                format_bytes(total_freed)
            );

            if let (Some(before), Some(after_space)) = (c_before, query_drive_space(r"C:\")) {
                println!(
                    "Drive C:\\ free space: {} -> {}",
                    format_bytes(before),
                    format_bytes(after_space.free_bytes)
                );
            }
        }
        Commands::Apps { command } => match command {
            AppsCommands::List {
                sort,
                filter,
                drive,
                limit,
            } => {
                let mut apps = list_installed_apps(&probe);
                if let Some(q) = &filter {
                    let ql = q.to_ascii_lowercase();
                    apps.retain(|a| a.display_name.to_ascii_lowercase().contains(&ql));
                }
                if let Some(d) = &drive {
                    let norm = format!(
                        "{}:",
                        d.trim()
                            .trim_end_matches(['\\', '/', ':'])
                            .to_ascii_uppercase()
                    );
                    apps.retain(|a| a.effective_drive().as_deref() == Some(norm.as_str()));
                }
                match sort {
                    AppSort::Size => {
                        apps.sort_by_key(|a| std::cmp::Reverse(a.effective_size_bytes()));
                    }
                    AppSort::Name => {
                        apps.sort_by(|a, b| {
                            a.display_name
                                .to_ascii_lowercase()
                                .cmp(&b.display_name.to_ascii_lowercase())
                        });
                    }
                }
                if limit > 0 && apps.len() > limit {
                    apps.truncate(limit);
                }
                render_apps_table(&apps);
            }
            AppsCommands::Uninstall { query, yes } => {
                let apps = list_installed_apps(&probe);
                let ql = query.trim().to_ascii_lowercase();
                let exact: Vec<_> = apps
                    .iter()
                    .filter(|a| a.display_name.to_ascii_lowercase() == ql)
                    .cloned()
                    .collect();
                let matches = if exact.len() == 1 {
                    exact
                } else {
                    apps.into_iter()
                        .filter(|a| a.display_name.to_ascii_lowercase().contains(&ql))
                        .collect()
                };

                if matches.is_empty() {
                    println!("No installed application matched '{query}'.");
                    return Ok(());
                }
                if matches.len() > 1 {
                    println!("Multiple applications matched '{query}'. Please specify a more exact name:");
                    render_apps_table(&matches);
                    return Ok(());
                }

                let app = &matches[0];
                println!(
                    "Application: {} {}",
                    app.display_name,
                    app.display_version.as_deref().unwrap_or("")
                );
                if let Some(pub_name) = &app.publisher {
                    println!("Publisher:   {pub_name}");
                }
                println!("Disk size:   {}", format_bytes(app.effective_size_bytes()));
                if let Some(target) = &app.resolved_install_target {
                    println!("Junction ->  {}", target.display());
                }
                println!(
                    "Uninstaller: {}",
                    app.quiet_uninstall_string
                        .as_deref()
                        .or(app.uninstall_string.as_deref())
                        .unwrap_or("<none>")
                );

                if !yes {
                    println!("\n[DRY-RUN] Preview only — official uninstaller was NOT launched.");
                    let leftovers = scan_app_leftovers(app, &probe);
                    render_leftovers_table(&leftovers);
                    println!("Run `winclean apps uninstall \"{}\" --yes` to launch the official uninstaller.", app.display_name);
                    return Ok(());
                }

                println!("\nLaunching official uninstaller...");
                match launch_official_uninstaller(app) {
                    Ok(code) => println!("Official uninstaller exited with code: {code:?}"),
                    Err(err) => {
                        println!("Official uninstaller error: {err}");
                        return Ok(());
                    }
                }
                println!("Scanning post-uninstall leftovers...");
                let leftovers = scan_app_leftovers(app, &probe);
                render_leftovers_table(&leftovers);
            }
            AppsCommands::CleanLeftovers {
                query,
                include_medium,
                yes,
            } => {
                let apps = list_installed_apps(&probe);
                let ql = query.trim().to_ascii_lowercase();
                let exact: Vec<_> = apps
                    .iter()
                    .filter(|a| a.display_name.to_ascii_lowercase() == ql)
                    .cloned()
                    .collect();
                let matches = if exact.len() == 1 {
                    exact
                } else {
                    apps.into_iter()
                        .filter(|a| a.display_name.to_ascii_lowercase().contains(&ql))
                        .collect()
                };
                if matches.is_empty() {
                    println!("No installed application matched '{query}'.");
                    return Ok(());
                }
                if matches.len() > 1 {
                    println!("Multiple applications matched '{query}'. Please specify a more exact name:");
                    render_apps_table(&matches);
                    return Ok(());
                }
                let app = &matches[0];
                let mut leftovers = scan_app_leftovers(app, &probe);
                if !include_medium {
                    leftovers.retain(|i| i.confidence == Confidence::High);
                }
                if leftovers.is_empty() {
                    println!(
                        "No matching leftovers to quarantine for '{}'.",
                        app.display_name
                    );
                    return Ok(());
                }
                if !yes {
                    println!("[DRY-RUN] Preview only — nothing was moved to quarantine.");
                    render_leftovers_table(&leftovers);
                    println!(
                        "Run `winclean apps clean-leftovers \"{}\" {}--yes` to move these items to quarantine.",
                        app.display_name,
                        if include_medium { "--include-medium " } else { "" }
                    );
                    return Ok(());
                }
                let q_root = cli.quarantine_dir.unwrap_or_else(default_quarantine_root);
                let outcome = quarantine_leftovers(&app.display_name, &leftovers, &q_root, &probe)
                    .map_err(anyhow::Error::msg)?;
                println!(
                    "Quarantined {} items ({}) -> {}",
                    outcome.manifest.items.len(),
                    format_bytes(outcome.bytes_moved),
                    q_root.join(&outcome.manifest.id).display()
                );
                for w in outcome.warnings {
                    println!("Warning: {w}");
                }
            }
        },
        Commands::Quarantine { command } => {
            let q_root = cli.quarantine_dir.unwrap_or_else(default_quarantine_root);
            match command {
                QuarantineCommands::List => {
                    let bundles = list_quarantines(&q_root);
                    render_quarantine_table(&bundles, &q_root);
                }
                QuarantineCommands::Restore { id } => {
                    let out = restore_quarantine(&id, &q_root).map_err(anyhow::Error::msg)?;
                    println!(
                        "Restored {} item(s) from quarantine '{}'.",
                        out.restored_items, out.id
                    );
                    for w in out.warnings {
                        println!("Warning: {w}");
                    }
                }
                QuarantineCommands::Purge { id, yes } => {
                    if !yes {
                        println!(
                            "[DRY-RUN] Would permanently delete quarantine bundle '{}' under '{}'.",
                            id,
                            q_root.display()
                        );
                        println!("Run `winclean quarantine purge \"{id}\" --yes` to confirm.");
                        return Ok(());
                    }
                    let freed = purge_quarantine(&id, &q_root).map_err(anyhow::Error::msg)?;
                    println!("Purged quarantine bundle '{id}' ({}).", format_bytes(freed));
                }
            }
        }
    }

    Ok(())
}

fn render_quarantine_table(bundles: &[QuarantineManifest], q_root: &std::path::Path) {
    if bundles.is_empty() {
        println!("No quarantine bundles found in '{}'.", q_root.display());
        return;
    }
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["ID", "Application", "Active Items", "Size"]);
    for b in bundles {
        table.add_row(vec![
            Cell::new(&b.id),
            Cell::new(&b.app_name),
            Cell::new(b.active_count()),
            Cell::new(format_bytes(b.total_bytes())),
        ]);
    }
    println!("{table}");
}

fn render_apps_table(apps: &[InstalledApp]) {
    if apps.is_empty() {
        println!("No installed applications matched.");
        return;
    }
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["Name", "Version", "Size", "Hive", "Location"]);

    for app in apps {
        let loc = match (&app.install_location, &app.resolved_install_target) {
            (Some(src), Some(dst)) => format!("{} -> {}", src.display(), dst.display()),
            (Some(src), None) => src.display().to_string(),
            (None, _) => String::new(),
        };
        table.add_row(vec![
            Cell::new(&app.display_name),
            Cell::new(app.display_version.as_deref().unwrap_or("")),
            Cell::new(format_bytes(app.effective_size_bytes())),
            Cell::new(app.hive.to_string()),
            Cell::new(loc),
        ]);
    }
    println!("{table}");
}

fn render_leftovers_table(items: &[LeftoverItem]) {
    if items.is_empty() {
        println!("No leftovers detected.");
        return;
    }
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["Confidence", "Kind", "Size", "Path / Key", "Reason"]);

    let mut total_bytes = 0u64;
    for item in items {
        total_bytes = total_bytes.saturating_add(item.size_bytes);
        table.add_row(vec![
            Cell::new(item.confidence.to_string()),
            Cell::new(item.kind.to_string()),
            Cell::new(format_bytes(item.size_bytes)),
            Cell::new(&item.path_or_key),
            Cell::new(&item.reason),
        ]);
    }
    println!("{table}");
    println!(
        "Detected leftovers: {} ({})",
        items.len(),
        format_bytes(total_bytes)
    );
}

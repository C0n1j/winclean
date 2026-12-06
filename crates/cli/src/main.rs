use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, ContentArrangement, Table};
use std::fs;
use std::path::PathBuf;
use winclean_core::{
    build_clean_plan, format_bytes, scan_catalog, Category, CleanFilter, CleanPlan, RuleCatalog,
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
    }

    Ok(())
}

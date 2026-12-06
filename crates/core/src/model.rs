use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Temp,
    Updaters,
    Gpu,
    Dev,
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Category::Temp => write!(f, "temp"),
            Category::Updaters => write!(f, "updaters"),
            Category::Gpu => write!(f, "gpu"),
            Category::Dev => write!(f, "dev"),
        }
    }
}

impl FromStr for Category {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "temp" => Ok(Category::Temp),
            "updaters" => Ok(Category::Updaters),
            "gpu" => Ok(Category::Gpu),
            "dev" => Ok(Category::Dev),
            other => Err(format!(
                "unknown category '{other}' (expected: temp, updaters, gpu, dev)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Safe,
    Caution,
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RiskLevel::Safe => write!(f, "safe"),
            RiskLevel::Caution => write!(f, "caution"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeepPolicy {
    #[default]
    None,
    Newest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanMode {
    DeleteDir,
    ClearContents,
    CommandOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCommand {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub risk: RiskLevel,
    #[serde(default)]
    pub description: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub protect: Vec<String>,
    #[serde(default)]
    pub requires_closed: Vec<String>,
    #[serde(default)]
    pub keep: KeepPolicy,
    #[serde(default)]
    pub command: Option<ToolCommand>,
    pub mode: CleanMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateEntry {
    pub path: PathBuf,
    pub modified_epoch_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTarget {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: Category,
    pub risk: RiskLevel,
    pub mode: CleanMode,
    pub command: Option<ToolCommand>,
    pub protected_paths: Vec<PathBuf>,
    pub targets: Vec<ScanTarget>,
    pub kept_paths: Vec<PathBuf>,
    pub running_blockers: Vec<String>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CleanFilter {
    pub categories: Vec<Category>,
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAction {
    pub rule_id: String,
    pub rule_name: String,
    pub category: Category,
    pub risk: RiskLevel,
    pub mode: CleanMode,
    pub command: Option<ToolCommand>,
    pub protected_paths: Vec<PathBuf>,
    pub targets: Vec<ScanTarget>,
    pub total_bytes: u64,
    pub running_blockers: Vec<String>,
}

impl PlannedAction {
    pub fn is_blocked(&self) -> bool {
        !self.running_blockers.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanPlan {
    pub actions: Vec<PlannedAction>,
    pub total_recoverable_bytes: u64,
    pub total_blocked_bytes: u64,
}

impl CleanPlan {
    pub fn executable_actions(&self) -> impl Iterator<Item = &PlannedAction> {
        self.actions.iter().filter(|a| !a.is_blocked())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    pub rule_id: String,
    pub rule_name: String,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub command_ran: bool,
    pub skipped_locked_files: u64,
    pub warnings: Vec<String>,
}

impl ActionOutcome {
    pub fn bytes_freed(&self) -> u64 {
        self.bytes_before.saturating_sub(self.bytes_after)
    }
}

/// Port trait implemented by OS-specific adapters (Windows in production, memory mock in tests).
pub trait SystemProbe: Sync {
    fn env_var(&self, name: &str) -> Option<String>;
    fn resolve_pattern(&self, expanded_pattern: &str) -> Vec<CandidateEntry>;
    fn measure_path(&self, path: &std::path::Path) -> ScanTarget;
    fn running_processes(&self) -> Vec<String>;
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

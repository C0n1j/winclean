use crate::locale::Locale;
use std::collections::HashSet;
use winclean_core::{Category, CleanMode, PlannedAction};

/// Messages sent from background worker threads to the UI thread.
pub enum Msg {
    ScanDone(Result<Vec<PlannedAction>, String>),
    CleanLog(CleanLog),
    CleanDone { freed_bytes: u64 },
}

#[derive(Default)]
pub enum Status {
    #[default]
    Ready,
    Scanning,
    Cleaning,
    Scanned(usize),
    Failed(String),
    Interrupted,
    Cleaned(u64),
}

impl Status {
    pub fn label(&self, l: Locale) -> String {
        match self {
            Self::Ready => l
                .text(
                    "Run a scan to see what you can recover.",
                    "Analiza las cachés para ver cuánto espacio puedes recuperar.",
                )
                .into(),
            Self::Scanning => l.text("Scanning caches…", "Analizando las cachés…").into(),
            Self::Cleaning => l
                .text(
                    "Deleting reviewed caches…",
                    "Eliminando las cachés revisadas…",
                )
                .into(),
            Self::Scanned(n) => format!(
                "{} {n}",
                l.text("Cache groups found:", "Grupos de caché encontrados:")
            ),
            Self::Failed(error) => format!(
                "{} {error}",
                l.text("Operation failed:", "La operación falló:")
            ),
            Self::Interrupted => l
                .text(
                    "The background operation ended unexpectedly.",
                    "La operación en segundo plano terminó de forma inesperada.",
                )
                .into(),
            Self::Cleaned(bytes) => format!(
                "{} {bytes} bytes. {}",
                l.text("Freed", "Espacio liberado:"),
                l.text(
                    "Scan again to refresh results.",
                    "Vuelve a analizar para actualizar los resultados."
                )
            ),
        }
    }
}

pub enum CleanLog {
    Completed {
        id: String,
        name: String,
        bytes: u64,
        skipped: u64,
    },
    Skipped {
        id: String,
        name: String,
        error: Option<String>,
    },
    Warning(String),
}

impl CleanLog {
    pub fn label(&self, l: Locale) -> String {
        match self {
            Self::Completed {
                id,
                name,
                bytes,
                skipped,
            } => format!(
                "{}: {} {} · {} {skipped}",
                l.rule(id, name),
                l.text("freed", "espacio liberado:"),
                l.bytes(*bytes),
                l.text("entries skipped:", "elementos omitidos:")
            ),
            Self::Skipped { id, name, error } => format!(
                "{}: {} ({})",
                l.rule(id, name),
                l.text("skipped", "omitido"),
                error.as_deref().unwrap_or(l.text(
                    "paths changed, blocked, or redirected",
                    "rutas modificadas, bloqueadas o redirigidas"
                ))
            ),
            Self::Warning(warning) => format!("{} {warning}", l.text("Warning:", "Aviso:")),
        }
    }
}

#[derive(Default)]
pub struct GuiState {
    pub actions: Vec<PlannedAction>,
    pub selected: HashSet<String>,
    pub category_filter: Option<Category>,
    pub scanning: bool,
    pub cleaning: bool,
    pub needs_rescan: bool,
    pub log: Vec<CleanLog>,
    pub status: Status,
}

impl GuiState {
    pub fn can_select(action: &PlannedAction) -> bool {
        action.mode != CleanMode::CommandOnly && !action.is_blocked()
    }

    pub fn is_visible(&self, action: &PlannedAction) -> bool {
        self.category_filter
            .as_ref()
            .is_none_or(|category| category == &action.category)
    }

    pub fn select_all_visible(&mut self) {
        for action in &self.actions {
            if self.is_visible(action) && Self::can_select(action) {
                self.selected.insert(action.rule_id.clone());
            }
        }
    }

    pub fn select_none(&mut self) {
        self.selected.clear();
    }

    /// Actions that are selected, visible under the current filter, and not blocked.
    pub fn selected_actions(&self) -> Vec<PlannedAction> {
        self.selected_visible().cloned().collect()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.selected_visible()
            .fold(0, |total, action| total.saturating_add(action.total_bytes))
    }

    fn selected_visible(&self) -> impl Iterator<Item = &PlannedAction> {
        self.actions.iter().filter(|action| {
            self.is_visible(action)
                && Self::can_select(action)
                && self.selected.contains(&action.rule_id)
        })
    }

    pub fn apply(&mut self, msg: Msg) {
        match msg {
            Msg::ScanDone(result) => {
                self.scanning = false;
                self.selected.clear();
                match result {
                    Ok(actions) => {
                        self.needs_rescan = false;
                        self.selected.extend(
                            actions
                                .iter()
                                .filter(|a| Self::can_select(a))
                                .map(|a| a.rule_id.clone()),
                        );
                        self.status = Status::Scanned(actions.len());
                        self.actions = actions;
                    }
                    Err(error) => {
                        self.actions.clear();
                        self.needs_rescan = true;
                        self.status = Status::Failed(error);
                    }
                }
            }
            Msg::CleanLog(line) => self.log.push(line),
            Msg::CleanDone { freed_bytes } => {
                self.cleaning = false;
                self.needs_rescan = true;
                self.actions.clear();
                self.selected.clear();
                self.status = Status::Cleaned(freed_bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use winclean_core::{CleanMode, RiskLevel};

    #[test]
    fn completion_reports_exact_bytes_in_both_languages() {
        let status = Status::Cleaned(1537);
        assert_eq!(
            status.label(Locale::English),
            "Freed 1537 bytes. Scan again to refresh results."
        );
        assert_eq!(
            status.label(Locale::Spanish),
            "Espacio liberado: 1537 bytes. Vuelve a analizar para actualizar los resultados."
        );
    }

    fn action(id: &str, category: Category, bytes: u64, blockers: &[&str]) -> PlannedAction {
        PlannedAction {
            rule_id: id.to_string(),
            rule_name: format!("Rule {id}"),
            category,
            risk: RiskLevel::Safe,
            mode: CleanMode::DeleteDir,
            command: None,
            protected_paths: vec![],
            targets: vec![],
            total_bytes: bytes,
            running_blockers: blockers.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn loaded_state() -> GuiState {
        let mut st = GuiState {
            scanning: true,
            ..Default::default()
        };
        st.apply(Msg::ScanDone(Ok(vec![
            action("temp-a", Category::Temp, 1_000, &[]),
            action("dev-b", Category::Dev, 2_000, &[]),
            action("dev-locked", Category::Dev, 5_000, &["Unity.exe"]),
        ])));
        st
    }

    #[test]
    fn scan_done_preselects_only_unblocked_actions_and_stops_scanning() {
        let st = loaded_state();
        assert!(!st.scanning);
        assert_eq!(st.actions.len(), 3);
        assert!(st.selected.contains("temp-a"));
        assert!(st.selected.contains("dev-b"));
        assert!(
            !st.selected.contains("dev-locked"),
            "blocked actions must never be preselected"
        );
        assert_eq!(st.selected_bytes(), 3_000);
    }

    #[test]
    fn blocked_action_is_never_returned_even_if_forced_into_selection() {
        let mut st = loaded_state();
        st.selected.insert("dev-locked".to_string());
        let ids: Vec<String> = st
            .selected_actions()
            .into_iter()
            .map(|a| a.rule_id)
            .collect();
        assert!(!ids.contains(&"dev-locked".to_string()));
        assert_eq!(st.selected_bytes(), 3_000);
    }

    #[test]
    fn category_filter_hides_selection_from_clean_and_limits_select_all() {
        let mut st = loaded_state();

        // Everything is selected; switching the filter to Dev must NOT clean the hidden Temp item.
        st.category_filter = Some(Category::Dev);
        let ids: Vec<String> = st
            .selected_actions()
            .into_iter()
            .map(|a| a.rule_id)
            .collect();
        assert_eq!(ids, vec!["dev-b".to_string()]);
        assert_eq!(st.selected_bytes(), 2_000);

        st.select_none();
        assert!(st.selected.is_empty());

        st.category_filter = Some(Category::Temp);
        st.select_all_visible();
        assert_eq!(st.selected.len(), 1);
        assert!(st.selected.contains("temp-a"));
    }

    #[test]
    fn scan_error_reports_status_and_clean_done_requests_rescan() {
        let mut st = loaded_state();
        st.scanning = true;
        st.apply(Msg::ScanDone(Err("boom".to_string())));
        assert!(!st.scanning);
        assert!(matches!(st.status, Status::Failed(ref err) if err == "boom"));
        assert!(st.needs_rescan);
        assert!(st.actions.is_empty());
        assert!(st.selected.is_empty());

        let mut st = loaded_state();
        st.cleaning = true;
        st.apply(Msg::CleanLog(CleanLog::Warning("fixture".into())));
        st.apply(Msg::CleanDone { freed_bytes: 1_000 });
        assert!(!st.cleaning);
        assert!(st.needs_rescan);
        assert!(st.selected.is_empty(), "selection must reset after a clean");
        assert!(st.actions.is_empty());
        assert_eq!(st.log.len(), 1);
        assert!(matches!(st.status, Status::Cleaned(1_000)));
        assert!(st
            .status
            .label(Locale::Spanish)
            .starts_with("Espacio liberado:"));
    }
}

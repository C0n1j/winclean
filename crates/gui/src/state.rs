use crate::locale::Locale;
use std::collections::HashSet;
use winclean_core::{
    Category, CleanMode, Confidence, InstalledApp, LeftoverItem, PlannedAction, QuarantineManifest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Caches,
    Apps,
    Quarantine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppSortOrder {
    #[default]
    SizeDesc,
    NameAsc,
}

/// Messages sent from background worker threads to the UI thread.
pub enum Msg {
    ScanDone(Result<Vec<PlannedAction>, String>),
    CleanLog(CleanLog),
    CleanDone {
        freed_bytes: u64,
    },
    AppsLoaded(Result<Vec<InstalledApp>, String>),
    LeftoversLoaded {
        app_id: String,
        items: Result<Vec<LeftoverItem>, String>,
    },
    UninstallDone {
        app_id: String,
        app_name: String,
        exit_code: Result<Option<i32>, String>,
        leftovers: Vec<LeftoverItem>,
    },
    QuarantinesLoaded(Vec<QuarantineManifest>),
    QuarantineSaved {
        app_name: String,
        bytes_moved: u64,
        count: usize,
        warnings: Vec<String>,
    },
    QuarantineRestored {
        id: String,
        count: usize,
        warnings: Vec<String>,
    },
    QuarantinePurged {
        id: String,
        bytes: u64,
    },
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
    ScanningApps,
    AppsReady(usize),
    ScanningLeftovers,
    LeftoversReady(usize),
    Uninstalling(String),
    Uninstalled {
        name: String,
        code: Option<i32>,
        leftovers: usize,
    },
    QuarantinesReady(usize),
    QuarantineMoved {
        app_name: String,
        count: usize,
        bytes: u64,
    },
    QuarantineRestored {
        id: String,
        count: usize,
    },
    QuarantinePurged {
        id: String,
        bytes: u64,
    },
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
            Self::ScanningApps => l
                .text(
                    "Scanning installed applications…",
                    "Analizando aplicaciones instaladas…",
                )
                .into(),
            Self::AppsReady(n) => format!(
                "{} {n}",
                l.text("Installed applications:", "Aplicaciones instaladas:")
            ),
            Self::ScanningLeftovers => l
                .text(
                    "Scanning application leftovers…",
                    "Buscando restos de la aplicación…",
                )
                .into(),
            Self::LeftoversReady(n) => format!(
                "{} {n}",
                l.text("Detected leftovers:", "Restos detectados:")
            ),
            Self::Uninstalling(name) => format!(
                "{} {name}…",
                l.text(
                    "Running official uninstaller for",
                    "Ejecutando desinstalador oficial de"
                )
            ),
            Self::Uninstalled {
                name,
                code,
                leftovers,
            } => format!(
                "{name}: {} ({code:?}) · {} {leftovers}",
                l.text("uninstaller finished", "desinstalador finalizado"),
                l.text("leftovers found:", "restos detectados:")
            ),
            Self::QuarantinesReady(n) => format!(
                "{} {n}",
                l.text("Quarantine bundles:", "Paquetes en cuarentena:")
            ),
            Self::QuarantineMoved {
                app_name,
                count,
                bytes,
            } => format!(
                "{app_name}: {count} {} ({})",
                l.text(
                    "leftovers moved to quarantine",
                    "restos enviados a cuarentena"
                ),
                l.bytes(*bytes)
            ),
            Self::QuarantineRestored { id, count } => format!(
                "{id}: {count} {}",
                l.text("items restored", "elementos restaurados")
            ),
            Self::QuarantinePurged { id, bytes } => format!(
                "{id}: {} ({})",
                l.text("purged permanently", "vaciado permanentemente"),
                l.bytes(*bytes)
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
    pub active_tab: Tab,
    pub actions: Vec<PlannedAction>,
    pub selected: HashSet<String>,
    pub category_filter: Option<Category>,
    pub scanning: bool,
    pub cleaning: bool,
    pub needs_rescan: bool,
    pub log: Vec<CleanLog>,
    pub status: Status,
    pub apps: Vec<InstalledApp>,
    pub app_search: String,
    pub app_drive_filter: Option<String>,
    pub app_sort: AppSortOrder,
    pub selected_app_id: Option<String>,
    pub leftovers: Vec<LeftoverItem>,
    pub leftovers_for_app_id: Option<String>,
    pub selected_leftovers: HashSet<String>,
    pub quarantines: Vec<QuarantineManifest>,
    pub quarantine_warnings: Vec<String>,
}

impl GuiState {
    pub fn selected_leftovers_list(&self) -> Vec<LeftoverItem> {
        self.leftovers
            .iter()
            .filter(|i| self.selected_leftovers.contains(&i.path_or_key))
            .cloned()
            .collect()
    }
    pub fn available_app_drives(&self) -> Vec<String> {
        let mut drives: Vec<String> = self
            .apps
            .iter()
            .filter_map(|a| a.effective_drive())
            .collect();
        drives.sort();
        drives.dedup();
        drives
    }

    pub fn visible_apps(&self) -> Vec<&InstalledApp> {
        let q = self.app_search.trim().to_ascii_lowercase();
        let mut out: Vec<&InstalledApp> = self
            .apps
            .iter()
            .filter(|app| {
                let matches_drive = self
                    .app_drive_filter
                    .as_deref()
                    .is_none_or(|d| app.effective_drive().as_deref() == Some(d));
                let matches_text = q.is_empty()
                    || app.display_name.to_ascii_lowercase().contains(&q)
                    || app
                        .publisher
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&q));
                matches_drive && matches_text
            })
            .collect();
        match self.app_sort {
            AppSortOrder::SizeDesc => {
                out.sort_by_key(|a| std::cmp::Reverse(a.effective_size_bytes()));
            }
            AppSortOrder::NameAsc => {
                out.sort_by(|a, b| {
                    a.display_name
                        .to_ascii_lowercase()
                        .cmp(&b.display_name.to_ascii_lowercase())
                });
            }
        }
        out
    }

    pub fn selected_app(&self) -> Option<&InstalledApp> {
        let id = self.selected_app_id.as_deref()?;
        self.apps.iter().find(|a| a.id == id)
    }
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
            Msg::AppsLoaded(result) => {
                self.scanning = false;
                match result {
                    Ok(apps) => {
                        self.status = Status::AppsReady(apps.len());
                        self.apps = apps;
                    }
                    Err(error) => {
                        self.apps.clear();
                        self.status = Status::Failed(error);
                    }
                }
            }
            Msg::LeftoversLoaded { app_id, items } => {
                self.scanning = false;
                self.selected_leftovers.clear();
                match items {
                    Ok(found) => {
                        self.selected_leftovers.extend(
                            found
                                .iter()
                                .filter(|i| i.confidence == Confidence::High)
                                .map(|i| i.path_or_key.clone()),
                        );
                        self.status = Status::LeftoversReady(found.len());
                        self.leftovers_for_app_id = Some(app_id);
                        self.leftovers = found;
                    }
                    Err(error) => {
                        self.leftovers.clear();
                        self.status = Status::Failed(error);
                    }
                }
            }
            Msg::UninstallDone {
                app_id,
                app_name,
                exit_code,
                leftovers,
            } => {
                self.cleaning = false;
                self.selected_leftovers.clear();
                match exit_code {
                    Ok(code) => {
                        self.selected_leftovers.extend(
                            leftovers
                                .iter()
                                .filter(|i| i.confidence == Confidence::High)
                                .map(|i| i.path_or_key.clone()),
                        );
                        self.status = Status::Uninstalled {
                            name: app_name,
                            code,
                            leftovers: leftovers.len(),
                        };
                        self.leftovers_for_app_id = Some(app_id);
                        self.leftovers = leftovers;
                    }
                    Err(error) => {
                        self.status = Status::Failed(error);
                    }
                }
            }
            Msg::QuarantinesLoaded(list) => {
                self.scanning = false;
                self.status = Status::QuarantinesReady(list.len());
                self.quarantines = list;
            }
            Msg::QuarantineSaved {
                app_name,
                bytes_moved,
                count,
                warnings,
            } => {
                self.cleaning = false;
                self.leftovers.clear();
                self.selected_leftovers.clear();
                self.quarantine_warnings = warnings;
                self.status = Status::QuarantineMoved {
                    app_name,
                    count,
                    bytes: bytes_moved,
                };
            }
            Msg::QuarantineRestored {
                id,
                count,
                warnings,
            } => {
                self.cleaning = false;
                self.quarantine_warnings = warnings;
                self.status = Status::QuarantineRestored { id, count };
            }
            Msg::QuarantinePurged { id, bytes } => {
                self.cleaning = false;
                self.quarantines.retain(|q| q.id != id);
                self.status = Status::QuarantinePurged { id, bytes };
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

    #[test]
    fn apps_state_filters_sorts_and_tracks_leftovers() {
        use winclean_core::{Confidence, LeftoverKind, RegistryHive};

        let mut st = GuiState::default();
        let app_a = InstalledApp {
            id: "a".into(),
            display_name: "Alpha Tool".into(),
            display_version: Some("1.0".into()),
            publisher: Some("Acme".into()),
            install_location: None,
            resolved_install_target: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            estimated_size_bytes: 500,
            real_size_bytes: 500,
            hive: RegistryHive::Hkcu,
            registry_key_path: "k1".into(),
        };
        let app_b = InstalledApp {
            id: "b".into(),
            display_name: "Beta Studio".into(),
            real_size_bytes: 2_000,
            ..app_a.clone()
        };

        st.apply(Msg::AppsLoaded(Ok(vec![app_a, app_b])));
        assert_eq!(st.visible_apps()[0].id, "b");

        st.app_sort = AppSortOrder::NameAsc;
        assert_eq!(st.visible_apps()[0].id, "a");

        st.app_search = "beta".into();
        assert_eq!(st.visible_apps().len(), 1);
        assert_eq!(st.visible_apps()[0].id, "b");

        // Drive filter
        st.app_search.clear();
        st.apps[0].install_location = Some(r"C:\Apps\Alpha".into());
        st.apps[1].install_location = Some(r"E:\Games\Beta".into());
        assert_eq!(
            st.available_app_drives(),
            vec!["C:".to_string(), "E:".to_string()]
        );
        st.app_drive_filter = Some("E:".into());
        assert_eq!(st.visible_apps().len(), 1);
        assert_eq!(st.visible_apps()[0].id, "b");
        st.app_drive_filter = None;

        st.selected_app_id = Some("b".into());
        st.apply(Msg::LeftoversLoaded {
            app_id: "b".into(),
            items: Ok(vec![
                LeftoverItem {
                    kind: LeftoverKind::Directory,
                    confidence: Confidence::High,
                    path_or_key: r"C:\Apps\Beta".into(),
                    size_bytes: 128,
                    reason: "InstallLocation".into(),
                },
                LeftoverItem {
                    kind: LeftoverKind::Directory,
                    confidence: Confidence::Medium,
                    path_or_key: r"C:\Users\nicol\AppData\Local\Beta".into(),
                    size_bytes: 64,
                    reason: "AppData".into(),
                },
            ]),
        });
        assert_eq!(st.leftovers.len(), 2);
        assert_eq!(st.leftovers_for_app_id.as_deref(), Some("b"));
        assert_eq!(st.selected_leftovers_list().len(), 1);
        assert_eq!(st.selected_leftovers_list()[0].path_or_key, r"C:\Apps\Beta");
    }
}

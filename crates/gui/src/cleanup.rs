use crate::state::Msg;
use std::{collections::BTreeSet, fs, os::windows::fs::MetadataExt};
use winclean_core::{
    build_clean_plan, format_bytes, scan_catalog, CleanFilter, CleanMode, PlannedAction,
    RuleCatalog,
};
use winclean_platform_win::{
    execute_planned_action, is_cloud_only_attributes, is_reparse_point_attributes,
    WindowsSystemProbe,
};

pub struct Review(pub Vec<PlannedAction>);

impl Review {
    pub fn finish(self, confirmed: bool) -> Option<Vec<PlannedAction>> {
        (confirmed && !self.0.is_empty()).then_some(self.0)
    }
}

fn revalidate(reviewed: &PlannedAction, mut fresh: PlannedAction) -> Option<PlannedAction> {
    let reviewed_paths: BTreeSet<_> = reviewed.targets.iter().map(|t| &t.path).collect();
    let fresh_paths: BTreeSet<_> = fresh.targets.iter().map(|t| &t.path).collect();
    if reviewed.rule_id != fresh.rule_id
        || reviewed.is_blocked()
        || fresh.is_blocked()
        || fresh.mode == CleanMode::CommandOnly
        || reviewed.mode != fresh.mode
        || reviewed.protected_paths != fresh.protected_paths
        || fresh_paths.is_empty()
        || reviewed_paths != fresh_paths
    {
        return None;
    }
    // Native tools may touch paths outside the reviewed target list.
    fresh.command = None;
    Some(fresh)
}

fn scan(
    probe: &WindowsSystemProbe,
    ids: Option<&[PlannedAction]>,
) -> Result<Vec<PlannedAction>, String> {
    let mut catalog = RuleCatalog::default_catalog().map_err(|e| e.to_string())?;
    if let Some(selected) = ids {
        catalog
            .rules
            .retain(|rule| selected.iter().any(|action| action.rule_id == rule.id));
    }
    let findings = scan_catalog(&catalog, probe).map_err(|e| e.to_string())?;
    Ok(build_clean_plan(&findings, &CleanFilter::default())
        .actions
        .into_iter()
        .filter(|action| !action.targets.is_empty())
        .collect())
}

pub fn scan_default() -> Result<Vec<PlannedAction>, String> {
    scan(&WindowsSystemProbe::new(), None)
}

pub fn clean(reviewed: Vec<PlannedAction>, emit: impl FnMut(Msg)) {
    clean_with_probe(&WindowsSystemProbe::new(), reviewed, emit);
}

fn clean_with_probe(
    probe: &WindowsSystemProbe,
    reviewed: Vec<PlannedAction>,
    mut emit: impl FnMut(Msg),
) {
    let mut freed_bytes = 0u64;
    for action in reviewed {
        // Refresh each rule immediately before attempting it, including process blockers.
        let fresh = scan(probe, Some(std::slice::from_ref(&action)));
        let current = match fresh {
            Ok(actions) => actions
                .into_iter()
                .find_map(|fresh| revalidate(&action, fresh)),
            Err(error) => {
                emit(Msg::CleanLog(format!(
                    "{}: skipped ({error})",
                    action.rule_name
                )));
                continue;
            }
        };
        let Some(current) = current.filter(|a| {
            a.targets.iter().all(|target| {
                // Check from the root down so a redirected parent is rejected before probing children.
                let ancestors: Vec<_> = target.path.ancestors().collect();
                ancestors.into_iter().rev().all(|path| {
                    fs::symlink_metadata(path).is_ok_and(|meta| {
                        let attrs = meta.file_attributes();
                        !is_reparse_point_attributes(attrs) && !is_cloud_only_attributes(attrs)
                    })
                })
            })
        }) else {
            emit(Msg::CleanLog(format!(
                "{}: skipped (targets changed, blocked, or redirected)",
                action.rule_name
            )));
            continue;
        };
        match execute_planned_action(&current, probe) {
            Ok(outcome) => {
                freed_bytes = freed_bytes.saturating_add(outcome.bytes_freed());
                emit(Msg::CleanLog(format!(
                    "{}: freed {}; {} entries skipped",
                    outcome.rule_name,
                    format_bytes(outcome.bytes_freed()),
                    outcome.skipped_locked_files
                )));
                for warning in outcome.warnings {
                    emit(Msg::CleanLog(warning));
                }
            }
            Err(error) => emit(Msg::CleanLog(format!(
                "{}: skipped ({error})",
                action.rule_name
            ))),
        }
    }
    emit(Msg::CleanDone { freed_bytes });
}

#[cfg(test)]
mod tests {
    use super::*;
    use winclean_core::{Category, CleanMode, RiskLevel, ScanTarget, ToolCommand};

    fn fixture_probe(path: &std::path::Path) -> WindowsSystemProbe {
        WindowsSystemProbe::with_env_overrides(
            ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP"]
                .into_iter()
                .map(|key| (key.to_owned(), path.to_str().unwrap().to_owned()))
                .collect(),
        )
    }

    #[test]
    fn command_only_cache_is_reported_but_cannot_be_selected() {
        let fixture = tempfile::tempdir().unwrap();
        let store = fixture.path().join("pnpm").join("store");
        fs::create_dir_all(&store).unwrap();
        let file = store.join("sentinel.bin");
        fs::write(&file, b"store").unwrap();
        let actions = scan(&fixture_probe(fixture.path()), None).unwrap();
        let row = actions
            .iter()
            .find(|row| row.rule_id == "pnpm-store")
            .unwrap();
        assert_eq!(row.total_bytes, 5);
        let mut state = crate::state::GuiState::default();
        state.apply(Msg::ScanDone(Ok(actions)));
        state.select_all_visible();
        assert!(!state.selected.contains("pnpm-store"));
        state.selected.insert("pnpm-store".into());
        assert!(state
            .selected_actions()
            .iter()
            .all(|a| a.rule_id != "pnpm-store"));
        assert_eq!(fs::read(&file).unwrap(), b"store");
    }

    #[test]
    fn confirmed_cleanup_changes_only_reviewed_fixture() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().join("Temp");
        fs::create_dir(&dir).unwrap();
        let selected = dir.join("cache.bin");
        let untouched = fixture.path().join("outside.bin");
        fs::write(&selected, b"cache").unwrap();
        fs::write(&untouched, b"leave alone").unwrap();
        let probe = fixture_probe(fixture.path());
        let actions = scan(&probe, None).unwrap();
        let action = actions
            .into_iter()
            .find(|action| action.rule_id == "user-temp")
            .unwrap();
        assert_eq!(action.targets.len(), 1);
        assert_eq!(action.targets[0].path, dir);
        assert!(Review(vec![action.clone()]).finish(false).is_none());
        assert_eq!(fs::read(&selected).unwrap(), b"cache");
        let mut state = crate::state::GuiState::default();
        clean_with_probe(&probe, Review(vec![action]).finish(true).unwrap(), |msg| {
            state.apply(msg)
        });
        assert!(!selected.exists());
        assert!(dir.is_dir());
        assert_eq!(fs::read(&untouched).unwrap(), b"leave alone");
        assert!(state.needs_rescan);
        assert!(state.status.contains("5 bytes"));
    }

    fn action(path: &str) -> PlannedAction {
        PlannedAction {
            rule_id: "temp".into(),
            rule_name: "Temp".into(),
            category: Category::Temp,
            risk: RiskLevel::Safe,
            mode: CleanMode::ClearContents,
            command: Some(ToolCommand {
                program: "unused".into(),
                args: vec![],
            }),
            protected_paths: vec![],
            targets: vec![ScanTarget {
                path: path.into(),
                size_bytes: 10,
                file_count: 1,
            }],
            total_bytes: 10,
            running_blockers: vec![],
        }
    }

    #[test]
    fn cancelling_drops_snapshot_and_confirmation_returns_only_reviewed_actions() {
        let selected = action(r"D:\cache");
        assert!(Review(vec![selected.clone()]).finish(false).is_none());
        assert_eq!(
            Review(vec![selected.clone()]).finish(true),
            Some(vec![selected])
        );
        assert!(Review(vec![]).finish(true).is_none());
    }

    #[test]
    fn cleanup_skips_changed_or_blocked_targets_and_never_uses_external_commands() {
        let reviewed = action(r"D:\cache");
        assert!(revalidate(&reviewed, action(r"D:\other")).is_none());
        let mut blocked = reviewed.clone();
        blocked.running_blockers.push("App.exe".into());
        assert!(revalidate(&reviewed, blocked).is_none());
        let mut command_only = reviewed.clone();
        command_only.mode = CleanMode::CommandOnly;
        assert!(revalidate(&command_only, command_only.clone()).is_none());
        let allowed = revalidate(&reviewed, reviewed.clone()).unwrap();
        assert_eq!(allowed.targets, reviewed.targets);
        assert!(allowed.command.is_none());
    }
}

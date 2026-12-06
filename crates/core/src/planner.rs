use crate::model::{
    CandidateEntry, CleanFilter, CleanPlan, Finding, KeepPolicy, PlannedAction, SystemProbe,
};
use crate::rules::RuleCatalog;
use crate::safety::{expand_env_template, validate_target_path, SafetyError};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn extract_numbers(s: &str) -> Vec<u64> {
    let mut nums = Vec::new();
    let mut current = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            if let Ok(n) = current.parse::<u64>() {
                nums.push(n);
            }
            current.clear();
        }
    }
    if !current.is_empty() {
        if let Ok(n) = current.parse::<u64>() {
            nums.push(n);
        }
    }
    nums
}

/// Parses `(core_version_numbers, is_stable_release, prerelease_tag, prerelease_numbers)`
/// so `app-3.10.0` (`is_stable = true`) sorts higher than `app-3.10.0-beta.1` (`is_stable = false`).
fn parse_version_sort_key(path: &Path) -> (Vec<u64>, bool, String, Vec<u64>) {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // Find the first ASCII digit where the version begins (e.g. after "app-")
    let Some(first_digit) = name.find(|c: char| c.is_ascii_digit()) else {
        return (Vec::new(), true, String::new(), Vec::new());
    };
    let ver_part = &name[first_digit..];

    // Split core version from prerelease suffix at first '-' or first alphabetic char
    let split_pos = ver_part.find(|c: char| c == '-' || c.is_ascii_alphabetic());
    match split_pos {
        None => (extract_numbers(ver_part), true, String::new(), Vec::new()),
        Some(idx) => {
            let core_str = &ver_part[..idx];
            let pre_str = ver_part[idx..].trim_start_matches('-');
            let pre_alpha: String = pre_str
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            (
                extract_numbers(core_str),
                pre_str.is_empty(),
                pre_alpha,
                extract_numbers(pre_str),
            )
        }
    }
}

/// Returns `(paths_to_clean, paths_kept)`.
pub fn partition_by_keep_policy(
    mut entries: Vec<CandidateEntry>,
    keep: KeepPolicy,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    match keep {
        KeepPolicy::None => (entries.into_iter().map(|e| e.path).collect(), Vec::new()),
        KeepPolicy::Newest => {
            if entries.is_empty() {
                return (Vec::new(), Vec::new());
            }
            if entries.len() == 1 {
                return (Vec::new(), vec![entries.remove(0).path]);
            }

            entries.sort_by(|a, b| {
                let ka = parse_version_sort_key(&a.path);
                let kb = parse_version_sort_key(&b.path);
                ka.cmp(&kb)
                    .then_with(|| a.modified_epoch_secs.cmp(&b.modified_epoch_secs))
                    .then_with(|| a.path.cmp(&b.path))
            });

            let newest = entries.pop().expect("len >= 2").path;
            let older = entries.into_iter().map(|e| e.path).collect();
            (older, vec![newest])
        }
    }
}

pub fn scan_catalog(
    catalog: &RuleCatalog,
    probe: &dyn SystemProbe,
) -> Result<Vec<Finding>, SafetyError> {
    let running_lower: HashSet<String> = probe
        .running_processes()
        .into_iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();

    let mut findings = Vec::new();

    for rule in &catalog.rules {
        let mut protected_paths = Vec::with_capacity(rule.protect.len());
        for prot_tmpl in &rule.protect {
            let expanded = expand_env_template(prot_tmpl, |k| probe.env_var(k))?;
            protected_paths.push(PathBuf::from(expanded));
        }

        let mut to_measure = Vec::new();
        let mut kept_paths = Vec::new();
        let mut seen_paths = HashSet::new();

        for pattern_tmpl in &rule.paths {
            let expanded = expand_env_template(pattern_tmpl, |k| probe.env_var(k))?;
            let resolved = probe.resolve_pattern(&expanded);
            let (clean_candidates, kept) = partition_by_keep_policy(resolved, rule.keep);
            kept_paths.extend(kept);

            for cand in clean_candidates {
                let key = cand.to_string_lossy().to_ascii_lowercase();
                if seen_paths.insert(key) {
                    validate_target_path(&cand, &protected_paths)?;
                    to_measure.push(cand);
                }
            }
        }

        let mut targets = Vec::new();
        let mut total_bytes = 0u64;
        for path in to_measure {
            let measured = probe.measure_path(&path);
            if measured.size_bytes > 0 {
                total_bytes = total_bytes.saturating_add(measured.size_bytes);
                targets.push(measured);
            }
        }

        if targets.is_empty() {
            continue;
        }

        let running_blockers: Vec<String> = rule
            .requires_closed
            .iter()
            .filter(|req| running_lower.contains(&req.to_ascii_lowercase()))
            .cloned()
            .collect();

        findings.push(Finding {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            category: rule.category.clone(),
            risk: rule.risk,
            mode: rule.mode,
            command: rule.command.clone(),
            protected_paths,
            targets,
            kept_paths,
            running_blockers,
            total_bytes,
        });
    }

    // Highest recoverable space first for crisp UX
    findings.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
    Ok(findings)
}

pub fn build_clean_plan(findings: &[Finding], filter: &CleanFilter) -> CleanPlan {
    let wanted_ids: HashSet<String> = filter
        .rule_ids
        .iter()
        .map(|id| id.to_ascii_lowercase())
        .collect();

    let mut actions = Vec::new();
    let mut total_recoverable_bytes = 0u64;
    let mut total_blocked_bytes = 0u64;

    for f in findings {
        if !filter.categories.is_empty() && !filter.categories.contains(&f.category) {
            continue;
        }
        if !wanted_ids.is_empty() && !wanted_ids.contains(&f.rule_id.to_ascii_lowercase()) {
            continue;
        }

        if f.running_blockers.is_empty() {
            total_recoverable_bytes = total_recoverable_bytes.saturating_add(f.total_bytes);
        } else {
            total_blocked_bytes = total_blocked_bytes.saturating_add(f.total_bytes);
        }

        actions.push(PlannedAction {
            rule_id: f.rule_id.clone(),
            rule_name: f.rule_name.clone(),
            category: f.category.clone(),
            risk: f.risk,
            mode: f.mode,
            command: f.command.clone(),
            protected_paths: f.protected_paths.clone(),
            targets: f.targets.clone(),
            total_bytes: f.total_bytes,
            running_blockers: f.running_blockers.clone(),
        });
    }

    CleanPlan {
        actions,
        total_recoverable_bytes,
        total_blocked_bytes,
    }
}

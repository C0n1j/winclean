//! Pure domain models, safety guards, and rule evaluation engine for `winclean`.

pub mod apps;
pub mod model;
pub mod planner;
pub mod quarantine;
pub mod rules;
pub mod safety;

pub use apps::*;
pub use model::*;
pub use planner::{build_clean_plan, partition_by_keep_policy, scan_catalog};
pub use quarantine::*;
pub use rules::{CatalogError, RuleCatalog, DEFAULT_RULES_TOML};
pub use safety::{expand_env_template, validate_target_path, SafetyError};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};

    struct FakeProbe {
        env: HashMap<String, String>,
        patterns: HashMap<String, Vec<CandidateEntry>>,
        sizes: HashMap<PathBuf, (u64, u64)>,
        processes: Vec<String>,
    }

    impl SystemProbe for FakeProbe {
        fn env_var(&self, name: &str) -> Option<String> {
            self.env.get(&name.to_ascii_uppercase()).cloned()
        }

        fn resolve_pattern(&self, expanded_pattern: &str) -> Vec<CandidateEntry> {
            self.patterns
                .get(expanded_pattern)
                .cloned()
                .unwrap_or_default()
        }

        fn measure_path(&self, path: &Path) -> ScanTarget {
            let (size_bytes, file_count) = self.sizes.get(path).copied().unwrap_or((0, 0));
            ScanTarget {
                path: path.to_path_buf(),
                size_bytes,
                file_count,
            }
        }

        fn running_processes(&self) -> Vec<String> {
            self.processes.clone()
        }
    }

    #[test]
    fn parses_embedded_default_catalog_with_all_expected_categories() {
        let catalog = RuleCatalog::default_catalog().expect("default.toml should parse");
        assert!(catalog.rules.len() >= 18);

        let mut ids = HashSet::new();
        let mut categories = HashSet::new();
        for rule in &catalog.rules {
            assert!(ids.insert(rule.id.clone()), "duplicate id {}", rule.id);
            assert!(!rule.paths.is_empty(), "empty paths in {}", rule.id);
            categories.insert(rule.category.clone());
        }

        assert!(categories.contains(&Category::Temp));
        assert!(categories.contains(&Category::Updaters));
        assert!(categories.contains(&Category::Gpu));
        assert!(categories.contains(&Category::Dev));
    }

    #[test]
    fn expands_windows_env_templates_and_fails_closed_on_missing_var() {
        let lookup = |k: &str| match k.to_ascii_uppercase().as_str() {
            "LOCALAPPDATA" => Some(r"C:\Users\nicol\AppData\Local".to_string()),
            "USERPROFILE" => Some(r"C:\Users\nicol".to_string()),
            _ => None,
        };

        let ok = expand_env_template(r"%localappdata%\Temp", lookup).unwrap();
        assert_eq!(ok, r"C:\Users\nicol\AppData\Local\Temp");

        let missing = expand_env_template(r"%DOES_NOT_EXIST%\Temp", lookup);
        assert_eq!(
            missing,
            Err(SafetyError::MissingEnvVar("DOES_NOT_EXIST".to_string()))
        );
    }

    #[test]
    fn rejects_global_forbidden_and_protected_paths_including_ancestors() {
        let protected = vec![PathBuf::from(r"C:\Users\nicol\go\bin")];

        // Drive root and critical Windows paths must always fail
        assert!(matches!(
            validate_target_path(Path::new(r"C:\"), &protected),
            Err(SafetyError::UnsafeRootPath(_))
        ));
        assert!(matches!(
            validate_target_path(Path::new(r"c:\windows\installer"), &protected),
            Err(SafetyError::ForbiddenSystemPath(_))
        ));
        assert!(matches!(
            validate_target_path(Path::new(r"C:\Windows\WinSxS\Manifests"), &protected),
            Err(SafetyError::ForbiddenSystemPath(_))
        ));

        // Direct protected path and child of protected path must fail
        assert!(matches!(
            validate_target_path(Path::new(r"C:\Users\nicol\go\bin"), &protected),
            Err(SafetyError::ProtectedPathConflict { .. })
        ));
        assert!(matches!(
            validate_target_path(Path::new(r"C:\Users\nicol\go\bin\engram.exe"), &protected),
            Err(SafetyError::ProtectedPathConflict { .. })
        ));

        // Ancestor of a protected path must ALSO fail so go\bin cannot be wiped via go\
        assert!(matches!(
            validate_target_path(Path::new(r"C:\Users\nicol\go"), &protected),
            Err(SafetyError::ProtectedPathConflict { .. })
        ));

        // Sibling path go\pkg\mod is allowed
        assert!(validate_target_path(Path::new(r"C:\Users\nicol\go\pkg\mod"), &protected).is_ok());
    }

    #[test]
    fn keep_newest_retains_highest_numeric_version_not_lexicographic() {
        let entries = vec![
            CandidateEntry {
                path: PathBuf::from(r"C:\App\app-3.6.10"),
                modified_epoch_secs: 100,
            },
            CandidateEntry {
                path: PathBuf::from(r"C:\App\app-3.10.0"),
                modified_epoch_secs: 200,
            },
            CandidateEntry {
                path: PathBuf::from(r"C:\App\app-3.7.1"),
                modified_epoch_secs: 300,
            },
        ];

        let (to_clean, kept) = partition_by_keep_policy(entries, KeepPolicy::Newest);
        assert_eq!(kept, vec![PathBuf::from(r"C:\App\app-3.10.0")]);
        assert_eq!(to_clean.len(), 2);
        assert!(to_clean.contains(&PathBuf::from(r"C:\App\app-3.6.10")));
        assert!(to_clean.contains(&PathBuf::from(r"C:\App\app-3.7.1")));
    }

    #[test]
    fn scan_and_plan_respect_process_blockers_and_category_filters() {
        let toml = r#"
[[rule]]
id = "gh-old"
name = "GitHub Desktop Old"
category = "updaters"
risk = "safe"
paths = ["%LOCALAPPDATA%\\GitHubDesktop\\app-*"]
keep = "newest"
requires_closed = ["GitHubDesktop.exe"]
mode = "delete-dir"

[[rule]]
id = "go-mod"
name = "Go Mod Cache"
category = "dev"
risk = "safe"
paths = ["%USERPROFILE%\\go\\pkg\\mod"]
protect = ["%USERPROFILE%\\go\\bin"]
mode = "delete-dir"
"#;
        let catalog = RuleCatalog::from_toml_str(toml).unwrap();

        let mut env = HashMap::new();
        env.insert(
            "LOCALAPPDATA".to_string(),
            r"C:\Users\nicol\AppData\Local".to_string(),
        );
        env.insert("USERPROFILE".to_string(), r"C:\Users\nicol".to_string());

        let mut patterns = HashMap::new();
        patterns.insert(
            r"C:\Users\nicol\AppData\Local\GitHubDesktop\app-*".to_string(),
            vec![
                CandidateEntry {
                    path: PathBuf::from(r"C:\Users\nicol\AppData\Local\GitHubDesktop\app-3.6.11"),
                    modified_epoch_secs: 10,
                },
                CandidateEntry {
                    path: PathBuf::from(r"C:\Users\nicol\AppData\Local\GitHubDesktop\app-3.7.1"),
                    modified_epoch_secs: 20,
                },
            ],
        );
        patterns.insert(
            r"C:\Users\nicol\go\pkg\mod".to_string(),
            vec![CandidateEntry {
                path: PathBuf::from(r"C:\Users\nicol\go\pkg\mod"),
                modified_epoch_secs: 30,
            }],
        );

        let mut sizes = HashMap::new();
        sizes.insert(
            PathBuf::from(r"C:\Users\nicol\AppData\Local\GitHubDesktop\app-3.6.11"),
            (500_000_000, 120),
        );
        sizes.insert(
            PathBuf::from(r"C:\Users\nicol\AppData\Local\GitHubDesktop\app-3.7.1"),
            (520_000_000, 125),
        );
        sizes.insert(
            PathBuf::from(r"C:\Users\nicol\go\pkg\mod"),
            (1_500_000_000, 9000),
        );

        let probe = FakeProbe {
            env,
            patterns,
            sizes,
            processes: vec!["githubdesktop.exe".to_string()],
        };

        let findings = scan_catalog(&catalog, &probe).unwrap();
        assert_eq!(findings.len(), 2);

        let full_plan = build_clean_plan(&findings, &CleanFilter::default());
        assert_eq!(full_plan.total_recoverable_bytes, 1_500_000_000);
        assert_eq!(full_plan.total_blocked_bytes, 500_000_000);
        assert_eq!(full_plan.executable_actions().count(), 1);

        let dev_filter = CleanFilter {
            categories: vec![Category::Dev],
            rule_ids: vec![],
        };
        let dev_plan = build_clean_plan(&findings, &dev_filter);
        assert_eq!(dev_plan.actions.len(), 1);
        assert_eq!(dev_plan.actions[0].rule_id, "go-mod");
    }

    #[test]
    fn rejects_dot_and_dotdot_traversal_and_invalid_drives() {
        let protected = vec![PathBuf::from(r"C:\Users\nicol\go\bin")];

        assert!(
            validate_target_path(Path::new(r"C:\Safe\..\Windows\System32"), &protected).is_err()
        );
        assert!(validate_target_path(Path::new(r"C:\Temp\.."), &protected).is_err());
        assert!(validate_target_path(Path::new(r"C:\Temp\."), &protected).is_err());
        assert!(validate_target_path(Path::new(r"C:\Users\nicol\go\pkg\.."), &protected).is_err());
        assert!(validate_target_path(Path::new(r":\foo\bar"), &protected).is_err());
    }

    #[test]
    fn protects_winget_packages_and_its_ancestors_globally() {
        assert!(matches!(
            validate_target_path(
                Path::new(r"C:\Users\nicol\AppData\Local\Microsoft\WinGet\Packages"),
                &[]
            ),
            Err(SafetyError::ForbiddenSystemPath(_) | SafetyError::ProtectedPathConflict { .. })
        ));
        assert!(matches!(
            validate_target_path(
                Path::new(r"C:\Users\nicol\AppData\Local\Microsoft\WinGet"),
                &[]
            ),
            Err(SafetyError::ForbiddenSystemPath(_) | SafetyError::ProtectedPathConflict { .. })
        ));
    }

    #[test]
    fn keep_newest_handles_single_version_and_prerelease_tags() {
        let single = vec![CandidateEntry {
            path: PathBuf::from(r"C:\App\app-3.7.1"),
            modified_epoch_secs: 100,
        }];
        let (clean_single, kept_single) = partition_by_keep_policy(single, KeepPolicy::Newest);
        assert!(clean_single.is_empty());
        assert_eq!(kept_single, vec![PathBuf::from(r"C:\App\app-3.7.1")]);

        let prerelease_vs_stable = vec![
            CandidateEntry {
                path: PathBuf::from(r"C:\App\app-3.10.0-beta.1"),
                modified_epoch_secs: 500,
            },
            CandidateEntry {
                path: PathBuf::from(r"C:\App\app-3.10.0"),
                modified_epoch_secs: 400,
            },
        ];
        let (to_clean, kept) = partition_by_keep_policy(prerelease_vs_stable, KeepPolicy::Newest);
        assert_eq!(kept, vec![PathBuf::from(r"C:\App\app-3.10.0")]);
        assert_eq!(to_clean, vec![PathBuf::from(r"C:\App\app-3.10.0-beta.1")]);
    }
}

use crate::safety::validate_target_path;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegistryHive {
    Hklm,
    HklmWow64,
    Hkcu,
}

impl fmt::Display for RegistryHive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryHive::Hklm => write!(f, "HKLM"),
            RegistryHive::HklmWow64 => write!(f, "HKLM\\WOW6432Node"),
            RegistryHive::Hkcu => write!(f, "HKCU"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    pub id: String,
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<PathBuf>,
    pub resolved_install_target: Option<PathBuf>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub estimated_size_bytes: u64,
    pub real_size_bytes: u64,
    pub hive: RegistryHive,
    pub registry_key_path: String,
}

impl InstalledApp {
    pub fn effective_size_bytes(&self) -> u64 {
        if self.real_size_bytes > 0 {
            self.real_size_bytes
        } else {
            self.estimated_size_bytes
        }
    }

    pub fn is_junction_relocated(&self) -> bool {
        self.resolved_install_target.is_some()
    }

    /// Returns the uppercase drive prefix (e.g. `"C:"`, `"E:"`) where the app physically lives.
    pub fn effective_drive(&self) -> Option<String> {
        let path = self
            .resolved_install_target
            .as_deref()
            .or(self.install_location.as_deref())?;
        let raw = path.to_string_lossy();
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let mut chars = trimmed.chars();
        let letter = chars.next()?;
        let colon = chars.next()?;
        if letter.is_ascii_alphabetic() && colon == ':' {
            Some(format!("{}:", letter.to_ascii_uppercase()))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeftoverKind {
    Directory,
    File,
    Shortcut,
    RegistryKey,
}

impl fmt::Display for LeftoverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeftoverKind::Directory => write!(f, "dir"),
            LeftoverKind::File => write!(f, "file"),
            LeftoverKind::Shortcut => write!(f, "shortcut"),
            LeftoverKind::RegistryKey => write!(f, "registry"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    High,
    Medium,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Confidence::High => write!(f, "high"),
            Confidence::Medium => write!(f, "medium"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverItem {
    pub kind: LeftoverKind,
    pub confidence: Confidence,
    pub path_or_key: String,
    pub size_bytes: u64,
    pub reason: String,
}

const SHARED_VENDOR_ROOTS: &[&str] = &[
    "microsoft",
    "windows",
    "google",
    "adobe",
    "common files",
    "intel",
    "amd",
    "nvidia",
    "nvidia corporation",
    "realtek",
    "mozilla",
    "oracle",
    "java",
    "dotnet",
    "packages",
    "programs",
    "temp",
    "cache",
    "system",
    "users",
    "programdata",
    "apple",
    "electronic arts",
    "steam",
    "steamlibrary",
    "steamapps",
    "common",
    "epic games",
];

fn normalize_key(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn richness_score(app: &InstalledApp) -> u64 {
    let mut score = 0u64;
    if app.install_location.is_some() {
        score += 100;
    }
    if app.resolved_install_target.is_some() {
        score += 50;
    }
    if app.quiet_uninstall_string.is_some() {
        score += 25;
    }
    if app.uninstall_string.is_some() {
        score += 20;
    }
    if app.real_size_bytes > 0 {
        score += 10;
    }
    if app.publisher.is_some() {
        score += 5;
    }
    score
}

pub fn deduplicate_apps(apps: Vec<InstalledApp>) -> Vec<InstalledApp> {
    let mut best: HashMap<(String, String), InstalledApp> = HashMap::new();

    for app in apps {
        let norm_name = normalize_key(&app.display_name);
        if norm_name.is_empty() {
            continue;
        }
        let norm_ver = app
            .display_version
            .as_deref()
            .map(normalize_key)
            .unwrap_or_default();
        let key = (norm_name, norm_ver);

        match best.get(&key) {
            Some(existing) => {
                let incoming_better = (richness_score(&app), app.effective_size_bytes())
                    > (richness_score(existing), existing.effective_size_bytes());
                if incoming_better {
                    best.insert(key, app);
                }
            }
            None => {
                best.insert(key, app);
            }
        }
    }

    best.into_values().collect()
}

pub fn is_shared_vendor_root(name: &str) -> bool {
    let norm = normalize_key(name);
    SHARED_VENDOR_ROOTS.contains(&norm.as_str())
}

fn compact_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn significant_tokens(s: &str) -> Vec<String> {
    const GENERIC_TOKENS: &[&str] = &[
        "app",
        "pro",
        "plus",
        "studio",
        "edition",
        "version",
        "setup",
        "updater",
        "installer",
        "client",
        "desktop",
        "server",
        "windows",
        "win64",
        "win32",
        "video",
        "audio",
        "photo",
        "software",
        "player",
        "viewer",
        "manager",
        "pack",
    ];

    s.split(|c: char| !c.is_ascii_alphanumeric())
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| {
            t.len() >= 4
                && !t.chars().all(|c| c.is_ascii_digit())
                && !GENERIC_TOKENS.contains(&t.as_str())
        })
        .collect()
}

pub fn matches_app_folder(folder_name: &str, app_name: &str) -> bool {
    if is_shared_vendor_root(folder_name) {
        return false;
    }

    let folder_compact = compact_alnum(folder_name);
    let app_compact = compact_alnum(app_name);
    if folder_compact.len() < 4 || app_compact.len() < 4 {
        return false;
    }

    // Exact or prefix compact match (ignoring trailing version digits on app_name)
    let app_no_digits: String = app_compact
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .to_string();
    if folder_compact == app_compact
        || (!app_no_digits.is_empty() && folder_compact == app_no_digits)
        || (app_no_digits.len() >= 6 && folder_compact.contains(&app_no_digits))
        || (folder_compact.len() >= 6 && app_compact.contains(&folder_compact))
    {
        return true;
    }

    let app_tokens = significant_tokens(app_name);
    let folder_tokens = significant_tokens(folder_name);
    if app_tokens.is_empty() || folder_tokens.is_empty() {
        return false;
    }

    // Require at least 2 matching significant tokens, or 1 exact multi-char token when folder only has 1 token
    let overlap = folder_tokens
        .iter()
        .filter(|ft| app_tokens.contains(ft))
        .count();

    overlap >= 2 || (overlap == 1 && folder_tokens.len() == 1 && folder_tokens[0].len() >= 6)
}

pub fn is_safe_leftover_path(path: &Path) -> bool {
    if validate_target_path(path, &[]).is_err() {
        return false;
    }

    // Reject ProgramData / Program Files / AppData root-level shared vendor folders
    let Some(file_name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
        return false;
    };
    if is_shared_vendor_root(&file_name) {
        return false;
    }

    // Never allow a direct child of `C:\` (e.g. C:\Users, C:\Windows)
    path.components().count() > 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_app(name: &str, version: Option<&str>, hive: RegistryHive) -> InstalledApp {
        InstalledApp {
            id: format!("{hive}:{name}"),
            display_name: name.to_string(),
            display_version: version.map(str::to_string),
            publisher: Some("Acme Corp".to_string()),
            install_location: None,
            resolved_install_target: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            estimated_size_bytes: 0,
            real_size_bytes: 0,
            hive,
            registry_key_path: format!(
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{name}"
            ),
        }
    }

    #[test]
    fn deduplicates_registry_entries_keeping_richest_metadata() {
        let mut a1 = sample_app("Adobe Photoshop 2022", Some("23.5"), RegistryHive::Hklm);
        a1.estimated_size_bytes = 3_500_000_000;

        let mut a2 = sample_app(
            "Adobe Photoshop 2022",
            Some("23.5"),
            RegistryHive::HklmWow64,
        );
        a2.install_location = Some(PathBuf::from(
            r"C:\Program Files\Adobe\Adobe Photoshop 2022",
        ));
        a2.resolved_install_target =
            Some(PathBuf::from(r"E:\programas\Adobe\Adobe Photoshop 2022"));
        a2.uninstall_string = Some(r#""C:\Program Files\Adobe\uninst.exe""#.to_string());
        a2.real_size_bytes = 3_800_000_000;

        let deduped = deduplicate_apps(vec![a1, a2]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(
            deduped[0].resolved_install_target,
            Some(PathBuf::from(r"E:\programas\Adobe\Adobe Photoshop 2022"))
        );
        assert_eq!(deduped[0].effective_size_bytes(), 3_800_000_000);
    }

    #[test]
    fn blocks_shared_vendor_roots_and_system_paths() {
        assert!(is_shared_vendor_root("Microsoft"));
        assert!(is_shared_vendor_root("adobe"));
        assert!(is_shared_vendor_root("Google"));
        assert!(is_shared_vendor_root("Common Files"));
        assert!(!is_shared_vendor_root("HitPaw Video Enhancer"));

        assert!(!is_safe_leftover_path(Path::new(r"C:\Program Files")));
        assert!(!is_safe_leftover_path(Path::new(r"C:\Program Files\Adobe")));
        assert!(!is_safe_leftover_path(Path::new(
            r"C:\Users\nicol\AppData\Local\Microsoft"
        )));
        assert!(is_safe_leftover_path(Path::new(
            r"C:\Users\nicol\AppData\Local\HitPaw Video Enhancer"
        )));
    }

    #[test]
    fn matches_app_folders_without_false_positives_on_short_tokens() {
        assert!(matches_app_folder(
            "HitPaw Video Enhancer",
            "HitPaw Video Enhancer 3.1.0"
        ));
        assert!(matches_app_folder(
            "HitPawVideoEnhancer",
            "HitPaw Video Enhancer 3.1.0"
        ));
        assert!(!matches_app_folder("Microsoft", "Adobe Premiere Pro 2022"));
        assert!(!matches_app_folder("Video", "HitPaw Video Enhancer 3.1.0"));
    }

    #[test]
    fn extracts_effective_drive_preferring_resolved_junction_target() {
        let mut app = sample_app("Photoshop", Some("23.5"), RegistryHive::Hklm);
        assert_eq!(app.effective_drive(), None);

        app.install_location = Some(PathBuf::from(r"c:\Program Files\Adobe\Photoshop"));
        assert_eq!(app.effective_drive().as_deref(), Some("C:"));

        app.resolved_install_target = Some(PathBuf::from(r"e:\programas\Adobe\Photoshop"));
        assert_eq!(app.effective_drive().as_deref(), Some("E:"));
    }
}

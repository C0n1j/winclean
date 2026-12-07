use crate::apps::LeftoverKind;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedItem {
    pub kind: LeftoverKind,
    pub original_path_or_key: String,
    pub stored_relative_path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub restored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineManifest {
    pub id: String,
    pub app_name: String,
    pub created_epoch_secs: u64,
    pub items: Vec<QuarantinedItem>,
}

impl QuarantineManifest {
    pub fn total_bytes(&self) -> u64 {
        self.items
            .iter()
            .filter(|i| !i.restored)
            .fold(0u64, |sum, i| sum.saturating_add(i.size_bytes))
    }

    pub fn active_count(&self) -> usize {
        self.items.iter().filter(|i| !i.restored).count()
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }
}

pub fn make_quarantine_id(epoch_secs: u64, app_name: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in app_name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        format!("{epoch_secs}-app")
    } else {
        format!("{epoch_secs}-{slug}")
    }
}

pub fn select_default_quarantine_root(
    d_drive_exists: bool,
    local_app_data: Option<&str>,
) -> PathBuf {
    if d_drive_exists {
        return PathBuf::from(r"D:\.winclean-quarantine");
    }
    if let Some(local) = local_app_data {
        return PathBuf::from(local).join("winclean").join("quarantine");
    }
    PathBuf::from(r"C:\.winclean-quarantine")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_safe_quarantine_id_and_selects_d_drive_when_available() {
        let id = make_quarantine_id(1_700_000_000, "HitPaw Video Enhancer 3.1.0!");
        assert!(id.starts_with("1700000000-"));
        assert!(!id.contains(' '));
        assert!(!id.contains('!'));
        assert!(id.contains("hitpaw-video-enhancer"));

        assert_eq!(
            select_default_quarantine_root(true, Some(r"C:\Users\nicol\AppData\Local")),
            PathBuf::from(r"D:\.winclean-quarantine")
        );
        assert_eq!(
            select_default_quarantine_root(false, Some(r"C:\Users\nicol\AppData\Local")),
            PathBuf::from(r"C:\Users\nicol\AppData\Local\winclean\quarantine")
        );
    }

    #[test]
    fn manifest_round_trips_json_and_tracks_restored_items() {
        let m = QuarantineManifest {
            id: "1700000000-acme".into(),
            app_name: "Acme".into(),
            created_epoch_secs: 1_700_000_000,
            items: vec![
                QuarantinedItem {
                    kind: LeftoverKind::Directory,
                    original_path_or_key: r"C:\Apps\Acme".into(),
                    stored_relative_path: "files/000_Acme".into(),
                    size_bytes: 4096,
                    restored: false,
                },
                QuarantinedItem {
                    kind: LeftoverKind::RegistryKey,
                    original_path_or_key: r"HKCU\Software\Acme".into(),
                    stored_relative_path: "reg/001_acme.reg".into(),
                    size_bytes: 0,
                    restored: true,
                },
            ],
        };
        assert_eq!(m.total_bytes(), 4096);
        assert_eq!(m.active_count(), 1);

        let json = serde_json::to_string_pretty(&m).unwrap();
        let parsed: QuarantineManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, m);
    }
}

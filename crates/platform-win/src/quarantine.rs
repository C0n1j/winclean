use crate::{
    is_cloud_only_attributes, is_reparse_point_attributes, remove_entry_safe, WindowsSystemProbe,
};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use winclean_core::{
    is_safe_leftover_path, make_quarantine_id, select_default_quarantine_root, LeftoverItem,
    LeftoverKind, QuarantineManifest, QuarantinedItem, SystemProbe,
};

#[derive(Debug, Clone)]
pub struct QuarantineOutcome {
    pub manifest: QuarantineManifest,
    pub bytes_moved: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RestoreOutcome {
    pub id: String,
    pub restored_items: usize,
    pub warnings: Vec<String>,
}

pub fn default_quarantine_root() -> PathBuf {
    let d_exists = Path::new(r"D:\").is_dir();
    let local = std::env::var("LOCALAPPDATA").ok();
    select_default_quarantine_root(d_exists, local.as_deref())
}

fn copy_tree_safe(src: &Path, dst: &Path) -> Result<u64, String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let attrs = meta.file_attributes();

    if is_cloud_only_attributes(attrs) || is_reparse_point_attributes(attrs) {
        return Ok(0);
    }

    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
        let mut copied = 0u64;
        let entries = fs::read_dir(src).map_err(|e| format!("{}: {e}", src.display()))?;
        for entry in entries.flatten() {
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copied = copied.saturating_add(copy_tree_safe(&child_src, &child_dst)?);
        }
        Ok(copied)
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        fs::copy(src, dst).map_err(|e| format!("{} -> {}: {e}", src.display(), dst.display()))?;
        Ok(meta.len())
    }
}

fn move_path_safe(src: &Path, dst: &Path) -> Result<u64, String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let attrs = meta.file_attributes();
    if is_cloud_only_attributes(attrs) {
        return Err(format!(
            "refusing to move cloud-only placeholder '{}'",
            src.display()
        ));
    }

    if is_reparse_point_attributes(attrs) {
        // Never follow or copy through a junction/reparse point: unlink only the junction itself.
        let skipped = remove_entry_safe(src, true);
        if skipped > 0 {
            return Err(format!(
                "could not unlink reparse point '{}'",
                src.display()
            ));
        }
        return Ok(0);
    }

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }

    // Fast atomic rename when on the same volume
    if fs::rename(src, dst).is_ok() {
        return Ok(meta.len());
    }

    // Cross-volume move (e.g. C:\ -> D:\.winclean-quarantine): copy safely then remove source
    let copied = copy_tree_safe(src, dst)?;
    let skipped = remove_entry_safe(src, true);
    if skipped > 0 {
        return Err(format!(
            "copied '{}' to quarantine, but {skipped} locked items remained at source",
            src.display()
        ));
    }
    Ok(copied)
}

fn parse_reg_command_target(full_key: &str) -> Option<(String, Option<&'static str>)> {
    if let Some(rest) = full_key.strip_prefix(r"HKLM\WOW6432Node\") {
        Some((format!(r"HKLM\{rest}"), Some("/reg:32")))
    } else if full_key.starts_with(r"HKLM\") {
        Some((full_key.to_string(), Some("/reg:64")))
    } else if full_key.starts_with(r"HKCU\") {
        Some((full_key.to_string(), None))
    } else {
        None
    }
}

fn export_and_delete_registry_key(full_key: &str, reg_file: &Path) -> Result<(), String> {
    let (reg_path, view_flag) = parse_reg_command_target(full_key)
        .ok_or_else(|| format!("unsupported registry root in '{full_key}'"))?;

    if let Some(parent) = reg_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }

    let mut export_args = vec![
        "export".to_string(),
        reg_path.clone(),
        reg_file.to_string_lossy().to_string(),
        "/y".to_string(),
    ];
    if let Some(flag) = view_flag {
        export_args.push(flag.to_string());
    }

    let export_out = Command::new("reg.exe")
        .args(&export_args)
        .output()
        .map_err(|e| format!("failed to run reg.exe export: {e}"))?;

    if !export_out.status.success() {
        let stderr = String::from_utf8_lossy(&export_out.stderr)
            .trim()
            .to_string();
        return Err(format!("reg export failed for '{full_key}': {stderr}"));
    }

    let exported_len = fs::metadata(reg_file).map(|m| m.len()).unwrap_or(0);
    if exported_len == 0 {
        return Err(format!("reg export produced empty backup for '{full_key}'"));
    }

    let mut del_args = vec!["delete".to_string(), reg_path, "/f".to_string()];
    if let Some(flag) = view_flag {
        del_args.push(flag.to_string());
    }
    let del_out = Command::new("reg.exe")
        .args(&del_args)
        .output()
        .map_err(|e| format!("failed to run reg.exe delete: {e}"))?;

    if !del_out.status.success() {
        let stderr = String::from_utf8_lossy(&del_out.stderr).trim().to_string();
        return Err(format!(
            "reg delete failed for '{full_key}' (backup saved at '{}'): {stderr}",
            reg_file.display()
        ));
    }

    Ok(())
}

pub fn quarantine_leftovers(
    app_name: &str,
    items: &[LeftoverItem],
    quarantine_root: &Path,
    probe: &WindowsSystemProbe,
) -> Result<QuarantineOutcome, String> {
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let id = make_quarantine_id(epoch, app_name);
    let bundle_dir = quarantine_root.join(&id);
    fs::create_dir_all(&bundle_dir).map_err(|e| format!("{}: {e}", bundle_dir.display()))?;

    let mut quarantined = Vec::new();
    let mut bytes_moved = 0u64;
    let mut warnings = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        match item.kind {
            LeftoverKind::Directory | LeftoverKind::File | LeftoverKind::Shortcut => {
                let src = Path::new(&item.path_or_key);
                if !is_safe_leftover_path(src) {
                    warnings.push(format!("refused unsafe leftover path '{}'", src.display()));
                    continue;
                }
                if fs::symlink_metadata(src).is_err() {
                    continue;
                }
                let measured = probe.measure_path(src).size_bytes;
                let leaf = src
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "item".to_string());
                let rel = format!("files/{idx:03}_{leaf}");
                let dst = bundle_dir.join(&rel);

                match move_path_safe(src, &dst) {
                    Ok(moved) => {
                        let recorded_bytes = measured.max(moved);
                        bytes_moved = bytes_moved.saturating_add(recorded_bytes);
                        quarantined.push(QuarantinedItem {
                            kind: item.kind,
                            original_path_or_key: item.path_or_key.clone(),
                            stored_relative_path: rel,
                            size_bytes: recorded_bytes,
                            restored: false,
                        });
                    }
                    Err(err) => warnings.push(err),
                }
            }
            LeftoverKind::RegistryKey => {
                let rel = format!("reg/{idx:03}_key.reg");
                let reg_file = bundle_dir.join(&rel);
                match export_and_delete_registry_key(&item.path_or_key, &reg_file) {
                    Ok(()) => {
                        quarantined.push(QuarantinedItem {
                            kind: LeftoverKind::RegistryKey,
                            original_path_or_key: item.path_or_key.clone(),
                            stored_relative_path: rel,
                            size_bytes: 0,
                            restored: false,
                        });
                    }
                    Err(err) => warnings.push(err),
                }
            }
        }
    }

    let manifest = QuarantineManifest {
        id,
        app_name: app_name.to_string(),
        created_epoch_secs: epoch,
        items: quarantined,
    };

    let manifest_path = bundle_dir.join("manifest.json");
    let json = manifest
        .to_json_pretty()
        .map_err(|e| format!("failed to serialize quarantine manifest: {e}"))?;
    fs::write(&manifest_path, json).map_err(|e| format!("{}: {e}", manifest_path.display()))?;

    Ok(QuarantineOutcome {
        manifest,
        bytes_moved,
        warnings,
    })
}

pub fn list_quarantines(quarantine_root: &Path) -> Vec<QuarantineManifest> {
    let Ok(entries) = fs::read_dir(quarantine_root) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let m_path = entry.path().join("manifest.json");
        if let Ok(raw) = fs::read_to_string(&m_path) {
            if let Ok(manifest) = QuarantineManifest::from_json_str(&raw) {
                list.push(manifest);
            }
        }
    }
    list.sort_by_key(|m| std::cmp::Reverse(m.created_epoch_secs));
    list
}

pub fn restore_quarantine(id: &str, quarantine_root: &Path) -> Result<RestoreOutcome, String> {
    let bundle_dir = quarantine_root.join(id);
    let manifest_path = bundle_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read '{}': {e}", manifest_path.display()))?;
    let mut manifest = QuarantineManifest::from_json_str(&raw)
        .map_err(|e| format!("invalid manifest '{}': {e}", manifest_path.display()))?;

    let mut restored_items = 0usize;
    let mut warnings = Vec::new();

    for item in &mut manifest.items {
        if item.restored {
            continue;
        }
        let stored = bundle_dir.join(&item.stored_relative_path);
        match item.kind {
            LeftoverKind::Directory | LeftoverKind::File | LeftoverKind::Shortcut => {
                if !stored.exists() {
                    warnings.push(format!("missing quarantined data '{}'", stored.display()));
                    continue;
                }
                let orig = Path::new(&item.original_path_or_key);
                match move_path_safe(&stored, orig) {
                    Ok(_) => {
                        item.restored = true;
                        restored_items += 1;
                    }
                    Err(err) => warnings.push(err),
                }
            }
            LeftoverKind::RegistryKey => {
                if !stored.exists() {
                    warnings.push(format!("missing .reg backup '{}'", stored.display()));
                    continue;
                }
                let out = Command::new("reg.exe")
                    .args(["import", &stored.to_string_lossy()])
                    .output()
                    .map_err(|e| format!("failed to run reg.exe import: {e}"))?;
                if out.status.success() {
                    item.restored = true;
                    restored_items += 1;
                } else {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    warnings.push(format!(
                        "reg import failed for '{}': {stderr}",
                        item.original_path_or_key
                    ));
                }
            }
        }
    }

    let updated = manifest
        .to_json_pretty()
        .map_err(|e| format!("failed to serialize updated manifest: {e}"))?;
    fs::write(&manifest_path, updated).map_err(|e| format!("{}: {e}", manifest_path.display()))?;

    Ok(RestoreOutcome {
        id: manifest.id,
        restored_items,
        warnings,
    })
}

pub fn purge_quarantine(id: &str, quarantine_root: &Path) -> Result<u64, String> {
    let bundle_dir = quarantine_root.join(id);
    if !bundle_dir.join("manifest.json").is_file() {
        return Err(format!("quarantine bundle '{id}' not found"));
    }
    let probe = WindowsSystemProbe::new();
    let size = probe.measure_path(&bundle_dir).size_bytes;
    let skipped = remove_entry_safe(&bundle_dir, true);
    if skipped > 0 {
        return Err(format!(
            "partially purged '{id}', {skipped} locked items remained"
        ));
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use winclean_core::{Confidence, LeftoverKind};

    #[test]
    fn quarantines_restores_and_purges_leftover_files_and_dirs() {
        let tmp = TempDir::new().unwrap();
        let app_dir = tmp.path().join("FakeAppData").join("AcmeTool");
        let q_root = tmp.path().join("quarantine_root");
        fs::create_dir_all(&app_dir).unwrap();
        let cfg_file = app_dir.join("config.json");
        fs::write(&cfg_file, br#"{"theme":"dark"}"#).unwrap();

        let mut perms = fs::metadata(&cfg_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&cfg_file, perms).unwrap();

        let items = vec![LeftoverItem {
            kind: LeftoverKind::Directory,
            confidence: Confidence::High,
            path_or_key: app_dir.to_string_lossy().to_string(),
            size_bytes: 16,
            reason: "InstallLocation".into(),
        }];

        let probe = WindowsSystemProbe::new();
        let outcome = quarantine_leftovers("AcmeTool", &items, &q_root, &probe).unwrap();
        assert_eq!(outcome.manifest.items.len(), 1);
        assert!(
            !app_dir.exists(),
            "source dir should be moved to quarantine"
        );

        let listed = list_quarantines(&q_root);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, outcome.manifest.id);
        assert_eq!(listed[0].active_count(), 1);

        let restore = restore_quarantine(&outcome.manifest.id, &q_root).unwrap();
        assert_eq!(restore.restored_items, 1);
        assert!(cfg_file.exists(), "config.json must be restored");
        assert_eq!(fs::read(&cfg_file).unwrap(), br#"{"theme":"dark"}"#);

        let listed_after = list_quarantines(&q_root);
        assert_eq!(listed_after[0].active_count(), 0);

        let _purged = purge_quarantine(&outcome.manifest.id, &q_root).unwrap();
        assert!(list_quarantines(&q_root).is_empty());
    }
}

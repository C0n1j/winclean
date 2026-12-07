//! Windows platform adapter for `winclean` (cloud-aware filesystem, process list, disk space).

pub mod apps;
pub mod quarantine;

use rayon::prelude::*;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;
use winclean_core::{
    validate_target_path, ActionOutcome, CandidateEntry, CleanMode, PlannedAction, SafetyError,
    ScanTarget, SystemProbe,
};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

pub const CLOUD_PLACEHOLDER_MASK: u32 =
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriveSpace {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Default, Clone)]
pub struct WindowsSystemProbe {
    env_overrides: HashMap<String, String>,
}

impl WindowsSystemProbe {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_env_overrides(env_overrides: HashMap<String, String>) -> Self {
        Self {
            env_overrides: env_overrides
                .into_iter()
                .map(|(k, v)| (k.to_ascii_uppercase(), v))
                .collect(),
        }
    }
}

#[inline]
pub fn is_cloud_only_attributes(attrs: u32) -> bool {
    (attrs & CLOUD_PLACEHOLDER_MASK) != 0
}

#[inline]
pub fn is_reparse_point_attributes(attrs: u32) -> bool {
    (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

pub fn query_drive_space(drive_root: &str) -> Option<DriveSpace> {
    let mut wide: Vec<u16> = OsStr::new(drive_root).encode_wide().collect();
    wide.push(0);

    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;

    // SAFETY: `wide` is null-terminated UTF-16 and output pointers are valid local u64s.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            &mut total_bytes,
            &mut total_free,
        )
    };
    if ok != 0 {
        Some(DriveSpace {
            total_bytes,
            free_bytes: free_avail,
        })
    } else {
        None
    }
}

/// Fixed (non-removable, non-network) drive roots such as `C:\\`.
pub fn list_fixed_drives() -> Vec<String> {
    // Win32 GetDriveTypeW return value for a fixed disk.
    const DRIVE_FIXED: u32 = 3;
    // SAFETY: GetLogicalDrives takes no arguments and returns a bitmask.
    let drives = unsafe { GetLogicalDrives() };
    (b'A'..=b'Z')
        .filter(|&letter| drives & (1 << (letter - b'A')) != 0)
        .filter_map(|letter| {
            let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
            // SAFETY: root is a NUL-terminated UTF-16 drive root, live for the call.
            (unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED)
                .then(|| format!("{}:\\", char::from(letter)))
        })
        .collect()
}

pub fn list_running_processes() -> Vec<String> {
    struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: Valid snapshot handle owned by HandleGuard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    // SAFETY: Standard Win32 ToolHelp process snapshot call.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }
    let _guard = HandleGuard(snap);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut names = Vec::new();
    // SAFETY: `entry.dwSize` is initialized to `sizeof(PROCESSENTRY32W)`.
    let mut has_item = unsafe { Process32FirstW(snap, &mut entry) };
    while has_item != 0 {
        let nul_pos = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
        if !exe.is_empty() {
            names.push(exe);
        }
        has_item = unsafe { Process32NextW(snap, &mut entry) };
    }
    names
}

fn wildcard_match_ci(pattern: &str, candidate: &str) -> bool {
    let p = pattern.to_ascii_lowercase().into_bytes();
    let s = candidate.to_ascii_lowercase().into_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_pi, mut match_si) = (None, 0usize);

    while si < s.len() {
        if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            match_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_si += 1;
            si = match_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn modified_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn measure_subtree_serial(root: &Path) -> (u64, u64) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return (0, 0);
    };
    let root_attrs = root_meta.file_attributes();
    if is_reparse_point_attributes(root_attrs) || is_cloud_only_attributes(root_attrs) {
        return (0, 0);
    }
    if (root_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return (root_meta.len(), 1);
    }

    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let attrs = meta.file_attributes();
            if is_reparse_point_attributes(attrs) || is_cloud_only_attributes(attrs) {
                continue;
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                stack.push(entry.path());
            } else {
                total_bytes = total_bytes.saturating_add(meta.len());
                file_count = file_count.saturating_add(1);
            }
        }
    }

    (total_bytes, file_count)
}

impl SystemProbe for WindowsSystemProbe {
    fn env_var(&self, name: &str) -> Option<String> {
        if let Some(val) = self.env_overrides.get(&name.to_ascii_uppercase()) {
            return Some(val.clone());
        }
        std::env::var(name).ok()
    }

    fn resolve_pattern(&self, expanded_pattern: &str) -> Vec<CandidateEntry> {
        let p = Path::new(expanded_pattern);
        let Some(file_pat) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
            return Vec::new();
        };

        if !file_pat.contains('*') {
            let Ok(meta) = fs::symlink_metadata(p) else {
                return Vec::new();
            };
            let attrs = meta.file_attributes();
            if is_reparse_point_attributes(attrs) || is_cloud_only_attributes(attrs) {
                return Vec::new();
            }
            return vec![CandidateEntry {
                path: p.to_path_buf(),
                modified_epoch_secs: modified_secs(&meta),
            }];
        }

        let Some(parent) = p.parent() else {
            return Vec::new();
        };
        let Ok(entries) = fs::read_dir(parent) else {
            return Vec::new();
        };

        let mut matches = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !wildcard_match_ci(&file_pat, &name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let attrs = meta.file_attributes();
            if is_reparse_point_attributes(attrs) || is_cloud_only_attributes(attrs) {
                continue;
            }
            matches.push(CandidateEntry {
                path: entry.path(),
                modified_epoch_secs: modified_secs(&meta),
            });
        }
        matches
    }

    fn measure_path(&self, path: &Path) -> ScanTarget {
        let Ok(root_meta) = fs::symlink_metadata(path) else {
            return ScanTarget {
                path: path.to_path_buf(),
                size_bytes: 0,
                file_count: 0,
            };
        };
        let root_attrs = root_meta.file_attributes();
        if is_reparse_point_attributes(root_attrs) || is_cloud_only_attributes(root_attrs) {
            return ScanTarget {
                path: path.to_path_buf(),
                size_bytes: 0,
                file_count: 0,
            };
        }
        if (root_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return ScanTarget {
                path: path.to_path_buf(),
                size_bytes: root_meta.len(),
                file_count: 1,
            };
        }

        // Fan out across first-level child directories in parallel with rayon
        let Ok(entries) = fs::read_dir(path) else {
            return ScanTarget {
                path: path.to_path_buf(),
                size_bytes: 0,
                file_count: 0,
            };
        };

        let mut root_bytes = 0u64;
        let mut root_files = 0u64;
        let mut child_dirs: Vec<PathBuf> = Vec::new();

        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let attrs = meta.file_attributes();
            if is_reparse_point_attributes(attrs) || is_cloud_only_attributes(attrs) {
                continue;
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                child_dirs.push(entry.path());
            } else {
                root_bytes = root_bytes.saturating_add(meta.len());
                root_files = root_files.saturating_add(1);
            }
        }

        let (sub_bytes, sub_files) = child_dirs
            .par_iter()
            .map(|d| measure_subtree_serial(d))
            .reduce(
                || (0u64, 0u64),
                |(b1, f1), (b2, f2)| (b1.saturating_add(b2), f1.saturating_add(f2)),
            );

        ScanTarget {
            path: path.to_path_buf(),
            size_bytes: root_bytes.saturating_add(sub_bytes),
            file_count: root_files.saturating_add(sub_files),
        }
    }

    fn running_processes(&self) -> Vec<String> {
        list_running_processes()
    }
}

fn clear_readonly_if_needed(path: &Path, attrs: u32) {
    if (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        if let Ok(meta) = fs::symlink_metadata(path) {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// Removes an item safely without EVER descending into NTFS directory junctions/symlinks
/// or deleting OneDrive cloud-only placeholder files.
/// Returns count of locked, cloud-only, or unremovable entries skipped.
pub(crate) fn remove_entry_safe(target: &Path, remove_root_dir: bool) -> u64 {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return 0;
    };
    let attrs = meta.file_attributes();

    // Never delete or hydrate OneDrive cloud-only placeholders
    if is_cloud_only_attributes(attrs) {
        return 1;
    }

    // Never follow junctions or symlinks: unlink only the reparse point itself if removing root!
    if is_reparse_point_attributes(attrs) {
        if remove_root_dir {
            clear_readonly_if_needed(target, attrs);
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                if fs::remove_dir(target).is_err() {
                    return 1;
                }
            } else if fs::remove_file(target).is_err() {
                return 1;
            }
        }
        return 0;
    }

    if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        clear_readonly_if_needed(target, attrs);
        return u64::from(fs::remove_file(target).is_err());
    }

    let mut skipped_locked = 0u64;
    if let Ok(entries) = fs::read_dir(target) {
        for entry in entries.flatten() {
            skipped_locked = skipped_locked.saturating_add(remove_entry_safe(&entry.path(), true));
        }
    }

    if remove_root_dir && skipped_locked == 0 {
        clear_readonly_if_needed(target, attrs);
        if fs::remove_dir(target).is_err() {
            skipped_locked = skipped_locked.saturating_add(1);
        }
    }

    skipped_locked
}

pub fn execute_planned_action(
    action: &PlannedAction,
    probe: &dyn SystemProbe,
) -> Result<ActionOutcome, SafetyError> {
    // Defense in depth: re-verify every target path against global & per-rule protections before mutating
    for t in &action.targets {
        validate_target_path(&t.path, &action.protected_paths)?;
    }

    let bytes_before: u64 = action
        .targets
        .iter()
        .map(|t| probe.measure_path(&t.path).size_bytes)
        .sum();

    let mut command_ran = false;
    let mut warnings = Vec::new();
    let mut skipped_locked_files = 0u64;

    if let Some(cmd) = &action.command {
        let has_fs_fallback = action.mode != CleanMode::CommandOnly;
        match Command::new(&cmd.program).args(&cmd.args).output() {
            Ok(out) if out.status.success() => {
                command_ran = true;
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let suffix = if has_fs_fallback {
                    "; using fallback"
                } else {
                    ""
                };
                warnings.push(format!(
                    "command '{}' exited with {}: {}{}",
                    cmd.program, out.status, stderr, suffix
                ));
            }
            Err(err) => {
                let suffix = if has_fs_fallback {
                    "; using fallback"
                } else {
                    ""
                };
                warnings.push(format!(
                    "command '{}' unavailable ({err}){suffix}",
                    cmd.program
                ));
            }
        }
    }

    // Only run direct filesystem fallback when no native command succeeded
    if !command_ran {
        match action.mode {
            CleanMode::CommandOnly => {}
            CleanMode::DeleteDir => {
                for t in &action.targets {
                    skipped_locked_files =
                        skipped_locked_files.saturating_add(remove_entry_safe(&t.path, true));
                }
            }
            CleanMode::ClearContents => {
                for t in &action.targets {
                    skipped_locked_files =
                        skipped_locked_files.saturating_add(remove_entry_safe(&t.path, false));
                }
            }
        }
    }

    let bytes_after: u64 = action
        .targets
        .iter()
        .map(|t| probe.measure_path(&t.path).size_bytes)
        .sum();

    Ok(ActionOutcome {
        rule_id: action.rule_id.clone(),
        rule_name: action.rule_name.clone(),
        bytes_before,
        bytes_after,
        command_ran,
        skipped_locked_files,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use winclean_core::{Category, RiskLevel};

    fn create_junction(link: &Path, target: &Path) {
        let status = Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .expect("cmd mklink /J should execute");
        assert!(status.success(), "mklink /J failed");
    }

    #[test]
    fn lists_fixed_drives_including_system_drive() {
        let drives = list_fixed_drives();
        assert!(
            drives.iter().any(|d| d.eq_ignore_ascii_case(r"C:\")),
            "expected C:\\ in {drives:?}"
        );
        assert!(drives.iter().all(|d| d.ends_with('\\')));
    }

    #[test]
    fn skips_directory_junctions_and_cloud_attributes_during_scan() {
        assert!(is_cloud_only_attributes(
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ));
        assert!(is_cloud_only_attributes(FILE_ATTRIBUTE_OFFLINE));
        assert!(!is_cloud_only_attributes(FILE_ATTRIBUTE_READONLY));
        assert!(is_reparse_point_attributes(FILE_ATTRIBUTE_REPARSE_POINT));

        let tmp = TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");
        let outside_dir = tmp.path().join("outside_precious");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        fs::write(cache_dir.join("local.bin"), vec![1u8; 4096]).unwrap();
        fs::write(outside_dir.join("precious.bin"), vec![2u8; 65536]).unwrap();

        let junc = cache_dir.join("linked_outside");
        create_junction(&junc, &outside_dir);

        let probe = WindowsSystemProbe::new();
        let measured = probe.measure_path(&cache_dir);
        assert_eq!(measured.file_count, 1);
        assert_eq!(measured.size_bytes, 4096);
    }

    #[test]
    fn resolves_wildcard_patterns_and_deletes_readonly_without_following_junctions() {
        let tmp = TempDir::new().unwrap();
        let gh_root = tmp.path().join("GitHubDesktop");
        let old_ver = gh_root.join("app-3.6.10");
        let new_ver = gh_root.join("app-3.7.1");
        let outside_canary_dir = tmp.path().join("canary");

        fs::create_dir_all(&old_ver).unwrap();
        fs::create_dir_all(&new_ver).unwrap();
        fs::create_dir_all(&outside_canary_dir).unwrap();

        let ro_file = old_ver.join("readonly_module.zip");
        fs::write(&ro_file, vec![7u8; 8192]).unwrap();
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_file, perms).unwrap();

        let canary_file = outside_canary_dir.join("canary.txt");
        fs::write(&canary_file, b"DO_NOT_DELETE_ME").unwrap();
        create_junction(&old_ver.join("junc_to_canary"), &outside_canary_dir);

        fs::write(new_ver.join("current.exe"), vec![9u8; 4096]).unwrap();

        let probe = WindowsSystemProbe::new();
        let pattern = format!(r"{}\app-*", gh_root.display());
        let resolved = probe.resolve_pattern(&pattern);
        assert_eq!(resolved.len(), 2);

        let action = PlannedAction {
            rule_id: "test-ro-clean".to_string(),
            rule_name: "Test ReadOnly Clean".to_string(),
            category: Category::Updaters,
            risk: RiskLevel::Safe,
            mode: CleanMode::DeleteDir,
            command: None,
            protected_paths: vec![],
            targets: vec![probe.measure_path(&old_ver)],
            total_bytes: 8192,
            running_blockers: vec![],
        };

        let outcome = execute_planned_action(&action, &probe).unwrap();
        assert_eq!(outcome.bytes_freed(), 8192);
        assert!(!old_ver.exists(), "old_ver directory should be deleted");
        assert!(
            canary_file.exists(),
            "canary behind NTFS junction MUST remain untouched"
        );
        assert!(new_ver.exists(), "new_ver must remain untouched");
    }

    #[test]
    fn clear_contents_keeps_root_dir_and_queries_drive_and_processes() {
        let tmp = TempDir::new().unwrap();
        let temp_dir = tmp.path().join("TempRoot");
        let sub = temp_dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("a.tmp"), vec![3u8; 2048]).unwrap();

        let probe = WindowsSystemProbe::new();
        let action = PlannedAction {
            rule_id: "test-temp".to_string(),
            rule_name: "Test Temp".to_string(),
            category: Category::Temp,
            risk: RiskLevel::Safe,
            mode: CleanMode::ClearContents,
            command: None,
            protected_paths: vec![],
            targets: vec![probe.measure_path(&temp_dir)],
            total_bytes: 2048,
            running_blockers: vec![],
        };

        let outcome = execute_planned_action(&action, &probe).unwrap();
        assert_eq!(outcome.bytes_freed(), 2048);
        assert!(temp_dir.exists(), "ClearContents must keep root directory");
        assert!(!sub.exists(), "child directory should be removed");

        let space = query_drive_space(r"C:\").expect("C:\\ drive space should resolve");
        assert!(space.total_bytes > 10_000_000_000);
        assert!(space.free_bytes > 0);

        let procs = list_running_processes();
        assert!(!procs.is_empty());
    }

    #[test]
    fn preserves_cloud_placeholders_and_skips_fallback_when_command_succeeds() {
        use windows_sys::Win32::Storage::FileSystem::SetFileAttributesW;

        let tmp = TempDir::new().unwrap();
        let cache_dir = tmp.path().join("CloudMixedCache");
        fs::create_dir_all(&cache_dir).unwrap();

        let local_f = cache_dir.join("local.tmp");
        let cloud_f = cache_dir.join("cloud_doc.docx");
        fs::write(&local_f, vec![1u8; 1024]).unwrap();
        fs::write(&cloud_f, vec![2u8; 2048]).unwrap();

        let mut wide: Vec<u16> = OsStr::new(&cloud_f).encode_wide().collect();
        wide.push(0);
        let ok = unsafe { SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_OFFLINE) };
        assert_ne!(ok, 0, "SetFileAttributesW(FILE_ATTRIBUTE_OFFLINE) failed");

        let probe = WindowsSystemProbe::new();
        let measured = probe.measure_path(&cache_dir);
        assert_eq!(
            measured.size_bytes, 1024,
            "cloud placeholder must count as 0 local bytes"
        );

        // 1. When native command succeeds, fallback DeleteDir MUST NOT run
        let cmd_action = PlannedAction {
            rule_id: "cmd-first".to_string(),
            rule_name: "Command First".to_string(),
            category: Category::Dev,
            risk: RiskLevel::Safe,
            mode: CleanMode::DeleteDir,
            command: Some(winclean_core::ToolCommand {
                program: "cmd.exe".to_string(),
                args: vec!["/C".to_string(), "exit".to_string(), "0".to_string()],
            }),
            protected_paths: vec![],
            targets: vec![measured.clone()],
            total_bytes: 1024,
            running_blockers: vec![],
        };
        let cmd_outcome = execute_planned_action(&cmd_action, &probe).unwrap();
        assert!(cmd_outcome.command_ran);
        assert!(
            local_f.exists(),
            "fallback delete must not run when native command succeeded"
        );

        // 2. Direct DeleteDir must remove local_f while preserving OFFLINE cloud_f
        let del_action = PlannedAction {
            command: None,
            ..cmd_action
        };
        let del_outcome = execute_planned_action(&del_action, &probe).unwrap();
        assert!(!local_f.exists(), "local cache file should be deleted");
        assert!(
            cloud_f.exists(),
            "OFFLINE cloud placeholder MUST NOT be deleted"
        );
        assert!(del_outcome.skipped_locked_files >= 1);

        // Clear OFFLINE attribute before TempDir drop so TempDir cleanup succeeds cleanly
        unsafe { SetFileAttributesW(wide.as_ptr(), 0x80) };
    }
}

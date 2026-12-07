use crate::{is_reparse_point_attributes, WindowsSystemProbe, FILE_ATTRIBUTE_DIRECTORY};
use rayon::prelude::*;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use winclean_core::{
    deduplicate_apps, is_safe_leftover_path, is_shared_vendor_root, matches_app_folder, Confidence,
    InstalledApp, LeftoverItem, LeftoverKind, RegistryHive, SystemProbe,
};
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_SZ,
};

const UNINSTALL_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Valid HKEY opened by RegOpenKeyExW.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn root_hkey(hive: RegistryHive) -> (HKEY, u32) {
    match hive {
        RegistryHive::Hklm => (HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_64KEY),
        RegistryHive::HklmWow64 => (HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_32KEY),
        RegistryHive::Hkcu => (HKEY_CURRENT_USER, KEY_READ),
    }
}

fn reg_key_exists(hive: RegistryHive, subkey: &str) -> bool {
    let (root, sam) = root_hkey(hive);
    let wide = to_wide_nul(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let status = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, sam, &mut handle) };
    if status == ERROR_SUCCESS {
        let _guard = RegKeyGuard(handle);
        true
    } else {
        false
    }
}

fn read_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name = to_wide_nul(value_name);
    let mut val_type: u32 = 0;
    let mut byte_len: u32 = 0;

    // SAFETY: Query buffer size first.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if status != ERROR_SUCCESS || byte_len < 2 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ)
    {
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            buf.as_mut_ptr().cast(),
            &mut byte_len,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..nul]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let wide_name = to_wide_nul(value_name);
    let mut val_type: u32 = 0;
    let mut data: u32 = 0;
    let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;

    // SAFETY: `data` is a stack u32 matching `byte_len`.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            (&mut data as *mut u32).cast(),
            &mut byte_len,
        )
    };
    if status == ERROR_SUCCESS && val_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

/// Resolves the physical target directory if `install_location` is an NTFS junction/reparse point.
pub fn resolve_install_target(install_location: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(install_location).ok()?;
    if !is_reparse_point_attributes(meta.file_attributes()) {
        return None;
    }
    let resolved = fs::canonicalize(install_location).ok()?;
    let raw = resolved.to_string_lossy();
    let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    Some(PathBuf::from(clean))
}

/// Parses a Windows `UninstallString` / `QuietUninstallString` into `(program, args)`.
/// Automatically converts `msiexec /I{GUID}` into `msiexec /X{GUID}`.
pub fn parse_uninstall_command(raw: &str) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (program, rest) = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end_quote = after_quote.find('"')?;
        let prog = after_quote[..end_quote].trim().to_string();
        let rem = after_quote[end_quote + 1..].trim();
        (prog, rem)
    } else {
        // Unquoted path: try splitting at `.exe ` (case-insensitive) so paths with spaces like
        // `C:\Program Files\App\uninst.exe /S` still parse properly.
        let lower = trimmed.to_ascii_lowercase();
        if let Some(exe_idx) = lower.find(".exe ") {
            let split_at = exe_idx + 4;
            (
                trimmed[..split_at].trim().to_string(),
                trimmed[split_at..].trim(),
            )
        } else if let Some(space_idx) = trimmed.find(char::is_whitespace) {
            (
                trimmed[..space_idx].trim().to_string(),
                trimmed[space_idx..].trim(),
            )
        } else {
            (trimmed.to_string(), "")
        }
    };

    if program.is_empty() {
        return None;
    }

    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in rest.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }

    // Normalize MSI install flag `/I{GUID}` to uninstall `/X{GUID}`
    if program.to_ascii_lowercase().contains("msiexec") {
        for arg in &mut args {
            if let Some(guid) = arg.strip_prefix("/I").or_else(|| arg.strip_prefix("/i")) {
                *arg = format!("/X{guid}");
            }
        }
    }

    Some((program, args))
}

fn infer_install_dir_from_uninstall(uninstall_str: &str) -> Option<PathBuf> {
    let (prog, _) = parse_uninstall_command(uninstall_str)?;
    let lower = prog.to_ascii_lowercase();
    if lower.contains("msiexec")
        || lower.contains(r"\windows\system32")
        || lower.contains(r"\windows\syswow64")
        || lower.contains(r"\windows\installer")
    {
        return None;
    }
    let parent = Path::new(&prog).parent()?;
    if parent.as_os_str().is_empty()
        || is_shared_vendor_root(&parent.file_name()?.to_string_lossy())
    {
        return None;
    }
    Some(parent.to_path_buf())
}

fn read_hive_apps(hive: RegistryHive) -> Vec<InstalledApp> {
    let (root, sam) = root_hkey(hive);
    let base_wide = to_wide_nul(UNINSTALL_SUBKEY);
    let mut base_handle: HKEY = std::ptr::null_mut();

    // SAFETY: Standard Win32 registry enumeration.
    if unsafe { RegOpenKeyExW(root, base_wide.as_ptr(), 0, sam, &mut base_handle) } != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let _base_guard = RegKeyGuard(base_handle);

    let mut apps = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut name_buf = vec![0u16; 512];
        let mut name_len: u32 = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                base_handle,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        index += 1;

        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
            continue;
        }

        let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let mut sub_handle: HKEY = std::ptr::null_mut();
        let sub_wide = to_wide_nul(&sub_name);
        if unsafe { RegOpenKeyExW(base_handle, sub_wide.as_ptr(), 0, sam, &mut sub_handle) }
            != ERROR_SUCCESS
        {
            continue;
        }
        let _sub_guard = RegKeyGuard(sub_handle);

        if read_reg_dword(sub_handle, "SystemComponent") == Some(1) {
            continue;
        }
        if read_reg_string(sub_handle, "ParentKeyName").is_some() {
            continue;
        }

        let Some(display_name) = read_reg_string(sub_handle, "DisplayName") else {
            continue;
        };

        let display_version = read_reg_string(sub_handle, "DisplayVersion");
        let publisher = read_reg_string(sub_handle, "Publisher");
        let uninstall_string = read_reg_string(sub_handle, "UninstallString");
        let quiet_uninstall_string = read_reg_string(sub_handle, "QuietUninstallString");
        let estimated_kb = read_reg_dword(sub_handle, "EstimatedSize").unwrap_or(0) as u64;

        let install_location = read_reg_string(sub_handle, "InstallLocation")
            .map(|s| PathBuf::from(s.trim_matches('"')))
            .or_else(|| {
                uninstall_string
                    .as_deref()
                    .and_then(infer_install_dir_from_uninstall)
            });

        apps.push(InstalledApp {
            id: format!("{hive}:{sub_name}"),
            display_name,
            display_version,
            publisher,
            install_location,
            resolved_install_target: None,
            uninstall_string,
            quiet_uninstall_string,
            estimated_size_bytes: estimated_kb.saturating_mul(1024),
            real_size_bytes: 0,
            hive,
            registry_key_path: format!(r"{UNINSTALL_SUBKEY}\{sub_name}"),
        });
    }

    apps
}

fn is_dir_or_dir_junction(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| (m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0)
}

/// If `loc` is a broad shared vendor/library root (e.g. `C:\Program Files\Adobe`),
/// locate the app-specific child directory (including NTFS junctions) inside it.
pub fn refine_shared_install_location(loc: &Path, display_name: &str) -> Option<PathBuf> {
    if is_safe_leftover_path(loc) {
        return None;
    }

    let direct = loc.join(display_name);
    if is_dir_or_dir_junction(&direct) {
        return Some(direct);
    }

    let steam_common = loc.join("steamapps").join("common").join(display_name);
    if is_dir_or_dir_junction(&steam_common) {
        return Some(steam_common);
    }

    if let Ok(entries) = fs::read_dir(loc) {
        for entry in entries.flatten() {
            if is_dir_or_dir_junction(&entry.path()) {
                let name = entry.file_name().to_string_lossy().to_string();
                if matches_app_folder(&name, display_name) {
                    return Some(entry.path());
                }
            }
        }
    }

    None
}

fn populate_app_disk_metrics(app: &mut InstalledApp, probe: &WindowsSystemProbe) {
    if let Some(loc) = app.install_location.clone() {
        if let Some(refined) = refine_shared_install_location(&loc, &app.display_name) {
            app.install_location = Some(refined);
        }
    }

    if let Some(loc) = &app.install_location {
        if let Some(target) = resolve_install_target(loc) {
            if is_safe_leftover_path(&target) {
                app.real_size_bytes = probe.measure_path(&target).size_bytes;
            }
            app.resolved_install_target = Some(target);
        } else if is_safe_leftover_path(loc) {
            app.real_size_bytes = probe.measure_path(loc).size_bytes;
        }
    }
}

pub fn list_installed_apps(probe: &WindowsSystemProbe) -> Vec<InstalledApp> {
    let mut raw = Vec::new();
    for hive in [
        RegistryHive::Hklm,
        RegistryHive::HklmWow64,
        RegistryHive::Hkcu,
    ] {
        raw.extend(read_hive_apps(hive));
    }

    let mut apps = deduplicate_apps(raw);

    // Measure real on-disk sizes (resolving shared vendor roots and NTFS junctions) in parallel.
    apps.par_iter_mut()
        .for_each(|app| populate_app_disk_metrics(app, probe));

    apps.sort_by_key(|a| std::cmp::Reverse(a.effective_size_bytes()));
    apps
}

fn scan_shortcuts_in_dir(
    dir: &Path,
    app_name: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<LeftoverItem>,
) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if is_reparse_point_attributes(meta.file_attributes()) {
                continue;
            }
            let p = entry.path();
            if meta.is_dir() {
                stack.push(p);
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.to_ascii_lowercase().ends_with(".lnk") {
                continue;
            }
            let stem = name.trim_end_matches(".lnk").trim_end_matches(".LNK");
            if matches_app_folder(stem, app_name) {
                let key = p.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    out.push(LeftoverItem {
                        kind: LeftoverKind::Shortcut,
                        confidence: Confidence::High,
                        path_or_key: p.to_string_lossy().to_string(),
                        size_bytes: meta.len(),
                        reason: "Matching Start Menu / Desktop shortcut".to_string(),
                    });
                }
            }
        }
    }
}

pub fn scan_app_leftovers(app: &InstalledApp, probe: &WindowsSystemProbe) -> Vec<LeftoverItem> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    // 1. High confidence: InstallLocation and its resolved NTFS junction target (e.g. on E:\)
    if let Some(loc) = &app.install_location {
        if is_safe_leftover_path(loc) && fs::symlink_metadata(loc).is_ok() {
            let target = resolve_install_target(loc);
            let measured_bytes = target
                .as_deref()
                .map(|t| probe.measure_path(t).size_bytes)
                .unwrap_or_else(|| probe.measure_path(loc).size_bytes);
            let key = loc.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                items.push(LeftoverItem {
                    kind: LeftoverKind::Directory,
                    confidence: Confidence::High,
                    path_or_key: loc.to_string_lossy().to_string(),
                    size_bytes: measured_bytes,
                    reason: if target.is_some() {
                        "InstallLocation (NTFS junction)".to_string()
                    } else {
                        "InstallLocation".to_string()
                    },
                });
            }
            if let Some(real_target) = target {
                if is_safe_leftover_path(&real_target) && fs::symlink_metadata(&real_target).is_ok()
                {
                    let t_key = real_target.to_string_lossy().to_ascii_lowercase();
                    if seen.insert(t_key) {
                        items.push(LeftoverItem {
                            kind: LeftoverKind::Directory,
                            confidence: Confidence::High,
                            path_or_key: real_target.to_string_lossy().to_string(),
                            size_bytes: measured_bytes,
                            reason: "Resolved NTFS junction target".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 2. High confidence: Uninstall registry key if still present
    if reg_key_exists(app.hive, &app.registry_key_path) {
        let full_reg = format!(r"{}\{}", app.hive, app.registry_key_path);
        if seen.insert(full_reg.to_ascii_lowercase()) {
            items.push(LeftoverItem {
                kind: LeftoverKind::RegistryKey,
                confidence: Confidence::High,
                path_or_key: full_reg,
                size_bytes: 0,
                reason: "Uninstall registry entry".to_string(),
            });
        }
    }

    // 3. High confidence: Start Menu & Desktop shortcuts
    let mut shortcut_roots = Vec::new();
    if let Some(appdata) = probe.env_var("APPDATA") {
        shortcut_roots.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu"),
        );
    }
    if let Some(progdata) = probe.env_var("PROGRAMDATA") {
        shortcut_roots.push(
            PathBuf::from(progdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu"),
        );
    }
    if let Some(profile) = probe.env_var("USERPROFILE") {
        shortcut_roots.push(PathBuf::from(profile).join("Desktop"));
    }
    for root in shortcut_roots {
        if root.is_dir() {
            scan_shortcuts_in_dir(&root, &app.display_name, &mut seen, &mut items);
        }
    }

    // 4. Medium confidence: AppData\{Local, Roaming, LocalLow} and ProgramData folders
    let mut search_roots = Vec::new();
    if let Some(local) = probe.env_var("LOCALAPPDATA") {
        search_roots.push((PathBuf::from(local), "AppData\\Local"));
    }
    if let Some(roaming) = probe.env_var("APPDATA") {
        search_roots.push((PathBuf::from(roaming), "AppData\\Roaming"));
    }
    if let Some(profile) = probe.env_var("USERPROFILE") {
        search_roots.push((
            PathBuf::from(profile).join("AppData").join("LocalLow"),
            "AppData\\LocalLow",
        ));
    }
    if let Some(progdata) = probe.env_var("PROGRAMDATA") {
        search_roots.push((PathBuf::from(progdata), "ProgramData"));
    }

    for (root, label) in search_roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_dir() || is_reparse_point_attributes(meta.file_attributes()) {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().to_string();
            let cand = entry.path();
            if !is_safe_leftover_path(&cand) {
                continue;
            }
            if matches_app_folder(&dir_name, &app.display_name) {
                let key = cand.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    let bytes = probe.measure_path(&cand).size_bytes;
                    items.push(LeftoverItem {
                        kind: LeftoverKind::Directory,
                        confidence: Confidence::Medium,
                        path_or_key: cand.to_string_lossy().to_string(),
                        size_bytes: bytes,
                        reason: format!("Matching folder in {label}"),
                    });
                }
            }
        }
    }

    // 5. Medium confidence: HKCU\Software\<Publisher>\<App> or HKCU\Software\<App>
    if let Some(pub_name) = &app.publisher {
        let clean_pub = pub_name.trim();
        if !clean_pub.is_empty() && !is_shared_vendor_root(clean_pub) {
            let sub = format!(r"Software\{clean_pub}");
            if reg_key_exists(RegistryHive::Hkcu, &sub) {
                let full = format!(r"HKCU\{sub}");
                if seen.insert(full.to_ascii_lowercase()) {
                    items.push(LeftoverItem {
                        kind: LeftoverKind::RegistryKey,
                        confidence: Confidence::Medium,
                        path_or_key: full,
                        size_bytes: 0,
                        reason: "Publisher settings key in HKCU\\Software".to_string(),
                    });
                }
            }
        }
    }

    items.sort_by_key(|item| (item.confidence, std::cmp::Reverse(item.size_bytes)));
    items
}

pub fn launch_official_uninstaller(app: &InstalledApp) -> Result<Option<i32>, String> {
    let raw_cmd = app
        .quiet_uninstall_string
        .as_deref()
        .or(app.uninstall_string.as_deref())
        .ok_or_else(|| {
            format!(
                "'{}' has no registered uninstaller command",
                app.display_name
            )
        })?;

    let (program, args) = parse_uninstall_command(raw_cmd)
        .ok_or_else(|| format!("failed to parse uninstaller command '{raw_cmd}'"))?;

    let status = Command::new(&program)
        .args(&args)
        .status()
        .map_err(|e| format!("failed to launch '{program}': {e}"))?;

    Ok(status.code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::TempDir;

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
    fn resolves_ntfs_junction_install_target_and_parses_uninstall_command() {
        let tmp = TempDir::new().unwrap();
        let real_dir = tmp.path().join("real_e_programas").join("MyApp");
        let link_dir = tmp.path().join("fake_c_program_files").join("MyApp");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(link_dir.parent().unwrap()).unwrap();
        fs::write(real_dir.join("app.exe"), vec![1u8; 4096]).unwrap();
        create_junction(&link_dir, &real_dir);

        let resolved = resolve_install_target(&link_dir).expect("should resolve junction target");
        assert_eq!(
            resolved.to_string_lossy().to_ascii_lowercase(),
            real_dir.to_string_lossy().to_ascii_lowercase()
        );
        assert!(resolve_install_target(&real_dir).is_none());

        let (prog, args) =
            parse_uninstall_command(r#""C:\Program Files\MyApp\unins000.exe" /SILENT /NORESTART"#)
                .unwrap();
        assert_eq!(prog, r"C:\Program Files\MyApp\unins000.exe");
        assert_eq!(args, vec!["/SILENT", "/NORESTART"]);

        let (msi_prog, msi_args) =
            parse_uninstall_command("MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}")
                .unwrap();
        assert_eq!(msi_prog, "MsiExec.exe");
        assert_eq!(msi_args, vec!["/X{12345678-1234-1234-1234-1234567890AB}"]);
    }

    #[test]
    fn scans_high_and_medium_leftovers_without_touching_shared_vendor_roots() {
        let tmp = TempDir::new().unwrap();
        let profile = tmp.path().join("profile");
        let local_app = profile.join("AppData").join("Local");
        let roaming_app = profile.join("AppData").join("Roaming");
        let locallow_app = profile.join("AppData").join("LocalLow");
        let program_data = tmp.path().join("ProgramData");
        let install_dir = tmp.path().join("Apps").join("AcmeWidget");
        let app_local = local_app.join("AcmeWidget");
        let shared_ms = local_app.join("Microsoft");

        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&app_local).unwrap();
        fs::create_dir_all(&roaming_app).unwrap();
        fs::create_dir_all(&locallow_app).unwrap();
        fs::create_dir_all(&program_data).unwrap();
        fs::create_dir_all(&shared_ms).unwrap();

        fs::write(install_dir.join("widget.bin"), vec![1u8; 2048]).unwrap();
        fs::write(app_local.join("settings.json"), vec![2u8; 512]).unwrap();
        fs::write(shared_ms.join("keep.dat"), vec![3u8; 1024]).unwrap();

        let mut env = HashMap::new();
        env.insert(
            "USERPROFILE".to_string(),
            profile.to_string_lossy().to_string(),
        );
        env.insert(
            "LOCALAPPDATA".to_string(),
            local_app.to_string_lossy().to_string(),
        );
        env.insert(
            "APPDATA".to_string(),
            roaming_app.to_string_lossy().to_string(),
        );
        env.insert(
            "PROGRAMDATA".to_string(),
            program_data.to_string_lossy().to_string(),
        );
        let probe = WindowsSystemProbe::with_env_overrides(env);

        let app = InstalledApp {
            id: "test:acme".to_string(),
            display_name: "AcmeWidget 2.0".to_string(),
            display_version: Some("2.0".to_string()),
            publisher: Some("Microsoft".to_string()),
            install_location: Some(install_dir.clone()),
            resolved_install_target: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            estimated_size_bytes: 0,
            real_size_bytes: 2048,
            hive: RegistryHive::Hkcu,
            registry_key_path:
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NonExistentTestKey"
                    .to_string(),
        };

        let leftovers = scan_app_leftovers(&app, &probe);
        assert!(leftovers.iter().any(|l| {
            l.kind == LeftoverKind::Directory
                && l.confidence == Confidence::High
                && l.path_or_key
                    .eq_ignore_ascii_case(&install_dir.to_string_lossy())
        }));
        assert!(leftovers.iter().any(|l| {
            l.kind == LeftoverKind::Directory
                && l.confidence == Confidence::Medium
                && l.path_or_key
                    .eq_ignore_ascii_case(&app_local.to_string_lossy())
        }));
        assert!(
            !leftovers.iter().any(|l| l
                .path_or_key
                .eq_ignore_ascii_case(&shared_ms.to_string_lossy())),
            "shared Microsoft root must never be flagged as a leftover"
        );
    }

    #[test]
    fn refines_shared_vendor_root_to_child_ntfs_junction() {
        let tmp = TempDir::new().unwrap();
        let vendor_root = tmp.path().join("Adobe");
        let child_junc = vendor_root.join("Adobe Premiere Pro 2022");
        let real_target = tmp.path().join("E_Drive").join("Adobe Premiere Pro 2022");
        fs::create_dir_all(&vendor_root).unwrap();
        fs::create_dir_all(&real_target).unwrap();
        fs::write(real_target.join("premiere.exe"), vec![5u8; 4096]).unwrap();
        create_junction(&child_junc, &real_target);

        let mut app = InstalledApp {
            id: "test:premiere".into(),
            display_name: "Adobe Premiere Pro 2022".into(),
            display_version: Some("22.6".into()),
            publisher: Some("Adobe Inc.".into()),
            install_location: Some(vendor_root),
            resolved_install_target: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            estimated_size_bytes: 0,
            real_size_bytes: 0,
            hive: RegistryHive::HklmWow64,
            registry_key_path: "k".into(),
        };

        populate_app_disk_metrics(&mut app, &WindowsSystemProbe::new());
        assert_eq!(app.install_location.as_deref(), Some(child_junc.as_path()));
        assert_eq!(
            app.resolved_install_target
                .as_ref()
                .map(|p| p.to_string_lossy().to_ascii_lowercase()),
            Some(real_target.to_string_lossy().to_ascii_lowercase())
        );
        assert_eq!(app.real_size_bytes, 4096);
    }
}

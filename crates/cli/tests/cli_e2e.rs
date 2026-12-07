use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn setup_isolated_profile(
    tmp: &TempDir,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    // Ensure at least depth >= 5 under a synthetic non-Users path so safety guards treat it as a normal subdir
    let base = tmp.path().join("sandbox_env");
    let user_profile = base.join("profile");
    let local_app_data = user_profile.join("AppData").join("Local");
    fs::create_dir_all(&local_app_data).unwrap();

    // Write isolated test rules so host tools like `go clean -modcache` do not target real GOPATH
    let rules_path = base.join("test_rules.toml");
    let rules_toml = r#"
[[rule]]
id = "squirrel-temp"
name = "Squirrel Installer Residuals"
category = "temp"
risk = "safe"
paths = ["%LOCALAPPDATA%\\SquirrelTemp"]
mode = "delete-dir"

[[rule]]
id = "github-desktop-old"
name = "GitHub Desktop Old Versions"
category = "updaters"
risk = "safe"
paths = ["%LOCALAPPDATA%\\GitHubDesktop\\app-*"]
keep = "newest"
mode = "delete-dir"

[[rule]]
id = "go-modcache"
name = "Go Module Cache"
category = "dev"
risk = "safe"
paths = ["%USERPROFILE%\\go\\pkg\\mod"]
protect = ["%USERPROFILE%\\go\\bin"]
mode = "delete-dir"
"#;
    fs::write(&rules_path, rules_toml).unwrap();

    // 1. SquirrelTemp
    let squirrel = local_app_data.join("SquirrelTemp");
    fs::create_dir_all(&squirrel).unwrap();
    fs::write(squirrel.join("old.nupkg"), vec![1u8; 16_384]).unwrap();

    // 2. GitHubDesktop app-3.6.10 (old) vs app-3.7.1 (newest)
    let gh_old = local_app_data.join("GitHubDesktop").join("app-3.6.10");
    let gh_new = local_app_data.join("GitHubDesktop").join("app-3.7.1");
    fs::create_dir_all(&gh_old).unwrap();
    fs::create_dir_all(&gh_new).unwrap();
    fs::write(gh_old.join("old.dll"), vec![2u8; 8_192]).unwrap();
    fs::write(gh_new.join("current.exe"), vec![3u8; 8_192]).unwrap();

    // 3. Go modcache (readonly) + protected go\bin\tool.exe
    let go_mod = user_profile.join("go").join("pkg").join("mod");
    let go_bin = user_profile.join("go").join("bin");
    fs::create_dir_all(&go_mod).unwrap();
    fs::create_dir_all(&go_bin).unwrap();
    let ro_pkg = go_mod.join("cached_dep.zip");
    fs::write(&ro_pkg, vec![4u8; 12_288]).unwrap();
    let mut perms = fs::metadata(&ro_pkg).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_pkg, perms).unwrap();
    fs::write(go_bin.join("keep_me.exe"), b"PRECIOUS_BIN").unwrap();

    (user_profile, local_app_data, rules_path)
}

fn run_winclean(
    args: &[&str],
    user_profile: &Path,
    local_app_data: &Path,
    rules_path: &Path,
) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_winclean");
    Command::new(bin)
        .arg("--rules")
        .arg(rules_path)
        .args(args)
        .env("USERPROFILE", user_profile)
        .env("LOCALAPPDATA", local_app_data)
        .output()
        .expect("failed to execute winclean binary")
}

#[test]
fn e2e_scan_and_default_dry_run_preserve_all_files() {
    let tmp = TempDir::new().unwrap();
    let (profile, local, rules) = setup_isolated_profile(&tmp);

    let scan_out = run_winclean(&["scan"], &profile, &local, &rules);
    assert!(
        scan_out.status.success(),
        "scan stderr: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_stdout = String::from_utf8_lossy(&scan_out.stdout);
    assert!(scan_stdout.contains("squirrel-temp"));
    assert!(scan_stdout.contains("github-desktop-old"));
    assert!(scan_stdout.contains("go-modcache"));

    // Default `clean` WITHOUT --yes MUST run in dry-run mode and delete nothing
    let dry_out = run_winclean(&["clean"], &profile, &local, &rules);
    assert!(dry_out.status.success());
    let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(dry_stdout.contains("DRY-RUN"));
    assert!(local.join("SquirrelTemp").join("old.nupkg").exists());
    assert!(local.join("GitHubDesktop").join("app-3.6.10").exists());
    assert!(profile
        .join("go")
        .join("pkg")
        .join("mod")
        .join("cached_dep.zip")
        .exists());
}

#[test]
fn e2e_clean_yes_purges_caches_keeps_newest_and_protects_bin() {
    let tmp = TempDir::new().unwrap();
    let (profile, local, rules) = setup_isolated_profile(&tmp);

    let out = run_winclean(&["clean", "--yes"], &profile, &local, &rules);
    assert!(
        out.status.success(),
        "clean stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("squirrel-temp"));
    assert!(stdout.contains("go-modcache"));

    assert!(!local.join("SquirrelTemp").exists());
    assert!(!local.join("GitHubDesktop").join("app-3.6.10").exists());
    assert!(local
        .join("GitHubDesktop")
        .join("app-3.7.1")
        .join("current.exe")
        .exists());
    assert!(!profile.join("go").join("pkg").join("mod").exists());
    assert!(profile.join("go").join("bin").join("keep_me.exe").exists());
}

#[test]
fn e2e_clean_category_filter_only_cleans_matching_category() {
    let tmp = TempDir::new().unwrap();
    let (profile, local, rules) = setup_isolated_profile(&tmp);

    let out = run_winclean(
        &["clean", "--category", "temp", "--yes"],
        &profile,
        &local,
        &rules,
    );
    assert!(out.status.success());

    assert!(
        !local.join("SquirrelTemp").exists(),
        "temp category should be cleaned"
    );
    assert!(
        profile
            .join("go")
            .join("pkg")
            .join("mod")
            .join("cached_dep.zip")
            .exists(),
        "dev category must remain untouched"
    );
}

#[test]
fn e2e_apps_list_runs_and_prints_table_or_empty_notice() {
    let tmp = TempDir::new().unwrap();
    let (profile, local, rules) = setup_isolated_profile(&tmp);

    let out = run_winclean(&["apps", "list", "--limit", "5"], &profile, &local, &rules);
    assert!(
        out.status.success(),
        "apps list stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Name") || stdout.contains("No installed applications"),
        "unexpected apps list stdout: {stdout}"
    );
}

#[test]
fn e2e_quarantine_list_runs_with_custom_quarantine_dir() {
    let tmp = TempDir::new().unwrap();
    let (profile, local, rules) = setup_isolated_profile(&tmp);
    let q_dir = tmp.path().join("custom_q");

    let bin = env!("CARGO_BIN_EXE_winclean");
    let out = Command::new(bin)
        .arg("--rules")
        .arg(&rules)
        .arg("--quarantine-dir")
        .arg(&q_dir)
        .args(["quarantine", "list"])
        .env("USERPROFILE", &profile)
        .env("LOCALAPPDATA", &local)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("No quarantine bundles found"));
}

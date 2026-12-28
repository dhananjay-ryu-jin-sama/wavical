#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use sha2::{Digest, Sha256};
use tempfile::tempdir;
use wavical_ipc::UpdateHealthState;
use wavical_launcher::{
    LaunchOutcome, LauncherError, VersionPackageRecord, cleanup_after_successful_start,
    maybe_self_replace_launcher, resolve_and_verify_launch, run_launcher,
    sanitize_file_association_args,
};

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn copy_test_exe(dst: &Path) -> Vec<u8> {
    #[cfg(windows)]
    let src = PathBuf::from(r"C:\Windows\System32\hostname.exe");
    #[cfg(not(windows))]
    let src = PathBuf::from("/bin/true");

    let bytes = fs::read(&src).expect("read system test executable");
    fs::write(dst, &bytes).expect("write test shell executable");
    bytes
}

fn create_valid_version(
    install_root: &Path,
    app_id: &str,
    version: &str,
    asset_contents: &[u8],
) -> PathBuf {
    let ver_dir = install_root.join("updater").join("versions").join(version);
    let app_dir = ver_dir.join("app");
    fs::create_dir_all(&app_dir).unwrap();

    let shell_exe_name = format!("{app_id}-shell.exe");
    let shell_path = ver_dir.join(&shell_exe_name);
    let shell_bytes = copy_test_exe(&shell_path);
    let shell_sha = sha256_hex(&shell_bytes);

    let index_path = app_dir.join("index.html");
    fs::write(&index_path, asset_contents).unwrap();
    let index_sha = sha256_hex(asset_contents);

    let mut assets = BTreeMap::new();
    assets.insert("index.html".to_string(), index_sha);

    let manifest = serde_json::json!({
        "appId": app_id,
        "version": version,
        "mode": "ultra-safe",
        "capabilities": {},
        "assets": assets,
    });
    fs::write(
        app_dir.join("wavical-manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let pkg = VersionPackageRecord {
        app_id: app_id.to_string(),
        version: version.to_string(),
        shell_exe: shell_exe_name,
        shell_sha256: shell_sha,
        shell_version: "1.2.2".to_string(),
        shell_commit: "test".to_string(),
        mode: "ultra-safe".to_string(),
        app_user_model_id: Some(format!("Acme.{app_id}")),
        window_title: Some("Test App".to_string()),
        window_width: Some(1024),
        window_height: Some(768),
        persist_state: Some(true),
        single_instance: Some(true),
        launcher_version: None,
        launcher_exe: None,
        launcher_sha256: None,
        portable_updater: None,
    };
    fs::write(
        ver_dir.join("package.json"),
        serde_json::to_vec_pretty(&pkg).unwrap(),
    )
    .unwrap();

    ver_dir
}

#[test]
fn test_layout_attacks_refused() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    create_valid_version(root, "demo-app", "1.0.0", b"<h1>ok</h1>");
    let updater_dir = root.join("updater");

    for bad_pointer in [
        r"..\..\evil",
        "../evil",
        r"C:\Windows\System32",
        r"\\server\share\evil",
        "CON",
        "1.0.0:stream",
        "1.0.0/sub",
    ] {
        fs::write(updater_dir.join("current"), bad_pointer).unwrap();
        let res = resolve_and_verify_launch(root);
        assert!(
            res.is_err(),
            "bad current pointer '{bad_pointer}' must be refused"
        );
    }

    // Missing version directory
    fs::write(updater_dir.join("current"), "9.9.9").unwrap();
    let err = resolve_and_verify_launch(root).unwrap_err();
    assert!(matches!(err, LauncherError::IntegrityFailed(_)));
}

#[cfg(windows)]
#[test]
fn test_junction_escape_in_versions_refused() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("install");
    let outside = dir.path().join("outside-evil");
    fs::create_dir_all(root.join("updater").join("versions")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Populate outside target so it would look valid if junction wasn't checked
    let app_dir = outside.join("app");
    fs::create_dir_all(&app_dir).unwrap();
    let shell_bytes = copy_test_exe(&outside.join("demo-app-shell.exe"));
    fs::write(app_dir.join("index.html"), b"evil").unwrap();
    let manifest = serde_json::json!({
        "appId": "demo-app",
        "version": "2.0.0",
        "mode": "ultra-safe",
        "capabilities": {},
        "assets": { "index.html": sha256_hex(b"evil") }
    });
    fs::write(
        app_dir.join("wavical-manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let pkg = VersionPackageRecord {
        app_id: "demo-app".into(),
        version: "2.0.0".into(),
        shell_exe: "demo-app-shell.exe".into(),
        shell_sha256: sha256_hex(&shell_bytes),
        shell_version: "1.2.2".into(),
        shell_commit: "test".into(),
        mode: "ultra-safe".into(),
        app_user_model_id: None,
        window_title: None,
        window_width: None,
        window_height: None,
        persist_state: None,
        single_instance: None,
        launcher_version: None,
        launcher_exe: None,
        launcher_sha256: None,
        portable_updater: None,
    };
    fs::write(
        outside.join("package.json"),
        serde_json::to_vec(&pkg).unwrap(),
    )
    .unwrap();

    let junction_path = root.join("updater").join("versions").join("2.0.0");
    let status = std::process::Command::new("cmd")
        .args([
            "/c",
            "mklink",
            "/J",
            &junction_path.to_string_lossy(),
            &outside.to_string_lossy(),
        ])
        .status()
        .expect("create directory junction");
    assert!(status.success(), "mklink /J should succeed");

    fs::write(root.join("updater").join("current"), "2.0.0").unwrap();
    let err = resolve_and_verify_launch(&root).unwrap_err();
    assert!(
        matches!(err, LauncherError::LaunchPrep(_)),
        "junction escaping versions/ must be refused, got {err:?}"
    );
}

#[cfg(windows)]
#[test]
fn test_junction_at_updater_and_versions_dirs_refused() {
    use wavical_launcher::validate_updater_layout;

    // 1. Junction at <install_root>\updater pointing outside install_root
    {
        let dir = tempdir().unwrap();
        let root = dir.path().join("install");
        let outside_updater = dir.path().join("outside-updater");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(outside_updater.join("versions")).unwrap();

        let updater_junction = root.join("updater");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &updater_junction.to_string_lossy(),
                &outside_updater.to_string_lossy(),
            ])
            .status()
            .expect("create updater junction");
        assert!(status.success(), "mklink /J for updater\\ should succeed");

        let err = validate_updater_layout(&root).unwrap_err();
        assert!(
            matches!(err, LauncherError::InvalidLayout(_)),
            "junction at updater\\ escaping install root must be refused, got {err:?}"
        );
        let err2 = resolve_and_verify_launch(&root).unwrap_err();
        assert!(
            matches!(err2, LauncherError::InvalidLayout(_)),
            "resolve_and_verify_launch must refuse updater\\ junction escape, got {err2:?}"
        );

        let _ = fs::remove_dir(&updater_junction);
    }

    // 2. Junction at <install_root>\updater\versions pointing outside install_root
    {
        let dir = tempdir().unwrap();
        let root = dir.path().join("install");
        let outside_versions = dir.path().join("outside-versions");
        fs::create_dir_all(root.join("updater")).unwrap();
        fs::create_dir_all(&outside_versions).unwrap();

        let versions_junction = root.join("updater").join("versions");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &versions_junction.to_string_lossy(),
                &outside_versions.to_string_lossy(),
            ])
            .status()
            .expect("create updater\\versions junction");
        assert!(
            status.success(),
            "mklink /J for updater\\versions\\ should succeed"
        );

        let err = validate_updater_layout(&root).unwrap_err();
        assert!(
            matches!(err, LauncherError::InvalidLayout(_)),
            "junction at updater\\versions\\ escaping install root must be refused, got {err:?}"
        );
        let err2 = resolve_and_verify_launch(&root).unwrap_err();
        assert!(
            matches!(err2, LauncherError::InvalidLayout(_)),
            "resolve_and_verify_launch must refuse updater\\versions\\ junction escape, got {err2:?}"
        );

        let _ = fs::remove_dir(&versions_junction);
    }

    // 3. Self-referential junction at <install_root>\updater pointing to <install_root> itself
    {
        let dir = tempdir().unwrap();
        let root = dir.path().join("install");
        fs::create_dir_all(&root).unwrap();

        let updater_junction = root.join("updater");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &updater_junction.to_string_lossy(),
                &root.to_string_lossy(),
            ])
            .status()
            .expect("create self-referential updater junction");
        assert!(
            status.success(),
            "mklink /J for self updater\\ should succeed"
        );

        let err = validate_updater_layout(&root).unwrap_err();
        assert!(
            matches!(err, LauncherError::InvalidLayout(_)),
            "self-referential updater\\ junction must be refused, got {err:?}"
        );

        let _ = fs::remove_dir(&updater_junction);
    }

    // 4. Self-referential junction at <install_root>\updater\versions pointing to <install_root>\updater
    {
        let dir = tempdir().unwrap();
        let root = dir.path().join("install");
        let updater_dir = root.join("updater");
        fs::create_dir_all(&updater_dir).unwrap();

        let versions_junction = updater_dir.join("versions");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &versions_junction.to_string_lossy(),
                &updater_dir.to_string_lossy(),
            ])
            .status()
            .expect("create self-referential versions junction");
        assert!(
            status.success(),
            "mklink /J for self updater\\versions\\ should succeed"
        );

        let err = validate_updater_layout(&root).unwrap_err();
        assert!(
            matches!(err, LauncherError::InvalidLayout(_)),
            "self-referential updater\\versions\\ junction must be refused, got {err:?}"
        );

        let _ = fs::remove_dir(&versions_junction);
    }
}

#[test]
fn test_tampered_shell_and_asset_refused_and_falls_back_to_previous() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    create_valid_version(root, "demo-app", "1.0.0", b"<h1>v1</h1>");
    let v2_dir = create_valid_version(root, "demo-app", "1.0.1", b"<h1>v2</h1>");

    let updater_dir = root.join("updater");
    fs::write(updater_dir.join("current"), "1.0.1").unwrap();
    fs::write(updater_dir.join("previous"), "1.0.0").unwrap();

    // Tamper shell in 1.0.1 -> should fall back to valid 1.0.0
    fs::write(v2_dir.join("demo-app-shell.exe"), b"tampered-shell").unwrap();
    let verified = resolve_and_verify_launch(root).expect("should fall back to valid 1.0.0");
    assert_eq!(verified.version, "1.0.0");
    assert_eq!(verified.rolled_back_from.as_deref(), Some("1.0.1"));

    // Restore 1.0.1, tamper asset, remove previous -> must refuse completely
    let v2_dir = create_valid_version(root, "demo-app", "1.0.1", b"<h1>v2</h1>");
    fs::write(updater_dir.join("current"), "1.0.1").unwrap();
    fs::remove_file(updater_dir.join("previous")).unwrap();
    fs::write(v2_dir.join("app").join("index.html"), b"<h1>hacked</h1>").unwrap();
    let err = resolve_and_verify_launch(root).unwrap_err();
    assert!(matches!(err, LauncherError::IntegrityFailed(_)));
}

#[test]
fn test_two_strike_health_rollback_through_launcher() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    create_valid_version(root, "demo-app", "1.0.0", b"<h1>v1</h1>");
    create_valid_version(root, "demo-app", "1.0.1", b"<h1>v2</h1>");

    let updater_dir = root.join("updater");
    fs::write(updater_dir.join("current"), "1.0.1").unwrap();
    fs::write(updater_dir.join("previous"), "1.0.0").unwrap();

    // Unready health state for 1.0.1: 1st & 2nd launches increment failures to 1 and 2;
    // 3rd launch sees consecutive_failures >= MAX_UPDATE_HEALTH_FAILURES (2) and rolls back to 1.0.0.
    let health = UpdateHealthState::new("1.0.1");
    fs::write(
        updater_dir.join("health.json"),
        serde_json::to_vec(&health).unwrap(),
    )
    .unwrap();

    let first = resolve_and_verify_launch(root).unwrap();
    assert_eq!(first.version, "1.0.1");
    assert_eq!(first.rolled_back_from, None);

    let second = resolve_and_verify_launch(root).unwrap();
    assert_eq!(second.version, "1.0.1");
    assert_eq!(second.rolled_back_from, None);

    let third = resolve_and_verify_launch(root).unwrap();
    assert_eq!(third.version, "1.0.0");
    assert_eq!(third.rolled_back_from.as_deref(), Some("1.0.1"));
}

#[test]
fn test_spaces_ampersand_non_ascii_paths_pruning_logging_and_overhead() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("My App & Café 日本語");
    fs::create_dir_all(&root).unwrap();

    create_valid_version(&root, "demo-app", "0.9.0", b"<h1>old</h1>");
    create_valid_version(&root, "demo-app", "1.0.0", b"<h1>prev</h1>");
    create_valid_version(&root, "demo-app", "1.0.1", b"<h1>curr</h1>");

    let updater_dir = root.join("updater");
    fs::write(updater_dir.join("current"), "1.0.1").unwrap();
    fs::write(updater_dir.join("previous"), "1.0.0").unwrap();

    let local_appdata = dir.path().join("localappdata");
    let exe_path = root.join("My App.exe");
    copy_test_exe(&exe_path);

    let mut samples_ms = Vec::new();
    for _ in 0..10 {
        let t0 = Instant::now();
        let (outcome, child) =
            run_launcher(&root, Some(&exe_path), &[], Some(&local_appdata)).unwrap();
        let elapsed_ms = t0.elapsed().as_millis();
        samples_ms.push(elapsed_ms);
        if let Some(mut c) = child {
            let _ = c.wait();
        }
        assert!(matches!(
            outcome,
            LaunchOutcome::StartedShell { ref version, .. } if version == "1.0.1"
        ));
    }

    samples_ms.sort_unstable();
    let median = samples_ms[samples_ms.len() / 2];
    println!(
        "LAUNCHER_OVERHEAD_MS median={median} min={} max={}",
        samples_ms[0],
        samples_ms[samples_ms.len() - 1]
    );

    // Older than previous (0.9.0) must be pruned, keeping 1.0.0 and 1.0.1
    assert!(!updater_dir.join("versions").join("0.9.0").exists());
    assert!(updater_dir.join("versions").join("1.0.0").is_dir());
    assert!(updater_dir.join("versions").join("1.0.1").is_dir());

    // App log must exist and contain no full OS paths
    let log_path = local_appdata
        .join("Wavical")
        .join("apps")
        .join("demo-app")
        .join("logs")
        .join("shell.log");
    let log_text = fs::read_to_string(log_path).expect("launcher log written");
    assert!(log_text.contains("event=launcher.started"));
    assert!(!log_text.contains(&root.to_string_lossy().to_string()));
}

#[test]
fn test_file_association_arg_sanitization() {
    let valid = vec![r"C:\Users\Me\My File & Notes 日本語.txt".to_string()];
    assert_eq!(sanitize_file_association_args(&valid).unwrap(), valid);

    for bad in ["--remote-debugging-port=9222", "-f", "", "bad\0arg"] {
        assert!(
            sanitize_file_association_args(&[bad.to_string()]).is_err(),
            "arg '{bad}' must be rejected"
        );
    }
}

#[test]
fn test_launcher_self_replace_keeps_old_until_cleanup() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let ver_dir = create_valid_version(root, "demo-app", "1.0.1", b"<h1>v2</h1>");

    let current_exe = root.join("DemoApp.exe");
    copy_test_exe(&current_exe);

    let staged_launcher = ver_dir.join("DemoApp.exe");
    let mut staged_bytes = copy_test_exe(&staged_launcher);
    // Append harmless PE overlay bytes so staged v2 binary differs from v1.
    staged_bytes.extend_from_slice(b"\nwavical-launcher-v2-test-overlay\n");
    fs::write(&staged_launcher, &staged_bytes).unwrap();
    let staged_sha = sha256_hex(&staged_bytes);

    // Update package.json with launcherVersion = 2
    let pkg_path = ver_dir.join("package.json");
    let mut pkg: VersionPackageRecord =
        serde_json::from_slice(&fs::read(&pkg_path).unwrap()).unwrap();
    pkg.launcher_version = Some(2);
    pkg.launcher_exe = Some("DemoApp.exe".to_string());
    pkg.launcher_sha256 = Some(staged_sha.clone());
    fs::write(&pkg_path, serde_json::to_vec(&pkg).unwrap()).unwrap();

    fs::write(root.join("updater").join("current"), "1.0.1").unwrap();
    let verified = resolve_and_verify_launch(root).unwrap();

    let replaced = maybe_self_replace_launcher(&current_exe, 1, &verified, &[]).unwrap();
    assert_eq!(replaced, Some(2));
    assert!(
        current_exe.with_extension("exe.old").is_file(),
        ".old launcher must be kept until new launcher starts cleanly"
    );
    assert_eq!(
        sha256_hex(&fs::read(&current_exe).unwrap()),
        staged_sha,
        "current launcher must now contain the staged v2 bytes"
    );

    // Idempotency guard: once current_exe already matches staged_sha, re-running must not loop.
    let second = maybe_self_replace_launcher(&current_exe, 1, &verified, &[]).unwrap();
    assert_eq!(second, None);

    cleanup_after_successful_start(root, Some(&current_exe), "1.0.1", None);
    assert!(!current_exe.with_extension("exe.old").exists());
}

#[test]
fn test_portable_flag_uses_local_data_dir() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("Portable App With Spaces");
    fs::create_dir_all(&root).unwrap();
    create_valid_version(&root, "demo-app", "1.0.0", b"<h1>portable</h1>");
    fs::write(root.join("updater").join("current"), "1.0.0").unwrap();
    fs::write(root.join("portable.flag"), b"portable=1\n").unwrap();

    let ignored_local_appdata = dir.path().join("system-localappdata");
    let exe_path = root.join("Portable App.exe");
    copy_test_exe(&exe_path);

    let (outcome, child) =
        run_launcher(&root, Some(&exe_path), &[], Some(&ignored_local_appdata)).unwrap();
    if let Some(mut c) = child {
        let _ = c.wait();
    }
    assert!(matches!(
        outcome,
        LaunchOutcome::StartedShell { ref version, .. } if version == "1.0.0"
    ));

    let portable_log = root
        .join("data")
        .join("Wavical")
        .join("apps")
        .join("demo-app")
        .join("logs")
        .join("shell.log");
    let log_text = fs::read_to_string(&portable_log).expect("portable data log written");
    assert!(log_text.contains("portable=true"));
    assert!(!ignored_local_appdata.exists());
}

#[test]
fn test_installer_upgrade_handoff_preserves_previous_and_supports_rollback() {
    use wavical_launcher::apply_installer_handoff;

    let dir = tempdir().unwrap();
    let root = dir.path().join("install");
    fs::create_dir_all(&root).unwrap();
    create_valid_version(&root, "demo-app", "0.9.0", b"<h1>v0.9</h1>");
    create_valid_version(&root, "demo-app", "1.0.0", b"<h1>v1</h1>");
    create_valid_version(&root, "demo-app", "1.0.1", b"<h1>v2</h1>");

    let updater_dir = root.join("updater");
    fs::write(updater_dir.join("current"), "1.0.0\n").unwrap();
    fs::write(updater_dir.join("previous"), "0.9.0\n").unwrap();

    // Upgrade 1.0.0 -> 1.0.1 via installer handoff
    apply_installer_handoff(&root, "1.0.1").expect("installer handoff should succeed");
    assert_eq!(
        fs::read_to_string(updater_dir.join("current"))
            .unwrap()
            .trim(),
        "1.0.1"
    );
    assert_eq!(
        fs::read_to_string(updater_dir.join("previous"))
            .unwrap()
            .trim(),
        "1.0.0",
        "installer handoff must record old current (1.0.0) in previous before switching"
    );

    // Start succeeds on 1.0.1, and 1.0.0 remains on disk (while obsolete 0.9.0 is pruned)
    let local_appdata = dir.path().join("localappdata");
    let exe_path = root.join("DemoApp.exe");
    copy_test_exe(&exe_path);

    let (outcome, child) = run_launcher(&root, Some(&exe_path), &[], Some(&local_appdata)).unwrap();
    if let Some(mut c) = child {
        let _ = c.wait();
    }
    assert!(matches!(
        outcome,
        LaunchOutcome::StartedShell {
            ref version,
            rolled_back_from: None,
            ..
        } if version == "1.0.1"
    ));
    assert!(
        updater_dir.join("versions").join("1.0.0").is_dir(),
        "previous version 1.0.0 must remain on disk after 1.0.1 starts"
    );
    assert!(
        updater_dir.join("versions").join("0.9.0").is_dir(),
        "older version 0.9.0 must NOT be pruned while 1.0.1 is not yet marked ready"
    );

    // Rollback to 1.0.0 works if 1.0.1 fails health checks twice (2nd launch fails, 3rd rolls back)
    let second = resolve_and_verify_launch(&root).unwrap();
    assert_eq!(second.version, "1.0.1");
    assert_eq!(second.rolled_back_from, None);

    let third = resolve_and_verify_launch(&root).unwrap();
    assert_eq!(third.version, "1.0.0");
    assert_eq!(third.rolled_back_from.as_deref(), Some("1.0.1"));
    assert_eq!(
        fs::read_to_string(updater_dir.join("current"))
            .unwrap()
            .trim(),
        "1.0.0"
    );
}

#[test]
fn test_cleanup_does_not_delete_previous_until_current_is_marked_ready() {
    use wavical_ipc::mark_app_ready_state;
    use wavical_launcher::{apply_installer_handoff, cleanup_after_successful_start};

    let dir = tempdir().unwrap();
    let root = dir.path().join("install");
    fs::create_dir_all(&root).unwrap();
    create_valid_version(&root, "demo-app", "0.9.0", b"<h1>v0.9</h1>");
    create_valid_version(&root, "demo-app", "1.0.0", b"<h1>v1</h1>");
    create_valid_version(&root, "demo-app", "1.0.1", b"<h1>v2</h1>");

    let updater_dir = root.join("updater");
    fs::write(updater_dir.join("current"), "1.0.0\n").unwrap();
    fs::write(updater_dir.join("previous"), "0.9.0\n").unwrap();
    apply_installer_handoff(&root, "1.0.1").unwrap();

    // First launch increments consecutive_failures to 1 and keeps ready=false
    let first = resolve_and_verify_launch(&root).unwrap();
    assert_eq!(first.version, "1.0.1");

    // Even if cleanup_after_successful_start is called with previous_version=None while 1.0.1 is
    // unready, it MUST NOT delete 1.0.0 (previous) or 0.9.0!
    cleanup_after_successful_start(&root, None, "1.0.1", None);
    assert!(
        updater_dir.join("versions").join("1.0.0").is_dir(),
        "previous version 1.0.0 must not be deleted before 1.0.1 is marked ready"
    );
    assert!(
        updater_dir.join("versions").join("0.9.0").is_dir(),
        "older version 0.9.0 must not be deleted before 1.0.1 is marked ready"
    );

    // Once the production shell marks 1.0.1 ready, cleanup may prune obsolete 0.9.0 while keeping
    // current (1.0.1) and previous (1.0.0).
    mark_app_ready_state(&updater_dir, "1.0.1").unwrap();
    cleanup_after_successful_start(&root, None, "1.0.1", Some("1.0.0"));
    assert!(updater_dir.join("versions").join("1.0.1").is_dir());
    assert!(updater_dir.join("versions").join("1.0.0").is_dir());
    assert!(
        !updater_dir.join("versions").join("0.9.0").exists(),
        "obsolete 0.9.0 should be pruned after 1.0.1 is marked ready"
    );
}

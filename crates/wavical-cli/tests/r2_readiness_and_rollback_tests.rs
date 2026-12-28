#![forbid(unsafe_code)]
#![cfg(windows)]

//! Phase 5.5 R2 tests: `mark_app_ready`, readiness stability window, launcher/shell
//! updater-dir validation, quick close, offline `remoteUrl`, white-screen & crash
//! rollback, and launcher `previous` cleanup gating.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use tempfile::tempdir;
use wavical_cli::package::ensure_production_shell_binary;
use wavical_ipc::{UpdateHealthState, VersionPackageRecord};
use wavical_launcher::{
    VerifiedLaunch, apply_installer_handoff, build_shell_command, cleanup_after_successful_start,
    resolve_and_verify_launch,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn ensure_test_hooks_shell_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("r2-test-hooks-shell");
        let out = Command::new("cargo")
            .args([
                "build",
                "-p",
                "wavical-shell",
                "--bin",
                "wavical-shell",
                "--features",
                "test-hooks",
            ])
            .arg("--target-dir")
            .arg(&target_dir)
            .current_dir(&root)
            .output()
            .expect("build test-hooks wavical-shell");
        assert!(
            out.status.success(),
            "build test-hooks wavical-shell failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        target_dir.join("debug").join("wavical-shell.exe")
    })
}

fn ensure_production_shell_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let out = Command::new("cargo")
            .args(["build", "-p", "wavical-shell", "--bin", "wavical-shell"])
            .current_dir(&root)
            .output()
            .expect("build production wavical-shell");
        assert!(
            out.status.success(),
            "build production wavical-shell failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        root.join("target").join("debug").join("wavical-shell.exe")
    })
}

fn install_version(
    install_root: &Path,
    app_id: &str,
    version: &str,
    shell_bin: &Path,
    index_html: Option<&[u8]>,
    remote_url: Option<&str>,
    mode: &str,
) {
    let ver_dir = install_root.join("updater").join("versions").join(version);
    let app_dir = ver_dir.join("app");
    fs::create_dir_all(&app_dir).unwrap();

    let shell_name = format!("{app_id}-shell.exe");
    let shell_dst = ver_dir.join(&shell_name);
    fs::copy(shell_bin, &shell_dst).unwrap();
    let shell_sha = sha256_hex(&fs::read(&shell_dst).unwrap());

    let mut assets = BTreeMap::new();
    if let Some(html) = index_html {
        fs::write(app_dir.join("index.html"), html).unwrap();
        assets.insert("index.html".to_string(), sha256_hex(html));
    }

    let mut manifest = serde_json::json!({
        "appId": app_id,
        "version": version,
        "mode": mode,
        "capabilities": { "core.ping": true },
        "assets": assets,
    });
    if let Some(ru) = remote_url {
        manifest["remoteUrl"] = serde_json::json!(ru);
    }
    fs::write(
        app_dir.join("wavical-manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let pkg = VersionPackageRecord {
        app_id: app_id.to_string(),
        version: version.to_string(),
        shell_exe: shell_name,
        shell_sha256: shell_sha,
        shell_version: "1.3.0".to_string(),
        shell_commit: "test".to_string(),
        mode: mode.to_string(),
        app_user_model_id: Some(format!("Acme.{app_id}")),
        window_title: Some("R2 Test App".to_string()),
        window_width: Some(800),
        window_height: Some(600),
        persist_state: Some(false),
        single_instance: Some(false),
        launcher_version: Some(1),
        launcher_exe: None,
        launcher_sha256: None,
        portable_updater: Some("off".to_string()),
    };
    fs::write(
        ver_dir.join("package.json"),
        serde_json::to_vec_pretty(&pkg).unwrap(),
    )
    .unwrap();
}

/// Mirror `wavical_launcher::run_launcher` exactly:
/// 1. `resolve_and_verify_launch` (calls `prepare_launch_state`)
/// 2. `build_shell_command` (passes `--asset-root`, `--updater-dir`, `--installed-version`)
/// 3. spawn shell with test-hooks readiness scenario
/// 4. `cleanup_after_successful_start` (runs immediately while shell is booting, just like real launcher)
/// 5. wait for shell process to finish its lifecycle scenario
fn launch_with_scenario(
    install_root: &Path,
    scenario: &str,
    delay_ms: u64,
) -> (VerifiedLaunch, ExitStatus) {
    let launch = resolve_and_verify_launch(install_root)
        .unwrap_or_else(|e| panic!("resolve_and_verify_launch failed: {e}"));
    let mut cmd = build_shell_command(&launch, &[]);
    cmd.env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_READINESS_SCENARIO", scenario)
        .env("WAVICAL_TEST_READY_DELAY_MS", delay_ms.to_string());
    let mut child = cmd.spawn().expect("spawn wavical-shell");
    cleanup_after_successful_start(
        install_root,
        None,
        &launch.version,
        launch.previous_version.as_deref(),
    );
    let status = child.wait().expect("wait for wavical-shell");
    (launch, status)
}

fn read_health(install_root: &Path) -> UpdateHealthState {
    let path = install_root.join("updater").join("health.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid health.json")
}

/// Hard Rule 4 guard: production packaging MUST reject `test-hooks` shell binaries
/// (including the new R2 readiness test-hooks markers) and accept the real production shell.
#[test]
fn test_r2_production_shell_guard_rejects_test_hooks_and_accepts_prod() {
    let test_hooks_shell = ensure_test_hooks_shell_bin();
    let prod_shell = ensure_production_shell_bin();

    assert!(
        ensure_production_shell_binary(test_hooks_shell).is_err(),
        "test-hooks shell binary must be rejected by production packaging guard"
    );
    ensure_production_shell_binary(prod_shell)
        .expect("production wavical-shell must pass production packaging guard");
}

/// Requirement 1 & 2:
/// Upgrade 1.0.0 -> 1.0.1, start 4 times normally, and 1.0.1 must still be running.
#[test]
fn test_r2_healthy_upgrade_survives_four_normal_starts() {
    let temp = tempdir().unwrap();
    let install_root = temp.path().join("install");
    fs::create_dir_all(&install_root).unwrap();

    let shell_bin = ensure_test_hooks_shell_bin();

    install_version(
        &install_root,
        "r2-healthy",
        "1.0.0",
        shell_bin,
        Some(b"<!doctype html><html><body>v1.0.0</body></html>"),
        None,
        "ultra-safe",
    );
    fs::write(install_root.join("updater").join("current"), "1.0.0\n").unwrap();

    install_version(
        &install_root,
        "r2-healthy",
        "1.0.1",
        shell_bin,
        Some(b"<!doctype html><html><body>v1.0.1</body></html>"),
        None,
        "ultra-safe",
    );
    apply_installer_handoff(&install_root, "1.0.1").expect("upgrade handoff 1.0.0 -> 1.0.1");

    for run_idx in 1..=4 {
        let (launch, status) = launch_with_scenario(&install_root, "healthy", 100);
        assert!(status.success(), "launch #{run_idx} shell exited {status}");
        assert_eq!(
            launch.version, "1.0.1",
            "launch #{run_idx}: healthy upgraded version 1.0.1 must still be running (rolled_back_from={:?})",
            launch.rolled_back_from
        );
        assert_eq!(
            launch.rolled_back_from, None,
            "launch #{run_idx}: healthy 1.0.1 must not roll back"
        );
        let health = read_health(&install_root);
        assert_eq!(health.active_version, "1.0.1");
        assert!(
            health.ready,
            "launch #{run_idx}: 1.0.1 must be marked ready after healthy stability window"
        );
        assert_eq!(health.consecutive_failures, 0);
    }
}

/// Requirement 4 & 7:
/// Crashing version (unexpected early process crash AND renderer crash) rolls back on 3rd start.
#[test]
fn test_r2_crashing_version_rolls_back() {
    let shell_bin = ensure_test_hooks_shell_bin();

    for crash_scenario in ["crash", "renderer-crash"] {
        let temp = tempdir().unwrap();
        let install_root = temp.path().join("install");
        fs::create_dir_all(&install_root).unwrap();

        install_version(
            &install_root,
            "r2-crash",
            "1.0.0",
            shell_bin,
            Some(b"<!doctype html><html><body>v1.0.0</body></html>"),
            None,
            "ultra-safe",
        );
        fs::write(install_root.join("updater").join("current"), "1.0.0\n").unwrap();

        install_version(
            &install_root,
            "r2-crash",
            "1.0.1",
            shell_bin,
            Some(b"<!doctype html><html><body>v1.0.1</body></html>"),
            None,
            "ultra-safe",
        );
        apply_installer_handoff(&install_root, "1.0.1").unwrap();

        // Starts 1 & 2: 1.0.1 crashes -> never marked ready
        let (l1, _) = launch_with_scenario(&install_root, crash_scenario, 80);
        assert_eq!(l1.version, "1.0.1");
        assert_eq!(l1.rolled_back_from, None);
        let h1 = read_health(&install_root);
        assert!(!h1.ready);
        assert_eq!(h1.consecutive_failures, 1);

        let (l2, _) = launch_with_scenario(&install_root, crash_scenario, 80);
        assert_eq!(l2.version, "1.0.1");
        assert_eq!(l2.rolled_back_from, None);
        let h2 = read_health(&install_root);
        assert!(!h2.ready);
        assert_eq!(h2.consecutive_failures, 2);

        // Start 3: rolls back to 1.0.0 and runs cleanly
        let (l3, s3) = launch_with_scenario(&install_root, "healthy", 80);
        assert!(s3.success());
        assert_eq!(
            l3.version, "1.0.0",
            "scenario '{crash_scenario}' must roll back to 1.0.0 on 3rd start"
        );
        assert_eq!(l3.rolled_back_from.as_deref(), Some("1.0.1"));
        assert_eq!(
            fs::read_to_string(install_root.join("updater").join("current"))
                .unwrap()
                .trim(),
            "1.0.0"
        );
    }
}

/// Requirement 4 & 7:
/// White-screen version (both missing index.html -> HTTP 404 AND blank/failed page load)
/// never marks ready and rolls back to 1.0.0 on the 3rd start.
#[test]
fn test_r2_white_screen_version_rolls_back() {
    let shell_bin = ensure_test_hooks_shell_bin();

    // Case 1: missing index.html (404 from custom protocol) even under normal "healthy" driver
    // Case 2: index.html exists but page fails to render (about:blank white-screen)
    let cases: [(&str, Option<&[u8]>, &str); 2] = [
        ("missing-index-404", None, "healthy"),
        (
            "about-blank-white-screen",
            Some(b"<!doctype html><html><body>broken</body></html>"),
            "white-screen",
        ),
    ];

    for (label, v2_html, scenario) in cases {
        let temp = tempdir().unwrap();
        let install_root = temp.path().join("install");
        fs::create_dir_all(&install_root).unwrap();

        install_version(
            &install_root,
            "r2-white",
            "1.0.0",
            shell_bin,
            Some(b"<!doctype html><html><body>v1.0.0</body></html>"),
            None,
            "ultra-safe",
        );
        fs::write(install_root.join("updater").join("current"), "1.0.0\n").unwrap();

        install_version(
            &install_root,
            "r2-white",
            "1.0.1",
            shell_bin,
            v2_html,
            None,
            "ultra-safe",
        );
        apply_installer_handoff(&install_root, "1.0.1").unwrap();

        let (l1, _) = launch_with_scenario(&install_root, scenario, 80);
        assert_eq!(l1.version, "1.0.1");
        assert!(!read_health(&install_root).ready);
        assert_eq!(read_health(&install_root).consecutive_failures, 1);

        let (l2, _) = launch_with_scenario(&install_root, scenario, 80);
        assert_eq!(l2.version, "1.0.1");
        assert!(!read_health(&install_root).ready);
        assert_eq!(read_health(&install_root).consecutive_failures, 2);

        let (l3, s3) = launch_with_scenario(&install_root, "healthy", 80);
        assert!(s3.success());
        assert_eq!(
            l3.version, "1.0.0",
            "white-screen case '{label}' must roll back to 1.0.0 on 3rd start"
        );
        assert_eq!(l3.rolled_back_from.as_deref(), Some("1.0.1"));
    }
}

/// Requirement 4 & 7:
/// User simply closes a healthy app within 5 seconds -> excuses this launch strike without
/// setting `ready = true`. Two (or more) quick closes MUST NOT roll back a healthy version,
/// `previous` stays protected until a full stability run completes, and once the app stays
/// open past the stability window it becomes `ready = true`.
#[test]
fn test_r2_quick_close_does_not_roll_back_healthy_version() {
    let temp = tempdir().unwrap();
    let install_root = temp.path().join("install");
    fs::create_dir_all(&install_root).unwrap();

    let shell_bin = ensure_test_hooks_shell_bin();

    install_version(
        &install_root,
        "r2-quickclose",
        "0.9.0",
        shell_bin,
        Some(b"<!doctype html><html><body>v0.9.0</body></html>"),
        None,
        "ultra-safe",
    );
    install_version(
        &install_root,
        "r2-quickclose",
        "1.0.0",
        shell_bin,
        Some(b"<!doctype html><html><body>v1.0.0</body></html>"),
        None,
        "ultra-safe",
    );
    fs::write(install_root.join("updater").join("current"), "1.0.0\n").unwrap();
    fs::write(install_root.join("updater").join("previous"), "0.9.0\n").unwrap();

    install_version(
        &install_root,
        "r2-quickclose",
        "1.0.1",
        shell_bin,
        Some(b"<!doctype html><html><body>v1.0.1</body></html>"),
        None,
        "ultra-safe",
    );
    apply_installer_handoff(&install_root, "1.0.1").unwrap();

    // 4 quick closes in a row -> NEVER rolls back, ready stays false, previous & 0.9.0 preserved!
    for run_idx in 1..=4 {
        let (launch, status) = launch_with_scenario(&install_root, "quick-close", 5000);
        assert!(status.success(), "quick-close #{run_idx} exited {status}");
        assert_eq!(
            launch.version, "1.0.1",
            "quick close #{run_idx} must not roll back healthy 1.0.1"
        );
        assert_eq!(launch.rolled_back_from, None);
        let health = read_health(&install_root);
        assert!(
            !health.ready,
            "quick close #{run_idx} must keep ready=false until full 5s stability run"
        );
        assert_eq!(
            health.consecutive_failures, 0,
            "quick close #{run_idx} must excuse the launch strike"
        );
        assert!(
            install_root
                .join("updater")
                .join("versions")
                .join("1.0.0")
                .is_dir(),
            "previous version 1.0.0 must remain preserved while 1.0.1 is unready"
        );
    }

    // Now run a normal healthy session past the stability window -> marks ready=true
    let (launch, status) = launch_with_scenario(&install_root, "healthy", 80);
    assert!(status.success());
    assert_eq!(launch.version, "1.0.1");
    let health = read_health(&install_root);
    assert!(health.ready);
    assert_eq!(health.consecutive_failures, 0);

    // Subsequent quick closes on an already-ready version keep ready=true
    for _ in 0..3 {
        let (l, s) = launch_with_scenario(&install_root, "quick-close", 5000);
        assert!(s.success());
        assert_eq!(l.version, "1.0.1");
        assert!(read_health(&install_root).ready);
    }
}

/// Requirement 5 & 7:
/// `remoteUrl` apps: being offline must NOT count as a failed version and must NEVER roll back.
/// Once online, a normal start marks the version ready. A crashing `remoteUrl` version still rolls back.
#[test]
fn test_r2_offline_remote_url_app_does_not_roll_back() {
    let temp = tempdir().unwrap();
    let install_root = temp.path().join("install");
    fs::create_dir_all(&install_root).unwrap();

    let shell_bin = ensure_test_hooks_shell_bin();
    let remote_url = "https://remote.example.test";

    install_version(
        &install_root,
        "r2-remote",
        "1.0.0",
        shell_bin,
        None,
        Some(remote_url),
        "open",
    );
    fs::write(install_root.join("updater").join("current"), "1.0.0\n").unwrap();

    install_version(
        &install_root,
        "r2-remote",
        "1.0.1",
        shell_bin,
        None,
        Some(remote_url),
        "open",
    );
    apply_installer_handoff(&install_root, "1.0.1").unwrap();

    // 4 offline starts -> NEVER rolls back, consecutive_failures returns to 0, ready remains false
    for run_idx in 1..=4 {
        let (launch, status) = launch_with_scenario(&install_root, "remote-offline", 60);
        assert!(
            status.success(),
            "offline launch #{run_idx} exited {status}"
        );
        assert_eq!(
            launch.version, "1.0.1",
            "offline launch #{run_idx} of remoteUrl app must not roll back"
        );
        assert_eq!(launch.rolled_back_from, None);
        let health = read_health(&install_root);
        assert!(!health.ready);
        assert_eq!(health.consecutive_failures, 0);
    }

    // Come back online -> marks 1.0.1 ready
    let (launch, status) = launch_with_scenario(&install_root, "remote-online", 60);
    assert!(status.success());
    assert_eq!(launch.version, "1.0.1");
    let health = read_health(&install_root);
    assert!(health.ready);
    assert_eq!(health.consecutive_failures, 0);

    // Verify a truly crashing remoteUrl upgrade 1.0.2 still rolls back to 1.0.1
    install_version(
        &install_root,
        "r2-remote",
        "1.0.2",
        shell_bin,
        None,
        Some(remote_url),
        "open",
    );
    apply_installer_handoff(&install_root, "1.0.2").unwrap();

    let (c1, _) = launch_with_scenario(&install_root, "crash", 60);
    assert_eq!(c1.version, "1.0.2");
    let (c2, _) = launch_with_scenario(&install_root, "crash", 60);
    assert_eq!(c2.version, "1.0.2");
    let (c3, _) = launch_with_scenario(&install_root, "remote-online", 60);
    assert_eq!(c3.version, "1.0.1");
    assert_eq!(c3.rolled_back_from.as_deref(), Some("1.0.2"));
}

/// Requirement 6:
/// Launcher cleanup must NOT delete `previous` (or prune older versions) until the
/// current version is marked ready in `health.json`.
#[test]
fn test_r2_launcher_cleanup_preserves_previous_until_current_ready() {
    let temp = tempdir().unwrap();
    let install_root = temp.path().join("install");
    fs::create_dir_all(&install_root).unwrap();

    let shell_bin = ensure_test_hooks_shell_bin();

    install_version(
        &install_root,
        "r2-cleanup",
        "0.9.0",
        shell_bin,
        Some(b"<!doctype html><html><body>v0.9.0</body></html>"),
        None,
        "ultra-safe",
    );
    install_version(
        &install_root,
        "r2-cleanup",
        "1.0.0",
        shell_bin,
        Some(b"<!doctype html><html><body>v1.0.0</body></html>"),
        None,
        "ultra-safe",
    );
    fs::write(install_root.join("updater").join("current"), "1.0.0\n").unwrap();
    fs::write(install_root.join("updater").join("previous"), "0.9.0\n").unwrap();

    install_version(
        &install_root,
        "r2-cleanup",
        "1.0.1",
        shell_bin,
        Some(b"<!doctype html><html><body>v1.0.1</body></html>"),
        None,
        "ultra-safe",
    );
    apply_installer_handoff(&install_root, "1.0.1").unwrap();

    let versions_dir = install_root.join("updater").join("versions");

    // First launch: cleanup runs BEFORE 1.0.1 becomes ready -> 0.9.0 and 1.0.0 BOTH preserved!
    let (l1, s1) = launch_with_scenario(&install_root, "healthy", 120);
    assert!(s1.success());
    assert_eq!(l1.version, "1.0.1");
    assert!(
        versions_dir.join("1.0.0").is_dir(),
        "previous 1.0.0 must be preserved before 1.0.1 is ready"
    );
    assert!(
        versions_dir.join("0.9.0").is_dir(),
        "obsolete 0.9.0 must NOT be pruned during 1st launch while 1.0.1 was not yet ready"
    );
    assert!(read_health(&install_root).ready);

    // Second launch: 1.0.1 is ALREADY ready -> cleanup now prunes obsolete 0.9.0 while keeping
    // current (1.0.1) and previous (1.0.0).
    let (l2, s2) = launch_with_scenario(&install_root, "healthy", 80);
    assert!(s2.success());
    assert_eq!(l2.version, "1.0.1");
    assert!(versions_dir.join("1.0.1").is_dir());
    assert!(versions_dir.join("1.0.0").is_dir());
    assert!(
        !versions_dir.join("0.9.0").exists(),
        "obsolete 0.9.0 should be pruned on a launch after 1.0.1 is marked ready"
    );
}

/// Requirement 3 (security rule):
/// Shell validates that `--updater-dir` and `--installed-version` match the exact
/// `updater/versions/<version>/` folder it was started from. Spoofed CLI args must NEVER
/// write `health.json` in another directory or mark another version ready.
#[test]
fn test_r2_shell_rejects_spoofed_updater_dir_and_version() {
    let temp = tempdir().unwrap();
    let install_a = temp.path().join("install-a");
    let victim_install = temp.path().join("victim");
    fs::create_dir_all(&install_a).unwrap();
    fs::create_dir_all(victim_install.join("updater")).unwrap();

    let shell_bin = ensure_test_hooks_shell_bin();
    install_version(
        &install_a,
        "r2-spoof",
        "1.0.1",
        shell_bin,
        Some(b"<!doctype html><html><body>v1.0.1</body></html>"),
        None,
        "ultra-safe",
    );

    let exe_a = install_a
        .join("updater")
        .join("versions")
        .join("1.0.1")
        .join("r2-spoof-shell.exe");
    let app_a = install_a
        .join("updater")
        .join("versions")
        .join("1.0.1")
        .join("app");

    // Attack 1: spoofed --updater-dir pointing to victim/updater
    let status1 = Command::new(&exe_a)
        .arg("--asset-root")
        .arg(&app_a)
        .arg("--updater-dir")
        .arg(victim_install.join("updater"))
        .arg("--installed-version")
        .arg("1.0.1")
        .env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_READINESS_SCENARIO", "healthy")
        .env("WAVICAL_TEST_READY_DELAY_MS", "50")
        .status()
        .expect("run shell with spoofed --updater-dir");
    assert!(status1.success());
    assert!(
        !victim_install.join("updater").join("health.json").exists(),
        "spoofed --updater-dir must NEVER write health.json in victim directory"
    );
    assert!(
        !install_a.join("updater").join("health.json").exists(),
        "spoofed --updater-dir must disable readiness updates for this launch"
    );

    // Attack 2: spoofed --installed-version pointing to 9.9.9
    let status2 = Command::new(&exe_a)
        .arg("--asset-root")
        .arg(&app_a)
        .arg("--updater-dir")
        .arg(install_a.join("updater"))
        .arg("--installed-version")
        .arg("9.9.9")
        .env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_READINESS_SCENARIO", "healthy")
        .env("WAVICAL_TEST_READY_DELAY_MS", "50")
        .status()
        .expect("run shell with spoofed --installed-version");
    assert!(status2.success());
    assert!(
        !install_a.join("updater").join("health.json").exists(),
        "spoofed --installed-version must NEVER mark another version ready"
    );
}

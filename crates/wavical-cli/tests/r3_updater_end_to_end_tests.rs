#![forbid(unsafe_code)]
#![cfg(windows)]

//! Phase 5.5 R3 end-to-end tests through the real `wavical-launcher.exe` and
//! `test-hooks` `wavical-shell.exe`:
//! - Scheduled background check (`checkIntervalHours` + `autoDownload: false` vs `true`)
//! - Manual `updater.check` (non-blocking off UI thread)
//! - `updater.apply` and restart through the real launcher binary
//! - Wrong signing key, tampered payload, older version, disallowed host (+ `allowedHosts`), no network
//! - Portable `"off"` (zero requests) vs `"in-place"` (works)
//! - Per-machine install, read-only install (one `updater.disabled` log line, zero requests),
//!   and unknown `updater_dir` (no `%LOCALAPPDATA%` fallback)
//! - Hard Rule 4 guard rejecting `test-hooks` shell binaries and accepting production `wavical-shell.exe`

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use wavical_cli::package::ensure_production_shell_binary;
use wavical_ipc::{UpdateHealthState, UpdateManifest, VersionPackageRecord};
use zip::write::SimpleFileOptions;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_b64(input: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let t = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((t >> 18) & 0x3F) as usize] as char);
        out.push(B64[((t >> 12) & 0x3F) as usize] as char);
        out.push(if i + 1 < input.len() {
            B64[((t >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            B64[(t & 0x3F) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn gen_keypair() -> (SigningKey, String) {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).expect("rng");
    let sk = SigningKey::from_bytes(&secret);
    let pk_b64 = encode_b64(&sk.verifying_key().to_bytes());
    (sk, pk_b64)
}

fn sign_bytes(sk: &SigningKey, data: &[u8]) -> Vec<u8> {
    let sig = sk.sign(data);
    format!("{}\n", encode_b64(&sig.to_bytes())).into_bytes()
}

fn ensure_test_hooks_shell_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("r3-test-hooks-shell");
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

fn ensure_launcher_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let out = Command::new("cargo")
            .args([
                "build",
                "-p",
                "wavical-launcher",
                "--bin",
                "wavical-launcher",
            ])
            .current_dir(&root)
            .output()
            .expect("build wavical-launcher");
        assert!(
            out.status.success(),
            "build wavical-launcher failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        root.join("target")
            .join("debug")
            .join("wavical-launcher.exe")
    })
}

#[derive(Clone)]
enum MockReply {
    Ok(Vec<u8>),
    DelayedOk(Duration, Vec<u8>),
    Redirect(String),
}

struct MockUpdateServer {
    port: u16,
    base_url: String,
    routes: Arc<Mutex<HashMap<String, MockReply>>>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
    total_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl MockUpdateServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock update server");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).ok();

        let routes: Arc<Mutex<HashMap<String, MockReply>>> = Arc::new(Mutex::new(HashMap::new()));
        let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let total_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let routes_bg = Arc::clone(&routes);
        let hits_bg = Arc::clone(&hits);
        let total_bg = Arc::clone(&total_hits);
        let stop_bg = Arc::clone(&stop);

        thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).ok();
                        let mut req_buf = [0u8; 2048];
                        let n = stream.read(&mut req_buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();

                        total_bg.fetch_add(1, Ordering::SeqCst);
                        *hits_bg.lock().unwrap().entry(path.clone()).or_insert(0) += 1;

                        let reply = routes_bg.lock().unwrap().get(&path).cloned();
                        match reply {
                            Some(MockReply::Ok(body)) => {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes());
                                let _ = stream.write_all(&body);
                            }
                            Some(MockReply::DelayedOk(delay, body)) => {
                                thread::sleep(delay);
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes());
                                let _ = stream.write_all(&body);
                            }
                            Some(MockReply::Redirect(loc)) => {
                                let hdr = format!(
                                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(hdr.as_bytes());
                            }
                            None => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            }
                        }
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            base_url: format!("http://127.0.0.1:{port}"),
            routes,
            hits,
            total_hits,
            stop,
        }
    }

    fn set_route(&self, path: &str, reply: MockReply) {
        self.routes.lock().unwrap().insert(path.to_string(), reply);
    }

    fn hit_count(&self, path: &str) -> usize {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    fn total_hit_count(&self) -> usize {
        self.total_hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockUpdateServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

struct InstallConfig<'a> {
    app_id: &'a str,
    version: &'a str,
    public_key: &'a str,
    auto_download: bool,
    portable: &'a str,
    allowed_hosts: &'a [&'a str],
}

fn build_version_files(
    cfg: &InstallConfig<'_>,
    shell_bin: &Path,
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, String) {
    let shell_name = format!("{}-shell.exe", cfg.app_id);
    let shell_bytes = fs::read(shell_bin).expect("read shell bin");
    let shell_sha = sha256_hex(&shell_bytes);

    let html = format!(
        "<!doctype html><html><body>{} v{}</body></html>",
        cfg.app_id, cfg.version
    )
    .into_bytes();
    let mut assets = BTreeMap::new();
    assets.insert("index.html".to_string(), sha256_hex(&html));

    let manifest = serde_json::json!({
        "appId": cfg.app_id,
        "version": cfg.version,
        "mode": "ultra-safe",
        "capabilities": {
            "core.ping": true,
            "updater.check": true,
            "updater.apply": true,
        },
        "assets": assets,
        "runtimeSettings": {
            "windowTitle": "R3 Test App",
            "windowWidth": 800,
            "windowHeight": 600,
            "persistState": false,
            "singleInstance": false,
            "appUserModelId": format!("Acme.{}", cfg.app_id),
            "updater": {
                "enabled": true,
                "manifestUrl": "https://updates.example.test/app/manifest.json",
                "allowedHosts": cfg.allowed_hosts,
                "publicKeys": [cfg.public_key],
                "channel": "stable",
                "checkIntervalHours": 1,
                "autoDownload": cfg.auto_download,
                "portable": cfg.portable,
            }
        }
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();

    let pkg = VersionPackageRecord {
        app_id: cfg.app_id.to_string(),
        version: cfg.version.to_string(),
        shell_exe: shell_name.clone(),
        shell_sha256: shell_sha,
        shell_version: "1.3.0".to_string(),
        shell_commit: "test".to_string(),
        mode: "ultra-safe".to_string(),
        app_user_model_id: Some(format!("Acme.{}", cfg.app_id)),
        window_title: Some("R3 Test App".to_string()),
        window_width: Some(800),
        window_height: Some(600),
        persist_state: Some(false),
        single_instance: Some(false),
        launcher_version: Some(1),
        launcher_exe: None,
        launcher_sha256: None,
        portable_updater: Some(cfg.portable.to_string()),
    };
    let pkg_bytes = serde_json::to_vec_pretty(&pkg).unwrap();

    (shell_bytes, html, manifest_bytes, pkg_bytes, shell_name)
}

fn install_app(
    install_root: &Path,
    cfg: &InstallConfig<'_>,
    shell_bin: &Path,
    launcher_bin: &Path,
) -> PathBuf {
    let ver_dir = install_root
        .join("updater")
        .join("versions")
        .join(cfg.version);
    let app_dir = ver_dir.join("app");
    fs::create_dir_all(&app_dir).unwrap();

    let (shell_bytes, html, manifest_bytes, pkg_bytes, shell_name) =
        build_version_files(cfg, shell_bin);
    fs::write(ver_dir.join(&shell_name), &shell_bytes).unwrap();
    fs::write(app_dir.join("index.html"), &html).unwrap();
    fs::write(app_dir.join("wavical-manifest.json"), &manifest_bytes).unwrap();
    fs::write(ver_dir.join("package.json"), &pkg_bytes).unwrap();
    fs::write(
        install_root.join("updater").join("current"),
        format!("{}\n", cfg.version),
    )
    .unwrap();
    // Pre-seed rollout-bucket to 0 so rollout checks are deterministic
    fs::write(install_root.join("updater").join("rollout-bucket"), "0\n").unwrap();

    let launcher_dst = install_root.join("R3App.exe");
    fs::copy(launcher_bin, &launcher_dst).unwrap();
    launcher_dst
}

/// Build a real Phase 4/5 update zip containing a full verified version folder (`package.json`,
/// `<appId>-shell.exe`, `app/wavical-manifest.json`, `app/index.html`).
fn build_real_update_zip(cfg: &InstallConfig<'_>, shell_bin: &Path) -> Vec<u8> {
    let (shell_bytes, html, manifest_bytes, pkg_bytes, shell_name) =
        build_version_files(cfg, shell_bin);
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        zw.start_file(&shell_name, opts).unwrap();
        zw.write_all(&shell_bytes).unwrap();
        zw.start_file("package.json", opts).unwrap();
        zw.write_all(&pkg_bytes).unwrap();
        zw.start_file("app/wavical-manifest.json", opts).unwrap();
        zw.write_all(&manifest_bytes).unwrap();
        zw.start_file("app/index.html", opts).unwrap();
        zw.write_all(&html).unwrap();
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

fn make_signed_manifest(
    sk: &SigningKey,
    app_id: &str,
    version: &str,
    payload_url: &str,
    payload_size: u64,
    payload_sha256: &str,
    notes: &str,
) -> (Vec<u8>, Vec<u8>) {
    let m = UpdateManifest {
        app_id: app_id.to_string(),
        version: version.to_string(),
        channel: "stable".to_string(),
        minimum_supported_version: "1.0.0".to_string(),
        expires: now_secs() + 7 * 86400,
        rollout_percent: 100,
        payload_url: payload_url.to_string(),
        payload_size,
        payload_sha256: payload_sha256.to_string(),
        release_notes: notes.to_string(),
    };
    let bytes = serde_json::to_vec(&m).unwrap();
    let sig = sign_bytes(sk, &bytes);
    (bytes, sig)
}

/// Launch the real `wavical-launcher.exe`, wait for its spawned `test-hooks` shell
/// to write the JSON report at `result_path`, and return the parsed JSON.
fn run_via_real_launcher(
    launcher_exe: &Path,
    local_appdata: &Path,
    scenario: &str,
    manifest_url_override: Option<&str>,
    result_path: &Path,
    extra_env: &[(&str, &str)],
) -> serde_json::Value {
    let _ = fs::remove_file(result_path);
    let mut cmd = Command::new(launcher_exe);
    cmd.env("LOCALAPPDATA", local_appdata)
        .env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_UPDATER_SCENARIO", scenario)
        .env("WAVICAL_TEST_UPDATER_RESULT", result_path);
    if let Some(u) = manifest_url_override {
        cmd.env("WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE", u);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let status = cmd.status().expect("run real wavical-launcher.exe");
    assert!(
        status.success(),
        "wavical-launcher.exe exited with {status} for scenario '{scenario}'"
    );

    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if result_path.is_file()
            && let Ok(raw) = fs::read_to_string(result_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            return val;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "timed out waiting for R3 updater report '{}' (scenario='{scenario}')",
        result_path.display()
    );
}

/// Hard Rule 4 guard: production packaging MUST reject `test-hooks` shell binaries
/// (including all R3 `WAVICAL_TEST_UPDATER_*` markers) and accept the production shell.
#[test]
fn test_r3_production_shell_guard_rejects_r3_test_hooks_and_accepts_prod() {
    let test_hooks_shell = ensure_test_hooks_shell_bin();
    let prod_shell = ensure_production_shell_bin();

    assert!(
        ensure_production_shell_binary(test_hooks_shell).is_err(),
        "test-hooks shell binary must be rejected by production packaging guard"
    );
    ensure_production_shell_binary(prod_shell)
        .expect("production wavical-shell must pass production packaging guard");
}

/// Requirement 2 & 8:
/// Scheduled background checks run after healthy start and repeat on the interval.
/// - `autoDownload: false` checks only and NEVER downloads the payload.
/// - `autoDownload: true` downloads & stages once and avoids redundant re-downloads on the next tick.
#[test]
fn test_r3_scheduled_check_and_auto_download_false_vs_true() {
    let shell_bin = ensure_test_hooks_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let (sk, pk) = gen_keypair();

    // Case 1: autoDownload = false (checks on schedule, NEVER downloads payload)
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install-nodownload");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-sched-no",
            version: "1.0.0",
            public_key: &pk,
            auto_download: false,
            portable: "off",
            allowed_hosts: &[],
        };
        let cfg_v2 = InstallConfig {
            version: "1.0.1",
            ..cfg_v1
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);

        let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
        let (m_bytes, sig_bytes) = make_signed_manifest(
            &sk,
            cfg_v1.app_id,
            "1.0.1",
            &format!("{}/app-1.0.1.zip", srv.base_url),
            zip_bytes.len() as u64,
            &sha256_hex(&zip_bytes),
            "Check-only release notes",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
        srv.set_route("/app-1.0.1.zip", MockReply::Ok(zip_bytes));

        let result_path = dir.path().join("report.json");
        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "scheduled-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &result_path,
            &[
                ("WAVICAL_TEST_UPDATER_INITIAL_DELAY_MS", "30"),
                ("WAVICAL_TEST_UPDATER_INTERVAL_MS", "80"),
            ],
        );

        assert_eq!(report["active"], true);
        assert!(
            report["checksCompleted"].as_u64().unwrap_or(0) >= 2,
            "scheduled checker must run initial + interval check: {report}"
        );
        assert_eq!(report["lastOk"]["available"], true);
        assert_eq!(report["lastOk"]["version"], "1.0.1");
        assert_eq!(report["lastOk"]["notes"], "Check-only release notes");
        assert_eq!(
            report["pendingExists"], false,
            "autoDownload=false must NOT stage pending_update.json"
        );
        assert_eq!(
            srv.hit_count("/app-1.0.1.zip"),
            0,
            "autoDownload=false must NEVER download the payload"
        );
        assert!(
            !install_root
                .join("updater")
                .join("versions")
                .join("1.0.1")
                .exists()
        );
    }

    // Case 2: autoDownload = true (checks on schedule, downloads & stages once)
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install-autodl");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-sched-yes",
            version: "1.0.0",
            public_key: &pk,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let cfg_v2 = InstallConfig {
            version: "1.0.1",
            ..cfg_v1
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);

        let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
        let (m_bytes, sig_bytes) = make_signed_manifest(
            &sk,
            cfg_v1.app_id,
            "1.0.1",
            &format!("{}/app-1.0.1.zip", srv.base_url),
            zip_bytes.len() as u64,
            &sha256_hex(&zip_bytes),
            "Auto-download release",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
        srv.set_route("/app-1.0.1.zip", MockReply::Ok(zip_bytes));

        let result_path = dir.path().join("report.json");
        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "scheduled-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &result_path,
            &[
                ("WAVICAL_TEST_UPDATER_INITIAL_DELAY_MS", "30"),
                ("WAVICAL_TEST_UPDATER_INTERVAL_MS", "80"),
            ],
        );

        assert_eq!(report["active"], true);
        assert!(report["checksCompleted"].as_u64().unwrap_or(0) >= 2);
        assert_eq!(report["lastOk"]["available"], true);
        assert_eq!(report["lastOk"]["version"], "1.0.1");
        assert_eq!(report["pendingExists"], true);
        assert_eq!(
            srv.hit_count("/app-1.0.1.zip"),
            1,
            "already-staged identical payload must not be re-downloaded on the next interval"
        );
        assert!(
            install_root
                .join("updater")
                .join("versions")
                .join("1.0.1")
                .join("package.json")
                .is_file()
        );
    }
}

/// Requirement 3 & 8:
/// Manual `updater.check` runs off the UI thread (dispatch does not wait for a slow server).
#[test]
fn test_r3_manual_check_runs_off_ui_thread_and_stages_update() {
    let shell_bin = ensure_test_hooks_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let (sk, pk) = gen_keypair();
    let dir = tempdir().unwrap();
    let install_root = dir.path().join("install");
    let local_appdata = dir.path().join("localappdata");
    let srv = MockUpdateServer::start();

    let cfg_v1 = InstallConfig {
        app_id: "r3-manual",
        version: "1.0.0",
        public_key: &pk,
        auto_download: true,
        portable: "off",
        allowed_hosts: &[],
    };
    let cfg_v2 = InstallConfig {
        version: "1.0.1",
        ..cfg_v1
    };
    let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);

    let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
    let (m_bytes, sig_bytes) = make_signed_manifest(
        &sk,
        cfg_v1.app_id,
        "1.0.1",
        &format!("{}/app-1.0.1.zip", srv.base_url),
        zip_bytes.len() as u64,
        &sha256_hex(&zip_bytes),
        "Manual check notes",
    );
    // Delay manifest response by 250ms to verify dispatch does NOT block UI thread
    srv.set_route(
        "/manifest.json",
        MockReply::DelayedOk(Duration::from_millis(250), m_bytes),
    );
    srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
    srv.set_route("/app-1.0.1.zip", MockReply::Ok(zip_bytes));

    let result_path = dir.path().join("manual_report.json");
    let report = run_via_real_launcher(
        &launcher_exe,
        &local_appdata,
        "manual-check",
        Some(&format!("{}/manifest.json", srv.base_url)),
        &result_path,
        &[],
    );

    assert_eq!(report["active"], true);
    assert!(
        report["dispatchMs"].as_u64().unwrap_or(999) < 150,
        "updater.check dispatch must return immediately off UI thread: {report}"
    );
    assert_eq!(report["response"]["ok"], true);
    assert_eq!(report["response"]["result"]["available"], true);
    assert_eq!(report["response"]["result"]["version"], "1.0.1");
    assert_eq!(report["response"]["result"]["notes"], "Manual check notes");
    assert_eq!(report["pendingExists"], true);
}

/// Requirement 4 & 8:
/// `updater.apply` applies the verified update and restarts through the REAL `wavical-launcher.exe`,
/// which boots `1.0.1` and marks `1.0.1` ready! Tested for both `autoDownload: true` and `false`.
#[test]
fn test_r3_apply_and_restart_through_real_launcher() {
    let shell_bin = ensure_test_hooks_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let (sk, pk) = gen_keypair();

    for auto_download in [true, false] {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-apply",
            version: "1.0.0",
            public_key: &pk,
            auto_download,
            portable: "off",
            allowed_hosts: &[],
        };
        let cfg_v2 = InstallConfig {
            version: "1.0.1",
            ..cfg_v1
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);

        let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
        let (m_bytes, sig_bytes) = make_signed_manifest(
            &sk,
            cfg_v1.app_id,
            "1.0.1",
            &format!("{}/app-1.0.1.zip", srv.base_url),
            zip_bytes.len() as u64,
            &sha256_hex(&zip_bytes),
            "Restart into 1.0.1",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
        srv.set_route("/app-1.0.1.zip", MockReply::Ok(zip_bytes));

        let result_path = dir.path().join("apply_report.json");
        let _ = fs::remove_file(&result_path);
        let status = Command::new(&launcher_exe)
            .env("LOCALAPPDATA", &local_appdata)
            .env("WAVICAL_HEADLESS_TEST", "1")
            .env("WAVICAL_TEST_UPDATER_SCENARIO", "apply-and-restart")
            .env("WAVICAL_TEST_UPDATER_RESULT", &result_path)
            .env(
                "WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE",
                format!("{}/manifest.json", srv.base_url),
            )
            .status()
            .expect("run launcher for apply-and-restart");
        assert!(status.success());

        // Wait for the restarted 1.0.1 process (spawned by real R3App.exe!) to boot & mark ready
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut booted_v2 = false;
        while Instant::now() < deadline {
            if result_path.is_file()
                && let Ok(raw) = fs::read_to_string(&result_path)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                && val["scenario"] == "boot-ready"
                && val["installedVersion"] == "1.0.1"
            {
                booted_v2 = true;
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            booted_v2,
            "restarted 1.0.1 shell must boot via real launcher (autoDownload={auto_download}); last report={:?}",
            fs::read_to_string(&result_path).ok()
        );

        assert_eq!(
            fs::read_to_string(install_root.join("updater").join("current"))
                .unwrap()
                .trim(),
            "1.0.1"
        );
        assert_eq!(
            fs::read_to_string(install_root.join("updater").join("previous"))
                .unwrap()
                .trim(),
            "1.0.0"
        );
        let health: UpdateHealthState = serde_json::from_str(
            &fs::read_to_string(install_root.join("updater").join("health.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(health.active_version, "1.0.1");
        assert!(health.ready);
    }
}

/// Requirement 5 & 8:
/// Wrong key, tampered payload, older version, disallowed host (+ allowedHosts), and no network.
#[test]
fn test_r3_security_rejections_wrong_key_tampered_older_disallowed_host_and_no_network() {
    let shell_bin = ensure_test_hooks_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let (sk_good, pk_good) = gen_keypair();
    let (sk_wrong, _) = gen_keypair();

    // 1. Wrong signing key
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-wrongkey",
            version: "1.0.0",
            public_key: &pk_good,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let cfg_v2 = InstallConfig {
            version: "1.0.1",
            ..cfg_v1
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);
        let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
        let (m_bytes, sig_wrong) = make_signed_manifest(
            &sk_wrong,
            cfg_v1.app_id,
            "1.0.1",
            &format!("{}/app-1.0.1.zip", srv.base_url),
            zip_bytes.len() as u64,
            &sha256_hex(&zip_bytes),
            "Wrong key",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_wrong));
        srv.set_route("/app-1.0.1.zip", MockReply::Ok(zip_bytes));

        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("r.json"),
            &[],
        );
        assert_eq!(report["response"]["ok"], false);
        assert_eq!(report["pendingExists"], false);
        assert_eq!(srv.hit_count("/app-1.0.1.zip"), 0);
        assert_eq!(
            fs::read_to_string(install_root.join("updater").join("current"))
                .unwrap()
                .trim(),
            "1.0.0"
        );
    }

    // 2. Tampered payload (SHA-256 mismatch)
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-tamper",
            version: "1.0.0",
            public_key: &pk_good,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let cfg_v2 = InstallConfig {
            version: "1.0.1",
            ..cfg_v1
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);
        let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
        let (m_bytes, sig_bytes) = make_signed_manifest(
            &sk_good,
            cfg_v1.app_id,
            "1.0.1",
            &format!("{}/app-1.0.1.zip", srv.base_url),
            zip_bytes.len() as u64,
            &sha256_hex(&zip_bytes),
            "Tampered payload",
        );
        let mut tampered = zip_bytes;
        tampered[0] ^= 0xFF;
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
        srv.set_route("/app-1.0.1.zip", MockReply::Ok(tampered));

        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("r.json"),
            &[],
        );
        assert_eq!(report["response"]["ok"], false);
        assert_eq!(report["pendingExists"], false);
        assert!(
            !install_root
                .join("updater")
                .join("versions")
                .join("1.0.1")
                .exists()
        );
    }

    // 3. Older version (0.9.0) -> available: false, nothing staged
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-older",
            version: "1.0.0",
            public_key: &pk_good,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);
        let dummy = b"older-payload".to_vec();
        let (m_bytes, sig_bytes) = make_signed_manifest(
            &sk_good,
            cfg_v1.app_id,
            "0.9.0",
            &format!("{}/app-0.9.0.zip", srv.base_url),
            dummy.len() as u64,
            &sha256_hex(&dummy),
            "Older replay",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
        srv.set_route("/app-0.9.0.zip", MockReply::Ok(dummy));

        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("r.json"),
            &[],
        );
        assert_eq!(report["response"]["ok"], true);
        assert_eq!(report["response"]["result"]["available"], false);
        assert_eq!(report["pendingExists"], false);
        assert_eq!(srv.hit_count("/app-0.9.0.zip"), 0);
    }

    // 4. Disallowed payload host & redirect off allowlist; AND explicit allowedHosts permits host
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install-disallowed");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-host",
            version: "1.0.0",
            public_key: &pk_good,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let cfg_v2 = InstallConfig {
            version: "1.0.1",
            ..cfg_v1
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);
        let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
        let zip_sha = sha256_hex(&zip_bytes);

        // manifestUrl is on 127.0.0.1; payloadUrl is on `localhost` (different hostname, not in allowedHosts!)
        let (m_bytes, sig_bytes) = make_signed_manifest(
            &sk_good,
            cfg_v1.app_id,
            "1.0.1",
            &format!("http://localhost:{}/app-1.0.1.zip", srv.port),
            zip_bytes.len() as u64,
            &zip_sha,
            "Off-host payload",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
        srv.set_route("/app-1.0.1.zip", MockReply::Ok(zip_bytes.clone()));

        let report_denied = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("denied.json"),
            &[],
        );
        assert_eq!(
            report_denied["response"]["ok"], false,
            "payload on different host not in allowedHosts must be rejected"
        );
        assert_eq!(report_denied["pendingExists"], false);
        assert_eq!(srv.hit_count("/app-1.0.1.zip"), 0);

        // Also reject redirect off allowlist to evil host
        let (m_redir, sig_redir) = make_signed_manifest(
            &sk_good,
            cfg_v1.app_id,
            "1.0.1",
            &format!("{}/redir.zip", srv.base_url),
            zip_bytes.len() as u64,
            &zip_sha,
            "Redirect attack",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_redir));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_redir));
        srv.set_route(
            "/redir.zip",
            MockReply::Redirect("https://evil.example.invalid/app.zip".to_string()),
        );
        let report_redir = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("redir.json"),
            &[],
        );
        assert_eq!(report_redir["response"]["ok"], false);
        assert_eq!(report_redir["pendingExists"], false);

        // Now with `allowedHosts: ["localhost"]`, the same `http://localhost:<port>/app-1.0.1.zip` SUCCEEDS!
        let install_allowed = dir.path().join("install-allowed");
        let cfg_allowed = InstallConfig {
            allowed_hosts: &["localhost"],
            ..cfg_v1
        };
        let launcher_allowed = install_app(&install_allowed, &cfg_allowed, shell_bin, launcher_bin);
        let (m_ok, sig_ok) = make_signed_manifest(
            &sk_good,
            cfg_allowed.app_id,
            "1.0.1",
            &format!("http://localhost:{}/app-1.0.1.zip", srv.port),
            zip_bytes.len() as u64,
            &zip_sha,
            "Allowed host payload",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_ok));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_ok));
        let report_ok = run_via_real_launcher(
            &launcher_allowed,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("allowed.json"),
            &[],
        );
        assert_eq!(report_ok["response"]["ok"], true);
        assert_eq!(report_ok["pendingExists"], true);
    }

    // 5. No network (closed loopback port -> connection refused)
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install-offline");
        let local_appdata = dir.path().join("localappdata");
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let cfg_v1 = InstallConfig {
            app_id: "r3-nonet",
            version: "1.0.0",
            public_key: &pk_good,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);
        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("http://127.0.0.1:{closed_port}/manifest.json")),
            &dir.path().join("nonet.json"),
            &[],
        );
        assert_eq!(report["response"]["ok"], false);
        assert_eq!(report["pendingExists"], false);
        assert_eq!(
            fs::read_to_string(install_root.join("updater").join("current"))
                .unwrap()
                .trim(),
            "1.0.0"
        );
    }
}

/// Requirement 6:
/// Portable `"off"` makes ZERO checks (scheduled or manual); `"in-place"` works normally.
#[test]
fn test_r3_portable_off_makes_no_checks_and_in_place_works() {
    let shell_bin = ensure_test_hooks_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let (sk, pk) = gen_keypair();

    // Portable "off": ZERO network requests on scheduled AND manual check
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("portable-off");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-port-off",
            version: "1.0.0",
            public_key: &pk,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);
        fs::write(install_root.join("portable.flag"), b"").unwrap();

        let report_sched = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "scheduled-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("sched.json"),
            &[
                ("WAVICAL_TEST_UPDATER_INITIAL_DELAY_MS", "20"),
                ("WAVICAL_TEST_UPDATER_INTERVAL_MS", "50"),
            ],
        );
        assert_eq!(report_sched["active"], false);
        assert_eq!(report_sched["disabledReason"], "portable_off");
        assert_eq!(report_sched["checksCompleted"], 0);

        let report_manual = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("manual.json"),
            &[],
        );
        assert_eq!(report_manual["active"], false);
        assert_eq!(report_manual["response"]["ok"], false);
        assert_eq!(
            srv.total_hit_count(),
            0,
            "portable='off' must make ZERO update network requests"
        );
    }

    // Portable "in-place": works normally and stages 1.0.1 in-place
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("portable-inplace");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg_v1 = InstallConfig {
            app_id: "r3-port-in",
            version: "1.0.0",
            public_key: &pk,
            auto_download: true,
            portable: "in-place",
            allowed_hosts: &[],
        };
        let cfg_v2 = InstallConfig {
            version: "1.0.1",
            ..cfg_v1
        };
        let launcher_exe = install_app(&install_root, &cfg_v1, shell_bin, launcher_bin);
        fs::write(install_root.join("portable.flag"), b"").unwrap();

        let zip_bytes = build_real_update_zip(&cfg_v2, shell_bin);
        let (m_bytes, sig_bytes) = make_signed_manifest(
            &sk,
            cfg_v1.app_id,
            "1.0.1",
            &format!("{}/app-1.0.1.zip", srv.base_url),
            zip_bytes.len() as u64,
            &sha256_hex(&zip_bytes),
            "Portable in-place update",
        );
        srv.set_route("/manifest.json", MockReply::Ok(m_bytes));
        srv.set_route("/manifest.json.sig", MockReply::Ok(sig_bytes));
        srv.set_route("/app-1.0.1.zip", MockReply::Ok(zip_bytes));

        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "manual-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("inplace.json"),
            &[],
        );
        assert_eq!(report["active"], true);
        assert_eq!(report["response"]["ok"], true);
        assert_eq!(report["response"]["result"]["version"], "1.0.1");
        assert_eq!(report["pendingExists"], true);
    }
}

/// Requirement 1 & 7:
/// - Per-machine install turns updater off with ONE log line and zero network requests.
/// - Read-only install turns updater off with ONE log line and zero network requests.
/// - Unknown updater folder turns updater off with NO `%LOCALAPPDATA%\<window_id>` fallback.
#[test]
fn test_r3_per_machine_readonly_and_unknown_dir_disable_updater_with_one_log_line() {
    let shell_bin = ensure_test_hooks_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let (_sk, pk) = gen_keypair();

    // 1. Per-machine install
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("per-machine-install");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg = InstallConfig {
            app_id: "r3-permachine",
            version: "1.0.0",
            public_key: &pk,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let launcher_exe = install_app(&install_root, &cfg, shell_bin, launcher_bin);
        fs::write(install_root.join("per-machine.flag"), b"").unwrap();

        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "scheduled-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("pm.json"),
            &[],
        );
        assert_eq!(report["active"], false);
        assert_eq!(report["disabledReason"], "per_machine_install");
        assert_eq!(srv.total_hit_count(), 0);

        let log_path = local_appdata
            .join("Wavical")
            .join("apps")
            .join(cfg.app_id)
            .join("logs")
            .join("shell.log");
        let log_text = fs::read_to_string(&log_path).expect("shell.log should exist");
        let disabled_lines = log_text
            .lines()
            .filter(|l| l.contains("updater.disabled") && l.contains("per_machine_install"))
            .count();
        assert_eq!(
            disabled_lines, 1,
            "per-machine install must log exactly ONE updater.disabled line:\n{log_text}"
        );
    }

    // 2. Read-only install
    {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("readonly-install");
        let local_appdata = dir.path().join("localappdata");
        let srv = MockUpdateServer::start();

        let cfg = InstallConfig {
            app_id: "r3-readonly",
            version: "1.0.0",
            public_key: &pk,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let launcher_exe = install_app(&install_root, &cfg, shell_bin, launcher_bin);
        let current_path = install_root.join("updater").join("current");
        let mut perms = fs::metadata(&current_path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&current_path, perms).unwrap();

        let report = run_via_real_launcher(
            &launcher_exe,
            &local_appdata,
            "scheduled-check",
            Some(&format!("{}/manifest.json", srv.base_url)),
            &dir.path().join("ro.json"),
            &[],
        );

        // Restore writable so tempdir cleanup succeeds on Windows
        let mut perms = fs::metadata(&current_path).unwrap().permissions();
        perms.set_readonly(false);
        fs::set_permissions(&current_path, perms).unwrap();

        assert_eq!(report["active"], false);
        assert_eq!(report["disabledReason"], "read_only_install");
        assert_eq!(srv.total_hit_count(), 0);

        let log_path = local_appdata
            .join("Wavical")
            .join("apps")
            .join(cfg.app_id)
            .join("logs")
            .join("shell.log");
        let log_text = fs::read_to_string(&log_path).expect("shell.log should exist");
        let disabled_lines = log_text
            .lines()
            .filter(|l| l.contains("updater.disabled") && l.contains("read_only_install"))
            .count();
        assert_eq!(
            disabled_lines, 1,
            "read-only install must log exactly ONE updater.disabled line:\n{log_text}"
        );
    }

    // 3. Unknown updater folder (loose dist/ outside updater/versions/<v>/) -> updater off, NO %LOCALAPPDATA% fallback
    {
        let dir = tempdir().unwrap();
        let loose_app = dir.path().join("dist");
        let local_appdata = dir.path().join("localappdata");
        fs::create_dir_all(&loose_app).unwrap();
        fs::create_dir_all(&local_appdata).unwrap();
        let srv = MockUpdateServer::start();

        let cfg = InstallConfig {
            app_id: "r3-unknown-dir",
            version: "1.0.0",
            public_key: &pk,
            auto_download: true,
            portable: "off",
            allowed_hosts: &[],
        };
        let (_shell_bytes, html, manifest_bytes, _pkg_bytes, _shell_name) =
            build_version_files(&cfg, shell_bin);
        fs::write(loose_app.join("index.html"), &html).unwrap();
        fs::write(loose_app.join("wavical-manifest.json"), &manifest_bytes).unwrap();

        let report_path = dir.path().join("unknown.json");
        let status = Command::new(shell_bin)
            .arg("--asset-root")
            .arg(&loose_app)
            .env("LOCALAPPDATA", &local_appdata)
            .env("WAVICAL_HEADLESS_TEST", "1")
            .env("WAVICAL_TEST_UPDATER_SCENARIO", "manual-check")
            .env("WAVICAL_TEST_UPDATER_RESULT", &report_path)
            .env(
                "WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE",
                format!("{}/manifest.json", srv.base_url),
            )
            .status()
            .expect("run shell directly from loose dist");
        assert!(status.success());

        let report: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
        assert_eq!(report["active"], false);
        assert_eq!(report["disabledReason"], "unknown_install_dir");
        assert_eq!(report["response"]["ok"], false);
        assert_eq!(srv.total_hit_count(), 0);
        assert!(
            !local_appdata.join(cfg.app_id).exists(),
            "updater must NEVER fall back to %LOCALAPPDATA%\\<window_id>"
        );
    }
}

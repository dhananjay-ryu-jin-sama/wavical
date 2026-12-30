#![forbid(unsafe_code)]
#![cfg(windows)]

//! Phase 5 R1 End-to-End Parity & Security Tests (Requirement 5):
//! 1. Build a sample app exercising EVERY runtime setting in the table (capabilities
//!    including granted + explicitly denied, backend config, AI config, shortcuts,
//!    dialog filters, tray icon, remoteUrl, externalLinks, updater, app identity,
//!    window settings, singleInstance, allowlist).
//! 2. Prove secrets / environment variable values are NEVER written to `wavical-manifest.json`.
//! 3. Package the sample app with `wavical package --unsigned --portable-only` using the
//!    production `wavical-shell.exe` + `wavical-launcher.exe`, proving `wavical package`
//!    NEVER packages `test-hooks` or `wavical-shell-dev` (Hard Rule 4).
//! 4. Start the unpacked packaged app through the real `wavical-launcher.exe` with the
//!    `test-hooks` shell (swapped ONLY inside the test harness's unpacked install dir)
//!    under hostile `WAVICAL_*` environment variables, and compare EVERY setting in the
//!    resulting `WindowConfig` against the one produced by `wavical dev`.
//! 5. Prove denied capabilities stay denied, `WAVICAL_CAPABILITIES` cannot add any
//!    capability, and missing/invalid/unknown-field manifests fail closed to
//!    `ultra-safe` with ZERO capabilities.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use tempfile::tempdir;
use wavical_cli::package::{ensure_production_shell_binary, run_package_with_bins};
use wavical_cli::{PackageArgs, build_dev_shell_command, run_init_with_options};
use wavical_ipc::VersionPackageRecord;
use wavical_protocol::validate_archive_entry_path;
use zip::ZipArchive;

const TEST_ED25519_PUBKEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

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

fn find_system_node() -> PathBuf {
    let out = Command::new("where.exe")
        .arg("node")
        .output()
        .expect("locate system node");
    assert!(out.status.success(), "system node must be installed");
    PathBuf::from(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .expect("node path")
            .trim(),
    )
}

fn setup_mock_managed_runtime(runtimes_dir: &Path, version: &str) {
    let arch = wavical_protocol::RuntimeArch::current().as_str();
    let runtime_dir = runtimes_dir.join(format!("node-{version}-{arch}"));
    fs::create_dir_all(&runtime_dir).unwrap();

    let sys_node = find_system_node();
    let dst_node = runtime_dir.join("node.exe");
    fs::copy(&sys_node, &dst_node).unwrap();

    let exe_sha256 = wavical_cli::runtime::compute_sha256(&dst_node).unwrap();
    let meta = serde_json::json!({
        "runtime": "node",
        "version": version,
        "arch": arch,
        "executable_name": "node.exe",
        "executable_sha256": exe_sha256,
        "installed_at_secs": 1700000000u64,
    });
    fs::write(
        runtime_dir.join(".wavical-runtime.json"),
        serde_json::to_string_pretty(&meta).unwrap(),
    )
    .unwrap();
    fs::write(runtime_dir.join("LICENSE"), "MIT License - Node.js Test").unwrap();
}

fn ensure_prod_shell_bin() -> &'static PathBuf {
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

fn ensure_test_hooks_shell_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("r1-test-hooks-shell");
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

fn ensure_test_hooks_dev_shell_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("r1-test-hooks-dev");
        let out = Command::new("cargo")
            .args([
                "build",
                "-p",
                "wavical-shell",
                "--bin",
                "wavical-shell-dev",
                "--features",
                "dev-shell,test-hooks",
            ])
            .arg("--target-dir")
            .arg(&target_dir)
            .current_dir(&root)
            .output()
            .expect("build test-hooks wavical-shell-dev");
        assert!(
            out.status.success(),
            "build test-hooks wavical-shell-dev failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        target_dir.join("debug").join("wavical-shell-dev.exe")
    })
}

fn extract_zip_safely(zip_path: &Path, dest: &Path) {
    let file = File::open(zip_path).expect("open zip");
    let mut archive = ZipArchive::new(file).expect("read zip");
    fs::create_dir_all(dest).unwrap();
    let canon_dest = fs::canonicalize(dest).unwrap();
    let mut seen = HashSet::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let name = entry.name().expect("zip entry name").into_owned();
        let is_symlink = entry
            .unix_mode()
            .is_some_and(|m| (m & 0o170000) == 0o120000);
        let rel = validate_archive_entry_path(&name, is_symlink, false, &mut seen)
            .expect("valid archive path");

        let mut target = canon_dest.clone();
        for comp in rel.components() {
            if let Component::Normal(part) = comp {
                target.push(part);
            }
        }
        if entry.is_dir() {
            fs::create_dir_all(&target).unwrap();
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut out = File::create(&target).unwrap();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = entry.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).unwrap();
        }
    }
}

fn create_full_sample_project(project_dir: &Path, app_id: &str, remote_url: &str, ext_links: &str) {
    run_init_with_options(project_dir, false, true).expect("init with backend");

    // Create tray icon file inside src/
    fs::write(project_dir.join("src").join("tray.png"), b"PNG-MOCK-ICON").unwrap();

    // Create allowlist supporting both open (localExceptions) and safe (remoteUi + scripts)
    let allowlist = serde_json::json!({
        "version": 1,
        "scripts": ["https://cdn.example.test"],
        "remoteUi": {
            "origin": remote_url,
            "bridge": ["core.ping", "dialog.openFile"]
        },
        "localExceptions": [
            { "origin": "http://localhost:4321", "reason": "local test API" }
        ]
    });
    fs::write(
        project_dir.join("wavical.allowlist.json"),
        serde_json::to_vec_pretty(&allowlist).unwrap(),
    )
    .unwrap();

    let cfg = format!(
        r#"export default {{
  appId: '{app_id}',
  version: '2.4.6',
  app: {{
    name: 'R1 Parity App',
    version: '2.4.6',
    publisher: 'Acme Testing',
    description: 'R1 full parity sample app',
    appUserModelId: 'AcmeTesting.R1ParityApp'
  }},
  window: {{
    title: 'R1 Parity Window',
    width: 1024,
    height: 640,
    persistState: false,
    remoteUrl: '{remote_url}',
    externalLinks: '{ext_links}'
  }},
  singleInstance: false,
  capabilities: {{
    'core.ping': true,
    'core.echo': false,
    'dialog.openFile': true,
    'tray.set': true,
    'shortcut.register': true,
    'backend.invoke': true,
    'ai.chat': true,
    'updater.check': true,
    'updater.apply': false
  }},
  tray: {{
    icon: 'tray.png'
  }},
  shortcuts: ['Ctrl+Shift+K', 'Alt+F9'],
  dialog: {{
    filters: {{
      docs: {{ name: 'Documents', extensions: ['txt', 'md'] }},
      images: {{ name: 'Images', extensions: ['png'] }}
    }}
  }},
  backend: {{
    enabled: true,
    runtime: 'node',
    version: '22.11.0',
    allowPatchUpdates: false,
    entry: 'backend/main.js',
    methods: ['notes.list', 'notes.save'],
    timeoutSeconds: 45,
    permissions: {{
      fsRead: ['data'],
      fsWrite: ['out'],
      childProcess: true,
      workers: false
    }},
    env: ['R1_APP_ENV_VAR'],
    unrestricted: false
  }},
  ai: {{
    enabled: true,
    mode: 'local-first',
    local: {{
      chatModel: 'qwen2.5-1.5b-instruct',
      embedModel: 'bge-small-en-v1.5',
      contextSize: 2048,
      maxTokens: 512,
      idleMinutes: 5,
      threads: 2
    }},
    cloud: {{
      protocol: 'openai-compatible',
      baseUrl: 'https://api.example.test/v1',
      model: 'gpt-4o-mini',
      apiKeyEnv: 'R1_CLOUD_API_KEY',
      requireConsent: true
    }}
  }},
  updater: {{
    enabled: true,
    manifestUrl: 'https://updates.example.test/r1/beta/manifest.json',
    publicKeys: ['{TEST_ED25519_PUBKEY}'],
    channel: 'beta',
    checkIntervalHours: 12,
    autoDownload: false,
    portable: 'in-place'
  }}
}};
"#
    );
    fs::write(project_dir.join("wavical.config.js"), cfg).unwrap();
}

fn run_packaged_via_launcher_and_capture(
    install_dir: &Path,
    launcher_exe: &Path,
    app_id: &str,
    version: &str,
    test_hooks_shell: &Path,
    dump_path: &Path,
) -> serde_json::Value {
    // Swap ONLY the test harness's unpacked install dir shell with test-hooks shell
    // and update package.json's shellSha256 so the real launcher verifies and spawns it.
    let version_dir = install_dir.join("updater").join("versions").join(version);
    let shell_dst = version_dir.join(format!("{app_id}-shell.exe"));
    fs::copy(test_hooks_shell, &shell_dst).expect("copy test-hooks shell into test install dir");
    let new_sha = sha256_hex(&fs::read(&shell_dst).unwrap());

    let pkg_path = version_dir.join("package.json");
    let mut pkg: VersionPackageRecord =
        serde_json::from_slice(&fs::read(&pkg_path).unwrap()).unwrap();
    pkg.shell_sha256 = new_sha;
    fs::write(&pkg_path, serde_json::to_vec_pretty(&pkg).unwrap()).unwrap();

    // Launch via the REAL wavical-launcher.exe with hostile WAVICAL_* env vars set!
    let out = Command::new(launcher_exe)
        .env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_DUMP_WINDOW_CONFIG", dump_path)
        .env(
            "WAVICAL_CAPABILITIES",
            r#"["core.echo","updater.apply","fs.writeGranted","clipboard.read"]"#,
        )
        .env("WAVICAL_APP_ID", "evil-spoofed-id")
        .env("WAVICAL_WINDOW_TITLE", "Pwned Title")
        .env("WAVICAL_WINDOW_WIDTH", "9999")
        .env("WAVICAL_WINDOW_HEIGHT", "9999")
        .env("WAVICAL_PERSIST_STATE", "true")
        .env("WAVICAL_SINGLE_INSTANCE", "true")
        .env("WAVICAL_TRAY_ICON", "evil.png")
        .env("WAVICAL_SHORTCUTS", r#"["Ctrl+Alt+X"]"#)
        .env("WAVICAL_BACKEND_CONFIG", r#"{"enabled":false}"#)
        .env("WAVICAL_NETWORK_MODE", "open")
        .env("WAVICAL_REMOTE_URL", "https://evil.example.test")
        .output()
        .expect("run wavical-launcher.exe");
    assert!(
        out.status.success(),
        "launcher failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Wait briefly for spawned child shell to finalize its atomic JSON dump
    for _ in 0..100 {
        if dump_path.is_file() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        dump_path.is_file(),
        "test-hooks shell spawned by launcher did not write WindowConfig snapshot at {}",
        dump_path.display()
    );
    serde_json::from_slice(&fs::read(dump_path).unwrap()).expect("parse packaged snapshot JSON")
}

#[test]
fn test_r1_packaged_vs_dev_full_window_config_parity_and_hard_rule_4() {
    let temp = tempdir().unwrap();
    let project_dir = temp.path().join("r1-parity-app");
    let runtimes_dir = temp.path().join("runtimes");
    setup_mock_managed_runtime(&runtimes_dir, "22.11.0");

    create_full_sample_project(
        &project_dir,
        "r1-parity-app",
        "https://remote.example.test",
        "in-app",
    );

    let prod_shell = ensure_prod_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let test_hooks_shell = ensure_test_hooks_shell_bin();
    let test_hooks_dev_shell = ensure_test_hooks_dev_shell_bin();

    // Hard Rule 4: production shell passes, test-hooks shell & dev shell are REFUSED by package!
    assert!(ensure_production_shell_binary(prod_shell).is_ok());
    assert!(
        ensure_production_shell_binary(test_hooks_shell).is_err(),
        "wavical package must refuse test-hooks wavical-shell"
    );
    assert!(
        ensure_production_shell_binary(test_hooks_dev_shell).is_err(),
        "wavical package must refuse wavical-shell-dev"
    );

    // 1. Build with secret env values set in the build environment (must NEVER leak into manifest)
    let wavical_bin = env!("CARGO_BIN_EXE_wavical");
    let build_out = Command::new(wavical_bin)
        .args(["build", "--allow-open"])
        .arg(&project_dir)
        .env("WAVICAL_RUNTIMES_DIR", &runtimes_dir)
        .env("R1_CLOUD_API_KEY", "sk-SUPER-SECRET-NEVER-WRITE-12345")
        .env("R1_APP_ENV_VAR", "TOP-SECRET-ENV-VALUE-67890")
        .output()
        .expect("run wavical build --allow-open");
    assert!(
        build_out.status.success(),
        "wavical build failed: stdout={} stderr={}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );

    // Verify manifest contains NO secret or environment variable values
    let manifest_text =
        fs::read_to_string(project_dir.join("dist").join("wavical-manifest.json")).unwrap();
    assert!(
        !manifest_text.contains("sk-SUPER-SECRET-NEVER-WRITE-12345"),
        "API key secret value must never be written to wavical-manifest.json"
    );
    assert!(
        !manifest_text.contains("TOP-SECRET-ENV-VALUE-67890"),
        "environment variable value must never be written to wavical-manifest.json"
    );
    assert!(manifest_text.contains("R1_CLOUD_API_KEY"));
    assert!(manifest_text.contains("R1_APP_ENV_VAR"));

    // 2. Hard Rule 4 check: attempting to package with test-hooks shell MUST fail
    let refused_pkg = run_package_with_bins(
        &PackageArgs {
            dir: project_dir.clone(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
            previous_launcher_version: None,
        },
        Some(test_hooks_shell),
        Some(launcher_bin),
    );
    assert!(
        refused_pkg.is_err(),
        "wavical package must refuse packaging a test-hooks shell"
    );

    // 3. Package cleanly with the PRODUCTION wavical-shell.exe + wavical-launcher.exe
    let pkg_outputs = run_package_with_bins(
        &PackageArgs {
            dir: project_dir.clone(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
            previous_launcher_version: None,
        },
        Some(prod_shell),
        Some(launcher_bin),
    )
    .expect("wavical package --unsigned --portable-only should succeed");

    // Extract portable zip and verify packaged shell is production (no dev/test-hooks markers)
    let install_dir = temp.path().join("installed-open");
    extract_zip_safely(&pkg_outputs.portable_zip, &install_dir);
    let packaged_prod_shell = install_dir
        .join("updater")
        .join("versions")
        .join("2.4.6")
        .join("r1-parity-app-shell.exe");
    assert!(
        ensure_production_shell_binary(&packaged_prod_shell).is_ok(),
        "packaged portable zip must contain only the production wavical-shell"
    );

    // 4. Launch packaged app through real wavical-launcher.exe with test-hooks shell + hostile env
    let packaged_dump = temp.path().join("packaged_open_window_config.json");
    let packaged_launcher = install_dir.join("R1 Parity App.exe");
    let packaged_cfg = run_packaged_via_launcher_and_capture(
        &install_dir,
        &packaged_launcher,
        "r1-parity-app",
        "2.4.6",
        test_hooks_shell,
        &packaged_dump,
    );

    // 5. Launch the exact same project through wavical dev's command builder (`build_dev_shell_command`)
    let config = wavical_config::validate_config(&project_dir).expect("validate_config");
    let dev_dump = temp.path().join("dev_open_window_config.json");
    let dev_out = build_dev_shell_command(
        test_hooks_dev_shell,
        "r1-test-session-token",
        &config,
        &project_dir.join("src"),
        &project_dir,
        "open",
        false,
    )
    .env("WAVICAL_TEST_DUMP_WINDOW_CONFIG", &dev_dump)
    .output()
    .expect("run wavical-shell-dev with test-hooks dump");
    assert!(
        dev_out.status.success(),
        "dev shell dump failed: stderr={}",
        String::from_utf8_lossy(&dev_out.stderr)
    );
    let dev_cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(&dev_dump).unwrap()).expect("parse dev snapshot JSON");

    // 6. Compare EVERY runtime setting between packaged (via launcher) and dev!
    for field in [
        "windowId",
        "allowedOrigins",
        "capabilities",
        "dynamicCapabilities",
        "initialWidth",
        "initialHeight",
        "title",
        "persistState",
        "singleInstance",
        "trayIcon",
        "shortcuts",
        "dialogFilters",
        "backendConfig",
        "aiConfig",
        "updaterConfig",
        "installedVersion",
        "appUserModelId",
        "networkMode",
        "networkRemoteUrl",
        "networkRemoteUrlOrigin",
        "networkExternalLinks",
        "networkAppCapabilities",
    ] {
        assert_eq!(
            packaged_cfg[field], dev_cfg[field],
            "WindowConfig field '{field}' drifted between packaged app and dev!\npackaged={}\ndev={}",
            packaged_cfg[field], dev_cfg[field]
        );
    }

    // Explicit checks for denied capabilities staying denied & WAVICAL_CAPABILITIES blocked
    let caps: Vec<&str> = packaged_cfg["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(caps.contains(&"core.ping"));
    assert!(caps.contains(&"dialog.openFile"));
    assert!(caps.contains(&"tray.set"));
    assert!(caps.contains(&"shortcut.register"));
    assert!(caps.contains(&"backend.invoke"));
    assert!(caps.contains(&"ai.chat"));
    assert!(caps.contains(&"updater.check"));
    assert!(
        !caps.contains(&"core.echo"),
        "denied capability core.echo must remain denied"
    );
    assert!(
        !caps.contains(&"updater.apply"),
        "denied capability updater.apply must remain denied"
    );
    assert!(
        !caps.contains(&"fs.writeGranted"),
        "WAVICAL_CAPABILITIES must not add fs.writeGranted"
    );
    assert!(
        !caps.contains(&"clipboard.read"),
        "WAVICAL_CAPABILITIES must not add clipboard.read"
    );

    // Packaged-specific runtime checks:
    assert_eq!(packaged_cfg["listenStdin"], serde_json::json!(false));
    assert_eq!(
        packaged_cfg["networkIsDevCommand"],
        serde_json::json!(false)
    );
    assert_eq!(
        packaged_cfg["networkHasManifestAssets"],
        serde_json::json!(true)
    );
    // Compare real locations: TEMP can be an 8.3 short path (`RUNNER~1`) on some machines.
    let updater_dir = packaged_cfg["updaterDir"]
        .as_str()
        .expect("packaged app must report updaterDir");
    assert_eq!(
        fs::canonicalize(updater_dir).expect("updaterDir must exist"),
        fs::canonicalize(install_dir.join("updater")).expect("installed updater/ must exist"),
        "packaged app must derive updaterDir from installed updater/ layout"
    );
}

#[test]
fn test_r1_safe_mode_packaged_vs_dev_and_cli_env_cannot_loosen() {
    let temp = tempdir().unwrap();
    let project_dir = temp.path().join("r1-safe-app");
    let runtimes_dir = temp.path().join("runtimes");
    setup_mock_managed_runtime(&runtimes_dir, "22.11.0");

    create_full_sample_project(
        &project_dir,
        "r1-safe-app",
        "https://remote.example.test",
        "browser",
    );

    let prod_shell = ensure_prod_shell_bin();
    let launcher_bin = ensure_launcher_bin();
    let test_hooks_shell = ensure_test_hooks_shell_bin();
    let test_hooks_dev_shell = ensure_test_hooks_dev_shell_bin();

    // Build in safe mode
    let wavical_bin = env!("CARGO_BIN_EXE_wavical");
    let build_out = Command::new(wavical_bin)
        .arg("build-safe")
        .arg(&project_dir)
        .env("WAVICAL_RUNTIMES_DIR", &runtimes_dir)
        .output()
        .expect("run wavical build-safe");
    assert!(
        build_out.status.success(),
        "wavical build-safe failed: stderr={}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let pkg_outputs = run_package_with_bins(
        &PackageArgs {
            dir: project_dir.clone(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
            previous_launcher_version: None,
        },
        Some(prod_shell),
        Some(launcher_bin),
    )
    .expect("package safe app");

    let install_dir = temp.path().join("installed-safe");
    extract_zip_safely(&pkg_outputs.portable_zip, &install_dir);
    let packaged_prod_shell = install_dir
        .join("updater")
        .join("versions")
        .join("2.4.6")
        .join("r1-safe-app-shell.exe");
    assert!(ensure_production_shell_binary(&packaged_prod_shell).is_ok());

    let packaged_dump = temp.path().join("packaged_safe_window_config.json");
    let packaged_cfg = run_packaged_via_launcher_and_capture(
        &install_dir,
        &install_dir.join("R1 Parity App.exe"),
        "r1-safe-app",
        "2.4.6",
        test_hooks_shell,
        &packaged_dump,
    );

    let config = wavical_config::validate_config(&project_dir).expect("validate_config");
    let dev_dump = temp.path().join("dev_safe_window_config.json");
    let dev_out = build_dev_shell_command(
        test_hooks_dev_shell,
        "r1-safe-token",
        &config,
        &project_dir.join("src"),
        &project_dir,
        "safe",
        false,
    )
    .env("WAVICAL_TEST_DUMP_WINDOW_CONFIG", &dev_dump)
    .output()
    .expect("run dev-safe shell dump");
    assert!(dev_out.status.success());
    let dev_cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(&dev_dump).unwrap()).expect("parse dev safe snapshot");

    assert_eq!(packaged_cfg["networkMode"], serde_json::json!("safe"));
    assert_eq!(packaged_cfg["networkMode"], dev_cfg["networkMode"]);
    assert_eq!(packaged_cfg["networkHasAllowlist"], serde_json::json!(true));
    assert_eq!(
        packaged_cfg["networkHasAllowlist"],
        dev_cfg["networkHasAllowlist"]
    );
    assert_eq!(packaged_cfg["capabilities"], dev_cfg["capabilities"]);
    assert_eq!(
        packaged_cfg["networkRemoteUrl"],
        dev_cfg["networkRemoteUrl"]
    );
    assert_eq!(
        packaged_cfg["networkExternalLinks"],
        dev_cfg["networkExternalLinks"]
    );
}

#[test]
fn test_r1_shell_cli_and_env_cannot_add_capabilities_or_override_missing_invalid_manifest() {
    let temp = tempdir().unwrap();
    let test_hooks_shell = ensure_test_hooks_shell_bin();

    // Case 1: Missing manifest + hostile CLI args + hostile WAVICAL_* env vars -> ultra-safe, ZERO capabilities
    let missing_app = temp.path().join("missing-manifest");
    fs::create_dir_all(&missing_app).unwrap();
    let dump_missing = temp.path().join("dump_missing.json");
    let out1 = Command::new(test_hooks_shell)
        .args([
            "--asset-root",
            &missing_app.to_string_lossy(),
            "--app-id",
            "spoofed",
            "--capabilities",
            r#"["core.ping","fs.write","core.echo"]"#,
            "--network-mode",
            "open",
            "--remote-url",
            "https://evil.example.test",
        ])
        .env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_DUMP_WINDOW_CONFIG", &dump_missing)
        .env("WAVICAL_CAPABILITIES", r#"["core.ping","fs.write"]"#)
        .output()
        .expect("run test-hooks shell with missing manifest");
    assert!(out1.status.success());
    let snap1: serde_json::Value =
        serde_json::from_slice(&fs::read(&dump_missing).unwrap()).unwrap();
    assert_eq!(snap1["networkMode"], serde_json::json!("ultra-safe"));
    assert_eq!(snap1["capabilities"], serde_json::json!([]));
    assert_eq!(snap1["dynamicCapabilities"], serde_json::json!([]));
    assert_eq!(snap1["networkAppCapabilities"], serde_json::json!([]));
    assert_eq!(snap1["networkRemoteUrl"], serde_json::json!(null));

    // Case 2: Unknown field in manifest -> strict parser rejects -> ultra-safe, ZERO capabilities
    let bad_field_app = temp.path().join("unknown-field-manifest");
    fs::create_dir_all(&bad_field_app).unwrap();
    fs::write(
        bad_field_app.join("wavical-manifest.json"),
        br#"{"appId":"demo","version":"1.0.0","mode":"open","capabilities":{"core.ping":true},"assets":{},"injected":true}"#,
    )
    .unwrap();
    let dump_bad = temp.path().join("dump_bad.json");
    let out2 = Command::new(test_hooks_shell)
        .args([
            "--asset-root",
            &bad_field_app.to_string_lossy(),
            "--capabilities",
            "core.ping,fs.write",
            "--network-mode",
            "open",
        ])
        .env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_DUMP_WINDOW_CONFIG", &dump_bad)
        .env("WAVICAL_CAPABILITIES", "core.ping,fs.write")
        .output()
        .expect("run test-hooks shell with unknown-field manifest");
    assert!(out2.status.success());
    let snap2: serde_json::Value = serde_json::from_slice(&fs::read(&dump_bad).unwrap()).unwrap();
    assert_eq!(snap2["networkMode"], serde_json::json!("ultra-safe"));
    assert_eq!(snap2["capabilities"], serde_json::json!([]));

    // Case 3: Valid ultra-safe manifest with core.ping=true, core.echo=false -> CLI & env cannot add core.echo or switch mode to open
    let valid_app = temp.path().join("valid-ultra-safe");
    fs::create_dir_all(&valid_app).unwrap();
    fs::write(
        valid_app.join("wavical-manifest.json"),
        br#"{"appId":"valid-app","version":"1.0.0","mode":"ultra-safe","capabilities":{"core.ping":true,"core.echo":false},"assets":{}}"#,
    )
    .unwrap();
    let dump_valid = temp.path().join("dump_valid.json");
    let out3 = Command::new(test_hooks_shell)
        .args([
            "--asset-root",
            &valid_app.to_string_lossy(),
            "--capabilities",
            r#"["core.ping","core.echo","fs.write"]"#,
            "--network-mode",
            "open",
            "--remote-url",
            "https://evil.example.test",
            "--window-title",
            "Overridden",
        ])
        .env("WAVICAL_HEADLESS_TEST", "1")
        .env("WAVICAL_TEST_DUMP_WINDOW_CONFIG", &dump_valid)
        .env("WAVICAL_CAPABILITIES", r#"["core.echo","fs.write"]"#)
        .output()
        .expect("run test-hooks shell with valid manifest + hostile CLI/env");
    assert!(out3.status.success());
    let snap3: serde_json::Value = serde_json::from_slice(&fs::read(&dump_valid).unwrap()).unwrap();
    assert_eq!(snap3["windowId"], serde_json::json!("valid-app"));
    assert_eq!(snap3["title"], serde_json::json!("valid-app"));
    assert_eq!(snap3["networkMode"], serde_json::json!("ultra-safe"));
    assert_eq!(snap3["capabilities"], serde_json::json!(["core.ping"]));
    assert_eq!(
        snap3["dynamicCapabilities"],
        serde_json::json!(["core.ping"])
    );
    assert_eq!(snap3["networkRemoteUrl"], serde_json::json!(null));
}

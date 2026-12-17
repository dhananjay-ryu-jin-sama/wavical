#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use tempfile::tempdir;
use wavical_cli::package::{ensure_production_shell_binary, run_package_with_bins};
use wavical_cli::{PackageArgs, WavicalManifest, signer};
use wavical_ipc::{PendingUpdateRecord, VersionPackageRecord, prepare_launch_state};
use wavical_protocol::validate_archive_entry_path;
use zip::ZipArchive;

const MAX_EXTRACT_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_EXTRACT_FILES: usize = 20_000;
const MAX_SINGLE_FILE_BYTES: u64 = 1024 * 1024 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Phase 4 safe zip extractor (enforcing traversal checks, symlink rejection, and size/count limits).
fn safe_extract_zip(archive_path: &Path, dest_dir: &Path) -> Vec<String> {
    let file = File::open(archive_path).expect("open zip");
    let mut archive = ZipArchive::new(file).expect("read zip archive");
    assert!(archive.len() <= MAX_EXTRACT_FILES);

    fs::create_dir_all(dest_dir).unwrap();
    let canon_dest = fs::canonicalize(dest_dir).unwrap();
    let mut seen = HashSet::new();
    let mut total_bytes = 0u64;
    let mut extracted_names = Vec::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let raw_name = entry.name().expect("valid zip entry name").into_owned();
        let is_symlink = entry
            .unix_mode()
            .is_some_and(|m| (m & 0o170000) == 0o120000);
        let rel = validate_archive_entry_path(&raw_name, is_symlink, false, &mut seen)
            .expect("zip entry must pass Phase 4 safe extractor path validation");

        let mut target = canon_dest.clone();
        for comp in rel.components() {
            if let Component::Normal(p) = comp {
                target.push(p);
            } else {
                panic!("unexpected component in validated rel path");
            }
        }

        if entry.is_dir() {
            fs::create_dir_all(&target).unwrap();
            continue;
        }
        assert!(entry.size() <= MAX_SINGLE_FILE_BYTES);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }

        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .unwrap();
        let mut buf = [0u8; 32 * 1024];
        let mut entry_bytes = 0u64;
        loop {
            let n = entry.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            entry_bytes += n as u64;
            total_bytes += n as u64;
            assert!(entry_bytes <= MAX_SINGLE_FILE_BYTES);
            assert!(total_bytes <= MAX_EXTRACT_BYTES);
            out.write_all(&buf[..n]).unwrap();
        }
        out.sync_all().unwrap();
        extracted_names.push(raw_name);
    }
    extracted_names
}

fn create_dummy_project(root: &Path) -> (PathBuf, PathBuf) {
    fs::write(
        root.join("wavical.config.js"),
        r#"export default {
  appId: 'pkg-demo',
  app: {
    name: 'Pkg Demo',
    version: '1.2.3',
    publisher: 'Acme Corp',
    description: 'Packaging test app'
  }
};
"#,
    )
    .unwrap();

    let dist = root.join("dist");
    fs::create_dir_all(&dist).unwrap();
    let html = b"<!doctype html><html><body>Hello</body></html>";
    let js = b"console.log('ok');";
    fs::write(dist.join("index.html"), html).unwrap();
    fs::write(dist.join("app.js"), js).unwrap();

    let mut assets = BTreeMap::new();
    assets.insert("index.html".to_string(), sha256_hex(html));
    assets.insert("app.js".to_string(), sha256_hex(js));

    let manifest = WavicalManifest {
        app_id: "pkg-demo".to_string(),
        version: "1.2.3".to_string(),
        mode: "ultra-safe".to_string(),
        allowlist_sha256: None,
        inline_script_hashes: BTreeMap::new(),
        capabilities: BTreeMap::new(),
        assets,
        backend: None,
        runtime: None,
        remote_url: None,
        external_links: None,
    };
    fs::write(
        dist.join("wavical-manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let bins = root.join("test-bins");
    fs::create_dir_all(&bins).unwrap();
    #[cfg(windows)]
    let sys_exe = PathBuf::from(r"C:\Windows\System32\hostname.exe");
    #[cfg(not(windows))]
    let sys_exe = PathBuf::from("/bin/true");

    let prod_shell = bins.join("wavical-shell.exe");
    let prod_launcher = bins.join("wavical-launcher.exe");
    fs::copy(&sys_exe, &prod_shell).unwrap();
    fs::copy(&sys_exe, &prod_launcher).unwrap();

    (prod_shell, prod_launcher)
}

#[test]
fn test_package_refuses_missing_manifest_and_private_keys_in_project() {
    let dir = tempdir().unwrap();
    let (prod_shell, prod_launcher) = create_dummy_project(dir.path());

    // Private key file inside project folder -> refused
    fs::write(dir.path().join("leaked.pfx"), b"dummy-pfx").unwrap();
    let err_key = run_package_with_bins(
        &PackageArgs {
            dir: dir.path().to_path_buf(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
        },
        Some(&prod_shell),
        Some(&prod_launcher),
    )
    .unwrap_err();
    assert!(err_key.to_string().contains("private key/certificate file"));
    fs::remove_file(dir.path().join("leaked.pfx")).unwrap();

    // Without dist/wavical-manifest.json -> refused
    fs::remove_file(dir.path().join("dist").join("wavical-manifest.json")).unwrap();
    let err2 = run_package_with_bins(
        &PackageArgs {
            dir: dir.path().to_path_buf(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
        },
        Some(&prod_shell),
        Some(&prod_launcher),
    )
    .unwrap_err();
    assert!(err2.to_string().contains("wavical-manifest.json"));
}

#[test]
fn test_dev_shell_never_packaged_by_path_marker_or_hash() {
    let dir = tempdir().unwrap();

    // 1. Path containing target/dev-shell
    let dev_dir = dir.path().join("target").join("dev-shell");
    fs::create_dir_all(&dev_dir).unwrap();
    let bad_path = dev_dir.join("wavical-shell.exe");
    fs::write(&bad_path, b"MZ-clean").unwrap();
    assert!(ensure_production_shell_binary(&bad_path).is_err());

    // 2. Binary containing dev/test marker
    let marked = dir.path().join("wavical-shell.exe");
    fs::write(&marked, b"MZ...WAVICAL_DEV_SHELL_CHANNEL_V1_MARKER...").unwrap();
    assert!(ensure_production_shell_binary(&marked).is_err());

    let hooks = dir.path().join("wavical-shell-hooks.exe");
    fs::write(&hooks, b"MZ...WAVICAL_TEST_HOOKS_V1_MARKER...").unwrap();
    assert!(ensure_production_shell_binary(&hooks).is_err());

    // 3. Hash match against sibling wavical-shell-dev.exe
    let pair_dir = dir.path().join("pair");
    fs::create_dir_all(&pair_dir).unwrap();
    let dev_bin = pair_dir.join("wavical-shell-dev.exe");
    let disguised = pair_dir.join("wavical-shell.exe");
    fs::write(&dev_bin, b"identical-dev-bytes").unwrap();
    fs::write(&disguised, b"identical-dev-bytes").unwrap();
    assert!(ensure_production_shell_binary(&disguised).is_err());
}

#[test]
fn test_package_produces_verified_portable_and_update_zips_and_roundtrips() {
    let dir = tempdir().unwrap();
    let (prod_shell, prod_launcher) = create_dummy_project(dir.path());

    let outputs = run_package_with_bins(
        &PackageArgs {
            dir: dir.path().to_path_buf(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
        },
        Some(&prod_shell),
        Some(&prod_launcher),
    )
    .expect("wavical package --unsigned should succeed");

    assert!(
        outputs
            .portable_zip
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("-portable-UNSIGNED.zip")
    );
    assert!(
        outputs
            .update_zip
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("1.2.3-UNSIGNED.zip")
    );
    assert!(
        outputs
            .update_manifest
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("manifest-UNSIGNED.json")
    );

    // Extract portable zip through Phase 4 safe extractor into a path with spaces
    let portable_extract = dir.path().join("Portable App With Spaces");
    let portable_entries = safe_extract_zip(&outputs.portable_zip, &portable_extract);
    assert!(portable_entries.contains(&"portable.flag".to_string()));
    assert!(portable_extract.join("portable.flag").is_file());
    assert!(!portable_extract.join("uninstall.exe").exists());
    assert!(
        portable_extract
            .join("updater")
            .join("versions")
            .join("1.2.3")
            .join("app")
            .join("index.html")
            .is_file()
    );

    // Check packaged shell is NOT bin/wavical-shell-dev.exe (by hash and marker)
    let packaged_shell = portable_extract
        .join("updater")
        .join("versions")
        .join("1.2.3")
        .join("pkg-demo-shell.exe");
    let packaged_hash = ensure_production_shell_binary(&packaged_shell).unwrap();
    let repo_dev_shell = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("bin")
        .join("wavical-shell-dev.exe");
    if repo_dev_shell.is_file() {
        let dev_hash = sha256_hex(&fs::read(&repo_dev_shell).unwrap());
        assert_ne!(packaged_hash, dev_hash);
    }

    // Check package.json has portableUpdater: "off"
    let pkg: VersionPackageRecord = serde_json::from_slice(
        &fs::read(
            portable_extract
                .join("updater")
                .join("versions")
                .join("1.2.3")
                .join("package.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pkg.portable_updater.as_deref(), Some("off"));

    // Verify `wavical release sign` accepts out/update/manifest-UNSIGNED.json
    let key_path = dir.path().join("keys").join("release.key");
    let pubkey = signer::generate_signing_key(&key_path).unwrap();
    let sig_path = signer::sign_manifest(&key_path, &outputs.update_manifest).unwrap();
    assert!(sig_path.is_file());
    signer::verify_manifest_signature(&pubkey, &outputs.update_manifest, None).unwrap();

    // Round-trip update payload zip through safe extractor + prepare_launch_state on temp layout
    let updater_root = dir.path().join("installed-updater");
    let v1_dir = updater_root.join("versions").join("1.0.0");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::write(updater_root.join("current"), "1.0.0\n").unwrap();

    let staged_dir = updater_root.join("versions").join("1.2.3.staged");
    let update_entries = safe_extract_zip(&outputs.update_zip, &staged_dir);
    assert!(!update_entries.contains(&"portable.flag".to_string()));
    let final_dir = updater_root.join("versions").join("1.2.3");
    fs::rename(&staged_dir, &final_dir).unwrap();

    let update_sha = sha256_hex(&fs::read(&outputs.update_zip).unwrap());
    let pending = PendingUpdateRecord {
        version: "1.2.3".to_string(),
        release_notes: "Release 1.2.3".to_string(),
        payload_sha256: update_sha,
    };
    fs::write(
        updater_root.join("pending_update.json"),
        serde_json::to_vec_pretty(&pending).unwrap(),
    )
    .unwrap();

    let target = prepare_launch_state(&updater_root, "1.0.0").unwrap();
    assert_eq!(target.version, "1.2.3");
    assert_eq!(
        fs::read_to_string(updater_root.join("current"))
            .unwrap()
            .trim(),
        "1.2.3"
    );
    assert_eq!(
        fs::read_to_string(updater_root.join("previous"))
            .unwrap()
            .trim(),
        "1.0.0"
    );
}

#[test]
fn test_nsis_script_generation_enforces_wp4_rules() {
    use wavical_cli::nsis::{
        INSTALLER_MAX_PATH_LEN, NsisScriptParams, WEBVIEW2_BOOTSTRAPPER_URL, generate_nsis_script,
        sanitize_nsis_string,
    };

    // Injection / quote / newline rejection
    assert!(sanitize_nsis_string("app.name", "Bad\"Name").is_err());
    assert!(sanitize_nsis_string("app.name", "Bad\nName").is_err());
    assert_eq!(
        sanitize_nsis_string("app.name", "Price$1").unwrap(),
        "Price$$1"
    );

    let params = NsisScriptParams {
        app_id: "demo-app".to_string(),
        app_name: "Demo App".to_string(),
        version: "1.2.3".to_string(),
        publisher: "Acme Corp".to_string(),
        description: "Demo".to_string(),
        app_user_model_id: "Acme-Corp.demo-app".to_string(),
        launcher_exe: "Demo App.exe".to_string(),
        shell_exe: "demo-app-shell.exe".to_string(),
        staging_dir: PathBuf::from(r"C:\proj\out\staging"),
        out_installer_exe: PathBuf::from(r"C:\proj\out\demo-app-1.2.3-setup-UNSIGNED.exe"),
        estimated_size_kb: 4096,
        icon_path: None,
        file_associations: vec!["wavdemo".to_string()],
        offline_webview2_exe: None,
        unsigned: true,
    };

    let nsi = generate_nsis_script(&params).unwrap();
    assert!(nsi.contains("Unicode true"));
    assert!(nsi.contains("RequestExecutionLevel user"));
    assert!(nsi.contains(r#"InstallDir "$LOCALAPPDATA\Programs\demo-app""#));
    assert!(nsi.contains(&format!("IntCmp $0 {INSTALLER_MAX_PATH_LEN}")));
    assert!(
        nsi.contains(r#"WinShell::SetLnkAUMI "$SMPROGRAMS\Demo App.lnk" "Acme-Corp.demo-app""#)
    );
    assert!(nsi.contains(r#"Section /o "Desktop Shortcut" SecDesktop"#));
    assert!(nsi.contains(r#"WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\demo-app" "QuietUninstallString""#));
    assert!(nsi.contains(
        r#"WriteRegStr HKCU "Software\Classes\.wavdemo\OpenWithProgids" "Wavical.demo-app""#
    ));
    assert!(nsi.contains(
        r#"DeleteRegValue HKCU "Software\Classes\.wavdemo\OpenWithProgids" "Wavical.demo-app""#
    ));
    assert!(nsi.contains(WEBVIEW2_BOOTSTRAPPER_URL));
    assert!(nsi.contains("Get-AuthenticodeSignature"));
    assert!(nsi.contains("--install-handoff"));
    assert!(nsi.contains("/REMOVE_DATA="));
    assert!(!nsi.contains("!uninstfinalize"));
    assert!(!nsi.contains("WriteRegStr HKLM"));
    assert!(!nsi.contains("DeleteRegKey HKLM"));
    assert!(nsi.contains(r#"taskkill /IM "Demo App.exe" /T"#));
    assert!(nsi.contains(r#"taskkill /IM "demo-app-shell.exe" /T"#));

    // Signed mode must include !uninstfinalize before setup is finalized
    let mut signed_params = params;
    signed_params.unsigned = false;
    let signed_nsi = generate_nsis_script(&signed_params).unwrap();
    assert!(signed_nsi.contains("!uninstfinalize"));
}

#[test]
fn test_codesign_refuses_private_keys_and_invalid_thumbprints() {
    use wavical_cli::codesign::{check_no_private_keys_in_project, validate_thumbprint};

    let dir = tempdir().unwrap();
    assert!(check_no_private_keys_in_project(dir.path()).is_ok());
    fs::write(dir.path().join("cert.pfx"), b"secret").unwrap();
    assert!(check_no_private_keys_in_project(dir.path()).is_err());

    assert!(validate_thumbprint("not-hex").is_err());
    assert!(validate_thumbprint("0123456789abcdef0123456789abcdef01234567").is_ok());
}

#[cfg(windows)]
#[test]
fn test_throwaway_cert_sign_verify_tamper_and_secret_hygiene() {
    use std::process::Command;
    use wavical_cli::codesign::{SignOptions, sign_file, verify_signature};

    struct TestCertGuard(String);
    impl Drop for TestCertGuard {
        fn drop(&mut self) {
            let cmd = format!(
                "Remove-Item 'Cert:\\CurrentUser\\My\\{}' -Force -ErrorAction SilentlyContinue; Remove-Item 'Cert:\\CurrentUser\\Root\\{}' -Force -ErrorAction SilentlyContinue",
                self.0, self.0
            );
            let _ = Command::new("powershell")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &cmd])
                .status();
        }
    }

    let ps_create = r#"
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Wavical WP5 Throwaway Test" -CertStoreLocation "Cert:\CurrentUser\My"
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root","CurrentUser")
$store.Open("ReadWrite")
$store.Add($cert)
$store.Close()
Write-Output $cert.Thumbprint
"#;
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_create,
        ])
        .output()
        .expect("create throwaway test cert");
    assert!(out.status.success(), "failed to create test cert");
    let thumbprint = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let _guard = TestCertGuard(thumbprint.clone());

    let dir = tempdir().unwrap();
    let exe = dir.path().join("test-app.exe");
    fs::copy(r"C:\Windows\System32\hostname.exe", &exe).unwrap();

    let opts = SignOptions {
        thumbprint: Some(thumbprint.clone()),
        timestamp_url: None,
        project_root: Some(dir.path().to_path_buf()),
        allow_no_timestamp: true,
    };
    sign_file(&exe, &opts).expect("sign with throwaway cert should succeed");

    let info = verify_signature(&exe, false).expect("signed exe should verify");
    assert!(info.signer.contains("Wavical WP5 Throwaway Test"));
    assert_eq!(info.thumbprint, thumbprint);

    // Requiring timestamp on non-timestamped test sig must fail
    assert!(verify_signature(&exe, true).is_err());

    // Tamper 1 byte -> verification must fail
    let mut bytes = fs::read(&exe).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&exe, &bytes).unwrap();
    let tamper_err = verify_signature(&exe, false).unwrap_err().to_string();
    assert!(tamper_err.contains("NOT valid"));
    assert!(!tamper_err.contains("BEGIN PRIVATE KEY"));
}

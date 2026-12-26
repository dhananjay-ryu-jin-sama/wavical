#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use tempfile::tempdir;
use wavical_cli::package::{
    ensure_production_shell_binary, find_wavical_launcher_with_exe, run_package_with_bins,
    run_package_with_options,
};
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
            previous_launcher_version: None,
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
            previous_launcher_version: None,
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
            previous_launcher_version: None,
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
    // Signing key must live outside the Wavical project directory (Phase 4 WP7 rule).
    let key_dir = tempdir().unwrap();
    let key_path = key_dir.path().join("release.key");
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
    assert!(nsi.contains("$$sig.Status -ne 'Valid'"));
    assert!(nsi.contains("$$null -eq $$sig.SignerCertificate"));
    assert!(nsi.contains("SubjectName.Format($$true)"));
    assert!(nsi.contains("$$cns.Count -ne 1 -or $$cns[0] -cne 'CN=Microsoft Corporation'"));
    assert!(
        !nsi.contains("-notmatch"),
        "WebView2 check must parse CN exactly rather than using substring -notmatch"
    );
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
    use wavical_cli::codesign::{SignOptions, find_signtool, sign_file, verify_signature};

    struct TestCertGuard {
        thumbprint: String,
        trusted_lm_root: bool,
    }
    impl Drop for TestCertGuard {
        fn drop(&mut self) {
            if self.thumbprint.is_empty() {
                return;
            }
            let lm_cleanup = if self.trusted_lm_root {
                format!(
                    "; Remove-Item 'Cert:\\LocalMachine\\Root\\{}' -Force -ErrorAction SilentlyContinue",
                    self.thumbprint
                )
            } else {
                String::new()
            };
            let cmd = format!(
                "Remove-Item 'Cert:\\CurrentUser\\My\\{}' -Force -ErrorAction SilentlyContinue{lm_cleanup}",
                self.thumbprint
            );
            let _ = Command::new("powershell")
                .env_remove("PSModulePath")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &cmd])
                .status();
        }
    }

    // Use single quotes inside -Command so Windows CommandLineToArgvW never strips quotes.
    // Clear PSModulePath so Windows PowerShell 5.1 loads its own PKI/Cert provider cleanly under pwsh.
    // Only trust in LocalMachine\Root when elevated (CurrentUser\Root pops a modal GUI dialog).
    let ps_create = concat!(
        "$ErrorActionPreference = 'Stop'; ",
        "$cert = New-SelfSignedCertificate -Type CodeSigningCert ",
        "-Subject 'CN=Wavical WP5 Throwaway Test' -CertStoreLocation 'Cert:\\CurrentUser\\My'; ",
        "$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())",
        ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); ",
        "$trusted = '0'; ",
        "if ($isAdmin) { ",
        "$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine'); ",
        "$store.Open('ReadWrite'); $store.Add($cert); $store.Close(); $trusted = '1' ",
        "}; ",
        "Write-Output ($cert.Thumbprint + '|' + $trusted)"
    );
    let out = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_create,
        ])
        .output()
        .expect("create throwaway test cert");
    assert!(
        out.status.success(),
        "failed to create test cert: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let (thumbprint, trusted_flag) = line
        .split_once('|')
        .unwrap_or_else(|| panic!("unexpected cert output: '{line}'"));
    let thumbprint = thumbprint.to_string();
    let trusted_lm_root = trusted_flag == "1";
    let _guard = TestCertGuard {
        thumbprint: thumbprint.clone(),
        trusted_lm_root,
    };

    let dir = tempdir().unwrap();
    let exe = dir.path().join("test-app.exe");
    // Copy an unsigned PE binary (not a Windows catalog-signed system binary like hostname.exe)
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();

    let opts = SignOptions {
        thumbprint: Some(thumbprint.clone()),
        timestamp_url: None,
        project_root: Some(dir.path().to_path_buf()),
        allow_no_timestamp: true,
    };
    sign_file(&exe, &opts).expect("sign with throwaway cert should succeed");

    // Verify embedded signature metadata via Get-AuthenticodeSignature
    let inspect = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "$s = Get-AuthenticodeSignature -LiteralPath $env:T; Write-Output ($s.Status.ToString() + '|' + $s.SignerCertificate.Subject + '|' + $s.SignerCertificate.Thumbprint)",
        ])
        .env("T", &exe)
        .output()
        .expect("inspect signed exe");
    assert!(inspect.status.success());
    let sig_line = String::from_utf8_lossy(&inspect.stdout).trim().to_string();
    assert!(
        sig_line.contains("Wavical WP5 Throwaway Test") && sig_line.contains(&thumbprint),
        "signed exe must carry throwaway cert subject and thumbprint, got: {sig_line}"
    );

    if trusted_lm_root {
        let info = verify_signature(&exe, false).expect("trusted signed exe should verify");
        assert!(info.signer.contains("Wavical WP5 Throwaway Test"));
        assert_eq!(info.thumbprint, thumbprint);
        // Requiring timestamp on non-timestamped test sig must fail
        assert!(verify_signature(&exe, true).is_err());

        // Tamper 1 byte in PE body -> must fail as HashMismatch
        let mut bytes = fs::read(&exe).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        fs::write(&exe, &bytes).unwrap();
        let tamper_err = verify_signature(&exe, false).unwrap_err().to_string();
        assert!(tamper_err.contains("NOT valid"));
        assert!(tamper_err.contains("HashMismatch"));
        assert!(!tamper_err.contains("BEGIN PRIVATE KEY"));
    } else {
        // Untrusted self-signed root must be refused by verify_signature
        let untrusted_err = verify_signature(&exe, false).unwrap_err().to_string();
        assert!(untrusted_err.contains("NOT valid"));
        assert!(!untrusted_err.contains("BEGIN PRIVATE KEY"));

        // Exercise both Valid and 1-byte tamper HashMismatch on a copy of Microsoft-signed signtool.exe
        let signtool = find_signtool().expect("signtool present");
        let signtool_copy = dir.path().join("signtool-copy.exe");
        fs::copy(&signtool, &signtool_copy).unwrap();
        let valid_info = verify_signature(&signtool_copy, false)
            .expect("Microsoft-signed signtool.exe copy must verify as Valid");
        assert_eq!(valid_info.status, "Valid");
        assert!(valid_info.signer.contains("CN=Microsoft Corporation"));

        let mut bytes = fs::read(&signtool_copy).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        fs::write(&signtool_copy, &bytes).unwrap();
        let tamper_err = verify_signature(&signtool_copy, false)
            .unwrap_err()
            .to_string();
        assert!(tamper_err.contains("NOT valid"));
        assert!(tamper_err.contains("HashMismatch"));
        assert!(!tamper_err.contains("BEGIN PRIVATE KEY"));
    }
}

#[test]
fn test_find_wavical_launcher_prefers_sibling_next_to_wavical_exe() {
    let dir = tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_cli = bin_dir.join(if cfg!(windows) {
        "wavical.exe"
    } else {
        "wavical"
    });
    let sibling_launcher = bin_dir.join(if cfg!(windows) {
        "wavical-launcher.exe"
    } else {
        "wavical-launcher"
    });
    fs::write(&fake_cli, b"cli").unwrap();
    fs::write(&sibling_launcher, b"launcher").unwrap();

    let resolved = find_wavical_launcher_with_exe(Some(&fake_cli), None)
        .expect("should find wavical-launcher next to wavical.exe");
    assert_eq!(resolved, sibling_launcher);
}

#[test]
fn test_package_refuses_excluded_files_in_dist() {
    let cases: &[(&str, bool)] = &[
        (".env", false),
        (".env.production", false),
        ("app.js.map", false),
        ("nested/chunk.js.map", false),
        (".git/config", false),
        ("Thumbs.db", false),
        ("tests/helper.js", false),
        ("secrets.txt", true),
    ];

    for (rel_path, via_wavicalignore) in cases {
        let dir = tempdir().unwrap();
        let (prod_shell, prod_launcher) = create_dummy_project(dir.path());
        if *via_wavicalignore {
            fs::write(dir.path().join(".wavicalignore"), "secrets.txt\n").unwrap();
        }
        let bad_file = dir.path().join("dist").join(rel_path);
        if let Some(parent) = bad_file.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&bad_file, b"must-not-be-packaged").unwrap();

        let err = run_package_with_bins(
            &PackageArgs {
                dir: dir.path().to_path_buf(),
                unsigned: true,
                bundle_runtime: false,
                portable_only: true,
                offline_webview2: false,
                previous_launcher_version: None,
            },
            Some(&prod_shell),
            Some(&prod_launcher),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("refusing to package excluded file or directory inside dist/"),
            "expected refusal for '{rel_path}', got: {msg}"
        );
    }
}

#[test]
fn test_launcher_in_update_payload_and_end_to_end_self_update() {
    use wavical_launcher::{
        cleanup_after_successful_start, maybe_self_replace_launcher, resolve_and_verify_launch,
    };

    let dir = tempdir().unwrap();
    let project_dir = dir.path().join("proj");
    fs::create_dir_all(&project_dir).unwrap();
    let (prod_shell, prod_launcher_v1) = create_dummy_project(&project_dir);

    // 1. Package v1.2.3 with no launcher bump (v1 -> v1): update zip must NOT include launcher
    let out_v1 = run_package_with_options(
        &PackageArgs {
            dir: project_dir.clone(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
            previous_launcher_version: None,
        },
        Some(&prod_shell),
        Some(&prod_launcher_v1),
        1,
    )
    .expect("v1 package should succeed");

    let extract_v1_update = dir.path().join("check-v1-update");
    let v1_update_entries = safe_extract_zip(&out_v1.update_zip, &extract_v1_update);
    assert!(
        !v1_update_entries
            .iter()
            .any(|e| e.ends_with("Pkg Demo.exe") || e == "Pkg Demo"),
        "update zip without launcher bump must not include launcher binary: {v1_update_entries:?}"
    );
    let pkg_v1: VersionPackageRecord =
        serde_json::from_slice(&fs::read(extract_v1_update.join("package.json")).unwrap()).unwrap();
    assert_eq!(pkg_v1.launcher_version, Some(1));
    assert_eq!(pkg_v1.launcher_exe, None);
    assert_eq!(pkg_v1.launcher_sha256, None);

    // Install v1.2.3 layout into a simulated user install root
    let install_root = dir.path().join("installed");
    safe_extract_zip(&out_v1.portable_zip, &install_root);
    let launcher_name = if cfg!(windows) {
        "Pkg Demo.exe"
    } else {
        "Pkg Demo"
    };
    let installed_launcher = install_root.join(launcher_name);
    assert!(installed_launcher.is_file());

    // 2. Bump app version to 1.2.4 and bump launcher version (1 -> 2) using a distinct valid exe
    fs::write(
        project_dir.join("wavical.config.js"),
        r#"export default {
  appId: 'pkg-demo',
  app: {
    name: 'Pkg Demo',
    version: '1.2.4',
    publisher: 'Acme Corp',
    description: 'Packaging test app'
  }
};
"#,
    )
    .unwrap();
    let manifest_path = project_dir.join("dist").join("wavical-manifest.json");
    let mut manifest: WavicalManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest.version = "1.2.4".to_string();
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    // Create distinct v2 launcher binary (still a valid executable)
    let prod_launcher_v2 = project_dir
        .join("test-bins")
        .join("wavical-launcher-v2.exe");
    #[cfg(windows)]
    fs::copy(r"C:\Windows\System32\whoami.exe", &prod_launcher_v2).unwrap();
    #[cfg(not(windows))]
    fs::copy("/bin/true", &prod_launcher_v2).unwrap();
    let v2_launcher_sha = sha256_hex(&fs::read(&prod_launcher_v2).unwrap());

    // Auto-detects previous launcher_version=1 from out/staging and bundles launcher for v2
    let out_v2 = run_package_with_options(
        &PackageArgs {
            dir: project_dir.clone(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
            previous_launcher_version: None,
        },
        Some(&prod_shell),
        Some(&prod_launcher_v2),
        2,
    )
    .expect("v2 package with launcher bump should succeed");

    // 3. Stage update/1.2.4-UNSIGNED.zip into install_root via Phase 4 safe extractor + pending_update.json
    let updater_dir = install_root.join("updater");
    let staged_dir = updater_dir.join("versions").join("1.2.4.staged");
    let v2_update_entries = safe_extract_zip(&out_v2.update_zip, &staged_dir);
    assert!(
        v2_update_entries.iter().any(|e| e == launcher_name),
        "update zip with launcher bump must include '{launcher_name}': {v2_update_entries:?}"
    );
    let final_v2_dir = updater_dir.join("versions").join("1.2.4");
    fs::rename(&staged_dir, &final_v2_dir).unwrap();

    let pkg_v2: VersionPackageRecord =
        serde_json::from_slice(&fs::read(final_v2_dir.join("package.json")).unwrap()).unwrap();
    assert_eq!(pkg_v2.launcher_version, Some(2));
    assert_eq!(pkg_v2.launcher_exe.as_deref(), Some(launcher_name));
    assert_eq!(
        pkg_v2.launcher_sha256.as_deref(),
        Some(v2_launcher_sha.as_str())
    );

    let pending = PendingUpdateRecord {
        version: "1.2.4".to_string(),
        release_notes: "Launcher bump release".to_string(),
        payload_sha256: sha256_hex(&fs::read(&out_v2.update_zip).unwrap()),
    };
    fs::write(
        updater_dir.join("pending_update.json"),
        serde_json::to_vec_pretty(&pending).unwrap(),
    )
    .unwrap();

    // 4. Simulate old launcher (version 1) starting: applies pending update and self-replaces!
    let verified = resolve_and_verify_launch(&install_root).expect("verify v1.2.4");
    assert_eq!(verified.version, "1.2.4");
    assert_eq!(verified.previous_version.as_deref(), Some("1.2.3"));

    let replaced = maybe_self_replace_launcher(&installed_launcher, 1, &verified, &[])
        .expect("self-replace should succeed");
    assert_eq!(replaced, Some(2));
    assert_eq!(
        sha256_hex(&fs::read(&installed_launcher).unwrap()),
        v2_launcher_sha,
        "installed launcher must now equal new v2 launcher bytes"
    );
    assert!(
        installed_launcher.with_extension("exe.old").is_file(),
        ".old launcher must remain until new launcher starts cleanly"
    );

    // 5. Simulate new launcher (version 2) starting: no further self-replace, cleans up .old, keeps 1.2.3 + 1.2.4
    let verified_after = resolve_and_verify_launch(&install_root).expect("verify after swap");
    assert_eq!(
        maybe_self_replace_launcher(&installed_launcher, 2, &verified_after, &[]).unwrap(),
        None
    );
    cleanup_after_successful_start(
        &install_root,
        Some(&installed_launcher),
        &verified_after.version,
        verified_after.previous_version.as_deref(),
    );
    assert!(!installed_launcher.with_extension("exe.old").exists());
    assert!(updater_dir.join("versions").join("1.2.3").is_dir());
    assert!(updater_dir.join("versions").join("1.2.4").is_dir());
}

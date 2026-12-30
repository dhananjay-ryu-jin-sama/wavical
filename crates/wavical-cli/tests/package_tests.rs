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
        mode: Some("ultra-safe".to_string()),
        allowlist_sha256: None,
        inline_script_hashes: BTreeMap::new(),
        capabilities: BTreeMap::new(),
        assets,
        backend: None,
        runtime: None,
        remote_url: None,
        external_links: None,
        runtime_settings: None,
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

    // 3. Hash match against sibling wavical-shell-dev (`.exe` on Windows only)
    let pair_dir = dir.path().join("pair");
    fs::create_dir_all(&pair_dir).unwrap();
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    let dev_bin = pair_dir.join(format!("wavical-shell-dev{exe_suffix}"));
    let disguised = pair_dir.join(format!("wavical-shell{exe_suffix}"));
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
        .join(format!("pkg-demo-shell{}", std::env::consts::EXE_SUFFIX));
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
        !nsi.contains("WinShell"),
        "generated NSIS script must not depend on WinShell.dll"
    );
    assert!(nsi.contains(r#"!include "Win\COM.nsh""#));
    assert!(nsi.contains(r#"!include "Win\Propkey.nsh""#));
    assert!(nsi.contains(
        r#"!insertmacro SetLnkAppUserModelId "$SMPROGRAMS\Demo App.lnk" "Acme-Corp.demo-app""#
    ));
    assert!(nsi.contains(
        r#"!insertmacro SetLnkAppUserModelId "$DESKTOP\Demo App.lnk" "Acme-Corp.demo-app""#
    ));
    assert!(nsi.contains(r#"!insertmacro GuardUninstallAppId "demo-app""#));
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
    assert!(!nsi.contains(r#"taskkill /IM "Demo App.exe" /T"#));
    assert!(!nsi.contains(r#"taskkill /IM "demo-app-shell.exe" /T"#));
    assert!(nsi.contains(
        r#"!insertmacro CloseRunningApp "Installation" "Demo App" "demo-app-shell.exe" "Demo App.exe""#
    ));
    assert!(nsi.contains(
        r#"!insertmacro CloseRunningApp "Uninstall" "Demo App" "demo-app-shell.exe" "Demo App.exe""#
    ));
    assert!(nsi.contains("/FO CSV /NH"));
    assert!(nsi.contains("USERNAME eq $_CloseUser"));
    assert!(nsi.contains(r#"taskkill.exe$\" /PID $7"#));
    assert!(nsi.contains(r#"taskkill.exe$\" /F /T /PID $7"#));
    assert!(nsi.contains("U>= 10000"));
    assert!(nsi.contains("U>= 5000"));
    assert!(nsi.contains("did not close cleanly"));
    assert!(nsi.contains(r#"Uninstall failed: could not remove $INSTDIR\Demo App.exe."#));
    assert!(nsi.contains(r#"Uninstall failed: could not remove $INSTDIR\updater."#));
    for line in nsi.lines() {
        let code = line.split(';').next().unwrap_or("");
        for tok in code.split_whitespace() {
            assert!(
                !(tok.starts_with('+')
                    && tok.len() >= 2
                    && tok[1..].chars().all(|c| c.is_ascii_digit())),
                "NSIS script must not use relative jump token '{tok}' in line: {line}"
            );
        }
    }

    // Reserved shared %LOCALAPPDATA%\Wavical folder names must be refused by generate_nsis_script
    for reserved in ["models", "RUNTIMES", "Engine", "apps", "Cache"] {
        let mut bad = params.clone();
        bad.app_id = reserved.to_string();
        assert!(
            generate_nsis_script(&bad).is_err(),
            "generate_nsis_script must refuse reserved appId '{reserved}'"
        );
    }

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

// Launcher self-replacement is Windows-only.
#[cfg(windows)]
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

#[cfg(windows)]
mod nsis_runtime_tests {
    use super::*;
    use std::process::Command;
    use wavical_cli::nsis::{
        CHECK_WEBVIEW2_FUNCTION, CLOSE_RUNNING_APP_MACRO, NSEXEC_CHECK_MACRO, SET_LNK_AUMI_MACRO,
        UNINSTALL_RESERVED_APP_ID_GUARD_MACRO, WEBVIEW2_EXECWAIT_CHECK_MACRO, find_makensis,
    };

    fn compile_and_run_nsis(
        dir: &Path,
        name: &str,
        nsi_source: &str,
        extra_makensis_args: &[&str],
    ) -> std::process::ExitStatus {
        let makensis = find_makensis()
            .expect("NSIS makensis.exe must be installed on Windows to run NSIS runtime tests");
        let nsi_path = dir.join(format!("{name}.nsi"));
        let out_exe = dir.join(format!("{name}.exe"));
        fs::write(&nsi_path, nsi_source).expect("write test .nsi");

        let mut cmd = Command::new(&makensis);
        cmd.arg("/V2");
        for arg in extra_makensis_args {
            cmd.arg(arg);
        }
        cmd.arg(&nsi_path);
        let out = cmd.output().expect("invoke makensis");
        assert!(
            out.status.success(),
            "makensis failed for {name}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out_exe.is_file(),
            "expected compiled NSIS exe at {out_exe:?}"
        );

        Command::new(&out_exe)
            .arg("/S")
            .status()
            .expect("run compiled NSIS test exe")
    }

    #[test]
    fn test_nsis_runtime_set_lnk_aumi_readback_register_preservation_and_failure() {
        let dir = tempdir().unwrap();
        let cfg = wavical_config::parse_config_json(
            r#"{
              "appId": "aumi-demo",
              "app": {
                "name": "AUMI Demo",
                "version": "1.0.0",
                "publisher": "Acme Corp",
                "appUserModelId": "AcmeCorp.AumiDemo"
              }
            }"#,
        )
        .expect("valid config");
        let expected_aumid = cfg.app_user_model_id();
        assert_eq!(expected_aumid, "AcmeCorp.AumiDemo");

        // 1. Success path: creates .lnk, preserves registers $0..$7, sets PKEY_AppUserModel_ID
        let out_exe = dir.path().join("set_aumi_ok.exe");
        let inst_dir = dir.path();
        let ok_nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"
!include "Win\COM.nsh"
!include "Win\Propkey.nsh"

OutFile "{}"
InstallDir "{}"

{SET_LNK_AUMI_MACRO}

Section
  CreateShortCut "$INSTDIR\AumiDemo.lnk" "$SYSDIR\hostname.exe" "" "$SYSDIR\hostname.exe" 0

  StrCpy $0 "R0_KEEP"
  StrCpy $1 "R1_KEEP"
  StrCpy $2 "R2_KEEP"
  StrCpy $3 "R3_KEEP"
  StrCpy $4 "R4_KEEP"
  StrCpy $5 "R5_KEEP"
  StrCpy $6 "R6_KEEP"
  StrCpy $7 "R7_KEEP"

  !insertmacro SetLnkAppUserModelId "$INSTDIR\AumiDemo.lnk" "{expected_aumid}"

  FileOpen $9 "$INSTDIR\regs.txt" w
  FileWrite $9 "$0|$1|$2|$3|$4|$5|$6|$7"
  FileClose $9
SectionEnd
"#,
            out_exe.display(),
            inst_dir.display()
        );
        let status = compile_and_run_nsis(dir.path(), "set_aumi_ok", &ok_nsi, &[]);
        assert!(
            status.success(),
            "SetLnkAppUserModelId success run must exit 0"
        );

        let regs = fs::read_to_string(dir.path().join("regs.txt")).expect("read regs.txt");
        assert_eq!(
            regs, "R0_KEEP|R1_KEEP|R2_KEEP|R3_KEEP|R4_KEEP|R5_KEEP|R6_KEEP|R7_KEEP",
            "SetLnkAppUserModelId must preserve registers $0..$7"
        );

        // Read System.AppUserModel.ID back via Shell.Application ExtendedProperty
        let ps = Command::new("powershell")
            .env_remove("PSModulePath")
            .env("LNK_DIR", dir.path())
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "$s = New-Object -ComObject Shell.Application; $v = $s.Namespace($env:LNK_DIR).ParseName('AumiDemo.lnk').ExtendedProperty('System.AppUserModel.ID'); Write-Output $v",
            ])
            .output()
            .expect("read System.AppUserModel.ID via Shell.Application");
        assert!(
            ps.status.success(),
            "PowerShell ExtendedProperty read failed: {}",
            String::from_utf8_lossy(&ps.stderr)
        );
        let readback = String::from_utf8_lossy(&ps.stdout).trim().to_string();
        assert_eq!(
            readback, expected_aumid,
            "Shell.Application ExtendedProperty('System.AppUserModel.ID') must match config AUMID"
        );

        // 2. Failure path: missing .lnk -> IPersistFile::Load fails -> must release & Abort
        let fail_exe = dir.path().join("set_aumi_fail.exe");
        let fail_nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"
!include "Win\COM.nsh"
!include "Win\Propkey.nsh"

OutFile "{}"
InstallDir "{}"

{SET_LNK_AUMI_MACRO}

Section
  !insertmacro SetLnkAppUserModelId "$INSTDIR\does-not-exist.lnk" "{expected_aumid}"
  FileOpen $9 "$INSTDIR\after_fail.txt" w
  FileWrite $9 "SHOULD_NOT_REACH"
  FileClose $9
SectionEnd
"#,
            fail_exe.display(),
            inst_dir.display()
        );
        let fail_status = compile_and_run_nsis(dir.path(), "set_aumi_fail", &fail_nsi, &[]);
        assert!(
            !fail_status.success(),
            "SetLnkAppUserModelId on missing .lnk must Abort with non-zero exit code"
        );
        assert!(
            !dir.path().join("after_fail.txt").exists(),
            "installer must not continue past failed SetLnkAppUserModelId"
        );
    }

    #[test]
    fn test_nsis_runtime_execwait_rejects_failing_hresult() {
        let dir = tempdir().unwrap();

        // Failing negative HRESULT: 0x80070005 (E_ACCESSDENIED) == -2147024891
        let fail_exe = dir.path().join("wv2_hresult_fail.exe");
        let fail_nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

{WEBVIEW2_EXECWAIT_CHECK_MACRO}

Section
  !insertmacro RunCheckedExecWait 'cmd /c exit -2147024891' "WebView2 Runtime installer failed"
  FileOpen $9 "$INSTDIR\passed_fail.txt" w
  FileWrite $9 "BAD"
  FileClose $9
SectionEnd
"#,
            fail_exe.display(),
            dir.path().display()
        );
        let status = compile_and_run_nsis(dir.path(), "wv2_hresult_fail", &fail_nsi, &[]);
        assert!(
            !status.success(),
            "negative HRESULT (-2147024891 / 0x80070005) must Abort instead of passing"
        );
        assert!(!dir.path().join("passed_fail.txt").exists());

        // Passing exit code 0
        let ok_exe = dir.path().join("wv2_hresult_ok.exe");
        let ok_nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

{WEBVIEW2_EXECWAIT_CHECK_MACRO}

Section
  !insertmacro RunCheckedExecWait 'cmd /c exit 0' "WebView2 Runtime installer failed"
  FileOpen $9 "$INSTDIR\passed_ok.txt" w
  FileWrite $9 "OK"
  FileClose $9
SectionEnd
"#,
            ok_exe.display(),
            dir.path().display()
        );
        let ok_status = compile_and_run_nsis(dir.path(), "wv2_hresult_ok", &ok_nsi, &[]);
        assert!(ok_status.success(), "exit code 0 must succeed");
        assert_eq!(
            fs::read_to_string(dir.path().join("passed_ok.txt")).unwrap(),
            "OK"
        );
    }

    #[test]
    fn test_nsis_runtime_nsexec_missing_executable_and_stack_balance() {
        let dir = tempdir().unwrap();

        // 1. Missing executable returns "error" from nsExec::ExecToStack -> must Abort
        let missing_exe = dir.path().join("nsexec_missing.exe");
        let missing_nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

{NSEXEC_CHECK_MACRO}

Section
  !insertmacro RunCheckedNsExec '"$INSTDIR\missing-binary-99999.exe" --install-handoff "1.0.0"' "Installer upgrade handoff failed"
  FileOpen $9 "$INSTDIR\reached_missing.txt" w
  FileWrite $9 "BAD"
  FileClose $9
SectionEnd
"#,
            missing_exe.display(),
            dir.path().display()
        );
        let status = compile_and_run_nsis(dir.path(), "nsexec_missing", &missing_nsi, &[]);
        assert!(
            !status.success(),
            "nsExec::ExecToStack returning 'error' for missing executable must Abort"
        );
        assert!(!dir.path().join("reached_missing.txt").exists());

        // 2. Succeeding nsExec::ExecToStack must pop BOTH exit code and output (leaving stack canary intact)
        let stack_exe = dir.path().join("nsexec_stack.exe");
        let stack_nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

{NSEXEC_CHECK_MACRO}

Section
  Push "STACK_CANARY_OK"
  !insertmacro RunCheckedNsExec 'cmd /c echo hello-from-nsexec' "Command failed"
  Pop $9
  FileOpen $8 "$INSTDIR\canary.txt" w
  FileWrite $8 "$9"
  FileClose $8
SectionEnd
"#,
            stack_exe.display(),
            dir.path().display()
        );
        let ok_status = compile_and_run_nsis(dir.path(), "nsexec_stack", &stack_nsi, &[]);
        assert!(
            ok_status.success(),
            "succeeding RunCheckedNsExec must exit 0"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("canary.txt")).unwrap(),
            "STACK_CANARY_OK",
            "RunCheckedNsExec must pop both exit code and stdout output from the stack"
        );
    }

    #[test]
    fn test_nsis_runtime_check_webview2_hkcu_only_missing_and_zero_pv() {
        use std::time::{SystemTime, UNIX_EPOCH};
        use windows_registry::CURRENT_USER;

        let dir = tempdir().unwrap();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let test_guid = format!("{{WAVICAL-WV2-TEST-{}-{nanos}}}", std::process::id());
        let reg_subkey = format!(r"Software\Microsoft\EdgeUpdate\Clients\{test_guid}");

        struct RegGuard(String);
        impl Drop for RegGuard {
            fn drop(&mut self) {
                let _ = CURRENT_USER.remove_tree(&self.0);
            }
        }
        let _guard = RegGuard(reg_subkey.clone());
        let _ = CURRENT_USER.remove_tree(&reg_subkey);

        let check_exe = dir.path().join("check_wv2.exe");
        let check_nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

{CHECK_WEBVIEW2_FUNCTION}

Section
  Call CheckWebView2
  Pop $R0
  FileOpen $9 "$INSTDIR\wv2_result.txt" w
  FileWrite $9 "$R0"
  FileClose $9
SectionEnd
"#,
            check_exe.display(),
            dir.path().display()
        );

        let define_arg = format!("/DWV2_CLIENT_GUID={test_guid}");
        let result_file = dir.path().join("wv2_result.txt");

        // 1. No key at all in HKLM or HKCU -> must return "0"
        let status1 = compile_and_run_nsis(dir.path(), "check_wv2", &check_nsi, &[&define_arg]);
        assert!(status1.success());
        assert_eq!(
            fs::read_to_string(&result_file).unwrap(),
            "0",
            "CheckWebView2 with no key in HKLM or HKCU must return 0"
        );

        // 2. Key ONLY in HKCU with valid version -> must fall through missing HKLM keys and return "1"
        let key = CURRENT_USER
            .create(&reg_subkey)
            .expect("create temporary HKCU test key");
        key.set_string("pv", "120.0.2210.91").expect("set valid pv");
        let status2 = Command::new(&check_exe).arg("/S").status().unwrap();
        assert!(status2.success());
        assert_eq!(
            fs::read_to_string(&result_file).unwrap(),
            "1",
            "CheckWebView2 with WebView2 key only in HKCU must return 1"
        );

        // 3. Key in HKCU with pv == "0.0.0.0" -> must be treated as NOT installed ("0")
        key.set_string("pv", "0.0.0.0").expect("set 0.0.0.0 pv");
        let status3 = Command::new(&check_exe).arg("/S").status().unwrap();
        assert!(status3.success());
        assert_eq!(
            fs::read_to_string(&result_file).unwrap(),
            "0",
            "CheckWebView2 with pv == '0.0.0.0' must return 0"
        );
    }

    #[test]
    fn test_nsis_runtime_uninstaller_refuses_reserved_app_id() {
        let dir = tempdir().unwrap();
        let exe = dir.path().join("guard_reserved.exe");
        let nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

{UNINSTALL_RESERVED_APP_ID_GUARD_MACRO}

Section
  !insertmacro GuardUninstallAppId "MODELS"
  FileOpen $9 "$INSTDIR\would_delete.txt" w
  FileWrite $9 "BAD"
  FileClose $9
SectionEnd
"#,
            exe.display(),
            dir.path().display()
        );
        let status = compile_and_run_nsis(dir.path(), "guard_reserved", &nsi, &[]);
        assert!(
            !status.success(),
            "uninstaller guard must Abort when appId collides with reserved folder (case-insensitive)"
        );
        assert!(!dir.path().join("would_delete.txt").exists());
    }

    #[test]
    fn test_full_generated_nsis_installer_compiles_without_winshell() {
        let dir = tempdir().unwrap();
        let (prod_shell, prod_launcher) = create_dummy_project(dir.path());
        let outputs = run_package_with_bins(
            &PackageArgs {
                dir: dir.path().to_path_buf(),
                unsigned: true,
                bundle_runtime: false,
                portable_only: false,
                offline_webview2: false,
                previous_launcher_version: Some(1),
            },
            Some(&prod_shell),
            Some(&prod_launcher),
        )
        .expect("wavical package --unsigned with NSIS compilation should succeed without WinShell");

        let setup_exe = outputs
            .setup_exe
            .expect("setup-UNSIGNED.exe must be produced");
        assert!(setup_exe.is_file());
        assert!(
            setup_exe
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-setup-UNSIGNED.exe")
        );
    }

    fn is_pid_alive(pid: u32) -> bool {
        let out = Command::new("powershell")
            .env_remove("PSModulePath")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &format!(
                    "if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ exit 0 }} else {{ exit 1 }}"
                ),
            ])
            .status();
        out.is_ok_and(|s| s.success())
    }

    fn find_process_pids_and_paths(proc_name_no_exe: &str) -> Vec<(u32, String)> {
        let out = Command::new("powershell")
            .env_remove("PSModulePath")
            .env("WAVICAL_TEST_PROC", proc_name_no_exe)
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "Get-Process -Name $env:WAVICAL_TEST_PROC -ErrorAction SilentlyContinue | ForEach-Object { $p = ''; try { $p = $_.Path } catch {}; Write-Output ($_.Id.ToString() + '|' + $p) }",
            ])
            .output()
            .expect("query processes via powershell");
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let (id_str, path) = line.trim().split_once('|')?;
                let pid = id_str.parse::<u32>().ok()?;
                Some((pid, path.to_string()))
            })
            .collect()
    }

    fn kill_process_by_name(proc_name_no_exe: &str) {
        let _ = Command::new("powershell")
            .env_remove("PSModulePath")
            .env("WAVICAL_TEST_PROC", proc_name_no_exe)
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "Get-Process -Name $env:WAVICAL_TEST_PROC -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
            ])
            .status();
    }

    fn resolve_or_build_real_bins() -> (PathBuf, PathBuf) {
        use wavical_cli::pe_imports::ensure_no_dynamic_crt_imports;

        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");

        let find_valid_existing = |name: &str, check_prod_shell: bool| -> Option<PathBuf> {
            for rel in [
                PathBuf::from("target").join("release").join(name),
                PathBuf::from("target").join("debug").join(name),
            ] {
                let p = workspace_root.join(rel);
                if p.is_file()
                    && ensure_no_dynamic_crt_imports(&p).is_ok()
                    && (!check_prod_shell || ensure_production_shell_binary(&p).is_ok())
                {
                    return Some(p);
                }
            }
            None
        };

        let shell = match find_valid_existing("wavical-shell.exe", true) {
            Some(p) => p,
            None => {
                let out = Command::new("cargo")
                    .args([
                        "build",
                        "-j",
                        "2",
                        "-p",
                        "wavical-shell",
                        "--bin",
                        "wavical-shell",
                    ])
                    .current_dir(&workspace_root)
                    .output()
                    .expect("build production wavical-shell");
                assert!(
                    out.status.success(),
                    "failed to build wavical-shell: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                workspace_root
                    .join("target")
                    .join("debug")
                    .join("wavical-shell.exe")
            }
        };

        let launcher = match find_valid_existing("wavical-launcher.exe", false) {
            Some(p) => p,
            None => {
                let out = Command::new("cargo")
                    .args([
                        "build",
                        "-j",
                        "2",
                        "-p",
                        "wavical-launcher",
                        "--bin",
                        "wavical-launcher",
                    ])
                    .current_dir(&workspace_root)
                    .output()
                    .expect("build wavical-launcher");
                assert!(
                    out.status.success(),
                    "failed to build wavical-launcher: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                workspace_root
                    .join("target")
                    .join("debug")
                    .join("wavical-launcher.exe")
            }
        };

        (shell, launcher)
    }

    #[test]
    fn test_nsis_runtime_close_running_app_long_appid_over_30_chars() {
        let dir = tempdir().unwrap();
        // appId > 30 chars -> shell exe name is 51 chars (> 25-char tasklist table truncation!)
        let long_app_id = "wavical-long-appid-over-thirty-chars-test";
        assert!(long_app_id.len() > 30);
        let shell_exe = format!("{long_app_id}-shell.exe");
        let launcher_exe = "Long AppId Demo.exe";

        let copied_exe = dir.path().join(&shell_exe);
        fs::copy(r"C:\Windows\System32\ping.exe", &copied_exe).expect("copy ping.exe");

        let mut child = Command::new(&copied_exe)
            .args(["127.0.0.1", "-n", "30"])
            .spawn()
            .expect("spawn long-named test process");
        let child_pid = child.id();

        struct ChildGuard {
            pid: u32,
            proc_name: String,
        }
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if is_pid_alive(self.pid) {
                    kill_process_by_name(&self.proc_name);
                }
            }
        }
        let _guard = ChildGuard {
            pid: child_pid,
            proc_name: format!("{long_app_id}-shell"),
        };

        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(
            is_pid_alive(child_pid),
            "long-named test process must be running before NSIS CloseRunningApp runs"
        );

        let out_exe = dir.path().join("close_long_appid.exe");
        let nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

{CLOSE_RUNNING_APP_MACRO}

Section
  !insertmacro CloseRunningApp "Installation" "Long AppId Demo" "{shell_exe}" "{launcher_exe}"
  FileOpen $9 "$INSTDIR\closed_ok.txt" w
  FileWrite $9 "OK"
  FileClose $9
SectionEnd
"#,
            out_exe.display(),
            dir.path().display()
        );

        let status = compile_and_run_nsis(dir.path(), "close_long_appid", &nsi, &[]);
        let _ = child.wait();
        assert!(
            status.success(),
            "CloseRunningApp must detect and force-close >30-char appId process in silent mode"
        );
        assert!(
            !is_pid_alive(child_pid),
            "long-named process (PID {child_pid}) must have exited"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("closed_ok.txt")).unwrap(),
            "OK"
        );
    }

    #[test]
    fn test_nsis_runtime_uninstall_aborts_if_launcher_or_updater_remains() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = tempdir().unwrap();
        let inst_dir = dir.path().join("inst");
        let updater_dir = inst_dir.join("updater");
        fs::create_dir_all(&updater_dir).unwrap();
        let launcher_path = inst_dir.join("Lock Demo.exe");
        let locked_updater_file = updater_dir.join("locked.dat");
        fs::write(&launcher_path, b"launcher").unwrap();
        fs::write(&locked_updater_file, b"locked").unwrap();

        // Hold an exclusive handle (share_mode=0) on updater\locked.dat so RMDir /r cannot remove it
        let _lock = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_updater_file)
            .expect("open exclusive lock on updater\\locked.dat");

        let out_exe = dir.path().join("uninst_locked_check.exe");
        let nsi = format!(
            r#"Unicode true
SilentInstall silent
RequestExecutionLevel user
!include "LogicLib.nsh"

OutFile "{}"
InstallDir "{}"

Section
  StrCpy $R0 0
  ${{Do}}
    Delete "$INSTDIR\Lock Demo.exe"
    RMDir /r "$INSTDIR\updater"
    ${{IfNot}} ${{FileExists}} "$INSTDIR\Lock Demo.exe"
    ${{AndIfNot}} ${{FileExists}} "$INSTDIR\updater\*.*"
    ${{AndIfNot}} ${{FileExists}} "$INSTDIR\updater"
      ${{ExitDo}}
    ${{EndIf}}
    IntOp $R0 $R0 + 1
    ${{If}} $R0 >= 2
      ${{ExitDo}}
    ${{EndIf}}
    Sleep 200
  ${{Loop}}

  ${{If}} ${{FileExists}} "$INSTDIR\Lock Demo.exe"
    Abort "Uninstall failed: could not remove $INSTDIR\Lock Demo.exe."
  ${{EndIf}}
  ${{If}} ${{FileExists}} "$INSTDIR\updater\*.*"
  ${{OrIf}} ${{FileExists}} "$INSTDIR\updater"
    Abort "Uninstall failed: could not remove $INSTDIR\updater."
  ${{EndIf}}

  FileOpen $9 "$INSTDIR\should_not_exist.txt" w
  FileWrite $9 "BAD"
  FileClose $9
SectionEnd
"#,
            out_exe.display(),
            inst_dir.display()
        );

        let status = compile_and_run_nsis(dir.path(), "uninst_locked_check", &nsi, &[]);
        assert!(
            !status.success(),
            "uninstall must Abort with non-zero exit code when $INSTDIR\\updater cannot be removed"
        );
        assert!(
            !inst_dir.join("should_not_exist.txt").exists(),
            "uninstall must not continue past failed removal check"
        );
    }

    #[test]
    fn test_nsis_real_install_upgrade_and_uninstall_while_running() {
        use std::time::{Duration, Instant};
        use windows_registry::CURRENT_USER;

        let (prod_shell, prod_launcher) = resolve_or_build_real_bins();
        ensure_production_shell_binary(&prod_shell)
            .expect("resolved wavical-shell.exe must be a production binary");

        let dir = tempdir().unwrap();
        // AppId > 30 characters to exercise exact CSV process matching end-to-end as well!
        let app_id = format!("wavical-r8-e2e-long-appid-test-{}", std::process::id());
        assert!(app_id.len() > 30);
        let app_name = format!("Wavical R8 E2E {}", std::process::id());
        let shell_proc_name = format!("{app_id}-shell");

        let local_app_data = PathBuf::from(
            std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA must be set on Windows"),
        );
        let roaming_app_data =
            PathBuf::from(std::env::var_os("APPDATA").expect("APPDATA must be set on Windows"));
        let inst_dir = local_app_data.join("Programs").join(&app_id);
        let user_data_dir = local_app_data.join("Wavical").join("apps").join(&app_id);
        let start_menu_lnk = roaming_app_data
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join(format!("{app_name}.lnk"));
        let reg_uninstall_key =
            format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}");

        struct InstallCleanupGuard {
            shell_proc_name: String,
            inst_dir: PathBuf,
            user_data_dir: PathBuf,
            start_menu_lnk: PathBuf,
            reg_uninstall_key: String,
        }
        impl Drop for InstallCleanupGuard {
            fn drop(&mut self) {
                kill_process_by_name(&self.shell_proc_name);
                std::thread::sleep(Duration::from_millis(300));
                let _ = fs::remove_dir_all(&self.inst_dir);
                let _ = fs::remove_dir_all(&self.user_data_dir);
                let _ = fs::remove_file(&self.start_menu_lnk);
                let _ = CURRENT_USER.remove_tree(&self.reg_uninstall_key);
            }
        }
        let _cleanup = InstallCleanupGuard {
            shell_proc_name: shell_proc_name.clone(),
            inst_dir: inst_dir.clone(),
            user_data_dir: user_data_dir.clone(),
            start_menu_lnk: start_menu_lnk.clone(),
            reg_uninstall_key: reg_uninstall_key.clone(),
        };

        let build_installer_for_version = |ver: &str| -> PathBuf {
            let proj = dir.path().join(format!("proj-{ver}"));
            let dist = proj.join("dist");
            fs::create_dir_all(&dist).unwrap();
            fs::write(
                proj.join("wavical.config.js"),
                format!(
                    r#"export default {{
  appId: '{app_id}',
  app: {{
    name: '{app_name}',
    version: '{ver}',
    publisher: 'Wavical Test',
    description: 'R8 Real Windows Installer Test'
  }},
  window: {{ width: 480, height: 320, title: 'R8 E2E {ver}' }},
  capabilities: {{}}
}};
"#
                ),
            )
            .unwrap();

            let html =
                format!("<!doctype html><html><body><h1>Wavical R8 E2E {ver}</h1></body></html>");
            fs::write(dist.join("index.html"), html.as_bytes()).unwrap();
            let mut assets = BTreeMap::new();
            assets.insert("index.html".to_string(), sha256_hex(html.as_bytes()));
            let manifest = WavicalManifest {
                app_id: app_id.clone(),
                version: ver.to_string(),
                mode: Some("ultra-safe".to_string()),
                allowlist_sha256: None,
                inline_script_hashes: BTreeMap::new(),
                capabilities: BTreeMap::new(),
                assets,
                backend: None,
                runtime: None,
                remote_url: None,
                external_links: None,
                runtime_settings: None,
            };
            fs::write(
                dist.join("wavical-manifest.json"),
                serde_json::to_vec_pretty(&manifest).unwrap(),
            )
            .unwrap();

            let outputs = run_package_with_bins(
                &PackageArgs {
                    dir: proj,
                    unsigned: true,
                    bundle_runtime: false,
                    portable_only: false,
                    offline_webview2: false,
                    previous_launcher_version: Some(1),
                },
                Some(&prod_shell),
                Some(&prod_launcher),
            )
            .expect("wavical package --unsigned must build NSIS installer");
            outputs.setup_exe.expect("setup_exe must be produced")
        };

        let setup_100 = build_installer_for_version("1.0.0");
        let setup_105 = build_installer_for_version("1.0.5");

        // 1. Silent install 1.0.0
        let inst1 = Command::new(&setup_100)
            .arg("/S")
            .status()
            .expect("run 1.0.0 silent install");
        assert!(inst1.success(), "1.0.0 silent install must exit 0");

        let launcher_exe = inst_dir.join(format!("{app_name}.exe"));
        let health_path = inst_dir.join("updater").join("health.json");
        let current_path = inst_dir.join("updater").join("current");
        let previous_path = inst_dir.join("updater").join("previous");
        assert!(launcher_exe.is_file(), "installed launcher must exist");
        assert_eq!(fs::read_to_string(&current_path).unwrap().trim(), "1.0.0");

        let wait_for_health_ready = |expected_ver: &str| {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut last = String::from("<missing>");
            while Instant::now() < deadline {
                if let Ok(raw) = fs::read_to_string(&health_path) {
                    last = raw.trim().to_string();
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                        && val.get("activeVersion").and_then(|v| v.as_str()) == Some(expected_ver)
                        && val.get("ready").and_then(|v| v.as_bool()) == Some(true)
                    {
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            panic!(
                "timed out waiting for health.json activeVersion={expected_ver} ready=true (last={last})"
            );
        };

        // 2. Open the real 1.0.0 app and wait for health.json ready=true
        let launch_100 = Command::new(&launcher_exe)
            .current_dir(&inst_dir)
            .status()
            .expect("launch installed 1.0.0 app");
        assert!(
            launch_100.success(),
            "installed 1.0.0 launcher must exit 0 after spawning shell"
        );

        let deadline = Instant::now() + Duration::from_secs(25);
        let old_pid = loop {
            let procs = find_process_pids_and_paths(&shell_proc_name);
            if let Some((pid, _)) = procs.first() {
                break *pid;
            }
            assert!(
                Instant::now() < deadline,
                "1.0.0 shell process '{shell_proc_name}' never started"
            );
            std::thread::sleep(Duration::from_millis(200));
        };
        wait_for_health_ready("1.0.0");
        assert!(
            is_pid_alive(old_pid),
            "1.0.0 shell (PID {old_pid}) must still be running before silent upgrade"
        );

        // 3. Silent upgrade 1.0.0 -> 1.0.5 WHILE 1.0.0 is running
        let inst2 = Command::new(&setup_105)
            .arg("/S")
            .status()
            .expect("run 1.0.5 silent upgrade");
        assert!(
            inst2.success(),
            "1.0.5 silent upgrade while 1.0.0 is running must exit 0"
        );
        assert!(
            !is_pid_alive(old_pid),
            "old 1.0.0 PID {old_pid} must be gone after silent upgrade"
        );
        assert_eq!(fs::read_to_string(&current_path).unwrap().trim(), "1.0.5");
        assert_eq!(fs::read_to_string(&previous_path).unwrap().trim(), "1.0.0");

        // 4. Open upgraded 1.0.5, verify process path & health.json ready=true
        let launch_105 = Command::new(&launcher_exe)
            .current_dir(&inst_dir)
            .status()
            .expect("launch upgraded 1.0.5 app");
        assert!(
            launch_105.success(),
            "upgraded 1.0.5 launcher must exit 0 after spawning shell"
        );

        let deadline = Instant::now() + Duration::from_secs(25);
        let (new_pid, new_path) = loop {
            let procs = find_process_pids_and_paths(&shell_proc_name);
            if let Some((pid, path)) = procs.first() {
                break (*pid, path.clone());
            }
            assert!(
                Instant::now() < deadline,
                "1.0.5 shell process '{shell_proc_name}' never started"
            );
            std::thread::sleep(Duration::from_millis(200));
        };
        assert_ne!(new_pid, old_pid, "upgraded 1.0.5 must have a new PID");
        assert!(
            new_path
                .to_ascii_lowercase()
                .contains(r"\updater\versions\1.0.5\"),
            "upgraded shell must run from updater\\versions\\1.0.5\\, got '{new_path}'"
        );
        wait_for_health_ready("1.0.5");

        // 5. Silent uninstall WHILE 1.0.5 is open -> process gone, folder gone
        let uninst = inst_dir.join("uninstall.exe");
        assert!(uninst.is_file(), "uninstall.exe must exist");
        let un_status = Command::new(&uninst)
            .args(["/S", "/REMOVE_DATA=1"])
            .status()
            .expect("run silent uninstall");
        assert!(un_status.success(), "uninstall.exe /S must exit 0");

        // NSIS copies uninstall.exe to %TEMP%\Au_*.exe and executes asynchronously; wait up to 25s
        let un_deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < un_deadline {
            let procs = find_process_pids_and_paths(&shell_proc_name);
            if procs.is_empty() && !inst_dir.exists() && !start_menu_lnk.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        assert!(
            find_process_pids_and_paths(&shell_proc_name).is_empty(),
            "shell process '{shell_proc_name}' must be gone after silent uninstall"
        );
        assert!(
            !inst_dir.exists(),
            "install folder '{}' must be gone after silent uninstall",
            inst_dir.display()
        );
        assert!(
            !start_menu_lnk.exists(),
            "Start Menu shortcut '{}' must be gone after silent uninstall",
            start_menu_lnk.display()
        );
        assert!(
            CURRENT_USER.open(&reg_uninstall_key).is_err(),
            "HKCU Uninstall key '{reg_uninstall_key}' must be gone after silent uninstall"
        );
    }
}

/// Build a minimal valid PE32+ executable importing the given DLL names.
fn make_minimal_pe64_with_imports(dlls: &[&str]) -> Vec<u8> {
    let pe_off: usize = 0x80;
    let opt_size: usize = 240;
    let sec_table_off = pe_off + 24 + opt_size;
    let raw_data_off: usize = 0x400;
    let sec_va: u32 = 0x1000;

    let mut rdata = Vec::new();
    let std_rva = if dlls.is_empty() { 0u32 } else { sec_va };
    if !dlls.is_empty() {
        rdata.resize((dlls.len() + 1) * 20, 0);
        for (i, dll) in dlls.iter().enumerate() {
            let name_rva = sec_va + rdata.len() as u32;
            rdata.extend_from_slice(dll.as_bytes());
            rdata.push(0);
            let d = i * 20;
            rdata[d + 12..d + 16].copy_from_slice(&name_rva.to_le_bytes());
            rdata[d + 16..d + 20].copy_from_slice(&1u32.to_le_bytes());
        }
    }

    let mut buf = vec![0u8; raw_data_off + rdata.len()];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    buf[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes());
    buf[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());

    let opt_off = pe_off + 24;
    buf[opt_off..opt_off + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    buf[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes());
    let dd_off = opt_off + 112;
    if std_rva != 0 {
        buf[dd_off + 8..dd_off + 12].copy_from_slice(&std_rva.to_le_bytes());
        buf[dd_off + 12..dd_off + 16]
            .copy_from_slice(&(((dlls.len() + 1) * 20) as u32).to_le_bytes());
    }

    buf[sec_table_off..sec_table_off + 6].copy_from_slice(b".rdata");
    buf[sec_table_off + 8..sec_table_off + 12].copy_from_slice(&(rdata.len() as u32).to_le_bytes());
    buf[sec_table_off + 12..sec_table_off + 16].copy_from_slice(&sec_va.to_le_bytes());
    buf[sec_table_off + 16..sec_table_off + 20]
        .copy_from_slice(&(rdata.len() as u32).to_le_bytes());
    buf[sec_table_off + 20..sec_table_off + 24]
        .copy_from_slice(&(raw_data_off as u32).to_le_bytes());
    buf[raw_data_off..raw_data_off + rdata.len()].copy_from_slice(&rdata);
    buf
}

#[test]
fn test_package_rejects_dynamic_crt_shell_launcher_and_extra_exe() {
    for bad_dll in [
        "VCRUNTIME140.dll",
        "VCRUNTIME140_1.dll",
        "MSVCP140.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll",
    ] {
        let dir = tempdir().unwrap();
        let (clean_shell, clean_launcher) = create_dummy_project(dir.path());
        let bad_exe = dir.path().join("test-bins").join("bad-crt.exe");
        fs::write(
            &bad_exe,
            make_minimal_pe64_with_imports(&["KERNEL32.dll", bad_dll]),
        )
        .unwrap();

        // 1. Dynamic CRT shell -> rejected
        let err_shell = run_package_with_bins(
            &PackageArgs {
                dir: dir.path().to_path_buf(),
                unsigned: true,
                bundle_runtime: false,
                portable_only: true,
                offline_webview2: false,
                previous_launcher_version: None,
            },
            Some(&bad_exe),
            Some(&clean_launcher),
        )
        .unwrap_err();
        assert!(
            err_shell.to_string().contains(bad_dll),
            "expected dynamic-CRT refusal for shell importing {bad_dll}, got: {err_shell}"
        );

        // 2. Dynamic CRT launcher -> rejected
        let err_launcher = run_package_with_bins(
            &PackageArgs {
                dir: dir.path().to_path_buf(),
                unsigned: true,
                bundle_runtime: false,
                portable_only: true,
                offline_webview2: false,
                previous_launcher_version: None,
            },
            Some(&clean_shell),
            Some(&bad_exe),
        )
        .unwrap_err();
        assert!(
            err_launcher.to_string().contains(bad_dll),
            "expected dynamic-CRT refusal for launcher importing {bad_dll}, got: {err_launcher}"
        );

        // 3. Extra shipped .exe inside dist/ with dynamic CRT -> rejected
        let extra_exe = dir.path().join("dist").join("helper.exe");
        fs::copy(&bad_exe, &extra_exe).unwrap();
        let err_extra = run_package_with_bins(
            &PackageArgs {
                dir: dir.path().to_path_buf(),
                unsigned: true,
                bundle_runtime: false,
                portable_only: true,
                offline_webview2: false,
                previous_launcher_version: None,
            },
            Some(&clean_shell),
            Some(&clean_launcher),
        )
        .unwrap_err();
        assert!(
            err_extra.to_string().contains(bad_dll),
            "expected dynamic-CRT refusal for extra dist/*.exe importing {bad_dll}, got: {err_extra}"
        );
    }
}

fn resolve_published_wavical_1_2_2_tarball(work_dir: &Path) -> Option<PathBuf> {
    const A10_1_2_2_TGZ_SHA256: &str =
        "2b2ed6d0b8ba32343453cb3bb68cd72bce0f09169b15bfce1bccd82b7c7280c3";
    const CACACHE_SHA512_HEX: &str = "de4bc7875761001624d81c41aec80e94c4496209a3b3b9b31bf89d913fc5ddff21c6e958ef47326f19766f21a172c713b9a095f08288408448ea1a0dd2079134";

    if let Ok(explicit) = std::env::var("WAVICAL_1_2_2_TARBALL") {
        let p = PathBuf::from(explicit);
        if p.is_file() && sha256_hex(&fs::read(&p).ok()?) == A10_1_2_2_TGZ_SHA256 {
            return Some(p);
        }
    }

    // Check local npm _cacache content store (works offline inside sandbox)
    let mut cache_roots = Vec::new();
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        cache_roots.push(PathBuf::from(local_app_data).join("npm-cache"));
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        cache_roots.push(PathBuf::from(home).join(".npm"));
    }
    for cache_root in cache_roots {
        let candidate = cache_root
            .join("_cacache")
            .join("content-v2")
            .join("sha512")
            .join(&CACACHE_SHA512_HEX[0..2])
            .join(&CACACHE_SHA512_HEX[2..4])
            .join(&CACACHE_SHA512_HEX[4..]);
        if candidate.is_file()
            && let Ok(bytes) = fs::read(&candidate)
            && sha256_hex(&bytes) == A10_1_2_2_TGZ_SHA256
        {
            return Some(candidate);
        }
    }

    // Fall back to `npm pack wavical@1.2.2` when online
    let npm_out = if cfg!(windows) {
        std::process::Command::new("cmd.exe")
            .args(["/d", "/s", "/c", "npm", "pack", "wavical@1.2.2", "--silent"])
            .current_dir(work_dir)
            .output()
            .ok()?
    } else {
        std::process::Command::new("npm")
            .args(["pack", "wavical@1.2.2", "--silent"])
            .current_dir(work_dir)
            .output()
            .ok()?
    };
    if !npm_out.status.success() {
        return None;
    }
    let tgz_name = String::from_utf8_lossy(&npm_out.stdout)
        .lines()
        .last()?
        .trim()
        .to_string();
    let tgz_path = work_dir.join(tgz_name);
    if tgz_path.is_file()
        && let Ok(bytes) = fs::read(&tgz_path)
        && sha256_hex(&bytes) == A10_1_2_2_TGZ_SHA256
    {
        return Some(tgz_path);
    }
    None
}

#[test]
fn test_package_rejects_published_wavical_1_2_2_binaries() {
    use wavical_cli::pe_imports::ensure_no_dynamic_crt_imports;

    let work = tempdir().unwrap();
    let Some(tgz_path) = resolve_published_wavical_1_2_2_tarball(work.path()) else {
        eprintln!(
            "NOTE: published wavical@1.2.2 tarball unavailable offline and not in npm cache; skipping live 1.2.2 check"
        );
        return;
    };

    let extract_dir = work.path().join("extracted");
    fs::create_dir_all(&extract_dir).unwrap();
    let tar_status = std::process::Command::new("tar")
        .args([
            "-xzf",
            &tgz_path.to_string_lossy(),
            "-C",
            &extract_dir.to_string_lossy(),
        ])
        .status()
        .expect("extract wavical@1.2.2 tarball");
    assert!(
        tar_status.success(),
        "tar extraction of wavical@1.2.2 failed"
    );

    let bin_dir = extract_dir.join("package").join("bin");
    let expected_a10_hashes = [
        (
            "wavical.exe",
            "24939acc790e7637db503cf09e7161844e57c7282b8debd471fa1e82749295e3",
        ),
        (
            "wavical-shell.exe",
            "678fac52072ad528d8beafa6971b4c159bd9b849cfac2b01409997c9c7980b98",
        ),
        (
            "wavical-shell-dev.exe",
            "75535c6e6035c0ac0f583cc8e8110e1b8e764aaccf3cb663e2fa522974aefbf6",
        ),
    ];

    for (name, expected_sha) in expected_a10_hashes {
        let exe_path = bin_dir.join(name);
        assert!(exe_path.is_file(), "missing published 1.2.2 binary {name}");
        assert_eq!(
            sha256_hex(&fs::read(&exe_path).unwrap()),
            expected_sha,
            "{name} SHA-256 must match audited A10_release_1.2.2"
        );
        let err = ensure_no_dynamic_crt_imports(&exe_path).expect_err(&format!(
            "published wavical@1.2.2 {name} MUST fail static CRT check"
        ));
        let msg = err.to_string();
        assert!(
            msg.contains("VCRUNTIME140") || msg.contains("api-ms-win-crt-"),
            "expected VCRUNTIME140 / api-ms-win-crt- error for published 1.2.2 {name}, got: {msg}"
        );
    }

    // End-to-end `wavical package` must refuse published wavical@1.2.2 production shell
    let proj_dir = tempdir().unwrap();
    let (_clean_shell, clean_launcher) = create_dummy_project(proj_dir.path());
    let old_prod_shell = bin_dir.join("wavical-shell.exe");
    let pkg_err = run_package_with_bins(
        &PackageArgs {
            dir: proj_dir.path().to_path_buf(),
            unsigned: true,
            bundle_runtime: false,
            portable_only: true,
            offline_webview2: false,
            previous_launcher_version: None,
        },
        Some(&old_prod_shell),
        Some(&clean_launcher),
    )
    .expect_err("wavical package MUST refuse published wavical@1.2.2 wavical-shell.exe");
    assert!(
        pkg_err.to_string().contains("VCRUNTIME140"),
        "expected VCRUNTIME140 refusal from wavical package, got: {pkg_err}"
    );
}

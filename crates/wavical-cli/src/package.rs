#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use wavical_config::{is_safe_app_id_for_path, parse_wavical_manifest, validate_config};
use wavical_ipc::{CURRENT_LAUNCHER_VERSION, VersionPackageRecord, validate_safe_version_dir_name};
use wavical_protocol::validate_archive_entry_path;
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

use crate::{
    CliError, PackageArgs, codesign, find_wavical_shell, nsis, pe_imports, sha256, signer,
};

/// Plan §1.8: warn when staged package size exceeds 100 MB (excluding AI models).
pub const PACKAGE_SIZE_WARNING_BYTES: u64 = 100 * 1024 * 1024;

/// Outputs produced by `wavical package`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageOutputs {
    pub staging_dir: PathBuf,
    pub portable_zip: PathBuf,
    pub update_zip: PathBuf,
    pub update_manifest: PathBuf,
    pub installer_script: Option<PathBuf>,
    pub setup_exe: Option<PathBuf>,
    pub total_staged_bytes: u64,
    pub unsigned: bool,
}

/// Binary markers that MUST NEVER appear in any packaged shell binary (Hard Rule 4).
const FORBIDDEN_DEV_MARKERS: &[&[u8]] = &[
    b"WAVICAL_DEV_SHELL_CHANNEL_V1_MARKER",
    b"WAVICAL_TEST_HOOKS_V1_MARKER",
    b"WAVICAL_TEST_PROBE_V1_MARKER",
    b"WAVICAL_TEST_DUMP_WINDOW_CONFIG",
    b"WAVICAL_TEST_READINESS_SCENARIO",
    b"WAVICAL_TEST_READY_DELAY_MS",
    b"WAVICAL_TEST_UPDATER_SCENARIO",
    b"WAVICAL_TEST_UPDATER_RESULT",
    b"WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE",
    b"WAVICAL_TEST_UPDATER_INITIAL_DELAY_MS",
    b"WAVICAL_TEST_UPDATER_INTERVAL_MS",
    b"--remote-debugging-port",
    b"--test-proxy",
    b"--test-spki",
];

/// Ensure `bin_path` is a production binary and NEVER a dev shell, test-hooks build,
/// or anything from `target/dev-shell*` (Hard Rule 4).
pub fn ensure_production_shell_binary(bin_path: &Path) -> Result<String, CliError> {
    if !bin_path.is_file() {
        return Err(CliError::IoError(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "production shell binary not found at '{}'",
                bin_path.display()
            ),
        )));
    }

    for comp in bin_path.components() {
        if let Component::Normal(part) = comp {
            let lower = part.to_string_lossy().to_ascii_lowercase();
            if lower.contains("dev-shell")
                || lower.contains("test-hooks")
                || lower.contains("test-probe")
                || lower.contains("wavical-shell-dev")
            {
                return Err(CliError::SecurityError(format!(
                    "refusing to package non-production shell binary '{}'",
                    bin_path.display()
                )));
            }
        }
    }

    let bytes = fs::read(bin_path)?;
    for marker in FORBIDDEN_DEV_MARKERS {
        if bytes.windows(marker.len()).any(|w| w == *marker) {
            return Err(CliError::SecurityError(format!(
                "refusing to package '{}': contains forbidden dev/test marker",
                bin_path.display()
            )));
        }
    }

    let hash = sha256::sha256_digest(&bytes);
    if let Some(parent) = bin_path.parent() {
        let dev_sibling = parent.join(if cfg!(windows) {
            "wavical-shell-dev.exe"
        } else {
            "wavical-shell-dev"
        });
        if dev_sibling.is_file()
            && let Ok(dev_bytes) = fs::read(&dev_sibling)
            && sha256::sha256_digest(&dev_bytes) == hash
        {
            return Err(CliError::SecurityError(format!(
                "refusing to package '{}': SHA-256 matches wavical-shell-dev",
                bin_path.display()
            )));
        }
    }

    let _ = pe_imports::ensure_no_dynamic_crt_imports(bin_path)?;

    Ok(hash)
}

/// Locate the `wavical-launcher` executable: looks next to `wavical.exe` first (unless
/// `WAVICAL_LAUNCHER_BIN` is explicitly set), then falls back to `target/` directories.
pub fn find_wavical_launcher() -> Result<PathBuf, CliError> {
    let env_override = std::env::var("WAVICAL_LAUNCHER_BIN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from);
    let current_exe = std::env::current_exe().ok();
    find_wavical_launcher_with_exe(current_exe.as_deref(), env_override.as_deref())
}

/// Testable resolver for `wavical-launcher`: checks sibling next to `current_exe` first
/// (after an explicit `WAVICAL_LAUNCHER_BIN` override), before searching `target/`.
pub fn find_wavical_launcher_with_exe(
    current_exe: Option<&Path>,
    env_override: Option<&Path>,
) -> Result<PathBuf, CliError> {
    if let Some(p) = env_override {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(CliError::IoError(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "WAVICAL_LAUNCHER_BIN points to '{}', which does not exist",
                p.display()
            ),
        )));
    }

    let exe_name = if cfg!(windows) {
        "wavical-launcher.exe"
    } else {
        "wavical-launcher"
    };

    if let Some(cur) = current_exe
        && let Some(parent) = cur.parent()
    {
        let candidate = parent.join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
        if let Some(grandparent) = parent.parent() {
            let candidate2 = grandparent.join(exe_name);
            if candidate2.is_file() {
                return Ok(candidate2);
            }
        }
    }

    for rel_dir in &[
        "target/release",
        "target/debug",
        "../target/release",
        "../target/debug",
        "../../target/release",
        "../../target/debug",
    ] {
        let candidate = PathBuf::from(rel_dir).join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(CliError::IoError(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!(
            "'{exe_name}' not found next to wavical executable; reinstall wavical or build wavical-launcher"
        ),
    )))
}

fn copy_dir_safely(
    src_root: &Path,
    src_cur: &Path,
    dst_cur: &Path,
    reject_shell_bins: bool,
    enforce_build_exclusions: Option<&[String]>,
) -> Result<u64, CliError> {
    let canon_src_root = fs::canonicalize(src_root)?;
    fs::create_dir_all(dst_cur)?;
    let mut total_bytes = 0u64;

    let mut entries: Vec<_> = fs::read_dir(src_cur)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(CliError::SecurityError(format!(
                "refusing symlink inside package input: '{}'",
                path.display()
            )));
        }

        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if reject_shell_bins && name_str.to_ascii_lowercase().starts_with("wavical-shell") {
            return Err(CliError::SecurityError(format!(
                "refusing shell binary inside dist/: '{name_str}'"
            )));
        }

        if let Some(extra_ignore) = enforce_build_exclusions {
            let rel_path = path.strip_prefix(src_root).unwrap_or(&path);
            let rel_key = rel_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if crate::backend_build::is_excluded_build_entry(
                &name_str,
                &rel_key,
                meta.is_dir(),
                false,
                extra_ignore,
            ) {
                return Err(CliError::SecurityError(format!(
                    "refusing to package excluded file or directory inside dist/: '{rel_key}' (.env*, *.map, VCS/test/OS metadata, and .wavicalignore entries are forbidden in dist/; remove it or re-run wavical build*)"
                )));
            }
        }

        let target = dst_cur.join(&name);
        if meta.is_dir() {
            total_bytes = total_bytes.saturating_add(copy_dir_safely(
                src_root,
                &path,
                &target,
                reject_shell_bins,
                enforce_build_exclusions,
            )?);
        } else if meta.is_file() {
            let canon_file = fs::canonicalize(&path)?;
            if !canon_file.starts_with(&canon_src_root) {
                return Err(CliError::SecurityError(format!(
                    "file '{}' escapes source directory",
                    path.display()
                )));
            }
            let copied = fs::copy(&canon_file, &target)?;
            total_bytes = total_bytes.saturating_add(copied);
        }
    }

    Ok(total_bytes)
}

/// Detect the previously packaged launcher version from an existing `out/staging` tree, if any.
fn read_previous_staged_launcher_version(staging_dir: &Path) -> Option<u64> {
    let updater_dir = staging_dir.join("updater");
    let current = fs::read_to_string(updater_dir.join("current")).ok()?;
    let trimmed = current.trim();
    if trimmed.is_empty() || validate_safe_version_dir_name(trimmed).is_err() {
        return None;
    }
    let pkg_path = updater_dir
        .join("versions")
        .join(trimmed)
        .join("package.json");
    let raw = fs::read(pkg_path).ok()?;
    let rec: VersionPackageRecord = serde_json::from_slice(&raw).ok()?;
    rec.launcher_version
}

fn add_dir_to_zip<W: Write + std::io::Seek>(
    zip: &mut ZipWriter<W>,
    base_dir: &Path,
    cur_dir: &Path,
    options: SimpleFileOptions,
    seen_entries_lower: &mut HashSet<String>,
) -> Result<(), CliError> {
    let mut entries: Vec<_> = fs::read_dir(cur_dir)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(CliError::SecurityError(format!(
                "refusing symlink during zip packaging: '{}'",
                path.display()
            )));
        }

        let rel = path
            .strip_prefix(base_dir)
            .map_err(|e| CliError::IoError(std::io::Error::other(e.to_string())))?;
        let rel_slash = rel.to_string_lossy().replace('\\', "/");

        if meta.is_dir() {
            add_dir_to_zip(zip, base_dir, &path, options, seen_entries_lower)?;
        } else if meta.is_file() {
            validate_archive_entry_path(&rel_slash, false, false, seen_entries_lower).map_err(
                |e| CliError::SecurityError(format!("unsafe zip entry '{rel_slash}': {e}")),
            )?;

            zip.start_file(&rel_slash, options)
                .map_err(|e| CliError::IoError(std::io::Error::other(e.to_string())))?;
            let mut f = File::open(&path)?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                zip.write_all(&buf[..n])?;
            }
        }
    }

    Ok(())
}

/// Package a built Wavical app (`dist/` + production shell + launcher) into `out/`.
pub fn run_package(args: &PackageArgs) -> Result<PackageOutputs, CliError> {
    run_package_with_options(args, None, None, CURRENT_LAUNCHER_VERSION)
}

/// Package a built Wavical app using explicit shell/launcher binary overrides (for testing).
pub fn run_package_with_bins(
    args: &PackageArgs,
    shell_bin_override: Option<&Path>,
    launcher_bin_override: Option<&Path>,
) -> Result<PackageOutputs, CliError> {
    run_package_with_options(
        args,
        shell_bin_override,
        launcher_bin_override,
        CURRENT_LAUNCHER_VERSION,
    )
}

/// Package a built Wavical app with explicit binary overrides and launcher version (for testing
/// launcher-version bumps in update payloads).
pub fn run_package_with_options(
    args: &PackageArgs,
    shell_bin_override: Option<&Path>,
    launcher_bin_override: Option<&Path>,
    current_launcher_version: u64,
) -> Result<PackageOutputs, CliError> {
    let project_root = if args.dir == Path::new(".") {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else if args.dir.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(&args.dir))
            .unwrap_or_else(|_| args.dir.clone())
    } else {
        args.dir.clone()
    };

    let config = validate_config(&project_root).map_err(CliError::ConfigValidation)?;
    if !is_safe_app_id_for_path(&config.app_id) {
        return Err(CliError::SecurityError(format!(
            "appId '{}' is not safe for packaging paths",
            config.app_id
        )));
    }

    codesign::check_no_private_keys_in_project(&project_root)?;

    let dist_dir = project_root.join("dist");
    let dist_manifest_path = dist_dir.join("wavical-manifest.json");
    if !dist_manifest_path.is_file() {
        return Err(CliError::SecurityError(
            "dist/wavical-manifest.json not found; run a wavical build* command before wavical package"
                .to_string(),
        ));
    }

    let manifest_raw = fs::read(&dist_manifest_path)?;
    let manifest = parse_wavical_manifest(&manifest_raw)
        .map_err(|e| CliError::SecurityError(format!("invalid dist/wavical-manifest.json: {e}")))?;

    let Some(manifest_mode) = manifest.mode.as_deref() else {
        return Err(CliError::SecurityError(
            "dist/wavical-manifest.json has no mode; expected open, safe, or ultra-safe"
                .to_string(),
        ));
    };
    if !matches!(manifest_mode, "open" | "safe" | "ultra-safe") {
        return Err(CliError::SecurityError(format!(
            "dist/wavical-manifest.json has invalid mode '{manifest_mode}'; expected open, safe, or ultra-safe"
        )));
    }
    if manifest.app_id != config.app_id {
        return Err(CliError::SecurityError(format!(
            "dist/wavical-manifest.json appId '{}' does not match config appId '{}'",
            manifest.app_id, config.app_id
        )));
    }
    if manifest_mode == "ultra-safe"
        && config
            .window
            .as_ref()
            .and_then(|w| w.remote_url.as_ref())
            .is_some()
    {
        return Err(CliError::SecurityError(
            "ultra-safe build mode conflicts with window.remoteUrl in wavical.config.js"
                .to_string(),
        ));
    }

    let version = config.app_version().to_string();
    validate_safe_version_dir_name(&version)
        .map_err(|e| CliError::SecurityError(format!("invalid app version '{version}': {e}")))?;

    let shell_bin = match shell_bin_override {
        Some(p) => p.to_path_buf(),
        None => find_wavical_shell()?,
    };
    let _ = ensure_production_shell_binary(&shell_bin)?;
    let launcher_bin = match launcher_bin_override {
        Some(p) => p.to_path_buf(),
        None => find_wavical_launcher()?,
    };
    let _ = pe_imports::ensure_no_dynamic_crt_imports(&launcher_bin)?;

    let out_dir = project_root.join("out");
    let staging_dir = out_dir.join("staging");
    let previous_launcher_version = match args.previous_launcher_version {
        Some(prev) => prev,
        None => match read_previous_staged_launcher_version(&staging_dir) {
            Some(staged_prev) => staged_prev,
            None => {
                eprintln!(
                    "warning: no previous out/staging launcher version found and --previous-launcher-version was not specified; assuming launcher is unchanged (current launcher_version={current_launcher_version}). On clean checkouts or CI, pass --previous-launcher-version <N> so launcher updates are bundled in update/<version>.zip."
                );
                current_launcher_version
            }
        },
    };
    let launcher_changed = current_launcher_version > previous_launcher_version;

    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)?;
    }

    let updater_dir = staging_dir.join("updater");
    let version_dir = updater_dir.join("versions").join(&version);
    let app_dir = version_dir.join("app");
    fs::create_dir_all(&app_dir)?;

    let mut total_staged_bytes = 0u64;

    // 1. Copy launcher -> out/staging/<AppName>.exe
    let launcher_name = if cfg!(windows) {
        format!("{}.exe", config.app_name())
    } else {
        config.app_name().to_string()
    };
    let staged_launcher = staging_dir.join(&launcher_name);
    fs::copy(&launcher_bin, &staged_launcher)?;

    // 2. Copy production shell -> out/staging/updater/versions/<v>/<appId>-shell.exe
    let shell_name = if cfg!(windows) {
        format!("{}-shell.exe", config.app_id)
    } else {
        format!("{}-shell", config.app_id)
    };
    let staged_shell = version_dir.join(&shell_name);
    fs::copy(&shell_bin, &staged_shell)?;

    // Sign launcher and shell BEFORE computing hashes, portable zip, update payload, or installer (WP5 Task 3)
    let sign_opts = codesign::SignOptions {
        project_root: Some(project_root.clone()),
        ..Default::default()
    };
    if !args.unsigned {
        codesign::sign_file(&staged_launcher, &sign_opts)?;
        codesign::verify_signature(&staged_launcher, !sign_opts.allow_no_timestamp)?;
        codesign::sign_file(&staged_shell, &sign_opts)?;
        codesign::verify_signature(&staged_shell, !sign_opts.allow_no_timestamp)?;
    }

    let shell_sha256 = ensure_production_shell_binary(&staged_shell)?;
    total_staged_bytes = total_staged_bytes
        .saturating_add(fs::metadata(&staged_launcher)?.len())
        .saturating_add(fs::metadata(&staged_shell)?.len());

    // 3. Copy dist/ -> out/staging/updater/versions/<v>/app/ (re-enforcing build exclusions)
    let extra_ignore = crate::backend_build::load_wavicalignore(&project_root)?;
    total_staged_bytes = total_staged_bytes.saturating_add(copy_dir_safely(
        &dist_dir,
        &dist_dir,
        &app_dir,
        true,
        Some(&extra_ignore),
    )?);

    // 4. Optional --bundle-runtime
    if args.bundle_runtime {
        let Some(ref rt) = manifest.runtime else {
            return Err(CliError::SecurityError(
                "--bundle-runtime requested, but dist/wavical-manifest.json has no runtime section"
                    .to_string(),
            ));
        };
        let rt_dir = crate::runtime::wavical_runtimes_dir()
            .join(format!("{}-{}-{}", rt.runtime, rt.version, rt.arch));
        if !rt_dir.is_dir() {
            return Err(CliError::IoError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "cached runtime directory '{}' not found; run 'wavical runtime install'",
                    rt_dir.display()
                ),
            )));
        }
        total_staged_bytes = total_staged_bytes.saturating_add(copy_dir_safely(
            &rt_dir,
            &rt_dir,
            &version_dir.join("runtime"),
            false,
            None,
        )?);
    }

    // 5. Write versions/<v>/package.json and updater/current.
    // Only include the launcher binary and launcherExe/launcherSha256 when launcher_version bumped.
    let (launcher_exe_field, launcher_sha256_field) = if launcher_changed {
        let launcher_sha = sha256::sha256_digest(&fs::read(&staged_launcher)?);
        let update_launcher_dst = version_dir.join(&launcher_name);
        let copied = fs::copy(&staged_launcher, &update_launcher_dst)?;
        total_staged_bytes = total_staged_bytes.saturating_add(copied);
        (Some(launcher_name.clone()), Some(launcher_sha))
    } else {
        (None, None)
    };

    let portable_mode = config
        .updater
        .as_ref()
        .map(|u| u.portable.as_str().to_string())
        .unwrap_or_else(|| "off".to_string());
    let pkg_record = VersionPackageRecord {
        app_id: config.app_id.clone(),
        version: version.clone(),
        shell_exe: shell_name,
        shell_sha256,
        shell_version: env!("CARGO_PKG_VERSION").to_string(),
        shell_commit: env!("WAVICAL_GIT_COMMIT").to_string(),
        mode: manifest_mode.to_string(),
        app_user_model_id: Some(config.app_user_model_id()),
        window_title: Some(config.window_title().to_string()),
        window_width: Some(config.window_width()),
        window_height: Some(config.window_height()),
        persist_state: config.window.as_ref().and_then(|w| w.persist_state),
        single_instance: config.single_instance,
        launcher_version: Some(current_launcher_version),
        launcher_exe: launcher_exe_field,
        launcher_sha256: launcher_sha256_field,
        portable_updater: Some(portable_mode),
    };
    let pkg_bytes = serde_json::to_vec_pretty(&pkg_record)?;
    fs::write(version_dir.join("package.json"), &pkg_bytes)?;
    total_staged_bytes = total_staged_bytes.saturating_add(pkg_bytes.len() as u64);

    let current_bytes = format!("{version}\n");
    fs::write(updater_dir.join("current"), current_bytes.as_bytes())?;
    total_staged_bytes = total_staged_bytes.saturating_add(current_bytes.len() as u64);

    // Verify every staged executable (launcher, shell, bundled launcher, any extra .exe)
    // links the C runtime statically (no vcruntime*, msvcp*, or api-ms-win-crt-* imports).
    let _ = pe_imports::ensure_dir_has_no_dynamic_crt_exes(&staging_dir)?;

    if total_staged_bytes > PACKAGE_SIZE_WARNING_BYTES {
        eprintln!(
            "warning: staged package size ({:.1} MB) exceeds 100 MB limit",
            total_staged_bytes as f64 / (1024.0 * 1024.0)
        );
    }

    let suffix = if args.unsigned { "-UNSIGNED" } else { "" };
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    // 6. Portable zip: staging + portable.flag (no uninstaller)
    let portable_zip = out_dir.join(format!(
        "{}-{}-portable{suffix}.zip",
        config.app_id, version
    ));
    {
        let file = File::create(&portable_zip)?;
        let mut zip = ZipWriter::new(file);
        let mut seen = HashSet::new();
        add_dir_to_zip(&mut zip, &staging_dir, &staging_dir, options, &mut seen)?;
        zip.start_file("portable.flag", options)
            .map_err(|e| CliError::IoError(std::io::Error::other(e.to_string())))?;
        zip.write_all(b"portable=1\n")?;
        zip.finish()
            .map_err(|e| CliError::IoError(std::io::Error::other(e.to_string())))?;
    }

    // 7. Update payload zip: contents of versions/<version>/ only
    let update_dir = out_dir.join("update");
    fs::create_dir_all(&update_dir)?;
    let update_zip_name = format!("{version}{suffix}.zip");
    let update_zip = update_dir.join(&update_zip_name);
    {
        let file = File::create(&update_zip)?;
        let mut zip = ZipWriter::new(file);
        let mut seen = HashSet::new();
        add_dir_to_zip(&mut zip, &version_dir, &version_dir, options, &mut seen)?;
        zip.finish()
            .map_err(|e| CliError::IoError(std::io::Error::other(e.to_string())))?;
    }

    // 8. Unsigned update manifest.json compatible with `wavical release sign`
    let notes_tmp = update_dir.join(".release-notes.tmp");
    fs::write(&notes_tmp, format!("Release {version}\n"))?;
    let channel = config
        .updater
        .as_ref()
        .map(|u| u.channel.as_str())
        .unwrap_or("stable");
    let payload_url = config
        .updater
        .as_ref()
        .and_then(|u| u.manifest_url.as_deref())
        .and_then(|u| {
            u.rsplit_once('/')
                .map(|(base, _)| format!("{base}/{update_zip_name}"))
        })
        .unwrap_or_else(|| format!("https://example.invalid/update/{update_zip_name}"));
    let update_manifest = update_dir.join(format!("manifest{suffix}.json"));
    let manifest_res = signer::build_release_manifest(
        &update_zip,
        &version,
        channel,
        14,
        100,
        &notes_tmp,
        &config.app_id,
        &payload_url,
        None,
        &update_manifest,
    );
    let _ = fs::remove_file(&notes_tmp);
    manifest_res.map_err(|e| CliError::SecurityError(format!("release manifest error: {e}")))?;

    let (installer_script, setup_exe) = if !args.portable_only {
        let offline_wv2 = if args.offline_webview2 {
            let candidate = std::env::var_os("WAVICAL_WEBVIEW2_STANDALONE")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("LOCALAPPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."))
                        .join("Wavical")
                        .join("cache")
                        .join("MicrosoftEdgeWebView2RuntimeInstallerX64.exe")
                });
            if !candidate.is_file() {
                return Err(CliError::IoError(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "--offline-webview2 requires MicrosoftEdgeWebView2RuntimeInstallerX64.exe at '{}' (download from {} or set WAVICAL_WEBVIEW2_STANDALONE)",
                        candidate.display(),
                        nsis::WEBVIEW2_STANDALONE_X64_URL
                    ),
                )));
            }
            Some(candidate)
        } else {
            None
        };

        let setup_path = out_dir.join(format!("{}-{}-setup{suffix}.exe", config.app_id, version));
        let nsis_params = nsis::build_nsis_params(
            &config,
            &project_root,
            &staging_dir,
            &setup_path,
            total_staged_bytes,
            offline_wv2,
            args.unsigned,
        )?;
        let nsis_script_text = nsis::generate_nsis_script(&nsis_params)?;
        let nsis_script_path = staging_dir.join("installer.nsi");
        fs::write(&nsis_script_path, nsis_script_text)?;

        if let Some(makensis) = nsis::find_makensis() {
            nsis::compile_nsis(&makensis, &nsis_script_path)?;
            let _ = pe_imports::ensure_no_dynamic_crt_imports(&setup_path)?;
            if !args.unsigned {
                codesign::sign_file(&setup_path, &sign_opts)?;
                codesign::verify_signature(&setup_path, !sign_opts.allow_no_timestamp)?;
            }
            (Some(nsis_script_path), Some(setup_path))
        } else {
            return Err(CliError::IoError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "NSIS makensis.exe not found; generated '{}' — install NSIS or pass --portable-only",
                    nsis_script_path.display()
                ),
            )));
        }
    } else {
        (None, None)
    };

    Ok(PackageOutputs {
        staging_dir,
        portable_zip,
        update_zip,
        update_manifest,
        installer_script,
        setup_exe,
        total_staged_bytes,
        unsigned: args.unsigned,
    })
}

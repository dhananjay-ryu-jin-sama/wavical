#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::time::Instant;

use sha2::{Digest, Sha256};
use thiserror::Error;
use wavical_config::{app_log_file_path, is_safe_app_id_for_path, parse_wavical_manifest};
pub use wavical_ipc::VersionPackageRecord;
use wavical_ipc::{
    CURRENT_LAUNCHER_VERSION, LaunchPrepError, LaunchTarget, atomic_write_bytes,
    is_version_marked_ready_state, prepare_launch_state, resolve_contained_version_dir,
    switch_active_version_state, validate_safe_version_dir_name,
};
use wavical_protocol::validate_archive_entry_path;

/// Monotonic launcher protocol/binary version for rare launcher self-updates.
pub const LAUNCHER_VERSION: u64 = CURRENT_LAUNCHER_VERSION;

/// Verified version ready to spawn.
#[derive(Debug, Clone)]
pub struct VerifiedLaunch {
    pub version: String,
    pub updater_dir: PathBuf,
    pub version_dir: PathBuf,
    pub app_dir: PathBuf,
    pub shell_path: PathBuf,
    pub package: VersionPackageRecord,
    pub rolled_back_from: Option<String>,
    pub previous_version: Option<String>,
}

/// Outcome of running the launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchOutcome {
    /// Spawned the verified shell process (`child_pid`, `version`, `overhead_ms`).
    StartedShell {
        version: String,
        rolled_back_from: Option<String>,
        overhead_ms: u128,
    },
    /// Launcher replaced itself with a newer staged launcher and re-exec'd.
    SelfReplaced { new_launcher_version: u64 },
}

#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("updater layout is missing or invalid: {0}")]
    InvalidLayout(String),

    #[error("launch preparation failed: {0}")]
    LaunchPrep(#[from] LaunchPrepError),

    #[error("integrity verification failed: {0}")]
    IntegrityFailed(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("failed to start application shell: {0}")]
    SpawnFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

fn sha256_file_hex(path: &Path) -> Result<String, LauncherError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn validate_single_safe_filename(name: &str) -> Result<(), LauncherError> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains(':')
        || name.contains('\0')
        || name.chars().any(|c| c.is_control())
    {
        return Err(LauncherError::InvalidLayout(
            "unsafe executable filename in package.json".to_string(),
        ));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(LauncherError::InvalidLayout(
            "executable filename must be a single path component".to_string(),
        )),
    }
}

/// Validate that `install_root/updater` and `install_root/updater/versions` exist and
/// are contained within `install_root` (no symlink/junction escapes).
pub fn validate_updater_layout(install_root: &Path) -> Result<(PathBuf, PathBuf), LauncherError> {
    if !install_root.is_dir() {
        return Err(LauncherError::InvalidLayout(
            "install root directory does not exist".to_string(),
        ));
    }
    let canon_root = fs::canonicalize(install_root)?;
    let updater_dir = install_root.join("updater");
    if !updater_dir.is_dir() {
        return Err(LauncherError::InvalidLayout(
            "updater directory does not exist".to_string(),
        ));
    }
    let canon_updater = fs::canonicalize(&updater_dir)?;
    if !canon_updater.starts_with(&canon_root) || canon_updater == canon_root {
        return Err(LauncherError::InvalidLayout(
            "updater directory escapes install root".to_string(),
        ));
    }

    let versions_dir = updater_dir.join("versions");
    if !versions_dir.is_dir() {
        return Err(LauncherError::InvalidLayout(
            "updater/versions directory does not exist".to_string(),
        ));
    }
    let canon_versions = fs::canonicalize(&versions_dir)?;
    if !canon_versions.starts_with(&canon_updater) || canon_versions == canon_updater {
        return Err(LauncherError::InvalidLayout(
            "versions directory escapes updater root".to_string(),
        ));
    }

    Ok((updater_dir, versions_dir))
}

fn pick_fallback_version(versions_dir: &Path) -> Option<String> {
    let mut candidates: Vec<String> = fs::read_dir(versions_dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| validate_safe_version_dir_name(name).is_ok())
        .collect();
    candidates.sort();
    candidates.pop()
}

/// Verify a specific version directory (`versions/<version>`) against `package.json`,
/// `<appId>-shell.exe` SHA-256, and every asset in `app/wavical-manifest.json`.
pub fn verify_version_dir(
    updater_dir: &Path,
    version: &str,
) -> Result<(PathBuf, PathBuf, PathBuf, VersionPackageRecord), LauncherError> {
    let version_dir = resolve_contained_version_dir(updater_dir, version)?;
    if !version_dir.is_dir() {
        return Err(LauncherError::IntegrityFailed(format!(
            "version directory '{version}' does not exist"
        )));
    }
    let canon_ver = fs::canonicalize(&version_dir)?;

    let pkg_path = version_dir.join("package.json");
    if !pkg_path.is_file() {
        return Err(LauncherError::IntegrityFailed(format!(
            "package.json missing for version '{version}'"
        )));
    }
    let canon_pkg = fs::canonicalize(&pkg_path)?;
    if !canon_pkg.starts_with(&canon_ver) {
        return Err(LauncherError::IntegrityFailed(
            "package.json escapes version directory".to_string(),
        ));
    }
    let pkg_raw = fs::read(&pkg_path)?;
    let pkg: VersionPackageRecord = serde_json::from_slice(&pkg_raw).map_err(|e| {
        LauncherError::IntegrityFailed(format!("invalid package.json for '{version}': {e}"))
    })?;

    if !is_safe_app_id_for_path(&pkg.app_id) {
        return Err(LauncherError::IntegrityFailed(
            "invalid appId in package.json".to_string(),
        ));
    }
    if pkg.version != version {
        return Err(LauncherError::IntegrityFailed(format!(
            "package.json version '{}' does not match folder '{version}'",
            pkg.version
        )));
    }

    validate_single_safe_filename(&pkg.shell_exe)?;
    let shell_path = version_dir.join(&pkg.shell_exe);
    if !shell_path.is_file() {
        return Err(LauncherError::IntegrityFailed(format!(
            "shell binary missing for version '{version}'"
        )));
    }
    let canon_shell = fs::canonicalize(&shell_path)?;
    if !canon_shell.starts_with(&canon_ver) {
        return Err(LauncherError::IntegrityFailed(
            "shell binary escapes version directory".to_string(),
        ));
    }
    let actual_shell_hash = sha256_file_hex(&canon_shell)?;
    if !actual_shell_hash.eq_ignore_ascii_case(pkg.shell_sha256.trim()) {
        return Err(LauncherError::IntegrityFailed(format!(
            "shell SHA-256 mismatch for version '{version}'"
        )));
    }

    let app_dir = version_dir.join("app");
    if !app_dir.is_dir() {
        return Err(LauncherError::IntegrityFailed(format!(
            "app directory missing for version '{version}'"
        )));
    }
    let canon_app = fs::canonicalize(&app_dir)?;
    if !canon_app.starts_with(&canon_ver) {
        return Err(LauncherError::IntegrityFailed(
            "app directory escapes version directory".to_string(),
        ));
    }

    let manifest_path = app_dir.join("wavical-manifest.json");
    if !manifest_path.is_file() {
        return Err(LauncherError::IntegrityFailed(format!(
            "wavical-manifest.json missing for version '{version}'"
        )));
    }
    let canon_manifest = fs::canonicalize(&manifest_path)?;
    if !canon_manifest.starts_with(&canon_app) {
        return Err(LauncherError::IntegrityFailed(
            "wavical-manifest.json escapes app directory".to_string(),
        ));
    }
    let manifest_raw = fs::read(&manifest_path)?;
    let manifest = parse_wavical_manifest(&manifest_raw).map_err(|e| {
        LauncherError::IntegrityFailed(format!("invalid wavical-manifest.json: {e}"))
    })?;

    if manifest.app_id != pkg.app_id {
        return Err(LauncherError::IntegrityFailed(
            "wavical-manifest.json appId does not match package.json".to_string(),
        ));
    }
    if manifest.mode.as_deref() != Some(pkg.mode.as_str()) {
        return Err(LauncherError::IntegrityFailed(
            "wavical-manifest.json mode does not match package.json".to_string(),
        ));
    }

    if manifest.mode.as_deref() == Some("safe")
        && let Some(ref expected_allowlist_sha) = manifest.allowlist_sha256
    {
        let allowlist_path = app_dir.join("wavical.allowlist.json");
        if !allowlist_path.is_file() {
            return Err(LauncherError::IntegrityFailed(
                "wavical.allowlist.json missing in safe mode".to_string(),
            ));
        }
        let canon_allowlist = fs::canonicalize(&allowlist_path)?;
        if !canon_allowlist.starts_with(&canon_app) {
            return Err(LauncherError::IntegrityFailed(
                "wavical.allowlist.json escapes app directory".to_string(),
            ));
        }
        let actual_allowlist = sha256_file_hex(&canon_allowlist)?;
        if !actual_allowlist.eq_ignore_ascii_case(expected_allowlist_sha.trim()) {
            return Err(LauncherError::IntegrityFailed(
                "wavical.allowlist.json SHA-256 mismatch".to_string(),
            ));
        }
    }

    let mut seen_assets = HashSet::new();
    for (rel_path, expected_sha) in &manifest.assets {
        let safe_rel = validate_archive_entry_path(rel_path, false, false, &mut seen_assets)
            .map_err(|e| {
                LauncherError::IntegrityFailed(format!("unsafe asset path '{rel_path}': {e}"))
            })?;
        let asset_path = app_dir.join(safe_rel);
        if !asset_path.is_file() {
            return Err(LauncherError::IntegrityFailed(format!(
                "missing asset '{rel_path}' in version '{version}'"
            )));
        }
        let canon_asset = fs::canonicalize(&asset_path)?;
        if !canon_asset.starts_with(&canon_app) {
            return Err(LauncherError::IntegrityFailed(format!(
                "asset '{rel_path}' escapes app directory"
            )));
        }
        let actual_sha = sha256_file_hex(&canon_asset)?;
        let expected_hex = expected_sha
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(expected_sha.trim());
        if !actual_sha.eq_ignore_ascii_case(expected_hex) {
            return Err(LauncherError::IntegrityFailed(format!(
                "asset SHA-256 mismatch for '{rel_path}' in version '{version}'"
            )));
        }
    }

    Ok((version_dir, app_dir, canon_shell, pkg))
}

fn read_valid_previous_version(updater_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(updater_dir.join("previous")).ok()?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return None;
    }
    validate_safe_version_dir_name(&trimmed).ok()?;
    Some(trimmed)
}

/// Validate layout, run `prepare_launch`, verify shell & assets, and fall back to `previous`
/// if the active version fails integrity checks.
pub fn resolve_and_verify_launch(install_root: &Path) -> Result<VerifiedLaunch, LauncherError> {
    let (updater_dir, versions_dir) = validate_updater_layout(install_root)?;

    let current_file = updater_dir.join("current");
    if current_file.is_file()
        && let Ok(raw) = fs::read_to_string(&current_file)
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            resolve_contained_version_dir(&updater_dir, trimmed)?;
        }
    }

    let fallback = pick_fallback_version(&versions_dir).ok_or_else(|| {
        LauncherError::InvalidLayout("no valid version directories under updater/versions".into())
    })?;

    let target: LaunchTarget = prepare_launch_state(&updater_dir, &fallback)?;
    let previous_version = read_valid_previous_version(&updater_dir);

    match verify_version_dir(&updater_dir, &target.version) {
        Ok((version_dir, app_dir, shell_path, package)) => Ok(VerifiedLaunch {
            version: target.version,
            updater_dir,
            version_dir,
            app_dir,
            shell_path,
            package,
            rolled_back_from: target.rolled_back_from,
            previous_version,
        }),
        Err(primary_err) => {
            if let Some(ref prev) = previous_version
                && prev != &target.version
                && let Ok((version_dir, app_dir, shell_path, package)) =
                    verify_version_dir(&updater_dir, prev)
            {
                atomic_write_bytes(&updater_dir.join("current"), format!("{prev}\n").as_bytes())?;
                return Ok(VerifiedLaunch {
                    version: prev.clone(),
                    updater_dir,
                    version_dir,
                    app_dir,
                    shell_path,
                    package,
                    rolled_back_from: Some(target.version),
                    previous_version: None,
                });
            }
            Err(primary_err)
        }
    }
}

/// Validate CLI file-association arguments passed to the launcher (Phase 2 rules).
/// Rejects empty strings, NUL/control characters, and flag-like leading `-` arguments.
pub fn sanitize_file_association_args(raw_args: &[String]) -> Result<Vec<String>, LauncherError> {
    let mut out = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        if arg.is_empty() || arg.len() > 32_768 {
            return Err(LauncherError::InvalidArgument(
                "argument is empty or exceeds length limit".to_string(),
            ));
        }
        if arg.contains('\0') || arg.chars().any(|c| c.is_control()) {
            return Err(LauncherError::InvalidArgument(
                "argument contains control characters or NUL bytes".to_string(),
            ));
        }
        if arg.starts_with('-') {
            return Err(LauncherError::InvalidArgument(
                "flag arguments are not permitted on the app launcher".to_string(),
            ));
        }
        out.push(arg.clone());
    }
    Ok(out)
}

/// Check whether `versions/<v>` ships a newer launcher binary and perform rename-and-swap
/// self-replacement, keeping `<exe>.old` on disk until the new launcher starts cleanly.
pub fn maybe_self_replace_launcher(
    current_exe: &Path,
    current_launcher_version: u64,
    verified: &VerifiedLaunch,
    passthrough_args: &[String],
) -> Result<Option<u64>, LauncherError> {
    let Some(new_ver) = verified.package.launcher_version else {
        return Ok(None);
    };
    if new_ver <= current_launcher_version {
        return Ok(None);
    }
    let (Some(exe_name), Some(expected_sha)) = (
        verified.package.launcher_exe.as_deref(),
        verified.package.launcher_sha256.as_deref(),
    ) else {
        return Ok(None);
    };

    validate_single_safe_filename(exe_name)?;
    let staged_launcher = verified.version_dir.join(exe_name);
    if !staged_launcher.is_file() {
        return Err(LauncherError::IntegrityFailed(
            "staged launcher binary missing".to_string(),
        ));
    }
    let canon_ver = fs::canonicalize(&verified.version_dir)?;
    let canon_staged = fs::canonicalize(&staged_launcher)?;
    if !canon_staged.starts_with(&canon_ver) {
        return Err(LauncherError::IntegrityFailed(
            "staged launcher escapes version directory".to_string(),
        ));
    }
    let actual_sha = sha256_file_hex(&canon_staged)?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
        return Err(LauncherError::IntegrityFailed(
            "staged launcher SHA-256 mismatch".to_string(),
        ));
    }

    // Idempotency guard: if the running launcher binary already has the exact SHA-256 of the
    // staged launcher, do not re-replace in a loop.
    if let Ok(current_sha) = sha256_file_hex(current_exe)
        && current_sha.eq_ignore_ascii_case(&actual_sha)
    {
        return Ok(None);
    }

    let old_path = current_exe.with_extension("exe.old");
    if old_path.exists() {
        let _ = fs::remove_file(&old_path);
    }
    fs::rename(current_exe, &old_path)?;

    if let Err(err) = copy_with_sync(&canon_staged, current_exe) {
        let _ = fs::rename(&old_path, current_exe);
        return Err(err);
    }

    let mut cmd = Command::new(current_exe);
    cmd.args(passthrough_args);
    match cmd.spawn() {
        Ok(_) => Ok(Some(new_ver)),
        Err(err) => {
            // Roll back launcher binary if new launcher failed to spawn
            let _ = fs::remove_file(current_exe);
            let _ = fs::rename(&old_path, current_exe);
            Err(LauncherError::SpawnFailed(err.to_string()))
        }
    }
}

fn copy_with_sync(src: &Path, dst: &Path) -> Result<(), LauncherError> {
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    io::copy(&mut reader, &mut writer)?;
    writer.sync_all()?;
    Ok(())
}

/// Remove `<exe>.old` and any version directories older than `current` and `previous` (Plan §1.8).
///
/// Safety rule (R2 #6): never delete `previous` or prune version directories while
/// `current_version` is not yet marked `ready == true` in `updater/health.json`.
pub fn cleanup_after_successful_start(
    install_root: &Path,
    current_exe: Option<&Path>,
    current_version: &str,
    previous_version: Option<&str>,
) {
    if let Some(exe) = current_exe {
        let old_path = exe.with_extension("exe.old");
        if old_path.is_file() {
            let _ = fs::remove_file(&old_path);
        }
    }

    let updater_dir = install_root.join("updater");
    if !is_version_marked_ready_state(&updater_dir, current_version) {
        return;
    }

    let versions_dir = updater_dir.join("versions");
    if let Ok(entries) = fs::read_dir(&versions_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().into_string().ok() else {
                continue;
            };
            if name == current_version || previous_version.is_some_and(|p| p == name) {
                continue;
            }
            if validate_safe_version_dir_name(&name).is_ok() {
                let _ = fs::remove_dir_all(&path);
            }
        }
    }
}

/// Append a sanitized log entry to the app log (`<local_appdata>/Wavical/apps/<appId>/logs/shell.log`)
/// without secrets or full filesystem paths.
pub fn append_launcher_log(local_appdata: Option<&Path>, app_id: &str, message: &str) {
    let Some(base) = local_appdata else {
        return;
    };
    let Some(log_path) = app_log_file_path(base, app_id) else {
        return;
    };
    if let Some(parent) = log_path.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return;
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let _ = writeln!(file, "[launcher] {message}");
    }
}

/// Set the process-wide `AppUserModelID` on Windows before spawning/showing UI.
pub fn set_process_app_user_model_id(aumid: &str) {
    #[cfg(windows)]
    {
        if let Err(err) = winsafe::SetCurrentProcessExplicitAppUserModelID(aumid) {
            tracing::warn!(error = ?err, "failed to set process AppUserModelID");
        }
    }
    #[cfg(not(windows))]
    {
        let _ = aumid;
    }
}

/// Show a native error message box when launching fails (suppressed when `WAVICAL_HEADLESS_TEST` is set).
pub fn show_native_launch_error(title: &str, message: &str) {
    eprintln!("{title}: {message}");
    if std::env::var_os("WAVICAL_HEADLESS_TEST").is_some() {
        return;
    }
    #[cfg(windows)]
    {
        use winsafe::prelude::*;
        let _ = winsafe::HWND::NULL.MessageBox(message, title, winsafe::co::MB::ICONERROR);
    }
}

/// Build the `Command` to launch `versions/<v>/<appId>-shell.exe`.
///
/// Packaged apps load all runtime settings (window, capabilities, backend, AI,
/// updater, shortcuts, dialog filters, tray icon, remoteUrl, externalLinks, AUMID)
/// strictly from `versions/<v>/app/wavical-manifest.json`. The launcher passes
/// `--asset-root`, `--updater-dir`, `--installed-version`, optional `--launcher-exe`
/// (all validated by the shell against the executable's own directory), and
/// validated file-association arguments.
pub fn build_shell_command(verified: &VerifiedLaunch, file_args: &[String]) -> Command {
    build_shell_command_with_launcher(verified, file_args, None)
}

/// Build the `Command` to launch `versions/<v>/<appId>-shell.exe`, optionally passing
/// `--launcher-exe` so `updater.apply` can restart through the validated launcher.
pub fn build_shell_command_with_launcher(
    verified: &VerifiedLaunch,
    file_args: &[String],
    launcher_exe: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(&verified.shell_path);
    cmd.arg("--asset-root").arg(&verified.app_dir);
    cmd.arg("--updater-dir").arg(&verified.updater_dir);
    cmd.arg("--installed-version").arg(&verified.version);
    if let Some(exe) = launcher_exe {
        cmd.arg("--launcher-exe").arg(exe);
    }

    if !file_args.is_empty() {
        cmd.arg("--");
        cmd.args(file_args);
    }

    cmd
}

/// Apply an installer upgrade handoff: validate `new_version`, verify its files, and atomically
/// switch `updater/previous` + `updater/current` via the shared `updater_launch` transition
/// without wiping user data (WP4 Task 7 / A11 fix).
pub fn apply_installer_handoff(
    install_root: &Path,
    new_version: &str,
) -> Result<(), LauncherError> {
    let (updater_dir, _) = validate_updater_layout(install_root)?;
    let _ = verify_version_dir(&updater_dir, new_version)?;
    switch_active_version_state(&updater_dir, new_version)?;
    Ok(())
}

/// Run the full launcher flow against `install_root` and return the spawned shell child.
pub fn run_launcher(
    install_root: &Path,
    current_exe: Option<&Path>,
    raw_args: &[String],
    local_appdata: Option<&Path>,
) -> Result<(LaunchOutcome, Option<Child>), LauncherError> {
    let start = Instant::now();
    let file_args = sanitize_file_association_args(raw_args)?;
    let verified = resolve_and_verify_launch(install_root)?;

    let is_portable = install_root.join("portable.flag").is_file();
    let portable_data_dir = if is_portable {
        let data_dir = install_root.join("data");
        fs::create_dir_all(&data_dir)?;
        Some(data_dir)
    } else {
        None
    };
    let effective_local_appdata = portable_data_dir.as_deref().or(local_appdata);

    if let Some(ref aumid) = verified.package.app_user_model_id {
        set_process_app_user_model_id(aumid);
    }

    if let Some(exe) = current_exe
        && let Some(new_ver) =
            maybe_self_replace_launcher(exe, LAUNCHER_VERSION, &verified, &file_args)?
    {
        append_launcher_log(
            effective_local_appdata,
            &verified.package.app_id,
            &format!("event=launcher.self_replaced new_launcher_version={new_ver}"),
        );
        return Ok((
            LaunchOutcome::SelfReplaced {
                new_launcher_version: new_ver,
            },
            None,
        ));
    }

    let mut cmd = build_shell_command_with_launcher(&verified, &file_args, current_exe);
    if let Some(ref data_dir) = portable_data_dir {
        cmd.env("LOCALAPPDATA", data_dir);
        let portable_mode = verified
            .package
            .portable_updater
            .as_deref()
            .unwrap_or("off");
        if portable_mode.eq_ignore_ascii_case("off") {
            cmd.env("WAVICAL_PORTABLE_UPDATER", "off");
        }
    }
    let child = cmd
        .spawn()
        .map_err(|e| LauncherError::SpawnFailed(e.to_string()))?;

    let overhead_ms = start.elapsed().as_millis();
    cleanup_after_successful_start(
        install_root,
        current_exe,
        &verified.version,
        verified.previous_version.as_deref(),
    );

    append_launcher_log(
        effective_local_appdata,
        &verified.package.app_id,
        &format!(
            "event=launcher.started app_id={} version={} portable={} rolled_back_from={} overhead_ms={}",
            verified.package.app_id,
            verified.version,
            is_portable,
            verified.rolled_back_from.as_deref().unwrap_or("none"),
            overhead_ms
        ),
    );

    Ok((
        LaunchOutcome::StartedShell {
            version: verified.version,
            rolled_back_from: verified.rolled_back_from,
            overhead_ms,
        },
        Some(child),
    ))
}

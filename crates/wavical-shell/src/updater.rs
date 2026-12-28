#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wavical_ai::downloader::{
    DownloadError, DownloadKind, DownloadOptions, build_update_allowed_hosts,
    download_bounded_bytes_with_hosts, download_verified_file_with_hosts,
};
use wavical_config::{PortableUpdaterMode, UpdaterConfig};
use wavical_ipc::{
    LaunchPrepError, MAX_UPDATE_MANIFEST_BYTES, UpdateManifest, UpdateManifestError,
    apply_pending_update_state, atomic_write_bytes as ipc_atomic_write_bytes, excuse_launch_state,
    mark_app_ready_state, parse_update_manifest_with_options, prepare_launch_state,
    validate_manifest_for_install, validate_safe_version_dir_name as ipc_validate_version_dir,
};
pub use wavical_ipc::{LaunchTarget, PendingUpdateRecord};
use wavical_protocol::validate_archive_entry_path;

/// Maximum size of a `.sig` file downloaded from an update server (1 KB).
pub const MAX_UPDATE_SIGNATURE_BYTES: usize = 1024;

/// Maximum extracted payload bytes for an update archive (1 GB, Plan 1.10).
pub const MAX_UPDATE_EXTRACT_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum extracted files for an update archive (20,000 files, Plan 1.10).
pub const MAX_UPDATE_EXTRACT_FILES: usize = 20_000;

/// Maximum single file size inside an update archive (1 GB).
pub const MAX_UPDATE_SINGLE_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// Default health-check window in seconds after launching a newly applied update.
pub const UPDATE_HEALTH_CHECK_WINDOW_SECS: u64 = 30;

/// Delay in seconds after a healthy start before the first scheduled background update check.
pub const INITIAL_UPDATE_CHECK_DELAY_SECS: u64 = 10;

/// Delay [`Duration`] after a healthy start before the first scheduled background update check.
pub const INITIAL_UPDATE_CHECK_DELAY: Duration =
    Duration::from_secs(INITIAL_UPDATE_CHECK_DELAY_SECS);

/// Test-hooks-only environment variables for headless R3 end-to-end updater verification.
/// Never compiled into the production `wavical-shell` binary.
#[cfg(feature = "test-hooks")]
pub const TEST_UPDATER_SCENARIO_ENV: &str = "WAVICAL_TEST_UPDATER_SCENARIO";
#[cfg(feature = "test-hooks")]
pub const TEST_UPDATER_RESULT_ENV: &str = "WAVICAL_TEST_UPDATER_RESULT";
#[cfg(feature = "test-hooks")]
pub const TEST_UPDATER_MANIFEST_URL_OVERRIDE_ENV: &str =
    "WAVICAL_TEST_UPDATER_MANIFEST_URL_OVERRIDE";
#[cfg(feature = "test-hooks")]
pub const TEST_UPDATER_INITIAL_DELAY_MS_ENV: &str = "WAVICAL_TEST_UPDATER_INITIAL_DELAY_MS";
#[cfg(feature = "test-hooks")]
pub const TEST_UPDATER_INTERVAL_MS_ENV: &str = "WAVICAL_TEST_UPDATER_INTERVAL_MS";

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Reason the in-app self-updater is disabled for this install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterDisabledReason {
    NotConfigured,
    UnknownInstallDir,
    PortableOff,
    PerMachineInstall,
    ReadOnlyInstall,
}

impl fmt::Display for UpdaterDisabledReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => write!(f, "not_configured"),
            Self::UnknownInstallDir => write!(f, "unknown_install_dir"),
            Self::PortableOff => write!(f, "portable_off"),
            Self::PerMachineInstall => write!(f, "per_machine_install"),
            Self::ReadOnlyInstall => write!(f, "read_only_install"),
        }
    }
}

/// Whether the in-app updater may run for the current install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdaterEligibility {
    Active,
    Disabled(UpdaterDisabledReason),
}

/// Errors returned by the in-app updater (never exposed verbatim to the page).
#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("updater is not configured")]
    NotConfigured,

    #[error("updater is disabled ({0})")]
    Disabled(UpdaterDisabledReason),

    #[error("download failed: {0}")]
    Download(#[from] DownloadError),

    #[error("manifest validation failed: {0}")]
    Manifest(#[from] UpdateManifestError),

    #[error("invalid embedded public key")]
    InvalidPublicKey,

    #[error("invalid update signature format")]
    InvalidSignatureFormat,

    #[error("update signature verification failed")]
    SignatureInvalid,

    #[error("update not eligible for rollout (bucket {bucket} >= {rollout_percent}%)")]
    NotInRollout { bucket: u8, rollout_percent: u8 },

    #[error("archive extraction failed: {0}")]
    ArchiveExtract(String),

    #[error("no verified pending update is ready to apply")]
    NoPendingUpdate,

    #[error("failed to restart via launcher: {0}")]
    RestartFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<LaunchPrepError> for UpdaterError {
    fn from(err: LaunchPrepError) -> Self {
        match err {
            LaunchPrepError::NoPendingUpdate => UpdaterError::NoPendingUpdate,
            LaunchPrepError::InvalidVersionDirName | LaunchPrepError::PathEscape => {
                UpdaterError::ArchiveExtract(err.to_string())
            }
            LaunchPrepError::Io(e) => UpdaterError::Io(e),
            LaunchPrepError::Json(e) => UpdaterError::Json(e),
        }
    }
}

/// Safe subset of update check metadata returned to the page (`updater.check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResponse {
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Options controlling `check_and_stage_update` (allows test overrides for time and download hosts).
#[derive(Debug, Clone)]
pub struct UpdateCheckOptions {
    pub app_id: String,
    pub installed_version: String,
    pub channel: String,
    pub manifest_url: String,
    pub allowed_hosts: Vec<String>,
    pub public_keys: Vec<String>,
    pub auto_download: bool,
    pub download_options: DownloadOptions,
    pub now_unix: Option<u64>,
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str()
            && let Some(stripped) = s.strip_prefix(r"\\?\")
            && !stripped.starts_with("UNC\\")
        {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

fn path_starts_with_case_insensitive(path: &Path, prefix: &Path) -> bool {
    let p_norm = strip_windows_verbatim_prefix(path);
    let pre_norm = strip_windows_verbatim_prefix(prefix);
    let mut p_comps = p_norm.components();
    for pre_c in pre_norm.components() {
        let Some(p_c) = p_comps.next() else {
            return false;
        };
        let a = p_c.as_os_str().to_string_lossy().to_ascii_lowercase();
        let b = pre_c.as_os_str().to_string_lossy().to_ascii_lowercase();
        if a != b {
            return false;
        }
    }
    true
}

/// Detect whether `install_root` is a per-machine installation (such as `Program Files`,
/// `Program Files (x86)`, `SystemRoot`, or marked with `per-machine.flag`).
#[must_use]
pub fn is_per_machine_install_dir(install_root: &Path) -> bool {
    if install_root.join("per-machine.flag").is_file() {
        return true;
    }

    let resolved = fs::canonicalize(install_root).unwrap_or_else(|_| install_root.to_path_buf());
    for env_key in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "SystemRoot",
    ] {
        if let Some(val) = std::env::var_os(env_key)
            && !val.is_empty()
        {
            let base = PathBuf::from(val);
            let base_canon = fs::canonicalize(&base).unwrap_or(base);
            if path_starts_with_case_insensitive(&resolved, &base_canon) {
                return true;
            }
        }
    }
    false
}

/// Probe whether `updater_dir` (and `updater_dir/versions`, plus state files) can be written
/// by the current user without elevation.
#[must_use]
pub fn is_updater_dir_writable(updater_dir: &Path) -> bool {
    if !updater_dir.is_dir() {
        return false;
    }
    for state_name in ["current", "health.json"] {
        let state_path = updater_dir.join(state_name);
        if state_path.is_file()
            && let Ok(meta) = fs::metadata(&state_path)
            && meta.permissions().readonly()
        {
            return false;
        }
    }

    let probe_dir = |dir: &Path| -> bool {
        let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let probe = dir.join(format!(
            ".wavical-write-probe-{}-{seq}.tmp",
            std::process::id()
        ));
        match OpenOptions::new().write(true).create_new(true).open(&probe) {
            Ok(file) => {
                drop(file);
                let _ = fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    };

    if !probe_dir(updater_dir) {
        return false;
    }
    let versions_dir = updater_dir.join("versions");
    !versions_dir.is_dir() || probe_dir(&versions_dir)
}

/// Evaluate whether the self-updater is permitted to run for this installation (R3 #1, #6, #7).
///
/// Rules:
/// - Never falls back to `%LOCALAPPDATA%\<window_id>`. Unknown `updater_dir` or `installed_version`
///   disables the updater (`UnknownInstallDir`).
/// - Portable installs (`portable.flag` present next to `updater/`) are disabled when
///   `updater.portable == Off` (default) or `WAVICAL_PORTABLE_UPDATER=off`, and enabled when
///   `updater.portable == InPlace` (provided the folder is writable).
/// - Per-machine installs (`Program Files`, `per-machine.flag`) disable the updater.
/// - Read-only installs disable the updater.
#[must_use]
pub fn evaluate_updater_eligibility(
    updater_config: Option<&UpdaterConfig>,
    updater_dir: Option<&Path>,
    installed_version: Option<&str>,
) -> UpdaterEligibility {
    let Some(cfg) = updater_config else {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::NotConfigured);
    };
    if !cfg.enabled
        || cfg
            .manifest_url
            .as_deref()
            .is_none_or(|u| u.trim().is_empty())
        || cfg.public_keys.is_empty()
    {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::NotConfigured);
    }

    let (Some(dir), Some(ver)) = (updater_dir, installed_version) else {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::UnknownInstallDir);
    };
    if ver.trim().is_empty() {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::UnknownInstallDir);
    }

    let install_root = dir.parent();
    let env_portable_off = std::env::var("WAVICAL_PORTABLE_UPDATER")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("off"));

    if env_portable_off {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::PortableOff);
    }
    if let Some(root) = install_root
        && root.join("portable.flag").is_file()
        && cfg.portable != PortableUpdaterMode::InPlace
    {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::PortableOff);
    }

    if let Some(root) = install_root
        && is_per_machine_install_dir(root)
    {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::PerMachineInstall);
    }

    if !is_updater_dir_writable(dir) {
        return UpdaterEligibility::Disabled(UpdaterDisabledReason::ReadOnlyInstall);
    }

    UpdaterEligibility::Active
}

/// Log a single structured diagnostic line when an enabled updater is turned off
/// due to install layout, portable mode, per-machine install, or read-only permissions.
pub fn log_updater_disabled_once(reason: UpdaterDisabledReason, app_id: &str) {
    if reason == UpdaterDisabledReason::NotConfigured {
        return;
    }
    tracing::info!(
        target: "wavical.updater",
        event = "updater.disabled",
        app_id = %app_id,
        reason = %reason,
        "Self-updater disabled for this install"
    );
}

/// Atomically write `contents` to `target` using a sibling `.tmp` file and `fs::rename`.
fn atomic_write_bytes(target: &Path, contents: &[u8]) -> Result<(), UpdaterError> {
    ipc_atomic_write_bytes(target, contents).map_err(UpdaterError::from)
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (idx, &ch) in chunk.iter().enumerate() {
            if ch == b'=' {
                if idx < 2 || (idx == 2 && chunk[3] != b'=') {
                    return None;
                }
                pad += 1;
                vals[idx] = 0;
            } else if pad > 0 {
                return None;
            } else {
                vals[idx] = match ch {
                    b'A'..=b'Z' => ch - b'A',
                    b'a'..=b'z' => ch - b'a' + 26,
                    b'0'..=b'9' => ch - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }
        let triple = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push(((triple >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if pad == 0 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Some(out)
}

fn decode_verifying_key(pubkey_str: &str) -> Result<VerifyingKey, UpdaterError> {
    let key_line = pubkey_str
        .trim()
        .lines()
        .find(|line| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with("untrusted comment:")
        })
        .ok_or(UpdaterError::InvalidPublicKey)?;
    let decoded = decode_base64(key_line).ok_or(UpdaterError::InvalidPublicKey)?;
    let key_bytes: [u8; PUBLIC_KEY_LENGTH] = if decoded.len() == PUBLIC_KEY_LENGTH {
        decoded
            .try_into()
            .map_err(|_| UpdaterError::InvalidPublicKey)?
    } else if decoded.len() == 42 && &decoded[..2] == b"Ed" {
        decoded[10..42]
            .try_into()
            .map_err(|_| UpdaterError::InvalidPublicKey)?
    } else {
        return Err(UpdaterError::InvalidPublicKey);
    };
    VerifyingKey::from_bytes(&key_bytes).map_err(|_| UpdaterError::InvalidPublicKey)
}

fn decode_signature(sig_raw: &[u8]) -> Result<Signature, UpdaterError> {
    let sig_bytes = if sig_raw.len() == SIGNATURE_LENGTH {
        sig_raw.to_vec()
    } else {
        let sig_text =
            std::str::from_utf8(sig_raw).map_err(|_| UpdaterError::InvalidSignatureFormat)?;
        decode_base64(sig_text).ok_or(UpdaterError::InvalidSignatureFormat)?
    };
    let arr: [u8; SIGNATURE_LENGTH] = sig_bytes
        .try_into()
        .map_err(|_| UpdaterError::InvalidSignatureFormat)?;
    Ok(Signature::from_bytes(&arr))
}

/// Verify `manifest_bytes` against `sig_raw` using up to 2 embedded public keys (supports key rotation).
pub fn verify_manifest_signature_with_keys(
    manifest_bytes: &[u8],
    sig_raw: &[u8],
    public_keys: &[String],
) -> Result<(), UpdaterError> {
    if public_keys.is_empty() {
        return Err(UpdaterError::InvalidPublicKey);
    }
    let signature = decode_signature(sig_raw)?;
    for key_str in public_keys {
        if let Ok(vk) = decode_verifying_key(key_str)
            && vk.verify_strict(manifest_bytes, &signature).is_ok()
        {
            return Ok(());
        }
    }
    Err(UpdaterError::SignatureInvalid)
}

/// Load or generate a persistent random rollout bucket (0..=99) stored once per install.
/// Never transmitted over the network.
pub fn load_or_create_rollout_bucket(updater_dir: &Path) -> Result<u8, UpdaterError> {
    let bucket_path = updater_dir.join("rollout-bucket");
    if let Ok(raw) = fs::read_to_string(&bucket_path)
        && let Ok(val) = raw.trim().parse::<u8>()
        && val < 100
    {
        return Ok(val);
    }

    // Rejection sampling on [0, 200) for uniform 0..=99 distribution.
    let mut byte = [0u8; 1];
    let bucket = loop {
        getrandom::fill(&mut byte)
            .map_err(|e| UpdaterError::Io(io::Error::other(e.to_string())))?;
        if byte[0] < 200 {
            break byte[0] % 100;
        }
    };
    atomic_write_bytes(&bucket_path, format!("{bucket}\n").as_bytes())?;
    Ok(bucket)
}

fn validate_safe_version_dir_name(version: &str) -> Result<(), UpdaterError> {
    ipc_validate_version_dir(version).map_err(UpdaterError::from)
}

fn is_zip_file(path: &Path) -> bool {
    let mut buf = [0u8; 4];
    if let Ok(mut f) = File::open(path)
        && f.read_exact(&mut buf).is_ok()
    {
        return &buf == b"PK\x03\x04" || &buf == b"PK\x05\x06";
    }
    false
}

/// Safely extract a zip update payload into `dest_dir`, enforcing Plan 1.10 limits,
/// path traversal checks, and symlink rejection.
pub fn extract_update_zip_safely(archive_path: &Path, dest_dir: &Path) -> Result<(), UpdaterError> {
    let file = File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| UpdaterError::ArchiveExtract(format!("invalid zip archive: {e}")))?;

    if archive.len() > MAX_UPDATE_EXTRACT_FILES {
        return Err(UpdaterError::ArchiveExtract(format!(
            "archive exceeds maximum file count ({MAX_UPDATE_EXTRACT_FILES})"
        )));
    }

    fs::create_dir_all(dest_dir)?;
    let canonical_dest = fs::canonicalize(dest_dir)?;

    let mut total_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut seen_entries_lower = HashSet::new();

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| UpdaterError::ArchiveExtract(format!("zip entry error: {e}")))?;

        let raw_name = entry
            .name()
            .map_err(|e| UpdaterError::ArchiveExtract(format!("invalid zip entry name: {e}")))?
            .into_owned();
        let is_symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170000) == 0o120000);

        let validated_rel =
            validate_archive_entry_path(&raw_name, is_symlink, false, &mut seen_entries_lower)
                .map_err(|e| UpdaterError::ArchiveExtract(e.to_string()))?;

        let mut target_path = canonical_dest.clone();
        for comp in validated_rel.components() {
            if let Component::Normal(part) = comp {
                target_path.push(part);
            } else {
                return Err(UpdaterError::ArchiveExtract(
                    "invalid path component in archive".to_string(),
                ));
            }
        }

        if entry.is_dir() {
            fs::create_dir_all(&target_path)?;
            continue;
        }

        file_count = file_count.saturating_add(1);
        if file_count > MAX_UPDATE_EXTRACT_FILES {
            return Err(UpdaterError::ArchiveExtract(
                "archive file count limit exceeded".to_string(),
            ));
        }

        if entry.size() > MAX_UPDATE_SINGLE_FILE_BYTES {
            return Err(UpdaterError::ArchiveExtract(
                "archive single file size limit exceeded".to_string(),
            ));
        }

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut out_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target_path)?;
        let mut buf = [0u8; 32 * 1024];
        let mut entry_written: u64 = 0;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            entry_written = entry_written.saturating_add(n as u64);
            total_bytes = total_bytes.saturating_add(n as u64);
            if entry_written > MAX_UPDATE_SINGLE_FILE_BYTES
                || total_bytes > MAX_UPDATE_EXTRACT_BYTES
            {
                return Err(UpdaterError::ArchiveExtract(
                    "archive uncompressed size limit exceeded".to_string(),
                ));
            }
            out_file.write_all(&buf[..n])?;
        }
        out_file.sync_all()?;
    }

    Ok(())
}

/// Perform a full Plan 1.6 update check and, when `opts.auto_download` is `true`,
/// stage the verified update into `versions/<new>/`.
///
/// Check order (all required):
/// 1. Build per-app update host allowlist from `manifest_url` + `allowed_hosts` (GitHub
///    asset hosts allowed only when `manifest_url` is on `github.com`).
/// 2. Download `manifest.json` and `manifest.json.sig` via shared downloader (`DownloadKind::Update`).
/// 3. Verify Ed25519 signature over exact manifest bytes with embedded public keys.
/// 4. Parse manifest (`deny_unknown_fields`, <= 64 KB) and verify `appId`, `channel`,
///    `version > installed && version >= minimumSupportedVersion`, not expired & validity <= 30d.
/// 5. Check rollout bucket (`bucket < rolloutPercent`).
/// 6. If `!opts.auto_download`, return `{ available: true, version, notes }` without
///    downloading or staging the payload.
/// 7. Download payload via shared downloader (`download_verified_file_with_hosts`: size + SHA-256).
/// 8. Stage into `versions/<new>.staged/` (safe zip extractor if zip, else copy), rename to
///    `versions/<new>/`, and write `pending_update.json`.
///
/// Any failure cleans up staged artifacts, leaves the installed version untouched, and logs one event.
pub fn check_and_stage_update(
    updater_dir: &Path,
    opts: &UpdateCheckOptions,
) -> Result<UpdateCheckResponse, UpdaterError> {
    if std::env::var("WAVICAL_PORTABLE_UPDATER")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("off"))
    {
        return Err(UpdaterError::Disabled(UpdaterDisabledReason::PortableOff));
    }
    let result = check_and_stage_update_inner(updater_dir, opts);
    if let Err(ref err) = result {
        tracing::warn!(
            target: "wavical.updater",
            event = "updater.check_failed",
            app_id = %opts.app_id,
            channel = %opts.channel,
            reason = %err,
            "update check or staging failed; installed version untouched"
        );
    }
    result
}

fn check_and_stage_update_inner(
    updater_dir: &Path,
    opts: &UpdateCheckOptions,
) -> Result<UpdateCheckResponse, UpdaterError> {
    if opts.manifest_url.trim().is_empty() || opts.public_keys.is_empty() {
        return Err(UpdaterError::NotConfigured);
    }

    let allowed_hosts = build_update_allowed_hosts(&opts.manifest_url, &opts.allowed_hosts)?;
    let sig_url = format!("{}.sig", opts.manifest_url);

    // 1. Download manifest and signature through shared downloader (allowlist + HTTPS + redirects)
    let manifest_bytes = download_bounded_bytes_with_hosts(
        &opts.manifest_url,
        MAX_UPDATE_MANIFEST_BYTES,
        DownloadKind::Update,
        &opts.download_options,
        Some(&allowed_hosts),
    )?;
    let sig_bytes = download_bounded_bytes_with_hosts(
        &sig_url,
        MAX_UPDATE_SIGNATURE_BYTES,
        DownloadKind::Update,
        &opts.download_options,
        Some(&allowed_hosts),
    )?;

    // 2. Signature check over exact manifest bytes with embedded keys
    verify_manifest_signature_with_keys(&manifest_bytes, &sig_bytes, &opts.public_keys)?;

    // 3. Pure schema & policy validation (appId, channel, version > installed, expiry <= 30d, rollout)
    let manifest: UpdateManifest = parse_update_manifest_with_options(
        &manifest_bytes,
        opts.download_options.allow_test_localhost,
    )?;
    let now_unix = match opts.now_unix {
        Some(t) => t,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| UpdaterError::Io(io::Error::other(e.to_string())))?
            .as_secs(),
    };

    // 4. Rollout bucket (generated once per install, never sent anywhere)
    let bucket = load_or_create_rollout_bucket(updater_dir)?;

    if let Err(err) = validate_manifest_for_install(
        &manifest,
        &opts.app_id,
        &opts.channel,
        &opts.installed_version,
        bucket,
        now_unix,
    ) {
        return match err {
            UpdateManifestError::NotNewerVersion { .. }
            | UpdateManifestError::RolloutBucketExcluded { .. } => Ok(UpdateCheckResponse {
                available: false,
                version: None,
                notes: None,
            }),
            other => Err(UpdaterError::Manifest(other)),
        };
    }

    validate_safe_version_dir_name(&manifest.version)?;

    // Check-only mode (`autoDownload: false`): never download or stage the payload.
    if !opts.auto_download {
        tracing::info!(
            target: "wavical.updater",
            event = "updater.available_check_only",
            version = %manifest.version,
            "verified update available (autoDownload is false; payload not downloaded)"
        );
        return Ok(UpdateCheckResponse {
            available: true,
            version: Some(manifest.version),
            notes: Some(manifest.release_notes),
        });
    }

    let versions_dir = updater_dir.join("versions");
    let final_version_dir = versions_dir.join(&manifest.version);
    let pending_path = updater_dir.join("pending_update.json");

    // If this exact version & SHA-256 is already staged on disk, avoid redundant re-download.
    if final_version_dir.is_dir()
        && pending_path.is_file()
        && let Ok(raw_pending) = fs::read(&pending_path)
        && let Ok(existing) = serde_json::from_slice::<PendingUpdateRecord>(&raw_pending)
        && existing.version == manifest.version
        && existing
            .payload_sha256
            .eq_ignore_ascii_case(&manifest.payload_sha256)
    {
        return Ok(UpdateCheckResponse {
            available: true,
            version: Some(manifest.version),
            notes: Some(manifest.release_notes),
        });
    }

    let staged_version_dir = versions_dir.join(format!("{}.staged", manifest.version));
    let downloads_dir = updater_dir.join("downloads");
    fs::create_dir_all(&downloads_dir)?;
    let payload_path = downloads_dir.join(format!("{}.payload", manifest.version));

    // 5. Download payload + verify size & SHA-256 through shared downloader
    if let Err(err) = download_verified_file_with_hosts(
        &manifest.payload_url,
        &payload_path,
        manifest.payload_size,
        &manifest.payload_sha256,
        DownloadKind::Update,
        &opts.download_options,
        Some(&allowed_hosts),
        None,
    ) {
        let _ = fs::remove_file(&payload_path);
        return Err(UpdaterError::Download(err));
    }

    // 6. Stage into versions/<new>.staged/ then atomically rename to versions/<new>/
    if staged_version_dir.exists() {
        let _ = fs::remove_dir_all(&staged_version_dir);
    }

    let stage_result = if is_zip_file(&payload_path) {
        extract_update_zip_safely(&payload_path, &staged_version_dir)
    } else {
        fs::create_dir_all(&staged_version_dir)?;
        fs::copy(&payload_path, staged_version_dir.join("payload.bin"))
            .map(|_| ())
            .map_err(UpdaterError::Io)
    };

    if let Err(err) = stage_result {
        let _ = fs::remove_dir_all(&staged_version_dir);
        let _ = fs::remove_file(&payload_path);
        return Err(err);
    }

    if final_version_dir.exists() {
        let _ = fs::remove_dir_all(&final_version_dir);
    }
    if let Err(err) = fs::rename(&staged_version_dir, &final_version_dir) {
        let _ = fs::remove_dir_all(&staged_version_dir);
        let _ = fs::remove_file(&payload_path);
        return Err(UpdaterError::Io(err));
    }
    let _ = fs::remove_file(&payload_path);

    let pending = PendingUpdateRecord {
        version: manifest.version.clone(),
        release_notes: manifest.release_notes.clone(),
        payload_sha256: manifest.payload_sha256,
    };
    let pending_json = serde_json::to_vec_pretty(&pending)?;
    atomic_write_bytes(&pending_path, &pending_json)?;

    tracing::info!(
        target: "wavical.updater",
        event = "updater.staged",
        version = %manifest.version,
        "verified update staged and ready"
    );

    Ok(UpdateCheckResponse {
        available: true,
        version: Some(manifest.version),
        notes: Some(manifest.release_notes),
    })
}

/// Apply an already-verified pending update by atomically switching `previous` and `current`
/// pointer files while keeping the previous version on disk.
pub fn apply_pending_update(updater_dir: &Path) -> Result<String, UpdaterError> {
    apply_pending_update_state(updater_dir).map_err(UpdaterError::from)
}

/// Spawn the validated stable launcher executable so the newly applied update starts cleanly.
pub fn restart_via_launcher(launcher_exe: &Path) -> Result<(), UpdaterError> {
    if !launcher_exe.is_file() {
        return Err(UpdaterError::RestartFailed(
            "launcher executable does not exist".to_string(),
        ));
    }
    let mut cmd = Command::new(launcher_exe);
    if let Some(parent) = launcher_exe.parent() {
        cmd.current_dir(parent);
    }
    cmd.spawn()
        .map_err(|e| UpdaterError::RestartFailed(e.to_string()))?;
    tracing::info!(
        target: "wavical.updater",
        event = "updater.restarting_via_launcher",
        "Spawned validated launcher executable to complete update restart"
    );
    Ok(())
}

/// Build [`UpdateCheckOptions`] from a [`crate::WindowConfig`] if the updater is eligible.
/// Never falls back to `%LOCALAPPDATA%\<window_id>` or `"0.0.0"`.
pub fn build_check_options_from_config(
    config: &crate::WindowConfig,
    force_download: bool,
) -> Result<(PathBuf, UpdateCheckOptions), UpdaterError> {
    match evaluate_updater_eligibility(
        config.updater_config.as_ref(),
        config.updater_dir.as_deref(),
        config.installed_version.as_deref(),
    ) {
        UpdaterEligibility::Active => {}
        UpdaterEligibility::Disabled(UpdaterDisabledReason::NotConfigured) => {
            return Err(UpdaterError::NotConfigured);
        }
        UpdaterEligibility::Disabled(reason) => {
            return Err(UpdaterError::Disabled(reason));
        }
    }

    let cfg = config
        .updater_config
        .as_ref()
        .ok_or(UpdaterError::NotConfigured)?;
    let updater_dir = config.updater_dir.clone().ok_or(UpdaterError::Disabled(
        UpdaterDisabledReason::UnknownInstallDir,
    ))?;
    let installed_version = config
        .installed_version
        .clone()
        .ok_or(UpdaterError::Disabled(
            UpdaterDisabledReason::UnknownInstallDir,
        ))?;
    let manifest_url = cfg
        .manifest_url
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or(UpdaterError::NotConfigured)?;

    Ok((
        updater_dir,
        UpdateCheckOptions {
            app_id: config.window_id.clone(),
            installed_version,
            channel: cfg.channel.clone(),
            manifest_url,
            allowed_hosts: cfg.allowed_hosts.clone(),
            public_keys: cfg.public_keys.clone(),
            auto_download: force_download || cfg.auto_download,
            download_options: config.updater_download_options.unwrap_or_default(),
            now_unix: None,
        },
    ))
}

/// Execute `updater.check` using the active install's validated `updater_dir`,
/// `installed_version`, and `updater_config` (safe to call off the UI thread).
pub fn execute_updater_check_ipc(
    request_id: u64,
    config: &crate::WindowConfig,
    op_lock: Option<&Mutex<()>>,
) -> wavical_ipc::Response {
    let _guard = op_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
    let (updater_dir, opts) = match build_check_options_from_config(config, false) {
        Ok(v) => v,
        Err(_) => {
            return wavical_ipc::Response::error(request_id, wavical_ipc::GENERIC_HANDLER_ERROR);
        }
    };

    match check_and_stage_update(&updater_dir, &opts) {
        Ok(res) => match serde_json::to_value(res) {
            Ok(val) => wavical_ipc::Response::success(request_id, val),
            Err(_) => wavical_ipc::Response::error(request_id, wavical_ipc::GENERIC_HANDLER_ERROR),
        },
        Err(_) => wavical_ipc::Response::error(request_id, wavical_ipc::GENERIC_HANDLER_ERROR),
    }
}

/// Execute `updater.apply` using the active install's validated `updater_dir`,
/// staging first when `autoDownload` is `false` and no pending update is staged yet.
/// Returns `(ipc_response, Some(applied_version))` on success.
pub fn execute_updater_apply_ipc(
    request_id: u64,
    config: &crate::WindowConfig,
    op_lock: Option<&Mutex<()>>,
) -> (wavical_ipc::Response, Option<String>) {
    let _guard = op_lock.map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
    let (updater_dir, opts) = match build_check_options_from_config(config, true) {
        Ok(v) => v,
        Err(_) => {
            return (
                wavical_ipc::Response::error(request_id, wavical_ipc::GENERIC_HANDLER_ERROR),
                None,
            );
        }
    };

    let auto_download = config
        .updater_config
        .as_ref()
        .is_some_and(|cfg| cfg.auto_download);

    if !updater_dir.join("pending_update.json").is_file() && !auto_download {
        match check_and_stage_update(&updater_dir, &opts) {
            Ok(resp) if resp.available => {}
            _ => {
                return (
                    wavical_ipc::Response::error(request_id, wavical_ipc::GENERIC_HANDLER_ERROR),
                    None,
                );
            }
        }
    }

    match apply_pending_update(&updater_dir) {
        Ok(version) => {
            let restarting = config.launcher_exe.is_some();
            (
                wavical_ipc::Response::success(
                    request_id,
                    serde_json::json!({
                        "applied": true,
                        "version": version,
                        "restarting": restarting,
                    }),
                ),
                Some(version),
            )
        }
        Err(_) => (
            wavical_ipc::Response::error(request_id, wavical_ipc::GENERIC_HANDLER_ERROR),
            None,
        ),
    }
}

/// Optional callback invoked after each scheduled update check completes.
pub type ScheduledCheckCallback =
    Arc<dyn Fn(&Result<UpdateCheckResponse, UpdaterError>) + Send + Sync>;

/// Background periodic update-check scheduler (R3 #2).
///
/// Starts shortly after a healthy start (`initial_delay`), then re-checks on
/// `checkIntervalHours` (`interval`) on a dedicated background thread until stopped.
pub struct UpdaterScheduler {
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl UpdaterScheduler {
    /// Start the background check thread using a shared operation lock so scheduled
    /// checks never race with manual `updater.check` or `updater.apply`.
    pub fn start(
        updater_dir: PathBuf,
        opts: UpdateCheckOptions,
        initial_delay: Duration,
        interval: Duration,
        op_lock: Arc<Mutex<()>>,
    ) -> Self {
        Self::start_with_callback(updater_dir, opts, initial_delay, interval, op_lock, None)
    }

    /// Start the background check thread with an optional observation callback invoked
    /// after each check attempt.
    pub fn start_with_callback(
        updater_dir: PathBuf,
        opts: UpdateCheckOptions,
        initial_delay: Duration,
        interval: Duration,
        op_lock: Arc<Mutex<()>>,
        on_check: Option<ScheduledCheckCallback>,
    ) -> Self {
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let bg_signal = Arc::clone(&stop_signal);

        let handle = thread::Builder::new()
            .name("wavical-updater-scheduler".to_string())
            .spawn(move || {
                let wait_or_stop = |dur: Duration| -> bool {
                    let (lock, cvar) = &*bg_signal;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        return true;
                    }
                    if dur.is_zero() {
                        return false;
                    }
                    let (guard, _) = cvar
                        .wait_timeout(guard, dur)
                        .unwrap_or_else(|e| e.into_inner());
                    *guard
                };

                if wait_or_stop(initial_delay) {
                    return;
                }

                loop {
                    let res = {
                        let _op = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                        check_and_stage_update(&updater_dir, &opts)
                    };
                    match &res {
                        Ok(resp) => {
                            tracing::info!(
                                target: "wavical.updater",
                                event = "updater.scheduled_check",
                                available = resp.available,
                                version = resp.version.as_deref().unwrap_or("none"),
                                auto_download = opts.auto_download,
                                "Scheduled background update check completed"
                            );
                        }
                        Err(err) => {
                            tracing::debug!(
                                target: "wavical.updater",
                                event = "updater.scheduled_check_error",
                                reason = %err,
                                "Scheduled background update check did not find a staged update"
                            );
                        }
                    }
                    if let Some(ref cb) = on_check {
                        cb(&res);
                    }
                    if wait_or_stop(interval) {
                        return;
                    }
                }
            })
            .ok();

        Self {
            stop_signal,
            handle,
        }
    }

    /// Signal the background thread to exit and wait for it to finish.
    pub fn stop(&mut self) {
        let (lock, cvar) = &*self.stop_signal;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for UpdaterScheduler {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Prepare the application version to launch, applying any pending update first, and
/// automatically rolling back to `previous` if the newly applied version exceeds the
/// 2-failure health-check limit.
pub fn prepare_launch(
    updater_dir: &Path,
    fallback_version: &str,
) -> Result<LaunchTarget, UpdaterError> {
    prepare_launch_state(updater_dir, fallback_version).map_err(UpdaterError::from)
}

/// Mark the currently running version as healthy (called when the app reports "ready").
pub fn mark_app_ready(updater_dir: &Path, version: &str) -> Result<(), UpdaterError> {
    mark_app_ready_state(updater_dir, version).map_err(UpdaterError::from)
}

/// Undo a pending launch strike when the launch did not fail (clean quick close or offline remote app).
pub fn excuse_launch(updater_dir: &Path, version: &str) -> Result<(), UpdaterError> {
    excuse_launch_state(updater_dir, version).map_err(UpdaterError::from)
}

/// Execute a `test-hooks`-only headless R3 updater scenario through the real launcher
/// and production updater code paths. Never compiled into production `wavical-shell`.
#[cfg(feature = "test-hooks")]
pub fn maybe_run_test_hooks_updater_scenario(config: &crate::WindowConfig) -> Result<bool, String> {
    let Ok(scenario_raw) = std::env::var(TEST_UPDATER_SCENARIO_ENV) else {
        return Ok(false);
    };
    let scenario = scenario_raw.trim();
    if scenario.is_empty() {
        return Ok(false);
    }

    let mut effective_cfg = config.clone();
    if let Ok(override_url) = std::env::var(TEST_UPDATER_MANIFEST_URL_OVERRIDE_ENV)
        && !override_url.trim().is_empty()
    {
        if let Some(ref mut upd) = effective_cfg.updater_config {
            upd.manifest_url = Some(override_url.trim().to_string());
        }
        effective_cfg.updater_download_options = Some(DownloadOptions {
            allow_test_localhost: true,
            skip_disk_check: true,
        });
    }

    let write_report = |val: &serde_json::Value| -> Result<(), String> {
        let Ok(out_raw) = std::env::var(TEST_UPDATER_RESULT_ENV) else {
            return Ok(());
        };
        let trimmed = out_raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let out_path = PathBuf::from(trimmed);
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(val).map_err(|e| e.to_string())?;
        let tmp = out_path.with_extension("json.tmp");
        fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &out_path).map_err(|e| e.to_string())?;
        Ok(())
    };

    let eligibility = evaluate_updater_eligibility(
        effective_cfg.updater_config.as_ref(),
        effective_cfg.updater_dir.as_deref(),
        effective_cfg.installed_version.as_deref(),
    );
    let disabled_reason = match eligibility {
        UpdaterEligibility::Active => None,
        UpdaterEligibility::Disabled(reason) => {
            log_updater_disabled_once(reason, &effective_cfg.window_id);
            Some(reason.to_string())
        }
    };

    // Mark current version ready when running a healthy scenario
    if let (Some(dir), Some(ver)) = (
        effective_cfg.updater_dir.as_deref(),
        effective_cfg.installed_version.as_deref(),
    ) && is_updater_dir_writable(dir)
    {
        let _ = mark_app_ready(dir, ver);
    }

    match scenario {
        "boot-ready" => {
            write_report(&serde_json::json!({
                "scenario": scenario,
                "installedVersion": effective_cfg.installed_version,
                "updaterDir": effective_cfg.updater_dir.as_ref().map(|p| p.display().to_string()),
                "launcherExe": effective_cfg.launcher_exe.as_ref().map(|p| p.display().to_string()),
                "active": eligibility == UpdaterEligibility::Active,
                "disabledReason": disabled_reason,
            }))?;
            Ok(true)
        }
        "capability-check" => {
            let registry = wavical_ipc::HandlerRegistry::with_core_handlers();
            let uri: wry::http::Uri = "wavical://localhost/index.html"
                .parse()
                .map_err(|e| format!("invalid uri: {e}"))?;
            let ping_resp = crate::process_ipc_message(
                &uri,
                r#"{"id":1,"method":"core.ping","params":null}"#,
                &effective_cfg,
                &registry,
            )
            .map_err(|e| format!("core.ping error: {e}"))?;
            let echo_resp = crate::process_ipc_message(
                &uri,
                r#"{"id":2,"method":"core.echo","params":{"msg":"blocked"}}"#,
                &effective_cfg,
                &registry,
            )
            .map_err(|e| format!("core.echo error: {e}"))?;
            write_report(&serde_json::json!({
                "scenario": scenario,
                "installedVersion": effective_cfg.installed_version,
                "grantedPing": ping_resp,
                "deniedEcho": echo_resp,
                "grantedCapabilities": effective_cfg.capabilities.granted_list(),
            }))?;
            Ok(true)
        }
        "scheduled-check" => {
            let initial_ms = std::env::var(TEST_UPDATER_INITIAL_DELAY_MS_ENV)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(50);
            let interval_ms = std::env::var(TEST_UPDATER_INTERVAL_MS_ENV)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(150);

            let mut checks_completed: u64 = 0;
            let mut last_ok: Option<UpdateCheckResponse> = None;
            let mut last_err: Option<String> = None;

            if eligibility == UpdaterEligibility::Active
                && let Ok((updater_dir, opts)) =
                    build_check_options_from_config(&effective_cfg, false)
            {
                let state = Arc::new((
                    Mutex::new((0u64, None::<UpdateCheckResponse>, None::<String>)),
                    Condvar::new(),
                ));
                let cb_state = Arc::clone(&state);
                let cb = Arc::new(move |res: &Result<UpdateCheckResponse, UpdaterError>| {
                    let (lock, cvar) = &*cb_state;
                    if let Ok(mut guard) = lock.lock() {
                        guard.0 += 1;
                        match res {
                            Ok(r) => {
                                guard.1 = Some(r.clone());
                                guard.2 = None;
                            }
                            Err(e) => {
                                guard.2 = Some(e.to_string());
                            }
                        }
                        cvar.notify_all();
                    }
                });

                let op_lock = Arc::new(Mutex::new(()));
                let mut scheduler = UpdaterScheduler::start_with_callback(
                    updater_dir,
                    opts,
                    Duration::from_millis(initial_ms),
                    Duration::from_millis(interval_ms),
                    op_lock,
                    Some(cb),
                );

                // Wait for 2 scheduled checks (initial + 1 interval) with a 10s safety cap
                let (lock, cvar) = &*state;
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                while guard.0 < 2 {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (g, _) = cvar
                        .wait_timeout(guard, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = g;
                }
                checks_completed = guard.0;
                last_ok = guard.1.clone();
                last_err = guard.2.clone();
                drop(guard);
                scheduler.stop();
            }

            let pending_exists = effective_cfg
                .updater_dir
                .as_ref()
                .is_some_and(|d| d.join("pending_update.json").is_file());
            write_report(&serde_json::json!({
                "scenario": scenario,
                "installedVersion": effective_cfg.installed_version,
                "active": eligibility == UpdaterEligibility::Active,
                "disabledReason": disabled_reason,
                "checksCompleted": checks_completed,
                "lastOk": last_ok,
                "lastError": last_err,
                "pendingExists": pending_exists,
            }))?;
            Ok(true)
        }
        "manual-check" => {
            let op_lock = Arc::new(Mutex::new(()));
            let cfg_clone = effective_cfg.clone();
            let lock_clone = Arc::clone(&op_lock);
            let dispatch_start = std::time::Instant::now();
            let handle =
                thread::spawn(move || execute_updater_check_ipc(1, &cfg_clone, Some(&lock_clone)));
            let dispatch_ms = dispatch_start.elapsed().as_millis();
            let resp = handle
                .join()
                .map_err(|_| "manual-check worker panicked".to_string())?;
            let pending_exists = effective_cfg
                .updater_dir
                .as_ref()
                .is_some_and(|d| d.join("pending_update.json").is_file());
            write_report(&serde_json::json!({
                "scenario": scenario,
                "installedVersion": effective_cfg.installed_version,
                "active": eligibility == UpdaterEligibility::Active,
                "disabledReason": disabled_reason,
                "dispatchMs": dispatch_ms,
                "response": resp,
                "pendingExists": pending_exists,
            }))?;
            Ok(true)
        }
        "apply-and-restart" => {
            let op_lock = Arc::new(Mutex::new(()));
            // Check first if not already staged and autoDownload is true
            if eligibility == UpdaterEligibility::Active
                && effective_cfg
                    .updater_dir
                    .as_ref()
                    .is_some_and(|d| !d.join("pending_update.json").is_file())
                && effective_cfg
                    .updater_config
                    .as_ref()
                    .is_some_and(|c| c.auto_download)
            {
                let _ = execute_updater_check_ipc(1, &effective_cfg, Some(&op_lock));
            }
            let (resp, applied_version) =
                execute_updater_apply_ipc(2, &effective_cfg, Some(&op_lock));

            let mut restarted = false;
            if applied_version.is_some()
                && let Some(ref launcher) = effective_cfg.launcher_exe
            {
                // Spawn real launcher so the new version boots!
                // Switch child scenario to "boot-ready" so restarted new version reports its version.
                let mut cmd = Command::new(launcher);
                if let Some(parent) = launcher.parent() {
                    cmd.current_dir(parent);
                }
                cmd.env(TEST_UPDATER_SCENARIO_ENV, "boot-ready");
                cmd.spawn()
                    .map_err(|e| format!("failed to restart via launcher: {e}"))?;
                restarted = true;
            }

            write_report(&serde_json::json!({
                "scenario": scenario,
                "installedVersion": effective_cfg.installed_version,
                "active": eligibility == UpdaterEligibility::Active,
                "disabledReason": disabled_reason,
                "response": resp,
                "appliedVersion": applied_version,
                "restarted": restarted,
            }))?;
            Ok(true)
        }
        other => Err(format!("unknown {TEST_UPDATER_SCENARIO_ENV}='{other}'")),
    }
}

#[cfg(test)]
mod eligibility_and_policy_tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_updater_cfg(portable: PortableUpdaterMode) -> UpdaterConfig {
        UpdaterConfig {
            enabled: true,
            manifest_url: Some("https://updates.example.com/manifest.json".to_string()),
            allowed_hosts: Vec::new(),
            public_keys: vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string()],
            channel: "stable".to_string(),
            check_interval_hours: 24,
            auto_download: true,
            portable,
        }
    }

    #[test]
    fn test_unknown_updater_dir_disables_updater_without_localappdata_fallback() {
        let cfg = sample_updater_cfg(PortableUpdaterMode::Off);
        assert_eq!(
            evaluate_updater_eligibility(Some(&cfg), None, Some("1.0.0")),
            UpdaterEligibility::Disabled(UpdaterDisabledReason::UnknownInstallDir)
        );
        assert_eq!(
            evaluate_updater_eligibility(Some(&cfg), Some(Path::new(".")), None),
            UpdaterEligibility::Disabled(UpdaterDisabledReason::UnknownInstallDir)
        );
    }

    #[test]
    fn test_portable_off_vs_in_place_and_per_machine_and_readonly_eligibility() {
        let dir = tempdir().unwrap();
        let install_root = dir.path().join("install");
        let updater_dir = install_root.join("updater");
        fs::create_dir_all(updater_dir.join("versions")).unwrap();
        fs::write(updater_dir.join("current"), "1.0.0\n").unwrap();

        let cfg_off = sample_updater_cfg(PortableUpdaterMode::Off);
        let cfg_in_place = sample_updater_cfg(PortableUpdaterMode::InPlace);

        // Normal per-user writable install -> Active
        assert_eq!(
            evaluate_updater_eligibility(Some(&cfg_off), Some(&updater_dir), Some("1.0.0")),
            UpdaterEligibility::Active
        );

        // Portable flag + off -> Disabled(PortableOff)
        fs::write(install_root.join("portable.flag"), b"").unwrap();
        assert_eq!(
            evaluate_updater_eligibility(Some(&cfg_off), Some(&updater_dir), Some("1.0.0")),
            UpdaterEligibility::Disabled(UpdaterDisabledReason::PortableOff)
        );

        // Portable flag + in-place -> Active
        assert_eq!(
            evaluate_updater_eligibility(Some(&cfg_in_place), Some(&updater_dir), Some("1.0.0")),
            UpdaterEligibility::Active
        );
        let _ = fs::remove_file(install_root.join("portable.flag"));

        // Per-machine flag -> Disabled(PerMachineInstall)
        fs::write(install_root.join("per-machine.flag"), b"").unwrap();
        assert_eq!(
            evaluate_updater_eligibility(Some(&cfg_off), Some(&updater_dir), Some("1.0.0")),
            UpdaterEligibility::Disabled(UpdaterDisabledReason::PerMachineInstall)
        );
        let _ = fs::remove_file(install_root.join("per-machine.flag"));

        // Read-only current pointer -> Disabled(ReadOnlyInstall)
        let current_path = updater_dir.join("current");
        let mut perms = fs::metadata(&current_path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&current_path, perms).unwrap();
        assert_eq!(
            evaluate_updater_eligibility(Some(&cfg_off), Some(&updater_dir), Some("1.0.0")),
            UpdaterEligibility::Disabled(UpdaterDisabledReason::ReadOnlyInstall)
        );
        // Restore writable so tempdir cleanup succeeds on Windows
        let mut perms = fs::metadata(&current_path).unwrap().permissions();
        perms.set_readonly(false);
        fs::set_permissions(&current_path, perms).unwrap();
    }
}

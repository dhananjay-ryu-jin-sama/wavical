#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ai::is_reserved_name;
use crate::update_manifest::UpdateHealthState;

/// Monotonic launcher binary/protocol version shared between `wavical-launcher` and `wavical-cli`.
pub const CURRENT_LAUNCHER_VERSION: u64 = 1;

/// Record stored at `updater/versions/<version>/package.json` (Phase 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionPackageRecord {
    pub app_id: String,
    pub version: String,
    pub shell_exe: String,
    pub shell_sha256: String,
    pub shell_version: String,
    pub shell_commit: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_user_model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_state: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_instance: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portable_updater: Option<String>,
}

/// Metadata persisted when an update has been verified and staged in `versions/<version>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingUpdateRecord {
    pub version: String,
    pub release_notes: String,
    pub payload_sha256: String,
}

/// Result of `prepare_launch` describing which version should start and whether rollback occurred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchTarget {
    pub version: String,
    pub version_dir: PathBuf,
    pub rolled_back_from: Option<String>,
}

/// Errors produced by shared launch/pointer preparation (`prepare_launch` / `apply_pending_update`).
#[derive(Debug, Error)]
pub enum LaunchPrepError {
    #[error("no verified pending update is ready to apply")]
    NoPendingUpdate,

    #[error("invalid version directory name")]
    InvalidVersionDirName,

    #[error("version directory escapes versions root")]
    PathEscape,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Atomically write `contents` to `target` using a sibling `.tmp` file and `fs::rename`.
pub fn atomic_write_bytes(target: &Path, contents: &[u8]) -> Result<(), LaunchPrepError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = match target.file_name() {
        Some(n) => format!("{}.tmp", n.to_string_lossy()),
        None => "state.tmp".to_string(),
    };
    let tmp_path = target.with_file_name(tmp_name);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, target)?;
    Ok(())
}

/// Validate a version folder name (single safe path segment under `versions/`).
pub fn validate_safe_version_dir_name(version: &str) -> Result<(), LaunchPrepError> {
    if version.is_empty()
        || version.len() > 64
        || version == "."
        || version == ".."
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version.contains(':')
        || version.contains('\0')
        || version.starts_with('.')
        || version.ends_with('.')
        || version.ends_with(' ')
        || version.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(LaunchPrepError::InvalidVersionDirName);
    }

    let stem = version.split('.').next().unwrap_or(version);
    if is_reserved_name(version) || is_reserved_name(stem) {
        return Err(LaunchPrepError::InvalidVersionDirName);
    }

    let mut comps = Path::new(version).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(LaunchPrepError::InvalidVersionDirName),
    }
}

/// Resolve `versions/<version>` and verify (when `versions/` and the target exist) that
/// canonicalization does not escape `versions/` via symlink or NTFS junction.
pub fn resolve_contained_version_dir(
    updater_dir: &Path,
    version: &str,
) -> Result<PathBuf, LaunchPrepError> {
    validate_safe_version_dir_name(version)?;
    let versions_dir = updater_dir.join("versions");
    let candidate = versions_dir.join(version);

    if versions_dir.exists() && candidate.exists() {
        let canon_versions = fs::canonicalize(&versions_dir)?;
        let canon_candidate = fs::canonicalize(&candidate)?;
        if !canon_candidate.starts_with(&canon_versions) || canon_candidate == canon_versions {
            return Err(LaunchPrepError::PathEscape);
        }
    }

    Ok(candidate)
}

/// Atomically switch `updater/current` to `new_version`, saving the prior valid `current`
/// version to `updater/previous` (if different) and initializing `health.json` so 2-strike
/// rollback protects the newly activated version.
pub fn switch_active_version_state(
    updater_dir: &Path,
    new_version: &str,
) -> Result<(), LaunchPrepError> {
    let new_dir = resolve_contained_version_dir(updater_dir, new_version)?;
    if !new_dir.is_dir() {
        return Err(LaunchPrepError::NoPendingUpdate);
    }

    let current_path = updater_dir.join("current");
    let previous_path = updater_dir.join("previous");
    if let Ok(prev) = fs::read_to_string(&current_path) {
        let prev_trimmed = prev.trim();
        if !prev_trimmed.is_empty()
            && prev_trimmed != new_version
            && validate_safe_version_dir_name(prev_trimmed).is_ok()
        {
            atomic_write_bytes(&previous_path, format!("{prev_trimmed}\n").as_bytes())?;
        }
    }

    atomic_write_bytes(&current_path, format!("{new_version}\n").as_bytes())?;

    let health = UpdateHealthState::new(new_version);
    let health_json = serde_json::to_vec_pretty(&health)?;
    atomic_write_bytes(&updater_dir.join("health.json"), &health_json)?;

    Ok(())
}

/// Apply an already-verified pending update by atomically switching `previous` and `current`
/// pointer files while keeping the previous version on disk.
pub fn apply_pending_update_state(updater_dir: &Path) -> Result<String, LaunchPrepError> {
    let pending_path = updater_dir.join("pending_update.json");
    if !pending_path.is_file() {
        return Err(LaunchPrepError::NoPendingUpdate);
    }
    let pending_bytes = fs::read(&pending_path)?;
    let pending: PendingUpdateRecord = serde_json::from_slice(&pending_bytes)?;
    switch_active_version_state(updater_dir, &pending.version)?;

    let _ = fs::remove_file(&pending_path);

    tracing::info!(
        target: "wavical.updater",
        event = "updater.applied",
        version = %pending.version,
        "switched current pointer to new update version"
    );

    Ok(pending.version)
}

/// Prepare the application version to launch, applying any pending update first, and
/// automatically rolling back to `previous` if the newly applied version exceeds the
/// 2-failure health-check limit.
pub fn prepare_launch_state(
    updater_dir: &Path,
    fallback_version: &str,
) -> Result<LaunchTarget, LaunchPrepError> {
    if updater_dir.join("pending_update.json").is_file() {
        let _ = apply_pending_update_state(updater_dir);
    }

    let current_path = updater_dir.join("current");
    let current_version = match fs::read_to_string(&current_path) {
        Ok(s) if !s.trim().is_empty() => {
            let trimmed = s.trim().to_string();
            validate_safe_version_dir_name(&trimmed)?;
            trimmed
        }
        _ => {
            validate_safe_version_dir_name(fallback_version)?;
            atomic_write_bytes(&current_path, format!("{fallback_version}\n").as_bytes())?;
            fallback_version.to_string()
        }
    };

    let current_dir = resolve_contained_version_dir(updater_dir, &current_version)?;

    let health_path = updater_dir.join("health.json");
    if health_path.is_file()
        && let Ok(raw) = fs::read(&health_path)
        && let Ok(mut health) = serde_json::from_slice::<UpdateHealthState>(&raw)
        && health.active_version == current_version
        && !health.ready
    {
        if health.record_launch_and_should_rollback() {
            let previous_path = updater_dir.join("previous");
            if let Ok(prev_raw) = fs::read_to_string(&previous_path) {
                let prev_ver = prev_raw.trim().to_string();
                if !prev_ver.is_empty()
                    && let Ok(prev_dir) = resolve_contained_version_dir(updater_dir, &prev_ver)
                    && prev_dir.is_dir()
                {
                    atomic_write_bytes(&current_path, format!("{prev_ver}\n").as_bytes())?;
                    let mut restored = UpdateHealthState::new(&prev_ver);
                    restored.mark_ready();
                    let restored_json = serde_json::to_vec_pretty(&restored)?;
                    atomic_write_bytes(&health_path, &restored_json)?;

                    tracing::warn!(
                        target: "wavical.updater",
                        event = "updater.rollback",
                        failed_version = %current_version,
                        restored_version = %prev_ver,
                        "rolled back update after repeated health-check failures"
                    );

                    return Ok(LaunchTarget {
                        version: prev_ver,
                        version_dir: prev_dir,
                        rolled_back_from: Some(current_version),
                    });
                }
            }
        }
        let updated_json = serde_json::to_vec_pretty(&health)?;
        atomic_write_bytes(&health_path, &updated_json)?;
    }

    Ok(LaunchTarget {
        version: current_version,
        version_dir: current_dir,
        rolled_back_from: None,
    })
}

/// Mark the currently running version as healthy (called when the app reports "ready").
pub fn mark_app_ready_state(updater_dir: &Path, version: &str) -> Result<(), LaunchPrepError> {
    validate_safe_version_dir_name(version)?;
    let health_path = updater_dir.join("health.json");
    let mut state = if health_path.is_file() {
        let raw = fs::read(&health_path)?;
        serde_json::from_slice::<UpdateHealthState>(&raw)
            .unwrap_or_else(|_| UpdateHealthState::new(version))
    } else {
        UpdateHealthState::new(version)
    };
    state.active_version = version.to_string();
    state.mark_ready();
    let json = serde_json::to_vec_pretty(&state)?;
    atomic_write_bytes(&health_path, &json)?;
    Ok(())
}

/// Undo a single pending launch failure strike for `version` when the launch did not fail
/// (for example, clean user close before the readiness timer elapsed, or an offline
/// `remoteUrl` launch), while leaving `ready == false` until a verified healthy run occurs.
pub fn excuse_launch_state(updater_dir: &Path, version: &str) -> Result<(), LaunchPrepError> {
    validate_safe_version_dir_name(version)?;
    let health_path = updater_dir.join("health.json");
    if !health_path.is_file() {
        return Ok(());
    }
    let raw = fs::read(&health_path)?;
    let Ok(mut state) = serde_json::from_slice::<UpdateHealthState>(&raw) else {
        return Ok(());
    };
    if state.active_version != version || state.ready {
        return Ok(());
    }
    state.excuse_clean_launch();
    let json = serde_json::to_vec_pretty(&state)?;
    atomic_write_bytes(&health_path, &json)?;
    Ok(())
}

/// Return `true` only when it is safe to prune older version directories on disk:
/// - No `health.json` exists (fresh baseline install, not a pending unverified upgrade), OR
/// - `health.json` parses cleanly and either marks `current_version` as `ready == true`
///   or tracks a different version.
///
/// Fails closed (`false`) if `health.json` exists for `current_version` with `ready == false`
/// or if `health.json` is unreadable/corrupt.
#[must_use]
pub fn is_version_marked_ready_state(updater_dir: &Path, current_version: &str) -> bool {
    let health_path = updater_dir.join("health.json");
    if !health_path.is_file() {
        return true;
    }
    let Ok(raw) = fs::read(&health_path) else {
        return false;
    };
    let Ok(state) = serde_json::from_slice::<UpdateHealthState>(&raw) else {
        return false;
    };
    if state.active_version == current_version {
        state.ready
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pointer_traversal_and_unsafe_version_dir_rejected() {
        let base = std::env::temp_dir().join(format!("wavical-ipc-ptr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let updater_dir = base.join("updater");
        let versions_dir = updater_dir.join("versions");
        fs::create_dir_all(&versions_dir).unwrap();
        let evil_dir = base.join("evil");
        fs::create_dir_all(&evil_dir).unwrap();

        for bad in &[
            r"..\..\evil",
            "../evil",
            r"C:\Windows\System32",
            r"\\server\share\evil",
            "CON",
            "1.0.0:stream",
        ] {
            assert!(
                validate_safe_version_dir_name(bad).is_err(),
                "must reject unsafe version dir name '{bad}'"
            );
            assert!(
                resolve_contained_version_dir(&updater_dir, bad).is_err(),
                "must reject traversal/unsafe path '{bad}'"
            );
        }

        assert!(resolve_contained_version_dir(&updater_dir, "1.0.0").is_ok());
        let _ = fs::remove_dir_all(&base);
    }
}

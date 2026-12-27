#![forbid(unsafe_code)]

//! Unified `WindowConfig` builder shared by both `wavical-shell` (packaged apps)
//! and `wavical-shell-dev` (development sessions).
//!
//! Security invariants:
//! - Both `dev` and packaged apps construct `WindowConfig` through the single
//!   [`build_window_config`] function with explicit field initialization (no
//!   `..Default::default()`), preventing configuration drift.
//! - Packaged apps load settings strictly from `wavical-manifest.json` via the
//!   single strict parser [`wavical_config::parse_wavical_manifest`] (`deny_unknown_fields`).
//! - Command-line arguments and `WAVICAL_*` environment variables cannot add
//!   capabilities or loosen any setting in packaged apps.
//! - A missing, unreadable, malformed, or invalid manifest (including missing or
//!   invalid `mode`) fails closed to `ultra-safe` with zero capabilities.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use wavical_config::{
    DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, RuntimeSettings, WavicalManifest,
    parse_wavical_manifest,
};
use wavical_ipc::Capabilities;
use wavical_netpolicy::NetworkMode;

use crate::WindowConfig;
use crate::net_policy::{
    self, ShellNetworkPolicy, parse_network_mode, resolve_network_policy_from_parsed_manifest,
    resolve_shell_network_policy_with_options,
};

/// Test-hooks-only environment variable causing a test-hooks shell build to dump
/// its resolved `WindowConfig` snapshot JSON to the specified path and exit 0.
/// Never compiled into the production `wavical-shell` binary.
#[cfg(feature = "test-hooks")]
pub const TEST_DUMP_WINDOW_CONFIG_ENV: &str = "WAVICAL_TEST_DUMP_WINDOW_CONFIG";

/// Standard allowed virtual origins for Wavical local webview documents.
pub fn default_allowed_origins() -> Vec<String> {
    vec![
        "http://wavical.localhost".to_string(),
        "wavical://localhost".to_string(),
        "https://wavical.localhost".to_string(),
    ]
}

/// Derive the installed `updater/` directory when `asset_root` matches the locked
/// Phase 5 layout (`<install_root>/updater/versions/<version>/app`).
#[must_use]
pub fn derive_packaged_updater_dir(asset_root: &Path) -> Option<PathBuf> {
    let version_dir = asset_root.parent()?;
    if !version_dir.join("package.json").is_file() {
        return None;
    }
    let versions_dir = version_dir.parent()?;
    if versions_dir.file_name().and_then(|n| n.to_str()) != Some("versions") {
        return None;
    }
    let updater_dir = versions_dir.parent()?;
    if updater_dir.file_name().and_then(|n| n.to_str()) != Some("updater") {
        return None;
    }
    if !updater_dir.is_dir() {
        return None;
    }
    Some(updater_dir.to_path_buf())
}

/// Common validated input to [`build_window_config`] shared by both `dev` and
/// `packaged` shells.
#[derive(Debug, Clone)]
pub struct WindowConfigInput {
    pub asset_root: PathBuf,
    pub project_root: Option<PathBuf>,
    pub is_dev_command: bool,
    pub app_id: String,
    pub installed_version: Option<String>,
    pub granted_capabilities: Vec<String>,
    pub runtime_settings: RuntimeSettings,
    pub network_mode: Option<String>,
    pub dev_url: Option<String>,
    pub remote_url: Option<String>,
    pub external_links: Option<String>,
    pub record: bool,
    pub updater_dir: Option<PathBuf>,
    /// Validated build manifest loaded for packaged apps (always `None` in dev,
    /// and `None` on fail-closed missing/invalid manifest in packaged apps).
    pub parsed_manifest: Option<(PathBuf, WavicalManifest)>,
    #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
    pub remote_debugging_port: Option<u16>,
    #[cfg(feature = "test-hooks")]
    pub test_proxy: Option<String>,
    #[cfg(feature = "test-hooks")]
    pub test_spki: Option<String>,
}

impl WindowConfigInput {
    /// Fail-closed packaged input: `ultra-safe` mode with zero capabilities and no
    /// enabled subsystems.
    #[must_use]
    pub fn fail_closed_packaged(asset_root: PathBuf, app_id: String) -> Self {
        Self {
            asset_root,
            project_root: None,
            is_dev_command: false,
            app_id,
            installed_version: None,
            granted_capabilities: Vec::new(),
            runtime_settings: RuntimeSettings::default(),
            network_mode: None,
            dev_url: None,
            remote_url: None,
            external_links: None,
            record: false,
            updater_dir: None,
            parsed_manifest: None,
            #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
            remote_debugging_port: None,
            #[cfg(feature = "test-hooks")]
            test_proxy: None,
            #[cfg(feature = "test-hooks")]
            test_spki: None,
        }
    }

    /// Load a packaged app's [`WindowConfigInput`] strictly from
    /// `<asset_root>/wavical-manifest.json` using the single strict parser
    /// [`parse_wavical_manifest`].
    ///
    /// Ignores all CLI flags and `WAVICAL_*` environment variables. If the manifest
    /// is missing, unreadable, invalid (including unknown fields), or lacks a valid
    /// `mode`, fails closed to `ultra-safe` with zero capabilities.
    #[must_use]
    pub fn from_packaged_asset_root(asset_root: &Path) -> Self {
        let manifest_path = asset_root.join("wavical-manifest.json");
        if !manifest_path.is_file() {
            tracing::warn!(
                security_event = "manifest_mode_fallback",
                mode = "ultra-safe",
                reason = "wavical-manifest.json not found; falling back to ultra-safe with no capabilities"
            );
            return Self::fail_closed_packaged(asset_root.to_path_buf(), "main".to_string());
        }

        let Ok(raw_bytes) = fs::read(&manifest_path) else {
            tracing::warn!(
                security_event = "manifest_mode_fallback",
                mode = "ultra-safe",
                reason = "failed to read wavical-manifest.json; falling back to ultra-safe with no capabilities"
            );
            return Self::fail_closed_packaged(asset_root.to_path_buf(), "main".to_string());
        };

        let manifest = match parse_wavical_manifest(&raw_bytes) {
            Ok(m) => m,
            Err(err) => {
                tracing::warn!(
                    security_event = "manifest_mode_fallback",
                    mode = "ultra-safe",
                    reason = %err,
                    "invalid wavical-manifest.json; falling back to ultra-safe with no capabilities"
                );
                return Self::fail_closed_packaged(asset_root.to_path_buf(), "main".to_string());
            }
        };

        let Some(mode_str) = manifest.mode.as_deref() else {
            tracing::warn!(
                security_event = "manifest_mode_fallback",
                mode = "ultra-safe",
                reason = "manifest has no mode: app runs in ultra-safe",
                "manifest has no mode: app runs in ultra-safe"
            );
            return Self::fail_closed_packaged(asset_root.to_path_buf(), manifest.app_id);
        };

        if parse_network_mode(mode_str).is_none() {
            tracing::warn!(
                security_event = "manifest_mode_fallback",
                mode = "ultra-safe",
                reason =
                    "manifest has invalid mode; falling back to ultra-safe with no capabilities"
            );
            return Self::fail_closed_packaged(asset_root.to_path_buf(), manifest.app_id);
        }

        let mut granted_capabilities: Vec<String> = manifest
            .capabilities
            .iter()
            .filter_map(|(cap, &allowed)| if allowed { Some(cap.clone()) } else { None })
            .collect();
        granted_capabilities.sort();
        granted_capabilities.dedup();

        let runtime_settings = manifest.runtime_settings.clone().unwrap_or_default();
        let updater_dir = derive_packaged_updater_dir(asset_root);
        let app_id = manifest.app_id.clone();
        let version = manifest.version.clone();

        Self {
            asset_root: asset_root.to_path_buf(),
            project_root: None,
            is_dev_command: false,
            app_id,
            installed_version: Some(version),
            granted_capabilities,
            runtime_settings,
            network_mode: None,
            dev_url: None,
            remote_url: None,
            external_links: None,
            record: false,
            updater_dir,
            parsed_manifest: Some((manifest_path, manifest)),
            #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
            remote_debugging_port: None,
            #[cfg(feature = "test-hooks")]
            test_proxy: None,
            #[cfg(feature = "test-hooks")]
            test_spki: None,
        }
    }
}

/// THE ONE shared constructor that builds [`WindowConfig`] for both `dev` and
/// `packaged` applications so the two paths cannot drift apart.
///
/// Every field of [`WindowConfig`] is initialized explicitly (no `..Default::default()`).
#[must_use]
pub fn build_window_config(input: WindowConfigInput) -> WindowConfig {
    let mut sorted_caps = input.granted_capabilities;
    sorted_caps.sort();
    sorted_caps.dedup();

    let mut capabilities = Capabilities::new();
    for cap in &sorted_caps {
        capabilities.grant(cap.clone());
    }
    let dyn_caps = Arc::new(RwLock::new(capabilities.clone()));

    let mut network_policy = if input.is_dev_command {
        resolve_shell_network_policy_with_options(
            &input.asset_root,
            input.project_root.as_deref(),
            true,
            input.network_mode.as_deref(),
            input.dev_url.as_deref(),
            input.remote_url.as_deref(),
            input.external_links.as_deref(),
            sorted_caps.clone(),
        )
    } else if let Some((ref manifest_path, ref manifest)) = input.parsed_manifest {
        resolve_network_policy_from_parsed_manifest(
            manifest_path,
            manifest,
            None,
            sorted_caps.clone(),
        )
    } else {
        // Missing or invalid manifest -> strictly ultra-safe with zero capabilities.
        ShellNetworkPolicy {
            mode: NetworkMode::UltraSafe,
            is_dev_command: false,
            app_capabilities: Vec::new(),
            ..ShellNetworkPolicy::default()
        }
    };

    if input.is_dev_command && input.record {
        let rec_path = input
            .project_root
            .as_deref()
            .unwrap_or_else(|| Path::new("."))
            .join(".wavical")
            .join("recorded-blocks.json");
        network_policy.recorder = Some(Arc::new(net_policy::BlockRecorder::new(Some(rec_path))));
    }

    let settings = input.runtime_settings;
    let title = settings
        .window_title
        .unwrap_or_else(|| input.app_id.clone());
    let initial_width = Some(settings.window_width.unwrap_or(DEFAULT_WINDOW_WIDTH));
    let initial_height = Some(settings.window_height.unwrap_or(DEFAULT_WINDOW_HEIGHT));
    let persist_state = settings.persist_state.unwrap_or(true);
    let single_instance = settings.single_instance.unwrap_or(true);

    let dialog_filters: HashMap<String, (String, Vec<String>)> = settings
        .dialog_filters
        .into_iter()
        .map(|(k, v)| (k, (v.name, v.extensions)))
        .collect();

    WindowConfig {
        window_id: input.app_id,
        allowed_origins: default_allowed_origins(),
        capabilities,
        custom_csp: None,
        dynamic_capabilities: Some(dyn_caps),
        initial_width,
        initial_height,
        title: Some(title),
        listen_stdin: input.is_dev_command,
        persist_state,
        single_instance,
        tray_icon: settings.tray_icon,
        shortcuts: settings.shortcuts,
        dialog_filters,
        backend_config: settings.backend,
        ai_config: settings.ai,
        project_root: input.project_root,
        backend_service: None,
        asset_root: Some(input.asset_root),
        updater_config: settings.updater,
        installed_version: input.installed_version,
        updater_dir: input.updater_dir,
        updater_download_options: None,
        app_user_model_id: settings.app_user_model_id,
        network_policy,
        #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
        remote_debugging_port: input.remote_debugging_port,
        #[cfg(feature = "test-hooks")]
        test_proxy: input.test_proxy,
        #[cfg(feature = "test-hooks")]
        test_spki: input.test_spki,
    }
}

/// Load a packaged app's [`WindowConfig`] strictly from `<asset_root>/wavical-manifest.json`
/// through [`WindowConfigInput::from_packaged_asset_root`] and [`build_window_config`].
#[must_use]
pub fn load_packaged_window_config(asset_root: &Path) -> WindowConfig {
    let input = WindowConfigInput::from_packaged_asset_root(asset_root);
    build_window_config(input)
}

/// Test-hooks-only serializable snapshot of EVERY [`WindowConfig`] field.
/// Exhaustively destructures [`WindowConfig`] without `..` so any added field
/// must be accounted for at compile time.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowConfigSnapshot {
    pub window_id: String,
    pub allowed_origins: Vec<String>,
    pub capabilities: Vec<String>,
    pub custom_csp: Option<String>,
    pub dynamic_capabilities: Vec<String>,
    pub initial_width: Option<u32>,
    pub initial_height: Option<u32>,
    pub title: Option<String>,
    pub listen_stdin: bool,
    pub persist_state: bool,
    pub single_instance: bool,
    pub tray_icon: Option<String>,
    pub shortcuts: Vec<String>,
    pub dialog_filters: std::collections::BTreeMap<String, (String, Vec<String>)>,
    pub backend_config: Option<wavical_config::BackendConfig>,
    pub ai_config: Option<wavical_config::AiConfig>,
    pub project_root: Option<String>,
    pub has_backend_service: bool,
    pub asset_root: Option<String>,
    pub updater_config: Option<wavical_config::UpdaterConfig>,
    pub installed_version: Option<String>,
    pub updater_dir: Option<String>,
    pub has_updater_download_options: bool,
    pub app_user_model_id: Option<String>,
    pub network_mode: String,
    pub network_is_dev_command: bool,
    pub network_remote_url: Option<String>,
    pub network_remote_url_origin: Option<String>,
    pub network_external_links: String,
    pub network_app_capabilities: Vec<String>,
    pub network_has_allowlist: bool,
    pub network_dev_url_origin: Option<String>,
    pub network_has_manifest_assets: bool,
    pub network_has_recorder: bool,
    #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
    pub remote_debugging_port: Option<u16>,
    pub test_proxy: Option<String>,
    pub test_spki: Option<String>,
}

#[cfg(feature = "test-hooks")]
impl WindowConfigSnapshot {
    /// Capture every field of `config` via exhaustive destructuring (no `..`).
    #[must_use]
    pub fn from_window_config(config: &WindowConfig) -> Self {
        let WindowConfig {
            window_id,
            allowed_origins,
            capabilities,
            custom_csp,
            dynamic_capabilities,
            initial_width,
            initial_height,
            title,
            listen_stdin,
            persist_state,
            single_instance,
            tray_icon,
            shortcuts,
            dialog_filters,
            backend_config,
            ai_config,
            project_root,
            backend_service,
            asset_root,
            updater_config,
            installed_version,
            updater_dir,
            updater_download_options,
            app_user_model_id,
            network_policy,
            #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
            remote_debugging_port,
            test_proxy,
            test_spki,
        } = config;

        let dyn_caps = dynamic_capabilities
            .as_ref()
            .and_then(|lock| lock.read().ok().map(|g| g.granted_list()))
            .unwrap_or_default();

        let sorted_filters: std::collections::BTreeMap<String, (String, Vec<String>)> =
            dialog_filters
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();

        let mut net_caps = network_policy.app_capabilities.clone();
        net_caps.sort();
        net_caps.dedup();

        let external_links_str = match network_policy.external_links {
            wavical_netpolicy::ExternalLinksMode::Browser => "browser",
            wavical_netpolicy::ExternalLinksMode::InApp => "in-app",
        }
        .to_string();

        Self {
            window_id: window_id.clone(),
            allowed_origins: allowed_origins.clone(),
            capabilities: capabilities.granted_list(),
            custom_csp: custom_csp.clone(),
            dynamic_capabilities: dyn_caps,
            initial_width: *initial_width,
            initial_height: *initial_height,
            title: title.clone(),
            listen_stdin: *listen_stdin,
            persist_state: *persist_state,
            single_instance: *single_instance,
            tray_icon: tray_icon.clone(),
            shortcuts: shortcuts.clone(),
            dialog_filters: sorted_filters,
            backend_config: backend_config.clone(),
            ai_config: ai_config.clone(),
            project_root: project_root.as_ref().map(|p| p.display().to_string()),
            has_backend_service: backend_service.is_some(),
            asset_root: asset_root.as_ref().map(|p| p.display().to_string()),
            updater_config: updater_config.clone(),
            installed_version: installed_version.clone(),
            updater_dir: updater_dir.as_ref().map(|p| p.display().to_string()),
            has_updater_download_options: updater_download_options.is_some(),
            app_user_model_id: app_user_model_id.clone(),
            network_mode: net_policy::mode_label(network_policy.mode).to_string(),
            network_is_dev_command: network_policy.is_dev_command,
            network_remote_url: network_policy.remote_url.clone(),
            network_remote_url_origin: network_policy
                .remote_url_origin
                .as_ref()
                .map(|o| o.as_canonical()),
            network_external_links: external_links_str,
            network_app_capabilities: net_caps,
            network_has_allowlist: network_policy.allowlist.is_some(),
            network_dev_url_origin: network_policy
                .dev_url_origin
                .as_ref()
                .map(|o| o.as_canonical()),
            network_has_manifest_assets: network_policy.manifest_assets.is_some(),
            network_has_recorder: network_policy.recorder.is_some(),
            #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
            remote_debugging_port: *remote_debugging_port,
            test_proxy: test_proxy.clone(),
            test_spki: test_spki.clone(),
        }
    }
}

/// If `WAVICAL_TEST_DUMP_WINDOW_CONFIG` is set in a `test-hooks` build, serialize
/// the resolved [`WindowConfigSnapshot`] to that file atomically and return `true`.
#[cfg(feature = "test-hooks")]
pub fn maybe_dump_window_config_for_test_hooks(config: &WindowConfig) -> Result<bool, String> {
    let Ok(out_path_raw) = std::env::var(TEST_DUMP_WINDOW_CONFIG_ENV) else {
        return Ok(false);
    };
    let trimmed = out_path_raw.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let out_path = PathBuf::from(trimmed);
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create dump parent dir: {e}"))?;
    }
    let snapshot = WindowConfigSnapshot::from_window_config(config);
    let json = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| format!("failed to serialize WindowConfigSnapshot: {e}"))?;
    let tmp_path = out_path.with_extension("json.tmp");
    fs::write(&tmp_path, &json).map_err(|e| format!("failed to write temp snapshot: {e}"))?;
    fs::rename(&tmp_path, &out_path)
        .map_err(|e| format!("failed to finalize WindowConfigSnapshot: {e}"))?;
    Ok(true)
}

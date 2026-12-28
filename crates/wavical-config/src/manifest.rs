#![forbid(unsafe_code)]

//! Canonical build manifest (`wavical-manifest.json`) schema, strict parser, and
//! validated runtime settings shared across `wavical-cli`, `wavical-launcher`,
//! and `wavical-shell`.
//!
//! Security invariants:
//! - ONE strict parser (`parse_wavical_manifest`) with `#[serde(deny_unknown_fields)]`
//!   at every level so malformed or tampered manifests are rejected.
//! - Never stores secrets, API keys, signing private keys, or resolved environment
//!   variable values (only env var *names* like `ai.cloud.apiKeyEnv` and `backend.env`,
//!   and *public* keys in `updater.publicKeys`).
//! - Re-validates paths, capabilities, shortcuts, dialog filters, backend, AI,
//!   updater, and AppUserModelID on parse.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AiConfig, AppConfig, BackendConfig, DialogFilterConfig, UpdaterConfig, is_safe_app_id_for_path,
    is_valid_app_user_model_id, is_windows_reserved_device_name, validate_ai_config,
    validate_backend_config, validate_updater_config,
};

/// Maximum accepted `wavical-manifest.json` size (16 MB).
pub const MAX_WAVICAL_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

/// Maximum reasonable window dimension accepted from a manifest.
pub const MAX_MANIFEST_WINDOW_DIMENSION: u32 = 16_384;

/// Errors returned by strict parsing and validation of `wavical-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ManifestParseError {
    #[error("manifest exceeds maximum size of {limit} bytes (got {actual} bytes)")]
    TooLarge { limit: usize, actual: usize },

    #[error("invalid manifest JSON: {0}")]
    MalformedJson(String),

    #[error("invalid appId '{0}' in manifest")]
    InvalidAppId(String),

    #[error("invalid version '{0}' in manifest")]
    InvalidVersion(String),

    #[error("unknown capability '{0}' in manifest")]
    UnknownCapability(String),

    #[error("invalid runtime setting: {0}")]
    InvalidRuntimeSetting(String),
}

/// Backend build file inventory stored in `wavical-manifest.json` (`backend` field).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackendBuildManifest {
    pub entry: String,
    pub files: BTreeMap<String, String>,
    pub install_scripts_allowed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub skipped_install_scripts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub install_scripts_note: Option<String>,
}

/// Bundled/managed runtime record stored in `wavical-manifest.json` (`runtime` field).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeBuildManifest {
    pub mode: String,
    pub runtime: String,
    pub version: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub license_sha256: Option<String>,
}

/// Validated runtime settings persisted into `wavical-manifest.json` by `wavical build*`
/// and shared with `wavical dev`.
///
/// SECURITY: Never contains secrets, API keys, private keys, or resolved environment
/// variable values — only validated config metadata, env var names, and public keys.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeSettings {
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
    pub tray_icon: Option<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<String>,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dialog_filters: BTreeMap<String, DialogFilterConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<AiConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updater: Option<UpdaterConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_user_model_id: Option<String>,
}

impl RuntimeSettings {
    /// Extract validated runtime settings from a validated [`AppConfig`].
    ///
    /// Never reads environment variable values or secrets; copies only validated
    /// configuration fields (such as env var *names* and *public* keys).
    #[must_use]
    pub fn from_app_config(config: &AppConfig) -> Self {
        let mut dialog_filters = BTreeMap::new();
        if let Some(ref dialog) = config.dialog {
            for (k, v) in &dialog.filters {
                dialog_filters.insert(k.clone(), v.clone());
            }
        }

        Self {
            window_title: Some(config.window_title().to_string()),
            window_width: Some(config.window_width()),
            window_height: Some(config.window_height()),
            persist_state: Some(config.persist_window_state()),
            single_instance: Some(config.single_instance_or_default()),
            tray_icon: config.tray_icon().map(str::to_string),
            shortcuts: config.shortcuts.clone().unwrap_or_default(),
            dialog_filters,
            backend: config.backend.clone(),
            ai: config.ai.clone(),
            updater: config.updater.clone(),
            app_user_model_id: Some(config.app_user_model_id()),
        }
    }
}

/// Canonical `wavical-manifest.json` structure used by build, package, launcher,
/// doctor, and production shell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WavicalManifest {
    #[serde(rename = "appId")]
    pub app_id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(
        rename = "allowlistSha256",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub allowlist_sha256: Option<String>,
    #[serde(
        rename = "inlineScriptHashes",
        skip_serializing_if = "BTreeMap::is_empty",
        default
    )]
    pub inline_script_hashes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub capabilities: BTreeMap<String, bool>,
    #[serde(default)]
    pub assets: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub backend: Option<BackendBuildManifest>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub runtime: Option<RuntimeBuildManifest>,
    #[serde(rename = "remoteUrl", skip_serializing_if = "Option::is_none", default)]
    pub remote_url: Option<String>,
    #[serde(
        rename = "externalLinks",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub external_links: Option<String>,
    #[serde(
        rename = "runtimeSettings",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub runtime_settings: Option<RuntimeSettings>,
}

/// Validate a relative `trayIcon` path using Phase 0/1 path-safety rules:
/// no traversal (`..`), no absolute/UNC/drive paths, no ADS (`:`), no reserved
/// Windows device names, no trailing dots/spaces, and no control characters.
pub fn validate_tray_icon_rel_path(path: &str) -> Result<(), ManifestParseError> {
    if path.is_empty() || path.len() > 512 {
        return Err(ManifestParseError::InvalidRuntimeSetting(
            "trayIcon must be 1..=512 bytes".to_string(),
        ));
    }
    if path.contains('\0') || path.chars().any(|c| c.is_control()) {
        return Err(ManifestParseError::InvalidRuntimeSetting(
            "trayIcon must not contain control characters or NUL bytes".to_string(),
        ));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ManifestParseError::InvalidRuntimeSetting(format!(
            "trayIcon '{path}' must be relative"
        )));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ManifestParseError::InvalidRuntimeSetting(format!(
            "trayIcon '{path}' must not contain a drive letter"
        )));
    }
    let normalized = path.replace('\\', "/");
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                "trayIcon '{path}' contains invalid path segment"
            )));
        }
        if seg.contains(':') || seg.ends_with('.') || seg.ends_with(' ') {
            return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                "trayIcon '{path}' contains unsafe Windows path segment '{seg}'"
            )));
        }
        let stem = seg.split('.').next().unwrap_or(seg);
        if is_windows_reserved_device_name(stem) {
            return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                "trayIcon '{path}' contains reserved Windows device name '{seg}'"
            )));
        }
    }
    Ok(())
}

/// Strictly validate [`RuntimeSettings`] values (bounds, paths, shortcuts, dialog filters,
/// backend/AI/updater configs, and AppUserModelID).
pub fn validate_runtime_settings(settings: &RuntimeSettings) -> Result<(), ManifestParseError> {
    if let Some(ref title) = settings.window_title
        && (title.len() > 512 || title.chars().any(|c| c == '\0' || c.is_control()))
    {
        return Err(ManifestParseError::InvalidRuntimeSetting(
            "windowTitle contains control characters or exceeds 512 bytes".to_string(),
        ));
    }

    if let Some(w) = settings.window_width
        && (w == 0 || w > MAX_MANIFEST_WINDOW_DIMENSION)
    {
        return Err(ManifestParseError::InvalidRuntimeSetting(format!(
            "windowWidth {w} is out of bounds (1..={MAX_MANIFEST_WINDOW_DIMENSION})"
        )));
    }
    if let Some(h) = settings.window_height
        && (h == 0 || h > MAX_MANIFEST_WINDOW_DIMENSION)
    {
        return Err(ManifestParseError::InvalidRuntimeSetting(format!(
            "windowHeight {h} is out of bounds (1..={MAX_MANIFEST_WINDOW_DIMENSION})"
        )));
    }

    if let Some(ref tray_icon) = settings.tray_icon {
        validate_tray_icon_rel_path(tray_icon)?;
    }

    if !settings.shortcuts.is_empty() {
        wavical_ipc::validate_shortcut_list(&settings.shortcuts)
            .map_err(|e| ManifestParseError::InvalidRuntimeSetting(format!("shortcuts: {e}")))?;
    }

    for (filter_id, filter) in &settings.dialog_filters {
        if filter_id.is_empty()
            || filter_id.len() > 64
            || !filter_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                "invalid dialog filter id '{filter_id}'"
            )));
        }
        if filter.name.trim().is_empty()
            || filter.name.len() > 128
            || filter.name.chars().any(|c| c == '\0' || c.is_control())
        {
            return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                "invalid dialog filter name for '{filter_id}'"
            )));
        }
        if filter.extensions.is_empty() || filter.extensions.len() > 64 {
            return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                "invalid dialog filter extensions count for '{filter_id}'"
            )));
        }
        for ext in &filter.extensions {
            wavical_ipc::validate_file_extension(ext).map_err(|e| {
                ManifestParseError::InvalidRuntimeSetting(format!(
                    "invalid dialog filter extension '{ext}' in '{filter_id}': {e}"
                ))
            })?;
        }
    }

    if let Some(ref backend) = settings.backend {
        validate_backend_config(backend)
            .map_err(|e| ManifestParseError::InvalidRuntimeSetting(e.to_string()))?;
    }

    if let Some(ref ai) = settings.ai {
        validate_ai_config(ai)
            .map_err(|e| ManifestParseError::InvalidRuntimeSetting(e.to_string()))?;
    }

    if let Some(ref updater) = settings.updater {
        validate_updater_config(updater)
            .map_err(|e| ManifestParseError::InvalidRuntimeSetting(e.to_string()))?;
    }

    if let Some(ref aumid) = settings.app_user_model_id
        && !is_valid_app_user_model_id(aumid)
    {
        return Err(ManifestParseError::InvalidRuntimeSetting(format!(
            "invalid appUserModelId '{aumid}'"
        )));
    }

    Ok(())
}

/// Strictly parse a serialized [`RuntimeSettings`] JSON string (rejecting unknown fields
/// and validating all values).
pub fn parse_runtime_settings_json(raw: &str) -> Result<RuntimeSettings, ManifestParseError> {
    if raw.len() > MAX_WAVICAL_MANIFEST_BYTES {
        return Err(ManifestParseError::TooLarge {
            limit: MAX_WAVICAL_MANIFEST_BYTES,
            actual: raw.len(),
        });
    }
    let settings: RuntimeSettings =
        serde_json::from_str(raw).map_err(|e| ManifestParseError::MalformedJson(e.to_string()))?;
    validate_runtime_settings(&settings)?;
    Ok(settings)
}

/// ONE strict parser for `wavical-manifest.json`.
///
/// Rejects unknown fields at every level (`#[serde(deny_unknown_fields)]`), enforces
/// a size bound, validates `appId`, `version`, `capabilities`, and any embedded
/// `runtimeSettings`.
pub fn parse_wavical_manifest(bytes: &[u8]) -> Result<WavicalManifest, ManifestParseError> {
    if bytes.len() > MAX_WAVICAL_MANIFEST_BYTES {
        return Err(ManifestParseError::TooLarge {
            limit: MAX_WAVICAL_MANIFEST_BYTES,
            actual: bytes.len(),
        });
    }

    let manifest: WavicalManifest = serde_json::from_slice(bytes)
        .map_err(|e| ManifestParseError::MalformedJson(e.to_string()))?;

    if !is_safe_app_id_for_path(&manifest.app_id) {
        return Err(ManifestParseError::InvalidAppId(manifest.app_id));
    }

    if manifest.version.trim().is_empty()
        || manifest.version.len() > 64
        || manifest
            .version
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(ManifestParseError::InvalidVersion(manifest.version));
    }

    let known_caps: HashSet<String> = wavical_ipc::known_capabilities().into_iter().collect();
    for cap_name in manifest.capabilities.keys() {
        if !known_caps.contains(cap_name) {
            return Err(ManifestParseError::UnknownCapability(cap_name.clone()));
        }
    }

    if let Some(ref settings) = manifest.runtime_settings {
        validate_runtime_settings(settings)?;

        // Enforce subsystem-capability preconditions when runtimeSettings is present:
        let ai_enabled = settings.ai.as_ref().is_some_and(|a| a.enabled);
        let backend_enabled = settings.backend.as_ref().is_some_and(|b| b.enabled);
        let updater_enabled = settings.updater.as_ref().is_some_and(|u| u.enabled);
        for (cap, &granted) in &manifest.capabilities {
            if !granted {
                continue;
            }
            if cap.starts_with("ai.") && !ai_enabled {
                return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                    "capability '{cap}' requires runtimeSettings.ai.enabled = true"
                )));
            }
            if cap == "backend.invoke" && !backend_enabled {
                return Err(ManifestParseError::InvalidRuntimeSetting(
                    "capability 'backend.invoke' requires runtimeSettings.backend.enabled = true"
                        .to_string(),
                ));
            }
            if (cap == "updater.check" || cap == "updater.apply") && !updater_enabled {
                return Err(ManifestParseError::InvalidRuntimeSetting(format!(
                    "capability '{cap}' requires runtimeSettings.updater.enabled = true"
                )));
            }
        }
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AiCloudConfig, AiLocalConfig, AiMode, AiThreads, BackendPermissionsConfig,
        PortableUpdaterMode,
    };

    fn minimal_valid_manifest_json() -> serde_json::Value {
        serde_json::json!({
            "appId": "demo-app",
            "version": "1.2.3",
            "mode": "safe",
            "capabilities": {
                "core.ping": true,
                "core.echo": false
            },
            "assets": {
                "index.html": "abc123"
            }
        })
    }

    #[test]
    fn test_strict_manifest_rejects_unknown_top_level_and_nested_fields() {
        let mut top = minimal_valid_manifest_json();
        top["unexpectedField"] = serde_json::json!(true);
        let err = parse_wavical_manifest(&serde_json::to_vec(&top).unwrap()).unwrap_err();
        assert!(matches!(err, ManifestParseError::MalformedJson(_)));

        let mut nested = minimal_valid_manifest_json();
        nested["runtimeSettings"] = serde_json::json!({
            "windowTitle": "Hello",
            "evilExtra": "nope"
        });
        let err = parse_wavical_manifest(&serde_json::to_vec(&nested).unwrap()).unwrap_err();
        assert!(matches!(err, ManifestParseError::MalformedJson(_)));
    }

    #[test]
    fn test_strict_manifest_rejects_unknown_capability_and_unsafe_paths() {
        let mut unknown_cap = minimal_valid_manifest_json();
        unknown_cap["capabilities"]["evil.root"] = serde_json::json!(true);
        let err = parse_wavical_manifest(&serde_json::to_vec(&unknown_cap).unwrap()).unwrap_err();
        assert!(matches!(err, ManifestParseError::UnknownCapability(_)));

        for bad_tray in [
            "../secret.png",
            r"C:\Windows\win.ini",
            r"\\server\share\icon.png",
            "CON.png",
            "icon.png:stream",
        ] {
            let mut m = minimal_valid_manifest_json();
            m["runtimeSettings"] = serde_json::json!({ "trayIcon": bad_tray });
            assert!(
                parse_wavical_manifest(&serde_json::to_vec(&m).unwrap()).is_err(),
                "trayIcon '{bad_tray}' must be rejected"
            );
        }
    }

    #[test]
    fn test_strict_manifest_rejects_secrets_and_forbidden_backend_env() {
        let mut m = minimal_valid_manifest_json();
        m["runtimeSettings"] = serde_json::json!({
            "ai": {
                "enabled": true,
                "mode": "cloud",
                "cloud": {
                    "protocol": "openai-compatible",
                    "baseUrl": "https://api.example.test/v1",
                    "model": "gpt-test",
                    "apiKeyEnv": "sk-live-secret-key-leaked",
                    "requireConsent": true
                }
            }
        });
        assert!(parse_wavical_manifest(&serde_json::to_vec(&m).unwrap()).is_err());

        let mut m2 = minimal_valid_manifest_json();
        m2["runtimeSettings"] = serde_json::json!({
            "backend": {
                "enabled": true,
                "runtime": "node",
                "version": "22.11.0",
                "entry": "backend/main.js",
                "methods": ["notes.list"],
                "env": ["NODE_OPTIONS"]
            }
        });
        assert!(parse_wavical_manifest(&serde_json::to_vec(&m2).unwrap()).is_err());
    }

    #[test]
    fn test_strict_manifest_roundtrip_all_runtime_settings() {
        let pubkey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let mut filters = BTreeMap::new();
        filters.insert(
            "docs".to_string(),
            DialogFilterConfig {
                name: "Documents".to_string(),
                extensions: vec!["txt".to_string(), "md".to_string()],
            },
        );
        let settings = RuntimeSettings {
            window_title: Some("Full App".to_string()),
            window_width: Some(1024),
            window_height: Some(640),
            persist_state: Some(false),
            single_instance: Some(false),
            tray_icon: Some("assets/tray.png".to_string()),
            shortcuts: vec!["Ctrl+Shift+K".to_string()],
            dialog_filters: filters,
            backend: Some(BackendConfig {
                enabled: true,
                runtime: "node".to_string(),
                version: Some("22.11.0".to_string()),
                allow_patch_updates: false,
                entry: Some("backend/main.js".to_string()),
                methods: vec!["notes.list".to_string()],
                timeout_seconds: 45,
                permissions: BackendPermissionsConfig {
                    fs_read: vec!["data".to_string()],
                    fs_write: vec!["out".to_string()],
                    child_process: false,
                    workers: false,
                },
                env: vec!["APP_MODE_NAME".to_string()],
                unrestricted: false,
            }),
            ai: Some(AiConfig {
                enabled: true,
                mode: AiMode::LocalFirst,
                local: Some(AiLocalConfig {
                    chat_model: Some("qwen2.5-1.5b-instruct".to_string()),
                    embed_model: Some("bge-small-en-v1.5".to_string()),
                    context_size: 2048,
                    max_tokens: 512,
                    idle_minutes: 5,
                    threads: AiThreads::Count(2),
                }),
                cloud: Some(AiCloudConfig {
                    protocol: "openai-compatible".to_string(),
                    base_url: "https://api.example.test/v1".to_string(),
                    model: "gpt-4o-mini".to_string(),
                    api_key_env: "MY_CLOUD_API_KEY".to_string(),
                    require_consent: true,
                }),
            }),
            updater: Some(UpdaterConfig {
                enabled: true,
                manifest_url: Some("https://updates.example.test/app/manifest.json".to_string()),
                allowed_hosts: vec!["cdn.example.test".to_string()],
                public_keys: vec![pubkey.to_string()],
                channel: "beta".to_string(),
                check_interval_hours: 12,
                auto_download: false,
                portable: PortableUpdaterMode::InPlace,
            }),
            app_user_model_id: Some("Acme.FullApp".to_string()),
        };

        let mut caps = BTreeMap::new();
        caps.insert("core.ping".to_string(), true);
        caps.insert("core.echo".to_string(), false);
        caps.insert("backend.invoke".to_string(), true);
        caps.insert("ai.chat".to_string(), true);
        caps.insert("updater.check".to_string(), true);

        let manifest = WavicalManifest {
            app_id: "full-app".to_string(),
            version: "2.3.4".to_string(),
            mode: Some("open".to_string()),
            allowlist_sha256: None,
            inline_script_hashes: BTreeMap::new(),
            capabilities: caps,
            assets: BTreeMap::new(),
            backend: None,
            runtime: None,
            remote_url: Some("https://remote.example.test".to_string()),
            external_links: Some("in-app".to_string()),
            runtime_settings: Some(settings),
        };

        let encoded = serde_json::to_vec_pretty(&manifest).unwrap();
        let parsed = parse_wavical_manifest(&encoded).unwrap();
        assert_eq!(parsed, manifest);
    }
}

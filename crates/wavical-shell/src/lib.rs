#![forbid(unsafe_code)]

pub mod backend;
#[cfg(feature = "dev-shell")]
pub mod dev_channel;
pub mod hardening;
pub mod net_policy;
pub mod readiness;
#[cfg(feature = "test-probe")]
pub mod test_probe;
pub mod updater;
pub mod window_config;

pub use readiness::{
    APP_READY_STABILITY_DELAY, APP_READY_STABILITY_DELAY_SECS, AppReadinessTracker,
    ReadinessAction, ReadinessOutcome,
};
#[cfg(feature = "test-hooks")]
pub use window_config::{
    TEST_DUMP_WINDOW_CONFIG_ENV, WindowConfigSnapshot, maybe_dump_window_config_for_test_hooks,
};
pub use window_config::{
    WindowConfigInput, build_window_config, default_allowed_origins, derive_packaged_updater_dir,
    load_packaged_window_config, load_packaged_window_config_with_full_launch_context,
    load_packaged_window_config_with_launch_context, validate_launcher_exe,
    validate_updater_launch_context,
};

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop, EventLoopBuilder},
    window::{Window, WindowBuilder},
};
use thiserror::Error;
use wavical_protocol::{HEADER_NOSNIFF, resolve_asset_path};
use wry::http::{Request, Response, StatusCode, Uri};
use wry::{NewWindowResponse, WebViewBuilder, WebViewBuilderExtWindows};

/// Strict Content-Security-Policy applied by default to all responses.
pub const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self';";

/// Standard security header name for Content-Security-Policy.
pub const HEADER_CSP: &str = "Content-Security-Policy";

/// Initialization script injected into every document on creation.
///
/// Defines `window.wavical` as a frozen object with a single `invoke(method, params)` function.
/// All internal state (pending promises map, request counter) is completely encapsulated in an IIFE.
/// Both `window.wavical` and the internal `window.__wavical_receive__` receiver are defined
/// as non-writable and non-configurable properties using `Object.defineProperty`.
pub const WAVICAL_INIT_SCRIPT: &str = r#"
(() => {
    if (window.top !== window.self) return;
    if (window.wavical) return;

    const pending = new Map();
    let nextId = 1;

    function receiveResponse(response) {
        if (!response || typeof response.id !== 'number') return;
        const entry = pending.get(response.id);
        if (!entry) return;

        // Check for incremental stream chunk
        if (response.chunk !== undefined) {
            if (typeof entry.onChunk === 'function') {
                try {
                    entry.onChunk(response.chunk);
                } catch (_) {}
            }
            window.dispatchEvent(new CustomEvent('wavical:ai_chunk', { detail: response }));
            return;
        }

        // Final completion message
        pending.delete(response.id);
        if (response.ok) {
            entry.resolve(response.result !== undefined ? response.result : response);
        } else {
            entry.reject(new Error(response.error || "IPC request failed"));
        }
        window.dispatchEvent(new CustomEvent('wavical:ai_stream_end', { detail: response }));
    }

    Object.defineProperty(window, '__wavical_receive__', {
        value: Object.freeze(receiveResponse),
        writable: false,
        configurable: false,
        enumerable: false,
    });

    function invoke(method, params = null, onChunk = null) {
        if (typeof method !== 'string') {
            return Promise.reject(new TypeError("Method must be a string"));
        }
        if (!window.ipc || typeof window.ipc.postMessage !== 'function') {
            return Promise.reject(new Error("Wavical IPC channel unavailable"));
        }
        const id = nextId++;
        if (nextId >= Number.MAX_SAFE_INTEGER) {
            nextId = 1;
        }
        return new Promise((resolve, reject) => {
            pending.set(id, { resolve, reject, onChunk });
            try {
                window.ipc.postMessage(JSON.stringify({ id, method, params }));
            } catch (err) {
                pending.delete(id);
                reject(err);
            }
        });
    }

    function cancel(requestId) {
        if (typeof requestId !== 'number') {
            return Promise.reject(new TypeError("Request ID must be a number"));
        }
        return invoke('ai.cancel', { id: requestId });
    }

    const wavicalApi = Object.freeze({
        invoke: Object.freeze(invoke),
        cancel: Object.freeze(cancel),
    });

    Object.defineProperty(window, 'wavical', {
        value: wavicalApi,
        writable: false,
        configurable: false,
        enumerable: true,
    });
})();
"#;

/// Wrapper around `EventLoopProxy<UserEvent>` used by the dev command channel.
#[cfg(feature = "dev-shell")]
pub struct UserEventProxyHandle(pub tao::event_loop::EventLoopProxy<UserEvent>);

/// Custom events sent to the tao event loop for execution on the UI thread.
#[derive(Debug)]
pub enum UserEvent {
    /// Safe JavaScript evaluation string delivered to the webview.
    ExecuteScript(String),
    /// Development command with one-shot acknowledgement channel (dev shell only).
    #[cfg(feature = "dev-shell")]
    DevCommand(dev_channel::DevLoopRequest),
    /// Test-only probe script evaluation on UI thread (test-probe feature only).
    #[cfg(feature = "test-probe")]
    EvalProbe {
        script: String,
        reply_tx: test_probe::ProbeReplyTx,
    },
    /// Focus existing application window upon second instance launch.
    FocusWindow,
    /// WebView2 renderer process failure / crash event with reason code.
    RendererProcessFailed(i32),
    /// Display native context menu at cursor position (WP7).
    ShowContextMenu(Vec<wavical_ipc::MenuItem>),
    /// Set system tray icon, tooltip, and menu items (WP7).
    SetTray {
        tooltip: Option<String>,
        items: Vec<wavical_ipc::MenuItem>,
    },
    /// Menu item clicked from either tray or context menu (WP7).
    MenuClicked(String),
    /// Register global hotkey shortcuts on UI thread (WP8).
    RegisterShortcuts(Vec<wavical_ipc::ParsedShortcut>),
    /// Global hotkey shortcut triggered by OS (WP8).
    ShortcutTriggered(u32),
    /// WebView2 reported top-level page load finished (Phase 5.5 R2).
    PageLoadFinished(String),
    /// Background TCP reachability check completed for a `remoteUrl` app (Phase 5.5 R2).
    RemoteProbeResult { url: String, reachable: bool },
    /// Readiness stability window elapsed after main page load (Phase 5.5 R2).
    ReadinessTimerElapsed,
    /// Verified update applied; release single-instance lock, spawn launcher, and exit (Phase 5.5 R3).
    UpdaterRestartRequested,
    /// Exit event loop cleanly.
    Exit,
}

/// Errors raised when validating incoming IPC message origins.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IpcOriginError {
    #[error("Disallowed origin: '{0}'")]
    DisallowedOrigin(String),

    #[error("Unable to parse origin from request URI")]
    InvalidUri,
}

/// Per-window security, navigation, and capability configuration.
#[derive(Debug, Clone)]
pub struct WindowConfig {
    /// Window identifier used for structured audit logging.
    pub window_id: String,
    /// Explicit allowlist of origin prefixes authorized to exchange IPC messages.
    pub allowed_origins: Vec<String>,
    /// Window-specific capability set (default: `core.ping` granted; `core.echo` ungranted).
    pub capabilities: wavical_ipc::Capabilities,
    /// Optional Content-Security-Policy override. If None, `DEFAULT_CSP` is enforced.
    pub custom_csp: Option<String>,
    /// Thread-safe dynamic capability storage allowing live capability reloads without restarting the window.
    pub dynamic_capabilities: Option<std::sync::Arc<std::sync::RwLock<wavical_ipc::Capabilities>>>,
    /// Optional initial window width.
    pub initial_width: Option<u32>,
    /// Optional initial window height.
    pub initial_height: Option<u32>,
    /// Optional window title.
    pub title: Option<String>,
    /// Whether to listen for dev server control messages on stdin.
    pub listen_stdin: bool,
    /// Whether to persist window state across sessions (default: true).
    pub persist_state: bool,
    /// Whether to enforce single-instance lock (default: true).
    pub single_instance: bool,
    /// Optional relative path to tray icon inside src/ from app config (WP7).
    pub tray_icon: Option<String>,
    /// Optional initial global shortcuts list (WP8).
    pub shortcuts: Vec<String>,
    /// Optional dialog filter mappings configured in app config (WP4).
    pub dialog_filters: std::collections::HashMap<String, (String, Vec<String>)>,
    /// Optional backend configuration from wavical.config.js (Phase 4 WP5).
    pub backend_config: Option<wavical_config::BackendConfig>,
    /// Optional AI configuration from wavical.config.js (Phase 3 / Phase 5 R1).
    pub ai_config: Option<wavical_config::AiConfig>,
    /// Optional project root directory containing wavical.config.js and backend/ (WP5).
    pub project_root: Option<std::path::PathBuf>,
    /// Optional custom or isolated backend bridge service (Phase 4 WP5).
    pub backend_service: Option<std::sync::Arc<backend::BackendService>>,
    /// Optional asset root directory populated by `run_with_config` (Phase 4 WP6).
    pub asset_root: Option<std::path::PathBuf>,
    /// Optional updater configuration from wavical.config.js (Phase 4 WP7).
    pub updater_config: Option<wavical_config::UpdaterConfig>,
    /// Installed application semver version for update comparisons (Phase 4 WP7).
    pub installed_version: Option<String>,
    /// Optional override for the updater state directory (`<install>\updater`).
    pub updater_dir: Option<std::path::PathBuf>,
    /// Optional validated launcher executable path (`<install>\<AppName>.exe`) for `updater.apply` restart.
    pub launcher_exe: Option<std::path::PathBuf>,
    /// Optional downloader options (e.g., test-only localhost HTTP overrides).
    pub updater_download_options: Option<wavical_ai::downloader::DownloadOptions>,
    /// Optional Windows AppUserModelID for taskbar grouping and notifications (Phase 5).
    pub app_user_model_id: Option<String>,
    /// Phase 4.5 network mode policy (default: UltraSafe).
    pub network_policy: net_policy::ShellNetworkPolicy,
    /// Optional loopback CDP port (dev-shell / test-probe only; never compiled in production).
    #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
    pub remote_debugging_port: Option<u16>,
    /// Optional loopback HTTP CONNECT proxy (`http://127.0.0.1:<port>`) for offline tests.
    #[cfg(feature = "test-hooks")]
    pub test_proxy: Option<String>,
    /// Optional base64 SHA-256 SPKI pin for the offline test proxy certificate.
    #[cfg(feature = "test-hooks")]
    pub test_spki: Option<String>,
}

impl Default for WindowConfig {
    fn default() -> Self {
        let mut capabilities = wavical_ipc::Capabilities::new();
        // Phase 0 default: grant core.ping, keep core.echo ungranted
        capabilities.grant("core.ping");

        Self {
            window_id: "main".to_string(),
            allowed_origins: vec![
                "http://wavical.localhost".to_string(),
                "wavical://localhost".to_string(),
                "https://wavical.localhost".to_string(),
            ],
            capabilities,
            custom_csp: None,
            dynamic_capabilities: None,
            initial_width: None,
            initial_height: None,
            title: None,
            listen_stdin: false,
            persist_state: true,
            single_instance: true,
            tray_icon: None,
            shortcuts: Vec::new(),
            dialog_filters: std::collections::HashMap::new(),
            backend_config: None,
            ai_config: None,
            project_root: None,
            backend_service: None,
            asset_root: None,
            updater_config: None,
            installed_version: None,
            updater_dir: None,
            launcher_exe: None,
            updater_download_options: None,
            app_user_model_id: None,
            network_policy: net_policy::ShellNetworkPolicy::default(),
            #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
            remote_debugging_port: None,
            #[cfg(feature = "test-hooks")]
            test_proxy: None,
            #[cfg(feature = "test-hooks")]
            test_spki: None,
        }
    }
}

impl WindowConfig {
    /// Return the effective Content-Security-Policy string for this window.
    pub fn effective_csp(&self) -> &str {
        self.custom_csp.as_deref().unwrap_or(DEFAULT_CSP)
    }

    /// Return the current active capability set, taking into account any dynamic updates.
    pub fn effective_capabilities(&self) -> wavical_ipc::Capabilities {
        if let Some(ref dyn_caps) = self.dynamic_capabilities {
            dyn_caps
                .read()
                .map(|c| c.clone())
                .unwrap_or_else(|_| self.capabilities.clone())
        } else {
            self.capabilities.clone()
        }
    }
}

/// Helper to safely truncate payloads, URLs, or file paths in security logs.
/// Avoids splitting multibyte UTF-8 characters and appends a truncation indicator.
pub fn truncate_payload(payload: &str, max_len: usize) -> String {
    if payload.len() <= max_len {
        payload.to_string()
    } else {
        let mut end = max_len;
        while end > 0 && !payload.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}... [truncated]", &payload[..end])
    }
}

/// Extract and normalize the origin (`scheme://host[:port]`) from a request URI.
///
/// Security enhancements:
/// - Strips default scheme ports (80 for http, 443 for https) in accordance with RFC 6454.
/// - Rejects URIs with embedded userinfo (`@`), preventing credential-based origin spoofing attacks.
pub fn extract_origin(uri: &Uri) -> Option<String> {
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let host = uri.host()?.to_ascii_lowercase();

    // Reject userinfo (e.g. user:pass@host)
    if uri
        .authority()
        .is_some_and(|auth| auth.as_str().contains('@'))
    {
        return None;
    }

    match (scheme.as_str(), uri.port_u16()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => Some(format!("{scheme}://{host}")),
        (_, Some(port)) => Some(format!("{scheme}://{host}:{port}")),
    }
}

/// Verify if a request URI belongs to the allowed application origins.
pub fn is_origin_allowed(uri: &Uri, allowed_origins: &[String]) -> bool {
    let Some(origin) = extract_origin(uri) else {
        return false;
    };
    allowed_origins
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&origin))
}

/// Verify whether an incoming target navigation URL is authorized.
pub fn is_navigation_allowed(url_str: &str, allowed_origins: &[String]) -> bool {
    let Ok(uri) = url_str.parse::<Uri>() else {
        return false;
    };
    is_origin_allowed(&uri, allowed_origins)
}

/// Validate incoming top-level navigation request, emitting a structured security event if denied.
pub fn handle_navigation_request(
    url_str: &str,
    allowed_origins: &[String],
    window_id: &str,
) -> bool {
    let allowed = is_navigation_allowed(url_str, allowed_origins);
    if !allowed {
        tracing::warn!(
            security_event = "navigation_blocked",
            window_id = %window_id,
            target_url = %truncate_payload(url_str, 64),
            reason = "Target URL origin is not in allowed origins allowlist",
            "Security check failed: navigation blocked"
        );
    }
    allowed
}

/// Validate popup and new-window creation request, emitting a structured security event when blocked.
pub fn handle_new_window_request(url_str: &str, window_id: &str) -> NewWindowResponse {
    tracing::warn!(
        security_event = "popup_blocked",
        window_id = %window_id,
        target_url = %truncate_payload(url_str, 64),
        reason = "Popup and new-window creation is denied by default",
        "Security check failed: popup blocked"
    );
    NewWindowResponse::Deny
}

/// Build safe JavaScript evaluation code for delivering an IPC response to the page.
///
/// Uses double JSON serialization to produce a strictly escaped JS string literal passed
/// to `JSON.parse(...)`, completely preventing string concatenation injection vulnerabilities.
pub fn build_delivery_script(
    response: &wavical_ipc::Response,
) -> Result<String, serde_json::Error> {
    let response_json = serde_json::to_string(response)?;
    let escaped_js_literal = serde_json::to_string(&response_json)?;
    Ok(format!(
        "window.__wavical_receive__(JSON.parse({escaped_js_literal}));"
    ))
}

/// Helper to serialize a menu item click event into JavaScript evaluation code.
pub fn build_menu_event_script(item_id: &str) -> String {
    let escaped_id = serde_json::to_string(item_id).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        "window.dispatchEvent(new CustomEvent('wavical:menu', {{ detail: {{ id: {escaped_id} }} }}));"
    )
}

/// Process an incoming raw IPC message against window origin allowlist and capabilities.
pub fn process_ipc_message(
    uri: &Uri,
    body: &str,
    config: &WindowConfig,
    registry: &wavical_ipc::HandlerRegistry,
) -> Result<Option<wavical_ipc::Response>, IpcOriginError> {
    let is_wavical_scheme = uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("wavical"));
    let mut bridge_subset: Option<Vec<String>> = None;
    let allowed = if is_wavical_scheme {
        is_origin_allowed(uri, &config.allowed_origins)
    } else {
        match net_policy::authorize_bridge_request(
            &config.network_policy,
            uri,
            true,
            &config.window_id,
        ) {
            Ok(caps) => {
                bridge_subset = Some(caps);
                true
            }
            Err(_) => is_origin_allowed(uri, &config.allowed_origins),
        }
    };
    if !allowed {
        let origin_str = extract_origin(uri).unwrap_or_else(|| uri.to_string());
        tracing::warn!(
            security_event = "origin_rejected",
            window_id = %config.window_id,
            origin = %origin_str,
            reason = "Caller origin is not in the allowed origins allowlist",
            "Security check failed: IPC origin rejected"
        );
        return Err(IpcOriginError::DisallowedOrigin(origin_str));
    }

    let request = match wavical_ipc::parse_request(body) {
        Ok(req) => req,
        Err(wavical_ipc::IpcError::MessageTooLarge { size, max }) => {
            tracing::warn!(
                security_event = "oversize_message",
                window_id = %config.window_id,
                size = size,
                max_size = max,
                reason = "Raw message exceeds maximum size limit",
                "Security check failed: oversize IPC message rejected"
            );
            return Ok(None);
        }
        Err(other_err) => {
            tracing::warn!(
                security_event = "malformed_message",
                window_id = %config.window_id,
                payload = %truncate_payload(body, 64),
                reason = %other_err,
                "Security check failed: malformed IPC message rejected"
            );
            return Ok(None);
        }
    };

    let active_capabilities = config.effective_capabilities();
    let enforce_remote_subset = config.network_policy.mode == wavical_netpolicy::NetworkMode::Safe
        && config.network_policy.is_remote_ui_origin(uri);
    let method_allowed = active_capabilities.is_allowed(&request.method)
        && (!enforce_remote_subset
            || bridge_subset
                .as_ref()
                .is_some_and(|subset| subset.iter().any(|c| c == &request.method)));
    if !method_allowed {
        tracing::warn!(
            security_event = "capability_denied",
            window_id = %config.window_id,
            method = %request.method,
            id = request.id,
            reason = "Method not granted in window capability allowlist",
            "Security check failed: IPC capability denied"
        );
        return Ok(Some(wavical_ipc::Response::error(
            request.id,
            wavical_ipc::GENERIC_METHOD_ERROR,
        )));
    }

    if request.method == "ai.cancel" {
        let target_id = request.params.get("id").and_then(|v| v.as_u64());
        match target_id {
            Some(tid) => {
                if wavical_ai::chat::global_chat_sessions()
                    .cancel_session(&config.window_id, tid)
                    .is_err()
                {
                    return Ok(Some(wavical_ipc::Response::error(
                        request.id,
                        wavical_ipc::GENERIC_METHOD_ERROR,
                    )));
                }
                return Ok(Some(wavical_ipc::Response::success(
                    request.id,
                    serde_json::json!({"status": "ok"}),
                )));
            }
            None => {
                return Ok(Some(wavical_ipc::Response::error(
                    request.id,
                    wavical_ipc::GENERIC_METHOD_ERROR,
                )));
            }
        }
    }

    if request.method == "ai.chat" {
        let chat_req: wavical_ipc::ChatRequest =
            match serde_json::from_value(request.params.clone()) {
                Ok(r) => r,
                Err(_) => {
                    return Ok(Some(wavical_ipc::Response::error(
                        request.id,
                        wavical_ipc::GENERIC_METHOD_ERROR,
                    )));
                }
            };
        if wavical_ipc::ai::validate_chat_request(&chat_req).is_err() {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }

        if wavical_ai::chat::global_chat_sessions().has_active_session(&config.window_id) {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
    }

    if request.method == "ai.index" {
        if !active_capabilities.is_allowed("ai.index") {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
        let index_req: wavical_ipc::IndexRequest =
            match serde_json::from_value(request.params.clone()) {
                Ok(r) => r,
                Err(_) => {
                    return Ok(Some(wavical_ipc::Response::error(
                        request.id,
                        wavical_ipc::GENERIC_METHOD_ERROR,
                    )));
                }
            };
        if wavical_ipc::ai::validate_index_request(&index_req).is_err() {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
    }

    if request.method == "ai.search" {
        if !active_capabilities.is_allowed("ai.search") {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
        let search_req: wavical_ipc::SearchRequest =
            match serde_json::from_value(request.params.clone()) {
                Ok(r) => r,
                Err(_) => {
                    return Ok(Some(wavical_ipc::Response::error(
                        request.id,
                        wavical_ipc::GENERIC_METHOD_ERROR,
                    )));
                }
            };
        if wavical_ipc::ai::validate_search_request(&search_req).is_err() {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
    }

    if request.method == "backend.invoke" {
        // 1. Capability check first
        if !active_capabilities.is_allowed("backend.invoke") {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }

        // 2. Parse BackendInvokeParams
        let invoke_params: wavical_ipc::BackendInvokeParams =
            match serde_json::from_value(request.params.clone()) {
                Ok(p) => p,
                Err(_) => {
                    return Ok(Some(wavical_ipc::Response::error(
                        request.id,
                        wavical_ipc::GENERIC_METHOD_ERROR,
                    )));
                }
            };

        // 3. Backend must be enabled in config
        let backend_cfg = match config.backend_config.as_ref() {
            Some(cfg) if cfg.enabled => cfg,
            _ => {
                return Ok(Some(wavical_ipc::Response::error(
                    request.id,
                    wavical_ipc::GENERIC_METHOD_ERROR,
                )));
            }
        };

        // 4. Method must EXACTLY match an entry in backend.methods
        if wavical_ipc::validate_backend_invoke_method(&invoke_params.method, &backend_cfg.methods)
            .is_err()
        {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }

        // 5. Params validation and size limit
        if wavical_ipc::validate_backend_invoke_params(&invoke_params.params).is_err() {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_HANDLER_ERROR,
            )));
        }

        // 6. Timeout
        let timeout_secs = if backend_cfg.timeout_seconds == 0 {
            wavical_ipc::DEFAULT_BACKEND_TIMEOUT_SECS
        } else {
            backend_cfg
                .timeout_seconds
                .min(wavical_ipc::MAX_BACKEND_TIMEOUT_SECS)
        };
        let timeout = std::time::Duration::from_secs(timeout_secs);

        // 7. Forward via window-specific backend service or global backend service
        let service_opt = config
            .backend_service
            .clone()
            .or_else(backend::global_backend_service)
            .or_else(|| {
                let manifest_asset_root = config.asset_root.clone();
                let project_root = config.project_root.clone().unwrap_or_else(|| {
                    if let Some(ref ar) = manifest_asset_root
                        && ar.join("wavical-manifest.json").is_file()
                    {
                        ar.clone()
                    } else {
                        std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
                    }
                });
                let entry_rel = backend_cfg
                    .entry
                    .clone()
                    .unwrap_or_else(|| "backend/main.js".to_string());
                let mut launch_cfg =
                    backend::BackendLaunchConfig::new(&config.window_id, &project_root, &entry_rel);
                launch_cfg.runtime = backend_cfg.runtime.clone();
                if let Some(ref v) = backend_cfg.version {
                    launch_cfg.version = v.clone();
                }
                launch_cfg.allow_patch_updates = backend_cfg.allow_patch_updates;
                launch_cfg.allow_child_process = backend_cfg.permissions.child_process;
                launch_cfg.allow_workers = backend_cfg.permissions.workers;
                launch_cfg.extra_env_vars = backend_cfg.env.clone();
                launch_cfg.unrestricted = backend_cfg.unrestricted;
                if let Some(ref ar) = manifest_asset_root
                    && let Err(err) =
                        backend::configure_bundled_runtime_from_manifest(&mut launch_cfg, ar)
                {
                    tracing::error!(
                        security_event = "backend_bundled_runtime_error",
                        error = %err,
                        "Failed to configure bundled runtime from wavical-manifest.json"
                    );
                    return None;
                }
                let new_service = std::sync::Arc::new(backend::BackendService::new(launch_cfg));
                backend::set_global_backend_service(new_service.clone());
                Some(new_service)
            });

        if let Some(service) = service_opt {
            let resp = service.invoke(
                &config.window_id,
                request.id,
                &invoke_params.method,
                invoke_params.params,
                timeout,
            );
            return Ok(Some(resp));
        } else {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_HANDLER_ERROR,
            )));
        }
    }

    if request.method == "updater.check" {
        if !active_capabilities.is_allowed("updater.check") {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
        if wavical_ipc::validate_updater_empty_params(&request.params).is_err() {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
        return Ok(Some(updater::execute_updater_check_ipc(
            request.id, config, None,
        )));
    }

    if request.method == "updater.apply" {
        if !active_capabilities.is_allowed("updater.apply") {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
        if wavical_ipc::validate_updater_empty_params(&request.params).is_err() {
            return Ok(Some(wavical_ipc::Response::error(
                request.id,
                wavical_ipc::GENERIC_METHOD_ERROR,
            )));
        }
        let (resp, _) = updater::execute_updater_apply_ipc(request.id, config, None);
        return Ok(Some(resp));
    }

    let response = if registry.has_handler(&request.method) {
        wavical_ipc::dispatch(&request, &active_capabilities, registry)
    } else if wavical_ipc::is_native_method(&request.method) {
        let native_service =
            wavical_native::NativeService::new().with_dialog_filters(config.dialog_filters.clone());
        wavical_ipc::dispatch_native(
            &request,
            &config.window_id,
            &active_capabilities,
            &native_service,
        )
    } else {
        wavical_ipc::dispatch(&request, &active_capabilities, registry)
    };
    Ok(Some(response))
}

/// Dispatch `updater.check` and `updater.apply` IPC requests onto a background worker thread
/// so downloads, signature verification, and archive extraction never freeze the UI window
/// (R3 #3). Returns `true` if handled asynchronously (or rejected immediately), `false` if
/// the message is not an updater method or should fall through to `process_ipc_message`.
fn try_dispatch_async_updater_ipc(
    uri: &Uri,
    body: &str,
    config: &WindowConfig,
    proxy: &tao::event_loop::EventLoopProxy<UserEvent>,
    op_lock: &std::sync::Arc<std::sync::Mutex<()>>,
) -> bool {
    let Ok(request) = wavical_ipc::parse_request(body) else {
        return false;
    };
    if request.method != "updater.check" && request.method != "updater.apply" {
        return false;
    }

    let is_wavical_scheme = uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("wavical"));
    let mut bridge_subset: Option<Vec<String>> = None;
    let allowed = if is_wavical_scheme {
        is_origin_allowed(uri, &config.allowed_origins)
    } else {
        match net_policy::authorize_bridge_request(
            &config.network_policy,
            uri,
            true,
            &config.window_id,
        ) {
            Ok(caps) => {
                bridge_subset = Some(caps);
                true
            }
            Err(_) => is_origin_allowed(uri, &config.allowed_origins),
        }
    };
    if !allowed {
        return false;
    }

    let active_capabilities = config.effective_capabilities();
    let enforce_remote_subset = config.network_policy.mode == wavical_netpolicy::NetworkMode::Safe
        && config.network_policy.is_remote_ui_origin(uri);
    let method_allowed = active_capabilities.is_allowed(&request.method)
        && (!enforce_remote_subset
            || bridge_subset
                .as_ref()
                .is_some_and(|subset| subset.iter().any(|c| c == &request.method)));
    if !method_allowed || wavical_ipc::validate_updater_empty_params(&request.params).is_err() {
        let err_resp = wavical_ipc::Response::error(request.id, wavical_ipc::GENERIC_METHOD_ERROR);
        if let Ok(script) = build_delivery_script(&err_resp) {
            let _ = proxy.send_event(UserEvent::ExecuteScript(script));
        }
        return true;
    }

    let worker_cfg = config.clone();
    let worker_proxy = proxy.clone();
    let worker_lock = op_lock.clone();
    let method = request.method;
    let req_id = request.id;

    let spawn_res = std::thread::Builder::new()
        .name("wavical-updater-ipc".to_string())
        .spawn(move || {
            if method == "updater.check" {
                let resp =
                    updater::execute_updater_check_ipc(req_id, &worker_cfg, Some(&worker_lock));
                if let Ok(script) = build_delivery_script(&resp) {
                    let _ = worker_proxy.send_event(UserEvent::ExecuteScript(script));
                }
            } else {
                let (resp, applied_version) =
                    updater::execute_updater_apply_ipc(req_id, &worker_cfg, Some(&worker_lock));
                if let Ok(script) = build_delivery_script(&resp) {
                    let _ = worker_proxy.send_event(UserEvent::ExecuteScript(script));
                }
                if applied_version.is_some() && worker_cfg.launcher_exe.is_some() {
                    // Brief pause so the page receives the IPC reply before the shell restarts.
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    let _ = worker_proxy.send_event(UserEvent::UpdaterRestartRequested);
                }
            }
        });

    if spawn_res.is_err() {
        let err_resp = wavical_ipc::Response::error(req_id, wavical_ipc::GENERIC_HANDLER_ERROR);
        if let Ok(script) = build_delivery_script(&err_resp) {
            let _ = proxy.send_event(UserEvent::ExecuteScript(script));
        }
    }
    true
}

/// Check whether the WebView2 runtime is present and available.
pub fn check_webview2_runtime() -> Result<String, String> {
    check_webview2_runtime_with_override(
        std::env::var("WAVICAL_SIMULATE_NO_WEBVIEW2")
            .ok()
            .as_deref(),
    )
}

/// Internal helper for runtime availability checking, parameterized for unit testing.
pub fn check_webview2_runtime_with_override(
    _simulate_override: Option<&str>,
) -> Result<String, String> {
    #[cfg(debug_assertions)]
    {
        if _simulate_override.is_some() {
            return Err(
                "Simulated missing WebView2 runtime via WAVICAL_SIMULATE_NO_WEBVIEW2".to_string(),
            );
        }
    }

    wry::webview_version().map_err(|err| err.to_string())
}

/// Exit code when Microsoft Edge WebView2 Runtime is missing or unusable.
pub const EXIT_CODE_WEBVIEW2_MISSING: i32 = 1;
/// Exit code when the native host window fails to be created.
pub const EXIT_CODE_WINDOW_CREATION_FAILED: i32 = 2;
/// Exit code when WebView2 creation fails after the runtime check already succeeded.
pub const EXIT_CODE_WEBVIEW_CREATION_FAILED: i32 = 3;
/// Exit code when an existing primary instance owns the single-instance lock but did not
/// respond within the handoff deadline.
pub const EXIT_CODE_SINGLE_INSTANCE_UNRESPONSIVE: i32 = 4;

/// Structured descriptor for fatal shell startup failures so exit codes, log messages,
/// and user-facing messages remain distinct and unit-testable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupFailure {
    WebView2Missing { detail: String },
    WindowCreationFailed { app_name: String, detail: String },
    WebViewCreationFailed { app_name: String, detail: String },
    SingleInstanceUnresponsive { app_name: String, window_id: String },
}

impl StartupFailure {
    /// Distinct non-zero process exit code for this startup failure.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::WebView2Missing { .. } => EXIT_CODE_WEBVIEW2_MISSING,
            Self::WindowCreationFailed { .. } => EXIT_CODE_WINDOW_CREATION_FAILED,
            Self::WebViewCreationFailed { .. } => EXIT_CODE_WEBVIEW_CREATION_FAILED,
            Self::SingleInstanceUnresponsive { .. } => EXIT_CODE_SINGLE_INSTANCE_UNRESPONSIVE,
        }
    }

    /// Detailed diagnostic log message (always preserves the real underlying error).
    pub fn log_message(&self) -> String {
        match self {
            Self::WebView2Missing { detail } => {
                format!("WebView2 runtime unavailable: {detail}")
            }
            Self::WindowCreationFailed { app_name, detail } => {
                format!("Host window creation failed for '{app_name}': {detail}")
            }
            Self::WebViewCreationFailed { app_name, detail } => {
                format!("WebView creation failed for '{app_name}': {detail}")
            }
            Self::SingleInstanceUnresponsive {
                app_name,
                window_id,
            } => {
                format!(
                    "Single-instance handoff timed out for '{app_name}' (window_id='{window_id}'): \
                     primary instance is unresponsive"
                )
            }
        }
    }

    /// User-facing error message printed to stderr (and matching the native dialog wording).
    pub fn user_message(&self) -> String {
        match self {
            Self::WebView2Missing { detail } => format!(
                "\n====================================================================\n\
                 [Wavical Error] Microsoft Edge WebView2 Runtime is missing or unusable\n\
                 ====================================================================\n\
                 Detail: {detail}\n\n\
                 Wavical requires the Microsoft Edge WebView2 Runtime on Windows\n\
                 to create and render application windows.\n\n\
                 To install the runtime:\n\
                   1. Download from Microsoft:\n\
                      https://developer.microsoft.com/en-us/microsoft-edge/webview2/\n\
                   2. Or install via Windows Package Manager in PowerShell:\n\
                      winget install --id Microsoft.EdgeWebView2Runtime -e\n\
                 ====================================================================\n"
            ),
            Self::WindowCreationFailed { app_name, detail } => format!(
                "\n====================================================================\n\
                 [Wavical Error] Failed to create application window for {app_name}\n\
                 ====================================================================\n\
                 Detail: {detail}\n\n\
                 Check the application log for details.\n\
                 ====================================================================\n"
            ),
            Self::WebViewCreationFailed { app_name, detail } => format!(
                "\n====================================================================\n\
                 [Wavical Error] Failed to initialize WebView for {app_name}\n\
                 ====================================================================\n\
                 Detail: {detail}\n\n\
                 The WebView2 runtime was detected, but creating the WebView failed.\n\
                 Check the application log and permissions for the app data folder.\n\
                 ====================================================================\n"
            ),
            Self::SingleInstanceUnresponsive { app_name, .. } => format!(
                "{app_name} is already running but not responding. \
                 Close it in Task Manager and try again."
            ),
        }
    }
}

/// Returns `true` when blocking native error dialogs must be suppressed (unit/integration tests
/// or whenever `WAVICAL_HEADLESS_TEST` is set).
pub fn should_suppress_error_dialogs_with(
    is_test_build: bool,
    headless_env: Option<&std::ffi::OsStr>,
) -> bool {
    is_test_build || headless_env.is_some()
}

fn should_suppress_error_dialogs() -> bool {
    should_suppress_error_dialogs_with(
        cfg!(test),
        std::env::var_os("WAVICAL_HEADLESS_TEST").as_deref(),
    )
}

fn handle_startup_failure_and_exit(failure: &StartupFailure) -> ! {
    tracing::error!("{}", failure.log_message());
    eprintln!("{}", failure.user_message());
    if !should_suppress_error_dialogs() {
        match failure {
            StartupFailure::WebView2Missing { .. } => {
                wavical_native::show_missing_webview2_dialog();
            }
            StartupFailure::WindowCreationFailed { app_name, detail } => {
                wavical_native::show_window_creation_failed_dialog(app_name, detail);
            }
            StartupFailure::WebViewCreationFailed { app_name, detail } => {
                wavical_native::show_webview_creation_failed_dialog(app_name, detail);
            }
            StartupFailure::SingleInstanceUnresponsive { app_name, .. } => {
                wavical_native::show_unresponsive_instance_dialog(app_name);
            }
        }
    }
    process::exit(failure.exit_code());
}

/// Log detail with tracing, display friendly native message box, and exit when WebView2 is missing.
pub fn handle_missing_runtime_and_exit(error_detail: &str) -> ! {
    handle_startup_failure_and_exit(&StartupFailure::WebView2Missing {
        detail: error_detail.to_string(),
    });
}

/// Log detail with tracing, display friendly native message box, and exit when host window creation fails.
pub fn handle_window_creation_failed_and_exit(app_name: &str, error_detail: &str) -> ! {
    handle_startup_failure_and_exit(&StartupFailure::WindowCreationFailed {
        app_name: app_name.to_string(),
        detail: error_detail.to_string(),
    });
}

/// Log detail with tracing, display friendly native message box, and exit when WebView creation fails.
pub fn handle_webview_creation_failed_and_exit(app_name: &str, error_detail: &str) -> ! {
    handle_startup_failure_and_exit(&StartupFailure::WebViewCreationFailed {
        app_name: app_name.to_string(),
        detail: error_detail.to_string(),
    });
}

/// Log detail with tracing, display friendly native message box, and exit when an existing
/// primary instance owns the single-instance lock but did not respond before the deadline.
pub fn handle_unresponsive_instance_and_exit(app_name: &str, window_id: &str) -> ! {
    handle_startup_failure_and_exit(&StartupFailure::SingleInstanceUnresponsive {
        app_name: app_name.to_string(),
        window_id: window_id.to_string(),
    });
}

/// Compute the isolated WebView2 user data directory for an application:
/// `%LOCALAPPDATA%\wavical\<appId>\EBWebView` (with fallbacks to `%APPDATA%`, `%USERPROFILE%`, or temp dir).
pub fn get_webview_data_directory(app_id: &str) -> PathBuf {
    let base = if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_appdata).join("wavical")
    } else if let Ok(appdata) = std::env::var("APPDATA") {
        PathBuf::from(appdata).join("wavical")
    } else if let Ok(userprofile) = std::env::var("USERPROFILE") {
        PathBuf::from(userprofile)
            .join("AppData")
            .join("Local")
            .join("wavical")
    } else {
        std::env::temp_dir().join("wavical")
    };

    let sanitized_id = if app_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !app_id.is_empty()
    {
        app_id
    } else {
        "default"
    };

    base.join(sanitized_id).join("EBWebView")
}

/// Helper checking whether dynamic capability reloading via standard input is enabled in current build.
pub fn is_stdin_capability_reload_enabled() -> bool {
    cfg!(feature = "dev-shell")
}

/// Initialize window with tao.
pub fn create_window(event_loop: &EventLoop<UserEvent>, title: &str) -> Result<Window, String> {
    create_window_with_size(event_loop, title, 820, 700)
}

/// Initialize window with custom initial size.
pub fn create_window_with_size(
    event_loop: &EventLoop<UserEvent>,
    title: &str,
    width: u32,
    height: u32,
) -> Result<Window, String> {
    WindowBuilder::new()
        .with_title(title)
        .with_inner_size(LogicalSize::new(width as f64, height as f64))
        .build(event_loop)
        .map_err(|err| err.to_string())
}

/// Resolve requested protocol path and return safe HTTP response with security headers.
pub fn handle_protocol_request(
    request: Request<Vec<u8>>,
    asset_root: &Path,
    csp: &str,
    window_id: &str,
) -> Response<Cow<'static, [u8]>> {
    let req_path = request.uri().path();
    tracing::debug!("Handling protocol request for URI path: {req_path}");

    match resolve_asset_path(req_path, asset_root) {
        Ok(resolved) => match fs::read(&resolved.path) {
            Ok(bytes) => {
                tracing::debug!(
                    "Serving asset '{req_path}' with MIME '{}'",
                    resolved.mime_type
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", resolved.mime_type)
                    .header(HEADER_NOSNIFF.0, HEADER_NOSNIFF.1)
                    .header(HEADER_CSP, csp)
                    .body(Cow::Owned(bytes))
                    .unwrap_or_else(|_| build_safe_404_response(csp))
            }
            Err(io_err) => {
                tracing::error!("Failed to read asset from disk '{req_path}': {io_err}");
                build_safe_404_response(csp)
            }
        },
        Err(rejection) => {
            tracing::warn!(
                security_event = "path_rejected",
                window_id = %window_id,
                requested_path = %truncate_payload(req_path, 64),
                reason = %rejection,
                "Security check failed: protocol path rejected"
            );
            build_safe_404_response(csp)
        }
    }
}

/// Build a plain 404 response without leaking internal paths, preserving security headers.
pub fn build_safe_404_response(csp: &str) -> Response<Cow<'static, [u8]>> {
    let not_found_bytes: &'static [u8] = b"404 Not Found";
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header(HEADER_NOSNIFF.0, HEADER_NOSNIFF.1)
        .header(HEADER_CSP, csp)
        .body(Cow::Borrowed(not_found_bytes))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(not_found_bytes)))
}

/// Locate asset root directory for examples/hello.
pub fn get_asset_root() -> PathBuf {
    let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let candidates = [
        current_dir.join("examples").join("hello"),
        current_dir
            .join("..")
            .join("..")
            .join("examples")
            .join("hello"),
    ];

    for candidate in &candidates {
        if candidate.is_dir() {
            return candidate.clone();
        }
    }

    PathBuf::from("examples/hello")
}

/// Query whether devtools should be enabled.
pub fn is_devtools_enabled() -> bool {
    hardening::DEVTOOLS_COMPILED_ENABLED
}

/// Binary marker embedded only when the `test-hooks` feature is enabled.
/// Shipped `wavical-shell` and `wavical-shell-dev` binaries must never contain this marker.
#[cfg(feature = "test-hooks")]
pub const TEST_HOOKS_BINARY_MARKER: &str = "WAVICAL_TEST_HOOKS_V1_MARKER";

/// Validates a loopback-only HTTP test proxy URL (`http://127.0.0.1:<port>`).
#[cfg(feature = "test-hooks")]
pub fn validate_test_proxy_url(raw: &str) -> Result<String, String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| format!("malformed proxy URL: {e}"))?;
    if parsed.scheme() != "http" {
        return Err("test proxy scheme must be http".to_string());
    }
    if parsed.host_str() != Some("127.0.0.1") {
        return Err("test proxy host must be 127.0.0.1".to_string());
    }
    let Some(port) = parsed.port() else {
        return Err("test proxy URL must include an explicit port".to_string());
    };
    if port == 0 {
        return Err("test proxy port must be non-zero".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("test proxy URL must not include userinfo".to_string());
    }
    if (!parsed.path().is_empty() && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("test proxy URL must not include path, query, or fragment".to_string());
    }
    Ok(format!("http://127.0.0.1:{port}"))
}

/// Validates a base64 SHA-256 SPKI pin (44 chars `[A-Za-z0-9+/]{43}=`).
#[cfg(feature = "test-hooks")]
pub fn validate_test_spki_pin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 44
        || bytes[43] != b'='
        || !bytes[..43]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
    {
        return Err("test SPKI pin must be a 44-character base64 SHA-256 digest".to_string());
    }
    Ok(trimmed.to_string())
}

#[cfg(any(feature = "dev-shell", feature = "test-probe"))]
fn build_effective_browser_args(config: &WindowConfig) -> String {
    let mut parts = vec![net_policy::browser_args_for_mode(
        config.network_policy.mode,
    )];
    if let Some(port) = config.remote_debugging_port
        && port > 0
    {
        parts.push(format!("--remote-debugging-port={port}"));
    }
    #[cfg(feature = "test-hooks")]
    {
        if let Some(ref proxy_raw) = config.test_proxy
            && let Ok(proxy) = validate_test_proxy_url(proxy_raw)
        {
            parts.push(format!("--proxy-server={proxy}"));
            parts.push("--proxy-bypass-list=<-loopback>;wavical.localhost".to_string());
        }
        if let Some(ref spki_raw) = config.test_spki
            && let Ok(spki) = validate_test_spki_pin(spki_raw)
        {
            parts.push(format!("--ignore-certificate-errors-spki-list={spki}"));
        }
    }
    parts.join(" ")
}

/// Launch and run the Wavical production shell with custom asset root and window config.
pub fn run_with_config(asset_root: PathBuf, config: WindowConfig) {
    run_with_config_inner(
        asset_root,
        config,
        #[cfg(feature = "dev-shell")]
        None,
        #[cfg(feature = "test-probe")]
        None,
    );
}

/// Launch and run the Wavical dev shell with an authenticated stdin dev command session.
#[cfg(feature = "dev-shell")]
pub fn run_dev_with_config(
    asset_root: PathBuf,
    config: WindowConfig,
    dev_session: dev_channel::DevSessionHandle,
) {
    run_with_config_inner(
        asset_root,
        config,
        Some(dev_session),
        #[cfg(feature = "test-probe")]
        None,
    );
}

/// Launch and run the Wavical test-only probe shell against a built application.
#[cfg(feature = "test-probe")]
pub fn run_test_probe_with_config(
    asset_root: PathBuf,
    config: WindowConfig,
    probe_port_file: Option<PathBuf>,
) {
    run_with_config_inner(
        asset_root,
        config,
        #[cfg(feature = "dev-shell")]
        None,
        probe_port_file,
    );
}

fn run_with_config_inner(
    asset_root: PathBuf,
    mut config: WindowConfig,
    #[cfg(feature = "dev-shell")] dev_session: Option<dev_channel::DevSessionHandle>,
    #[cfg(feature = "test-probe")] probe_port_file: Option<PathBuf>,
) {
    config.asset_root = Some(asset_root.clone());

    // 0. Release hardening: neutralize dangerous debug env vars via clean relaunch,
    // then run startup self-check and refuse to start on failure.
    hardening::neutralize_release_debug_env_or_relaunch();
    let devtools = is_devtools_enabled();
    if let Err(err) = hardening::run_startup_self_check(devtools, config.backend_config.as_ref()) {
        tracing::error!(
            target: "wavical.security",
            security_event = "startup_self_check_failed",
            error = %err,
            "Refusing to start due to failed release security self-check"
        );
        eprintln!("error: {err}");
        process::exit(1);
    }
    if !cfg!(debug_assertions) && devtools {
        eprintln!("error: devtools cannot be enabled in a release build");
        process::exit(1);
    }

    // 1. Verify WebView2 runtime availability
    let webview_version = match check_webview2_runtime() {
        Ok(ver) => ver,
        Err(err) => {
            handle_missing_runtime_and_exit(&err);
        }
    };
    tracing::info!("Detected WebView2 runtime version: {webview_version}");

    let win_title = config.title.as_deref().unwrap_or("Wavical").to_string();

    // Single-instance enforcement: start the listener thread immediately upon acquiring
    // the Primary lock (even before tao EventLoop initialization) using a deferred focus
    // forwarder so no secondary launch can hit an unaccepted pipe while GUI setup runs.
    struct DeferredFocusProxy {
        proxy: Option<tao::event_loop::EventLoopProxy<UserEvent>>,
        pending_focus: bool,
    }
    let focus_dispatch = std::sync::Arc::new(std::sync::Mutex::new(DeferredFocusProxy {
        proxy: None,
        pending_focus: false,
    }));

    let mut single_instance_server = None;
    if config.single_instance {
        let args: Vec<String> = std::env::args().collect();
        match wavical_native::check_single_instance(&config.window_id, &args) {
            Ok(wavical_native::SingleInstance::Secondary) => {
                tracing::info!(
                    "Secondary instance launched; forwarded arguments to primary instance. Exiting with code 0."
                );
                std::process::exit(0);
            }
            Ok(wavical_native::SingleInstance::Unresponsive) => {
                handle_unresponsive_instance_and_exit(&win_title, &config.window_id);
            }
            Ok(wavical_native::SingleInstance::Primary(mut server)) => {
                let focus_dispatch_listener = std::sync::Arc::clone(&focus_dispatch);
                server.spawn_listener(move |args| {
                    tracing::info!(
                        "Received forwarded arguments from secondary instance: {:?}",
                        args
                    );
                    if let Ok(mut guard) = focus_dispatch_listener.lock() {
                        if let Some(ref p) = guard.proxy {
                            let _ = p.send_event(UserEvent::FocusWindow);
                        } else {
                            guard.pending_focus = true;
                        }
                    }
                });
                single_instance_server = Some(server);
            }
            Ok(wavical_native::SingleInstance::Disabled) => {
                tracing::warn!(
                    "Single-instance enforcement disabled or unavailable; proceeding normally"
                );
            }
            Err(err) => {
                tracing::warn!("Single-instance check failed ({err}); proceeding normally");
            }
        }
    }

    let effective_csp = config.effective_csp().to_string();
    tracing::info!(
        "Window '{}' configured allowed origins: {:?}, capabilities count: {}",
        config.window_id,
        config.allowed_origins,
        config.capabilities.len()
    );

    // 2. Initialize tao event loop with typed UserEvent and bind the deferred focus proxy.
    let event_loop: EventLoop<UserEvent> = EventLoopBuilder::with_user_event().build();
    let proxy = event_loop.create_proxy();

    if let Ok(mut guard) = focus_dispatch.lock() {
        let had_pending = guard.pending_focus;
        guard.pending_focus = false;
        guard.proxy = Some(proxy.clone());
        if had_pending {
            let _ = proxy.send_event(UserEvent::FocusWindow);
        }
    }

    // Ensure dynamic capabilities storage is initialized
    let dyn_caps = config.dynamic_capabilities.clone().unwrap_or_else(|| {
        std::sync::Arc::new(std::sync::RwLock::new(config.capabilities.clone()))
    });
    let mut config = config;
    config.dynamic_capabilities = Some(dyn_caps.clone());

    // 3. Create host window
    let win_width = config.initial_width.unwrap_or(820);
    let win_height = config.initial_height.unwrap_or(700);

    let window = match create_window_with_size(&event_loop, &win_title, win_width, win_height) {
        Ok(win) => win,
        Err(err) => {
            if let Some(mut srv) = single_instance_server.take() {
                srv.stop_and_release();
            }
            handle_window_creation_failed_and_exit(&win_title, &err);
        }
    };

    // Restore saved window layout state if persistence is enabled
    if config.persist_state
        && let Ok(state_path) = wavical_native::get_window_state_path(&config.window_id)
        && let Ok(raw_json) = std::fs::read_to_string(&state_path)
    {
        let screens: Vec<wavical_ipc::ScreenBounds> = event_loop
            .available_monitors()
            .map(|m| {
                let p = m.position();
                let s = m.size();
                wavical_ipc::ScreenBounds::new(p.x, p.y, s.width, s.height)
            })
            .collect();

        let resolved =
            wavical_ipc::resolve_window_state(&raw_json, win_width, win_height, &screens);

        window.set_inner_size(tao::dpi::PhysicalSize::new(resolved.width, resolved.height));
        if let (Some(x), Some(y)) = (resolved.x, resolved.y) {
            window.set_outer_position(tao::dpi::PhysicalPosition::new(x, y));
        }
        if resolved.maximized {
            window.set_maximized(true);
        }
    }

    #[cfg(not(feature = "dev-shell"))]
    if config.listen_stdin {
        tracing::warn!("Dynamic stdin command listener is disabled in production shell");
    }

    // 4. Initialize handler registry
    let mut registry = wavical_ipc::HandlerRegistry::with_core_handlers();

    struct ShellMenuProvider {
        proxy: tao::event_loop::EventLoopProxy<UserEvent>,
    }

    impl wavical_native::MenuProvider for ShellMenuProvider {
        fn show_context_menu(
            &self,
            _window_id: &str,
            items: Vec<wavical_ipc::MenuItem>,
        ) -> Result<(), String> {
            self.proxy
                .send_event(UserEvent::ShowContextMenu(items))
                .map_err(|e| format!("Failed to send ShowContextMenu event: {e}"))
        }

        fn set_tray(
            &self,
            tooltip: Option<String>,
            items: Vec<wavical_ipc::MenuItem>,
        ) -> Result<(), String> {
            self.proxy
                .send_event(UserEvent::SetTray { tooltip, items })
                .map_err(|e| format!("Failed to send SetTray event: {e}"))
        }
    }

    struct ShellShortcutProvider {
        proxy: tao::event_loop::EventLoopProxy<UserEvent>,
    }

    impl wavical_native::ShortcutProvider for ShellShortcutProvider {
        fn register_shortcuts(
            &self,
            _window_id: &str,
            shortcuts: Vec<wavical_ipc::ParsedShortcut>,
        ) -> Result<(), String> {
            self.proxy
                .send_event(UserEvent::RegisterShortcuts(shortcuts))
                .map_err(|e| format!("Failed to send RegisterShortcuts event: {e}"))
        }
    }

    let menu_provider = std::sync::Arc::new(ShellMenuProvider {
        proxy: proxy.clone(),
    });
    let shortcut_provider = std::sync::Arc::new(ShellShortcutProvider {
        proxy: proxy.clone(),
    });
    let native_service = std::sync::Arc::new(
        wavical_native::NativeService::new()
            .with_menu_provider(menu_provider)
            .with_shortcut_provider(shortcut_provider)
            .with_dialog_filters(config.dialog_filters.clone()),
    );
    registry.register_native(native_service.clone(), &config.window_id);
    let loop_native_service = native_service.clone();
    let loop_window_id = config.window_id.clone();

    // Hook muda MenuEvent to forward all tray and context menu item clicks to UI loop
    let menu_proxy = proxy.clone();
    muda::MenuEvent::set_event_handler(Some(move |event: muda::MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::MenuClicked(event.id.0));
    }));

    // Hook global_hotkey GlobalHotKeyEvent to forward shortcut presses to UI loop
    let shortcut_proxy = proxy.clone();
    global_hotkey::GlobalHotKeyEvent::set_event_handler(Some(
        move |event: global_hotkey::GlobalHotKeyEvent| {
            if event.state == global_hotkey::HotKeyState::Pressed {
                let _ = shortcut_proxy.send_event(UserEvent::ShortcutTriggered(event.id));
            }
        },
    ));

    // 5. Build the webview with custom protocol, CSP, navigation guard, popup blocker, and IPC handler
    let devtools = is_devtools_enabled();
    #[cfg(feature = "dev-shell")]
    let is_dev_session = dev_session.is_some();
    #[cfg(not(feature = "dev-shell"))]
    let is_dev_session = false;

    let effective_devtools = if is_dev_session { true } else { devtools };
    if !cfg!(debug_assertions) && effective_devtools && !is_dev_session {
        eprintln!("error: devtools cannot be enabled in a release build");
        process::exit(1);
    }
    tracing::info!("Initializing webview (devtools enabled: {effective_devtools})");

    let data_directory = get_webview_data_directory(&config.window_id);
    if let Err(err) = std::fs::create_dir_all(&data_directory) {
        tracing::warn!(
            "Failed to create webview user data directory {:?}: {err}",
            data_directory
        );
    }

    let protocol_asset_root = asset_root.clone();
    let protocol_csp = effective_csp.clone();
    let protocol_custom_csp = config.custom_csp.clone();
    let protocol_window_id = config.window_id.clone();
    let ipc_config = config.clone();
    let ipc_registry = registry.clone();
    let ipc_proxy = proxy.clone();
    let updater_op_lock = std::sync::Arc::new(std::sync::Mutex::new(()));
    let ipc_updater_op_lock = updater_op_lock.clone();

    let nav_window_id = config.window_id.clone();
    let popup_window_id = config.window_id.clone();
    let popup_rate_limiter = std::sync::Arc::new(net_policy::OpenExternalRateLimiter::default());
    let nav_rate_limiter = popup_rate_limiter.clone();
    let ipc_rate_limiter = popup_rate_limiter.clone();

    #[cfg(feature = "dev-shell")]
    let live_policy = std::sync::Arc::new(std::sync::RwLock::new(config.network_policy.clone()));
    #[cfg(feature = "dev-shell")]
    let protocol_live_policy = live_policy.clone();
    #[cfg(feature = "dev-shell")]
    let nav_live_policy = live_policy.clone();
    #[cfg(feature = "dev-shell")]
    let popup_live_policy = live_policy.clone();
    #[cfg(feature = "dev-shell")]
    let ipc_live_policy = live_policy.clone();

    #[cfg(not(feature = "dev-shell"))]
    let protocol_policy = config.network_policy.clone();
    #[cfg(not(feature = "dev-shell"))]
    let nav_policy = config.network_policy.clone();
    #[cfg(not(feature = "dev-shell"))]
    let popup_policy = config.network_policy.clone();

    #[cfg(feature = "dev-shell")]
    let dev_start_url = if config.network_policy.is_dev_command {
        config
            .network_policy
            .dev_url_origin
            .as_ref()
            .map(|o| o.as_canonical())
    } else {
        None
    };
    #[cfg(not(feature = "dev-shell"))]
    let dev_start_url: Option<String> = None;

    let start_url = if let Some(dev_url) = dev_start_url {
        dev_url
    } else if let Some(ref remote_url) = config.network_policy.remote_url {
        remote_url.clone()
    } else {
        "wavical://localhost/index.html".to_string()
    };

    let init_script = net_policy::build_init_script(&config.network_policy);
    let mut web_context = wry::WebContext::new(Some(data_directory));
    let main_doc_status = std::sync::Arc::new(std::sync::atomic::AtomicI8::new(0));
    let protocol_main_doc_status = main_doc_status.clone();
    let page_load_proxy = proxy.clone();

    let mut builder = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_devtools(effective_devtools)
        .with_initialization_script(init_script)
        .with_on_page_load_handler(move |event, url| {
            if matches!(event, wry::PageLoadEvent::Finished) {
                let _ = page_load_proxy.send_event(UserEvent::PageLoadFinished(url));
            }
        })
        .with_custom_protocol("wavical".to_string(), move |_id, request| {
            let req_path = request.uri().path().to_string();
            let resp = if protocol_custom_csp.is_some() {
                handle_protocol_request(
                    request,
                    &protocol_asset_root,
                    &protocol_csp,
                    &protocol_window_id,
                )
            } else {
                #[cfg(feature = "dev-shell")]
                {
                    let guard = protocol_live_policy
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    net_policy::handle_protocol_request_with_policy(
                        request,
                        &protocol_asset_root,
                        &guard,
                        &protocol_window_id,
                    )
                }
                #[cfg(not(feature = "dev-shell"))]
                {
                    net_policy::handle_protocol_request_with_policy(
                        request,
                        &protocol_asset_root,
                        &protocol_policy,
                        &protocol_window_id,
                    )
                }
            };
            if readiness::is_local_main_document_path(&req_path) {
                let status_val = if resp.status() == StatusCode::OK {
                    1
                } else {
                    -1
                };
                protocol_main_doc_status.store(status_val, std::sync::atomic::Ordering::Release);
            }
            resp
        })
        .with_navigation_handler(move |url| {
            #[cfg(feature = "dev-shell")]
            {
                let guard = nav_live_policy.read().unwrap_or_else(|e| e.into_inner());
                net_policy::handle_navigation_with_policy_and_opener(
                    &guard,
                    &url,
                    &nav_window_id,
                    &nav_rate_limiter,
                    net_policy::launch_system_browser_windows,
                )
            }
            #[cfg(not(feature = "dev-shell"))]
            {
                net_policy::handle_navigation_with_policy_and_opener(
                    &nav_policy,
                    &url,
                    &nav_window_id,
                    &nav_rate_limiter,
                    net_policy::launch_system_browser_windows,
                )
            }
        })
        .with_new_window_req_handler(move |url, _features| {
            #[cfg(feature = "dev-shell")]
            {
                let guard = popup_live_policy.read().unwrap_or_else(|e| e.into_inner());
                net_policy::handle_new_window_with_policy(
                    &guard,
                    &url,
                    &popup_window_id,
                    &popup_rate_limiter,
                )
            }
            #[cfg(not(feature = "dev-shell"))]
            {
                net_policy::handle_new_window_with_policy(
                    &popup_policy,
                    &url,
                    &popup_window_id,
                    &popup_rate_limiter,
                )
            }
        });

    if effective_devtools {
        builder = builder
            .with_default_context_menus(true)
            .with_browser_accelerator_keys(true);
    }

    #[cfg(not(any(feature = "dev-shell", feature = "test-probe")))]
    let browser_args = net_policy::browser_args_for_mode(config.network_policy.mode);
    #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
    let browser_args = build_effective_browser_args(&config);
    builder = builder.with_additional_browser_args(browser_args);

    let webview = match builder
        .with_ipc_handler(move |request| {
            let uri = request.uri();
            let body = request.body();

            #[cfg(feature = "dev-shell")]
            let effective_ipc_owned = {
                let current_policy = ipc_live_policy
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();

                let mut cloned = ipc_config.clone();
                cloned.network_policy = current_policy;
                cloned
            };
            #[cfg(feature = "dev-shell")]
            let effective_ipc_config: &WindowConfig = &effective_ipc_owned;
            #[cfg(not(feature = "dev-shell"))]
            let effective_ipc_config: &WindowConfig = &ipc_config;

            if net_policy::is_bridge_report_candidate(body) {
                match net_policy::process_bridge_report_message_with_opener(
                    uri,
                    true,
                    body,
                    effective_ipc_config,
                    &ipc_rate_limiter,
                    net_policy::launch_system_browser_windows,
                ) {
                    Ok(net_policy::BridgeReportOutcome::Handled(diag_opt)) => {
                        #[cfg(feature = "dev-shell")]
                        if effective_ipc_config.network_policy.is_dev_command
                            && let Some(ev) = diag_opt
                        {
                            dev_channel::emit_dev_diagnostic(&ev);
                        }
                        #[cfg(not(feature = "dev-shell"))]
                        let _ = diag_opt;
                        return;
                    }
                    Ok(net_policy::BridgeReportOutcome::Dropped) => return,
                    Ok(net_policy::BridgeReportOutcome::ForwardToIpc) => {}
                    Err(IpcOriginError::DisallowedOrigin(_)) => return,
                    Err(IpcOriginError::InvalidUri) => {
                        tracing::warn!(
                            security_event = "origin_rejected",
                            window_id = %ipc_config.window_id,
                            reason = "Unable to parse origin from request URI",
                            "Security check failed: IPC origin rejected"
                        );
                        return;
                    }
                }
            }

            // Run updater.check and updater.apply off the UI thread so downloads/extraction
            // never freeze the application window (R3 #3).
            if try_dispatch_async_updater_ipc(
                uri,
                body,
                effective_ipc_config,
                &ipc_proxy,
                &ipc_updater_op_lock,
            ) {
                return;
            }

            match process_ipc_message(uri, body, effective_ipc_config, &ipc_registry) {
                Ok(Some(response)) => match build_delivery_script(&response) {
                    Ok(script) => {
                        if let Err(err) = ipc_proxy.send_event(UserEvent::ExecuteScript(script)) {
                            tracing::error!("Failed to send ExecuteScript event: {err}");
                        }
                    }
                    Err(err) => {
                        tracing::error!("Failed to build delivery script: {err}");
                    }
                },
                Ok(None) => {}
                Err(IpcOriginError::DisallowedOrigin(_origin)) => {}
                Err(IpcOriginError::InvalidUri) => {
                    tracing::warn!(
                        security_event = "origin_rejected",
                        window_id = %ipc_config.window_id,
                        reason = "Unable to parse origin from request URI",
                        "Security check failed: IPC origin rejected"
                    );
                }
            }
        })
        .with_url(&start_url)
        .build(&window)
    {
        Ok(wv) => wv,
        Err(err) => {
            if let Some(mut srv) = single_instance_server.take() {
                srv.stop_and_release();
            }
            handle_webview_creation_failed_and_exit(&win_title, &err.to_string());
        }
    };

    // Attach renderer crash handler to detect process-gone events (WP6)
    let crash_proxy = proxy.clone();
    if let Err(err) = wavical_native::attach_renderer_crash_handler(&webview, move |reason_code| {
        let _ = crash_proxy.send_event(UserEvent::RendererProcessFailed(reason_code));
    }) {
        tracing::warn!("Failed to attach renderer crash handler: {err}");
    }

    // Helper to persist current window state if enabled
    let save_window_state_helper = |win: &Window, win_id: &str, persist: bool| {
        if !persist {
            return;
        }
        if let Ok(path) = wavical_native::get_window_state_path(win_id) {
            let pos = win.outer_position().ok();
            let size = win.inner_size();
            let maximized = win.is_maximized();
            let state = wavical_ipc::WindowState {
                x: pos.map(|p| p.x),
                y: pos.map(|p| p.y),
                width: size.width,
                height: size.height,
                maximized,
            };
            if let Err(e) = wavical_native::save_window_state(&path, &state) {
                tracing::warn!("Failed to save window state: {e}");
            }
        }
    };

    let persist_state = config.persist_state;
    let config_tray_icon = config.tray_icon.clone();
    let initial_shortcuts = config.shortcuts.clone();
    let mut retained_server = single_instance_server;
    let _retained_web_context = web_context;
    let mut crash_history: Vec<std::time::Instant> = Vec::new();
    let mut active_tray: Option<tray_icon::TrayIcon> = None;
    let shortcut_manager = wavical_native::ShortcutManager::new().ok();

    if let Some(ref sm) = shortcut_manager
        && !initial_shortcuts.is_empty()
        && let Ok(parsed) = wavical_ipc::validate_shortcut_list(&initial_shortcuts)
    {
        if let Err(e) = sm.register_all(&parsed) {
            tracing::warn!("Failed to register initial config shortcuts: {e}");
        } else {
            tracing::info!(
                count = parsed.len(),
                "Initial config shortcuts registered successfully"
            );
        }
    }

    #[cfg(feature = "dev-shell")]
    if let Some(session) = dev_session {
        let shell_version = env!("WAVICAL_VERSION_DISPLAY").to_string();
        let csp_summary = wavical_netpolicy::diagnostics::summarize_csp(
            &config.network_policy.csp_for_path("index.html"),
        );
        session.activate(proxy.clone(), shell_version, csp_summary);
    }

    #[cfg(feature = "test-probe")]
    if let Some(ref port_file) = probe_port_file
        && let Err(err) = test_probe::start_probe_server(proxy.clone(), port_file)
    {
        eprintln!("error: {err}");
        process::exit(1);
    }

    #[cfg(feature = "dev-shell")]
    let mut dev_restart_policy =
        wavical_protocol::backend_restart_policy::BackendRestartPolicy::new();

    let readiness_updater_dir = if is_dev_session {
        None
    } else {
        config.updater_dir.clone()
    };
    let readiness_version = if is_dev_session {
        None
    } else {
        config.installed_version.clone()
    };
    let updater_eligibility = if is_dev_session {
        updater::UpdaterEligibility::Disabled(updater::UpdaterDisabledReason::NotConfigured)
    } else {
        let elig = updater::evaluate_updater_eligibility(
            config.updater_config.as_ref(),
            readiness_updater_dir.as_deref(),
            readiness_version.as_deref(),
        );
        if let updater::UpdaterEligibility::Disabled(reason) = elig {
            updater::log_updater_disabled_once(reason, &config.window_id);
        }
        elig
    };
    let scheduler_config = config.clone();
    let scheduler_op_lock = updater_op_lock.clone();
    let mut updater_scheduler: Option<updater::UpdaterScheduler> = None;
    let restart_launcher_exe = config.launcher_exe.clone();
    let readiness_remote_url = config.network_policy.remote_url.clone();
    let mut readiness_tracker = if readiness_updater_dir.is_some() && readiness_version.is_some() {
        Some(readiness::AppReadinessTracker::new(
            readiness_remote_url.as_deref(),
        ))
    } else {
        None
    };
    let readiness_proxy = proxy.clone();
    let readiness_main_doc_status = main_doc_status.clone();
    let mut execute_readiness_action = move |action: readiness::ReadinessAction| match action {
        readiness::ReadinessAction::None => {}
        readiness::ReadinessAction::StartStabilityTimer => {
            let timer_proxy = readiness_proxy.clone();
            std::thread::spawn(move || {
                std::thread::sleep(readiness::APP_READY_STABILITY_DELAY);
                let _ = timer_proxy.send_event(UserEvent::ReadinessTimerElapsed);
            });
        }
        readiness::ReadinessAction::MarkReady => {
            if let (Some(dir), Some(ver)) = (
                readiness_updater_dir.as_deref(),
                readiness_version.as_deref(),
            ) {
                match updater::mark_app_ready(dir, ver) {
                    Ok(()) => {
                        tracing::info!(
                            version = %ver,
                            delay_secs = readiness::APP_READY_STABILITY_DELAY_SECS,
                            "Marked installed application version as ready"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            version = %ver,
                            error = %err,
                            "Failed to mark installed application version as ready"
                        );
                    }
                }
            }
            if updater_eligibility == updater::UpdaterEligibility::Active
                && updater_scheduler.is_none()
                && let Ok((upd_dir, check_opts)) =
                    updater::build_check_options_from_config(&scheduler_config, false)
            {
                let interval_hours = scheduler_config
                    .updater_config
                    .as_ref()
                    .map(|c| c.check_interval_hours.clamp(1, 720))
                    .unwrap_or(24);
                let interval = std::time::Duration::from_secs(interval_hours * 3600);
                updater_scheduler = Some(updater::UpdaterScheduler::start(
                    upd_dir,
                    check_opts,
                    updater::INITIAL_UPDATE_CHECK_DELAY,
                    interval,
                    scheduler_op_lock.clone(),
                ));
            }
        }
        readiness::ReadinessAction::ExcuseLaunch => {
            if let (Some(dir), Some(ver)) = (
                readiness_updater_dir.as_deref(),
                readiness_version.as_deref(),
            ) {
                match updater::excuse_launch(dir, ver) {
                    Ok(()) => {
                        tracing::info!(
                            version = %ver,
                            "Excused pending launch health strike without marking version ready"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            version = %ver,
                            error = %err,
                            "Failed to excuse pending launch health strike"
                        );
                    }
                }
            }
        }
    };
    let probe_event_proxy = proxy.clone();

    // 6. Run tao closure event loop
    tracing::info!("Entering event loop");
    event_loop.run(move |event, _, control_flow| {
        let _ = &_retained_web_context;
        *control_flow = ControlFlow::Wait;

        match event {
            Event::UserEvent(UserEvent::PageLoadFinished(url)) => {
                if let Some(ref mut tracker) = readiness_tracker {
                    if tracker.is_remote_app() {
                        if readiness::is_error_page_url(&url) {
                            let action = tracker.on_page_load_finished(
                                &url,
                                std::time::Instant::now(),
                                Some(false),
                            );
                            execute_readiness_action(action);
                        } else if let Some(ref remote_url) = readiness_remote_url {
                            let probe_url = remote_url.clone();
                            let loaded_url = url.clone();
                            let probe_proxy = probe_event_proxy.clone();
                            std::thread::spawn(move || {
                                let reachable = readiness::probe_remote_origin_reachable(
                                    &probe_url,
                                    readiness::REMOTE_OFFLINE_PROBE_TIMEOUT,
                                );
                                let _ = probe_proxy.send_event(UserEvent::RemoteProbeResult {
                                    url: loaded_url,
                                    reachable,
                                });
                            });
                        }
                    } else {
                        let status =
                            readiness_main_doc_status.load(std::sync::atomic::Ordering::Acquire);
                        if status != 0 {
                            tracker.on_local_main_document_status(status == 1);
                        }
                        let action =
                            tracker.on_page_load_finished(&url, std::time::Instant::now(), None);
                        execute_readiness_action(action);
                    }
                }
            }
            Event::UserEvent(UserEvent::RemoteProbeResult { url, reachable }) => {
                if let Some(ref mut tracker) = readiness_tracker {
                    let action = tracker.on_page_load_finished(
                        &url,
                        std::time::Instant::now(),
                        Some(reachable),
                    );
                    execute_readiness_action(action);
                }
            }
            Event::UserEvent(UserEvent::ReadinessTimerElapsed) => {
                if let Some(ref mut tracker) = readiness_tracker {
                    let action = tracker.on_stability_timer_fired(
                        std::time::Instant::now(),
                        readiness::APP_READY_STABILITY_DELAY,
                    );
                    execute_readiness_action(action);
                }
            }
            Event::UserEvent(UserEvent::ExecuteScript(script)) => {
                tracing::debug!("Evaluating response script in webview");
                if let Err(err) = webview.evaluate_script(&script) {
                    tracing::error!("Failed to evaluate script in webview: {err}");
                }
            }
            #[cfg(feature = "test-probe")]
            Event::UserEvent(UserEvent::EvalProbe { script, reply_tx }) => {
                let tx_cb = reply_tx.clone();
                if let Err(err) = webview.evaluate_script_with_callback(&script, move |res| {
                    if let Ok(mut guard) = tx_cb.lock()
                        && let Some(tx) = guard.take()
                    {
                        let _ = tx.send(Ok(res));
                    }
                }) && let Ok(mut guard) = reply_tx.lock()
                    && let Some(tx) = guard.take()
                {
                    let _ = tx.send(Err(format!("evaluate_script_with_callback failed: {err}")));
                }
            }
            Event::UserEvent(UserEvent::RendererProcessFailed(reason_code)) => {
                if let Some(ref mut tracker) = readiness_tracker {
                    tracker.on_renderer_crashed();
                }
                tracing::warn!(
                    window_id = %loop_window_id,
                    reason_code = reason_code,
                    "WebView2 renderer process gone event received"
                );

                let now = std::time::Instant::now();
                match wavical_ipc::decide_crash_recovery(&crash_history, now) {
                    wavical_ipc::CrashRecoveryDecision::Retry => {
                        crash_history.push(now);
                        tracing::info!("Reloading page once following renderer process failure");
                        if let Err(err) = webview.load_url("wavical://localhost/index.html") {
                            tracing::error!("Failed to reload page following crash: {err}");
                        }
                    }
                    wavical_ipc::CrashRecoveryDecision::GiveUp => {
                        tracing::error!(
                            window_id = %loop_window_id,
                            "Renderer process crashed repeatedly within 30 seconds; stopping retry"
                        );
                        if std::env::var("WAVICAL_HEADLESS_TEST").is_err() {
                            wavical_native::show_renderer_crashed_dialog();
                        }
                        save_window_state_helper(&window, &loop_window_id, persist_state);
                        loop_native_service.clear_window(&loop_window_id);
                        *control_flow = ControlFlow::Exit;
                    }
                }
            }
            Event::UserEvent(UserEvent::FocusWindow) => {
                tracing::info!("FocusWindow event received; restoring and focusing window");
                window.set_minimized(false);
                window.set_focus();
            }
            Event::UserEvent(UserEvent::ShowContextMenu(items)) => {
                tracing::info!(count = items.len(), "Displaying native context menu at cursor");
                let menu = wavical_native::build_muda_menu(&items);
                #[cfg(windows)]
                {
                    use tao::platform::windows::WindowExtWindows;
                    let hwnd = window.hwnd();
                    wavical_native::show_context_menu_for_hwnd(&menu, hwnd);
                }
            }
            Event::UserEvent(UserEvent::SetTray { tooltip, items }) => {
                tracing::info!(count = items.len(), "Updating system tray icon and menu");
                let menu = wavical_native::build_muda_menu(&items);
                let icon_opt = config_tray_icon.as_deref().and_then(|rel_path| {
                    match wavical_native::resolve_tray_icon_path(&asset_root, rel_path) {
                        Ok(p) => wavical_native::load_tray_icon(&p).ok(),
                        Err(e) => {
                            tracing::warn!("Failed to resolve tray icon path: {e}");
                            None
                        }
                    }
                }).or_else(|| {
                    // Safe fallback default 32x32 blue icon if none specified in config
                    let mut rgba = Vec::with_capacity(32 * 32 * 4);
                    for _ in 0..(32 * 32) {
                        rgba.extend_from_slice(&[41, 98, 255, 255]);
                    }
                    tray_icon::Icon::from_rgba(rgba, 32, 32).ok()
                });

                if let Some(ref mut existing) = active_tray {
                    existing.set_menu(Some(Box::new(menu)));
                    if let Some(ref tip) = tooltip {
                        let _ = existing.set_tooltip(Some(tip.clone()));
                    }
                    if let Some(icon) = icon_opt {
                        let _ = existing.set_icon(Some(icon));
                    }
                } else {
                    let mut builder = tray_icon::TrayIconBuilder::new().with_menu(Box::new(menu));
                    if let Some(ref tip) = tooltip {
                        builder = builder.with_tooltip(tip.clone());
                    }
                    if let Some(icon) = icon_opt {
                        builder = builder.with_icon(icon);
                    }
                    match builder.build() {
                        Ok(t) => {
                            active_tray = Some(t);
                        }
                        Err(e) => {
                            tracing::error!("Failed to build system tray icon: {e}");
                        }
                    }
                }
            }
            Event::UserEvent(UserEvent::MenuClicked(item_id)) => {
                tracing::info!(item_id = %item_id, "Menu item clicked; dispatching generic event to webview");
                let script = build_menu_event_script(&item_id);
                if let Err(err) = webview.evaluate_script(&script) {
                    tracing::error!("Failed to evaluate menu event script in webview: {err}");
                }
            }
            Event::UserEvent(UserEvent::RegisterShortcuts(shortcuts)) => {
                tracing::info!(count = shortcuts.len(), "Registering global shortcuts");
                if let Some(ref sm) = shortcut_manager
                    && let Err(err) = sm.register_all(&shortcuts)
                {
                    tracing::warn!("Failed to register shortcuts: {err}");
                }
            }
            Event::UserEvent(UserEvent::ShortcutTriggered(hotkey_id)) => {
                if let Some(ref sm) = shortcut_manager
                    && let Some(name) = sm.get_shortcut_name(hotkey_id)
                {
                    tracing::info!(shortcut = %name, "Global shortcut triggered; dispatching event to webview");
                    let script = format!(
                        "window.dispatchEvent(new CustomEvent('wavical:shortcut', {{ detail: {{ shortcut: {} }} }}));",
                        serde_json::to_string(&name).unwrap_or_default()
                    );
                    if let Err(err) = webview.evaluate_script(&script) {
                        tracing::error!("Failed to evaluate shortcut event script: {err}");
                    }
                }
            }
            #[cfg(feature = "dev-shell")]
            Event::UserEvent(UserEvent::DevCommand(req)) => match req.action {
                dev_channel::DevLoopAction::Reload => {
                    tracing::info!("Reload requested via dev server control");
                    let res = webview
                        .evaluate_script("location.reload();")
                        .map_err(|err| format!("Failed to reload webview: {err}"));
                    let _ = req.ack_tx.send(res);
                }
                dev_channel::DevLoopAction::RestartBackend => {
                    tracing::info!("Backend restart requested via dev server control");
                    let res = if let Some(svc) = config
                        .backend_service
                        .as_ref()
                        .cloned()
                        .or_else(backend::global_backend_service)
                    {
                        svc.restart().map_err(|err| err.to_string())
                    } else if config.backend_config.as_ref().is_some_and(|b| b.enabled) {
                        dev_restart_policy
                            .record_crash_and_check(std::time::Instant::now())
                            .map(|_| ())
                            .map_err(|err| format!("backend crash limit exceeded: {err}"))
                    } else {
                        Err("backend is not enabled in wavical.config.js".to_string())
                    };
                    let _ = req.ack_tx.send(res);
                }
                dev_channel::DevLoopAction::ReloadConfig {
                    capabilities,
                    network_mode: _network_mode,
                    remote_url,
                    dev_url,
                    external_links,
                } => {
                    tracing::info!(
                        "Reloading config via dev server control: capabilities={:?}",
                        capabilities
                    );
                    if let Ok(mut lock) = dyn_caps.write() {
                        let mut updated = wavical_ipc::Capabilities::new();
                        for cap in &capabilities {
                            updated.grant(cap.clone());
                        }
                        *lock = updated;
                    }
                    let (current_mode, old_recorder, old_dev_url, old_ext_links) = {
                        let guard = live_policy.read().unwrap_or_else(|e| e.into_inner());
                        (
                            guard.mode,
                            guard.recorder.clone(),
                            guard.dev_url_origin.as_ref().map(|o| o.as_canonical()),
                            guard.external_links,
                        )
                    };
                    let effective_dev_url = dev_url.or(old_dev_url);
                    let old_ext_str = match old_ext_links {
                        wavical_netpolicy::ExternalLinksMode::Browser => "browser",
                        wavical_netpolicy::ExternalLinksMode::InApp => "in-app",
                    };
                    let effective_ext_links = external_links.as_deref().unwrap_or(old_ext_str);
                    let mut updated_policy =
                        net_policy::resolve_shell_network_policy_with_options(
                            &asset_root,
                            config.project_root.as_deref(),
                            true,
                            Some(net_policy::mode_label(current_mode)),
                            effective_dev_url.as_deref(),
                            remote_url.as_deref(),
                            Some(effective_ext_links),
                            capabilities,
                        );
                    updated_policy.recorder = old_recorder;
                    if let Ok(mut policy_lock) = live_policy.write() {
                        *policy_lock = updated_policy;
                    }
                    let _ = req.ack_tx.send(Ok(()));
                }
                dev_channel::DevLoopAction::Exit => {
                    tracing::info!("Exit requested via dev server control");
                    let _ = req.ack_tx.send(Ok(()));
                    save_window_state_helper(&window, &loop_window_id, persist_state);
                    loop_native_service.clear_window(&loop_window_id);
                    *control_flow = ControlFlow::Exit;
                }
            },
            Event::UserEvent(UserEvent::UpdaterRestartRequested) => {
                tracing::info!("Updater restart requested; releasing single-instance lock and spawning launcher");
                save_window_state_helper(&window, &loop_window_id, persist_state);
                loop_native_service.clear_window(&loop_window_id);
                if let Some(mut srv) = retained_server.take() {
                    srv.stop_and_release();
                }
                if let Some(ref launcher_path) = restart_launcher_exe
                    && let Err(err) = updater::restart_via_launcher(launcher_path)
                {
                    tracing::error!(
                        target: "wavical.updater",
                        error = %err,
                        "Failed to restart application via launcher after updater.apply"
                    );
                }
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::Exit) => {
                tracing::info!("Exit requested");
                save_window_state_helper(&window, &loop_window_id, persist_state);
                loop_native_service.clear_window(&loop_window_id);
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                tracing::info!("Window close requested; saving state, clearing grants and exiting cleanly");
                if let Some(ref mut tracker) = readiness_tracker {
                    let action = tracker.on_user_close_requested();
                    execute_readiness_action(action);
                }
                save_window_state_helper(&window, &loop_window_id, persist_state);
                loop_native_service.clear_window(&loop_window_id);
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::Destroyed,
                ..
            } => {
                tracing::info!("Window destroyed event received; saving state, clearing grants and exiting cleanly");
                save_window_state_helper(&window, &loop_window_id, persist_state);
                loop_native_service.clear_window(&loop_window_id);
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

/// Maximum production shell log file size before startup rotation (5 MB).
pub const SHELL_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Opens `<local_appdata>/Wavical/apps/<app_id>/logs/shell.log` in append mode,
/// rotating `shell.log` -> `shell.log.1` when its size exceeds `max_bytes`.
/// Returns `None` if `app_id` is invalid or the file/directory cannot be opened.
pub fn prepare_rotated_log_file(
    local_appdata: &Path,
    app_id: &str,
    max_bytes: u64,
) -> Option<(PathBuf, fs::File)> {
    let log_path = wavical_config::app_log_file_path(local_appdata, app_id)?;
    let parent = log_path.parent()?;
    fs::create_dir_all(parent).ok()?;

    if let Ok(meta) = fs::metadata(&log_path)
        && meta.len() > max_bytes
    {
        let backup_path = log_path.with_file_name("shell.log.1");
        let _ = fs::remove_file(&backup_path);
        if fs::rename(&log_path, &backup_path).is_err() {
            return None;
        }
    }

    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .ok()?;
    Some((log_path, file))
}

/// Initializes production file-only tracing at `<local_appdata>/Wavical/apps/<app_id>/logs/shell.log`.
/// Never falls back to stdout/stderr and never panics if the directory or file cannot be opened.
pub fn init_production_file_logging_in_dir(
    local_appdata: Option<&Path>,
    app_id: &str,
) -> Option<PathBuf> {
    let base = local_appdata?;
    let (log_path, file) = prepare_rotated_log_file(base, app_id, SHELL_LOG_MAX_BYTES)?;
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(file))
        .try_init();
    Some(log_path)
}

/// Initializes production file-only tracing using `%LOCALAPPDATA%`.
pub fn init_production_file_logging(app_id: &str) -> Option<PathBuf> {
    let local_appdata = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    init_production_file_logging_in_dir(local_appdata.as_deref(), app_id)
}

/// Standard launcher for the main Wavical binary application.
pub fn run() {
    let asset_root = get_asset_root();
    let app_id = net_policy::resolve_manifest_app_id(&asset_root, None)
        .unwrap_or_else(|| "main".to_string());
    let _ = init_production_file_logging(&app_id);
    tracing::info!("Starting Wavical foundation shell (WP7/WP8)");
    let config = WindowConfig::default();
    run_with_config(asset_root, config);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_devtools_setting_matches_debug_assertions() {
        assert_eq!(is_devtools_enabled(), cfg!(debug_assertions));
    }

    #[test]
    fn test_devtools_strictly_disabled_in_release() {
        if !cfg!(debug_assertions) {
            assert!(
                !is_devtools_enabled(),
                "Devtools must strictly return false in release builds"
            );
        } else {
            assert!(
                is_devtools_enabled(),
                "Devtools must be enabled in debug builds"
            );
        }
    }

    #[test]
    fn test_window_config_custom_csp_override() {
        let mut config = WindowConfig::default();
        assert_eq!(config.effective_csp(), DEFAULT_CSP);

        let custom = "default-src 'self' https://api.wavical.com;";
        config.custom_csp = Some(custom.to_string());
        assert_eq!(config.effective_csp(), custom);
    }

    #[test]
    fn test_truncate_payload() {
        let short = "hello";
        assert_eq!(truncate_payload(short, 10), "hello");

        let long = "a".repeat(100);
        let truncated = truncate_payload(&long, 10);
        assert!(truncated.starts_with("aaaaaaaaaa"));
        assert!(truncated.contains("... [truncated]"));
    }

    #[test]
    fn test_simulate_missing_webview2_runtime() {
        let result = check_webview2_runtime_with_override(Some("1"));
        assert!(result.is_err());
        let err_msg = result.unwrap_err();
        assert!(err_msg.contains("Simulated missing WebView2 runtime"));
    }

    #[test]
    fn test_real_webview2_runtime_detected() {
        let result = check_webview2_runtime_with_override(None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_protocol_safe_404_response_headers() {
        let response = build_safe_404_response(DEFAULT_CSP);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers().get("X-Content-Type-Options").unwrap(),
            "nosniff"
        );
        assert_eq!(response.headers().get(HEADER_CSP).unwrap(), DEFAULT_CSP);
        assert_eq!(response.body().as_ref(), b"404 Not Found");
    }

    #[test]
    fn test_protocol_ok_response_headers() {
        let csp = DEFAULT_CSP;
        let response = Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "text/html; charset=utf-8")
            .header(HEADER_NOSNIFF.0, HEADER_NOSNIFF.1)
            .header(HEADER_CSP, csp)
            .body(Cow::Borrowed(&b"<html>ok</html>"[..]))
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("X-Content-Type-Options").unwrap(),
            "nosniff"
        );
        assert_eq!(response.headers().get(HEADER_CSP).unwrap(), DEFAULT_CSP);
    }

    #[test]
    fn test_protocol_rejection_never_leaks_internal_paths_or_error_text() {
        // A real root with a real file just outside it. With a root that does not exist, every
        // request is rejected before any traversal check runs.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("index.html"), "ok").unwrap();
        fs::write(dir.path().join("Cargo.toml"), "secret").unwrap();

        let control = Request::builder()
            .uri("wavical://localhost/index.html")
            .body(Vec::new())
            .unwrap();
        let control = handle_protocol_request(control, &root, DEFAULT_CSP, "test-win");
        assert_eq!(control.status(), StatusCode::OK);

        let attack_paths = [
            "/../Cargo.toml",
            "/..%5CCargo.toml",
            "/%2e%2e/Cargo.toml",
            "/%252e%252e/Cargo.toml",
            "/C:%5CWindows%5Cwin.ini",
            "/%5C%5Cserver%5Cshare%5Cdata",
            "/CON.txt",
            "/index.html::$DATA",
            "/index.html%00.jpg",
            "/nonexistent_file.xyz",
        ];

        for path in attack_paths {
            let req = Request::builder()
                .uri(format!("wavical://localhost{path}"))
                .body(Vec::new())
                .unwrap();

            let resp = handle_protocol_request(req, &root, DEFAULT_CSP, "test-win");
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);

            let body_str = String::from_utf8_lossy(resp.body());
            assert_eq!(
                body_str, "404 Not Found",
                "Rejection response for '{path}' must strictly be '404 Not Found'"
            );

            assert!(!body_str.contains("Cargo"));
            assert!(!body_str.contains("Windows"));
            assert!(!body_str.contains("traversal"));
            assert!(!body_str.contains("device"));
        }
    }

    #[test]
    fn test_ipc_error_response_never_leaks_internals_or_rejection_reasons() {
        let config = WindowConfig::default();
        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();
        let uri = "http://wavical.localhost/index.html"
            .parse::<Uri>()
            .unwrap();

        let ungranted_json = r#"{"id": 1, "method": "core.echo", "params": "test"}"#;
        let ungranted_res = process_ipc_message(&uri, ungranted_json, &config, &registry)
            .expect("should process valid origin")
            .expect("should return response");

        assert_eq!(
            ungranted_res.error.as_deref(),
            Some(wavical_ipc::GENERIC_METHOD_ERROR)
        );
        let err_text = ungranted_res.error.unwrap();
        assert!(!err_text.contains("capability"));
        assert!(!err_text.contains("echo"));
        assert!(!err_text.contains("/"));
        assert!(!err_text.contains("\\"));

        let unknown_json = r#"{"id": 2, "method": "system.secret_api", "params": null}"#;
        let unknown_res = process_ipc_message(&uri, unknown_json, &config, &registry)
            .expect("should process valid origin")
            .expect("should return response");

        assert_eq!(
            unknown_res.error.as_deref(),
            Some(wavical_ipc::GENERIC_METHOD_ERROR)
        );
    }

    #[test]
    fn test_malformed_and_oversize_ipc_sends_no_response_to_webview() {
        let config = WindowConfig::default();
        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();
        let valid_uri = "http://wavical.localhost/index.html"
            .parse::<Uri>()
            .unwrap();

        let malformed = "{ broken json";
        let res1 = process_ipc_message(&valid_uri, malformed, &config, &registry).unwrap();
        assert!(res1.is_none());

        let huge = "a".repeat(wavical_ipc::MAX_MESSAGE_SIZE_BYTES + 10);
        let res2 = process_ipc_message(&valid_uri, &huge, &config, &registry).unwrap();
        assert!(res2.is_none());

        let attacker_uri = "https://evil.com/page.html".parse::<Uri>().unwrap();
        let res3 = process_ipc_message(
            &attacker_uri,
            r#"{"id": 1, "method": "core.ping"}"#,
            &config,
            &registry,
        );
        assert!(matches!(res3, Err(IpcOriginError::DisallowedOrigin(_))));
    }

    #[test]
    fn test_origin_allowlist_matches_valid_origins() {
        let config = WindowConfig::default();

        let uri_http = "http://wavical.localhost/index.html"
            .parse::<Uri>()
            .unwrap();
        assert!(is_origin_allowed(&uri_http, &config.allowed_origins));

        let uri_custom = "wavical://localhost/index.html".parse::<Uri>().unwrap();
        assert!(is_origin_allowed(&uri_custom, &config.allowed_origins));

        let uri_https = "https://wavical.localhost/api".parse::<Uri>().unwrap();
        assert!(is_origin_allowed(&uri_https, &config.allowed_origins));
    }

    #[test]
    fn test_origin_allowlist_rejects_external_and_attacker_origins() {
        let config = WindowConfig::default();

        let disallowed = [
            "https://evil.com/page.html",
            "http://attacker.localhost/index.html",
            "http://localhost:8080/iframe.html",
            "http://other.domain.com/",
            "http://wavical.localhost.attacker.com/",
            "https://evil.com:443/wavical",
            "http://admin:pass@wavical.localhost/",
        ];

        for raw_uri in disallowed {
            let uri = raw_uri.parse::<Uri>().unwrap();
            assert!(
                !is_origin_allowed(&uri, &config.allowed_origins),
                "Origin '{raw_uri}' must be rejected by origin allowlist"
            );
        }
    }

    #[test]
    fn test_origin_allowlist_rejects_relative_or_invalid_uris() {
        let config = WindowConfig::default();

        let uri_relative = "/index.html".parse::<Uri>().unwrap();
        assert!(!is_origin_allowed(&uri_relative, &config.allowed_origins));

        assert!(!is_navigation_allowed(
            "wavical:/invalid-path",
            &config.allowed_origins
        ));
        assert!(!is_navigation_allowed(
            "not a valid uri ://",
            &config.allowed_origins
        ));
    }

    #[test]
    fn test_navigation_allowed_for_app_origin() {
        let config = WindowConfig::default();

        assert!(is_navigation_allowed(
            "http://wavical.localhost/index.html",
            &config.allowed_origins
        ));
        assert!(is_navigation_allowed(
            "wavical://localhost/page2.html",
            &config.allowed_origins
        ));
        assert!(is_navigation_allowed(
            "https://wavical.localhost/sub/page.html",
            &config.allowed_origins
        ));
    }

    #[test]
    fn test_navigation_denied_for_external_and_attacker_sites() {
        let config = WindowConfig::default();

        assert!(!is_navigation_allowed(
            "https://google.com",
            &config.allowed_origins
        ));
        assert!(!is_navigation_allowed(
            "https://evil.com/phishing",
            &config.allowed_origins
        ));
        assert!(!is_navigation_allowed(
            "http://wavical.localhost.attacker.com",
            &config.allowed_origins
        ));
        assert!(!is_navigation_allowed(
            "javascript:alert(1)",
            &config.allowed_origins
        ));
        assert!(!is_navigation_allowed(
            "data:text/html,evil",
            &config.allowed_origins
        ));
    }

    #[test]
    fn test_build_delivery_script_safe_escaping() {
        let payload = serde_json::json!({
            "message": "hello \"world\"",
            "quote_breakout": "\"); alert('xss'); (\"",
            "control": "\n\r\t",
            "unicode": "🦀 Wavical",
        });
        let response = wavical_ipc::Response::success(42, payload);
        let script = build_delivery_script(&response).expect("serialization should succeed");

        assert!(script.starts_with("window.__wavical_receive__(JSON.parse(\""));
        assert!(script.ends_with("\"));"));
    }

    #[test]
    fn test_registered_methods_exact_allowlist() {
        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();
        let methods = registry.registered_methods();
        let expected = vec!["core.echo".to_string(), "core.ping".to_string()];

        assert_eq!(
            methods, expected,
            "Exposed method list mismatch! Adding or removing an IPC method must be a deliberate, audited change."
        );
    }

    #[test]
    fn test_process_ipc_message_ping_granted() {
        let config = WindowConfig::default();
        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();

        let uri = "http://wavical.localhost/index.html"
            .parse::<Uri>()
            .unwrap();
        let raw_req = r#"{"id": 101, "method": "core.ping"}"#;

        let result = process_ipc_message(&uri, raw_req, &config, &registry)
            .expect("processing should succeed for valid origin");

        let response = result.expect("response should be produced");
        assert_eq!(response.id, 101);
        assert!(response.ok);
        assert_eq!(response.result.unwrap()["message"], "pong");
    }

    #[test]
    fn test_process_ipc_message_echo_ungranted() {
        let config = WindowConfig::default();
        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();

        let uri = "http://wavical.localhost/index.html"
            .parse::<Uri>()
            .unwrap();
        let raw_req = r#"{"id": 102, "method": "core.echo", "params": {"data": 123}}"#;

        let result = process_ipc_message(&uri, raw_req, &config, &registry)
            .expect("processing should succeed for valid origin");

        let response = result.expect("response should be produced");
        assert_eq!(response.id, 102);
        assert!(!response.ok);
        assert_eq!(response.error.unwrap(), wavical_ipc::GENERIC_METHOD_ERROR);
    }

    #[test]
    fn test_process_ipc_message_different_origin_rejected() {
        let config = WindowConfig::default();
        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();

        let uri = "https://malicious-site.com/exploit.html"
            .parse::<Uri>()
            .unwrap();
        let raw_req = r#"{"id": 103, "method": "core.ping"}"#;

        let result = process_ipc_message(&uri, raw_req, &config, &registry);
        match result {
            Err(IpcOriginError::DisallowedOrigin(origin)) => {
                assert_eq!(origin, "https://malicious-site.com");
            }
            other => panic!("expected DisallowedOrigin error, got: {other:?}"),
        }
    }

    #[test]
    fn test_all_security_events_emitted_on_violation() {
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();

        let config = WindowConfig::default();
        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();
        let valid_uri = "http://wavical.localhost/index.html"
            .parse::<Uri>()
            .unwrap();
        let attacker_uri = "https://attacker.com/exploit.html".parse::<Uri>().unwrap();

        // 1. Navigation blocked
        let nav_allowed = handle_navigation_request(
            "https://phishing-site.example.com",
            &config.allowed_origins,
            &config.window_id,
        );
        assert!(!nav_allowed);

        // 2. Popup blocked
        let popup_res =
            handle_new_window_request("https://popup-advert.example.com", &config.window_id);
        assert!(matches!(popup_res, NewWindowResponse::Deny));

        // 3. Path rejected
        let root = PathBuf::from("examples/hello");
        let req = Request::builder()
            .uri("wavical://localhost/..%5c..%5cWindows%5cSystem32%5ccmd.exe")
            .body(Vec::new())
            .unwrap();
        let proto_res = handle_protocol_request(req, &root, DEFAULT_CSP, &config.window_id);
        assert_eq!(proto_res.status(), StatusCode::NOT_FOUND);

        // 4. Origin rejected
        let origin_res = process_ipc_message(
            &attacker_uri,
            r#"{"id": 1, "method": "core.ping"}"#,
            &config,
            &registry,
        );
        assert!(matches!(
            origin_res,
            Err(IpcOriginError::DisallowedOrigin(_))
        ));

        // 5. Oversize message
        let oversize_payload = "X".repeat(wavical_ipc::MAX_MESSAGE_SIZE_BYTES + 1024);
        let oversize_res =
            process_ipc_message(&valid_uri, &oversize_payload, &config, &registry).unwrap();
        assert!(oversize_res.is_none());

        // 6. Malformed message
        let malformed_payload = r#"{"id": 42, "method": "invalid syntax..."#;
        let malformed_res =
            process_ipc_message(&valid_uri, malformed_payload, &config, &registry).unwrap();
        assert!(malformed_res.is_none());

        // 7. Capability denied
        let ungranted_payload = r#"{"id": 99, "method": "core.echo", "params": "secret"}"#;
        let cap_res = process_ipc_message(&valid_uri, ungranted_payload, &config, &registry)
            .unwrap()
            .unwrap();
        assert!(!cap_res.ok);
        assert_eq!(cap_res.error.unwrap(), wavical_ipc::GENERIC_METHOD_ERROR);
    }

    #[test]
    fn test_dynamic_capabilities_live_update_without_restart() {
        let dyn_caps =
            std::sync::Arc::new(std::sync::RwLock::new(wavical_ipc::Capabilities::new()));
        let config = WindowConfig {
            dynamic_capabilities: Some(dyn_caps.clone()),
            capabilities: wavical_ipc::Capabilities::new(),
            ..Default::default()
        };

        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();
        let uri = "http://wavical.localhost/index.html"
            .parse::<Uri>()
            .unwrap();

        // Initially no capabilities granted: ping should be denied
        let res1 = process_ipc_message(
            &uri,
            r#"{"id": 1, "method": "core.ping"}"#,
            &config,
            &registry,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            res1.error.as_deref(),
            Some(wavical_ipc::GENERIC_METHOD_ERROR)
        );

        // Dynamically grant core.ping
        {
            let mut lock = dyn_caps.write().unwrap();
            lock.grant("core.ping");
        }

        // Now ping should succeed immediately without changing config reference
        let res2 = process_ipc_message(
            &uri,
            r#"{"id": 2, "method": "core.ping"}"#,
            &config,
            &registry,
        )
        .unwrap()
        .unwrap();
        assert!(res2.ok);
        assert_eq!(res2.result.unwrap().get("message").unwrap(), "pong");

        // Dynamically grant core.echo as well
        {
            let mut lock = dyn_caps.write().unwrap();
            lock.grant("core.echo");
        }

        let res3 = process_ipc_message(
            &uri,
            r#"{"id": 3, "method": "core.echo", "params": "hello"}"#,
            &config,
            &registry,
        )
        .unwrap()
        .unwrap();
        assert!(res3.ok);
        assert_eq!(res3.result.unwrap(), "hello");
    }

    #[test]
    fn test_build_menu_event_script_format() {
        let script = build_menu_event_script("item.open");
        assert!(script.contains("window.dispatchEvent"));
        assert!(script.contains("'wavical:menu'"));
        assert!(script.contains("\"item.open\""));

        let script_escaped = build_menu_event_script("item\"with'quotes");
        assert!(script_escaped.contains(r#"item\"with'quotes"#));
    }

    #[test]
    fn test_bridge_script_only_exposes_invoke_and_no_other_globals() {
        let script = WAVICAL_INIT_SCRIPT;
        assert!(!script.contains("onMenu:"));
        assert!(!script.contains("onShortcut:"));
        assert!(!script.contains("__wavical_event__"));
        assert!(!script.contains("__wavical_shortcut_event__"));
    }

    #[test]
    fn test_webview_data_directory_isolation() {
        let dir1 = get_webview_data_directory("app1");
        let dir2 = get_webview_data_directory("app2");
        assert_ne!(dir1, dir2);
        assert!(dir1.ends_with(std::path::Path::new("app1").join("EBWebView")));
        assert!(dir2.ends_with(std::path::Path::new("app2").join("EBWebView")));
    }

    #[test]
    fn test_stdin_capability_reload_strictly_disabled_in_release() {
        if !cfg!(feature = "dev-shell") {
            assert!(
                !is_stdin_capability_reload_enabled(),
                "Stdin capability reload must be strictly disabled in production wavical-shell builds"
            );
        } else {
            assert!(
                is_stdin_capability_reload_enabled(),
                "Stdin capability reload enabled when dev-shell feature is active"
            );
        }
    }

    #[test]
    fn test_production_log_rotation_and_unwritable_fallback() {
        let temp = tempfile::tempdir().expect("tempdir");
        let app_id = "log-rot-app";

        // 1. Seed a log file over a small test cap and verify rotation to shell.log.1
        let (log_path, mut file) =
            prepare_rotated_log_file(temp.path(), app_id, 64).expect("initial log file");
        use std::io::Write;
        writeln!(file, "{}", "X".repeat(120)).expect("write oversized log");
        drop(file);

        let (log_path_2, mut file_2) =
            prepare_rotated_log_file(temp.path(), app_id, 64).expect("rotated log file");
        assert_eq!(log_path, log_path_2);
        let backup_path = log_path.with_file_name("shell.log.1");
        assert!(
            backup_path.is_file(),
            "shell.log.1 should be created on rotation"
        );
        assert!(
            fs::metadata(&backup_path).unwrap().len() > 64,
            "rotated backup should preserve old log contents"
        );
        writeln!(file_2, "fresh log").expect("write fresh log");
        drop(file_2);
        let fresh_contents = fs::read_to_string(&log_path).expect("read fresh shell.log");
        assert!(fresh_contents.contains("fresh log"));
        assert!(!fresh_contents.contains(&"X".repeat(120)));

        // 2. Second rotation replaces existing shell.log.1
        let mut f_grow = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f_grow, "{}", "Y".repeat(100)).unwrap();
        drop(f_grow);
        let (_p3, _f3) = prepare_rotated_log_file(temp.path(), app_id, 64).expect("2nd rotation");
        let backup_contents = fs::read_to_string(&backup_path).unwrap();
        assert!(backup_contents.contains(&"Y".repeat(100)));
        assert!(!backup_contents.contains(&"X".repeat(120)));

        // 3. Invalid / traversal / reserved appId returns None without crashing
        assert!(init_production_file_logging_in_dir(Some(temp.path()), "../evil").is_none());
        assert!(init_production_file_logging_in_dir(Some(temp.path()), "CON").is_none());
        assert!(init_production_file_logging_in_dir(None, "valid-app").is_none());

        // 4. Unwritable path (file blocking Wavical directory) returns None without crashing
        let blocked_base = temp.path().join("blocked-base");
        fs::create_dir_all(&blocked_base).unwrap();
        fs::write(blocked_base.join("Wavical"), b"not-a-directory").unwrap();
        assert!(
            prepare_rotated_log_file(&blocked_base, "valid-app", SHELL_LOG_MAX_BYTES).is_none()
        );
        assert!(init_production_file_logging_in_dir(Some(&blocked_base), "valid-app").is_none());
    }

    #[test]
    fn test_r6_startup_failures_have_distinct_exit_codes_and_messages() {
        let missing = StartupFailure::WebView2Missing {
            detail: "runtime registry key absent".to_string(),
        };
        let win_fail = StartupFailure::WindowCreationFailed {
            app_name: "Demo App".to_string(),
            detail: "CreateWindowExW failed (os error 1400)".to_string(),
        };
        let wv_fail = StartupFailure::WebViewCreationFailed {
            app_name: "Demo App".to_string(),
            detail: "E_ACCESSDENIED creating EBWebView".to_string(),
        };
        let unresp = StartupFailure::SingleInstanceUnresponsive {
            app_name: "Demo App".to_string(),
            window_id: "demo-app".to_string(),
        };

        // All four failures must have distinct, non-zero exit codes.
        let codes = [
            missing.exit_code(),
            win_fail.exit_code(),
            wv_fail.exit_code(),
            unresp.exit_code(),
        ];
        assert!(codes.iter().all(|&c| c != 0));
        let unique: std::collections::HashSet<i32> = codes.iter().copied().collect();
        assert_eq!(
            unique.len(),
            4,
            "all startup failures must have distinct exit codes"
        );

        // Real error details must be preserved in both log and user messages.
        assert!(
            missing
                .log_message()
                .contains("runtime registry key absent")
        );
        assert!(
            missing
                .user_message()
                .contains("WebView2 Runtime is missing")
        );

        assert!(win_fail.log_message().contains("CreateWindowExW failed"));
        assert!(
            win_fail
                .user_message()
                .contains("Failed to create application window")
        );
        assert!(
            !win_fail
                .user_message()
                .contains("WebView2 Runtime is missing")
        );

        assert!(
            wv_fail
                .log_message()
                .contains("E_ACCESSDENIED creating EBWebView")
        );
        assert!(
            wv_fail
                .user_message()
                .contains("Failed to initialize WebView")
        );
        assert!(
            !wv_fail
                .user_message()
                .contains("WebView2 Runtime is missing")
        );

        // Exact required wording for unresponsive primary instance.
        assert_eq!(
            unresp.user_message(),
            "Demo App is already running but not responding. Close it in Task Manager and try again."
        );
        assert!(unresp.log_message().contains("demo-app"));

        // Dialog suppression helper must suppress dialogs in tests and when WAVICAL_HEADLESS_TEST is set.
        assert!(should_suppress_error_dialogs_with(true, None));
        assert!(should_suppress_error_dialogs_with(
            false,
            Some(std::ffi::OsStr::new("1"))
        ));
        assert!(!should_suppress_error_dialogs_with(false, None));
    }
}

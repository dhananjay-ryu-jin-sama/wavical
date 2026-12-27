#![forbid(unsafe_code)]

use clap::Parser;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process;
use wavical_config::{
    AiConfig, BackendConfig, DialogFilterConfig, RuntimeSettings, UpdaterConfig,
    parse_runtime_settings_json,
};
use wavical_shell::dev_channel::{
    DEV_SESSION_TOKEN_ENV, DEV_SHELL_BINARY_MARKER, start_dev_stdin_session,
    validate_dev_startup_requirements,
};
#[cfg(feature = "test-hooks")]
use wavical_shell::{
    TEST_HOOKS_BINARY_MARKER, WindowConfigInput, build_window_config, get_asset_root, hardening,
    maybe_dump_window_config_for_test_hooks, run_dev_with_config, validate_test_proxy_url,
    validate_test_spki_pin,
};
#[cfg(not(feature = "test-hooks"))]
use wavical_shell::{
    WindowConfigInput, build_window_config, get_asset_root, hardening, run_dev_with_config,
};

#[derive(Parser, Debug)]
#[command(
    name = "wavical-shell-dev",
    about = "Wavical Development Application Shell",
    version = env!("WAVICAL_VERSION_DISPLAY")
)]
pub struct DevShellCli {
    /// Unique application identifier
    #[arg(long, env = "WAVICAL_APP_ID", default_value = "main")]
    pub app_id: String,

    /// Application semantic version from config (`app.version` / `version`)
    #[arg(long)]
    pub app_version: Option<String>,

    /// Application window title
    #[arg(long, env = "WAVICAL_WINDOW_TITLE")]
    pub window_title: Option<String>,

    /// Initial window width in pixels
    #[arg(long, env = "WAVICAL_WINDOW_WIDTH")]
    pub window_width: Option<u32>,

    /// Initial window height in pixels
    #[arg(long, env = "WAVICAL_WINDOW_HEIGHT")]
    pub window_height: Option<u32>,

    /// Capabilities grant list (JSON array/object or comma-separated list)
    #[arg(long, env = "WAVICAL_CAPABILITIES")]
    pub capabilities: Option<String>,

    /// Root directory containing web application assets
    #[arg(long, env = "WAVICAL_ASSET_ROOT")]
    pub asset_root: Option<PathBuf>,

    /// Persist window size, position, and maximized state across sessions
    #[arg(long, env = "WAVICAL_PERSIST_STATE")]
    pub persist_state: Option<bool>,

    /// Enforce single-instance application lock
    #[arg(long, env = "WAVICAL_SINGLE_INSTANCE")]
    pub single_instance: Option<bool>,

    /// Relative path inside src/ to tray icon file (WP7)
    #[arg(long, env = "WAVICAL_TRAY_ICON")]
    pub tray_icon: Option<String>,

    /// Initial global shortcuts list (JSON array or comma-separated list) (WP8)
    #[arg(long, env = "WAVICAL_SHORTCUTS")]
    pub shortcuts: Option<String>,

    /// Dialog filter mappings (JSON object) (WP4)
    #[arg(long, env = "WAVICAL_DIALOG_FILTERS")]
    pub dialog_filters: Option<String>,

    /// Optional serialized BackendConfig JSON string (Phase 4 WP5)
    #[arg(long, env = "WAVICAL_BACKEND_CONFIG")]
    pub backend_config: Option<String>,

    /// Optional serialized AiConfig JSON string
    #[arg(long)]
    pub ai_config: Option<String>,

    /// Optional serialized UpdaterConfig JSON string
    #[arg(long)]
    pub updater_config: Option<String>,

    /// Optional Windows AppUserModelID
    #[arg(long)]
    pub app_user_model_id: Option<String>,

    /// Optional validated RuntimeSettings JSON string (shared schema with wavical-manifest.json)
    #[arg(long)]
    pub runtime_settings: Option<String>,

    /// Optional project root directory (Phase 4 WP5)
    #[arg(long, env = "WAVICAL_PROJECT_ROOT")]
    pub project_root: Option<PathBuf>,

    /// Required flag to run in development mode
    #[arg(long)]
    pub dev: bool,

    /// Network mode for dev commands (open, safe, ultra-safe).
    #[arg(long)]
    pub network_mode: Option<String>,

    /// Dev server URL (localhost/127.0.0.1 with port) for dev commands only.
    #[arg(long)]
    pub dev_url: Option<String>,

    /// Remote UI URL from window.remoteUrl (dev commands only).
    #[arg(long)]
    pub remote_url: Option<String>,

    /// External link handling mode from window.externalLinks (browser | in-app).
    #[arg(long)]
    pub external_links: Option<String>,

    /// Record blocked events to .wavical/recorded-blocks.json (dev-safe / dev-ultra-safe only).
    #[arg(long)]
    pub record: bool,

    /// Enable WebView2 Chrome DevTools Protocol (CDP) on a loopback port (dev shell only).
    #[arg(long, env = "WAVICAL_DEV_REMOTE_DEBUGGING_PORT")]
    pub remote_debugging_port: Option<u16>,

    /// Loopback HTTP CONNECT proxy (`http://127.0.0.1:<port>`) for offline multi-origin tests.
    #[cfg(feature = "test-hooks")]
    #[arg(long, env = "WAVICAL_DEV_TEST_PROXY")]
    pub test_proxy: Option<String>,

    /// Base64 SHA-256 SPKI pin for the offline test proxy certificate.
    #[cfg(feature = "test-hooks")]
    #[arg(long, env = "WAVICAL_DEV_TEST_SPKI")]
    pub test_spki: Option<String>,
}

fn parse_dev_capabilities(raw: Option<&str>) -> Vec<String> {
    let mut granted = Vec::new();
    let Some(caps_raw) = raw else {
        return granted;
    };
    let trimmed = caps_raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(trimmed) {
            granted.extend(list);
        }
    } else if trimmed.starts_with('{') {
        if let Ok(map) = serde_json::from_str::<HashMap<String, bool>>(trimmed) {
            for (cap, is_granted) in map {
                if is_granted {
                    granted.push(cap);
                }
            }
        }
    } else {
        for cap in trimmed.split(',') {
            let c = cap.trim();
            if !c.is_empty() {
                granted.push(c.to_string());
            }
        }
    }
    granted.sort();
    granted.dedup();
    granted
}

fn parse_dev_shortcuts(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
    } else {
        trimmed
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

fn parse_dev_dialog_filters(raw: &str) -> BTreeMap<String, DialogFilterConfig> {
    if let Ok(map) = serde_json::from_str::<BTreeMap<String, DialogFilterConfig>>(raw) {
        return map;
    }
    if let Ok(map) = serde_json::from_str::<HashMap<String, (String, Vec<String>)>>(raw) {
        return map
            .into_iter()
            .map(|(k, (name, extensions))| (k, DialogFilterConfig { name, extensions }))
            .collect();
    }
    if let Ok(map) = serde_json::from_str::<HashMap<String, serde_json::Value>>(raw) {
        let mut res = BTreeMap::new();
        for (k, v) in map {
            if let (Some(name), Some(exts)) = (
                v.get("name").and_then(|n| n.as_str()),
                v.get("extensions").and_then(|e| e.as_array()),
            ) {
                let extensions: Vec<String> = exts
                    .iter()
                    .filter_map(|e| e.as_str().map(str::to_string))
                    .collect();
                res.insert(
                    k,
                    DialogFilterConfig {
                        name: name.to_string(),
                        extensions,
                    },
                );
            }
        }
        return res;
    }
    BTreeMap::new()
}

fn build_dev_runtime_settings(args: &DevShellCli) -> Result<RuntimeSettings, String> {
    let mut settings = if let Some(ref raw) = args.runtime_settings {
        parse_runtime_settings_json(raw).map_err(|e| format!("invalid --runtime-settings: {e}"))?
    } else {
        RuntimeSettings::default()
    };

    if args.window_title.is_some() {
        settings.window_title = args.window_title.clone();
    }
    if args.window_width.is_some() {
        settings.window_width = args.window_width;
    }
    if args.window_height.is_some() {
        settings.window_height = args.window_height;
    }
    if args.persist_state.is_some() {
        settings.persist_state = args.persist_state;
    }
    if args.single_instance.is_some() {
        settings.single_instance = args.single_instance;
    }
    if args.tray_icon.is_some() {
        settings.tray_icon = args.tray_icon.clone();
    }
    if let Some(ref raw) = args.shortcuts {
        settings.shortcuts = parse_dev_shortcuts(raw);
    }
    if let Some(ref raw) = args.dialog_filters {
        settings.dialog_filters = parse_dev_dialog_filters(raw);
    }
    if let Some(ref raw) = args.backend_config
        && let Ok(parsed) = serde_json::from_str::<BackendConfig>(raw)
    {
        settings.backend = Some(parsed);
    }
    if let Some(ref raw) = args.ai_config
        && let Ok(parsed) = serde_json::from_str::<AiConfig>(raw)
    {
        settings.ai = Some(parsed);
    }
    if let Some(ref raw) = args.updater_config
        && let Ok(parsed) = serde_json::from_str::<UpdaterConfig>(raw)
    {
        settings.updater = Some(parsed);
    }
    if args.app_user_model_id.is_some() {
        settings.app_user_model_id = args.app_user_model_id.clone();
    }

    Ok(settings)
}

fn main() {
    // Route tracing errors to stderr so stdout remains clean for JSON replies/diagnostics
    // and dev terminal output is not duplicated with raw INFO/WARN tracing lines.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::ERROR)
        .init();

    // Neutralize dangerous debug env vars before reading stdin handshake so a relaunch
    // does not consume the parent's initial auth command line.
    hardening::neutralize_release_debug_env_or_relaunch();

    let args = DevShellCli::parse();
    if args.remote_debugging_port == Some(0) {
        eprintln!("error: --remote-debugging-port must be between 1 and 65535");
        process::exit(1);
    }
    #[cfg(feature = "test-hooks")]
    let test_proxy = match args.test_proxy.as_deref() {
        Some(raw) => match validate_test_proxy_url(raw) {
            Ok(p) => Some(p),
            Err(err) => {
                eprintln!("error: invalid --test-proxy: {err}");
                process::exit(1);
            }
        },
        None => None,
    };
    #[cfg(feature = "test-hooks")]
    let test_spki = match args.test_spki.as_deref() {
        Some(raw) => match validate_test_spki_pin(raw) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!("error: invalid --test-spki: {err}");
                process::exit(1);
            }
        },
        None => None,
    };
    let asset_root = args.asset_root.clone().unwrap_or_else(get_asset_root);

    let env_token = std::env::var(DEV_SESSION_TOKEN_ENV).ok();
    let expected_token = match validate_dev_startup_requirements(
        args.dev,
        &asset_root,
        args.project_root.as_deref(),
        env_token.as_deref(),
    ) {
        Ok(tok) => tok,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    let runtime_settings = match build_dev_runtime_settings(&args) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    let granted_caps = parse_dev_capabilities(args.capabilities.as_deref());
    let input = WindowConfigInput {
        asset_root: asset_root.clone(),
        project_root: args.project_root.clone(),
        is_dev_command: true,
        app_id: args.app_id.clone(),
        installed_version: args.app_version.clone(),
        granted_capabilities: granted_caps,
        runtime_settings,
        network_mode: args.network_mode.clone(),
        dev_url: args.dev_url.clone(),
        remote_url: args.remote_url.clone(),
        external_links: args.external_links.clone(),
        record: args.record,
        updater_dir: None,
        parsed_manifest: None,
        remote_debugging_port: args.remote_debugging_port,
        #[cfg(feature = "test-hooks")]
        test_proxy,
        #[cfg(feature = "test-hooks")]
        test_spki,
    };

    let config = build_window_config(input);

    #[cfg(feature = "test-hooks")]
    {
        tracing::info!(
            test_hooks_marker = TEST_HOOKS_BINARY_MARKER,
            "Test hooks feature enabled in wavical-shell-dev"
        );
        match maybe_dump_window_config_for_test_hooks(&config) {
            Ok(true) => process::exit(0),
            Ok(false) => {}
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        }
    }

    let dev_session = match start_dev_stdin_session(expected_token) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    tracing::info!(
        marker = DEV_SHELL_BINARY_MARKER,
        "Authenticated dev shell session"
    );

    run_dev_with_config(asset_root, config, dev_session);
}

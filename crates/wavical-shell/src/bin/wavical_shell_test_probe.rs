#![forbid(unsafe_code)]

use clap::Parser;
use std::path::PathBuf;
use wavical_shell::test_probe::TEST_PROBE_BINARY_MARKER;
use wavical_shell::{
    TEST_HOOKS_BINARY_MARKER, WindowConfigInput, build_window_config, get_asset_root,
    maybe_dump_window_config_for_test_hooks, run_test_probe_with_config, validate_test_proxy_url,
    validate_test_spki_pin,
};

#[derive(Parser, Debug)]
#[command(
    name = "wavical-shell-test-probe",
    about = "Wavical Test-Only Built-App Probe Shell (never shipped in production)",
    version = env!("WAVICAL_VERSION_DISPLAY")
)]
pub struct TestProbeCli {
    /// Root directory containing web application assets and `wavical-manifest.json`.
    #[arg(long)]
    pub asset_root: Option<PathBuf>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub app_id: Option<String>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub window_title: Option<String>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub window_width: Option<u32>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub window_height: Option<u32>,

    /// Ignored in built apps (capabilities come strictly from wavical-manifest.json).
    #[arg(long)]
    pub capabilities: Option<String>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub persist_state: Option<bool>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub single_instance: Option<bool>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub tray_icon: Option<String>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub shortcuts: Option<String>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub dialog_filters: Option<String>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub backend_config: Option<String>,

    /// Ignored in built apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub project_root: Option<PathBuf>,

    /// Network mode override (ignored for built apps; read strictly from manifest).
    #[arg(long)]
    pub network_mode: Option<String>,

    /// Remote UI URL from window.remoteUrl (ignored for built apps; read strictly from manifest).
    #[arg(long)]
    pub remote_url: Option<String>,

    /// File path where the probe server writes its bound loopback port.
    #[arg(long, env = "WAVICAL_TEST_PROBE_PORT_FILE")]
    pub probe_port_file: Option<PathBuf>,

    /// Loopback HTTP CONNECT proxy URL (`http://127.0.0.1:<port>`) for offline multi-origin tests.
    #[arg(long, env = "WAVICAL_TEST_PROBE_PROXY")]
    pub test_proxy: Option<String>,

    /// Base64 SHA-256 SPKI pin for the offline test proxy certificate.
    #[arg(long, env = "WAVICAL_TEST_PROBE_SPKI")]
    pub test_spki: Option<String>,
}

fn main() {
    let args = TestProbeCli::parse();

    let test_proxy = match args.test_proxy.as_deref() {
        Some(raw) => match validate_test_proxy_url(raw) {
            Ok(p) => Some(p),
            Err(err) => {
                eprintln!("error: invalid --test-proxy: {err}");
                std::process::exit(1);
            }
        },
        None => None,
    };
    let test_spki = match args.test_spki.as_deref() {
        Some(raw) => match validate_test_spki_pin(raw) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!("error: invalid --test-spki: {err}");
                std::process::exit(1);
            }
        },
        None => None,
    };

    let asset_root = args.asset_root.unwrap_or_else(get_asset_root);
    let effective_app_id = wavical_shell::net_policy::resolve_manifest_app_id(&asset_root, None)
        .unwrap_or_else(|| "main".to_string());

    let _ = wavical_shell::init_production_file_logging(&effective_app_id);

    tracing::info!(
        marker = TEST_PROBE_BINARY_MARKER,
        test_hooks_marker = TEST_HOOKS_BINARY_MARKER,
        "Starting test-only built-app probe shell"
    );

    if let Err(reason) =
        wavical_shell::net_policy::verify_safe_mode_startup_integrity(&asset_root, None, false)
    {
        tracing::error!(
            target: "wavical.security",
            security_event = "allowlist_integrity_refused",
            reason = %reason,
            "Refusing to start safe-mode app: application files were changed and cannot start safely"
        );
        std::process::exit(1);
    }

    let mut input = WindowConfigInput::from_packaged_asset_root(&asset_root);
    input.test_proxy = test_proxy;
    input.test_spki = test_spki;
    let config = build_window_config(input);

    match maybe_dump_window_config_for_test_hooks(&config) {
        Ok(true) => std::process::exit(0),
        Ok(false) => {}
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }

    run_test_probe_with_config(asset_root, config, args.probe_port_file);
}

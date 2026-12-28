#![forbid(unsafe_code)]

use clap::Parser;
use std::path::PathBuf;
#[cfg(feature = "test-hooks")]
use wavical_shell::TEST_HOOKS_BINARY_MARKER;
use wavical_shell::{
    get_asset_root, load_packaged_window_config_with_full_launch_context, run_with_config,
};

#[derive(Parser, Debug)]
#[command(
    name = "wavical-shell",
    about = "Wavical Production Application Shell",
    version = env!("WAVICAL_VERSION_DISPLAY")
)]
pub struct ShellCli {
    /// Root directory containing web application assets and `wavical-manifest.json`.
    #[arg(long)]
    pub asset_root: Option<PathBuf>,

    /// Updater state directory passed by the launcher (validated against current_exe).
    #[arg(long)]
    pub updater_dir: Option<PathBuf>,

    /// Installed version folder name passed by the launcher (validated against current_exe).
    #[arg(long)]
    pub installed_version: Option<String>,

    /// Stable launcher executable path passed by the launcher (validated against install root).
    #[arg(long)]
    pub launcher_exe: Option<PathBuf>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub app_id: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub window_title: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub window_width: Option<u32>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub window_height: Option<u32>,

    /// Ignored in packaged apps (capabilities come strictly from wavical-manifest.json).
    #[arg(long)]
    pub capabilities: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub persist_state: Option<bool>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub single_instance: Option<bool>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub tray_icon: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub shortcuts: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub dialog_filters: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub backend_config: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub project_root: Option<PathBuf>,

    /// Network mode override (ignored for built apps; read strictly from manifest).
    #[arg(long)]
    pub network_mode: Option<String>,

    /// Remote UI URL from window.remoteUrl (ignored for built apps; read strictly from manifest).
    #[arg(long)]
    pub remote_url: Option<String>,

    /// Ignored in packaged apps (read strictly from wavical-manifest.json).
    #[arg(long)]
    pub app_user_model_id: Option<String>,

    /// Positional file paths passed through file-association launches.
    #[arg(trailing_var_arg = true)]
    pub files: Vec<String>,
}

fn main() {
    let args = ShellCli::parse();
    let asset_root = args.asset_root.unwrap_or_else(get_asset_root);

    // Packaged apps load ALL settings strictly from `<asset_root>/wavical-manifest.json`
    // via ONE strict parser (`wavical_config::parse_wavical_manifest`) and the shared
    // `build_window_config` function. CLI flags and `WAVICAL_*` environment variables
    // are intentionally ignored and cannot add capabilities or loosen any policy.
    let effective_app_id = wavical_shell::net_policy::resolve_manifest_app_id(&asset_root, None)
        .unwrap_or_else(|| "main".to_string());

    let _ = wavical_shell::init_production_file_logging(&effective_app_id);

    #[cfg(feature = "test-hooks")]
    tracing::info!(
        test_hooks_marker = TEST_HOOKS_BINARY_MARKER,
        "Test hooks feature enabled in wavical-shell (never shipped in production)"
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
        if std::env::var("WAVICAL_HEADLESS_TEST").is_err() {
            wavical_native::show_tampered_files_dialog();
        }
        std::process::exit(1);
    }

    let current_exe = std::env::current_exe().ok();
    let config = load_packaged_window_config_with_full_launch_context(
        &asset_root,
        current_exe.as_deref(),
        args.updater_dir.as_deref(),
        args.installed_version.as_deref(),
        args.launcher_exe.as_deref(),
    );

    #[cfg(windows)]
    if let Some(ref aumid) = config.app_user_model_id {
        let _ = winsafe::SetCurrentProcessExplicitAppUserModelID(aumid);
    }

    #[cfg(feature = "test-hooks")]
    match wavical_shell::maybe_dump_window_config_for_test_hooks(&config) {
        Ok(true) => std::process::exit(0),
        Ok(false) => {}
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }

    #[cfg(feature = "test-hooks")]
    match wavical_shell::readiness::maybe_run_test_hooks_readiness_scenario(&asset_root, &config) {
        Ok(true) => std::process::exit(0),
        Ok(false) => {}
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }

    #[cfg(feature = "test-hooks")]
    match wavical_shell::updater::maybe_run_test_hooks_updater_scenario(&config) {
        Ok(true) => std::process::exit(0),
        Ok(false) => {}
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }

    run_with_config(asset_root, config);
}

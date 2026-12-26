#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use wavical_launcher::{apply_installer_handoff, run_launcher, show_native_launch_error};

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.len() == 1 && (raw_args[0] == "--version" || raw_args[0] == "-V") {
        println!("wavical-launcher {}", env!("WAVICAL_VERSION_DISPLAY"));
        std::process::exit(0);
    }

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(err) => {
            show_native_launch_error(
                "Wavical Launcher Error",
                &format!("Unable to determine launcher location: {err}"),
            );
            std::process::exit(1);
        }
    };

    let Some(install_root) = exe_path.parent() else {
        show_native_launch_error(
            "Wavical Launcher Error",
            "Launcher executable has no parent directory.",
        );
        std::process::exit(1);
    };

    if raw_args.len() == 2 && raw_args[0] == "--install-handoff" {
        match apply_installer_handoff(install_root, &raw_args[1]) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("install handoff failed: {err}");
                std::process::exit(1);
            }
        }
    }
    let local_appdata = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    match run_launcher(
        install_root,
        Some(&exe_path),
        &raw_args,
        local_appdata.as_deref(),
    ) {
        Ok(_) => std::process::exit(0),
        Err(err) => {
            show_native_launch_error(
                "Application Failed to Start",
                &format!("Wavical could not verify or start this application.\n\nDetail: {err}"),
            );
            std::process::exit(1);
        }
    }
}

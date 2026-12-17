#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rerun-if-env-changed=WAVICAL_EMBED_ICON");
    println!("cargo:rerun-if-env-changed=WAVICAL_EMBED_APP_NAME");
    println!("cargo:rerun-if-env-changed=WAVICAL_EMBED_PUBLISHER");
    println!("cargo:rerun-if-env-changed=WAVICAL_EMBED_VERSION");
    println!("cargo:rerun-if-env-changed=WAVICAL_EMBED_DESCRIPTION");

    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            // Restrict implicit DLL resolution to System32 to block planted DLLs (e.g. version.dll).
            println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
        }

        let mut res = winresource::WindowsResource::new();
        let pkg_version =
            std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
        let app_name = std::env::var("WAVICAL_EMBED_APP_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Wavical App Launcher".to_string());
        let publisher = std::env::var("WAVICAL_EMBED_PUBLISHER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Wavical".to_string());
        let version = std::env::var("WAVICAL_EMBED_VERSION")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(pkg_version);
        let description = std::env::var("WAVICAL_EMBED_DESCRIPTION")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Wavical Application Launcher".to_string());

        res.set("ProductName", &app_name);
        res.set("FileDescription", &description);
        res.set("CompanyName", &publisher);
        res.set("ProductVersion", &version);
        res.set("FileVersion", &version);

        if let Ok(icon_path) = std::env::var("WAVICAL_EMBED_ICON")
            && !icon_path.trim().is_empty()
            && std::path::Path::new(icon_path.trim()).is_file()
        {
            println!("cargo:rerun-if-changed={}", icon_path.trim());
            res.set_icon(icon_path.trim());
        }

        if let Err(err) = res.compile() {
            println!("cargo:warning=winresource failed to compile launcher resources: {err}");
        }
    }
}

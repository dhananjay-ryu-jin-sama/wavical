#![forbid(unsafe_code)]

//! Phase 5 R1 tests:
//! - Requirement 6: compile-time + runtime drift guard that fails whenever a new
//!   field is added to `WindowConfig` without being handled for packaged apps.
//! - Requirement 2 & 3: strict manifest parsing (`deny_unknown_fields`), fail-closed
//!   behavior (`ultra-safe` with zero capabilities on missing/invalid manifests),
//!   denied capability enforcement, and `updater_dir` derivation from installed layout.

use std::collections::BTreeMap;
use std::fs;

use tempfile::tempdir;
use wavical_config::{
    AiCloudConfig, AiConfig, AiLocalConfig, AiMode, AiThreads, BackendConfig,
    BackendPermissionsConfig, DialogFilterConfig, PortableUpdaterMode, RuntimeSettings,
    UpdaterConfig, WavicalManifest,
};
use wavical_netpolicy::{ExternalLinksMode, NetworkMode};
use wavical_shell::{
    WindowConfig, WindowConfigInput, build_window_config, derive_packaged_updater_dir,
    load_packaged_window_config,
};

const TEST_ED25519_PUBKEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn full_non_default_runtime_settings() -> RuntimeSettings {
    let mut dialog_filters = BTreeMap::new();
    dialog_filters.insert(
        "docs".to_string(),
        DialogFilterConfig {
            name: "Documents".to_string(),
            extensions: vec!["txt".to_string(), "md".to_string()],
        },
    );

    RuntimeSettings {
        window_title: Some("Drift Guard Window".to_string()),
        window_width: Some(1024),
        window_height: Some(640),
        persist_state: Some(false),
        single_instance: Some(false),
        tray_icon: Some("icons/tray.png".to_string()),
        shortcuts: vec!["Ctrl+Shift+K".to_string(), "Alt+F9".to_string()],
        dialog_filters,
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
                child_process: true,
                workers: false,
            },
            env: vec!["APP_ENV_FLAG".to_string()],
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
            manifest_url: Some("https://updates.example.test/app/beta/manifest.json".to_string()),
            allowed_hosts: vec!["cdn.example.test".to_string()],
            public_keys: vec![TEST_ED25519_PUBKEY.to_string()],
            channel: "beta".to_string(),
            check_interval_hours: 12,
            auto_download: false,
            portable: PortableUpdaterMode::InPlace,
        }),
        app_user_model_id: Some("Acme.DriftGuardApp".to_string()),
    }
}

/// Requirement 6:
/// Exhaustively destructures `WindowConfig` WITHOUT `..` so adding ANY new field
/// to `WindowConfig` causes a compile error here until it is explicitly wired and
/// verified for packaged apps (or explicitly justified as a runtime/dev/test-only field).
#[test]
fn test_every_window_config_field_is_handled_for_packaged_apps() {
    let dir = tempdir().unwrap();
    let install_root = dir.path().join("install");
    let updater_root = install_root.join("updater");
    let version_dir = updater_root.join("versions").join("2.3.4");
    let app_dir = version_dir.join("app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(version_dir.join("package.json"), b"{}").unwrap();

    // Create allowlist so `network_policy.allowlist` is also populated in both dev and packaged.
    let allowlist_bytes =
        br#"{"version":1,"localExceptions":[{"origin":"http://localhost:4321","reason":"test"}]}"#;
    fs::write(app_dir.join("wavical.allowlist.json"), allowlist_bytes).unwrap();
    fs::write(dir.path().join("wavical.allowlist.json"), allowlist_bytes).unwrap();

    let mut caps = BTreeMap::new();
    caps.insert("core.ping".to_string(), true);
    caps.insert("core.echo".to_string(), false);
    caps.insert("dialog.openFile".to_string(), true);
    caps.insert("tray.set".to_string(), true);
    caps.insert("shortcut.register".to_string(), true);
    caps.insert("backend.invoke".to_string(), true);
    caps.insert("ai.chat".to_string(), true);
    caps.insert("updater.check".to_string(), true);
    caps.insert("updater.apply".to_string(), false);

    let settings = full_non_default_runtime_settings();
    let manifest = WavicalManifest {
        app_id: "drift-guard-app".to_string(),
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
        runtime_settings: Some(settings.clone()),
    };
    fs::write(
        app_dir.join("wavical-manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let packaged = load_packaged_window_config(&app_dir);

    let dev = build_window_config(WindowConfigInput {
        asset_root: dir.path().to_path_buf(),
        project_root: Some(dir.path().to_path_buf()),
        is_dev_command: true,
        app_id: "drift-guard-app".to_string(),
        installed_version: Some("2.3.4".to_string()),
        granted_capabilities: vec![
            "ai.chat".to_string(),
            "backend.invoke".to_string(),
            "core.ping".to_string(),
            "dialog.openFile".to_string(),
            "shortcut.register".to_string(),
            "tray.set".to_string(),
            "updater.check".to_string(),
        ],
        runtime_settings: settings,
        network_mode: Some("open".to_string()),
        dev_url: None,
        remote_url: Some("https://remote.example.test".to_string()),
        external_links: Some("in-app".to_string()),
        record: false,
        updater_dir: None,
        parsed_manifest: None,
        #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
        remote_debugging_port: None,
        #[cfg(feature = "test-hooks")]
        test_proxy: None,
        #[cfg(feature = "test-hooks")]
        test_spki: None,
    });

    // EXHAUSTIVE DESTRUCTURING (NO `..`):
    // Adding ANY field to `WindowConfig` breaks compilation right here until handled!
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
        launcher_exe,
        updater_download_options,
        app_user_model_id,
        network_policy,
        #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
        remote_debugging_port,
        #[cfg(feature = "test-hooks")]
        test_proxy,
        #[cfg(feature = "test-hooks")]
        test_spki,
    } = packaged;

    // App runtime settings MUST match dev identically and have non-default values:
    assert_eq!(window_id, dev.window_id);
    assert_eq!(window_id, "drift-guard-app");
    assert_eq!(allowed_origins, dev.allowed_origins);
    assert_eq!(capabilities.granted_list(), dev.capabilities.granted_list());
    assert!(capabilities.is_allowed("dialog.openFile"));
    assert!(capabilities.is_allowed("backend.invoke"));
    assert!(capabilities.is_allowed("ai.chat"));
    assert!(capabilities.is_allowed("updater.check"));
    assert!(
        !capabilities.is_allowed("core.echo"),
        "denied capability core.echo must stay denied"
    );
    assert!(
        !capabilities.is_allowed("updater.apply"),
        "denied capability updater.apply must stay denied"
    );

    let dyn_caps = dynamic_capabilities
        .expect("dynamic_capabilities initialized")
        .read()
        .unwrap()
        .granted_list();
    assert_eq!(dyn_caps, dev.capabilities.granted_list());

    assert_eq!(initial_width, dev.initial_width);
    assert_eq!(initial_width, Some(1024));
    assert_eq!(initial_height, dev.initial_height);
    assert_eq!(initial_height, Some(640));
    assert_eq!(title, dev.title);
    assert_eq!(title.as_deref(), Some("Drift Guard Window"));
    assert_eq!(persist_state, dev.persist_state);
    assert!(!persist_state);
    assert_eq!(single_instance, dev.single_instance);
    assert!(!single_instance);
    assert_eq!(tray_icon, dev.tray_icon);
    assert_eq!(tray_icon.as_deref(), Some("icons/tray.png"));
    assert_eq!(shortcuts, dev.shortcuts);
    assert_eq!(shortcuts, vec!["Ctrl+Shift+K", "Alt+F9"]);
    assert_eq!(dialog_filters, dev.dialog_filters);
    assert!(dialog_filters.contains_key("docs"));
    assert_eq!(backend_config, dev.backend_config);
    assert!(backend_config.as_ref().is_some_and(|b| b.enabled));
    assert_eq!(ai_config, dev.ai_config);
    assert!(ai_config.as_ref().is_some_and(|a| a.enabled));
    assert_eq!(updater_config, dev.updater_config);
    assert!(updater_config.as_ref().is_some_and(|u| u.enabled));
    assert_eq!(installed_version, dev.installed_version);
    assert_eq!(installed_version.as_deref(), Some("2.3.4"));
    assert_eq!(app_user_model_id, dev.app_user_model_id);
    assert_eq!(app_user_model_id.as_deref(), Some("Acme.DriftGuardApp"));

    // Network policy runtime settings MUST match dev:
    assert_eq!(network_policy.mode, dev.network_policy.mode);
    assert_eq!(network_policy.mode, NetworkMode::Open);
    assert_eq!(network_policy.remote_url, dev.network_policy.remote_url);
    assert_eq!(
        network_policy.remote_url.as_deref(),
        Some("https://remote.example.test")
    );
    assert_eq!(
        network_policy.remote_url_origin,
        dev.network_policy.remote_url_origin
    );
    assert_eq!(
        network_policy.external_links,
        dev.network_policy.external_links
    );
    assert_eq!(network_policy.external_links, ExternalLinksMode::InApp);
    assert_eq!(
        network_policy.app_capabilities,
        dev.network_policy.app_capabilities
    );
    assert_eq!(
        network_policy.allowlist.is_some(),
        dev.network_policy.allowlist.is_some()
    );
    assert!(network_policy.manifest_assets.is_some());
    assert!(!network_policy.is_dev_command);
    assert!(network_policy.dev_url_origin.is_none());
    assert!(network_policy.recorder.is_none());

    // Runtime / dev / test-only fields explicitly accounted for in packaged mode:
    assert!(custom_csp.is_none());
    assert!(!listen_stdin);
    assert!(project_root.is_none());
    assert!(backend_service.is_none());
    assert_eq!(asset_root.as_deref(), Some(app_dir.as_path()));
    assert_eq!(updater_dir.as_deref(), Some(updater_root.as_path()));
    assert!(launcher_exe.is_none());
    assert!(updater_download_options.is_none());
    #[cfg(any(feature = "dev-shell", feature = "test-probe"))]
    assert!(remote_debugging_port.is_none());
    #[cfg(feature = "test-hooks")]
    {
        assert!(test_proxy.is_none());
        assert!(test_spki.is_none());
    }
}

#[test]
fn test_missing_or_invalid_or_unknown_field_manifest_fails_closed_with_zero_capabilities() {
    // 1. Missing manifest -> ultra-safe with ZERO capabilities (not even core.ping)
    let missing_dir = tempdir().unwrap();
    let cfg = load_packaged_window_config(missing_dir.path());
    assert_eq!(cfg.network_policy.mode, NetworkMode::UltraSafe);
    assert!(cfg.capabilities.is_empty());
    assert!(cfg.network_policy.app_capabilities.is_empty());
    assert!(cfg.backend_config.is_none());
    assert!(cfg.ai_config.is_none());
    assert!(cfg.updater_config.is_none());
    assert!(cfg.network_policy.remote_url.is_none());

    // 2. Unknown top-level field -> rejected by strict parser -> ultra-safe, zero capabilities
    let unknown_top = tempdir().unwrap();
    fs::write(
        unknown_top.path().join("wavical-manifest.json"),
        br#"{"appId":"bad","version":"1.0.0","mode":"open","capabilities":{"core.ping":true},"assets":{},"evilExtra":1}"#,
    )
    .unwrap();
    let cfg2 = load_packaged_window_config(unknown_top.path());
    assert_eq!(cfg2.network_policy.mode, NetworkMode::UltraSafe);
    assert!(cfg2.capabilities.is_empty());

    // 3. Unknown nested runtimeSettings field -> rejected -> ultra-safe, zero capabilities
    let unknown_nested = tempdir().unwrap();
    fs::write(
        unknown_nested.path().join("wavical-manifest.json"),
        br#"{"appId":"bad","version":"1.0.0","mode":"open","capabilities":{"core.ping":true},"assets":{},"runtimeSettings":{"windowTitle":"Hi","sneaky":true}}"#,
    )
    .unwrap();
    let cfg3 = load_packaged_window_config(unknown_nested.path());
    assert_eq!(cfg3.network_policy.mode, NetworkMode::UltraSafe);
    assert!(cfg3.capabilities.is_empty());

    // 4. Missing mode field -> ultra-safe, zero capabilities
    let missing_mode = tempdir().unwrap();
    fs::write(
        missing_mode.path().join("wavical-manifest.json"),
        br#"{"appId":"nomode","version":"1.0.0","capabilities":{"core.ping":true},"assets":{}}"#,
    )
    .unwrap();
    let cfg4 = load_packaged_window_config(missing_mode.path());
    assert_eq!(cfg4.network_policy.mode, NetworkMode::UltraSafe);
    assert!(cfg4.capabilities.is_empty());

    // 5. Invalid mode value -> ultra-safe, zero capabilities
    let bad_mode = tempdir().unwrap();
    fs::write(
        bad_mode.path().join("wavical-manifest.json"),
        br#"{"appId":"badmode","version":"1.0.0","mode":"totally-open","capabilities":{"core.ping":true},"assets":{}}"#,
    )
    .unwrap();
    let cfg5 = load_packaged_window_config(bad_mode.path());
    assert_eq!(cfg5.network_policy.mode, NetworkMode::UltraSafe);
    assert!(cfg5.capabilities.is_empty());

    // 6. Path traversal in runtimeSettings.trayIcon -> rejected -> ultra-safe, zero capabilities
    let bad_tray = tempdir().unwrap();
    fs::write(
        bad_tray.path().join("wavical-manifest.json"),
        br#"{"appId":"badtray","version":"1.0.0","mode":"open","capabilities":{"core.ping":true},"assets":{},"runtimeSettings":{"trayIcon":"../../evil.png"}}"#,
    )
    .unwrap();
    let cfg6 = load_packaged_window_config(bad_tray.path());
    assert_eq!(cfg6.network_policy.mode, NetworkMode::UltraSafe);
    assert!(cfg6.capabilities.is_empty());
    assert!(cfg6.tray_icon.is_none());

    // 7. Standalone dist/ (not inside updater/versions/<v>/app) returns None for derive_packaged_updater_dir
    assert!(derive_packaged_updater_dir(missing_dir.path()).is_none());
}

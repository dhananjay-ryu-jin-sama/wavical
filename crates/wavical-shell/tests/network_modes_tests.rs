use std::fs;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use wavical_netpolicy::NetworkMode;
use wavical_netpolicy::html::hash_inline_script;
use wavical_netpolicy::limits::{
    MAX_OPEN_EXTERNAL_URL_LEN, MAX_RECORDED_EVENTS_PER_SESSION, OPEN_EXTERNAL_RATE_LIMIT_COUNT,
};
use wavical_netpolicy::origin::extract_origin;
use wavical_protocol::HEADER_NOSNIFF;
use wavical_shell::net_policy::{
    APP_ORIGIN_NEVER_ON_NETWORK_ARG, BlockRecorder, HEADER_DNS_PREFETCH_CONTROL, OpenExternalError,
    OpenExternalRateLimiter, ShellNetworkPolicy, ULTRA_SAFE_BROWSER_ARGS, authorize_bridge_request,
    browser_args_for_mode, handle_navigation_with_policy, handle_protocol_request_with_policy,
    open_external_validated, resolve_shell_network_policy,
};
use wavical_shell::{DEFAULT_CSP, HEADER_CSP, WAVICAL_INIT_SCRIPT};
use wry::http::{Request, StatusCode, Uri};

#[test]
fn built_app_cannot_be_loosened_and_missing_or_invalid_manifest_falls_back_to_ultra_safe() {
    let tmp = TempDir::new().unwrap();
    let dist = tmp.path();
    fs::write(dist.join("index.html"), b"<h1>hi</h1>").unwrap();

    // Missing manifest -> falls back to ultra-safe even if dev overrides are passed
    let p_missing = resolve_shell_network_policy(
        dist,
        None,
        false,
        Some("open"),
        Some("http://localhost:5173"),
        vec!["core.ping".into()],
    );
    assert_eq!(p_missing.mode, NetworkMode::UltraSafe);
    assert!(p_missing.dev_url_origin.is_none());

    // Invalid manifest mode -> falls back to ultra-safe
    fs::write(
        dist.join("wavical-manifest.json"),
        br#"{"appId":"a","version":"0.1.0","mode":"totally-open","assets":{}}"#,
    )
    .unwrap();
    let p_invalid = resolve_shell_network_policy(
        dist,
        None,
        false,
        Some("open"),
        Some("http://localhost:5173"),
        vec![],
    );
    assert_eq!(p_invalid.mode, NetworkMode::UltraSafe);

    // Valid open manifest -> mode is open, dev.url still ignored in built app
    fs::write(
        dist.join("wavical-manifest.json"),
        br#"{"appId":"a","version":"0.1.0","mode":"open","assets":{}}"#,
    )
    .unwrap();
    let p_open = resolve_shell_network_policy(
        dist,
        None,
        false,
        Some("ultra-safe"),
        Some("http://localhost:5173"),
        vec![],
    );
    assert_eq!(p_open.mode, NetworkMode::Open);
    assert!(p_open.dev_url_origin.is_none());

    // Safe manifest with tampered allowlist -> falls back to ultra-safe
    fs::write(dist.join("wavical.allowlist.json"), br#"{"version":1}"#).unwrap();
    fs::write(
        dist.join("wavical-manifest.json"),
        br#"{"appId":"a","version":"0.1.0","mode":"safe","allowlistSha256":"0000","assets":{}}"#,
    )
    .unwrap();
    let p_tampered = resolve_shell_network_policy(dist, None, false, None, None, vec![]);
    assert_eq!(p_tampered.mode, NetworkMode::UltraSafe);
}

#[test]
fn protocol_responses_have_csp_nosniff_and_serve_time_hash_check() {
    let tmp = TempDir::new().unwrap();
    let dist = tmp.path();
    let index_bytes = b"<!doctype html><script>console.log(1);</script>";
    fs::write(dist.join("index.html"), index_bytes).unwrap();
    let index_sha = hex::encode(Sha256::digest(index_bytes));

    let al_bytes = br#"{"version":1,"scripts":["https://cdn.example.com"]}"#;
    fs::write(dist.join("wavical.allowlist.json"), al_bytes).unwrap();
    let al_sha = hex::encode(Sha256::digest(al_bytes));

    let script_hash = hash_inline_script(b"console.log(1);");
    let manifest_json = format!(
        r#"{{
            "appId":"a",
            "version":"0.1.0",
            "mode":"safe",
            "allowlistSha256":"{al_sha}",
            "inlineScriptHashes":{{"index.html":["{}"]}},
            "assets":{{"index.html":"{index_sha}"}}
        }}"#,
        script_hash.as_csp_token()
    );
    fs::write(dist.join("wavical-manifest.json"), manifest_json).unwrap();

    let policy = resolve_shell_network_policy(dist, None, false, None, None, vec![]);
    assert_eq!(policy.mode, NetworkMode::Safe);

    // 200 OK includes safe CSP with exact script hash + nosniff
    let req = Request::builder()
        .uri("wavical://localhost/index.html")
        .body(vec![])
        .unwrap();
    let resp = handle_protocol_request_with_policy(req, dist, &policy, "win1");
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp.headers().get(HEADER_CSP).unwrap().to_str().unwrap();
    assert!(csp.contains(&script_hash.as_csp_token()));
    assert!(csp.contains("https://cdn.example.com"));
    assert_eq!(
        resp.headers().get(HEADER_NOSNIFF.0).unwrap(),
        HEADER_NOSNIFF.1
    );

    // Modified inline script hash does NOT match CSP
    let modified_hash = hash_inline_script(b"console.log(2);");
    assert!(!csp.contains(&modified_hash.as_csp_token()));

    // Rejected path traversal returns 404 with CSP and nosniff
    let bad_req = Request::builder()
        .uri("wavical://localhost/../secret.txt")
        .body(vec![])
        .unwrap();
    let bad_resp = handle_protocol_request_with_policy(bad_req, dist, &policy, "win1");
    assert_eq!(bad_resp.status(), StatusCode::NOT_FOUND);
    assert!(bad_resp.headers().get(HEADER_CSP).is_some());
    assert_eq!(
        bad_resp.headers().get(HEADER_NOSNIFF.0).unwrap(),
        HEADER_NOSNIFF.1
    );

    // Tamper 1 byte on disk -> serve-time hash check fails and returns 404
    fs::write(
        dist.join("index.html"),
        b"<!doctype html><script>console.log(2);</script>",
    )
    .unwrap();
    let req2 = Request::builder()
        .uri("wavical://localhost/index.html")
        .body(vec![])
        .unwrap();
    let resp2 = handle_protocol_request_with_policy(req2, dist, &policy, "win1");
    assert_eq!(resp2.status(), StatusCode::NOT_FOUND);
    assert!(resp2.headers().get(HEADER_CSP).is_some());
}

#[test]
fn ultra_safe_csp_unchanged_and_leak_channels_closed() {
    let tmp = TempDir::new().unwrap();
    let dist = tmp.path();
    fs::write(dist.join("index.html"), b"<h1>ultra</h1>").unwrap();
    let policy = resolve_shell_network_policy(dist, None, false, None, None, vec![]);
    assert_eq!(policy.mode, NetworkMode::UltraSafe);

    let req = Request::builder()
        .uri("wavical://localhost/index.html")
        .body(vec![])
        .unwrap();
    let resp = handle_protocol_request_with_policy(req, dist, &policy, "win1");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(HEADER_CSP).unwrap(), DEFAULT_CSP);
    assert_eq!(
        resp.headers().get(HEADER_DNS_PREFETCH_CONTROL).unwrap(),
        "off"
    );

    let bad_req = Request::builder()
        .uri("wavical://localhost/../x")
        .body(vec![])
        .unwrap();
    let bad_resp = handle_protocol_request_with_policy(bad_req, dist, &policy, "win1");
    assert_eq!(bad_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(bad_resp.headers().get(HEADER_CSP).unwrap(), DEFAULT_CSP);
    assert_eq!(
        bad_resp.headers().get(HEADER_DNS_PREFETCH_CONTROL).unwrap(),
        "off"
    );

    assert!(ULTRA_SAFE_BROWSER_ARGS.contains("--dns-prefetch-disable"));
    assert!(ULTRA_SAFE_BROWSER_ARGS.contains("OptimizationHints"));
    assert!(ULTRA_SAFE_BROWSER_ARGS.contains("NetworkTimeServiceQuerying"));
    assert!(ULTRA_SAFE_BROWSER_ARGS.contains("msWebOOUI,msPdfOOUI,msSmartScreenProtection"));
}

#[test]
fn every_network_mode_keeps_the_app_origin_off_the_network() {
    assert_eq!(
        APP_ORIGIN_NEVER_ON_NETWORK_ARG,
        "--host-resolver-rules=\"MAP wavical.localhost ~NOTFOUND\""
    );
    for mode in [NetworkMode::Open, NetworkMode::Safe, NetworkMode::UltraSafe] {
        let args = browser_args_for_mode(mode);
        assert!(args.contains(APP_ORIGIN_NEVER_ON_NETWORK_ARG), "{mode:?}");
        assert!(
            args.contains("msWebOOUI,msPdfOOUI,msSmartScreenProtection"),
            "{mode:?}"
        );
        // Chromium keeps only the last of a repeated switch, so each must appear once.
        assert_eq!(args.matches("--disable-features=").count(), 1, "{mode:?}");
        assert_eq!(
            args.matches("--host-resolver-rules=").count(),
            1,
            "{mode:?}"
        );
    }
    assert!(browser_args_for_mode(NetworkMode::UltraSafe).contains("--dns-prefetch-disable"));
}

#[test]
fn multi_origin_local_server_and_baseline_in_all_three_modes() {
    // Multi-origin local listeners (distinct ephemeral ports = distinct RFC 6454 origins)
    let l_allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let p_allowed = l_allowed.local_addr().unwrap().port();
    let l_blocked = TcpListener::bind("127.0.0.1:0").unwrap();
    let p_blocked = l_blocked.local_addr().unwrap().port();

    let allowed_origin = format!("http://127.0.0.1:{p_allowed}");
    let blocked_origin = format!("http://127.0.0.1:{p_blocked}");

    let tmp = TempDir::new().unwrap();
    let al_json = format!(
        r#"{{
            "version": 1,
            "openExternal": ["https://docs.company.com"],
            "remoteUi": {{ "origin": "https://app.company.com", "bridge": ["core.ping"] }},
            "localExceptions": [{{ "origin": "{allowed_origin}", "reason": "local test origin" }}]
        }}"#
    );
    fs::write(tmp.path().join("wavical.allowlist.json"), al_json).unwrap();

    for mode in [NetworkMode::Open, NetworkMode::Safe, NetworkMode::UltraSafe] {
        let mode_str = match mode {
            NetworkMode::Open => "open",
            NetworkMode::Safe => "safe",
            NetworkMode::UltraSafe => "ultra-safe",
        };
        let policy = resolve_shell_network_policy(
            tmp.path(),
            Some(tmp.path()),
            true,
            Some(mode_str),
            Some("http://localhost:5173"),
            vec!["core.ping".into(), "notify.send".into()],
        );

        // Baseline: blocked schemes denied in EVERY mode
        for bad in [
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "data:text/html,<script>",
            "blob:https://app.company.com/1",
            "ftp://example.com/a",
            "ms-settings:privacy",
        ] {
            assert!(!handle_navigation_with_policy(&policy, bad, "win1"));
            let rl = OpenExternalRateLimiter::default();
            assert!(matches!(
                open_external_validated(&policy, bad, "win1", &rl, |_| Ok(())),
                Err(OpenExternalError::PolicyDenied(_))
            ));
        }

        // Baseline: bridge denied for iframes and unconfigured origins in EVERY mode
        let app_uri: Uri = "http://wavical.localhost/index.html".parse().unwrap();
        assert!(authorize_bridge_request(&policy, &app_uri, true, "win1").is_ok());
        assert!(authorize_bridge_request(&policy, &app_uri, false, "win1").is_err());

        let evil_uri: Uri = format!("{blocked_origin}/").parse().unwrap();
        assert!(authorize_bridge_request(&policy, &evil_uri, true, "win1").is_err());

        // dev.url bridge works in dev command in EVERY mode
        let dev_uri: Uri = "http://localhost:5173/".parse().unwrap();
        assert!(authorize_bridge_request(&policy, &dev_uri, true, "win1").is_ok());

        // localExceptions: allowed in open & safe, refused in ultra-safe
        let can_nav_local = handle_navigation_with_policy(&policy, &allowed_origin, "win1");
        let can_nav_blocked = handle_navigation_with_policy(&policy, &blocked_origin, "win1");
        assert!(!can_nav_blocked);
        match mode {
            NetworkMode::Open | NetworkMode::Safe => assert!(can_nav_local),
            NetworkMode::UltraSafe => assert!(!can_nav_local),
        }
    }

    // Init script guards against iframes
    assert!(WAVICAL_INIT_SCRIPT.contains("window.top !== window.self"));
    assert_ne!(
        extract_origin(&allowed_origin).unwrap(),
        extract_origin(&blocked_origin).unwrap()
    );
}

#[test]
fn open_external_length_https_and_rate_limit_enforced() {
    let policy = ShellNetworkPolicy {
        mode: NetworkMode::Open,
        ..Default::default()
    };

    let rl = OpenExternalRateLimiter::default();
    let launched = Arc::new(AtomicUsize::new(0));

    // HTTP rejected even in open mode
    assert!(matches!(
        open_external_validated(&policy, "http://example.com", "win1", &rl, |_| Ok(())),
        Err(OpenExternalError::PolicyDenied(_))
    ));

    // Over 2048 chars rejected
    let too_long = format!(
        "https://example.com/{}",
        "a".repeat(MAX_OPEN_EXTERNAL_URL_LEN)
    );
    assert!(matches!(
        open_external_validated(&policy, &too_long, "win1", &rl, |_| Ok(())),
        Err(OpenExternalError::PolicyDenied(_))
    ));

    // 5 calls allowed, 6th rate-limited
    for _ in 0..OPEN_EXTERNAL_RATE_LIMIT_COUNT {
        let c = launched.clone();
        assert!(
            open_external_validated(
                &policy,
                "https://example.com/docs",
                "win1",
                &rl,
                move |_| {
                    c.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
            )
            .is_ok()
        );
    }
    assert_eq!(
        launched.load(Ordering::Relaxed),
        OPEN_EXTERNAL_RATE_LIMIT_COUNT
    );
    assert_eq!(
        open_external_validated(&policy, "https://example.com/docs", "win1", &rl, |_| Ok(())),
        Err(OpenExternalError::RateLimited)
    );

    // Rate limiter resets after window
    let rl2 = OpenExternalRateLimiter::default();
    let t0 = Instant::now();
    for _ in 0..OPEN_EXTERNAL_RATE_LIMIT_COUNT {
        assert!(rl2.check_and_record(t0));
    }
    assert!(!rl2.check_and_record(t0));
    assert!(rl2.check_and_record(t0 + std::time::Duration::from_secs(11)));
}

#[test]
fn built_app_ignores_dev_url_and_remote_ui_bridge_subset_enforced() {
    let tmp = TempDir::new().unwrap();
    let mut policy = resolve_shell_network_policy(
        tmp.path(),
        None,
        false,
        Some("open"),
        Some("http://localhost:5173"),
        vec!["core.ping".into(), "notify.send".into()],
    );
    let dev_uri: Uri = "http://localhost:5173/".parse().unwrap();
    assert!(authorize_bridge_request(&policy, &dev_uri, true, "win1").is_err());

    // Safe mode remoteUi bridge returns only remoteUi.bridge subset
    let al = wavical_netpolicy::allowlist::Allowlist::parse_bytes(
        br#"{"version":1,"remoteUi":{"origin":"https://app.company.com","bridge":["core.ping"]}}"#,
    )
    .unwrap();
    policy.mode = NetworkMode::Safe;
    policy.allowlist = Some(al);
    policy.remote_url_origin = Some(extract_origin("https://app.company.com").unwrap());

    let rui_uri: Uri = "https://app.company.com/dashboard".parse().unwrap();
    let granted = authorize_bridge_request(&policy, &rui_uri, true, "win1").unwrap();
    assert_eq!(granted, vec!["core.ping".to_string()]);
    assert!(authorize_bridge_request(&policy, &rui_uri, false, "win1").is_err());
}

#[test]
fn recorder_caps_at_10000_and_strips_queries_and_paths() {
    let tmp = TempDir::new().unwrap();
    let rec_path = tmp.path().join(".wavical").join("recorded-blocks.json");
    let rec = BlockRecorder::new(Some(rec_path.clone()));

    rec.record_raw(
        "scripts",
        "https://cdn.example.com/v1/app.js?token=SECRET_MARKER_QUERY_123&user=bob#frag",
    );
    let snap = rec.snapshot();
    assert_eq!(snap.total_events, 1);
    assert_eq!(snap.entries.len(), 1);
    assert_eq!(snap.entries[0].block_type, "scripts");
    assert_eq!(snap.entries[0].origin, "https://cdn.example.com");
    assert_eq!(snap.entries[0].count, 1);

    let on_disk = fs::read_to_string(&rec_path).unwrap();
    assert!(!on_disk.contains("SECRET_MARKER_QUERY_123"));
    assert!(!on_disk.contains("/v1/app.js"));

    for i in 0..(MAX_RECORDED_EVENTS_PER_SESSION + 50) {
        rec.record_raw(
            "images",
            &format!("https://img{}.example.com/pic.png?q=1", i % 5),
        );
    }
    let capped = rec.snapshot();
    assert_eq!(capped.total_events, MAX_RECORDED_EVENTS_PER_SESSION);
}

#[test]
fn f5_mailto_tel_and_external_links_and_foreign_bridge_isolation() {
    use std::sync::Mutex;
    use wavical_netpolicy::ExternalLinksMode;
    use wavical_shell::net_policy::{
        BridgeReportOutcome, ExternalLinkClickOutcome, build_init_script,
        handle_external_link_click, handle_navigation_with_policy_and_opener,
        process_bridge_report_message_with_opener, resolve_shell_network_policy_with_options,
    };
    use wavical_shell::{WindowConfig, process_ipc_message};

    // 1. Open mode: mailto: and tel: allowed by default; other schemes, overlong, and encoded header injections rejected
    let open_policy = ShellNetworkPolicy {
        mode: NetworkMode::Open,
        ..Default::default()
    };
    let rl = OpenExternalRateLimiter::default();
    let captured_urls = Arc::new(Mutex::new(Vec::<String>::new()));

    for valid_uri in [
        "mailto:hello@example.com",
        "mailto:hello@example.com?subject=Hello%20World",
        "tel:+1-555-0100",
    ] {
        let cap = captured_urls.clone();
        let res = open_external_validated(&open_policy, valid_uri, "win1", &rl, move |u| {
            cap.lock().unwrap().push(u.to_string());
            Ok(())
        });
        assert!(res.is_ok(), "expected '{valid_uri}' to succeed: {res:?}");
    }
    {
        let urls = captured_urls.lock().unwrap();
        assert_eq!(urls.len(), 3);
        assert_eq!(urls[0], "mailto:hello@example.com");
        assert_eq!(urls[1], "mailto:hello@example.com?subject=Hello%20World");
        assert_eq!(urls[2], "tel:+1-555-0100");
    }

    let overlong_mailto = format!(
        "mailto:user@example.com?body={}",
        "a".repeat(MAX_OPEN_EXTERNAL_URL_LEN)
    );
    for rejected_uri in [
        "sms:+15550100",
        "whatsapp://send?text=hi",
        "skype:echo123?call",
        "ms-settings:display",
        "file:///C:/Windows/win.ini",
        "http://example.com",
        "mailto:",
        "tel:",
        "mailto://evil.com/a@b.com",
        "tel://evil.com/+123",
        "mailto:hello@example.com\r\nBcc:evil@evil.com",
        "mail\nto:hello@example.com",
        "mailto:hello@example.com?subject=Hi%0d%0aBcc:evil@evil.com",
        "mailto:hello@example.com?subject=Hi%0ABcc:evil@evil.com",
        "mailto:hello@example.com?subject=Hi%00",
        "mailto:hello@example.com?subject=Hi%250d%250aBcc:evil@evil.com",
        "tel:+1555%0a0100",
        overlong_mailto.as_str(),
    ] {
        let rl_bad = OpenExternalRateLimiter::default();
        let err = open_external_validated(&open_policy, rejected_uri, "win1", &rl_bad, |_| {
            panic!("opener must never be called for rejected URI '{rejected_uri}'")
        });
        assert!(
            matches!(err, Err(OpenExternalError::PolicyDenied(_))),
            "expected PolicyDenied for '{rejected_uri}', got {err:?}"
        );
    }

    // 2. Safe mode: requires explicit openExternalSchemes; ultra-safe never allows
    let safe_none = resolve_shell_network_policy_with_options(
        TempDir::new().unwrap().path(),
        None,
        true,
        Some("safe"),
        None,
        None,
        None,
        vec![],
    );
    let rl_safe = OpenExternalRateLimiter::default();
    assert!(matches!(
        open_external_validated(
            &safe_none,
            "mailto:hello@example.com",
            "win1",
            &rl_safe,
            |_| Ok(())
        ),
        Err(OpenExternalError::PolicyDenied(_))
    ));

    let safe_tmp = TempDir::new().unwrap();
    fs::write(
        safe_tmp.path().join("wavical.allowlist.json"),
        br#"{"version":1,"openExternal":["https://docs.company.com"],"navigate":["https://login.company.com"],"openExternalSchemes":["mailto"]}"#,
    )
    .unwrap();
    let safe_mailto_only = resolve_shell_network_policy_with_options(
        safe_tmp.path(),
        Some(safe_tmp.path()),
        true,
        Some("safe"),
        None,
        None,
        None,
        vec![],
    );
    assert!(
        open_external_validated(
            &safe_mailto_only,
            "mailto:hello@example.com",
            "win1",
            &rl_safe,
            |_| Ok(())
        )
        .is_ok()
    );
    assert!(matches!(
        open_external_validated(
            &safe_mailto_only,
            "tel:+15550100",
            "win1",
            &rl_safe,
            |_| Ok(())
        ),
        Err(OpenExternalError::PolicyDenied(_))
    ));

    let ultra_policy = ShellNetworkPolicy::default();
    assert!(matches!(
        open_external_validated(
            &ultra_policy,
            "mailto:hello@example.com",
            "win1",
            &rl_safe,
            |_| Ok(())
        ),
        Err(OpenExternalError::PolicyDenied(_))
    ));
    assert!(matches!(
        open_external_validated(&ultra_policy, "tel:+15550100", "win1", &rl_safe, |_| Ok(())),
        Err(OpenExternalError::PolicyDenied(_))
    ));

    // 3. External top-level link click in open mode (default "browser") opens browser & app stays put;
    //    redirect / app-initiated navigation still navigates in-app;
    //    externalLinks: "in-app" restores old behaviour; bridge never available on foreign origin.
    let rl_click = OpenExternalRateLimiter::default();
    let opened_clicks = Arc::new(Mutex::new(Vec::<String>::new()));
    let oc = opened_clicks.clone();
    assert_eq!(
        handle_external_link_click(
            &open_policy,
            "https://example.com/about",
            "win1",
            &rl_click,
            move |u| {
                oc.lock().unwrap().push(u.to_string());
                Ok(())
            }
        ),
        ExternalLinkClickOutcome::OpenedExternal
    );
    assert_eq!(
        opened_clicks.lock().unwrap().as_slice(),
        &["https://example.com/about".to_string()]
    );
    // Same-origin link stays in-app
    assert_eq!(
        handle_external_link_click(
            &open_policy,
            "http://wavical.localhost/page2.html",
            "win1",
            &rl_click,
            |_| panic!("same-origin link must not open external browser")
        ),
        ExternalLinkClickOutcome::NavigateInApp
    );
    // mailto: via navigation handler opens OS handler and returns false (app URL unchanged)
    let nav_mail_opened = Arc::new(Mutex::new(Vec::<String>::new()));
    let nmo = nav_mail_opened.clone();
    assert!(!handle_navigation_with_policy_and_opener(
        &open_policy,
        "mailto:hello@example.com",
        "win1",
        &rl_click,
        move |u| {
            nmo.lock().unwrap().push(u.to_string());
            Ok(())
        }
    ));
    assert_eq!(
        nav_mail_opened.lock().unwrap().as_slice(),
        &["mailto:hello@example.com".to_string()]
    );
    // Redirect-based login flow (non-click navigation in open mode) navigates in-app
    assert!(handle_navigation_with_policy_and_opener(
        &open_policy,
        "https://idp.example.com/oauth/authorize",
        "win1",
        &rl_click,
        |_| Ok(())
    ));
    // Safe mode navigate allowlist origin stays in-app on click too
    assert_eq!(
        handle_external_link_click(
            &safe_mailto_only,
            "https://login.company.com/sso",
            "win1",
            &rl_click,
            |_| panic!("navigate-allowlisted origin must stay in-app")
        ),
        ExternalLinkClickOutcome::NavigateInApp
    );
    // Safe mode openExternal origin opens in browser on click
    assert_eq!(
        handle_external_link_click(
            &safe_mailto_only,
            "https://docs.company.com/guide",
            "win1",
            &rl_click,
            |_| Ok(())
        ),
        ExternalLinkClickOutcome::OpenedExternal
    );

    // externalLinks: "in-app" in build manifest is loaded strictly by shell policy
    let inapp_dist = TempDir::new().unwrap();
    fs::write(inapp_dist.path().join("index.html"), b"<h1>in-app</h1>").unwrap();
    fs::write(
        inapp_dist.path().join("wavical-manifest.json"),
        r#"{"appId":"a","version":"0.1.0","mode":"open","externalLinks":"in-app","assets":{}}"#,
    )
    .unwrap();
    let p_inapp_manifest =
        resolve_shell_network_policy(inapp_dist.path(), None, false, None, None, vec![]);
    assert_eq!(p_inapp_manifest.external_links, ExternalLinksMode::InApp);

    // externalLinks: "in-app" restores old behaviour (cross-origin link navigates in-app)
    let in_app_policy = ShellNetworkPolicy {
        mode: NetworkMode::Open,
        external_links: ExternalLinksMode::InApp,
        ..Default::default()
    };
    assert_eq!(
        handle_external_link_click(
            &in_app_policy,
            "https://example.com/docs",
            "win1",
            &rl_click,
            |_| panic!("in-app externalLinks must not open system browser for https link")
        ),
        ExternalLinkClickOutcome::NavigateInApp
    );
    // mailto: still opens OS handler even when externalLinks == "in-app"
    assert_eq!(
        handle_external_link_click(
            &in_app_policy,
            "mailto:hello@example.com",
            "win1",
            &rl_click,
            |_| Ok(())
        ),
        ExternalLinkClickOutcome::OpenedExternal
    );

    // Bridge is NEVER available on a foreign origin (neither JS init script nor Rust IPC)
    let init_js = build_init_script(&in_app_policy);
    assert!(!init_js.contains("https://example.com"));
    assert!(init_js.contains("internal.openExternal"));
    let foreign_uri: Uri = "https://example.com/docs".parse().unwrap();
    assert!(authorize_bridge_request(&in_app_policy, &foreign_uri, true, "win1").is_err());
    let win_cfg = WindowConfig {
        network_policy: in_app_policy.clone(),
        ..Default::default()
    };
    let reg = wavical_ipc::HandlerRegistry::with_core_handlers();
    assert!(
        process_ipc_message(
            &foreign_uri,
            r#"{"id":1,"method":"core.ping","params":{}}"#,
            &win_cfg,
            &reg
        )
        .is_err()
    );
    // Foreign origin cannot invoke internal.openExternal either
    assert!(
        process_bridge_report_message_with_opener(
            &foreign_uri,
            true,
            r#"{"id":0,"method":"internal.openExternal","params":{"url":"https://evil.com","topFrame":true}}"#,
            &win_cfg,
            &rl_click,
            |_| Ok(())
        )
        .is_err()
    );
    // App origin internal.openExternal click message opens external browser in default browser mode
    let app_uri: Uri = "http://wavical.localhost/index.html".parse().unwrap();
    let app_cfg = WindowConfig {
        network_policy: open_policy,
        ..Default::default()
    };
    let bridged_open = Arc::new(Mutex::new(Vec::<String>::new()));
    let bo = bridged_open.clone();
    let outcome = process_bridge_report_message_with_opener(
        &app_uri,
        true,
        r#"{"id":0,"method":"internal.openExternal","params":{"url":"https://example.com/","topFrame":true}}"#,
        &app_cfg,
        &rl_click,
        move |u| {
            bo.lock().unwrap().push(u.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(outcome, BridgeReportOutcome::Handled(None));
    assert_eq!(
        bridged_open.lock().unwrap().as_slice(),
        &["https://example.com/".to_string()]
    );
}

#[test]
fn f5_open_external_logs_scheme_only_never_address() {
    use std::collections::HashMap;
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};
    use std::thread::ThreadId;
    use tracing_subscriber::fmt::MakeWriter;

    type PerThreadBuffers = Arc<Mutex<HashMap<ThreadId, Arc<Mutex<Vec<u8>>>>>>;

    #[derive(Clone)]
    struct ThreadScopedWriter {
        buffers: PerThreadBuffers,
    }

    struct OptionalBufGuard(Option<Arc<Mutex<Vec<u8>>>>);

    impl Write for OptionalBufGuard {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Some(ref target) = self.0 {
                target.lock().unwrap().extend_from_slice(buf);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for ThreadScopedWriter {
        type Writer = OptionalBufGuard;

        fn make_writer(&'a self) -> Self::Writer {
            let tid = std::thread::current().id();
            let buf = self.buffers.lock().unwrap().get(&tid).cloned();
            OptionalBufGuard(buf)
        }
    }

    // Install ONE global subscriber (instead of `with_default`) so parallel tests
    // running without a subscriber can never race on tracing's callsite interest cache
    // and stick the `open_external_allowed` callsite at `Interest::never()`.
    static CAPTURE_BUFFERS: OnceLock<PerThreadBuffers> = OnceLock::new();
    let buffers = CAPTURE_BUFFERS
        .get_or_init(|| {
            let map: PerThreadBuffers = Arc::new(Mutex::new(HashMap::new()));
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(ThreadScopedWriter {
                    buffers: map.clone(),
                })
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            tracing::callsite::rebuild_interest_cache();
            map
        })
        .clone();

    let my_tid = std::thread::current().id();
    let my_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    buffers.lock().unwrap().insert(my_tid, my_buf.clone());

    let policy = ShellNetworkPolicy {
        mode: NetworkMode::Open,
        ..Default::default()
    };
    let rl = OpenExternalRateLimiter::default();

    open_external_validated(
        &policy,
        "mailto:SECRET_ALICE@corp.example?subject=CONFIDENTIAL_SUBJ",
        "win-log",
        &rl,
        |_| Ok(()),
    )
    .unwrap();
    open_external_validated(&policy, "tel:+1-555-867-5309", "win-log", &rl, |_| Ok(())).unwrap();

    buffers.lock().unwrap().remove(&my_tid);

    let captured = String::from_utf8(my_buf.lock().unwrap().clone()).unwrap();
    assert!(
        captured.contains("open_external_allowed"),
        "expected open_external_allowed in captured logs, got: {captured:?}"
    );
    assert!(captured.contains("scheme=mailto"));
    assert!(captured.contains("scheme=tel"));
    assert!(!captured.contains("SECRET_ALICE"));
    assert!(!captured.contains("corp.example"));
    assert!(!captured.contains("CONFIDENTIAL_SUBJ"));
    assert!(!captured.contains("867-5309"));
}

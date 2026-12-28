#![forbid(unsafe_code)]

//! Production shell startup readiness tracker for Phase 4/5 two-strike rollback (R2).
//!
//! Security & reliability invariants:
//! - Only Rust decides readiness; the webview page has no IPC method or signal that
//!   can mark a version ready or excuse a launch.
//! - A local app is marked ready only after Rust serves its main document (`/` or
//!   `/index.html`) with HTTP `200 OK`, WebView2 reports `PageLoadEvent::Finished`
//!   for the app origin, no renderer crash occurs, and the app stays alive for
//!   [`APP_READY_STABILITY_DELAY`] (5 seconds).
//! - A `remoteUrl` app being offline does not count as a failed version (the pending
//!   launch strike is excused without marking an unverified version ready).
//! - Quick user close (`WindowEvent::CloseRequested`) after a clean main-page load
//!   but before 5 seconds excuses the launch strike without marking the version ready
//!   (so two quick closes never roll back a healthy version, while `previous` remains
//!   protected until a full 5-second run completes).
//! - Renderer crash, failed page load / white screen, or unexpected early process exit
//!   are never marked ready and never excused, so two consecutive failures roll back.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use wavical_netpolicy::origin::{ParsedOrigin, extract_origin};

/// Required healthy uptime in seconds after the main page finishes loading before
/// marking the active version as ready in `updater/health.json`.
pub const APP_READY_STABILITY_DELAY_SECS: u64 = 5;

/// Required healthy uptime [`Duration`] after the main page finishes loading.
pub const APP_READY_STABILITY_DELAY: Duration = Duration::from_secs(APP_READY_STABILITY_DELAY_SECS);

/// Timeout used by the background TCP reachability probe for `remoteUrl` apps.
pub const REMOTE_OFFLINE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Test-hooks-only environment variable selecting a headless readiness lifecycle
/// scenario in `test-hooks` builds. Never compiled into production `wavical-shell`.
#[cfg(feature = "test-hooks")]
pub const TEST_READINESS_SCENARIO_ENV: &str = "WAVICAL_TEST_READINESS_SCENARIO";

/// Test-hooks-only environment variable overriding the stability delay (in ms) for
/// fast automated tests. Never compiled into production `wavical-shell`.
#[cfg(feature = "test-hooks")]
pub const TEST_READY_DELAY_MS_ENV: &str = "WAVICAL_TEST_READY_DELAY_MS";

/// Action the shell runtime should execute in response to a lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessAction {
    /// No action needed.
    None,
    /// Start the [`APP_READY_STABILITY_DELAY`] background timer.
    StartStabilityTimer,
    /// Mark the active version ready in `updater/health.json`.
    MarkReady,
    /// Undo this launch's pending failure strike without setting `ready = true`.
    ExcuseLaunch,
}

/// Terminal outcome recorded once per process launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessOutcome {
    MarkedReady,
    ExcusedQuickClose,
    ExcusedRemoteOffline,
    Failed,
}

/// Pure, deterministic readiness state machine driven exclusively by Rust shell events.
#[derive(Debug, Clone)]
pub struct AppReadinessTracker {
    is_remote_app: bool,
    expected_remote_origin: Option<ParsedOrigin>,
    main_document_served_ok: Option<bool>,
    main_page_finished_at: Option<Instant>,
    offline_detected_at: Option<Instant>,
    timer_started: bool,
    renderer_crashed: bool,
    page_load_failed: bool,
    remote_offline: bool,
    settled: Option<ReadinessOutcome>,
}

impl AppReadinessTracker {
    /// Create a tracker for either a local app (`remote_url == None`) or a `remoteUrl` app.
    #[must_use]
    pub fn new(remote_url: Option<&str>) -> Self {
        let expected_remote_origin = remote_url.and_then(|u| extract_origin(u).ok());
        Self {
            is_remote_app: remote_url.is_some(),
            expected_remote_origin,
            main_document_served_ok: None,
            main_page_finished_at: None,
            offline_detected_at: None,
            timer_started: false,
            renderer_crashed: false,
            page_load_failed: false,
            remote_offline: false,
            settled: None,
        }
    }

    /// Return the settled outcome for this launch, if any.
    #[must_use]
    pub fn outcome(&self) -> Option<ReadinessOutcome> {
        self.settled
    }

    /// Return whether this tracker is configured for a `remoteUrl` app.
    #[must_use]
    pub fn is_remote_app(&self) -> bool {
        self.is_remote_app
    }

    /// Record the HTTP status of the local main document (`/` or `/index.html`) served
    /// directly by Rust's `wavical://` protocol handler.
    pub fn on_local_main_document_status(&mut self, status_ok: bool) {
        if self.is_remote_app || self.settled.is_some() {
            return;
        }
        self.main_document_served_ok = Some(status_ok);
        if !status_ok {
            self.page_load_failed = true;
            self.main_page_finished_at = None;
        }
    }

    /// Handle WebView2's `PageLoadEvent::Finished(loaded_url)` callback.
    ///
    /// For `remoteUrl` apps, `remote_reachable` supplies the result of Rust's TCP
    /// reachability check (`Some(true)` = online, `Some(false)` = offline, `None` = probe pending).
    pub fn on_page_load_finished(
        &mut self,
        loaded_url: &str,
        now: Instant,
        remote_reachable: Option<bool>,
    ) -> ReadinessAction {
        if self.settled.is_some() || self.renderer_crashed {
            return ReadinessAction::None;
        }

        if !self.is_remote_app {
            if self.main_document_served_ok == Some(true)
                && !self.page_load_failed
                && is_local_app_url(loaded_url)
            {
                if self.main_page_finished_at.is_none() {
                    self.main_page_finished_at = Some(now);
                }
                return self.maybe_start_timer();
            }
            self.page_load_failed = true;
            self.main_page_finished_at = None;
            return ReadinessAction::None;
        }

        // Remote UI app
        if is_error_page_url(loaded_url) || remote_reachable == Some(false) {
            self.remote_offline = true;
            self.main_page_finished_at = None;
            if self.offline_detected_at.is_none() {
                self.offline_detected_at = Some(now);
            }
            return self.maybe_start_timer();
        }

        let matches_remote = self
            .expected_remote_origin
            .as_ref()
            .is_some_and(|expected| {
                extract_origin(loaded_url)
                    .ok()
                    .is_some_and(|actual| &actual == expected)
            });

        if matches_remote {
            match remote_reachable {
                Some(true) => {
                    self.remote_offline = false;
                    if self.main_page_finished_at.is_none() {
                        self.main_page_finished_at = Some(now);
                    }
                    return self.maybe_start_timer();
                }
                None => {
                    // Wait for background reachability probe result before deciding online vs offline.
                    return ReadinessAction::None;
                }
                Some(false) => {
                    self.remote_offline = true;
                    if self.offline_detected_at.is_none() {
                        self.offline_detected_at = Some(now);
                    }
                    return self.maybe_start_timer();
                }
            }
        }

        self.page_load_failed = true;
        self.main_page_finished_at = None;
        ReadinessAction::None
    }

    /// Record a WebView2 renderer process crash (`RendererProcessFailed`).
    /// Prevents the launch from ever being marked ready or excused.
    pub fn on_renderer_crashed(&mut self) {
        self.renderer_crashed = true;
        self.main_page_finished_at = None;
        self.offline_detected_at = None;
        self.remote_offline = false;
        if self.settled.is_none() {
            self.settled = Some(ReadinessOutcome::Failed);
        }
    }

    /// Handle the stability timer firing after `min_delay`.
    pub fn on_stability_timer_fired(
        &mut self,
        now: Instant,
        min_delay: Duration,
    ) -> ReadinessAction {
        if self.settled.is_some() || self.renderer_crashed {
            return ReadinessAction::None;
        }

        if self.remote_offline {
            if self
                .offline_detected_at
                .is_some_and(|t| now.duration_since(t) >= min_delay)
            {
                self.settled = Some(ReadinessOutcome::ExcusedRemoteOffline);
                return ReadinessAction::ExcuseLaunch;
            }
            return ReadinessAction::None;
        }

        if !self.page_load_failed
            && self
                .main_page_finished_at
                .is_some_and(|t| now.duration_since(t) >= min_delay)
        {
            self.settled = Some(ReadinessOutcome::MarkedReady);
            return ReadinessAction::MarkReady;
        }

        ReadinessAction::None
    }

    /// Handle an explicit user window close (`WindowEvent::CloseRequested`).
    ///
    /// Decision (R2 #4):
    /// - If the main page loaded cleanly with zero crashes/errors and the user simply
    ///   closes the window before 5 seconds, excuse this launch's pending strike without
    ///   setting `ready = true`. Two quick closes therefore never roll back a healthy
    ///   version, while `previous` remains protected until a full 5-second run completes.
    /// - If a `remoteUrl` app is offline and the user closes it, excuse the strike.
    /// - If the page failed to load (white screen / 404) or never finished loading,
    ///   do NOT excuse it — it counts as a failed launch so broken versions roll back.
    pub fn on_user_close_requested(&mut self) -> ReadinessAction {
        if self.settled.is_some() || self.renderer_crashed {
            return ReadinessAction::None;
        }

        if self.remote_offline {
            self.settled = Some(ReadinessOutcome::ExcusedRemoteOffline);
            return ReadinessAction::ExcuseLaunch;
        }

        if self.main_page_finished_at.is_some() && !self.page_load_failed {
            self.settled = Some(ReadinessOutcome::ExcusedQuickClose);
            return ReadinessAction::ExcuseLaunch;
        }

        self.settled = Some(ReadinessOutcome::Failed);
        ReadinessAction::None
    }

    fn maybe_start_timer(&mut self) -> ReadinessAction {
        if self.timer_started {
            ReadinessAction::None
        } else {
            self.timer_started = true;
            ReadinessAction::StartStabilityTimer
        }
    }
}

/// Return `true` if `uri_path` is the local application main document (`/` or `/index.html`).
#[must_use]
pub fn is_local_main_document_path(uri_path: &str) -> bool {
    let trimmed = uri_path.trim();
    trimmed.is_empty() || trimmed == "/" || trimmed == "/index.html" || trimmed == "index.html"
}

/// Return `true` if `url` is a browser error or blank page (indicating failed/offline load).
#[must_use]
pub fn is_error_page_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("about:blank")
        || lower.starts_with("chrome-error://")
        || lower.starts_with("edge://")
        || lower.starts_with("data:")
}

/// Return `true` if `url` belongs to the local Wavical virtual application origin.
#[must_use]
pub fn is_local_app_url(url: &str) -> bool {
    let Ok(uri) = url.trim().parse::<wry::http::Uri>() else {
        return false;
    };
    let Some(origin) = crate::extract_origin(&uri) else {
        return false;
    };
    matches!(
        origin.as_str(),
        "wavical://localhost" | "http://wavical.localhost" | "https://wavical.localhost"
    )
}

/// Safe TCP reachability probe used to distinguish an offline `remoteUrl` host from
/// an online host. Never sends credentials or application data.
#[must_use]
pub fn probe_remote_origin_reachable(remote_url: &str, timeout: Duration) -> bool {
    let Ok(parsed) = url::Url::parse(remote_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let Some(port) = parsed.port_or_known_default() else {
        return false;
    };
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

/// Execute a `test-hooks`-only headless readiness lifecycle scenario using the exact
/// production [`AppReadinessTracker`], protocol handler, and updater state functions.
/// Never compiled into production `wavical-shell`.
#[cfg(feature = "test-hooks")]
pub fn maybe_run_test_hooks_readiness_scenario(
    asset_root: &std::path::Path,
    config: &crate::WindowConfig,
) -> Result<bool, String> {
    let Ok(scenario_raw) = std::env::var(TEST_READINESS_SCENARIO_ENV) else {
        return Ok(false);
    };
    let scenario = scenario_raw.trim();
    if scenario.is_empty() {
        return Ok(false);
    }

    let delay = std::env::var(TEST_READY_DELAY_MS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(APP_READY_STABILITY_DELAY);

    let remote_url = config.network_policy.remote_url.as_deref();
    let mut tracker = AppReadinessTracker::new(remote_url);

    let apply_action = |action: ReadinessAction| -> Result<(), String> {
        let (Some(updater_dir), Some(version)) = (
            config.updater_dir.as_deref(),
            config.installed_version.as_deref(),
        ) else {
            return Ok(());
        };
        match action {
            ReadinessAction::MarkReady => crate::updater::mark_app_ready(updater_dir, version)
                .map_err(|e| format!("mark_app_ready failed: {e}")),
            ReadinessAction::ExcuseLaunch => crate::updater::excuse_launch(updater_dir, version)
                .map_err(|e| format!("excuse_launch failed: {e}")),
            ReadinessAction::None | ReadinessAction::StartStabilityTimer => Ok(()),
        }
    };

    match scenario {
        "crash" => {
            // Unexpected crash before stability window completes: exits non-zero, never ready/excused.
            std::process::exit(1);
        }
        "healthy" => {
            let req = wry::http::Request::builder()
                .uri("wavical://localhost/index.html")
                .body(Vec::new())
                .map_err(|e| e.to_string())?;
            let resp = crate::net_policy::handle_protocol_request_with_policy(
                req,
                asset_root,
                &config.network_policy,
                &config.window_id,
            );
            let ok = resp.status() == wry::http::StatusCode::OK;
            tracker.on_local_main_document_status(ok);
            let t0 = Instant::now();
            let action = tracker.on_page_load_finished("wavical://localhost/index.html", t0, None);
            if action == ReadinessAction::StartStabilityTimer {
                std::thread::sleep(delay);
                let ready_action = tracker.on_stability_timer_fired(Instant::now(), delay);
                apply_action(ready_action)?;
            }
            Ok(true)
        }
        "white-screen" => {
            // Either index.html is missing/404 or the page fails to load (about:blank).
            let req = wry::http::Request::builder()
                .uri("wavical://localhost/index.html")
                .body(Vec::new())
                .map_err(|e| e.to_string())?;
            let resp = crate::net_policy::handle_protocol_request_with_policy(
                req,
                asset_root,
                &config.network_policy,
                &config.window_id,
            );
            tracker.on_local_main_document_status(resp.status() == wry::http::StatusCode::OK);
            let loaded_url = if resp.status() == wry::http::StatusCode::OK {
                "about:blank"
            } else {
                "wavical://localhost/index.html"
            };
            let t0 = Instant::now();
            let _ = tracker.on_page_load_finished(loaded_url, t0, None);
            std::thread::sleep(delay);
            let a1 = tracker.on_stability_timer_fired(Instant::now(), delay);
            apply_action(a1)?;
            let a2 = tracker.on_user_close_requested();
            apply_action(a2)?;
            Ok(true)
        }
        "renderer-crash" => {
            let req = wry::http::Request::builder()
                .uri("wavical://localhost/index.html")
                .body(Vec::new())
                .map_err(|e| e.to_string())?;
            let resp = crate::net_policy::handle_protocol_request_with_policy(
                req,
                asset_root,
                &config.network_policy,
                &config.window_id,
            );
            tracker.on_local_main_document_status(resp.status() == wry::http::StatusCode::OK);
            let t0 = Instant::now();
            let _ = tracker.on_page_load_finished("wavical://localhost/index.html", t0, None);
            tracker.on_renderer_crashed();
            std::thread::sleep(delay);
            let a1 = tracker.on_stability_timer_fired(Instant::now(), delay);
            apply_action(a1)?;
            let a2 = tracker.on_user_close_requested();
            apply_action(a2)?;
            Ok(true)
        }
        "quick-close" => {
            let req = wry::http::Request::builder()
                .uri("wavical://localhost/index.html")
                .body(Vec::new())
                .map_err(|e| e.to_string())?;
            let resp = crate::net_policy::handle_protocol_request_with_policy(
                req,
                asset_root,
                &config.network_policy,
                &config.window_id,
            );
            tracker.on_local_main_document_status(resp.status() == wry::http::StatusCode::OK);
            let t0 = Instant::now();
            let _ = tracker.on_page_load_finished("wavical://localhost/index.html", t0, None);
            // User closes immediately before the stability window completes
            let close_action = tracker.on_user_close_requested();
            apply_action(close_action)?;
            Ok(true)
        }
        "remote-offline" => {
            let t0 = Instant::now();
            let action =
                tracker.on_page_load_finished("chrome-error://chromewebdata/", t0, Some(false));
            if action == ReadinessAction::StartStabilityTimer {
                std::thread::sleep(delay);
                let timer_action = tracker.on_stability_timer_fired(Instant::now(), delay);
                apply_action(timer_action)?;
            }
            Ok(true)
        }
        "remote-online" => {
            let ru = remote_url.unwrap_or("https://remote.example.test");
            let t0 = Instant::now();
            let action = tracker.on_page_load_finished(ru, t0, Some(true));
            if action == ReadinessAction::StartStabilityTimer {
                std::thread::sleep(delay);
                let timer_action = tracker.on_stability_timer_fired(Instant::now(), delay);
                apply_action(timer_action)?;
            }
            Ok(true)
        }
        other => Err(format!("unknown {TEST_READINESS_SCENARIO_ENV}='{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_healthy_requires_ok_document_page_load_and_full_5s_delay() {
        let mut tracker = AppReadinessTracker::new(None);
        let t0 = Instant::now();

        tracker.on_local_main_document_status(true);
        assert_eq!(
            tracker.on_page_load_finished("wavical://localhost/index.html", t0, None),
            ReadinessAction::StartStabilityTimer
        );
        // Before 5s -> not ready yet
        assert_eq!(
            tracker
                .on_stability_timer_fired(t0 + Duration::from_secs(4), APP_READY_STABILITY_DELAY),
            ReadinessAction::None
        );
        // At 5s -> marks ready
        assert_eq!(
            tracker.on_stability_timer_fired(
                t0 + APP_READY_STABILITY_DELAY,
                APP_READY_STABILITY_DELAY
            ),
            ReadinessAction::MarkReady
        );
        assert_eq!(tracker.outcome(), Some(ReadinessOutcome::MarkedReady));
        // Idempotent (never fires twice)
        assert_eq!(
            tracker
                .on_stability_timer_fired(t0 + Duration::from_secs(10), APP_READY_STABILITY_DELAY),
            ReadinessAction::None
        );
    }

    #[test]
    fn test_white_screen_404_never_marks_ready_and_close_counts_as_failure() {
        let mut tracker = AppReadinessTracker::new(None);
        let t0 = Instant::now();

        tracker.on_local_main_document_status(false);
        assert_eq!(
            tracker.on_page_load_finished("wavical://localhost/index.html", t0, None),
            ReadinessAction::None
        );
        assert_eq!(
            tracker
                .on_stability_timer_fired(t0 + Duration::from_secs(10), APP_READY_STABILITY_DELAY),
            ReadinessAction::None
        );
        assert_eq!(tracker.on_user_close_requested(), ReadinessAction::None);
        assert_eq!(tracker.outcome(), Some(ReadinessOutcome::Failed));
    }

    #[test]
    fn test_renderer_crash_prevents_readiness_and_prevents_excuse() {
        let mut tracker = AppReadinessTracker::new(None);
        let t0 = Instant::now();

        tracker.on_local_main_document_status(true);
        assert_eq!(
            tracker.on_page_load_finished("wavical://localhost/index.html", t0, None),
            ReadinessAction::StartStabilityTimer
        );
        tracker.on_renderer_crashed();
        assert_eq!(
            tracker
                .on_stability_timer_fired(t0 + Duration::from_secs(10), APP_READY_STABILITY_DELAY),
            ReadinessAction::None
        );
        assert_eq!(tracker.on_user_close_requested(), ReadinessAction::None);
        assert_eq!(tracker.outcome(), Some(ReadinessOutcome::Failed));
    }

    #[test]
    fn test_quick_close_after_clean_load_excuses_launch_without_marking_ready() {
        let mut tracker = AppReadinessTracker::new(None);
        let t0 = Instant::now();

        tracker.on_local_main_document_status(true);
        assert_eq!(
            tracker.on_page_load_finished("wavical://localhost/index.html", t0, None),
            ReadinessAction::StartStabilityTimer
        );
        assert_eq!(
            tracker.on_user_close_requested(),
            ReadinessAction::ExcuseLaunch
        );
        assert_eq!(tracker.outcome(), Some(ReadinessOutcome::ExcusedQuickClose));
    }

    #[test]
    fn test_remote_offline_excuses_launch_and_online_marks_ready() {
        let mut offline_tracker = AppReadinessTracker::new(Some("https://app.example.test"));
        let t0 = Instant::now();
        assert_eq!(
            offline_tracker.on_page_load_finished("chrome-error://chromewebdata/", t0, Some(false)),
            ReadinessAction::StartStabilityTimer
        );
        assert_eq!(
            offline_tracker.on_stability_timer_fired(
                t0 + APP_READY_STABILITY_DELAY,
                APP_READY_STABILITY_DELAY
            ),
            ReadinessAction::ExcuseLaunch
        );
        assert_eq!(
            offline_tracker.outcome(),
            Some(ReadinessOutcome::ExcusedRemoteOffline)
        );

        let mut online_tracker = AppReadinessTracker::new(Some("https://app.example.test"));
        assert_eq!(
            online_tracker.on_page_load_finished("https://app.example.test/home", t0, Some(true)),
            ReadinessAction::StartStabilityTimer
        );
        assert_eq!(
            online_tracker.on_stability_timer_fired(
                t0 + APP_READY_STABILITY_DELAY,
                APP_READY_STABILITY_DELAY
            ),
            ReadinessAction::MarkReady
        );
        assert_eq!(
            online_tracker.outcome(),
            Some(ReadinessOutcome::MarkedReady)
        );
    }

    #[test]
    fn test_page_ipc_cannot_mark_app_ready_or_excuse_launch() {
        let dir = tempfile::tempdir().unwrap();
        let updater_dir = dir.path().join("updater");
        std::fs::create_dir_all(&updater_dir).unwrap();

        let mut config = crate::WindowConfig::default();
        config.updater_dir = Some(updater_dir.clone());
        config.installed_version = Some("1.0.1".to_string());
        config.capabilities.grant("updater.check");
        config.capabilities.grant("updater.apply");

        let registry = wavical_ipc::HandlerRegistry::with_core_handlers();
        let uri: wry::http::Uri = "wavical://localhost/index.html".parse().unwrap();

        for method in [
            "updater.markReady",
            "updater.mark_app_ready",
            "updater.ready",
            "updater.excuseLaunch",
            "app.ready",
            "app.markReady",
        ] {
            let body = serde_json::json!({
                "id": 1,
                "method": method,
                "params": { "version": "1.0.1" }
            })
            .to_string();
            let resp = crate::process_ipc_message(&uri, &body, &config, &registry)
                .expect("valid origin should not error")
                .expect("disallowed method should return generic error response");
            assert!(!resp.ok, "page IPC method '{method}' must never succeed");
            assert_eq!(
                resp.error.as_deref(),
                Some(wavical_ipc::GENERIC_METHOD_ERROR)
            );
        }

        assert!(
            !updater_dir.join("health.json").exists(),
            "page IPC calls must never create or modify updater/health.json"
        );
    }
}

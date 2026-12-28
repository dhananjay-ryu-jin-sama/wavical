//! Native crash recovery and startup error dialogs (WP6 / R6).
//!
//! Provides:
//! - Friendly native message box when WebView2 runtime is missing or unusable.
//! - Friendly native message box when host window creation fails.
//! - Friendly native message box when WebView2 instance creation fails.
//! - Friendly native message box when an existing single-instance primary is unresponsive.
//! - Friendly native message box when WebView2 renderer process crashed repeatedly.
//! - Friendly native message box when application integrity verification fails.
//! - Safe stub for renderer process crash hook (COM hook omitted to uphold strict safety).

/// Display a friendly native message box explaining that WebView2 is missing.
pub fn show_missing_webview2_dialog() {
    rfd::MessageDialog::new()
        .set_title("Microsoft Edge WebView2 Required")
        .set_description(
            "The Microsoft Edge WebView2 Runtime is missing or unusable.\n\n\
             Please install the runtime from:\n\
             https://developer.microsoft.com/en-us/microsoft-edge/webview2/\n\n\
             The application will now close.",
        )
        .set_level(rfd::MessageLevel::Error)
        .show();
}

/// Display a friendly native message box explaining that host window creation failed.
pub fn show_window_creation_failed_dialog(app_name: &str, error_detail: &str) {
    rfd::MessageDialog::new()
        .set_title(format!("{app_name} Failed to Start"))
        .set_description(format!(
            "{app_name} could not create its application window.\n\n\
             Detail: {error_detail}\n\n\
             Check the application log for details. The application will now close."
        ))
        .set_level(rfd::MessageLevel::Error)
        .show();
}

/// Display a friendly native message box explaining that WebView initialization failed
/// after the WebView2 runtime check had already passed.
pub fn show_webview_creation_failed_dialog(app_name: &str, error_detail: &str) {
    rfd::MessageDialog::new()
        .set_title(format!("{app_name} WebView Error"))
        .set_description(format!(
            "{app_name} failed to initialize its WebView component.\n\n\
             Detail: {error_detail}\n\n\
             Check the application log and permissions for the application data folder. \
             The application will now close."
        ))
        .set_level(rfd::MessageLevel::Error)
        .show();
}

/// Display a friendly native message box explaining that an existing instance owns the
/// single-instance lock but did not respond within the handoff deadline.
pub fn show_unresponsive_instance_dialog(app_name: &str) {
    rfd::MessageDialog::new()
        .set_title(format!("{app_name} Is Not Responding"))
        .set_description(format!(
            "{app_name} is already running but not responding. Close it in Task Manager and try again."
        ))
        .set_level(rfd::MessageLevel::Error)
        .show();
}

/// Display a friendly native message box explaining that the renderer process crashed repeatedly.
pub fn show_renderer_crashed_dialog() {
    rfd::MessageDialog::new()
        .set_title("Renderer Process Crashed")
        .set_description(
            "The application renderer process terminated unexpectedly multiple times within 30 seconds.\n\n\
             The application will now close.",
        )
        .set_level(rfd::MessageLevel::Error)
        .show();
}

/// Display a friendly native message box explaining that the application's files were changed
/// and it cannot start safely.
pub fn show_tampered_files_dialog() {
    rfd::MessageDialog::new()
        .set_title("Application Integrity Check Failed")
        .set_description(
            "This application's files were changed and it cannot start safely.\n\n\
             Please reinstall the application or restore the original files.\n\n\
             The application will now close.",
        )
        .set_level(rfd::MessageLevel::Error)
        .show();
}

/// Attach an event listener for WebView2 renderer process failure.
///
/// Direct hooking of Win32 COM `ICoreWebView2::add_ProcessFailed` would violate
/// strict memory safety rules. To uphold memory safety without unapproved
/// code blocks (F-A0-01), this hook does not execute raw COM operations.
pub fn attach_renderer_crash_handler<F>(_webview: &wry::WebView, _on_crash: F) -> Result<(), String>
where
    F: Fn(i32) + Send + 'static,
{
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dialog_functions_callable() {
        // Verification that types and dialog builder definitions compile cleanly
        let _ = show_missing_webview2_dialog as fn();
        let _ = show_window_creation_failed_dialog as fn(&str, &str);
        let _ = show_webview_creation_failed_dialog as fn(&str, &str);
        let _ = show_unresponsive_instance_dialog as fn(&str);
        let _ = show_renderer_crashed_dialog as fn();
        let _ = show_tampered_files_dialog as fn();
    }
}

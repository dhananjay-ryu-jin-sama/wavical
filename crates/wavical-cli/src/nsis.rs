#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use wavical_config::{AppConfig, is_reserved_app_id};
use wavical_ipc::build_association_keys;

use crate::CliError;

/// Plan §1.8: refuse install paths over 200 characters.
pub const INSTALLER_MAX_PATH_LEN: usize = 200;

/// Official Microsoft WebView2 Evergreen Bootstrapper fwlink URL (WP1).
///
/// After downloading over TLS 1.2+, the installer verifies the bootstrapper's Authenticode
/// signature via `Get-AuthenticodeSignature`: `Status` must equal `'Valid'` AND the signer
/// certificate's X.500 Subject (`SubjectName.Format($true)`) must contain exactly one `CN=`
/// RDN whose value equals `'CN=Microsoft Corporation'` (case-sensitive exact match, never a
/// substring match on the raw Subject string).
pub const WEBVIEW2_BOOTSTRAPPER_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

/// Official Microsoft WebView2 Evergreen Standalone x64 fwlink URL (WP1).
pub const WEBVIEW2_STANDALONE_X64_URL: &str = "https://go.microsoft.com/fwlink/?linkid=2124701";

/// Built-in NSIS macro to stamp `PKEY_AppUserModel_ID` on an existing `.lnk` shortcut using only
/// NSIS's built-in `Win\COM.nsh`, `Win\Propkey.nsh`, `LogicLib.nsh`, and `System` plugin.
///
/// Preserves registers `$0`..`$7`, unconditionally frees allocated memory and releases every
/// COM interface (`IShellLink`, `IPersistFile`, `IPropertyStore`), and calls `Abort` if any
/// COM or allocation step fails.
pub const SET_LNK_AUMI_MACRO: &str = r#"Var _AumiShortcut
Var _AumiId

!macro SetLnkAppUserModelId shortcut aumid
  StrCpy $_AumiShortcut "${shortcut}"
  StrCpy $_AumiId "${aumid}"

  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7

  StrCpy $0 0 ; IShellLink*
  StrCpy $1 0 ; IPersistFile*
  StrCpy $2 0 ; IPropertyStore*
  StrCpy $3 0 ; BSTR
  StrCpy $4 0 ; PROPERTYKEY*
  StrCpy $5 0 ; PROPVARIANT*
  StrCpy $6 "" ; HRESULT
  StrCpy $7 "" ; failure reason (empty = success)

  !insertmacro ComHlpr_CreateInProcInstance ${CLSID_ShellLink} ${IID_IShellLink} r0 .r6
  ${If} $6 != "0"
  ${OrIf} $0 P= 0
    StrCpy $7 "CoCreateInstance(CLSID_ShellLink) failed (hr=$6)"
  ${Else}
    ${IUnknown::QueryInterface} $0 '("${IID_IPersistFile}",.r1).r6'
    ${If} $6 != "0"
    ${OrIf} $1 P= 0
      StrCpy $7 "QueryInterface(IID_IPersistFile) failed (hr=$6)"
    ${Else}
      Push $_AumiShortcut
      ${IPersistFile::Load} $1 '(s,${STGM_READWRITE}).r6'
      ${If} $6 != "0"
        StrCpy $7 "IPersistFile::Load failed (hr=$6)"
      ${Else}
        ${IUnknown::QueryInterface} $0 '("${IID_IPropertyStore}",.r2).r6'
        ${If} $6 != "0"
        ${OrIf} $2 P= 0
          StrCpy $7 "QueryInterface(IID_IPropertyStore) failed (hr=$6)"
        ${Else}
          Push $_AumiId
          System::Call 'Oleaut32::SysAllocString(ws) p.r3'
          ${If} $3 P= 0
            StrCpy $7 "SysAllocString failed"
          ${Else}
            System::Call '*${SYSSTRUCT_PROPERTYKEY}(${PKEY_AppUserModel_ID})p.r4'
            ${If} $4 P= 0
              StrCpy $7 "PROPERTYKEY allocation failed"
            ${Else}
              System::Call '*${SYSSTRUCT_PROPVARIANT}(${VT_BSTR},,&i${NSIS_PTR_SIZE} $3)p.r5'
              ${If} $5 P= 0
                StrCpy $7 "PROPVARIANT allocation failed"
              ${Else}
                ${IPropertyStore::SetValue} $2 '($4,$5).r6'
                ${If} $6 != "0"
                  StrCpy $7 "IPropertyStore::SetValue failed (hr=$6)"
                ${Else}
                  ${IPropertyStore::Commit} $2 '.r6'
                  ${If} $6 != "0"
                    StrCpy $7 "IPropertyStore::Commit failed (hr=$6)"
                  ${Else}
                    Push $_AumiShortcut
                    ${IPersistFile::Save} $1 '(s,1).r6'
                    ${If} $6 != "0"
                      StrCpy $7 "IPersistFile::Save failed (hr=$6)"
                    ${EndIf}
                  ${EndIf}
                ${EndIf}
              ${EndIf}
            ${EndIf}
          ${EndIf}
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}

  ${If} $5 P<> 0
    System::Free $5
  ${EndIf}
  ${If} $4 P<> 0
    System::Free $4
  ${EndIf}
  ${If} $3 P<> 0
    System::Call 'Oleaut32::SysFreeString(p r3)'
  ${EndIf}
  !insertmacro ComHlpr_SafeRelease $2
  !insertmacro ComHlpr_SafeRelease $1
  !insertmacro ComHlpr_SafeRelease $0

  ${If} $7 != ""
    DetailPrint "Failed to set AppUserModelID on $_AumiShortcut: $7"
    Pop $7
    Pop $6
    Pop $5
    Pop $4
    Pop $3
    Pop $2
    Pop $1
    Pop $0
    Abort "Failed to set AppUserModelID on shortcut."
  ${EndIf}

  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
!macroend"#;

/// Built-in NSIS macro wrapping `ExecWait` so ONLY exit code `0` (with no spawn error) passes.
/// Negative HRESULTs (e.g. `0x80070005` = `-2147024891`), positive non-zero exit codes, and
/// launch failures all `Abort`.
pub const WEBVIEW2_EXECWAIT_CHECK_MACRO: &str = r#"!macro RunCheckedExecWait cmdline errprefix
  ClearErrors
  StrCpy $1 "error"
  ExecWait `${cmdline}` $1
  ${If} ${Errors}
  ${OrIf} $1 != "0"
    Abort "${errprefix} (exit code $1)."
  ${EndIf}
!macroend"#;

/// Built-in NSIS macro wrapping `nsExec::ExecToStack`: pops BOTH exit code and output, checks
/// strictly with `StrCmp $1 "0"` (so `"error"` when a binary cannot start is never treated as 0),
/// and `Abort`s on any non-zero or `"error"`/`"timeout"` result.
pub const NSEXEC_CHECK_MACRO: &str = r#"!macro RunCheckedNsExec cmdline errprefix
  !define _nsexec_lbl "_nsexec_ok_${__LINE__}"
  nsExec::ExecToStack `${cmdline}`
  Pop $1
  Pop $2
  StrCmp $1 "0" ${_nsexec_lbl}
    Abort "${errprefix} (code $1)."
  ${_nsexec_lbl}:
  !undef _nsexec_lbl
!macroend"#;

/// Built-in NSIS `CheckWebView2` function checking HKLM (WOW6432Node), HKLM (native), and HKCU
/// for the WebView2 Runtime client GUID (`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` by default).
///
/// Per Microsoft's WebView2 distribution docs, a missing key, empty `pv`, or `pv == "0.0.0.0"`
/// means the WebView2 Runtime is NOT installed and later hives must still be checked.
pub const CHECK_WEBVIEW2_FUNCTION: &str = r#"!ifndef WV2_CLIENT_GUID
  !define WV2_CLIENT_GUID "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!endif

Function CheckWebView2
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\${WV2_CLIENT_GUID}" "pv"
  ${If} $0 != ""
  ${AndIf} $0 != "0.0.0.0"
    Push "1"
    Return
  ${EndIf}
  ReadRegStr $0 HKLM "SOFTWARE\Microsoft\EdgeUpdate\Clients\${WV2_CLIENT_GUID}" "pv"
  ${If} $0 != ""
  ${AndIf} $0 != "0.0.0.0"
    Push "1"
    Return
  ${EndIf}
  ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\${WV2_CLIENT_GUID}" "pv"
  ${If} $0 != ""
  ${AndIf} $0 != "0.0.0.0"
    Push "1"
    Return
  ${EndIf}
  Push "0"
FunctionEnd"#;

/// Uninstaller runtime guard refusing to recursively delete any reserved shared folder under
/// `%LOCALAPPDATA%\Wavical` (`models`, `runtimes`, `engine`, `apps`, `cache`, case-insensitive)
/// or an empty `appId`.
pub const UNINSTALL_RESERVED_APP_ID_GUARD_MACRO: &str = r#"!macro GuardUninstallAppId appid
  StrCpy $0 "${appid}"
  ${If} $0 == ""
  ${OrIf} $0 == "models"
  ${OrIf} $0 == "runtimes"
  ${OrIf} $0 == "engine"
  ${OrIf} $0 == "apps"
  ${OrIf} $0 == "cache"
    DetailPrint "Refusing to remove reserved shared Wavical folder '$0'."
    Abort "Refusing to remove reserved shared Wavical directory '$0'."
  ${EndIf}
!macroend"#;

/// Shared NSIS macro used by both install (`EnsureAppNotRunning`) and uninstall (`Section "Uninstall"`).
///
/// Behavior:
/// 1. Resolves the current Windows user (`DOMAIN\USER` via `Secur32::GetUserNameExW`, falling back
///    to `USERDOMAIN`/`USERNAME`) and ONLY inspects/targets processes owned by that user.
/// 2. Uses `tasklist.exe /FO CSV /NH` with exact quoted `"<exe>","` matching so long image names
///    (>25 characters, which `tasklist` table output truncates) are always detected accurately.
/// 3. Asks running shell (and launcher, if running) processes to close gracefully via
///    `taskkill.exe /PID <pid>` WITHOUT `/T` (so WebView2 child processes don't block the parent's
///    graceful close), then polls for up to 10 seconds until both shell and launcher have exited.
/// 4. If still running after 10 s: interactive mode prompts before force closing; silent mode force
///    closes immediately with `taskkill.exe /F /T /PID <pid>`.
/// 5. Polls again for up to 5 seconds; if still running, `Abort`s with a non-zero exit code BEFORE
///    any file, shortcut, or registry change occurs.
pub const CLOSE_RUNNING_APP_MACRO: &str = r#"Var _CloseUser
Var _CloseFound
Var _CloseTickStart
Var _CloseTickNow

!macro _ResolveCurrentUser
  StrCpy $_CloseUser ""
  System::Call 'Secur32::GetUserNameExW(i 2, w .r0, *i ${NSIS_MAX_STRLEN}) i .r1'
  IntOp $1 $1 & 0xFF
  ${If} $1 != 0
  ${AndIf} $0 != ""
    StrCpy $_CloseUser $0
  ${Else}
    ReadEnvStr $0 "USERNAME"
    ReadEnvStr $1 "USERDOMAIN"
    ${If} $0 != ""
      ${If} $1 != ""
        StrCpy $_CloseUser "$1\$0"
      ${Else}
        StrCpy $_CloseUser "$0"
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ${If} $_CloseUser == ""
    Abort "Failed to determine current Windows user name."
  ${EndIf}
!macroend

!macro _QueryOrKillExe exe mode
  StrCpy $_CloseFound "0"
  nsExec::ExecToStack "$\"$SYSDIR\tasklist.exe$\" /FO CSV /NH /FI $\"IMAGENAME eq ${exe}$\" /FI $\"USERNAME eq $_CloseUser$\""
  Pop $0
  Pop $1
  ${If} $0 != "0"
    Abort "Failed to check running processes for ${exe} (tasklist exit $0)."
  ${EndIf}
  StrCpy $2 "$\"${exe}$\",$\""
  StrLen $3 $2
  StrCpy $4 $1
  ${DoWhile} $4 != ""
    StrCpy $5 $4 1
    ${If} $5 == "$\r"
    ${OrIf} $5 == "$\n"
      StrCpy $4 $4 "" 1
      ${Continue}
    ${EndIf}
    StrCpy $5 $4 $3
    ${If} $5 == $2
      StrCpy $_CloseFound "1"
      !if "${mode}" == "check"
        ${ExitDo}
      !else
        StrCpy $6 $4 "" $3
        StrCpy $7 ""
        ${DoWhile} $6 != ""
          StrCpy $5 $6 1
          ${If} $5 == "$\""
            ${ExitDo}
          ${EndIf}
          StrCpy $7 "$7$5"
          StrCpy $6 $6 "" 1
        ${Loop}
        ${If} $7 != ""
          IntOp $8 $7 + 0
          ${If} $7 == $8
          ${AndIf} $8 > 0
            !if "${mode}" == "graceful"
              nsExec::ExecToStack "$\"$SYSDIR\taskkill.exe$\" /PID $7"
              Pop $8
              Pop $9
            !else if "${mode}" == "force"
              nsExec::ExecToStack "$\"$SYSDIR\taskkill.exe$\" /F /T /PID $7"
              Pop $8
              Pop $9
            !endif
          ${EndIf}
        ${EndIf}
      !endif
    ${EndIf}
    ${DoWhile} $4 != ""
      StrCpy $5 $4 1
      StrCpy $4 $4 "" 1
      ${If} $5 == "$\n"
        ${ExitDo}
      ${EndIf}
    ${Loop}
  ${Loop}
!macroend

!macro CloseRunningApp action_label app_name shell_exe launcher_exe
  !define _close_done "_close_done_${__LINE__}"
  !define _close_graceful "_close_graceful_${__LINE__}"
  !define _close_force "_close_force_${__LINE__}"

  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7
  Push $8
  Push $9

  !insertmacro _ResolveCurrentUser

  !insertmacro _QueryOrKillExe "${shell_exe}" "check"
  ${If} $_CloseFound == "0"
    !insertmacro _QueryOrKillExe "${launcher_exe}" "check"
  ${EndIf}
  ${If} $_CloseFound == "0"
    Goto ${_close_done}
  ${EndIf}

  ${IfNot} ${Silent}
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "${app_name} is currently running. Click OK to close it and continue, or Cancel to abort." IDOK ${_close_graceful}
    Pop $9
    Pop $8
    Pop $7
    Pop $6
    Pop $5
    Pop $4
    Pop $3
    Pop $2
    Pop $1
    Pop $0
    Abort "${action_label} cancelled while ${app_name} is running."
  ${EndIf}

  ${_close_graceful}:
  ; Ask shell (and launcher, if running) to close gracefully WITHOUT /T
  !insertmacro _QueryOrKillExe "${shell_exe}" "graceful"
  !insertmacro _QueryOrKillExe "${launcher_exe}" "graceful"

  ; Poll for up to 10 s until both shell and launcher have exited
  System::Call 'kernel32::GetTickCount() i .r0'
  StrCpy $_CloseTickStart $0
  ${Do}
    !insertmacro _QueryOrKillExe "${shell_exe}" "check"
    ${If} $_CloseFound == "0"
      !insertmacro _QueryOrKillExe "${launcher_exe}" "check"
    ${EndIf}
    ${If} $_CloseFound == "0"
      Goto ${_close_done}
    ${EndIf}
    System::Call 'kernel32::GetTickCount() i .r0'
    IntOp $_CloseTickNow $0 - $_CloseTickStart
    ${If} $_CloseTickNow U>= 10000
      ${ExitDo}
    ${EndIf}
    Sleep 250
  ${Loop}

  ; Still running after 10 s: interactive prompts before force closing; silent force closes with /F /T
  ${IfNot} ${Silent}
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "${app_name} did not close cleanly. Click OK to force close it and continue, or Cancel to abort." IDOK ${_close_force}
    Pop $9
    Pop $8
    Pop $7
    Pop $6
    Pop $5
    Pop $4
    Pop $3
    Pop $2
    Pop $1
    Pop $0
    Abort "${action_label} cancelled because ${app_name} could not be closed."
  ${EndIf}

  ${_close_force}:
  !insertmacro _QueryOrKillExe "${shell_exe}" "force"
  !insertmacro _QueryOrKillExe "${launcher_exe}" "force"

  ; Poll again for up to 5 s until both shell and launcher have exited
  System::Call 'kernel32::GetTickCount() i .r0'
  StrCpy $_CloseTickStart $0
  ${Do}
    !insertmacro _QueryOrKillExe "${shell_exe}" "check"
    ${If} $_CloseFound == "0"
      !insertmacro _QueryOrKillExe "${launcher_exe}" "check"
    ${EndIf}
    ${If} $_CloseFound == "0"
      Goto ${_close_done}
    ${EndIf}
    System::Call 'kernel32::GetTickCount() i .r0'
    IntOp $_CloseTickNow $0 - $_CloseTickStart
    ${If} $_CloseTickNow U>= 5000
      ${ExitDo}
    ${EndIf}
    Sleep 250
  ${Loop}

  DetailPrint "Unable to close running ${app_name} processes."
  Pop $9
  Pop $8
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
  Abort "Unable to close ${app_name}. Please close it manually and retry."

  ${_close_done}:
  Pop $9
  Pop $8
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0

  !undef _close_done
  !undef _close_graceful
  !undef _close_force
!macroend"#;

/// Parameters for generating an NSIS `.nsi` installer script from `out/staging/`.
#[derive(Debug, Clone)]
pub struct NsisScriptParams {
    pub app_id: String,
    pub app_name: String,
    pub version: String,
    pub publisher: String,
    pub description: String,
    pub app_user_model_id: String,
    pub launcher_exe: String,
    pub shell_exe: String,
    pub staging_dir: PathBuf,
    pub out_installer_exe: PathBuf,
    pub estimated_size_kb: u64,
    pub icon_path: Option<PathBuf>,
    pub file_associations: Vec<String>,
    pub offline_webview2_exe: Option<PathBuf>,
    pub unsigned: bool,
}

/// Validate and escape a string literal for safe inclusion inside NSIS double-quoted strings.
pub fn sanitize_nsis_string(field: &str, raw: &str) -> Result<String, CliError> {
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') || raw.contains('"') {
        return Err(CliError::SecurityError(format!(
            "NSIS field '{field}' contains forbidden quote/control/newline characters"
        )));
    }
    // Escape NSIS variable prefix '$' -> '$$'
    Ok(raw.replace('$', "$$"))
}

/// Build `NsisScriptParams` from validated `AppConfig` and staged layout.
pub fn build_nsis_params(
    config: &AppConfig,
    project_root: &Path,
    staging_dir: &Path,
    out_installer_exe: &Path,
    total_staged_bytes: u64,
    offline_webview2_exe: Option<PathBuf>,
    unsigned: bool,
) -> Result<NsisScriptParams, CliError> {
    let app_name = config.app_name().to_string();
    let version = config.app_version().to_string();
    let publisher = config.app_publisher().unwrap_or("Wavical").to_string();
    let description = config.app_description().unwrap_or(&app_name).to_string();
    let app_user_model_id = config.app_user_model_id();

    let icon_path = config
        .app_icon()
        .map(|rel| project_root.join(rel))
        .filter(|p| p.is_file());

    let file_associations = config.file_associations.clone().unwrap_or_default();
    let estimated_size_kb = (total_staged_bytes / 1024).max(1);

    Ok(NsisScriptParams {
        app_id: config.app_id.clone(),
        app_name: app_name.clone(),
        version,
        publisher,
        description,
        app_user_model_id,
        launcher_exe: format!("{app_name}.exe"),
        shell_exe: format!("{}-shell.exe", config.app_id),
        staging_dir: staging_dir.to_path_buf(),
        out_installer_exe: out_installer_exe.to_path_buf(),
        estimated_size_kb,
        icon_path,
        file_associations,
        offline_webview2_exe,
        unsigned,
    })
}

/// Generate the complete NSIS `.nsi` script implementing WP4 requirements.
pub fn generate_nsis_script(params: &NsisScriptParams) -> Result<String, CliError> {
    if params.app_id.trim().is_empty() || is_reserved_app_id(&params.app_id) {
        return Err(CliError::SecurityError(format!(
            "appId '{}' is reserved and cannot be used for NSIS installation/uninstall paths",
            params.app_id
        )));
    }

    let app_id = sanitize_nsis_string("appId", &params.app_id)?;
    let app_name = sanitize_nsis_string("app.name", &params.app_name)?;
    let version = sanitize_nsis_string("app.version", &params.version)?;
    let publisher = sanitize_nsis_string("app.publisher", &params.publisher)?;
    let description = sanitize_nsis_string("app.description", &params.description)?;
    let aumid = sanitize_nsis_string("app.appUserModelId", &params.app_user_model_id)?;
    let launcher_exe = sanitize_nsis_string("launcherExe", &params.launcher_exe)?;
    let shell_exe = sanitize_nsis_string("shellExe", &params.shell_exe)?;
    let out_file = sanitize_nsis_string("outFile", &params.out_installer_exe.to_string_lossy())?;
    let staging_dir = sanitize_nsis_string("stagingDir", &params.staging_dir.to_string_lossy())?;
    let estimated_size_kb = params.estimated_size_kb;

    let mut assoc_install = String::new();
    let mut assoc_uninstall = String::new();
    for ext in &params.file_associations {
        let keys = build_association_keys(&params.app_id, ext)?;
        let prog_id = sanitize_nsis_string("progId", &keys.prog_id)?;
        let open_with = sanitize_nsis_string("openWithProgidsKey", &keys.open_with_progids_key)?;
        let open_cmd = sanitize_nsis_string("openCommandKey", &keys.open_command_key)?;
        let _ = writeln!(
            assoc_install,
            r#"  WriteRegStr HKCU "{open_with}" "{prog_id}" """#
        );
        let _ = writeln!(
            assoc_install,
            r#"  WriteRegStr HKCU "{open_cmd}" "" '"$INSTDIR\{launcher_exe}" "%1"' "#
        );
        let _ = writeln!(
            assoc_uninstall,
            r#"  DeleteRegValue HKCU "{open_with}" "{prog_id}""#
        );
        let _ = writeln!(
            assoc_uninstall,
            r#"  DeleteRegKey HKCU "Software\Classes\{prog_id}""#
        );
    }

    let icon_define = match &params.icon_path {
        Some(p) => {
            let escaped = sanitize_nsis_string("iconPath", &p.to_string_lossy())?;
            format!("!define MUI_ICON \"{escaped}\"\n!define MUI_UNICON \"{escaped}\"")
        }
        None => String::new(),
    };

    let uninst_finalize = if !params.unsigned {
        let wavical_exe = std::env::current_exe()
            .unwrap_or_else(|_| PathBuf::from("wavical.exe"))
            .to_string_lossy()
            .to_string();
        let escaped_exe = sanitize_nsis_string("wavicalExe", &wavical_exe)?;
        format!("!uninstfinalize '\"{escaped_exe}\" sign \"%1\"'")
    } else {
        String::new()
    };

    let webview2_block = match &params.offline_webview2_exe {
        Some(offline_exe) => {
            let escaped = sanitize_nsis_string("offlineWebview2", &offline_exe.to_string_lossy())?;
            format!(
                r#"  Call CheckWebView2
  Pop $0
  StrCmp $0 "1" wv2_done
    ${{If}} ${{Silent}}
      ${{GetParameters}} $R0
      ${{GetOptions}} $R0 "/INSTALL_WEBVIEW2=" $R1
      StrCmp $R1 "1" wv2_run_offline
        DetailPrint "WebView2 Runtime is missing; pass /INSTALL_WEBVIEW2=1 to install it silently."
        Abort "WebView2 Runtime is missing."
    ${{Else}}
      MessageBox MB_YESNO|MB_ICONINFORMATION "{app_name} requires the Microsoft Edge WebView2 Runtime. Install the bundled Microsoft WebView2 Runtime now?" IDYES wv2_run_offline
      Abort "WebView2 Runtime installation declined."
    ${{EndIf}}
    wv2_run_offline:
      InitPluginsDir
      SetOutPath "$PLUGINSDIR"
      File "/oname=MicrosoftEdgeWebView2RuntimeInstallerX64.exe" "{escaped}"
      !insertmacro RunCheckedExecWait '"$PLUGINSDIR\MicrosoftEdgeWebView2RuntimeInstallerX64.exe" /silent /install' "WebView2 Runtime installer failed"
  wv2_done:"#
            )
        }
        None => format!(
            r#"  Call CheckWebView2
  Pop $0
  StrCmp $0 "1" wv2_done
    ${{If}} ${{Silent}}
      ${{GetParameters}} $R0
      ${{GetOptions}} $R0 "/INSTALL_WEBVIEW2=" $R1
      StrCmp $R1 "1" wv2_run_online
        DetailPrint "WebView2 Runtime is missing; pass /INSTALL_WEBVIEW2=1 to download and install from Microsoft."
        Abort "WebView2 Runtime is missing."
    ${{Else}}
      MessageBox MB_YESNO|MB_ICONINFORMATION "{app_name} requires the Microsoft Edge WebView2 Runtime. Download and verify it from Microsoft ({WEBVIEW2_BOOTSTRAPPER_URL}) now?" IDYES wv2_run_online
      Abort "WebView2 Runtime installation declined."
    ${{EndIf}}
    wv2_run_online:
      InitPluginsDir
      ; Verify Authenticode Status == 'Valid' and exact single Subject CN == 'Microsoft Corporation'
      !insertmacro RunCheckedNsExec `powershell -NoProfile -ExecutionPolicy Bypass -Command "$$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri '{WEBVIEW2_BOOTSTRAPPER_URL}' -OutFile '$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe'; $$sig = Get-AuthenticodeSignature '$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe'; if ($$sig.Status -ne 'Valid' -or $$null -eq $$sig.SignerCertificate) {{ exit 99 }}; $$cns = @($$sig.SignerCertificate.SubjectName.Format($$true) -split '\r?\n' | ForEach-Object {{ $$_.Trim() }} | Where-Object {{ $$_ -clike 'CN=*' }}); if ($$cns.Count -ne 1 -or $$cns[0] -cne 'CN=Microsoft Corporation') {{ exit 99 }}"` "Failed to download or verify Microsoft WebView2 bootstrapper"
      !insertmacro RunCheckedExecWait '"$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" /silent /install' "WebView2 Runtime bootstrapper failed"
  wv2_done:"#
        ),
    };

    let script = format!(
        r#"; Auto-generated by wavical package (WP4)
Unicode true
!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"
!include "Win\COM.nsh"
!include "Win\Propkey.nsh"

Name "{app_name}"
OutFile "{out_file}"
InstallDir "$LOCALAPPDATA\Programs\{app_id}"
RequestExecutionLevel user
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "{version}.0"
VIAddVersionKey "ProductName" "{app_name}"
VIAddVersionKey "CompanyName" "{publisher}"
VIAddVersionKey "FileDescription" "{description}"
VIAddVersionKey "FileVersion" "{version}"
VIAddVersionKey "ProductVersion" "{version}"

{icon_define}
{uninst_finalize}
!define MUI_FINISHPAGE_RUN "$INSTDIR\{launcher_exe}"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

Var RemoveAppDataCheckbox
Var RemoveAppDataState

{SET_LNK_AUMI_MACRO}

{WEBVIEW2_EXECWAIT_CHECK_MACRO}

{NSEXEC_CHECK_MACRO}

{UNINSTALL_RESERVED_APP_ID_GUARD_MACRO}

{CLOSE_RUNNING_APP_MACRO}

UninstPage custom un.DataConfirmPage un.DataConfirmPageLeave
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onVerifyInstDir
  StrLen $0 $INSTDIR
  IntCmp $0 {INSTALLER_MAX_PATH_LEN} ok_len ok_len
    Abort
  ok_len:
FunctionEnd

{CHECK_WEBVIEW2_FUNCTION}

Function EnsureAppNotRunning
  !insertmacro CloseRunningApp "Installation" "{app_name}" "{shell_exe}" "{launcher_exe}"
FunctionEnd

Section "{app_name} (Required)" SecMain
  SectionIn RO
  StrLen $0 $INSTDIR
  IntCmp $0 {INSTALLER_MAX_PATH_LEN} path_ok path_ok
    Abort "Install path exceeds {INSTALLER_MAX_PATH_LEN} characters."
  path_ok:

  Call EnsureAppNotRunning
{webview2_block}

  ; Detect upgrade over existing install (Task 7: preserve previous & user data)
  StrCpy $R2 "0"
  ${{If}} ${{FileExists}} "$INSTDIR\updater\current"
    StrCpy $R2 "1"
  ${{EndIf}}

  SetOutPath "$INSTDIR"
  File "{staging_dir}\{launcher_exe}"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  SetOutPath "$INSTDIR\updater\versions\{version}"
  File /r "{staging_dir}\updater\versions\{version}\*.*"

  StrCmp $R2 "1" do_upgrade_handoff
    SetOutPath "$INSTDIR\updater"
    File "{staging_dir}\updater\current"
    Goto after_handoff
  do_upgrade_handoff:
    !insertmacro RunCheckedNsExec '"$INSTDIR\{launcher_exe}" --install-handoff "{version}"' "Installer upgrade handoff failed"
  after_handoff:

  ; Start Menu shortcut with AppUserModelID
  CreateShortCut "$SMPROGRAMS\{app_name}.lnk" "$INSTDIR\{launcher_exe}" "" "$INSTDIR\{launcher_exe}" 0
  !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\{app_name}.lnk" "{aumid}"

  ; HKCU Uninstall entry
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "DisplayName" "{app_name}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "DisplayVersion" "{version}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "Publisher" "{publisher}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "DisplayIcon" '"$INSTDIR\{launcher_exe}",0'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "EstimatedSize" {estimated_size_kb}
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}" "NoRepair" 1

  ; Optional HKCU file associations
{assoc_install}
SectionEnd

Section /o "Desktop Shortcut" SecDesktop
  CreateShortCut "$DESKTOP\{app_name}.lnk" "$INSTDIR\{launcher_exe}" "" "$INSTDIR\{launcher_exe}" 0
  !insertmacro SetLnkAppUserModelId "$DESKTOP\{app_name}.lnk" "{aumid}"
SectionEnd

Function .onInit
  ${{GetParameters}} $R0
  ${{GetOptions}} $R0 "/DESKTOP=" $R1
  ${{If}} $R1 == "1"
    SectionSetFlags ${{SecDesktop}} ${{SF_SELECTED}}
  ${{EndIf}}
FunctionEnd

Function un.onInit
  StrCpy $RemoveAppDataState "0"
  ${{GetParameters}} $R0
  ${{GetOptions}} $R0 "/REMOVE_DATA=" $R1
  ${{If}} $R1 == "1"
    StrCpy $RemoveAppDataState "1"
  ${{EndIf}}
FunctionEnd

Function un.DataConfirmPage
  nsDialogs::Create 1018
  Pop $0
  ${{NSD_CreateLabel}} 0 0 100% 24u "Uninstall {app_name}. Your app data and logs are kept by default."
  Pop $1
  ${{NSD_CreateCheckbox}} 0 32u 100% 12u "Also remove my application data and logs (cannot be undone)"
  Pop $RemoveAppDataCheckbox
  nsDialogs::Show
FunctionEnd

Function un.DataConfirmPageLeave
  ${{NSD_GetState}} $RemoveAppDataCheckbox $RemoveAppDataState
FunctionEnd

Section "Uninstall"
  !insertmacro CloseRunningApp "Uninstall" "{app_name}" "{shell_exe}" "{launcher_exe}"

  ; Retry removal briefly to absorb transient post-exit file-lock release on Windows
  StrCpy $R0 0
  ${{Do}}
    Delete "$INSTDIR\{launcher_exe}"
    RMDir /r "$INSTDIR\updater"
    ${{IfNot}} ${{FileExists}} "$INSTDIR\{launcher_exe}"
    ${{AndIfNot}} ${{FileExists}} "$INSTDIR\updater\*.*"
    ${{AndIfNot}} ${{FileExists}} "$INSTDIR\updater"
      ${{ExitDo}}
    ${{EndIf}}
    IntOp $R0 $R0 + 1
    ${{If}} $R0 >= 4
      ${{ExitDo}}
    ${{EndIf}}
    Sleep 500
  ${{Loop}}

  ${{If}} ${{FileExists}} "$INSTDIR\{launcher_exe}"
    DetailPrint "Uninstall failed: launcher still exists at $INSTDIR\{launcher_exe}."
    Abort "Uninstall failed: could not remove $INSTDIR\{launcher_exe}."
  ${{EndIf}}
  ${{If}} ${{FileExists}} "$INSTDIR\updater\*.*"
  ${{OrIf}} ${{FileExists}} "$INSTDIR\updater"
    DetailPrint "Uninstall failed: updater directory still exists at $INSTDIR\updater."
    Abort "Uninstall failed: could not remove $INSTDIR\updater."
  ${{EndIf}}

  Delete "$SMPROGRAMS\{app_name}.lnk"
  Delete "$DESKTOP\{app_name}.lnk"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}"
{assoc_uninstall}
  ${{If}} $RemoveAppDataState == "1"
    !insertmacro GuardUninstallAppId "{app_id}"
    RMDir /r "$LOCALAPPDATA\Wavical\apps\{app_id}"
    RMDir /r "$LOCALAPPDATA\wavical\{app_id}"
  ${{EndIf}}
SectionEnd
"#
    );

    Ok(script)
}

/// Locate `makensis.exe` (or `makensis` on PATH).
pub fn find_makensis() -> Option<PathBuf> {
    if let Ok(env_bin) = std::env::var("WAVICAL_MAKENSIS_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Some(p);
        }
    }
    let candidates = [
        PathBuf::from(r"C:\Program Files (x86)\NSIS\makensis.exe"),
        PathBuf::from(r"C:\Program Files\NSIS\makensis.exe"),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Ok(out) = Command::new("makensis").arg("-VERSION").output()
        && out.status.success()
    {
        return Some(PathBuf::from("makensis"));
    }
    None
}

/// Compile `script_path` with `makensis`.
pub fn compile_nsis(makensis: &Path, script_path: &Path) -> Result<(), CliError> {
    let output = Command::new(makensis).arg(script_path).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(CliError::BuildPolicyError(format!(
            "makensis failed (code {:?}): {stdout}\n{stderr}",
            output.status.code()
        )));
    }
    Ok(())
}

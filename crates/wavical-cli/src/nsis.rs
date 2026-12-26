#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use wavical_config::AppConfig;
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
    IfSilent 0 wv2_ask_offline
      ${{GetParameters}} $R0
      ${{GetOptions}} $R0 "/INSTALL_WEBVIEW2=" $R1
      StrCmp $R1 "1" wv2_run_offline
        DetailPrint "WebView2 Runtime is missing; pass /INSTALL_WEBVIEW2=1 to install it silently."
        Abort "WebView2 Runtime is missing."
    wv2_ask_offline:
      MessageBox MB_YESNO|MB_ICONINFORMATION "{app_name} requires the Microsoft Edge WebView2 Runtime. Install the bundled Microsoft WebView2 Runtime now?" IDYES wv2_run_offline
      Abort "WebView2 Runtime installation declined."
    wv2_run_offline:
      InitPluginsDir
      SetOutPath "$PLUGINSDIR"
      File "/oname=MicrosoftEdgeWebView2RuntimeInstallerX64.exe" "{escaped}"
      ExecWait '"$PLUGINSDIR\MicrosoftEdgeWebView2RuntimeInstallerX64.exe" /silent /install' $1
      IntCmp $1 0 wv2_done wv2_done
        Abort "WebView2 Runtime installer failed with exit code $1."
  wv2_done:"#
            )
        }
        None => format!(
            r#"  Call CheckWebView2
  Pop $0
  StrCmp $0 "1" wv2_done
    IfSilent 0 wv2_ask_online
      ${{GetParameters}} $R0
      ${{GetOptions}} $R0 "/INSTALL_WEBVIEW2=" $R1
      StrCmp $R1 "1" wv2_run_online
        DetailPrint "WebView2 Runtime is missing; pass /INSTALL_WEBVIEW2=1 to download and install from Microsoft."
        Abort "WebView2 Runtime is missing."
    wv2_ask_online:
      MessageBox MB_YESNO|MB_ICONINFORMATION "{app_name} requires the Microsoft Edge WebView2 Runtime. Download and verify it from Microsoft ({WEBVIEW2_BOOTSTRAPPER_URL}) now?" IDYES wv2_run_online
      Abort "WebView2 Runtime installation declined."
    wv2_run_online:
      InitPluginsDir
      ; Verify Authenticode Status == 'Valid' and exact single Subject CN == 'Microsoft Corporation'
      nsExec::ExecToStack `powershell -NoProfile -ExecutionPolicy Bypass -Command "$$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri '{WEBVIEW2_BOOTSTRAPPER_URL}' -OutFile '$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe'; $$sig = Get-AuthenticodeSignature '$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe'; if ($$sig.Status -ne 'Valid' -or $$null -eq $$sig.SignerCertificate) {{ exit 99 }}; $$cns = @($$sig.SignerCertificate.SubjectName.Format($$true) -split '\r?\n' | ForEach-Object {{ $$_.Trim() }} | Where-Object {{ $$_ -clike 'CN=*' }}); if ($$cns.Count -ne 1 -or $$cns[0] -cne 'CN=Microsoft Corporation') {{ exit 99 }}"`
      Pop $1
      IntCmp $1 0 wv2_exec_online
        Abort "Failed to download or verify Microsoft WebView2 bootstrapper (code $1)."
    wv2_exec_online:
      ExecWait '"$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" /silent /install' $2
      IntCmp $2 0 wv2_done wv2_done
        Abort "WebView2 Runtime bootstrapper failed with exit code $2."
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

UninstPage custom un.DataConfirmPage un.DataConfirmPageLeave
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onVerifyInstDir
  StrLen $0 $INSTDIR
  IntCmp $0 {INSTALLER_MAX_PATH_LEN} ok_len ok_len
    Abort
  ok_len:
FunctionEnd

Function CheckWebView2
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}}" "pv"
  StrCmp $0 "" +2
    Push "1"
    Return
  ReadRegStr $0 HKLM "SOFTWARE\Microsoft\EdgeUpdate\Clients\{{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}}" "pv"
  StrCmp $0 "" +2
    Push "1"
    Return
  ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\{{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}}" "pv"
  StrCmp $0 "" +2
    Push "1"
    Return
  Push "0"
FunctionEnd

Function EnsureAppNotRunning
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq {shell_exe}" /NH | findstr /I "{shell_exe}"'
  Pop $0
  IntCmp $0 0 app_running
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq {launcher_exe}" /NH | findstr /I "{launcher_exe}"'
  Pop $0
  IntCmp $0 0 app_running
    Return
  app_running:
    IfSilent silent_kill
      MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "{app_name} is currently running. Click OK to close it and continue, or Cancel to abort." IDOK do_kill
      Abort "Installation cancelled while application is running."
    silent_kill:
    do_kill:
      nsExec::ExecToStack 'taskkill /IM "{shell_exe}" /T'
      Pop $1
      nsExec::ExecToStack 'taskkill /IM "{launcher_exe}" /T'
      Pop $1
      Sleep 1000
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
  IfFileExists "$INSTDIR\updater\current" 0 +2
    StrCpy $R2 "1"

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
    nsExec::ExecToStack '"$INSTDIR\{launcher_exe}" --install-handoff "{version}"'
    Pop $3
    IntCmp $3 0 after_handoff
      Abort "Installer upgrade handoff failed (exit code $3)."
  after_handoff:

  ; Start Menu shortcut with AppUserModelID
  CreateShortCut "$SMPROGRAMS\{app_name}.lnk" "$INSTDIR\{launcher_exe}" "" "$INSTDIR\{launcher_exe}" 0
  WinShell::SetLnkAUMI "$SMPROGRAMS\{app_name}.lnk" "{aumid}"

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
  WinShell::SetLnkAUMI "$DESKTOP\{app_name}.lnk" "{aumid}"
SectionEnd

Function .onInit
  ${{GetParameters}} $R0
  ${{GetOptions}} $R0 "/DESKTOP=" $R1
  StrCmp $R1 "1" 0 +2
    SectionSetFlags ${{SecDesktop}} ${{SF_SELECTED}}
FunctionEnd

Function un.onInit
  StrCpy $RemoveAppDataState "0"
  ${{GetParameters}} $R0
  ${{GetOptions}} $R0 "/REMOVE_DATA=" $R1
  StrCmp $R1 "1" 0 +2
    StrCpy $RemoveAppDataState "1"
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
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq {shell_exe}" /NH | findstr /I "{shell_exe}"'
  Pop $0
  IntCmp $0 0 un_running
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq {launcher_exe}" /NH | findstr /I "{launcher_exe}"'
  Pop $0
  IntCmp $0 0 un_running
    Goto un_clean
  un_running:
    IfSilent un_kill
      MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "{app_name} is currently running. Click OK to close it and uninstall, or Cancel to abort." IDOK un_kill
      Abort "Uninstall cancelled while application is running."
    un_kill:
      nsExec::ExecToStack 'taskkill /IM "{shell_exe}" /T'
      Pop $1
      nsExec::ExecToStack 'taskkill /IM "{launcher_exe}" /T'
      Pop $1
      Sleep 1000
  un_clean:

  Delete "$SMPROGRAMS\{app_name}.lnk"
  Delete "$DESKTOP\{app_name}.lnk"
  Delete "$INSTDIR\{launcher_exe}"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\updater"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\{app_id}"
{assoc_uninstall}
  StrCmp $RemoveAppDataState "1" 0 skip_data_rm
    RMDir /r "$LOCALAPPDATA\Wavical\apps\{app_id}"
    RMDir /r "$LOCALAPPDATA\wavical\{app_id}"
  skip_data_rm:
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

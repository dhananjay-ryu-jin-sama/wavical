#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::CliError;

/// Default RFC 3161 timestamp authority URL (DigiCert SHA-256 TSA).
pub const DEFAULT_TIMESTAMP_URL: &str = "http://timestamp.digicert.com";

/// Private key / certificate file extensions that MUST NEVER live inside a project repo.
const FORBIDDEN_KEY_EXTENSIONS: &[&str] = &["pfx", "p12", "key", "pem", "snk", "pvk"];

/// Options for `wavical sign`.
#[derive(Debug, Clone)]
pub struct SignOptions {
    pub thumbprint: Option<String>,
    pub timestamp_url: Option<String>,
    pub project_root: Option<PathBuf>,
    pub allow_no_timestamp: bool,
}

impl Default for SignOptions {
    fn default() -> Self {
        Self {
            thumbprint: std::env::var("WAVICAL_SIGN_THUMBPRINT")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            timestamp_url: std::env::var("WAVICAL_TIMESTAMP_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            project_root: None,
            allow_no_timestamp: false,
        }
    }
}

/// Verified Authenticode signature details printed by `wavical verify-signature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub status: String,
    pub signer: String,
    pub thumbprint: String,
    pub timestamp: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsSigJson {
    status: String,
    signer: Option<String>,
    thumbprint: Option<String>,
    timestamp: Option<String>,
}

/// Refuse to run signing if any private key or certificate bundle file exists inside `project_root`
/// (excluding `.git`, `node_modules`, `target`, `dist`, `out`).
pub fn check_no_private_keys_in_project(project_root: &Path) -> Result<(), CliError> {
    if !project_root.is_dir() {
        return Ok(());
    }
    walk_for_forbidden_keys(project_root)
}

fn walk_for_forbidden_keys(dir: &Path) -> Result<(), CliError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_lower = name.to_string_lossy().to_ascii_lowercase();
        if path.is_dir() {
            if matches!(
                name_lower.as_str(),
                ".git" | "node_modules" | "target" | "dist" | "out"
            ) {
                continue;
            }
            walk_for_forbidden_keys(&path)?;
        } else if path.is_file()
            && let Some(ext) = path.extension().and_then(|s| s.to_str())
        {
            let ext_lower = ext.to_ascii_lowercase();
            if FORBIDDEN_KEY_EXTENSIONS.contains(&ext_lower.as_str()) {
                return Err(CliError::SecurityError(format!(
                    "refusing to sign: private key/certificate file '{}' found inside project folder; store signing credentials in the OS certificate store, hardware token, or protected CI environment",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Validate a SHA-1 certificate thumbprint (40 hex chars).
pub fn validate_thumbprint(raw: &str) -> Result<String, CliError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() != 40 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CliError::SecurityError(
            "invalid certificate thumbprint: expected 40 hexadecimal characters".to_string(),
        ));
    }
    Ok(cleaned.to_ascii_uppercase())
}

/// Locate `signtool.exe` (via `WAVICAL_SIGNTOOL_BIN`, `PATH`, or Windows 10/11 SDK).
pub fn find_signtool() -> Result<PathBuf, CliError> {
    if let Ok(env_bin) = std::env::var("WAVICAL_SIGNTOOL_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Ok(p);
        }
    }

    if let Ok(out) = Command::new("where.exe").arg("signtool.exe").output()
        && out.status.success()
        && let Some(first) = String::from_utf8_lossy(&out.stdout).lines().next()
    {
        let p = PathBuf::from(first.trim());
        if p.is_file() {
            return Ok(p);
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if kits_bin.is_dir()
        && let Ok(entries) = fs::read_dir(kits_bin)
    {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("signtool.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Ok(latest);
        }
    }

    Err(CliError::IoError(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "signtool.exe not found; install Windows 10/11 SDK or set WAVICAL_SIGNTOOL_BIN",
    )))
}

/// Sign `file` using `signtool.exe` from the OS certificate store / hardware token
/// with mandatory RFC 3161 SHA-256 timestamping (unless `allow_no_timestamp` is set in tests).
pub fn sign_file(file: &Path, opts: &SignOptions) -> Result<(), CliError> {
    if !file.is_file() {
        return Err(CliError::IoError(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("file to sign not found: '{}'", file.display()),
        )));
    }
    if let Some(ref root) = opts.project_root {
        check_no_private_keys_in_project(root)?;
    }

    let signtool = find_signtool()?;
    let mut cmd = Command::new(&signtool);
    cmd.arg("sign").arg("/fd").arg("SHA256");

    if let Some(ref tp) = opts.thumbprint {
        let valid_tp = validate_thumbprint(tp)?;
        cmd.arg("/sha1").arg(valid_tp);
    } else {
        cmd.arg("/a");
    }

    if !opts.allow_no_timestamp {
        let tsa = opts
            .timestamp_url
            .as_deref()
            .unwrap_or(DEFAULT_TIMESTAMP_URL);
        if !tsa.starts_with("http://") && !tsa.starts_with("https://") {
            return Err(CliError::SecurityError(
                "timestamp URL must start with http:// or https://".to_string(),
            ));
        }
        cmd.arg("/tr").arg(tsa).arg("/td").arg("SHA256");
    }

    cmd.arg(file);

    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(CliError::SecurityError(format!(
            "signtool failed for '{}' (code {:?}): {} {}",
            file.display(),
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        )));
    }

    Ok(())
}

/// Verify Authenticode signature on `file` and return signer, thumbprint, and timestamp.
pub fn verify_signature(file: &Path, require_timestamp: bool) -> Result<SignatureInfo, CliError> {
    if !file.is_file() {
        return Err(CliError::IoError(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("file to verify not found: '{}'", file.display()),
        )));
    }

    #[cfg(windows)]
    {
        let ps_script = r#"
$ErrorActionPreference = 'Stop'
$p = $env:WAVICAL_VERIFY_TARGET
$sig = Get-AuthenticodeSignature -LiteralPath $p
$ts = $null
if ($sig.TimeStamperCertificate) {
    $ts = $sig.TimeStamperCertificate.NotBefore.ToUniversalTime().ToString('o')
}
[PSCustomObject]@{
    status = [string]$sig.Status
    signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
    thumbprint = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { $null }
    timestamp = $ts
} | ConvertTo-Json -Compress
"#;
        let output = Command::new("powershell")
            .env_remove("PSModulePath")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ])
            .env("WAVICAL_VERIFY_TARGET", file)
            .output()?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(CliError::SecurityError(format!(
                "signature verification command failed: {}",
                err.trim()
            )));
        }

        let parsed: PsSigJson = serde_json::from_slice(&output.stdout).map_err(|e| {
            CliError::SecurityError(format!("failed to parse signature metadata: {e}"))
        })?;

        if parsed.status != "Valid" {
            return Err(CliError::SecurityError(format!(
                "signature on '{}' is NOT valid (status: {})",
                file.display(),
                parsed.status
            )));
        }

        let signer = parsed.signer.filter(|s| !s.is_empty()).ok_or_else(|| {
            CliError::SecurityError("verified signature missing signer subject".to_string())
        })?;
        let thumbprint = parsed.thumbprint.filter(|s| !s.is_empty()).ok_or_else(|| {
            CliError::SecurityError("verified signature missing thumbprint".to_string())
        })?;

        if require_timestamp && parsed.timestamp.is_none() {
            return Err(CliError::SecurityError(format!(
                "signature on '{}' is missing an RFC 3161 timestamp",
                file.display()
            )));
        }

        Ok(SignatureInfo {
            status: parsed.status,
            signer,
            thumbprint,
            timestamp: parsed.timestamp,
        })
    }

    #[cfg(not(windows))]
    {
        let _ = require_timestamp;
        Err(CliError::SecurityError(
            "Authenticode verification is only supported on Windows".to_string(),
        ))
    }
}

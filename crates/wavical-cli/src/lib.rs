#![forbid(unsafe_code)]

pub mod allowlist_suggest;
pub mod backend_build;
pub mod codesign;
pub mod extractor;
pub mod html_scan;
pub mod nsis;
pub mod package;
pub mod pe_imports;
pub mod runtime;
mod sha256;
pub mod signer;
pub mod vendor;

#[cfg(windows)]
pub use windows_registry;

use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Wavical command-line interface.
#[derive(Parser, Debug)]
#[command(
    name = "wavical",
    author,
    version = env!("WAVICAL_VERSION_DISPLAY"),
    about = "Wavical CLI - Developer tool for desktop web applications",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// CLI subcommands for Wavical.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum Commands {
    /// Initialize a new Wavical application in <DIR>
    Init(InitArgs),

    /// Start the development server and launch the application shell (open mode)
    Dev(DevArgs),

    /// Start the development server in safe mode (allowlist + inline script hashes)
    #[command(name = "dev-safe")]
    DevSafe(DevModeArgs),

    /// Start the development server in ultra-safe mode (strict CSP, local only)
    #[command(name = "dev-ultra-safe")]
    DevUltraSafe(DevModeArgs),

    /// Manage wavical.allowlist.json suggestions from --record sessions
    Allowlist(AllowlistArgs),

    /// Vendor external CDN scripts, styles, fonts, and images into src/vendor/ for offline use
    Vendor(VendorArgs),

    /// Build the application for production (requires --allow-open; or use build-safe / build-ultra-safe)
    Build(BuildArgs),

    /// Build the application in safe mode (allowlisted origins + hashed inline scripts)
    #[command(name = "build-safe")]
    BuildSafe(BuildArgs),

    /// Build the application in ultra-safe mode (strict local-only CSP; extracts inline scripts)
    #[command(name = "build-ultra-safe")]
    BuildUltraSafe(BuildArgs),

    /// Register file associations declared in wavical.config.js under HKCU\Software\Classes (WP8)
    #[command(name = "register-filetypes")]
    RegisterFiletypes(FiletypesArgs),

    /// Unregister file associations declared in wavical.config.js under HKCU\Software\Classes (WP8)
    #[command(name = "unregister-filetypes")]
    UnregisterFiletypes(FiletypesArgs),

    /// Manage local AI inference models (Phase 3 WP3)
    Model(ModelArgs),

    /// Manage AI subsystem and hardware diagnostics (Phase 3 WP4)
    Ai(AiArgs),

    /// Manage stored credentials for cloud AI providers (Phase 3 WP7)
    Secret(SecretArgs),

    /// Manage backend runtimes (Phase 4 WP2)
    Runtime(RuntimeArgs),

    /// Manage Ed25519 signing keys for app updates (Phase 4 WP7)
    Signer(SignerArgs),

    /// Build, sign, and verify app update release manifests (Phase 4 WP7)
    Release(ReleaseArgs),

    /// Inspect CLI and shell build version provenance
    Doctor(DoctorArgs),

    /// Package a built Wavical application into portable zip and update payload (Phase 5)
    Package(PackageArgs),

    /// Code-sign an executable or installer with Authenticode + RFC 3161 timestamp (Phase 5 WP5)
    Sign(SignArgs),

    /// Verify an Authenticode signature and print signer, thumbprint, and timestamp (Phase 5 WP5)
    #[command(name = "verify-signature")]
    VerifySignature(VerifySignatureArgs),
}

/// Arguments for `wavical sign <file>`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct SignArgs {
    /// Executable or installer file to sign
    pub file: PathBuf,

    /// SHA-1 certificate thumbprint in the Windows OS certificate store (or WAVICAL_SIGN_THUMBPRINT)
    #[arg(long)]
    pub thumbprint: Option<String>,

    /// RFC 3161 timestamp authority URL (or WAVICAL_TIMESTAMP_URL)
    #[arg(long)]
    pub timestamp_url: Option<String>,

    /// Project root to scan for forbidden private key files (defaults to current directory)
    #[arg(long)]
    pub project_dir: Option<PathBuf>,
}

/// Arguments for `wavical verify-signature <file>`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct VerifySignatureArgs {
    /// Executable or installer file to verify
    pub file: PathBuf,

    /// Allow signatures without an RFC 3161 timestamp (for offline self-signed test certs only)
    #[arg(long)]
    pub allow_no_timestamp: bool,
}

/// Arguments for `wavical package`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct PackageArgs {
    /// Project directory containing wavical.config.js and dist/
    #[arg(default_value = ".")]
    pub dir: PathBuf,

    /// Build unsigned outputs (file names end in -UNSIGNED)
    #[arg(long)]
    pub unsigned: bool,

    /// Bundle pinned backend runtime into versions/<version>/runtime/
    #[arg(long)]
    pub bundle_runtime: bool,

    /// Produce portable zip and update payload only (skip installer)
    #[arg(long)]
    pub portable_only: bool,

    /// Bundle offline WebView2 standalone installer (x64) inside setup.exe
    #[arg(long)]
    pub offline_webview2: bool,

    /// Previous shipped launcher version (if lower than current, bundle launcher inside update/<version>.zip)
    #[arg(long)]
    pub previous_launcher_version: Option<u64>,
}

/// Arguments for `wavical doctor`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct DoctorArgs {
    /// Print CLI and shell version and commit provenance and whether they match
    #[arg(long)]
    pub version_info: bool,

    /// Inspect a built app directory (or wavical-manifest.json) and print its mode, CSP, and shell version
    #[arg(long, value_name = "PATH")]
    pub app: Option<PathBuf>,
}

/// Arguments for the `signer` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct SignerArgs {
    #[command(subcommand)]
    pub command: SignerCommands,
}

/// Signing key subcommands (`wavical signer <COMMAND>`).
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum SignerCommands {
    /// Generate a new Ed25519 signing keypair outside any project or git repository
    Keygen(SignerKeygenArgs),
}

/// Arguments for `wavical signer keygen --out <PATH>`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct SignerKeygenArgs {
    /// Output path for the private key file (must be outside any project or repository)
    #[arg(long)]
    pub out: PathBuf,
}

/// Arguments for the `release` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ReleaseArgs {
    #[command(subcommand)]
    pub command: ReleaseCommands,
}

/// Release manifest subcommands (`wavical release <COMMAND>`).
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCommands {
    /// Build an update manifest.json from a release payload
    Manifest(ReleaseManifestArgs),

    /// Sign an existing manifest.json over its exact bytes, producing <manifest>.sig
    Sign(ReleaseSignArgs),

    /// Verify a manifest.json and its .sig file against a public key
    Verify(ReleaseVerifyArgs),
}

/// Arguments for `wavical release manifest`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifestArgs {
    /// Path to the release payload archive or binary
    #[arg(long)]
    pub payload: PathBuf,

    /// Semver release version (e.g. 1.2.0)
    #[arg(long)]
    pub version: String,

    /// Release channel (e.g. stable, beta)
    #[arg(long)]
    pub channel: String,

    /// Manifest validity window in days (1..=30)
    #[arg(long)]
    pub expires: u64,

    /// Staged rollout percentage (0..=100)
    #[arg(long)]
    pub rollout: u8,

    /// Path to plain-text release notes file (up to 8 KB)
    #[arg(long)]
    pub notes: PathBuf,

    /// HTTPS URL where the payload will be hosted (defaults from wavical.config or placeholder)
    #[arg(long)]
    pub url: Option<String>,

    /// Application ID (defaults from wavical.config in current directory)
    #[arg(long)]
    pub app_id: Option<String>,

    /// Minimum supported installed version (defaults to 0.0.0)
    #[arg(long)]
    pub min_version: Option<String>,

    /// Output path for the generated manifest JSON
    #[arg(long, default_value = "manifest.json")]
    pub out: PathBuf,
}

/// Arguments for `wavical release sign`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSignArgs {
    /// Path to the Ed25519 private key file
    #[arg(long)]
    pub key: PathBuf,

    /// Path to manifest.json
    pub manifest: PathBuf,
}

/// Arguments for `wavical release verify`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ReleaseVerifyArgs {
    /// Base64-encoded Ed25519 public key
    #[arg(long)]
    pub pubkey: String,

    /// Optional explicit signature file path (defaults to <manifest>.sig)
    #[arg(long)]
    pub sig: Option<PathBuf>,

    /// Path to manifest.json
    pub manifest: PathBuf,
}

/// Arguments for the `runtime` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct RuntimeArgs {
    #[command(subcommand)]
    pub command: RuntimeCommands,
}

/// Runtime management subcommands (`wavical runtime <COMMAND>`).
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum RuntimeCommands {
    /// List all approved runtime versions and local cache status
    List,

    /// Download, verify, and install a pinned runtime into cache
    Install(RuntimeInstallArgs),

    /// Remove an installed runtime version from cache
    Remove(RuntimeRemoveArgs),

    /// Verify cryptographic integrity of an installed runtime
    Verify(RuntimeVerifyArgs),

    /// Show runtime status and project backend configuration
    Status(RuntimeStatusArgs),
}

/// Arguments for `wavical runtime install <VERSION>`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInstallArgs {
    /// Exact version to install (e.g. 22.11.0)
    pub version: String,

    /// Runtime name (default: node)
    #[arg(long, default_value = "node")]
    pub runtime: String,
}

/// Arguments for `wavical runtime remove <VERSION>`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRemoveArgs {
    /// Exact version to remove (e.g. 22.11.0)
    pub version: String,

    /// Runtime name (default: node)
    #[arg(long, default_value = "node")]
    pub runtime: String,
}

/// Arguments for `wavical runtime verify <VERSION>`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct RuntimeVerifyArgs {
    /// Exact version to verify (e.g. 22.11.0)
    pub version: String,

    /// Runtime name (default: node)
    #[arg(long, default_value = "node")]
    pub runtime: String,
}

/// Arguments for `wavical runtime status`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct RuntimeStatusArgs {
    /// Optional project directory to inspect wavical.config.js
    #[arg(default_value = ".")]
    pub dir: PathBuf,
}

/// Arguments for the `ai` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct AiArgs {
    #[command(subcommand)]
    pub command: AiCommands,
}

/// AI management subcommands (`wavical ai <COMMAND>`).
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum AiCommands {
    /// Inspect system hardware, CPU SIMD features, engine status, and model capabilities
    Doctor(AiDoctorArgs),

    /// Execute low-end hardware performance benchmarks (Phase 3 WP9)
    Bench(AiBenchArgs),
}

/// Arguments for `wavical ai doctor`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct AiDoctorArgs {
    /// Optional project directory to inspect configured models in wavical.config.js
    #[arg(default_value = ".")]
    pub dir: PathBuf,
}

/// Arguments for `wavical ai bench`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct AiBenchArgs {
    /// Project root directory containing wavical.config.js (defaults to current directory)
    #[arg(default_value = ".")]
    pub dir: PathBuf,

    /// Number of measured runs per benchmark metric (default: 5)
    #[arg(long, default_value_t = 5)]
    pub runs: usize,

    /// Number of warmup runs prior to measurement (default: 1)
    #[arg(long, default_value_t = 1)]
    pub warmup: usize,

    /// Optional path to save machine-readable JSON results file
    #[arg(long, short)]
    pub output: Option<PathBuf>,

    /// Run only RAG vector store benchmarks (1k, 10k, 50k chunks)
    #[arg(long)]
    pub rag_only: bool,

    /// Benchmark cloud path if configured
    #[arg(long)]
    pub cloud: bool,

    /// Fixed prompt text for chat benchmarks
    #[arg(long)]
    pub prompt: Option<String>,

    /// Seed for reproducible generation
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
}

/// Arguments for the `secret` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct SecretArgs {
    #[command(subcommand)]
    pub command: SecretCommands,
}

/// Secret management subcommands (`wavical secret <COMMAND>`).
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum SecretCommands {
    /// Store an API key in the Windows Credential Store for a provider host
    Set(SecretHostArgs),

    /// Clear a stored API key from the Windows Credential Store for a provider host
    Clear(SecretHostArgs),
}

/// Arguments containing the provider host for secret commands.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct SecretHostArgs {
    /// Provider hostname (e.g. 'api.openai.com')
    pub host: String,
}

/// Arguments for the `model` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ModelArgs {
    #[command(subcommand)]
    pub command: ModelCommands,
}

/// Model management subcommands (`wavical model <COMMAND>`).
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum ModelCommands {
    /// List all catalog models and local installation status
    List,

    /// Download and verify a catalog model
    Pull(ModelPullArgs),

    /// Remove an installed model from local storage
    Remove(ModelIdArgs),

    /// Verify SHA-256 integrity and GGUF header of an installed model
    Verify(ModelIdArgs),
}

/// Arguments for `wavical model pull`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ModelPullArgs {
    /// Catalog identifier of the model to download (e.g. 'qwen2.5-1.5b-instruct')
    pub id: String,

    /// Explicitly accept the model license non-interactively by exact license ID (e.g. 'Apache-2.0')
    #[arg(long = "accept-license")]
    pub accept_license: Option<String>,
}

/// Arguments for model commands requiring a model ID.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ModelIdArgs {
    /// Catalog identifier of the model
    pub id: String,
}

/// Arguments for the `register-filetypes` and `unregister-filetypes` subcommands.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct FiletypesArgs {
    /// Project root directory containing wavical.config.js (defaults to current directory)
    #[arg(default_value = ".")]
    pub dir: PathBuf,
}

/// Arguments for `dev-safe` and `dev-ultra-safe` subcommands.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct DevModeArgs {
    /// Project root directory containing wavical.config.js (defaults to current directory)
    #[arg(default_value = ".")]
    pub dir: PathBuf,

    /// Record blocked events to .wavical/recorded-blocks.json
    #[arg(long)]
    pub record: bool,
}

/// Arguments for `wavical allowlist <COMMAND>`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct AllowlistArgs {
    #[command(subcommand)]
    pub command: AllowlistCommands,
}

/// Subcommands under `wavical allowlist`.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum AllowlistCommands {
    /// Suggest additions to wavical.allowlist.json from recorded blocked events
    Suggest(AllowlistSuggestArgs),
}

/// Arguments for `wavical allowlist suggest`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct AllowlistSuggestArgs {
    /// Project root directory (defaults to current directory)
    #[arg(default_value = ".")]
    pub dir: PathBuf,
}

/// Arguments for `wavical vendor`.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct VendorArgs {
    /// Project root directory (defaults to current directory)
    #[arg(default_value = ".")]
    pub dir: PathBuf,

    /// Allow taking a one-time snapshot of an unpinned URL
    #[arg(long = "allow-unpinned")]
    pub allow_unpinned: Vec<String>,

    /// Verify every vendored file against vendor.lock.json
    #[arg(long)]
    pub check: bool,

    /// Refetch pinned URLs and prompt before updating
    #[arg(long)]
    pub update: bool,
}

/// Arguments for the `init` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct InitArgs {
    /// Target directory path for the new application
    pub dir: PathBuf,

    /// Overwrite existing files if target directory is not empty
    #[arg(long, short)]
    pub force: bool,

    /// AI-assisted prompt to generate application files
    #[arg(long)]
    pub ai: Option<String>,

    /// AI execution routing mode ('local', 'cloud', 'local-first')
    #[arg(long = "ai-mode")]
    pub ai_mode: Option<String>,

    /// Comma-separated list of capabilities to grant (default: none / unselected)
    #[arg(long = "accept-capabilities")]
    pub accept_capabilities: Option<String>,

    /// Scaffold optional Node.js backend runtime support (Phase 4 WP5)
    #[arg(long)]
    pub backend: bool,
}

/// Arguments for the `dev` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct DevArgs {
    /// Project root directory containing wavical.config.js (defaults to current directory)
    #[arg(default_value = ".")]
    pub dir: PathBuf,
}

/// Arguments for the `build` subcommand.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct BuildArgs {
    /// Project root directory containing wavical.config.js (defaults to current directory)
    #[arg(default_value = ".")]
    pub dir: PathBuf,

    /// Output directory for built assets and manifest (defaults to "dist")
    #[arg(long, default_value = "dist")]
    pub outdir: PathBuf,

    /// Build in release mode (reserved for future shell compilation)
    #[arg(long)]
    pub release: bool,

    /// Allow npm lifecycle install scripts to run during backend build (unsafe; prints warning)
    #[arg(long)]
    pub allow_install_scripts: bool,

    /// Bundle the verified backend runtime into the build output directory
    #[arg(long)]
    pub bundle_runtime: bool,

    /// Include source map (*.map) files in the build output
    #[arg(long)]
    pub include_source_maps: bool,

    /// Explicitly allow building in open mode (allows any https external origin and inline scripts)
    #[arg(long = "allow-open")]
    pub allow_open: bool,
}

/// Errors that can occur during CLI command execution.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("target directory '{0}' already exists and is not empty; use --force to overwrite")]
    DirectoryNotEmpty(PathBuf),

    #[error("failed to create directory '{path}': {source}")]
    CreateDirFailed {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("failed to write file '{path}': {source}")]
    WriteFileFailed {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("wavical.config.js not found in project root '{0}'")]
    ConfigNotFound(PathBuf),

    #[error("invalid config: {0}")]
    ConfigValidation(#[from] wavical_config::ValidationError),

    #[error("failed to locate wavical-shell executable: {0}")]
    ShellNotFound(String),

    #[error("failed to launch shell process: {0}")]
    LaunchShellFailed(#[source] std::io::Error),

    #[error("shell process error: {0}")]
    ShellError(String),

    #[error("source directory '{0}' does not exist")]
    SrcNotFound(PathBuf),

    #[error("failed to copy asset from '{src}' to '{dst}': {source}")]
    CopyAssetFailed {
        src: PathBuf,
        dst: PathBuf,
        source: std::io::Error,
    },

    #[error("Windows registry error: {0}")]
    RegistryError(String),

    #[error("file association error: {0}")]
    FileAssociation(#[from] wavical_ipc::FileAssocValidationError),

    #[error("signing/release error: {0}")]
    SignerError(#[from] signer::SignerError),

    #[error(
        "dangerous output directory '{0}': output directory cannot be project root, parent directory, or inside source directory"
    )]
    DangerousOutDir(PathBuf),

    #[error("model error: {0}")]
    ModelError(#[from] wavical_ai::CommandError),

    #[error("AI scaffolding error: {0}")]
    ScaffoldError(String),

    #[error("AI benchmark error: {0}")]
    BenchmarkError(String),

    #[error("secret error: {0}")]
    SecretError(String),

    #[error("runtime error: {0}")]
    RuntimeError(String),

    #[error(
        "backend lockfile missing in '{0}': package-lock.json (or npm-shrinkwrap.json) is required for reproducible builds"
    )]
    MissingBackendLockfile(PathBuf),

    #[error("runtime license file missing in '{0}'")]
    RuntimeLicenseMissing(PathBuf),

    #[error("backend build error: {0}")]
    BackendBuildFailed(String),

    #[error(
        "refusing to run 'wavical build' without an explicit network mode.\nChoose one of:\n  wavical build --allow-open   (open mode: allows any https external content; baseline protections kept)\n  wavical build-safe           (safe mode: allowlisted origins from wavical.allowlist.json + hashed inline scripts)\n  wavical build-ultra-safe     (ultra-safe mode: strict local-only CSP; extracts inline scripts)"
    )]
    BuildModeRequired,

    #[error("safe build failed: {0}")]
    BuildSafeAllowlistError(String),

    #[error("build policy error: {0}")]
    BuildPolicyError(String),

    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("packaging security check failed: {0}")]
    SecurityError(String),
}

/// Summary returned after successful initialization of a new project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitSummary {
    /// Normalized appId used in the generated config
    pub app_id: String,
    /// Human-friendly window/app title
    pub title: String,
    /// Target directory path
    pub target_dir: PathBuf,
    /// Display-friendly path string (e.g. `./my-app`)
    pub display_path: String,
}

/// Sanitize a directory name into a valid alphanumeric/hyphen/underscore appId.
pub fn sanitize_app_id(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "my-app".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Derive a human-readable title from an appId by splitting words and capitalizing them.
pub fn derive_title(app_id: &str) -> String {
    let words: Vec<&str> = app_id.split(['-', '_']).filter(|s| !s.is_empty()).collect();
    if words.is_empty() {
        return "My App".to_string();
    }
    words
        .iter()
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Helper JavaScript client library bundled with applications having Node backends.
pub const WAVICAL_BACKEND_JS: &str = r#"'use strict';

const net = require('net');

// Console Redirection: ensure stdout is never corrupted by console.log
console.log = function(...args) {
  process.stderr.write(args.map(a => typeof a === 'string' ? a : JSON.stringify(a)).join(' ') + '\n');
};
console.info = console.log;
console.warn = console.log;

const MAX_FRAME_SIZE = 4 * 1024 * 1024; // 4 MB

const handlers = new Map();

function handle(name, fn) {
  if (typeof name !== 'string' || name.length === 0) {
    throw new TypeError('Method name must be a non-empty string');
  }
  if (typeof fn !== 'function') {
    throw new TypeError('Handler must be a function');
  }
  handlers.set(name, fn);
}

const pipePath = process.env.WAVICAL_IPC_PIPE;
if (!pipePath) {
  process.stderr.write('wavical-backend: WAVICAL_IPC_PIPE environment variable is missing\n');
  process.exit(1);
}

const client = net.createConnection(pipePath, () => {});

client.on('error', (err) => {
  process.stderr.write(`wavical-backend pipe error: ${err.message}\n`);
  process.exit(1);
});

client.on('close', () => {
  process.exit(0);
});

let buffer = Buffer.alloc(0);

client.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);

  while (buffer.length >= 4) {
    const frameLen = buffer.readUInt32BE(0);
    if (frameLen > MAX_FRAME_SIZE) {
      process.stderr.write(`wavical-backend: frame size ${frameLen} exceeds limit\n`);
      client.destroy();
      process.exit(1);
    }

    if (buffer.length < 4 + frameLen) {
      break;
    }

    const frameBytes = buffer.subarray(4, 4 + frameLen);
    buffer = buffer.subarray(4 + frameLen);

    let req;
    try {
      req = JSON.parse(frameBytes.toString('utf8'));
    } catch (e) {
      process.stderr.write('wavical-backend: malformed JSON request frame\n');
      continue;
    }

    dispatchRequest(req);
  }
});

function sendResponse(id, ok, result, error) {
  const resp = { id, ok };
  if (ok) {
    resp.result = result !== undefined ? result : null;
  } else {
    resp.error = typeof error === 'string' ? error : 'Internal error';
  }

  const jsonStr = JSON.stringify(resp);
  const jsonBuf = Buffer.from(jsonStr, 'utf8');
  if (jsonBuf.length > MAX_FRAME_SIZE) {
    const errResp = Buffer.from(JSON.stringify({ id, ok: false, error: 'Internal error' }), 'utf8');
    const hdr = Buffer.alloc(4);
    hdr.writeUInt32BE(errResp.length, 0);
    client.write(Buffer.concat([hdr, errResp]));
    return;
  }

  const header = Buffer.alloc(4);
  header.writeUInt32BE(jsonBuf.length, 0);
  client.write(Buffer.concat([header, jsonBuf]));
}

function dispatchRequest(req) {
  if (!req || typeof req.id !== 'number' || typeof req.method !== 'string') {
    return;
  }

  const fn = handlers.get(req.method);
  if (!fn) {
    sendResponse(req.id, false, null, 'Method not found');
    return;
  }

  Promise.resolve()
    .then(() => fn(req.params))
    .then((result) => {
      sendResponse(req.id, true, result, null);
    })
    .catch(() => {
      sendResponse(req.id, false, null, 'Internal error');
    });
}

module.exports = {
  handle
};
"#;

/// Generate default `wavical.config.js` contents.
pub fn generate_config_js(app_id: &str, title: &str) -> String {
    format!(
        "export default {{\n  appId: '{app_id}',\n  window: {{ width: 1200, height: 800, title: '{title}' }},\n  capabilities: {{}}\n}};\n"
    )
}

/// Generate `wavical.config.js` configured with Node.js backend support.
pub fn generate_backend_config_js(app_id: &str, title: &str) -> String {
    format!(
        r#"export default {{
  appId: '{app_id}',
  window: {{ width: 1200, height: 800, title: '{title}' }},
  capabilities: {{
    'backend.invoke': true
  }},
  backend: {{
    enabled: true,
    runtime: 'node',
    version: '22.11.0',
    allowPatchUpdates: false,
    entry: 'backend/main.js',
    methods: ['hello.greet'],
    timeoutSeconds: 30,
    permissions: {{
      fsRead: [],
      fsWrite: [],
      childProcess: false,
      workers: false
    }},
    env: [],
    unrestricted: false
  }}
}};
"#
    )
}

/// Generate starter `backend/main.js`.
pub fn generate_backend_main_js() -> &'static str {
    r#"const { handle } = require('./wavical-backend.js');

handle('hello.greet', async (params) => {
  const name = (params && typeof params.name === 'string') ? params.name : 'World';
  return { message: `Hello, ${name}!` };
});
"#
}

/// Generate starter `backend/package.json`.
pub fn generate_backend_package_json() -> &'static str {
    r#"{
  "name": "backend",
  "version": "1.0.0",
  "private": true,
  "main": "main.js"
}
"#
}

/// Generate starter `backend/package-lock.json`.
pub fn generate_backend_package_lock_json() -> &'static str {
    r#"{
  "name": "backend",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "backend",
      "version": "1.0.0"
    }
  }
}
"#
}

/// Generate minimal starter `src/index.html`.
pub fn generate_index_html(title: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html>\n<head>\n  <meta charset=\"utf-8\">\n  <title>{title}</title>\n  <link rel=\"stylesheet\" href=\"styles.css\">\n</head>\n<body>\n  <h1>Welcome to {title}</h1>\n  <p>Edit src/index.html to get started.</p>\n</body>\n</html>\n"
    )
}

/// Generate starter `src/index.html` with a backend greeting button.
pub fn generate_backend_index_html(title: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>{title}</title>
  <link rel="stylesheet" href="styles.css">
</head>
<body>
  <h1>Welcome to {title}</h1>
  <p>Edit src/index.html to get started.</p>
  <div style="margin-top: 1.5rem; padding: 1rem; border: 1px solid #e0e0e0; border-radius: 6px;">
    <button id="greet-btn" style="padding: 0.5rem 1rem; cursor: pointer;">Call Backend (hello.greet)</button>
    <p id="greet-result" style="margin-top: 0.75rem; font-weight: bold;"></p>
  </div>
  <script>
    document.getElementById('greet-btn')?.addEventListener('click', async () => {{
      try {{
        const res = await window.wavical.invoke('backend.invoke', {{
          method: 'hello.greet',
          params: {{ name: 'Wavical Developer' }}
        }});
        document.getElementById('greet-result').textContent = res.message;
      }} catch (err) {{
        document.getElementById('greet-result').textContent = 'Error: ' + err.message;
      }}
    }});
  </script>
</body>
</html>
"#
    )
}

/// Generate basic CSS starter styles for `src/styles.css`.
pub fn generate_styles_css() -> &'static str {
    "/* Basic CSS Reset & Starter Styles */\n*, *::before, *::after {\n  box-sizing: border-box;\n}\n\nbody {\n  margin: 0;\n  padding: 2rem;\n  font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, Helvetica, Arial, sans-serif;\n  background-color: #ffffff;\n  color: #1a1a1a;\n  line-height: 1.5;\n}\n\nh1 {\n  margin-top: 0;\n}\n"
}

/// Generate standard `.gitignore` rules covering Rust, Node, and build artifacts.
pub fn generate_gitignore() -> &'static str {
    "# Build artifacts\ndist/\ntarget/\n.wavical/\nsrc/.wavical-extracted/\n\n# Node\nnode_modules/\nnpm-debug.log*\nyarn-debug.log*\nyarn-error.log*\npnpm-debug.log*\n\n# Environment & OS\n.env\n.env.local\n.DS_Store\nThumbs.db\n"
}

/// Scaffold a new Wavical project at the given directory with default options.
pub fn run_init(dir: &Path, force: bool) -> Result<InitSummary, CliError> {
    run_init_with_options(dir, force, false)
}

/// Scaffold a new Wavical project at the given directory with optional backend runtime support.
pub fn run_init_with_options(
    dir: &Path,
    force: bool,
    backend: bool,
) -> Result<InitSummary, CliError> {
    let is_empty = if dir.exists() {
        let mut entries = std::fs::read_dir(dir).map_err(|e| CliError::CreateDirFailed {
            path: dir.to_path_buf(),
            source: e,
        })?;
        entries.next().is_none()
    } else {
        true
    };

    if !is_empty && !force {
        return Err(CliError::DirectoryNotEmpty(dir.to_path_buf()));
    }

    std::fs::create_dir_all(dir).map_err(|e| CliError::CreateDirFailed {
        path: dir.to_path_buf(),
        source: e,
    })?;

    let src_dir = dir.join("src");
    std::fs::create_dir_all(&src_dir).map_err(|e| CliError::CreateDirFailed {
        path: src_dir.clone(),
        source: e,
    })?;

    let raw_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("my-app");
    let app_id = sanitize_app_id(raw_name);
    let title = derive_title(&app_id);

    // 1. wavical.config.js
    let config_content = if backend {
        generate_backend_config_js(&app_id, &title)
    } else {
        generate_config_js(&app_id, &title)
    };
    let config_path = dir.join("wavical.config.js");
    std::fs::write(&config_path, config_content).map_err(|e| CliError::WriteFileFailed {
        path: config_path.clone(),
        source: e,
    })?;

    // 2. src/index.html
    let html_content = if backend {
        generate_backend_index_html(&title)
    } else {
        generate_index_html(&title)
    };
    let html_path = src_dir.join("index.html");
    std::fs::write(&html_path, html_content).map_err(|e| CliError::WriteFileFailed {
        path: html_path.clone(),
        source: e,
    })?;

    // 3. src/styles.css
    let css_path = src_dir.join("styles.css");
    std::fs::write(&css_path, generate_styles_css()).map_err(|e| CliError::WriteFileFailed {
        path: css_path.clone(),
        source: e,
    })?;

    // 4. .gitignore
    let gitignore_path = dir.join(".gitignore");
    std::fs::write(&gitignore_path, generate_gitignore()).map_err(|e| {
        CliError::WriteFileFailed {
            path: gitignore_path.clone(),
            source: e,
        }
    })?;

    // 4b. package.json (ensures ESM wavical.config.js works even inside CommonJS parent repos)
    let package_json_path = dir.join("package.json");
    let package_json_content = format!(
        "{{\n  \"name\": \"{app_id}\",\n  \"private\": true,\n  \"type\": \"module\"\n}}\n"
    );
    std::fs::write(&package_json_path, package_json_content).map_err(|e| {
        CliError::WriteFileFailed {
            path: package_json_path.clone(),
            source: e,
        }
    })?;

    // 5. If --backend requested, scaffold backend/ directory with main.js, wavical-backend.js, package.json, and lockfile
    if backend {
        let backend_dir = dir.join("backend");
        std::fs::create_dir_all(&backend_dir).map_err(|e| CliError::CreateDirFailed {
            path: backend_dir.clone(),
            source: e,
        })?;

        let helper_path = backend_dir.join("wavical-backend.js");
        std::fs::write(&helper_path, WAVICAL_BACKEND_JS).map_err(|e| {
            CliError::WriteFileFailed {
                path: helper_path.clone(),
                source: e,
            }
        })?;

        let main_path = backend_dir.join("main.js");
        std::fs::write(&main_path, generate_backend_main_js()).map_err(|e| {
            CliError::WriteFileFailed {
                path: main_path.clone(),
                source: e,
            }
        })?;

        let pkg_path = backend_dir.join("package.json");
        std::fs::write(&pkg_path, generate_backend_package_json()).map_err(|e| {
            CliError::WriteFileFailed {
                path: pkg_path.clone(),
                source: e,
            }
        })?;

        let lock_path = backend_dir.join("package-lock.json");
        std::fs::write(&lock_path, generate_backend_package_lock_json()).map_err(|e| {
            CliError::WriteFileFailed {
                path: lock_path.clone(),
                source: e,
            }
        })?;
    }

    let display_path = if dir.is_relative() && !dir.starts_with(".") {
        format!("./{}", dir.display())
    } else {
        dir.display().to_string()
    };

    Ok(InitSummary {
        app_id,
        title,
        target_dir: dir.to_path_buf(),
        display_path,
    })
}

/// Process AI-generated output, validate paths and sizes, scan code for `wavical.invoke(` calls,
/// resolve capability selections (default: none), and safely write the project and `wavical.config.js`.
pub fn process_scaffold_and_write(
    dir: &Path,
    app_id: &str,
    title: &str,
    raw_output: &str,
    accept_capabilities: Option<&str>,
) -> Result<InitSummary, CliError> {
    // 1. Untrusted model output validation: parse JSON / markdown blocks, enforce extensions and size caps
    let files = wavical_ai::parse_scaffold_response(raw_output)
        .map_err(|e| CliError::ScaffoldError(e.to_string()))?;

    // 2. Scan code for used capabilities
    let detected_caps = wavical_ai::scan_used_capabilities(&files);

    // 3. Resolve capability grants (model never decides capabilities, default is none)
    let selected_caps = if let Some(caps_arg) = accept_capabilities {
        let trimmed = caps_arg.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            Vec::new()
        } else {
            trimmed
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && wavical_ipc::KNOWN_CAPABILITIES.contains(&s.as_str()))
                .collect()
        }
    } else if std::io::stdin().is_terminal() && !detected_caps.is_empty() {
        println!("\nDetected capability calls in generated code:");
        for cap in &detected_caps {
            println!("  - {cap}");
        }
        print!(
            "Enter capabilities to grant separated by commas (default: none, press Enter to skip): "
        );
        let _ = std::io::stdout().flush();

        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            Vec::new()
        } else {
            trimmed
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && wavical_ipc::KNOWN_CAPABILITIES.contains(&s.as_str()))
                .collect()
        }
    } else {
        if !detected_caps.is_empty() {
            println!(
                "Detected capability calls in generated code: {:?}",
                detected_caps
            );
            println!(
                "Defaulting to no capabilities granted (run interactively or use --accept-capabilities to grant)."
            );
        }
        Vec::new()
    };

    // 4. Safely write files to <project_dir>/src/ and synthesize wavical.config.js from Rust
    wavical_ai::write_scaffolded_project(dir, app_id, title, &files, &selected_caps)
        .map_err(|e| CliError::ScaffoldError(e.to_string()))?;

    let display_path = if dir.is_relative() && !dir.starts_with(".") {
        format!("./{}", dir.display())
    } else {
        dir.display().to_string()
    };

    Ok(InitSummary {
        app_id: app_id.to_string(),
        title: title.to_string(),
        target_dir: dir.to_path_buf(),
        display_path,
    })
}

/// Scaffold a new Wavical project using AI generation (`wavical init <dir> --ai "<description>"`).
pub fn run_init_ai(
    dir: &Path,
    force: bool,
    description: &str,
    ai_mode_override: Option<&str>,
    accept_capabilities: Option<&str>,
) -> Result<InitSummary, CliError> {
    let is_empty = if dir.exists() {
        let mut entries = std::fs::read_dir(dir).map_err(|e| CliError::CreateDirFailed {
            path: dir.to_path_buf(),
            source: e,
        })?;
        entries.next().is_none()
    } else {
        true
    };

    if !is_empty && !force {
        return Err(CliError::DirectoryNotEmpty(dir.to_path_buf()));
    }

    let raw_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("my-app");
    let app_id = sanitize_app_id(raw_name);
    let title = derive_title(&app_id);

    let mode_str = ai_mode_override
        .map(|s| s.to_string())
        .or_else(|| std::env::var("WAVICAL_AI_MODE").ok())
        .unwrap_or_else(|| "local".to_string());

    let mode = wavical_ai::ChatExecutionMode::parse(&mode_str)
        .unwrap_or(wavical_ai::ChatExecutionMode::Local);

    let app_data_path = wavical_ai::wavical_data_dir();
    let cloud_base_url = std::env::var("WAVICAL_CLOUD_BASE_URL")
        .unwrap_or_else(|_| "https://api.openai.com/v1".to_string());
    let cloud_model =
        std::env::var("WAVICAL_CLOUD_MODEL").unwrap_or_else(|_| "gpt-4o-mini".to_string());
    let cloud_api_key_env =
        std::env::var("WAVICAL_CLOUD_API_KEY_ENV").unwrap_or_else(|_| "OPENAI_API_KEY".to_string());

    let cloud_config = wavical_ai::CloudChatConfig {
        base_url: cloud_base_url,
        model: cloud_model,
        api_key_env: cloud_api_key_env,
        require_consent: true,
    };

    println!("Generating application files with AI for '{app_id}'...");
    let raw_output = wavical_ai::generate_scaffold_code(
        mode,
        &app_data_path,
        &app_id,
        description,
        Some(&cloud_config),
        None,
    )
    .map_err(|e| CliError::ScaffoldError(e.to_string()))?;

    process_scaffold_and_write(dir, &app_id, &title, &raw_output, accept_capabilities)
}

/// Format the success message printed to the console upon successful `init`.
pub fn format_init_success(summary: &InitSummary) -> String {
    let run_dir = summary
        .target_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(summary.display_path.as_str());
    format!(
        "✓ App created at {}\n  Run: cd {} && wavical dev",
        summary.display_path, run_dir
    )
}

/// Locate the `wavical-shell` executable on the filesystem.
pub fn find_wavical_shell() -> Result<PathBuf, CliError> {
    if let Ok(env_bin) = std::env::var("WAVICAL_SHELL_BIN") {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Ok(p);
        }
    }

    let exe_name = if cfg!(windows) {
        "wavical-shell.exe"
    } else {
        "wavical-shell"
    };

    // 1. Next to current executable or in parent directory (target/debug when run from deps)
    if let Ok(current_exe) = std::env::current_exe()
        && let Some(parent) = current_exe.parent()
    {
        let candidate = parent.join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
        if let Some(grandparent) = parent.parent() {
            let candidate2 = grandparent.join(exe_name);
            if candidate2.is_file() {
                return Ok(candidate2);
            }
        }
    }

    // 2. Common target directories relative to current directory
    for rel_dir in &[
        "target/debug",
        "../target/debug",
        "../../target/debug",
        "target/release",
    ] {
        let candidate = PathBuf::from(rel_dir).join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    // 3. Fallback to command name in PATH
    Ok(PathBuf::from(exe_name))
}

/// Environment variable passing the parent-generated dev session token to `wavical-shell-dev`.
pub const DEV_SESSION_TOKEN_ENV: &str = "WAVICAL_DEV_SESSION_TOKEN";

/// Timeout waiting for `wavical-shell-dev` to acknowledge a dev command.
pub const DEV_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout waiting for `wavical-shell-dev` to initialize WebView2 and acknowledge initial `auth`.
pub const DEV_AUTH_TIMEOUT: Duration = Duration::from_secs(15);

/// Reply frame sent by `wavical-shell-dev` over stdout as line-delimited JSON.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevShellReply {
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub shell_version: Option<String>,
    #[serde(default)]
    pub csp_summary: Option<String>,
}

/// Asynchronous diagnostic envelope sent by `wavical-shell-dev` over stdout.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DevDiagnosticEnvelope {
    pub event: String,
    pub payload: wavical_netpolicy::diagnostics::DevDiagnosticEvent,
}

/// Locate the `wavical-shell-dev` executable next to `wavical` (or via `WAVICAL_DEV_SHELL_BIN`).
/// Returns a clear error if missing and never falls back to the production `wavical-shell`.
pub fn find_wavical_dev_shell() -> Result<PathBuf, CliError> {
    if let Ok(env_bin) = std::env::var("WAVICAL_DEV_SHELL_BIN") {
        let p = PathBuf::from(&env_bin);
        if p.is_file() {
            return Ok(p);
        }
        return Err(CliError::ShellNotFound(format!(
            "WAVICAL_DEV_SHELL_BIN points to '{}', which does not exist",
            p.display()
        )));
    }

    let exe_name = if cfg!(windows) {
        "wavical-shell-dev.exe"
    } else {
        "wavical-shell-dev"
    };

    let current_exe = std::env::current_exe().ok();
    if let Some(ref cur) = current_exe
        && let Some(parent) = cur.parent()
    {
        let candidate = parent.join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
        if let Some(grandparent) = parent.parent() {
            let candidate2 = grandparent.join(exe_name);
            if candidate2.is_file() {
                return Ok(candidate2);
            }
        }
    }

    for rel_dir in &[
        "target/dev-shell/debug",
        "../target/dev-shell/debug",
        "../../target/dev-shell/debug",
        "target/dev-shell/release",
        "../target/dev-shell/release",
        "../../target/dev-shell/release",
    ] {
        let candidate = PathBuf::from(rel_dir).join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    let near = current_exe
        .as_ref()
        .and_then(|p| p.parent())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<wavical-bin-dir>".to_string());
    Err(CliError::ShellNotFound(format!(
        "could not find '{exe_name}' next to wavical executable (searched '{near}'). Reinstall wavical or build the dev shell with: cargo build -p wavical-shell --bin wavical-shell-dev --features dev-shell --target-dir target/dev-shell"
    )))
}

/// Generate a fresh random 128-bit hex session token for authenticating the dev command pipe.
pub fn generate_dev_session_token() -> Result<String, CliError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| CliError::ShellError(format!("failed to generate dev session token: {e}")))?;
    Ok(hex::encode(bytes))
}

/// Spawn a background reader decoding line-delimited [`DevShellReply`] messages from child stdout.
pub fn spawn_dev_reply_reader(
    stdout: ChildStdout,
) -> mpsc::Receiver<Result<DevShellReply, String>> {
    let (reply_rx, _diag_rx) = spawn_dev_stream_reader(stdout);
    reply_rx
}

/// Spawn a background reader demultiplexing [`DevShellReply`] frames and asynchronous
/// [`wavical_netpolicy::diagnostics::DevDiagnosticEvent`] frames from `wavical-shell-dev` stdout.
pub fn spawn_dev_stream_reader(
    stdout: ChildStdout,
) -> (
    mpsc::Receiver<Result<DevShellReply, String>>,
    mpsc::Receiver<wavical_netpolicy::diagnostics::DevDiagnosticEvent>,
) {
    let (reply_tx, reply_rx) = mpsc::channel();
    let (diag_tx, diag_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            match line {
                Ok(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(env) = serde_json::from_str::<DevDiagnosticEnvelope>(trimmed)
                        && env.event == "diagnostic"
                    {
                        let _ = diag_tx.send(env.payload);
                        continue;
                    }
                    let parsed = serde_json::from_str::<DevShellReply>(trimmed)
                        .map_err(|e| format!("invalid reply from dev shell: {e}"));
                    if reply_tx.send(parsed).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = reply_tx.send(Err(format!("failed reading dev shell stdout: {e}")));
                    break;
                }
            }
        }
    });
    (reply_rx, diag_rx)
}

/// Timing breakdown (milliseconds) for a `wavical dev` startup sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevStartupTimings {
    pub total_ms: u64,
    pub cli_ms: Option<u64>,
    pub config_ms: u64,
    pub shell_ms: u64,
    pub webview_ms: u64,
}

/// Format the one-line startup summary printed by every dev command.
#[must_use]
pub fn format_dev_startup_line(
    mode: &str,
    csp_summary: &str,
    allowlist_file: Option<&str>,
    dev_url: Option<&str>,
    shell_version: &str,
) -> String {
    let mut parts = vec![format!("mode={mode}"), format!("csp={csp_summary}")];
    if let Some(al) = allowlist_file {
        parts.push(format!("allowlist={al}"));
    }
    if let Some(du) = dev_url {
        parts.push(format!("dev.url={du}"));
    }
    parts.push(format!("shell={shell_version}"));
    format!("dev: {}", parts.join(" | "))
}

/// Format the one-line startup summary printed by every dev command, including timing breakdown.
#[must_use]
pub fn format_dev_startup_line_with_timing(
    mode: &str,
    csp_summary: &str,
    allowlist_file: Option<&str>,
    dev_url: Option<&str>,
    shell_version: &str,
    timings: DevStartupTimings,
) -> String {
    let base = format_dev_startup_line(mode, csp_summary, allowlist_file, dev_url, shell_version);
    let breakdown = if let Some(cli_ms) = timings.cli_ms {
        format!(
            "cli={}ms, config={}ms, shell={}ms, webview={}ms",
            cli_ms, timings.config_ms, timings.shell_ms, timings.webview_ms
        )
    } else {
        format!(
            "config={}ms, shell={}ms, webview={}ms",
            timings.config_ms, timings.shell_ms, timings.webview_ms
        )
    };
    format!("{base} | startup={}ms ({breakdown})", timings.total_ms)
}

/// Send a JSON dev command line to the shell and block until the matching `id` reply
/// arrives or `timeout` expires.
pub fn send_dev_command_and_wait(
    stdin: &mut impl Write,
    reply_rx: &mpsc::Receiver<Result<DevShellReply, String>>,
    expected_id: u64,
    payload: &serde_json::Value,
    timeout: Duration,
) -> Result<DevShellReply, String> {
    let line = serde_json::to_string(payload)
        .map_err(|e| format!("failed to serialize dev command: {e}"))?;
    writeln!(stdin, "{line}").map_err(|e| format!("failed writing dev command to shell: {e}"))?;
    stdin
        .flush()
        .map_err(|e| format!("failed flushing dev command pipe: {e}"))?;

    let deadline = Instant::now() + timeout;
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!(
                "dev shell did not acknowledge command within {}s",
                timeout.as_secs()
            ));
        };
        match reply_rx.recv_timeout(remaining) {
            Ok(Ok(reply)) => {
                if reply.id != expected_id {
                    continue;
                }
                if reply.ok {
                    return Ok(reply);
                }
                return Err(reply
                    .error
                    .unwrap_or_else(|| "dev shell returned failure without message".to_string()));
            }
            Ok(Err(parse_err)) => return Err(parse_err),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!(
                    "dev shell did not acknowledge command within {}s",
                    timeout.as_secs()
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("dev shell command channel closed before acknowledgement".to_string());
            }
        }
    }
}

/// Format a human-readable summary of what changed across a `wavical.config.js` or allowlist reload.
pub fn summarize_config_changes(
    old_cfg: &wavical_config::AppConfig,
    new_cfg: &wavical_config::AppConfig,
    allowlist_changed: bool,
    mode: &str,
) -> String {
    let mut parts = Vec::new();
    let old_caps: std::collections::BTreeSet<String> =
        old_cfg.granted_capabilities().into_iter().collect();
    let new_caps: std::collections::BTreeSet<String> =
        new_cfg.granted_capabilities().into_iter().collect();

    let added: Vec<String> = new_caps.difference(&old_caps).cloned().collect();
    let removed: Vec<String> = old_caps.difference(&new_caps).cloned().collect();
    if !added.is_empty() {
        parts.push(format!("added capabilities: {}", added.join(", ")));
    }
    if !removed.is_empty() {
        parts.push(format!("removed capabilities: {}", removed.join(", ")));
    }
    if old_caps == new_caps && !allowlist_changed {
        parts.push("capabilities unchanged".to_string());
    }

    let old_remote = old_cfg
        .window
        .as_ref()
        .and_then(|w| w.remote_url.as_deref());
    let new_remote = new_cfg
        .window
        .as_ref()
        .and_then(|w| w.remote_url.as_deref());
    if old_remote != new_remote {
        if mode == "ultra-safe" {
            parts.push("remoteUrl changed (ignored in ultra-safe mode)".to_string());
        } else {
            parts.push("remoteUrl updated".to_string());
        }
    }

    if old_cfg.dev_url() != new_cfg.dev_url() {
        parts.push("dev.url updated for next page load".to_string());
    }

    if old_cfg.external_links() != new_cfg.external_links() {
        parts.push(format!(
            "externalLinks updated to '{}'",
            new_cfg.external_links().as_str()
        ));
    }

    if allowlist_changed {
        if mode == "ultra-safe" {
            parts.push("allowlist edited; CSP unchanged (ultra-safe mode)".to_string());
        } else {
            parts.push("allowlist/CSP updated for next page load".to_string());
        }
    } else if mode != "ultra-safe" && old_remote != new_remote {
        parts.push("CSP/policy updated for next page load".to_string());
    }

    parts.join("; ")
}

/// Launch development server with file watching and live shell reload.
pub fn run_dev(dir: &Path) -> Result<(), CliError> {
    run_dev_with_mode(dir, "open", false)
}

/// Build the `Command` used by `wavical dev` / `dev-safe` / `dev-ultra-safe` to spawn
/// `wavical-shell-dev` with the full validated runtime settings.
pub fn build_dev_shell_command(
    shell_bin: &Path,
    session_token: &str,
    config: &wavical_config::AppConfig,
    src_dir: &Path,
    project_root: &Path,
    mode: &str,
    record: bool,
) -> Command {
    let caps_json =
        serde_json::to_string(&config.granted_capabilities()).unwrap_or_else(|_| "[]".to_string());
    let runtime_settings = wavical_config::RuntimeSettings::from_app_config(config);
    let runtime_settings_json =
        serde_json::to_string(&runtime_settings).unwrap_or_else(|_| "{}".to_string());

    let mut cmd = Command::new(shell_bin);
    cmd.env(DEV_SESSION_TOKEN_ENV, session_token)
        .arg("--app-id")
        .arg(&config.app_id)
        .arg("--app-version")
        .arg(config.app_version())
        .arg("--window-title")
        .arg(config.window_title())
        .arg("--window-width")
        .arg(config.window_width().to_string())
        .arg("--window-height")
        .arg(config.window_height().to_string())
        .arg("--capabilities")
        .arg(&caps_json)
        .arg("--runtime-settings")
        .arg(&runtime_settings_json)
        .arg("--asset-root")
        .arg(src_dir)
        .arg("--dev");

    if !config.persist_window_state() {
        cmd.arg("--persist-state").arg("false");
    }
    if !config.single_instance_or_default() {
        cmd.arg("--single-instance").arg("false");
    }
    if let Some(tray_icon) = config.tray_icon() {
        cmd.arg("--tray-icon").arg(tray_icon);
    }
    if let Some(shortcuts_json) = config
        .shortcuts
        .as_ref()
        .and_then(|s| serde_json::to_string(s).ok())
    {
        cmd.arg("--shortcuts").arg(shortcuts_json);
    }
    if let Some(dialog) = &config.dialog
        && let Ok(filters_json) = serde_json::to_string(&dialog.filters)
    {
        cmd.arg("--dialog-filters").arg(filters_json);
    }
    if let Some(backend) = &config.backend
        && let Ok(backend_json) = serde_json::to_string(backend)
    {
        cmd.arg("--backend-config").arg(backend_json);
    }
    if let Some(ai) = &config.ai
        && let Ok(ai_json) = serde_json::to_string(ai)
    {
        cmd.arg("--ai-config").arg(ai_json);
    }
    if let Some(updater) = &config.updater
        && let Ok(updater_json) = serde_json::to_string(updater)
    {
        cmd.arg("--updater-config").arg(updater_json);
    }
    cmd.arg("--app-user-model-id")
        .arg(config.app_user_model_id());
    if let Some(dev_url) = config.dev_url() {
        cmd.arg("--dev-url").arg(dev_url);
    }
    if let Some(ref remote_url) = config.window.as_ref().and_then(|w| w.remote_url.clone()) {
        cmd.arg("--remote-url").arg(remote_url);
    }
    cmd.arg("--project-root")
        .arg(project_root)
        .arg("--network-mode")
        .arg(mode)
        .arg("--external-links")
        .arg(config.external_links().as_str());
    if record {
        cmd.arg("--record");
    }
    cmd
}

/// Launch development server with explicit network mode and optional `--record`.
pub fn run_dev_with_mode(dir: &Path, mode: &str, record: bool) -> Result<(), CliError> {
    let cli_entry = Instant::now();
    if std::env::var_os("WAVICAL_DEV_BANNER_PRINTED").is_none() {
        println!("Starting Wavical dev\u{2026}");
        let _ = std::io::stdout().flush();
    }

    let project_root = if dir == Path::new(".") {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else if dir.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(dir))
            .unwrap_or_else(|_| dir.to_path_buf())
    } else {
        dir.to_path_buf()
    };

    let config_file = project_root.join("wavical.config.js");
    if !config_file.is_file() {
        return Err(CliError::ConfigNotFound(project_root));
    }

    // 1. Parse and validate config at startup
    let config_start = Instant::now();
    let config =
        wavical_config::validate_config(&project_root).map_err(CliError::ConfigValidation)?;
    let config_ms = config_start.elapsed().as_millis() as u64;

    // 2. Ensure asset directory exists (prefer src/ if index.html exists, fallback to project_root if index.html is there)
    let src_dir = if project_root.join("src").join("index.html").is_file() {
        project_root.join("src")
    } else if project_root.join("index.html").is_file() {
        project_root.clone()
    } else {
        let dir = project_root.join("src");
        if !dir.exists() {
            std::fs::create_dir_all(&dir).map_err(|e| CliError::CreateDirFailed {
                path: dir.clone(),
                source: e,
            })?;
        }
        dir
    };

    // 3. In ultra-safe dev mode, extract inline scripts into src/.wavical-extracted/ and report inline handlers
    if mode == "ultra-safe" {
        let extracted_dir = src_dir.join(".wavical-extracted");
        if let Ok(scans) = html_scan::extract_frontend_inline_scripts(
            &src_dir,
            &extracted_dir,
            ".wavical-extracted/",
            true,
        ) {
            for scan in scans {
                for h in scan.inline_handlers {
                    eprintln!(
                        "warning: inline handler '{}=\"...\"' on <{}> at {}:{} — move to an external script with addEventListener",
                        h.attribute, h.tag, h.file, h.line
                    );
                }
            }
        }
    }

    // 4. Locate wavical-shell-dev (never fall back to production wavical-shell)
    let shell_bin = find_wavical_dev_shell()?;
    let session_token = generate_dev_session_token()?;

    if let Some(ref remote_url) = config.window.as_ref().and_then(|w| w.remote_url.clone()) {
        eprintln!(
            "WARNING: window.remoteUrl ('{remote_url}') in open mode grants native app capabilities to that remote site!"
        );
    }

    // 5. Spawn wavical-shell-dev with initial configuration and parent session token
    let mut cmd = build_dev_shell_command(
        &shell_bin,
        &session_token,
        &config,
        &src_dir,
        &project_root,
        mode,
        record,
    );

    let shell_start = Instant::now();
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(CliError::LaunchShellFailed)?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| CliError::ShellError("dev shell stdin pipe unavailable".to_string()))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| CliError::ShellError("dev shell stdout pipe unavailable".to_string()))?;
    let (reply_rx, diag_rx) = spawn_dev_stream_reader(child_stdout);

    // Authenticate command channel before advertising dev server ready
    let auth_payload = serde_json::json!({
        "cmd": "auth",
        "id": 0,
        "token": session_token,
    });
    let auth_reply = match send_dev_command_and_wait(
        &mut child_stdin,
        &reply_rx,
        0,
        &auth_payload,
        DEV_AUTH_TIMEOUT,
    ) {
        Ok(reply) => reply,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CliError::ShellError(format!(
                "dev shell session authentication failed: {err}"
            )));
        }
    };
    let total_shell_ms = shell_start.elapsed().as_millis() as u64;
    let webview_ms = auth_reply.elapsed_ms;
    let shell_ms = total_shell_ms.saturating_sub(webview_ms);

    let parsed_mode = match mode {
        "open" => wavical_netpolicy::NetworkMode::Open,
        "safe" => wavical_netpolicy::NetworkMode::Safe,
        _ => wavical_netpolicy::NetworkMode::UltraSafe,
    };
    let allowlist_path = project_root.join("wavical.allowlist.json");
    let allowlist_opt = if allowlist_path.is_file() {
        std::fs::read(&allowlist_path)
            .ok()
            .and_then(|bytes| wavical_netpolicy::allowlist::Allowlist::parse_bytes(&bytes).ok())
    } else {
        None
    };
    let dev_origin_opt = config
        .dev_url()
        .and_then(|u| wavical_netpolicy::decisions::validate_dev_url(u).ok());
    let fallback_csp = wavical_netpolicy::csp::generate_csp(
        parsed_mode,
        allowlist_opt.as_ref(),
        &[],
        dev_origin_opt.as_ref(),
    )
    .unwrap_or_else(|_| wavical_netpolicy::csp::ULTRA_SAFE_CSP.to_string());
    let csp_summary = auth_reply
        .csp_summary
        .unwrap_or_else(|| wavical_netpolicy::diagnostics::summarize_csp(&fallback_csp));
    let allowlist_display = if mode == "safe" {
        if allowlist_path.is_file() {
            Some("wavical.allowlist.json")
        } else {
            Some("none (wavical.allowlist.json missing)")
        }
    } else if mode == "open" && allowlist_path.is_file() {
        Some("wavical.allowlist.json (localExceptions)")
    } else {
        None
    };
    let shell_version = auth_reply.shell_version.as_deref().unwrap_or("unknown");
    let cli_elapsed_ms = cli_entry.elapsed().as_millis() as u64;
    let wrapper_elapsed_ms = std::env::var("WAVICAL_DEV_WRAPPER_START_MS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u128>().ok())
        .and_then(|start_ms| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_millis().saturating_sub(start_ms) as u64)
        });
    let (total_ms, cli_ms) = match wrapper_elapsed_ms {
        Some(w_ms) if w_ms >= cli_elapsed_ms => (w_ms, Some(w_ms.saturating_sub(cli_elapsed_ms))),
        _ => (cli_elapsed_ms, None),
    };
    let startup_line = format_dev_startup_line_with_timing(
        mode,
        &csp_summary,
        allowlist_display,
        config.dev_url(),
        shell_version,
        DevStartupTimings {
            total_ms,
            cli_ms,
            config_ms,
            shell_ms,
            webview_ms,
        },
    );
    println!("{startup_line}");

    let pid = child.id();
    println!("Dev server running (PID: {pid}). Press Ctrl+C to stop.");
    let _ = std::io::stdout().flush();

    // 6. Ctrl+C handler
    let running = Arc::new(AtomicBool::new(true));
    let r_ctrlc = running.clone();
    let _ = ctrlc::set_handler(move || {
        r_ctrlc.store(false, Ordering::SeqCst);
    });

    // 7. Setup filesystem watching on src/, wavical.config.js, wavical.allowlist.json, and backend/
    let backend_enabled = config.backend.as_ref().is_some_and(|b| b.enabled);
    let backend_dir = project_root.join("backend");
    let (watch_tx, watch_rx) = std::sync::mpsc::channel();
    let watcher_res = notify::recommended_watcher(move |res| {
        let _ = watch_tx.send(res);
    });

    let mut _watcher = match watcher_res {
        Ok(mut w) => {
            use notify::Watcher;
            let _ = w.watch(&src_dir, notify::RecursiveMode::Recursive);
            let _ = w.watch(&project_root, notify::RecursiveMode::NonRecursive);
            if backend_enabled && backend_dir.is_dir() {
                let _ = w.watch(&backend_dir, notify::RecursiveMode::Recursive);
            }
            Some(w)
        }
        Err(err) => {
            eprintln!("warning: failed to start file watcher: {err}");
            None
        }
    };

    let mut current_config = config;
    let mut last_asset_reload = Instant::now();
    let mut last_config_reload = Instant::now();
    let mut last_backend_restart = Instant::now();
    let mut last_diag_flush = Instant::now();
    let mut forwarder = wavical_netpolicy::diagnostics::DevDiagnosticAggregator::new(parsed_mode);
    let mut next_cmd_id: u64 = 1;

    let drain_diagnostics =
        |rx: &mpsc::Receiver<wavical_netpolicy::diagnostics::DevDiagnosticEvent>,
         agg: &mut wavical_netpolicy::diagnostics::DevDiagnosticAggregator,
         force_flush: bool| {
            let now = Instant::now();
            let mut printed = false;
            while let Ok(diag) = rx.try_recv() {
                if let Some(line) = agg.push(diag, now) {
                    eprintln!("{line}");
                    printed = true;
                }
            }
            if force_flush {
                for line in agg.flush(now, true) {
                    eprintln!("{line}");
                    printed = true;
                }
            }
            if printed {
                let _ = std::io::stderr().flush();
            }
        };

    while running.load(Ordering::SeqCst) {
        drain_diagnostics(&diag_rx, &mut forwarder, false);
        if last_diag_flush.elapsed()
            >= Duration::from_millis(wavical_netpolicy::diagnostics::DEDUP_FLUSH_INTERVAL_MS)
        {
            let now = Instant::now();
            let flushed = forwarder.flush(now, false);
            if !flushed.is_empty() {
                for line in flushed {
                    eprintln!("{line}");
                }
                let _ = std::io::stderr().flush();
            }
            last_diag_flush = now;
        }

        // Check if child shell has terminated
        match child.try_wait() {
            Ok(Some(status)) => {
                drain_diagnostics(&diag_rx, &mut forwarder, true);
                tracing::info!("Shell process exited with status: {status}");
                return Ok(());
            }
            Ok(None) => {}
            Err(e) => {
                drain_diagnostics(&diag_rx, &mut forwarder, true);
                return Err(CliError::ShellError(e.to_string()));
            }
        }

        // Wait for file changes with 100ms timeout
        if let Ok(Ok(event)) = watch_rx.recv_timeout(Duration::from_millis(100)) {
            let mut config_changed = false;
            let mut allowlist_changed = false;
            let mut asset_changed = false;
            let mut backend_changed = false;

            for path in &event.paths {
                let fname = path.file_name().and_then(|n| n.to_str());
                if fname == Some("wavical.config.js") {
                    config_changed = true;
                } else if fname == Some("wavical.allowlist.json") {
                    allowlist_changed = true;
                } else if path.starts_with(&src_dir) {
                    asset_changed = true;
                } else if backend_enabled && path.starts_with(&backend_dir) {
                    let is_ignored_subpath = path.components().any(|c| {
                        let s = c.as_os_str().to_string_lossy();
                        s == "node_modules" || s == ".git"
                    });
                    if !is_ignored_subpath {
                        backend_changed = true;
                    }
                }
            }

            // Handle config / allowlist change
            if (config_changed || allowlist_changed)
                && last_config_reload.elapsed() > Duration::from_millis(150)
            {
                last_config_reload = Instant::now();
                println!("warning: config changed, reloading...");
                let _ = std::io::stdout().flush();
                match wavical_config::validate_config(&project_root) {
                    Ok(new_config) => {
                        let caps = new_config.granted_capabilities();
                        let remote_url = new_config
                            .window
                            .as_ref()
                            .and_then(|w| w.remote_url.clone());
                        let dev_url = new_config.dev_url().map(str::to_string);
                        let external_links = new_config.external_links().as_str();
                        let cmd_id = next_cmd_id;
                        next_cmd_id = next_cmd_id.saturating_add(1);
                        let payload = serde_json::json!({
                            "cmd": "reload-config",
                            "id": cmd_id,
                            "token": session_token,
                            "capabilities": caps,
                            "networkMode": mode,
                            "remoteUrl": remote_url,
                            "devUrl": dev_url,
                            "externalLinks": external_links,
                        });
                        match send_dev_command_and_wait(
                            &mut child_stdin,
                            &reply_rx,
                            cmd_id,
                            &payload,
                            DEV_COMMAND_TIMEOUT,
                        ) {
                            Ok(_reply) => {
                                let summary = summarize_config_changes(
                                    &current_config,
                                    &new_config,
                                    allowlist_changed,
                                    mode,
                                );
                                current_config = new_config;
                                if summary.is_empty() {
                                    println!("✓ Config reloaded. Capability set updated.");
                                } else {
                                    println!(
                                        "✓ Config reloaded. Capability set updated. ({summary})"
                                    );
                                }
                                let _ = std::io::stdout().flush();
                            }
                            Err(err) => {
                                eprintln!("error: config reload failed: {err}");
                                let _ = std::io::stderr().flush();
                            }
                        }
                    }
                    Err(err) => {
                        println!("warning: invalid config: {err}\nkeeping current config running.");
                        let _ = std::io::stdout().flush();
                    }
                }
            }

            // Handle asset file change
            if asset_changed && last_asset_reload.elapsed() > Duration::from_millis(150) {
                let start = Instant::now();
                last_asset_reload = Instant::now();
                println!("info: asset changed, reloading...");
                let _ = std::io::stdout().flush();
                let cmd_id = next_cmd_id;
                next_cmd_id = next_cmd_id.saturating_add(1);
                let payload = serde_json::json!({
                    "cmd": "reload",
                    "id": cmd_id,
                    "token": session_token,
                });
                match send_dev_command_and_wait(
                    &mut child_stdin,
                    &reply_rx,
                    cmd_id,
                    &payload,
                    DEV_COMMAND_TIMEOUT,
                ) {
                    Ok(_reply) => {
                        println!("✓ Reloaded in {}ms", start.elapsed().as_millis().max(1));
                        let _ = std::io::stdout().flush();
                    }
                    Err(err) => {
                        eprintln!("error: reload failed: {err}");
                        let _ = std::io::stderr().flush();
                    }
                }
            }

            // Handle backend file change (debounced)
            if backend_changed && last_backend_restart.elapsed() > Duration::from_millis(250) {
                let start = Instant::now();
                last_backend_restart = Instant::now();
                println!("info: backend changed, restarting...");
                let _ = std::io::stdout().flush();
                let cmd_id = next_cmd_id;
                next_cmd_id = next_cmd_id.saturating_add(1);
                let payload = serde_json::json!({
                    "cmd": "restart-backend",
                    "id": cmd_id,
                    "token": session_token,
                });
                match send_dev_command_and_wait(
                    &mut child_stdin,
                    &reply_rx,
                    cmd_id,
                    &payload,
                    DEV_COMMAND_TIMEOUT,
                ) {
                    Ok(_reply) => {
                        println!(
                            "✓ Backend restarted in {}ms",
                            start.elapsed().as_millis().max(1)
                        );
                        let _ = std::io::stdout().flush();
                    }
                    Err(err) => {
                        eprintln!("error: backend restart failed: {err}");
                        let _ = std::io::stderr().flush();
                    }
                }
            }
        }
    }

    // Clean child shutdown
    terminate_child(&mut child, &mut child_stdin, &session_token, next_cmd_id);
    drain_diagnostics(&diag_rx, &mut forwarder, true);
    Ok(())
}

fn terminate_child(
    child: &mut Child,
    child_stdin: &mut std::process::ChildStdin,
    session_token: &str,
    cmd_id: u64,
) {
    let payload = serde_json::json!({
        "cmd": "exit",
        "id": cmd_id,
        "token": session_token,
    });
    let _ = writeln!(child_stdin, "{payload}");
    let _ = child_stdin.flush();
    let _ = child.kill();
    let _ = child.wait();
}

/// Canonical `wavical-manifest.json` type re-exported from `wavical-config`.
pub use wavical_config::{RuntimeSettings, WavicalManifest};

fn has_javascript_files(dir: &Path) -> bool {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if has_javascript_files(&p) {
                    return true;
                }
            } else if p.is_file()
                && let Some(ext) = p.extension().and_then(|s| s.to_str())
            {
                let ext_lower = ext.to_ascii_lowercase();
                if matches!(
                    ext_lower.as_str(),
                    "js" | "mjs" | "cjs" | "ts" | "jsx" | "tsx"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Normalize a path by resolving '.' and '..' components without requiring the path to exist on disk.
pub fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            std::path::Component::RootDir => {
                normalized.push(std::path::Component::RootDir.as_os_str())
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::Normal(c) => normalized.push(c),
        }
    }
    normalized
}

/// Validate that `out_dir` does not collide with dangerous paths (project root, parent of project, or inside source directory).
pub fn validate_out_dir(
    project_root: &Path,
    src_dir: &Path,
    out_dir: &Path,
) -> Result<(), CliError> {
    let norm_proj = normalize_path(project_root);
    let norm_src = normalize_path(src_dir);
    let norm_out = normalize_path(out_dir);

    if norm_out == norm_proj {
        return Err(CliError::DangerousOutDir(out_dir.to_path_buf()));
    }
    if norm_proj.starts_with(&norm_out) {
        return Err(CliError::DangerousOutDir(out_dir.to_path_buf()));
    }
    if norm_out == norm_src || norm_out.starts_with(&norm_src) {
        return Err(CliError::DangerousOutDir(out_dir.to_path_buf()));
    }

    // Also check canonicalized paths if available for symlink / verbatim prefix resolution
    let can_proj = project_root.canonicalize().ok();
    let can_src = src_dir.canonicalize().ok();
    let can_out = out_dir.canonicalize().ok();

    if let (Some(o), Some(p)) = (&can_out, &can_proj)
        && (o == p || p.starts_with(o))
    {
        return Err(CliError::DangerousOutDir(out_dir.to_path_buf()));
    }
    if let (Some(o), Some(s)) = (&can_out, &can_src)
        && (o == s || o.starts_with(s))
    {
        return Err(CliError::DangerousOutDir(out_dir.to_path_buf()));
    }

    Ok(())
}

/// Remove existing files and subdirectories inside `out_dir` to ensure stale assets are not retained.
pub fn clean_out_dir(out_dir: &Path) -> Result<(), CliError> {
    if !out_dir.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(out_dir).map_err(|e| CliError::CreateDirFailed {
        path: out_dir.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| CliError::CreateDirFailed {
            path: out_dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if path.is_dir() {
            std::fs::remove_dir_all(&path).map_err(|e| CliError::WriteFileFailed {
                path: path.clone(),
                source: e,
            })?;
        } else if path.is_file() {
            std::fs::remove_file(&path).map_err(|e| CliError::WriteFileFailed {
                path: path.clone(),
                source: e,
            })?;
        }
    }
    Ok(())
}

/// Check if a file or directory name matches sensitive, VCS, or OS metadata patterns that should be excluded from builds.
pub fn is_excluded_asset(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();

    if lower.starts_with(".env") {
        return true;
    }
    if lower.starts_with(".git") || lower == ".svn" || lower == ".hg" {
        return true;
    }
    if lower == ".ds_store" || lower == "thumbs.db" || lower == "desktop.ini" {
        return true;
    }
    if lower.ends_with(".map") {
        return true;
    }

    false
}

/// Recursively copy assets from `current_src` into `out_root`, computing SHA-256 for each file.
pub fn copy_and_hash_assets(
    src_root: &Path,
    current_src: &Path,
    out_root: &Path,
    assets: &mut BTreeMap<String, String>,
) -> Result<(), CliError> {
    copy_and_hash_assets_filtered(src_root, current_src, out_root, false, &[], assets)
}

/// Recursively copy assets from `current_src` into `out_root` with configurable exclusion rules.
pub fn copy_and_hash_assets_filtered(
    src_root: &Path,
    current_src: &Path,
    out_root: &Path,
    include_source_maps: bool,
    extra_ignore: &[String],
    assets: &mut BTreeMap<String, String>,
) -> Result<(), CliError> {
    for entry in std::fs::read_dir(current_src).map_err(|e| CliError::CreateDirFailed {
        path: current_src.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| CliError::CreateDirFailed {
            path: current_src.to_path_buf(),
            source: e,
        })?;
        let entry_path = entry.path();
        let file_name = entry.file_name();
        let file_name_str = file_name.to_string_lossy();

        let file_type = entry.file_type().map_err(|e| CliError::CreateDirFailed {
            path: entry_path.clone(),
            source: e,
        })?;

        let rel_path = entry_path.strip_prefix(src_root).unwrap_or(&entry_path);
        let rel_key = rel_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");

        if backend_build::is_excluded_build_entry(
            &file_name_str,
            &rel_key,
            file_type.is_dir(),
            include_source_maps,
            extra_ignore,
        ) {
            continue;
        }

        if file_type.is_dir() {
            let dst_sub = out_root.join(rel_path);
            std::fs::create_dir_all(&dst_sub).map_err(|e| CliError::CreateDirFailed {
                path: dst_sub.clone(),
                source: e,
            })?;
            copy_and_hash_assets_filtered(
                src_root,
                &entry_path,
                out_root,
                include_source_maps,
                extra_ignore,
                assets,
            )?;
        } else if file_type.is_file() {
            let dst_file = out_root.join(rel_path);
            if let Some(parent) = dst_file.parent() {
                std::fs::create_dir_all(parent).map_err(|e| CliError::CreateDirFailed {
                    path: parent.to_path_buf(),
                    source: e,
                })?;
            }
            std::fs::copy(&entry_path, &dst_file).map_err(|e| CliError::CopyAssetFailed {
                src: entry_path.clone(),
                dst: dst_file.clone(),
                source: e,
            })?;

            let hash = sha256::sha256_file(&dst_file).map_err(|e| CliError::WriteFileFailed {
                path: dst_file.clone(),
                source: e,
            })?;

            assets.insert(rel_key, hash);
        }
    }
    Ok(())
}

/// Recursively hash all frontend files already present in `out_root` (excluding `wavical-manifest.json`).
fn hash_out_dir_assets(
    out_root: &Path,
    current_dir: &Path,
    assets: &mut BTreeMap<String, String>,
) -> Result<(), CliError> {
    for entry in std::fs::read_dir(current_dir).map_err(|e| CliError::CreateDirFailed {
        path: current_dir.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| CliError::CreateDirFailed {
            path: current_dir.to_path_buf(),
            source: e,
        })?;
        let entry_path = entry.path();
        let file_type = entry.file_type().map_err(|e| CliError::CreateDirFailed {
            path: entry_path.clone(),
            source: e,
        })?;
        if file_type.is_dir() {
            hash_out_dir_assets(out_root, &entry_path, assets)?;
        } else if file_type.is_file() {
            let rel_path = entry_path.strip_prefix(out_root).unwrap_or(&entry_path);
            let rel_key = rel_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if rel_key == "wavical-manifest.json" {
                continue;
            }
            let hash = sha256::sha256_file(&entry_path).map_err(|e| CliError::WriteFileFailed {
                path: entry_path.clone(),
                source: e,
            })?;
            assets.insert(rel_key, hash);
        }
    }
    Ok(())
}

fn collect_html_files_in_dir(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), CliError> {
    for entry in std::fs::read_dir(cur).map_err(|e| CliError::ShellError(e.to_string()))? {
        let entry = entry.map_err(|e| CliError::ShellError(e.to_string()))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name == "vendor" || name == "node_modules" {
            continue;
        }
        if path.is_dir() {
            collect_html_files_in_dir(root, &path, out)?;
        } else if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "html" | "htm"))
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn warn_inline_handlers(handlers: &[wavical_netpolicy::html::InlineHandlerFinding]) {
    for h in handlers {
        eprintln!(
            "warning: inline handler '{}=\"...\"' on <{}> at {}:{} — move to an external script with addEventListener",
            h.attribute, h.tag, h.file, h.line
        );
    }
}

fn collect_safe_inline_script_hashes(
    out_root: &Path,
) -> Result<BTreeMap<String, Vec<String>>, CliError> {
    let mut html_files = Vec::new();
    collect_html_files_in_dir(out_root, out_root, &mut html_files)?;
    html_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut per_page = BTreeMap::new();
    for (rel, full_path) in html_files {
        let raw =
            std::fs::read_to_string(&full_path).map_err(|e| CliError::ShellError(e.to_string()))?;
        let scan = html_scan::scan_html(&rel, &raw);
        warn_inline_handlers(&scan.inline_handlers);
        if scan.inline_scripts.len() > wavical_netpolicy::limits::MAX_INLINE_SCRIPTS_HASHED_PER_PAGE
        {
            return Err(CliError::BuildPolicyError(format!(
                "'{rel}' contains {} inline <script> blocks (max {})",
                scan.inline_scripts.len(),
                wavical_netpolicy::limits::MAX_INLINE_SCRIPTS_HASHED_PER_PAGE
            )));
        }
        if !scan.inline_scripts.is_empty() {
            let hashes: Vec<String> = scan
                .inline_scripts
                .iter()
                .map(|b| b.hash.as_csp_token())
                .collect();
            per_page.insert(rel, hashes);
        }
    }
    Ok(per_page)
}

/// Single shared writer for `wavical-manifest.json` used by all build commands (`--allow-open`, `build-safe`, `build-ultra-safe`).
pub fn write_wavical_manifest(
    out_dir: &Path,
    manifest: &WavicalManifest,
) -> Result<PathBuf, CliError> {
    let manifest_path = out_dir.join("wavical-manifest.json");
    let manifest_json =
        serde_json::to_string_pretty(manifest).map_err(|e| CliError::ShellError(e.to_string()))?;
    std::fs::write(&manifest_path, manifest_json).map_err(|e| CliError::WriteFileFailed {
        path: manifest_path.clone(),
        source: e,
    })?;
    Ok(manifest_path)
}

fn mode_str(mode: wavical_netpolicy::NetworkMode) -> &'static str {
    match mode {
        wavical_netpolicy::NetworkMode::Open => "open",
        wavical_netpolicy::NetworkMode::Safe => "safe",
        wavical_netpolicy::NetworkMode::UltraSafe => "ultra-safe",
    }
}

/// Execute the `wavical build` command (requires `--allow-open`; otherwise refuses and explains the three choices).
pub fn run_build(args: &BuildArgs) -> Result<(), CliError> {
    if !args.allow_open {
        return Err(CliError::BuildModeRequired);
    }
    eprintln!(
        "WARNING: Building in 'open' mode (--allow-open). Any HTTPS external origin and inline scripts are allowed; prefer 'wavical build-safe' or 'wavical build-ultra-safe' where possible."
    );
    run_build_with_mode(args, wavical_netpolicy::NetworkMode::Open)
}

/// Execute a build in the specified [`wavical_netpolicy::NetworkMode`] (`open`, `safe`, or `ultra-safe`).
pub fn run_build_with_mode(
    args: &BuildArgs,
    mode: wavical_netpolicy::NetworkMode,
) -> Result<(), CliError> {
    let project_root = if args.dir == Path::new(".") {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else if args.dir.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(&args.dir))
            .unwrap_or_else(|_| args.dir.to_path_buf())
    } else {
        args.dir.to_path_buf()
    };

    let config_file = project_root.join("wavical.config.js");
    if !config_file.is_file() {
        return Err(CliError::ConfigNotFound(project_root));
    }

    // 1. Parse and validate config
    let config =
        wavical_config::validate_config(&project_root).map_err(CliError::ConfigValidation)?;

    // 2. Validate src/ directory
    let src_dir = project_root.join("src");
    if !src_dir.is_dir() {
        return Err(CliError::SrcNotFound(src_dir));
    }

    // 3. Mode-specific preflight validation (allowlist / remoteUrl)
    let mut allowlist_bytes: Option<Vec<u8>> = None;
    let mut allowlist_sha256: Option<String> = None;
    if mode == wavical_netpolicy::NetworkMode::Safe {
        let allowlist_path = project_root.join("wavical.allowlist.json");
        if !allowlist_path.is_file() {
            return Err(CliError::BuildSafeAllowlistError(format!(
                "wavical.allowlist.json not found in '{}'. Run 'wavical dev-safe --record' + 'wavical allowlist suggest' or create wavical.allowlist.json.",
                project_root.display()
            )));
        }
        let al_bytes = std::fs::read(&allowlist_path).map_err(|e| {
            CliError::BuildSafeAllowlistError(format!(
                "failed to read '{}': {e}",
                allowlist_path.display()
            ))
        })?;
        let parsed_al =
            wavical_netpolicy::allowlist::Allowlist::parse_bytes(&al_bytes).map_err(|e| {
                CliError::BuildSafeAllowlistError(format!("invalid wavical.allowlist.json: {e}"))
            })?;
        if !parsed_al.local_exceptions.is_empty() {
            eprintln!(
                "warning: wavical.allowlist.json defines {} localExceptions entry(s) permitting plain http/ws or loopback",
                parsed_al.local_exceptions.len()
            );
        }
        allowlist_sha256 = Some(sha256::sha256_digest(&al_bytes));
        allowlist_bytes = Some(al_bytes);
    }

    let remote_url = config.window.as_ref().and_then(|w| w.remote_url.clone());
    if let Some(ref ru) = remote_url {
        match mode {
            wavical_netpolicy::NetworkMode::UltraSafe => {
                return Err(CliError::BuildPolicyError(
                    "window.remoteUrl is not allowed in ultra-safe mode".to_string(),
                ));
            }
            wavical_netpolicy::NetworkMode::Open => {
                eprintln!(
                    "WARNING: window.remoteUrl ('{ru}') in open mode grants native app capabilities to that remote site!"
                );
            }
            wavical_netpolicy::NetworkMode::Safe => {}
        }
    }

    // 4. Warnings
    let index_html = src_dir.join("index.html");
    if !index_html.is_file() {
        eprintln!("warning: 'src/index.html' not found; application may fail to load default page");
    }

    let has_js = has_javascript_files(&src_dir);
    if !has_js {
        eprintln!(
            "warning: no JavaScript files found in src/; application contains only static markup/styles"
        );
    }

    // 5. Resolve outdir and validate it is not dangerous
    let out_dir = if args.outdir.is_absolute() {
        args.outdir.clone()
    } else {
        project_root.join(&args.outdir)
    };

    validate_out_dir(&project_root, &src_dir, &out_dir)?;

    // Clean existing outdir contents before copying to prevent stale file retention (FINDING-C2)
    if out_dir.exists() {
        clean_out_dir(&out_dir)?;
    }

    std::fs::create_dir_all(&out_dir).map_err(|e| CliError::CreateDirFailed {
        path: out_dir.clone(),
        source: e,
    })?;

    // 6. Load ignore patterns and display documented exclusion list
    let extra_ignore = backend_build::load_wavicalignore(&project_root)?;
    println!(
        "Build exclusions: {}",
        backend_build::format_documented_ignore_list(args.include_source_maps, &extra_ignore)
    );

    // 7. Copy all files from src/ to out_dir and compute hashes
    let mut assets = BTreeMap::new();
    copy_and_hash_assets_filtered(
        &src_dir,
        &src_dir,
        &out_dir,
        args.include_source_maps,
        &extra_ignore,
        &mut assets,
    )?;

    // 8. Mode-specific frontend processing inside out_dir (never mutates src/)
    let mut inline_script_hashes = BTreeMap::new();
    match mode {
        wavical_netpolicy::NetworkMode::UltraSafe => {
            let extracted_dir = out_dir.join(".wavical-extracted");
            let scans = html_scan::extract_frontend_inline_scripts(
                &out_dir,
                &extracted_dir,
                ".wavical-extracted/",
                true,
            )?;
            for scan in scans {
                warn_inline_handlers(&scan.inline_handlers);
            }
            assets.clear();
            hash_out_dir_assets(&out_dir, &out_dir, &mut assets)?;
        }
        wavical_netpolicy::NetworkMode::Safe => {
            inline_script_hashes = collect_safe_inline_script_hashes(&out_dir)?;
            if let Some(ref al_bytes) = allowlist_bytes {
                let dst_allowlist = out_dir.join("wavical.allowlist.json");
                std::fs::write(&dst_allowlist, al_bytes).map_err(|e| {
                    CliError::WriteFileFailed {
                        path: dst_allowlist,
                        source: e,
                    }
                })?;
            }
        }
        wavical_netpolicy::NetworkMode::Open => {}
    }

    // 9. Build backend and optionally bundle runtime when backend is enabled
    let (backend_manifest, runtime_manifest) = match config.backend {
        Some(ref backend_cfg) if backend_cfg.enabled => {
            let output = backend_build::build_backend_and_runtime(
                &project_root,
                &out_dir,
                backend_cfg,
                args.allow_install_scripts,
                args.bundle_runtime,
                args.include_source_maps,
                &extra_ignore,
            )?;
            (Some(output.backend), Some(output.runtime))
        }
        _ => {
            if args.bundle_runtime {
                eprintln!("warning: --bundle-runtime ignored because backend.enabled is not true");
            }
            (None, None)
        }
    };

    // 10. Generate and write manifest through the single shared writer
    let mut capabilities = BTreeMap::new();
    if let Some(ref caps) = config.capabilities {
        for (k, v) in caps {
            capabilities.insert(k.clone(), *v);
        }
    }

    let runtime_settings = RuntimeSettings::from_app_config(&config);
    let manifest = WavicalManifest {
        app_id: config.app_id.clone(),
        version: config.app_version().to_string(),
        mode: Some(mode_str(mode).to_string()),
        allowlist_sha256,
        inline_script_hashes,
        capabilities,
        assets,
        backend: backend_manifest,
        runtime: runtime_manifest,
        remote_url,
        external_links: Some(config.external_links().as_str().to_string()),
        runtime_settings: Some(runtime_settings),
    };

    write_wavical_manifest(&out_dir, &manifest)?;

    if args.release {
        tracing::info!("Build mode: release");
    }

    let out_display = if args.outdir.is_relative() {
        let s = args.outdir.display().to_string();
        if !s.ends_with('/') && !s.ends_with('\\') {
            format!("{s}/")
        } else {
            s
        }
    } else {
        format!("{}/", out_dir.display())
    };

    println!("✓ Build complete. App is in {out_display}. To distribute, zip and ship.");
    Ok(())
}

/// Main entrypoint used by both `wavical` and `wca` binaries.
pub fn main_entry() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init(args) => {
            let res = if let Some(ref desc) = args.ai {
                run_init_ai(
                    &args.dir,
                    args.force,
                    desc,
                    args.ai_mode.as_deref(),
                    args.accept_capabilities.as_deref(),
                )
            } else {
                run_init_with_options(&args.dir, args.force, args.backend)
            };

            match res {
                Ok(summary) => {
                    println!("{}", format_init_success(&summary));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Dev(args) => match run_dev(&args.dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::DevSafe(args) => match run_dev_with_mode(&args.dir, "safe", args.record) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::DevUltraSafe(args) => {
            match run_dev_with_mode(&args.dir, "ultra-safe", args.record) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Allowlist(args) => match args.command {
            AllowlistCommands::Suggest(s_args) => {
                match allowlist_suggest::run_allowlist_suggest(&s_args.dir) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("error: {err}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        Commands::Vendor(args) => {
            let opts = vendor::VendorRunOptions {
                allow_unpinned: args.allow_unpinned,
                check: args.check,
                update: args.update,
                download_options: Default::default(),
            };
            match vendor::run_vendor(&args.dir, &opts) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Build(args) => match run_build(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::BuildSafe(args) => {
            match run_build_with_mode(&args, wavical_netpolicy::NetworkMode::Safe) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::BuildUltraSafe(args) => {
            match run_build_with_mode(&args, wavical_netpolicy::NetworkMode::UltraSafe) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::RegisterFiletypes(args) => match run_register_filetypes(&args.dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::UnregisterFiletypes(args) => match run_unregister_filetypes(&args.dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Model(args) => match run_model(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Ai(args) => match run_ai(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Secret(args) => match run_secret(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Runtime(args) => match run_runtime(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Signer(args) => match run_signer(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Release(args) => match run_release(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Doctor(args) => match run_doctor(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Package(args) => match package::run_package(&args) {
            Ok(outputs) => {
                println!(
                    "✓ Packaged {} ({} bytes staged)",
                    outputs.portable_zip.display(),
                    outputs.total_staged_bytes
                );
                println!("  Update payload:  {}", outputs.update_zip.display());
                println!("  Update manifest: {}", outputs.update_manifest.display());
                if let Some(ref setup) = outputs.setup_exe {
                    println!("  Installer:       {}", setup.display());
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Sign(args) => {
            let project_root = args
                .project_dir
                .clone()
                .or_else(|| std::env::current_dir().ok());
            let mut opts = codesign::SignOptions::default();
            if args.thumbprint.is_some() {
                opts.thumbprint = args.thumbprint.clone();
            }
            if args.timestamp_url.is_some() {
                opts.timestamp_url = args.timestamp_url.clone();
            }
            opts.project_root = project_root;
            match codesign::sign_file(&args.file, &opts) {
                Ok(()) => {
                    println!("✓ Signed {}", args.file.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::VerifySignature(args) => {
            match codesign::verify_signature(&args.file, !args.allow_no_timestamp) {
                Ok(info) => {
                    println!("✓ Valid signature on {}", args.file.display());
                    println!("  Signer:     {}", info.signer);
                    println!("  Thumbprint: {}", info.thumbprint);
                    println!(
                        "  Timestamp:  {}",
                        info.timestamp.as_deref().unwrap_or("none")
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// Execute `wavical signer` subcommands (Phase 4 WP7).
pub fn run_signer(args: &SignerArgs) -> Result<(), CliError> {
    match &args.command {
        SignerCommands::Keygen(keygen_args) => {
            let pubkey = signer::generate_signing_key(&keygen_args.out)?;
            // Print ONLY the public key to stdout per WP7 specification.
            println!("{pubkey}");
            Ok(())
        }
    }
}

/// Execute `wavical release` subcommands (Phase 4 WP7).
pub fn run_release(args: &ReleaseArgs) -> Result<(), CliError> {
    match &args.command {
        ReleaseCommands::Manifest(m) => {
            let cwd_cfg = std::env::current_dir()
                .ok()
                .and_then(|cwd| wavical_config::validate_config(&cwd).ok());

            let app_id = m
                .app_id
                .clone()
                .or_else(|| cwd_cfg.as_ref().map(|c| c.app_id.clone()))
                .unwrap_or_else(|| "com.wavical.app".to_string());

            let payload_url = m.url.clone().unwrap_or_else(|| {
                let fname = m
                    .payload
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("update.zip");
                if let Some(ref cfg) = cwd_cfg
                    && let Some(ref upd) = cfg.updater
                    && let Some((base, _)) =
                        upd.manifest_url.as_deref().and_then(|u| u.rsplit_once('/'))
                {
                    return format!("{base}/{fname}");
                }
                format!("https://updates.wavical.invalid/{fname}")
            });

            signer::build_release_manifest(
                &m.payload,
                &m.version,
                &m.channel,
                m.expires,
                m.rollout,
                &m.notes,
                &app_id,
                &payload_url,
                m.min_version.as_deref(),
                &m.out,
            )?;
            println!("Wrote manifest: {}", m.out.display());
            Ok(())
        }
        ReleaseCommands::Sign(s) => {
            let sig_path = signer::sign_manifest(&s.key, &s.manifest)?;
            println!("Wrote signature: {}", sig_path.display());
            Ok(())
        }
        ReleaseCommands::Verify(v) => {
            let manifest =
                signer::verify_manifest_signature(&v.pubkey, &v.manifest, v.sig.as_deref())?;
            println!(
                "Verified {} v{} ({}, {} bytes)",
                manifest.app_id, manifest.version, manifest.channel, manifest.payload_size
            );
            Ok(())
        }
    }
}

/// Execute the `wavical runtime` CLI subcommands (Phase 4 WP2).
pub fn run_runtime(args: &RuntimeArgs) -> Result<(), CliError> {
    let arch = wavical_protocol::RuntimeArch::current();
    match &args.command {
        RuntimeCommands::List => {
            runtime::list_runtimes(arch);
            Ok(())
        }
        RuntimeCommands::Install(install_args) => {
            let options = wavical_ai::downloader::DownloadOptions::default();
            runtime::install_runtime(&install_args.runtime, &install_args.version, arch, &options)
                .map_err(|e| CliError::RuntimeError(e.to_string()))?;
            Ok(())
        }
        RuntimeCommands::Remove(remove_args) => {
            runtime::remove_runtime(&remove_args.runtime, &remove_args.version, arch)
                .map_err(|e| CliError::RuntimeError(e.to_string()))?;
            Ok(())
        }
        RuntimeCommands::Verify(verify_args) => {
            runtime::verify_runtime(&verify_args.runtime, &verify_args.version, arch)
                .map_err(|e| CliError::RuntimeError(e.to_string()))?;
            Ok(())
        }
        RuntimeCommands::Status(status_args) => {
            runtime::runtime_status(Some(&status_args.dir), arch);
            Ok(())
        }
    }
}

/// Register file associations declared in `wavical.config.js` under HKCU\Software\Classes (WP8).
pub fn run_register_filetypes(dir: &Path) -> Result<(), CliError> {
    let project_root = if dir == Path::new(".") {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else if dir.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(dir))
            .unwrap_or_else(|_| dir.to_path_buf())
    } else {
        dir.to_path_buf()
    };

    let config =
        wavical_config::validate_config(&project_root).map_err(CliError::ConfigValidation)?;

    let exts = match config.file_associations {
        Some(ref list) if !list.is_empty() => list,
        _ => {
            println!("No file associations declared in config.");
            return Ok(());
        }
    };

    let shell_path = find_wavical_shell().unwrap_or_else(|_| {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("wavical-shell.exe"))
    });
    let exe_str = shell_path.display().to_string();

    #[cfg(windows)]
    {
        use windows_registry::CURRENT_USER;
        for ext in exts {
            let keys = wavical_ipc::build_association_keys(&config.app_id, ext)?;

            let open_with_key = CURRENT_USER
                .create(&keys.open_with_progids_key)
                .map_err(|e| {
                    CliError::RegistryError(format!(
                        "Failed to create {}: {e}",
                        keys.open_with_progids_key
                    ))
                })?;
            open_with_key.set_string(&keys.prog_id, "").map_err(|e| {
                CliError::RegistryError(format!(
                    "Failed to register ProgID in {}: {e}",
                    keys.open_with_progids_key
                ))
            })?;

            let cmd_key = CURRENT_USER.create(&keys.open_command_key).map_err(|e| {
                CliError::RegistryError(format!("Failed to create {}: {e}", keys.open_command_key))
            })?;
            let command_val = format!(r#""{exe_str}" "%1""#);
            cmd_key.set_string("", &command_val).map_err(|e| {
                CliError::RegistryError(format!("Failed to set command for {}: {e}", keys.prog_id))
            })?;

            println!(
                "✓ Registered file association: .{} -> {}",
                keys.extension, keys.prog_id
            );
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (exts, exe_str);
        println!(
            "File type registration under HKCU\\Software\\Classes is only applicable on Windows."
        );
    }

    Ok(())
}

/// Unregister file associations declared in `wavical.config.js` under HKCU\Software\Classes (WP8).
pub fn run_unregister_filetypes(dir: &Path) -> Result<(), CliError> {
    let project_root = if dir == Path::new(".") {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else if dir.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(dir))
            .unwrap_or_else(|_| dir.to_path_buf())
    } else {
        dir.to_path_buf()
    };

    let config =
        wavical_config::validate_config(&project_root).map_err(CliError::ConfigValidation)?;

    let exts = match config.file_associations {
        Some(ref list) if !list.is_empty() => list,
        _ => {
            println!("No file associations declared in config.");
            return Ok(());
        }
    };

    #[cfg(windows)]
    {
        use windows_registry::CURRENT_USER;
        for ext in exts {
            let keys = wavical_ipc::build_association_keys(&config.app_id, ext)?;
            if let Ok(open_with_key) = CURRENT_USER.create(&keys.open_with_progids_key) {
                let _ = open_with_key.remove_value(&keys.prog_id);
            }
            let _ = CURRENT_USER.remove_tree(&keys.prog_id_key);
            println!("✓ Unregistered file association: .{}", keys.extension);
        }
    }

    #[cfg(not(windows))]
    {
        let _ = exts;
        println!(
            "File type unregistration under HKCU\\Software\\Classes is only applicable on Windows."
        );
    }

    Ok(())
}

/// Execute `wavical model <COMMAND>` subcommands.
pub fn run_model(args: &ModelArgs) -> Result<(), CliError> {
    let models_dir = wavical_ai::wavical_models_dir();
    let data_dir = wavical_ai::wavical_data_dir();

    match args.command {
        ModelCommands::List => {
            let list = wavical_ai::list_models(&models_dir, None);
            println!(
                "{:<24} {:<12} {:<12} {:<12} {:<12}",
                "ID", "KIND", "INSTALLED", "SIZE", "LICENSE"
            );
            println!("{}", "-".repeat(72));
            for info in list {
                let installed_str = if info.installed { "yes" } else { "no" };
                let size_str = wavical_ai::format_size_human(info.size_bytes);
                println!(
                    "{:<24} {:<12} {:<12} {:<12} {:<12}",
                    info.id,
                    info.kind.to_string(),
                    installed_str,
                    size_str,
                    info.license_name
                );
            }
        }
        ModelCommands::Pull(ref pull_args) => {
            let mut stdin = std::io::stdin().lock();
            let mut stdout = std::io::stdout();
            wavical_ai::pull_model(
                &pull_args.id,
                &models_dir,
                &data_dir,
                pull_args.accept_license.as_deref(),
                &wavical_ai::DownloadOptions::default(),
                Some(&mut |current, total| {
                    let percent = if total > 0 {
                        (current as f64 / total as f64) * 100.0
                    } else {
                        0.0
                    };
                    print!(
                        "\rDownloading {}: {:.2} MB / {:.2} MB ({:.1}%)",
                        pull_args.id,
                        current as f64 / (1024.0 * 1024.0),
                        total as f64 / (1024.0 * 1024.0),
                        percent
                    );
                    let _ = std::io::stdout().flush();
                }),
                &mut stdin,
                &mut stdout,
                None,
            )?;
            println!();
        }
        ModelCommands::Remove(ref id_args) => {
            let target = wavical_ai::remove_model(&id_args.id, &models_dir, None)?;
            println!(
                "✓ Successfully removed model '{}' ({})",
                id_args.id,
                target.display()
            );
        }
        ModelCommands::Verify(ref id_args) => {
            println!(
                "Verifying SHA-256 digest and GGUF header for '{}' ...",
                id_args.id
            );
            let target = wavical_ai::verify_model(&id_args.id, &models_dir, None)?;
            println!(
                "✓ Model '{}' is verified and intact ({})",
                id_args.id,
                target.display()
            );
        }
    }

    Ok(())
}

/// Execute AI subsystem commands (`wavical ai <COMMAND>`).
pub fn run_ai(args: &AiArgs) -> Result<(), CliError> {
    match args.command {
        AiCommands::Doctor(ref _doc_args) => {
            let report = wavical_ai::run_ai_doctor(None);
            let output = wavical_ai::format_doctor_report(&report);
            println!("{output}");
            Ok(())
        }
        AiCommands::Bench(ref bench_args) => {
            run_ai_bench(bench_args)?;
            Ok(())
        }
    }
}

/// Execute low-end hardware performance benchmarks (`wavical ai bench`).
pub fn run_ai_bench(args: &AiBenchArgs) -> Result<(), CliError> {
    let cloud_base_url = std::env::var("WAVICAL_CLOUD_BASE_URL")
        .unwrap_or_else(|_| "https://api.openai.com/v1".to_string());
    let cloud_model =
        std::env::var("WAVICAL_CLOUD_MODEL").unwrap_or_else(|_| "gpt-4o-mini".to_string());
    let cloud_api_key_env =
        std::env::var("WAVICAL_CLOUD_API_KEY_ENV").unwrap_or_else(|_| "OPENAI_API_KEY".to_string());

    let cloud_config = wavical_ai::CloudChatConfig {
        base_url: cloud_base_url,
        model: cloud_model,
        api_key_env: cloud_api_key_env,
        require_consent: false,
    };

    let config = wavical_ai::BenchmarkConfig {
        runs: args.runs,
        warmup_runs: args.warmup,
        prompt: args
            .prompt
            .clone()
            .unwrap_or_else(|| wavical_ai::DEFAULT_BENCHMARK_PROMPT.to_string()),
        seed: args.seed,
    };

    println!(
        "Starting Wavical AI Benchmark (runs: {}, warmup: {}, seed: {})...",
        config.runs, config.warmup_runs, config.seed
    );
    let results =
        wavical_ai::run_ai_benchmarks(&config, args.rag_only, args.cloud, Some(&cloud_config))
            .map_err(CliError::BenchmarkError)?;

    let summary = wavical_ai::format_benchmark_summary(&results);
    println!("{summary}");

    let json_bytes =
        serde_json::to_string_pretty(&results).map_err(|e| CliError::WriteFileFailed {
            path: PathBuf::from("results.json"),
            source: std::io::Error::other(e),
        })?;

    if let Some(ref out_path) = args.output {
        std::fs::write(out_path, &json_bytes).map_err(|e| CliError::WriteFileFailed {
            path: out_path.clone(),
            source: e,
        })?;
        println!(
            "✓ Machine-readable benchmark results saved to {}",
            out_path.display()
        );
    }

    Ok(())
}

/// Execute credential storage commands (`wavical secret <COMMAND>`).
pub fn run_secret(args: &SecretArgs) -> Result<(), CliError> {
    match &args.command {
        SecretCommands::Set(host_args) => {
            let host = wavical_ai::credentials::validate_provider_host(&host_args.host)
                .map_err(|e| CliError::SecretError(e.to_string()))?;

            let secret = rpassword::prompt_password(format!("Enter API key for '{host}': "))
                .map_err(|e| {
                    CliError::SecretError(format!("failed to read hidden password prompt: {e}"))
                })?;

            wavical_ai::credentials::store_secret_in_keyring(host, &secret)
                .map_err(|e| CliError::SecretError(e.to_string()))?;

            println!("✓ Successfully stored API key for '{host}' in Windows Credential Store.");
            Ok(())
        }
        SecretCommands::Clear(host_args) => {
            let host = wavical_ai::credentials::validate_provider_host(&host_args.host)
                .map_err(|e| CliError::SecretError(e.to_string()))?;

            wavical_ai::credentials::clear_secret_from_keyring(host)
                .map_err(|e| CliError::SecretError(e.to_string()))?;

            println!("✓ Cleared API key for '{host}' from Windows Credential Store.");
            Ok(())
        }
    }
}

/// Parsed binary version and git provenance string (e.g., `wavical 1.2.0 (a1b2c3d)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryVersionInfo {
    pub version: String,
    pub commit: String,
    pub dirty: bool,
}

/// Combined CLI and shell provenance summary for `wavical doctor --version-info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorVersionReport {
    pub cli: BinaryVersionInfo,
    pub shell_path: PathBuf,
    pub shell: BinaryVersionInfo,
    pub matches: bool,
}

/// Parse `<name> <version> (<commit>[-dirty])` or `<name> <version>` output from `--version`.
pub fn parse_binary_version_output(output: &str) -> BinaryVersionInfo {
    let trimmed = output.trim();
    let rest = trimmed
        .split_once(' ')
        .map(|(_, r)| r.trim())
        .unwrap_or(trimmed);

    if let Some((ver, meta_with_paren)) = rest.split_once(" (")
        && let Some(meta) = meta_with_paren.strip_suffix(')')
    {
        if let Some(commit) = meta.strip_suffix("-dirty") {
            return BinaryVersionInfo {
                version: ver.trim().to_string(),
                commit: commit.trim().to_string(),
                dirty: true,
            };
        }
        return BinaryVersionInfo {
            version: ver.trim().to_string(),
            commit: meta.trim().to_string(),
            dirty: false,
        };
    }

    BinaryVersionInfo {
        version: rest.to_string(),
        commit: "unknown".to_string(),
        dirty: false,
    }
}

/// Collect CLI and shell version provenance and check whether they match.
pub fn collect_doctor_version_info() -> Result<DoctorVersionReport, CliError> {
    let cli = BinaryVersionInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        commit: env!("WAVICAL_GIT_COMMIT").to_string(),
        dirty: env!("WAVICAL_GIT_DIRTY") == "true",
    };

    let shell_path = find_wavical_shell()?;
    let output = Command::new(&shell_path)
        .arg("--version")
        .output()
        .map_err(|e| {
            CliError::ShellNotFound(format!(
                "failed to execute '{}' --version: {e}",
                shell_path.display()
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CliError::ShellError(format!(
            "'{} --version' exited with {}: {}",
            shell_path.display(),
            output.status,
            stderr.trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let shell = parse_binary_version_output(&stdout);
    let matches = cli == shell && cli.commit != "unknown";

    Ok(DoctorVersionReport {
        cli,
        shell_path,
        shell,
        matches,
    })
}

/// Format the version provenance report for human inspection.
pub fn format_doctor_version_report(report: &DoctorVersionReport) -> String {
    let cli_dirty = if report.cli.dirty { " (dirty)" } else { "" };
    let shell_dirty = if report.shell.dirty { " (dirty)" } else { "" };
    let match_line = if report.matches {
        "yes".to_string()
    } else if report.cli == report.shell && report.cli.commit == "unknown" {
        "no (git commit unknown)".to_string()
    } else {
        "no (CLI and shell version/commit differ)".to_string()
    };

    format!(
        "CLI version:   {}\nCLI commit:    {}{}\nShell binary:  {}\nShell version: {}\nShell commit:  {}{}\nMatch:         {}",
        report.cli.version,
        report.cli.commit,
        cli_dirty,
        report.shell_path.display(),
        report.shell.version,
        report.shell.commit,
        shell_dirty,
        match_line,
    )
}

/// Inspection report produced by `wavical doctor --app <path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorAppReport {
    pub manifest_path: PathBuf,
    pub app_id: String,
    pub app_version: String,
    pub declared_mode: Option<String>,
    pub effective_mode: String,
    pub fallback_reason: Option<String>,
    pub csp: String,
    pub shell_path: Option<PathBuf>,
    pub shell_version: Option<String>,
    pub log_path: Option<PathBuf>,
}

fn resolve_manifest_path(app_path: &Path) -> Result<PathBuf, CliError> {
    if app_path.is_file() {
        return Ok(app_path.to_path_buf());
    }
    let direct = app_path.join("wavical-manifest.json");
    if direct.is_file() {
        return Ok(direct);
    }
    let dist = app_path.join("dist").join("wavical-manifest.json");
    if dist.is_file() {
        return Ok(dist);
    }
    Err(CliError::ShellError(format!(
        "wavical-manifest.json not found in '{}'",
        app_path.display()
    )))
}

fn query_shell_version_string(shell_path: &Path) -> Option<String> {
    let out = Command::new(shell_path).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let parsed = parse_binary_version_output(&String::from_utf8_lossy(&out.stdout));
    let dirty = if parsed.dirty { "-dirty" } else { "" };
    if parsed.version.is_empty() {
        None
    } else {
        Some(format!("{} ({}{})", parsed.version, parsed.commit, dirty))
    }
}

/// Inspect a built app directory (or `wavical-manifest.json`) for `wavical doctor --app <path>`.
pub fn inspect_built_app(app_path: &Path) -> Result<DoctorAppReport, CliError> {
    let manifest_path = resolve_manifest_path(app_path)?;
    let raw = std::fs::read(&manifest_path).map_err(|e| CliError::ShellError(e.to_string()))?;
    let manifest = wavical_config::parse_wavical_manifest(&raw).map_err(|e| {
        CliError::ShellError(format!(
            "invalid wavical-manifest.json at '{}': {e}",
            manifest_path.display()
        ))
    })?;

    let app_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let declared_mode = manifest.mode.clone();
    let mut fallback_reason: Option<String> = None;
    let mut effective_mode = match manifest.mode.as_deref().map(str::trim) {
        Some("open") => wavical_netpolicy::NetworkMode::Open,
        Some("safe") => wavical_netpolicy::NetworkMode::Safe,
        Some("ultra-safe") => wavical_netpolicy::NetworkMode::UltraSafe,
        Some(other) => {
            fallback_reason = Some(format!(
                "invalid mode '{other}' in manifest; shell falls back to ultra-safe"
            ));
            wavical_netpolicy::NetworkMode::UltraSafe
        }
        None => {
            fallback_reason = Some("manifest has no mode: app runs in ultra-safe".to_string());
            wavical_netpolicy::NetworkMode::UltraSafe
        }
    };

    let mut allowlist_opt = None;
    if matches!(
        effective_mode,
        wavical_netpolicy::NetworkMode::Open | wavical_netpolicy::NetworkMode::Safe
    ) {
        let candidate_al = [
            app_dir.join("wavical.allowlist.json"),
            app_dir
                .parent()
                .map(|p| p.join("wavical.allowlist.json"))
                .unwrap_or_else(|| app_dir.join("wavical.allowlist.json")),
        ]
        .into_iter()
        .find(|p| p.is_file());

        if let Some(al_path) = candidate_al {
            let bytes = std::fs::read(&al_path).map_err(|e| CliError::ShellError(e.to_string()))?;
            if effective_mode == wavical_netpolicy::NetworkMode::Safe {
                let actual_hash = sha256::sha256_digest(&bytes);
                if manifest.allowlist_sha256.as_deref() != Some(actual_hash.as_str()) {
                    effective_mode = wavical_netpolicy::NetworkMode::UltraSafe;
                    fallback_reason = Some(
                        "wavical.allowlist.json allowlistSha256 mismatch; shell falls back to ultra-safe"
                            .to_string(),
                    );
                } else {
                    match wavical_netpolicy::allowlist::Allowlist::parse_bytes(&bytes) {
                        Ok(al) => allowlist_opt = Some(al),
                        Err(_) => {
                            effective_mode = wavical_netpolicy::NetworkMode::UltraSafe;
                            fallback_reason = Some(
                                "invalid wavical.allowlist.json; shell falls back to ultra-safe"
                                    .to_string(),
                            );
                        }
                    }
                }
            } else if let Ok(al) = wavical_netpolicy::allowlist::Allowlist::parse_bytes(&bytes) {
                allowlist_opt = Some(al);
            }
        } else if effective_mode == wavical_netpolicy::NetworkMode::Safe {
            effective_mode = wavical_netpolicy::NetworkMode::UltraSafe;
            fallback_reason = Some(
                "wavical.allowlist.json missing in safe build; shell falls back to ultra-safe"
                    .to_string(),
            );
        }
    }

    let index_hashes: Vec<wavical_netpolicy::html::CspHash> = manifest
        .inline_script_hashes
        .get("index.html")
        .map(|tokens| {
            tokens
                .iter()
                .filter_map(|t| {
                    t.strip_prefix("'sha256-")
                        .and_then(|rest| rest.strip_suffix('\''))
                        .map(|b64| wavical_netpolicy::html::CspHash {
                            base64_digest: b64.to_string(),
                        })
                })
                .collect()
        })
        .unwrap_or_default();

    let csp = if effective_mode == wavical_netpolicy::NetworkMode::UltraSafe {
        wavical_netpolicy::csp::ULTRA_SAFE_CSP.to_string()
    } else {
        wavical_netpolicy::csp::generate_csp(
            effective_mode,
            allowlist_opt.as_ref(),
            &index_hashes,
            None,
        )
        .unwrap_or_else(|_| wavical_netpolicy::csp::ULTRA_SAFE_CSP.to_string())
    };

    let shell_exe_name = if cfg!(windows) {
        "wavical-shell.exe"
    } else {
        "wavical-shell"
    };
    let local_shell = [
        app_dir.join(shell_exe_name),
        app_dir
            .parent()
            .map(|p| p.join(shell_exe_name))
            .unwrap_or_else(|| app_dir.join(shell_exe_name)),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let shell_path = local_shell.or_else(|| find_wavical_shell().ok());
    let shell_version = shell_path.as_deref().and_then(query_shell_version_string);

    let effective_mode_str = match effective_mode {
        wavical_netpolicy::NetworkMode::Open => "open",
        wavical_netpolicy::NetworkMode::Safe => "safe",
        wavical_netpolicy::NetworkMode::UltraSafe => "ultra-safe",
    }
    .to_string();

    let log_path = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .and_then(|la| wavical_config::app_log_file_path(Path::new(&la), &manifest.app_id));

    Ok(DoctorAppReport {
        manifest_path,
        app_id: manifest.app_id,
        app_version: manifest.version,
        declared_mode,
        effective_mode: effective_mode_str,
        fallback_reason,
        csp,
        shell_path,
        shell_version,
        log_path,
    })
}

/// Format the built-app inspection report for `wavical doctor --app <path>`.
#[must_use]
pub fn format_doctor_app_report(report: &DoctorAppReport) -> String {
    let declared = report.declared_mode.as_deref().unwrap_or("(missing)");
    let mode_line = match &report.fallback_reason {
        Some(reason) => format!("{} ({reason})", report.effective_mode),
        None => report.effective_mode.clone(),
    };
    let shell_bin = report
        .shell_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "not found".to_string());
    let shell_ver = report.shell_version.as_deref().unwrap_or("unavailable");
    let log_file = report
        .log_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "unavailable".to_string());

    format!(
        "App ID:         {}\nApp version:    {}\nManifest:       {}\nDeclared mode:  {}\nEffective mode: {}\nCSP:            {}\nShell binary:   {}\nShell version:  {}\nLog file:       {}",
        report.app_id,
        report.app_version,
        report.manifest_path.display(),
        declared,
        mode_line,
        report.csp,
        shell_bin,
        shell_ver,
        log_file,
    )
}

/// Execute `wavical doctor` (including `--version-info` and `--app <path>`).
pub fn run_doctor(args: &DoctorArgs) -> Result<(), CliError> {
    if let Some(ref app_path) = args.app {
        let report = inspect_built_app(app_path)?;
        println!("{}", format_doctor_app_report(&report));
        return Ok(());
    }
    let report = collect_doctor_version_info()?;
    println!("{}", format_doctor_version_report(&report));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_app_id() {
        assert_eq!(sanitize_app_id("my-app"), "my-app");
        assert_eq!(sanitize_app_id("My_App-123"), "My_App-123");
        assert_eq!(sanitize_app_id("hello world"), "hello-world");
        assert_eq!(sanitize_app_id("---"), "my-app");
        assert_eq!(sanitize_app_id("special@chars#"), "special-chars");
    }

    #[test]
    fn test_derive_title() {
        assert_eq!(derive_title("my-app"), "My App");
        assert_eq!(derive_title("test-app"), "Test App");
        assert_eq!(derive_title("super_cool_tool"), "Super Cool Tool");
        assert_eq!(derive_title("single"), "Single");
    }

    #[test]
    fn test_format_init_success() {
        let summary = InitSummary {
            app_id: "my-app".to_string(),
            title: "My App".to_string(),
            target_dir: PathBuf::from("my-app"),
            display_path: "./my-app".to_string(),
        };
        let msg = format_init_success(&summary);
        assert!(msg.contains("✓ App created at ./my-app"));
        assert!(msg.contains("Run: cd my-app && wavical dev"));
    }

    #[test]
    fn test_cli_parsing_subcommands() {
        let init_cli = Cli::try_parse_from(["wavical", "init", "my-app"]).expect("parse init");
        match init_cli.command {
            Commands::Init(args) => {
                assert_eq!(args.dir, PathBuf::from("my-app"));
                assert!(!args.force);
            }
            _ => panic!("expected init subcommand"),
        }

        let init_force_cli = Cli::try_parse_from(["wavical", "init", "my-app", "--force"])
            .expect("parse init --force");
        match init_force_cli.command {
            Commands::Init(args) => {
                assert_eq!(args.dir, PathBuf::from("my-app"));
                assert!(args.force);
            }
            _ => panic!("expected init subcommand"),
        }

        let dev_cli = Cli::try_parse_from(["wavical", "dev"]).expect("parse dev default");
        match dev_cli.command {
            Commands::Dev(args) => {
                assert_eq!(args.dir, PathBuf::from("."));
            }
            _ => panic!("expected dev subcommand"),
        }

        let dev_custom_cli =
            Cli::try_parse_from(["wavical", "dev", "my-custom-app"]).expect("parse dev custom dir");
        match dev_custom_cli.command {
            Commands::Dev(args) => {
                assert_eq!(args.dir, PathBuf::from("my-custom-app"));
            }
            _ => panic!("expected dev subcommand"),
        }

        let build_cli = Cli::try_parse_from(["wavical", "build-ultra-safe"]).expect("parse build");
        match build_cli.command {
            Commands::BuildUltraSafe(args) => {
                assert_eq!(args.dir, PathBuf::from("."));
                assert_eq!(args.outdir, PathBuf::from("dist"));
                assert!(!args.release);
            }
            _ => panic!("expected build subcommand"),
        }

        let build_custom_cli = Cli::try_parse_from([
            "wavical",
            "build-ultra-safe",
            "custom-app",
            "--outdir",
            "custom-dist",
            "--release",
        ])
        .expect("parse build custom");
        match build_custom_cli.command {
            Commands::BuildUltraSafe(args) => {
                assert_eq!(args.dir, PathBuf::from("custom-app"));
                assert_eq!(args.outdir, PathBuf::from("custom-dist"));
                assert!(args.release);
            }
            _ => panic!("expected build subcommand"),
        }

        let reg_cli = Cli::try_parse_from(["wavical", "register-filetypes", "my-app"])
            .expect("parse register-filetypes");
        match reg_cli.command {
            Commands::RegisterFiletypes(args) => {
                assert_eq!(args.dir, PathBuf::from("my-app"));
            }
            _ => panic!("expected register-filetypes subcommand"),
        }

        let unreg_cli = Cli::try_parse_from(["wavical", "unregister-filetypes", "my-app"])
            .expect("parse unregister-filetypes");
        match unreg_cli.command {
            Commands::UnregisterFiletypes(args) => {
                assert_eq!(args.dir, PathBuf::from("my-app"));
            }
            _ => panic!("expected unregister-filetypes subcommand"),
        }

        // Test model subcommands
        let model_list_cli =
            Cli::try_parse_from(["wavical", "model", "list"]).expect("parse model list");
        match model_list_cli.command {
            Commands::Model(args) => match args.command {
                ModelCommands::List => {}
                _ => panic!("expected model list"),
            },
            _ => panic!("expected model command"),
        }

        let model_pull_cli = Cli::try_parse_from([
            "wavical",
            "model",
            "pull",
            "qwen2.5-1.5b-instruct",
            "--accept-license",
            "Apache-2.0",
        ])
        .expect("parse model pull");
        match model_pull_cli.command {
            Commands::Model(args) => match args.command {
                ModelCommands::Pull(pull_args) => {
                    assert_eq!(pull_args.id, "qwen2.5-1.5b-instruct");
                    assert_eq!(pull_args.accept_license.as_deref(), Some("Apache-2.0"));
                }
                _ => panic!("expected model pull"),
            },
            _ => panic!("expected model command"),
        }

        let model_remove_cli =
            Cli::try_parse_from(["wavical", "model", "remove", "qwen2.5-1.5b-instruct"])
                .expect("parse model remove");
        match model_remove_cli.command {
            Commands::Model(args) => match args.command {
                ModelCommands::Remove(target) => {
                    assert_eq!(target.id, "qwen2.5-1.5b-instruct");
                }
                _ => panic!("expected model remove"),
            },
            _ => panic!("expected model command"),
        }

        let model_verify_cli =
            Cli::try_parse_from(["wavical", "model", "verify", "qwen2.5-1.5b-instruct"])
                .expect("parse model verify");
        match model_verify_cli.command {
            Commands::Model(args) => match args.command {
                ModelCommands::Verify(target) => {
                    assert_eq!(target.id, "qwen2.5-1.5b-instruct");
                }
                _ => panic!("expected model verify"),
            },
            _ => panic!("expected model command"),
        }

        // Blanket --yes or -y flag MUST fail to parse
        assert!(
            Cli::try_parse_from(["wavical", "model", "pull", "qwen2.5-1.5b-instruct", "--yes"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["wavical", "model", "pull", "qwen2.5-1.5b-instruct", "-y"])
                .is_err()
        );

        // Test wavical ai doctor
        let ai_doc_cli = Cli::try_parse_from(["wavical", "ai", "doctor"]).expect("parse ai doctor");
        match ai_doc_cli.command {
            Commands::Ai(args) => match args.command {
                AiCommands::Doctor(doc_args) => {
                    assert_eq!(doc_args.dir, PathBuf::from("."));
                }
                _ => panic!("expected doctor command"),
            },
            _ => panic!("expected ai command"),
        }

        // Test wavical ai bench
        let ai_bench_cli = Cli::try_parse_from([
            "wavical",
            "ai",
            "bench",
            "--rag-only",
            "--runs",
            "7",
            "--warmup",
            "2",
            "--output",
            "bench.json",
        ])
        .expect("parse ai bench");
        match ai_bench_cli.command {
            Commands::Ai(args) => match args.command {
                AiCommands::Bench(bench_args) => {
                    assert!(bench_args.rag_only);
                    assert_eq!(bench_args.runs, 7);
                    assert_eq!(bench_args.warmup, 2);
                    assert_eq!(bench_args.output, Some(PathBuf::from("bench.json")));
                }
                _ => panic!("expected bench command"),
            },
            _ => panic!("expected ai command"),
        }

        // Test wavical secret set & clear
        let secret_set_cli = Cli::try_parse_from(["wavical", "secret", "set", "api.openai.com"])
            .expect("parse secret set");
        match secret_set_cli.command {
            Commands::Secret(args) => match args.command {
                SecretCommands::Set(host_args) => {
                    assert_eq!(host_args.host, "api.openai.com");
                }
                _ => panic!("expected secret set"),
            },
            _ => panic!("expected secret command"),
        }

        let secret_clear_cli =
            Cli::try_parse_from(["wavical", "secret", "clear", "api.openai.com"])
                .expect("parse secret clear");
        match secret_clear_cli.command {
            Commands::Secret(args) => match args.command {
                SecretCommands::Clear(host_args) => {
                    assert_eq!(host_args.host, "api.openai.com");
                }
                _ => panic!("expected secret clear"),
            },
            _ => panic!("expected secret command"),
        }

        // Passing key via command-line argument MUST fail to parse (secrets never in arguments)
        assert!(
            Cli::try_parse_from([
                "wavical",
                "secret",
                "set",
                "api.openai.com",
                "--key",
                "secret123"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["wavical", "secret", "set", "api.openai.com", "secret123"])
                .is_err()
        );
    }

    #[test]
    fn test_filetype_registration_and_unregistration_lifecycle() {
        let temp = tempfile::tempdir().expect("tempdir");
        let project_dir = temp.path();

        let config_js = r#"export default {
            appId: 'test-filetypes-lifecycle',
            fileAssociations: ['wavlife']
        };"#;
        std::fs::write(project_dir.join("wavical.config.js"), config_js).expect("write config");

        // 1. Register
        run_register_filetypes(project_dir).expect("register filetypes should succeed");

        #[cfg(windows)]
        {
            use windows_registry::CURRENT_USER;
            let open_with_key = CURRENT_USER.open(r"Software\Classes\.wavlife\OpenWithProgids");
            assert!(
                open_with_key.is_ok(),
                "Registry key for .wavlife\\OpenWithProgids should exist in HKCU"
            );
            if let Ok(k) = open_with_key {
                let val: Result<String, _> = k.get_string("Wavical.test-filetypes-lifecycle");
                assert!(
                    val.is_ok(),
                    "ProgID should be registered in OpenWithProgids"
                );
            }
        }

        // 2. Unregister
        run_unregister_filetypes(project_dir).expect("unregister filetypes should succeed");

        #[cfg(windows)]
        {
            use windows_registry::CURRENT_USER;
            let open_with_key = CURRENT_USER.open(r"Software\Classes\.wavlife\OpenWithProgids");
            if let Ok(ref k) = open_with_key {
                let val: Result<String, _> = k.get_string("Wavical.test-filetypes-lifecycle");
                assert!(
                    val.is_err(),
                    "ProgID should be removed from OpenWithProgids on unregister"
                );
            }
            let prog_key = CURRENT_USER.open(r"Software\Classes\Wavical.test-filetypes-lifecycle");
            assert!(
                prog_key.is_err(),
                "Registry key for ProgID must be completely removed"
            );
            // Cleanup test extension key completely so tests leave no trace
            let _ = CURRENT_USER.remove_tree(r"Software\Classes\.wavlife");
        }
    }

    #[test]
    fn test_parse_binary_version_output_and_doctor_cli() {
        let clean = parse_binary_version_output("wavical-shell 1.2.0 (a1b2c3d)\n");
        assert_eq!(
            clean,
            BinaryVersionInfo {
                version: "1.2.0".to_string(),
                commit: "a1b2c3d".to_string(),
                dirty: false,
            }
        );

        let dirty = parse_binary_version_output("wavical 1.2.0 (a1b2c3d-dirty)");
        assert_eq!(
            dirty,
            BinaryVersionInfo {
                version: "1.2.0".to_string(),
                commit: "a1b2c3d".to_string(),
                dirty: true,
            }
        );

        let legacy = parse_binary_version_output("wavical-shell 0.1.0");
        assert_eq!(
            legacy,
            BinaryVersionInfo {
                version: "0.1.0".to_string(),
                commit: "unknown".to_string(),
                dirty: false,
            }
        );

        let doctor_cli = Cli::try_parse_from(["wavical", "doctor", "--version-info"])
            .expect("parse doctor --version-info");
        match doctor_cli.command {
            Commands::Doctor(args) => assert!(args.version_info),
            _ => panic!("expected doctor command"),
        }
    }
}

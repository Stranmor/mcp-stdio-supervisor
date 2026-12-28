//! Configuration schema, file-permission validation, secret loading, and lock leasing.

use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result};
use fs2::FileExt;
use serde::Deserialize;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::protocol::validate_protocol_version;

/// Current configuration schema version supported by the supervisor.
pub const CONFIG_VERSION: u32 = 1;

/// Ceiling for one serialized mutating backend exchange; see [`request_deadline_secs`].
///
/// Defaults to 240 s so backends performing long downloads, transcriptions, or
/// browser operations finish cleanly while still guaranteeing recovery if a
/// child hangs permanently.
pub const DEFAULT_REQUEST_DEADLINE_SECS: u64 = 240;

/// Faster ceiling for read-only calls (`!mutating`); see
/// [`read_only_request_deadline_secs`].
///
/// Prevents a wedged transport from stalling read-only monitors and probes for
/// four full minutes before recycling the backend.
pub const DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS: u64 = 45;

/// Top-level JSON configuration for one supervised MCP backend.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorConfig {
    pub version: u32,
    pub backend: BackendConfig,
    #[serde(default)]
    pub environment: EnvironmentConfig,
    #[serde(default)]
    pub exclusive_locks: Vec<PathBuf>,
    #[serde(default)]
    pub policy: PolicyConfig,
    pub broker: Option<BrokerConfig>,
}

/// Supervised MCP backend process settings.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    pub executable: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// Optional protocol version used for the single shared backend handshake.
    /// Client-facing initialize responses still carry the version negotiated by
    /// the backend, so every client observes one deterministic protocol owner.
    pub protocol_version: Option<String>,
    /// Optional PID/lock file owned by a detached shared backend daemon (e.g.
    /// `daemon.lock`). When a request blows its deadline, the supervisor
    /// recycles both the direct stdio child and the detached daemon (after
    /// verifying `/proc/<pid>/cmdline`) so a wedged shared daemon cannot trap
    /// subsequent shims in an infinite timeout loop.
    #[serde(default)]
    pub detached_daemon_pid_file: Option<PathBuf>,
    /// Optional executable basenames / command-line markers expected in
    /// `/proc/<pid>/cmdline` when recycling `detached_daemon_pid_file`.
    /// When empty, markers are derived from `executable` and path-like `args`.
    #[serde(default)]
    pub detached_daemon_markers: Vec<String>,
}

/// Environment isolation and late-bound secret sources for the backend process.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    #[serde(default = "default_true")]
    pub clear: bool,
    #[serde(default)]
    pub inherit: Vec<String>,
    #[serde(default)]
    pub rename_inherit: BTreeMap<String, String>,
    #[serde(default, rename = "static")]
    pub static_values: BTreeMap<String, String>,
    #[serde(default)]
    pub dotenv: Vec<DotenvSource>,
    #[serde(default)]
    pub sops: Vec<SopsSource>,
}

/// Owner-only (`0600`) `.env` file source with an explicit key allowlist.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DotenvSource {
    pub path: PathBuf,
    pub keys: Vec<String>,
}

/// Owner-only (`0600`) SOPS-encrypted file source decrypted on demand.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SopsSource {
    pub env: String,
    pub path: PathBuf,
    pub key: String,
}

/// Request admission policy for the supervised backend.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default)]
    pub deny_non_read_only_tools: bool,
}

/// Multi-client Unix-socket broker and optional HTTP facade settings.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    pub systemd_unit: Option<String>,
    /// Optional owner-only (`0600`) file containing a static Bearer token required on the HTTP facade.
    #[serde(default)]
    pub http_auth_token_file: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_connect_timeout_ms() -> u64 {
    10_000
}

pub(crate) fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail on Unix.
    unsafe { libc::geteuid() }
}

fn open_owner_only_regular_file(path: &Path, label: &str, require_absolute: bool) -> Result<File> {
    if require_absolute {
        anyhow::ensure!(path.is_absolute(), "{label} path must be absolute");
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options
        .open(path)
        .with_context(|| format!("open {label} {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {label} {}", path.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "{label} must be a regular file"
    );
    anyhow::ensure!(
        metadata.uid() == current_euid(),
        "{label} must be owned by the current user"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "{label} must be owner-only (0600)"
    );
    Ok(file)
}

/// Resolved backend environment pairs held in `Zeroizing` memory until child spawn.
pub struct ResolvedEnvironment(pub Vec<(String, Zeroizing<String>)>);

/// Holds non-blocking exclusive `flock` leases for the supervisor lifetime.
pub struct LeaseSet {
    _files: Vec<File>,
}

impl LeaseSet {
    /// Acquires exclusive `flock` locks on every configured lock path.
    pub fn acquire(paths: &[PathBuf]) -> Result<Self> {
        let mut files = Vec::new();
        for path in paths {
            let parent = path.parent().context("exclusive lock path has no parent")?;
            anyhow::ensure!(
                parent.is_dir(),
                "exclusive lock parent does not exist: {}",
                parent.display()
            );
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = options
                .open(path)
                .with_context(|| format!("open exclusive lock {}", path.display()))?;
            let metadata = file
                .metadata()
                .with_context(|| format!("inspect exclusive lock {}", path.display()))?;
            anyhow::ensure!(
                metadata.file_type().is_file(),
                "exclusive lock must be a regular file: {}",
                path.display()
            );
            anyhow::ensure!(
                metadata.uid() == current_euid(),
                "exclusive lock must be owned by the current user: {}",
                path.display()
            );
            anyhow::ensure!(
                metadata.mode() & 0o077 == 0,
                "exclusive lock must be owner-only (0600): {}",
                path.display()
            );
            file.try_lock_exclusive()
                .with_context(|| format!("exclusive lock is already owned: {}", path.display()))?;
            files.push(file);
        }
        Ok(Self { _files: files })
    }
}

/// Backstop for one serialized mutating backend exchange.
///
/// Backends that own internal actuation timeouts should bound their own calls
/// and return durable unknown outcomes, so this deadline only fires for a
/// genuinely wedged backend. Overridable via `MCP_SUPERVISOR_REQUEST_DEADLINE_SECS`.
pub fn request_deadline_secs() -> u64 {
    match std::env::var("MCP_SUPERVISOR_REQUEST_DEADLINE_SECS") {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(secs) if secs > 0 => secs,
            _ => {
                tracing::warn!(
                    env = "MCP_SUPERVISOR_REQUEST_DEADLINE_SECS",
                    default_secs = DEFAULT_REQUEST_DEADLINE_SECS,
                    "ignoring invalid or zero deadline override; falling back to default"
                );
                DEFAULT_REQUEST_DEADLINE_SECS
            }
        },
        Err(_) => DEFAULT_REQUEST_DEADLINE_SECS,
    }
}

/// Faster deadline for read-only requests, clamped to [`request_deadline_secs`].
///
/// Overridable via `MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS`.
pub fn read_only_request_deadline_secs() -> u64 {
    let mutating_ceiling = request_deadline_secs();
    let configured = match std::env::var("MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS") {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(secs) if secs > 0 => secs,
            _ => {
                tracing::warn!(
                    env = "MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS",
                    default_secs = DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS,
                    "ignoring invalid or zero read-only deadline override; falling back to default"
                );
                DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS
            }
        },
        Err(_) => DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS,
    };
    configured.min(mutating_ceiling)
}

/// Loads and validates a supervisor JSON config file, requiring a regular,
/// non-symlink file with owner-only (`0600`) permissions.
pub fn load_config(path: &Path) -> Result<SupervisorConfig> {
    const MAX_CONFIG_BYTES: usize = 1024 * 1024;
    let file = open_owner_only_regular_file(path, "supervisor config", false)?;
    let mut raw = String::new();
    let bytes_read = file
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut raw)
        .with_context(|| format!("read supervisor config {}", path.display()))?;
    anyhow::ensure!(
        bytes_read <= MAX_CONFIG_BYTES,
        "supervisor config exceeds maximum size of {MAX_CONFIG_BYTES} bytes"
    );
    let config: SupervisorConfig = serde_json::from_str(&raw)
        .with_context(|| format!("parse supervisor config {}", path.display()))?;
    validate_config(&config)?;
    Ok(config)
}

/// Validates all invariants on a parsed [`SupervisorConfig`].
pub fn validate_config(config: &SupervisorConfig) -> Result<()> {
    anyhow::ensure!(
        config.version == CONFIG_VERSION,
        "unsupported supervisor config version"
    );
    let executable = &config.backend.executable;
    anyhow::ensure!(
        executable.is_absolute(),
        "backend executable must be absolute"
    );
    let metadata = std::fs::symlink_metadata(executable)
        .with_context(|| format!("inspect backend executable {}", executable.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "backend executable must be a regular file"
    );
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "backend executable must be immutable, not a symlink"
    );
    anyhow::ensure!(
        metadata.mode() & 0o111 != 0,
        "backend executable must have an execute bit set"
    );
    if let Some(cwd) = &config.backend.cwd {
        anyhow::ensure!(
            cwd.is_absolute() && cwd.is_dir(),
            "backend cwd must be an existing absolute directory"
        );
    }
    if let Some(protocol_version) = &config.backend.protocol_version {
        validate_protocol_version(protocol_version)?;
    }
    if let Some(pid_file) = &config.backend.detached_daemon_pid_file {
        anyhow::ensure!(
            pid_file.is_absolute(),
            "backend detached_daemon_pid_file must be absolute"
        );
    }
    for key in &config.environment.inherit {
        validate_env_key(key)?;
    }
    for (source, destination) in &config.environment.rename_inherit {
        validate_env_key(source)?;
        validate_env_key(destination)?;
    }
    for key in config.environment.static_values.keys() {
        validate_env_key(key)?;
        anyhow::ensure!(
            !looks_secret_bearing(key),
            "secret-bearing environment key {key} must be late-bound through dotenv, SOPS, or inheritance"
        );
    }
    for source in &config.environment.dotenv {
        validate_private_source(&source.path, "dotenv source")?;
        anyhow::ensure!(
            !source.keys.is_empty(),
            "dotenv source must select at least one key"
        );
        for key in &source.keys {
            validate_env_key(key)?;
        }
    }
    for source in &config.environment.sops {
        validate_env_key(&source.env)?;
        validate_private_source(&source.path, "SOPS source")?;
        anyhow::ensure!(!source.key.trim().is_empty(), "SOPS key must not be empty");
        anyhow::ensure!(
            !source.key.contains(['\n', '\r', '"', '\\']),
            "SOPS key contains unsupported characters"
        );
    }
    for path in &config.exclusive_locks {
        validate_lock_path(path, "exclusive lock")?;
    }
    if let Some(broker) = &config.broker {
        validate_socket_path(&broker.socket_path)?;
        validate_lock_path(&broker.lock_path, "broker lock")?;
        anyhow::ensure!(
            (100..=120_000).contains(&broker.connect_timeout_ms),
            "broker connect_timeout_ms must be between 100 and 120000"
        );
        if let Some(unit) = &broker.systemd_unit {
            anyhow::ensure!(
                !unit.is_empty()
                    && !unit.starts_with('-')
                    && unit.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b'-')
                    }),
                "systemd unit contains unsupported characters"
            );
        }
        if let Some(token_file) = &broker.http_auth_token_file {
            anyhow::ensure!(
                token_file.is_absolute(),
                "HTTP auth token file path must be absolute"
            );
        }
    }
    Ok(())
}

/// Loads a static HTTP Bearer token from an absolute, regular, non-symlink,
/// owner-only (`0600`) file into `Zeroizing` memory.
pub fn load_http_auth_token(path: &Path) -> Result<Zeroizing<String>> {
    const MAX_TOKEN_FILE_BYTES: usize = 4096;
    let file = open_owner_only_regular_file(path, "HTTP auth token file", true)?;
    let mut raw = Zeroizing::new(String::new());
    let bytes_read = file
        .take((MAX_TOKEN_FILE_BYTES + 1) as u64)
        .read_to_string(&mut raw)
        .with_context(|| format!("read HTTP auth token file {}", path.display()))?;
    anyhow::ensure!(
        bytes_read <= MAX_TOKEN_FILE_BYTES,
        "HTTP auth token file exceeds maximum size of {MAX_TOKEN_FILE_BYTES} bytes"
    );
    let token = raw.trim_end_matches(['\r', '\n']);
    anyhow::ensure!(
        token.len() >= 16,
        "HTTP auth token must be at least 16 characters"
    );
    anyhow::ensure!(
        token.bytes().all(|byte| (0x21..=0x7E).contains(&byte)),
        "HTTP auth token must contain only visible ASCII characters without whitespace"
    );
    Ok(Zeroizing::new(token.to_owned()))
}

/// Validates that a secret source path is absolute, regular, non-symlink, and `0600`.
pub fn validate_private_source(path: &Path, label: &str) -> Result<()> {
    let _ = open_owner_only_regular_file(path, label, true)?;
    Ok(())
}

pub(crate) fn validate_lock_path(path: &Path, label: &str) -> Result<()> {
    anyhow::ensure!(path.is_absolute(), "{label} path must be absolute");
    let parent = path.parent().context("lock path has no parent")?;
    anyhow::ensure!(
        parent.is_dir(),
        "{label} parent must be an existing directory"
    );
    Ok(())
}

pub(crate) fn validate_socket_path(path: &Path) -> Result<()> {
    anyhow::ensure!(path.is_absolute(), "broker socket path must be absolute");
    let parent = path.parent().context("broker socket path has no parent")?;
    let metadata = std::fs::symlink_metadata(parent)
        .with_context(|| format!("inspect broker socket parent {}", parent.display()))?;
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "broker socket parent must not be a symlink"
    );
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "broker socket parent must be a directory"
    );
    anyhow::ensure!(
        metadata.uid() == current_euid(),
        "broker socket parent must be owned by the current user"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "broker socket parent must be owner-only (0700)"
    );
    Ok(())
}

pub(crate) fn validate_env_key(key: &str) -> Result<()> {
    anyhow::ensure!(!key.is_empty(), "environment key must not be empty");
    anyhow::ensure!(
        key.bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'),
        "environment key must contain only ASCII uppercase letters, digits, and underscores: {key}"
    );
    Ok(())
}

/// Returns `true` if an environment variable name appears secret-bearing and
/// therefore must not be hardcoded in static JSON config.
pub fn looks_secret_bearing(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_HASH",
        "PRIVATE_KEY",
        "COOKIE",
    ]
    .iter()
    .any(|marker| upper.contains(marker))
    {
        return true;
    }
    upper == "KEY" || upper.ends_with("_KEY") || upper == "HASH" || upper.ends_with("_HASH")
}

/// Resolves inherited, static, `dotenv`, and SOPS environment values into
/// `Zeroizing` buffers before spawning the supervised child process.
pub async fn resolve_environment(config: &EnvironmentConfig) -> Result<ResolvedEnvironment> {
    resolve_environment_with_sops_options(config, Path::new("sops"), DEFAULT_SOPS_TIMEOUT).await
}

#[cfg(test)]
async fn resolve_environment_with_sops_bin(
    config: &EnvironmentConfig,
    sops_bin: &Path,
) -> Result<ResolvedEnvironment> {
    resolve_environment_with_sops_options(config, sops_bin, DEFAULT_SOPS_TIMEOUT).await
}

async fn resolve_environment_with_sops_options(
    config: &EnvironmentConfig,
    sops_bin: &Path,
    sops_timeout: std::time::Duration,
) -> Result<ResolvedEnvironment> {
    let mut values = BTreeMap::<String, Zeroizing<String>>::new();
    for key in &config.inherit {
        if let Ok(value) = std::env::var(key) {
            values.insert(key.clone(), Zeroizing::new(value));
        }
    }
    for (source, destination) in &config.rename_inherit {
        if let Ok(value) = std::env::var(source) {
            values.insert(destination.clone(), Zeroizing::new(value));
        }
    }
    for (key, value) in &config.static_values {
        values.insert(key.clone(), Zeroizing::new(value.clone()));
    }
    for source in &config.dotenv {
        const MAX_DOTENV_BYTES: usize = 1024 * 1024;
        let file = open_owner_only_regular_file(&source.path, "dotenv source", true)?;
        let mut raw_buf = Zeroizing::new(Vec::new());
        let bytes_read = file
            .take((MAX_DOTENV_BYTES + 1) as u64)
            .read_to_end(&mut raw_buf)
            .with_context(|| format!("read dotenv source {}", source.path.display()))?;
        anyhow::ensure!(
            bytes_read <= MAX_DOTENV_BYTES,
            "dotenv source exceeds 1 MiB limit: {}",
            source.path.display()
        );
        let selected = source.keys.iter().cloned().collect::<HashSet<_>>();
        let mut found = HashSet::new();
        for item in dotenvy::from_read_iter(std::io::Cursor::new(raw_buf.as_slice())) {
            let (key, value) =
                item.with_context(|| format!("parse dotenv source {}", source.path.display()))?;
            if selected.contains(&key) {
                anyhow::ensure!(!value.trim().is_empty(), "dotenv key {key} is empty");
                found.insert(key.clone());
                values.insert(key, Zeroizing::new(value));
            }
        }
        for key in &source.keys {
            anyhow::ensure!(
                found.contains(key),
                "dotenv key {key} is missing from {}",
                source.path.display()
            );
        }
    }
    for source in &config.sops {
        let value = run_bounded_sops(sops_bin, source, sops_timeout).await?;
        values.insert(source.env.clone(), value);
    }
    Ok(ResolvedEnvironment(values.into_iter().collect()))
}

const DEFAULT_SOPS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_SOPS_STDOUT_BYTES: usize = 256 * 1024;
const MAX_SOPS_STDERR_BYTES: usize = 64 * 1024;

async fn run_bounded_sops(
    sops_bin: &Path,
    source: &SopsSource,
    sops_timeout: std::time::Duration,
) -> Result<Zeroizing<String>> {
    use tokio::io::AsyncReadExt;

    let file = open_owner_only_regular_file(&source.path, "SOPS source", true)?;
    let extraction = format!("[\"{}\"]", source.key);
    let mut command = Command::new(sops_bin);
    command.arg("--decrypt").kill_on_drop(true);
    if let Some(input_type) = sops_input_type_for_path(&source.path) {
        command
            .arg("--input-type")
            .arg(input_type)
            .arg("--extract")
            .arg(&extraction)
            .arg("/dev/stdin")
            .stdin(Stdio::from(file));
    } else {
        drop(file);
        command
            .arg("--extract")
            .arg(&extraction)
            .arg(&source.path)
            .stdin(Stdio::null());
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run SOPS for {}", source.path.display()))?;
    let stdout_pipe = child.stdout.take().context("capture SOPS stdout pipe")?;
    let stderr_pipe = child.stderr.take().context("capture SOPS stderr pipe")?;

    let collected = tokio::time::timeout(sops_timeout, async {
        let read_out = async {
            let mut buf = Zeroizing::new(Vec::new());
            stdout_pipe
                .take((MAX_SOPS_STDOUT_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .await?;
            Ok::<_, std::io::Error>(buf)
        };
        let read_err = async {
            let mut buf = Vec::new();
            stderr_pipe
                .take((MAX_SOPS_STDERR_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .await?;
            Ok::<_, std::io::Error>(buf)
        };
        let (out_res, err_res, status_res) = tokio::join!(read_out, read_err, child.wait());
        Ok::<_, anyhow::Error>((out_res?, err_res?, status_res?))
    })
    .await;

    let (stdout_buf, _stderr_buf, status) = match collected {
        Ok(res) => {
            res.with_context(|| format!("collect SOPS output for {}", source.path.display()))?
        }
        Err(_) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            anyhow::bail!(
                "SOPS timed out after {}s while resolving {} from {}",
                sops_timeout.as_secs(),
                source.key,
                source.path.display()
            );
        }
    };
    anyhow::ensure!(
        stdout_buf.len() <= MAX_SOPS_STDOUT_BYTES,
        "SOPS output exceeded {} bytes while resolving {} from {}",
        MAX_SOPS_STDOUT_BYTES,
        source.key,
        source.path.display()
    );
    anyhow::ensure!(
        status.success(),
        "SOPS could not resolve {} from {}",
        source.key,
        source.path.display()
    );
    let raw_str =
        Zeroizing::new(String::from_utf8(stdout_buf.to_vec()).context("SOPS output is not UTF-8")?);
    let value = Zeroizing::new(raw_str.trim().to_string());
    anyhow::ensure!(
        !value.is_empty(),
        "SOPS key {} resolved to an empty value",
        source.key
    );
    Ok(value)
}

fn sops_input_type_for_path(path: &Path) -> Option<&'static str> {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("yaml" | "yml") => Some("yaml"),
        Some("json") => Some("json"),
        Some("env" | "dotenv") => Some("dotenv"),
        Some("ini") => Some("ini"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn sops_input_type_maps_standard_extensions_for_fd_backed_decryption() {
        assert_eq!(
            sops_input_type_for_path(Path::new("/etc/mcp/secrets.yaml")),
            Some("yaml")
        );
        assert_eq!(
            sops_input_type_for_path(Path::new("/etc/mcp/secrets.YML")),
            Some("yaml")
        );
        assert_eq!(
            sops_input_type_for_path(Path::new("/etc/mcp/secrets.json")),
            Some("json")
        );
        assert_eq!(
            sops_input_type_for_path(Path::new("/etc/mcp/secrets.env")),
            Some("dotenv")
        );
        assert_eq!(
            sops_input_type_for_path(Path::new("/etc/mcp/secrets.dotenv")),
            Some("dotenv")
        );
        assert_eq!(
            sops_input_type_for_path(Path::new("/etc/mcp/secrets.ini")),
            Some("ini")
        );
        assert_eq!(
            sops_input_type_for_path(Path::new("/etc/mcp/secrets.bin")),
            None
        );
    }

    #[test]
    fn static_secret_values_are_rejected() {
        for rejected_name in [
            "SERVICE_BOT_TOKEN",
            "SERVICE_API_HASH",
            "OPENAI_API_KEY",
            "API_KEY",
            "MASTER_KEY",
            "SIGNING_SECRET",
            "DB_PASSWORD",
            "SESSION_COOKIE",
            "AUTH_HASH",
        ] {
            assert!(
                looks_secret_bearing(rejected_name),
                "expected {rejected_name} to be rejected"
            );
        }
        for safe_key in ["SERVICE_LOG_LEVEL", "SERVICE_CHAT_ID", "SERVICE_TIMEOUT_MS"] {
            assert!(
                !looks_secret_bearing(safe_key),
                "expected {safe_key} to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn dotenv_secret_source_requires_0600_and_resolves_selected_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env_path = dir.path().join("secrets.env");
        std::fs::write(&env_path, "API_TOKEN=super-secret-value\nIGNORED_KEY=abc\n").unwrap();
        std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            validate_private_source(&env_path, "dotenv source").is_err(),
            "world-readable dotenv file must be rejected"
        );
        std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        validate_private_source(&env_path, "dotenv source").unwrap();
        let resolved = resolve_environment(&EnvironmentConfig {
            dotenv: vec![DotenvSource {
                path: env_path,
                keys: vec!["API_TOKEN".into()],
            }],
            ..EnvironmentConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(resolved.0.len(), 1);
        assert_eq!(resolved.0[0].0, "API_TOKEN");
        assert_eq!(resolved.0[0].1.as_str(), "super-secret-value");
    }

    #[test]
    fn read_only_deadline_defaults_below_mutating_ceiling() {
        const {
            assert!(DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS < DEFAULT_REQUEST_DEADLINE_SECS);
        }
        assert_eq!(DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS, 45);
        assert_eq!(DEFAULT_REQUEST_DEADLINE_SECS, 240);
    }

    #[test]
    fn sops_key_validation_rejects_backslash_quote_and_newlines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exec_path = dir.path().join("backend-bin");
        std::fs::write(&exec_path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sops_path = dir.path().join("secrets.yaml");
        std::fs::write(&sops_path, "token: dummy\n").unwrap();
        std::fs::set_permissions(&sops_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        for bad_key in ["foo\\bar", "foo\"bar", "foo\nbar", "foo\rbar", "   "] {
            let cfg = SupervisorConfig {
                version: CONFIG_VERSION,
                backend: BackendConfig {
                    executable: exec_path.clone(),
                    args: Vec::new(),
                    cwd: None,
                    protocol_version: None,
                    detached_daemon_pid_file: None,
                    detached_daemon_markers: Vec::new(),
                },
                environment: EnvironmentConfig {
                    sops: vec![SopsSource {
                        env: "API_TOKEN".into(),
                        path: sops_path.clone(),
                        key: bad_key.into(),
                    }],
                    ..EnvironmentConfig::default()
                },
                exclusive_locks: Vec::new(),
                policy: PolicyConfig::default(),
                broker: None,
            };
            assert!(
                validate_config(&cfg).is_err(),
                "SOPS key {bad_key:?} must be rejected"
            );
        }
    }

    #[test]
    fn non_executable_backend_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exec_path = dir.path().join("backend-not-exec");
        std::fs::write(&exec_path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let cfg = SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: exec_path,
                args: Vec::new(),
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        };
        assert!(
            validate_config(&cfg).is_err(),
            "non-executable backend file must be rejected"
        );
    }

    #[test]
    fn exclusive_lock_rejects_symlinks_and_group_readable_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target.lock");
        std::fs::write(&target, "").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("symlink.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            LeaseSet::acquire(&[link]).is_err(),
            "symlink exclusive lock must be rejected via O_NOFOLLOW"
        );

        let lax = dir.path().join("lax.lock");
        std::fs::write(&lax, "").unwrap();
        std::fs::set_permissions(&lax, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            LeaseSet::acquire(&[lax]).is_err(),
            "group/world-readable exclusive lock must be rejected"
        );
    }

    #[test]
    fn validate_config_does_not_open_daemon_only_http_auth_token_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_dir = dir.path().join("run");
        std::fs::create_dir_all(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let exec_path = dir.path().join("backend-bin");
        std::fs::write(&exec_path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: exec_path,
                args: Vec::new(),
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: Some(BrokerConfig {
                socket_path: sock_dir.join("broker.sock"),
                lock_path: sock_dir.join("broker.lock"),
                connect_timeout_ms: 1_000,
                systemd_unit: None,
                http_auth_token_file: Some(dir.path().join("unreadable-daemon-only.token")),
            }),
        };
        validate_config(&cfg).expect(
            "validate_config must only require an absolute path for http_auth_token_file so --client and direct stdio do not fail on daemon-only token files",
        );
    }

    #[tokio::test]
    async fn resolve_environment_streams_yaml_sops_source_via_verified_fd_stdin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret_file = dir.path().join("secrets.yaml");
        std::fs::write(&secret_file, "API_TOKEN: super-secret-from-stdin\n").expect("write yaml");
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");

        let mock_sops = dir.path().join("mock-sops.sh");
        let script_body = "#!/bin/sh\n\
             set -eu\n\
             if [ \"$1\" != \"--decrypt\" ] || [ \"$2\" != \"--input-type\" ] || [ \"$3\" != \"yaml\" ] || [ \"$4\" != \"--extract\" ] || [ \"$5\" != '[\"API_TOKEN\"]' ] || [ \"$6\" != \"/dev/stdin\" ]; then\n\
               echo \"unexpected args: $*\" >&2\n\
               exit 2\n\
             fi\n\
             sed -n 's/^API_TOKEN:[[:space:]]*//p'\n";
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(script_body)
            .arg(&mock_sops)
            .status()
            .expect("write mock sops");
        assert!(status.success(), "write mock sops failed");

        let env_cfg = EnvironmentConfig {
            sops: vec![SopsSource {
                path: secret_file.clone(),
                key: "API_TOKEN".to_string(),
                env: "BACKEND_API_TOKEN".to_string(),
            }],
            ..EnvironmentConfig::default()
        };
        let resolved = resolve_environment_with_sops_bin(&env_cfg, &mock_sops)
            .await
            .expect("FD-backed sops resolution must succeed");
        let map: BTreeMap<_, _> = resolved
            .0
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_string()))
            .collect();
        assert_eq!(
            map.get("BACKEND_API_TOKEN").map(String::as_str),
            Some("super-secret-from-stdin")
        );

        // Stalled sops invocation MUST fail closed within sops_timeout instead of hanging forever
        let slow_sops = dir.path().join("slow-sops.sh");
        let slow_status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg("#!/bin/sh\nsleep 30\n")
            .arg(&slow_sops)
            .status()
            .expect("write slow sops");
        assert!(slow_status.success());
        let timeout_err = resolve_environment_with_sops_options(
            &env_cfg,
            &slow_sops,
            std::time::Duration::from_millis(120),
        )
        .await
        .err()
        .expect("stalled sops must time out");
        assert!(
            timeout_err.to_string().contains("SOPS timed out"),
            "unexpected timeout error: {timeout_err}"
        );

        // Oversized sops stdout MUST fail closed without unbounded allocation
        let big_sops = dir.path().join("big-sops.sh");
        let big_status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg("#!/bin/sh\nhead -c 300000 /dev/zero | tr '\\0' 'A'\n")
            .arg(&big_sops)
            .status()
            .expect("write big sops");
        assert!(big_status.success());
        let big_err = resolve_environment_with_sops_options(
            &env_cfg,
            &big_sops,
            std::time::Duration::from_secs(5),
        )
        .await
        .err()
        .expect("oversized sops output must be rejected");
        assert!(
            big_err.to_string().contains("SOPS output exceeded"),
            "unexpected oversized output error: {big_err}"
        );

        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert!(
            resolve_environment_with_sops_bin(&env_cfg, &mock_sops)
                .await
                .is_err(),
            "world-readable SOPS file must fail closed"
        );
    }

    mod config_pbt {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            #[test]
            fn pbt_valid_env_keys_pass_and_secret_suffixes_are_flagged(
                prefix in "[A-Z][A-Z0-9_]{0,14}",
                suffix in prop_oneof![
                    Just("TOKEN"),
                    Just("SECRET"),
                    Just("PASSWORD"),
                    Just("PASSWD"),
                    Just("API_HASH"),
                    Just("PRIVATE_KEY"),
                    Just("COOKIE"),
                    Just("KEY"),
                    Just("HASH"),
                ],
            ) {
                let key = format!("{prefix}_{suffix}");
                prop_assert!(validate_env_key(&key).is_ok());
                prop_assert!(looks_secret_bearing(&key));
            }

            #[test]
            fn pbt_lowercase_or_punctuation_env_keys_are_rejected(
                head in "[A-Z0-9_]{0,8}",
                bad in prop_oneof!["[a-z]", Just("-".to_string()), Just(" ".to_string()), Just("=".to_string()), Just("\n".to_string())],
                tail in "[A-Z0-9_]{0,8}",
            ) {
                let key = format!("{head}{bad}{tail}");
                prop_assert!(validate_env_key(&key).is_err());
            }
        }
    }
}

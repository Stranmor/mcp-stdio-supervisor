use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::fs::{File, OpenOptions};
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};
use zeroize::Zeroizing;

const CONFIG_VERSION: u32 = 1;
const BROKER_PROTOCOL_VERSION: u32 = 1;
const BACKEND_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// Grace for in-flight work after SIGTERM/SIGINT before the daemon abandons it
/// and exits anyway. A silent backend holds the runtime mutex for as long as it
/// fails to answer, so waiting for that mutex without a deadline can leave the
/// daemon stuck in `stop-sigterm` until the service manager SIGKILLs the unit.
/// Keeping this deadline well below typical manager stop timeouts (30 s) ensures
/// predictable shutdown and clean child reaping.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);
const MAX_BROKER_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = MAX_BROKER_FRAME_BYTES;
const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 64;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const BROKER_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SUPERVISOR_BACKEND_ERROR: i32 = -32_080;
const SUPERVISOR_POLICY_ERROR: i32 = -32_081;
const SUPERVISOR_PROTOCOL_ERROR: i32 = -32_082;
/// Ceiling for one serialized backend exchange; see `request_deadline_secs`.
/// Defaults to 240 s so backends that perform long downloads, transcriptions,
/// or browser operations can finish cleanly while still guaranteeing recovery
/// if a child hangs permanently.
const DEFAULT_REQUEST_DEADLINE_SECS: u64 = 240;
/// Faster ceiling for read-only calls (`!mutating`); see
/// `read_only_request_deadline_secs`. Prevents a wedged transport from stalling
/// read-only monitors and probes for 4 full minutes before recycling the backend.
const DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS: u64 = 45;

#[derive(Debug)]
enum HttpBindError {
    NonLoopback(SocketAddr),
}

impl Display for HttpBindError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonLoopback(address) => write!(
                formatter,
                "HTTP bind address must be loopback (127.0.0.0/8 or ::1), got {address}"
            ),
        }
    }
}

impl Error for HttpBindError {}

fn validate_http_bind_addr(address: SocketAddr) -> std::result::Result<(), HttpBindError> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err(HttpBindError::NonLoopback(address))
    }
}

#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Args {
    /// Exact JSON configuration for one supervised backend.
    #[arg(long)]
    config: PathBuf,
    /// Validate configuration and secret references without starting the MCP transport.
    #[arg(long, conflicts_with_all = ["daemon", "client"])]
    check: bool,
    /// Own one backend process and expose it to local stdio clients over the configured socket.
    #[arg(long, conflicts_with_all = ["check", "client"])]
    daemon: bool,
    /// Additionally expose the shared backend through stateless loopback Streamable HTTP.
    #[arg(long, requires = "daemon", value_name = "ADDR")]
    http: Option<SocketAddr>,
    /// Optional owner-only (0600) file containing a static Bearer token required on the HTTP facade.
    #[arg(long, requires = "http", value_name = "PATH")]
    http_auth_token_file: Option<PathBuf>,
    /// Keep stdio open and proxy each MCP request to the configured local daemon.
    #[arg(long, conflicts_with_all = ["check", "daemon"])]
    client: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SupervisorConfig {
    version: u32,
    backend: BackendConfig,
    #[serde(default)]
    environment: EnvironmentConfig,
    #[serde(default)]
    exclusive_locks: Vec<PathBuf>,
    #[serde(default)]
    policy: PolicyConfig,
    broker: Option<BrokerConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendConfig {
    executable: PathBuf,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<PathBuf>,
    /// Optional protocol version used for the single shared backend handshake.
    /// Client-facing initialize responses still carry the version negotiated by
    /// the backend, so every client observes one deterministic protocol owner.
    protocol_version: Option<String>,
    /// Optional PID/lock file owned by a detached shared backend daemon (e.g.
    /// `daemon.lock`). When a request blows its deadline, the supervisor
    /// recycles both the direct stdio child and the detached daemon (after
    /// verifying `/proc/<pid>/cmdline`) so a wedged shared daemon cannot trap
    /// subsequent shims in an infinite timeout loop.
    #[serde(default)]
    detached_daemon_pid_file: Option<PathBuf>,
    /// Optional executable basenames / command-line markers expected in
    /// `/proc/<pid>/cmdline` when recycling `detached_daemon_pid_file`.
    /// When empty, markers are derived from `executable` and path-like `args`.
    #[serde(default)]
    detached_daemon_markers: Vec<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentConfig {
    #[serde(default = "default_true")]
    clear: bool,
    #[serde(default)]
    inherit: Vec<String>,
    #[serde(default)]
    rename_inherit: BTreeMap<String, String>,
    #[serde(default, rename = "static")]
    static_values: BTreeMap<String, String>,
    #[serde(default)]
    dotenv: Vec<DotenvSource>,
    #[serde(default)]
    sops: Vec<SopsSource>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DotenvSource {
    path: PathBuf,
    keys: Vec<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SopsSource {
    env: String,
    path: PathBuf,
    key: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyConfig {
    #[serde(default)]
    deny_non_read_only_tools: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerConfig {
    socket_path: PathBuf,
    lock_path: PathBuf,
    #[serde(default = "default_connect_timeout_ms")]
    connect_timeout_ms: u64,
    systemd_unit: Option<String>,
    /// Optional owner-only (0600) file containing a static Bearer token required on the HTTP facade.
    #[serde(default)]
    http_auth_token_file: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_connect_timeout_ms() -> u64 {
    10_000
}

struct ResolvedEnvironment(Vec<(String, Zeroizing<String>)>);

struct LeaseSet {
    _files: Vec<File>,
}

impl LeaseSet {
    fn acquire(paths: &[PathBuf]) -> Result<Self> {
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
                .mode(0o600);
            let file = options
                .open(path)
                .with_context(|| format!("open exclusive lock {}", path.display()))?;
            file.try_lock_exclusive()
                .with_context(|| format!("exclusive lock is already owned: {}", path.display()))?;
            files.push(file);
        }
        Ok(Self { _files: files })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestPolicy {
    expects_response: bool,
    replay_safe: bool,
}

impl RequestPolicy {
    const READ_ONLY: Self = Self {
        expects_response: true,
        replay_safe: true,
    };
    const MUTATING: Self = Self {
        expects_response: true,
        replay_safe: false,
    };
    const REPLAYABLE_NOTIFICATION: Self = Self {
        expects_response: false,
        replay_safe: true,
    };
    const NON_REPLAYABLE_NOTIFICATION: Self = Self {
        expects_response: false,
        replay_safe: false,
    };
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientBootstrap {
    initialize: Option<Value>,
    initialized: Option<Value>,
}

#[derive(Clone, Default)]
struct ProtocolState {
    initialize_request: Option<Value>,
    initialize_response: Option<Value>,
    initialized_notification: Option<Value>,
    tools_list_response: Option<Value>,
    read_only_tools: HashSet<String>,
}

impl ProtocolState {
    fn bootstrap(&self) -> ClientBootstrap {
        ClientBootstrap {
            initialize: self.initialize_request.clone(),
            initialized: self.initialized_notification.clone(),
        }
    }
}

#[derive(Default)]
struct BrokerCache {
    initialize_response: Option<Value>,
    initialized_notification: Option<Value>,
    tools_list_response: Option<Value>,
    read_only_tools: HashSet<String>,
}

impl BrokerCache {
    fn update_from(&mut self, state: &ProtocolState) {
        if state.initialize_response.is_some() {
            self.initialize_response = state.initialize_response.clone();
        }
        if state.initialized_notification.is_some() {
            self.initialized_notification = state.initialized_notification.clone();
        }
        // Always propagate tool-catalog clears fail-closed so a failed refresh
        // or timeout recycle never leaves stale pre-restart permissions cached.
        self.tools_list_response = state.tools_list_response.clone();
        self.read_only_tools = state.read_only_tools.clone();
    }
}

struct ParsedRequest {
    id: Value,
    method: String,
    tool_name: Option<String>,
}

struct BackendExchange {
    notifications: Vec<Value>,
    response: Option<Value>,
}

struct BackendProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl BackendProcess {
    async fn spawn(config: &SupervisorConfig) -> Result<Self> {
        let environment = resolve_environment(&config.environment).await?;
        let mut command = Command::new(&config.backend.executable);
        command
            .args(&config.backend.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(cwd) = &config.backend.cwd {
            command.current_dir(cwd);
        }
        if config.environment.clear {
            command.env_clear();
        }
        for (key, value) in &environment.0 {
            command.env(key, value.as_str());
        }
        let mut child = command.spawn().context("spawn supervised MCP backend")?;
        let stdin = child
            .stdin
            .take()
            .context("supervised MCP backend stdin is unavailable")?;
        let stdout = child
            .stdout
            .take()
            .context("supervised MCP backend stdout is unavailable")?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    async fn exchange(
        &mut self,
        request: &Value,
        policy: RequestPolicy,
        request_id: &Value,
    ) -> Result<BackendExchange> {
        let raw_request = serde_json::to_vec(request).context("serialize backend request")?;
        self.stdin
            .write_all(&raw_request)
            .await
            .context("write request to supervised MCP backend")?;
        self.stdin
            .write_all(b"\n")
            .await
            .context("terminate supervised MCP backend request")?;
        self.stdin
            .flush()
            .await
            .context("flush supervised MCP backend request")?;

        if !policy.expects_response {
            return Ok(BackendExchange {
                notifications: Vec::new(),
                response: None,
            });
        }

        let mut notifications = Vec::new();
        loop {
            let line = read_bounded_line(&mut self.stdout, MAX_BROKER_FRAME_BYTES)
                .await
                .context("read supervised MCP backend response")?
                .context("supervised MCP backend closed stdout before responding")?;
            let raw = line.trim_end_matches(['\r', '\n']);
            let value: Value =
                serde_json::from_str(raw).context("backend emitted non-JSON stdout")?;
            if value.get("id") == Some(request_id) {
                validate_backend_response(&value, request_id)?;
                return Ok(BackendExchange {
                    notifications,
                    response: Some(value),
                });
            }
            if value.get("id").is_none() && value.get("method").and_then(Value::as_str).is_some() {
                notifications.push(value);
                continue;
            }
            bail!(
                "backend emitted an unexpected response or server request while a client request was pending"
            );
        }
    }

    async fn stop(mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.start_kill();
        }
        let _ = timeout(BACKEND_SHUTDOWN_TIMEOUT, self.child.wait()).await;
    }
}

struct Runtime {
    config: SupervisorConfig,
    backend: Option<BackendProcess>,
    state: ProtocolState,
    next_backend_id: u64,
}

impl Runtime {
    fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            backend: None,
            state: ProtocolState::default(),
            next_backend_id: 1,
        }
    }

    fn adopt_bootstrap(&mut self, bootstrap: &ClientBootstrap) -> Result<()> {
        validate_bootstrap(bootstrap)?;
        if let Some(initialize) = &bootstrap.initialize {
            let initialize = self.canonical_initialize_request(initialize)?;
            if self.state.initialize_request.is_none() {
                self.state.initialize_request = Some(initialize);
            }
        }
        if let Some(initialized) = &bootstrap.initialized
            && self.state.initialized_notification.is_none()
        {
            self.state.initialized_notification = Some(initialized.clone());
        }
        Ok(())
    }

    async fn handle(&mut self, request: Value) -> Vec<Value> {
        let parsed = match parse_request(&request) {
            Ok(parsed) => parsed,
            Err(error) => {
                return vec![json_rpc_error_value(
                    &Value::Null,
                    -32_700,
                    format!("invalid JSON-RPC request: {error}"),
                )];
            }
        };

        let backend_request = if parsed.method == "initialize" {
            match self.canonical_initialize_request(&request) {
                Ok(request) => request,
                Err(error) => {
                    return vec![json_rpc_error_value(
                        &parsed.id,
                        -32_602,
                        format!("invalid initialize request: {error}"),
                    )];
                }
            }
        } else {
            request.clone()
        };

        if parsed.method == "initialize"
            && let Some(cached) = &self.state.initialize_response
        {
            return vec![response_with_id(cached.clone(), &parsed.id)];
        }

        if parsed.method == "notifications/initialized"
            && self.state.initialized_notification.is_some()
        {
            return Vec::new();
        }

        if self.backend.is_none()
            && parsed.method != "initialize"
            && self.state.initialize_response.is_none()
        {
            let client_initialized =
                (parsed.method == "notifications/initialized").then_some(&request);
            if let Err(error) = self.start_backend(true, client_initialized).await {
                warn!(
                    method = %parsed.method,
                    tool = parsed.tool_name.as_deref().unwrap_or(""),
                    error = %error,
                    "MCP backend failed during cold bootstrap; preserving client transport"
                );
                return if !parsed.id.is_null() {
                    vec![json_rpc_error_value(
                        &parsed.id,
                        SUPERVISOR_BACKEND_ERROR,
                        "The MCP backend failed to initialize for a cold request. The client transport remains active; retry the request.",
                    )]
                } else {
                    Vec::new()
                };
            }
            if parsed.method == "notifications/initialized" {
                return Vec::new();
            }
        }

        let mut policy = classify_request(&parsed, &self.state);
        if self.config.policy.deny_non_read_only_tools
            && parsed.method == "tools/call"
            && !policy.replay_safe
            && self.backend.is_some()
        {
            return vec![json_rpc_error_value(
                &parsed.id,
                SUPERVISOR_POLICY_ERROR,
                "This MCP generation is in read-only cutover mode; the requested tool was not advertised as read-only.",
            )];
        }

        let mut max_attempts = if policy.replay_safe { 2 } else { 1 };
        let mut attempt = 0;
        while attempt < max_attempts {
            if self.backend.is_none() {
                let replay_bootstrap = parsed.method != "initialize";
                if let Err(error) = self.start_backend(replay_bootstrap, None).await {
                    warn!(
                        attempt,
                        method = %parsed.method,
                        tool = parsed.tool_name.as_deref().unwrap_or(""),
                        replay_safe = policy.replay_safe,
                        error = %error,
                        "MCP backend failed to start; preserving client transport"
                    );
                    attempt += 1;
                    continue;
                }
                // Always re-evaluate permissions against the newly bootstrapped
                // backend generation (for BOTH attempt == 0 and attempt > 0) so
                // stale pre-crash read-only grants can never survive into gen N+1.
                policy = classify_request(&parsed, &self.state);
                max_attempts = if policy.replay_safe { 2 } else { 1 };
                if self.config.policy.deny_non_read_only_tools
                    && parsed.method == "tools/call"
                    && !policy.replay_safe
                {
                    return vec![json_rpc_error_value(
                        &parsed.id,
                        SUPERVISOR_POLICY_ERROR,
                        "After backend restart, the requested tool is no longer advertised as read-only and was blocked.",
                    )];
                }
                if attempt > 0 && !policy.replay_safe {
                    return vec![json_rpc_error_value(
                        &parsed.id,
                        SUPERVISOR_BACKEND_ERROR,
                        "The MCP backend restarted, and the tool is no longer verified as read-only in the new catalog; the request was not replayed.",
                    )];
                }
            }
            match self.exchange_once(&backend_request, &parsed, policy).await {
                Ok(mut exchange) => {
                    let catalog_invalidated = exchange.notifications.iter().any(|note| {
                        note.get("method").and_then(Value::as_str)
                            == Some("notifications/tools/list_changed")
                    });
                    if catalog_invalidated {
                        self.state.read_only_tools.clear();
                        self.state.tools_list_response = None;
                    }
                    if let Some(mut response) = exchange.response.take() {
                        response = response_with_id(response, &parsed.id);
                        update_protocol_state(
                            &mut self.state,
                            &backend_request,
                            &parsed,
                            &response,
                        );
                        exchange.notifications.push(response);
                    } else if parsed.method == "notifications/initialized" {
                        self.state.initialized_notification = Some(request.clone());
                    }
                    return exchange.notifications;
                }
                Err(error) => {
                    warn!(
                        attempt,
                        method = %parsed.method,
                        tool = parsed.tool_name.as_deref().unwrap_or(""),
                        replay_safe = policy.replay_safe,
                        error = %error,
                        "MCP backend ended; preserving client transport"
                    );
                    if let Some(process) = self.backend.take() {
                        process.stop().await;
                    }
                    // Fail closed immediately on crash: never keep pre-crash tool
                    // catalog or read-only grants cached while backend is dead.
                    self.state.read_only_tools.clear();
                    self.state.tools_list_response = None;
                }
            }
            attempt += 1;
        }

        if policy.expects_response {
            let message = if policy.replay_safe {
                "The MCP backend was restarted, but the read-only request did not complete after one safe replay. The client transport remains active; retry the same read-only request."
            } else {
                "The MCP backend ended before returning a receipt. The operation outcome is unknown and was not replayed. Inspect canonical state before retrying; the client transport remains active."
            };
            vec![json_rpc_error_value(
                &parsed.id,
                SUPERVISOR_BACKEND_ERROR,
                message,
            )]
        } else {
            Vec::new()
        }
    }

    async fn exchange_once(
        &mut self,
        request: &Value,
        parsed: &ParsedRequest,
        policy: RequestPolicy,
    ) -> Result<BackendExchange> {
        if self.backend.is_none() {
            let replay_bootstrap = parsed.method != "initialize";
            self.start_backend(replay_bootstrap, None).await?;
        }

        let backend_id = if policy.expects_response {
            self.allocate_backend_id()
        } else {
            Value::Null
        };
        let backend_request =
            request_with_id(request.clone(), &backend_id, policy.expects_response);
        self.backend
            .as_mut()
            .context("supervised backend was not started")?
            .exchange(&backend_request, policy, &backend_id)
            .await
    }

    async fn start_backend(
        &mut self,
        replay_bootstrap: bool,
        client_initialized: Option<&Value>,
    ) -> Result<()> {
        let mut process = BackendProcess::spawn(&self.config).await?;
        if replay_bootstrap
            && let Err(error) = self
                .replay_bootstrap(&mut process, client_initialized)
                .await
        {
            process.stop().await;
            return Err(error);
        }
        self.backend = Some(process);
        Ok(())
    }

    async fn replay_bootstrap(
        &mut self,
        process: &mut BackendProcess,
        client_initialized: Option<&Value>,
    ) -> Result<()> {
        // Clear any prior generation's tool catalog before bootstrap begins so
        // an early failure in `initialize` or `notifications/initialized` still
        // leaves permissions fail-closed.
        self.state.read_only_tools.clear();
        self.state.tools_list_response = None;
        let initialize = self.state.initialize_request.clone().unwrap_or_else(|| {
            let protocol_version = self
                .config
                .backend
                .protocol_version
                .as_deref()
                .unwrap_or("2025-06-18");
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": protocol_version,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "mcp-stdio-supervisor",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            })
        });
        let id = self.allocate_backend_id();
        let initialize_for_backend = request_with_id(initialize.clone(), &id, true);
        let exchange = process
            .exchange(&initialize_for_backend, RequestPolicy::READ_ONLY, &id)
            .await?;
        let response = exchange
            .response
            .context("backend initialization returned no response")?;
        anyhow::ensure!(
            response.get("error").is_none(),
            "backend rejected replayed initialization"
        );
        self.state.initialize_request =
            Some(initialize_request_for_response(&initialize, &response));
        self.state.initialize_response = Some(response);
        let initialized = client_initialized
            .cloned()
            .or_else(|| self.state.initialized_notification.clone())
            .unwrap_or_else(|| {
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {}
                })
            });
        let _ = process
            .exchange(
                &request_with_id(initialized.clone(), &Value::Null, false),
                RequestPolicy::REPLAYABLE_NOTIFICATION,
                &Value::Null,
            )
            .await?;
        if self.state.initialized_notification.is_none() {
            self.state.initialized_notification = Some(initialized);
        }
        let tools_id = self.allocate_backend_id();
        let tools_request = json!({
            "jsonrpc": "2.0",
            "id": tools_id,
            "method": "tools/list",
            "params": {}
        });
        match process
            .exchange(&tools_request, RequestPolicy::READ_ONLY, &tools_id)
            .await
        {
            Ok(tools_exchange)
                if tools_exchange
                    .response
                    .as_ref()
                    .is_some_and(|resp| resp.get("error").is_none()) =>
            {
                let tools_response = tools_exchange.response.expect("checked above");
                self.state.read_only_tools = read_only_tools(&tools_response);
                self.state.tools_list_response = Some(tools_response);
                info!(
                    count = self.state.read_only_tools.len(),
                    "refreshed replay-safe MCP tool catalog during backend bootstrap"
                );
            }
            Ok(_) => {
                // Backend returned an error response or no result for tools/list;
                // clear cached read-only permissions fail-closed.
                self.state.read_only_tools.clear();
                self.state.tools_list_response = None;
            }
            Err(error) => {
                // Transport/pipe error during bootstrap means the backend process is unhealthy;
                // clear stale permissions fail-closed and fail bootstrap so the broken child is stopped.
                self.state.read_only_tools.clear();
                self.state.tools_list_response = None;
                return Err(error).context("refresh tools/list during backend bootstrap");
            }
        }
        Ok(())
    }

    fn canonical_initialize_request(&self, request: &Value) -> Result<Value> {
        let requested_version = initialize_protocol_version(request)?;
        let canonical_version = self
            .config
            .backend
            .protocol_version
            .as_deref()
            .or_else(|| negotiated_protocol_version(self.state.initialize_response.as_ref()))
            .or_else(|| {
                self.state
                    .initialize_request
                    .as_ref()
                    .and_then(|request| initialize_protocol_version(request).ok())
            })
            .unwrap_or(requested_version);
        Ok(initialize_request_with_protocol_version(
            request.clone(),
            canonical_version,
        ))
    }

    fn allocate_backend_id(&mut self) -> Value {
        let id = self.next_backend_id;
        self.next_backend_id = self.next_backend_id.wrapping_add(1).max(1);
        json!(format!("mcp-stdio-supervisor-{id}"))
    }

    async fn stop(&mut self) {
        if let Some(process) = self.backend.take() {
            process.stop().await;
        }
    }

    fn detached_daemon_pid_file(&self) -> Option<PathBuf> {
        self.config.backend.detached_daemon_pid_file.clone()
    }

    fn detached_daemon_markers(&self) -> Vec<String> {
        let mut markers = Vec::new();
        let mut push_basename = |candidate: &str, filter_generic: bool| {
            let trimmed = candidate.trim();
            if trimmed.is_empty() || trimmed.ends_with(".conf") || trimmed.ends_with(".json") {
                return;
            }
            if let Some(name) = Path::new(trimmed).file_name().and_then(|s| s.to_str())
                && !name.is_empty()
                && (!filter_generic || !is_generic_wrapper_or_interpreter(name))
                && !markers.iter().any(|m| m == name)
            {
                markers.push(name.to_string());
            }
        };

        if !self.config.backend.detached_daemon_markers.is_empty() {
            for marker in &self.config.backend.detached_daemon_markers {
                push_basename(marker, false);
            }
            if markers.is_empty() {
                warn!(
                    "configured detached_daemon_markers filtered to empty; detached recycling disabled"
                );
            }
            return markers;
        }
        if let Some(exec) = self.config.backend.executable.to_str() {
            push_basename(exec, true);
        }
        for arg in &self.config.backend.args {
            if arg.contains('/') {
                push_basename(arg, true);
            }
        }
        markers
    }

    /// Terminates a wedged detached shared backend daemon (e.g. a background
    /// session daemon tracked via `daemon.lock`) after verifying
    /// `/proc/<pid>/cmdline` argv basenames and `/proc/<pid>/stat` start time
    /// against expected backend executable markers so an unrelated recycled OS
    /// PID is never signalled.
    async fn recycle_detached_daemon(&self) -> bool {
        let Some(pid_file) = self.detached_daemon_pid_file() else {
            return false;
        };
        let markers = self.detached_daemon_markers();
        if markers.is_empty() {
            return false;
        }
        let pid_file_for_read = pid_file.clone();
        let markers_for_read = markers.clone();
        let inspected = tokio::task::spawn_blocking(move || {
            let pid = read_bounded_pid_file(&pid_file_for_read)?;
            let proc_identity = inspect_proc_identity(pid, &markers_for_read)?;
            Some((pid, proc_identity))
        })
        .await
        .ok()
        .flatten();

        let Some((pid, original_starttime)) = inspected else {
            warn!(
                pid_file = %pid_file.display(),
                "refusing to signal detached daemon PID: missing, non-regular file, or /proc cmdline does not match backend markers"
            );
            return false;
        };

        warn!(
            detached_daemon_pid = pid,
            pid_file = %pid_file.display(),
            "recycling wedged detached backend daemon after request deadline timeout"
        );
        let term_ok = send_signal_to_pid(pid, "-TERM").await;
        if !term_ok {
            warn!(
                detached_daemon_pid = pid,
                "failed to deliver SIGTERM to detached backend daemon"
            );
        }

        let wait_deadline = Instant::now() + BACKEND_SHUTDOWN_TIMEOUT;
        while Instant::now() < wait_deadline {
            let markers_poll = markers.clone();
            let still_same_live = tokio::task::spawn_blocking(move || {
                proc_matches_identity(pid, original_starttime, &markers_poll)
            })
            .await
            .unwrap_or(true);
            if !still_same_live {
                return true;
            }
            sleep(Duration::from_millis(50)).await;
        }

        // Re-verify process start time and cmdline before escalating to SIGKILL
        // to prevent killing a recycled OS PID.
        let markers_verify = markers.clone();
        let still_same_live = tokio::task::spawn_blocking(move || {
            proc_matches_identity(pid, original_starttime, &markers_verify)
        })
        .await
        .unwrap_or(true);
        if still_same_live {
            warn!(
                detached_daemon_pid = pid,
                pid_file = %pid_file.display(),
                "detached backend daemon survived SIGTERM; escalating to SIGKILL"
            );
            let kill_ok = send_signal_to_pid(pid, "-KILL").await;
            if !kill_ok {
                warn!(
                    detached_daemon_pid = pid,
                    "failed to deliver SIGKILL to detached backend daemon"
                );
                return false;
            }
            let kill_deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < kill_deadline {
                let markers_kill = markers.clone();
                let alive = tokio::task::spawn_blocking(move || {
                    proc_matches_identity(pid, original_starttime, &markers_kill)
                })
                .await
                .unwrap_or(true);
                if !alive {
                    return true;
                }
                sleep(Duration::from_millis(25)).await;
            }
            warn!(
                detached_daemon_pid = pid,
                "detached backend daemon did not exit within SIGKILL grace window"
            );
            return false;
        }
        true
    }
}

struct BrokerRuntime {
    runtime: Mutex<Runtime>,
    cache: RwLock<BrokerCache>,
}

/// Backstop for one serialized backend exchange.
///
/// Backends that own internal actuation timeouts should bound their own calls
/// and return durable unknown outcomes, so this deadline only fires for a
/// genuinely wedged backend. Overridable via environment variable for tests
/// and custom deployments.
fn request_deadline_secs() -> u64 {
    std::env::var("MCP_SUPERVISOR_REQUEST_DEADLINE_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_REQUEST_DEADLINE_SECS)
}

fn read_only_request_deadline_secs() -> u64 {
    let mutating_ceiling = request_deadline_secs();
    std::env::var("MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS)
        .min(mutating_ceiling)
}

impl BrokerRuntime {
    fn new(config: SupervisorConfig) -> Self {
        Self {
            runtime: Mutex::new(Runtime::new(config)),
            cache: RwLock::new(BrokerCache::default()),
        }
    }
    async fn handle(&self, bootstrap: &ClientBootstrap, request: Value) -> Vec<Value> {
        let request_id = request.get("id").cloned().unwrap_or(Value::Null);
        let request_method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>")
            .to_string();
        if let Err(error) = validate_bootstrap(bootstrap) {
            return vec![json_rpc_error_value(
                &request_id,
                SUPERVISOR_PROTOCOL_ERROR,
                format!("client bootstrap was rejected: {error}"),
            )];
        }

        if let Some(messages) = self.fast_path(&request).await {
            return messages;
        }

        let mut runtime = self.runtime.lock().await;
        if let Err(error) = runtime.adopt_bootstrap(bootstrap) {
            return vec![json_rpc_error_value(
                &request_id,
                SUPERVISOR_PROTOCOL_ERROR,
                format!("client bootstrap was rejected: {error}"),
            )];
        }
        // Every client request is serialized behind this one backend, so an
        // exchange that never returns freezes the whole tooling surface: reads,
        // probes, and health checks queue behind it with no answer. A deadline
        // turns silence into a transport error the caller can act on, and a
        // backend that blew the deadline cannot serve anything else, so it (and
        // any detached shared daemon it fronts) is replaced.
        // A mutating call may have reached the backend before the deadline: the
        // backend is killed, so the effect can no longer be observed here. The
        // caller must be told the outcome is unproven and must not resend it as
        // if nothing had happened.
        let mutating = self.is_mutating_call(&request).await;
        let deadline = Duration::from_secs(if mutating {
            request_deadline_secs()
        } else {
            read_only_request_deadline_secs()
        });
        let messages = match timeout(deadline, runtime.handle(request)).await {
            Ok(messages) => messages,
            Err(_) => {
                warn!(
                    method = %request_method,
                    mutating,
                    deadline_seconds = deadline.as_secs(),
                    "supervised MCP backend request exceeded deadline; recycling backend"
                );
                runtime.stop().await;
                runtime.state.read_only_tools.clear();
                runtime.state.tools_list_response = None;
                let recycled_detached = runtime.recycle_detached_daemon().await;
                self.cache.write().await.update_from(&runtime.state);
                let suffix = if recycled_detached {
                    "and the detached backend daemon were restarted"
                } else {
                    "was restarted"
                };
                let message = if mutating {
                    format!(
                        "supervised MCP backend did not answer within {}s. The operation outcome is unknown: the effect may already be applied, so inspect canonical state before retrying. The abandoned request was not replayed and the backend {suffix}.",
                        deadline.as_secs()
                    )
                } else {
                    format!(
                        "supervised MCP backend did not answer within {}s; the read was abandoned and the backend {suffix}",
                        deadline.as_secs()
                    )
                };
                return vec![json_rpc_error_value(
                    &request_id,
                    SUPERVISOR_BACKEND_ERROR,
                    message,
                )];
            }
        };
        self.cache.write().await.update_from(&runtime.state);
        messages
    }

    /// Mirrors `classify_request` for deadline and timeout wording:
    /// protocol read-only methods and notifications/initialized use the fast
    /// read-only ceiling; `tools/call` is read-only iff the cached catalog
    /// explicitly marks the tool read-only (`readOnlyHint` or `read_only_hint`);
    /// all uncatalogued or custom methods fail closed as mutating.
    async fn is_mutating_call(&self, request: &Value) -> bool {
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            return true;
        };
        if method == "notifications/initialized" || is_always_read_only_method(method) {
            return false;
        }
        if method != "tools/call" {
            return true;
        }
        let name = request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cache = self.cache.read().await;
        !cache.read_only_tools.contains(name)
    }

    async fn fast_path(&self, request: &Value) -> Option<Vec<Value>> {
        let parsed = parse_request(request).ok()?;
        let cache = self.cache.read().await;
        match parsed.method.as_str() {
            "initialize" => {
                initialize_protocol_version(request).ok()?;
                let response = cache.initialize_response.as_ref()?;
                Some(vec![response_with_id(response.clone(), &parsed.id)])
            }
            "notifications/initialized" if cache.initialized_notification.is_some() => {
                Some(Vec::new())
            }
            "tools/list" => {
                let response = cache.tools_list_response.as_ref()?;
                Some(vec![response_with_id(response.clone(), &parsed.id)])
            }
            _ => None,
        }
    }

    async fn stop(&self) {
        self.runtime.lock().await.stop().await;
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerRequest {
    version: u32,
    bootstrap: ClientBootstrap,
    request: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerResponse {
    version: u32,
    messages: Vec<Value>,
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.0).is_ok_and(|metadata| metadata.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "mcp_stdio_supervisor=info,warn".to_string()),
        )
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    if let Some(address) = args.http {
        validate_http_bind_addr(address)?;
    }
    let config = load_config(&args.config)?;
    if args.check {
        let _environment = resolve_environment(&config.environment).await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "ready",
                "config_version": config.version,
                "backend": config.backend.executable,
                "backend_args": config.backend.args.len(),
                "backend_protocol_version": config.backend.protocol_version,
                "exclusive_locks": config.exclusive_locks.len(),
                "dotenv_sources": config.environment.dotenv.len(),
                "sops_sources": config.environment.sops.len(),
                "deny_non_read_only_tools": config.policy.deny_non_read_only_tools,
                "broker": config.broker.as_ref().map(|broker| json!({
                    "socket_path": broker.socket_path,
                    "systemd_unit": broker.systemd_unit,
                    "http_auth_enabled": broker.http_auth_token_file.is_some(),
                }))
            }))?
        );
        return Ok(());
    }

    if args.daemon {
        return run_broker_daemon(config, args.http, args.http_auth_token_file).await;
    }
    if args.client {
        return run_broker_client(config).await;
    }

    let _leases = LeaseSet::acquire(&config.exclusive_locks)?;
    run_direct_stdio(config).await
}

fn load_config(path: &Path) -> Result<SupervisorConfig> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect supervisor config {}", path.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "supervisor config must be a regular file"
    );
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "supervisor config must not be a symlink"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "supervisor config must be owner-only (0600)"
    );
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read supervisor config {}", path.display()))?;
    let config: SupervisorConfig = serde_json::from_str(&raw)
        .with_context(|| format!("parse supervisor config {}", path.display()))?;
    validate_config(&config)?;
    Ok(config)
}

fn validate_config(config: &SupervisorConfig) -> Result<()> {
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
            let _ = load_http_auth_token(token_file)?;
        }
    }
    Ok(())
}

fn load_http_auth_token(path: &Path) -> Result<Zeroizing<String>> {
    anyhow::ensure!(
        path.is_absolute(),
        "HTTP auth token file path must be absolute"
    );
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect HTTP auth token file {}", path.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "HTTP auth token file must be a regular file"
    );
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "HTTP auth token file must not be a symlink"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "HTTP auth token file must be owner-only (0600)"
    );
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("read HTTP auth token file {}", path.display()))?,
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

fn validate_private_source(path: &Path, label: &str) -> Result<()> {
    anyhow::ensure!(path.is_absolute(), "{label} path must be absolute");
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect {label} {}", path.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "{label} must be a regular file"
    );
    anyhow::ensure!(
        !metadata.file_type().is_symlink(),
        "{label} must not be a symlink"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "{label} must be owner-only (0600)"
    );
    Ok(())
}

fn validate_lock_path(path: &Path, label: &str) -> Result<()> {
    anyhow::ensure!(path.is_absolute(), "{label} path must be absolute");
    let parent = path.parent().context("lock path has no parent")?;
    anyhow::ensure!(
        parent.is_dir(),
        "{label} parent must be an existing directory"
    );
    Ok(())
}

fn validate_socket_path(path: &Path) -> Result<()> {
    anyhow::ensure!(path.is_absolute(), "broker socket path must be absolute");
    let parent = path.parent().context("broker socket path has no parent")?;
    let metadata = std::fs::symlink_metadata(parent)
        .with_context(|| format!("inspect broker socket parent {}", parent.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "broker socket parent must be a directory"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "broker socket parent must be owner-only (0700)"
    );
    Ok(())
}

fn validate_env_key(key: &str) -> Result<()> {
    anyhow::ensure!(!key.is_empty(), "environment key must not be empty");
    anyhow::ensure!(
        key.bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'),
        "environment key must contain only ASCII uppercase letters, digits, and underscores: {key}"
    );
    Ok(())
}

fn looks_secret_bearing(key: &str) -> bool {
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

async fn resolve_environment(config: &EnvironmentConfig) -> Result<ResolvedEnvironment> {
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
        validate_private_source(&source.path, "dotenv source")?;
        let selected = source.keys.iter().cloned().collect::<HashSet<_>>();
        let mut found = HashSet::new();
        for item in dotenvy::from_path_iter(&source.path)
            .with_context(|| format!("open dotenv source {}", source.path.display()))?
        {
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
        validate_private_source(&source.path, "SOPS source")?;
        let extraction = format!("[\"{}\"]", source.key);
        let output = Command::new("sops")
            .arg("--decrypt")
            .arg("--extract")
            .arg(extraction)
            .arg(&source.path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .with_context(|| format!("run SOPS for {}", source.path.display()))?;
        anyhow::ensure!(
            output.status.success(),
            "SOPS could not resolve {} from {}",
            source.key,
            source.path.display()
        );
        let value =
            Zeroizing::new(String::from_utf8(output.stdout).context("SOPS output is not UTF-8")?);
        let value = Zeroizing::new(value.trim().to_string());
        anyhow::ensure!(
            !value.is_empty(),
            "SOPS key {} resolved to an empty value",
            source.key
        );
        values.insert(source.env.clone(), value);
    }
    Ok(ResolvedEnvironment(values.into_iter().collect()))
}

async fn run_direct_stdio(config: SupervisorConfig) -> Result<()> {
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = BufWriter::new(tokio::io::stdout());
    let mut runtime = Runtime::new(config);
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("register SIGTERM handler")?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("register SIGINT handler")?;

    loop {
        let line = tokio::select! {
            _ = terminate.recv() => {
                info!("SIGTERM received in direct stdio mode; stopping backend");
                let _ = timeout(SHUTDOWN_DEADLINE, runtime.stop()).await;
                return Ok(());
            }
            _ = interrupt.recv() => {
                info!("SIGINT received in direct stdio mode; stopping backend");
                let _ = timeout(SHUTDOWN_DEADLINE, runtime.stop()).await;
                return Ok(());
            }
            res = read_bounded_line(&mut stdin, MAX_BROKER_FRAME_BYTES) => {
                res.context("read supervisor stdin")?
            }
        };
        let Some(line) = line else {
            let _ = timeout(SHUTDOWN_DEADLINE, runtime.stop()).await;
            return Ok(());
        };
        let raw = line.trim_end_matches(['\r', '\n']);
        if raw.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(raw) {
            Ok(request) => request,
            Err(error) => {
                write_json_line(
                    &mut stdout,
                    &json_rpc_error_value(
                        &Value::Null,
                        -32_700,
                        format!("invalid JSON-RPC request: {error}"),
                    ),
                )
                .await?;
                continue;
            }
        };
        let request_id = request.get("id").cloned().unwrap_or(Value::Null);
        let parsed = parse_request(&request).ok();
        let mutating = parsed
            .as_ref()
            .is_none_or(|p| !classify_request(p, &runtime.state).replay_safe);
        let deadline = Duration::from_secs(if mutating {
            request_deadline_secs()
        } else {
            read_only_request_deadline_secs()
        });
        let outcome = tokio::select! {
            _ = terminate.recv() => {
                info!("SIGTERM received during in-flight direct stdio request; stopping backend");
                let _ = timeout(SHUTDOWN_DEADLINE, runtime.stop()).await;
                return Ok(());
            }
            _ = interrupt.recv() => {
                info!("SIGINT received during in-flight direct stdio request; stopping backend");
                let _ = timeout(SHUTDOWN_DEADLINE, runtime.stop()).await;
                return Ok(());
            }
            res = timeout(deadline, runtime.handle(request)) => res,
        };
        let messages = match outcome {
            Ok(messages) => messages,
            Err(_) => {
                warn!(
                    mutating,
                    deadline_seconds = deadline.as_secs(),
                    "direct stdio MCP backend request exceeded deadline; recycling backend"
                );
                runtime.stop().await;
                runtime.state.read_only_tools.clear();
                runtime.state.tools_list_response = None;
                let recycled_detached = runtime.recycle_detached_daemon().await;
                let suffix = if recycled_detached {
                    "and the detached backend daemon were restarted"
                } else {
                    "was restarted"
                };
                let message = if mutating {
                    format!(
                        "supervised MCP backend did not answer within {}s. The operation outcome is unknown: the effect may already be applied, so inspect canonical state before retrying. The abandoned request was not replayed and the backend {suffix}.",
                        deadline.as_secs()
                    )
                } else {
                    format!(
                        "supervised MCP backend did not answer within {}s; the read was abandoned and the backend {suffix}",
                        deadline.as_secs()
                    )
                };
                vec![json_rpc_error_value(
                    &request_id,
                    SUPERVISOR_BACKEND_ERROR,
                    message,
                )]
            }
        };
        for message in messages {
            write_json_line(&mut stdout, &message).await?;
        }
    }
}

async fn run_broker_daemon(
    config: SupervisorConfig,
    http_address: Option<SocketAddr>,
    cli_http_auth_token_file: Option<PathBuf>,
) -> Result<()> {
    let broker = config
        .broker
        .clone()
        .context("--daemon requires a broker configuration")?;
    let http_auth_token_file =
        cli_http_auth_token_file.or_else(|| broker.http_auth_token_file.clone());
    let http_auth_token = match (&http_address, &http_auth_token_file) {
        (Some(_), Some(path)) => Some(Arc::new(load_http_auth_token(path)?)),
        _ => None,
    };
    let mut lease_paths = Vec::with_capacity(config.exclusive_locks.len().saturating_add(1));
    lease_paths.push(broker.lock_path.clone());
    lease_paths.extend(config.exclusive_locks.iter().cloned());
    let _leases = LeaseSet::acquire(&lease_paths)?;

    if let Ok(metadata) = std::fs::symlink_metadata(&broker.socket_path) {
        anyhow::ensure!(
            metadata.file_type().is_socket(),
            "broker socket path exists and is not a socket"
        );
        if UnixStream::connect(&broker.socket_path).await.is_ok() {
            bail!("broker socket already has a live owner");
        }
        std::fs::remove_file(&broker.socket_path).with_context(|| {
            format!(
                "remove stale broker socket {}",
                broker.socket_path.display()
            )
        })?;
    }

    let listener = UnixListener::bind(&broker.socket_path)
        .with_context(|| format!("bind broker socket {}", broker.socket_path.display()))?;
    std::fs::set_permissions(&broker.socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("secure broker socket {}", broker.socket_path.display()))?;
    let _socket_guard = SocketGuard(broker.socket_path.clone());
    let http_listener = if let Some(address) = http_address {
        validate_http_bind_addr(address).map_err(|error| anyhow::anyhow!(error))?;
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("bind HTTP listener {address}"))?;
        let bound_addr = listener.local_addr()?;
        info!(
            http = %bound_addr,
            auth_enabled = http_auth_token.is_some(),
            "shared MCP HTTP facade is ready"
        );
        Some((listener, bound_addr.port()))
    } else {
        None
    };
    let runtime = Arc::new(BrokerRuntime::new(config));
    info!(socket = %broker.socket_path.display(), "shared MCP broker is ready");
    let http_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("register SIGTERM handler")?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("register SIGINT handler")?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.context("accept broker client")?;
                let runtime = Arc::clone(&runtime);
                tokio::spawn(async move {
                    if let Err(error) = handle_broker_connection(stream, runtime).await {
                        warn!(error = %error, "broker client request failed");
                    }
                });
            }
            accepted = async {
                match &http_listener {
                    Some((listener, bound_port)) => Some((listener.accept().await, *bound_port)),
                    None => std::future::pending().await,
                }
            } => {
                if let Some((accepted, bound_port)) = accepted {
                    let (stream, peer) = accepted.context("accept HTTP client")?;
                    let Ok(permit) = Arc::clone(&http_permits).try_acquire_owned() else {
                        warn!(%peer, "HTTP concurrency limit reached; rejecting connection");
                        drop(stream);
                        continue;
                    };
                    let runtime = Arc::clone(&runtime);
                    let http_auth_token = http_auth_token.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) =
                            handle_http_connection(stream, peer, bound_port, runtime, http_auth_token)
                                .await
                        {
                            warn!(error = %error, "HTTP client request failed");
                        }
                    });
                }
            }
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    // Bounded shutdown: an in-flight backend exchange holds the runtime mutex
    // for as long as the backend stays silent, and a wedged backend never
    // answers. After the deadline the process exits anyway; the dropped child
    // handles reap the backend (kill_on_drop).
    match timeout(SHUTDOWN_DEADLINE, runtime.stop()).await {
        Ok(()) => {}
        Err(_) => warn!(
            deadline_seconds = SHUTDOWN_DEADLINE.as_secs(),
            "shutdown deadline expired while an in-flight request held the backend; exiting anyway"
        ),
    }
    Ok(())
}

async fn read_bounded_line<R>(reader: &mut BufReader<R>, max_bytes: usize) -> Result<Option<String>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let bytes = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut raw)
        .await?;
    if bytes == 0 {
        return Ok(None);
    }
    anyhow::ensure!(raw.len() <= max_bytes, "frame exceeds size limit");
    let line = String::from_utf8(raw).context("frame is not valid UTF-8")?;
    Ok(Some(line))
}

async fn handle_broker_connection(stream: UnixStream, runtime: Arc<BrokerRuntime>) -> Result<()> {
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);
    let line = timeout(
        BROKER_FRAME_READ_TIMEOUT,
        read_bounded_line(&mut reader, MAX_BROKER_FRAME_BYTES),
    )
    .await
    .context("broker request read timed out")??
    .context("broker client disconnected before sending a request")?;
    let envelope: BrokerRequest = serde_json::from_str(line.trim_end_matches(['\r', '\n']))
        .context("parse broker request envelope")?;
    anyhow::ensure!(
        envelope.version == BROKER_PROTOCOL_VERSION,
        "unsupported broker protocol version"
    );

    let messages = runtime.handle(&envelope.bootstrap, envelope.request).await;
    let response = BrokerResponse {
        version: BROKER_PROTOCOL_VERSION,
        messages,
    };
    write_json_line(&mut writer, &serde_json::to_value(response)?).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpStatus {
    Ok,
    Accepted,
    NoContent,
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    RequestTimeout,
    LengthRequired,
    PayloadTooLarge,
    HttpVersionNotSupported,
}

impl HttpStatus {
    fn code(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::Accepted => 202,
            Self::NoContent => 204,
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::RequestTimeout => 408,
            Self::LengthRequired => 411,
            Self::PayloadTooLarge => 413,
            Self::HttpVersionNotSupported => 505,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Accepted => "Accepted",
            Self::NoContent => "No Content",
            Self::BadRequest => "Bad Request",
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not Found",
            Self::MethodNotAllowed => "Method Not Allowed",
            Self::RequestTimeout => "Request Timeout",
            Self::LengthRequired => "Length Required",
            Self::PayloadTooLarge => "Payload Too Large",
            Self::HttpVersionNotSupported => "HTTP Version Not Supported",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpMethod {
    Post,
    Get,
    Delete,
}

struct HttpRequestHead {
    method: HttpMethod,
    target: String,
    host: Option<String>,
    origin: Option<String>,
    authorization: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
    content_type: Option<String>,
}

fn parse_loopback_host_port(raw: &str) -> Option<(&str, Option<u16>)> {
    if raw.is_empty()
        || !raw.bytes().all(|b| (0x21..=0x7E).contains(&b))
        || raw.contains(['@', '/', '?', '#'])
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        if addr != "::1" {
            return None;
        }
        if after.is_empty() {
            return Some(("[::1]", None));
        }
        let port_str = after.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some(("[::1]", Some(port)));
    }
    let (host, port) = match raw.split_once(':') {
        Some((host, port_str)) => {
            if port_str.is_empty()
                || port_str.contains(':')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            (host, Some(port))
        }
        None => (raw, None),
    };
    if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
        Some((host, port))
    } else {
        None
    }
}

/// Rejects DNS-rebinding attacks by requiring an HTTP/1.1 `Host` header whose
/// host is strictly loopback (`127.0.0.1`, `localhost`, or `[::1]`) and whose
/// optional port matches the actual bound listener port.
fn validate_http_host(host: Option<&str>, bound_port: u16) -> std::result::Result<(), HttpStatus> {
    let Some(raw) = host else {
        return Err(HttpStatus::BadRequest);
    };
    let Some((_host, port)) = parse_loopback_host_port(raw) else {
        return Err(HttpStatus::Forbidden);
    };
    if let Some(port) = port
        && port != bound_port
    {
        return Err(HttpStatus::Forbidden);
    }
    Ok(())
}

/// Rejects cross-origin browser requests (`Origin` header present and not a
/// strict loopback `http://127.0.0.1[:bound_port]`, `http://localhost[:bound_port]`,
/// or `http://[::1][:bound_port]` origin; `Origin: null` and mismatched ports,
/// including implicit default port 80 on non-80 listeners, are rejected).
fn validate_http_origin(
    origin: Option<&str>,
    bound_port: u16,
) -> std::result::Result<(), HttpStatus> {
    let Some(raw) = origin else {
        return Ok(());
    };
    if raw.len() < 8
        || !raw.bytes().all(|b| (0x21..=0x7E).contains(&b))
        || raw.contains(['@', '?', '#'])
    {
        return Err(HttpStatus::Forbidden);
    }
    if !raw.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        return Err(HttpStatus::Forbidden);
    }
    let authority = &raw[7..];
    if authority.contains('/') {
        return Err(HttpStatus::Forbidden);
    }
    let Some((_host, port)) = parse_loopback_host_port(authority) else {
        return Err(HttpStatus::Forbidden);
    };
    let effective_port = port.unwrap_or(80);
    if effective_port != bound_port {
        return Err(HttpStatus::Forbidden);
    }
    Ok(())
}

/// Constant-time comparison in `expected.len()` so timing never depends on the
/// attacker-supplied `candidate` length or content.
fn constant_time_eq(candidate: &[u8], expected: &[u8]) -> bool {
    let mut diff = candidate.len() ^ expected.len();
    for (idx, &eb) in expected.iter().enumerate() {
        let cb = if idx < candidate.len() {
            candidate[idx]
        } else {
            0
        };
        diff |= usize::from(cb ^ eb);
    }
    std::hint::black_box(diff) == 0
}

fn validate_bearer_authorization(
    auth_header: Option<&str>,
    expected_token: &str,
) -> std::result::Result<(), HttpStatus> {
    let Some(raw) = auth_header else {
        return Err(HttpStatus::Unauthorized);
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return Err(HttpStatus::Unauthorized);
    };
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || !token.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(HttpStatus::Unauthorized);
    }
    if constant_time_eq(token.as_bytes(), expected_token.as_bytes()) {
        Ok(())
    } else {
        Err(HttpStatus::Unauthorized)
    }
}

async fn handle_http_connection(
    stream: TcpStream,
    peer: SocketAddr,
    bound_port: u16,
    runtime: Arc<BrokerRuntime>,
    http_auth_token: Option<Arc<Zeroizing<String>>>,
) -> Result<()> {
    anyhow::ensure!(peer.ip().is_loopback(), "HTTP client is not loopback");
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);
    let head = match timeout(
        HTTP_HEADER_READ_TIMEOUT,
        read_http_request_head(&mut reader),
    )
    .await
    {
        Ok(Ok(head)) => head,
        Ok(Err(status)) => {
            write_http_response(&mut writer, status, None).await?;
            return Ok(());
        }
        Err(_) => {
            write_http_response(&mut writer, HttpStatus::RequestTimeout, None).await?;
            return Ok(());
        }
    };
    if let Err(status) = validate_http_host(head.host.as_deref(), bound_port) {
        write_http_response(&mut writer, status, None).await?;
        return Ok(());
    }
    if let Err(status) = validate_http_origin(head.origin.as_deref(), bound_port) {
        write_http_response(&mut writer, status, None).await?;
        return Ok(());
    }
    if let Some(expected_token) = &http_auth_token
        && let Err(status) =
            validate_bearer_authorization(head.authorization.as_deref(), expected_token.as_str())
    {
        write_http_response(&mut writer, status, None).await?;
        return Ok(());
    }
    if head.target != "/mcp" {
        write_http_response(&mut writer, HttpStatus::NotFound, None).await?;
        return Ok(());
    }
    match head.method {
        HttpMethod::Get => {
            write_http_response(&mut writer, HttpStatus::MethodNotAllowed, None).await?;
            return Ok(());
        }
        HttpMethod::Delete => {
            write_http_response(&mut writer, HttpStatus::NoContent, None).await?;
            return Ok(());
        }
        HttpMethod::Post => {}
    }
    if head.chunked {
        write_http_response(&mut writer, HttpStatus::BadRequest, None).await?;
        return Ok(());
    }
    let Some(content_length) = head.content_length else {
        write_http_response(&mut writer, HttpStatus::LengthRequired, None).await?;
        return Ok(());
    };
    if content_length > MAX_HTTP_BODY_BYTES {
        write_http_response(&mut writer, HttpStatus::PayloadTooLarge, None).await?;
        return Ok(());
    }
    if !head
        .content_type
        .as_deref()
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        write_http_response(&mut writer, HttpStatus::BadRequest, None).await?;
        return Ok(());
    }
    let mut body = Vec::with_capacity(content_length.min(64 * 1024));
    let read_res = timeout(
        HTTP_BODY_READ_TIMEOUT,
        (&mut reader)
            .take(content_length as u64)
            .read_to_end(&mut body),
    )
    .await;
    match read_res {
        Ok(Ok(_)) if body.len() == content_length => {}
        Err(_) => {
            write_http_response(&mut writer, HttpStatus::RequestTimeout, None).await?;
            return Ok(());
        }
        _ => {
            write_http_response(&mut writer, HttpStatus::BadRequest, None).await?;
            return Ok(());
        }
    }
    let request: Value = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => {
            write_http_response(&mut writer, HttpStatus::BadRequest, None).await?;
            return Ok(());
        }
    };
    let parsed = match parse_request(&request) {
        Ok(parsed) => parsed,
        Err(_) => {
            write_http_response(&mut writer, HttpStatus::BadRequest, None).await?;
            return Ok(());
        }
    };
    if request.get("id").is_none() || parsed.method.starts_with("notifications/") {
        let _ = runtime.handle(&ClientBootstrap::default(), request).await;
        write_http_response(&mut writer, HttpStatus::Accepted, None).await?;
        return Ok(());
    }
    let messages = runtime.handle(&ClientBootstrap::default(), request).await;
    let response = messages
        .iter()
        .find(|message| message.get("id") == Some(&parsed.id))
        .or(messages.first())
        .cloned()
        .unwrap_or_else(|| {
            json_rpc_error_value(
                &parsed.id,
                SUPERVISOR_BACKEND_ERROR,
                "The shared MCP backend returned no receipt. The operation outcome is unknown.",
            )
        });
    let body = serde_json::to_vec(&response).context("serialize HTTP JSON-RPC response")?;
    write_http_response(&mut writer, HttpStatus::Ok, Some(&body)).await
}

async fn read_http_request_head<R>(
    reader: &mut BufReader<R>,
) -> std::result::Result<HttpRequestHead, HttpStatus>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        reader
            .read_exact(&mut byte)
            .await
            .map_err(|_| HttpStatus::BadRequest)?;
        raw.push(byte[0]);
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpStatus::BadRequest);
        }
        if raw.len() >= 4 && raw[raw.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
    }
    let head = String::from_utf8(raw).map_err(|_| HttpStatus::BadRequest)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(HttpStatus::BadRequest)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HttpStatus::BadRequest)?;
    let target = parts.next().ok_or(HttpStatus::BadRequest)?.to_owned();
    let version = parts.next().ok_or(HttpStatus::BadRequest)?;
    if parts.next().is_some() {
        return Err(HttpStatus::BadRequest);
    }
    if method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(HttpStatus::BadRequest);
    }
    if !target.starts_with('/') {
        return Err(HttpStatus::BadRequest);
    }
    let method = match method {
        "POST" => HttpMethod::Post,
        "GET" => HttpMethod::Get,
        "DELETE" => HttpMethod::Delete,
        _ => return Err(HttpStatus::MethodNotAllowed),
    };
    if version != "HTTP/1.1" {
        return Err(HttpStatus::HttpVersionNotSupported);
    }
    let mut host = None;
    let mut origin = None;
    let mut authorization = None;
    let mut content_length = None;
    let mut chunked = false;
    let mut content_type = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(HttpStatus::BadRequest)?;
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(HttpStatus::BadRequest);
        }
        let value = value.trim().to_owned();
        match name.to_ascii_lowercase().as_str() {
            "host" => {
                if host.is_some() {
                    return Err(HttpStatus::BadRequest);
                }
                host = Some(value);
            }
            "origin" => {
                if origin.is_some() {
                    return Err(HttpStatus::Forbidden);
                }
                origin = Some(value);
            }
            "authorization" => {
                if authorization.is_some() {
                    return Err(HttpStatus::Unauthorized);
                }
                authorization = Some(value);
            }
            "content-length" => {
                if content_length.is_some() {
                    return Err(HttpStatus::BadRequest);
                }
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(HttpStatus::BadRequest);
                }
                match value.parse::<usize>() {
                    Ok(length) => content_length = Some(length),
                    Err(_) => return Err(HttpStatus::PayloadTooLarge),
                }
            }
            "transfer-encoding" => {
                if value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                } else {
                    return Err(HttpStatus::BadRequest);
                }
            }
            "content-type" => {
                content_type = Some(value);
            }
            _ => {}
        }
    }
    Ok(HttpRequestHead {
        method,
        target,
        host,
        origin,
        authorization,
        content_length,
        chunked,
        content_type,
    })
}

fn is_http_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

async fn write_http_response<W>(
    writer: &mut BufWriter<W>,
    status: HttpStatus,
    body: Option<&[u8]>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let length = body.map_or(0, <[u8]>::len);
    let mut head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {length}\r\nconnection: close\r\n",
        status.code(),
        status.reason()
    );
    if status == HttpStatus::MethodNotAllowed {
        head.push_str("allow: POST, DELETE\r\n");
    }
    if status == HttpStatus::Unauthorized {
        head.push_str("www-authenticate: Bearer realm=\"mcp-stdio-supervisor\"\r\n");
    }
    head.push_str("\r\n");
    writer
        .write_all(head.as_bytes())
        .await
        .context("write HTTP response head")?;
    if let Some(body) = body {
        writer
            .write_all(body)
            .await
            .context("write HTTP response body")?;
    }
    writer.flush().await.context("flush HTTP response")?;
    Ok(())
}

async fn run_broker_client(config: SupervisorConfig) -> Result<()> {
    let broker = config
        .broker
        .clone()
        .context("--client requires a broker configuration")?;
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = BufWriter::new(tokio::io::stdout());
    let mut state = ProtocolState::default();

    loop {
        let Some(line) = read_bounded_line(&mut stdin, MAX_BROKER_FRAME_BYTES)
            .await
            .context("read broker-client stdin")?
        else {
            return Ok(());
        };
        let raw = line.trim_end_matches(['\r', '\n']);
        if raw.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(raw) {
            Ok(request) => request,
            Err(error) => {
                write_json_line(
                    &mut stdout,
                    &json_rpc_error_value(
                        &Value::Null,
                        -32_700,
                        format!("invalid JSON-RPC request: {error}"),
                    ),
                )
                .await?;
                continue;
            }
        };
        let parsed = match parse_request(&request) {
            Ok(parsed) => parsed,
            Err(error) => {
                write_json_line(
                    &mut stdout,
                    &json_rpc_error_value(
                        request.get("id").unwrap_or(&Value::Null),
                        -32_700,
                        format!("invalid JSON-RPC request: {error}"),
                    ),
                )
                .await?;
                continue;
            }
        };
        let policy = classify_request(&parsed, &state);
        // Never replay a tools/call across a daemon disconnect/restart using
        // stale gen-1 client permissions: only always-read-only protocol methods
        // retry across broker reconnects, and a disconnect clears local cache.
        let reconnect_replay_safe = policy.replay_safe
            && (parsed.method != "tools/call" || is_always_read_only_method(&parsed.method));
        let envelope = BrokerRequest {
            version: BROKER_PROTOCOL_VERSION,
            bootstrap: state.bootstrap(),
            request: request.clone(),
        };

        let response = match broker_roundtrip(&broker, &envelope, reconnect_replay_safe).await {
            Ok(response) => response,
            Err(error) => {
                state.read_only_tools.clear();
                state.tools_list_response = None;
                warn!(
                    method = %parsed.method,
                    tool = parsed.tool_name.as_deref().unwrap_or(""),
                    replay_safe = policy.replay_safe,
                    error = %error,
                    "shared MCP broker unavailable; preserving client stdio"
                );
                if policy.expects_response {
                    let message = if reconnect_replay_safe {
                        "The shared MCP broker was unavailable after bounded reconnect attempts. The stdio transport remains active; retry the same read-only request."
                    } else {
                        "The shared MCP broker connection ended before a receipt. The operation outcome is unknown and was not replayed. Inspect canonical state before retrying; the stdio transport remains active."
                    };
                    write_json_line(
                        &mut stdout,
                        &json_rpc_error_value(&parsed.id, SUPERVISOR_BACKEND_ERROR, message),
                    )
                    .await?;
                }
                continue;
            }
        };
        anyhow::ensure!(
            response.version == BROKER_PROTOCOL_VERSION,
            "broker returned an incompatible protocol version"
        );

        let catalog_invalidated = response.messages.iter().any(|message| {
            message.get("method").and_then(Value::as_str)
                == Some("notifications/tools/list_changed")
        });
        if catalog_invalidated {
            state.read_only_tools.clear();
            state.tools_list_response = None;
        }
        let matching_response = response
            .messages
            .iter()
            .find(|message| message.get("id") == Some(&parsed.id));
        update_client_protocol_state(&mut state, &request, &parsed, matching_response);
        for message in response.messages {
            write_json_line(&mut stdout, &message).await?;
        }
    }
}

async fn broker_roundtrip(
    broker: &BrokerConfig,
    envelope: &BrokerRequest,
    replay_safe: bool,
) -> Result<BrokerResponse> {
    let attempts = if replay_safe { 2 } else { 1 };
    let mut last_error = None;
    for attempt in 0..attempts {
        match broker_roundtrip_once(broker, envelope).await {
            Ok(response) => return Ok(response),
            Err(error) => {
                warn!(attempt, error = %error, "broker roundtrip failed");
                last_error = Some(error);
            }
        }
    }
    Err(last_error.context("broker roundtrip did not run")?)
}

async fn broker_roundtrip_once(
    broker: &BrokerConfig,
    envelope: &BrokerRequest,
) -> Result<BrokerResponse> {
    let stream = connect_broker(broker).await?;
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);
    write_json_line(&mut writer, &serde_json::to_value(envelope)?).await?;

    let line = read_bounded_line(&mut reader, MAX_BROKER_FRAME_BYTES)
        .await
        .context("read broker response")?
        .context("broker closed the request connection before responding")?;
    serde_json::from_str(line.trim_end_matches(['\r', '\n']))
        .context("parse broker response envelope")
}

async fn connect_broker(broker: &BrokerConfig) -> Result<UnixStream> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(broker.connect_timeout_ms))
        .context("broker connect timeout exceeds the monotonic clock range")?;
    let mut autostart_attempted = false;
    let mut last_error = match UnixStream::connect(&broker.socket_path).await {
        Ok(stream) => return Ok(stream),
        Err(error) => error,
    };
    loop {
        if !autostart_attempted {
            autostart_attempted = true;
            if let Some(unit) = &broker.systemd_unit {
                let status = Command::new("systemctl")
                    .arg("--user")
                    .arg("start")
                    .arg(unit)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
                if !status.is_ok_and(|status| status.success()) {
                    warn!(
                        unit,
                        "could not autostart shared MCP broker through systemd"
                    );
                }
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        sleep(Duration::from_millis(100)).await;
        match UnixStream::connect(&broker.socket_path).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
        .with_context(|| format!("connect broker socket {}", broker.socket_path.display()))
}

fn parse_request(value: &Value) -> Result<ParsedRequest> {
    anyhow::ensure!(
        value.get("jsonrpc").and_then(Value::as_str) == Some("2.0"),
        "jsonrpc must be 2.0"
    );
    let method = value
        .get("method")
        .and_then(Value::as_str)
        .context("method is required")?
        .to_owned();
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let tool_name = value
        .pointer("/params/name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(ParsedRequest {
        id,
        method,
        tool_name,
    })
}

fn validate_bootstrap(bootstrap: &ClientBootstrap) -> Result<()> {
    if let Some(initialize) = &bootstrap.initialize {
        let parsed = parse_request(initialize)?;
        anyhow::ensure!(
            parsed.method == "initialize",
            "broker bootstrap method must be initialize"
        );
        initialize_protocol_version(initialize)?;
    }
    if let Some(initialized) = &bootstrap.initialized {
        let parsed = parse_request(initialized)?;
        anyhow::ensure!(
            parsed.method == "notifications/initialized",
            "broker bootstrap notification must be notifications/initialized"
        );
    }
    Ok(())
}

fn is_always_read_only_method(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "tools/list"
            | "ping"
            | "resources/list"
            | "resources/templates/list"
            | "prompts/list"
    )
}

fn tool_is_read_only(tool: &Value) -> bool {
    tool.pointer("/annotations/readOnlyHint")
        .or_else(|| tool.pointer("/annotations/read_only_hint"))
        .and_then(Value::as_bool)
        == Some(true)
}

fn is_generic_wrapper_or_interpreter(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "env"
            | "python"
            | "python3"
            | "node"
            | "bun"
            | "deno"
            | "uv"
            | "uvx"
            | "npx"
            | "proxychains"
            | "proxychains4"
            | "timeout"
            | "nice"
            | "nohup"
            | "stdbuf"
            | "setsid"
            | "sudo"
            | "doas"
            | "strace"
            | "perl"
            | "ruby"
            | "java"
    ) || name.starts_with("python3.")
        || name.starts_with("python2.")
        || (name.starts_with("node")
            && name[4..].bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && name.len() > 4)
}

async fn send_signal_to_pid(pid: u32, signal: &str) -> bool {
    let kill_bin = if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        "kill"
    };
    Command::new(kill_bin)
        .arg(signal)
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

fn read_bounded_pid_file(path: &Path) -> Option<u32> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() || metadata.len() > 64 {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|line| line.parse::<u32>().ok())
        .filter(|pid| *pid > 1 && *pid != std::process::id())
}

fn read_proc_stat_state_and_starttime(pid: u32) -> Option<(char, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Field 3 is `state`; field 22 is `starttime` -> 19 fields after `state` (index 18 in 0-based `fields` after state)
    let starttime = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, starttime))
}

fn cmdline_matches_markers(cmdline_bytes: &[u8], markers: &[String]) -> bool {
    if cmdline_bytes.is_empty() || markers.is_empty() {
        return false;
    }
    for arg_bytes in cmdline_bytes.split(|b| *b == 0) {
        if arg_bytes.is_empty() {
            continue;
        }
        let arg = String::from_utf8_lossy(arg_bytes);
        if let Some(base) = Path::new(arg.as_ref()).file_name().and_then(|s| s.to_str())
            && markers.iter().any(|marker| marker == base)
        {
            return true;
        }
    }
    false
}

fn inspect_proc_identity(pid: u32, markers: &[String]) -> Option<u64> {
    let (state, starttime) = read_proc_stat_state_and_starttime(pid)?;
    if state == 'Z' {
        return None;
    }
    let cmdline_bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if !cmdline_matches_markers(&cmdline_bytes, markers) {
        return None;
    }
    Some(starttime)
}

fn proc_matches_identity(pid: u32, expected_starttime: u64, markers: &[String]) -> bool {
    let Some((state, starttime)) = read_proc_stat_state_and_starttime(pid) else {
        return false;
    };
    if state == 'Z' || starttime != expected_starttime {
        return false;
    }
    let Ok(cmdline_bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    cmdline_matches_markers(&cmdline_bytes, markers)
}

fn classify_request(request: &ParsedRequest, state: &ProtocolState) -> RequestPolicy {
    if request.method == "notifications/initialized" {
        return RequestPolicy::REPLAYABLE_NOTIFICATION;
    }
    if request.method.starts_with("notifications/") {
        return RequestPolicy::NON_REPLAYABLE_NOTIFICATION;
    }
    if is_always_read_only_method(&request.method) {
        return RequestPolicy::READ_ONLY;
    }
    if request.method == "tools/call"
        && request
            .tool_name
            .as_ref()
            .is_some_and(|name| state.read_only_tools.contains(name))
    {
        return RequestPolicy::READ_ONLY;
    }
    RequestPolicy::MUTATING
}

fn update_protocol_state(
    state: &mut ProtocolState,
    request: &Value,
    parsed: &ParsedRequest,
    response: &Value,
) {
    if response.get("error").is_some() {
        return;
    }
    if parsed.method == "initialize" {
        state.initialize_request = Some(initialize_request_for_response(request, response));
        state.initialize_response = Some(response.clone());
    } else if parsed.method == "tools/list" {
        state.read_only_tools = read_only_tools(response);
        state.tools_list_response = Some(response.clone());
        info!(
            count = state.read_only_tools.len(),
            "refreshed replay-safe MCP tool catalog"
        );
    }
}

fn update_client_protocol_state(
    state: &mut ProtocolState,
    request: &Value,
    parsed: &ParsedRequest,
    response: Option<&Value>,
) {
    if parsed.method == "notifications/initialized" {
        state.initialized_notification = Some(request.clone());
        return;
    }
    let Some(response) = response else {
        return;
    };
    if response.get("error").is_some() {
        return;
    }
    if parsed.method == "initialize" {
        state.initialize_request = Some(initialize_request_for_response(request, response));
        state.initialize_response = Some(response.clone());
    } else if parsed.method == "tools/list" {
        state.read_only_tools = read_only_tools(response);
        state.tools_list_response = Some(response.clone());
    }
}

fn read_only_tools(response: &Value) -> HashSet<String> {
    response
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|tool| tool_is_read_only(tool))
        .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

fn validate_protocol_version(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    anyhow::ensure!(
        bytes.len() == 10
            && bytes.get(4) == Some(&b'-')
            && bytes.get(7) == Some(&b'-')
            && bytes
                .iter()
                .enumerate()
                .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit()),
        "backend protocol_version must use YYYY-MM-DD"
    );
    Ok(())
}

fn initialize_protocol_version(request: &Value) -> Result<&str> {
    let version = request
        .pointer("/params/protocolVersion")
        .and_then(Value::as_str)
        .context("initialize params.protocolVersion must be a string")?;
    validate_protocol_version(version)?;
    Ok(version)
}

fn negotiated_protocol_version(response: Option<&Value>) -> Option<&str> {
    response?
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str)
}

fn initialize_request_with_protocol_version(mut request: Value, protocol_version: &str) -> Value {
    if let Some(params) = request.get_mut("params").and_then(Value::as_object_mut) {
        params.insert("protocolVersion".to_string(), json!(protocol_version));
    }
    request
}

fn initialize_request_for_response(request: &Value, response: &Value) -> Value {
    negotiated_protocol_version(Some(response)).map_or_else(
        || request.clone(),
        |protocol_version| {
            initialize_request_with_protocol_version(request.clone(), protocol_version)
        },
    )
}

fn request_with_id(mut request: Value, id: &Value, include_id: bool) -> Value {
    if let Some(object) = request.as_object_mut() {
        if include_id {
            object.insert("id".to_string(), id.clone());
        } else {
            object.remove("id");
        }
    }
    request
}

fn response_with_id(mut response: Value, id: &Value) -> Value {
    if let Some(object) = response.as_object_mut() {
        object.insert("id".to_string(), id.clone());
    }
    response
}

fn validate_backend_response(response: &Value, request_id: &Value) -> Result<()> {
    anyhow::ensure!(
        response.get("jsonrpc").and_then(Value::as_str) == Some("2.0"),
        "backend response is not JSON-RPC 2.0"
    );
    anyhow::ensure!(
        response.get("id") == Some(request_id),
        "backend response id mismatch"
    );
    let has_result = response.get("result").is_some();
    let has_error = response.get("error").is_some();
    anyhow::ensure!(
        has_result ^ has_error,
        "backend response must contain result xor error"
    );
    Ok(())
}

fn json_rpc_error_value(id: &Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
            "data": { "transport_active": true }
        }
    })
}

async fn write_json_line<W>(writer: &mut BufWriter<W>, value: &Value) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let raw = serde_json::to_vec(value).context("serialize JSON line")?;
    writer.write_all(&raw).await.context("write JSON line")?;
    writer
        .write_all(b"\n")
        .await
        .context("terminate JSON line")?;
    writer.flush().await.context("flush JSON line")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_catalog_is_the_only_tool_replay_authority() {
        let response = json!({
            "result": {
                "tools": [
                    {"name":"health","annotations":{"readOnlyHint":true}},
                    {"name":"send_message","annotations":{"readOnlyHint":false}},
                    {"name":"legacy","annotations":{}}
                ]
            }
        });
        let state = ProtocolState {
            read_only_tools: read_only_tools(&response),
            ..ProtocolState::default()
        };
        let health = ParsedRequest {
            id: json!(1),
            method: "tools/call".into(),
            tool_name: Some("health".into()),
        };
        let send = ParsedRequest {
            id: json!(2),
            method: "tools/call".into(),
            tool_name: Some("send_message".into()),
        };
        assert_eq!(classify_request(&health, &state), RequestPolicy::READ_ONLY);
        assert_eq!(classify_request(&send, &state), RequestPolicy::MUTATING);
    }

    #[test]
    fn protocol_read_only_methods_and_custom_mutating_methods_classify_consistently() {
        let state = ProtocolState::default();
        for ro in [
            "initialize",
            "tools/list",
            "ping",
            "resources/list",
            "resources/templates/list",
            "prompts/list",
        ] {
            let req = ParsedRequest {
                id: json!(1),
                method: ro.into(),
                tool_name: None,
            };
            assert_eq!(
                classify_request(&req, &state),
                RequestPolicy::READ_ONLY,
                "{ro}"
            );
        }
        let custom = ParsedRequest {
            id: json!(2),
            method: "custom/mutate".into(),
            tool_name: None,
        };
        assert_eq!(classify_request(&custom, &state), RequestPolicy::MUTATING);
    }

    #[test]
    fn static_secret_values_are_rejected() {
        for secret_key in [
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
                looks_secret_bearing(secret_key),
                "expected {secret_key} to be rejected"
            );
        }
        for safe_key in ["SERVICE_LOG_LEVEL", "SERVICE_CHAT_ID", "SERVICE_TIMEOUT_MS"] {
            assert!(
                !looks_secret_bearing(safe_key),
                "expected {safe_key} to be allowed"
            );
        }
    }

    #[test]
    fn configured_protocol_version_owns_the_backend_handshake() {
        let request = json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"a","version":"1"}}
        });
        let canonical = initialize_request_with_protocol_version(request, "2025-06-18");
        assert_eq!(
            canonical
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str),
            Some("2025-06-18")
        );
    }

    #[test]
    fn negotiated_response_owns_replay_after_server_fallback() {
        let request = json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2026-07-28","clientInfo":{"name":"a","version":"1"}}
        });
        let response = json!({
            "jsonrpc":"2.0","id":1,"result":{
                "protocolVersion":"2025-11-25",
                "capabilities":{},
                "serverInfo":{"name":"fixture","version":"1"}
            }
        });
        let replay = initialize_request_for_response(&request, &response);
        assert_eq!(
            replay
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str),
            Some("2025-11-25")
        );
    }

    #[test]
    fn http_bind_accepts_only_loopback() {
        for address in ["127.0.0.1:18731", "127.12.34.56:0", "[::1]:18731"] {
            let parsed: SocketAddr = address.parse().expect("test address must parse");
            assert!(
                validate_http_bind_addr(parsed).is_ok(),
                "{address} must be accepted"
            );
        }
        for address in ["0.0.0.0:18731", "192.168.1.10:18731", "[::]:18731"] {
            let parsed: SocketAddr = address.parse().expect("test address must parse");
            assert!(
                validate_http_bind_addr(parsed).is_err(),
                "{address} must be rejected"
            );
        }
    }

    #[test]
    fn detached_daemon_explicit_markers_override_derived_executable_and_args() {
        let explicit = Runtime::new(SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: PathBuf::from("/usr/bin/python3"),
                args: vec!["/opt/mcp-servers/shim.py".into()],
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: Some(PathBuf::from(
                    "/run/user/1000/example-mcp/daemon.lock",
                )),
                detached_daemon_markers: vec![
                    "/opt/mcp-servers/versions/v1/example-mcp".to_string(),
                ],
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        });
        assert_eq!(
            explicit.detached_daemon_pid_file(),
            Some(PathBuf::from("/run/user/1000/example-mcp/daemon.lock"))
        );
        assert_eq!(
            explicit.detached_daemon_markers(),
            vec!["example-mcp".to_string()]
        );
        assert!(cmdline_matches_markers(
            b"/opt/mcp-servers/example-mcp\0--daemon\0",
            &explicit.detached_daemon_markers()
        ));
        assert!(!cmdline_matches_markers(
            b"/usr/bin/python3\0/tmp/unrelated.py\0",
            &explicit.detached_daemon_markers()
        ));
        assert!(!cmdline_matches_markers(
            b"/usr/bin/cat\0/var/log/example-mcp.log\0",
            &explicit.detached_daemon_markers()
        ));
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
    fn http_host_guard_accepts_only_loopback_and_matching_port() {
        for ok_host in [
            "127.0.0.1",
            "127.0.0.1:9723",
            "localhost",
            "LOCALHOST:9723",
            "[::1]",
            "[::1]:9723",
        ] {
            assert_eq!(
                validate_http_host(Some(ok_host), 9723),
                Ok(()),
                "expected loopback Host {ok_host} to be accepted"
            );
        }
        assert_eq!(validate_http_host(None, 9723), Err(HttpStatus::BadRequest));
        for bad_host in [
            "",
            "evil.example",
            "evil.example:9723",
            "127.0.0.1.evil.example:9723",
            "localhost.evil.example",
            "127.0.0.1:9724",
            "[::1]:9724",
            "127.0.0.1:0",
            "192.168.1.5:9723",
            "0.0.0.0:9723",
            "127.0.0.1@evil.example",
            "127.0.0.1/mcp",
            "127.0.0.1:abc",
        ] {
            assert_eq!(
                validate_http_host(Some(bad_host), 9723),
                Err(HttpStatus::Forbidden),
                "expected Host {bad_host:?} to be rejected with 403"
            );
        }
    }

    #[test]
    fn http_origin_guard_rejects_external_null_and_cross_port_origins() {
        assert_eq!(validate_http_origin(None, 9723), Ok(()));
        for ok_origin in [
            "http://127.0.0.1:9723",
            "http://localhost:9723",
            "http://LOCALHOST:9723",
            "http://[::1]:9723",
        ] {
            assert_eq!(
                validate_http_origin(Some(ok_origin), 9723),
                Ok(()),
                "expected loopback Origin {ok_origin} to be accepted on bound_port=9723"
            );
        }
        // Implicit default port 80 is accepted ONLY when bound_port == 80.
        for port80_origin in ["http://127.0.0.1", "http://localhost", "http://[::1]"] {
            assert_eq!(
                validate_http_origin(Some(port80_origin), 80),
                Ok(()),
                "expected portless Origin {port80_origin} to match bound_port=80"
            );
            assert_eq!(
                validate_http_origin(Some(port80_origin), 9723),
                Err(HttpStatus::Forbidden),
                "portless Origin {port80_origin} (implicit :80) must be rejected on bound_port=9723"
            );
        }
        for bad_origin in [
            "",
            "null",
            "http://localhost:3000",
            "http://127.0.0.1:80",
            "http://127.0.0.1:9724",
            "https://evil.example",
            "http://evil.example",
            "http://evil.example:9723",
            "https://127.0.0.1:9723",
            "http://127.0.0.1.evil.example",
            "http://localhost.evil.example:9723",
            "http://127.0.0.1@evil.example",
            "http://127.0.0.1:9723/path",
            "http://127.0.0.1:0",
            "file:///etc/passwd",
        ] {
            assert_eq!(
                validate_http_origin(Some(bad_origin), 9723),
                Err(HttpStatus::Forbidden),
                "expected Origin {bad_origin:?} to be rejected with 403"
            );
        }
    }

    #[test]
    fn broker_cache_clears_stale_tools_list_when_state_resets_fail_closed() {
        let mut cache = BrokerCache::default();
        let mut state = ProtocolState::default();
        let catalog = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    { "name": "health", "annotations": { "readOnlyHint": true } }
                ]
            }
        });
        state.read_only_tools = read_only_tools(&catalog);
        state.tools_list_response = Some(catalog);
        cache.update_from(&state);
        assert!(cache.tools_list_response.is_some());
        assert!(cache.read_only_tools.contains("health"));

        // Simulate failed bootstrap refresh or timeout recycle clearing state fail-closed.
        state.read_only_tools.clear();
        state.tools_list_response = None;
        cache.update_from(&state);
        assert!(
            cache.tools_list_response.is_none(),
            "BrokerCache must clear stale tools_list_response when ProtocolState resets"
        );
        assert!(
            cache.read_only_tools.is_empty(),
            "BrokerCache must clear stale read_only_tools when ProtocolState resets"
        );
    }

    #[test]
    fn derived_detached_daemon_markers_exclude_generic_interpreters_and_wrappers() {
        let wrapped = Runtime::new(SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: PathBuf::from("/usr/bin/proxychains4"),
                args: vec![
                    "-q".into(),
                    "/usr/bin/python3".into(),
                    "/opt/mcp-servers/my-mcp-shim.py".into(),
                ],
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: Some(PathBuf::from("/run/user/1000/my-mcp/daemon.lock")),
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        });
        assert_eq!(
            wrapped.detached_daemon_markers(),
            vec!["my-mcp-shim.py".to_string()],
            "generic wrappers/interpreters must never be derived as detached daemon markers"
        );
    }

    #[tokio::test]
    async fn read_bounded_line_enforces_frame_limit() {
        let mut ok_reader = BufReader::new(&b"hello\nworld\n"[..]);
        assert_eq!(
            read_bounded_line(&mut ok_reader, 16)
                .await
                .unwrap()
                .as_deref(),
            Some("hello\n")
        );
        let mut oversized_reader = BufReader::new(&b"0123456789abcdef\n"[..]);
        assert!(
            read_bounded_line(&mut oversized_reader, 8).await.is_err(),
            "frame exceeding max_bytes must fail closed"
        );
    }

    #[test]
    fn sops_key_validation_rejects_backslash_quote_and_newlines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exec_path = dir.path().join("backend-bin");
        std::fs::write(&exec_path, "#!/bin/sh\n").unwrap();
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
    fn bearer_authorization_guard_enforces_exact_token() {
        let token = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_bearer_authorization(Some(&format!("Bearer {token}")), token),
            Ok(())
        );
        assert_eq!(
            validate_bearer_authorization(Some(&format!("bearer {token}")), token),
            Ok(())
        );
        for bad in [
            None,
            Some(""),
            Some("Bearer"),
            Some("Bearer "),
            Some("Basic 0123456789abcdef0123456789abcdef"),
            Some("Bearer 0123456789abcdef0123456789abcde0"),
            Some("Bearer 0123456789abcdef0123456789abcdef "),
            Some("Bearer  0123456789abcdef0123456789abcdef"),
            Some("0123456789abcdef0123456789abcdef"),
        ] {
            assert_eq!(
                validate_bearer_authorization(bad, token),
                Err(HttpStatus::Unauthorized),
                "expected Authorization {bad:?} to be rejected with 401"
            );
        }
    }

    mod security_pbt {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            #[test]
            fn pbt_non_loopback_host_is_always_forbidden(
                label in "[a-z][a-z0-9-]{0,12}",
                tld in "[a-z]{2,8}",
                port in 1u16..=65535u16,
                bound_port in 1u16..=65535u16,
            ) {
                let domain = format!("{label}.{tld}");
                prop_assert_eq!(validate_http_host(Some(&domain), bound_port), Err(HttpStatus::Forbidden));
                let with_port = format!("{domain}:{port}");
                prop_assert_eq!(validate_http_host(Some(&with_port), bound_port), Err(HttpStatus::Forbidden));
                let spoofed_ip = format!("127.0.0.1.{domain}:{bound_port}");
                prop_assert_eq!(validate_http_host(Some(&spoofed_ip), bound_port), Err(HttpStatus::Forbidden));
                let spoofed_local = format!("localhost.{domain}:{bound_port}");
                prop_assert_eq!(validate_http_host(Some(&spoofed_local), bound_port), Err(HttpStatus::Forbidden));
            }

            #[test]
            fn pbt_loopback_host_accepts_only_matching_or_omitted_port(
                bound_port in 1u16..=65535u16,
                other_port in 1u16..=65535u16,
                host_kind in 0u8..3u8,
            ) {
                let host = match host_kind {
                    0 => "127.0.0.1",
                    1 => "localhost",
                    _ => "[::1]",
                };
                prop_assert_eq!(validate_http_host(Some(host), bound_port), Ok(()));
                let exact = format!("{host}:{bound_port}");
                prop_assert_eq!(validate_http_host(Some(&exact), bound_port), Ok(()));
                if other_port != bound_port {
                    let wrong = format!("{host}:{other_port}");
                    prop_assert_eq!(validate_http_host(Some(&wrong), bound_port), Err(HttpStatus::Forbidden));
                }
            }

            #[test]
            fn pbt_external_origin_is_always_forbidden(
                scheme in prop_oneof![Just("http"), Just("https"), Just("HTTPS"), Just("ws"), Just("file")],
                label in "[a-z][a-z0-9-]{0,12}",
                tld in "[a-z]{2,8}",
                port in proptest::option::of(1u16..=65535u16),
                bound_port in 1u16..=65535u16,
            ) {
                let authority = match port {
                    Some(p) => format!("{label}.{tld}:{p}"),
                    None => format!("{label}.{tld}"),
                };
                let origin = format!("{scheme}://{authority}");
                prop_assert_eq!(validate_http_origin(Some(&origin), bound_port), Err(HttpStatus::Forbidden));
            }

            #[test]
            fn pbt_http_head_parser_fails_closed_on_arbitrary_bytes(
                raw in proptest::collection::vec(any::<u8>(), 0..512),
            ) {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                let res = rt.block_on(async {
                    let mut reader = BufReader::new(raw.as_slice());
                    read_http_request_head(&mut reader).await
                });
                // Arbitrary random bytes must never panic; if parsed as Ok, invariants must hold.
                if let Ok(head) = res {
                    prop_assert!(head.target.starts_with('/'));
                }
            }

            #[test]
            fn pbt_bearer_auth_accepts_iff_exact_token(
                expected in "[A-Za-z0-9._~-]{16,48}",
                candidate in "[A-Za-z0-9._~-]{1,48}",
            ) {
                let header = format!("Bearer {candidate}");
                if candidate == expected {
                    prop_assert_eq!(validate_bearer_authorization(Some(&header), &expected), Ok(()));
                    prop_assert!(constant_time_eq(candidate.as_bytes(), expected.as_bytes()));
                } else {
                    prop_assert_eq!(
                        validate_bearer_authorization(Some(&header), &expected),
                        Err(HttpStatus::Unauthorized)
                    );
                    prop_assert!(!constant_time_eq(candidate.as_bytes(), expected.as_bytes()));
                }
            }
        }
    }
}

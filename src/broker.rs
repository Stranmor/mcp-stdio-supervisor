//! Shared Unix-socket multi-client broker daemon, non-blocking control-plane cache, and `--client` proxy.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{BufReader, BufWriter};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock, Semaphore, watch};
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};

use crate::config::{
    BrokerConfig, LeaseSet, SupervisorConfig, load_http_auth_token,
    read_only_request_deadline_secs, request_deadline_secs,
};
use crate::http::{
    MAX_CONCURRENT_HTTP_CONNECTIONS, handle_http_connection, validate_http_bind_addr,
};
use crate::process::SHUTDOWN_DEADLINE;
use crate::protocol::{
    ClientBootstrap, MAX_BROKER_FRAME_BYTES, MAX_INFLIGHT_PAYLOAD_BYTES, PayloadBudgetExhausted,
    ProtocolState, SUPERVISOR_BACKEND_ERROR, SUPERVISOR_OVERLOADED_ERROR,
    SUPERVISOR_PROTOCOL_ERROR, classify_request, initialize_protocol_version,
    is_always_read_only_method, json_rpc_error_value, parse_request, read_bounded_line,
    read_bounded_line_with_budget, response_with_id, tools_list_has_cursor,
    update_client_protocol_state, validate_bootstrap, write_json_line,
};
use crate::runtime::Runtime;

/// Wire protocol version spoken over the local Unix-socket broker.
pub const BROKER_PROTOCOL_VERSION: u32 = 1;

/// Maximum concurrent Unix-socket broker connections accepted by the daemon.
pub const MAX_CONCURRENT_BROKER_CONNECTIONS: usize = 64;

/// Maximum time the broker waits for a single request frame after accept.
pub const BROKER_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct BrokerCache {
    pub initialize_response: Option<Value>,
    pub initialized_notification: Option<Value>,
    pub tools_list_response: Option<Value>,
    pub read_only_tools: HashSet<String>,
}

impl BrokerCache {
    pub(crate) fn update_from(&mut self, state: &ProtocolState) {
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

/// Shared multi-client runtime pairing a serialized backend [`Mutex`] with a
/// non-blocking [`RwLock`] control-plane cache for `initialize` and `tools/list`.
pub struct BrokerRuntime {
    runtime: Mutex<Runtime>,
    cache: RwLock<BrokerCache>,
    shutdown_tx: watch::Sender<bool>,
}

impl BrokerRuntime {
    /// Constructs a new shared broker runtime around `config`.
    pub fn new(config: SupervisorConfig) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Self {
            runtime: Mutex::new(Runtime::with_shutdown(config, shutdown_rx)),
            cache: RwLock::new(BrokerCache::default()),
            shutdown_tx,
        }
    }

    /// Signals any in-flight detached-daemon recycle wait to stop immediately without escalating to `SIGKILL`.
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Handles a client request via the non-blocking control-plane cache or the
    /// serialized backend with dual read-only / mutating deadlines.
    pub async fn handle(&self, bootstrap: &ClientBootstrap, request: Value) -> Vec<Value> {
        let has_id = request.get("id").is_some();
        let request_id = request
            .get("id")
            .filter(|v| matches!(v, Value::String(_) | Value::Number(_) | Value::Null))
            .cloned()
            .unwrap_or(Value::Null);
        if let Err(error) = validate_bootstrap(bootstrap) {
            return vec![json_rpc_error_value(
                &request_id,
                SUPERVISOR_PROTOCOL_ERROR,
                format!("client bootstrap was rejected: {error}"),
            )];
        }
        let parsed = match parse_request(&request) {
            Ok(parsed) => parsed,
            Err(error) => {
                return vec![json_rpc_error_value(
                    &request_id,
                    -32_600,
                    format!("invalid JSON-RPC request: {error}"),
                )];
            }
        };
        let request_method = parsed.method.clone();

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
        // On cold start, after `notifications/tools/list_changed`, or after an
        // unpaginated page-1 `tools/list` on a paginated backend, ensure the
        // complete tool catalog is refreshed BEFORE classifying `tools/call` so
        // page-2+ read-only tools receive the fast read-only deadline.
        if request_method == "tools/call" && !runtime.state.catalog_complete {
            let ro_deadline = Duration::from_secs(read_only_request_deadline_secs());
            match timeout(ro_deadline, runtime.ensure_catalog_ready()).await {
                Ok(Ok(())) => {
                    self.cache.write().await.update_from(&runtime.state);
                }
                Ok(Err(error)) => {
                    warn!(error = %error, "broker cold catalog refresh failed");
                    self.cache.write().await.update_from(&runtime.state);
                    return if has_id {
                        vec![json_rpc_error_value(
                            &request_id,
                            SUPERVISOR_BACKEND_ERROR,
                            "The MCP backend failed to refresh its tool catalog before executing the request. The client transport remains active; retry the request.",
                        )]
                    } else {
                        Vec::new()
                    };
                }
                Err(_) => {
                    warn!(
                        deadline_seconds = ro_deadline.as_secs(),
                        "broker cold catalog refresh exceeded read-only deadline; recycling backend"
                    );
                    runtime.stop().await;
                    runtime.state.read_only_tools.clear();
                    runtime.state.tools_list_response = None;
                    runtime.state.catalog_complete = false;
                    let recycled_detached = runtime.recycle_detached_daemon().await;
                    self.cache.write().await.update_from(&runtime.state);
                    let suffix = if recycled_detached {
                        "and the detached backend daemon were restarted"
                    } else {
                        "was restarted"
                    };
                    return if has_id {
                        vec![json_rpc_error_value(
                            &request_id,
                            SUPERVISOR_BACKEND_ERROR,
                            format!(
                                "supervised MCP backend did not answer catalog refresh within {}s; the request was not sent and the backend {suffix}",
                                ro_deadline.as_secs()
                            ),
                        )]
                    } else {
                        Vec::new()
                    };
                }
            }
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
                runtime.state.catalog_complete = false;
                let recycled_detached = runtime.recycle_detached_daemon().await;
                self.cache.write().await.update_from(&runtime.state);
                if !has_id {
                    return Vec::new();
                }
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
    /// protocol read-only methods and `notifications/initialized` use the fast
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
            "tools/list" if !tools_list_has_cursor(request) => {
                let response = cache.tools_list_response.as_ref()?;
                Some(vec![response_with_id(response.clone(), &parsed.id)])
            }
            _ => None,
        }
    }

    /// Stops the underlying supervised backend process.
    pub async fn stop(&self) {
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

/// Runs the shared multi-client Unix-socket broker daemon and optional loopback
/// Streamable HTTP facade until `SIGTERM`/`SIGINT`.
pub async fn run_broker_daemon(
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
    let broker_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_BROKER_CONNECTIONS));
    let http_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));
    let payload_budget = Arc::new(Semaphore::new(MAX_INFLIGHT_PAYLOAD_BYTES));

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("register SIGTERM handler")?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("register SIGINT handler")?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.context("accept broker client")?;
                let Ok(permit) = Arc::clone(&broker_permits).try_acquire_owned() else {
                    warn!("Unix broker concurrency limit reached; rejecting connection");
                    drop(stream);
                    continue;
                };
                let runtime = Arc::clone(&runtime);
                let payload_budget = Arc::clone(&payload_budget);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_broker_connection(stream, runtime, payload_budget).await {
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
                    let payload_budget = Arc::clone(&payload_budget);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) =
                            handle_http_connection(stream, peer, bound_port, runtime, http_auth_token, payload_budget)
                                .await
                        {
                            warn!(error = %error, "HTTP client request failed");
                        }
                    });
                }
            }
            _ = terminate.recv() => {
                runtime.signal_shutdown();
                break;
            }
            _ = interrupt.recv() => {
                runtime.signal_shutdown();
                break;
            }
        }
    }
    runtime.signal_shutdown();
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

async fn write_broker_error<W>(writer: &mut BufWriter<W>, code: i32, message: String) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let response = BrokerResponse {
        version: BROKER_PROTOCOL_VERSION,
        messages: vec![json_rpc_error_value(&Value::Null, code, message)],
    };
    write_json_line(writer, &serde_json::to_value(response)?).await
}

async fn handle_broker_connection(
    stream: UnixStream,
    runtime: Arc<BrokerRuntime>,
    payload_budget: Arc<Semaphore>,
) -> Result<()> {
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);
    let (line, _budget_permits) = match timeout(
        BROKER_FRAME_READ_TIMEOUT,
        read_bounded_line_with_budget(&mut reader, MAX_BROKER_FRAME_BYTES, Some(&payload_budget)),
    )
    .await
    {
        Ok(Ok(Some(res))) => res,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(error)) => {
            let code = if error.downcast_ref::<PayloadBudgetExhausted>().is_some() {
                SUPERVISOR_OVERLOADED_ERROR
            } else {
                SUPERVISOR_PROTOCOL_ERROR
            };
            let _ =
                write_broker_error(&mut writer, code, format!("broker frame rejected: {error}"))
                    .await;
            return Err(error);
        }
        Err(_) => {
            let _ = write_broker_error(
                &mut writer,
                SUPERVISOR_PROTOCOL_ERROR,
                "broker request read timed out".to_string(),
            )
            .await;
            bail!("broker request read timed out");
        }
    };
    let envelope: BrokerRequest = match serde_json::from_str(line.trim_end_matches(['\r', '\n'])) {
        Ok(envelope) => envelope,
        Err(error) => {
            let _ = write_broker_error(
                &mut writer,
                SUPERVISOR_PROTOCOL_ERROR,
                format!("invalid broker request envelope: {error}"),
            )
            .await;
            return Err(error).context("parse broker request envelope");
        }
    };
    if envelope.version != BROKER_PROTOCOL_VERSION {
        let message = format!(
            "unsupported broker protocol version {}; expected {}",
            envelope.version, BROKER_PROTOCOL_VERSION
        );
        let _ = write_broker_error(&mut writer, SUPERVISOR_PROTOCOL_ERROR, message.clone()).await;
        bail!("{message}");
    }

    let messages = runtime.handle(&envelope.bootstrap, envelope.request).await;
    let response = BrokerResponse {
        version: BROKER_PROTOCOL_VERSION,
        messages,
    };
    write_json_line(&mut writer, &serde_json::to_value(response)?).await
}

/// Runs the local `stdio` proxy (`--client`) that forwards MCP frames to a
/// shared broker daemon over the configured Unix socket.
pub async fn run_broker_client(config: SupervisorConfig) -> Result<()> {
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
                write_json_line(&mut stdout, &invalid_client_request_error(&request, &error))
                    .await?;
                continue;
            }
        };
        let policy = classify_request(&parsed, &state);
        // Never replay a tools/call across a daemon disconnect/restart using
        // stale gen-1 client permissions: only always-read-only protocol methods
        // retry across broker reconnects, and a disconnect clears local cache.
        let reconnect_replay_safe = policy.replay_safe && parsed.method != "tools/call";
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
                state.catalog_complete = false;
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
            state.catalog_complete = false;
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

    let response_timeout = Duration::from_secs(request_deadline_secs().saturating_add(30));
    let line = timeout(
        response_timeout,
        read_bounded_line(&mut reader, MAX_BROKER_FRAME_BYTES),
    )
    .await
    .context("broker response timed out")??
    .context("broker closed the request connection before responding")?;
    serde_json::from_str(line.trim_end_matches(['\r', '\n']))
        .context("parse broker response envelope")
}

async fn connect_broker(broker: &BrokerConfig) -> Result<UnixStream> {
    connect_broker_with_systemctl(broker, Path::new("systemctl")).await
}

async fn connect_broker_with_systemctl(
    broker: &BrokerConfig,
    systemctl_bin: &Path,
) -> Result<UnixStream> {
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
                let status = Command::new(systemctl_bin)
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

fn sanitize_error_id(request: &Value) -> &Value {
    match request.get("id") {
        Some(id @ (Value::String(_) | Value::Number(_) | Value::Null)) => id,
        _ => &Value::Null,
    }
}

fn invalid_client_request_error(request: &Value, error: &anyhow::Error) -> Value {
    json_rpc_error_value(
        sanitize_error_id(request),
        -32_600,
        format!("invalid JSON-RPC request: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::protocol::read_only_tools;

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

    #[tokio::test]
    async fn broker_connection_returns_32083_overloaded_when_payload_budget_exhausted() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let (server_stream, client_stream) = UnixStream::pair().expect("UnixStream::pair");
        let runtime = Arc::new(BrokerRuntime::new(SupervisorConfig {
            version: crate::config::CONFIG_VERSION,
            backend: crate::config::BackendConfig {
                executable: PathBuf::from("/bin/true"),
                args: Vec::new(),
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: crate::config::EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: crate::config::PolicyConfig::default(),
            broker: None,
        }));
        let exhausted_budget = Arc::new(Semaphore::new(0));
        let server = tokio::spawn(handle_broker_connection(
            server_stream,
            runtime,
            exhausted_budget,
        ));

        let (read_half, mut write_half) = client_stream.into_split();
        write_half
            .write_all(b"{\"version\":1,\"bootstrap\":{},\"request\":{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}}\n")
            .await
            .expect("write broker frame");
        write_half.shutdown().await.expect("shutdown write");

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).await.expect("read response");
        assert!(bytes > 0, "broker must reply with -32083 before closing");
        let resp: Value = serde_json::from_str(line.trim()).expect("valid JSON response");
        assert_eq!(
            resp.pointer("/messages/0/error/code")
                .and_then(Value::as_i64),
            Some(i64::from(SUPERVISOR_OVERLOADED_ERROR)),
            "expected -32083 overloaded error on budget exhaustion, got {resp}"
        );
        let err = server.await.expect("task join").unwrap_err();
        assert!(err.downcast_ref::<PayloadBudgetExhausted>().is_some());
    }

    #[tokio::test]
    async fn broker_runtime_rejects_invalid_jsonrpc_envelope_without_spawning_backend() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("backend-spawned.marker");
        let script = dir.path().join("must-not-run.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch {}\nexit 1\n", marker.display()),
        )
        .expect("write script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");

        let runtime = BrokerRuntime::new(SupervisorConfig {
            version: crate::config::CONFIG_VERSION,
            backend: crate::config::BackendConfig {
                executable: script,
                args: Vec::new(),
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: crate::config::EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: crate::config::PolicyConfig::default(),
            broker: None,
        });

        let replies = runtime
            .handle(
                &ClientBootstrap::default(),
                json!({"jsonrpc": "1.0", "id": 91, "method": "tools/call", "params": {"name": "ping"}}),
            )
            .await;
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].get("id"), Some(&json!(91)));
        assert_eq!(
            replies[0].pointer("/error/code").and_then(Value::as_i64),
            Some(-32_600)
        );
        assert!(
            !marker.exists(),
            "invalid JSON-RPC envelope must be rejected before spawning backend or refreshing catalog"
        );
    }

    #[tokio::test]
    async fn broker_signal_shutdown_preempts_detached_daemon_recycle_without_sigkill() {
        use tokio::io::AsyncBufReadExt;

        let dir = tempfile::tempdir().expect("tempdir");
        // Spawn a child that traps and ignores SIGTERM and announces readiness before sleeping,
        // guaranteeing SIG_IGN is installed before recycle_detached_daemon sends SIGTERM.
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("trap '' TERM; printf 'ready\\n'; sleep 60")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sigterm-ignoring process");
        let mut ready_reader = BufReader::new(child.stdout.take().expect("child stdout"));
        let mut ready_line = String::new();
        timeout(
            Duration::from_secs(2),
            ready_reader.read_line(&mut ready_line),
        )
        .await
        .expect("child readiness timeout")
        .expect("read child readiness");
        assert_eq!(ready_line.trim(), "ready");
        let pid = child.id().expect("child pid");
        let pid_file = dir.path().join("daemon.lock");
        std::fs::write(&pid_file, format!("{pid}\n")).expect("write pid file");
        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");

        let broker_runtime = Arc::new(BrokerRuntime::new(SupervisorConfig {
            version: crate::config::CONFIG_VERSION,
            backend: crate::config::BackendConfig {
                executable: PathBuf::from("/bin/true"),
                args: Vec::new(),
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: Some(pid_file),
                detached_daemon_markers: vec!["sh".to_string()],
            },
            environment: crate::config::EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: crate::config::PolicyConfig::default(),
            broker: None,
        }));

        let runtime_for_recycle = Arc::clone(&broker_runtime);
        let started = Instant::now();
        let recycle_task = tokio::spawn(async move {
            let guard = runtime_for_recycle.runtime.lock().await;
            guard.recycle_detached_daemon().await
        });

        sleep(Duration::from_millis(120)).await;
        broker_runtime.signal_shutdown();
        let recycled = timeout(Duration::from_secs(1), recycle_task)
            .await
            .expect("recycle must be preempted well before 2s SIGTERM timeout")
            .expect("task join");
        assert!(!recycled, "preempted recycle must return false");
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "expected prompt preemption, took {:?}",
            started.elapsed()
        );
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "preempted recycle must not escalate to SIGKILL"
        );
        let _ = child.start_kill();
        let _ = child.wait().await;
    }

    #[tokio::test]
    async fn connect_broker_autostarts_systemd_unit_and_connects_once_socket_appears() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("auto.sock");
        let args_log = dir.path().join("systemctl-args.txt");
        let args_tmp = dir.path().join("systemctl-args.tmp");
        let fake_systemctl = dir.path().join("fake-systemctl.sh");
        // Write the executable script from a short-lived child process so this
        // multi-threaded test process never holds an O_WRONLY FD across sibling
        // fork() calls (eliminating Linux ETXTBSY races in parallel `cargo test`).
        let script_body = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}' && mv '{}' '{}'\nexit 0\n",
            args_tmp.display(),
            args_tmp.display(),
            args_log.display(),
        );
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(&script_body)
            .arg(&fake_systemctl)
            .status()
            .expect("create fake systemctl script");
        assert!(status.success(), "create fake systemctl script failed");

        let sock_for_binder = sock_path.clone();
        let args_log_for_binder = args_log.clone();
        let binder = tokio::spawn(async move {
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while !args_log_for_binder.exists() && Instant::now() < wait_deadline {
                sleep(Duration::from_millis(10)).await;
            }
            let listener = UnixListener::bind(&sock_for_binder).expect("bind socket");
            let (_stream, _) = listener.accept().await.expect("accept client");
        });

        let broker_cfg = BrokerConfig {
            socket_path: sock_path.clone(),
            lock_path: dir.path().join("auto.lock"),
            connect_timeout_ms: 3_000,
            systemd_unit: Some("mcp-test-broker.service".to_string()),
            http_auth_token_file: None,
        };
        let stream = connect_broker_with_systemctl(&broker_cfg, &fake_systemctl)
            .await
            .expect("connect_broker must connect after systemd autostart");
        drop(stream);
        binder.await.expect("binder join");
        let recorded = std::fs::read_to_string(&args_log).expect("read systemctl args");
        assert_eq!(recorded.trim(), "--user start mcp-test-broker.service");
    }

    #[tokio::test]
    async fn unpaginated_tools_list_on_paginated_backend_does_not_demote_page_two_read_only_tools()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend_script = dir.path().join("paginated-backend.sh");
        let script_body = "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               id=$(printf '%s' \"$line\" | sed -n 's/.*\"id\":\"\\([^\"]*\\)\".*/\"\\1\"/p')\n\
               case \"$line\" in\n\
                 *'\"method\":\"initialize\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"paged\",\"version\":\"1\"}}}\\n' \"$id\"\n\
                   ;;\n\
                 *'\"method\":\"tools/list\"'*)\n\
                   if printf '%s' \"$line\" | grep -q '\"cursor\":\"p2\"'; then\n\
                     printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"page2_ro\",\"annotations\":{\"readOnlyHint\":true}}]}}\\n' \"$id\"\n\
                   else\n\
                     printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"page1_ro\",\"annotations\":{\"readOnlyHint\":true}}],\"nextCursor\":\"p2\"}}\\n' \"$id\"\n\
                   fi\n\
                   ;;\n\
                 *'\"method\":\"tools/call\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\\n' \"$id\"\n\
                   ;;\n\
               esac\n\
             done\n";
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(script_body)
            .arg(&backend_script)
            .status()
            .expect("write paginated backend script");
        assert!(status.success());

        let broker = BrokerRuntime::new(SupervisorConfig {
            version: crate::config::CONFIG_VERSION,
            backend: crate::config::BackendConfig {
                executable: backend_script,
                args: Vec::new(),
                cwd: None,
                protocol_version: Some("2025-06-18".to_string()),
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: crate::config::EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: crate::config::PolicyConfig {
                deny_non_read_only_tools: true,
            },
            broker: None,
        });
        let bootstrap = ClientBootstrap::default();

        // Client calls unpaginated `tools/list` FIRST (receiving only page 1 with nextCursor="p2").
        let list_reply = broker
            .handle(
                &bootstrap,
                json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
            )
            .await;
        assert_eq!(
            list_reply[0]
                .pointer("/result/nextCursor")
                .and_then(Value::as_str),
            Some("p2")
        );

        // Now calling `page2_ro` MUST trigger full paginated discovery (since catalog_complete == false)
        // and succeed under `deny_non_read_only_tools: true` instead of being blocked with -32081!
        let call_reply = broker
            .handle(
                &bootstrap,
                json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"page2_ro","arguments":{}}}),
            )
            .await;
        assert!(
            call_reply[0].get("error").is_none(),
            "page-2 read-only tool must not be demoted to mutating after unpaginated tools/list: {:?}",
            call_reply
        );
        broker.stop().await;
    }

    #[test]
    fn broker_client_invalid_request_error_sanitizes_non_conforming_json_rpc_id_types() {
        for bad in [
            json!({"jsonrpc":"2.0","id":[1, 2],"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":{"a":1},"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":true,"method":"tools/list"}),
        ] {
            let err = parse_request(&bad)
                .err()
                .expect("non-conforming id must fail parse_request");
            let reply = invalid_client_request_error(&bad, &err);
            assert_eq!(
                reply.pointer("/error/code").and_then(Value::as_i64),
                Some(-32_600)
            );
            assert_eq!(
                reply.get("id"),
                Some(&Value::Null),
                "invalid JSON-RPC id types must sanitize to null on -32600: {reply}"
            );
        }

        let missing_method = json!({"jsonrpc":"2.0","id":"req-9"});
        let err = parse_request(&missing_method)
            .err()
            .expect("missing method must fail");
        let reply = invalid_client_request_error(&missing_method, &err);
        assert_eq!(reply.get("id"), Some(&json!("req-9")));
    }
}

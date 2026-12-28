//! Single-backend supervisor runtime, transparent crash recovery, and direct stdio loop.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::io::{BufReader, BufWriter};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};

use crate::config::{SupervisorConfig, read_only_request_deadline_secs, request_deadline_secs};
use crate::process::{
    BACKEND_SHUTDOWN_TIMEOUT, BackendExchange, BackendProcess, SHUTDOWN_DEADLINE,
    inspect_proc_identity, is_generic_wrapper_or_interpreter, proc_matches_identity,
    read_bounded_pid_file, send_signal_to_pid,
};
use crate::protocol::{
    ClientBootstrap, MAX_BROKER_FRAME_BYTES, MAX_TOOLS_LIST_PAGES, ParsedRequest, ProtocolState,
    RequestPolicy, SUPERVISOR_BACKEND_ERROR, SUPERVISOR_POLICY_ERROR, classify_request,
    initialize_protocol_version, initialize_request_for_response,
    initialize_request_with_protocol_version, json_rpc_error_value, negotiated_protocol_version,
    parse_request, read_bounded_line, read_only_tools, request_with_id, response_with_id,
    update_protocol_state, validate_bootstrap, write_json_line,
};

/// Owns one supervised MCP backend process and its protocol recovery state.
pub struct Runtime {
    config: SupervisorConfig,
    backend: Option<BackendProcess>,
    pub(crate) state: ProtocolState,
    next_backend_id: u64,
    shutdown: watch::Receiver<bool>,
}

impl Runtime {
    /// Creates an idle supervisor runtime for `config`; the child process spawns lazily.
    pub fn new(config: SupervisorConfig) -> Self {
        let (_tx, shutdown) = watch::channel(false);
        Self {
            config,
            backend: None,
            state: ProtocolState::default(),
            next_backend_id: 1,
            shutdown,
        }
    }

    pub(crate) fn with_shutdown(config: SupervisorConfig, shutdown: watch::Receiver<bool>) -> Self {
        Self {
            config,
            backend: None,
            state: ProtocolState::default(),
            next_backend_id: 1,
            shutdown,
        }
    }

    pub(crate) fn adopt_bootstrap(&mut self, bootstrap: &ClientBootstrap) -> Result<()> {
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

    /// Executes one JSON-RPC message with fail-closed replay and automatic crash recovery.
    pub async fn handle(&mut self, request: Value) -> Vec<Value> {
        let parsed = match parse_request(&request) {
            Ok(parsed) => parsed,
            Err(error) => {
                let request_id = request
                    .get("id")
                    .filter(|v| matches!(v, Value::String(_) | Value::Number(_) | Value::Null))
                    .unwrap_or(&Value::Null);
                return vec![json_rpc_error_value(
                    request_id,
                    -32_600,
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
                return if parsed.has_id {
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
                        self.state.catalog_complete = false;
                    }
                    if let Some(mut response) = exchange.response.take() {
                        response = response_with_id(response, &parsed.id);
                        if !(catalog_invalidated && parsed.method == "tools/list") {
                            update_protocol_state(
                                &mut self.state,
                                &backend_request,
                                &parsed,
                                &response,
                            );
                        }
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
                    self.state.catalog_complete = false;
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

    /// Ensures the supervised backend is running and its paginated `tools/list`
    /// read-only catalog is freshly populated (used on cold start or after
    /// `notifications/tools/list_changed` before computing `tools/call` deadlines).
    pub(crate) async fn ensure_catalog_ready(&mut self) -> Result<()> {
        if self.backend.is_none() {
            return self.start_backend(true, None).await;
        }
        if self.state.catalog_complete {
            return Ok(());
        }
        let mut process = self
            .backend
            .take()
            .context("supervised backend was not started")?;
        let res = self.fetch_paginated_tool_catalog(&mut process).await;
        if res.is_ok() {
            self.backend = Some(process);
        } else {
            process.stop().await;
            self.state.read_only_tools.clear();
            self.state.tools_list_response = None;
            self.state.catalog_complete = false;
        }
        res
    }

    async fn fetch_paginated_tool_catalog(&mut self, process: &mut BackendProcess) -> Result<()> {
        self.state.read_only_tools.clear();
        self.state.tools_list_response = None;
        self.state.catalog_complete = false;

        let mut cursor: Option<String> = None;
        let mut seen_cursors = HashSet::new();
        let mut merged_read_only = HashSet::new();
        let mut first_page: Option<Value> = None;

        for page in 0..MAX_TOOLS_LIST_PAGES {
            let tools_id = self.allocate_backend_id();
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let tools_request = json!({
                "jsonrpc": "2.0",
                "id": tools_id,
                "method": "tools/list",
                "params": params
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
                    merged_read_only.extend(read_only_tools(&tools_response));
                    let next_cursor = tools_response
                        .pointer("/result/nextCursor")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    if first_page.is_none() {
                        first_page = Some(tools_response);
                    }
                    match next_cursor {
                        Some(next) if page + 1 == MAX_TOOLS_LIST_PAGES => {
                            warn!(
                                max_pages = MAX_TOOLS_LIST_PAGES,
                                read_only_count = merged_read_only.len(),
                                next_cursor = %next,
                                "backend tools/list exceeded MAX_TOOLS_LIST_PAGES; truncating catalog fail-closed (tools on later pages remain mutating)"
                            );
                            break;
                        }
                        Some(next) if seen_cursors.insert(next.clone()) => {
                            cursor = Some(next);
                        }
                        Some(repeated) => {
                            warn!(
                                pages = page + 1,
                                cursor = %repeated,
                                "backend tools/list returned a repeated nextCursor cycle; stopping pagination fail-closed"
                            );
                            break;
                        }
                        None => break,
                    }
                }
                Ok(_) => {
                    // Backend returned an error response or no result for tools/list;
                    // clear cached read-only permissions fail-closed and mark catalog
                    // complete (empty read-only set) so subsequent tools/call requests do
                    // not repeat a failing tools/list roundtrip on every call.
                    self.state.read_only_tools.clear();
                    self.state.tools_list_response = None;
                    self.state.catalog_complete = true;
                    return Ok(());
                }
                Err(error) => {
                    // Transport/pipe error during bootstrap means the backend process is unhealthy;
                    // clear stale permissions fail-closed and fail bootstrap so the broken child is stopped.
                    self.state.read_only_tools.clear();
                    self.state.tools_list_response = None;
                    return Err(error).context("refresh tools/list during backend bootstrap");
                }
            }
        }

        self.state.read_only_tools = merged_read_only;
        self.state.tools_list_response = first_page;
        self.state.catalog_complete = true;
        info!(
            count = self.state.read_only_tools.len(),
            "refreshed replay-safe MCP tool catalog during backend bootstrap"
        );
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
        self.state.catalog_complete = false;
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
        self.fetch_paginated_tool_catalog(process).await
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

    /// Stops the active supervised child process, if any.
    pub async fn stop(&mut self) {
        if let Some(process) = self.backend.take() {
            process.stop().await;
        }
    }

    pub(crate) fn detached_daemon_pid_file(&self) -> Option<PathBuf> {
        self.config.backend.detached_daemon_pid_file.clone()
    }

    pub(crate) fn detached_daemon_markers(&self) -> Vec<String> {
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
    pub(crate) async fn recycle_detached_daemon(&self) -> bool {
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

        let mut shutdown = self.shutdown.clone();
        if *shutdown.borrow() {
            info!(
                detached_daemon_pid = pid,
                "supervisor shutdown already requested; skipping detached daemon recycle"
            );
            return false;
        }
        warn!(
            detached_daemon_pid = pid,
            pid_file = %pid_file.display(),
            "recycling wedged detached backend daemon after request deadline timeout"
        );
        let term_ok = send_signal_to_pid(pid, libc::SIGTERM);
        if !term_ok {
            warn!(
                detached_daemon_pid = pid,
                "failed to deliver SIGTERM to detached backend daemon"
            );
        }

        let wait_deadline = Instant::now() + BACKEND_SHUTDOWN_TIMEOUT;
        while Instant::now() < wait_deadline {
            if *shutdown.borrow() {
                info!(
                    detached_daemon_pid = pid,
                    "supervisor shutdown preempted detached daemon recycle before SIGKILL escalation"
                );
                return false;
            }
            let markers_poll = markers.clone();
            let still_same_live = tokio::task::spawn_blocking(move || {
                proc_matches_identity(pid, original_starttime, &markers_poll)
            })
            .await
            .unwrap_or(true);
            if !still_same_live {
                return true;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        info!(
                            detached_daemon_pid = pid,
                            "supervisor shutdown preempted detached daemon recycle"
                        );
                        return false;
                    }
                }
                _ = sleep(Duration::from_millis(50)) => {}
            }
        }

        if *shutdown.borrow() {
            info!(
                detached_daemon_pid = pid,
                "supervisor shutdown preempted detached daemon SIGKILL escalation"
            );
            return false;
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
            let kill_ok = send_signal_to_pid(pid, libc::SIGKILL);
            if !kill_ok {
                warn!(
                    detached_daemon_pid = pid,
                    "failed to deliver SIGKILL to detached backend daemon"
                );
                return false;
            }
            let kill_deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < kill_deadline {
                if *shutdown.borrow() {
                    info!(
                        detached_daemon_pid = pid,
                        "supervisor shutdown preempted detached daemon SIGKILL grace wait"
                    );
                    return false;
                }
                let markers_kill = markers.clone();
                let alive = tokio::task::spawn_blocking(move || {
                    proc_matches_identity(pid, original_starttime, &markers_kill)
                })
                .await
                .unwrap_or(true);
                if !alive {
                    return true;
                }
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_ok() && *shutdown.borrow() {
                            return false;
                        }
                    }
                    _ = sleep(Duration::from_millis(25)) => {}
                }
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

/// Runs the standalone single-client `stdio` supervisor loop until EOF or `SIGTERM`/`SIGINT`.
pub async fn run_direct_stdio(config: SupervisorConfig) -> Result<()> {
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
        let has_id = request.get("id").is_some();
        let request_id = request
            .get("id")
            .filter(|v| matches!(v, Value::String(_) | Value::Number(_) | Value::Null))
            .cloned()
            .unwrap_or(Value::Null);
        let parsed = parse_request(&request).ok();
        // On cold start or after `notifications/tools/list_changed`, refresh the
        // full paginated tool catalog before classifying `tools/call` so page-2+
        // read-only tools receive the fast read-only deadline instead of falling back
        // to 240s mutating mode.
        if parsed.as_ref().is_some_and(|p| p.method == "tools/call")
            && (runtime.backend.is_none() || !runtime.state.catalog_complete)
        {
            let ro_deadline = Duration::from_secs(read_only_request_deadline_secs());
            let prep = tokio::select! {
                _ = terminate.recv() => {
                    info!("SIGTERM received during cold catalog refresh in direct stdio mode; stopping backend");
                    let _ = timeout(SHUTDOWN_DEADLINE, runtime.stop()).await;
                    return Ok(());
                }
                _ = interrupt.recv() => {
                    info!("SIGINT received during cold catalog refresh in direct stdio mode; stopping backend");
                    let _ = timeout(SHUTDOWN_DEADLINE, runtime.stop()).await;
                    return Ok(());
                }
                res = timeout(ro_deadline, runtime.ensure_catalog_ready()) => res,
            };
            match prep {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    warn!(error = %error, "direct stdio cold catalog refresh failed");
                    if has_id {
                        write_json_line(
                            &mut stdout,
                            &json_rpc_error_value(
                                &request_id,
                                SUPERVISOR_BACKEND_ERROR,
                                "The MCP backend failed to refresh its tool catalog before executing the request. The client transport remains active; retry the request.",
                            ),
                        )
                        .await?;
                    }
                    continue;
                }
                Err(_) => {
                    warn!(
                        deadline_seconds = ro_deadline.as_secs(),
                        "direct stdio cold catalog refresh exceeded read-only deadline; recycling backend"
                    );
                    runtime.stop().await;
                    runtime.state.read_only_tools.clear();
                    runtime.state.tools_list_response = None;
                    runtime.state.catalog_complete = false;
                    let recycled_detached = tokio::select! {
                        _ = terminate.recv() => {
                            info!("SIGTERM received during detached daemon recycle in direct stdio mode; exiting");
                            return Ok(());
                        }
                        _ = interrupt.recv() => {
                            info!("SIGINT received during detached daemon recycle in direct stdio mode; exiting");
                            return Ok(());
                        }
                        recycled = runtime.recycle_detached_daemon() => recycled,
                    };
                    if has_id {
                        let suffix = if recycled_detached {
                            "and the detached backend daemon were restarted"
                        } else {
                            "was restarted"
                        };
                        write_json_line(
                            &mut stdout,
                            &json_rpc_error_value(
                                &request_id,
                                SUPERVISOR_BACKEND_ERROR,
                                format!(
                                    "supervised MCP backend did not answer catalog refresh within {}s; the request was not sent and the backend {suffix}",
                                    ro_deadline.as_secs()
                                ),
                            ),
                        )
                        .await?;
                    }
                    continue;
                }
            }
        }
        let policy_before = parsed.as_ref().map(|p| classify_request(p, &runtime.state));
        let expects_response = policy_before.is_none_or(|p| p.expects_response);
        let mutating = policy_before.is_none_or(|p| !p.replay_safe);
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
                runtime.state.catalog_complete = false;
                let recycled_detached = tokio::select! {
                    _ = terminate.recv() => {
                        info!("SIGTERM received during detached daemon recycle in direct stdio mode; exiting");
                        return Ok(());
                    }
                    _ = interrupt.recv() => {
                        info!("SIGINT received during detached daemon recycle in direct stdio mode; exiting");
                        return Ok(());
                    }
                    recycled = runtime.recycle_detached_daemon() => recycled,
                };
                if !expects_response {
                    Vec::new()
                } else {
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
            }
        };
        for message in messages {
            write_json_line(&mut stdout, &message).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        BackendConfig, CONFIG_VERSION, EnvironmentConfig, PolicyConfig, SupervisorConfig,
    };
    use crate::process::cmdline_matches_markers;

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
    async fn handle_distinguishes_invalid_request_32600_and_invalid_params_32602_preserving_id() {
        let mut runtime = Runtime::new(SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: PathBuf::from("/bin/true"),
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
        });

        let missing_method = runtime.handle(json!({ "jsonrpc": "2.0", "id": 77 })).await;
        assert_eq!(missing_method.len(), 1);
        assert_eq!(missing_method[0].get("id"), Some(&json!(77)));
        assert_eq!(
            missing_method[0]
                .pointer("/error/code")
                .and_then(Value::as_i64),
            Some(-32_600)
        );

        let bad_init = runtime
            .handle(json!({
                "jsonrpc": "2.0",
                "id": "init-bad",
                "method": "initialize",
                "params": { "protocolVersion": "bad\nversion" }
            }))
            .await;
        assert_eq!(bad_init.len(), 1);
        assert_eq!(bad_init[0].get("id"), Some(&json!("init-bad")));
        assert_eq!(
            bad_init[0].pointer("/error/code").and_then(Value::as_i64),
            Some(-32_602)
        );
    }

    #[tokio::test]
    async fn fetch_paginated_tool_catalog_stops_fail_closed_on_repeated_cursor_and_page_cap() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Repeated cursor cycle: page 1 returns cursor "loop-1", page 2 returns cursor "loop-1" again.
        let cycle_script = dir.path().join("cursor-cycle.sh");
        let cycle_body = "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               id=$(printf '%s' \"$line\" | sed -n 's/.*\"id\":\"\\([^\"]*\\)\".*/\"\\1\"/p')\n\
               case \"$line\" in\n\
                 *'\"method\":\"initialize\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"cycle\",\"version\":\"1\"}}}\\n' \"$id\"\n\
                   ;;\n\
                 *'\"method\":\"tools/list\"'*)\n\
                   if printf '%s' \"$line\" | grep -q '\"cursor\":\"loop-1\"'; then\n\
                     printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"t_two\",\"annotations\":{\"readOnlyHint\":true}}],\"nextCursor\":\"loop-1\"}}\\n' \"$id\"\n\
                   else\n\
                     printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"t_one\",\"annotations\":{\"readOnlyHint\":true}}],\"nextCursor\":\"loop-1\"}}\\n' \"$id\"\n\
                   fi\n\
                   ;;\n\
               esac\n\
             done\n";
        let cycle_status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(cycle_body)
            .arg(&cycle_script)
            .status()
            .expect("write cycle script");
        assert!(cycle_status.success(), "write cycle script failed");

        let mut rt_cycle = Runtime::new(SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: cycle_script,
                args: Vec::new(),
                cwd: None,
                protocol_version: Some("2025-06-18".to_string()),
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        });
        rt_cycle
            .ensure_catalog_ready()
            .await
            .expect("cursor cycle must terminate cleanly without hanging");
        assert!(rt_cycle.state.read_only_tools.contains("t_one"));
        assert!(rt_cycle.state.read_only_tools.contains("t_two"));
        assert_eq!(rt_cycle.state.read_only_tools.len(), 2);
        rt_cycle.stop().await;

        // 2. Unbounded unique cursors (> MAX_TOOLS_LIST_PAGES = 64): stops at exactly 64 pages fail-closed.
        let cap_script = dir.path().join("cursor-cap.sh");
        let cap_body = "#!/bin/sh\n\
             page=0\n\
             while IFS= read -r line; do\n\
               id=$(printf '%s' \"$line\" | sed -n 's/.*\"id\":\"\\([^\"]*\\)\".*/\"\\1\"/p')\n\
               case \"$line\" in\n\
                 *'\"method\":\"initialize\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"cap\",\"version\":\"1\"}}}\\n' \"$id\"\n\
                   ;;\n\
                 *'\"method\":\"tools/list\"'*)\n\
                   page=$((page + 1))\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"ro_%d\",\"annotations\":{\"readOnlyHint\":true}}],\"nextCursor\":\"c_%d\"}}\\n' \"$id\" \"$page\" \"$page\"\n\
                   ;;\n\
               esac\n\
             done\n";
        let cap_status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(cap_body)
            .arg(&cap_script)
            .status()
            .expect("write cap script");
        assert!(cap_status.success(), "write cap script failed");

        let mut rt_cap = Runtime::new(SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: cap_script,
                args: Vec::new(),
                cwd: None,
                protocol_version: Some("2025-06-18".to_string()),
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        });
        rt_cap
            .ensure_catalog_ready()
            .await
            .expect("page cap must terminate cleanly");
        assert_eq!(
            rt_cap.state.read_only_tools.len(),
            MAX_TOOLS_LIST_PAGES,
            "pagination must stop at MAX_TOOLS_LIST_PAGES"
        );
        assert!(rt_cap.state.read_only_tools.contains("ro_64"));
        assert!(!rt_cap.state.read_only_tools.contains("ro_65"));
        rt_cap.stop().await;
    }

    #[tokio::test]
    async fn tools_list_changed_invalidates_catalog_and_tools_list_error_sets_catalog_complete() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 700");

        // 1. Backend emits `notifications/tools/list_changed` in the same exchange as a `tools/list`
        //    response -> Runtime must NOT repopulate stale read_only_tools from that response.
        let invalidation_script = dir.path().join("list-changed.sh");
        let inv_body = "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               id=$(printf '%s' \"$line\" | sed -n 's/.*\"id\":\\([^,}]*\\).*/\\1/p')\n\
               case \"$line\" in\n\
                 *'\"method\":\"initialize\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"inv\",\"version\":\"1\"}}}\\n' \"$id\"\n\
                   ;;\n\
                 *'\"method\":\"tools/list\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\\n'\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"stale_ro\",\"annotations\":{\"readOnlyHint\":true}}]}}\\n' \"$id\"\n\
                   ;;\n\
               esac\n\
             done\n";
        let inv_status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(inv_body)
            .arg(&invalidation_script)
            .status()
            .expect("write inv script");
        assert!(inv_status.success());

        let mut rt_inv = Runtime::new(SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: invalidation_script,
                args: Vec::new(),
                cwd: None,
                protocol_version: Some("2025-06-18".to_string()),
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        });
        rt_inv.state.read_only_tools.insert("old_ro".to_string());
        rt_inv.state.catalog_complete = true;
        let out = rt_inv
            .handle(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
            .await;
        assert_eq!(out.len(), 2, "must forward notification + response");
        assert!(
            rt_inv.state.read_only_tools.is_empty(),
            "same-exchange tools/list_changed must prevent stale read_only_tools repopulation"
        );
        assert!(!rt_inv.state.catalog_complete);
        rt_inv.stop().await;

        // 2. Backend returning a JSON-RPC error for tools/list sets catalog_complete = true
        //    with an empty read-only set so subsequent calls do not loop tools/list.
        let err_script = dir.path().join("list-err.sh");
        let err_body = "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               id=$(printf '%s' \"$line\" | sed -n 's/.*\"id\":\\([^,}]*\\).*/\\1/p')\n\
               case \"$line\" in\n\
                 *'\"method\":\"initialize\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"err\",\"version\":\"1\"}}}\\n' \"$id\"\n\
                   ;;\n\
                 *'\"method\":\"tools/list\"'*)\n\
                   printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"unsupported\"}}\\n' \"$id\"\n\
                   ;;\n\
               esac\n\
             done\n";
        let err_status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(err_body)
            .arg(&err_script)
            .status()
            .expect("write err script");
        assert!(err_status.success());

        let mut rt_err = Runtime::new(SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: err_script,
                args: Vec::new(),
                cwd: None,
                protocol_version: Some("2025-06-18".to_string()),
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        });
        rt_err
            .ensure_catalog_ready()
            .await
            .expect("tools/list error response is fail-closed Ok");
        assert!(rt_err.state.read_only_tools.is_empty());
        assert!(
            rt_err.state.catalog_complete,
            "catalog_complete must be true after tools/list error response to avoid repeated roundtrips"
        );
        rt_err.stop().await;
    }
}

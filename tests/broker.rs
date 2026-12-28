mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::{Instant, sleep, timeout};

struct Daemon {
    child: Child,
}

impl Daemon {
    async fn spawn(config: &Path, socket: &Path) -> Result<Self> {
        let child = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
            .arg("--config")
            .arg(config)
            .arg("--daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        wait_until_connectable(socket).await?;
        Ok(Self { child })
    }

    async fn spawn_with_deadline(config: &Path, socket: &Path, deadline_secs: u64) -> Result<Self> {
        let child = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
            .arg("--config")
            .arg(config)
            .arg("--daemon")
            .env(
                "MCP_SUPERVISOR_REQUEST_DEADLINE_SECS",
                deadline_secs.to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        wait_until_connectable(socket).await?;
        Ok(Self { child })
    }

    async fn kill(&mut self) -> Result<()> {
        self.child.start_kill()?;
        self.child.wait().await?;
        Ok(())
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Client {
    async fn spawn(config: &Path) -> Result<Self> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
            .arg("--config")
            .arg(config)
            .arg("--client")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().context("broker client stdin")?;
        let stdout = child.stdout.take().context("broker client stdout")?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    async fn notify(&mut self, value: Value) -> Result<()> {
        self.stdin
            .write_all(serde_json::to_string(&value)?.as_bytes())
            .await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        Ok(())
    }

    async fn request(&mut self, value: Value) -> Result<Value> {
        self.notify(value).await?;
        let mut line = String::new();
        let bytes = timeout(Duration::from_secs(5), self.stdout.read_line(&mut line))
            .await
            .context("broker client response timed out")??;
        if bytes == 0 {
            return Err(anyhow!("broker client transport closed"));
        }
        Ok(serde_json::from_str(line.trim_end_matches(['\r', '\n']))?)
    }

    async fn initialize(&mut self, client_name: &str, protocol_version: &str) -> Result<String> {
        let response = self
            .request(json!({
                "jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{
                    "protocolVersion":protocol_version,
                    "capabilities":{},
                    "clientInfo":{"name":client_name,"version":"1"}
                }
            }))
            .await?;
        if response.get("result").is_none() {
            return Err(anyhow!("broker client initialization failed: {response}"));
        }
        self.notify(json!({
            "jsonrpc":"2.0","method":"notifications/initialized","params":{}
        }))
        .await?;
        let tools = self
            .request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
            .await?;
        if tools
            .pointer("/result/tools/0/name")
            .and_then(Value::as_str)
            != Some("health")
        {
            return Err(anyhow!("broker tool catalog is invalid: {tools}"));
        }
        response
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("broker initialization omitted negotiated protocol version")
    }

    async fn health(&mut self, id: u64) -> Result<Value> {
        self.request(json!({
            "jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"health","arguments":{}}
        }))
        .await
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct TestConfig {
    _temp: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    generation: PathBuf,
}

fn test_config() -> Result<TestConfig> {
    let temp = tempfile::tempdir()?;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
    let config = temp.path().join("supervisor.json");
    let socket = temp.path().join("broker.sock");
    let lock = temp.path().join("broker.lock");
    let generation = temp.path().join("generation");
    let value = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": [],
            "protocol_version": "2025-06-18"
        },
        "environment": {
            "clear": true,
            "static": {"FIXTURE_GENERATION_FILE": generation}
        },
        "broker": {
            "socket_path": socket,
            "lock_path": lock,
            "connect_timeout_ms": 2000
        }
    });
    std::fs::write(&config, serde_json::to_vec_pretty(&value)?)?;
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))?;
    Ok(TestConfig {
        _temp: temp,
        config,
        socket,
        generation,
    })
}

fn set_static_env(config: &Path, key: &str, value: &str) -> Result<()> {
    let mut document: Value = serde_json::from_slice(&std::fs::read(config)?)?;
    let static_values = document
        .pointer_mut("/environment/static")
        .and_then(Value::as_object_mut)
        .context("test supervisor config static environment")?;
    static_values.insert(key.to_owned(), Value::String(value.to_owned()));
    std::fs::write(config, serde_json::to_vec_pretty(&document)?)?;
    std::fs::set_permissions(config, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn set_detached_daemon_config(config: &Path, pid_file: &Path, markers: &[&str]) -> Result<()> {
    let mut document: Value = serde_json::from_slice(&std::fs::read(config)?)?;
    let backend = document
        .pointer_mut("/backend")
        .and_then(Value::as_object_mut)
        .context("test supervisor config backend")?;
    backend.insert(
        "detached_daemon_pid_file".to_owned(),
        Value::String(
            pid_file
                .to_str()
                .context("pid_file is not UTF-8")?
                .to_owned(),
        ),
    );
    backend.insert(
        "detached_daemon_markers".to_owned(),
        Value::Array(
            markers
                .iter()
                .map(|m| Value::String((*m).to_owned()))
                .collect(),
        ),
    );
    std::fs::write(config, serde_json::to_vec_pretty(&document)?)?;
    std::fs::set_permissions(config, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

async fn wait_until_connectable(socket: &Path) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .context("broker test deadline exceeds the monotonic clock range")?;
    loop {
        if UnixStream::connect(socket).await.is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "broker socket did not become connectable: {}",
                socket.display()
            ));
        }
        sleep(Duration::from_millis(20)).await;
    }
}

fn generation(response: &Value) -> Option<u64> {
    response
        .pointer("/result/structuredContent/generation")
        .and_then(Value::as_u64)
}

#[tokio::test]
async fn multiple_stdio_clients_share_exactly_one_backend_owner() -> Result<()> {
    let setup = test_config()?;
    let _daemon = Daemon::spawn(&setup.config, &setup.socket).await?;
    let mut first = Client::spawn(&setup.config).await?;
    let mut second = Client::spawn(&setup.config).await?;
    assert_eq!(first.initialize("first", "2025-11-25").await?, "2025-06-18");
    assert_eq!(
        second.initialize("second", "2025-06-18").await?,
        "2025-06-18"
    );

    assert_eq!(generation(&first.health(3).await?), Some(1));
    assert_eq!(generation(&second.health(3).await?), Some(1));
    assert_eq!(std::fs::read_to_string(&setup.generation)?.trim(), "1");

    drop(first);
    assert_eq!(generation(&second.health(4).await?), Some(1));
    Ok(())
}

#[tokio::test]
async fn existing_stdio_client_rebinds_after_daemon_generation_restart() -> Result<()> {
    let setup = test_config()?;
    let mut daemon = Daemon::spawn(&setup.config, &setup.socket).await?;
    let mut client = Client::spawn(&setup.config).await?;
    assert_eq!(
        client.initialize("persistent-client", "2025-11-25").await?,
        "2025-06-18"
    );
    assert_eq!(generation(&client.health(3).await?), Some(1));

    daemon.kill().await?;
    let _replacement = Daemon::spawn(&setup.config, &setup.socket).await?;
    assert_eq!(generation(&client.health(4).await?), Some(2));
    assert!(client.child.try_wait()?.is_none());
    Ok(())
}

#[tokio::test]
async fn cached_bootstrap_is_not_blocked_by_a_long_backend_call() -> Result<()> {
    let setup = test_config()?;
    let health_started = setup._temp.path().join("health-started");
    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_MS", "1500")?;
    set_static_env(
        &setup.config,
        "FIXTURE_HEALTH_STARTED_FILE",
        health_started
            .to_str()
            .context("health marker path is not UTF-8")?,
    )?;

    let _daemon = Daemon::spawn(&setup.config, &setup.socket).await?;
    let mut first = Client::spawn(&setup.config).await?;
    let mut second = Client::spawn(&setup.config).await?;
    first.initialize("first", "2025-11-25").await?;

    let health_task = tokio::spawn(async move { first.health(3).await });
    wait_for_file(&health_started).await?;

    let second_protocol = timeout(
        Duration::from_millis(500),
        second.initialize("second", "2025-06-18"),
    )
    .await
    .context("cached MCP bootstrap was blocked by a long backend call")??;
    assert_eq!(second_protocol, "2025-06-18");
    let health_response = health_task.await??;
    assert_eq!(generation(&health_response), Some(1));
    Ok(())
}

#[tokio::test]
async fn a_stalled_backend_call_is_bounded_and_the_next_call_uses_a_fresh_backend() -> Result<()> {
    // Regression: when a backend exchange stalls indefinitely, every other
    // client request (reads, probes, health) queues behind the runtime mutex.
    // A bounded exchange must return an error and replace the wedged backend.
    let setup = test_config()?;
    let health_started = setup._temp.path().join("health-started");
    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_MS", "600000")?;
    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_GENERATION", "1")?;
    set_static_env(&setup.config, "FIXTURE_MUTATE_DELAY_MS", "600000")?;
    set_static_env(
        &setup.config,
        "FIXTURE_HEALTH_STARTED_FILE",
        health_started
            .to_str()
            .context("health marker path is not UTF-8")?,
    )?;

    let _daemon = Daemon::spawn_with_deadline(&setup.config, &setup.socket, 1).await?;
    let mut client = Client::spawn(&setup.config).await?;
    client.initialize("deadline-client", "2025-11-25").await?;

    let stalled = client.health(3).await?;
    assert_eq!(
        stalled.pointer("/error/code").and_then(Value::as_i64),
        Some(i64::from(-32_080)),
        "a stalled backend call must end as a transport error, not silence: {stalled}"
    );
    let message = stalled
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(message.contains("did not answer within 1s"), "{message}");
    assert!(
        !message.contains("outcome is unknown"),
        "a read-only tool that timed out carries no external effect: {message}"
    );

    let recovered = client.health(4).await?;
    assert_eq!(
        generation(&recovered),
        Some(2),
        "the wedged backend must be replaced so the next call is served: {recovered}"
    );

    // A mutating call that blows the deadline may already have been applied at
    // the provider; the caller must be warned instead of being invited to resend.
    let mutation = client
        .request(json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"mutate","arguments":{}}
        }))
        .await?;
    assert_eq!(
        mutation.pointer("/error/code").and_then(Value::as_i64),
        Some(i64::from(-32_080)),
        "a stalled mutation must be bounded too: {mutation}"
    );
    let mutation_message = mutation
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        mutation_message.contains("outcome is unknown")
            && mutation_message.contains("not replayed"),
        "a timed-out mutation must report an unproven outcome: {mutation_message}"
    );
    Ok(())
}

/// Regression: when a backend call stalls indefinitely and the daemon receives
/// SIGTERM, waiting unboundedly on the runtime mutex leaves the unit stuck in
/// `stop-sigterm` until the service manager sends SIGKILL. SIGTERM must bound
/// shutdown within `SHUTDOWN_DEADLINE` and reap the abandoned backend child.
#[tokio::test]
async fn sigterm_bounds_shutdown_while_a_backend_call_is_stuck() -> Result<()> {
    let setup = test_config()?;
    let health_started = setup._temp.path().join("health-started");
    let fixture_pid_file = setup._temp.path().join("fixture-pid");
    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_MS", "600000")?;
    set_static_env(
        &setup.config,
        "FIXTURE_HEALTH_STARTED_FILE",
        health_started
            .to_str()
            .context("health marker path is not UTF-8")?,
    )?;
    set_static_env(
        &setup.config,
        "FIXTURE_PID_FILE",
        fixture_pid_file
            .to_str()
            .context("fixture pid path is not UTF-8")?,
    )?;

    let mut daemon = Daemon::spawn(&setup.config, &setup.socket).await?;
    let mut client = Client::spawn(&setup.config).await?;
    client.initialize("stuck-client", "2025-11-25").await?;

    let stuck_call = tokio::spawn(async move { client.health(3).await });
    wait_for_file(&health_started).await?;

    let pid = daemon.child.id().context("daemon pid is unavailable")?;
    let delivered = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .context("deliver SIGTERM")?;
    assert!(
        delivered.success(),
        "SIGTERM was not delivered to the daemon"
    );

    // `SHUTDOWN_DEADLINE` in src/main.rs is the production bound (5 s). This
    // wait stays far below the 30 s manager stop timeout and adds only
    // scheduling margin, so it still fails when the deadline is removed.
    let exit = timeout(Duration::from_secs(10), daemon.child.wait())
        .await
        .context(
            "daemon did not exit within the shutdown deadline while the backend stayed silent",
        )??;
    assert!(exit.success(), "daemon exit status after SIGTERM: {exit}");

    // The abandoned backend must be reaped with the daemon (kill_on_drop via
    // the dropped child handle): a live orphan would collide with the next
    // start on the same profile/state.
    let fixture_pid = std::fs::read_to_string(&fixture_pid_file)?
        .trim()
        .to_owned();
    let alive = |pid: &str| -> Result<bool> {
        let status = std::process::Command::new("kill")
            .arg("-0")
            .arg(pid)
            .stderr(std::process::Stdio::null())
            .status()
            .context("spawn kill -0 for the backend fixture")?;
        Ok(status.success())
    };
    let reap_deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .context("reap deadline exceeds the monotonic clock range")?;
    while alive(&fixture_pid)? && Instant::now() < reap_deadline {
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !alive(&fixture_pid)?,
        "backend fixture {fixture_pid} survived the bounded shutdown"
    );

    stuck_call.abort();
    let _ = stuck_call.await;
    Ok(())
}

/// Regression: after a daemon cold restart, already-running stateless HTTP
/// clients often send `tools/list` or `tools/call` before any client sends
/// `initialize`. Without a synthetic bootstrap handshake, a strict MCP backend
/// rejects the uninitialized first frame and drops the connection.
#[tokio::test]
async fn cold_broker_bootstraps_strict_backend_before_non_initialize_request() -> Result<()> {
    let setup = test_config()?;
    set_static_env(&setup.config, "FIXTURE_REQUIRE_INITIALIZE", "1")?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = listener.local_addr()?;
    drop(listener);

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
        .arg("--config")
        .arg(&setup.config)
        .arg("--daemon")
        .arg("--http")
        .arg(http_addr.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    wait_until_connectable(&setup.socket).await?;

    let send_http = |body: Value| async move {
        let payload = serde_json::to_vec(&body)?;
        let mut stream = tokio::net::TcpStream::connect(http_addr).await?;
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {http_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut raw = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut raw).await?;
        let text = String::from_utf8(raw)?;
        let (_, json_body) = text
            .split_once("\r\n\r\n")
            .context("HTTP response missing header/body split")?;
        let parsed: Value = serde_json::from_str(json_body)?;
        Ok::<Value, anyhow::Error>(parsed)
    };

    // First request on cold daemon is NOT `initialize` (e.g. `tools/call` health).
    let health = timeout(
        Duration::from_secs(5),
        send_http(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "health", "arguments": {}}
        })),
    )
    .await
    .context("cold non-initialize HTTP request timed out")??;
    assert_eq!(
        generation(&health),
        Some(1),
        "strict backend must be auto-bootstrapped before serving cold HTTP call: {health}"
    );

    // Subsequent `initialize` hits the warm cached handshake cleanly.
    let init = timeout(
        Duration::from_secs(5),
        send_http(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "late-client", "version": "1"}
            }
        })),
    )
    .await
    .context("post-bootstrap initialize timed out")??;
    assert_eq!(
        init.pointer("/result/protocolVersion")
            .and_then(Value::as_str),
        Some("2025-06-18"),
        "cached handshake must answer subsequent initialize: {init}"
    );

    let _ = daemon.start_kill();
    let _ = daemon.wait().await;
    Ok(())
}

#[tokio::test]
async fn cold_bootstrap_populates_read_only_catalog_preserves_version_and_avoids_duplicate_initialized()
-> Result<()> {
    let setup = test_config()?;
    let initialized_count = setup._temp.path().join("initialized-count");
    let init_requests = setup._temp.path().join("init-requests");
    set_static_env(&setup.config, "FIXTURE_REQUIRE_INITIALIZE", "1")?;
    set_static_env(&setup.config, "FIXTURE_CRASH_ON_FIRST_HEALTH", "1")?;
    set_static_env(
        &setup.config,
        "FIXTURE_NEGOTIATE_PROTOCOL_VERSION",
        "2024-11-05",
    )?;
    set_static_env(
        &setup.config,
        "FIXTURE_INITIALIZED_COUNT_FILE",
        initialized_count.to_str().context("path is not UTF-8")?,
    )?;
    set_static_env(
        &setup.config,
        "FIXTURE_INIT_REQUESTS_FILE",
        init_requests.to_str().context("path is not UTF-8")?,
    )?;
    // Unpin backend protocol_version and turn on read-only cutover mode so
    // cold tools/call(health) can only succeed if cold bootstrap populated
    // `read_only_tools` BEFORE `classify_request`, AND replays on gen-1 crash!
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(&setup.config)?)?;
    cfg["backend"]
        .as_object_mut()
        .context("backend object")?
        .remove("protocol_version");
    cfg["policy"] = json!({"deny_non_read_only_tools": true});
    std::fs::write(&setup.config, serde_json::to_vec_pretty(&cfg)?)?;

    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let http_addr = listener.local_addr()?;
    drop(listener);

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
        .arg("--config")
        .arg(&setup.config)
        .arg("--daemon")
        .arg("--http")
        .arg(http_addr.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    wait_until_connectable(&setup.socket).await?;

    let send_http_raw = |body: Value| async move {
        let payload = serde_json::to_vec(&body)?;
        let mut stream = tokio::net::TcpStream::connect(http_addr).await?;
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {http_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut raw = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut raw).await?;
        Ok::<String, anyhow::Error>(String::from_utf8(raw)?)
    };

    // 1. Send notifications/initialized as the VERY FIRST cold frame: backend
    //    must receive exactly ONE notifications/initialized (not two!).
    let _ = timeout(
        Duration::from_secs(5),
        send_http_raw(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        })),
    )
    .await
    .context("cold notifications/initialized timed out")??;
    assert_eq!(
        std::fs::read_to_string(&initialized_count)?.trim(),
        "1",
        "cold notifications/initialized must not be sent twice to the backend"
    );

    // 2. Now send cold tools/call(health) under deny_non_read_only_tools=true
    //    and FIXTURE_CRASH_ON_FIRST_HEALTH=1: must be classified READ_ONLY,
    //    pass policy check, survive generation-1 crash via safe replay, and
    //    replay initialize with the negotiated version 2024-11-05!
    let raw_health = timeout(
        Duration::from_secs(5),
        send_http_raw(json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {"name": "health", "arguments": {}}
        })),
    )
    .await
    .context("cold health replay timed out")??;
    let (_, json_body) = raw_health
        .split_once("\r\n\r\n")
        .context("missing HTTP split for health")?;
    let health: Value = serde_json::from_str(json_body)?;
    assert_eq!(
        generation(&health),
        Some(2),
        "cold read-only health must pass policy and safely replay onto generation 2: {health}"
    );
    let versions: Vec<String> = std::fs::read_to_string(&init_requests)?
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        versions,
        vec!["2025-06-18".to_string(), "2024-11-05".to_string()],
        "second backend generation must replay the negotiated protocolVersion"
    );

    let _ = daemon.start_kill();
    let _ = daemon.wait().await;
    Ok(())
}

/// Regression: when a wedged detached shared backend daemon tracked by a lock
/// file stops responding, killing only the direct stdio shim leaves subsequent
/// shims reconnecting to the same wedged daemon forever. Read-only calls must
/// bound faster than the mutating ceiling and recycle the verified detached
/// daemon before reconnecting.
#[tokio::test]
async fn wedged_detached_daemon_is_recycled_on_read_only_deadline_timeout() -> Result<()> {
    let setup = test_config()?;
    let daemon_dir = setup._temp.path().join("detached-daemon");
    std::fs::create_dir_all(&daemon_dir)?;
    let mut detached = Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("spawn mock detached daemon")?;
    let detached_pid = detached.id().context("detached daemon pid missing")?;
    let pid_file = daemon_dir.join("daemon.lock");
    std::fs::write(&pid_file, format!("{detached_pid}\n"))?;
    std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o600))?;

    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_MS", "600000")?;
    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_GENERATION", "1")?;
    set_detached_daemon_config(&setup.config, &pid_file, &["/usr/bin/sleep"])?;

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
        .arg("--config")
        .arg(&setup.config)
        .arg("--daemon")
        .env("MCP_SUPERVISOR_REQUEST_DEADLINE_SECS", "15")
        .env("MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    wait_until_connectable(&setup.socket).await?;

    let mut client = Client::spawn(&setup.config).await?;
    client
        .initialize("detached-recovery-client", "2025-11-25")
        .await?;
    let _ = client
        .request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
        .await?;

    let started = Instant::now();
    let stalled = client.health(3).await?;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "read-only deadline (1s) must fire well before mutating ceiling (15s), took {elapsed:?}"
    );
    assert_eq!(
        stalled.pointer("/error/code").and_then(Value::as_i64),
        Some(i64::from(-32_080)),
        "stalled read-only call must return backend error: {stalled}"
    );
    let msg = stalled
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        msg.contains("detached backend daemon were restarted"),
        "error message should report detached daemon recycle: {msg}"
    );

    let exit = timeout(Duration::from_secs(2), detached.wait())
        .await
        .context("detached daemon was not terminated on deadline timeout")??;
    assert!(
        !exit.success(),
        "detached daemon should have been terminated by signal"
    );

    let recovered = client.health(4).await?;
    assert_eq!(
        generation(&recovered),
        Some(2),
        "subsequent read-only call must recover on generation 2: {recovered}"
    );

    let _ = daemon.start_kill();
    let _ = daemon.wait().await;
    Ok(())
}

#[tokio::test]
async fn unrelated_pid_in_detached_daemon_lock_is_not_signalled() -> Result<()> {
    let setup = test_config()?;
    let daemon_dir = setup._temp.path().join("detached-mismatch");
    std::fs::create_dir_all(&daemon_dir)?;
    let mut unrelated = Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("spawn unrelated process")?;
    let unrelated_pid = unrelated.id().context("unrelated pid missing")?;
    let pid_file = daemon_dir.join("daemon.lock");
    std::fs::write(&pid_file, format!("{unrelated_pid}\n"))?;
    std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o600))?;

    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_MS", "600000")?;
    set_static_env(&setup.config, "FIXTURE_HEALTH_DELAY_GENERATION", "1")?;
    set_detached_daemon_config(
        &setup.config,
        &pid_file,
        &["/usr/bin/nonexistent-example-mcp"],
    )?;

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
        .arg("--config")
        .arg(&setup.config)
        .arg("--daemon")
        .env("MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    wait_until_connectable(&setup.socket).await?;

    let mut client = Client::spawn(&setup.config).await?;
    client.initialize("mismatch-client", "2025-11-25").await?;
    let _ = client
        .request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
        .await?;

    let stalled = client.health(3).await?;
    assert_eq!(
        stalled.pointer("/error/code").and_then(Value::as_i64),
        Some(i64::from(-32_080))
    );
    assert!(
        unrelated.try_wait()?.is_none(),
        "unrelated process whose /proc cmdline does not match backend markers must never be killed"
    );

    let _ = unrelated.start_kill();
    let _ = unrelated.wait().await;
    let _ = daemon.start_kill();
    let _ = daemon.wait().await;
    Ok(())
}

#[tokio::test]
async fn broker_client_succeeds_when_http_auth_token_file_is_daemon_only() -> Result<()> {
    let setup = test_config()?;
    let daemon = Daemon::spawn(&setup.config, &setup.socket).await?;

    // Point `broker.http_auth_token_file` to a non-existent daemon-only path after
    // daemon startup (simulating a client process that cannot read the HTTP auth secret).
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&setup.config)?)?;
    cfg["broker"]["http_auth_token_file"] = Value::String(
        setup
            ._temp
            .path()
            .join("root-only-http-bearer.token")
            .to_str()
            .context("path is not UTF-8")?
            .to_owned(),
    );
    std::fs::write(&setup.config, serde_json::to_vec_pretty(&cfg)?)?;
    std::fs::set_permissions(&setup.config, std::fs::Permissions::from_mode(0o600))?;

    let mut client = Client::spawn(&setup.config).await?;
    assert_eq!(
        client.initialize("client-no-token", "2025-11-25").await?,
        "2025-06-18"
    );
    assert_eq!(generation(&client.health(3).await?), Some(1));
    drop(daemon);
    Ok(())
}

#[tokio::test]
async fn malformed_and_mismatched_broker_frames_return_protocol_error_32082() -> Result<()> {
    let setup = test_config()?;
    let _daemon = Daemon::spawn(&setup.config, &setup.socket).await?;

    for payload in [
        "not valid json\n",
        "{\"version\":99,\"bootstrap\":{},\"request\":{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}}\n",
    ] {
        let mut stream = UnixStream::connect(&setup.socket).await?;
        stream.write_all(payload.as_bytes()).await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let bytes = timeout(Duration::from_secs(3), reader.read_line(&mut line)).await??;
        assert!(bytes > 0, "broker must reply with -32082 before closing");
        let resp: Value = serde_json::from_str(line.trim_end_matches(['\r', '\n']))?;
        assert_eq!(
            resp.pointer("/messages/0/error/code")
                .and_then(Value::as_i64),
            Some(-32_082),
            "expected -32082 protocol error for {payload:?}, got {resp}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn broker_paginated_tools_list_bypasses_cache_and_replays_page_two_read_only_tool()
-> Result<()> {
    let setup = test_config()?;
    set_static_env(&setup.config, "FIXTURE_PAGINATED_TOOLS", "1")?;
    set_static_env(&setup.config, "FIXTURE_CRASH_ON_FIRST_STATUS", "1")?;
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&setup.config)?)?;
    cfg["policy"] = json!({"deny_non_read_only_tools": true});
    std::fs::write(&setup.config, serde_json::to_vec_pretty(&cfg)?)?;
    std::fs::set_permissions(&setup.config, std::fs::Permissions::from_mode(0o600))?;

    let _daemon = Daemon::spawn(&setup.config, &setup.socket).await?;
    let mut client = Client::spawn(&setup.config).await?;
    client.initialize("paginated-client", "2025-11-25").await?;

    // Page 2 request with explicit cursor MUST NOT hit the cached page-1 response.
    let page2 = client
        .request(json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"page-2"}}))
        .await?;
    let names: Vec<&str> = page2
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .context("page 2 missing tools")?
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert!(
        names.contains(&"status") && names.contains(&"mutate"),
        "paginated cursor request must return page 2, got {page2}"
    );

    // Calling page-2 read-only tool `status` crashes gen 1 and must safely replay on gen 2!
    let status = client
        .request(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"status","arguments":{}}
        }))
        .await?;
    assert_eq!(
        generation(&status),
        Some(2),
        "page-2 read-only tool must replay onto gen 2 in broker mode: {status}"
    );
    Ok(())
}

async fn wait_for_file(path: &Path) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .context("broker test deadline exceeds the monotonic clock range")?;
    loop {
        if path.is_file() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "fixture did not report a started health call: {}",
                path.display()
            ));
        }
        sleep(Duration::from_millis(20)).await;
    }
}

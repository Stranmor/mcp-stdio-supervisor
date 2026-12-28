mod common;

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::{Instant, sleep, timeout};

struct HttpDaemon {
    child: Child,
    port: u16,
}

impl HttpDaemon {
    async fn spawn(config: &Path) -> Result<Self> {
        Self::spawn_with_token(config, None).await
    }

    async fn spawn_with_token(config: &Path, auth_token_file: Option<&Path>) -> Result<Self> {
        let mut last_error = None;
        for _attempt in 0..5 {
            let port = free_loopback_port()?;
            let mut command = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"));
            command
                .arg("--config")
                .arg(config)
                .arg("--daemon")
                .arg("--http")
                .arg(format!("127.0.0.1:{port}"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            if let Some(token_path) = auth_token_file {
                command.arg("--http-auth-token-file").arg(token_path);
            }
            let mut child = command.spawn()?;
            match wait_until_http(&mut child, port).await {
                Ok(()) => return Ok(Self { child, port }),
                Err(error) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("HTTP facade did not become ready")))
    }

    async fn kill(&mut self) -> Result<()> {
        self.child.start_kill()?;
        self.child.wait().await?;
        Ok(())
    }
}

impl Drop for HttpDaemon {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct TestConfig {
    _temp: tempfile::TempDir,
    config: PathBuf,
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
        generation,
    })
}

fn free_loopback_port() -> Result<u16> {
    static RESERVED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let reserved = RESERVED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = reserved
        .lock()
        .map_err(|_| anyhow!("reserved port lock poisoned"))?;
    let mut held = Vec::new();
    for _ in 0..64 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        if guard.insert(port) {
            return Ok(port);
        }
        held.push(listener);
    }
    Err(anyhow!("could not allocate a unique loopback test port"))
}

async fn wait_until_http(child: &mut Child, port: u16) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .context("HTTP test deadline")?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(anyhow!(
                "HTTP facade exited before opening 127.0.0.1:{port} ({status})"
            ));
        }
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
            let self_connected = stream
                .local_addr()
                .map(|addr| addr.port() == port)
                .unwrap_or(false);
            if !self_connected
                && stream
                    .write_all(b"GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    .await
                    .is_ok()
            {
                let mut probe = Vec::new();
                if matches!(
                    timeout(Duration::from_millis(500), stream.read_to_end(&mut probe)).await,
                    Ok(Ok(_))
                ) && probe.starts_with(b"HTTP/1.1 ")
                {
                    if let Some(status) = child.try_wait()? {
                        return Err(anyhow!(
                            "HTTP facade exited while probing 127.0.0.1:{port} ({status})"
                        ));
                    }
                    return Ok(());
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(anyhow!("HTTP facade did not open 127.0.0.1:{port}"));
        }
        sleep(Duration::from_millis(20)).await;
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(&self) -> Result<Value> {
        serde_json::from_slice(&self.body).context("HTTP response body is not JSON")
    }
}

async fn raw_roundtrip(port: u16, request: &[u8]) -> Result<HttpResponse> {
    let mut stream = timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .context("connect HTTP facade")??;
    stream
        .write_all(request)
        .await
        .context("write HTTP request")?;
    stream.flush().await?;
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .context("read HTTP response")??;
    parse_response(&raw)
}

async fn raw_roundtrip_truncated(
    port: u16,
    head: &[u8],
    partial_body: &[u8],
) -> Result<HttpResponse> {
    let mut stream = timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .context("connect HTTP facade")??;
    stream.write_all(head).await.context("write HTTP head")?;
    stream
        .write_all(partial_body)
        .await
        .context("write partial HTTP body")?;
    stream.flush().await?;
    stream
        .shutdown()
        .await
        .context("shutdown HTTP write side")?;
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .context("read HTTP response")??;
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<HttpResponse> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("HTTP response has no header terminator")?;
    let head = std::str::from_utf8(&raw[..split]).context("HTTP response head is not UTF-8")?;
    let status_line = head
        .lines()
        .next()
        .context("HTTP response has no status line")?;
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next().context("HTTP status line has no version")?;
    let status: u16 = parts
        .next()
        .context("HTTP status line has no code")?
        .parse()?;
    Ok(HttpResponse {
        status,
        body: raw[split + 4..].to_vec(),
    })
}

async fn post_json(port: u16, value: &Value) -> Result<HttpResponse> {
    let body = serde_json::to_vec(value)?;
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut request = head.into_bytes();
    request.extend_from_slice(&body);
    raw_roundtrip(port, &request).await
}

fn initialize_request(id: u64, version: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "http-test", "version": "1"}
        }
    })
}

async fn http_initialize(port: u16, id: u64, version: &str) -> Result<Value> {
    let response = post_json(port, &initialize_request(id, version)).await?;
    assert_eq!(response.status, 200, "initialize must return 200");
    response.json()
}

#[tokio::test]
async fn http_initialize_notification_list_and_call_share_one_backend() -> Result<()> {
    let setup = test_config()?;
    let daemon = HttpDaemon::spawn(&setup.config).await?;

    let init = http_initialize(daemon.port, 1, "2025-11-25").await?;
    assert_eq!(
        init.pointer("/result/protocolVersion")
            .and_then(Value::as_str),
        Some("2025-06-18"),
        "HTTP initialize must report the pinned backend version, got {init}"
    );

    let notified = post_json(
        daemon.port,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    )
    .await?;
    assert_eq!(notified.status, 202, "notification must return 202");
    assert!(notified.body.is_empty(), "202 must carry an empty body");

    let list = post_json(
        daemon.port,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await?;
    assert_eq!(list.status, 200);
    let list_body = list.json()?;
    let names: Vec<&str> = list_body
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .context("tools/list has no tools")?
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .collect();
    assert!(
        names.contains(&"health"),
        "tools/list must advertise health: {list_body}"
    );
    assert!(
        names.contains(&"mutate"),
        "tools/list must advertise mutate: {list_body}"
    );

    let call = post_json(
        daemon.port,
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"health","arguments":{}}}),
    )
    .await?;
    assert_eq!(call.status, 200);
    let call_body = call.json()?;
    assert_eq!(
        call_body
            .pointer("/result/structuredContent/generation")
            .and_then(Value::as_u64),
        Some(1),
        "first HTTP generation must be 1: {call_body}"
    );
    assert_eq!(std::fs::read_to_string(&setup.generation)?.trim(), "1");
    Ok(())
}

#[tokio::test]
async fn http_concurrent_clients_serialize_without_mixing_responses() -> Result<()> {
    let setup = test_config()?;
    let daemon = HttpDaemon::spawn(&setup.config).await?;
    http_initialize(daemon.port, 1, "2025-06-18").await?;
    post_json(
        daemon.port,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    )
    .await?;
    let first_request = json!({"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"health","arguments":{}}});
    let second_request = json!({"jsonrpc":"2.0","id":202,"method":"tools/call","params":{"name":"health","arguments":{}}});
    let first = post_json(daemon.port, &first_request);
    let second = post_json(daemon.port, &second_request);
    let (first, second) = tokio::join!(first, second);
    let first = first?;
    let second = second?;
    assert_eq!(first.status, 200);
    assert_eq!(second.status, 200);
    let first_body = first.json()?;
    let second_body = second.json()?;
    assert_eq!(
        first_body.get("id"),
        Some(&json!(101)),
        "concurrent responses must not mix: {first_body}"
    );
    assert_eq!(
        second_body.get("id"),
        Some(&json!(202)),
        "concurrent responses must not mix: {second_body}"
    );
    assert_eq!(
        first_body
            .pointer("/result/structuredContent/generation")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        second_body
            .pointer("/result/structuredContent/generation")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(std::fs::read_to_string(&setup.generation)?.trim(), "1");
    Ok(())
}

#[tokio::test]
async fn http_get_delete_and_unknown_paths_follow_the_contract() -> Result<()> {
    let setup = test_config()?;
    let daemon = HttpDaemon::spawn(&setup.config).await?;

    let get = raw_roundtrip(
        daemon.port,
        b"GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(
        get.status, 405,
        "GET /mcp must return 405 so stateless MCP HTTP clients disable background SSE listeners"
    );

    let delete = raw_roundtrip(
        daemon.port,
        b"DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(delete.status, 204, "DELETE /mcp must return 204");

    let unknown_get = raw_roundtrip(
        daemon.port,
        b"GET /unknown HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(unknown_get.status, 404);

    let unknown_post = post_json(
        daemon.port,
        &json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
    )
    .await?;
    assert_eq!(
        unknown_post.status, 200,
        "POST /mcp must still work after 404s"
    );
    let raw_unknown_post = raw_roundtrip(
        daemon.port,
        b"POST /unknown HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await?;
    assert_eq!(
        raw_unknown_post.status, 404,
        "POST to an unknown path must return 404"
    );
    Ok(())
}

#[tokio::test]
async fn http_malformed_requests_are_rejected_without_reading_body() -> Result<()> {
    let setup = test_config()?;
    let daemon = HttpDaemon::spawn(&setup.config).await?;
    let port = daemon.port;

    let missing_length = raw_roundtrip(
        port,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
    )
    .await?;
    assert_eq!(
        missing_length.status, 411,
        "POST without Content-Length must return 411"
    );

    let missing_type = raw_roundtrip(
        port,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await?;
    assert_eq!(
        missing_type.status, 400,
        "POST without application/json must return 400"
    );

    let chunked = raw_roundtrip(
        port,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(chunked.status, 400, "chunked encoding must be rejected");

    let garbage_header = raw_roundtrip(
        port,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nBadHeaderWithoutColon\r\n\r\n",
    )
    .await?;
    assert_eq!(
        garbage_header.status, 400,
        "garbage headers must return 400"
    );

    let unknown_method = raw_roundtrip(
        port,
        b"PUT /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(
        unknown_method.status, 405,
        "unknown methods must return 405"
    );

    let liveness = post_json(port, &json!({"jsonrpc":"2.0","id":80,"method":"ping"})).await?;
    assert_eq!(
        liveness.status, 200,
        "control request must still work before version probe"
    );
    let http10 = raw_roundtrip(
        port,
        b"POST /mcp HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await?;
    assert_eq!(http10.status, 505, "non-1.1 versions must return 505");

    let invalid_json = raw_roundtrip(
        port,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 6\r\nConnection: close\r\n\r\nnot-js",
    )
    .await?;
    assert_eq!(invalid_json.status, 400, "invalid JSON must return 400");

    let batch = post_json(port, &json!([{"jsonrpc":"2.0","id":1,"method":"ping"}])).await?;
    assert_eq!(batch.status, 400, "batches must be rejected with 400");

    let giant = raw_roundtrip(
        port,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 134217728\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(
        giant.status, 413,
        "giant Content-Length must return 413 without reading a body"
    );

    let body = serde_json::to_vec(&initialize_request(90, "2025-06-18"))?;
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len() + 50
    );
    let truncated = raw_roundtrip_truncated(port, head.as_bytes(), &body[..body.len() / 2]).await?;
    assert_eq!(truncated.status, 400, "truncated bodies must return 400");

    let after = http_initialize(port, 91, "2025-06-18").await?;
    assert_eq!(
        after
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str),
        Some("2025-06-18"),
        "facade must stay usable after malformed requests"
    );
    Ok(())
}

#[tokio::test]
async fn http_daemon_restart_serves_a_new_generation() -> Result<()> {
    let setup = test_config()?;
    let mut daemon = HttpDaemon::spawn(&setup.config).await?;
    http_initialize(daemon.port, 1, "2025-06-18").await?;
    let first = post_json(
        daemon.port,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"health","arguments":{}}}),
    )
    .await?;
    assert_eq!(
        first
            .json()?
            .pointer("/result/structuredContent/generation")
            .and_then(Value::as_u64),
        Some(1)
    );
    daemon.kill().await?;

    let replacement = HttpDaemon::spawn(&setup.config).await?;
    let init = http_initialize(replacement.port, 1, "2025-11-25").await?;
    assert_eq!(
        init.pointer("/result/protocolVersion")
            .and_then(Value::as_str),
        Some("2025-06-18")
    );
    let second = post_json(
        replacement.port,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"health","arguments":{}}}),
    )
    .await?;
    assert_eq!(
        second
            .json()?
            .pointer("/result/structuredContent/generation")
            .and_then(Value::as_u64),
        Some(2),
        "restarted daemon must own a new backend generation"
    );
    Ok(())
}

#[tokio::test]
async fn http_non_loopback_bind_is_rejected() -> Result<()> {
    let setup = test_config()?;
    let port = free_loopback_port()?;
    let output = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
        .arg("--config")
        .arg(&setup.config)
        .arg("--daemon")
        .arg("--http")
        .arg(format!("0.0.0.0:{port}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await?;
    assert!(
        !output.status.success(),
        "non-loopback HTTP bind must fail closed"
    );
    Ok(())
}

#[tokio::test]
async fn http_host_origin_and_bearer_auth_guards_enforce_security() -> Result<()> {
    let setup = test_config()?;
    let token = "test-secret-bearer-token-0123456789abcdef";
    let token_path = setup._temp.path().join("http-auth.token");
    std::fs::write(&token_path, format!("{token}\n"))?;
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;

    let daemon = HttpDaemon::spawn_with_token(&setup.config, Some(&token_path)).await?;
    let port = daemon.port;

    let list_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }))?;

    // 1. Unauthenticated POST /mcp -> 401 Unauthorized
    let no_auth = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        list_body.len()
    );
    let mut req = no_auth.into_bytes();
    req.extend_from_slice(&list_body);
    let resp = raw_roundtrip(daemon.port, &req).await?;
    assert_eq!(
        resp.status, 401,
        "POST without Authorization must return 401"
    );
    assert!(
        resp.body.is_empty(),
        "401 response must not leak tool catalog"
    );

    // 2. Unauthenticated GET /mcp and DELETE /mcp -> 401 Unauthorized
    let unauth_get = raw_roundtrip(
        daemon.port,
        format!("GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    assert_eq!(
        unauth_get.status, 401,
        "GET without Authorization must return 401"
    );

    // 3. Wrong Bearer token -> 401 Unauthorized
    let bad_auth = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer wrong-token-0123456789abcdef\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        list_body.len()
    );
    let mut req = bad_auth.into_bytes();
    req.extend_from_slice(&list_body);
    let resp = raw_roundtrip(daemon.port, &req).await?;
    assert_eq!(resp.status, 401, "wrong Bearer token must return 401");

    // 4. External Origin (even with valid Bearer token) -> 403 Forbidden
    let evil_origin = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        list_body.len()
    );
    let mut req = evil_origin.into_bytes();
    req.extend_from_slice(&list_body);
    let resp = raw_roundtrip(daemon.port, &req).await?;
    assert_eq!(
        resp.status, 403,
        "external Origin must return 403 even with valid token"
    );

    // 5. DNS-rebinding Host (even with valid Bearer token) -> 403 Forbidden
    let evil_host = format!(
        "POST /mcp HTTP/1.1\r\nHost: evil.example:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        list_body.len()
    );
    let mut req = evil_host.into_bytes();
    req.extend_from_slice(&list_body);
    let resp = raw_roundtrip(daemon.port, &req).await?;
    assert_eq!(
        resp.status, 403,
        "non-loopback Host must return 403 even with valid token"
    );

    // 6. Missing Host header -> 400 Bad Request
    let missing_host = format!(
        "POST /mcp HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        list_body.len()
    );
    let mut req = missing_host.into_bytes();
    req.extend_from_slice(&list_body);
    let resp = raw_roundtrip(daemon.port, &req).await?;
    assert_eq!(resp.status, 400, "missing Host header must return 400");

    // 7. Valid Bearer token + loopback Host -> 200 OK
    let valid_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        list_body.len()
    );
    let mut req = valid_req.into_bytes();
    req.extend_from_slice(&list_body);
    let resp = raw_roundtrip(daemon.port, &req).await?;
    assert_eq!(
        resp.status, 200,
        "valid Bearer token + loopback Host must return 200"
    );
    let body = resp.json()?;
    assert!(
        body.pointer("/result/tools")
            .and_then(Value::as_array)
            .is_some(),
        "authorized tools/list must return tool catalog: {body}"
    );

    // 8. Authorized GET /mcp -> 405 Method Not Allowed (liveness contract preserved)
    let auth_get = raw_roundtrip(
        daemon.port,
        format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    assert_eq!(auth_get.status, 405, "authorized GET /mcp must return 405");

    Ok(())
}

#[tokio::test]
async fn http_auth_token_file_rejects_non_0600_permissions() -> Result<()> {
    let setup = test_config()?;
    let token_path = setup._temp.path().join("world-readable.token");
    std::fs::write(&token_path, "test-secret-bearer-token-0123456789abcdef\n")?;
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644))?;

    let port = free_loopback_port()?;
    let output = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
        .arg("--config")
        .arg(&setup.config)
        .arg("--daemon")
        .arg("--http")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--http-auth-token-file")
        .arg(&token_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await?;
    assert!(
        !output.status.success(),
        "0644 token file must fail closed at startup"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("0600"),
        "startup error must mention 0600 owner-only requirement, got: {stderr}"
    );
    Ok(())
}

#[tokio::test]
async fn http_127_slash_8_expect_100_continue_duplicate_content_type_and_auth_before_405()
-> Result<()> {
    let setup = test_config()?;
    let token = "test-secret-bearer-token-0123456789abcdef";
    let token_path = setup._temp.path().join("http-auth.token");
    std::fs::write(&token_path, format!("{token}\n"))?;
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;

    let daemon = HttpDaemon::spawn_with_token(&setup.config, Some(&token_path)).await?;
    let port = daemon.port;

    let ping_body = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":77,"method":"ping"}))?;

    // 1. Non-127.0.0.1 loopback Host/Origin (127.12.34.56) is accepted.
    let mut loopback8 = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.12.34.56:{port}\r\nOrigin: http://127.12.34.56:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ping_body.len()
    )
    .into_bytes();
    loopback8.extend_from_slice(&ping_body);
    let resp = raw_roundtrip(port, &loopback8).await?;
    assert_eq!(
        resp.status, 200,
        "127.12.34.56 loopback Host/Origin must return 200"
    );

    // 2. Expect: 100-continue emits interim 100 Continue before reading body and replying 200 OK.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ping_body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    let mut interim = [0u8; 25];
    timeout(Duration::from_secs(3), stream.read_exact(&mut interim)).await??;
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    stream.write_all(&ping_body).await?;
    stream.flush().await?;
    let mut rest = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut rest)).await??;
    let final_resp = parse_response(&rest)?;
    assert_eq!(final_resp.status, 200);
    assert_eq!(final_resp.json()?.get("id"), Some(&json!(77)));

    // 3. Unknown Expect returns 417 Expectation Failed.
    let bad_expect = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nExpect: unknown-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ping_body.len()
    );
    assert_eq!(
        raw_roundtrip(port, bad_expect.as_bytes()).await?.status,
        417
    );

    // 4. Duplicate Content-Type returns 400 Bad Request.
    let dup_ct = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ping_body.len()
    );
    assert_eq!(raw_roundtrip(port, dup_ct.as_bytes()).await?.status, 400);

    // 5. Unknown method (PUT) still enforces Host (403) and Bearer auth (401) BEFORE 405!
    let evil_put =
        format!("PUT /mcp HTTP/1.1\r\nHost: evil.example:{port}\r\nConnection: close\r\n\r\n");
    assert_eq!(raw_roundtrip(port, evil_put.as_bytes()).await?.status, 403);
    let unauth_put =
        format!("PUT /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    assert_eq!(
        raw_roundtrip(port, unauth_put.as_bytes()).await?.status,
        401
    );
    let auth_put = format!(
        "PUT /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(raw_roundtrip(port, auth_put.as_bytes()).await?.status, 405);
    Ok(())
}

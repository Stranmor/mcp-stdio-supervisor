mod common;

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Client {
    async fn spawn(config: &Path) -> Result<Self> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
            .arg("--config")
            .arg(config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().context("supervisor stdin")?;
        let stdout = child.stdout.take().context("supervisor stdout")?;
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
        })
    }

    fn close_stdin(&mut self) {
        drop(self.stdin.take());
    }

    async fn notify(&mut self, value: Value) -> Result<()> {
        let stdin = self.stdin.as_mut().context("supervisor stdin closed")?;
        stdin
            .write_all(serde_json::to_string(&value)?.as_bytes())
            .await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(())
    }

    async fn request(&mut self, value: Value) -> Result<Value> {
        self.notify(value).await?;
        let mut line = String::new();
        timeout(Duration::from_secs(5), self.stdout.read_line(&mut line))
            .await
            .context("supervisor response timed out")??;
        Ok(serde_json::from_str(line.trim_end_matches(['\r', '\n']))?)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

#[tokio::test]
async fn backend_crashes_never_close_the_client_transport() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let config_path = temp.path().join("supervisor.json");
    let generation_file = temp.path().join("generation");
    let config = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": []
        },
        "environment": {
            "clear": true,
            "static": {
                "FIXTURE_GENERATION_FILE": generation_file,
                "FIXTURE_CRASH_ON_FIRST_HEALTH": "1",
                "FIXTURE_CRASH_ON_MUTATION": "1"
            }
        }
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    let mut client = Client::spawn(&config_path).await?;
    let initialized = client
        .request(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
        }))
        .await?;
    assert!(initialized.get("result").is_some());
    client
        .notify(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}))
        .await?;
    let tools = client
        .request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
        .await?;
    assert_eq!(
        tools
            .pointer("/result/tools/0/name")
            .and_then(Value::as_str),
        Some("health")
    );

    let health = client
        .request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"health","arguments":{}}
        }))
        .await?;
    assert_eq!(
        health
            .pointer("/result/structuredContent/tool")
            .and_then(Value::as_str),
        Some("health")
    );
    assert_eq!(
        health
            .pointer("/result/structuredContent/generation")
            .and_then(Value::as_u64),
        Some(2)
    );

    let mutation = client
        .request(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mutate","arguments":{}}
        }))
        .await?;
    assert_eq!(
        mutation.pointer("/error/code").and_then(Value::as_i64),
        Some(-32_080)
    );
    assert_eq!(
        mutation
            .pointer("/error/data/transport_active")
            .and_then(Value::as_bool),
        Some(true)
    );

    let health_after_mutation = client
        .request(json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"health","arguments":{}}
        }))
        .await?;
    assert_eq!(
        health_after_mutation
            .pointer("/result/structuredContent/tool")
            .and_then(Value::as_str),
        Some("health")
    );
    assert!(client.child.try_wait()?.is_none());
    Ok(())
}

#[tokio::test]
async fn read_only_cutover_blocks_unadvertised_mutations_without_closing_transport() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let config_path = temp.path().join("supervisor.json");
    let generation_file = temp.path().join("generation");
    let config = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": []
        },
        "environment": {
            "clear": true,
            "static": {"FIXTURE_GENERATION_FILE": generation_file}
        },
        "policy": {"deny_non_read_only_tools": true}
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    let mut client = Client::spawn(&config_path).await?;
    client.request(json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
    })).await?;
    client
        .notify(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}))
        .await?;
    client
        .request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
        .await?;
    let denied = client
        .request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mutate","arguments":{}}
        }))
        .await?;
    assert_eq!(
        denied.pointer("/error/code").and_then(Value::as_i64),
        Some(-32_081)
    );
    let health = client
        .request(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"health","arguments":{}}
        }))
        .await?;
    assert!(health.get("result").is_some());
    assert!(client.child.try_wait()?.is_none());
    Ok(())
}

#[tokio::test]
async fn backend_crash_invalidates_stale_read_only_catalog_on_gen2_restart() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let config_path = temp.path().join("supervisor.json");
    let generation_file = temp.path().join("generation");
    let config = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": []
        },
        "environment": {
            "clear": true,
            "static": {
                "FIXTURE_GENERATION_FILE": generation_file,
                "FIXTURE_CRASH_ON_FIRST_HEALTH": "1",
                "FIXTURE_DROP_HEALTH_READ_ONLY_ON_GEN2": "1"
            }
        },
        "policy": {"deny_non_read_only_tools": true}
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    let mut client = Client::spawn(&config_path).await?;
    client
        .request(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
        }))
        .await?;
    client
        .notify(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}))
        .await?;
    client
        .request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
        .await?;

    // On gen 1, `health` is readOnlyHint=true and crashes mid-flight.
    // On gen 2 restart, `tools/list` drops readOnlyHint from `health`.
    // The supervisor MUST NOT replay `health` on gen 2 and MUST reject it fail-closed (-32081).
    let replay_blocked = client
        .request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"health","arguments":{}}
        }))
        .await?;
    assert_eq!(
        replay_blocked
            .pointer("/error/code")
            .and_then(Value::as_i64),
        Some(-32_081),
        "gen-2 revocation of readOnlyHint must block replay fail-closed: {replay_blocked}"
    );
    Ok(())
}

#[tokio::test]
async fn direct_stdio_sigterm_bounds_shutdown_during_in_flight_stalled_request() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let config_path = temp.path().join("supervisor.json");
    let generation_file = temp.path().join("generation");
    let started_file = temp.path().join("health_started");
    let pid_file = temp.path().join("backend_pid");
    let config = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": []
        },
        "environment": {
            "clear": true,
            "static": {
                "FIXTURE_GENERATION_FILE": generation_file,
                "FIXTURE_HEALTH_DELAY_MS": "60000",
                "FIXTURE_HEALTH_STARTED_FILE": started_file,
                "FIXTURE_PID_FILE": pid_file
            }
        }
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    let mut client = Client::spawn(&config_path).await?;
    client
        .request(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
        }))
        .await?;
    client
        .notify(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}))
        .await?;
    // Kick off a 60s stalled request in direct stdio mode
    client
        .notify(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"health","arguments":{}}
        }))
        .await?;

    let wait_start = tokio::time::Instant::now();
    while !started_file.exists() && wait_start.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        started_file.exists(),
        "fixture must enter stalled health call"
    );

    let sup_pid = client.child.id().context("supervisor pid")?;
    let term_start = tokio::time::Instant::now();
    let status = Command::new("kill")
        .arg("-TERM")
        .arg(sup_pid.to_string())
        .status()
        .await?;
    assert!(status.success(), "SIGTERM delivery failed");

    let exit = timeout(Duration::from_secs(4), client.child.wait())
        .await
        .context("direct stdio supervisor did not exit within bounded SIGTERM window")??;
    assert!(
        exit.success(),
        "direct stdio supervisor should exit cleanly on SIGTERM, got {exit:?}"
    );
    assert!(
        term_start.elapsed() < Duration::from_secs(4),
        "SIGTERM must preempt in-flight 60s backend call immediately"
    );
    Ok(())
}

#[tokio::test]
async fn backend_stop_sends_sigterm_before_sigkill_and_escalates_when_ignored() -> Result<()> {
    // 1. Graceful SIGTERM path: backend ignores stdin EOF, traps SIGTERM, writes marker, and exits 0.
    let temp = tempfile::tempdir()?;
    let config_path = temp.path().join("supervisor-term.json");
    let generation_file = temp.path().join("generation-term");
    let term_marker = temp.path().join("term-marker");
    let config = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": []
        },
        "environment": {
            "clear": true,
            "static": {
                "FIXTURE_GENERATION_FILE": generation_file,
                "FIXTURE_IGNORE_STDIN_EOF": "1",
                "FIXTURE_TERM_MARKER_FILE": term_marker
            }
        }
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    let mut client = Client::spawn(&config_path).await?;
    client
        .request(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
        }))
        .await?;
    // Close client stdin so direct stdio supervisor stops the backend cleanly.
    client.close_stdin();
    let status = timeout(Duration::from_secs(4), client.child.wait())
        .await
        .context("supervisor did not exit after client EOF")??;
    assert!(status.success(), "supervisor should exit cleanly: {status}");
    assert_eq!(
        std::fs::read_to_string(&term_marker)?.trim(),
        "sigterm",
        "BackendProcess::stop must deliver SIGTERM before escalating to SIGKILL"
    );

    // 2. SIGKILL escalation path: backend ignores both EOF and SIGTERM; supervisor must escalate and reap it.
    let config_kill = temp.path().join("supervisor-kill.json");
    let generation_kill = temp.path().join("generation-kill");
    let pid_file = temp.path().join("ignored-sigterm.pid");
    let config = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": []
        },
        "environment": {
            "clear": true,
            "static": {
                "FIXTURE_GENERATION_FILE": generation_kill,
                "FIXTURE_IGNORE_STDIN_EOF": "1",
                "FIXTURE_IGNORE_SIGTERM": "1",
                "FIXTURE_PID_FILE": pid_file
            }
        }
    });
    std::fs::write(&config_kill, serde_json::to_vec_pretty(&config)?)?;
    std::fs::set_permissions(
        &config_kill,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    let mut client = Client::spawn(&config_kill).await?;
    client
        .request(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
        }))
        .await?;
    let backend_pid: i32 = std::fs::read_to_string(&pid_file)?.trim().parse()?;
    client.close_stdin();
    let status = timeout(Duration::from_secs(5), client.child.wait())
        .await
        .context("supervisor did not escalate to SIGKILL on SIGTERM-ignoring backend")??;
    assert!(
        status.success(),
        "supervisor should exit cleanly after SIGKILL: {status}"
    );
    let alive = std::process::Command::new("kill")
        .arg("-0")
        .arg(backend_pid.to_string())
        .stderr(Stdio::null())
        .status()?
        .success();
    assert!(
        !alive,
        "SIGTERM-ignoring backend must be terminated via SIGKILL"
    );
    Ok(())
}

#[tokio::test]
async fn direct_stdio_learns_paginated_tools_and_enforces_cold_read_only_deadline() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let config_path = temp.path().join("supervisor-paginated.json");
    let generation_file = temp.path().join("generation");
    let config = json!({
        "version": 1,
        "backend": {
            "executable": common::fixture_bin(),
            "args": []
        },
        "environment": {
            "clear": true,
            "static": {
                "FIXTURE_GENERATION_FILE": generation_file,
                "FIXTURE_PAGINATED_TOOLS": "1",
                "FIXTURE_CRASH_ON_FIRST_STATUS": "1",
                "FIXTURE_HEALTH_DELAY_MS": "60000",
                "FIXTURE_HEALTH_DELAY_GENERATION": "2"
            }
        },
        "policy": {"deny_non_read_only_tools": true}
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"))
        .arg("--config")
        .arg(&config_path)
        .env("MCP_SUPERVISOR_REQUEST_DEADLINE_SECS", "15")
        .env("MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdin = child.stdin.take().context("supervisor stdin")?;
    let stdout = child.stdout.take().context("supervisor stdout")?;
    let mut client = Client {
        child,
        stdin: Some(stdin),
        stdout: BufReader::new(stdout),
    };

    client
        .request(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
        }))
        .await?;
    client
        .notify(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}))
        .await?;

    // Cold tools/call on page-2 read-only tool `status` WITHOUT prior client tools/list:
    // supervisor must walk all nextCursor pages, classify `status` as read-only, pass policy,
    // survive gen-1 crash, and replay cleanly onto gen 2!
    let status_res = client
        .request(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"status","arguments":{}}
        }))
        .await?;
    assert_eq!(
        status_res
            .pointer("/result/structuredContent/generation")
            .and_then(Value::as_u64),
        Some(2),
        "page-2 read-only tool must be learned and replayed safely: {status_res}"
    );

    // Now call stalled `health` on gen 2: must use the 1s read-only deadline (not 15s) and omit "outcome is unknown".
    let started = tokio::time::Instant::now();
    let timed_out = client
        .request(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"health","arguments":{}}
        }))
        .await?;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "direct stdio read-only call must use 1s read-only deadline"
    );
    assert_eq!(
        timed_out.pointer("/error/code").and_then(Value::as_i64),
        Some(-32_080)
    );
    let msg = timed_out
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        msg.contains("did not answer within 1s") && !msg.contains("outcome is unknown"),
        "unexpected read-only timeout message: {msg}"
    );
    Ok(())
}

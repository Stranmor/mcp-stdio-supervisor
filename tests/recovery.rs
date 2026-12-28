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
    stdin: ChildStdin,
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
            "executable": env!("CARGO_BIN_EXE_mcp-stdio-supervisor-fixture"),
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
            "executable": env!("CARGO_BIN_EXE_mcp-stdio-supervisor-fixture"),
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

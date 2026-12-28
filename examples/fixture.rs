use std::path::PathBuf;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{Duration, sleep};

#[tokio::main]
async fn main() -> Result<()> {
    let generation_file = PathBuf::from(
        std::env::var("FIXTURE_GENERATION_FILE").context("FIXTURE_GENERATION_FILE is required")?,
    );
    let generation = next_generation(&generation_file)?;
    let crash_first_health = std::env::var("FIXTURE_CRASH_ON_FIRST_HEALTH").as_deref() == Ok("1");
    let crash_first_status = std::env::var("FIXTURE_CRASH_ON_FIRST_STATUS").as_deref() == Ok("1");
    let crash_mutation = std::env::var("FIXTURE_CRASH_ON_MUTATION").as_deref() == Ok("1");
    let drop_health_ro_on_gen2 =
        std::env::var("FIXTURE_DROP_HEALTH_READ_ONLY_ON_GEN2").as_deref() == Ok("1");
    let paginated_tools = std::env::var("FIXTURE_PAGINATED_TOOLS").as_deref() == Ok("1");
    let require_initialize = std::env::var("FIXTURE_REQUIRE_INITIALIZE").as_deref() == Ok("1");
    let ignore_stdin_eof = std::env::var("FIXTURE_IGNORE_STDIN_EOF").as_deref() == Ok("1");
    let ignore_sigterm = std::env::var("FIXTURE_IGNORE_SIGTERM").as_deref() == Ok("1");
    let term_marker_file = std::env::var_os("FIXTURE_TERM_MARKER_FILE").map(PathBuf::from);
    let negotiate_protocol_version = std::env::var("FIXTURE_NEGOTIATE_PROTOCOL_VERSION").ok();
    let initialized_count_file =
        std::env::var_os("FIXTURE_INITIALIZED_COUNT_FILE").map(PathBuf::from);
    let init_requests_file = std::env::var_os("FIXTURE_INIT_REQUESTS_FILE").map(PathBuf::from);
    let mut initialized = false;
    let health_delay_ms = std::env::var("FIXTURE_HEALTH_DELAY_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    // Limits the stall to one backend generation, so a test can prove that the
    // supervisor abandons the wedged backend and serves the next call from a
    // fresh one.
    let health_delay_generation = std::env::var("FIXTURE_HEALTH_DELAY_GENERATION")
        .ok()
        .and_then(|value| value.parse::<u64>().ok());
    let mutate_delay_generation = std::env::var("FIXTURE_MUTATE_DELAY_GENERATION")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok());
    let health_started_file = std::env::var_os("FIXTURE_HEALTH_STARTED_FILE").map(PathBuf::from);
    let pid_file = std::env::var_os("FIXTURE_PID_FILE").map(PathBuf::from);
    if let Some(path) = &pid_file {
        std::fs::write(path, std::process::id().to_string())?;
    }

    let mut sigterm = if ignore_sigterm || term_marker_file.is_some() {
        Some(signal(SignalKind::terminate())?)
    } else {
        None
    };

    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = BufWriter::new(tokio::io::stdout());
    let mut line = String::new();
    loop {
        line.clear();
        let read_bytes = if let Some(sig) = sigterm.as_mut() {
            tokio::select! {
                biased;
                _ = sig.recv() => {
                    if let Some(path) = &term_marker_file {
                        let _ = std::fs::write(path, "sigterm");
                    }
                    if ignore_sigterm {
                        continue;
                    }
                    return Ok(());
                }
                res = stdin.read_line(&mut line) => res?,
            }
        } else {
            stdin.read_line(&mut line).await?
        };
        if read_bytes == 0 {
            if ignore_stdin_eof {
                if let Some(sig) = sigterm.as_mut() {
                    loop {
                        let _ = sig.recv().await;
                        if let Some(path) = &term_marker_file {
                            let _ = std::fs::write(path, "sigterm");
                        }
                        if !ignore_sigterm {
                            return Ok(());
                        }
                    }
                } else {
                    sleep(Duration::from_secs(60)).await;
                }
            }
            return Ok(());
        }
        let value: Value = serde_json::from_str(line.trim_end_matches(['\r', '\n']))?;
        let method = value
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if method == "notifications/initialized" {
            if let Some(path) = &initialized_count_file {
                let _ = next_generation(path)?;
            }
            continue;
        }
        let Some(id) = value.get("id").cloned() else {
            continue;
        };
        if require_initialize && !initialized && method != "initialize" {
            // Simulate strict rmcp servers that abort the session if any
            // non-initialize request arrives before the MCP handshake.
            std::process::exit(44);
        }
        if method == "initialize" {
            initialized = true;
            if let Some(path) = &init_requests_file {
                let requested = value
                    .pointer("/params/protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let mut existing = std::fs::read_to_string(path).unwrap_or_default();
                existing.push_str(requested);
                existing.push('\n');
                std::fs::write(path, existing)?;
            }
        }
        let tool_name = value
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mutate_delay_ms = std::env::var("FIXTURE_MUTATE_DELAY_MS")
            .ok()
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(0);
        if method == "tools/call"
            && tool_name == "mutate"
            && mutate_delay_ms > 0
            && mutate_delay_generation.is_none_or(|only| only == generation)
        {
            sleep(Duration::from_millis(mutate_delay_ms)).await;
        }
        if method == "tools/call"
            && tool_name == "health"
            && health_delay_ms > 0
            && health_delay_generation.is_none_or(|only| only == generation)
        {
            if let Some(path) = &health_started_file {
                std::fs::write(path, "started")?;
            }
            sleep(Duration::from_millis(health_delay_ms)).await;
        }
        let result = match method {
            "initialize" => json!({
                "protocolVersion": negotiate_protocol_version
                    .as_deref()
                    .or_else(|| value.pointer("/params/protocolVersion").and_then(Value::as_str))
                    .unwrap_or("2025-11-25"),
                "capabilities":{"tools":{"listChanged":false}},
                "serverInfo":{"name":"supervisor-fixture","version":"1"}
            }),
            "tools/list" => {
                let health_ro = !(drop_health_ro_on_gen2 && generation >= 2);
                if paginated_tools {
                    match value.pointer("/params/cursor").and_then(Value::as_str) {
                        None => json!({
                            "tools": [
                                {"name":"health","description":"read","inputSchema":{"type":"object"},"annotations":{"readOnlyHint": health_ro}}
                            ],
                            "nextCursor": "page-2"
                        }),
                        Some("page-2") => json!({
                            "tools": [
                                {"name":"status","description":"read page 2","inputSchema":{"type":"object"},"annotations":{"readOnlyHint": true}},
                                {"name":"mutate","description":"write","inputSchema":{"type":"object"},"annotations":{"readOnlyHint": false}}
                            ]
                        }),
                        Some(_) => json!({"tools": []}),
                    }
                } else {
                    json!({"tools":[
                        {"name":"health","description":"read","inputSchema":{"type":"object"},"annotations":{"readOnlyHint": health_ro}},
                        {"name":"mutate","description":"write","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}
                    ]})
                }
            }
            "tools/call" => {
                let name = tool_name;
                if name == "health" && crash_first_health && generation == 1 {
                    std::process::exit(42);
                }
                if name == "status" && crash_first_status && generation == 1 {
                    std::process::exit(45);
                }
                if name == "mutate" && crash_mutation {
                    std::process::exit(43);
                }
                json!({"content":[{"type":"text","text":"ok"}],"isError":false,"structuredContent":{"generation":generation,"tool":name}})
            }
            _ => json!({}),
        };
        let response = serde_json::to_string(&json!({"jsonrpc":"2.0","id":id,"result":result}))?;
        stdout.write_all(response.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
}

fn next_generation(path: &std::path::Path) -> Result<u64> {
    let current = std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let next = current.saturating_add(1);
    std::fs::write(path, next.to_string())?;
    Ok(next)
}

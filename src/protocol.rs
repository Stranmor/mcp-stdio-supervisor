//! JSON-RPC 2.0 framing, MCP protocol version pinning, and fail-closed replay classification.

use std::collections::HashSet;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tracing::info;

/// Maximum JSON-RPC / broker / HTTP frame size (64 MiB).
pub const MAX_BROKER_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Backend crashed, timed out, or failed after safe replay.
pub const SUPERVISOR_BACKEND_ERROR: i32 = -32_080;

/// Request blocked by `policy.deny_non_read_only_tools = true`.
pub const SUPERVISOR_POLICY_ERROR: i32 = -32_081;

/// Malformed JSON-RPC envelope or incompatible broker protocol version.
pub const SUPERVISOR_PROTOCOL_ERROR: i32 = -32_082;

/// Replay and response-expectation policy derived for a parsed JSON-RPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestPolicy {
    pub expects_response: bool,
    pub replay_safe: bool,
}

impl RequestPolicy {
    pub const READ_ONLY: Self = Self {
        expects_response: true,
        replay_safe: true,
    };
    pub const MUTATING: Self = Self {
        expects_response: true,
        replay_safe: false,
    };
    pub const REPLAYABLE_NOTIFICATION: Self = Self {
        expects_response: false,
        replay_safe: true,
    };
    pub const NON_REPLAYABLE_NOTIFICATION: Self = Self {
        expects_response: false,
        replay_safe: false,
    };
}

/// Optional handshake messages forwarded by a broker client on reconnect.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientBootstrap {
    pub initialize: Option<Value>,
    pub initialized: Option<Value>,
}

/// Session-scoped MCP handshake and dynamically discovered read-only tool catalog.
#[derive(Clone, Default)]
pub struct ProtocolState {
    pub initialize_request: Option<Value>,
    pub initialize_response: Option<Value>,
    pub initialized_notification: Option<Value>,
    pub tools_list_response: Option<Value>,
    pub read_only_tools: HashSet<String>,
}

impl ProtocolState {
    pub fn bootstrap(&self) -> ClientBootstrap {
        ClientBootstrap {
            initialize: self.initialize_request.clone(),
            initialized: self.initialized_notification.clone(),
        }
    }
}

/// Parsed fields extracted from a JSON-RPC 2.0 request or notification.
pub struct ParsedRequest {
    pub id: Value,
    pub method: String,
    pub tool_name: Option<String>,
}

/// Parses and validates the minimal JSON-RPC 2.0 envelope required for routing.
pub fn parse_request(value: &Value) -> Result<ParsedRequest> {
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

/// Validates optional `initialize` and `notifications/initialized` frames inside a [`ClientBootstrap`].
pub fn validate_bootstrap(bootstrap: &ClientBootstrap) -> Result<()> {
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

/// Returns `true` for protocol-level MCP methods that are unconditionally read-only.
pub fn is_always_read_only_method(method: &str) -> bool {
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

/// Checks whether a tool descriptor from `tools/list` explicitly opts into `readOnlyHint: true`.
pub fn tool_is_read_only(tool: &Value) -> bool {
    tool.pointer("/annotations/readOnlyHint")
        .or_else(|| tool.pointer("/annotations/read_only_hint"))
        .and_then(Value::as_bool)
        == Some(true)
}

/// Classifies a parsed JSON-RPC message against the currently verified read-only tool catalog.
///
/// Unannotated tools and unknown methods fail closed as [`RequestPolicy::MUTATING`].
pub fn classify_request(request: &ParsedRequest, state: &ProtocolState) -> RequestPolicy {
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

/// Updates backend-side protocol state from a successful `initialize` or `tools/list` response.
pub fn update_protocol_state(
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

/// Updates client-side protocol state tracked by `--client` across broker reconnects.
pub fn update_client_protocol_state(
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

/// Extracts tool names explicitly marked `readOnlyHint: true` from a `tools/list` response.
pub fn read_only_tools(response: &Value) -> HashSet<String> {
    response
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|tool| tool_is_read_only(tool))
        .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// Validates an MCP protocol version string (`YYYY-MM-DD`).
pub fn validate_protocol_version(value: &str) -> Result<()> {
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

/// Extracts and validates `params.protocolVersion` from an `initialize` request.
pub fn initialize_protocol_version(request: &Value) -> Result<&str> {
    let version = request
        .pointer("/params/protocolVersion")
        .and_then(Value::as_str)
        .context("initialize params.protocolVersion must be a string")?;
    validate_protocol_version(version)?;
    Ok(version)
}

/// Reads `result.protocolVersion` negotiated by the backend, if present.
pub fn negotiated_protocol_version(response: Option<&Value>) -> Option<&str> {
    response?
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str)
}

/// Rewrites `params.protocolVersion` on an `initialize` request to the canonical version.
pub fn initialize_request_with_protocol_version(
    mut request: Value,
    protocol_version: &str,
) -> Value {
    if let Some(params) = request.get_mut("params").and_then(Value::as_object_mut) {
        params.insert("protocolVersion".to_string(), json!(protocol_version));
    }
    request
}

/// Normalizes a stored `initialize` request to match the version actually negotiated by the backend.
pub fn initialize_request_for_response(request: &Value, response: &Value) -> Value {
    negotiated_protocol_version(Some(response)).map_or_else(
        || request.clone(),
        |protocol_version| {
            initialize_request_with_protocol_version(request.clone(), protocol_version)
        },
    )
}

pub(crate) fn request_with_id(mut request: Value, id: &Value, include_id: bool) -> Value {
    if let Some(object) = request.as_object_mut() {
        if include_id {
            object.insert("id".to_string(), id.clone());
        } else {
            object.remove("id");
        }
    }
    request
}

pub(crate) fn response_with_id(mut response: Value, id: &Value) -> Value {
    if let Some(object) = response.as_object_mut() {
        object.insert("id".to_string(), id.clone());
    }
    response
}

pub(crate) fn validate_backend_response(response: &Value, request_id: &Value) -> Result<()> {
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

/// Builds a supervisor-originated JSON-RPC 2.0 error envelope with `transport_active: true`.
pub fn json_rpc_error_value(id: &Value, code: i32, message: impl Into<String>) -> Value {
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

/// Reads a single newline-delimited UTF-8 frame without allocating beyond `max_bytes`.
pub async fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Option<String>>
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

/// Serializes one JSON value as a newline-terminated frame and flushes the writer.
pub async fn write_json_line<W>(writer: &mut BufWriter<W>, value: &Value) -> Result<()>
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
}

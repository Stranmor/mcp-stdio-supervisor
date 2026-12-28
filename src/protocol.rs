//! JSON-RPC 2.0 framing, MCP protocol version pinning, and fail-closed replay classification.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::info;

/// Maximum JSON-RPC / broker / HTTP frame size (64 MiB).
pub const MAX_BROKER_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Aggregate in-flight payload memory budget shared across HTTP and Unix broker connections (128 MiB).
pub const MAX_INFLIGHT_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;

/// Safety cap on paginated `tools/list` pages walked during bootstrap catalog refresh.
pub const MAX_TOOLS_LIST_PAGES: usize = 64;

const BUDGET_CHUNK_BYTES: usize = 64 * 1024;

/// Backend crashed, timed out, or failed after safe replay.
pub const SUPERVISOR_BACKEND_ERROR: i32 = -32_080;

/// Request blocked by `policy.deny_non_read_only_tools = true`.
pub const SUPERVISOR_POLICY_ERROR: i32 = -32_081;

/// Malformed JSON-RPC envelope or incompatible broker protocol version.
pub const SUPERVISOR_PROTOCOL_ERROR: i32 = -32_082;

/// Shared aggregate in-flight payload memory budget exhausted; transient overload — retry after backoff.
pub const SUPERVISOR_OVERLOADED_ERROR: i32 = -32_083;

/// Typed error returned when [`read_bounded_line_with_budget`] hits the shared aggregate
/// in-flight payload memory ceiling (`MAX_INFLIGHT_PAYLOAD_BYTES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadBudgetExhausted;

impl std::fmt::Display for PayloadBudgetExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("aggregate in-flight payload memory budget exhausted")
    }
}

impl std::error::Error for PayloadBudgetExhausted {}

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
    /// `true` once the complete paginated `tools/list` catalog has been fetched.
    pub catalog_complete: bool,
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
    pub has_id: bool,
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
    let (has_id, id) = match value.get("id") {
        Some(raw_id) => {
            anyhow::ensure!(
                matches!(raw_id, Value::String(_) | Value::Number(_) | Value::Null),
                "jsonrpc id must be a string, number, or null"
            );
            (true, raw_id.clone())
        }
        None => (false, Value::Null),
    };
    let tool_name = value
        .pointer("/params/name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(ParsedRequest {
        id,
        has_id,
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
    if !request.has_id || request.method.starts_with("notifications/") {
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

/// Returns `true` when a `tools/list` request specifies a non-null pagination cursor.
pub fn tools_list_has_cursor(request: &Value) -> bool {
    request
        .pointer("/params/cursor")
        .is_some_and(|value| !value.is_null())
}

/// Returns `true` when a `tools/list` response carries a non-empty pagination `nextCursor`.
pub fn tools_list_has_next_cursor(response: &Value) -> bool {
    response
        .pointer("/result/nextCursor")
        .and_then(Value::as_str)
        .is_some_and(|cursor| !cursor.is_empty())
}

fn apply_paginated_tools_page(state: &mut ProtocolState, response: &Value) {
    if let Some(tools) = response.pointer("/result/tools").and_then(Value::as_array) {
        for tool in tools {
            if let Some(name) = tool.get("name").and_then(Value::as_str) {
                if tool_is_read_only(tool) {
                    state.read_only_tools.insert(name.to_owned());
                } else {
                    state.read_only_tools.remove(name);
                }
            }
        }
    }
    state.catalog_complete = false;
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
        if tools_list_has_cursor(request) {
            // Paginated continuation page: merge read-only tools, evict any tool on this page
            // whose readOnlyHint was revoked, and mark catalog incomplete so removals refresh.
            apply_paginated_tools_page(state, response);
        } else if tools_list_has_next_cursor(response) {
            // Unpaginated page 1 of a multi-page catalog: update page-1 hints without clobbering
            // page-2+ tools and keep `catalog_complete = false` so cold/post-invalidation
            // `tools/call` triggers full paginated discovery.
            apply_paginated_tools_page(state, response);
            state.tools_list_response = Some(response.clone());
        } else {
            state.read_only_tools = read_only_tools(response);
            state.tools_list_response = Some(response.clone());
            state.catalog_complete = true;
        }
        info!(
            count = state.read_only_tools.len(),
            paginated = tools_list_has_cursor(request),
            catalog_complete = state.catalog_complete,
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
        if tools_list_has_cursor(request) {
            apply_paginated_tools_page(state, response);
        } else if tools_list_has_next_cursor(response) {
            apply_paginated_tools_page(state, response);
            state.tools_list_response = Some(response.clone());
        } else {
            state.read_only_tools = read_only_tools(response);
            state.tools_list_response = Some(response.clone());
            state.catalog_complete = true;
        }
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

/// Validates an MCP protocol version string (`YYYY-MM-DD` valid Gregorian calendar date).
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
    let year: u16 = value[0..4].parse().context("invalid protocol year")?;
    let month: u8 = value[5..7].parse().context("invalid protocol month")?;
    let day: u8 = value[8..10].parse().context("invalid protocol day")?;
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    };
    anyhow::ensure!(
        (1970..=2999).contains(&year) && (1..=12).contains(&month) && (1..=max_day).contains(&day),
        "backend protocol_version must be a valid calendar date (YYYY-MM-DD)"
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

/// Reads a single newline-delimited UTF-8 frame without allocating beyond `max_bytes`,
/// optionally charging acquired memory against a shared aggregate payload budget semaphore.
pub async fn read_bounded_line_with_budget<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    budget: Option<&Arc<Semaphore>>,
) -> Result<Option<(String, Vec<OwnedSemaphorePermit>)>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut permits = Vec::new();
    let mut reserved = 0_usize;

    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (take, found_newline) = match buf.iter().position(|byte| *byte == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (buf.len(), false),
        };
        let next_len = raw
            .len()
            .checked_add(take)
            .context("frame length overflow")?;
        anyhow::ensure!(next_len <= max_bytes, "frame exceeds size limit");
        if let Some(sem) = budget {
            while reserved < next_len {
                let chunk = BUDGET_CHUNK_BYTES
                    .min(max_bytes.saturating_sub(reserved))
                    .max(1);
                let chunk_u32 = u32::try_from(chunk).context("budget chunk overflow")?;
                let permit = Arc::clone(sem)
                    .try_acquire_many_owned(chunk_u32)
                    .map_err(|_| anyhow::Error::new(PayloadBudgetExhausted))?;
                reserved = reserved.saturating_add(chunk);
                permits.push(permit);
            }
        }
        raw.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if found_newline {
            break;
        }
    }

    let line = String::from_utf8(raw).context("frame is not valid UTF-8")?;
    Ok(Some((line, permits)))
}

/// Reads a single newline-delimited UTF-8 frame without allocating beyond `max_bytes`.
pub async fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Option<String>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    Ok(read_bounded_line_with_budget(reader, max_bytes, None)
        .await?
        .map(|(line, _)| line))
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
            has_id: true,
            method: "tools/call".into(),
            tool_name: Some("health".into()),
        };
        let send = ParsedRequest {
            id: json!(2),
            has_id: true,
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
                has_id: true,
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
            has_id: true,
            method: "custom/mutate".into(),
            tool_name: None,
        };
        assert_eq!(classify_request(&custom, &state), RequestPolicy::MUTATING);
        let idless = ParsedRequest {
            id: Value::Null,
            has_id: false,
            method: "custom/event".into(),
            tool_name: None,
        };
        assert_eq!(
            classify_request(&idless, &state),
            RequestPolicy::NON_REPLAYABLE_NOTIFICATION
        );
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

    #[test]
    fn paginated_tools_list_revokes_changed_read_only_hint_and_invalidates_catalog_complete() {
        let mut state = ProtocolState {
            read_only_tools: ["health".to_string(), "page2_ro".to_string()]
                .into_iter()
                .collect(),
            catalog_complete: true,
            ..ProtocolState::default()
        };
        let req_p1 = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}});
        let parsed_p1 = parse_request(&req_p1).unwrap();
        let resp_p1 = json!({
            "jsonrpc":"2.0","id":1,
            "result":{
                "tools":[{"name":"health","annotations":{"readOnlyHint":false}}],
                "nextCursor":"p2"
            }
        });
        update_protocol_state(&mut state, &req_p1, &parsed_p1, &resp_p1);
        assert!(
            !state.read_only_tools.contains("health"),
            "revoked readOnlyHint on page 1 must be evicted immediately"
        );
        assert!(state.read_only_tools.contains("page2_ro"));
        assert!(
            !state.catalog_complete,
            "paginated tools/list must clear catalog_complete so removed tools trigger refresh"
        );

        let mut client_state = ProtocolState {
            read_only_tools: ["page2_ro".to_string()].into_iter().collect(),
            catalog_complete: true,
            ..ProtocolState::default()
        };
        let req_p2 = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"p2"}});
        let parsed_p2 = parse_request(&req_p2).unwrap();
        let resp_p2 = json!({
            "jsonrpc":"2.0","id":2,
            "result":{"tools":[{"name":"page2_ro","annotations":{}}]}
        });
        update_client_protocol_state(&mut client_state, &req_p2, &parsed_p2, Some(&resp_p2));
        assert!(
            !client_state.read_only_tools.contains("page2_ro"),
            "revoked readOnlyHint on continuation page must be evicted in client state"
        );
        assert!(!client_state.catalog_complete);
    }

    #[test]
    fn paginated_tools_list_merges_read_only_tools_without_overwriting_page_one() {
        let mut state = ProtocolState::default();
        let req1 = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}});
        let parsed1 = parse_request(&req1).unwrap();
        let resp1 = json!({
            "jsonrpc":"2.0","id":1,
            "result":{
                "tools":[{"name":"health","annotations":{"readOnlyHint":true}}],
                "nextCursor":"page-2"
            }
        });
        update_protocol_state(&mut state, &req1, &parsed1, &resp1);
        assert!(state.read_only_tools.contains("health"));
        assert_eq!(
            state
                .tools_list_response
                .as_ref()
                .and_then(|v| v.pointer("/result/nextCursor"))
                .and_then(Value::as_str),
            Some("page-2")
        );

        let req2 =
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"page-2"}});
        let parsed2 = parse_request(&req2).unwrap();
        let resp2 = json!({
            "jsonrpc":"2.0","id":2,
            "result":{
                "tools":[
                    {"name":"status","annotations":{"readOnlyHint":true}},
                    {"name":"mutate","annotations":{"readOnlyHint":false}}
                ]
            }
        });
        update_protocol_state(&mut state, &req2, &parsed2, &resp2);
        assert!(state.read_only_tools.contains("health"));
        assert!(state.read_only_tools.contains("status"));
        assert!(!state.read_only_tools.contains("mutate"));
        assert!(!state.catalog_complete);
        // Re-issuing an unpaginated page-1 `tools/list` on a paginated backend MUST NOT
        // wipe page-2+ read-only tools and MUST keep `catalog_complete == false`.
        update_protocol_state(&mut state, &req1, &parsed1, &resp1);
        assert!(state.read_only_tools.contains("health"));
        assert!(state.read_only_tools.contains("status"));
        assert!(!state.catalog_complete);
        // Invalid JSON-RPC `id` types and impossible calendar dates are rejected fail-closed.
        for bad_id in [json!([1, 2]), json!({"a": 1}), json!(true)] {
            assert!(
                parse_request(&json!({"jsonrpc":"2.0","id":bad_id,"method":"ping"})).is_err(),
                "expected invalid id {bad_id} to be rejected"
            );
        }
        for bad_date in [
            "0000-00-00",
            "9999-99-99",
            "2025-13-01",
            "2025-02-29",
            "2025-04-31",
        ] {
            assert!(
                validate_protocol_version(bad_date).is_err(),
                "expected invalid calendar date {bad_date} to be rejected"
            );
        }
        assert!(validate_protocol_version("2024-02-29").is_ok());
        // Cached page-1 response remains intact for non-cursor fast-path requests.
        assert_eq!(
            state
                .tools_list_response
                .as_ref()
                .and_then(|v| v.pointer("/result/tools/0/name"))
                .and_then(Value::as_str),
            Some("health")
        );
    }

    mod protocol_pbt {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            #[test]
            fn pbt_validate_protocol_version_matches_strict_yyyy_mm_dd(
                year in 1970u16..=2999u16,
                month in 1u8..=12u8,
                day in 1u8..=28u8,
            ) {
                let valid = format!("{year:04}-{month:02}-{day:02}");
                prop_assert!(validate_protocol_version(&valid).is_ok());
                let bad_sep = format!("{year:04}/{month:02}/{day:02}");
                prop_assert!(validate_protocol_version(&bad_sep).is_err());
                let too_long = format!("{valid}0");
                prop_assert!(validate_protocol_version(&too_long).is_err());
            }

            #[test]
            fn pbt_uncatalogued_tools_always_fail_closed_as_mutating(
                tool_name in "[a-z_]{1,24}",
            ) {
                let state = ProtocolState::default();
                let req = ParsedRequest {
                    id: json!(1),
                    has_id: true,
                    method: "tools/call".into(),
                    tool_name: Some(tool_name),
                };
                prop_assert_eq!(classify_request(&req, &state), RequestPolicy::MUTATING);
            }
        }
    }
}

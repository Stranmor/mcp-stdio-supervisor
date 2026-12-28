//! Hardened loopback-only HTTP/1.1 Streamable MCP facade (`POST /mcp`).

use std::error::Error;
use std::fmt::{Display, Formatter};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::broker::BrokerRuntime;
use crate::protocol::{
    ClientBootstrap, MAX_BROKER_FRAME_BYTES, SUPERVISOR_BACKEND_ERROR, json_rpc_error_value,
    parse_request,
};

/// Maximum HTTP/1.1 request-line + header block size (64 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Maximum HTTP/1.1 request body size (64 MiB).
pub const MAX_HTTP_BODY_BYTES: usize = MAX_BROKER_FRAME_BYTES;

/// Maximum concurrent in-flight HTTP connections accepted by the daemon.
pub const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 64;

/// Deadline for reading HTTP/1.1 request headers before returning `408 Request Timeout`.
pub const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for reading the declared HTTP/1.1 request body before returning `408 Request Timeout`.
pub const HTTP_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Returned when `--http` attempts to bind a non-loopback address.
#[derive(Debug)]
pub enum HttpBindError {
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

/// Ensures the HTTP listener binds strictly to loopback (`127.0.0.0/8` or `::1`).
pub fn validate_http_bind_addr(address: SocketAddr) -> std::result::Result<(), HttpBindError> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err(HttpBindError::NonLoopback(address))
    }
}

/// Subset of HTTP/1.1 status codes emitted by the Streamable HTTP facade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpStatus {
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
    ExpectationFailed,
    ServiceUnavailable,
    HttpVersionNotSupported,
}

impl HttpStatus {
    pub fn code(self) -> u16 {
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
            Self::ExpectationFailed => 417,
            Self::ServiceUnavailable => 503,
            Self::HttpVersionNotSupported => 505,
        }
    }

    pub fn reason(self) -> &'static str {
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
            Self::ExpectationFailed => "Expectation Failed",
            Self::ServiceUnavailable => "Service Unavailable",
            Self::HttpVersionNotSupported => "HTTP Version Not Supported",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpMethod {
    Post,
    Get,
    Delete,
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HttpRequestHead {
    pub method: HttpMethod,
    pub target: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub authorization: Option<String>,
    pub content_length: Option<usize>,
    pub chunked: bool,
    pub content_type: Option<String>,
    pub expect: Option<String>,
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
    if host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<Ipv4Addr>()
            .is_ok_and(|addr| addr.is_loopback())
    {
        Some((host, port))
    } else {
        None
    }
}

/// Rejects DNS-rebinding attacks by requiring an HTTP/1.1 `Host` header whose
/// host is strictly loopback (`127.0.0.0/8`, `localhost`, or `[::1]`) and whose
/// optional port matches the actual bound listener port.
pub fn validate_http_host(
    host: Option<&str>,
    bound_port: u16,
) -> std::result::Result<(), HttpStatus> {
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
/// strict loopback `http://127.x.y.z[:bound_port]`, `http://localhost[:bound_port]`,
/// or `http://[::1][:bound_port]` origin; `Origin: null` and mismatched ports,
/// including implicit default port 80 on non-80 listeners, are rejected).
pub fn validate_http_origin(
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
pub fn constant_time_eq(candidate: &[u8], expected: &[u8]) -> bool {
    let mut diff = candidate.len() ^ expected.len();
    let candidate_len = candidate.len();
    let last_idx = candidate_len.saturating_sub(1);
    for (idx, &eb) in expected.iter().enumerate() {
        let in_bounds = usize::from(idx < candidate_len);
        let mask = 0u8.wrapping_sub(in_bounds as u8);
        let raw = if candidate_len == 0 {
            0
        } else {
            candidate[idx.min(last_idx)]
        };
        let cb = raw & mask;
        diff |= usize::from(cb ^ eb);
    }
    std::hint::black_box(diff) == 0
}

/// Validates an HTTP `Authorization: Bearer <token>` header in constant time.
pub fn validate_bearer_authorization(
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

pub(crate) async fn handle_http_connection(
    stream: TcpStream,
    peer: SocketAddr,
    bound_port: u16,
    runtime: Arc<BrokerRuntime>,
    http_auth_token: Option<Arc<Zeroizing<String>>>,
    payload_budget: Arc<Semaphore>,
) -> Result<()> {
    anyhow::ensure!(peer.ip().is_loopback(), "HTTP client is not loopback");
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);
    let result = handle_http_connection_inner(
        &mut reader,
        &mut writer,
        bound_port,
        runtime,
        http_auth_token,
        payload_budget,
    )
    .await;
    // RFC 9112 §9.6 half-close + bounded lingering drain so unread request bytes
    // on early 4xx responses do not trigger a kernel TCP RST before the peer reads
    // the HTTP response.
    let _ = writer.shutdown().await;
    let mut drain_buf = [0_u8; 1024];
    let _ = timeout(Duration::from_millis(50), async {
        let mut drained = 0_usize;
        while drained < 4096 {
            match reader.read(&mut drain_buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    })
    .await;
    result
}

async fn handle_http_connection_inner<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut BufWriter<W>,
    bound_port: u16,
    runtime: Arc<BrokerRuntime>,
    http_auth_token: Option<Arc<Zeroizing<String>>>,
    payload_budget: Arc<Semaphore>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    handle_http_connection_with_timeouts(
        reader,
        writer,
        bound_port,
        runtime,
        http_auth_token,
        payload_budget,
        HTTP_HEADER_READ_TIMEOUT,
        HTTP_BODY_READ_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_connection_with_timeouts<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut BufWriter<W>,
    bound_port: u16,
    runtime: Arc<BrokerRuntime>,
    http_auth_token: Option<Arc<Zeroizing<String>>>,
    payload_budget: Arc<Semaphore>,
    header_timeout: Duration,
    body_timeout: Duration,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let head = match timeout(header_timeout, read_http_request_head(reader)).await {
        Ok(Ok(head)) => head,
        Ok(Err(status)) => {
            write_http_response(writer, status, None).await?;
            return Ok(());
        }
        Err(_) => {
            write_http_response(writer, HttpStatus::RequestTimeout, None).await?;
            return Ok(());
        }
    };
    if let Err(status) = validate_http_host(head.host.as_deref(), bound_port) {
        write_http_response(writer, status, None).await?;
        return Ok(());
    }
    if let Err(status) = validate_http_origin(head.origin.as_deref(), bound_port) {
        write_http_response(writer, status, None).await?;
        return Ok(());
    }
    if let Some(expected_token) = &http_auth_token
        && let Err(status) =
            validate_bearer_authorization(head.authorization.as_deref(), expected_token.as_str())
    {
        write_http_response(writer, status, None).await?;
        return Ok(());
    }
    if head.target != "/mcp" {
        write_http_response(writer, HttpStatus::NotFound, None).await?;
        return Ok(());
    }
    match head.method {
        HttpMethod::Get | HttpMethod::Other => {
            write_http_response(writer, HttpStatus::MethodNotAllowed, None).await?;
            return Ok(());
        }
        HttpMethod::Delete => {
            write_http_response(writer, HttpStatus::NoContent, None).await?;
            return Ok(());
        }
        HttpMethod::Post => {}
    }
    if head.chunked {
        write_http_response(writer, HttpStatus::BadRequest, None).await?;
        return Ok(());
    }
    let Some(content_length) = head.content_length else {
        write_http_response(writer, HttpStatus::LengthRequired, None).await?;
        return Ok(());
    };
    if content_length > MAX_HTTP_BODY_BYTES {
        write_http_response(writer, HttpStatus::PayloadTooLarge, None).await?;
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
        write_http_response(writer, HttpStatus::BadRequest, None).await?;
        return Ok(());
    }
    let send_continue = match head.expect.as_deref() {
        None => false,
        Some(value) if value.eq_ignore_ascii_case("100-continue") => true,
        Some(_) => {
            write_http_response(writer, HttpStatus::ExpectationFailed, None).await?;
            return Ok(());
        }
    };
    if send_continue && content_length > 0 && payload_budget.available_permits() == 0 {
        write_http_response(writer, HttpStatus::ServiceUnavailable, None).await?;
        return Ok(());
    }
    if send_continue {
        writer
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .context("write HTTP 100 Continue")?;
        writer.flush().await.context("flush HTTP 100 Continue")?;
    }
    // Reserve shared payload memory budget incrementally in fixed 64 KiB quanta as
    // body bytes arrive on the wire: a stalling client declaring `Content-Length: 64 MiB`
    // holds zero permits before sending bytes, and a 1-byte trickle client is bounded
    // to at most 1,024 permit handles (never one permit object per syscall).
    const HTTP_BODY_BUDGET_QUANTUM: usize = 64 * 1024;
    enum BodyReadOutcome {
        Complete,
        Truncated,
        Overloaded,
        Io(std::io::Error),
    }
    let mut body = Vec::with_capacity(content_length.min(HTTP_BODY_BUDGET_QUANTUM));
    let mut budget_permits: Vec<tokio::sync::OwnedSemaphorePermit> = Vec::new();
    let mut reserved_bytes: usize = 0;
    let read_res = timeout(body_timeout, async {
        let mut remaining = content_length;
        let mut scratch = vec![0u8; remaining.min(HTTP_BODY_BUDGET_QUANTUM)];
        while remaining > 0 {
            let chunk_cap = remaining.min(scratch.len());
            match reader.read(&mut scratch[..chunk_cap]).await {
                Ok(0) => return BodyReadOutcome::Truncated,
                Ok(n) => {
                    let target_len = body.len() + n;
                    while reserved_bytes < target_len {
                        let deficit = target_len - reserved_bytes;
                        let quantum = deficit
                            .max(HTTP_BODY_BUDGET_QUANTUM)
                            .min(content_length - reserved_bytes);
                        let units = u32::try_from(quantum).unwrap_or(u32::MAX);
                        match payload_budget.clone().try_acquire_many_owned(units) {
                            Ok(permit) => {
                                budget_permits.push(permit);
                                reserved_bytes += quantum;
                            }
                            Err(_) => return BodyReadOutcome::Overloaded,
                        }
                    }
                    body.extend_from_slice(&scratch[..n]);
                    remaining -= n;
                }
                Err(error) => return BodyReadOutcome::Io(error),
            }
        }
        BodyReadOutcome::Complete
    })
    .await;
    match read_res {
        Ok(BodyReadOutcome::Complete) => {}
        Ok(BodyReadOutcome::Overloaded) => {
            write_http_response(writer, HttpStatus::ServiceUnavailable, None).await?;
            return Ok(());
        }
        Ok(BodyReadOutcome::Truncated) => {
            write_http_response(writer, HttpStatus::BadRequest, None).await?;
            return Ok(());
        }
        Ok(BodyReadOutcome::Io(error)) => {
            return Err(error).context("read HTTP request body");
        }
        Err(_) => {
            write_http_response(writer, HttpStatus::RequestTimeout, None).await?;
            return Ok(());
        }
    }
    let _budget_permits = budget_permits;
    let request: Value = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => {
            write_http_response(writer, HttpStatus::BadRequest, None).await?;
            return Ok(());
        }
    };
    let parsed = match parse_request(&request) {
        Ok(parsed) => parsed,
        Err(_) => {
            write_http_response(writer, HttpStatus::BadRequest, None).await?;
            return Ok(());
        }
    };
    if request.get("id").is_none() || parsed.method.starts_with("notifications/") {
        let _ = runtime.handle(&ClientBootstrap::default(), request).await;
        write_http_response(writer, HttpStatus::Accepted, None).await?;
        return Ok(());
    }
    let messages = runtime.handle(&ClientBootstrap::default(), request).await;
    let response = messages
        .iter()
        .find(|message| message.get("id") == Some(&parsed.id))
        .cloned()
        .unwrap_or_else(|| {
            json_rpc_error_value(
                &parsed.id,
                SUPERVISOR_BACKEND_ERROR,
                "The shared MCP backend returned no receipt. The operation outcome is unknown.",
            )
        });
    let body = serde_json::to_vec(&response).context("serialize HTTP JSON-RPC response")?;
    write_http_response(writer, HttpStatus::Ok, Some(&body)).await
}

pub(crate) async fn read_http_request_head<R>(
    reader: &mut BufReader<R>,
) -> std::result::Result<HttpRequestHead, HttpStatus>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|_| HttpStatus::BadRequest)?;
        if buf.is_empty() {
            return Err(HttpStatus::BadRequest);
        }
        let prev_len = raw.len();
        let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(prev_len);
        // Copy at most `remaining + 1` bytes so we can detect oversized headers
        // while still recognizing `\r\n\r\n` ending right at MAX_HTTP_HEADER_BYTES.
        let probe_len = buf.len().min(remaining.saturating_add(1));
        raw.extend_from_slice(&buf[..probe_len]);
        let search_start = prev_len.saturating_sub(3);
        if let Some(rel_pos) = raw[search_start..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let head_end = search_start + rel_pos + 4;
            if head_end > MAX_HTTP_HEADER_BYTES {
                return Err(HttpStatus::BadRequest);
            }
            let consume_from_buf = head_end - prev_len;
            raw.truncate(head_end);
            reader.consume(consume_from_buf);
            break;
        }
        reader.consume(probe_len);
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpStatus::BadRequest);
        }
    }
    let head = String::from_utf8(raw).map_err(|_| HttpStatus::BadRequest)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(HttpStatus::BadRequest)?;
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err(HttpStatus::BadRequest);
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HttpStatus::BadRequest)?;
    let target = parts.next().ok_or(HttpStatus::BadRequest)?.to_owned();
    let version = parts.next().ok_or(HttpStatus::BadRequest)?;
    if parts.next().is_some() {
        return Err(HttpStatus::BadRequest);
    }
    if method.is_empty()
        || target.is_empty()
        || version.is_empty()
        || !method.bytes().all(is_http_token_byte)
    {
        return Err(HttpStatus::BadRequest);
    }
    if !target.starts_with('/') {
        return Err(HttpStatus::BadRequest);
    }
    if version != "HTTP/1.1" {
        return Err(HttpStatus::HttpVersionNotSupported);
    }
    let method = match method {
        "POST" => HttpMethod::Post,
        "GET" => HttpMethod::Get,
        "DELETE" => HttpMethod::Delete,
        _ => HttpMethod::Other,
    };
    let mut host = None;
    let mut origin = None;
    let mut authorization = None;
    let mut content_length = None;
    let mut chunked = false;
    let mut content_type = None;
    let mut expect = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(HttpStatus::BadRequest);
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
                if content_type.is_some() {
                    return Err(HttpStatus::BadRequest);
                }
                content_type = Some(value);
            }
            "expect" => {
                if expect.is_some() {
                    return Err(HttpStatus::BadRequest);
                }
                expect = Some(value);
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
        expect,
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
    let mut head = format!("HTTP/1.1 {} {}\r\n", status.code(), status.reason());
    if status != HttpStatus::NoContent {
        match body {
            Some(bytes) if !bytes.is_empty() => {
                head.push_str(&format!(
                    "content-type: application/json\r\ncontent-length: {}\r\n",
                    bytes.len()
                ));
            }
            _ => {
                head.push_str("content-length: 0\r\n");
            }
        }
    }
    head.push_str("connection: close\r\n");
    if status == HttpStatus::MethodNotAllowed {
        head.push_str("allow: POST, DELETE\r\n");
    }
    if status == HttpStatus::Unauthorized {
        head.push_str("www-authenticate: Bearer realm=\"mcp-stdio-supervisor\"\r\n");
    }
    if status == HttpStatus::ServiceUnavailable {
        head.push_str("retry-after: 1\r\n");
    }
    head.push_str("\r\n");
    writer
        .write_all(head.as_bytes())
        .await
        .context("write HTTP response head")?;
    if status != HttpStatus::NoContent
        && let Some(body) = body
        && !body.is_empty()
    {
        writer
            .write_all(body)
            .await
            .context("write HTTP response body")?;
    }
    writer.flush().await.context("flush HTTP response")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn http_host_guard_accepts_only_loopback_and_matching_port() {
        for ok_host in [
            "127.0.0.1",
            "127.0.0.1:9723",
            "127.12.34.56",
            "127.12.34.56:9723",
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
            "http://127.12.34.56:9723",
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
                host_kind in 0u8..4u8,
                b2 in 0u8..=255u8,
                b3 in 0u8..=255u8,
                b4 in 0u8..=255u8,
            ) {
                let custom_loopback = format!("127.{b2}.{b3}.{b4}");
                let host = match host_kind {
                    0 => "127.0.0.1",
                    1 => "localhost",
                    2 => "[::1]",
                    _ => custom_loopback.as_str(),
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

    #[tokio::test]
    async fn write_http_response_follows_rfc_9110_empty_body_framing() {
        let mut out_204 = BufWriter::new(Vec::new());
        write_http_response(&mut out_204, HttpStatus::NoContent, None)
            .await
            .expect("write 204");
        let text_204 = String::from_utf8(out_204.into_inner()).expect("utf8");
        assert!(text_204.starts_with("HTTP/1.1 204 No Content\r\n"));
        assert!(!text_204.to_ascii_lowercase().contains("content-type:"));
        assert!(!text_204.to_ascii_lowercase().contains("content-length:"));

        let mut out_202 = BufWriter::new(Vec::new());
        write_http_response(&mut out_202, HttpStatus::Accepted, None)
            .await
            .expect("write 202");
        let text_202 = String::from_utf8(out_202.into_inner()).expect("utf8");
        assert!(text_202.starts_with("HTTP/1.1 202 Accepted\r\n"));
        assert!(!text_202.to_ascii_lowercase().contains("content-type:"));
        assert!(
            text_202
                .to_ascii_lowercase()
                .contains("content-length: 0\r\n")
        );

        let mut out_200 = BufWriter::new(Vec::new());
        write_http_response(&mut out_200, HttpStatus::Ok, Some(b"{\"ok\":true}"))
            .await
            .expect("write 200");
        let text_200 = String::from_utf8(out_200.into_inner()).expect("utf8");
        assert!(text_200.contains("content-type: application/json\r\n"));
        assert!(text_200.contains("content-length: 11\r\n"));
        assert!(text_200.ends_with("\r\n\r\n{\"ok\":true}"));
    }

    #[tokio::test]
    async fn read_http_request_head_preserves_body_across_tiny_buf_chunks_and_caps_header_size() {
        let payload = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\nContent-Length: 13\r\n\r\n{\"hello\":123}";
        // Tiny 3-byte BufReader forces `\r\n\r\n` to span chunk boundaries.
        let mut reader = BufReader::with_capacity(3, &payload[..]);
        let head = read_http_request_head(&mut reader)
            .await
            .expect("chunked head must parse");
        assert_eq!(head.method, HttpMethod::Post);
        assert_eq!(head.target, "/mcp");
        assert_eq!(head.content_length, Some(13));
        let mut remaining_body = Vec::new();
        reader
            .read_to_end(&mut remaining_body)
            .await
            .expect("read remaining body");
        assert_eq!(remaining_body, b"{\"hello\":123}");

        let oversized = vec![b'A'; MAX_HTTP_HEADER_BYTES + 16];
        let mut oversized_reader = BufReader::new(&oversized[..]);
        assert_eq!(
            read_http_request_head(&mut oversized_reader).await,
            Err(HttpStatus::BadRequest)
        );
    }

    fn dummy_http_runtime() -> Arc<BrokerRuntime> {
        Arc::new(BrokerRuntime::new(crate::config::SupervisorConfig {
            version: crate::config::CONFIG_VERSION,
            backend: crate::config::BackendConfig {
                executable: std::path::PathBuf::from("/bin/true"),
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
        }))
    }

    #[tokio::test]
    async fn http_returns_503_with_retry_after_when_payload_budget_is_exhausted() {
        let req = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}  ";
        let mut reader = BufReader::new(&req[..]);
        let mut writer = BufWriter::new(Vec::new());
        handle_http_connection_with_timeouts(
            &mut reader,
            &mut writer,
            18731,
            dummy_http_runtime(),
            None,
            Arc::new(Semaphore::new(0)),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .await
        .expect("handler must complete cleanly");
        let resp = String::from_utf8(writer.into_inner()).expect("utf8");
        assert!(
            resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "expected 503, got {resp:?}"
        );
        assert!(
            resp.to_ascii_lowercase().contains("retry-after: 1\r\n"),
            "expected Retry-After: 1 header, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn http_returns_408_on_stalled_headers_and_stalled_body() {
        // 1. Stalled header timeout -> 408 Request Timeout
        let (mut client_head, server_head) = tokio::io::duplex(256);
        let (read_h, write_h) = tokio::io::split(server_head);
        let mut reader_h = BufReader::new(read_h);
        let mut writer_h = BufWriter::new(write_h);
        client_head
            .write_all(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\n")
            .await
            .expect("write partial headers");
        handle_http_connection_with_timeouts(
            &mut reader_h,
            &mut writer_h,
            18731,
            dummy_http_runtime(),
            None,
            Arc::new(Semaphore::new(64 * 1024)),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .await
        .expect("header timeout must return 408 cleanly");
        drop((reader_h, writer_h));
        let mut resp_h = String::new();
        client_head
            .read_to_string(&mut resp_h)
            .await
            .expect("read 408 header response");
        assert!(
            resp_h.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "expected 408 on stalled headers, got {resp_h:?}"
        );

        // 2. Stalled body timeout -> 408 Request Timeout
        let (mut client_body, server_body) = tokio::io::duplex(256);
        let (read_b, write_b) = tokio::io::split(server_body);
        let mut reader_b = BufReader::new(read_b);
        let mut writer_b = BufWriter::new(write_b);
        client_body
            .write_all(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"partial\":")
            .await
            .expect("write partial body");
        handle_http_connection_with_timeouts(
            &mut reader_b,
            &mut writer_b,
            18731,
            dummy_http_runtime(),
            None,
            Arc::new(Semaphore::new(64 * 1024)),
            Duration::from_secs(1),
            Duration::from_millis(50),
        )
        .await
        .expect("body timeout must return 408 cleanly");
        drop((reader_b, writer_b));
        let mut resp_b = String::new();
        client_body
            .read_to_string(&mut resp_b)
            .await
            .expect("read 408 body response");
        assert!(
            resp_b.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "expected 408 on stalled body, got {resp_b:?}"
        );
    }

    #[tokio::test]
    async fn stalling_large_content_length_holds_zero_budget_and_bare_lf_header_is_rejected() {
        // 1. Bare LF inside header line is rejected with 400 Bad Request
        let smuggled = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\nX-Injected: 1\r\nContent-Length: 0\r\n\r\n";
        let mut smuggled_reader = BufReader::new(&smuggled[..]);
        assert_eq!(
            read_http_request_head(&mut smuggled_reader).await,
            Err(HttpStatus::BadRequest)
        );

        // 2. Stalling client declaring 64 MiB Content-Length without sending bytes MUST NOT drain shared budget
        let shared_budget = Arc::new(Semaphore::new(1024));
        let (mut attacker_client, attacker_server) = tokio::io::duplex(256);
        let (read_a, write_a) = tokio::io::split(attacker_server);
        let mut reader_a = BufReader::new(read_a);
        let mut writer_a = BufWriter::new(write_a);
        attacker_client
            .write_all(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\nContent-Type: application/json\r\nContent-Length: 67108864\r\n\r\n")
            .await
            .expect("write stalling large Content-Length headers");

        let budget_clone = Arc::clone(&shared_budget);
        let attacker_task = tokio::spawn(async move {
            let res = handle_http_connection_with_timeouts(
                &mut reader_a,
                &mut writer_a,
                18731,
                dummy_http_runtime(),
                None,
                budget_clone,
                Duration::from_secs(1),
                Duration::from_millis(120),
            )
            .await;
            drop((reader_a, writer_a));
            res
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            shared_budget.available_permits(),
            1024,
            "stalling declared Content-Length must hold 0 budget before body bytes arrive"
        );
        attacker_task
            .await
            .expect("attacker join")
            .expect("stalling handler must finish cleanly with 408");
        let mut attacker_resp = String::new();
        attacker_client
            .read_to_string(&mut attacker_resp)
            .await
            .expect("read attacker 408");
        assert!(
            attacker_resp.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "expected 408 for stalled 64 MiB body, got {attacker_resp:?}"
        );
    }

    #[tokio::test]
    async fn bare_cr_duplicate_expect_header_cap_and_quantized_trickle_body_enforced() {
        // 1. Bare CR inside a header line is rejected with 400 Bad Request
        let bare_cr =
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\rX-Bad: 1\r\nContent-Length: 0\r\n\r\n";
        let mut cr_reader = BufReader::new(&bare_cr[..]);
        assert_eq!(
            read_http_request_head(&mut cr_reader).await,
            Err(HttpStatus::BadRequest)
        );

        // 2. Duplicate Expect headers are rejected with 400 Bad Request
        let dup_expect = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\nExpect: 100-continue\r\nExpect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n";
        let mut exp_reader = BufReader::new(&dup_expect[..]);
        assert_eq!(
            read_http_request_head(&mut exp_reader).await,
            Err(HttpStatus::BadRequest)
        );

        // 3. Exact MAX_HTTP_HEADER_BYTES boundary passes; +1 byte fails closed with 431
        let prefix = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let exact_pad_len = MAX_HTTP_HEADER_BYTES - prefix.len() - suffix.len();
        let mut exact_head = Vec::with_capacity(MAX_HTTP_HEADER_BYTES);
        exact_head.extend_from_slice(prefix);
        exact_head.extend(std::iter::repeat_n(b'a', exact_pad_len));
        exact_head.extend_from_slice(suffix);
        assert_eq!(exact_head.len(), MAX_HTTP_HEADER_BYTES);
        let mut exact_reader = BufReader::new(&exact_head[..]);
        assert!(
            read_http_request_head(&mut exact_reader).await.is_ok(),
            "header block at exact MAX_HTTP_HEADER_BYTES must be accepted"
        );

        let mut over_head = Vec::with_capacity(MAX_HTTP_HEADER_BYTES + 1);
        over_head.extend_from_slice(prefix);
        over_head.extend(std::iter::repeat_n(b'a', exact_pad_len + 1));
        over_head.extend_from_slice(suffix);
        let mut over_reader = BufReader::new(&over_head[..]);
        assert_eq!(
            read_http_request_head(&mut over_reader).await,
            Err(HttpStatus::RequestHeaderFieldsTooLarge)
        );

        // 4. Quantized budget reserves in 64 KiB steps on tiny trickle chunks and releases cleanly
        let total_budget = 128 * 1024usize;
        let shared_budget = Arc::new(Semaphore::new(total_budget));
        let (mut trickle_client, trickle_server) = tokio::io::duplex(256);
        let (read_t, write_t) = tokio::io::split(trickle_server);
        let mut reader_t = BufReader::new(read_t);
        let mut writer_t = BufWriter::new(write_t);
        let body_len = 70_000usize;
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18731\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n"
        );
        trickle_client.write_all(head.as_bytes()).await.unwrap();

        let budget_clone = Arc::clone(&shared_budget);
        let server_task = tokio::spawn(async move {
            let res = handle_http_connection_with_timeouts(
                &mut reader_t,
                &mut writer_t,
                18731,
                dummy_http_runtime(),
                None,
                budget_clone,
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .await;
            drop((reader_t, writer_t));
            res
        });

        // Send a single byte first: must reserve exactly one 64 KiB quantum (leaving 64 KiB free).
        trickle_client.write_all(b"{").await.unwrap();
        trickle_client.flush().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while shared_budget.available_permits() == total_budget {
            assert!(
                tokio::time::Instant::now() < deadline,
                "server did not reserve first quantum"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            shared_budget.available_permits(),
            total_budget - 64 * 1024,
            "first byte must reserve one 64 KiB quantum"
        );
        // Send remaining bytes in small chunks (invalid JSON -> 400, releasing all permits)
        let mut rem = body_len - 1;
        let chunk = vec![b' '; 1024];
        while rem > 0 {
            let n = rem.min(chunk.len());
            trickle_client.write_all(&chunk[..n]).await.unwrap();
            rem -= n;
        }
        trickle_client.flush().await.unwrap();
        server_task.await.unwrap().unwrap();
        assert_eq!(
            shared_budget.available_permits(),
            total_budget,
            "all quantized payload permits must be released when handler returns"
        );
    }
}

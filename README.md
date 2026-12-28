# `mcp-stdio-supervisor`

**Crash-resilient Rust stdio supervisor, multi-client Unix-socket broker, and hardened loopback Streamable HTTP facade for stateful MCP (Model Context Protocol) backends.**

[![CI](https://github.com/Stranmor/mcp-stdio-supervisor/actions/workflows/ci.yml/badge.svg)](https://github.com/Stranmor/mcp-stdio-supervisor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Stranmor/mcp-stdio-supervisor?display_name=tag)](https://github.com/Stranmor/mcp-stdio-supervisor/releases)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B%20(edition%202024)-orange.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why This Exists

Most MCP servers speak JSON-RPC over `stdio` and assume a single long-lived parent process. In real agent deployments—browsers, messaging sessions, hardware bridges, or stateful database pools—that breaks in five predictable ways:

1. **One process per agent collides on exclusive sessions.** Spawning N copies of an account-bound or browser-bound MCP backend corrupts session locks or gets accounts rate-limited.
2. **Backend crashes kill every client session.** A wedged child process or an in-place binary upgrade severs every connected agent's stdio pipe.
3. **Blind retries corrupt external state.** Automatically replaying a crashed `tools/call` can double-send messages or double-charge APIs if the backend died after executing the side effect.
4. **Slow tool calls freeze new client startups.** While one client runs a 60-second scrape or download, new agents hanging on `initialize` or `tools/list` time out and mark the server dead.
5. **Protocol-version arrival races.** If an older diagnostic client connects first, it can pin the shared backend to an older MCP protocol generation and break newer clients.

`mcp-stdio-supervisor` solves all five at the transport boundary in a modular, dependency-light Rust crate (`edition = 2024`, Tokio).

## Core Guarantees

- **Fail-closed replay policy (read-only only):** Learns `annotations.readOnlyHint` dynamically from the backend's `tools/list` response. After a backend restart, only proven read-only calls (`initialize`, `ping`, `tools/list`, `resources/list`, `prompts/list`, and tools explicitly annotated `readOnlyHint: true`) are replayed once. Non-read-only mutations are **never** blindly replayed—if a receipt is lost mid-flight, the supervisor returns an explicit JSON-RPC error (`-32080`) stating that the mutation outcome is unknown.
- **Non-blocking control-plane cache (`RwLock`):** Once the shared backend finishes handshake and `tools/list`, the daemon serves `initialize`, `notifications/initialized`, and `tools/list` from an `RwLock` cache decoupled from the backend execution mutex. Long-running tool calls never stall new agent handshakes.
- **Canonical protocol-version pinning:** Optional `backend.protocol_version` enforces a single deterministic MCP protocol version regardless of client arrival order, normalizing reconnect bootstraps for every client.
- **Dual-deadline recycling + PID-verified detached daemon recovery:** Fast ceiling for read-only calls (default `45s`, configurable via `MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS`) vs. mutating ceiling (default `240s`, `MCP_SUPERVISOR_REQUEST_DEADLINE_SECS`). Optional `detached_daemon_pid_file` lets the supervisor recycle a wedged detached backend daemon **only after verifying `/proc/<pid>/stat` start time and `/proc/<pid>/cmdline`** against configured executable markers so a recycled OS PID is never signalled.
- **Hardened loopback-only Streamable HTTP (`POST /mcp`):** `--daemon --http 127.0.0.1:<port>` exposes the same shared backend over stateless HTTP/1.1 with:
  - Fail-closed loopback-only bind validation (`127.0.0.0/8` or `::1` only).
  - Strict `Host` and `Origin` header validation against DNS rebinding and cross-port loopback requests (`Host` allows `127.0.0.1`, `localhost`, `[::1]` matching port when present; `Origin` requires exact port match including implicit `:80` rejected on non-80 listeners).
  - Optional `0600` static Bearer token file (`--http-auth-token-file` or `broker.http_auth_token_file`) with constant-time comparison (fixed in expected token length). **Security note:** without `--http-auth-token-file`, any local process on the loopback interface can invoke tools; on multi-user hosts always enable Bearer auth.
  - Strict HTTP/1.1 parser with bounded concurrency (`64`), header/body read timeouts (`10s`/`30s`, returning `408 Request Timeout`), streaming bounded reads (no upfront 64 MiB allocation), and `64 MiB` frame caps across HTTP, Unix broker, stdio, and backend stdout—rejecting `Transfer-Encoding: chunked`, duplicate/non-numeric `Content-Length`, batches, and malformed headers.
- **Secret isolation (`zeroize`):** Supports clean environment isolation (`clear: true`), explicit env inheritance, owner-only (`0600`) `dotenv` keys, and `sops` decryption held in `zeroize::Zeroizing<String>` buffers inside the supervisor before child spawn—rejecting secret-looking keys (`*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_HASH`, `*_COOKIE`) placed in static JSON config.
- **Bounded graceful shutdown:** `SIGTERM`/`SIGINT` enforces a hard 5-second shutdown deadline in both direct stdio and `--daemon` modes, reaping abandoned child processes cleanly so service managers never hang in `stop-sigterm`.

## Architecture & Module Layout

```mermaid
flowchart LR
  C1["Agent A\n(stdio --client)"] -->|Unix Socket 0600| Router["mcp-stdio-supervisor\n(--daemon)"]
  C2["Agent B\n(stdio --client)"] -->|Unix Socket 0600| Router
  C3["HTTP Client\n(POST /mcp)"] -->|Loopback HTTP/1.1| Router
  Router -->|"initialize / tools/list"| Cache["RwLock Control-Plane Cache\n(Non-Blocking)"]
  Router -->|"tools/call"| Policy["Replay & Mutation Policy\n(readOnlyHint + -32080/-32081)"]
  Policy -->|"Serialized Mutex\n(45s RO / 240s Mutating)"| Backend["Stateful MCP Backend\n(Auto-Restart + Bootstrap)"]
```

| Module | Responsibility |
| --- | --- |
| [`src/lib.rs`](src/lib.rs) | Crate entrypoint, CLI dispatch (`Args`, `run_cli`, `run_with_args`), and public module surface |
| [`src/config.rs`](src/config.rs) | Strict `0600` JSON schema validation, exclusive `flock` leases, `dotenv`/`sops` late-binding in `Zeroizing` memory |
| [`src/protocol.rs`](src/protocol.rs) | Bounded JSON-RPC 2.0 framing, canonical MCP protocol-version pinning, fail-closed replay classification |
| [`src/process.rs`](src/process.rs) | Child stdio I/O and Linux `/proc/<pid>/{stat,cmdline}` identity verification for detached daemons |
| [`src/runtime.rs`](src/runtime.rs) | Single-backend crash recovery, bootstrap replay, dual deadlines, and direct stdio loop |
| [`src/broker.rs`](src/broker.rs) | Multi-client Unix-socket broker (`--daemon`), lock-free `RwLock` control-plane cache, and `--client` proxy |
| [`src/http.rs`](src/http.rs) | Hardened loopback HTTP/1.1 facade (`POST /mcp`), DNS-rebinding `Host`/`Origin` guards, constant-time Bearer auth |
| [`src/main.rs`](src/main.rs) | Thin binary wrapper invoking `mcp_stdio_supervisor::run_cli()` |

See [ARCHITECTURE.md](ARCHITECTURE.md) for wire framing, HTTP/1.1 contract details, error code semantics, and recovery state transitions, and [SECURITY.md](SECURITY.md) for the security model and disclosure policy.

## Quickstart

### Prebuilt Binary (Linux `x86_64` static musl)

Download and verify the self-contained static binary from [GitHub Releases](https://github.com/Stranmor/mcp-stdio-supervisor/releases):

```bash
curl -fsSLO https://github.com/Stranmor/mcp-stdio-supervisor/releases/download/v0.1.0/mcp-stdio-supervisor-v0.1.0-x86_64-unknown-linux-musl.tar.gz
curl -fsSLO https://github.com/Stranmor/mcp-stdio-supervisor/releases/download/v0.1.0/SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf mcp-stdio-supervisor-v0.1.0-x86_64-unknown-linux-musl.tar.gz
./mcp-stdio-supervisor-v0.1.0-x86_64-unknown-linux-musl/mcp-stdio-supervisor --help
```

### Build & Test from Source

Requires Rust `1.88+` (Edition 2024) on **Linux** (detached-daemon recycling inspects `/proc/<pid>/{stat,cmdline}`).

```bash
cargo test --locked
cargo build --release
```

### Configuration (`supervisor.json`)

See [`examples/supervisor.example.json`](examples/supervisor.example.json) for a ready-to-copy template.

> **Permissions & binary requirements:** `supervisor.json`, `dotenv`/`sops` files, and `--http-auth-token-file` must be regular non-symlink files with mode `0600` (`chmod 600 supervisor.json`); the broker socket parent directory must have mode `0700` (`chmod 700 /run/user/1000/my-mcp`); and `backend.executable` must be an absolute non-symlink regular file (use `readlink -f` if your binary is symlinked).

```json
{
  "version": 1,
  "backend": {
    "executable": "/usr/local/bin/my-mcp-server",
    "args": ["--stdio"],
    "protocol_version": "2025-11-25",
    "detached_daemon_pid_file": "/run/user/1000/my-mcp/daemon.lock",
    "detached_daemon_markers": ["my-mcp-server"]
  },
  "environment": {
    "clear": true,
    "inherit": ["PATH", "HOME"],
    "static": {
      "MY_MCP_LOG_LEVEL": "info"
    },
    "dotenv": [
      {
        "path": "/etc/my-mcp/secrets.env",
        "keys": ["API_TOKEN"]
      }
    ]
  },
  "exclusive_locks": ["/run/user/1000/my-mcp/session.lock"],
  "policy": {
    "deny_non_read_only_tools": false
  },
  "broker": {
    "socket_path": "/run/user/1000/my-mcp/broker.sock",
    "lock_path": "/run/user/1000/my-mcp/broker.lock",
    "connect_timeout_ms": 10000
  }
}
```

### Operating Modes

```bash
# 1. Validate config, file permissions, and secret references without launching the backend
mcp-stdio-supervisor --config supervisor.json --check

# 2. Standalone single-client stdio supervisor (auto-restarts backend transparently)
mcp-stdio-supervisor --config supervisor.json

# 3. Shared multi-client daemon (Unix socket + optional loopback Streamable HTTP)
mcp-stdio-supervisor --config supervisor.json --daemon --http 127.0.0.1:18731

# 4. Stdio client proxy attached to the shared daemon
mcp-stdio-supervisor --config supervisor.json --client
```

### Error Codes

| Code | Constant | Meaning |
| --- | --- | --- |
| `-32080` | `SUPERVISOR_BACKEND_ERROR` | Backend crashed, timed out, or failed after safe replay; for mutations, explicitly reports that the outcome is **unknown** and was **not replayed**. |
| `-32081` | `SUPERVISOR_POLICY_ERROR` | Request blocked by `policy.deny_non_read_only_tools = true` (unannotated tools fail closed as mutating). |
| `-32082` | `SUPERVISOR_PROTOCOL_ERROR` | Malformed JSON-RPC envelope or broker protocol mismatch. |

## Verification Suite

The test suite exercises real child processes (`mcp-stdio-supervisor-fixture`), Unix sockets, loopback TCP, `SIGTERM` reaping, and property-based tests (`proptest`):

- **Module unit & `proptest` suites** (`src/config.rs`, `src/protocol.rs`, `src/runtime.rs`, `src/broker.rs`, `src/http.rs`): secret-name guard (`*_KEY`/`*_HASH`/`*_TOKEN`/`*_SECRET`), `0600` `dotenv` resolution & rejection, SOPS key sanitization, loopback `Host`/`Origin`/Bearer guards, arbitrary-byte HTTP head parser `proptest`, protocol-version normalization, fail-closed `BrokerCache` clears, read-only method & tool classification, and explicit detached-daemon marker isolation.
- [`tests/recovery.rs`](tests/recovery.rs): transparent backend crash recovery, read-only replay-once, mutation unknown-outcome protection, and `deny_non_read_only_tools` fail-closed enforcement.
- [`tests/broker.rs`](tests/broker.rs): multi-client serialization, lock-free control-plane cache during slow tool calls, daemon generation reconnect, strict cold-start auto-bootstrap, bounded `SIGTERM` shutdown, and `/proc/<pid>/cmdline`-guarded detached daemon recycling.
- [`tests/http.rs`](tests/http.rs): strict HTTP/1.1 framing, DNS rebinding `Host` rejections, `0600` Bearer auth enforcement, `405`/`204`/`404` contract, chunked/batch/oversized rejection, and concurrent client isolation.

## Changelog & Security

- Release notes: [CHANGELOG.md](CHANGELOG.md)
- Security model & reporting: [SECURITY.md](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).

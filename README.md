# `mcp-stdio-supervisor`

**Crash-resilient Rust stdio supervisor, multi-client Unix-socket broker, and hardened loopback Streamable HTTP facade for stateful MCP (Model Context Protocol) backends.**

[![CI](https://github.com/Stranmor/mcp-stdio-supervisor/actions/workflows/ci.yml/badge.svg)](https://github.com/Stranmor/mcp-stdio-supervisor/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Stranmor/mcp-stdio-supervisor/actions/workflows/codeql.yml/badge.svg)](https://github.com/Stranmor/mcp-stdio-supervisor/actions/workflows/codeql.yml)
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

- **Fail-closed replay policy (paginated `tools/list`, read-only only):** Learns `annotations.readOnlyHint` across paginated `nextCursor` pages (up to `MAX_TOOLS_LIST_PAGES = 64`; logs a warning and fails closed on cap or cursor cycle so later-page tools remain classified as mutating) before classifying cold-start or post-`list_changed` calls. After a backend restart, only proven read-only calls (`initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`, and tools explicitly annotated `readOnlyHint: true`) are replayed once. Non-read-only mutations are **never** blindly replayed—if a receipt is lost mid-flight, the supervisor returns an explicit JSON-RPC error (`-32080`) stating that the mutation outcome is unknown.
- **Non-blocking control-plane cache (`RwLock`):** Once the shared backend finishes handshake and unpaginated `tools/list`, the daemon serves `initialize`, `notifications/initialized`, and unpaginated `tools/list` from an `RwLock` cache decoupled from the backend execution mutex (paginated `tools/list` requests carrying a `cursor` are forwarded cleanly). Long-running tool calls never stall new agent handshakes.
- **Canonical protocol-version pinning:** Optional `backend.protocol_version` enforces a single deterministic MCP protocol version regardless of client arrival order, normalizing reconnect bootstraps for every client.
- **Dual-deadline recycling + graceful `SIGTERM → SIGKILL` + PID-verified detached daemon recovery:** Fast ceiling for read-only calls (default `45s`, `MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS`) vs. mutating ceiling (default `240s`, `MCP_SUPERVISOR_REQUEST_DEADLINE_SECS`). Stopping a direct backend closes stdin (EOF), sends direct `libc::kill(pid, SIGTERM)` with a `1.5s` grace window, and escalates to `SIGKILL` only if the child stays alive (no external `/bin/kill` binary required). Optional `detached_daemon_pid_file` recycles a wedged detached backend daemon **only after verifying `/proc/<pid>/stat` start time and `/proc/<pid>/cmdline`** against configured executable markers, and is preempted cleanly if the supervisor receives `SIGTERM`/`SIGINT`.
- **Hardened loopback-only Streamable HTTP (`POST /mcp`) & bounded Unix broker:** `--daemon --http 127.0.0.1:<port>` (or any `127.0.0.0/8` / `[::1]` loopback address) exposes the shared backend over stateless HTTP/1.1 alongside the `0600` Unix broker socket:
  - Fail-closed loopback-only bind validation (`127.0.0.0/8` or `::1` only).
  - Strict `Host` and `Origin` header validation against DNS rebinding and cross-port loopback requests (`Host` allows `127.0.0.0/8`, `localhost`, `[::1]` matching port when present; `Origin` requires exact port match including implicit `:80` rejected on non-80 listeners).
  - Optional `0600` static Bearer token file (`--http-auth-token-file` or `broker.http_auth_token_file`, checked during `--check` and `--daemon --http`, never required by `--client`) with branchless constant-time comparison fixed in expected token length. **Security note:** without Bearer auth, any local process on the loopback interface can invoke tools; on multi-user hosts always enable Bearer auth.
  - Strict HTTP/1.1 parser: `Host`/`Origin`/Bearer auth enforced before `405` on unknown methods; supports `Expect: 100-continue` (`417 Expectation Failed` for unknown expectations); rejects `Transfer-Encoding: chunked`, duplicate `Content-Length` / `Content-Type` / `Expect`, JSON-RPC batches, and malformed headers.
  - Aggregate memory & concurrency caps: `64` concurrent HTTP connections, `64` concurrent Unix broker connections, `10s`/`30s` header/body read timeouts (`408`), `64 MiB` per-frame limit, bounded in-flight backend notifications (`256` messages / `4 MiB` per exchange), and a shared **`128 MiB` in-flight payload budget** across both HTTP (`503 Service Unavailable` with `Retry-After: 1`) and the Unix broker (`-32083` `SUPERVISOR_OVERLOADED_ERROR`).
- **Atomic file-descriptor secret & lock hygiene (`O_NOFOLLOW | O_NONBLOCK`, `zeroize`):** Config files, `dotenv` sources, exclusive locks, detached daemon PID files, HTTP auth token files, and standard-format `sops` sources (`.yaml`/`.yml`/`.json`/`.env`/`.dotenv`/`.ini`, piped over `stdin` from the validated FD via `sops --input-type <fmt> /dev/stdin`) are opened with `O_NOFOLLOW | O_NONBLOCK` and verified on the open file descriptor (`fstat`: regular file, `uid == euid`, `0600`). Unrecognized `sops` file extensions fall back to pre-exec `fstat` validation plus path invocation. Secret-looking keys (`*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_HASH`, `*_COOKIE`) are rejected in static JSON config, and resolved secret values live in `zeroize::Zeroizing<String>` buffers before child spawn.
- **Bounded graceful shutdown & optional systemd activation:** `SIGTERM`/`SIGINT` enforces a hard 5-second shutdown deadline in both direct stdio and `--daemon` modes, reaping abandoned children cleanly. Optional `broker.systemd_unit` lets `--client` trigger `systemctl --user start <unit>` automatically if the daemon socket is down (see [`examples/mcp-stdio-supervisor.service`](examples/mcp-stdio-supervisor.service)).

## Architecture & Module Layout

```mermaid
flowchart TD
  C1["Agent A\n(stdio --client)"] -->|Unix Socket 0600| Router["mcp-stdio-supervisor\n(--daemon)"]
  C2["Agent B\n(stdio --client)"] -->|Unix Socket 0600| Router
  C3["HTTP Client\n(POST /mcp)"] -->|Loopback HTTP/1.1| Router
  Router -->|"initialize / tools/list"| Cache["RwLock Control-Plane Cache\n(Non-Blocking)"]
  Router -->|"tools/call"| Policy["Replay & Mutation Policy\n(Paginated readOnlyHint + -32080/-32081)"]
  Policy -->|"Serialized Mutex (45s RO / 240s Mutating)"| Backend["Stateful MCP Backend\n(SIGTERM -> SIGKILL + Auto-Bootstrap)"]
```

| Module (`src/`) | Responsibility |
| --- | --- |
| [`lib.rs`](src/lib.rs) | Crate entrypoint, CLI dispatch (`Args`, `run_cli`, `run_with_args`), and public module surface |
| [`config.rs`](src/config.rs) | Atomic `O_NOFOLLOW` `0600` config/secret/lock validation, exclusive `flock` leases, `dotenv`/`sops` late-binding in `Zeroizing` memory |
| [`protocol.rs`](src/protocol.rs) | Budgeted JSON-RPC 2.0 framing, canonical MCP protocol-version pinning, paginated fail-closed replay classification |
| [`process.rs`](src/process.rs) | Child stdio I/O, direct `libc::kill` `SIGTERM → SIGKILL` shutdown, and Linux `/proc/<pid>/{stat,cmdline}` identity verification |
| [`runtime.rs`](src/runtime.rs) | Single-backend crash recovery, paginated catalog warm-up, dual deadlines, and direct stdio loop |
| [`broker.rs`](src/broker.rs) | Multi-client Unix-socket broker (`--daemon`), `RwLock` control-plane cache, shared payload budget, and `--client` proxy |
| [`http.rs`](src/http.rs) | Hardened loopback HTTP/1.1 facade (`POST /mcp`), `127.0.0.0/8` `Host`/`Origin` guards, `Expect: 100-continue`, constant-time Bearer auth |
| [`main.rs`](src/main.rs) | Thin binary wrapper invoking `mcp_stdio_supervisor::run_cli()` |

See [ARCHITECTURE.md](ARCHITECTURE.md) for wire framing, HTTP/1.1 contract details, error code semantics, and recovery state transitions, and [SECURITY.md](SECURITY.md) for the security model and disclosure policy.

## Quickstart

### Prebuilt Binary (Linux `x86_64` static musl + SLSA Provenance)

Download and verify the self-contained static binary from [GitHub Releases](https://github.com/Stranmor/mcp-stdio-supervisor/releases):

```bash
RELEASE_BASE="https://github.com/Stranmor/mcp-stdio-supervisor/releases/download/v0.1.3"
ARCHIVE="mcp-stdio-supervisor-v0.1.3-x86_64-unknown-linux-musl.tar.gz"
curl -fsSLO "${RELEASE_BASE}/${ARCHIVE}"
curl -fsSLO "${RELEASE_BASE}/SHA256SUMS"
sha256sum -c SHA256SUMS
gh attestation verify "${ARCHIVE}" --repo Stranmor/mcp-stdio-supervisor
gh attestation verify SHA256SUMS --repo Stranmor/mcp-stdio-supervisor
tar -xzf "${ARCHIVE}"
./mcp-stdio-supervisor-v0.1.3-x86_64-unknown-linux-musl/mcp-stdio-supervisor --help
```

### Build & Test from Source

Requires Rust `1.88+` (Edition 2024) on **Linux** (detached-daemon recycling inspects `/proc/<pid>/{stat,cmdline}`).

```bash
cargo test --locked
cargo build --release --locked
```

### Configuration (`supervisor.json`)

See [`examples/supervisor.example.json`](examples/supervisor.example.json) for a full template and [`examples/mcp-stdio-supervisor.service`](examples/mcp-stdio-supervisor.service) for a hardened `systemd --user` service unit.

> **Permissions & binary requirements:** `supervisor.json`, `dotenv`/`sops` files, exclusive lock files, and `--http-auth-token-file` must be regular non-symlink files owned by the current user with mode `0600` (`chmod 600 supervisor.json`); the broker socket parent directory must be owned by the current user with mode `0700` (`chmod 700 /run/user/1000/my-mcp`); and `backend.executable` must be an absolute, non-symlink, executable regular file (`readlink -f`).

```json
{
  "version": 1,
  "backend": {
    "executable": "/usr/local/bin/my-mcp-server",
    "args": ["--stdio"],
    "cwd": "/var/lib/my-mcp",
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
    "connect_timeout_ms": 10000,
    "systemd_unit": "mcp-stdio-supervisor.service",
    "http_auth_token_file": "/etc/my-mcp/http-bearer.token"
  }
}
```

### Operating Modes

```bash
# 1. Validate config, file permissions, executable bit, and secret/token references
mcp-stdio-supervisor --config supervisor.json --check

# 2. Standalone single-client stdio supervisor (auto-restarts backend transparently)
mcp-stdio-supervisor --config supervisor.json

# 3. Shared multi-client daemon (Unix socket + optional loopback Streamable HTTP)
mcp-stdio-supervisor --config supervisor.json --daemon --http 127.0.0.1:18731

# 4. Stdio client proxy attached to daemon (auto-starts systemd_unit if set)
mcp-stdio-supervisor --config supervisor.json --client
```

### Error Codes

| Code | Constant / Standard | Meaning |
| --- | --- | --- |
| `-32700` | JSON-RPC Parse Error | Malformed JSON syntax received on direct stdio or broker client stdin (transport stays open). |
| `-32600` | JSON-RPC Invalid Request | Valid JSON with an invalid JSON-RPC 2.0 envelope (missing `method` or wrong `jsonrpc`), preserving caller `id`. |
| `-32602` | JSON-RPC Invalid Params | Invalid `initialize` parameters (e.g. malformed `protocolVersion`), preserving caller `id`. |
| `-32080` | `SUPERVISOR_BACKEND_ERROR` | Backend crashed, timed out, or failed after safe replay; for mutations, explicitly reports that the outcome is **unknown** and was **not replayed**. |
| `-32081` | `SUPERVISOR_POLICY_ERROR` | Request blocked by `policy.deny_non_read_only_tools = true` (unannotated tools fail closed as mutating). |
| `-32082` | `SUPERVISOR_PROTOCOL_ERROR` | Malformed, oversized, or protocol-version-mismatched Unix broker frame. |
| `-32083` | `SUPERVISOR_OVERLOADED_ERROR` | Shared `128 MiB` in-flight payload memory budget exhausted on the Unix broker (transient overload — retry after backoff). |

## Verification Suite

The test suite exercises real child processes (`examples/fixture.rs` — kept out of production binaries), Unix sockets, loopback TCP, `SIGTERM`/`SIGKILL` lifecycles, and property-based tests (`proptest`):

- **Module unit & `proptest` suites** (`src/config.rs`, `src/protocol.rs`, `src/process.rs`, `src/runtime.rs`, `src/broker.rs`, `src/http.rs`): `proptest` coverage across HTTP `Host`/`Origin`/Bearer/parser guards, `validate_env_key` & `looks_secret_bearing`, and `validate_protocol_version` & fail-closed `classify_request`; `O_NOFOLLOW` symlink/mode checks on configs, locks, and `dotenv`; executable-bit validation; paginated `tools/list` state updates; `-32600`/`-32602`/`-32083` error contracts; RFC 9110 `204`/`202` empty-body framing; and explicit detached-daemon marker isolation.
- [`tests/recovery.rs`](tests/recovery.rs): transparent backend crash recovery, read-only replay-once across paginated `tools/list`, cold-start read-only deadline classification, graceful `SIGTERM` exit & `SIGKILL` escalation, `deny_non_read_only_tools` fail-closed enforcement, and bounded direct-stdio shutdown.
- [`tests/broker.rs`](tests/broker.rs): multi-client serialization, non-blocking `RwLock` control-plane cache during slow tool calls, `--client` operation with daemon-only `http_auth_token_file`, explicit `-32082` malformed broker frames, daemon generation reconnect, strict cold-start auto-bootstrap, bounded `SIGTERM` shutdown, and `/proc/<pid>/cmdline`-guarded detached daemon recycling.
- [`tests/http.rs`](tests/http.rs): strict HTTP/1.1 framing, full `127.0.0.0/8` loopback `Host`/`Origin`, `Expect: 100-continue` & `417`, duplicate `Content-Type` `400`, auth/Host enforcement before `405` on unknown methods, `0600` Bearer auth enforcement, `405`/`204`/`404` contract, chunked/batch/oversized rejection, and concurrent client isolation.

## Contributing, Changelog & Security

- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Release notes: [CHANGELOG.md](CHANGELOG.md)
- Security model & reporting: [SECURITY.md](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).

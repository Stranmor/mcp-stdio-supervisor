# Architecture

`mcp-stdio-supervisor` sits between MCP clients (CLI agents, IDE hosts, or local HTTP tooling) and a single stateful stdio MCP backend. Its design separates **transport durability**, **execution safety**, and **control-plane availability**.

## 1. Execution Modes

| Mode | CLI Flag | Process Topology | Use Case |
| --- | --- | --- | --- |
| Direct Supervisor | *(default)* | 1 client stdio ↔ supervisor ↔ 1 backend | Simple crash recovery and secret injection for a single agent |
| Shared Broker Daemon | `--daemon` | N clients ↔ Unix socket (0600) ↔ daemon ↔ 1 backend | Exclusive-session backends (browser profile, messaging session, local hardware) |
| Daemon + HTTP Facade | `--daemon --http 127.0.0.1:<port>` | Unix socket + loopback `POST /mcp` ↔ daemon ↔ 1 backend | Reusing one backend from both stdio and stateless Streamable HTTP MCP clients |
| Stdio Broker Client | `--client` | Client stdio ↔ lightweight proxy ↔ daemon Unix socket | Drop-in stdio command for MCP clients that do not speak Streamable HTTP |

## 2. Fail-Closed Replay & Mutation Safety

When a backend exits unexpectedly or exceeds its request deadline, the supervisor classifies the in-flight request before deciding how to recover:

1. **Always replay-safe:** `initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`.
2. **Dynamically learned replay-safe:** `tools/call` whose target tool name was advertised in the backend's most recent `tools/list` response with `annotations.readOnlyHint == true`.
3. **Mutating (never auto-replayed):** Any `tools/call` missing `readOnlyHint: true`, any unknown tool name, or any uncatalogued custom method.

Recovery behavior:
- **Read-only failure:** Supervisor restarts the backend, replays the cached `initialize` + `notifications/initialized` + `tools/list` bootstrap sequence, and retries the read-only request **at most once**.
- **Mutating failure:** Supervisor restarts the backend (preserving the client's transport) and returns JSON-RPC error `-32080` (`SUPERVISOR_BACKEND_ERROR`) with an explicit message that the mutation outcome is unknown and was not replayed.

## 3. Non-Blocking Control-Plane Cache (`RwLock`)

The broker stores two synchronized structures:
- `runtime: tokio::sync::Mutex<Runtime>` — serializes actual backend stdin/stdout exchanges so concurrent clients cannot interleave JSON-RPC frames or corrupt backend state.
- `cache: tokio::sync::RwLock<BrokerCache>` — stores the canonical negotiated `initialize` result and the latest `tools/list` catalog.

Once populated, incoming `initialize`, `notifications/initialized`, and `tools/list` requests are answered directly from `cache.read()` without blocking on `runtime.lock()`. This guarantees that a 60-second tool call never prevents new agents from booting and discovering tools.

If a stateless client sends a non-`initialize` request immediately after a daemon cold start (before any client has sent `initialize`), the daemon synthesizes a bootstrap handshake using `backend.protocol_version` (or the default supported version) so strict MCP servers do not drop the connection on an uninitialized first frame.

## 4. Dual Deadlines & Safe Detached-Daemon Recycling

Two independent request ceilings prevent wedged transports from stalling callers:
- **Read-only ceiling (`DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS = 45`):** Bounds read-only calls and health probes tightly (`MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS`, clamped to `<=` mutating ceiling).
- **Mutating ceiling (`DEFAULT_REQUEST_DEADLINE_SECS = 240`):** Leaves headroom for long-running external actuations (`MCP_SUPERVISOR_REQUEST_DEADLINE_SECS`).

Some MCP backends are thin stdio shims that talk to a separate detached background daemon tracked by a PID/lock file. If the detached daemon wedges, killing only the stdio shim leaves the next shim stuck on the same dead daemon. When `backend.detached_daemon_pid_file` is configured and a request times out:

1. The supervisor reads the PID from `detached_daemon_pid_file` (non-symlink regular file `<= 64` bytes, rejecting PID `<= 1` or its own PID).
2. It reads `/proc/<pid>/stat` (capturing process `starttime` and ignoring zombies) and `/proc/<pid>/cmdline`, verifying that an argv element basename matches one of the configured `backend.detached_daemon_markers` (or, when `detached_daemon_markers` is empty, non-generic markers derived from `backend.executable` and path-like `args`, automatically excluding generic wrappers/interpreters like `sh`, `python3`, `node`, `uv`, and `proxychains4`).
3. If the cmdline does **not** match, it logs a warning and refuses to signal the PID (preventing accidental termination of an unrelated recycled PID).
4. If it matches, it sends `SIGTERM`, waits up to `2s`, re-verifies BOTH `/proc/<pid>/stat` `starttime` and `cmdline` against PID reuse, and only then escalates to `SIGKILL` (up to `500ms`), reporting a successful recycle only when the target process is verified gone.

## 5. Hardened Loopback Streamable HTTP Contract

`--daemon --http <addr>` implements a purpose-built, zero-dependency HTTP/1.1 listener over Tokio `TcpListener`:

- **Loopback-only bind:** `validate_http_bind_addr` rejects any non-loopback IP (`!ip.is_loopback()`) before binding.
- **DNS rebinding & cross-port protection:** Validates `Host` against `127.0.0.1`, `localhost`, or `[::1]` (matching port when present) and validates `Origin` against exact `http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>` (portless `http://` origins default to port `80` and are rejected on non-80 listeners).
- **Optional Bearer auth:** `--http-auth-token-file` / `broker.http_auth_token_file` enforces owner-only permissions (`0600`), loads the token into `Zeroizing<String>`, and verifies `Authorization: Bearer <token>` in constant time (fixed in expected token length). Without it, any local process on the loopback interface may access the facade (always enable Bearer auth on multi-user hosts).
- **Strict framing & DoS bounds:**
  - Concurrency bounded to `64` in-flight HTTP connections; `10s` header timeout and `30s` body timeout (`408 Request Timeout`); incremental body reading (capped initial buffer `64 KiB`, never pre-allocating `64 MiB` on untrusted `Content-Length`); `64 MiB` bounded line reads across Unix socket, stdio, and backend stdout.
  - `POST /mcp` requires `Content-Type: application/json`, a single valid `Content-Length` (`<= 64 MiB`), and a single JSON-RPC object (JSON-RPC batches return `400`).
  - Notifications (no `id`) return `202 Accepted` with empty body.
  - `GET /mcp` returns `405 Method Not Allowed` (`allow: POST, DELETE`) so stateless HTTP clients disable background SSE listeners cleanly.
  - `DELETE /mcp` returns `204 No Content`.
  - `Transfer-Encoding: chunked`, duplicate `Content-Length`, non-`HTTP/1.1` versions, whitespace before `:`, and oversized headers (`> 64 KiB`) are rejected fail-closed before consuming the body.
  - Every connection closes after one response (`Connection: close`) with no server-side session table.

## 6. Secret Isolation & File Permissions

- `environment.clear` defaults to `true`, stripping ambient host environment variables unless explicitly listed in `inherit` or `rename_inherit`.
- `environment.static` rejects keys whose names indicate secret material (`*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_HASH`, `*_COOKIE`) so credentials cannot accidentally be committed into JSON configs.
- `dotenv` and `sops` sources require regular, non-symlink, owner-only (`0600`) files (validated both at config check and immediately before read). Resolved values are wrapped in `zeroize::Zeroizing<String>` inside the supervisor before being injected into the spawned child process environment (`std::process::Command::env` copies the map into the child's `execve` block; `dotenvy` parses lines into transient `String`s before wrapping).
- Unix broker sockets and exclusive lock files are created with restrictive `0600` permissions and protected by `fs2` exclusive file locks.

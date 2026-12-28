# Architecture

`mcp-stdio-supervisor` sits between MCP clients (CLI agents, IDE hosts, or local HTTP tooling) and a single stateful stdio MCP backend. Its design separates **transport durability**, **execution safety**, and **control-plane availability**.

## 1. Execution Modes

| Mode | CLI Flag | Process Topology | Use Case |
| --- | --- | --- | --- |
| Direct Supervisor | *(default)* | 1 client stdio ↔ supervisor ↔ 1 backend | Simple crash recovery and secret injection for a single agent |
| Shared Broker Daemon | `--daemon` | N clients ↔ Unix socket (0600) ↔ daemon ↔ 1 backend | Exclusive-session backends (browser profile, messaging session, local hardware) |
| Daemon + HTTP Facade | `--daemon --http 127.0.0.1:<port>` | Unix socket + loopback `POST /mcp` ↔ daemon ↔ 1 backend | Reusing one backend from both stdio and stateless Streamable HTTP MCP clients |
| Stdio Broker Client | `--client` | Client stdio ↔ lightweight proxy ↔ daemon Unix socket | Drop-in stdio command for MCP clients (optionally auto-starts `broker.systemd_unit`) |

## 2. Fail-Closed Replay & Paginated Tool Discovery

When a backend exits unexpectedly or exceeds its request deadline, the supervisor classifies the in-flight request before deciding how to recover:

1. **Always replay-safe:** `initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`.
2. **Dynamically learned replay-safe:** `tools/call` whose target tool name was advertised in the backend's active `tools/list` catalog with `annotations.readOnlyHint == true`.
3. **Mutating (never auto-replayed):** Any `tools/call` missing `readOnlyHint: true`, any unknown tool name, or any uncatalogued custom method.

Paginated discovery & cold-start invariant:
- Before executing a cold-start `tools/call` (or after `notifications/tools/list_changed` invalidates the catalog), both direct stdio and broker modes walk `tools/list` across `nextCursor` pages up to `MAX_TOOLS_LIST_PAGES = 64` so page-2+ read-only tools are classified accurately for both policy enforcement and read-only deadlines. If the backend advertises more than 64 pages or returns a repeated cursor cycle, the supervisor logs a `WARN` and stops fail-closed (uncatalogued tools remain treated as mutating).
- Unpaginated `tools/list` results replace the learned read-only set; paginated subsequent pages (`cursor != null`) extend it without dropping page 1.

Recovery behavior:
- **Read-only failure:** Supervisor stops the backend (`stdin` EOF → direct `libc::kill(pid, SIGTERM)` for up to `1.5s` → `SIGKILL` for up to `500ms`), replays the cached `initialize` + `notifications/initialized` + paginated `tools/list` bootstrap sequence, and retries the read-only request **at most once**.
- **Mutating failure:** Supervisor restarts the backend (preserving the client's transport) and returns JSON-RPC error `-32080` (`SUPERVISOR_BACKEND_ERROR`) with an explicit message that the mutation outcome is unknown and was not replayed.

## 3. Non-Blocking Control-Plane Cache (`RwLock`) & Bounded Broker Framing

The broker stores two synchronized structures:
- `runtime: tokio::sync::Mutex<Runtime>` — serializes actual backend stdin/stdout exchanges so concurrent clients cannot interleave JSON-RPC frames or corrupt backend state.
- `cache: tokio::sync::RwLock<BrokerCache>` — stores the canonical negotiated `initialize` result and the latest unpaginated `tools/list` catalog.

Once populated, incoming `initialize`, `notifications/initialized`, and unpaginated `tools/list` requests (no `params.cursor`) are answered directly from `cache.read()` without blocking on `runtime.lock()`. Paginated `tools/list` requests bypass the cache and forward directly to the backend.

Transport bounds & error contracts on the Unix broker and stdio:
- Up to `64` concurrent Unix broker connections (`MAX_CONCURRENT_BROKER_CONNECTIONS`).
- Shared `128 MiB` in-flight payload semaphore (`MAX_INFLIGHT_PAYLOAD_BYTES`) across both Unix broker and HTTP listeners, acquired in 64 KiB quanta while reading frames. Saturation returns `503 Service Unavailable` (`Retry-After: 1`) on HTTP and JSON-RPC `-32083` (`SUPERVISOR_OVERLOADED_ERROR`) on the Unix broker.
- Malformed JSON syntax returns `-32700`, invalid JSON-RPC 2.0 envelopes return `-32600` (preserving `id`), invalid `initialize` params return `-32602`, and malformed/oversized/version-mismatched broker frames return `-32082` (`SUPERVISOR_PROTOCOL_ERROR`) before closing the connection.
- `--client` bounds response waits to `request_deadline_secs() + 30s` so a wedged daemon socket can never hang a client indefinitely.

## 4. Dual Deadlines & Safe Detached-Daemon Recycling

Two independent request ceilings prevent wedged transports from stalling callers:
- **Read-only ceiling (`DEFAULT_READ_ONLY_REQUEST_DEADLINE_SECS = 45`):** Bounds read-only calls and health probes tightly (`MCP_SUPERVISOR_READ_ONLY_DEADLINE_SECS`, clamped to `<=` mutating ceiling).
- **Mutating ceiling (`DEFAULT_REQUEST_DEADLINE_SECS = 240`):** Leaves headroom for long-running external actuations (`MCP_SUPERVISOR_REQUEST_DEADLINE_SECS`).

When `backend.detached_daemon_pid_file` is configured and a request times out:

1. The supervisor opens `detached_daemon_pid_file` atomically with `O_NOFOLLOW | O_NONBLOCK`, verifies via `fstat` that it is a regular file owned by `geteuid()` and `<= 64` bytes, and rejects PID `<= 1` or its own PID.
2. It reads `/proc/<pid>/stat` (capturing process `starttime` and ignoring zombies) and `/proc/<pid>/cmdline`, verifying that an argv element basename matches `backend.detached_daemon_markers` (or non-generic markers derived from `backend.executable` and path-like `args`, automatically excluding generic wrappers/interpreters like `sh`, `python3`, `node`, `uv`, and `proxychains4`).
3. If the cmdline does **not** match, it logs a warning and refuses to signal the PID.
4. If it matches, it sends direct `libc::kill(pid, SIGTERM)`, waits up to `2s` (preemptible on supervisor `SIGTERM`/`SIGINT`), re-verifies BOTH `/proc/<pid>/stat` `starttime` and `cmdline` against PID reuse, and only then escalates to `SIGKILL` (up to `500ms`), reporting a successful recycle only when the target process is verified gone.

## 5. Hardened Loopback Streamable HTTP Contract

`--daemon --http <addr>` implements a purpose-built, zero-dependency HTTP/1.1 listener over Tokio `TcpListener`:

- **Loopback-only bind:** `validate_http_bind_addr` rejects any non-loopback IP (`!ip.is_loopback()`) before binding.
- **DNS rebinding & cross-port protection:** Validates `Host` against `127.0.0.0/8`, `localhost`, or `[::1]` (matching port when present) and validates `Origin` against exact `http://127.x.y.z:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>` (portless `http://` origins default to port `80` and are rejected on non-80 listeners). Security guards (`Host`, `Origin`, `Authorization`, and `/mcp` path check) execute **before** `405 Method Not Allowed` on unsupported methods.
- **Optional Bearer auth:** `--http-auth-token-file` / `broker.http_auth_token_file` opens the token file via `O_NOFOLLOW | O_NONBLOCK` + `fstat` (`uid == euid`, `0600`, `<= 4096` bytes), loads it into `Zeroizing<String>`, and verifies `Authorization: Bearer <token>` in branchless constant time fixed in expected token length.
- **Strict framing & DoS bounds:**
  - Concurrency bounded to `64` in-flight HTTP connections; `10s` header timeout and `30s` body timeout (`408 Request Timeout`); shared `128 MiB` aggregate payload budget (`503 Service Unavailable` with `Retry-After: 1` when saturated); incremental body reading capped at `64 KiB` initial allocation; `64 MiB` per-request cap.
  - `POST /mcp` requires a single `Content-Type: application/json`, a single valid `Content-Length` (`<= 64 MiB`), and a single JSON-RPC object (batches return `400`).
  - Supports `Expect: 100-continue` (sending `HTTP/1.1 100 Continue` only after guards and payload-budget admission succeed) and rejects unknown `Expect` values with `417 Expectation Failed` and duplicate `Expect` / `Content-Type` with `400 Bad Request`.
  - Notifications (no `id`) return `202 Accepted` with `content-length: 0` and no `content-type`; responses match strictly by JSON-RPC `id` (never substituting an unrelated frame).
  - `GET /mcp` and unsupported methods return `405 Method Not Allowed` (`allow: POST, DELETE`); `DELETE /mcp` returns `204 No Content` with no `content-type` or `content-length` (RFC 9110 §15.3.5).
  - Every connection closes after one response (`Connection: close`) with RFC 9112 §9.6 half-close and bounded lingering drain.

## 6. Secret Isolation & File Permissions

- `environment.clear` defaults to `true`, stripping ambient host environment variables unless explicitly listed in `inherit` or `rename_inherit`.
- `environment.static` rejects keys whose names indicate secret material (`*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_HASH`, `*_COOKIE`) so credentials cannot accidentally be committed into JSON configs.
- `supervisor.json`, `dotenv`, `http_auth_token_file`, detached daemon PID files, and exclusive lock files are opened with `O_NOFOLLOW | O_NONBLOCK`, checked via `fstat` (`is_file()`, `uid == euid`, `0600`), and consumed directly from the validated file descriptor to eliminate symlink TOCTOU races. Standard-format `sops` sources (`.yaml`/`.yml`/`.json`/`.env`/`.dotenv`/`.ini`) likewise pipe the validated FD to `sops --decrypt --input-type <fmt> --extract <expr> /dev/stdin`; unrecognized `sops` extensions fall back to pre-exec `fstat` validation and path invocation. `backend.executable` must be an absolute, non-symlink, regular file with an execute bit (`mode & 0o111 != 0`).
- Resolved secret values are wrapped in `zeroize::Zeroizing<String>` inside the supervisor before child spawn (`std::process::Command::env` copies the map into the child's `execve` block; `dotenvy` parses lines into transient `String`s before wrapping).
- Unix broker sockets live in owner-only (`0700`, non-symlink, `uid == euid`) parent directories with `0600` socket permissions and `fs2` exclusive `flock` leases.

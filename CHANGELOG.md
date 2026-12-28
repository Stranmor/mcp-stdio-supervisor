# Changelog

All notable changes to `mcp-stdio-supervisor` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic versioning.

## [0.1.5] - 2026-12-28

### Fixed

- **Paginated `tools/list` revocation & `notifications/tools/list_changed` ordering (`src/protocol.rs`, `src/runtime.rs`):** Paginated `tools/list` responses now immediately evict any tool on the returned page whose `readOnlyHint` was revoked and reset `catalog_complete = false` so removed tools trigger full discovery; a `tools/list` response arriving in the same exchange as `notifications/tools/list_changed` no longer repopulates stale permissions; and a backend JSON-RPC error response to `tools/list` marks `catalog_complete = true` with an empty fail-closed read-only set to prevent repeated roundtrips.
- **64 KiB quantized HTTP body payload permits (`src/http.rs`):** Quantized incremental HTTP body semaphore acquisitions to `64 KiB` steps (matching `read_bounded_line_with_budget`), bounding permit-handle memory to at most 1,024 entries even against 1-byte trickle bodies while preserving zero upfront reservation on stalled `Content-Length` headers.
- **Broker client invalid-`id` parity & zero-copy SOPS UTF-8 decode (`src/broker.rs`, `src/config.rs`):** Sanitized non-conforming JSON-RPC `id` types (`[]`, `{}`, booleans) to `null` on `-32600` in `run_broker_client` (matching `Runtime::handle` and `BrokerRuntime::handle`), and decoded SOPS output in place via `std::str::from_utf8(&stdout_buf)` without an unzeroized intermediate `Vec<u8>`.
- **Expanded regression tests (`src/protocol.rs`, `src/runtime.rs`, `src/broker.rs`, `src/http.rs`):** Added coverage for `notifications/tools/list_changed` same-exchange invalidation, paginated `readOnlyHint` revocation, `tools/list` error fail-closed completion, broker client `-32600` `id` sanitization, HTTP bare `\r`, duplicate `Expect`, exact `MAX_HTTP_HEADER_BYTES` boundary, and quantized 1-byte trickle body permits.

## [0.1.4] - 2026-12-28

### Fixed

- **Paginated `tools/list` preservation (`src/protocol.rs`, `src/runtime.rs`, `src/broker.rs`):** Added explicit `catalog_complete` tracking to `ProtocolState`. An unpaginated `tools/list` response carrying `nextCursor` no longer wipes page-2+ read-only tools or suppresses full paginated `ensure_catalog_ready()` discovery on subsequent `tools/call` requests.
- **Incremental HTTP payload budget reservation (`src/http.rs`):** Switched HTTP body budget accounting from upfront full declared `Content-Length` reservation to incremental per-chunk reservation as wire bytes actually arrive, preventing stalling clients declaring `Content-Length: 64 MiB` with zero body bytes from starving concurrent HTTP or Unix broker traffic (`503`/`-32083`). Also rejected bare `\r`/`\n` inside HTTP header lines.
- **Bounded & timed `sops` decryption and `dotenv` size cap (`src/config.rs`):** Added a `30s` deadline (`kill_on_drop(true)`), `256 KiB` stdout / `64 KiB` stderr caps on `sops` execution, a `1 MiB` size cap on `dotenv` files, and `WARN` logging when `MCP_SUPERVISOR_*_DEADLINE_SECS` contains an invalid value.
- **Strict JSON-RPC 2.0 `id` & calendar protocol-version validation (`src/protocol.rs`, `src/runtime.rs`, `src/broker.rs`):** Rejected non-string/non-number/non-null `id` values (`-32600`), preserved error responses for explicit `"id": null` while treating truly id-less requests as notifications (`expects_response: false`), and validated Gregorian calendar bounds on `YYYY-MM-DD` MCP protocol versions.
- **Documentation & Community Standards (`README.md`, `CODE_OF_CONDUCT.md`):** Streamlined `Core Guarantees` for scannability, clarified `--check` validation scope, and adopted the full Contributor Covenant v2.1 text.

## [0.1.3] - 2026-12-28

### Fixed

- **Strict `0600` mode enforcement on detached-daemon PID files (`src/process.rs`):** Enforced `(metadata.mode() & 0o077) == 0` via `fstat` inside `read_bounded_pid_file`, matching the security contract documented across `README.md`, `ARCHITECTURE.md`, and `SECURITY.md`, with regression tests rejecting `0644`/`0640` files.
- **Bounded in-flight notification buffer (`src/process.rs`):** Capped unsolicited backend notifications buffered during a single `BackendProcess::exchange` at `256` messages and `4 MiB` aggregate raw bytes (`MAX_EXCHANGE_NOTIFICATIONS` / `MAX_EXCHANGE_NOTIFICATION_BYTES`), failing closed instead of accumulating unbounded memory.
- **Unified shutdown preemption in `--daemon` mode (`src/runtime.rs`, `src/broker.rs`):** Wired a `tokio::sync::watch` shutdown signal from `run_daemon` (`SIGTERM`/`SIGINT`) through `BrokerRuntime::signal_shutdown()` into `Runtime::recycle_detached_daemon()`, preempting the `2s` wait and `SIGKILL` escalation promptly in both `--daemon` and direct-stdio modes.
- **Early JSON-RPC validation in `BrokerRuntime::handle` (`src/broker.rs`):** Validated `parse_request(&request)` before acquiring the runtime mutex or triggering cold-start catalog refresh, ensuring malformed envelopes (e.g., `jsonrpc != "2.0"` with `method: "tools/call"`) return `-32600` without spawning the backend.
- **Expanded hardening test coverage & release workflow gates (`src/process.rs`, `src/config.rs`, `src/broker.rs`, `src/runtime.rs`, `src/http.rs`, `.github/workflows/release.yml`):** Added automated unit tests for FD-backed `sops --input-type ... /dev/stdin` execution, HTTP `503 Retry-After: 1` payload-budget saturation, HTTP `408` header/body deadlines, `MAX_TOOLS_LIST_PAGES` cap and `nextCursor` cycle termination, `systemd_unit` auto-activation, `0600` PID enforcement, bounded notifications, and daemon shutdown preemption; added `cargo clippy --locked --all-targets -- -D warnings` to `release.yml`.

## [0.1.2] - 2026-12-28

### Fixed

- **JSON-RPC error code parity (`src/runtime.rs`, `src/broker.rs`):** Distinguished malformed JSON syntax (`-32700` Parse Error) from valid JSON with an invalid JSON-RPC 2.0 envelope (`-32600` Invalid Request, preserving caller `id`) and invalid `initialize` parameters (`-32602` Invalid Params).
- **Unix broker overload classification (`src/protocol.rs`, `src/broker.rs`):** Introduced `SUPERVISOR_OVERLOADED_ERROR` (`-32083`) and typed `PayloadBudgetExhausted` so shared `128 MiB` payload-budget saturation on the Unix broker returns transient overload (`-32083`) rather than malformed protocol frame (`-32082`).
- **FD-backed `sops` decryption (`src/config.rs`):** Piped the `O_NOFOLLOW | O_NONBLOCK` + `fstat`-validated open file descriptor into `sops --decrypt --input-type <fmt> --extract <expr> /dev/stdin` for standard SOPS formats (`.yaml`/`.yml`/`.json`/`.env`/`.dotenv`/`.ini`), eliminating the path-swap TOCTOU window and documenting the unrecognized-extension fallback honestly.
- **Paginated `tools/list` ceiling observability (`src/runtime.rs`):** Logged explicit `WARN` diagnostics when `MAX_TOOLS_LIST_PAGES` (64) or a repeated `nextCursor` cycle stops pagination fail-closed.
- **RFC 9110 HTTP empty-body framing & buffered header parsing (`src/http.rs`):** Omitted `content-type` and `content-length` on `204 No Content`, omitted `content-type` on empty `202`/`4xx`/`5xx` responses, and upgraded `read_http_request_head` to scan `BufReader::fill_buf()` chunks instead of 1-byte reads.
- **Release pipeline, docs & terminology (`.github/workflows/release.yml`, `README.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`):** Scoped release permissions strictly to the release job (`permissions: {}` at top level), added `Cargo.toml` vs tag parity verification, extracted release notes dynamically from `CHANGELOG.md`, documented `gh attestation verify`, aligned `RwLock` control-plane cache terminology (`non-blocking RwLock`), added the CodeQL badge, tightened README module table wrapping, aligned systemd example port (`18731`), and removed public issues as an abuse-reporting channel.

## [0.1.1] - 2026-12-28

### Fixed

- **Graceful backend stop & direct signal delivery:** `BackendProcess::stop` now closes backend `stdin` (EOF), sends `SIGTERM` with a `1.5s` grace window, and escalates to `SIGKILL` (`500ms`) using direct `libc::kill` syscalls instead of spawning `/bin/kill`.
- **Paginated `tools/list` & cold-start classification:** both direct stdio and broker modes now walk `nextCursor` pages (up to 64 pages) before classifying cold-start or post-`list_changed` `tools/call` requests, preserving page-1+ read-only annotations and avoiding stale cache hits on paginated `tools/list` requests.
- **Direct stdio notifications & shutdown preemption:** notification timeouts no longer emit bogus JSON-RPC error frames, and detached-daemon recycling is preempted immediately on `SIGTERM`/`SIGINT`.
- **TOCTOU-hardened file opening:** `load_config`, `load_http_auth_token`, `validate_private_source`, `resolve_environment` (`dotenv`), `LeaseSet::acquire`, and `read_bounded_pid_file` now open files with `O_NOFOLLOW | O_NONBLOCK` and verify regular file, owner UID (`geteuid()`), and `0600` permissions via `fstat`. `validate_config` verifies the execute bit (`0o111`) on `backend.executable` and checks only path absoluteness for `broker.http_auth_token_file` (full token validation happens on `--check` and `--daemon --http`, so `--client` never fails on daemon-only token files).
- **HTTP/1.1 & Unix broker hardening:**
  - Full `127.0.0.0/8` loopback acceptance in `Host` and `Origin` guards.
  - Branchless constant-time Bearer token comparison (`constant_time_eq`).
  - `Host`, `Origin`, `Authorization`, and `/mcp` target checks now execute before `405 Method Not Allowed` on unknown HTTP methods.
  - Full `Expect: 100-continue` support (`417 Expectation Failed` for unknown expectations) and duplicate `Content-Type` / `Expect` rejection (`400 Bad Request`).
  - Strict JSON-RPC response `id` matching in HTTP responses (removed unrelated first-frame fallback).
  - Added `64`-connection semaphore on the Unix broker, shared `128 MiB` in-flight payload budget across HTTP and Unix broker (`503` with `Retry-After: 1` when saturated), explicit `-32082` responses for malformed/oversized/version-mismatched broker frames, and bounded `--client` response waits (`request_deadline_secs() + 30s`).
- **Production-only release binary:** moved test fixture `mcp-stdio-supervisor-fixture` from `[[bin]]` to `[[example]]` (`examples/fixture.rs`) so `cargo build --release` and `cargo install` ship only `mcp-stdio-supervisor`.

### Added

- **CI & Supply Chain:** pinned all GitHub Actions to 40-char commit SHAs; added MSRV (`1.88`), static `x86_64-unknown-linux-musl` `cargo test`, `cargo audit`, and SLSA build provenance (`actions/attest-build-provenance`) on releases.
- **Examples & Community Health:** added `examples/mcp-stdio-supervisor.service`, expanded `examples/supervisor.example.json`, and added `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue templates, and PR template.
- **Expanded Tests:** added `proptest` coverage for `src/config.rs` and `src/protocol.rs` plus integration tests for graceful `SIGTERM` / `SIGKILL` escalation, paginated `tools/list`, cold-start read-only deadlines, `--client` with unreadable `http_auth_token_file`, `127.12.34.56` `Host`/`Origin`, `Expect: 100-continue` / `417`, duplicate `Content-Type`, unknown-method auth order, and `-32082` malformed broker frames.

## [0.1.0] - 2026-12-28

### Added

- **Modular Rust crate architecture (`src/lib.rs`):** separated config/secret loading (`src/config.rs`), JSON-RPC & MCP protocol pinning (`src/protocol.rs`), child & `/proc` identity verification (`src/process.rs`), single-backend crash-recovery runtime (`src/runtime.rs`), shared Unix-socket multi-client broker (`src/broker.rs`), and hardened loopback HTTP/1.1 facade (`src/http.rs`).
- **Fail-closed replay safety:** dynamic tool catalog classification from `tools/list` (`annotations.readOnlyHint: true`), single safe replay for read-only calls after backend restart, and explicit `-32080` unknown-outcome reporting without blind replay for mutating tools.
- **Non-blocking control-plane cache (`RwLock`):** serves `initialize`, `notifications/initialized`, and `tools/list` concurrently while long-running tool calls hold the serialized backend mutex; clears cached permissions fail-closed on crash, timeout, or `notifications/tools/list_changed`.
- **Canonical protocol-version pinning:** deterministic `backend.protocol_version` enforcement and negotiated-version normalization across multi-client reconnects.
- **Dual-deadline recycling + PID-verified detached daemon recovery:** separate `45s` read-only and `240s` mutating deadlines with `/proc/<pid>/stat` start-time and `/proc/<pid>/cmdline` basename verification prior to `SIGTERM`/`SIGKILL`.
- **Hardened loopback Streamable HTTP (`POST /mcp`):** loopback-only bind enforcement (`127.0.0.0/8`, `::1`), strict `Host` and `Origin` validation against DNS rebinding and cross-port requests, optional `0600` Bearer token authentication with constant-time comparison, `64`-connection semaphore, `10s`/`30s` read timeouts, and `64 MiB` frame caps.
- **Secret hygiene (`zeroize`):** clean environment isolation, owner-only (`0600`) `dotenv` and `sops` late-binding, static-config secret-key rejection, and bounded `5s` graceful shutdown on `SIGTERM`/`SIGINT`.
- **Verification suite:** unit tests, `proptest` HTTP/auth fuzzing, and real-process integration tests (`tests/recovery.rs`, `tests/broker.rs`, `tests/http.rs`).

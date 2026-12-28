# Changelog

All notable changes to `mcp-stdio-supervisor` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic versioning.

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
- **Lock-free control-plane cache (`RwLock`):** serves `initialize`, `notifications/initialized`, and `tools/list` concurrently while long-running tool calls hold the serialized backend mutex; clears cached permissions fail-closed on crash, timeout, or `notifications/tools/list_changed`.
- **Canonical protocol-version pinning:** deterministic `backend.protocol_version` enforcement and negotiated-version normalization across multi-client reconnects.
- **Dual-deadline recycling + PID-verified detached daemon recovery:** separate `45s` read-only and `240s` mutating deadlines with `/proc/<pid>/stat` start-time and `/proc/<pid>/cmdline` basename verification prior to `SIGTERM`/`SIGKILL`.
- **Hardened loopback Streamable HTTP (`POST /mcp`):** loopback-only bind enforcement (`127.0.0.0/8`, `::1`), strict `Host` and `Origin` validation against DNS rebinding and cross-port requests, optional `0600` Bearer token authentication with constant-time comparison, `64`-connection semaphore, `10s`/`30s` read timeouts, and `64 MiB` frame caps.
- **Secret hygiene (`zeroize`):** clean environment isolation, owner-only (`0600`) `dotenv` and `sops` late-binding, static-config secret-key rejection, and bounded `5s` graceful shutdown on `SIGTERM`/`SIGINT`.
- **Verification suite:** unit tests, `proptest` HTTP/auth fuzzing, and real-process integration tests (`tests/recovery.rs`, `tests/broker.rs`, `tests/http.rs`).

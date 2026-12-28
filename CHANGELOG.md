# Changelog

All notable changes to `mcp-stdio-supervisor` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic versioning.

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

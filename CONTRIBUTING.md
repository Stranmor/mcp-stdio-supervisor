# Contributing to `mcp-stdio-supervisor`

Thank you for your interest in improving `mcp-stdio-supervisor`.

## Development Setup

- **Minimum Supported Rust Version (MSRV):** Rust `1.88` (Edition `2024`).
- **Platform:** Linux / Unix (POSIX signals, `flock`, Unix domain sockets, `/proc` verification).

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS=-D warnings cargo doc --no-deps --locked
cargo test --locked
```

## Architecture & Safety Invariants

Before submitting changes, please review [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md). In particular:

1. **Fail-closed mutation classification:** never treat a tool as read-only unless `tools/list` (including paginated cursors) explicitly advertised `annotations.readOnlyHint: true` for the active backend generation.
2. **Owner-only secret & socket hygiene:** secret sources, configs, locks, and HTTP token files must be opened with `O_NOFOLLOW | O_NONBLOCK` and verified via `fstat` (`uid == euid`, `0600` regular file).
3. **Bounded resource usage:** all JSON-RPC frames, HTTP requests, and concurrent connections must remain strictly bounded in both memory and latency.
4. **No test-fixture binaries in production releases:** keep test harness binaries under `examples/`, never `[[bin]]`.

## Submitting Pull Requests

- Keep PRs focused and include regression tests (or `proptest` properties) proving the bug or security invariant.
- Ensure CI (`verify`, `msrv`, `musl`, `audit`, `CodeQL (rust)`, `CodeQL (actions)`) passes without warnings.
- Update `CHANGELOG.md` and `README.md` when changing CLI flags, config fields, or protocol semantics.

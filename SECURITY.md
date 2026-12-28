# Security Policy

## Threat Model & Boundaries

`mcp-stdio-supervisor` is designed to harden local MCP deployments against common operational and loopback attack surfaces:

- **Loopback HTTP (`--http`):** Strictly refuses non-loopback bind addresses (`127.0.0.0/8` or `::1` only), validates `Host` and `Origin` headers against DNS rebinding and cross-port browser requests across the full `127.0.0.0/8` / `localhost` / `[::1]` space, runs `Host`/`Origin`/Bearer checks before `405`, supports `Expect: 100-continue` (`417` otherwise), enforces `10s`/`30s` header/body read timeouts, `64` concurrent HTTP connections, and a shared `128 MiB` in-flight payload budget (`503` with `Retry-After: 1`), and rejects chunked transfer-encoding, duplicate `Content-Length`/`Content-Type`/`Expect`, and JSON-RPC batch arrays.
- **Multi-user hosts:** Always configure `--http-auth-token-file` (or `broker.http_auth_token_file`, owner-only `0600`, `>= 16` visible ASCII bytes, `<= 4096` bytes) when exposing `--http` on shared hosts so other local users cannot invoke tools over loopback. Token comparison is branchless constant-time in the expected token length.
- **Secret & FD hygiene (TOCTOU-hardened):** Static JSON config rejects secret-bearing environment keys (`*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_HASH`, `*_COOKIE`). Config files, `dotenv` sources, exclusive lock files, HTTP auth token files, and detached daemon PID files are opened with `O_NOFOLLOW | O_NONBLOCK`, validated via `fstat` (`is_file`, `uid == geteuid()`, `mode & 0o077 == 0`), and read/locked directly on the open FD. Standard-format `sops` files (`.yaml`/`.yml`/`.json`/`.env`/`.dotenv`/`.ini`) pipe that validated FD directly to `sops --decrypt --input-type <fmt> --extract <expr> /dev/stdin`; unrecognized extensions fall back to pre-exec `fstat` validation plus path invocation. Resolved secrets are held in `zeroize::Zeroizing<String>` buffers before child spawn.
- **PID recycling protection & direct syscalls:** Child shutdown and detached daemon recycling use direct `libc::kill` syscalls (no `/bin/kill` subprocess). Detached daemon recycling inspects both `/proc/<pid>/stat` process start time and NUL-delimited `/proc/<pid>/cmdline` basenames before sending `SIGTERM` and re-verifies identity before escalating to `SIGKILL`.
- **Unix socket isolation:** The broker socket parent directory must be a non-symlink directory owned by the current user with mode `0700`; the socket itself is `0600`, and up to `64` concurrent broker connections share the `128 MiB` payload budget.

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

- **GitHub Security Advisories:** use the *Report a vulnerability* button on the repository Security tab.
- **Direct contact:** `stranmor@gmail.com` or via [stranmor.com](https://stranmor.com/).

Include reproduction steps, affected operating mode (`direct`, `--daemon`, `--client`, or `--http`), and impact assessment. Confirmed issues will be patched with regression tests before public disclosure.

# Security Policy

## Threat Model & Boundaries

`mcp-stdio-supervisor` is designed to harden local MCP deployments against common operational and loopback attack surfaces:

- **Loopback HTTP (`--http`):** Strictly refuses non-loopback bind addresses (`127.0.0.0/8` or `::1` only), validates `Host` and `Origin` headers against DNS rebinding and cross-port browser requests, enforces bounded `10s`/`30s` header/body read timeouts and `64` concurrent connection permits, and rejects chunked transfer-encoding, duplicate `Content-Length`, and JSON-RPC batch arrays.
- **Multi-user hosts:** Always configure `--http-auth-token-file` (or `broker.http_auth_token_file`, mode `0600`, `>= 16` visible ASCII bytes) when exposing `--http` on shared hosts so other local users cannot invoke tools over loopback.
- **Secret isolation:** Static JSON config rejects secret-bearing environment keys (`*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_HASH`, `*_COOKIE`). Late-bound secrets loaded from `0600` `dotenv` or `sops` files are held in `zeroize::Zeroizing<String>` buffers before child spawn.
- **PID recycling protection:** Detached daemon recycling inspects both `/proc/<pid>/stat` process start time and NUL-delimited `/proc/<pid>/cmdline` basenames before sending `SIGTERM` and re-verifies identity before escalating to `SIGKILL`.
- **File permissions:** Config files, secret sources, and HTTP auth token files must be regular non-symlink files with mode `0600`; the broker socket parent directory must have mode `0700`.

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

- **GitHub Security Advisories:** use the *Report a vulnerability* button on the repository Security tab.
- **Direct contact:** `stranmor@gmail.com` or via [stranmor.com](https://stranmor.com/).

Include reproduction steps, affected operating mode (`direct`, `--daemon`, `--client`, or `--http`), and impact assessment. Confirmed issues will be patched with regression tests before public disclosure.

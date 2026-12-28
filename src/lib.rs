//! Crash-resilient Rust stdio supervisor, multi-client Unix-socket broker, and
//! hardened loopback Streamable HTTP facade for stateful MCP (Model Context Protocol) backends.
//!
//! # Architecture
//!
//! - [`config`] — strict `0600` JSON schema validation, exclusive `flock` leases, and late-bound `dotenv`/`sops` secret resolution in `Zeroizing` memory.
//! - [`protocol`] — JSON-RPC 2.0 bounded framing, canonical MCP protocol-version pinning, and fail-closed replay classification (`readOnlyHint: true` only).
//! - [`process`] — supervised child `stdio` I/O and `/proc/<pid>` (`stat` start-time + `cmdline` basename) identity verification for detached daemons.
//! - [`runtime`] — single-backend crash recovery, bootstrap replay, dual read-only / mutating deadlines, and standalone `stdio` loop.
//! - [`broker`] — multi-client Unix-socket daemon (`--daemon`), non-blocking `RwLock` control-plane cache, and `--client` stdio proxy.
//! - [`http`] — loopback-only Streamable HTTP/1.1 facade (`POST /mcp`) with `Host`/`Origin` DNS-rebinding guards and constant-time Bearer token auth.

pub mod broker;
pub mod config;
pub mod http;
pub mod process;
pub mod protocol;
pub mod runtime;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use serde_json::json;

use crate::broker::{run_broker_client, run_broker_daemon};
use crate::config::{LeaseSet, load_config, load_http_auth_token, resolve_environment};
use crate::http::validate_http_bind_addr;
use crate::runtime::run_direct_stdio;

/// Command-line interface for the `mcp-stdio-supervisor` binary.
#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct Args {
    /// Exact JSON configuration for one supervised backend.
    #[arg(long)]
    pub config: PathBuf,
    /// Validate configuration and secret references without starting the MCP transport.
    #[arg(long, conflicts_with_all = ["daemon", "client"])]
    pub check: bool,
    /// Own one backend process and expose it to local stdio clients over the configured socket.
    #[arg(long, conflicts_with_all = ["check", "client"])]
    pub daemon: bool,
    /// Additionally expose the shared backend through stateless loopback Streamable HTTP.
    #[arg(long, requires = "daemon", value_name = "ADDR")]
    pub http: Option<SocketAddr>,
    /// Optional owner-only (0600) file containing a static Bearer token required on the HTTP facade.
    #[arg(long, requires = "http", value_name = "PATH")]
    pub http_auth_token_file: Option<PathBuf>,
    /// Keep stdio open and proxy each MCP request to the configured local daemon.
    #[arg(long, conflicts_with_all = ["check", "daemon"])]
    pub client: bool,
}

/// Parses CLI arguments and runs the requested supervisor operating mode.
pub async fn run_cli() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "mcp_stdio_supervisor=info,warn".to_string()),
        )
        .with_writer(std::io::stderr)
        .init();

    run_with_args(Args::parse()).await
}

/// Runs the supervisor with already-parsed [`Args`].
pub async fn run_with_args(args: Args) -> Result<()> {
    if let Some(address) = args.http {
        validate_http_bind_addr(address)?;
    }
    let config = load_config(&args.config)?;
    if args.check {
        if let Some(token_file) = config
            .broker
            .as_ref()
            .and_then(|broker| broker.http_auth_token_file.as_ref())
        {
            let _ = load_http_auth_token(token_file)?;
        }
        let _environment = resolve_environment(&config.environment).await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "ready",
                "config_version": config.version,
                "backend": config.backend.executable,
                "backend_args": config.backend.args.len(),
                "backend_protocol_version": config.backend.protocol_version,
                "exclusive_locks": config.exclusive_locks.len(),
                "dotenv_sources": config.environment.dotenv.len(),
                "sops_sources": config.environment.sops.len(),
                "deny_non_read_only_tools": config.policy.deny_non_read_only_tools,
                "broker": config.broker.as_ref().map(|broker| json!({
                    "socket_path": broker.socket_path,
                    "systemd_unit": broker.systemd_unit,
                    "http_auth_enabled": broker.http_auth_token_file.is_some(),
                }))
            }))?
        );
        return Ok(());
    }

    if args.daemon {
        return run_broker_daemon(config, args.http, args.http_auth_token_file).await;
    }
    if args.client {
        return run_broker_client(config).await;
    }

    let _leases = LeaseSet::acquire(&config.exclusive_locks)?;
    run_direct_stdio(config).await
}

//! Child-process stdio management and `/proc/<pid>` identity verification for detached daemons.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::Value;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

use crate::config::{SupervisorConfig, current_euid, resolve_environment};
use crate::protocol::{
    MAX_BROKER_FRAME_BYTES, RequestPolicy, read_bounded_line, validate_backend_response,
};

/// Grace period after closing stdin and sending `SIGTERM` before escalating to `SIGKILL`.
pub const BACKEND_GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(1500);

/// Grace period to reap the child after escalating to `SIGKILL`.
pub const BACKEND_KILL_WAIT_TIMEOUT: Duration = Duration::from_millis(500);

/// Total grace period for stopping a child or detached backend process.
pub const BACKEND_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Grace for in-flight work after `SIGTERM`/`SIGINT` before the daemon abandons
/// it and exits anyway.
///
/// A silent backend holds the runtime mutex for as long as it fails to answer,
/// so waiting without a deadline can leave the daemon stuck in `stop-sigterm`
/// until the service manager sends `SIGKILL`. Keeping this well below typical
/// service stop timeouts (30 s) guarantees predictable shutdown and child reaping.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Hard upper bound on unsolicited backend notifications buffered during a single request exchange.
pub(crate) const MAX_EXCHANGE_NOTIFICATIONS: usize = 256;
/// Hard upper bound on aggregate raw JSON bytes of buffered notifications during one exchange.
pub(crate) const MAX_EXCHANGE_NOTIFICATION_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct BackendExchange {
    pub notifications: Vec<Value>,
    pub response: Option<Value>,
}

pub(crate) struct BackendProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl BackendProcess {
    pub(crate) async fn spawn(config: &SupervisorConfig) -> Result<Self> {
        let environment = resolve_environment(&config.environment).await?;
        let mut command = Command::new(&config.backend.executable);
        command
            .args(&config.backend.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(cwd) = &config.backend.cwd {
            command.current_dir(cwd);
        }
        if config.environment.clear {
            command.env_clear();
        }
        for (key, value) in &environment.0 {
            command.env(key, value.as_str());
        }
        let mut child = command.spawn().context("spawn supervised MCP backend")?;
        let stdin = child
            .stdin
            .take()
            .context("supervised MCP backend stdin is unavailable")?;
        let stdout = child
            .stdout
            .take()
            .context("supervised MCP backend stdout is unavailable")?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    pub(crate) async fn exchange(
        &mut self,
        request: &Value,
        policy: RequestPolicy,
        request_id: &Value,
    ) -> Result<BackendExchange> {
        let raw_request = serde_json::to_vec(request).context("serialize backend request")?;
        self.stdin
            .write_all(&raw_request)
            .await
            .context("write request to supervised MCP backend")?;
        self.stdin
            .write_all(b"\n")
            .await
            .context("terminate supervised MCP backend request")?;
        self.stdin
            .flush()
            .await
            .context("flush supervised MCP backend request")?;

        if !policy.expects_response {
            return Ok(BackendExchange {
                notifications: Vec::new(),
                response: None,
            });
        }

        let mut notifications = Vec::new();
        let mut notification_bytes: usize = 0;
        loop {
            let line = read_bounded_line(&mut self.stdout, MAX_BROKER_FRAME_BYTES)
                .await
                .context("read supervised MCP backend response")?
                .context("supervised MCP backend closed stdout before responding")?;
            let raw = line.trim_end_matches(['\r', '\n']);
            let value: Value =
                serde_json::from_str(raw).context("backend emitted non-JSON stdout")?;
            if value.get("id") == Some(request_id) {
                validate_backend_response(&value, request_id)?;
                return Ok(BackendExchange {
                    notifications,
                    response: Some(value),
                });
            }
            if value.get("id").is_none() && value.get("method").and_then(Value::as_str).is_some() {
                notification_bytes = notification_bytes.saturating_add(raw.len());
                if notifications.len() >= MAX_EXCHANGE_NOTIFICATIONS
                    || notification_bytes > MAX_EXCHANGE_NOTIFICATION_BYTES
                {
                    bail!(
                        "backend exceeded bounded in-flight notification buffer ({MAX_EXCHANGE_NOTIFICATIONS} messages / {MAX_EXCHANGE_NOTIFICATION_BYTES} bytes) before responding"
                    );
                }
                notifications.push(value);
                continue;
            }
            bail!(
                "backend emitted an unexpected response or server request while a client request was pending"
            );
        }
    }

    pub(crate) async fn stop(self) {
        let Self {
            mut child,
            stdin,
            stdout: _,
        } = self;
        // Close stdin first so well-behaved MCP servers can flush state and exit on EOF.
        drop(stdin);
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        if let Some(pid) = child.id() {
            let _ = send_signal_to_pid(pid, libc::SIGTERM);
        }
        if timeout(BACKEND_GRACEFUL_SHUTDOWN_TIMEOUT, child.wait())
            .await
            .is_ok()
        {
            return;
        }
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.start_kill();
            let _ = timeout(BACKEND_KILL_WAIT_TIMEOUT, child.wait()).await;
        }
    }
}

/// Returns `true` for generic shells, wrappers, and interpreters that must not
/// be auto-derived as detached-daemon `/proc/<pid>/cmdline` markers.
pub(crate) fn is_generic_wrapper_or_interpreter(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "env"
            | "python"
            | "python3"
            | "node"
            | "bun"
            | "deno"
            | "uv"
            | "uvx"
            | "npx"
            | "proxychains"
            | "proxychains4"
            | "timeout"
            | "nice"
            | "nohup"
            | "stdbuf"
            | "setsid"
            | "sudo"
            | "doas"
            | "strace"
            | "perl"
            | "ruby"
            | "java"
    ) || name.starts_with("python3.")
        || name.starts_with("python2.")
        || (name.starts_with("node")
            && name[4..].bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && name.len() > 4)
}

pub(crate) fn send_signal_to_pid(pid: u32, signal: libc::c_int) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `raw_pid > 1` is validated above so `libc::kill` targets only that single PID.
    unsafe { libc::kill(raw_pid, signal) == 0 }
}

pub(crate) fn read_bounded_pid_file(path: &Path) -> Option<u32> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != current_euid()
        || (metadata.mode() & 0o077) != 0
        || metadata.len() > 64
    {
        return None;
    }
    let mut raw = String::new();
    file.take(65).read_to_string(&mut raw).ok()?;
    if raw.len() > 64 {
        return None;
    }
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|line| line.parse::<u32>().ok())
        .filter(|pid| *pid > 1 && *pid != std::process::id())
}

pub(crate) fn read_proc_stat_state_and_starttime(pid: u32) -> Option<(char, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Field 3 is `state`; field 22 is `starttime` -> 19 fields after `state` (index 18 in 0-based `fields` after state).
    let starttime = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, starttime))
}

/// Checks whether any NUL-delimited `argv` basename in `/proc/<pid>/cmdline`
/// exactly matches one of the configured backend markers.
pub fn cmdline_matches_markers(cmdline_bytes: &[u8], markers: &[String]) -> bool {
    if cmdline_bytes.is_empty() || markers.is_empty() {
        return false;
    }
    for arg_bytes in cmdline_bytes.split(|b| *b == 0) {
        if arg_bytes.is_empty() {
            continue;
        }
        let arg = String::from_utf8_lossy(arg_bytes);
        if let Some(base) = Path::new(arg.as_ref()).file_name().and_then(|s| s.to_str())
            && markers.iter().any(|marker| marker == base)
        {
            return true;
        }
    }
    false
}

pub(crate) fn inspect_proc_identity(pid: u32, markers: &[String]) -> Option<u64> {
    let (state, starttime) = read_proc_stat_state_and_starttime(pid)?;
    if state == 'Z' {
        return None;
    }
    let cmdline_bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if !cmdline_matches_markers(&cmdline_bytes, markers) {
        return None;
    }
    Some(starttime)
}

pub(crate) fn proc_matches_identity(pid: u32, expected_starttime: u64, markers: &[String]) -> bool {
    let Some((state, starttime)) = read_proc_stat_state_and_starttime(pid) else {
        return false;
    };
    if state == 'Z' || starttime != expected_starttime {
        return false;
    }
    let Ok(cmdline_bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    cmdline_matches_markers(&cmdline_bytes, markers)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use serde_json::json;

    use super::*;
    use crate::config::{
        BackendConfig, CONFIG_VERSION, EnvironmentConfig, PolicyConfig, SupervisorConfig,
    };

    #[test]
    fn read_bounded_pid_file_enforces_0600_owner_only_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("daemon.lock");
        std::fs::write(&pid_file, "999999\n").expect("write pid");

        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert_eq!(
            read_bounded_pid_file(&pid_file),
            None,
            "world-readable 0644 PID file must be rejected"
        );

        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o640))
            .expect("chmod 0640");
        assert_eq!(
            read_bounded_pid_file(&pid_file),
            None,
            "group-readable 0640 PID file must be rejected"
        );

        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        assert_eq!(
            read_bounded_pid_file(&pid_file),
            Some(999_999),
            "owner-only 0600 PID file must be accepted"
        );
    }

    #[tokio::test]
    async fn backend_exchange_fails_closed_when_unsolicited_notifications_exceed_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("noisy-backend.sh");
        let script_body = format!(
            "#!/bin/sh\nread _req\ni=0\nwhile [ \"$i\" -lt {} ]; do\n  printf '{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{{\"i\":%d}}}}\\n' \"$i\"\n  i=$((i + 1))\ndone\nprintf '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}\\n'\n",
            MAX_EXCHANGE_NOTIFICATIONS + 5
        );
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s' \"$1\" > \"$2\" && chmod 0755 \"$2\"")
            .arg("--")
            .arg(&script_body)
            .arg(&script)
            .status()
            .expect("write script");
        assert!(status.success(), "write noisy backend script failed");

        let cfg = SupervisorConfig {
            version: CONFIG_VERSION,
            backend: BackendConfig {
                executable: script,
                args: Vec::new(),
                cwd: None,
                protocol_version: None,
                detached_daemon_pid_file: None,
                detached_daemon_markers: Vec::new(),
            },
            environment: EnvironmentConfig::default(),
            exclusive_locks: Vec::new(),
            policy: PolicyConfig::default(),
            broker: None,
        };
        let mut proc = BackendProcess::spawn(&cfg).await.expect("spawn");
        let err = proc
            .exchange(
                &json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                RequestPolicy::READ_ONLY,
                &json!(1),
            )
            .await
            .err()
            .expect("must fail closed when notification cap is exceeded");
        assert!(
            err.to_string()
                .contains("exceeded bounded in-flight notification buffer"),
            "unexpected error: {err}"
        );
        proc.stop().await;
    }
}

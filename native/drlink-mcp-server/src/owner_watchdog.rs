//! systemd readiness and liveness for the MCP service.
//!
//! This process answers public requests, but a separate Python authority runs
//! the commands and ends the ones whose grant was withdrawn. READY is sent only
//! after that authority answered, and WATCHDOG only while its grant sweep keeps
//! completing. When it hangs, the notifications stop and systemd replaces the
//! whole service, including every command it still runs.
use serde_json::Value;
use std::env;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout};

const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const READY_ATTEMPTS: u32 = 15;
const REPLY_MAX: u64 = 4096;

pub struct OwnerWatchdog {
    address: String,
    watchdog: bool,
}

fn watchdog_requested(usec: Option<&str>, pid: Option<&str>, own_pid: u32) -> bool {
    usec.and_then(|value| value.parse::<u64>().ok()).unwrap_or(0) > 0
        && pid.map_or(true, |value| value.parse::<u32>() == Ok(own_pid))
}

fn sweep_is_current(reply: &Value) -> bool {
    reply.get("ok") == Some(&Value::Bool(true)) && reply.get("current") == Some(&Value::Bool(true))
}

impl OwnerWatchdog {
    /// `None` when systemd did not ask for notifications (tests, manual runs).
    pub fn from_environment() -> Option<Self> {
        let address = env::var("NOTIFY_SOCKET")
            .ok()
            .filter(|value| value.starts_with('/') || value.starts_with('@'))?;
        let watchdog = watchdog_requested(
            env::var("WATCHDOG_USEC").ok().as_deref(),
            env::var("WATCHDOG_PID").ok().as_deref(),
            std::process::id(),
        );
        Some(Self { address, watchdog })
    }

    fn notify(&self, message: &[u8]) -> Result<(), String> {
        let failed = |_| "cannot notify systemd".to_string();
        let socket = UnixDatagram::unbound().map_err(failed)?;
        socket.set_write_timeout(Some(Duration::from_millis(500))).map_err(failed)?;
        #[cfg(target_os = "linux")]
        if let Some(name) = self.address.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(name).map_err(failed)?;
            return socket.send_to_addr(message, &address).map(|_| ()).map_err(failed);
        }
        socket.send_to(message, &self.address).map(|_| ()).map_err(failed)
    }

    /// Report readiness once the authority behind the bound listener answers.
    pub async fn ready(&self, control: &Path) -> Result<(), String> {
        for _ in 0..READY_ATTEMPTS {
            if probe(control).await {
                let message: &[u8] = if self.watchdog { b"READY=1\nWATCHDOG=1" } else { b"READY=1" };
                return self.notify(message);
            }
            sleep(PROBE_INTERVAL).await;
        }
        Err("the MCP control authority did not confirm its grant sweep".to_string())
    }

    /// Never returns: a stalled authority is ended by systemd, not by this loop.
    pub async fn maintain(self, control: PathBuf) {
        let mut stalled = false;
        loop {
            sleep(PROBE_INTERVAL).await;
            if !self.watchdog {
                continue;
            }
            let current = probe(&control).await;
            if current {
                if let Err(error) = self.notify(b"WATCHDOG=1") {
                    eprintln!("DRLink MCP watchdog: {error}");
                }
            } else if !stalled {
                eprintln!("DRLink MCP watchdog: the control authority stopped confirming its grant sweep; systemd restarts the service if this continues");
            }
            stalled = !current;
        }
    }
}

async fn probe(control: &Path) -> bool {
    let exchange = async {
        let mut stream = UnixStream::connect(control).await.ok()?;
        stream.write_all(b"{\"op\":\"owner_sweep\"}\n").await.ok()?;
        let mut line = String::new();
        BufReader::new(stream).take(REPLY_MAX).read_line(&mut line).await.ok()?;
        serde_json::from_str::<Value>(&line).ok()
    };
    matches!(timeout(PROBE_TIMEOUT, exchange).await, Ok(Some(reply)) if sweep_is_current(&reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn watchdog_belongs_to_this_process_only() {
        assert!(watchdog_requested(Some("15000000"), None, 7));
        assert!(watchdog_requested(Some("15000000"), Some("7"), 7));
        assert!(!watchdog_requested(Some("15000000"), Some("8"), 7));
        assert!(!watchdog_requested(Some("0"), None, 7));
        assert!(!watchdog_requested(Some("soon"), None, 7));
        assert!(!watchdog_requested(None, None, 7));
    }

    #[test]
    fn only_an_explicit_current_sweep_counts() {
        assert!(sweep_is_current(&json!({"ok": true, "current": true})));
        for reply in [
            json!({"ok": true, "current": false}),
            json!({"ok": true}),
            json!({"ok": false, "current": true}),
            json!({"ok": "true", "current": "true"}),
            json!(null),
        ] {
            assert!(!sweep_is_current(&reply), "{reply}");
        }
    }
}

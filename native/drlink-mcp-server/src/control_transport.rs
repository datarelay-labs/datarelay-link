//! Bounded, single-attempt transport to the sole local Python authority.
//! Separate permits protect Agent completion from held claims/tool waits.
use serde_json::Value;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::Semaphore,
    time::timeout,
};

const MAX_FRAME: usize = 2 * 1024 * 1024;
// A file of 1 MiB as Base64, once as structured content and once as text.
const MAX_ANSWER_FRAME: usize = 4 * 1024 * 1024;
pub const BUSY: &str = "control transport busy";
const UNAVAILABLE: &str = "control plane unavailable";

// Match the private authority's fixed worker capacity. This is transport
// admission, distinct from the existing post-authorization dispatch budget.
pub const TOOL_SLOTS: usize = 64;
pub const GENERAL_SLOTS: usize = 32;
pub const CLAIM_SLOTS: usize = 32;
pub const COMPLETE_SLOTS: usize = 32;

#[derive(Clone)]
pub struct ControlTransport {
    socket: PathBuf,
    tools: Arc<Semaphore>,
    general: Arc<Semaphore>,
    claims: Arc<Semaphore>,
    completions: Arc<Semaphore>,
}

impl ControlTransport {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            tools: Arc::new(Semaphore::new(TOOL_SLOTS)),
            general: Arc::new(Semaphore::new(GENERAL_SLOTS)),
            claims: Arc::new(Semaphore::new(CLAIM_SLOTS)),
            completions: Arc::new(Semaphore::new(COMPLETE_SLOTS)),
        }
    }

    fn lane(&self, request: &Value) -> Arc<Semaphore> {
        match request.get("op").and_then(Value::as_str) {
            Some("call_tool") => self.tools.clone(),
            Some("agent_claim") => self.claims.clone(),
            Some("agent_complete") => self.completions.clone(),
            _ => self.general.clone(),
        }
    }

    pub async fn call(&self, request: Value) -> Result<Value, String> {
        let permit = self.lane(&request).try_acquire_owned()
            .map_err(|_| BUSY.to_string())?;
        let socket = self.socket.clone();
        // Once admitted, one owned task holds the slot until the actual
        // authority exchange terminates. Dropping an HTTP waiter does not
        // release capacity, replay a mutation, or cancel an authorized job.
        // A caller that never reaches admission sends nothing.
        tokio::spawn(async move {
            let _permit = permit;
            exchange(socket, request, None).await
        }).await.map_err(|_| UNAVAILABLE.to_string())?
    }
    // Read-only watchdog evidence has a short independent deadline. It is
    // never queued behind a public call or detached after timeout.
    pub async fn owner_sweep(&self, child_pid: u32) -> Result<Value, String> {
        timeout(Duration::from_millis(900), exchange(self.socket.clone(),
            serde_json::json!({"op":"native_owner_sweep"}), Some(child_pid)))
            .await.map_err(|_| UNAVAILABLE.to_string())?
    }
}

async fn exchange(socket: PathBuf, request: Value, expected_pid: Option<u32>) -> Result<Value, String> {
    let mut bytes = serde_json::to_vec(&request)
        .map_err(|_| "invalid control request".to_string())?;
    // The newline is included in the existing adapter MAX_FRAME limit.
    if bytes.len() >= MAX_FRAME {
        return Err("control request exceeds limit".to_string());
    }
    bytes.push(b'\n');
    let mut stream = timeout(Duration::from_secs(5), UnixStream::connect(socket))
        .await.map_err(|_| UNAVAILABLE.to_string())?
        .map_err(|_| UNAVAILABLE.to_string())?;
    if let Some(pid) = expected_pid {
        let peer = stream.peer_cred().map_err(|_| UNAVAILABLE.to_string())?;
        if peer.uid() != 0 || peer.pid().map(|p| p as u32) != Some(pid) {
            return Err("native owner control peer changed".to_string());
        }
    }
    timeout(Duration::from_secs(5), async {
        stream.write_all(&bytes).await?;
        stream.shutdown().await
    }).await.map_err(|_| "control plane write failed".to_string())?
      .map_err(|_| "control plane write failed".to_string())?;
    drop(bytes);
    // Execution time belongs to the authoritative policy/job timeout (which
    // can be long). Do not timeout/replay a potentially dispatched action.
    let mut line = Vec::new();
    BufReader::new(stream).take((MAX_ANSWER_FRAME + 1) as u64)
        .read_until(b'\n', &mut line).await
        .map_err(|_| "control plane read failed".to_string())?;
    if line.len() > MAX_ANSWER_FRAME || line.last() != Some(&b'\n') {
        return Err("invalid control plane response".to_string());
    }
    let reply: Value = serde_json::from_slice(&line)
        .map_err(|_| "invalid control plane response".to_string())?;
    if reply.get("ok").and_then(Value::as_bool).is_none() {
        return Err("invalid control plane response".to_string());
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{net::UnixListener, sync::Notify};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!("dr-mcp-transport-{}-{}",std::process::id(),NEXT.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn socket(&self) -> PathBuf { self.0.join("control.sock") }
    }
    impl Drop for Fixture {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    #[tokio::test]
    async fn lanes_are_independent_and_busy_precedes_transport() {
        let f = Fixture::new();
        let transport = ControlTransport::new(f.socket());
        let tools = transport.tools.clone().acquire_many_owned(TOOL_SLOTS as u32).await.unwrap();
        let claims = transport.claims.clone().acquire_many_owned(CLAIM_SLOTS as u32).await.unwrap();
        for op in ["call_tool","agent_claim"] {
            assert_eq!(transport.call(serde_json::json!({"op":op})).await.unwrap_err(), BUSY);
        }
        // No listener: reserved general/completion lanes reach connect,
        // unlike the saturated lanes which never contact the authority.
        for op in ["agent_complete","authenticate"] {
            assert_eq!(transport.call(serde_json::json!({"op":op})).await.unwrap_err(), UNAVAILABLE);
        }
        drop((tools,claims));
        assert_eq!(transport.tools.available_permits(), TOOL_SLOTS);
    }

    #[tokio::test]
    async fn dropped_waiter_retains_permit_until_single_exchange_finishes() {
        let f = Fixture::new();
        let listener = UnixListener::bind(f.socket()).unwrap();
        let transport = ControlTransport::new(f.socket());
        let seen = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let authority = {
            let seen = seen.clone();
            let release = release.clone();
            tokio::spawn(async move {
                let (stream,_) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut bytes = Vec::new();
                reader.read_until(b'\n',&mut bytes).await.unwrap();
                assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap()["op"],"call_tool");
                seen.notify_one();
                release.notified().await;
                reader.get_mut().write_all(b"{\"ok\":true}\n").await.unwrap();
                assert!(timeout(Duration::from_millis(50),listener.accept()).await.is_err());
            })
        };
        let waiter = {
            let transport = transport.clone();
            tokio::spawn(async move {
                transport.call(serde_json::json!({"op":"call_tool"})).await
            })
        };
        timeout(Duration::from_secs(2),seen.notified()).await.unwrap();
        waiter.abort();
        let _ = waiter.await;
        assert_eq!(transport.tools.available_permits(),TOOL_SLOTS-1);
        release.notify_one();
        authority.await.unwrap();
        timeout(Duration::from_secs(2),async {
            while transport.tools.available_permits()!=TOOL_SLOTS { tokio::task::yield_now().await; }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn malformed_reply_is_not_replayed() {
        let f = Fixture::new();
        let listener = UnixListener::bind(f.socket()).unwrap();
        let transport = ControlTransport::new(f.socket());
        let authority = tokio::spawn(async move {
            let (stream,_) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut bytes = Vec::new();
            reader.read_until(b'\n',&mut bytes).await.unwrap();
            reader.get_mut().write_all(b"truncated").await.unwrap();
            drop(reader);
            assert!(timeout(Duration::from_millis(50),listener.accept()).await.is_err());
        });
        assert!(transport.call(serde_json::json!({"op":"call_tool"})).await.is_err());
        authority.await.unwrap();
        assert_eq!(transport.tools.available_permits(),TOOL_SLOTS);
    }
}

//! Per-session control protocol for the isolated Linux native relay.
//! No listener or policy authority. Only a trusted broker may answer checks.
use crate::{
    async_relay::{self, Outcome, Receipt},
    ipc,
};
use std::{
    collections::HashSet,
    io,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    net::TcpStream,
    sync::{mpsc, oneshot, watch},
};

pub const CONTROL_LEN: usize = 55;
const CHECK: u8 = 1;
const ALLOW: u8 = 2;
const DENY: u8 = 3;
const RECEIPT: u8 = 4;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid egress session control record",
    )
}

#[derive(Debug)]
pub struct SessionResult {
    pub receipt: Receipt,
    pub receipt_queued: bool,
}

struct State {
    session: [u8; 16],
    sequence: u64,
    revision: u64,
}

impl State {
    fn record(&self, kind: u8) -> [u8; CONTROL_LEN] {
        let mut data = [0; CONTROL_LEN];
        data[..5].copy_from_slice(b"DRNE\x02");
        data[5] = kind;
        data[6..22].copy_from_slice(&self.session);
        data[22..30].copy_from_slice(&self.sequence.to_be_bytes());
        data[30..38].copy_from_slice(&self.revision.to_be_bytes());
        data
    }
    fn decision(&mut self, bytes: &[u8; CONTROL_LEN]) -> io::Result<bool> {
        if &bytes[..5] != b"DRNE\x02"
            || bytes[6..22] != self.session
            || bytes[22..30] != self.sequence.to_be_bytes()
            || bytes[38..].iter().any(|&b| b != 0)
        {
            return Err(invalid());
        }
        let revision = u64::from_be_bytes(bytes[30..38].try_into().unwrap());
        if revision < self.revision {
            return Err(invalid());
        }
        match bytes[5] {
            ALLOW => {
                self.revision = revision;
                Ok(true)
            }
            DENY => Ok(false),
            _ => Err(invalid()),
        }
    }
    fn receipt(&self, receipt: Receipt) -> [u8; CONTROL_LEN] {
        let mut data = self.record(RECEIPT);
        data[38] = match receipt.outcome {
            Outcome::ClientClosed => 0,
            Outcome::UpstreamClosed => 1,
            Outcome::IdleTimeout => 2,
            Outcome::PolicyRevoked => 3,
            Outcome::IoError => 4,
        };
        data[39..47].copy_from_slice(&receipt.upstream_bytes.to_be_bytes());
        data[47..55].copy_from_slice(&receipt.downstream_bytes.to_be_bytes());
        data
    }
}

async fn receive_control(channel: &AsyncFd<OwnedFd>) -> io::Result<[u8; CONTROL_LEN]> {
    loop {
        let mut ready = channel.readable().await?;
        match ready.try_io(|fd| ipc::receive_packet::<CONTROL_LEN>(fd.as_raw_fd(), 0)) {
            Ok(result) => return result.map(|(data, _)| data),
            Err(_) => continue,
        }
    }
}

async fn send_control(channel: &AsyncFd<OwnedFd>, data: &[u8; CONTROL_LEN]) -> io::Result<()> {
    loop {
        let mut ready = channel.writable().await?;
        match ready.try_io(|fd| {
            // Safety: the bounded slice is live for the synchronous syscall.
            let n = unsafe {
                libc::send(
                    fd.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n as usize != data.len() {
                return Err(invalid());
            }
            Ok(())
        }) {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

async fn receive_handoff(
    channel: &AsyncFd<OwnedFd>,
    uid: libc::uid_t,
) -> io::Result<ipc::Received> {
    loop {
        let mut ready = channel.readable().await?;
        match ready.try_io(|fd| ipc::receive(fd.get_ref().as_fd(), uid)) {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

async fn control_loop(
    channel: &AsyncFd<OwnedFd>,
    state: &mut State,
    requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
) -> io::Result<()> {
    loop {
        // No unsolicited control packet is valid. Readability includes EOF;
        // broker loss therefore revokes even while waiting for the next check.
        let request = tokio::select! {
            biased;
            unexpected = receive_control(channel) => { unexpected?; return Err(invalid()); }
            request = requests.recv() => match request {
                Some(request) => request,
                None => return Ok(()),
            },
        };
        state.sequence = state.sequence.checked_add(1).ok_or_else(invalid)?;
        send_control(channel, &state.record(CHECK)).await?;
        let response = receive_control(channel).await?;
        let allowed = state.decision(&response)?;
        let _ = request.send(allowed);
        if !allowed {
            return Ok(());
        }
    }
}

pub(crate) type ActiveSessions = Arc<Mutex<HashSet<[u8; 16]>>>;

struct ActiveGuard {
    sessions: ActiveSessions,
    id: [u8; 16],
}
impl ActiveGuard {
    fn acquire(sessions: ActiveSessions, id: [u8; 16]) -> io::Result<Self> {
        let inserted = sessions.lock().map_err(|_| invalid())?.insert(id);
        if !inserted {
            return Err(invalid());
        }
        Ok(Self { sessions, id })
    }
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(&self.id);
        }
    }
}

/// Stop is one-shot: true, any change, or loss of the sender.
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow() || !matches!(stop.has_changed(), Ok(false)) {
        return;
    }
    let _ = stop.changed().await;
}

/// Own one already connected private channel for exactly one session.
/// Admission/task limits must be enforced before calling. The UID is local
/// configuration, not request data. A trusted broker must freshly authorize
/// each check against the immutable connected peer and monotonic revision.
/// Loss, unsolicited messages, stale/replayed replies and timeout fail closed.
/// Delivery of a receipt is best effort and never permits replay/fallback.
pub async fn serve(
    fd: OwnedFd,
    broker_uid: libc::uid_t,
    interval: Duration,
    idle: Duration,
) -> io::Result<SessionResult> {
    let (_keep, stop) = watch::channel(false);
    serve_managed(fd, broker_uid, interval, idle, stop, None).await
}

pub(crate) async fn serve_managed(
    fd: OwnedFd,
    broker_uid: libc::uid_t,
    interval: Duration,
    idle: Duration,
    mut stop: watch::Receiver<bool>,
    active: Option<ActiveSessions>,
) -> io::Result<SessionResult> {
    if interval.is_zero() || idle.is_zero() {
        return Err(invalid());
    }
    // Safety: fcntl reads/updates only the owned descriptor's status flags.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let channel = crate::watch_descriptor(fd)?;
    let received = tokio::select! {
        biased;
        _ = stopped(&mut stop) => return Err(io::Error::new(io::ErrorKind::Interrupted, "egress runtime stopping")),
        result = tokio::time::timeout(interval.min(Duration::from_secs(5)), receive_handoff(&channel, broker_uid)) =>
            result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "egress handoff timeout"))??,
    };
    let _active = active
        .map(|sessions| ActiveGuard::acquire(sessions, received.handoff.session))
        .transpose()?;
    received.client.set_nonblocking(true)?;
    received.upstream.set_nonblocking(true)?;
    let client = TcpStream::from_std(received.client)?;
    let upstream = TcpStream::from_std(received.upstream)?;
    let mut state = State {
        session: received.handoff.session,
        sequence: 0,
        revision: received.handoff.revision,
    };
    let (tx, rx) = watch::channel(true);
    let (request_tx, mut request_rx) = mpsc::channel::<oneshot::Sender<bool>>(1);
    let receipt = {
        let relay = async_relay::run_mode(
            client,
            upstream,
            interval,
            idle,
            rx,
            received.handoff.mode,
            move || {
                let request_tx = request_tx.clone();
                async move {
                    let (reply, response) = oneshot::channel();
                    if request_tx.send(reply).await.is_err() {
                        return false;
                    }
                    response.await.unwrap_or(false)
                }
            },
        );
        let control = control_loop(&channel, &mut state, &mut request_rx);
        tokio::pin!(relay);
        tokio::pin!(control);
        tokio::select! {
            biased;
            _ = stopped(&mut stop) => {
                let _ = tx.send(false);
                relay.await
            }
            _ = &mut control => {
                let _ = tx.send(false);
                relay.await
            }
            receipt = &mut relay => receipt,
        }
    };
    let queued = matches!(
        tokio::time::timeout(
            interval.min(Duration::from_secs(1)),
            send_control(&channel, &state.receipt(receipt))
        )
        .await,
        Ok(Ok(()))
    );
    Ok(SessionResult {
        receipt,
        receipt_queued: queued,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_wrong_sequence_session_stale_revision_and_reserved_bytes() {
        let mut state = State {
            session: [1; 16],
            sequence: 2,
            revision: 42,
        };
        for index in [0, 4, 6, 29, 38] {
            let mut data = state.record(ALLOW);
            data[index] ^= 1;
            assert!(state.decision(&data).is_err());
        }
        let mut stale = state.record(ALLOW);
        stale[30..38].copy_from_slice(&41u64.to_be_bytes());
        assert!(state.decision(&stale).is_err());
        let mut next = state.record(ALLOW);
        next[30..38].copy_from_slice(&43u64.to_be_bytes());
        assert!(state.decision(&next).unwrap());
        assert_eq!(state.revision, 43);
        assert!(!state.decision(&state.record(DENY)).unwrap());
    }
}

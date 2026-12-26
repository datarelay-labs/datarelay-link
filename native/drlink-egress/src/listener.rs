//! Bounded Linux worker accept loop for an operator-provisioned private
//! Unix SOCK_SEQPACKET listener. No path creation, public listener, DNS,
//! policy storage or deployment side effects.
use crate::{ipc, session};
use std::{
    collections::HashSet,
    io,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::unix::AsyncFd, sync::watch, task::JoinSet};

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub broker_uid: libc::uid_t,
    pub max_sessions: usize,
    pub revalidate: Duration,
    pub idle: Duration,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub accepted: u64,
    pub rejected_peer: u64,
    pub rejected_capacity: u64,
    pub completed: u64,
    pub receipts_queued: u64,
    pub failed: u64,
}

impl Stats {
    fn join(&mut self, result: Result<io::Result<session::SessionResult>, tokio::task::JoinError>) {
        match result {
            Ok(Ok(result)) => {
                self.completed = self.completed.saturating_add(1);
                if result.receipt_queued {
                    self.receipts_queued = self.receipts_queued.saturating_add(1);
                }
            }
            _ => self.failed = self.failed.saturating_add(1),
        }
    }
}

pub(crate) async fn accept(listener: &AsyncFd<OwnedFd>) -> io::Result<OwnedFd> {
    loop {
        let mut ready = listener.readable().await?;
        match ready.try_io(|fd| {
            // Safety: accept4 returns a new owned descriptor, no address output.
            let raw = unsafe {
                libc::accept4(
                    fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { OwnedFd::from_raw_fd(raw) })
        }) {
            // The caller left before it was accepted, or the network of this moment said no.
            Ok(Err(e)) if matches!(e.raw_os_error(), Some(libc::EINTR | libc::ECONNABORTED | libc::EPROTO
                | libc::ENETDOWN | libc::ENETUNREACH | libc::EHOSTDOWN | libc::EHOSTUNREACH | libc::ENONET | libc::ENOPROTOOPT)) => continue,
            // Short of descriptors or memory: connections that end give them back. The listener is sound.
            Ok(Err(e)) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

/// Accept a bounded number of sessions on one async runtime. Full capacity
/// immediately rejects the accepted channel, never queues a task or payload.
/// Duplicate live IDs are rejected by the managed session guard. The broker
/// remains responsible for globally unique session IDs and durable replay
/// prevention across worker restarts. Stop/revocation closes all live streams;
/// a missing receipt must be reconciled as failure, not replayed.
pub async fn serve(fd: OwnedFd, config: Config, stop: watch::Receiver<bool>) -> io::Result<Stats> {
    serve_ready(fd, config, stop, || Ok(())).await
}

/// Readiness is signaled only after validating and registering the listener.
pub async fn serve_ready(
    fd: OwnedFd,
    config: Config,
    mut stop: watch::Receiver<bool>,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<Stats> {
    let raw = fd.as_raw_fd();
    if config.max_sessions == 0
        || config.revalidate.is_zero()
        || config.idle.is_zero()
        || ipc::get_int(raw, libc::SO_DOMAIN)? != libc::AF_UNIX
        || ipc::get_int(raw, libc::SO_TYPE)? != libc::SOCK_SEQPACKET
        || ipc::get_int(raw, libc::SO_ACCEPTCONN)? != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private egress listener",
        ));
    }
    // Safety: status flags of this owned listener only.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let listener = crate::watch_descriptor(fd)?;
    ready()?;
    let active = Arc::new(Mutex::new(HashSet::new()));
    let mut tasks = JoinSet::new();
    let mut stats = Stats::default();
    let mut accept_error = None;
    loop {
        tokio::select! {
            biased;
            _ = session::stopped(&mut stop) => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(result) = joined { stats.join(result); }
            }
            accepted = accept(&listener) => {
                let channel = match accepted {
                    Ok(channel) => channel,
                    Err(error) => { accept_error = Some(error); break; }
                };
                stats.accepted = stats.accepted.saturating_add(1);
                if ipc::authenticate(channel.as_fd(), config.broker_uid).is_err() {
                    stats.rejected_peer = stats.rejected_peer.saturating_add(1);
                    drop(channel);
                    tokio::task::yield_now().await;
                    continue;
                }
                if tasks.len() >= config.max_sessions {
                    stats.rejected_capacity = stats.rejected_capacity.saturating_add(1);
                    drop(channel);
                    tokio::task::yield_now().await;
                    continue;
                }
                tasks.spawn(session::serve_managed(channel, config.broker_uid,
                    config.revalidate, config.idle, stop.clone(), Some(active.clone())));
            }
        }
    }
    // Closing the listener first prevents new work during shutdown. In the
    // ordinary stop path every session sees the same one-shot watch signal.
    drop(listener);
    if accept_error.is_some() {
        tasks.abort_all();
    }
    let drain = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(result) = tasks.join_next().await {
            stats.join(result);
        }
    })
    .await;
    if drain.is_err() {
        tasks.abort_all();
        while let Some(result) = tasks.join_next().await {
            stats.join(result);
        }
    }
    if let Some(error) = accept_error {
        return Err(error);
    }
    Ok(stats)
}

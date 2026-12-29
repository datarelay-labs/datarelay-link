//! Async transport foundation: no public listener, DNS, policy store or dialer.
//! The future control-plane adapter owns admission, peer binding and audit.
//! Owned connected sockets close on every return or task cancellation. A dedicated
//! authority watch starts true; ANY change or sender loss permanently revokes it.
//! No forwarding while initial/periodic authorization is pending.
use super::{Buffer, CHUNK, MAX_BUFFER};
use std::{
    future::Future, io,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use tokio::{
    io::AsyncWriteExt,
    net::{TcpStream, UnixStream},
    sync::watch,
    time::{self, Instant},
};

/// A connected socket the relay can wait on and use without blocking.
pub trait Stream: Send + Sync {
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn writable(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn try_write(&self, buf: &[u8]) -> io::Result<usize>;
    fn finish(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

macro_rules! stream {
    ($socket:ty) => {
        impl Stream for $socket {
            fn readable(&self) -> impl Future<Output = io::Result<()>> + Send {
                <$socket>::readable(self)
            }
            fn writable(&self) -> impl Future<Output = io::Result<()>> + Send {
                <$socket>::writable(self)
            }
            fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
                <$socket>::try_read(self, buf)
            }
            fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
                <$socket>::try_write(self, buf)
            }
            fn finish(&mut self) -> impl Future<Output = io::Result<()>> + Send {
                AsyncWriteExt::shutdown(self)
            }
        }
    };
}
stream!(TcpStream);
stream!(UnixStream);

// Process-local aggregate payload occupancy, not allocated RSS or kernel
// socket buffers. The single-threaded Worker serves snapshots on its private
// inherited channel. No per-payload IPC or periodic timer is required.
static ACTIVE: AtomicU64 = AtomicU64::new(0);
static PENDING: AtomicU64 = AtomicU64::new(0);
static PEAK_PENDING: AtomicU64 = AtomicU64::new(0);

pub fn buffer_metrics() -> [u64; 3] {
    [
        ACTIVE.load(Ordering::Relaxed),
        PENDING.load(Ordering::Relaxed),
        PEAK_PENDING.load(Ordering::Relaxed),
    ]
}

struct BufferGauge(u64);

impl BufferGauge {
    fn new() -> Self {
        ACTIVE.fetch_add(1, Ordering::Relaxed);
        Self(0)
    }

    fn update(&mut self, pending: usize) {
        let pending = pending as u64;
        if pending > self.0 {
            let delta = pending - self.0;
            let total = PENDING.fetch_add(delta, Ordering::Relaxed) + delta;
            PEAK_PENDING.fetch_max(total, Ordering::Relaxed);
        } else if pending < self.0 {
            PENDING.fetch_sub(self.0 - pending, Ordering::Relaxed);
        }
        self.0 = pending;
    }
}

impl Drop for BufferGauge {
    fn drop(&mut self) {
        PENDING.fetch_sub(self.0, Ordering::Relaxed);
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Duplex,
    HttpResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    ClientClosed,
    UpstreamClosed,
    IdleTimeout,
    PolicyRevoked,
    IoError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub outcome: Outcome,
    pub upstream_bytes: u64,
    pub downstream_bytes: u64,
}

fn revoked(authority: &watch::Receiver<bool>) -> bool {
    !*authority.borrow() || !matches!(authority.has_changed(), Ok(false))
}

fn buffer() -> Buffer {
    Buffer {
        bytes: Vec::new(),
        offset: 0,
    }
}

fn append(buffer: &mut Buffer, bytes: &[u8]) {
    debug_assert!(bytes.len() <= buffer.available());
    if buffer.bytes.capacity() == 0 {
        buffer.bytes.reserve_exact(MAX_BUFFER);
    }
    buffer.push(bytes);
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Which side a socket error speaks of, when it says that the peer is gone.
fn ended(error: &io::Error, side: Outcome) -> Outcome {
    match error.raw_os_error() {
        Some(libc::ECONNRESET | libc::EPIPE | libc::ECONNABORTED | libc::ETIMEDOUT) => side,
        _ => Outcome::IoError,
    }
}

enum Event {
    ClientRead(io::Result<()>),
    UpstreamRead(io::Result<()>),
    ClientWrite(io::Result<()>),
    UpstreamWrite(io::Result<()>),
    Deadline,
    Revoked,
}

/// Run one admitted connection as an async task, not a dedicated OS thread.
/// The caller must supply a bounded task admission policy and an authority
/// callback tied to the exact connected peer and current policy revision.
/// The authority channel is one-shot: any change, including a repeated allow,
/// revokes; it must never be reused for a new session. Callback timeout or
/// authority loss fails closed. A task panic/abort closes both owned sockets;
/// the caller must record a failed receipt for such a join error.
pub async fn run<F, Fut>(
    client: TcpStream,
    upstream: TcpStream,
    interval: Duration,
    idle: Duration,
    authority: watch::Receiver<bool>,
    authorize: F,
) -> Receipt
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    run_mode(
        client,
        upstream,
        interval,
        idle,
        authority,
        Mode::Duplex,
        authorize,
    )
    .await
}

/// HTTP response mode never forwards client bytes after the request has
/// already been framed, authorized and sent by the broker.
pub async fn run_mode<C: Stream, U: Stream, F, Fut>(
    mut client: C,
    mut upstream: U,
    interval: Duration,
    idle: Duration,
    mut authority: watch::Receiver<bool>,
    mode: Mode,
    mut authorize: F,
) -> Receipt
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let mut result = Receipt {
        outcome: Outcome::ClientClosed,
        upstream_bytes: 0,
        downstream_bytes: 0,
    };
    let now = Instant::now();
    if interval.is_zero()
        || idle.is_zero()
        || now.checked_add(interval).is_none()
        || now.checked_add(idle).is_none()
    {
        result.outcome = Outcome::IoError;
        return result;
    }
    let (mut c2u, mut u2c) = (buffer(), buffer());
    let mut gauge = BufferGauge::new();
    let (mut cr, mut ur, mut cw, mut uw) = (true, true, true, true);
    // Allocate on first read; idle tasks do not carry a 64 KiB scratch.
    // Match the legacy native read quantum while retaining per-event policy
    // checks, bounded buffers and fair readiness selection.
    let mut scratch = Vec::new();
    let mut last_data = now;
    let mut next_check = now; // Initial authorization before touching payload.
    let mut closed = Outcome::ClientClosed;
    let response_only = mode == Mode::HttpResponse;

    result.outcome = loop {
        if revoked(&authority) {
            break Outcome::PolicyRevoked;
        }
        let now = Instant::now();
        let Some(idle_at) = last_data.checked_add(idle) else {
            break Outcome::IoError;
        };
        if now >= idle_at {
            break Outcome::IdleTimeout;
        }

        if now >= next_check {
            let Some(check_at) = now.checked_add(interval) else {
                break Outcome::IoError;
            };
            let allowed = tokio::select! {
                biased;
                _ = authority.changed() => break Outcome::PolicyRevoked,
                _ = time::sleep_until(idle_at) => break Outcome::IdleTimeout,
                _ = time::sleep_until(check_at) => break Outcome::PolicyRevoked,
                allowed = authorize() => allowed,
            };
            if !allowed || revoked(&authority) {
                break Outcome::PolicyRevoked;
            }
            let Some(deadline) = Instant::now().checked_add(interval) else {
                break Outcome::IoError;
            };
            next_check = deadline;
            continue;
        }

        if !response_only && !cr && c2u.is_empty() && uw {
            if upstream.finish().await.is_err() {
                break Outcome::IoError;
            }
            uw = false;
        }
        if !ur && u2c.is_empty() && cw {
            if client.finish().await.is_err() {
                break Outcome::IoError;
            }
            cw = false;
        }
        if (response_only || !cr) && !ur && c2u.is_empty() && u2c.is_empty() {
            break closed;
        }

        // Fair readiness selection; authority and timers are rechecked before
        // the nonblocking syscall, so a ready fd cannot starve revalidation.
        let event = tokio::select! {
            _ = authority.changed() => Event::Revoked,
            _ = time::sleep_until(next_check.min(idle_at)) => Event::Deadline,
            r = client.readable(), if cr && c2u.available() > 0 => Event::ClientRead(r),
            r = upstream.readable(), if ur && u2c.available() > 0 => Event::UpstreamRead(r),
            r = client.writable(), if cw && !u2c.is_empty() => Event::ClientWrite(r),
            r = upstream.writable(), if !response_only && uw && !c2u.is_empty() => Event::UpstreamWrite(r),
        };
        if matches!(event, Event::Revoked) || revoked(&authority) {
            break Outcome::PolicyRevoked;
        }
        let now = Instant::now();
        if now >= idle_at {
            break Outcome::IdleTimeout;
        }
        if now >= next_check {
            continue;
        }

        match event {
            Event::Deadline => continue,
            Event::Revoked => break Outcome::PolicyRevoked,
            Event::ClientRead(Ok(())) => {
                if scratch.is_empty() {
                    scratch.resize(CHUNK, 0);
                }
                let n = scratch.len().min(c2u.available());
                match client.try_read(&mut scratch[..n]) {
                    Ok(0) => cr = false,
                    Ok(_) if response_only => {
                        // Extra/pipelined request bytes are discarded. Never
                        // refresh the response idle deadline with client input.
                        if uw {
                            let _ = upstream.finish().await;
                            uw = false;
                        }
                    }
                    Ok(n) => {
                        append(&mut c2u, &scratch[..n]);
                        last_data = Instant::now();
                    }
                    Err(e) if retryable(&e) => continue,
                    Err(e) => break ended(&e, Outcome::ClientClosed),
                }
            }
            Event::UpstreamRead(Ok(())) => {
                if scratch.is_empty() {
                    scratch.resize(CHUNK, 0);
                }
                let n = scratch.len().min(u2c.available());
                match upstream.try_read(&mut scratch[..n]) {
                    Ok(0) => {
                        ur = false;
                        closed = Outcome::UpstreamClosed;
                    }
                    Ok(n) => {
                        append(&mut u2c, &scratch[..n]);
                        last_data = Instant::now();
                    }
                    Err(e) if retryable(&e) => continue,
                    Err(e) => break ended(&e, Outcome::UpstreamClosed),
                }
            }
            Event::ClientWrite(Ok(())) => match client.try_write(u2c.pending()) {
                Ok(0) => break Outcome::IoError,
                Ok(n) => {
                    u2c.consume(n);
                    result.downstream_bytes = result.downstream_bytes.saturating_add(n as u64);
                    last_data = Instant::now();
                }
                Err(e) if retryable(&e) => continue,
                Err(e) => break ended(&e, Outcome::ClientClosed),
            },
            Event::UpstreamWrite(Ok(())) => match upstream.try_write(c2u.pending()) {
                Ok(0) => break Outcome::IoError,
                Ok(n) => {
                    c2u.consume(n);
                    result.upstream_bytes = result.upstream_bytes.saturating_add(n as u64);
                    last_data = Instant::now();
                }
                Err(e) if retryable(&e) => continue,
                Err(e) => break ended(&e, Outcome::UpstreamClosed),
            },
            Event::ClientRead(Err(e)) | Event::ClientWrite(Err(e)) => break ended(&e, Outcome::ClientClosed),
            Event::UpstreamRead(Err(e)) | Event::UpstreamWrite(Err(e)) => break ended(&e, Outcome::UpstreamClosed),
            #[allow(unreachable_patterns)]
            _ => break Outcome::IoError,
        }
        gauge.update(c2u.len() + u2c.len());
    };
    result
}

#[cfg(test)]
#[path = "async_relay_tests.rs"]
mod tests;

/// Admission for the async data plane. A slot is acquired before spawning and
/// held for the entire socket lifetime, including authorization and cleanup.
/// Overload rejects instead of queueing unbounded connected sockets.
#[derive(Clone)]
pub struct RelayPool {
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    InvalidLimit,
    AtCapacity,
    NoRuntime,
}

impl RelayPool {
    pub fn new(limit: usize) -> Result<Self, AdmissionError> {
        if limit == 0 || limit > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(AdmissionError::InvalidLimit);
        }
        Ok(Self {
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(limit)),
            limit,
        })
    }

    pub fn active(&self) -> usize {
        self.limit - self.slots.available_permits()
    }

    /// On error both owned sockets close. There is no retry or fallback here;
    /// the caller records the rejection and applies the existing policy.
    pub fn try_start<F, Fut>(
        &self,
        client: TcpStream,
        upstream: TcpStream,
        interval: Duration,
        idle: Duration,
        authority: watch::Receiver<bool>,
        authorize: F,
    ) -> Result<tokio::task::JoinHandle<Receipt>, AdmissionError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| AdmissionError::NoRuntime)?;
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionError::AtCapacity)?;
        Ok(runtime.spawn(async move {
            let _permit = permit;
            run(client, upstream, interval, idle, authority, authorize).await
        }))
    }
}

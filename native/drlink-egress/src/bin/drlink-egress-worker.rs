//! Linux native Egress worker. A supervisor must provision a private
//! SEQPACKET listening fd and the expected broker UID. No public bind,
//! pathname creation, policy database access or privilege changes.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use drlink_egress::listener::{self, Config};
    use std::{
        os::fd::{FromRawFd, OwnedFd, RawFd},
        time::Duration,
    };
    use tokio::{
        signal::unix::{signal, SignalKind},
        sync::watch,
    };

    let mut args = std::env::args().skip(1);
    let fd: RawFd = args.next().ok_or("missing listener fd")?.parse()?;
    let uid: u32 = args.next().ok_or("missing broker uid")?.parse()?;
    let limit: usize = args.next().ok_or("missing session limit")?.parse()?;
    let revalidate_ms: u64 = args.next().ok_or("missing revalidation ms")?.parse()?;
    let idle_ms: u64 = args.next().ok_or("missing idle ms")?.parse()?;
    let parent_fd: Option<RawFd> = args.next().map(|value| value.parse()).transpose()?;
    let ready_fd: Option<RawFd> = args.next().map(|value| value.parse()).transpose()?;
    let registry_fd: Option<RawFd> = args.next().map(|value| value.parse()).transpose()?;
    if args.next().is_some()
        || registry_fd.is_some_and(|value| {
            value < 3 || value == fd || Some(value) == parent_fd || Some(value) == ready_fd
        })
        || ready_fd.is_some_and(|value| value < 3 || value == fd || Some(value) == parent_fd)
        || parent_fd.is_some_and(|value| value < 3 || value == fd)
        || fd < 3
        || uid == u32::MAX
        || !(1..=4096).contains(&limit)
        || !(1..=60_000).contains(&revalidate_ms)
        || !(1..=3_600_000).contains(&idle_ms)
    {
        return Err("invalid worker configuration".into());
    }
    // Safety: this is a unique inherited descriptor from the supervisor.
    // Reject an invalid descriptor before transferring ownership.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let parent = match parent_fd {
        Some(raw) => {
            if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Some(unsafe { OwnedFd::from_raw_fd(raw) })
        }
        None => None,
    };
    let ready = match ready_fd {
        Some(raw) => {
            if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Some(unsafe { OwnedFd::from_raw_fd(raw) })
        }
        None => None,
    };
    let registry = match registry_fd {
        Some(raw) => {
            if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Some(unsafe { OwnedFd::from_raw_fd(raw) })
        }
        None => None,
    };
    let has_registry = registry.is_some();
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let parent = parent.map(tokio::io::unix::AsyncFd::new).transpose()?;
        let (tx, rx) = watch::channel(false);
        let watcher = tokio::spawn(async move {
            tokio::select! {
                _ = term.recv() => {},
                _ = interrupt.recv() => {},
                _ = async {
                    match parent {
                        Some(fd) => { let _ = fd.readable().await; },
                        None => std::future::pending::<()>().await,
                    }
                } => {},
            }
            let _ = tx.send(true);
        });
        let registry_stop = rx.clone();
        let relay = listener::serve_ready(fd, Config {
            broker_uid: uid,
            max_sessions: limit,
            revalidate: Duration::from_millis(revalidate_ms),
            idle: Duration::from_millis(idle_ms),
        }, rx, move || {
            if let Some(fd) = ready {
                use std::io::Write;
                std::fs::File::from(fd).write_all(if has_registry { b"DRNE3 READY\n" } else { b"DRNE2 READY\n" })?;
            }
            Ok(())
        });
        let result = match registry {
            Some(channel) => tokio::try_join!(
                drlink_egress::public_accept::serve_registry(channel, uid, registry_stop), relay
            ).map(|(_, stats)| stats),
            None => relay.await,
        };
        watcher.abort();
        let stats = result?;
        eprintln!("NRA_WORKER_STOP accepted={} rejected_peer={} rejected_capacity={} completed={} receipts_queued={} failed={}",
            stats.accepted, stats.rejected_peer, stats.rejected_capacity, stats.completed,
            stats.receipts_queued, stats.failed);
        Ok::<(), std::io::Error>(())
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("native Egress worker requires Linux Server");
    std::process::exit(1);
}

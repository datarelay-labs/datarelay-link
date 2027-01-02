//! Test-only interop probe. Never installed or used as a policy authority.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        io::{Read, Write},
        os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd},
    };
    let mut args = std::env::args().skip(1);
    let fd: RawFd = args.next().ok_or("missing inherited test fd")?.parse()?;
    let uid: u32 = args.next().ok_or("missing test uid")?.parse()?;
    let mode = args.next();
    if mode.as_deref() == Some("listener") {
        let stop_fd: RawFd = args.next().ok_or("missing stop test fd")?.parse()?;
        let limit: usize = args.next().ok_or("missing test limit")?.parse()?;
        if fd < 3 || stop_fd < 3 || fd == stop_fd || args.next().is_some() {
            return Err("invalid listener test arguments".into());
        }
        let listener = unsafe { OwnedFd::from_raw_fd(fd) };
        let stop_fd = unsafe { OwnedFd::from_raw_fd(stop_fd) };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let signal = drlink_egress::watch_descriptor(stop_fd)?;
            let (tx, rx) = tokio::sync::watch::channel(false);
            let watcher = tokio::spawn(async move {
                let _ = signal.readable().await;
                let _ = tx.send(true);
            });
            let result = drlink_egress::listener::serve(listener,
                drlink_egress::listener::Config {
                    broker_uid: uid, max_sessions: limit,
                    revalidate: std::time::Duration::from_secs(2),
                    idle: std::time::Duration::from_secs(5),
                }, rx).await;
            watcher.abort();
            let result = result?;
            println!("NRA_LISTENER accepted={} rejected_peer={} rejected_capacity={} completed={} receipts_queued={} failed={}",
                result.accepted, result.rejected_peer, result.rejected_capacity, result.completed,
                result.receipts_queued, result.failed);
            Ok::<(), std::io::Error>(())
        })?;
        return Ok(());
    }
    if fd < 3 || args.next().is_some() {
        return Err("invalid test arguments".into());
    }
    if mode.as_deref() == Some("session") {
        let channel = unsafe { OwnedFd::from_raw_fd(fd) };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(drlink_egress::session::serve(
            channel,
            uid,
            std::time::Duration::from_millis(500),
            std::time::Duration::from_secs(3),
        ))?;
        println!(
            "NRA_SESSION={:?} queued={}",
            result.receipt.outcome, result.receipt_queued
        );
        return Ok(());
    }
    if mode.is_some() {
        return Err("invalid test mode".into());
    }
    let channel = unsafe { BorrowedFd::borrow_raw(fd) };
    let mut got = drlink_egress::ipc::receive(channel, uid)?;
    assert_eq!(got.handoff.session, [b'x'; 16]);
    assert_eq!(got.handoff.revision, 42);
    got.client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    got.client
        .set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    got.upstream
        .set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    let mut data = [0; 4];
    got.client.read_exact(&mut data)?;
    assert_eq!(&data, b"test");
    got.upstream.write_all(&data)?;
    got.client.write_all(b"okay")?;
    println!("NRA_IPC_TRANSFER=PASS");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {}

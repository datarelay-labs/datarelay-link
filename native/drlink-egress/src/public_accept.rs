//! Native public TCP acceptance on an owner-provisioned listener. Each
//! authenticated local credit permits exactly one descriptor transfer. The
//! receiver remains the sole admission, protocol and policy authority.
use crate::{ipc, listener, session};
use std::time::Duration;
use std::{
    io,
    mem::{size_of, zeroed},
    os::fd::{AsFd, AsRawFd, OwnedFd, RawFd},
};
use tokio::{io::unix::AsyncFd, sync::watch, task::JoinSet};

const CREDIT: [u8; 6] = *b"DRNA\x01\x01";
const ACCEPTED: [u8; 6] = *b"DRNA\x01\x02";

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid public accept channel")
}

fn nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let descriptor = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0
        || descriptor < 0
        || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(fd, libc::F_SETFD, descriptor | libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

async fn credit(channel: &AsyncFd<OwnedFd>) -> io::Result<()> {
    loop {
        let mut ready = channel.readable().await?;
        match ready.try_io(|fd| ipc::receive_packet::<6>(fd.as_raw_fd(), 0)) {
            Ok(Ok((record, _))) if record == CREDIT => return Ok(()),
            Ok(Ok(_)) => return Err(invalid()),
            Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(err)) => return Err(err),
            Err(_) => continue,
        }
    }
}

fn deliver(channel: RawFd, accepted: &OwnedFd) -> io::Result<()> {
    let mut record = ACCEPTED;
    let mut iov = libc::iovec {
        iov_base: record.as_mut_ptr().cast(),
        iov_len: record.len(),
    };
    // Fixed aligned buffer, exactly one SCM_RIGHTS descriptor.
    let mut control = [0usize; 8];
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    if msg.msg_controllen > size_of::<[usize; 8]>() {
        return Err(invalid());
    }
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        if header.is_null() {
            return Err(invalid());
        }
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as usize;
        std::ptr::write_unaligned(
            libc::CMSG_DATA(header).cast::<RawFd>(),
            accepted.as_raw_fd(),
        );
    }
    // No retry or fallback on a failed transfer. OwnedFd closes the stream on
    // both success (receiver has its own reference) and failure.
    let n = unsafe { libc::sendmsg(channel, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != record.len() {
        return Err(invalid());
    }
    Ok(())
}

/// Own an inherited TCP listener and its one-credit control channel until stop
/// or protocol failure. The caller must provision both descriptors privately
/// and preserve the association with the configured listener. No public bind,
/// policy, TLS, application parsing or durable state is performed here.
pub async fn serve(
    tcp_listener: OwnedFd,
    channel: OwnedFd,
    owner_uid: libc::uid_t,
    mut stop: watch::Receiver<bool>,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<u64> {
    let raw = tcp_listener.as_raw_fd();
    if !matches!(
        ipc::get_int(raw, libc::SO_DOMAIN)?,
        libc::AF_INET | libc::AF_INET6
    ) || ipc::get_int(raw, libc::SO_TYPE)? != libc::SOCK_STREAM
        || ipc::get_int(raw, libc::SO_PROTOCOL)? != libc::IPPROTO_TCP
        || ipc::get_int(raw, libc::SO_ACCEPTCONN)? != 1
    {
        return Err(invalid());
    }
    ipc::authenticate(channel.as_fd(), owner_uid)?;
    nonblocking(raw)?;
    nonblocking(channel.as_raw_fd())?;
    // Drop the listener before closing the credit channel, so EOF is an
    // observable removal acknowledgement to the owner.
    let channel = crate::watch_descriptor(channel)?;
    let tcp_listener = crate::watch_descriptor(tcp_listener)?;
    ready()?;
    let mut completed = 0u64;
    loop {
        tokio::select! {
            biased;
            _ = session::stopped(&mut stop) => return Ok(completed),
            result = credit(&channel) => result?,
        }
        let accepted = tokio::select! {
            biased;
            _ = session::stopped(&mut stop) => return Ok(completed),
            // EOF and unsolicited additional credits while an accept is
            // outstanding are terminal, not an extra queued allowance.
            result = credit(&channel) => {
                result?;
                return Err(invalid());
            },
            result = listener::accept(&tcp_listener) => result?,
        };
        deliver(channel.as_raw_fd(), &accepted)?;
        completed = completed.saturating_add(1);
    }
}

const REGISTER: [u8; 6] = *b"DRNA\x01\x03";
const READY: [u8; 6] = *b"DRNA\x01\x04";

fn registration_ready(raw: RawFd) -> io::Result<()> {
    let n = unsafe {
        libc::send(
            raw,
            READY.as_ptr().cast(),
            READY.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != READY.len() {
        return Err(invalid());
    }
    Ok(())
}

async fn registration(channel: &AsyncFd<OwnedFd>) -> io::Result<Vec<OwnedFd>> {
    loop {
        let mut ready = channel.readable().await?;
        match ready.try_io(|fd| ipc::receive_packet::<6>(fd.as_raw_fd(), 2)) {
            Ok(Ok((record, rights))) if record == REGISTER => return Ok(rights),
            Ok(Ok(_)) => return Err(invalid()),
            Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(err)) => return Err(err),
            Err(_) => continue,
        }
    }
}

/// Shared registry on the relay worker's existing Tokio runtime. The owner
/// transfers a configured listener and a dedicated credit channel per task.
/// A failed registration closes only its descriptors. Registry corruption or
/// loss of its owner is terminal for the worker. No unbounded task queue.
pub async fn serve_registry(
    channel: OwnedFd,
    owner_uid: libc::uid_t,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    ipc::authenticate(channel.as_fd(), owner_uid)?;
    nonblocking(channel.as_raw_fd())?;
    let channel = crate::watch_descriptor(channel)?;
    let mut tasks = JoinSet::new();
    let mut listeners = std::collections::HashSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = session::stopped(&mut stop) => break Ok(()),
            joined = tasks.join_next(), if !tasks.is_empty() => {
                match joined {
                    Some(Ok(cookie)) => { listeners.remove(&cookie); },
                    Some(Err(_)) => break Err(invalid()),
                    None => {},
                }
            },
            record = registration(&channel) => {
                let mut rights = match record { Ok(r) => r, Err(e) => break Err(e) };
                let credit = rights.pop().unwrap();
                let tcp = rights.pop().unwrap();
                let cookie = match ipc::cookie(tcp.as_raw_fd()) {
                    Ok(c) => c, Err(_) => continue,
                };
                if tasks.len() >= 4096 || !listeners.insert(cookie) { continue; }
                let raw = credit.as_raw_fd();
                let stop = stop.clone();
                tasks.spawn(async move {
                    let _ = serve(tcp, credit, owner_uid, stop, || registration_ready(raw)).await;
                    cookie
                });
            },
        }
    };
    drop(channel);
    if result.is_err() {
        tasks.abort_all();
    }
    if tokio::time::timeout(Duration::from_secs(2), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::{TcpListener, TcpStream},
        os::fd::FromRawFd,
        time::Duration,
    };

    fn pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }
    fn grant(fd: RawFd) {
        assert_eq!(
            unsafe { libc::send(fd, CREDIT.as_ptr().cast(), CREDIT.len(), libc::MSG_NOSIGNAL) },
            CREDIT.len() as isize
        );
    }
    async fn receive(channel: &AsyncFd<OwnedFd>) -> ([u8; 6], Vec<OwnedFd>) {
        loop {
            let mut ready = channel.readable().await.unwrap();
            if let Ok(result) = ready.try_io(|fd| ipc::receive_packet::<6>(fd.as_raw_fd(), 1)) {
                return result.unwrap();
            }
        }
    }
    #[tokio::test]
    async fn accepts_exactly_one_tcp_descriptor_per_credit_and_stops() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (a, b) = pair();
        nonblocking(b.as_raw_fd()).unwrap();
        let broker = crate::watch_descriptor(b).unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(serve(
            listener.into(),
            a,
            unsafe { libc::geteuid() },
            rx,
            || Ok(()),
        ));
        let first = TcpStream::connect(addr).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), broker.readable())
                .await
                .is_err()
        );
        grant(broker.as_raw_fd());
        let (record, mut rights) = tokio::time::timeout(Duration::from_secs(2), receive(&broker))
            .await
            .unwrap();
        assert_eq!(record, ACCEPTED);
        let accepted = TcpStream::from(rights.pop().unwrap());
        assert_eq!(accepted.peer_addr().unwrap(), first.local_addr().unwrap());
        assert_eq!(accepted.local_addr().unwrap(), addr);
        assert_ne!(
            unsafe { libc::fcntl(accepted.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let second = TcpStream::connect(addr).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), receive(&broker))
                .await
                .is_err()
        );
        grant(broker.as_raw_fd());
        let (_, mut rights) = tokio::time::timeout(Duration::from_secs(2), receive(&broker))
            .await
            .unwrap();
        assert_eq!(
            TcpStream::from(rights.pop().unwrap()).peer_addr().unwrap(),
            second.local_addr().unwrap()
        );
        stop.send(true).unwrap();
        assert_eq!(task.await.unwrap().unwrap(), 2);
    }
    #[tokio::test]
    async fn rejects_duplicate_credit_and_truncated_record() {
        for duplicate in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let (a, b) = pair();
            let (_stop, rx) = watch::channel(false);
            if duplicate {
                grant(b.as_raw_fd());
                grant(b.as_raw_fd());
            } else {
                assert_eq!(
                    unsafe {
                        libc::send(b.as_raw_fd(), CREDIT.as_ptr().cast(), 5, libc::MSG_NOSIGNAL)
                    },
                    5
                );
            }
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                serve(
                    listener.into(),
                    a,
                    unsafe { libc::geteuid() },
                    rx,
                    || Ok(()),
                ),
            )
            .await
            .unwrap();
            assert!(result.is_err());
        }
    }

    #[tokio::test]
    async fn rejects_wrong_listener_or_peer_and_owner_loss() {
        let (a, b) = pair();
        let (_, rx) = watch::channel(false);
        assert!(serve(a, b, unsafe { libc::geteuid() }, rx, || Ok(()))
            .await
            .is_err());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (a, _b) = pair();
        let (_, rx) = watch::channel(false);
        assert!(serve(listener.into(), a, u32::MAX, rx, || Ok(()))
            .await
            .is_err());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (a, b) = pair();
        let (_stop, rx) = watch::channel(false);
        let task = tokio::spawn(serve(
            listener.into(),
            a,
            unsafe { libc::geteuid() },
            rx,
            || Ok(()),
        ));
        grant(b.as_raw_fd());
        drop(b);
        assert!(tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .is_err());
    }
}

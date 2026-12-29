use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd};

fn channel() -> (OwnedFd, OwnedFd) {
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

fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, server)
}

fn send_packet(fd: BorrowedFd<'_>, bytes: &[u8], rights: &[RawFd]) {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut _,
        iov_len: bytes.len(),
    };
    let mut control = [0usize; 32];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !rights.is_empty() {
        let n = std::mem::size_of_val(rights);
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(n as u32) } as usize;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(n as u32) as usize;
            std::ptr::copy_nonoverlapping(rights.as_ptr().cast::<u8>(), libc::CMSG_DATA(cmsg), n);
        }
    }
    assert_eq!(
        unsafe { libc::sendmsg(fd.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) },
        bytes.len() as isize
    );
}

fn meta(a: &TcpStream, b: &TcpStream) -> Handoff {
    Handoff {
        session: [7; 16],
        revision: 42,
        client_peer: a.peer_addr().unwrap(),
        upstream_peer: b.peer_addr().unwrap(),
        mode: crate::async_relay::Mode::Duplex,
    }
}

#[test]
fn authenticated_packet_transfers_exact_connected_sockets() {
    let (sender, receiver) = channel();
    let (mut client, a) = tcp_pair();
    let (b, mut origin) = tcp_pair();
    let h = meta(&a, &b);
    send_packet(sender.as_fd(), &h.encode(), &[a.as_raw_fd(), b.as_raw_fd()]);
    drop((a, b));
    let got = receive(receiver.as_fd(), unsafe { libc::geteuid() }).unwrap();
    assert_eq!(got.handoff, h);
    for fd in [got.client.as_raw_fd(), got.upstream.as_raw_fd()] {
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
    let mut read = [0; 4];
    client.write_all(b"test").unwrap();
    (&got.client).read_exact(&mut read).unwrap();
    assert_eq!(&read, b"test");
    (&got.upstream).write_all(b"okay").unwrap();
    origin.read_exact(&mut read).unwrap();
    assert_eq!(&read, b"okay");
}

#[test]
fn rejects_wrong_uid_before_receiving() {
    let (_sender, receiver) = channel();
    assert_eq!(
        receive(receiver.as_fd(), unsafe { libc::geteuid() }.wrapping_add(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn rejects_mismatched_peer_and_closes_received_rights() {
    let (sender, receiver) = channel();
    let (mut client, a) = tcp_pair();
    let (b, mut origin) = tcp_pair();
    let mut h = meta(&a, &b);
    h.upstream_peer
        .set_port(h.upstream_peer.port().wrapping_add(1));
    send_packet(sender.as_fd(), &h.encode(), &[a.as_raw_fd(), b.as_raw_fd()]);
    drop((a, b));
    assert!(receive(receiver.as_fd(), unsafe { libc::geteuid() }).is_err());
    for s in [&mut client, &mut origin] {
        s.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
    }
}

#[test]
fn rejects_duplicate_socket_non_tcp_and_malformed_frames() {
    for case in 0..5 {
        let (sender, receiver) = channel();
        let (_client, a) = tcp_pair();
        let (b, _origin) = tcp_pair();
        let mut h = meta(&a, &b);
        let (unix, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut rights = vec![a.as_raw_fd(), b.as_raw_fd()];
        if case == 0 {
            h.upstream_peer = h.client_peer;
            rights[1] = rights[0];
        }
        if case == 1 {
            rights[1] = unix.as_raw_fd();
        }
        if case == 2 {
            rights.push(a.as_raw_fd());
        }
        let mut bytes = h.encode().to_vec();
        if case == 3 {
            bytes[4] = 99;
        }
        if case == 4 {
            bytes.push(0);
        }
        send_packet(sender.as_fd(), &bytes, &rights);
        assert!(
            receive(receiver.as_fd(), unsafe { libc::geteuid() }).is_err(),
            "case {case}"
        );
    }
}

#[test]
fn malformed_ancillary_count_and_truncation_do_not_leak_rights() {
    for count in [0, 1, 17, 32] {
        let (sender, receiver) = channel();
        let (mut peer, a) = tcp_pair();
        let (b, _origin) = tcp_pair();
        let h = meta(&a, &b);
        let rights = vec![a.as_raw_fd(); count];
        send_packet(sender.as_fd(), &h.encode(), &rights);
        drop(a);
        assert!(receive(receiver.as_fd(), unsafe { libc::geteuid() }).is_err());
        peer.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0, "count {count}");
    }
}

#[test]
fn empty_channel_does_not_block_and_stream_socket_is_rejected() {
    let (_sender, receiver) = channel();
    assert_eq!(
        receive(receiver.as_fd(), unsafe { libc::geteuid() })
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let (_sender, receiver) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(receive(receiver.as_fd(), unsafe { libc::geteuid() }).is_err());
}

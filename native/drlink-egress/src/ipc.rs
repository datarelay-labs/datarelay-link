//! Linux-only authenticated descriptor handoff codec. Not a listener or
//! authorization service. The caller must supply a private, connected Unix
//! SOCK_SEQPACKET channel and a trusted broker UID from local configuration.
//! Rejects everything except an exact versioned record with two connected TCP
//! sockets. No hostname resolution, dialing, policy mutation or forwarding.
use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream},
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
};

const MAGIC: &[u8; 4] = b"DRNE";
const VERSION: u8 = 2;
const ADDR_LEN: usize = 23;
pub const FRAME_LEN: usize = 29 + 2 * ADDR_LEN + 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handoff {
    pub session: [u8; 16],
    pub revision: u64,
    pub client_peer: SocketAddr,
    pub upstream_peer: SocketAddr,
    pub mode: crate::async_relay::Mode,
}

#[derive(Debug)]
pub struct Received {
    pub handoff: Handoff,
    pub client: TcpStream,
    pub upstream: TcpStream,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid native egress handoff")
}

fn encode_addr(addr: SocketAddr, out: &mut [u8]) {
    match addr {
        SocketAddr::V4(v4) => {
            out[0] = 4;
            out[1..5].copy_from_slice(&v4.ip().octets());
            out[17..19].copy_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out[0] = 6;
            out[1..17].copy_from_slice(&v6.ip().octets());
            out[17..19].copy_from_slice(&v6.port().to_be_bytes());
            out[19..23].copy_from_slice(&v6.scope_id().to_be_bytes());
        }
    }
}

fn decode_addr(data: &[u8]) -> io::Result<SocketAddr> {
    let port = u16::from_be_bytes(data[17..19].try_into().unwrap());
    let scope = u32::from_be_bytes(data[19..23].try_into().unwrap());
    if port == 0 {
        return Err(invalid());
    }
    match data[0] {
        4 if scope == 0 && data[5..17].iter().all(|&b| b == 0) => Ok(SocketAddrV4::new(
            Ipv4Addr::from(<[u8; 4]>::try_from(&data[1..5]).unwrap()),
            port,
        )
        .into()),
        6 => Ok(SocketAddrV6::new(
            Ipv6Addr::from(<[u8; 16]>::try_from(&data[1..17]).unwrap()),
            port,
            0,
            scope,
        )
        .into()),
        _ => Err(invalid()),
    }
}

impl Handoff {
    pub fn encode(&self) -> [u8; FRAME_LEN] {
        let mut out = [0u8; FRAME_LEN];
        out[..4].copy_from_slice(MAGIC);
        out[4] = VERSION;
        out[5..21].copy_from_slice(&self.session);
        out[21..29].copy_from_slice(&self.revision.to_be_bytes());
        encode_addr(self.client_peer, &mut out[29..29 + ADDR_LEN]);
        encode_addr(self.upstream_peer, &mut out[29 + ADDR_LEN..75]);
        out[75] = match self.mode {
            crate::async_relay::Mode::Duplex => 0,
            crate::async_relay::Mode::HttpResponse => 1,
        };
        out
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if data.len() != FRAME_LEN || &data[..4] != MAGIC || data[4] != VERSION {
            return Err(invalid());
        }
        let session: [u8; 16] = data[5..21].try_into().unwrap();
        if session == [0; 16] {
            return Err(invalid());
        }
        Ok(Self {
            session,
            revision: u64::from_be_bytes(data[21..29].try_into().unwrap()),
            client_peer: decode_addr(&data[29..29 + ADDR_LEN])?,
            upstream_peer: decode_addr(&data[29 + ADDR_LEN..75])?,
            mode: match data[75] {
                0 => crate::async_relay::Mode::Duplex,
                1 => crate::async_relay::Mode::HttpResponse,
                _ => return Err(invalid()),
            },
        })
    }
}

// Safety: only fixed-size integer or kernel ucred structures are passed to
// getsockopt; the exact returned length is checked before reading the value.
pub(crate) fn get_int(fd: RawFd, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            name,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::c_int>() {
        return Err(invalid());
    }
    Ok(value)
}

fn peer_uid(fd: RawFd) -> io::Result<libc::uid_t> {
    let mut value: libc::ucred = unsafe { zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut value as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() || value.pid <= 0 {
        return Err(invalid());
    }
    Ok(value.uid)
}

pub(crate) fn cookie(fd: RawFd) -> io::Result<u64> {
    let mut value: u64 = 0;
    let mut len = size_of::<u64>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            (&mut value as *mut u64).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<u64>() {
        return Err(invalid());
    }
    Ok(value)
}

fn connected_tcp(fd: OwnedFd, peer: SocketAddr) -> io::Result<TcpStream> {
    let raw = fd.as_raw_fd();
    if !matches!(
        get_int(raw, libc::SO_DOMAIN)?,
        libc::AF_INET | libc::AF_INET6
    ) || get_int(raw, libc::SO_TYPE)? != libc::SOCK_STREAM
        || get_int(raw, libc::SO_PROTOCOL)? != libc::IPPROTO_TCP
    {
        return Err(invalid());
    }
    let stream = TcpStream::from(fd);
    if stream.peer_addr()? != peer {
        return Err(invalid());
    }
    Ok(stream)
}

pub(crate) fn authenticate(channel: BorrowedFd<'_>, broker_uid: libc::uid_t) -> io::Result<()> {
    let raw = channel.as_raw_fd();
    if get_int(raw, libc::SO_DOMAIN)? != libc::AF_UNIX
        || get_int(raw, libc::SO_TYPE)? != libc::SOCK_SEQPACKET
    {
        return Err(invalid());
    }
    if peer_uid(raw)? != broker_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected native egress broker UID",
        ));
    }

    Ok(())
}

/// Receive a single record without blocking. Kernel peer credentials are
/// checked before consuming the packet. The accepted channel must not be
/// shared with other readers. All delivered descriptor rights are immediately
/// owned, including on truncation/malformed input, and closed on rejection.
/// Linux closes any excess rights discarded by ancillary truncation.
/// Caller must close the channel on a terminal protocol error, enforce a
/// one-shot session/revision and fresh authorization before using the sockets.
pub fn receive(channel: BorrowedFd<'_>, broker_uid: libc::uid_t) -> io::Result<Received> {
    let raw = channel.as_raw_fd();
    authenticate(channel, broker_uid)?;

    let (data, mut rights) = receive_packet::<FRAME_LEN>(raw, 2)?;
    let handoff = Handoff::decode(&data)?;
    let upstream_fd = rights.pop().unwrap();
    let client_fd = rights.pop().unwrap();
    if cookie(client_fd.as_raw_fd())? == cookie(upstream_fd.as_raw_fd())? {
        return Err(invalid());
    }
    let client = connected_tcp(client_fd, handoff.client_peer)?;
    let upstream = connected_tcp(upstream_fd, handoff.upstream_peer)?;
    Ok(Received {
        handoff,
        client,
        upstream,
    })
}

/// Shared bounded record receiver; control records require zero rights.
pub(crate) fn receive_packet<const N: usize>(
    raw: RawFd,
    expected_rights: usize,
) -> io::Result<([u8; N], Vec<OwnedFd>)> {
    let mut data = [0u8; N];
    // usize gives cmsghdr alignment; fixed buffer bounds ancillary allocation.
    let mut control = [0usize; 8];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control);

    let n = unsafe { libc::recvmsg(raw, &mut msg, libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut rights: Vec<OwnedFd> = Vec::new();
    let mut malformed = false;
    // Safety: recvmsg supplied the ancillary headers and initialized rights.
    // CMSG_DATA is only read within the returned buffer and header length.
    unsafe {
        let start = control.as_ptr() as usize;
        let end = start + msg.msg_controllen;
        let base = libc::CMSG_LEN(0) as usize;
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let at = c as usize;
            if at < start
                || at
                    .checked_add(size_of::<libc::cmsghdr>())
                    .map_or(true, |v| v > end)
            {
                malformed = true;
                break;
            }
            let len = (*c).cmsg_len;
            if len < base || at.checked_add(len).map_or(true, |v| v > end) {
                malformed = true;
                break;
            }
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let payload = len - base;
                let count = payload / size_of::<RawFd>();
                if payload % size_of::<RawFd>() != 0 {
                    malformed = true;
                }
                for i in 0..count {
                    let fd = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<RawFd>().add(i));
                    if fd < 0 {
                        malformed = true;
                    } else {
                        rights.push(OwnedFd::from_raw_fd(fd));
                    }
                }
            } else {
                malformed = true;
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    if malformed
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || n as usize != N
        || rights.len() != expected_rights
    {
        return Err(invalid());
    }
    Ok((data, rights))
}

#[cfg(test)]
#[path = "ipc_tests.rs"]
mod tests;

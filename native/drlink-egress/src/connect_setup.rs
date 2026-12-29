//! Bounded numeric-address connection racing in the existing setup pool.
//! No resolver, policy engine, TLS or application bytes. RAII closes losers.
use std::{
    io, mem,
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
    slice,
    time::{Duration, Instant},
};

type Cancel = extern "C" fn() -> bool;

fn start(addr: &[u8], port: u16) -> io::Result<(OwnedFd, bool)> {
    let family = if addr[0] == 4 {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = unsafe {
        libc::socket(
            family,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let result = unsafe {
        if family == libc::AF_INET {
            let mut a: libc::sockaddr_in = mem::zeroed();
            a.sin_family = family as _;
            a.sin_port = port.to_be();
            a.sin_addr.s_addr = u32::from_ne_bytes(addr[1..5].try_into().unwrap());
            libc::connect(
                fd.as_raw_fd(),
                (&a as *const libc::sockaddr_in).cast(),
                mem::size_of_val(&a) as _,
            )
        } else {
            let mut a: libc::sockaddr_in6 = mem::zeroed();
            a.sin6_family = family as _;
            a.sin6_port = port.to_be();
            a.sin6_addr.s6_addr.copy_from_slice(&addr[1..17]);
            libc::connect(
                fd.as_raw_fd(),
                (&a as *const libc::sockaddr_in6).cast(),
                mem::size_of_val(&a) as _,
            )
        }
    };
    if result == 0 {
        return Ok((fd, true));
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::EINPROGRESS) | Some(libc::EINTR)
    ) {
        Ok((fd, false))
    } else {
        Err(error)
    }
}

fn connected(fd: &OwnedFd) -> bool {
    let mut error: libc::c_int = 0;
    let mut len = mem::size_of_val(&error) as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut error as *mut libc::c_int).cast(),
            &mut len,
        ) == 0
            && error == 0
    }
}

fn race(
    addresses: &[u8],
    port: u16,
    slots: usize,
    timeout: Duration,
    stagger: Duration,
    cancelled: Cancel,
) -> Option<OwnedFd> {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut next = 0usize;
    let count = addresses.len() / 17;
    let mut pending: Vec<OwnedFd> = Vec::with_capacity(slots);
    loop {
        let now = Instant::now();
        if cancelled() || now >= deadline {
            return None;
        }
        // A failed candidate doesn't consume an in-flight slot. Preserve
        // the scheduled family stagger except when a prior attempt fails.
        while next < count
            && pending.len() < slots
            && (pending.is_empty() || now >= started + stagger * next as u32)
        {
            let addr = &addresses[next * 17..(next + 1) * 17];
            next += 1;
            if let Ok((fd, ready)) = start(addr, port) {
                if ready {
                    return if cancelled() || Instant::now() >= deadline {
                        None
                    } else {
                        Some(fd)
                    };
                }
                pending.push(fd);
            }
        }
        if pending.is_empty() && next == count {
            return None;
        }
        let mut wake = deadline;
        if next < count && pending.len() < slots {
            wake = wake.min(started + stagger * next as u32);
        }
        // Bounded cancellation observation; connect readiness itself is
        // event-driven, not per-address polling or a new thread.
        let wait = wake
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));
        let mut fds: Vec<libc::pollfd> = pending
            .iter()
            .map(|fd| libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            })
            .collect();
        let result = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as _,
                wait.as_millis().max(1) as _,
            )
        };
        if result < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if cancelled() || Instant::now() >= deadline {
            return None;
        }
        // All ready sockets are checked before the next launch. A returned
        // winner owns exactly one FD; all other pending FDs drop on return.
        for i in (0..fds.len()).rev() {
            if fds[i].revents != 0 {
                let fd = pending.remove(i);
                if fds[i].revents & libc::POLLOUT != 0 && connected(&fd) {
                    return if cancelled() || Instant::now() >= deadline {
                        None
                    } else {
                        Some(fd)
                    };
                }
            }
        }
    }
}

/// Borrow exactly count fixed-width numeric addresses (family + 16 bytes).
/// The caller holds slots of its existing global outbound-attempt budget.
/// On success transfers one connected CLOEXEC fd. On failure transfers none.
/// Safety: addresses is readable for count*17; callback valid for call.
#[no_mangle]
pub unsafe extern "C" fn drlink_connect_race_v1(
    addresses: *const u8,
    count: usize,
    port: u16,
    slots: usize,
    timeout_ms: u64,
    stagger_ms: u64,
    cancelled: Option<Cancel>,
) -> libc::c_int {
    if addresses.is_null()
        || !(1..=8).contains(&count)
        || !(1..=count).contains(&slots)
        || port == 0
        || !(1..=60000).contains(&timeout_ms)
        || stagger_ms > 60000
    {
        return -1;
    }
    let cancelled = match cancelled {
        Some(f) => f,
        None => return -1,
    };
    let addresses = slice::from_raw_parts(addresses, count * 17);
    if addresses.chunks_exact(17).any(|a| match a[0] {
        4 => a[5..].iter().any(|b| *b != 0),
        6 => false,
        _ => true,
    }) {
        return -1;
    }
    race(
        addresses,
        port,
        slots,
        Duration::from_millis(timeout_ms),
        Duration::from_millis(stagger_ms),
        cancelled,
    )
    .map(IntoRawFd::into_raw_fd)
    .unwrap_or(-1)
}

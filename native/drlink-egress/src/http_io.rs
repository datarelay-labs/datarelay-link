//! Linux-only bounded HTTP ingress I/O. The owner retains every descriptor,
//! canonical HTTP parsing, authorization and spool budget. Never dials a peer.
use libc::c_int;
use std::{
    io, slice,
    time::{Duration, Instant},
};

const IO: c_int = -1;
const INCOMPLETE: c_int = -2;
const LIMIT: c_int = -3;
const MAX_HEAD: usize = 65536;
const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_MEMORY: usize = 256 * 1024;
const CHUNK: usize = 65536;

fn wait(fd: c_int, events: i16, deadline: Instant) -> Result<(), c_int> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(INCOMPLETE);
        }
        let ms = remaining.as_millis().max(1).min(i32::MAX as u128) as i32;
        let mut poll = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, ms) };
        if result == 0 {
            continue;
        }
        if result < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IO);
        }
        if poll.revents & libc::POLLNVAL != 0 {
            return Err(IO);
        }
        // recv/send reports the definitive EOF or socket error.
        return Ok(());
    }
}

fn recv(fd: c_int, dst: &mut [u8], deadline: Instant) -> Result<usize, c_int> {
    loop {
        wait(fd, libc::POLLIN, deadline)?;
        let n = unsafe { libc::recv(fd, dst.as_mut_ptr().cast(), dst.len(), libc::MSG_DONTWAIT) };
        if n >= 0 {
            return Ok(n as usize);
        }
        match io::Error::last_os_error().kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => continue,
            _ => return Err(IO),
        }
    }
}

fn send_all(fd: c_int, mut data: &[u8], timeout: Duration) -> Result<(), c_int> {
    let deadline = Instant::now() + timeout;
    while !data.is_empty() {
        wait(fd, libc::POLLOUT, deadline)?;
        let n = unsafe {
            libc::send(
                fd,
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(IO);
        }
        match io::Error::last_os_error().kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => continue,
            _ => return Err(IO),
        }
    }
    Ok(())
}

fn write_all(fd: c_int, mut data: &[u8]) -> Result<(), c_int> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(IO);
    }
    Ok(())
}

fn duration(ms: u64) -> Result<Duration, c_int> {
    if !(1..=60_000).contains(&ms) {
        return Err(LIMIT);
    }
    Ok(Duration::from_millis(ms))
}

fn head(fd: c_int, out: &mut [u8], timeout: Duration) -> Result<usize, c_int> {
    // Preserve the previous 4096-byte read and total captured-byte limit,
    // including any body/TLS prefix received in the final read.
    let mut got = 0usize;
    let mut chunk = [0u8; 4096];
    // One deadline for the whole head: a byte now and then must not hold a place.
    let deadline = Instant::now() + timeout;
    loop {
        let n = recv(fd, &mut chunk, deadline)?;
        if n == 0 {
            return Ok(got);
        }
        if n > out.len() - got {
            return Err(LIMIT);
        }
        out[got..got + n].copy_from_slice(&chunk[..n]);
        let scan_from = got.saturating_sub(3);
        got += n;
        if out[scan_from..got].windows(4).any(|v| v == b"\r\n\r\n") {
            return Ok(got);
        }
    }
}

fn body(
    fd: c_int,
    mut remaining: usize,
    timeout: Duration,
    mut sink: impl FnMut(&[u8]) -> Result<(), c_int>,
) -> Result<(), c_int> {
    let mut chunk = [0u8; CHUNK];
    while remaining > 0 {
        let cap = remaining.min(CHUNK);
        let n = recv(fd, &mut chunk[..cap], Instant::now() + timeout)?;
        if n == 0 {
            return Err(INCOMPLETE);
        }
        sink(&chunk[..n])?;
        remaining -= n;
    }
    Ok(())
}

/// Safety: out is writable for cap bytes; caller exclusively owns I/O on fd.
/// Returns captured length or negative status. Never closes fd.
#[no_mangle]
pub unsafe extern "C" fn drlink_http_read_head_v1(
    fd: c_int,
    out: *mut u8,
    cap: usize,
    timeout_ms: u64,
) -> c_int {
    if fd < 0 || out.is_null() || cap == 0 || cap > MAX_HEAD {
        return LIMIT;
    }
    let timeout = match duration(timeout_ms) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match head(fd, slice::from_raw_parts_mut(out, cap), timeout) {
        Ok(n) => n as c_int,
        Err(e) => e,
    }
}

/// Safety: out is writable for len bytes; caller exclusively owns socket I/O.
/// Receives only the missing authorized body bytes, never the next request.
#[no_mangle]
pub unsafe extern "C" fn drlink_http_read_body_v1(
    fd: c_int,
    out: *mut u8,
    len: usize,
    timeout_ms: u64,
) -> c_int {
    if fd < 0 || out.is_null() || len > MAX_MEMORY {
        return LIMIT;
    }
    let timeout = match duration(timeout_ms) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let dst = slice::from_raw_parts_mut(out, len);
    let mut pos = 0;
    body(fd, len, timeout, |part| {
        dst[pos..pos + part.len()].copy_from_slice(part);
        pos += part.len();
        Ok(())
    })
    .map(|_| 0)
    .unwrap_or_else(|e| e)
}

/// Caller supplies the already-open private spool descriptor positioned after
/// its body prefix. No file open, pathname lookup, allocation or ownership.
#[no_mangle]
pub extern "C" fn drlink_http_spool_body_v1(
    fd: c_int,
    spool: c_int,
    len: usize,
    timeout_ms: u64,
) -> c_int {
    if fd < 0 || spool < 0 || fd == spool || len > MAX_BODY {
        return LIMIT;
    }
    let timeout = match duration(timeout_ms) {
        Ok(v) => v,
        Err(e) => return e,
    };
    body(fd, len, timeout, |part| write_all(spool, part))
        .map(|_| 0)
        .unwrap_or_else(|e| e)
}

/// Send precisely len bytes from the verified, already-spooled body, starting
/// at offset zero, to the owner's already-authorized connected upstream.
#[no_mangle]
pub extern "C" fn drlink_http_send_spool_v1(
    fd: c_int,
    spool: c_int,
    len: usize,
    timeout_ms: u64,
) -> c_int {
    if fd < 0 || spool < 0 || fd == spool || len > MAX_BODY {
        return LIMIT;
    }
    let timeout = match duration(timeout_ms) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut chunk = [0u8; CHUNK];
    let mut pos = 0usize;
    while pos < len {
        let cap = (len - pos).min(CHUNK);
        let n = unsafe { libc::pread(spool, chunk.as_mut_ptr().cast(), cap, pos as libc::off_t) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if n <= 0 {
            return IO;
        }
        let n = n as usize;
        if let Err(e) = send_all(fd, &chunk[..n], timeout) {
            return e;
        }
        pos += n;
    }
    0
}

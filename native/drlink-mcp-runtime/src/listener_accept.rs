//! Accept an already-ready existing Linux TCP listener. TLS and request
//! admission remain with the caller. No new listener or hidden queue.
use std::io;

#[no_mangle]
pub extern "C" fn drlink_listener_accept_v1(listener: libc::c_int) -> libc::c_int {
    if listener < 0 {
        return -libc::EBADF;
    }
    let flags = unsafe { libc::fcntl(listener, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_NONBLOCK == 0 {
        return -libc::EINVAL;
    }
    loop {
        let fd = unsafe {
            libc::accept4(
                listener,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        if fd >= 0 {
            return fd;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return -error.raw_os_error().unwrap_or(libc::EIO);
        }
    }
}

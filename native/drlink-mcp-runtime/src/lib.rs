//! Bounded MCP dispatch admission primitive.
//!
//! Python remains responsible for authentication, AI Access, durable jobs,
//! audit and the dispatch itself. This library only tracks an in-process cap.
mod deadline_queue;
mod framed_stream;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod file_ops;
#[cfg(target_os = "linux")]
mod listener_accept;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[repr(C)]
pub struct DispatchBudget {
    capacity: usize,
    inflight: AtomicUsize,
}

type OutputChunk = extern "C" fn(i32, *const u8, usize, *mut std::ffi::c_void) -> bool;

pub struct WaitSignal {
    generation: Mutex<u64>,
    changed: Condvar,
}

/// Create a bounded notification signal for one Python-owned DB subscription.
/// Database polling, job state, and result consumption remain in Python.
#[no_mangle]
pub extern "C" fn drlink_mcp_wait_signal_new() -> *mut Arc<WaitSignal> {
    Box::into_raw(Box::new(Arc::new(WaitSignal {
        generation: Mutex::new(0),
        changed: Condvar::new(),
    })))
}

/// Read the current signal generation before the caller checks SQLite.
///
/// # Safety
/// `handle` must be null or a live pointer returned by
/// `drlink_mcp_wait_signal_new`, with no concurrent free.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_wait_signal_snapshot(
    handle: *const Arc<WaitSignal>,
) -> u64 {
    match handle.as_ref().and_then(|signal| signal.generation.lock().ok()) {
        Some(generation) => *generation,
        None => u64::MAX,
    }
}

/// Wake waiters after Python's DB watcher reports a relevant committed change.
///
/// # Safety
/// `handle` must be null or a live pointer returned by
/// `drlink_mcp_wait_signal_new`, with no concurrent free.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_wait_signal_notify(
    handle: *const Arc<WaitSignal>,
) -> i32 {
    let Some(signal) = handle.as_ref() else { return 0 };
    let Ok(mut generation) = signal.generation.lock() else { return 0 };
    *generation = generation.wrapping_add(1);
    signal.changed.notify_all();
    1
}

/// Clone the signal's Arc before waiting so Python may close the subscription.
///
/// # Safety
/// `handle` must be null or a live pointer returned by
/// `drlink_mcp_wait_signal_new`, with no concurrent free.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_wait_signal_ticket_new(
    handle: *const Arc<WaitSignal>,
) -> *mut Arc<WaitSignal> {
    match handle.as_ref() {
        Some(signal) => Box::into_raw(Box::new(Arc::clone(signal))),
        None => std::ptr::null_mut(),
    }
}

/// Wait for a generation change, releasing the Rust lock while blocked.
///
/// # Safety
/// `ticket` must be null or a live pointer returned by
/// `drlink_mcp_wait_signal_ticket_new`, with no concurrent free.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_wait_signal_ticket_wait(
    ticket: *const Arc<WaitSignal>,
    observed: u64,
    timeout_ms: u64,
) -> i32 {
    let Some(signal) = ticket.as_ref() else { return -1 };
    let Ok(generation) = signal.generation.lock() else { return -1 };
    if *generation != observed { return 1; }
    let Ok((generation, _)) = signal.changed.wait_timeout_while(
        generation,
        Duration::from_millis(timeout_ms),
        |generation| *generation == observed,
    ) else { return -1 };
    if *generation != observed { 1 } else { 0 }
}

/// Release one independent wait ticket.
///
/// # Safety
/// `ticket` must be null or a live pointer returned by
/// `drlink_mcp_wait_signal_ticket_new`, and must be freed exactly once.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_wait_signal_ticket_free(
    ticket: *mut Arc<WaitSignal>,
) {
    if !ticket.is_null() { drop(Box::from_raw(ticket)); }
}

/// Release the subscription's owning reference; active tickets remain valid.
///
/// # Safety
/// `handle` must be null or a live pointer returned by
/// `drlink_mcp_wait_signal_new`, and must be freed exactly once.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_wait_signal_free(handle: *mut Arc<WaitSignal>) {
    if !handle.is_null() { drop(Box::from_raw(handle)); }
}

/// Create a persistent Linux/macOS process-exit watcher. Python owns its lifetime
/// across timeout/retry drain calls and closes it after final EOF or failure.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_process_watch_new(pid: libc::pid_t) -> libc::c_int {
    #[cfg(target_os = "macos")]
    {
        if pid <= 0 { return -1; }
        let queue = libc::kqueue();
        if queue < 0 { return -1; }
        if libc::fcntl(queue, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            libc::close(queue);
            return -1;
        }
        let mut change: libc::kevent = std::mem::zeroed();
        change.ident = pid as libc::uintptr_t;
        change.filter = libc::EVFILT_PROC;
        // Install NOTE_EXIT once; the stateful drain API carries the observed
        // exit across calls because kqueue delivers this process event once.
        change.flags = (libc::EV_ADD | libc::EV_ENABLE) as u16;
        change.fflags = libc::NOTE_EXIT;
        if libc::kevent(queue, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) < 0 {
            libc::close(queue);
            return -1;
        }
        queue
    }
    #[cfg(target_os = "linux")]
    {
        // The child is still owned and unreaped by the caller. pidfd_open
        // pins its identity without transferring signal or reap authority.
        if pid <= 0 { return -1; }
        libc::syscall(libc::SYS_pidfd_open, pid, 0) as libc::c_int
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    { let _ = pid; -1 }
}

#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_process_watch_free(queue: libc::c_int) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if queue >= 0 { libc::close(queue); }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = queue;
}

struct OutputState {
    bytes: VecDeque<u8>,
    dropped: u64,
    total: u64,
}

pub struct BoundedOutput {
    capacity: usize,
    state: Mutex<OutputState>,
}

/// Create a budget. Invalid capacities return null and fail closed at caller.
#[no_mangle]
pub extern "C" fn drlink_mcp_budget_new(capacity: usize) -> *mut DispatchBudget {
    if capacity == 0 {
        return std::ptr::null_mut();
    }
    Box::into_raw(Box::new(DispatchBudget {
        capacity,
        inflight: AtomicUsize::new(0),
    }))
}

/// Atomically take one slot without waiting. Returns 1 if admitted, else 0.
///
/// # Safety
/// `budget` must be null or point to a live value returned by
/// `drlink_mcp_budget_new`; it must not be freed concurrently.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_budget_try_acquire(
    budget: *mut DispatchBudget,
) -> i32 {
    let Some(budget) = budget.as_ref() else { return 0 };
    let mut current = budget.inflight.load(Ordering::Relaxed);
    loop {
        if current >= budget.capacity {
            return 0;
        }
        match budget.inflight.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return 1,
            Err(actual) => current = actual,
        }
    }
}

/// Release one previously acquired slot; extra releases are ignored.
///
/// # Safety
/// `budget` must be null or point to a live value returned by
/// `drlink_mcp_budget_new`; it must not be freed concurrently.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_budget_release(budget: *mut DispatchBudget) {
    let Some(budget) = budget.as_ref() else { return };
    let mut current = budget.inflight.load(Ordering::Relaxed);
    while current > 0 {
        match budget.inflight.compare_exchange_weak(
            current,
            current - 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// Free a budget after all users have stopped. Concurrent use during free is invalid.
///
/// # Safety
/// `budget` must be null or a live pointer returned by
/// `drlink_mcp_budget_new`, and no thread may use it again after this call.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_budget_free(budget: *mut DispatchBudget) {
    if !budget.is_null() {
        drop(Box::from_raw(budget));
    }
}

/// Create a fixed-capacity byte window for a streamed MCP job result.
#[no_mangle]
pub extern "C" fn drlink_mcp_output_new(capacity: usize) -> *mut BoundedOutput {
    if capacity == 0 || capacity > 16 * 1024 * 1024 {
        return std::ptr::null_mut();
    }
    Box::into_raw(Box::new(BoundedOutput {
        capacity,
        state: Mutex::new(OutputState {
            bytes: VecDeque::with_capacity(capacity),
            dropped: 0,
            total: 0,
        }),
    }))
}

/// Append output while retaining only the newest `capacity` bytes.
/// Returns 1 on success and 0 for invalid arguments, overflow or poisoned state.
///
/// # Safety
/// `output` must be a live handle from `drlink_mcp_output_new`; `data` must
/// reference `len` readable bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_output_append(
    output: *mut BoundedOutput,
    data: *const u8,
    len: usize,
) -> i32 {
    let Some(output) = output.as_ref() else { return 0 };
    if len > 0 && data.is_null() {
        return 0;
    }
    let Ok(mut state) = output.state.lock() else { return 0 };
    let Some(total) = state.total.checked_add(len as u64) else { return 0 };
    if len == 0 {
        return 1;
    }
    let dropped = if len > output.capacity {
        let old_len = state.bytes.len();
        state.bytes.clear();
        let skip = len - output.capacity;
        state.bytes.extend(std::slice::from_raw_parts(data.add(skip), output.capacity));
        state.dropped.saturating_add(old_len as u64 + skip as u64)
    } else {
        state.bytes.extend(std::slice::from_raw_parts(data, len));
        let excess = state.bytes.len().saturating_sub(output.capacity);
        for _ in 0..excess { state.bytes.pop_front(); }
        state.dropped.saturating_add(excess as u64)
    };
    state.total = total;
    state.dropped = dropped;
    1
}

/// Copy one bounded page using the existing cursor/eviction semantics.
/// Returns 1 on success and 0 for invalid arguments or poisoned state.
///
/// # Safety
/// `output` must be a live handle; `buffer` must reference `buffer_capacity`
/// writable bytes, and all output pointers must be writable.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_output_page(
    output: *mut BoundedOutput,
    cursor: u64,
    page_limit: usize,
    buffer: *mut u8,
    buffer_capacity: usize,
    written: *mut usize,
    next_cursor: *mut u64,
    total: *mut u64,
    dropped: *mut u64,
    cursor_was_evicted: *mut bool,
) -> i32 {
    let Some(output) = output.as_ref() else { return 0 };
    if page_limit > buffer_capacity || (page_limit > 0 && buffer.is_null())
        || written.is_null() || next_cursor.is_null() || total.is_null()
        || dropped.is_null() || cursor_was_evicted.is_null()
    {
        return 0;
    }
    let Ok(state) = output.state.lock() else { return 0 };
    let start = cursor.max(state.dropped).min(state.total);
    let offset = (start - state.dropped) as usize;
    let count = page_limit.min(state.bytes.len().saturating_sub(offset));
    for (index, byte) in state.bytes.iter().skip(offset).take(count).enumerate() {
        *buffer.add(index) = *byte;
    }
    *written = count;
    *next_cursor = start.saturating_add(count as u64);
    *total = state.total;
    *dropped = state.dropped;
    *cursor_was_evicted = cursor < state.dropped;
    1
}

/// Free a bounded stream window after all readers have stopped.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_output_free(output: *mut BoundedOutput) {
    if !output.is_null() {
        drop(Box::from_raw(output));
    }
}

/// Drain a spawned child's stdout/stderr while observing its exit without
/// reaping it. Python retains process creation, termination policy and reaping.
/// Return 0 after the leader exits and currently available pipe bytes are
/// drained, 1 on timeout, 2 on OS error, 3 if the output callback refuses data.
/// A zero timeout means wait without a deadline. The caller can then terminate
/// remaining process-group children and call again to drain pipes to EOF.
///
/// # Safety
/// `pid` must identify a live child owned by the caller; both descriptors must
/// be open read ends that remain valid for this call. `callback` must be valid.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_drain_child_stateful(
    pid: libc::pid_t,
    stdout_fd: libc::c_int,
    stderr_fd: libc::c_int,
    _process_watch_fd: libc::c_int,
    timeout_ms: u64,
    wait_for_eof: bool,
    leader_exited: *mut bool,
    callback: Option<OutputChunk>,
    context: *mut std::ffi::c_void,
) -> i32 {
    drain_child(
        pid, stdout_fd, stderr_fd, _process_watch_fd, timeout_ms, wait_for_eof,
        leader_exited, callback, context, None,
    )
}

struct InputPump {
    fd: libc::c_int,
    data: *const u8,
    len: usize,
    written: usize,
    open: bool,
}

impl InputPump {
    // The caller closes its own Python stream on this event. Rust must
    // never close an fd still owned by a Python file object.
    fn finish(&mut self, failed: bool, callback: OutputChunk,
              context: *mut std::ffi::c_void) -> bool {
        self.open = false;
        callback(3, std::ptr::null(), usize::from(failed), context)
    }
}

/// Simultaneously pump caller-owned stdin and output pipes. Same exit and
/// timeout statuses as drain_child_stateful. Callback 3 requests that the
/// caller close stdin (size 0 success, size 1 incomplete/error); no data.
/// The embedding process must ignore SIGPIPE or block it on this thread.
///
/// # Safety
/// The input buffer and all descriptors remain valid until return, except
/// stdin may be closed by callback 3. No other thread may write stdin.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_pump_child_v1(
    pid: libc::pid_t,
    stdout_fd: libc::c_int,
    stderr_fd: libc::c_int,
    process_watch_fd: libc::c_int,
    timeout_ms: u64,
    leader_exited: *mut bool,
    stdin_fd: libc::c_int,
    data: *const u8,
    len: usize,
    callback: Option<OutputChunk>,
    context: *mut std::ffi::c_void,
) -> i32 {
    if stdin_fd < 0 || stdin_fd == stdout_fd || stdin_fd == stderr_fd
        || data.is_null() || len > isize::MAX as usize {
        return 2;
    }
    let flags = libc::fcntl(stdin_fd, libc::F_GETFL);
    if flags < 0 || flags & libc::O_NONBLOCK == 0 { return 2; }
    drain_child(
        pid, stdout_fd, stderr_fd, process_watch_fd, timeout_ms, false,
        leader_exited, callback, context,
        Some(InputPump { fd: stdin_fd, data, len, written: 0, open: true }),
    )
}

unsafe fn drain_child(
    pid: libc::pid_t,
    stdout_fd: libc::c_int,
    stderr_fd: libc::c_int,
    _process_watch_fd: libc::c_int,
    timeout_ms: u64,
    wait_for_eof: bool,
    leader_exited: *mut bool,
    callback: Option<OutputChunk>,
    context: *mut std::ffi::c_void,
    mut input: Option<InputPump>,
) -> i32 {
    if pid <= 0 || stdout_fd < 0 || stderr_fd < 0 || callback.is_none() {
        return 2;
    }
    let callback = callback.unwrap();
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let mut exited = if leader_exited.is_null() { false } else { *leader_exited };

    // waitid(WNOWAIT) is not part of Apple's documented wait API. Observe
    // NOTE_EXIT through kqueue instead, leaving wait/reap ownership in Python.
    #[cfg(target_os = "macos")]
    if _process_watch_fd < 0 { return 4; }
    let mut stdout_open = true;
    let mut stderr_open = true;
    let mut buffer = [0u8; 8192];
    // A live descendant can keep both pipes readable indefinitely after the
    // leader exits. Bound this first drain; Python owns group termination
    // and performs the second, deadline-bound drain without dropping bytes.
    let mut post_exit_started: Option<Instant> = None;
    let mut post_exit_bytes = 0usize;
    const POST_EXIT_BYTES: usize = 1024 * 1024;
    const POST_EXIT_TIME: Duration = Duration::from_millis(100);

    loop {
        #[cfg(target_os = "linux")]
        if !exited {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let result = libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            );
            if result == 0 {
                exited = info.si_pid() != 0;
                if exited && !leader_exited.is_null() { *leader_exited = true; }
            } else {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return 6;
                }
            }
        }
        #[cfg(target_os = "macos")]
        if !exited {
            let mut event: libc::kevent = std::mem::zeroed();
            let no_wait = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            let result = libc::kevent(
                _process_watch_fd,
                std::ptr::null(),
                0,
                &mut event,
                1,
                &no_wait,
            );
            if result == 1 {
                if event.fflags & libc::NOTE_EXIT != 0 {
                    exited = true;
                    if !leader_exited.is_null() { *leader_exited = true; }
                } else if event.flags & libc::EV_ERROR != 0 {
                    return 2;
                }
            } else if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return 2;
                }
            }
        }
        if let Some(pump) = input.as_mut() {
            if pump.open && (exited || pump.written == pump.len) {
                if !pump.finish(pump.written != pump.len, callback, context) { return 3; }
            }
        }
        if exited && !stdout_open && !stderr_open {
            return 0;
        }
        if timeout_ms > 0 && started.elapsed() >= timeout {
            return 1;
        }
        if exited && !wait_for_eof {
            let observed = post_exit_started.get_or_insert_with(Instant::now);
            if post_exit_bytes >= POST_EXIT_BYTES || observed.elapsed() >= POST_EXIT_TIME {
                return 9;
            }
        }

        // Only Linux pidfds have been qualified for inclusion in poll here.
        // Keep macOS NOTE_EXIT and its existing bounded check until the
        // integrated native macOS lifecycle campaign verifies its event path.
        #[cfg(target_os = "linux")]
        let poll_watch_fd = _process_watch_fd;
        #[cfg(not(target_os = "linux"))]
        let poll_watch_fd = -1;
        let mut fds = [
            libc::pollfd {
                fd: if stdout_open { stdout_fd } else { -1 },
                events: (libc::POLLIN | libc::POLLHUP) as i16,
                revents: 0,
            },
            libc::pollfd {
                fd: if stderr_open { stderr_fd } else { -1 },
                events: (libc::POLLIN | libc::POLLHUP) as i16,
                revents: 0,
            },
            libc::pollfd {
                fd: if exited { -1 } else { poll_watch_fd },
                events: libc::POLLIN as i16,
                revents: 0,
            },
            libc::pollfd {
                fd: input.as_ref().filter(|p| p.open).map_or(-1, |p| p.fd),
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        // Linux with pidfd waits on child exit and pipes together.
        // Older Linux and the existing macOS NOTE_EXIT path retain bounded
        // checks. An observed exit is never consumed/reaped here.
        let mut wait_ms = if timeout_ms == 0 {
            -1
        } else {
            timeout.saturating_sub(started.elapsed()).as_millis()
                .max(1).min(i32::MAX as u128) as i32
        };
        if exited && !wait_for_eof {
            wait_ms = 0;
        } else if !exited && poll_watch_fd < 0 {
            wait_ms = if wait_ms < 0 { 10 } else { wait_ms.min(10) };
        }
        let result = libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait_ms);
        if result > 0 && fds[2].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return 2;
        }
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return 7;
        }
        if result == 0 && exited && !wait_for_eof {
            return 9;
        }
        for index in 0..2 {
            if fds[index].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return 2;
            }
            if fds[index].revents & (libc::POLLIN | libc::POLLHUP) == 0 {
                continue;
            }
            let fd = fds[index].fd;
            let count = libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len());
            if count == 0 {
                if index == 0 { stdout_open = false; } else { stderr_open = false; }
            } else if count < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::WouldBlock
                    && error.kind() != std::io::ErrorKind::Interrupted
                {
                    return 8;
                }
            } else {
                if !callback(index as i32 + 1, buffer.as_ptr(), count as usize, context) {
                    return 3;
                }
                if exited && !wait_for_eof {
                    post_exit_bytes = post_exit_bytes.saturating_add(count as usize);
                }
            }
        }
        if let Some(pump) = input.as_mut() {
            if pump.open && fds[3].revents != 0 {
                let mut failed = fds[3].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0;
                if !failed && fds[3].revents & libc::POLLOUT != 0 {
                    let n = libc::write(pump.fd, pump.data.add(pump.written).cast(),
                                        (pump.len - pump.written).min(4096));
                    if n > 0 { pump.written += n as usize; }
                    else if n == 0 { failed = true; }
                    else {
                        let error = std::io::Error::last_os_error();
                        failed = !matches!(error.kind(), std::io::ErrorKind::Interrupted
                                                   | std::io::ErrorKind::WouldBlock);
                    }
                }
                if (failed || pump.written == pump.len)
                    && !pump.finish(failed, callback, context) { return 3; }
            }
        }
        // Drain ordinary buffered output to EOF when possible. If a writer
        // keeps the pipes open or exhausts the bounded post-exit budget,
        // return 9 with the leader still waitable for caller-owned cleanup.
    }
}

/// Write a bounded input chunk to a caller-owned nonblocking pipe. The
/// caller retains quota, ownership, closure, and durable accounting.
/// Returns 0 complete, 1 deadline, 2 I/O error, 3 peer closed, 4 invalid.
/// The byte count is authoritative even on partial failure. The embedding
/// process must ignore SIGPIPE (as Python does) or block it on this thread.
///
/// # Safety
/// data is readable for len bytes; written is writable; fd is exclusively
/// used for this write by the caller and remains open throughout.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_write_input_v1(
    fd: libc::c_int, data: *const u8, len: usize, timeout_ms: u64,
    written: *mut usize,
) -> i32 {
    if written.is_null() { return 4; }
    *written = 0;
    if fd < 0 || data.is_null() || len > 65536 || timeout_ms == 0 || timeout_ms > 5000 {
        return 4;
    }
    let flags = libc::fcntl(fd, libc::F_GETFL);
    if flags < 0 || flags & libc::O_NONBLOCK == 0 { return 4; }
    let start = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    while *written < len {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() { return 1; }
        let mut poll = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        let result = libc::poll(&mut poll, 1, left.as_millis().max(1) as i32);
        if result == 0 { continue; }
        if result < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
            return 2;
        }
        if poll.revents & libc::POLLNVAL != 0 { return 2; }
        if poll.revents & (libc::POLLERR | libc::POLLHUP) != 0 { return 3; }
        let n = libc::write(fd, data.add(*written).cast(), (len-*written).min(4096));
        if n > 0 { *written += n as usize; continue; }
        if n == 0 { return 2; }
        match std::io::Error::last_os_error().kind() {
            std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock => continue,
            std::io::ErrorKind::BrokenPipe => return 3,
            _ => return 2,
        }
    }
    0
}

/// Backward-compatible entry point for callers without persistent exit state.
#[no_mangle]
pub unsafe extern "C" fn drlink_mcp_drain_child(
    pid: libc::pid_t,
    stdout_fd: libc::c_int,
    stderr_fd: libc::c_int,
    process_watch_fd: libc::c_int,
    timeout_ms: u64,
    wait_for_eof: bool,
    callback: Option<OutputChunk>,
    context: *mut std::ffi::c_void,
) -> i32 {
    drlink_mcp_drain_child_stateful(
        pid, stdout_fd, stderr_fd, process_watch_fd, timeout_ms, wait_for_eof,
        std::ptr::null_mut(), callback, context,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_is_bounded_and_release_restores_capacity() {
        let budget = drlink_mcp_budget_new(2);
        unsafe {
            assert_eq!(drlink_mcp_budget_try_acquire(budget), 1);
            assert_eq!(drlink_mcp_budget_try_acquire(budget), 1);
            assert_eq!(drlink_mcp_budget_try_acquire(budget), 0);
            drlink_mcp_budget_release(budget);
            assert_eq!(drlink_mcp_budget_try_acquire(budget), 1);
            drlink_mcp_budget_release(budget);
            drlink_mcp_budget_release(budget);
            drlink_mcp_budget_release(budget);
            assert_eq!(drlink_mcp_budget_try_acquire(budget), 1);
            drlink_mcp_budget_free(budget);
        }
    }

    #[test]
    fn invalid_capacity_fails_closed() {
        assert!(drlink_mcp_budget_new(0).is_null());
    }

    #[test]
    fn output_window_evicts_old_bytes_and_preserves_cursor_semantics() {
        let output = drlink_mcp_output_new(8);
        assert!(!output.is_null());
        unsafe {
            assert_eq!(drlink_mcp_output_append(output, b"abcde".as_ptr(), 5), 1);
            assert_eq!(drlink_mcp_output_append(output, b"FGHIJKLMNO".as_ptr(), 10), 1);
            let mut buffer = [0u8; 4];
            let mut written = 0usize;
            let mut next = 0u64;
            let mut total = 0u64;
            let mut dropped = 0u64;
            let mut evicted = false;
            assert_eq!(drlink_mcp_output_page(
                output, 0, 4, buffer.as_mut_ptr(), buffer.len(),
                &mut written, &mut next, &mut total, &mut dropped, &mut evicted,
            ), 1);
            assert_eq!(&buffer[..written], b"HIJK");
            assert_eq!((next, total, dropped, evicted), (11, 15, 7, true));
            assert_eq!(drlink_mcp_output_page(
                output, next, 4, buffer.as_mut_ptr(), buffer.len(),
                &mut written, &mut next, &mut total, &mut dropped, &mut evicted,
            ), 1);
            assert_eq!(&buffer[..written], b"LMNO");
            assert_eq!((next, total, dropped, evicted), (15, 15, 7, false));
            drlink_mcp_output_free(output);
        }
    }
}

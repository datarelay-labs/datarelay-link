"""Bounded MCP runtime primitives with Python-owned authorization and jobs."""
from __future__ import annotations

import contextlib
import ctypes
import logging
import os
import platform
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

_LOG = logging.getLogger(__name__)

# Process-local, fixed cardinality counters. Count dispatches/allocations,
# not bytes, identity, job IDs or arguments; do not expose on public health.
_METRICS_LOCK = threading.Lock()
_OPERATIONS = ("capture", "drain", "output", "dispatch", "signal",
               "file", "framing", "listener", "deadline")
_NATIVE_CALLS = ("file_operation", "frame_read", "frame_write", "listener_accept",
                 "deadline_reserve", "deadline_arm", "deadline_notify", "deadline_take")
_SELECTIONS = ("rust", "python_explicit", "python_auto_fallback", "rust_required_unavailable")
_METRICS = {op + "_" + kind: 0 for op in _OPERATIONS for kind in _SELECTIONS}
_METRICS.update({name + "_calls": 0 for name in _NATIVE_CALLS})
_METRICS.update({op + "_" + reason: 0
                 for op in ("file", "framing", "listener", "deadline")
                 for reason in ("library_unavailable", "abi_unavailable", "platform_unsupported",
                                "native_init_failed")})
_FILE_WORKER_PATHS = ("native_binary", "direct_ps", "python_explicit",
                      "python_account_alias", "python_unavailable", "rejected")
_METRICS.update({"file_worker_" + path: 0 for path in _FILE_WORKER_PATHS})
_METRICS["publish_failed"] = 0
_METRICS_LAST = {}
_METRICS_NEXT = 0.0


def record_file_worker_path(path):
    """Count selected-account execution path, not the authorized operand."""
    if path not in _FILE_WORKER_PATHS:
        raise ValueError("unknown file worker path")
    with _METRICS_LOCK:
        _METRICS["file_worker_" + path] += 1


def _record_native_call(name):
    with _METRICS_LOCK:
        _METRICS[name + "_calls"] += 1


def publish_runtime_metrics():
    """Bounded process-local diagnostics in the existing service log.

    No public endpoint, identity, request values or additional timer/thread.
    The normal service loop calls this; only changed counters are emitted.
    """
    import json
    global _METRICS_NEXT, _METRICS_LAST
    with _METRICS_LOCK:
        now = time.monotonic()
        if now < _METRICS_NEXT or _METRICS == _METRICS_LAST:
            return
        snapshot = dict(_METRICS)
        _METRICS_LAST = snapshot
        _METRICS_NEXT = now + 60.0
    try:
        print("DRLINK_NATIVE_RUNTIME " + json.dumps(snapshot, sort_keys=True),
              file=sys.stderr, flush=True)
    except (OSError, ValueError):
        # A closed log stream cannot become a job or transport failure.
        # Retain a bounded diagnostic and retry on the normal next interval.
        with _METRICS_LOCK:
            _METRICS["publish_failed"] += 1
        return False
    return True


def _select_helper(operation, symbols, constructor, *, linux_only=False):
    mode = os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower()
    if mode not in ("auto", "python", "rust"):
        raise ValueError("DRLINK_MCP_RUNTIME must be auto, python or rust")
    if mode == "python":
        _record_selection(operation, False, mode=mode)
        return None
    reason = None
    if linux_only and not sys.platform.startswith("linux"):
        reason = "platform_unsupported"
    else:
        try:
            loaded = _native_process_drain()
        except RuntimeError:
            _record_selection(operation, False, mode=mode, unavailable=True)
            with _METRICS_LOCK:
                _METRICS[operation + "_library_unavailable"] += 1
            raise
        if loaded is None:
            reason = "library_unavailable"
        elif not all(hasattr(_PROCESS_LIBRARY, symbol) for symbol in symbols):
            reason = "abi_unavailable"
    if reason is not None:
        with _METRICS_LOCK:
            _METRICS[operation + "_" + reason] += 1
        # A platform-specific listener is intentionally optional on Darwin.
        required = mode == "rust" and reason != "platform_unsupported"
        _record_selection(operation, False, mode=mode, unavailable=required)
        if required:
            raise RuntimeError("Rust " + operation + " unavailable")
        return None
    try:
        value = constructor(_PROCESS_LIBRARY)
    except Exception:
        with _METRICS_LOCK:
            _METRICS[operation + "_native_init_failed"] += 1
        # Never silently fall back after a native constructor fails.
        raise
    _record_selection(operation, True, mode=mode)
    return value



def runtime_metrics_snapshot() -> dict[str, int]:
    with _METRICS_LOCK:
        return dict(_METRICS)


def _record_selection(operation: str, native: bool, *, mode=None, unavailable=False):
    mode = os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower() if mode is None else mode
    kind = ("rust_required_unavailable" if unavailable else "rust" if native
            else "python_explicit" if mode == "python" else "python_auto_fallback")
    with _METRICS_LOCK:
        _METRICS[operation + "_" + kind] += 1


_PROCESS_LOCK = threading.Lock()
_PROCESS_LIBRARY = None
_PROCESS_DRAIN = None
_PROCESS_DRAIN_STATEFUL = False
_PROCESS_WATCH_NEW = None
_PROCESS_WATCH_FREE = None
_PROCESS_CHECKED = False
_OUTPUT_NEW = None
_OUTPUT_APPEND = None
_OUTPUT_PAGE = None
_OUTPUT_FREE = None
_OUTPUT_CHECKED = False
_PROCESS_CALLBACK = ctypes.CFUNCTYPE(
    ctypes.c_bool, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p
)


def _native_library_candidates(here: Path, configured: str) -> list[Path]:
    candidates = [Path(configured)] if configured else []
    machine = platform.machine().lower()
    if sys.platform.startswith("linux") and machine in ("x86_64", "amd64"):
        target = "x86_64-unknown-linux-gnu"
    elif sys.platform.startswith("linux") and machine in ("aarch64", "arm64"):
        target = "aarch64-unknown-linux-gnu"
    elif sys.platform == "darwin" and machine in ("arm64", "aarch64"):
        target = "aarch64-apple-darwin"
    elif sys.platform == "darwin" and machine in ("x86_64", "amd64"):
        target = "x86_64-apple-darwin"
    else:
        target = ""
    if target:
        extension = ".dylib" if sys.platform == "darwin" else ".so"
        library_name = "libdrlink_mcp_runtime" + extension
        candidates.extend((
            here / "lib" / "native" / target / library_name,
            Path("/usr/local/lib/drlink/native") / target / library_name,
        ))
    candidates.extend((
        here / "native" / "libdrlink_mcp_runtime.so",
        here / "native" / "libdrlink_mcp_runtime.dylib",
        Path("/usr/local/lib/drlink/native/libdrlink_mcp_runtime.so"),
        Path("/usr/local/lib/drlink/native/libdrlink_mcp_runtime.dylib"),
    ))
    return candidates


def _native_process_drain():
    global _PROCESS_LIBRARY, _PROCESS_DRAIN, _PROCESS_DRAIN_STATEFUL, _PROCESS_WATCH_NEW, _PROCESS_WATCH_FREE, _PROCESS_CHECKED
    mode = os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower()
    if mode == "python":
        return None
    if mode not in ("auto", "rust"):
        raise ValueError("DRLINK_MCP_RUNTIME must be auto, python or rust")
    with _PROCESS_LOCK:
        if _PROCESS_CHECKED:
            if _PROCESS_DRAIN is None and mode == "rust":
                raise RuntimeError("DRLINK_MCP_RUNTIME=rust but the Rust MCP runtime library is unavailable")
            return _PROCESS_DRAIN
        _PROCESS_CHECKED = True
        here = Path(__file__).resolve().parent.parent
        configured = os.environ.get("DRLINK_MCP_NATIVE_LIBRARY", "").strip()
        candidates = _native_library_candidates(here, configured)
        for candidate in candidates:
            try:
                library = ctypes.CDLL(str(candidate))
                try:
                    drain = library.drlink_mcp_drain_child_stateful
                    drain.argtypes = [
                        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                        ctypes.c_bool, ctypes.POINTER(ctypes.c_bool), _PROCESS_CALLBACK, ctypes.c_void_p,
                    ]
                    _PROCESS_DRAIN_STATEFUL = True
                except AttributeError:
                    if sys.platform == "darwin":
                        # A legacy ABI cannot retain the one-shot NOTE_EXIT
                        # observation across retries. Skip it so auto mode
                        # falls back to Python and explicit Rust fails closed.
                        raise
                    drain = library.drlink_mcp_drain_child
                    drain.argtypes = [
                        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                        ctypes.c_bool, _PROCESS_CALLBACK, ctypes.c_void_p,
                    ]
                drain.restype = ctypes.c_int
                watch_new = library.drlink_mcp_process_watch_new
                watch_new.argtypes = [ctypes.c_int]
                watch_new.restype = ctypes.c_int
                watch_free = library.drlink_mcp_process_watch_free
                watch_free.argtypes = [ctypes.c_int]
                watch_free.restype = None
                _PROCESS_LIBRARY, _PROCESS_DRAIN = library, drain
                _PROCESS_WATCH_NEW, _PROCESS_WATCH_FREE = watch_new, watch_free
                return drain
            except (OSError, AttributeError):
                continue
        if mode == "rust":
            raise RuntimeError("DRLINK_MCP_RUNTIME=rust but the Rust MCP process helper is unavailable")
        return None


def native_process_io_available() -> bool:
    return _native_process_drain() is not None


def _native_output_api():
    global _OUTPUT_NEW, _OUTPUT_APPEND, _OUTPUT_PAGE, _OUTPUT_FREE, _OUTPUT_CHECKED
    mode = os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower()
    if mode == "python":
        return None
    if _OUTPUT_CHECKED:
        return _OUTPUT_NEW
    if _native_process_drain() is None:
        return None
    library = _PROCESS_LIBRARY
    try:
        create = library.drlink_mcp_output_new
        create.argtypes = [ctypes.c_size_t]
        create.restype = ctypes.c_void_p
        append = library.drlink_mcp_output_append
        append.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        append.restype = ctypes.c_int
        page = library.drlink_mcp_output_page
        page.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_size_t, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_bool),
        ]
        page.restype = ctypes.c_int
        free = library.drlink_mcp_output_free
        free.argtypes = [ctypes.c_void_p]
        free.restype = None
    except AttributeError as exc:
        if os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower() == "rust":
            raise RuntimeError("Rust MCP runtime lacks its bounded output API") from exc
        return None
    _OUTPUT_NEW, _OUTPUT_APPEND, _OUTPUT_PAGE, _OUTPUT_FREE = create, append, page, free
    _OUTPUT_CHECKED = True
    return _OUTPUT_NEW


def native_output_new(capacity: int):
    try:
        create = _native_output_api()
    except RuntimeError:
        if os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower() == "rust":
            _record_selection("output", False, unavailable=True)
        raise
    _record_selection("output", create is not None)
    if create is None:
        return None
    handle = create(max(1, int(capacity)))
    if not handle:
        raise RuntimeError("Rust MCP runtime rejected bounded output capacity")
    return handle


def native_output_append(handle, value: bytes) -> None:
    if not handle or not value:
        return
    buffer = ctypes.create_string_buffer(value, len(value))
    if _OUTPUT_APPEND(handle, buffer, len(value)) != 1:
        raise RuntimeError("Rust MCP runtime could not append bounded output")


def native_output_page(handle, cursor: int, page_limit: int) -> dict:
    if not handle:
        raise ValueError("Rust MCP output handle is closed")
    buffer = ctypes.create_string_buffer(max(1, int(page_limit)))
    written, next_cursor = ctypes.c_size_t(), ctypes.c_uint64()
    total, dropped = ctypes.c_uint64(), ctypes.c_uint64()
    evicted = ctypes.c_bool()
    if _OUTPUT_PAGE(
        handle, max(0, int(cursor)), max(0, int(page_limit)), buffer,
        len(buffer), ctypes.byref(written), ctypes.byref(next_cursor),
        ctypes.byref(total), ctypes.byref(dropped), ctypes.byref(evicted),
    ) != 1:
        raise RuntimeError("Rust MCP runtime could not read bounded output")
    return {
        "data": buffer.raw[:written.value], "next_cursor": next_cursor.value,
        "total_bytes": total.value, "truncated_before": dropped.value,
        "cursor_was_evicted": bool(evicted.value),
    }


def native_output_free(handle) -> None:
    if handle:
        _OUTPUT_FREE(handle)


def drain_process(process, *, on_stdout, on_stderr, timeout_seconds: float = 0,
                  wait_for_eof: bool = False, pump_input: bool = False,
                  input_data: bytes | None = None, input_errors=None) -> int | None:
    """Drain captured pipes using the Rust Linux/macOS helper when present.

    Returns 0 on exit+EOF, 9 on leader exit while pipes remain open, 1 on timeout,
    or None when Python fallback is active.
    The child remains waitable; callers still enforce process-group policy and reap.
    """
    try:
        native = _native_process_drain()
    except RuntimeError:
        if os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower() == "rust":
            _record_selection("drain", False, unavailable=True)
        raise
    _record_selection("drain", native is not None)
    if native is None:
        return None
    streams = (process.stdout, process.stderr)
    for stream in streams:
        os.set_blocking(stream.fileno(), False)
    callback_error = []

    def callback(which, data, size, _context):
        try:
            if which == 3 and pump_input:
                if size and input_errors is not None:
                    input_errors.append(True)
                process.stdin.close()
                return True
            if which not in (1, 2):
                raise OSError("unknown native process output stream")
            chunk = ctypes.string_at(data, size)
            (on_stdout if which == 1 else on_stderr)(chunk)
            return True
        except BaseException as exc:
            callback_error.append(exc)
            return False

    callback_ref = _PROCESS_CALLBACK(callback)
    timeout_ms = max(0, int(float(timeout_seconds) * 1000))
    watch_fd = getattr(process, "_drlink_mcp_process_watch_fd", None)
    if watch_fd is None:
        watch_fd = _PROCESS_WATCH_NEW(process.pid)
        if watch_fd < 0 and sys.platform == "darwin":
            raise OSError("native child process watcher creation failed")
        process._drlink_mcp_process_watch_fd = watch_fd
    try:
        if pump_input:
            pump = _PROCESS_LIBRARY.drlink_mcp_pump_child_v1
            pump.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ctypes.c_uint64, ctypes.POINTER(ctypes.c_bool), ctypes.c_int,
                ctypes.c_char_p, ctypes.c_size_t, _PROCESS_CALLBACK, ctypes.c_void_p]
            pump.restype = ctypes.c_int
            if signal.getsignal(signal.SIGPIPE) != signal.SIG_IGN:
                raise OSError("native input requires ignored SIGPIPE")
            data = input_data or b""
            os.set_blocking(process.stdin.fileno(), False)
            exited = ctypes.c_bool(getattr(process, "_drlink_mcp_leader_exited", False))
            try:
                result = pump(process.pid, streams[0].fileno(), streams[1].fileno(),
                    watch_fd, timeout_ms, ctypes.byref(exited), process.stdin.fileno(),
                    data, len(data), callback_ref, None)
                process._drlink_mcp_leader_exited = exited.value
            finally:
                if not process.stdin.closed:
                    # Deadline/error: no second writer or partial replay.
                    if input_errors is not None:
                        input_errors.append(True)
                    process.stdin.close()
        elif _PROCESS_DRAIN_STATEFUL:
            exited = ctypes.c_bool(getattr(process, "_drlink_mcp_leader_exited", False))
            result = native(
                process.pid, streams[0].fileno(), streams[1].fileno(), watch_fd,
                timeout_ms, bool(wait_for_eof), ctypes.byref(exited), callback_ref, None,
            )
            process._drlink_mcp_leader_exited = exited.value
        else:
            result = native(
                process.pid, streams[0].fileno(), streams[1].fileno(), watch_fd,
                timeout_ms, bool(wait_for_eof), callback_ref, None,
            )
    except BaseException:
        free_process_watch(process)
        raise
    if callback_error:
        free_process_watch(process)
        raise RuntimeError("native process output callback failed") from callback_error[0]
    if result == 2 or (result >= 4 and result != 9):
        free_process_watch(process)
        raise OSError("native child process wait or pipe I/O failed (status %s)" % result)
    if result == 3:
        free_process_watch(process)
        raise RuntimeError("native child process output callback stopped")
    # Status 0 means both pipes reached EOF. Status 9 means the leader exited
    # but descendant-held pipes still need process-group cleanup and another drain.
    if result == 0:
        free_process_watch(process)
    return result
def write_bounded_input(fd: int, data: bytes, timeout_seconds: float = 5.0):
    """Borrow a nonblocking input pipe; return (status, written), or None.

    Only select the native routine before writing. Never retry partial
    writes through another implementation. Caller owns quota and closure.
    """
    if _native_process_drain() is None:
        return None
    writer = getattr(_PROCESS_LIBRARY, "drlink_mcp_write_input_v1", None)
    if writer is None:
        if os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower() == "rust":
            raise RuntimeError("Rust MCP input helper is unavailable")
        return None
    if not isinstance(data, bytes) or len(data) > 65536 or not 0 < timeout_seconds <= 5:
        raise ValueError("invalid bounded process input")
    # Python normally ignores SIGPIPE. Do not invoke an unsafe native write
    # in a process which changed that policy.
    if signal.getsignal(signal.SIGPIPE) != signal.SIG_IGN:
        raise OSError("native input requires ignored SIGPIPE")
    writer.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_uint64, ctypes.POINTER(ctypes.c_size_t)]
    writer.restype = ctypes.c_int
    written = ctypes.c_size_t()
    result = writer(fd, data, len(data), max(1, int(timeout_seconds*1000)),
                    ctypes.byref(written))
    if written.value > len(data) or result not in (0, 1, 2, 3, 4):
        raise OSError("invalid native input receipt")
    if result == 0 and written.value != len(data):
        raise OSError("incomplete native input receipt")
    return result, written.value


def free_process_watch(process) -> None:
    watch_fd = getattr(process, "_drlink_mcp_process_watch_fd", None)
    if watch_fd is not None:
        _PROCESS_WATCH_FREE(watch_fd)
        del process._drlink_mcp_process_watch_fd
    if hasattr(process, "_drlink_mcp_leader_exited"):
        del process._drlink_mcp_leader_exited


class NativeFileOps:
    """Current-account descriptor I/O; only caller-authorized operands."""
    MAX_BYTES = 1024 * 1024

    def __init__(self, library):
        self._op = library.drlink_file_op_v1
        self._op.argtypes = [ctypes.c_uint8, ctypes.c_char_p, ctypes.c_size_t,
                             ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p,
                             ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
                             ctypes.POINTER(ctypes.c_uint8)]
        self._op.restype = ctypes.c_int

    def operate(self, op, path, data=b""):
        _record_native_call("file_operation")
        encoded = os.fsencode(path)
        if len(encoded)>4096 or len(data)>self.MAX_BYTES:
            return -3,b"",False
        cap = self.MAX_BYTES if op==1 else 0
        out = ctypes.create_string_buffer(cap)
        size = ctypes.c_size_t()
        truncated = ctypes.c_uint8()
        code = self._op(op, encoded,len(encoded),data,len(data),out,cap,
                        ctypes.byref(size),ctypes.byref(truncated))
        if size.value>cap or truncated.value>1:
            raise OSError("invalid native file receipt")
        return code,out[:size.value] if size.value else b"",bool(truncated.value)


def open_native_file_ops():
    return _select_helper("file", ("drlink_file_op_v1",), NativeFileOps)


class NativeFramedStream:
    """Transfer one decrypted framing unit; the caller owns the parser/TLS."""
    _Read = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p)
    _Sink = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p)
    _Write = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p)

    def __init__(self, library):
        self._read = library.drlink_framed_read_v1
        self._read.argtypes = [ctypes.c_uint64, self._Read, self._Sink, ctypes.c_void_p]
        self._read.restype = ctypes.c_int
        self._write = library.drlink_framed_write_v1
        self._write.argtypes = [ctypes.c_char_p, ctypes.c_size_t, self._Write, ctypes.c_void_p]
        self._write.restype = ctypes.c_int

    def read(self, stream, length=None):
        _record_native_call("frame_read")
        if length is not None and not 0 <= length < (1 << 64)-1:
            raise ValueError("invalid framed stream length")
        out = bytearray()
        errors = []
        def readinto(address, count, _context):
            try:
                target = (ctypes.c_ubyte * count).from_address(address)
                n = stream.readinto(target)
                return n if isinstance(n, int) and 0 <= n <= count else -1
            except BaseException as exc:
                errors.append(exc)
                return -1
        def append(address, count, _context):
            try:
                out.extend(memoryview((ctypes.c_ubyte * count).from_address(address)).cast('B'))
                return True
            except BaseException as exc:
                errors.append(exc)
                return False
        code = self._read((1 << 64)-1 if length is None else length,
                          self._Read(readinto), self._Sink(append), None)
        if errors:
            raise errors[0]
        if code != 0:
            raise OSError("incomplete or invalid framed stream")
        return bytes(out)


    def write(self, writer, data, socket_owner):
        """Preserve the original socket sendall-style overall deadline."""
        _record_native_call("frame_write")
        if not isinstance(data, bytes):
            raise TypeError("native framed write requires immutable bytes")
        original = socket_owner.gettimeout()
        deadline = time.monotonic()+original if original is not None and original > 0 else None
        errors = []
        def write(address, count, _context):
            try:
                if deadline is not None:
                    remaining = deadline-time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("framed write deadline expired")
                    socket_owner.settimeout(remaining)
                source = memoryview((ctypes.c_ubyte * count).from_address(address)).cast('B')
                n = writer(source)
                return n if isinstance(n, int) and 0 <= n <= count else -1
            except BaseException as exc:
                errors.append(exc)
                return -1
        try:
            code = self._write(data, len(data), self._Write(write), None)
        finally:
            if deadline is not None:
                socket_owner.settimeout(original)
        if errors:
            raise errors[0]
        if code:
            raise OSError("incomplete framed write")


def open_native_framed_stream():
    return _select_helper("framing", ("drlink_framed_read_v1", "drlink_framed_write_v1"),
                          NativeFramedStream)


class NativeListenerAccept:
    """Borrow a nonblocking ready listener; transfer one CLOEXEC socket."""
    def __init__(self, library):
        self._accept = library.drlink_listener_accept_v1
        self._accept.argtypes = [ctypes.c_int]
        self._accept.restype = ctypes.c_int

    def accept(self, listener):
        _record_native_call("listener_accept")
        import socket
        fd = self._accept(listener.fileno())
        if fd < 0:
            raise OSError(-fd, os.strerror(-fd))
        try:
            sock = socket.socket(fileno=fd)
        except BaseException:
            os.close(fd)
            raise
        try:
            return sock, sock.getpeername()
        except BaseException:
            sock.close()
            raise


def open_native_listener_accept():
    return _select_helper("listener", ("drlink_listener_accept_v1",),
                          NativeListenerAccept, linux_only=True)


class NativeDeadlineQueue:
    """One native waiter multiplexes bounded opaque deadlines and wakeups.

    stop() wakes the dispatcher. close() may only follow dispatcher join
    and all owned request cleanup; other calls serialize against free.
    """
    def __init__(self, library, capacity):
        self._lock = threading.Lock()
        for name, args, result in (
            ("new", [ctypes.c_size_t], ctypes.c_void_p),
            ("reserve", [ctypes.c_void_p], ctypes.c_uint64),
            ("arm", [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64], ctypes.c_int),
            ("notify", [ctypes.c_void_p, ctypes.c_uint64], ctypes.c_int),
            ("take", [ctypes.c_void_p], ctypes.c_uint64),
            ("remove", [ctypes.c_void_p, ctypes.c_uint64], ctypes.c_int),
            ("stop", [ctypes.c_void_p], None),
            ("free", [ctypes.c_void_p], None),
        ):
            f = getattr(library, "drlink_deadline_queue_" + name + "_v1")
            f.argtypes, f.restype = args, result
            setattr(self, "_" + name, f)
        self._handle = self._new(capacity)
        if not self._handle:
            raise RuntimeError("native deadline queue allocation failed")

    def reserve(self):
        _record_native_call("deadline_reserve")
        with self._lock:
            return self._reserve(self._handle) if self._handle else 0

    def arm(self, token, delay):
        _record_native_call("deadline_arm")
        with self._lock:
            return bool(self._handle and self._arm(
                self._handle, token, max(0, min(60000, int(delay * 1000)))))

    def notify(self, token):
        _record_native_call("deadline_notify")
        with self._lock:
            return bool(self._handle and self._notify(self._handle, token))

    def take(self):
        _record_native_call("deadline_take")
        # Single dispatcher; stop and join before closing the live handle.
        return self._take(self._handle)

    def remove(self, token):
        with self._lock:
            return bool(self._handle and self._remove(self._handle, token))

    def stop(self):
        with self._lock:
            if self._handle:
                self._stop(self._handle)

    def close(self):
        with self._lock:
            if self._handle:
                self._free(self._handle)
                self._handle = None


def open_native_deadline_queue(capacity):
    return _select_helper("deadline", tuple("drlink_deadline_queue_" + name + "_v1"
        for name in ("new", "reserve", "arm", "notify", "take", "remove", "stop", "free")),
        lambda library: NativeDeadlineQueue(library, capacity))


class NativeWaitSignal:
    """Rust condition variable with a Python-owned subscription lifetime."""

    def __init__(self, library):
        self._library = library
        self._lock = threading.Lock()
        create = library.drlink_mcp_wait_signal_new
        create.argtypes = []
        create.restype = ctypes.c_void_p
        self._snapshot = library.drlink_mcp_wait_signal_snapshot
        self._snapshot.argtypes = [ctypes.c_void_p]
        self._snapshot.restype = ctypes.c_uint64
        self._notify = library.drlink_mcp_wait_signal_notify
        self._notify.argtypes = [ctypes.c_void_p]
        self._notify.restype = ctypes.c_int
        self._ticket_new = library.drlink_mcp_wait_signal_ticket_new
        self._ticket_new.argtypes = [ctypes.c_void_p]
        self._ticket_new.restype = ctypes.c_void_p
        self._ticket_wait = library.drlink_mcp_wait_signal_ticket_wait
        self._ticket_wait.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
        self._ticket_wait.restype = ctypes.c_int
        self._ticket_free = library.drlink_mcp_wait_signal_ticket_free
        self._ticket_free.argtypes = [ctypes.c_void_p]
        self._ticket_free.restype = None
        self._free = library.drlink_mcp_wait_signal_free
        self._free.argtypes = [ctypes.c_void_p]
        self._free.restype = None
        self._handle = create()
        if not self._handle:
            raise RuntimeError("Rust MCP wait signal allocation failed")

    def snapshot(self) -> int:
        with self._lock:
            if not self._handle:
                return 0
            value = int(self._snapshot(self._handle))
            if value == (1 << 64) - 1:
                raise RuntimeError("Rust MCP wait signal snapshot failed")
            return value

    def signal(self) -> None:
        with self._lock:
            if self._handle and not self._notify(self._handle):
                raise RuntimeError("Rust MCP wait signal notification failed")

    def wait(self, observed: int, timeout: float) -> bool:
        with self._lock:
            if not self._handle:
                return False
            ticket = self._ticket_new(self._handle)
        if not ticket:
            raise RuntimeError("Rust MCP wait ticket allocation failed")
        timeout_ms = max(0, int(max(0.0, float(timeout)) * 1000))
        try:
            result = int(self._ticket_wait(ticket, int(observed), timeout_ms))
        finally:
            self._ticket_free(ticket)
        if result < 0:
            raise RuntimeError("Rust MCP wait signal wait failed")
        return result == 1

    def close(self) -> None:
        with self._lock:
            if self._handle:
                self._free(self._handle)
                self._handle = None


def _reap_process_after_native_start_failure(process) -> None:
    """Release a child already spawned by Python when native selection fails."""
    try:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    finally:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            free_process_watch(process)
        except Exception as exc:
            # Preserve the native-selection error while still attempting all
            # process, pipe, and watcher cleanup owned by this call.
            _LOG.warning("native process watcher cleanup failed (%s)", type(exc).__name__)


def capture_process(process, *, input_data: bytes | None, timeout_seconds: float,
                    stdout_limit: int, stderr_limit: int):
    """Run bounded pipe capture through the native helper, or return None.

    Python owns input bytes/FD closure, timeout selection, process-group cleanup and reaping.
    Current native libraries pump stdin and both output streams together;
    older native libraries retain the existing writer-thread compatibility path.
    Output is always drained, while only each requested prefix is retained.
    """
    try:
        native_available = native_process_io_available()
    except BaseException as exc:
        if isinstance(exc, RuntimeError) and os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower() == "rust":
            _record_selection("capture", False, unavailable=True)
        _reap_process_after_native_start_failure(process)
        raise
    _record_selection("capture", native_available)
    if not native_available:
        return None
    limits = (max(0, int(stdout_limit)), max(0, int(stderr_limit)))
    captured = [bytearray(), bytearray()]
    totals = [0, 0]

    def append(index, chunk):
        totals[index] += len(chunk)
        available = max(0, limits[index] - len(captured[index]))
        if available:
            captured[index].extend(chunk[:available])

    writer_error = []

    def write_input():
        stream = process.stdin
        if stream is None:
            return
        try:
            if input_data:
                stream.write(input_data)
                stream.flush()
        except (BrokenPipeError, OSError) as exc:
            writer_error.append(exc)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    pump_input = process.stdin is not None and hasattr(_PROCESS_LIBRARY, "drlink_mcp_pump_child_v1")
    writer = (threading.Thread(target=write_input, daemon=True)
              if process.stdin is not None and not pump_input else None)
    if writer is not None:
        writer.start()
    try:
        pump_args = ({"pump_input": True, "input_data": input_data,
                      "input_errors": writer_error} if pump_input else {})
        status = drain_process(
            process, on_stdout=lambda data: append(0, data),
            on_stderr=lambda data: append(1, data), timeout_seconds=timeout_seconds,
            **pump_args,
        )
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            # Do not hide a real process-group denial or leave the owned
            # child behind while unwinding another native-drain failure.
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        for stream in (process.stdin if pump_input else None, process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        if writer is not None:
            writer.join(timeout=5)
        free_process_watch(process)
        raise
    timed_out = status == 1
    try:
        # A completed EOF drain leaves no captured descendant holding these
        # pipes. Group cleanup is needed only after timeout or leader-exit with
        # inherited pipes still open; preserve denials on those paths.
        if status != 0:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError as exc:
                try:
                    process.kill()
                except OSError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                # On macOS, killpg may report EPERM for a just-exited,
                # single-process group. Reap our child, then distinguish that
                # vanished group from a still-present inaccessible group.
                # A surviving group remains a hard cleanup failure.
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    for stream in (process.stdout, process.stderr):
                        if stream is not None and not stream.closed:
                            stream.close()
                    free_process_watch(process)
                    raise OSError(
                        "process-group cleanup denied after native drain (status %s, returncode %s)"
                        % (status, process.returncode)
                    ) from exc
                else:
                    for stream in (process.stdout, process.stderr):
                        if stream is not None and not stream.closed:
                            stream.close()
                    free_process_watch(process)
                    raise OSError(
                        "process-group cleanup denied after native drain (status %s, returncode %s)"
                        % (status, process.returncode)
                    ) from exc
        drain_status = 0
        if status != 0:
            try:
                drain_status = drain_process(
                    process, on_stdout=lambda data: append(0, data),
                    on_stderr=lambda data: append(1, data), timeout_seconds=5,
                    wait_for_eof=True,
                )
            except BaseException:
                # Native I/O failures must propagate, but only after Python
                # releases the child and pipe resources it owns. The process
                # group was already signalled above when this is a final drain.
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                for stream in (process.stdout, process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
                raise
        final_drain_incomplete = drain_status not in (0, None)
        if drain_status not in (0, None):
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        for stream in (process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                stream.close()
    finally:
        if writer is not None:
            writer.join(timeout=5)
        # A final EOF timeout is terminal for this capture call; no caller
        # retries it, so release the OS watcher even when stdin was absent and
        # there was no writer thread.
        free_process_watch(process)
    if status in (2, 3):
        raise OSError("native child process lifecycle failed")
    if final_drain_incomplete:
        raise OSError("native child process output capture did not reach EOF")
    return {
        "stdout": bytes(captured[0]), "stderr": bytes(captured[1]),
        "stdout_truncated": totals[0] > limits[0],
        "stderr_truncated": totals[1] > limits[1],
        "timed_out": timed_out, "exit_status": process.returncode,
        "input_error": bool(writer_error),
    }


class DispatchBudget:
    """Nonblocking dispatch admission, optionally backed by the Rust runtime."""

    def __init__(self, capacity: int):
        self.capacity = max(1, int(capacity))
        self._lock = threading.Lock()
        self._inflight = 0
        self._library = None
        self._handle = None
        mode = os.environ.get("DRLINK_MCP_RUNTIME", "auto").strip().lower()
        if mode not in ("auto", "python", "rust"):
            raise ValueError("DRLINK_MCP_RUNTIME must be auto, python or rust")
        self._required = mode == "rust"
        self._mode = mode
        if mode != "python":
            try:
                self._load_native(required=self._required)
            except RuntimeError:
                if self._required:
                    _record_selection("dispatch", False, mode=mode, unavailable=True)
                raise

    def _load_native(self, *, required: bool) -> None:
        here = Path(__file__).resolve().parent.parent
        configured = os.environ.get("DRLINK_MCP_NATIVE_LIBRARY", "").strip()
        candidates = _native_library_candidates(here, configured)
        for candidate in candidates:
            try:
                library = ctypes.CDLL(str(candidate))
                create = library.drlink_mcp_budget_new
                create.argtypes = [ctypes.c_size_t]
                create.restype = ctypes.c_void_p
                acquire = library.drlink_mcp_budget_try_acquire
                acquire.argtypes = [ctypes.c_void_p]
                acquire.restype = ctypes.c_int
                release = library.drlink_mcp_budget_release
                release.argtypes = [ctypes.c_void_p]
                release.restype = None
                free = library.drlink_mcp_budget_free
                free.argtypes = [ctypes.c_void_p]
                free.restype = None
                handle = create(self.capacity)
                if not handle:
                    raise RuntimeError("Rust MCP dispatch budget rejected capacity")
                self._library, self._handle = library, handle
                return
            except (OSError, AttributeError):
                continue
        if required:
            raise RuntimeError("DRLINK_MCP_RUNTIME=rust but the Rust MCP runtime library is unavailable")

    @property
    def inflight(self) -> int:
        with self._lock:
            return self._inflight

    def try_acquire(self) -> bool:
        _record_selection("dispatch", bool(self._handle), mode=self._mode)
        if self._handle:
            if not self._library.drlink_mcp_budget_try_acquire(self._handle):
                return False
            with self._lock:
                self._inflight += 1
            return True
        with self._lock:
            if self._inflight >= self.capacity:
                return False
            self._inflight += 1
            return True

    def release(self) -> None:
        if self._handle:
            self._library.drlink_mcp_budget_release(self._handle)
            with self._lock:
                if self._inflight:
                    self._inflight -= 1
            return
        with self._lock:
            if self._inflight:
                self._inflight -= 1

    def accept(self, listener_fd: int) -> int | None:
        """Accept one ready connection natively, or return None in Python mode."""
        if self._handle is None:
            return None
        accept = getattr(self._library, "drlink_mcp_accept", None)
        if accept is None:
            if not self._required:
                return None
            raise RuntimeError("Rust MCP runtime lacks bounded listener accept support")
        accept.argtypes = [ctypes.c_int]
        accept.restype = ctypes.c_int
        result = int(accept(int(listener_fd)))
        if result < 0:
            error = -result
            raise OSError(error, os.strerror(error))
        return result

    def new_signal(self) -> NativeWaitSignal | None:
        """Create a native topic signal when the selected library supports it."""
        if self._handle is None:
            _record_selection("signal", False, mode=self._mode)
            return None
        required = (
            "drlink_mcp_wait_signal_new",
            "drlink_mcp_wait_signal_snapshot",
            "drlink_mcp_wait_signal_notify",
            "drlink_mcp_wait_signal_ticket_new",
            "drlink_mcp_wait_signal_ticket_wait",
            "drlink_mcp_wait_signal_ticket_free",
            "drlink_mcp_wait_signal_free",
        )
        if any(not hasattr(self._library, name) for name in required):
            if self._required:
                _record_selection("signal", False, mode=self._mode, unavailable=True)
                raise RuntimeError("Rust MCP runtime lacks bounded wait signal support")
            _record_selection("signal", False, mode=self._mode)
            return None
        try:
            signal = NativeWaitSignal(self._library)
            _record_selection("signal", True, mode=self._mode)
            return signal
        except RuntimeError:
            _record_selection("signal", False, mode=self._mode, unavailable=self._required)
            if self._required:
                raise
            return None

    def close(self) -> None:
        if self._handle:
            self._library.drlink_mcp_budget_free(self._handle)
            self._handle = None

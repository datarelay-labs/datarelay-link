"""Own an isolated Linux native Egress worker and its private listener.

Executable selection is a trusted caller responsibility. This module does
not install, discover, download, replace or enable services or artifacts.
"""
from __future__ import annotations

import array
import errno
import ctypes
import math
import hashlib
import ipaddress
import json
import os
import platform
import stat
import struct
import sys
from pathlib import Path
import socket
import select
import subprocess
import tempfile
import threading
import time

from drlink_egress_broker import BrokerCoordinator, NativeRelayBroker


def packaged_worker(lib_root=Path("/usr/local/lib/drlink"), *, expected_uid=0, require_http_io=False):
    """Resolve the fixed installed Linux asset, not a caller-supplied binary.

    The package manifest is trusted only inside a root-owned, non-writable
    installation tree. This validates local asset integrity, not release
    signatures or source provenance; the release verifier handles those.
    """
    machine = platform.machine().lower()
    targets = {"x86_64": "x86_64-unknown-linux-gnu",
               "amd64": "x86_64-unknown-linux-gnu",
               "aarch64": "aarch64-unknown-linux-gnu",
               "arm64": "aarch64-unknown-linux-gnu"}
    target = targets.get(machine)
    if not sys.platform.startswith("linux") or target is None:
        raise OSError("unsupported native Egress worker platform")
    base = Path(lib_root)
    if not base.is_absolute() or ".." in base.parts:
        raise OSError("invalid native Egress installation root")
    directory = base / "native" / target
    executable = directory / "drlink-egress-worker"
    manifest = directory / "runtime-build.json"
    # Production calls use the fixed root and check every ancestor.
    # The explicit fixture owner checks the fixture subtree only.
    ancestors = directory.parents if expected_uid == 0 and base == Path("/usr/local/lib/drlink") else (directory.parent, base)
    for path in (directory, *ancestors):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid
                or info.st_mode & 0o022):
            raise OSError("untrusted native Egress package directory")
    library = directory / "libdrlink_egress.so"
    for path in (manifest, executable, *([library] if require_http_io else [])):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid
                or info.st_mode & 0o022):
            raise OSError("untrusted native Egress package file")
    if not os.access(executable, os.X_OK):
        raise OSError("native Egress worker not executable")
    try:
        record = json.loads(manifest.read_text(encoding="utf-8"))
        expected = record["executables"]["drlink-egress-worker"]
        if (record["target"] != target or record["rustc"] != "1.75.0"
                or not isinstance(expected, str) or len(expected) != 64
                or hashlib.sha256(executable.read_bytes()).hexdigest() != expected):
            raise ValueError("package mismatch")
        if require_http_io:
            expected_lib = record["libraries"][library.name]
            if (not isinstance(expected_lib, str) or len(expected_lib) != 64
                    or hashlib.sha256(library.read_bytes()).hexdigest() != expected_lib):
                raise ValueError("HTTP I/O library mismatch")
    except (KeyError, TypeError, ValueError) as exc:
        raise OSError("native Egress package integrity failed") from exc
    return executable


_ACCEPT_CREDIT = b"DRNA\x01\x01"
_ACCEPTED = b"DRNA\x01\x02"
_REGISTER = b"DRNA\x01\x03"
_ACCEPT_READY = b"DRNA\x01\x04"


def _accept_record(channel, expected, count):
    """Receive exact versioned record; own/close all rights on any error."""
    data, ancillary, flags, _ = channel.recvmsg(
        6, socket.CMSG_SPACE(8 * array.array("i").itemsize),
        socket.MSG_CMSG_CLOEXEC)
    rights = []
    valid = True
    try:
        for level, kind, raw in ancillary:
            if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                valid = False
                continue
            received = array.array("i")
            size = received.itemsize
            received.frombytes(raw[:len(raw) - len(raw) % size])
            rights.extend(received)
            if len(raw) % size:
                valid = False
        if (not valid or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or data != expected or len(rights) != count):
            raise OSError("invalid native public accept record")
        result, rights = rights, []
        return result
    finally:
        for fd in rights:
            os.close(fd)


class PeerGone(ConnectionAbortedError):
    """One accepted connection that ended before anybody could serve it; not a fault of the listener."""


class NativeIngress:
    """One private credit channel for a single owner-bound listener."""
    def __init__(self, channel, listener, *, on_call=None):
        self._on_call = on_call
        self.channel = channel
        self.family = listener.family
        self.address = listener.getsockname()
        self.closed = False
        channel.settimeout(3.0)
        _accept_record(channel, _ACCEPT_READY, 0)
        self._credit()

    def _credit(self):
        if self.channel.send(_ACCEPT_CREDIT, socket.MSG_NOSIGNAL) != len(_ACCEPT_CREDIT):
            raise OSError("incomplete native public accept credit")

    def fileno(self):
        return self.channel.fileno()

    def take(self):
        if self._on_call is not None:
            self._on_call("native_accept_calls")
        accepted = None
        fd = None
        try:
            fd, = _accept_record(self.channel, _ACCEPTED, 1)
            accepted = socket.socket(fileno=fd)
            fd = None
            local = accepted.getsockname()
            bound = ipaddress.ip_address(self.address[0])
            if (accepted.family != self.family
                    or accepted.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                    or accepted.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP
                    or accepted.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
                    or local[1] != self.address[1]
                    or (not bound.is_unspecified and local != self.address)):
                raise OSError("native accept listener identity mismatch")
            try:
                peer = accepted.getpeername()
            except OSError as exc:
                if exc.errno not in (errno.ENOTCONN, errno.EINVAL):
                    raise
                # This peer is gone already; the channel is fine and takes the next one.
                self._credit()
                raise PeerGone("the peer closed the connection before it was served") from None
            accepted.setblocking(True)
            self._credit()
            result, accepted = accepted, None
            return result, peer
        except PeerGone:
            raise
        except (OSError, ValueError) as exc:
            # socketserver normally swallows OSError from get_request; a
            # broken native accept channel must instead stop acceptance.
            raise RuntimeError("native Egress ingress failed; refusing fallback") from exc
        finally:
            if accepted is not None:
                accepted.close()
            if fd is not None:
                os.close(fd)

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            # Owner EOF revokes the Rust listener even with outstanding credit.
            # Drain any raced accepted FD until the native task closes its end.
            self.channel.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + 3.0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("native listener removal acknowledgement timeout")
                self.channel.settimeout(remaining)
                data, ancillary, flags, _ = self.channel.recvmsg(
                    6, socket.CMSG_SPACE(8 * array.array("i").itemsize),
                    socket.MSG_CMSG_CLOEXEC)
                for level, kind, raw in ancillary:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        rights = array.array("i")
                        rights.frombytes(raw[:len(raw) - len(raw) % rights.itemsize])
                        for fd in rights:
                            os.close(fd)
                if not data:
                    break
        except OSError as exc:
            if exc.errno not in (errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN):
                raise
            # The native endpoint is already closed.
        finally:
            self.channel.close()


class NativeHttpIO:
    """Bounded Rust framing and exact-body I/O, with caller-owned FDs.

    The canonical Python parser, policy and spool reservation precede body
    ingestion. A native failure never retries the partially consumed stream.
    """
    def __init__(self, library, *, on_call=None):
        self._on_call = on_call
        self.library = ctypes.CDLL(str(library))
        for name, args in (
            ("read_head", [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64]),
            ("read_body", [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64]),
            ("spool_body", [ctypes.c_int, ctypes.c_int, ctypes.c_size_t, ctypes.c_uint64]),
            ("send_spool", [ctypes.c_int, ctypes.c_int, ctypes.c_size_t, ctypes.c_uint64]),
        ):
            function = getattr(self.library, "drlink_http_" + name + "_v1")
            function.argtypes = args
            function.restype = ctypes.c_int
            setattr(self, "_" + name, function)

    @staticmethod
    def _milliseconds(timeout):
        if timeout is None or not 0 < timeout <= 60:
            raise OSError("unsupported native HTTP I/O timeout")
        return max(1, math.ceil(timeout * 1000))

    @staticmethod
    def _status(result):
        if result == -2:
            raise TimeoutError("incomplete native HTTP I/O")
        if result == -3:
            raise ValueError("native HTTP I/O limit")
        if result != 0:
            raise OSError("native HTTP I/O failed")

    def read_head(self, sock, limit, timeout):
        if self._on_call is not None:
            self._on_call("native_http_head_calls")
        if not 0 < limit <= 65536:
            raise ValueError("native HTTP header limit")
        out = ctypes.create_string_buffer(limit)
        sock.settimeout(timeout)
        result = self._read_head(sock.fileno(), out, limit, self._milliseconds(timeout))
        if result < 0:
            self._status(result)
        if result > limit:
            raise OSError("invalid native HTTP header length")
        return out.raw[:result]

    def read_body(self, sock, length, timeout):
        if self._on_call is not None:
            self._on_call("native_http_body_calls")
        if not 0 <= length <= 256 * 1024:
            raise ValueError("native HTTP memory limit")
        if not length:
            return b""
        out = ctypes.create_string_buffer(length)
        self._status(self._read_body(sock.fileno(), out, length, self._milliseconds(timeout)))
        return out.raw

    def spool_body(self, sock, spool, length, timeout):
        if self._on_call is not None:
            self._on_call("native_http_spool_calls")
        if not 0 <= length <= 64 * 1024 * 1024:
            raise ValueError("native HTTP spool limit")
        self._status(self._spool_body(sock.fileno(), spool.fileno(), length,
                                      self._milliseconds(timeout)))

    def send_spool(self, upstream, spool, length):
        if self._on_call is not None:
            self._on_call("native_http_send_calls")
        self._status(self._send_spool(upstream.fileno(), spool.fileno(), length,
                                      self._milliseconds(upstream.gettimeout())))


class NativeConnectIO:
    """Borrow the existing global attempt budget; return only numeric peers."""
    _Cancel = ctypes.CFUNCTYPE(ctypes.c_bool)
    _errors = (
        "expected TLS handshake record", "TLS record too large", "expected ClientHello",
        "extra handshake data", "ClientHello too short", "truncated ClientHello",
        "truncated ClientHello extensions", "truncated extension", "ECH present",
        "duplicate SNI", "invalid SNI", "invalid SNI list length", "invalid SNI entry",
        "invalid SNI name", "ambiguous SNI", "non-ASCII SNI",
        "extension length mismatch", "invalid ClientHello",
    )

    def __init__(self, library, *, on_call=None):
        self._on_call = on_call
        self.library = ctypes.CDLL(str(library))
        self._race = self.library.drlink_connect_race_v1
        self._race.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint16,
                               ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint64, self._Cancel]
        self._race.restype = ctypes.c_int
        self._parse = self.library.drlink_parse_client_hello_v1
        self._parse.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
        self._parse.restype = ctypes.c_int

    def connect(self, candidates, port, *, timeout, stagger, max_candidates, semaphore,
                cancelled):
        if self._on_call is not None:
            self._on_call("native_connect_calls")
        if not 1 <= port <= 65535 or not 0 < timeout <= 60 or not 0 <= stagger <= 60:
            raise OSError("invalid native connect limits")
        try:
            ips = [ipaddress.ip_address(ip) for ip in candidates]
        except ValueError as exc:
            raise OSError("invalid native numeric candidate") from exc
        if any(getattr(ip, "scope_id", None) is not None for ip in ips):
            raise OSError("scoped native candidate forbidden")
        v6 = [ip for ip in ips if ip.version == 6]
        v4 = [ip for ip in ips if ip.version == 4]
        ordered = []
        while v6 or v4:
            if v6:
                ordered.append(v6.pop(0))
            if v4:
                ordered.append(v4.pop(0))
        ordered = ordered[:min(8, max(1,int(max_candidates)))]
        if not ordered:
            raise OSError("no validated addresses")
        encoded = b"".join(bytes([ip.version]) + ip.packed.ljust(16,b"\x00") for ip in ordered)
        deadline = time.monotonic() + timeout
        acquired = 0
        fd = -1
        def should_cancel():
            try:
                return bool(cancelled())
            except Exception:
                return True
        callback = self._Cancel(should_cancel)
        try:
            while not acquired:
                remaining = deadline-time.monotonic()
                if remaining <= 0 or should_cancel():
                    raise OSError("outbound connect attempt budget exhausted")
                acquired = int(semaphore.acquire(timeout=min(.1,remaining)))
            # Never block while holding one slot and waiting for more. This
            # avoids deadlock across simultaneous multi-candidate requests.
            while acquired < len(ordered) and semaphore.acquire(blocking=False):
                acquired += 1
            remaining = deadline-time.monotonic()
            if remaining <= 0 or should_cancel():
                raise OSError("native connect cancelled")
            fd = self._race(encoded,len(ordered),port,acquired,
                            max(1,int(remaining*1000)),int(stagger*1000),callback)
            if fd < 0:
                raise OSError("native connect failed")
            sock = socket.socket(fileno=fd)
            fd = -1
            try:
                peer = sock.getpeername()
                if (ipaddress.ip_address(peer[0]) not in ordered or peer[1]!=port
                        or should_cancel()):
                    raise OSError("native connected peer mismatch or cancellation")
                sock.settimeout(timeout)
                return sock
            except BaseException:
                sock.close()
                raise
        finally:
            if fd >= 0:
                os.close(fd)
            for _ in range(acquired):
                semaphore.release()

    def parse_hello(self, buf):
        if self._on_call is not None:
            self._on_call("native_client_hello_calls")
        if not buf:
            return "incomplete", None
        if len(buf)>65536:
            return "error","invalid ClientHello"
        # The caller owns a bytearray; borrow it without bytes(buf) copies.
        view = (ctypes.c_ubyte * len(buf)).from_buffer(buf)
        out = ctypes.create_string_buffer(len(buf)+2)
        try:
            code = self._parse(view,len(buf),out,len(out))
        finally:
            del view
        if code == 0:
            return "incomplete",None
        if code == 1:
            return "ok",None
        if code == 2:
            n = int.from_bytes(out[:2],"big")
            if n > len(buf):
                return "error","invalid ClientHello"
            return "ok",out[2:2+n].decode("ascii")
        return "error",self._errors[-code-1] if -len(self._errors)<=code<0 else "invalid ClientHello"


class NativeWorker:
    def __init__(self, executable, *, max_sessions, setup_workers=8,
                 policy_workers=4, completion_workers=2, revalidate_ms=2000,
                 idle_ms=120000, parent_dir=None):
        path = Path(executable)
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError("trusted absolute native worker executable required")
        if (type(max_sessions) is not int or not 1 <= max_sessions <= 4096
            or type(revalidate_ms) is not int or not 10 <= revalidate_ms <= 60000
            or type(idle_ms) is not int or not 1 <= idle_ms <= 3600000):
            raise ValueError("invalid native worker limits")
        self.executable = path
        self.max_sessions = max_sessions
        self._lock = threading.Lock()
        self._closed = False
        self._dir = tempfile.TemporaryDirectory(prefix="drlink-egress-", dir=parent_dir)
        self.path = str(Path(self._dir.name) / "worker.sock")
        self.process = self._guard = self.broker = self._registry = self._metrics = None
        self._metrics_query_lock = threading.Lock()
        listener = child_guard = child_registry = child_metrics = None
        ready_read = ready_write = None
        coordinator = None
        try:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(self.path)
            os.chmod(self.path, 0o600)
            listener.listen(min(max_sessions, 128))
            self._guard, child_guard = socket.socketpair()
            child_guard.setblocking(False)
            self._registry, child_registry = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self._registry.settimeout(3.0)
            self._metrics, child_metrics = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            self._metrics.settimeout(0.2)
            ready_read, ready_write = os.pipe()
            self.process = subprocess.Popen(
                [str(path), str(listener.fileno()), str(os.geteuid()),
                 str(max_sessions), str(revalidate_ms), str(idle_ms),
                 str(child_guard.fileno()), str(ready_write), str(child_registry.fileno()),
                 str(child_metrics.fileno())],
                pass_fds=(listener.fileno(), child_guard.fileno(), ready_write,
                          child_registry.fileno(), child_metrics.fileno()),
                stdin=subprocess.DEVNULL, env={"LANG": "C"},
            )
            os.close(ready_write)
            ready_write = None
            if not select.select([ready_read], [], [], 3.0)[0]:
                raise OSError("native egress worker readiness timeout")
            if os.read(ready_read, 32) != b"DRNE4 READY\n" or self.process.poll() is not None:
                raise OSError("native egress worker readiness failed")
            coordinator = BrokerCoordinator(
                max_sessions=max_sessions,
                policy_workers=min(policy_workers, max_sessions),
                completion_workers=min(completion_workers, max_sessions),
                decision_timeout=revalidate_ms / 2000.0,
                control_timeout=revalidate_ms / 1000.0 * 3 + 1,
            )
            self.broker = NativeRelayBroker(
                coordinator, self._connect, os.geteuid(), setup_workers=setup_workers,
                worker_metrics=self.buffer_metrics)
        except BaseException:
            if coordinator is not None:
                coordinator.close()
            self.close()
            raise
        finally:
            for fd in (ready_read, ready_write):
                if fd is not None:
                    os.close(fd)
            if listener is not None:
                listener.close()
            if child_guard is not None:
                child_guard.close()
            if child_registry is not None:
                child_registry.close()
            if child_metrics is not None:
                child_metrics.close()

    def buffer_metrics(self):
        # Serialize private queries; do not block a relay or policy worker.
        # A late previous reply cannot be mistaken for a current snapshot.
        unknown = {"worker_metrics_available": False, "worker_active_sessions": None,
                   "worker_pending_payload_bytes": None, "worker_peak_pending_payload_bytes": None}
        if not self._metrics_query_lock.acquire(blocking=False):
            return unknown
        try:
            if self._closed or self._metrics is None:
                return unknown
            tag = b"DRNM\x01" + os.urandom(8)
            end = time.monotonic() + 0.2
            self._metrics.settimeout(0.2)
            if self._metrics.send(tag) != len(tag):
                return unknown
            while time.monotonic() < end:
                self._metrics.settimeout(max(0.001, end - time.monotonic()))
                raw = self._metrics.recv(38)
                if len(raw) != 37 or raw[:13] != tag:
                    continue
                active, pending, peak = struct.unpack("!QQQ", raw[13:])
                if (active > self.max_sessions or pending > active * 2 * 256 * 1024
                        or peak < pending or peak > self.max_sessions * 2 * 256 * 1024):
                    return unknown
                return {"worker_metrics_available": True, "worker_active_sessions": active,
                        "worker_pending_payload_bytes": pending,
                        "worker_peak_pending_payload_bytes": peak}
            return unknown
        except OSError:
            return unknown
        finally:
            self._metrics_query_lock.release()

    def _companion_library(self):
        # Production selection uses the fixed root-owned asset pair and the
        # same manifest. Explicit development executable selection is already
        # a trusted internal seam; load its sibling only, not ambient paths.
        root = Path("/usr/local/lib/drlink")
        if root in self.executable.parents:
            if self.executable != packaged_worker(root, require_http_io=True):
                raise OSError("invalid installed HTTP worker path")
        return self.executable.with_name("libdrlink_egress.so")

    def http_io(self):
        return NativeHttpIO(self._companion_library(), on_call=self.broker.record_native_call)

    def connect_io(self):
        return NativeConnectIO(self._companion_library(), on_call=self.broker.record_native_call)

    def register_listener(self, listener):
        from drlink_egress_handoff import _verify_channel
        with self._lock:
            if self._closed or self.process is None or self.process.poll() is not None:
                raise OSError("native Egress worker unavailable")
            if listener.family not in (socket.AF_INET, socket.AF_INET6):
                raise OSError("invalid native public listener family")
            owner, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                _verify_channel(self._registry, os.geteuid())
                _verify_channel(owner, os.geteuid())
                rights = array.array("i", (listener.fileno(), child.fileno()))
                sent = self._registry.sendmsg([_REGISTER],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)], socket.MSG_NOSIGNAL)
                if sent != len(_REGISTER):
                    raise OSError("incomplete native listener registration")
                child.close()
                ingress = NativeIngress(owner, listener, on_call=self.broker.record_native_call)
                owner = None
                return ingress
            finally:
                child.close()
                if owner is not None:
                    owner.close()

    def healthy(self):
        with self._lock:
            return not self._closed and self.process is not None and self.process.poll() is None

    def _connect(self):
        with self._lock:
            if self._closed or self.process is None or self.process.poll() is not None:
                raise OSError("native egress worker unavailable")
            channel = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                channel.settimeout(1.0)
                channel.connect(self.path)
                return channel
            except BaseException:
                channel.close()
                raise

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            # Parent loss is also detected if the process exits without close.
            if self._guard is not None:
                self._guard.close()
        try:
            if self.broker is not None:
                self.broker.close()
        finally:
            try:
                if self.process is not None:
                    try:
                        self.process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        self.process.terminate()
                        try:
                            self.process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            self.process.kill()
                            self.process.wait(timeout=3)
            finally:
                if self._registry is not None:
                    self._registry.close()
                with self._metrics_query_lock:
                    if self._metrics is not None:
                        self._metrics.close()
                self._dir.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

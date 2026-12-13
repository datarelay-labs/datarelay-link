"""Own an isolated Linux native Egress worker and its private listener.

Executable selection is a trusted caller responsibility. This module does
not install, discover, download, replace or enable services or artifacts.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import sys
from pathlib import Path
import socket
import select
import subprocess
import tempfile
import threading

from drlink_egress_broker import BrokerCoordinator, NativeRelayBroker


def packaged_worker(lib_root=Path("/usr/local/lib/drlink"), *, expected_uid=0):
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
    for path in (manifest, executable):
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
    except (KeyError, TypeError, ValueError) as exc:
        raise OSError("native Egress package integrity failed") from exc
    return executable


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
        self._lock = threading.Lock()
        self._closed = False
        self._dir = tempfile.TemporaryDirectory(prefix="drlink-egress-", dir=parent_dir)
        self.path = str(Path(self._dir.name) / "worker.sock")
        self.process = self._guard = self.broker = None
        listener = child_guard = None
        ready_read = ready_write = None
        coordinator = None
        try:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(self.path)
            os.chmod(self.path, 0o600)
            listener.listen(min(max_sessions, 128))
            self._guard, child_guard = socket.socketpair()
            child_guard.setblocking(False)
            ready_read, ready_write = os.pipe()
            self.process = subprocess.Popen(
                [str(path), str(listener.fileno()), str(os.geteuid()),
                 str(max_sessions), str(revalidate_ms), str(idle_ms),
                 str(child_guard.fileno()), str(ready_write)],
                pass_fds=(listener.fileno(), child_guard.fileno(), ready_write),
                stdin=subprocess.DEVNULL, env={"LANG": "C"},
            )
            os.close(ready_write)
            ready_write = None
            if not select.select([ready_read], [], [], 3.0)[0]:
                raise OSError("native egress worker readiness timeout")
            if os.read(ready_read, 32) != b"DRNE2 READY\n" or self.process.poll() is not None:
                raise OSError("native egress worker readiness failed")
            coordinator = BrokerCoordinator(
                max_sessions=max_sessions,
                policy_workers=min(policy_workers, max_sessions),
                completion_workers=min(completion_workers, max_sessions),
                decision_timeout=revalidate_ms / 2000.0,
                control_timeout=revalidate_ms / 1000.0 * 3 + 1,
            )
            self.broker = NativeRelayBroker(
                coordinator, self._connect, os.geteuid(), setup_workers=setup_workers)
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
                self._dir.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

#!/usr/bin/env python3
"""Agent-side durable long-running job supervisor (MHJ-1..4, POSIX).

Jobs run detached in their own session/process group. stdout/stderr go to
private files under the job directory so output survives Agent restarts and
is served through bounded byte cursors. A tiny shell wrapper records the real
exit status in an atomic file, which lets a restarted Agent *confirm* the
outcome; when it cannot confirm, the job is reported UNKNOWN, never guessed.

The command text is never persisted (only a fingerprint), jobs are bound to an
owner and host, every operation re-checks ownership, and finished jobs are
removed after a retention TTL. Windows ConPTY/PTY are not implemented here.
"""
from __future__ import annotations

import base64
import errno
import hashlib
import json
import logging
import os
import re
import select
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Dict, Optional

from drlink_mcp_runtime import write_bounded_input

_LOG = logging.getLogger("drlink.agent.jobs")
_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ACTIVE_STATES = ("STARTING", "RUNNING")
TERMINAL_STATES = ("DONE", "TIMEOUT", "STOPPED", "OUTPUT_LIMIT", "UNKNOWN")
MAX_COMMAND_BYTES = 64 * 1024
MAX_INPUT_CHUNK = 64 * 1024
MAX_INPUT_TOTAL = 1024 * 1024
MAX_POLL_WAIT_MS = 5000
DEFAULT_RETENTION_TTL = 3600
MAX_RETENTION_TTL = 86400
KILL_GRACE_SECONDS = 1.0

_WRAPPER = ('/bin/sh -c "$1"; rc=$?; printf %s "$rc" > "$2.tmp" '
            '&& mv "$2.tmp" "$2"; exit "$rc"')


class JobError(Exception):
    """Operation rejected; ``code`` is a stable machine-readable reason."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def capabilities(*, output_limit: int, page_limit: int, max_execution_seconds: int,
                 max_concurrent: int) -> dict:
    """Negotiation payload advertised by an Agent that supports the job API."""
    return {
        "job_api": 1,
        "operations": ["start", "poll", "input", "stop"],
        "pty": False,
        "stdin": True,
        "output_limit_bytes": output_limit,
        "page_limit_bytes": page_limit,
        "max_execution_seconds": max_execution_seconds,
        "max_concurrent": max_concurrent,
        "restart_recovery": True,
    }


JOB_OPERATIONS = ("job_capabilities", "job_start", "job_poll", "job_input", "job_stop")
_DEFAULT_ROOT_ENV = "DRLINK_AGENT_JOBS_DIR"
_MAX_EXECUTION_ENV = "DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS"
_default_lock = threading.Lock()
_default_supervisor: Optional["JobSupervisor"] = None


def default_supervisor() -> "JobSupervisor":
    """Process-wide supervisor rooted in a private directory; recovers prior jobs once."""
    global _default_supervisor
    with _default_lock:
        if _default_supervisor is None:
            root = os.environ.get(_DEFAULT_ROOT_ENV) or "/var/lib/drlink/agent-jobs"
            raw_cap = os.environ.get(_MAX_EXECUTION_ENV, "86400")
            try:
                local_cap = int(raw_cap)
            except (TypeError, ValueError) as exc:
                raise JobError("configuration", "%s must be an integer from 1 to 86400" % _MAX_EXECUTION_ENV) from exc
            if not 1 <= local_cap <= 86400:
                raise JobError("configuration", "%s must be an integer from 1 to 86400" % _MAX_EXECUTION_ENV)
            sup = JobSupervisor(root, max_execution_seconds=local_cap)
            sup.recover()
            _default_supervisor = sup
        return _default_supervisor


def _now() -> float:
    return time.time()


def _pid_start_token(pid: int) -> Optional[str]:
    """Process identity that survives PID reuse; None when the pid is gone or a zombie."""
    try:
        with open("/proc/%d/stat" % pid) as fh:
            rest = fh.read().rsplit(")", 1)[1].split()
        if rest[0] == "Z":
            return None
        return rest[19]
    except FileNotFoundError:
        # On procfs systems a missing pid entry is a confirmed exit. Other
        # read failures are uncertainty and must not be converted to absence.
        if os.path.exists("/proc/self"):
            return None
    except OSError:
        raise
    except (IndexError, ValueError) as exc:
        raise ValueError("process identity record is malformed") from exc
    if os.path.exists("/proc/self"):
        raise OSError("process identity is unavailable from procfs")
    try:
        out = subprocess.run(["ps", "-o", "stat=,lstart=", "-p", str(pid)], capture_output=True,
                             text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError("process identity could not be checked") from exc
    if not out or out.startswith("Z"):
        return None
    return out.split(None, 1)[1] if " " in out else out


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        # The group already exited; this is an idempotent cleanup outcome.
        pass


class JobSupervisor:
    def __init__(self, root: str, *, max_concurrent: int = 8, max_per_owner: Optional[int] = None,
                 output_limit: int = 1024 * 1024, page_limit: int = 64 * 1024,
                 max_execution_seconds: int = 24 * 3600, monitor_interval: float = 0.1):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.max_concurrent = int(max_concurrent)
        self.max_per_owner = int(max_per_owner if max_per_owner is not None else max_concurrent)
        self.output_limit = int(output_limit)
        self.page_limit = int(page_limit)
        self.max_execution_seconds = int(max_execution_seconds)
        self._lock = threading.RLock()
        # One condition per currently observed job, shared by its long polls.
        self._poll_waiters = {}
        self._procs: Dict[str, subprocess.Popen] = {}
        self._stdin_open: Dict[str, bool] = {}
        self._stop_evt = threading.Event()
        self._interval = monitor_interval
        self.monitor_errors = 0
        self.last_monitor_error: Optional[str] = None
        self._monitor = threading.Thread(target=self._monitor_loop, name="drlink-jobs", daemon=True)
        self._monitor.start()

    # ---- persistence -------------------------------------------------
    def _dir(self, key: str) -> Path:
        return self.root / key

    def _load(self, key: str) -> dict:
        try:
            with open(self._dir(key) / "meta.json", "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError) as exc:
            raise JobError("not_found", "job not found") from exc

    def _save(self, meta: dict) -> None:
        path = self._dir(meta["job_key"]) / "meta.json"
        tmp = path.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(path))
        with self._lock:
            self._notify_pollers(meta["job_key"])

    def _notify_pollers(self, key):
        waiter = self._poll_waiters.get(key)
        if waiter is not None:
            waiter["condition"].notify_all()

    def _notify_output_change(self, key):
        # Only observe jobs with waiting consumers. Output is still persisted
        # and read via canonical cursors; no secondary data cache.
        waiter = self._poll_waiters.get(key)
        if waiter is None:
            return
        try:
            sizes = tuple(min((self._dir(key) / name).stat().st_size, self.output_limit)
                          for name in ("stdout", "stderr"))
        except OSError:
            self._notify_pollers(key)
            return
        if sizes != waiter["sizes"]:
            waiter["sizes"] = sizes
            self._notify_pollers(key)


    @staticmethod
    def _check_key(key) -> str:
        if not isinstance(key, str) or not _KEY_RE.match(key):
            raise JobError("invalid", "invalid job key")
        return key

    def _owned(self, key: str, owner: str) -> dict:
        self._check_key(key)
        meta = self._load(key)
        if not isinstance(owner, str) or not owner or meta.get("owner") != owner:
            raise JobError("forbidden", "job is not owned by this principal")
        return meta

    # ---- start -------------------------------------------------------
    def start(self, job_key, command, *, owner, host_id, execution_timeout,
              retention_ttl: int = DEFAULT_RETENTION_TTL) -> dict:
        key = self._check_key(job_key)
        if not isinstance(owner, str) or not owner or not isinstance(host_id, str) or not host_id:
            raise JobError("invalid", "owner and host are required")
        if (not isinstance(command, str) or not command.strip()
                or len(command.encode("utf-8")) > MAX_COMMAND_BYTES):
            raise JobError("invalid", "command must be non-empty text within the size limit")
        if (isinstance(execution_timeout, bool) or not isinstance(execution_timeout, int)
                or not 1 <= execution_timeout <= self.max_execution_seconds):
            raise JobError("invalid", "execution_timeout out of range")
        if (isinstance(retention_ttl, bool) or not isinstance(retention_ttl, int)
                or not 1 <= retention_ttl <= MAX_RETENTION_TTL):
            raise JobError("invalid", "retention_ttl out of range")
        fingerprint = hashlib.sha256(("%s\0%s" % (owner, command)).encode("utf-8")).hexdigest()
        with self._lock:
            jdir = self._dir(key)
            if jdir.exists():
                meta = self._load(key)
                if meta.get("owner") != owner or meta.get("fingerprint") != fingerprint:
                    raise JobError("conflict", "job key already used for a different request")
                self._refresh(key)
                return self._public(self._load(key))
            active = [m for m in self._all_meta() if m.get("state") in ACTIVE_STATES]
            if len(active) >= self.max_concurrent:
                raise JobError("quota", "agent job concurrency limit reached")
            if sum(1 for m in active if m.get("owner") == owner) >= self.max_per_owner:
                raise JobError("quota", "principal job concurrency limit reached")
            os.mkdir(str(jdir), 0o700)
            try:
                return self._spawn(key, command, owner, host_id, execution_timeout,
                                   retention_ttl, fingerprint)
            except BaseException:
                shutil.rmtree(str(jdir), ignore_errors=True)
                raise

    def _spawn(self, key, command, owner, host_id, execution_timeout, retention_ttl, fingerprint):
        jdir = self._dir(key)
        exit_file = str(jdir / "exit")
        out_fd = os.open(str(jdir / "stdout"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        err_fd = os.open(str(jdir / "stderr"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            proc = subprocess.Popen(
                ["/bin/sh", "-c", _WRAPPER, "drlink-job", command, exit_file],
                stdin=subprocess.PIPE, stdout=out_fd, stderr=err_fd, start_new_session=True,
                close_fds=True)
        finally:
            os.close(out_fd)
            os.close(err_fd)
        started = _now()
        meta = {
            "job_key": key, "owner": owner, "host_id": host_id, "state": "RUNNING",
            "fingerprint": fingerprint, "pid": proc.pid, "pgid": proc.pid,
            "pid_start_ticks": _pid_start_token(proc.pid), "started_at": started,
            "deadline_at": started + execution_timeout, "retention_ttl": retention_ttl,
            "finished_at": None, "exit_status": None, "signal": None, "reason": None,
            "stop_requested": False, "input_total": 0, "stdin_open": True,
        }
        self._procs[key] = proc
        self._stdin_open[key] = True
        self._save(meta)
        return self._public(meta)

    # ---- state machine -----------------------------------------------
    def _all_meta(self) -> list:
        out = []
        try:
            names = os.listdir(str(self.root))
        except OSError as exc:
            raise JobError(
                "recovery_required",
                "persisted Agent job state cannot be enumerated; refusing job admission",
            ) from exc
        for name in names:
            try:
                out.append(self._load(name))
            except JobError as exc:
                # A corrupt/stale record may still represent a live child. Do
                # not omit it from quota accounting or report a complete view.
                raise JobError(
                    "recovery_required",
                    "persisted Agent job metadata is unreadable; refusing job admission",
                ) from exc
        return out

    def _close_stdin(self, key: str) -> None:
        proc = self._procs.get(key)
        if proc is not None and proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError as exc:
                raise JobError(
                    "recovery_required",
                    "Agent job stdin closure could not be confirmed",
                ) from exc
        self._stdin_open[key] = False

    def _finalize(self, meta: dict, state: str, *, exit_status=None, sig=None, reason=None) -> dict:
        key = meta["job_key"]
        pgid = meta.get("pgid")
        if pgid:
            _signal_group(pgid, signal.SIGKILL)
        self._close_stdin(key)
        proc = self._procs.get(key)
        if proc is not None:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired as exc:
                raise JobError(
                    "recovery_required",
                    "Agent process exit could not be confirmed",
                ) from exc
            except OSError as exc:
                raise JobError(
                    "recovery_required",
                    "Agent process state could not be confirmed",
                ) from exc
            self._procs.pop(key, None)
        meta.update(state=state, exit_status=exit_status, signal=sig, reason=reason,
                    finished_at=_now(), stdin_open=False)
        self._save(meta)
        return meta

    def _terminate_tree(self, pgid: int, grace: float = KILL_GRACE_SECONDS) -> int:
        """TERM, wait up to ``grace``, then KILL; returns the signal that ended the group."""
        _signal_group(pgid, signal.SIGTERM)
        end = time.monotonic() + grace
        while time.monotonic() < end:
            if not _group_alive(pgid):
                return signal.SIGTERM
            time.sleep(0.02)
        _signal_group(pgid, signal.SIGKILL)
        end = time.monotonic() + 3
        while time.monotonic() < end and _group_alive(pgid):
            time.sleep(0.02)
        return signal.SIGKILL

    def _truncate_outputs(self, key: str) -> None:
        for name in ("stdout", "stderr"):
            path = self._dir(key) / name
            try:
                if path.stat().st_size > self.output_limit:
                    with open(path, "r+b") as fh:
                        fh.truncate(self.output_limit)
            except OSError as exc:
                raise JobError(
                    "recovery_required",
                    "Agent job output could not be bounded",
                ) from exc

    def _wrapper_alive(self, key: str, meta: dict) -> bool:
        proc = self._procs.get(key)
        if proc is not None:
            return proc.poll() is None
        try:
            token = _pid_start_token(meta["pid"])
        except (OSError, ValueError) as exc:
            raise JobError("recovery_required", "Agent process identity could not be confirmed") from exc
        return token is not None and token == meta.get("pid_start_ticks")

    def _read_exit(self, key: str) -> Optional[int]:
        try:
            return int((self._dir(key) / "exit").read_text().strip())
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            raise JobError(
                "recovery_required",
                "Agent job exit record could not be read or parsed",
            ) from exc

    def _refresh(self, key: str) -> dict:
        with self._lock:
            try:
                meta = self._load(key)
            except JobError:
                return {}
            if meta["state"] not in ACTIVE_STATES:
                return meta
            pgid = meta["pgid"]
            for name in ("stdout", "stderr"):
                try:
                    over = (self._dir(key) / name).stat().st_size > self.output_limit
                except OSError as exc:
                    try:
                        self._terminate_tree(pgid)
                    except OSError as stop_exc:
                        raise JobError(
                            "recovery_required",
                            "Agent output limit cannot be verified and process stop failed",
                        ) from stop_exc
                    raise JobError(
                        "recovery_required",
                        "Agent output limit cannot be verified",
                    ) from exc
                if over:
                    sig = self._terminate_tree(pgid)
                    self._truncate_outputs(key)
                    return self._finalize(meta, "OUTPUT_LIMIT", sig=int(sig), reason="output_limit")
            if _now() >= meta["deadline_at"]:
                sig = self._terminate_tree(pgid)
                return self._finalize(meta, "TIMEOUT", sig=int(sig), reason="execution_deadline")
            if self._wrapper_alive(key, meta):
                return meta
            code = self._read_exit(key)
            if code is not None:
                return self._finalize(meta, "DONE", exit_status=code)
            proc = self._procs.get(key)
            if proc is not None and proc.returncode is not None:
                rc = proc.returncode
                if rc < 0:
                    return self._finalize(meta, "DONE", sig=-rc, reason="wrapper_signaled")
                return self._finalize(meta, "DONE", exit_status=rc)
            return self._finalize(meta, "UNKNOWN", reason="outcome_unconfirmed")

    def _monitor_loop(self) -> None:
        while not self._stop_evt.wait(self._interval):
            try:
                with self._lock:
                    keys = [m["job_key"] for m in self._all_meta() if m.get("state") in ACTIVE_STATES]
                for key in keys:
                    with self._lock:
                        self._refresh(key)
                        self._notify_output_change(key)
            except Exception as exc:  # noqa: BLE001 - monitor must survive a bad job; keep it visible
                self.monitor_errors += 1
                self.last_monitor_error = "%s: %s" % (type(exc).__name__, exc)
                _LOG.error("job monitor iteration failed: %s", self.last_monitor_error)
                with self._lock:
                    for key in self._poll_waiters:
                        self._notify_pollers(key)

    # ---- poll / input / stop -----------------------------------------
    def _page(self, key: str, name: str, cursor) -> dict:
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise JobError("invalid", "cursor must be a non-negative integer")
        path = self._dir(key) / name
        try:
            size = min(path.stat().st_size, self.output_limit)
        except OSError:
            size = 0
        data = b""
        if cursor < size:
            with open(path, "rb") as fh:
                fh.seek(cursor)
                data = fh.read(min(self.page_limit, size - cursor))
        return {"data_b64": base64.b64encode(data).decode("ascii"),
                "next_cursor": cursor + len(data), "size": size, "truncated_before": 0}

    def poll(self, job_key, owner, *, stdout_cursor=0, stderr_cursor=0, wait_ms=0) -> dict:
        key = self._check_key(job_key)
        wait = max(0, min(int(wait_ms or 0), MAX_POLL_WAIT_MS)) / 1000.0
        end = time.monotonic() + wait
        waiter = None
        with self._lock:
            self._owned(key, owner)
            try:
                while True:
                    self._refresh(key)
                    meta = self._owned(key, owner)
                    out = self._page(key, "stdout", stdout_cursor)
                    err = self._page(key, "stderr", stderr_cursor)
                    remaining = end - time.monotonic()
                    if (meta["state"] in TERMINAL_STATES or out["data_b64"]
                            or err["data_b64"] or remaining <= 0):
                        break
                    if waiter is None:
                        waiter = self._poll_waiters.get(key)
                        if waiter is None:
                            waiter = {"condition": threading.Condition(self._lock),
                                      "count": 0, "sizes": (out["size"], err["size"])}
                            self._poll_waiters[key] = waiter
                        waiter["count"] += 1
                    # Monitor already enforces deadline/output limits. It
                    # signals output changes; durable state transitions
                    # signal in _save. Keep a bounded deadline and a fallback
                    # for a detached monitor, and recheck ownership on wake.
                    waiter["condition"].wait(
                        min(remaining, 0.05) if self._stop_evt.is_set() else remaining)
            finally:
                if waiter is not None:
                    waiter["count"] -= 1
                    if not waiter["count"]:
                        self._poll_waiters.pop(key, None)
        res = self._public(meta)
        res.update(stdout=out, stderr=err)
        return res

    def input(self, job_key, owner, *, data: bytes = b"", eof: bool = False) -> dict:
        key = self._check_key(job_key)
        with self._lock:
            meta = self._owned(key, owner)
            self._refresh(key)
            meta = self._owned(key, owner)
            proc = self._procs.get(key)
            if (meta["state"] not in ACTIVE_STATES or proc is None or proc.stdin is None
                    or not self._stdin_open.get(key)):
                raise JobError("closed", "job stdin is closed or unavailable")
            if not isinstance(data, (bytes, bytearray)):
                raise JobError("invalid", "input must be bytes")
            if len(data) > MAX_INPUT_CHUNK or meta["input_total"] + len(data) > MAX_INPUT_TOTAL:
                raise JobError("too_large", "input exceeds the bounded stdin quota")
            fd = proc.stdin.fileno()
            raw = bytes(data)
            os.set_blocking(fd, False)
            # Use one bounded native write when available; the compatibility
            # path has the same deadline and exact partial-byte accounting.
            written = 0
            status = 0
            try:
                receipt = write_bounded_input(fd, raw)
                if receipt is not None:
                    status, written = receipt
                else:
                    deadline = time.monotonic() + 5
                    while written < len(raw):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            status = 1
                            break
                        _, ready, _ = select.select([], [fd], [], min(.2, remaining))
                        if ready:
                            try:
                                n = os.write(fd, raw[written:written+4096])
                            except BlockingIOError as exc:
                                # Readiness can change before a nonblocking
                                # write. Retry only an explicit would-block.
                                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                                    raise
                                n = None
                            if n is None:
                                continue
                            if not n:
                                status = 2
                                break
                            written += n
            except BrokenPipeError:
                status = 3
            except (OSError, RuntimeError):
                # No fallback after an uncertain or failed native exchange.
                status = 2
            meta["input_total"] += written
            if status != 0:
                # A failed input must never invite blind replay or evade the
                # cumulative quota. Persist the accepted count and revoke
                # this stdin stream before returning the existing error.
                self._stdin_open[key] = False
                try:
                    self._close_stdin(key)
                finally:
                    # Logical revocation even if physical closure fails.
                    meta["stdin_open"] = False
                    self._save(meta)
                if status == 1:
                    raise JobError("timeout", "job stdin is not draining")
                if status == 3:
                    raise JobError("closed", "job closed its stdin")
                raise JobError("recovery_required", "job stdin write could not be confirmed")
            if eof:
                try:
                    self._close_stdin(key)
                except JobError:
                    # Preserve accepted input accounting, but do not claim
                    # that an unconfirmed EOF succeeded.
                    self._stdin_open[key] = False
                    self._save(meta)
                    raise
                meta["stdin_open"] = False
            try:
                self._save(meta)
            except BaseException:
                self._stdin_open[key] = False
                self._close_stdin(key)
                raise
            return self._public(meta)

    def stop(self, job_key, owner, *, grace_seconds: float = 5.0) -> dict:
        key = self._check_key(job_key)
        with self._lock:
            self._owned(key, owner)
            self._refresh(key)
            meta = self._owned(key, owner)
            if meta["state"] in TERMINAL_STATES:
                return self._public(meta)
            meta["stop_requested"] = True
            self._save(meta)
            grace = max(0.0, min(float(grace_seconds), 30.0))
            sig = self._terminate_tree(meta["pgid"], grace)
            self._truncate_outputs(key)
            return self._public(self._finalize(meta, "STOPPED", sig=int(sig), reason="stop_requested"))

    # ---- lifecycle ---------------------------------------------------
    def recover(self) -> dict:
        """Reconcile jobs left by a previous Agent process; never guess an outcome."""
        adopted, unknown, completed = [], [], []
        with self._lock:
            for meta in self._all_meta():
                if meta.get("state") not in ACTIVE_STATES:
                    continue
                key = meta["job_key"]
                try:
                    token = _pid_start_token(meta["pid"])
                except (OSError, ValueError) as exc:
                    raise JobError(
                        "recovery_required",
                        "Agent process identity could not be confirmed; recovery state is unchanged",
                    ) from exc
                if token is not None and token == meta.get("pid_start_ticks"):
                    meta["stdin_open"] = False
                    self._save(meta)
                    adopted.append(key)
                    continue
                code = self._read_exit(key) if token is None else None
                if code is not None:
                    self._finalize(meta, "DONE", exit_status=code)
                    completed.append(key)
                else:
                    self._finalize(meta, "UNKNOWN", reason="agent_restart_unconfirmed")
                    unknown.append(key)
        return {"adopted": sorted(adopted), "unknown": sorted(unknown), "completed": sorted(completed)}

    def reap_expired(self, now: Optional[float] = None) -> list:
        now = _now() if now is None else now
        removed = []
        with self._lock:
            for meta in self._all_meta():
                if meta.get("state") in ACTIVE_STATES or not meta.get("finished_at"):
                    continue
                if meta["finished_at"] + meta["retention_ttl"] <= now:
                    shutil.rmtree(str(self._dir(meta["job_key"])), ignore_errors=True)
                    removed.append(meta["job_key"])
        return sorted(removed)

    def detach(self) -> None:
        """Simulate/perform Agent exit: stop supervising without killing jobs."""
        self._stop_evt.set()
        with self._lock:
            for key in self._poll_waiters:
                self._notify_pollers(key)
        if self._monitor.is_alive():
            self._monitor.join(timeout=2)
        with self._lock:
            for key in list(self._procs):
                self._close_stdin(key)
            self._procs.clear()

    def shutdown_children(self) -> None:
        """Kill every still-active job of this root (tests/service shutdown) and stop monitoring."""
        self._stop_evt.set()
        with self._lock:
            for key in self._poll_waiters:
                self._notify_pollers(key)
        if self._monitor.is_alive():
            self._monitor.join(timeout=2)
        with self._lock:
            try:
                persisted = self._all_meta()
            except JobError:
                # Persisted state is untrusted, but locally owned process
                # handles still let shutdown clean up children safely.
                persisted = []
                _LOG.error("job shutdown could not enumerate persisted metadata")
            for meta in persisted:
                if meta.get("state") in ACTIVE_STATES:
                    _signal_group(meta["pgid"], signal.SIGKILL)
            remaining = {}
            for key, proc in list(self._procs.items()):
                # The persisted record may be unreadable; the locally created
                # process group is still authoritative for this supervisor.
                _signal_group(proc.pid, signal.SIGKILL)
                try:
                    self._close_stdin(key)
                except JobError:
                    _LOG.error("job shutdown could not confirm stdin closure")
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    _LOG.error("job shutdown could not reap process group %s before timeout", proc.pid)
                    remaining[key] = proc
                except OSError as exc:
                    _LOG.error("job shutdown could not confirm reaping process group %s: %s",
                               proc.pid, type(exc).__name__)
                    remaining[key] = proc
            self._procs = remaining

    def dispatch(self, op: str, args: dict) -> dict:
        """Execute one negotiated job operation; ownership/host come from the server, not the model."""
        if op == "job_capabilities":
            return capabilities(output_limit=self.output_limit, page_limit=self.page_limit,
                                max_execution_seconds=self.max_execution_seconds,
                                max_concurrent=self.max_concurrent)
        owner = args.get("owner")
        key = args.get("job_key")
        if op == "job_start":
            return self.start(key, args.get("command"), owner=owner, host_id=args.get("host_id"),
                              execution_timeout=args.get("execution_timeout"),
                              retention_ttl=args.get("retention_ttl", DEFAULT_RETENTION_TTL))
        if op == "job_poll":
            return self.poll(key, owner, stdout_cursor=args.get("stdout_cursor", 0),
                             stderr_cursor=args.get("stderr_cursor", 0),
                             wait_ms=args.get("wait_ms", 0))
        if op == "job_input":
            raw = args.get("data_b64") or ""
            try:
                data = base64.b64decode(raw, validate=True) if raw else b""
            except ValueError as exc:
                raise JobError("invalid", "data_b64 is not valid base64") from exc
            return self.input(key, owner, data=data, eof=bool(args.get("eof")))
        if op == "job_stop":
            return self.stop(key, owner, grace_seconds=args.get("grace_seconds", 5.0))
        raise JobError("invalid", "unsupported job operation")

    @staticmethod
    def _public(meta: dict) -> dict:
        return {
            "job_key": meta["job_key"], "state": meta["state"], "pid": meta.get("pid"),
            "pgid": meta.get("pgid"), "exit_status": meta.get("exit_status"),
            "signal": meta.get("signal"), "reason": meta.get("reason"),
            "started_at": meta.get("started_at"), "finished_at": meta.get("finished_at"),
            "deadline_at": meta.get("deadline_at"), "stdin_open": bool(meta.get("stdin_open")),
        }

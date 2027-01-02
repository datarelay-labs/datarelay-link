#!/usr/bin/env python3
"""Endpoint-side AI operation executor with fail-closed path and exec safety.

This module is installed on Data Relay Link clients. It is not an MCP server.
The server-side MCP Bridge dispatches authorized jobs here over the agent RPC.
"""
from __future__ import annotations

import base64
import contextlib
import binascii
import collections
import errno
import itertools
import json
import locale
import logging
import os
import queue
import random
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

from datetime import datetime, timezone, timedelta

from drlink_control_plane import (UEI_JOB_OVERHEAD_SECONDS, ControlPlaneError, path_allowed, path_refusal,
                                  validate_safe_path)
from drlink_agent_jobs import JOB_OPERATIONS, JobError, SystemdOwnerWatchdog, default_supervisor
from drlink_mcp_runtime import capture_process, open_native_file_ops


def _deadline_passed(deadline_at: Optional[str]) -> bool:
    text = str(deadline_at or "").strip()
    if not text:
        return False
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        deadline = datetime.fromisoformat(text)
    except ValueError:
        # An unreadable deadline must stop the job, never let it run unbounded.
        return True
    now = datetime.now(timezone.utc)
    if deadline.tzinfo is None:
        deadline = deadline.replace(tzinfo=timezone.utc)
    return now >= deadline

MAX_STDOUT_BYTES = 64 * 1024
MAX_STDERR_BYTES = 16 * 1024
MAX_FILE_BYTES = 1024 * 1024
# How long the result of a finished command is offered to a Server that does not answer.
COMPLETION_RETRY_SECONDS = 60.0
MAX_PROCESS_LIST_BYTES = 2 * MAX_FILE_BYTES
MAX_PROCESS_LIST_LINES = 200
DEFAULT_EXEC_TIMEOUT = 30


def _bound(data: bytes, limit: int) -> tuple[bytes, bool]:
    if data is None:
        return b"", False
    if len(data) <= limit:
        return data, False
    return data[:limit], True


class LocalFileNotFound(ControlPlaneError):
    """An already-authorized local file operand is absent, not denied."""


class LocalFileRefused(ControlPlaneError):
    """Why the file system kept an authorized operation from being done; never names a path."""


def _regular_file_stat(path: Path):
    # Call only after path authorization. Never classify permission errors,
    # directories, special files or symlinks as absent.
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise LocalFileNotFound("File does not exist") from None
    if not stat.S_ISREG(info.st_mode):
        raise ControlPlaneError("not a regular file")
    return info


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


def _open_regular_single_link(path: Path) -> int:
    """Open a regular, singly linked file without following links or blocking.

    The decision is made on the opened descriptor, so a file swapped for a
    FIFO/device/symlink after the path checks cannot stall or redirect the read,
    and a hard-link alias of a file outside the scope is refused.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ControlPlaneError("file cannot be opened safely") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ControlPlaneError("not a regular file")
        if info.st_nlink != 1:
            raise ControlPlaneError("hard-linked file denied")
        return fd
    except BaseException:
        os.close(fd)
        raise


def prepare_native_file_path(action, path, patterns):
    """Retain canonical Python policy; Rust receives only an authorized path."""
    if action in ("write_file", "upload_file"):
        raw = Path(path)
        if not path_allowed(str(raw), patterns):
            raise ControlPlaneError(path_refusal(str(raw)))
        dest_dir = Path(os.path.realpath(str(raw.parent)))
        target = dest_dir / raw.name
        # Recheck the actual lexical target, not a differently decoded alias.
        if not path_allowed(str(target), patterns):
            raise ControlPlaneError("path is outside allowed scope")
        if validate_safe_path(str(target), patterns) != target:
            raise ControlPlaneError("ambiguous write operand denied")
        return target
    resolved = validate_safe_path(path, patterns)
    if resolved.is_symlink() or Path(path).is_symlink():
        raise ControlPlaneError("symlink escape denied")
    return resolved


FILE_OWNER_ERROR = ("this account cannot keep the owner, group, access list, security label or attributes of the file; "
                    "nothing was written")


def _keep_attribute(old, attribute, new_fd):
    try:
        value = os.getxattr(old, attribute, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP):
            return
        raise ControlPlaneError(FILE_OWNER_ERROR) from None
    try:
        if value != _own_attribute(new_fd, attribute):
            os.setxattr(new_fd, attribute, value)
    except OSError:
        raise ControlPlaneError(FILE_OWNER_ERROR) from None


def _own_attribute(fd, attribute):
    try:
        return os.getxattr(fd, attribute)
    except OSError:
        return None


def keep_acl(dir_fd, name, new_fd):
    """Give the new file the access list of the old one.

    Without it the group bits, which are the mask of a list, would become what the
    owning group may do, and everybody named in the list would lose access.
    """
    if sys.platform.startswith("linux"):
        _keep_attribute("/proc/self/fd/%d/%s" % (dir_fd, name), "system.posix_acl_access", new_fd)


def keep_label(dir_fd, name, new_fd):
    """Give the new file the SELinux label and the user attributes of the old one, while it still belongs to this account.

    Without the label the service that reads the file may no longer do so.
    """
    if not sys.platform.startswith("linux"):
        return
    old = "/proc/self/fd/%d/%s" % (dir_fd, name)
    try:
        names = [item for item in os.listxattr(old, follow_symlinks=False) if item.startswith("user.")]
    except OSError as exc:
        if exc.errno != errno.ENOTSUP:
            raise ControlPlaneError(FILE_OWNER_ERROR) from None
        names = []
    if os.path.exists("/sys/fs/selinux/enforce"):  # a label has a meaning, and can be set, only there
        names.append("security.selinux")
    for attribute in names:
        _keep_attribute(old, attribute, new_fd)


def native_file_result(action, path, payload, status, data, truncated):
    if status == -2 and action in ("read_file","download_file","delete_file"):
        raise LocalFileNotFound("File does not exist")
    if status:
        reason = {-3:"file too large",-4:"not a regular file",
                  -5:"file or directory changed while validating operation",
                  -6:"hard-linked file denied",-7:"unsafe overwrite denied",
                  -8:FILE_OWNER_ERROR,-9:"no space is left for the file (disk or quota)",
                  -10:"the file system is read-only",-11:"the file name is too long",
                  -12:"the disk reported an input/output error"}.get(
                      status,"file cannot be opened safely")
        raise LocalFileRefused(reason)
    if action in ("read_file","download_file"):
        return {"path":str(path),"bytes":len(data),"truncated":truncated,"content_b64":_b64(data)}
    if action in ("write_file","upload_file"):
        return {"path":str(path),"bytes":len(payload)}
    return {"path":str(path),"deleted":True}


def native_file_action(native, action, path, patterns, data=b""):
    target = prepare_native_file_path(action,path,patterns)
    op = 1 if action in ("read_file","download_file") else 2 if action in ("write_file","upload_file") else 3
    status, output, truncated = native.operate(op,target,data)
    return native_file_result(action,target,data,status,output,truncated)


def read_file(path: str, patterns: list[str]) -> dict:
    native = open_native_file_ops()
    if native is not None:
        return native_file_action(native, "read_file", path, patterns)
    resolved = validate_safe_path(path, patterns)
    if resolved.is_symlink() or Path(path).is_symlink():
        raise ControlPlaneError("symlink escape denied")
    # Absent -> LocalFileNotFound; directories, special files and symlinks
    # stay ControlPlaneError (never classified as absent).
    _regular_file_stat(resolved)
    try:
        fd = _open_regular_single_link(resolved)
    except ControlPlaneError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            raise LocalFileNotFound("File does not exist") from None
        raise
    with os.fdopen(fd, "rb") as handle:
        if os.fstat(handle.fileno()).st_size > MAX_FILE_BYTES:
            raise ControlPlaneError("file too large")
        data = handle.read(MAX_FILE_BYTES + 1)
    text, truncated = _bound(data, MAX_FILE_BYTES)
    return {"path": str(resolved), "bytes": len(text), "truncated": truncated, "content_b64": _b64(text)}


def write_file(path: str, content: bytes, patterns: list[str]) -> dict:
    if not isinstance(content, (bytes, bytearray)):
        raise ControlPlaneError("content must be bytes")
    if len(content) > MAX_FILE_BYTES:
        raise ControlPlaneError("payload too large")
    native = open_native_file_ops()
    if native is not None:
        return native_file_action(native, "write_file", path, patterns, bytes(content))
    raw = Path(path)
    # Authorize the exact target, then the target as seen through its real
    # parent, before the filesystem is touched in any way. A directory scope
    # never authorizes a file the scope itself does not cover.
    if not path_allowed(str(raw), patterns):
        raise ControlPlaneError(path_refusal(str(raw)))
    dest_dir = Path(os.path.realpath(str(raw.parent)))
    if not path_allowed(str(dest_dir / raw.name), patterns):
        raise ControlPlaneError("path is outside allowed scope")
    dest_dir.mkdir(parents=True, exist_ok=True)
    if dest_dir.is_symlink():
        raise ControlPlaneError("symlink escape denied")
    dir_fd = os.open(str(dest_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                     | getattr(os, "O_CLOEXEC", 0))
    tmp_name = ".drlink-ai-" + raw.name + ".tmp"
    try:
        # Every later step is relative to the verified directory descriptor,
        # so swapping a path component cannot redirect the write.
        opened = os.fstat(dir_fd)
        on_disk = os.stat(str(dest_dir))
        if (opened.st_dev, opened.st_ino) != (on_disk.st_dev, on_disk.st_ino) \
                or Path(os.path.realpath(str(dest_dir))) != dest_dir:
            raise ControlPlaneError("directory changed while validating write")
        try:
            existing = os.stat(raw.name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None and (not stat.S_ISREG(existing.st_mode)
                                     or existing.st_nlink != 1):
            raise ControlPlaneError("unsafe overwrite denied")
        with contextlib.suppress(FileNotFoundError):
            # What a write that was cut off left behind. Anything else under this name stays and refuses,
            # also the file of a write that may still run: none runs as long as a minute.
            left = os.stat(tmp_name, dir_fd=dir_fd, follow_symlinks=False)
            if (stat.S_ISREG(left.st_mode) and left.st_nlink == 1 and left.st_uid == os.geteuid()
                    and time.time() - left.st_mtime > 60):
                os.unlink(tmp_name, dir_fd=dir_fd)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        try:
            try:
                view = memoryview(bytes(content))
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
                if existing is not None:
                    # Same file for everybody else: its owner, group and permissions stay.
                    keep_label(dir_fd, raw.name, fd)
                    own = os.fstat(fd)
                    if (own.st_uid, own.st_gid) != (existing.st_uid, existing.st_gid):
                        try:
                            os.fchown(fd, existing.st_uid, existing.st_gid)
                        except OSError:
                            raise ControlPlaneError(FILE_OWNER_ERROR) from None
                    os.fchmod(fd, existing.st_mode & 0o777)
                    keep_acl(dir_fd, raw.name, fd)
            finally:
                os.close(fd)
            if existing is not None:
                current = os.stat(raw.name, dir_fd=dir_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != (existing.st_dev, existing.st_ino):
                    raise ControlPlaneError("file changed while validating write")
            else:
                try:
                    os.stat(raw.name, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise ControlPlaneError("file appeared before creation")
            os.replace(tmp_name, raw.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        finally:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
    finally:
        os.close(dir_fd)
    return {"path": str(dest_dir / raw.name), "bytes": len(content)}


def delete_file(path: str, patterns: list[str]) -> dict:
    native = open_native_file_ops()
    if native is not None:
        return native_file_action(native, "delete_file", path, patterns)
    resolved = validate_safe_path(path, patterns)
    raw = Path(path)
    if raw.is_symlink() or resolved.is_symlink():
        raise ControlPlaneError("symlink escape denied")
    _regular_file_stat(resolved)
    try:
        resolved.unlink()
    except FileNotFoundError:
        raise LocalFileNotFound("File does not exist") from None
    return {"path": str(resolved), "deleted": True}


def exec_command(command: str, timeout: int) -> dict:
    timeout = int(timeout or DEFAULT_EXEC_TIMEOUT)
    if timeout < 1:
        timeout = 1
    start = time.monotonic()
    proc = subprocess.Popen(
        ["/bin/sh", "-c", command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    result = "ALLOW"
    native = capture_process(
        proc, input_data=None, timeout_seconds=timeout,
        stdout_limit=MAX_STDOUT_BYTES, stderr_limit=MAX_STDERR_BYTES,
    )
    if native is not None:
        stdout, stderr = native["stdout"], native["stderr"]
        code = native["exit_status"]
        out_trunc, err_trunc = native["stdout_truncated"], native["stderr_truncated"]
        if native["timed_out"]:
            result = "TIMEOUT"
    else:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            code = proc.returncode
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                proc.kill()
            stdout, stderr = proc.communicate()
            code = -9
            result = "TIMEOUT"
        stdout, out_trunc = _bound(stdout or b"", MAX_STDOUT_BYTES)
        stderr, err_trunc = _bound(stderr or b"", MAX_STDERR_BYTES)
    duration_ms = int((time.monotonic() - start) * 1000)
    out = stdout or b""
    err = stderr or b""
    return {
        "result": result if result == "TIMEOUT" else "ALLOW",
        "exit_status": code,
        "duration_ms": duration_ms,
        "stdout": out.decode("utf-8", "replace"),
        "stderr": err.decode("utf-8", "replace"),
        "stdout_truncated": out_trunc,
        "stderr_truncated": err_trunc,
        "fingerprint": _fingerprint(command),
    }


def _fingerprint(command: str) -> str:
    import hashlib

    return hashlib.sha256(command.encode("utf-8")).hexdigest()[:16]


def process_list_result(raw, truncated, *, encoding=None):
    """The first 200 lines, never a partial row, and whether that is all of them.

    ``total`` is the number of processes on the host; null when even that was not read to the end.
    """
    if truncated:
        # ps emits newline-delimited rows. A byte cap can cut a multibyte
        # character or a row; discard the incomplete tail before decoding.
        raw = raw[:raw.rfind(b"\n") + 1]
    lines = raw.decode(encoding or locale.getpreferredencoding(False)).splitlines()
    if truncated and len(lines) < MAX_PROCESS_LIST_LINES:
        raise ControlPlaneError("process list response too large")
    total = None if truncated else max(0, len(lines) - 1)  # without the heading
    more = truncated or len(lines) > MAX_PROCESS_LIST_LINES
    lines = lines[:MAX_PROCESS_LIST_LINES]
    result = {"lines": lines, "count": len(lines), "total": total, "truncated": more}
    if more:
        result["note"] = ("Not all processes are listed. A process that is not here may still run; "
                          "look for it by name with a command.")
    return result


def list_processes() -> dict:
    try:
        proc = subprocess.Popen(["ps", "-eo", "pid,user,comm"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        native = capture_process(proc, input_data=None, timeout_seconds=5,
                                 stdout_limit=MAX_PROCESS_LIST_BYTES,
                                 stderr_limit=0)
        if native is not None:
            if native["timed_out"] or native["exit_status"] != 0:
                raise ControlPlaneError("process list failed or timed out")
            return process_list_result(native["stdout"], native["stdout_truncated"])
        # Existing explicit rollback/unsupported platform path. The native
        # helper returns None only before taking ownership of child I/O.
        try:
            raw, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            # The fixed ps command is not a shell or process supervisor.
            # Preserve subprocess.check_output's kill-and-reap semantics.
            proc.kill()
            proc.communicate()
            raise
        if proc.returncode:
            raise ControlPlaneError("process list failed")
        raw, truncated = _bound(raw, MAX_PROCESS_LIST_BYTES)
        return process_list_result(raw, truncated)
    except Exception as exc:
        raise ControlPlaneError("process list failed: %s" % exc) from exc


def get_system_info() -> dict:
    uname = os.uname()
    return {
        "sysname": uname.sysname,
        "nodename": uname.nodename,
        "release": uname.release,
        "machine": uname.machine,
    }


def _dispatch_job(op: str, arguments: dict) -> dict:
    try:
        return default_supervisor().dispatch(op, arguments)
    except JobError as exc:
        raise ControlPlaneError("%s rejected: %s" % (op, exc.code)) from exc


def decode_file_content(arguments):
    content = arguments.get("content")
    if isinstance(content, (bytes, bytearray)):
        payload = bytes(content)
    elif isinstance(content, str) and arguments.get("encoding") == "base64":
        try:
            payload = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ControlPlaneError("content is not valid base64") from exc
    elif isinstance(content, str):
        payload = content.encode("utf-8")
    else:
        raise ControlPlaneError("content must be text or bytes")
    return payload


def execute_local(capability: str, arguments: dict, *, patterns: list[str], timeout: Optional[int]) -> dict:
    cap = capability
    if cap == "get_system_info":
        return get_system_info()
    if cap == "list_processes":
        return list_processes()
    if cap == "read_file":
        return read_file(arguments.get("path") or arguments.get("operand") or "", patterns)
    if cap in ("write_file", "upload_file"):
        payload = decode_file_content(arguments)
        return write_file(arguments.get("path") or "", payload, patterns)
    if cap == "delete_file":
        return delete_file(arguments.get("path") or arguments.get("operand") or "", patterns)
    if cap == "download_file":
        return read_file(arguments.get("path") or "", patterns)
    if cap == "exec":
        op = arguments.get("op")
        if op in JOB_OPERATIONS:
            # Negotiated job API carried under the existing exec grant. The command
            # travels as `job_command` so an Agent without this routing can never
            # mistake it for a plain synchronous exec payload.
            job_args = dict(arguments)
            job_args.pop("command", None)
            job_args.pop("operand", None)
            if "job_command" in job_args:
                job_args["command"] = job_args.pop("job_command")
            return _dispatch_job(op, job_args)
        return exec_command(arguments.get("command") or arguments.get("operand") or "", timeout or DEFAULT_EXEC_TIMEOUT)
    if cap in JOB_OPERATIONS:
        return _dispatch_job(cap, arguments)
    raise ControlPlaneError("unsupported local capability %s" % cap)


def _agent_post(url: str, token: str, body: dict, timeout: float = 10) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer %s" % token,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", "replace")
        try:
            return json.loads(payload)
        except Exception:
            raise ControlPlaneError("agent RPC HTTP %s" % exc.code) from exc


# Idle claim polls must not run at interactive rate. A busy poll stays short
# so a queued job is still picked up inside the MCP wait.
AI_AGENT_IDLE_POLL_SECONDS = 2.0
AI_AGENT_BUSY_POLL_SECONDS = 0.05
# A Server with too many claims at one moment refuses the next one before it does
# anything for it. That passes within a moment, so the Agent asks again soon, later each
# time and never at the same moment as the others. A pause as after a failure would
# keep a command that is already queued waiting for the whole of it.
AI_AGENT_REFUSED_FIRST_SECONDS = 0.1

# Held claim (AUD-21 step 2): the production Agent asks the Server to hold an
# empty claim for this long and answer the moment a job is queued. Idle load
# becomes about fleet_size / 25 requests per second instead of fleet_size / 2.
AI_AGENT_CLAIM_WAIT_MS = 25000
#: Hold of an account-bound claim: 100 idle Agents stay within 10 requests per second.
UEI_CLAIM_WAIT_MS = 10000
#: An Agent without an execution approval has nothing to claim, and that is what the Server
#: assumes of a silent one. It reads its approval every idle poll but repeats "none" this rarely.
UEI_UNAPPROVED_REPORT_SECONDS = 60.0
# The library default stays 0 (a plain poll) so existing callers and tests are
# unchanged; the production entry point below opts in.
DEFAULT_CLAIM_WAIT_MS = 0
# The request timeout sits this far above the hold: a client that gave up on a
# claim the Server then answers would strand the claimed job.
AI_AGENT_CLAIM_TIMEOUT_MARGIN_SECONDS = 10.0
# A held claim that came back empty after at least this share of its hold was
# honoured by the Server; a much faster empty answer means the Server did not
# hold (older Server, parked-claim cap), so fall back to the idle poll.
AI_AGENT_HOLD_HONOURED_FRACTION = 0.5


#: Longest wait of a follow-up for a launch that is still in progress.
LAUNCH_SETTLE_SECONDS = 5.0


SHORT_WORKERS = 8
SHORT_WORKERS_FOR_FOLLOW_UPS = 2
SHORT_WORKER_IDLE_SECONDS = 5.0  # shorter than the Server keeps an idle connection


def _renewable_worker_name(job_id):
    return 'drlink-renewable-attempt:%s' % job_id


#: What the signed management exchange tolerates between the clocks of both sides.
MAX_CLOCK_DIFFERENCE_SECONDS = 300


class _ClaimTime:
    """When a claimed job was granted, on the clocks of this host.

    A grant carries the time of the Server, and two machines never have the same time: compared
    with the local clock, every operation was refused on a host that was one second behind. The
    answer to a claim belongs to exactly one signed request, so the grant was made between sending
    that request and receiving its answer. From there only the monotonic clock counts.
    """
    def __init__(self, sent=None, sent_wall=None):
        self.received=time.monotonic()
        self.received_wall=datetime.now(timezone.utc)
        self.sent=self.received if sent is None else sent
        self.sent_wall=self.received_wall if sent_wall is None else sent_wall

    def local(self, issued, moment):
        """A time of the Server on the clock of this host."""
        return self.received_wall+(moment-issued)

    def deadline(self, issued, end, *, renewed):
        """Monotonic end of the authority; never later than on the Server.

        A command is held to the Server's own time by its renewals. For anything else the whole
        exchange counts as used, and one second more because `issued_at` has no fractions.
        """
        ahead=max(0,(self.sent_wall-issued).total_seconds()-1)
        behind=max(0,(issued-self.received_wall).total_seconds())
        if max(ahead,behind)>MAX_CLOCK_DIFFERENCE_SECONDS:
            raise ControlPlaneError('The clock of this Managed Host is %d minutes %s the DRLink Server. Set its time (NTP), '
                                    'then repeat the operation; nothing was started'
                                    % (max(ahead,behind)//60,'ahead of' if ahead else 'behind'))
        return (self.received if renewed else self.sent-1)+(end-issued).total_seconds()


#: A decision of the Server is acted on this soon, for a command and for everything else.
START_WITHIN_SECONDS = 8


def _assert_recent_decision(job):
    """An attempt can wait for a place on this host; meanwhile the Rule that allowed it may be gone."""
    claimed=job.get('claim_time')
    # Counted from the answer: the Server decides when it answers, and an idle host asks long before.
    if claimed is not None and time.monotonic()-claimed.received>START_WITHIN_SECONDS:
        raise ControlPlaneError('This Managed Host was busy for more than %d seconds, and the permission has to be decided again. '
                                'Nothing was done; repeat the request' % START_WITHIN_SECONDS)


def _server_moment(value):
    if not isinstance(value,str):raise ControlPlaneError('Invalid execution deadline')
    try:parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError:raise ControlPlaneError('Invalid execution deadline') from None
    if parsed.tzinfo is None:raise ControlPlaneError('Invalid execution deadline')
    return parsed


def _authority_deadline(job, grant, allowed, *, renewed=False):
    """Until when, on the monotonic clock, a claimed grant may be used."""
    issued=_server_moment(grant.get('issued_at'))
    end=min(_server_moment(job['deadline_at']),issued+timedelta(seconds=allowed))
    if grant.get('rule_expiry') is not None:end=min(end,_server_moment(grant['rule_expiry']))
    deadline=(job.get('claim_time') or _ClaimTime()).deadline(issued,end,renewed=renewed)
    if time.monotonic()>=deadline:
        raise ControlPlaneError('Execution authority expired')
    return deadline


def _local_deadline(job):
    """`deadline_at` of a job as this host's clock shows it; unchanged for a job without a granted time."""
    grant=job.get('execution')
    try:
        return job['claim_time'].local(_server_moment(grant['issued_at']),_server_moment(job['deadline_at'])).isoformat()
    except (KeyError,TypeError,AttributeError,ControlPlaneError):
        return job.get('deadline_at')


#: Why a command that was started has no ordinary end.
END_REASONS = {
    'output_limit':'The command was ended: it wrote more than 1 MiB to one output stream. Send large output to a file.',
    'authority_revoked':'The command was ended while it ran: its permission or approval was withdrawn or could not be renewed.',
    'authority_expired':'The command was ended at its time limit. Use job_start for a longer one.',
    'native_execution_deadline':'The command was ended at its time limit. Use job_start for a longer one.',
    'stop_requested':'The command was stopped on request.',
    'output_incomplete':'The command ended, but a process it started elsewhere still held its output. Output after that point is missing.',
    'native_launch_or_exit_unconfirmed':'It is not certain that the command ran: the launcher reported its exit status.',
}
END_UNCONFIRMED = 'The end of the command could not be confirmed. It may have run: check before you repeat it.'


class _RunningExecutionLease:
    """Process-local lease; no persisted monotonic timestamp survives restart.

    The supervisor's completed-check callback observes this state without
    network I/O. A late/ambiguous renewal never resurrects expired authority.
    """
    def __init__(self, root, job, grant, profile):
        from drlink_mcp_full_control import identity_digest
        self.root=root
        self.request={'job_id':job['id'],'attempt_id':job['attempt_id'],'claim_token':job['claim_token'],
                      'grant_digest':identity_digest(grant),'profile':profile,'sequence':0}
        self.boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.lock=threading.Lock()
        self.deadline=0.0
        self.next_check=0.0
        self.revoked=False
        self.inflight=False

    def valid(self):
        with self.lock:
            return not self.revoked and time.monotonic()<self.deadline

    def input_deadline(self):
        with self.lock:
            return 0.0 if self.revoked else self.deadline

    def due(self):
        with self.lock:
            return not self.revoked and not self.inflight and time.monotonic()>=self.next_check

    def revoke(self):
        with self.lock:self.revoked=True

    def renew(self):
        """Ask the Server to go on. No answer ends nothing while the last one still holds: the next check asks again."""
        import drlink_mgmt_sync as mgmt
        with self.lock:
            started=time.monotonic()
            previous=self.deadline
            if self.revoked or self.inflight or (self.request['sequence'] and started>=previous):
                self.revoked=True
                raise ControlPlaneError('Execution renewal expired')
            self.inflight=True
            request=dict(self.request,sequence=self.request['sequence']+1)
        try:
            if Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=self.boot:
                raise ControlPlaneError('Execution renewal boot changed')
            receipt=mgmt.renew_uei_running_job_on_server(root=self.root,request=request)
            with self.lock:
                # Subtract the entire request/response transit time, not just
                # processing time; a stale response cannot add authority.
                now=time.monotonic();end=started+receipt['ttl_ms']/1000
                if (self.revoked or receipt['state']!='active' or now>=end
                        or (previous and now>=previous)):
                    self.revoked=True
                    raise ControlPlaneError('Execution renewal revoked or expired')
                self.request=request
                self.deadline=end
                self.next_check=min(started+2,now+(end-now)/2)
        except (mgmt.MgmtUnavailableError,mgmt.MgmtNoAnswerError):
            with self.lock:
                now=time.monotonic()
                if self.revoked or now>=self.deadline:
                    self.revoked=True
                    raise
                self.next_check=now+min(.5,(self.deadline-now)/2)
        except BaseException:
            self.revoke()
            raise
        finally:
            with self.lock:self.inflight=False


class AgentLoop:
    """Poll the Server for authorized jobs and execute them locally on this host.

    Production transport uses enrolled management identity against the Server
    management URL (``/v1/ai-jobs/claim|complete``). Bearer token + MCP Bridge
    ``/agent/v1/*`` remains available for hermetic tests.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        stop_event: Optional[threading.Event] = None,
        *,
        agent_root: Optional[str] = None,
        wait_ms: Optional[int] = None,
        job_supervisor=None,
        require_account_bound=False,
        concurrent=False,
    ):
        # Commands and file operations of one host do not wait for each other.
        self._concurrent = bool(concurrent)
        self._setup_lock = threading.Lock()
        self._changing_files = {}  # path -> [lock, attempts that hold or want it]
        self._job_supervisor = job_supervisor
        # Only bounded transport-task handles; durable job identity, process
        # ownership, quotas and receipts remain in the existing supervisor.
        self._renewable_workers = set()
        self._short_workers = set()
        self._short_idle = 0
        self._short_ordinary = 0  # places in use by anything but reading, feeding and stopping jobs
        self._short_waiting = collections.deque()  # claimed, without a place yet
        self._short_jobs = queue.SimpleQueue()
        self._short_lock = threading.Lock()
        self.base_url = (base_url or "").rstrip("/")
        self.token = token or ""
        self.agent_root = agent_root
        self._account_bound_execution = bool(require_account_bound)
        self.stop_event = stop_event or threading.Event()
        if not self.token and not self.agent_root:
            raise ValueError("AgentLoop requires bearer token or agent_root")
        chosen = DEFAULT_CLAIM_WAIT_MS if wait_ms is None else wait_ms
        self.wait_ms = max(0, min(int(chosen or 0), AI_AGENT_CLAIM_WAIT_MS))
        self._claim_hold_ms = None  # hold of the last account-bound claim
        self._unapproved_reported = None  # when the Server last accepted "no approval"
        self._reported_claim = None  # the last failure in the journal, and when
        self._refused = 0  # claims in a row that a busy Server refused

    def _claim(self) -> list:
        if self.agent_root:
            import drlink_mgmt_sync as mgmt

            import drlink_v24_runtime as runtime
            # During source integration, an existing unconverted Agent keeps
            # its historical contract. The UEI migration gate will require the
            # new protocol globally before an integrated release. Presence of
            # the explicit approval field (even null) selects UEI irreversibly
            # for this process; it cannot fall back on a failed negotiation.
            state = runtime.load_client_state(self.agent_root, strict=True)
            if 'execution_identity' in state:
                self._account_bound_execution = True
            if not self._account_bound_execution:
                payload = mgmt.claim_ai_jobs_on_server(root=self.agent_root,limit=4,wait_ms=self.wait_ms)
                return list(payload.get('jobs') or [])
            try:
                profile = runtime.load_approved_agent_execution(self.agent_root)
                if profile is not None:
                    import drlink_mcp_full_control as full
                    for name in profile['accounts']:
                        full.approved_execution_account(profile,name)
            except (ControlPlaneError, OSError, ValueError, RuntimeError):
                profile = None
            except Exception:
                # No OS/provider, payload or account-resolution failure may
                # cause legacy service-account execution.
                profile = None
            worker='file-v1'
            if profile is not None:
                try:
                    if self._job_supervisor is None and Path(self.agent_root).resolve()==Path('/') and os.geteuid()==0:
                        self._job_supervisor=default_supervisor()
                    if (self._job_supervisor is not None and self._job_supervisor.native_short_ready()
                            and (Path(self.agent_root).resolve()!=Path('/') or self._job_supervisor.owner_watchdog_ready())):
                        worker=('native-job-v1' if self._job_supervisor.owner_watchdog_ready()
                                else 'native-short-v1')
                except (OSError,JobError,RuntimeError):
                    # Explicitly advertise only the approved file worker
                    # when the native command owner cannot be verified.
                    worker='file-v1'
            # A change of the local approval reaches the Server with the next
            # claim, so this hold is short, and without an approval there is none.
            self._claim_hold_ms = 0 if profile is None else min(self.wait_ms, UEI_CLAIM_WAIT_MS)
            reported, self._unapproved_reported = self._unapproved_reported, None
            if (profile is None and reported is not None
                    and time.monotonic() - reported < UEI_UNAPPROVED_REPORT_SECONDS):
                self._unapproved_reported = reported
                return []
            sent,sent_wall=time.monotonic(),datetime.now(timezone.utc)
            payload = mgmt.claim_ai_jobs_on_server(
                root=self.agent_root, limit=1, wait_ms=self._claim_hold_ms,
                execution={'version':1,'profile':profile,'worker':worker},
            )
            states={'file-v1':'file_ready','native-short-v1':'native_short_ready',
                    'native-job-v1':'native_job_ready'}
            expected=states[worker] if profile is not None else 'not_ready'
            if (payload.get('execution') != {'version':1,'state':expected}
                    or not isinstance(payload.get('jobs'),list) or len(payload['jobs'])>1
                    or (profile is None and payload['jobs'])):
                raise ControlPlaneError('Account-bound execution is not ready')
            if profile is None:
                self._unapproved_reported = time.monotonic()
            claim_time=_ClaimTime(sent,sent_wall)
            return [dict(job,claim_time=claim_time) for job in payload['jobs']]
        body = {"limit": 4}
        timeout = 10
        if self.wait_ms:
            body["wait_ms"] = self.wait_ms
            timeout = self.wait_ms / 1000.0 + AI_AGENT_CLAIM_TIMEOUT_MARGIN_SECONDS
        payload = _agent_post(self.base_url + "/agent/v1/claim", self.token, body, timeout=timeout)
        return list(payload.get("jobs") or [])

    def _complete(
        self,
        job_id: str,
        result: dict,
        *,
        claim_token: Optional[str] = None,
        attempt_id: Optional[str] = None,
    ) -> None:
        if self.agent_root:
            import drlink_mgmt_sync as mgmt

            response = mgmt.complete_ai_job_on_server(
                root=self.agent_root,
                job_id=job_id,
                result=result,
                claim_token=claim_token,
                attempt_id=attempt_id,
            )
            if not isinstance(response, dict) or response.get("ok") is not True:
                raise ControlPlaneError("Agent job completion was not acknowledged")
            return
        body = {"id": job_id, "result": result}
        if claim_token is not None:
            body["claim_token"] = claim_token
        if attempt_id is not None:
            body["attempt_id"] = attempt_id
        response = _agent_post(
            self.base_url + "/agent/v1/complete",
            self.token,
            body,
        )
        if not isinstance(response, dict) or response.get("ok") is not True:
            raise ControlPlaneError("Agent job completion was not acknowledged")

    @staticmethod
    def _transient_completion_failure(exc: Exception) -> bool:
        """Retry connectivity faults, never credentials, policy, or job state."""
        import urllib.error
        if isinstance(exc, urllib.error.HTTPError):
            return exc.code >= 500  # a gateway or the Server that restarts, not an answer about the job
        if isinstance(exc, (OSError, TimeoutError, ConnectionError)):
            return True
        # The signed management client wraps URL/network failures in its
        # operational exception; authorization failures share its parent.
        try:
            import drlink_mgmt_sync as mgmt
            if isinstance(exc, mgmt.MgmtAuthError):
                return False
            if isinstance(exc, mgmt.MgmtSyncError):
                cause = getattr(exc, "__cause__", None)
                return (cause.code >= 500 if isinstance(cause, urllib.error.HTTPError)
                        else isinstance(cause, (OSError, urllib.error.URLError)))
        except ImportError:
            return False
        return False

    def _complete_with_retry(self, job_id, result, *, claim_token=None,
                             attempt_id=None, deadline_at=None) -> None:
        """Retry delivery of the *same* result, never re-run the AI command.

        The server's signed claim_token/attempt_id owns the completion.
        Rejected/terminal outcomes are not retried; the server continues to
        enforce the job deadline and exactly-once execution state.
        """
        give_up = time.monotonic() + COMPLETION_RETRY_SECONDS
        for attempt in itertools.count():
            try:
                self._complete(
                    job_id, result,
                    claim_token=claim_token, attempt_id=attempt_id,
                )
                return
            except Exception as exc:
                if (time.monotonic() >= give_up or self.stop_event.is_set()
                        or _deadline_passed(deadline_at)
                        or not self._transient_completion_failure(exc)):
                    # Do not log result bodies, commands, tokens or sensitive
                    # transport details in the Agent's service journal.
                    import sys
                    print("WARNING: AI completion unacknowledged (%s)" %
                          type(exc).__name__, file=sys.stderr)
                    return
                if self.stop_event.wait(min(0.2 * 2 ** attempt, 5.0)):
                    return

    @contextlib.contextmanager
    def _file_turn(self,capability,path,deadline):
        """Two attempts that change the same file go one after the other; everything else runs side by side."""
        if capability not in ('write_file','upload_file','delete_file'):
            yield
            return
        # Another spelling of the same name may lead to the same file.
        key=os.path.join(os.path.realpath(os.path.dirname(path)),os.path.basename(path)).casefold()
        with self._short_lock:
            turn=self._changing_files.setdefault(key,[threading.Lock(),0]);turn[1]+=1
        try:
            if not turn[0].acquire(timeout=max(0,deadline-time.monotonic())):
                raise ControlPlaneError('Another operation on this file did not end in time')
            try:yield
            finally:turn[0].release()
        finally:
            with self._short_lock:
                turn[1]-=1
                if not turn[1]:del self._changing_files[key]

    def _execute_account_bound_operation(self,job):
        """The authenticated claim is the only input to the selected-account worker."""
        import hashlib
        import drlink_v24_runtime as runtime
        import drlink_mcp_full_control as full
        import drlink_mgmt_sync as mgmt
        from drlink_control_plane import posix_execution_path_allowed
        from frp_control_locks import ExclusiveFileLock
        grant=job.get('execution')
        keys={'version','principal','endpoint','client','enrollment','epoch','account','identity',
              'rule','references','capability','operand','patterns','arguments_digest','rule_expiry',
              'job_id','attempt_id','claim_token','deadline_at','issued_at'}
        renewable=isinstance(grant,dict) and 'execution_timeout' in grant
        continuation=isinstance(grant,dict) and 'continuation' in grant
        if renewable:keys.add('execution_timeout')
        if continuation:keys.add('continuation')
        if (not isinstance(grant,dict) or set(grant)!=keys or type(grant['version']) is not int
                or grant['version']!=1 or type(grant['epoch']) is not int or grant['epoch']<1
                or any(not isinstance(grant[k],str) or not grant[k] for k in ('principal','endpoint','client','enrollment'))
                or job.get('capability') not in full.FILE_ACTIONS | {'exec','get_system_info'}):
            raise ControlPlaneError('Missing or unsupported account-bound grant')
        if any(not isinstance(job.get(k),str) or not job[k] or grant.get(g)!=job[k]
               for k,g in (('id','job_id'),('attempt_id','attempt_id'),('claim_token','claim_token'),('deadline_at','deadline_at'),('capability','capability'))):
            raise ControlPlaneError('Execution attempt binding changed')
        args=job.get('arguments');patterns=job.get('patterns')
        if (not isinstance(args,dict) or not isinstance(patterns,list) or grant.get('patterns')!=patterns
                or grant.get('arguments_digest')!=hashlib.sha256(json.dumps(args,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()):
            raise ControlPlaneError('Execution argument binding changed')
        command=job['capability']=='exec'
        if continuation:
            if renewable or not command:
                raise ControlPlaneError('Invalid native job continuation')
            return self._execute_native_continuation(job,grant,args)
        if 'job_action' in args:
            raise ControlPlaneError('Missing native job continuation')
        duration=grant.get('execution_timeout',30)
        if (renewable and self._job_supervisor is not None and type(duration) is int
                and duration>self._job_supervisor.max_execution_seconds):
            raise ControlPlaneError('execution_timeout %d exceeds the limit of this Managed Host (%d seconds)'
                                    % (duration,self._job_supervisor.max_execution_seconds))
        if (renewable and (not command or type(duration) is not int or not 1<=duration<=86400
                           or args.get('execution_timeout')!=duration or job.get('timeout')!=duration
                           or self._job_supervisor is None or not self._job_supervisor.owner_watchdog_ready())
                or (not renewable and 'execution_timeout' in args)):
            raise ControlPlaneError('Account-bound renewable execution not ready or duration changed')
        if job['capability'] not in ('list_processes','get_system_info') and grant.get('operand')!=args.get('cwd' if command else 'path'):
            raise ControlPlaneError('Execution path binding changed')
        lease=None
        if command:
            # No transport I/O while the local setup transaction is held.
            initial_profile=runtime.load_approved_agent_execution(self.agent_root)
            if initial_profile is None:
                raise ControlPlaneError('Execution target or approval changed')
            lease=_RunningExecutionLease(self.agent_root,job,grant,initial_profile)
            lease.renew()
        path,_,_=runtime._read_protected_execution_state(self.agent_root)
        # Read and check the approval under the existing owner lock. The operation itself runs
        # after it: a slow one must not hold up a setup change, another operation or a stop.
        with self._setup_lock,ExclusiveFileLock(path.with_name('client-synchronize.lock'),timeout=2):
            _,state,machine=runtime._read_protected_execution_state(self.agent_root)
            profile=runtime.usable_execution_profile(state,machine,self.agent_root)
            if profile is None or grant.get('client')!=machine:
                raise ControlPlaneError('Execution target or approval changed')
            public=mgmt.MGMT.canonicalize_pubkey_from_private(mgmt._identity_key_path(self.agent_root))
            if grant.get('enrollment')!=hashlib.sha256(public.encode('utf-8')).hexdigest():
                raise ControlPlaneError('Execution enrollment changed')
            name=grant.get('account')
            if not isinstance(name,str) or name not in profile['accounts'] or (args.get('run_as') is not None and args['run_as']!=name):
                raise ControlPlaneError('Execution account not approved')
            if grant.get('identity')!={'generation':profile['generation'],'account_digest':full.identity_digest(profile['accounts'][name])}:
                raise ControlPlaneError('Execution approval changed')
            account=full.approved_execution_account(profile,name)
            if job['capability'] not in ('list_processes','get_system_info','exec') and not posix_execution_path_allowed(args.get('path'),[root.rstrip('/')+'/**' for root in account.roots]):
                raise ControlPlaneError('Execution path outside approved account roots')
            # The original immutable hard deadline is distinct from the
            # renewable short authority lease. Neither can extend the other.
            allowed=duration+(UEI_JOB_OVERHEAD_SECONDS if renewable else 0)
            deadline=_authority_deadline(job,grant,allowed,renewed=command)
            def approved():
                _,current_state,current_machine=runtime._read_protected_execution_state(self.agent_root)
                current_profile=runtime.usable_execution_profile(current_state,current_machine,self.agent_root)
                return (current_machine==machine and current_profile==profile
                        and full.approved_execution_account(current_profile,name)==account)
            supervisor=self._job_supervisor
            if command:
                if (supervisor is None or not supervisor.native_short_ready()
                        or (Path(self.agent_root).resolve()==Path('/') and not supervisor.owner_watchdog_ready())):
                    raise ControlPlaneError('Account-bound native command not ready')
                cwd=full.allowed_cwd(args.get('cwd',account.default_directory),patterns,account)
                if profile!=initial_profile or not lease.valid():
                    raise ControlPlaneError('Execution renewal expired or approval changed before launch')
                def current():
                    return lease.valid() and not self.stop_event.is_set() and approved()
                # Same durable JobSupervisor as Async Job, with owner-held
                # receipts and no inherited shell. Release the configuration lock
                # immediately after admission so local withdrawal can stop work.
                receipt=supervisor.start(job['id'],args.get('command'),owner=grant['principal'],host_id=machine,
                    execution_timeout=duration,account=account,cwd=cwd,patterns=patterns,
                    authority={'job_id':job['id'],'attempt_id':job['attempt_id'],'grant_digest':full.identity_digest(grant)},
                    authority_deadline=deadline,authority_check=current,launch_deadline=min(deadline,lease.deadline),
                    renewable=renewable,lease_deadline=lease.input_deadline)
        if job['capability']=='get_system_info':
            _assert_recent_decision(job)
            return get_system_info()
        if not command:
            with self._file_turn(job['capability'],str(args.get('path') or ''),deadline):
                _assert_recent_decision(job)
                return full.execute_account_file_action(account,job['capability'],args,patterns,timeout=min(30,max(.001,deadline-time.monotonic())),
                    authority_deadline=deadline,authority_check=approved)
        # Only the bounded synchronous command closes stdin immediately.
        # A renewable Job preserves the existing interactive input contract.
        if not renewable and receipt['state'] in ('STARTING','RUNNING'):
            try:supervisor.input(job['id'],grant['principal'],eof=True)
            except JobError as exc:
                if exc.code!='closed':raise
        output={'stdout':bytearray(),'stderr':bytearray()};cursors={'stdout':0,'stderr':0};confirmed=True
        try:
            while True:
                if self.stop_event.is_set():lease.revoke()
                if receipt['state'] in ('STARTING','RUNNING') and lease.due():
                    try:lease.renew()
                    except Exception:lease.revoke()
                receipt=supervisor.poll(job['id'],grant['principal'],stdout_cursor=cursors['stdout'],stderr_cursor=cursors['stderr'],wait_ms=100)
                for stream in output:
                    page=receipt[stream];output[stream].extend(base64.b64decode(page['data_b64'],validate=True));cursors[stream]=page['next_cursor']
                if receipt['state'] not in ('STARTING','RUNNING') and all(not receipt[s]['data_b64'] for s in output):break
                if time.monotonic()>deadline+6:
                    confirmed=False
                    break
        finally:
            lease.revoke()
        out,out_truncated=_bound(bytes(output['stdout']),MAX_STDOUT_BYTES)
        err,err_truncated=_bound(bytes(output['stderr']),MAX_STDERR_BYTES)
        state=receipt['state'] if confirmed else 'UNKNOWN'
        reason=receipt.get('reason') if confirmed else 'native_exit_unconfirmed'
        code=receipt['exit_status']
        if code is None and receipt.get('signal') is not None:code=-receipt['signal']
        result={'result':'ALLOW' if state=='DONE' else 'TIMEOUT' if state=='TIMEOUT' else 'DENY' if state=='STOPPED' else 'ERROR',
            'state':state,'exit_status':code,'stdout':out.decode('utf-8','replace'),'stderr':err.decode('utf-8','replace'),
            'stdout_truncated':out_truncated or state=='OUTPUT_LIMIT','stderr_truncated':err_truncated or state=='OUTPUT_LIMIT',
            'duration_ms':int(((receipt['finished_at'] or time.time())-receipt['started_at'])*1000),
            'fingerprint':_fingerprint(args['command'])}
        if reason or state!='DONE':
            result.update(reason=reason,**{'error' if state!='DONE' else 'notice':END_REASONS.get(reason,END_UNCONFIRMED)})
        return result

    def _execute_native_continuation(self,job,grant,args):
        import drlink_v24_runtime as runtime
        import drlink_mcp_full_control as full
        import drlink_mgmt_sync as mgmt
        import hashlib
        from frp_control_locks import ExclusiveFileLock
        binding=grant['continuation']
        if (not isinstance(binding,dict) or set(binding)!={'job_id','attempt_id','grant_digest'}
                or binding['job_id']!=args.get('parent_job_id') or not self._job_supervisor
                or not self._job_supervisor.owner_watchdog_ready()):
            raise ControlPlaneError('Native continuation unavailable')
        path,_,_=runtime._read_protected_execution_state(self.agent_root)
        with self._setup_lock,ExclusiveFileLock(path.with_name('client-synchronize.lock'),timeout=2):
            _,state,machine=runtime._read_protected_execution_state(self.agent_root)
            profile=runtime.usable_execution_profile(state,machine,self.agent_root)
            public=mgmt.MGMT.canonicalize_pubkey_from_private(mgmt._identity_key_path(self.agent_root))
            name=grant['account']
            if (not profile or machine!=grant['client']
                    or hashlib.sha256(public.encode('utf-8')).hexdigest()!=grant['enrollment']
                    or name not in profile['accounts']
                    or grant['identity']!={'generation':profile['generation'],'account_digest':full.identity_digest(profile['accounts'][name])}):
                raise ControlPlaneError('Native continuation approval changed')
            account=full.approved_execution_account(profile,name)
        # The original live authority predicate is checked by the supervisor
        # on every refresh. No new lease or command is launched here.
        deadline=_authority_deadline(job,grant,30)
        self._await_renewable_launch(binding['job_id'],args.get('job_action'),deadline)
        result=self._job_supervisor.continue_native(binding,grant['principal'],machine,name,
            account.approved_identity,args,deadline=deadline)
        return dict(result,result='ALLOW')

    def _await_renewable_launch(self,job_id,action,deadline):
        """A follow-up can overtake the start it refers to: both are claimed separately.

        Answering at once would report a job that is about to run as not found, or
        refuse its input and stop. Wait only while this Agent is still launching it.
        """
        deadline=min(deadline-1,time.monotonic()+LAUNCH_SETTLE_SECONDS)
        pending=(None,) if action=='job_poll' else (None,'STARTING')
        while (time.monotonic()<deadline and not self.stop_event.is_set()
               and any(worker.name==_renewable_worker_name(job_id) and worker.is_alive()
                       for worker in tuple(self._renewable_workers))
               and self._job_supervisor.launch_state(job_id) in pending):
            time.sleep(.05)

    def _run_attempt(self,job):
        # A distinct bounded transport task keeps signed renewals flowing
        # while the existing claim loop services other requests. It has no
        # authority to start another attempt or persist a second job record.
        from drlink_mgmt_sync import agent_management_transport
        try:
            with agent_management_transport():
                self._execute_claim(job)
        except Exception:
            self._complete_with_retry(job['id'],{'result':'ERROR','error':'Attempt transport unavailable'},
                claim_token=job.get('claim_token'),attempt_id=job.get('attempt_id'),deadline_at=_local_deadline(job))

    def run_once(self) -> int:
        self._renewable_workers={worker for worker in self._renewable_workers if worker.is_alive()}
        jobs=self._claim()
        for job in jobs:
            grant=job.get('execution')
            if self._account_bound_execution and isinstance(grant,dict) and 'execution_timeout' in grant:
                supervisor=self._job_supervisor
                if (supervisor is None or not supervisor.owner_watchdog_ready()
                        or len(self._renewable_workers)>=supervisor.max_concurrent):
                    self._complete_with_retry(job['id'],{'result':'DENY','error':'Renewable executor capacity unavailable'},
                        claim_token=job.get('claim_token'),attempt_id=job.get('attempt_id'),deadline_at=_local_deadline(job))
                    continue
                worker=threading.Thread(target=self._run_attempt,args=(job,),
                                        name=_renewable_worker_name(job['id']),daemon=True)
                worker.start()
                self._renewable_workers.add(worker)
            elif self._concurrent and self._account_bound_execution:
                self._hand_to_short_worker(job)
            else:
                self._execute_claim(job)
        return len(jobs)

    @staticmethod
    def _is_follow_up(job):
        grant=job.get('execution')
        return isinstance(grant,dict) and 'continuation' in grant

    def _hand_to_short_worker(self,job):
        """Start the attempt, or keep it until a place is free: the claim loop must go on, since only it
        receives the request that reads or stops a job."""
        with self._short_lock:
            self._short_waiting.append(job)
            self._short_workers={worker for worker in self._short_workers if worker.is_alive()}
            if len(self._short_workers)-self._short_idle>=SHORT_WORKERS:
                return
            job=self._next_short_attempt()
            if job is None:
                return
            if self._short_idle:
                self._short_idle-=1
                self._short_jobs.put(job)
            else:
                worker=threading.Thread(target=self._run_short_attempts,args=(job,),name='drlink-short-attempts',daemon=True)
                worker.start()
                self._short_workers.add(worker)

    def _next_short_attempt(self):
        """The waiting attempt that may use a free place, or None. The caller holds the lock.

        The last places are for reading, feeding and stopping jobs, and those come first.
        """
        if self.stop_event.is_set():
            return None
        for follow_up in (True,False):
            if not follow_up and self._short_ordinary>=SHORT_WORKERS-SHORT_WORKERS_FOR_FOLLOW_UPS:
                break
            job=next((job for job in self._short_waiting if self._is_follow_up(job)==follow_up),None)
            if job is not None:
                self._short_waiting.remove(job)
                self._short_ordinary+=not follow_up
                return job
        return None

    def _run_short_attempts(self,job):
        """One attempt after the other over one connection, until there is nothing to do for a moment."""
        from drlink_mgmt_sync import agent_management_transport
        with agent_management_transport():
            while True:
                try:self._execute_claim(job)
                except Exception:
                    # The attempt ends at its deadline on the Server; the next one is unaffected.
                    logging.getLogger("drlink.agent").warning("an attempt could not be reported")
                with self._short_lock:
                    self._short_ordinary-=not self._is_follow_up(job)
                    job=self._next_short_attempt()
                    if job is not None:
                        continue
                    self._short_idle+=1
                try:job=self._short_jobs.get(timeout=SHORT_WORKER_IDLE_SECONDS)
                except queue.Empty:
                    with self._short_lock:
                        if self._short_idle:
                            self._short_idle-=1
                            self._short_workers.discard(threading.current_thread())
                            return
                    job=self._short_jobs.get()  # handed over at the last moment

    def _execute_claim(self,job):
        job_id = job.get("id")
        claim_token = job.get("claim_token")
        attempt_id = job.get("attempt_id")
        deadline_at = _local_deadline(job)
        if _deadline_passed(deadline_at):
            result = {
                "result": "DENY",
                "error": "job deadline expired before execution",
            }
            self._complete_with_retry(
                job_id, result, claim_token=claim_token,
                attempt_id=attempt_id, deadline_at=deadline_at,
            )
            return
        try:
            if self._account_bound_execution:
                result = self._execute_account_bound_operation(job)
            elif 'execution' in job:
                raise ControlPlaneError('Account-bound grant cannot use legacy executor')
            else:
                result = execute_local(
                    job.get("capability") or "",job.get("arguments") or {},
                    patterns=job.get("patterns") or [],timeout=job.get("timeout"))
        except ControlPlaneError as exc:
            result = {"result": "DENY", "error": str(exc)}
        except Exception as exc:
            result = {"result": "ERROR", "error": str(exc)}
        self._complete_with_retry(
            job_id, result, claim_token=claim_token,
            attempt_id=attempt_id, deadline_at=deadline_at,
        )

    def run(self) -> None:
        try:
            if self.agent_root:
                from drlink_mgmt_sync import agent_management_transport
                with agent_management_transport():
                    self._run_loop()
            else:
                self._run_loop()
        finally:
            self.stop_event.set()
            deadline=time.monotonic()+18
            for worker in (*self._renewable_workers,*self._short_workers):
                worker.join(timeout=max(0,deadline-time.monotonic()))

    def _run_loop(self) -> None:
        from drlink_mcp_runtime import publish_runtime_metrics
        while not self.stop_event.is_set():
            found = 0
            failed = False
            started = time.monotonic()
            try:
                found = int(self.run_once() or 0)
                self._refused = 0
                self._reported_claim = None
            except Exception as exc:
                found = 0
                failed = True
                self._refused = self._refused + 1 if self._refused_as_busy(exc) else 0
                self._report_failed_claim(exc)
            publish_runtime_metrics()
            delay = self._next_delay(found, failed, time.monotonic() - started)
            if delay > 0:
                self.stop_event.wait(delay)

    def _report_failed_claim(self, exc) -> None:
        """One line in the journal when claims start to fail or fail for another reason, then one every ten minutes."""
        reason = type(exc).__name__
        if isinstance(exc, ControlPlaneError):
            text = str(exc).strip()
            reason += ": " + (text[6:].strip() if text.startswith("ERROR:") else text).splitlines()[0][:200]
        now = time.monotonic()
        known = self._reported_claim
        if known is not None and known[0] == reason and now - known[1] < 600:
            return
        self._reported_claim = (reason, now)
        print("WARNING: no AI work can be taken from the Server (%s)" % reason, file=sys.stderr, flush=True)

    @staticmethod
    def _refused_as_busy(exc) -> bool:
        """A Server with too many requests at one moment answers "busy", or closes the connection unanswered."""
        from drlink_mgmt_sync import MgmtNoAnswerError, MgmtUnavailableError
        return isinstance(exc, (MgmtUnavailableError, MgmtNoAnswerError))

    def _next_delay(self, found: int, failed: bool, claim_seconds: float) -> float:
        """Seconds to wait before the next claim."""
        if self._refused:
            longest = min(AI_AGENT_IDLE_POLL_SECONDS,
                          AI_AGENT_REFUSED_FIRST_SECONDS * 2 ** min(self._refused - 1, 10))
            return random.uniform(longest / 2, longest)
        if found:
            # With a held claim the next claim returns at once when more jobs are
            # queued and otherwise waits for work, so no pause is needed between
            # batches (it only delays queued jobs).
            return 0.0 if self.wait_ms else AI_AGENT_BUSY_POLL_SECONDS
        hold_ms = self.wait_ms if self._claim_hold_ms is None else self._claim_hold_ms
        if (
            hold_ms
            and not failed
            and claim_seconds >= (hold_ms / 1000.0) * AI_AGENT_HOLD_HONOURED_FRACTION
        ):
            # The Server held the claim for (about) the whole wait: ask again at once.
            return 0.0
        return AI_AGENT_IDLE_POLL_SECONDS


UEI_SECURITY_FLOOR = 2


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Data Relay Link AI agent (not an MCP server)")
    parser.add_argument(
        "--url",
        default=os.environ.get("DRLINK_MCP_URL", ""),
        help="Optional MCP Bridge base URL for bearer-token test mode",
    )
    parser.add_argument(
        "--token-file",
        default=os.environ.get("DRLINK_AI_AGENT_TOKEN_FILE", "/etc/drlink/ai-agent.token"),
    )
    parser.add_argument(
        "--agent-root",
        default=os.environ.get("DRLINK_AGENT_ROOT", ""),
        help="Agent filesystem root; when set, uses enrolled management identity",
    )
    args = parser.parse_args(argv)
    agent_root = str(args.agent_root or "").strip() or None
    token = os.environ.get("DRLINK_AI_AGENT_TOKEN") or ""
    if not token and args.token_file and os.path.isfile(args.token_file):
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
    # Production default: management identity on the enrolled Agent root.
    if not token:
        if agent_root is None:
            agent_root = "/"
        supervisor=None
        if os.environ.get("NOTIFY_SOCKET") or os.environ.get("WATCHDOG_USEC"):
            # The installed Linux unit must recover the existing owner before
            # READY. Older/manual unbound instances cannot advertise UEI Command.
            if Path(agent_root).resolve()!=Path('/'):
                raise SystemExit("ERROR: installed watchdog requires the native Agent root")
            supervisor=default_supervisor(owner_watchdog=SystemdOwnerWatchdog())
        AgentLoop(agent_root=agent_root, wait_ms=AI_AGENT_CLAIM_WAIT_MS,job_supervisor=supervisor,
                  require_account_bound=True,concurrent=True).run()
        return
    if not args.url:
        raise SystemExit("ERROR: bearer-token mode requires --url / DRLINK_MCP_URL")
    AgentLoop(args.url, token, agent_root=None, wait_ms=AI_AGENT_CLAIM_WAIT_MS).run()


if __name__ == "__main__":
    main()

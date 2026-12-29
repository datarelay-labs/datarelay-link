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
import contextlib
import hashlib
import json
import logging
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import threading
import time
import uuid
import stat
import sys
from pathlib import Path
from typing import Dict, Optional

from drlink_mcp_runtime import drain_process, free_process_watch

_LOG = logging.getLogger("drlink.agent.jobs")
_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ACTIVE_STATES = ("STARTING", "RUNNING")
TERMINAL_STATES = ("DONE", "TIMEOUT", "STOPPED", "OUTPUT_LIMIT", "UNKNOWN")
MAX_COMMAND_BYTES = 64 * 1024
MAX_INPUT_CHUNK = 64 * 1024
MAX_INPUT_TOTAL = 1024 * 1024
INPUT_SECONDS = 5.0  # for a command to read one input
MAX_POLL_WAIT_MS = 5000
DEFAULT_RETENTION_TTL = 3600
MAX_RETENTION_TTL = 86400
KILL_GRACE_SECONDS = 1.0
NATIVE_OWNER_UNIT = "drlink-ai-agent.service"
NATIVE_OWNER_WATCHDOG_SECONDS = 6
NATIVE_OWNER_SWEEP_SECONDS = 2
NATIVE_QUICK_SECONDS = 0.3  # nearly every unit and its output end within this time
NATIVE_OUTPUT_SETTLE_SECONDS = 1.0  # for the end of the output after the unit has ended
NATIVE_STOP_AGAIN_SECONDS = 1.0


class SystemdOwnerWatchdog:
    """The existing Agent main process is the sole native workload owner.

    No separate heartbeat worker: only a completed, bounded supervisor scan
    can notify systemd. An unverified owner cannot admit a bound command.
    """

    def __init__(self, unit=NATIVE_OWNER_UNIT, *, parent_pid=None):
        if (not sys.platform.startswith("linux") or os.geteuid()!=0
                or not re.fullmatch(r"[A-Za-z0-9_.@-]+\.service",unit)):
            raise JobError("configuration","Native owner systemd context unavailable")
        self.unit=unit
        self.pid=os.getpid() if parent_pid is None else parent_pid
        if parent_pid is not None and (type(parent_pid) is not int or parent_pid<=1 or parent_pid!=os.getppid()):
            raise JobError("configuration","Native owner parent identity unavailable")
        self.parent_owned=parent_pid is not None
        self.pid_start=_pid_start_token(self.pid)
        self.invocation=os.environ.get("INVOCATION_ID","")
        address=os.environ.get("NOTIFY_SOCKET","")
        if (not self.pid_start or not re.fullmatch("[0-9a-f]{32}",self.invocation)
                or (self.parent_owned and address)
                or (not self.parent_owned and (not address.startswith(("/","@")) or len(address.encode())>107))
                or os.environ.get("WATCHDOG_USEC")!=str(NATIVE_OWNER_WATCHDOG_SECONDS*1000000)
                or os.environ.get("WATCHDOG_PID",str(self.pid))!=str(self.pid)):
            raise JobError("configuration","Native owner watchdog context invalid")
        self.address="\0"+address[1:] if address.startswith("@") else address
        self.last=0.0
        self.ready=False
        self.verify(activating=True)

    def verify(self,*,activating=False):
        try:
            result=subprocess.run(["/usr/bin/systemctl","show",self.unit,"--no-pager",
                "-p","Id,MainPID,InvocationID,WatchdogUSec,NotifyAccess,Type,ActiveState"],
                capture_output=True,text=True,timeout=2,check=True)
            fields=dict(line.split("=",1) for line in result.stdout.splitlines() if "=" in line)
            if (fields.get("Id")!=self.unit or fields.get("MainPID")!=str(self.pid)
                    or fields.get("InvocationID")!=self.invocation
                    or fields.get("WatchdogUSec")!="6s" or fields.get("NotifyAccess")!="main"
                    or fields.get("Type")!="notify"
                    or fields.get("ActiveState") not in (("activating","active") if activating else ("active",))
                    or (self.parent_owned and os.getppid()!=self.pid)
                    or _pid_start_token(self.pid)!=self.pid_start):
                raise ValueError("owner identity or watchdog settings changed")
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            raise JobError("configuration","Native owner service identity not verified") from exc

    def _notify(self,message):
        if self.parent_owned:
            raise JobError("configuration","Only the native main process can notify systemd")
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
            sock.settimeout(.2)
            sock.sendto(message,self.address)
        self.last=time.monotonic()

    def activate(self):
        self.verify(activating=True)
        self._notify(b"READY=1\nWATCHDOG=1")
        # READY notification is asynchronous. Observe the actual unit before
        # allowing any dependent native job to bind to it.
        deadline=time.monotonic()+2
        while True:
            try:
                self.verify()
                break
            except JobError:
                if time.monotonic()>=deadline:raise
                time.sleep(.025)
        self.ready=True

    def fresh(self):
        return self.ready and 0<=time.monotonic()-self.last<NATIVE_OWNER_WATCHDOG_SECONDS

    def completed_sweep(self,started):
        now=time.monotonic()
        if (self.fresh() and 0<=now-started<=NATIVE_OWNER_SWEEP_SECONDS
                and now-self.last>=1):
            self._notify(b"WATCHDOG=1")

    def binding(self):
        if not self.fresh():
            raise JobError("recovery_required","Native owner watchdog not current")
        self.verify()
        return {"unit":self.unit,"invocation":self.invocation,"pid":self.pid,"pid_start":self.pid_start}

class ParentOwnerWatchdog(SystemdOwnerWatchdog):
    """Control adapter proves completed sweeps; only its verified Rust parent
    can send systemd READY/WATCHDOG. No independent heartbeat or shared token.
    """
    def __init__(self, unit, parent_pid):
        super().__init__(unit,parent_pid=parent_pid)
        self._proof=(0,0.0)

    def activate(self):
        self.verify(activating=True)
        self.last=time.monotonic()
        self.ready=True

    def fresh(self):
        sequence,completed=self._proof
        return (self.ready and sequence>0 and os.getppid()==self.pid
                and 0<=time.monotonic()-completed<NATIVE_OWNER_WATCHDOG_SECONDS
                and _pid_start_token(self.pid)==self.pid_start)

    def completed_sweep(self,started):
        now=time.monotonic()
        sequence,completed=self._proof
        # Once expired, never revive a previously stalled owner. A new
        # systemd invocation and recovery are required.
        if (self.ready and os.getppid()==self.pid and
                0<=now-(completed or self.last)<NATIVE_OWNER_WATCHDOG_SECONDS
                and 0<=now-started<=NATIVE_OWNER_SWEEP_SECONDS and
                _pid_start_token(self.pid)==self.pid_start):
            self._proof=(sequence+1,now)

    def proof(self,peer_pid):
        if peer_pid!=self.pid or not self.fresh():
            raise JobError("recovery_required","Native owner sweep not current")
        sequence,completed=self._proof
        age=time.monotonic()-completed
        if not 0<=age<=NATIVE_OWNER_SWEEP_SECONDS:
            raise JobError("recovery_required","Native owner sweep too old")
        return {"sequence":sequence,"owner_pid":self.pid,"invocation":self.invocation,
                "age_ms":int(age*1000)}


_WRAPPER = ('/bin/sh -c "$1"; rc=$?; printf %s "$rc" > "$2.tmp" '
            '&& mv "$2.tmp" "$2"; exit "$rc"')


# Runs as the selected account: it verifies its owner, its actual OS identity
# and the latest permissible start, collects its standard streams from the
# owner, and only then executes the workload.
_NATIVE_GUARD = """import array,base64,json,os,socket,sys,time
deadline,uid,gid,groups=sys.argv[1:5]
cwd,mode,payload,env,pid,started,streams=json.loads(base64.b64decode("".join(sys.argv[5:])))
raw=lambda text: text.encode("utf-8","surrogateescape")
def owner_current():
 if not pid: return True
 try:
  with open("/proc/"+pid+"/stat") as f: fields=f.read().rsplit(")",1)[1].split()
  return fields[0] not in ("Z","X") and fields[19]==started
 except (OSError,ValueError,IndexError): return False
def current():
 return (owner_current() and time.monotonic()<float(deadline) and os.getuid()==int(uid)
  and os.getgid()==int(gid) and sorted(set(os.getgroups())|{os.getgid()})==json.loads(groups)
  and os.getcwdb()==raw(cwd))
if not current(): sys.exit(125)
fds=array.array("i")
try:
 with socket.socket(socket.AF_UNIX) as owner:
  owner.settimeout(5)
  owner.connect(chr(0)+streams)
  for level,kind,data in owner.recvmsg(1,socket.CMSG_LEN(12))[1]:
   if (level,kind)==(socket.SOL_SOCKET,socket.SCM_RIGHTS): fds.frombytes(data[:12])
  if len(fds)!=3 or not current(): sys.exit(125)
  owner.send(b"1")
except OSError: sys.exit(125)
for target,fd in enumerate(fds):
 os.dup2(fd,target);os.close(fd)
argv=[raw(a) for a in (payload if mode=="argv" else ["/bin/sh","-c",payload])]
os.execvpe(argv[0],argv,{raw(k):raw(v) for k,v in env.items()})
"""
_NATIVE_PAYLOAD_CHUNK = 65536


def native_launch_argv(unit, nonce, account, groups, cwd, workload, streams, *, runtime_limit,
                       start_deadline, owner_binding=None):
    """systemd-run command line that works on every supported systemd (239 and newer).

    Releases before 254 have no --expand-environment=no: their service manager
    would replace $NAME in the arguments. Everything taken from the request
    therefore travels encoded, so no argument contains a dollar sign.

    The service manager never handles the standard streams. SELinux on Enterprise
    Linux 9 refuses both ways it could: --pipe sends descriptors over D-Bus
    ("Connection reset by peer"), and it may not open a named pipe. The command
    collects them from _NativeStdio. RemainAfterExit is a unit property because newer
    releases refuse the --remain-after-exit option together with --wait.
    """
    mode, payload = workload
    encoded = base64.b64encode(json.dumps([
        cwd, mode, payload, account.environment(),
        str(owner_binding["pid"]) if owner_binding else "",
        owner_binding["pid_start"] if owner_binding else "", streams,
    ]).encode("ascii")).decode("ascii")
    chunks = [encoded[i:i + _NATIVE_PAYLOAD_CHUNK] for i in range(0, len(encoded), _NATIVE_PAYLOAD_CHUNK)]
    dependencies = [] if owner_binding is None else [
        '--property=BindsTo=' + owner_binding['unit'], '--property=After=' + owner_binding['unit']]
    return ['/usr/bin/systemd-run', '--quiet', '--no-ask-password', '--unit=' + unit, *dependencies,
            '--description=DataRelay UEI ' + nonce, '--wait', '--property=RemainAfterExit=yes',
            '--property=StandardInput=null', '--property=StandardOutput=null', '--property=StandardError=null',
            '--property=Type=exec', '--property=KillMode=control-group',
            '--property=Delegate=no', '--property=SendSIGKILL=yes', '--property=TimeoutStopSec=1s',
            '--property=TimeoutStartSec=1s', '--property=RuntimeMaxSec=%.3fs' % runtime_limit,
            '--property=User=' + account.name, '--property=Group=' + str(account.gid), '--working-directory=' + cwd,
            '/usr/bin/python3', '-I', '-c', _NATIVE_GUARD, str(start_deadline),
            str(account.uid), str(account.gid), json.dumps(groups), *chunks]


class _NativeStdio:
    """The three pipes of one native submission and their handover to its command.

    The command's ends stay here until the command itself asks for them, so its
    output cannot end and its input cannot be lost before it runs. Only a process
    of the selected account inside the exact transient unit receives them.
    """
    def __init__(self, unit, uid):
        self.name = 'drlink-uei-stdio-' + uuid.uuid4().hex
        self._unit, self._uid = unit, uid
        self._cancelled = threading.Event()
        self.handed = threading.Event()  # nobody asks for the streams any more
        self.started = False  # the command itself follows; what it exits with is its own
        ends = []
        self._listener = socket.socket(socket.AF_UNIX)
        try:
            self._listener.bind('\0' + self.name)
            self._listener.listen(8)
            for _ in range(3):
                ends.append(os.pipe())
        except BaseException:
            self._listener.close()
            for pair in ends:
                for fd in pair:
                    os.close(fd)
            raise
        (command_in, stdin), (stdout, command_out), (stderr, command_err) = ends
        self._command_ends = (command_in, command_out, command_err)
        self.stdin = os.fdopen(stdin, 'wb', 0)
        self.stdout, self.stderr = os.fdopen(stdout, 'rb', 0), os.fdopen(stderr, 'rb', 0)

    @property
    def launcher_stderr(self):
        """systemd-run reports its own launch errors through the command's stderr."""
        return self._command_ends[2]

    def _is_command(self, peer):
        pid, uid, _gid = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        try:
            groups = Path('/proc/%d/cgroup' % pid).read_text(encoding='utf-8').splitlines()
        except (OSError, UnicodeError):
            return False
        return uid == self._uid and any(line.endswith('/' + self._unit) for line in groups)

    def hand_over(self, timeout):
        """Give the command its ends; returns after that, on cancel() or on timeout."""
        end = time.monotonic() + timeout
        try:
            while not self._cancelled.is_set() and time.monotonic() < end:
                if not select.select([self._listener], [], [], 0.1)[0]:
                    continue
                peer, _address = self._listener.accept()
                with peer:
                    if self._is_command(peer):
                        peer.settimeout(2)
                        peer.sendmsg([b'\0'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                struct.pack('3i', *self._command_ends))])
                        with contextlib.suppress(OSError):
                            self.started = peer.recv(1) == b'1'
                        return
        finally:
            self.handed.set()
            self._listener.close()
            ends, self._command_ends = self._command_ends, ()
            for fd in ends:
                os.close(fd)

    def cancel(self):
        self._cancelled.set()

    def abandon(self):
        """No command and no reader will follow: close every end."""
        self.cancel()
        self.hand_over(0)
        for stream in (self.stdin, self.stdout, self.stderr):
            stream.close()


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


def default_supervisor(*,owner_watchdog=None) -> "JobSupervisor":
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
            try:
                sup.recover()
                if owner_watchdog is not None:
                    sup.attach_owner_watchdog(owner_watchdog)
            except BaseException:
                sup.detach()
                raise
            _default_supervisor = sup
        elif owner_watchdog is not None and _default_supervisor._owner_watchdog is not owner_watchdog:
            raise JobError("configuration","Native owner watchdog already initialized differently")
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


def _output_total(path, limit: int) -> int:
    """Bytes a stream has produced. A file that keeps the latest output ends with the total once it has wrapped."""
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        return size if size <= limit else int.from_bytes(os.pread(fh.fileno(), 8, limit), "big")


class _NativeOutputSpool:
    """One bounded pipe drain per native submission; no policy or job authority.

    The workload receives only pipes, never a writable spool file descriptor.
    Even when the monitor or this drain stalls, disk growth is bounded by the
    prefix limit and backpressure by the kernel pipe capacity.
    """
    def __init__(self,proc,out_fd,err_fd,limit,timeout,stdio=None,keep_latest=False):
        self.keep_latest=keep_latest
        self.lock=threading.Lock()  # a reader never sees half of a wrapped write
        self.proc=proc
        self.stdio=stdio
        self.fds=(out_fd,err_fd)
        self.limit=limit
        self.timeout=timeout
        self.sizes=[0,0]
        self.overflow=threading.Event()
        self.cut=threading.Event()
        self.done=threading.Event()
        self.complete=True
        self.error=None
        self.storage_error=False
        self.thread=threading.Thread(target=self._run,name='drlink-native-output',daemon=True)

    def _append_latest(self,index,data):
        view=memoryview(data)[-self.limit:]
        with self.lock:
            total=self.sizes[index]+len(data)-len(view)
            while view:
                offset=total%self.limit
                written=os.pwrite(self.fds[index],view[:self.limit-offset],offset)
                if written<=0:raise OSError('Native output write made no progress')
                total+=written
                view=view[written:]
            if total>self.limit:os.pwrite(self.fds[index],total.to_bytes(8,'big'),self.limit)
            self.sizes[index]=total

    def _append(self,index,data):
        try:
            if self.keep_latest:
                self._append_latest(index,data)
                return
            available=max(0,self.limit-self.sizes[index])
            if len(data)>available:
                self.overflow.set()
            prefix=memoryview(data)[:available]
            while prefix:
                written=os.write(self.fds[index],prefix)
                if written<=0:raise OSError('Native output write made no progress')
                self.sizes[index]+=written
                prefix=prefix[written:]
        except OSError:
            self.storage_error=True
            raise

    def _drain(self):
        """Read to the end of both streams; False when somebody still held them and the rest was given up."""
        end=time.monotonic()+self.timeout
        sinks={'on_stdout':lambda data:self._append(0,data),'on_stderr':lambda data:self._append(1,data)}
        # Only output and the end of the launcher wake this thread while the unit runs.
        status=drain_process(self.proc,timeout_seconds=self.timeout,**sinks)
        if status is None:return self._fallback(end)
        while status:
            # One more look after the cut: a reader that came late still finds all that was written.
            last=self.cut.is_set() or time.monotonic()>=end
            status=drain_process(self.proc,timeout_seconds=.2,wait_for_eof=True,**sinks)
            if last:break
        return status==0

    def _fallback(self,end):
        # Select before consuming bytes; never fall back after native I/O.
        streams={self.proc.stdout.fileno():0,self.proc.stderr.fileno():1}
        for fd in streams:os.set_blocking(fd,False)
        while streams:
            last=self.cut.is_set() or time.monotonic()>=end
            ready,_,_=select.select(list(streams),[],[],.2)
            for fd in ready:
                try:data=os.read(fd,65536)
                except BlockingIOError:data=None
                if data is None:continue  # readiness raced another kernel event
                if data:self._append(streams[fd],data)
                else:del streams[fd]
            if last:break
        return not streams

    def _run(self):
        try:
            if self.stdio is not None:self.stdio.hand_over(self.timeout)
            self.complete=self._drain()
            try:
                for fd in self.fds:os.fsync(fd)
            except OSError:
                self.storage_error=True
                raise
        except BaseException as exc:
            self.error=type(exc).__name__
        finally:
            try:free_process_watch(self.proc)
            except Exception:self.error=self.error or 'watch_cleanup'
            for stream in (self.proc.stdout,self.proc.stderr):
                try:stream.close()
                except OSError:self.error=self.error or 'pipe_close'
            for fd in self.fds:
                try:os.close(fd)
                except OSError:
                    self.storage_error=True
                    self.error=self.error or 'output_close'
            self.done.set()

    def cancel(self):
        if self.stdio is not None:self.stdio.cancel()

    def settled(self,ended,wait):
        """The unit has ended, so nobody will ask for the streams any more; True once they are read.

        A process that the command moved out of its unit can hold them open for as long as it runs.
        Its output does not belong to the job: what was read until now stays, the rest is given up.
        """
        self.cancel()
        if not self.done.wait(wait) and time.monotonic()-ended>=NATIVE_OUTPUT_SETTLE_SECONDS:
            self.cut.set()
            self.end_launcher()
        return self.done.is_set()

    def end_launcher(self):
        # Not Popen.kill(): it would collect the exit status that the reader watches.
        if self.proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):os.kill(self.proc.pid,signal.SIGKILL)


class JobSupervisor:
    def __init__(self, root: str, *, max_concurrent: int = 8, max_per_owner: Optional[int] = None,
                 output_limit: int = 1024 * 1024, page_limit: int = 64 * 1024,
                 max_execution_seconds: int = 24 * 3600, monitor_interval: float = 0.1,
                 keep_latest_output: bool = False):
        self.root = Path(root).absolute()
        if self.root.is_symlink():
            raise JobError("configuration","Job state root cannot be a symbolic link")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.max_concurrent = int(max_concurrent)
        self.max_per_owner = int(max_per_owner if max_per_owner is not None else max_concurrent)
        self.output_limit = int(output_limit)
        # More output than the limit ends the job, or only its oldest part is dropped.
        self.keep_latest_output = bool(keep_latest_output)
        self.page_limit = int(page_limit)
        self.max_execution_seconds = int(max_execution_seconds)
        self._lock = threading.RLock()
        self._input_wait = threading.Condition(self._lock)
        self._input_active = set()
        self._terminal_records = {}
        # One condition per currently observed job, shared by its long polls.
        self._poll_waiters = {}
        self._procs: Dict[str, subprocess.Popen] = {}
        self._stdin_open: Dict[str, bool] = {}
        self._native_authorities = {}
        self._native_input_deadlines = {}
        self._native_submissions = set()
        self._native_output = {}
        self._native_ending = {}  # job key -> how it ends, until its unit and its output have ended
        self._native_storage_fault = False
        self._native_unconfirmed_receipts = set()
        self._owner_watchdog = None
        self._stop_evt = threading.Event()
        self._interval = monitor_interval
        self.monitor_errors = 0
        self.last_monitor_error: Optional[str] = None
        self._monitor = threading.Thread(target=self._monitor_loop, name="drlink-jobs", daemon=True)
        self._monitor.start()

    def attach_owner_watchdog(self,watchdog):
        # Startup recovery must finish before READY; never advertise an
        # unresolved active native invocation or an unconfirmed receipt.
        with self._lock:
            if (self._owner_watchdog is not None or self._native_storage_fault
                    or self._stop_evt.is_set()
                    or any(m.get("native") and m["state"] in ACTIVE_STATES for m in self._all_meta())):
                raise JobError("recovery_required","Native owner recovery incomplete")
            watchdog.activate()
            self._owner_watchdog=watchdog

    def owner_watchdog_ready(self):
        return self._owner_watchdog is not None and self._owner_watchdog.fresh()

    # ---- persistence -------------------------------------------------
    def _dir(self, key: str) -> Path:
        return self.root / key

    def _load(self, key: str) -> dict:
        try:
            with open(self._dir(key) / "meta.json", "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError) as exc:
            raise JobError("not_found", "job not found") from exc

    def _pending_receipt(self,key):
        return self._dir(key)/'receipt.pending'

    def _receipt_in_doubt(self,key):
        """An intent that nobody at work here owns. The caller holds the lock."""
        return key not in self._input_active and self._pending_receipt(key).exists()

    def _mark_native_pending(self,key):
        # Durable dirty intent precedes any replacement or irreversible stdin
        # operation. A surviving marker cannot authorize terminal success.
        from frp_control_locks import fsync_dir
        marker=self._pending_receipt(key)
        fd=os.open(str(marker),os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as fh:
            fh.write(b'native-receipt-v1\n');fh.flush();os.fsync(fh.fileno())
        if not fsync_dir(marker.parent):
            raise OSError('native receipt intent directory fsync failed')

    def _save(self, meta: dict) -> None:
        path = self._dir(meta["job_key"]) / "meta.json"
        tmp = path.with_suffix(".tmp")
        try:
            if meta.get('native'):self._mark_native_pending(meta['job_key'])
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(meta, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            from frp_control_locks import durable_replace
            durable=durable_replace(tmp, path)
            if meta.get('native'):
                if not durable:
                    raise OSError('native metadata directory fsync failed')
                # The new metadata is already durable before clearing intent.
                # A crash before marker unlink fsync may only cause a safe
                # conservative UNKNOWN on recovery, never fabricated DONE.
                from frp_control_locks import fsync_dir
                # An input that still waits for its command keeps the intent
                # until its own record is written.
                if meta['state'] not in ACTIVE_STATES or meta['job_key'] not in self._input_active:
                    self._pending_receipt(meta['job_key']).unlink()
                    if not fsync_dir(path.parent):
                        raise OSError('native receipt intent cleanup unconfirmed')
        except OSError as exc:
            if not meta.get('native'):raise
            # A renamed but unconfirmed file is not a terminal receipt.
            # Fence new admission and this attempt's public results until
            # recovery; never erase it or allow a second execution.
            self._native_storage_failure(meta['job_key'])
            raise JobError('recovery_required','Native job metadata durability unconfirmed') from exc
        with self._lock:
            self._notify_pollers(meta["job_key"])

    def _native_storage_failure(self,key):
        self._native_storage_fault=True
        self._native_unconfirmed_receipts.add(key)
        self._native_authorities.pop(key,None)
        self._native_input_deadlines.pop(key,None)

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
            sizes = tuple(self._output_size(key, name) for name in ("stdout", "stderr"))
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
        if self._retired_key(key):
            raise JobError('not_found','Retired job receipt unavailable')
        meta = self._load(key)
        if not isinstance(owner, str) or not owner or meta.get("owner") != owner:
            raise JobError("forbidden", "job is not owned by this principal")
        return meta

    # ---- start -------------------------------------------------------
    def start(self, job_key, command, *, owner, host_id, execution_timeout,
              retention_ttl: int = DEFAULT_RETENTION_TTL, account=None, cwd=None, patterns=None,
              authority=None, authority_deadline=None, authority_check=None, launch_deadline=None,
              renewable=False, lease_deadline=None, native_argv=None) -> dict:
        key = self._check_key(job_key)
        if not isinstance(owner, str) or not owner or not isinstance(host_id, str) or not host_id:
            raise JobError("invalid", "owner and host are required")
        if native_argv is None:
            if (not isinstance(command, str) or not command.strip()
                    or len(command.encode("utf-8")) > MAX_COMMAND_BYTES):
                raise JobError("invalid", "command must be non-empty text within the size limit")
            workload = ("shell", command)
        else:
            # Server-self argv must preserve literal arguments. Do not turn
            # an argv request into shell syntax or enable it for legacy jobs.
            if (account is None or command is not None or not isinstance(native_argv, list)
                    or not native_argv or len(native_argv)>4096
                    or any(not isinstance(arg,str) or "\x00" in arg for arg in native_argv)
                    or not native_argv[0]
                    or len(json.dumps(native_argv,ensure_ascii=True).encode("ascii"))>MAX_COMMAND_BYTES):
                raise JobError("invalid","Invalid native argv")
            workload=("argv",list(native_argv))
        if (isinstance(execution_timeout, bool) or not isinstance(execution_timeout, int)
                or not 1 <= execution_timeout <= self.max_execution_seconds):
            raise JobError("invalid", "execution_timeout out of range")
        if (isinstance(retention_ttl, bool) or not isinstance(retention_ttl, int)
                or not 1 <= retention_ttl <= MAX_RETENTION_TTL):
            raise JobError("invalid", "retention_ttl out of range")
        if native_argv is None:
            fingerprint = hashlib.sha256(("%s\0%s" % (owner, command)).encode("utf-8")).hexdigest()
        else:
            from drlink_mcp_full_control import identity_digest
            fingerprint = identity_digest({"owner":owner,"argv":workload[1]})
        native = account is not None
        if type(renewable) is not bool or (renewable and not native):
            raise JobError('forbidden','Renewable jobs require native account-bound authority')
        if native:
            from drlink_mcp_full_control import allowed_cwd, identity_digest
            from drlink_control_plane import UEI_JOB_OVERHEAD_SECONDS
            hard_cap=execution_timeout+UEI_JOB_OVERHEAD_SECONDS if renewable else 30
            if (os.geteuid()!=0 or not sys.platform.startswith('linux') or not account.approved_identity
                    or not isinstance(authority,dict) or not callable(authority_check)
                    or not isinstance(authority_deadline,(int,float)) or isinstance(authority_deadline,bool)
                    or not 0 < authority_deadline-time.monotonic() <= hard_cap):
                raise JobError('forbidden','Qualified bounded native execution authority required')
            # A long job is not a larger initial authorization grant. The
            # caller must supply the already authenticated short lease and
            # the current, fail-closed lease/account predicate. No public
            # negotiation exposes this internal primitive yet.
            if lease_deadline is not None and not callable(lease_deadline):
                raise JobError('forbidden','Invalid native input lease accessor')
            if renewable and (not self.owner_watchdog_ready()
                              or launch_deadline is None):
                raise JobError('forbidden','Renewable native execution requires current owner and initial lease')
            if launch_deadline is None:launch_deadline=authority_deadline
            if (not isinstance(launch_deadline,(int,float)) or isinstance(launch_deadline,bool)
                    or not time.monotonic()<launch_deadline<=authority_deadline
                    or (renewable and launch_deadline-time.monotonic()>8)):
                raise JobError('forbidden','Native pre-exec authority expired or invalid')
            self._assert_native_root()
            if self._native_storage_fault:raise JobError('recovery_required','Native job storage requires recovery')
            cwd=allowed_cwd(cwd,patterns,account)
            account.launch_options()
            binding={'request':fingerprint,'authority':authority,'cwd':cwd,
                     'account':account.name,'identity':account.approved_identity}
            if renewable:
                binding.update(renewable=True,execution_timeout=execution_timeout)
            fingerprint=identity_digest(binding)
        with self._lock:
            jdir = self._dir(key)
            if self._retired_key(key):
                raise JobError('conflict','Retired native attempt cannot be replayed')
            if jdir.exists():
                meta = self._load(key)
                if (meta.get("owner") != owner or meta.get("fingerprint") != fingerprint
                        or bool(meta.get("native")) != native):
                    raise JobError("conflict", "job key already used for a different request")
                self._refresh(key)
                return self._public(self._load(key))
            active = [m for m in self._all_meta() if m.get("state") in ACTIVE_STATES]
            if len(active) >= self.max_concurrent:
                raise JobError("quota", "agent job concurrency limit reached")
            if sum(1 for m in active if m.get("owner") == owner) >= self.max_per_owner:
                raise JobError("quota", "principal job concurrency limit reached")
            owner_binding=(self._owner_watchdog.binding()
                           if native and self._owner_watchdog is not None else None)
            if renewable and owner_binding is None:
                raise JobError('forbidden','Renewable native owner not verified')
            os.mkdir(str(jdir), 0o700)
            if native:
                # Preserve launch intent even on ambiguous submission; never
                # delete its durable record and invite replay.
                try:
                    return self._spawn_native(key,workload,owner,host_id,execution_timeout,
                        retention_ttl,fingerprint,account,cwd,authority,authority_deadline,authority_check,
                        launch_deadline,owner_binding,renewable,lease_deadline)
                except BaseException:
                    with contextlib.suppress(OSError):self._discard_unrecorded(key)
                    raise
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
        self._procs[key] = proc
        self._stdin_open[key] = True
        try:
            meta = {
                "job_key": key, "owner": owner, "host_id": host_id, "state": "RUNNING",
                "fingerprint": fingerprint, "pid": proc.pid, "pgid": proc.pid,
                "pid_start_ticks": _pid_start_token(proc.pid), "started_at": started,
                "deadline_at": started + execution_timeout, "retention_ttl": retention_ttl,
                "finished_at": None, "exit_status": None, "signal": None, "reason": None,
                "stop_requested": False, "input_total": 0, "stdin_open": True,
            }
            self._save(meta)
        except BaseException:
            # Without a record nobody would supervise it: a start that failed leaves nothing running.
            _signal_group(proc.pid, signal.SIGKILL)
            proc.wait()
            self._procs.pop(key, None)
            self._stdin_open.pop(key, None)
            proc.stdin.close()
            raise
        return self._public(meta)

    def _assert_native_root(self):
        # The management owner, not the execution account, owns receipts.
        for directory in (self.root, *self.root.parents):
            st=directory.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022:
                # A sticky root-owned /tmp is allowed only for isolated roots;
                # its root-owned child cannot be renamed by the selected UID.
                if not (directory==Path('/tmp') and st.st_uid==0 and st.st_mode & stat.S_ISVTX):
                    raise JobError('forbidden','Unsafe native job state directory')

    def native_short_ready(self):
        if (os.geteuid()!=0 or not sys.platform.startswith('linux') or self._native_storage_fault
                or (self._owner_watchdog is not None and not self.owner_watchdog_ready())):
            return False
        try:
            self._assert_native_root()
            return (Path('/run/systemd/system').is_dir() and Path('/sys/fs/cgroup/cgroup.controllers').is_file()
                    and Path('/usr/bin/systemd-run').is_file() and Path('/usr/bin/systemctl').is_file()
                    and not self._stop_evt.is_set() and self._monitor.is_alive())
        except (OSError,JobError):
            return False

    @staticmethod
    def _native_unit(meta):
        native=meta.get('native') or {}
        nonce=native.get('nonce')
        if not isinstance(nonce,str) or not re.fullmatch('[0-9a-f]{32}',nonce):
            raise JobError('recovery_required','Invalid native job ownership record')
        return 'drlink-uei-job-'+nonce+'.service'

    def _native_observe(self,meta,*,allow_pending=False):
        unit=self._native_unit(meta)
        try:
            result=subprocess.run(['/usr/bin/systemctl','show',unit,'--no-pager',
                '-p','LoadState,ActiveState,SubState,Description,InvocationID,Result,ExecMainCode,ExecMainStatus,ControlGroup,BindsTo,After'],
                capture_output=True,text=True,timeout=3,check=False)
            fields=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
        except (OSError,subprocess.SubprocessError,ValueError) as exc:
            raise JobError('recovery_required','Native job observation unavailable') from exc
        if fields.get('LoadState')=='not-found':
            # A failed/partial manager response is not absence evidence.
            if (result.returncode or fields.get('ActiveState')!='inactive'
                    or fields.get('SubState')!='dead' or fields.get('InvocationID')!=''
                    or fields.get('ControlGroup')!=''):
                raise JobError('recovery_required','Native job absence unconfirmed')
            return None
        native=meta['native']
        owner=native.get("owner_binding")
        if owner and (owner["unit"] not in fields.get("BindsTo","").split()
                      or owner["unit"] not in fields.get("After","").split()):
            raise JobError("recovery_required","Native job owner dependency not verified")
        # systemd may publish a transient unit before assigning InvocationID.
        # This is not a running identity, absence, or terminal evidence. Only
        # the live, locally owned submission may observe this exact state.
        # Recovery, signaling and cleanup still require a real invocation.
        key=meta['job_key'];proc=self._procs.get(key)
        if (allow_pending and meta['state']=='STARTING' and native.get('invocation') is None
                and key in self._native_submissions and proc is not None and proc.poll() is None
                and result.returncode==0 and fields.get('LoadState')=='loaded'
                and fields.get('Description')=='DataRelay UEI '+native['nonce']
                and fields.get('ActiveState')=='inactive' and fields.get('SubState')=='dead'
                and fields.get('InvocationID')=='' and fields.get('ControlGroup')==''
                and fields.get('Result')=='success' and fields.get('ExecMainCode')=='0'
                and fields.get('ExecMainStatus')=='0'):
            return fields
        if (result.returncode or fields.get('LoadState')!='loaded'
                or fields.get('Description')!='DataRelay UEI '+native['nonce']
                or not re.fullmatch('[0-9a-f]{32}',fields.get('InvocationID',''))
                or (native.get('invocation') and native['invocation']!=fields['InvocationID'])):
            raise JobError('recovery_required','Native job identity cannot be confirmed')
        return fields

    def _native_stop(self,meta,observed,*,wait=1,ask=True):
        """Ask for the end of the whole unit; True once it has ended.

        The service manager kills one that ignores the request after a second. The caller looks again later.
        """
        def ended(fields):
            return fields is None or (fields['ActiveState'] in ('inactive','failed') and not fields.get('ControlGroup'))
        if observed is None:
            return True
        unit=self._native_unit(meta)
        # Never signal a raw PID or an unrelated unit; compare exact owner
        # nonce and invocation before requesting cgroup-wide stop.
        current=self._native_observe(meta)
        if current is not None and current['InvocationID']!=observed['InvocationID']:
            raise JobError('recovery_required','Native job invocation changed')
        if ended(current):return True
        if not ask:return False
        try:
            subprocess.run(['/usr/bin/systemctl','stop',*([] if wait else ['--no-block']),unit],
                           check=True,capture_output=True,timeout=wait or 3)
        except subprocess.TimeoutExpired as exc:
            if not wait:raise JobError('recovery_required','Native cgroup stop unconfirmed') from exc
        except (OSError,subprocess.SubprocessError) as exc:
            if not ended(self._native_observe(meta)):  # it can have ended by itself in between
                raise JobError('recovery_required','Native cgroup stop unconfirmed') from exc
            return True
        return bool(wait) and ended(self._native_observe(meta))

    def _spawn_native(self,key,workload,owner,host_id,execution_timeout,retention_ttl,fingerprint,
                      account,cwd,authority,authority_deadline,authority_check,launch_deadline,owner_binding,renewable,lease_deadline):
        from frp_control_locks import fsync_dir
        if not fsync_dir(self.root):
            self._native_storage_failure(key)
            raise JobError('recovery_required','Native launch intent directory durability unconfirmed')
        started=_now();nonce=uuid.uuid4().hex
        meta={'job_key':key,'owner':owner,'host_id':host_id,'state':'STARTING','fingerprint':fingerprint,
              'pid':None,'pgid':None,'pid_start_ticks':None,'started_at':started,
              'deadline_at':started+min(execution_timeout,max(0,authority_deadline-time.monotonic())),
              'retention_ttl':retention_ttl,'finished_at':None,'exit_status':None,'signal':None,'reason':None,
              'stop_requested':False,'input_total':0,'stdin_open':False,
              'native':{'nonce':nonce,'invocation':None,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                        'account':account.name,'identity':account.approved_identity,'authority':authority,
                        'owner_binding':owner_binding,'submission_phase':'prepared','renewable':renewable,
                        'output_mode':'bounded-pipe-v1'}}
        self._save(meta)
        self._native_authorities[key]=(authority_deadline,authority_check)
        if lease_deadline is not None:self._native_input_deadlines[key]=lease_deadline
        jdir=self._dir(key)
        try:
            with open(jdir/'stdout','xb') as out,open(jdir/'stderr','xb') as err:
                os.fchmod(out.fileno(),0o600);os.fchmod(err.fileno(),0o600)
                options=account.launch_options()
                remaining=authority_deadline-time.monotonic()
                if remaining<=2 or time.monotonic()>=launch_deadline or not authority_check():
                    raise JobError('forbidden','Native execution authority expired or revoked')
                # A fixed OS ceiling is independent of Agent connectivity. The
                # owner also checks the absolute monotonic authority deadline.
                # Renewable authority is checked separately; it never
                # extends this OS ceiling or the absolute monotonic bound.
                unit=self._native_unit(meta)
                runtime_limit=min(execution_timeout,remaining-2)
                remaining=min(execution_timeout+2,remaining)
                # All output paths and the irreversible submission boundary
                # must survive before any systemd request can be issued.
                try:
                    os.fsync(out.fileno());os.fsync(err.fileno())
                except OSError as exc:
                    self._native_storage_failure(key)
                    raise JobError('recovery_required','Native submission output durability unconfirmed') from exc
                meta['native']['submission_phase']='submitting'
                self._save(meta)
                if time.monotonic()>=launch_deadline or not authority_check():
                    raise JobError('forbidden','Native execution authority expired or revoked')
                # Never pass the owner-private regular files to systemd or
                # its workload. Only the existing owner can append a bounded
                # prefix through these duplicate descriptors.
                out_fd=os.dup(out.fileno())
                stdio=None
                try:
                    err_fd=os.dup(err.fileno())
                    try:
                        stdio=_NativeStdio(unit,account.uid)
                        argv=native_launch_argv(unit,nonce,account,sorted(set(options['extra_groups'])|{account.gid}),
                            cwd,workload,stdio.name,runtime_limit=runtime_limit,
                            start_deadline=min(launch_deadline,authority_deadline-runtime_limit-1),owner_binding=owner_binding)
                        proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                            stderr=stdio.launcher_stderr,close_fds=True)
                    except BaseException:
                        os.close(err_fd);raise
                except BaseException:
                    os.close(out_fd)
                    if stdio is not None:stdio.abandon()
                    raise
                proc.stdin,proc.stdout,proc.stderr=stdio.stdin,stdio.stdout,stdio.stderr
                self._procs[key]=proc;self._stdin_open[key]=True;self._native_submissions.add(key)
                spool=_NativeOutputSpool(proc,out_fd,err_fd,self.output_limit,remaining+10,stdio,self.keep_latest_output)
                self._native_output[key]=spool
                try:spool.thread.start()
                except BaseException:
                    stdio.abandon()
                    os.close(out_fd);os.close(err_fd)
                    spool.error='thread_start';spool.done.set()
                    raise
            # Preserve STARTING until systemd reports an actual invocation.
            meta['stdin_open']=True;self._save(meta)
            return self._public(self._refresh(key))
        except BaseException:
            # Never erase an uncertain native launch. Monitor/recovery fences
            # it and an independent OS maximum bounds a submitted unit.
            self._native_authorities.pop(key,None)
            raise

    def _native_finish(self,meta,state,*,exit_status=None,sig=None,reason=None,observed=None):
        """End a job step by step: its unit, its output, its record. The first cause stays.

        The caller holds the lock under which all jobs are supervised, so this never waits long for
        one of them: the record comes back unchanged until its unit and its output have ended, and
        the next look goes on from there.
        """
        key=meta['job_key'];proc=self._procs.get(key)
        ending=self._native_ending.setdefault(key,
            {'as':(state,exit_status,sig,reason),'asked':None,'ended':None,'slow':False})
        state,exit_status,sig,reason=ending['as']
        # Several slow ones at once must not add up to more than the owner watchdog allows.
        wait=0 if any(other['slow'] for other in self._native_ending.values()) else NATIVE_QUICK_SECONDS
        if ending['ended'] is None:
            now=time.monotonic()
            ask=ending['asked'] is None or now-ending['asked']>=NATIVE_STOP_AGAIN_SECONDS
            if ask:
                ending['asked']=now
            ended=self._native_stop(meta,observed,wait=wait,ask=ask)
            if self._stdin_open.get(key):self._close_stdin(key)
            if not ended:
                ending['slow']=True
                return meta
            ending['ended']=time.monotonic()
        spool=self._native_output.get(key)
        # The native drain observes child exit without reaping. Reap only
        # after the reader is finished; otherwise its watch can race wait().
        if spool is not None and not spool.settled(ending['ended'],wait):
            ending['slow']=True
            return meta
        if proc is not None:
            try:proc.wait(timeout=NATIVE_QUICK_SECONDS)
            except subprocess.TimeoutExpired:
                if spool is not None:spool.end_launcher()  # of a unit that has ended; the command is gone
                return meta
        self._close_stdin(key)
        if spool is not None:
            if spool.storage_error:
                self._native_storage_failure(key)
                self._procs.pop(key,None)
                raise JobError('recovery_required','Native output drain unconfirmed')
            if spool.error:
                state,sig,reason='UNKNOWN',None,'native_output_unconfirmed'
            elif spool.overflow.is_set() and state not in ('UNKNOWN','STOPPED','TIMEOUT'):
                state,reason='OUTPUT_LIMIT','output_limit'
                exit_status,sig=None,None
            elif not spool.complete and reason is None:
                reason='output_incomplete'
        elif (meta['native'].get('output_mode')=='bounded-pipe-v1'
              and meta['native'].get('submission_phase')!='prepared'):
            # A restarted owner cannot prove that all previous pipe bytes
            # were saved. Never turn an observed exit into complete output.
            state='UNKNOWN'
            if reason!='native_receipt_interrupted':reason='native_owner_restarted'
            exit_status,sig=None,None
        self._native_ending.pop(key,None)
        self._native_output.pop(key,None)
        self._procs.pop(key,None)
        self._native_authorities.pop(key,None)
        self._native_input_deadlines.pop(key,None)
        self._native_submissions.discard(key)
        try:
            self._truncate_outputs(key)
            for stream in ('stdout','stderr'):
                with open(self._dir(key)/stream,'rb') as fh:os.fsync(fh.fileno())
        except (OSError,JobError) as exc:
            self._native_storage_failure(key)
            raise JobError('recovery_required','Native terminal output durability unconfirmed') from exc
        meta.update(state=state,exit_status=exit_status,signal=sig,reason=reason,finished_at=_now(),stdin_open=False)
        self._save(meta)
        # Only release an exact failed unit after the owner terminal receipt
        # is durable. Never clear unrelated unit failure state.
        self._cleanup_native_unit(meta)
        return meta

    def _native_settle(self,key,seconds=8):
        """The final record of a job that is ending. The lock is free meanwhile: supervision goes on."""
        end=time.monotonic()+seconds
        while True:
            meta=self._load(key)
            if key not in self._native_ending:return meta
            meta=self._native_finish(meta,'UNKNOWN',observed=self._native_observe(meta))
            if key not in self._native_ending:return meta
            if time.monotonic()>=end:
                raise JobError('recovery_required','Native cgroup termination unconfirmed')
            self._input_wait.wait(.05)

    def _cleanup_native_unit(self,meta):
        # Retention may only remove the receipt after the manager confirms
        # absence. Never reset a same-name unit from a different boot or a
        # terminal record that never durably bound an invocation.
        try:
            current=self._native_observe(meta)
            if current is None:
                return True
            native=meta['native']
            if (native['boot']!=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                    or not native.get('invocation')
                    or current['ActiveState']!='failed' or current.get('ControlGroup')):
                return False
            subprocess.run(['/usr/bin/systemctl','reset-failed',self._native_unit(meta)],
                           check=True,capture_output=True,timeout=3)
            return self._native_observe(meta) is None
        except (JobError,OSError,subprocess.SubprocessError):
            # A durable receipt remains available. Retain it for subsequent
            # recovery/retention reconciliation; never guess absence.
            _LOG.warning('Native terminal unit cleanup unconfirmed')
            return False

    def _recover_prepared_native(self,meta):
        # Only the durable pre-submission phase can establish that no command
        # output was possible. Old/ambiguous records never fabricate output.
        if meta['native'].get('submission_phase')!='prepared':
            return
        key=meta['job_key']
        try:
            for stream in ('stdout','stderr'):
                path=self._dir(key)/stream
                if path.exists():
                    if path.is_symlink() or not path.is_file() or path.stat().st_size:
                        raise OSError('unexpected prepared output')
                else:
                    fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                    with os.fdopen(fd,'wb') as fh:
                        fh.flush();os.fsync(fh.fileno())
        except OSError as exc:
            self._native_storage_failure(key)
            raise JobError('recovery_required','Native prepared output unconfirmed') from exc

    def _refresh_native(self,meta):
        key=meta['job_key'];native=meta['native'];proc=self._procs.get(key)
        if native['boot']!=Path('/proc/sys/kernel/random/boot_id').read_text().strip():
            self._recover_prepared_native(meta)
            return self._native_finish(meta,'UNKNOWN',reason='boot_changed')
        observed=self._native_observe(meta,allow_pending=True)
        if key in self._native_ending:
            return self._native_finish(meta,'UNKNOWN',observed=observed)
        if native.get('submission_phase')=='prepared' and (observed is not None or proc is not None):
            self._native_storage_failure(key)
            raise JobError('recovery_required','Native prepared intent has unexpected submission evidence')
        if ((observed is not None and observed['InvocationID']=='')
                or (observed is None and proc is not None and proc.poll() is None)):
            # A pending submission is not absence or a running identity.
            # A bound owner must not heartbeat on expired/uncertain admission.
            if native.get("owner_binding"):
                authority=self._native_authorities.get(key)
                if (authority is None or time.monotonic()>=authority[0] or not authority[1]()):
                    raise JobError("recovery_required","Pending native authority no longer current")
            return meta
        if observed is None:
            self._recover_prepared_native(meta)
            return self._native_finish(meta,'UNKNOWN',reason='native_outcome_unconfirmed')
        if not native['invocation']:
            native['invocation']=observed['InvocationID'];meta['state']='RUNNING'
            try:self._save(meta)
            except (OSError,JobError):
                self._native_storage_failure(key)
                self._native_stop(meta,observed)
                raise
        spool=self._native_output.get(key)
        if spool is not None and spool.error:
            return self._native_finish(meta,'UNKNOWN',reason='native_output_unconfirmed',observed=observed)
        if spool is not None and spool.overflow.is_set():
            return self._native_finish(meta,'OUTPUT_LIMIT',reason='output_limit',observed=observed)
        if observed['ActiveState'] in ('failed','inactive') or observed.get('SubState')=='exited':
            code=observed.get('ExecMainCode');status=observed.get('ExecMainStatus');result=observed.get('Result')
            if result=='timeout':return self._native_finish(meta,'TIMEOUT',reason='native_execution_deadline',observed=observed)
            if code=='1' and status is not None and status.isdecimal():
                # 125 is the selected-account pre-exec guard rejection;
                # systemd also uses 200+ for setup failures. A command can
                # exit with the same numbers (ssh: 255), so they count as its
                # own only when it is known that the command itself started.
                if (int(status)==125 or int(status)>=200) and not self._native_started(key):
                    return self._native_finish(meta,'UNKNOWN',exit_status=int(status),reason='native_launch_or_exit_unconfirmed',observed=observed)
                return self._native_finish(meta,'DONE',exit_status=int(status),observed=observed)
            if code in ('2','3') and status is not None and status.isdecimal():
                return self._native_finish(meta,'DONE',sig=int(status),observed=observed)
            return self._native_finish(meta,'UNKNOWN',reason='native_exit_unconfirmed',observed=observed)
        authority=self._native_authorities.get(key)
        if authority is None or proc is None:
            return self._native_finish(meta,'UNKNOWN',reason='native_owner_restarted',observed=observed)
        deadline,check=authority
        if time.monotonic()>=deadline:
            return self._native_finish(meta,'TIMEOUT',reason='authority_expired',observed=observed)
        try:valid=check()
        except Exception:valid=False
        if not valid:
            return self._native_finish(meta,'STOPPED',reason='authority_revoked',observed=observed)
        if not self.keep_latest_output and any(
                (self._dir(key)/name).stat().st_size>self.output_limit for name in ('stdout','stderr')):
            return self._native_finish(meta,'OUTPUT_LIMIT',reason='output_limit',observed=observed)
        return meta

    def _native_started(self,key):
        spool=self._native_output.get(key)
        if spool is None or spool.stdio is None:return False
        spool.cancel()
        spool.stdio.handed.wait(.5)
        return spool.stdio.started

    # ---- state machine -----------------------------------------------
    def _discard_unrecorded(self, key: str) -> None:
        """Remove a job folder that ended before its first record. The record comes before any launch."""
        path = self._dir(key)
        if path.is_dir() and not path.is_symlink() and {entry.name for entry in path.iterdir()} <= {"meta.tmp", "receipt.pending"}:
            shutil.rmtree(str(path))

    def _recorded(self, key: str) -> dict:
        """The record of a job. One that ended does not change any more and is read once."""
        try:
            info = os.stat(self._dir(key) / "meta.json")
        except OSError as exc:
            raise JobError("not_found", "job not found") from exc
        stamp = (info.st_ino, info.st_mtime_ns, info.st_size)
        known = self._terminal_records.get(key)
        if known is not None and known[0] == stamp:
            return dict(known[1])
        meta = self._load(key)
        if meta.get("state") in TERMINAL_STATES:
            self._terminal_records[key] = (stamp, meta)
        return dict(meta)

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
            if name=='.retired':
                self._retired_root(create=False)
                continue
            if self._retired_key(name):
                # The tombstone was fsynced before any payload deletion.
                # Recovery may resume a partially removed retired tree.
                continue
            try:
                out.append(self._recorded(name))
            except JobError as exc:
                # A corrupt/stale record may still represent a live child. Do
                # not omit it from quota accounting or report a complete view.
                raise JobError(
                    "recovery_required",
                    "persisted Agent job metadata is unreadable (%s); refusing job admission" % self._dir(name),
                ) from exc
        for name in set(self._terminal_records).difference(names):
            self._terminal_records.pop(name, None)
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

    def _finalize(self, meta: dict, state: str, *, exit_status=None, sig=None, reason=None,
                  end_group: bool = True) -> dict:
        key = meta["job_key"]
        pgid = meta.get("pgid")
        if pgid and end_group:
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
        def alive():
            for proc in self._procs.values():
                if proc.pid == pgid:
                    proc.poll()  # an ended child counts as alive until somebody asks for its status
            return _group_alive(pgid)
        _signal_group(pgid, signal.SIGTERM)
        end = time.monotonic() + grace
        while time.monotonic() < end:
            if not alive():
                return signal.SIGTERM
            time.sleep(0.02)
        _signal_group(pgid, signal.SIGKILL)
        end = time.monotonic() + 3
        while time.monotonic() < end and alive():
            time.sleep(0.02)
        return signal.SIGKILL

    def _truncate_outputs(self, key: str) -> None:
        if self.keep_latest_output:
            return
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
            if meta.get("native"):
                if self._receipt_in_doubt(key):
                    # Startup recovery owns reconciliation; an active owner
                    # must not feed its watchdog on a dirty record.
                    if key in self._procs:self._native_storage_failure(key)
                    raise JobError('recovery_required','Native job receipt durability unconfirmed')
                return self._refresh_native(meta)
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
                started=time.monotonic()
                with self._lock:
                    watchdog=self._owner_watchdog
                    keys = [m["job_key"] for m in self._all_meta() if m.get("state") in ACTIVE_STATES]
                    if watchdog is not None:
                        # One coherent scan under the existing admission lock.
                        # New admission cannot race between the final check and
                        # notification; slow/failed scans never feed watchdog.
                        for key in keys:
                            if not self._refresh(key):
                                raise JobError("recovery_required","Active job record disappeared")
                            self._notify_output_change(key)
                        if not self._native_storage_fault:
                            watchdog.completed_sweep(started)
                if watchdog is None:
                    for key in keys:
                        with self._lock:
                            self._refresh(key)
                            self._notify_output_change(key)
                self.reap_expired(limit=1)  # one at a time: others need the lock as well
            except Exception as exc:  # noqa: BLE001 - monitor must survive a bad job; keep it visible
                self.monitor_errors += 1
                self.last_monitor_error = "%s: %s" % (type(exc).__name__, exc)
                _LOG.error("job monitor iteration failed: %s", self.last_monitor_error)
                with self._lock:
                    for key in self._poll_waiters:
                        self._notify_pollers(key)

    def native_binding(self,job_key,owner,host_id):
        """Internal owner-scoped durable context for native runtime adapters."""
        key=self._check_key(job_key)
        with self._lock:
            meta=self._owned(key,owner)
            native=meta.get("native") or {}
            if (meta.get("host_id")!=host_id or not native.get("renewable")
                    or not isinstance(native.get("authority"),dict)):
                raise JobError("forbidden","Native job binding unavailable")
            self._public(meta)
            # Never return a mutable reference to the persisted binding.
            return {"authority":json.loads(json.dumps(native["authority"])),
                    "account":native["account"],"identity":native["identity"],
                    "fingerprint":meta["fingerprint"]}

    def launch_state(self,key):
        """State of a recorded job, or None while its start has not recorded a receipt yet."""
        with self._lock:
            try:return self._load(self._check_key(key)).get('state')
            except JobError:return None

    def continue_native(self,binding,owner,host_id,account,identity,args,*,deadline):
        key=self._check_key(binding['job_id'])
        with self._lock:
            meta=self._owned(key,owner)
            native=meta.get('native') or {}
            if (meta.get('host_id')!=host_id or not native.get('renewable')
                    or native.get('account')!=account or native.get('identity')!=identity
                    or native.get('authority')!=binding):
                raise JobError('forbidden','Original native job identity changed')
            if not time.monotonic()<deadline:
                raise JobError('forbidden','Native job continuation expired')
            self._refresh(key)
            meta=self._owned(key,owner)
            self._public(meta)  # Never expose an unconfirmed receipt.
            if not time.monotonic()<deadline:
                raise JobError('forbidden','Native job continuation expired')
            action=args['job_action']
            if action=='job_poll':
                wait=max(0,min(args['wait_ms'],int((deadline-time.monotonic())*1000)))
                result=self.poll(key,owner,stdout_cursor=args['stdout_cursor'],
                    stderr_cursor=args['stderr_cursor'],wait_ms=wait)
                if time.monotonic()>=deadline:
                    raise JobError('forbidden','Native job continuation expired')
                return result
            if action=='job_input':
                # Do not write to an unconfirmed pending submission. The
                # native refresh has already rechecked the original lease.
                if meta['state']!='RUNNING' or not native.get('invocation'):
                    raise JobError('closed','Native job stdin not ready')
                data=base64.b64decode(args['data_b64'],validate=True)
                return self.input(key,owner,data=data,eof=args['eof'],authority_deadline=deadline)
            if action=='job_stop':
                if meta['state']=='STARTING' and not native.get('invocation'):
                    raise JobError('recovery_required','Native submission not yet confirmed')
                return self.stop(key,owner)
            raise JobError('invalid','Unknown native job continuation')

    # ---- poll / input / stop -----------------------------------------
    def _output_size(self, key: str, name: str) -> int:
        path = self._dir(key) / name
        return _output_total(path, self.output_limit) if self.keep_latest_output else min(
            path.stat().st_size, self.output_limit)

    def _latest_page(self, key: str, name: str, cursor: int) -> dict:
        spool = self._native_output.get(key)
        data, total, limit = b"", 0, self.output_limit
        with spool.lock if spool is not None else contextlib.nullcontext(), contextlib.suppress(FileNotFoundError):
            path = self._dir(key) / name
            total = _output_total(path, limit)
            first = max(0, total - limit)
            cursor = min(total, max(cursor, first))
            with open(path, "rb") as fh:
                while len(data) < min(self.page_limit, total - cursor):
                    offset = (cursor + len(data)) % limit
                    part = os.pread(fh.fileno(), min(self.page_limit, total - cursor, limit - offset + len(data)) - len(data), offset)
                    if not part:
                        break
                    data += part
        return {"data_b64": base64.b64encode(data).decode("ascii"),
                "next_cursor": cursor + len(data), "size": total, "truncated_before": max(0, total - limit)}

    def _page(self, key: str, name: str, cursor) -> dict:
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise JobError("invalid", "cursor must be a non-negative integer")
        if self.keep_latest_output:
            return self._latest_page(key, name, cursor)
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
                res = self._public(meta)
            finally:
                if waiter is not None:
                    waiter["count"] -= 1
                    if not waiter["count"]:
                        self._poll_waiters.pop(key, None)
        res.update(stdout=out, stderr=err)
        return res

    def _native_input_current(self,key,deadline):
        authority=self._native_authorities.get(key)
        if authority is None:return False
        hard,check=authority
        try:
            lease=self._native_input_deadlines.get(key)
            return (time.monotonic()<min(hard,deadline,lease() if lease else hard)
                    and bool(check()))
        except Exception:return False

    def input(self, job_key, owner, *, data: bytes = b"", eof: bool = False,
              authority_deadline=None) -> dict:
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
            limit=deadline=time.monotonic()+INPUT_SECONDS
            while key in self._input_active:
                if time.monotonic()>=deadline:
                    raise JobError("busy", "an earlier input of this job is still being written")
                self._input_wait.wait(.02)
            meta = self._owned(key, owner)
            if not self._stdin_open.get(key):
                raise JobError("closed", "job stdin is closed or unavailable")
            if len(data) > MAX_INPUT_CHUNK or meta["input_total"] + len(data) > MAX_INPUT_TOTAL:
                raise JobError("too_large", "input exceeds the bounded stdin quota")
            fd = proc.stdin.fileno()
            raw = bytes(data)
            os.set_blocking(fd, False)
            written = 0
            status = 0
            native=bool(meta.get('native'))
            # Check the original lease/account before each atomic
            # nonblocking write and before EOF. The input deadline cannot
            # grow during one request even if a fresh lease arrives.
            if native:
                authority=self._native_authorities.get(key)
                lease=self._native_input_deadlines.get(key)
                try:
                    deadline=min(deadline,authority[0],lease() if lease else authority[0],
                                 authority_deadline if authority_deadline is not None else deadline)
                except Exception:deadline=0
            if native:
                try:self._mark_native_pending(key)
                except OSError as exc:
                    self._native_storage_failure(key)
                    self._close_stdin(key)
                    raise JobError('recovery_required','Native stdin intent durability unconfirmed') from exc
            def current():
                return not native or self._native_input_current(key,deadline)
            # Waiting for the command to read gives the lock back: other jobs, their
            # supervision and a stop of this one go on. A stop closes the stream.
            self._input_active.add(key)
            try:
                if not current():status=5
                while status==0 and written<len(raw):
                    if not self._stdin_open.get(key) or self._procs.get(key) is not proc:
                        raise BrokenPipeError
                    if not current():
                        status=5 if time.monotonic()<limit else 1
                    elif time.monotonic()>=deadline:
                        status=1
                    elif not select.select([], [fd], [], 0)[1]:
                        self._input_wait.wait(.02)
                    else:
                        try:n=os.write(fd,raw[written:written+4096])
                        except BlockingIOError:  # readiness can change before the write
                            self._input_wait.wait(.02)
                            continue
                        if n:written+=n
                        else:status=2
                if status==0 and not current():status=5
            except BrokenPipeError:
                status = 3
            except (OSError, RuntimeError):
                # No fallback after an uncertain or failed native exchange.
                status = 2
            finally:
                self._input_active.discard(key)
                self._input_wait.notify_all()
            meta = self._owned(key, owner)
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
                if status == 5:
                    raise JobError("forbidden","Native stdin authority expired or revoked; do not replay input")
                if status == 1:
                    raise JobError("timeout", "job stdin is not draining")
                if status == 3:
                    raise JobError("closed", "job closed its stdin")
                raise JobError("recovery_required", "job stdin write could not be confirmed")
            if eof:
                if native and not self._native_input_current(key,deadline):
                    self._stdin_open[key]=False
                    self._close_stdin(key)
                    meta['stdin_open']=False
                    self._save(meta)
                    raise JobError('forbidden','Native stdin authority expired before EOF; do not replay input')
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
            if meta.get("native"):
                self._native_finish(meta,"STOPPED",reason="stop_requested",observed=self._native_observe(meta))
                return self._public(self._native_settle(key))
            grace = max(0.0, min(float(grace_seconds), 30.0))
            sig = self._terminate_tree(meta["pgid"], grace)
            self._truncate_outputs(key)
            return self._public(self._finalize(meta, "STOPPED", sig=int(sig), reason="stop_requested"))

    # ---- lifecycle ---------------------------------------------------
    def _loaded_native_units(self) -> set:
        """Job units systemd still knows, asked once for all recorded jobs."""
        if not any(meta.get('native') for meta in self._all_meta()):
            return set()
        try:
            listed=subprocess.run(['/usr/bin/systemctl','list-units','--all','--plain','--no-legend','--no-pager',
                                   'drlink-uei-job-*'],capture_output=True,text=True,timeout=10,check=True).stdout
        except (OSError,subprocess.SubprocessError) as exc:
            raise JobError('recovery_required','Native job units cannot be listed') from exc
        return {line.split()[0] for line in listed.splitlines() if line.split()}

    def recover(self) -> dict:
        """Reconcile jobs left by a previous Agent process; never guess an outcome."""
        adopted, unknown, completed, ending = [], [], [], []
        with self._lock:
            # Reconcile interrupted retention only after verifying the
            # already-persisted retirement keys, never infer from absence.
            retired=self._retired_root(create=False)
            if retired is not None:
                for marker in retired.iterdir():
                    key=self._check_key(marker.name)
                    if self._retired_key(key) and self._dir(key).exists():
                        from frp_control_locks import fsync_dir
                        if not fsync_dir(retired):
                            raise JobError('recovery_required','Retired attempt durability unconfirmed')
                        self._remove_retired_payload(key)
            for entry in list(self.root.iterdir()):
                if entry.name!='.retired':self._discard_unrecorded(entry.name)
            present=self._loaded_native_units()
            for meta in self._all_meta():
                if meta.get('native') and self._pending_receipt(meta['job_key']).exists():
                    key=meta['job_key']
                    # The dirty record might represent a crash after rename
                    # or a partial stdin write. Do not adopt the old lease.
                    # Observe exact systemd ownership before any stop.
                    observed=self._native_observe(meta)
                    if meta['native'].get('submission_phase')=='prepared':
                        if observed is not None:
                            raise JobError('recovery_required','Dirty prepared attempt has unexpected unit')
                        self._recover_prepared_native(meta)
                    if key in self._procs:
                        raise JobError('recovery_required','Dirty receipt requires a fresh owner')
                    self._native_finish(meta,'UNKNOWN',reason='native_receipt_interrupted',observed=observed)
                    ending.append(key)
                    continue
                if meta.get("state") not in ACTIVE_STATES:
                    if (meta.get('native') and self._native_unit(meta) in present
                            and not self._cleanup_native_unit(meta)):
                        self._native_storage_failure(meta['job_key'])
                        raise JobError('recovery_required','Native terminal unit absence unconfirmed during recovery')
                    continue
                key = meta["job_key"]
                if meta.get("native"):
                    self._refresh_native(meta)
                    ending.append(key)
                    continue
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
                    # A process of that number that started later is another program: it gets no signal.
                    self._finalize(meta, "UNKNOWN", reason="agent_restart_unconfirmed", end_group=token is None)
                    unknown.append(key)
            for key in ending:
                (completed if self._native_settle(key)["state"]=="DONE" else unknown).append(key)
        return {"adopted": sorted(adopted), "unknown": sorted(unknown), "completed": sorted(completed)}

    def _retired_root(self,*,create=False):
        from frp_control_locks import fsync_dir
        path=self.root/'.retired'
        if create:
            path.mkdir(mode=0o700,exist_ok=True)
            if not fsync_dir(self.root):
                raise OSError('retired attempt root durability unconfirmed')
        if not path.exists() and not path.is_symlink():return None
        info=path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise JobError('recovery_required','Unsafe retired attempt root')
        return path

    def _retired_key(self,key):
        path=self._retired_root(create=False)
        if path is None:return False
        marker=path/key
        try:
            info=marker.lstat()
        except FileNotFoundError:return False
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                or info.st_mode&0o077 or info.st_size!=1 or marker.read_bytes()!=b'1'):
            raise JobError('recovery_required','Invalid retired attempt tombstone')
        return True

    def _retire_native(self,key):
        from frp_control_locks import fsync_dir
        path=self._retired_root(create=True)
        marker=path/key
        if not self._retired_key(key):
            fd=os.open(str(marker),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as fh:
                fh.write(b'1');fh.flush();os.fsync(fh.fileno())
        if not fsync_dir(path):
            raise OSError('retired attempt tombstone durability unconfirmed')
        # The permanent, tiny key tombstone prevents replay even if the
        # receipt directory is partially deleted or the owner restarts.
        self._remove_retired_payload(key)

    def _remove_retired_payload(self,key):
        from frp_control_locks import fsync_dir
        if self._dir(key).exists():
            shutil.rmtree(str(self._dir(key)))
        if not fsync_dir(self.root):
            raise OSError('native retention directory fsync failed')

    def reap_expired(self, now: Optional[float] = None, *, limit: Optional[int] = None) -> list:
        now = _now() if now is None else now
        removed = []
        with self._lock:
            for meta in self._all_meta():
                if limit is not None and len(removed) >= limit:
                    break
                if (meta.get("state") in ACTIVE_STATES or not meta.get("finished_at")
                        or meta["job_key"] in self._native_unconfirmed_receipts
                        or (meta.get('native') and self._pending_receipt(meta['job_key']).exists())):
                    continue
                if meta["finished_at"] + meta["retention_ttl"] <= now:
                    if meta.get('native'):
                        if not self._cleanup_native_unit(meta):
                            continue
                        # A confirmed receipt is still the attempt identity.
                        # Do not report deletion if any part of it fails.
                        try:
                            self._retire_native(meta["job_key"])
                        except OSError as exc:
                            self._native_storage_failure(meta["job_key"])
                            raise JobError('recovery_required','Native retention deletion unconfirmed') from exc
                    else:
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
            self._native_authorities.clear()
            self._native_input_deadlines.clear()
            self._native_submissions.clear()
            # Detached fixture capture remains bounded until the old native
            # unit stops; no new owner adopts the old in-memory drain.
            self._native_output.clear()
            self._native_ending.clear()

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
            for step in ("ask","settle"):  # all of them end at the same time, not one after the other
                for meta in persisted:
                    if meta.get("state") not in ACTIVE_STATES:
                        continue
                    if not meta.get("native"):
                        _signal_group(meta["pgid"], signal.SIGKILL)
                        continue
                    try:
                        if step=="ask":
                            self._native_finish(meta,"UNKNOWN",reason="owner_shutdown",observed=self._native_observe(meta))
                        else:
                            self._native_settle(meta["job_key"])
                    except JobError as exc:
                        _LOG.error("job shutdown could not confirm the end of a native unit: %s", exc)
            remaining = {}
            for key, proc in list(self._procs.items()):
                # The persisted record may be unreadable; the locally created
                # process group is still authoritative for this supervisor.
                if key in self._native_submissions:
                    # The submission process is not the workload cgroup.
                    # If state was unreadable, the OS hard ceiling still applies.
                    proc.kill()
                else:
                    _signal_group(proc.pid, signal.SIGKILL)
                try:
                    self._close_stdin(key)
                except JobError:
                    _LOG.error("job shutdown could not confirm stdin closure")
                if key in self._native_output:
                    self._native_output[key].cancel()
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

    def _public(self,meta: dict) -> dict:
        if meta.get('native') and (meta['job_key'] in self._native_unconfirmed_receipts
                or self._receipt_in_doubt(meta['job_key'])):
            raise JobError('recovery_required','Native job receipt durability unconfirmed')
        return {
            "job_key": meta["job_key"], "state": meta["state"], "pid": meta.get("pid"),
            "pgid": meta.get("pgid"), "exit_status": meta.get("exit_status"),
            "signal": meta.get("signal"), "reason": meta.get("reason"),
            "started_at": meta.get("started_at"), "finished_at": meta.get("finished_at"),
            "deadline_at": meta.get("deadline_at"), "stdin_open": bool(meta.get("stdin_open")),
            "stdin_accepted_bytes": int(meta.get("input_total") or 0),
        }

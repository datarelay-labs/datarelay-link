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
import uuid
import stat
import sys
from pathlib import Path
from typing import Dict, Optional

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


# Runs as the selected account: it verifies its actual OS identity and the
# latest permissible start before executing any workload.
_NATIVE_GUARD = (
    'import base64,json,os,sys,time; '
    'deadline,uid,gid,groups=sys.argv[1:5]; '
    'cwd,command,env=json.loads(base64.b64decode("".join(sys.argv[5:]))); '
    'raw=lambda text: text.encode("utf-8","surrogateescape"); '
    'ok=(time.monotonic()<float(deadline) and os.getuid()==int(uid) '
    'and os.getgid()==int(gid) and sorted(set(os.getgroups())|{os.getgid()})==json.loads(groups) '
    'and os.getcwdb()==raw(cwd)); '
    'sys.exit(125) if not ok else os.execve(b"/bin/sh",[b"/bin/sh",b"-c",raw(command)],'
    '{raw(k):raw(v) for k,v in env.items()})')
_NATIVE_PAYLOAD_CHUNK = 65536


def native_launch_argv(unit, nonce, account, groups, cwd, command, output_dir, *, runtime_limit, start_deadline):
    """systemd-run command line that works on every supported systemd (240 and newer).

    Releases before 254 have no --expand-environment=no: their service manager
    would replace $NAME in the arguments. Everything taken from the request
    therefore travels encoded, so no argument contains a dollar sign.

    The service manager opens the output files itself. With --pipe they would
    travel over D-Bus as descriptors, which SELinux refuses on Enterprise Linux
    ("Connection reset by peer"). RemainAfterExit is a unit property because newer
    releases refuse the --remain-after-exit option together with --wait.
    """
    payload = base64.b64encode(json.dumps([cwd, command, account.environment()]).encode("ascii")).decode("ascii")
    chunks = [payload[i:i + _NATIVE_PAYLOAD_CHUNK] for i in range(0, len(payload), _NATIVE_PAYLOAD_CHUNK)]
    return ['/usr/bin/systemd-run', '--quiet', '--no-ask-password', '--unit=' + unit,
            '--description=DataRelay UEI ' + nonce, '--wait', '--property=RemainAfterExit=yes',
            '--property=StandardInput=null', '--property=StandardOutput=file:%s/stdout' % output_dir,
            '--property=StandardError=file:%s/stderr' % output_dir,
            '--property=Type=exec', '--property=KillMode=control-group',
            '--property=Delegate=no', '--property=SendSIGKILL=yes', '--property=TimeoutStopSec=1s',
            '--property=TimeoutStartSec=1s', '--property=RuntimeMaxSec=%.3fs' % runtime_limit,
            '--property=User=' + account.name, '--property=Group=' + str(account.gid), '--working-directory=' + cwd,
            '/usr/bin/python3', '-I', '-c', _NATIVE_GUARD, str(start_deadline),
            str(account.uid), str(account.gid), json.dumps(groups), *chunks]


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
        self.root = Path(root).absolute()
        if self.root.is_symlink():
            raise JobError("configuration","Job state root cannot be a symbolic link")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.max_concurrent = int(max_concurrent)
        self.max_per_owner = int(max_per_owner if max_per_owner is not None else max_concurrent)
        self.output_limit = int(output_limit)
        self.page_limit = int(page_limit)
        self.max_execution_seconds = int(max_execution_seconds)
        self._lock = threading.RLock()
        self._procs: Dict[str, subprocess.Popen] = {}
        self._stdin_open: Dict[str, bool] = {}
        self._native_authorities = {}
        self._native_submissions = set()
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
        from frp_control_locks import durable_replace
        durable_replace(tmp, path)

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
              retention_ttl: int = DEFAULT_RETENTION_TTL, account=None, cwd=None, patterns=None,
              authority=None, authority_deadline=None, authority_check=None) -> dict:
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
        native = account is not None
        if native:
            from drlink_mcp_full_control import allowed_cwd, identity_digest
            if (os.geteuid()!=0 or not sys.platform.startswith('linux') or not account.approved_identity
                    or not isinstance(authority,dict) or not callable(authority_check)
                    or not isinstance(authority_deadline,(int,float)) or isinstance(authority_deadline,bool)
                    or not 0 < authority_deadline-time.monotonic() <= 30):
                raise JobError('forbidden','Qualified short native execution authority required')
            self._assert_native_root()
            cwd=allowed_cwd(cwd,patterns,account)
            account.launch_options()
            fingerprint=identity_digest({'request':fingerprint,'authority':authority,'cwd':cwd,
                                        'account':account.name,'identity':account.approved_identity})
        with self._lock:
            jdir = self._dir(key)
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
            os.mkdir(str(jdir), 0o700)
            if native:
                # Preserve launch intent even on ambiguous submission; never
                # delete its durable record and invite replay.
                return self._spawn_native(key,command,owner,host_id,execution_timeout,
                    retention_ttl,fingerprint,account,cwd,authority,authority_deadline,authority_check)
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
        if os.geteuid()!=0 or not sys.platform.startswith('linux'):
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
                '-p','LoadState,ActiveState,SubState,Description,InvocationID,Result,ExecMainCode,ExecMainStatus,ControlGroup'],
                capture_output=True,text=True,timeout=3,check=False)
            fields=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
        except (OSError,subprocess.SubprocessError,ValueError) as exc:
            raise JobError('recovery_required','Native job observation unavailable') from exc
        if fields.get('LoadState')=='not-found':
            return None
        native=meta['native']
        # systemd may publish a transient unit before assigning InvocationID.
        # That is not a running identity, absence or terminal evidence; only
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

    def _native_stop(self,meta,observed):
        if observed is None:
            return
        unit=self._native_unit(meta)
        # Never signal a raw PID or an unrelated unit; compare exact owner
        # nonce and invocation before requesting cgroup-wide stop.
        current=self._native_observe(meta)
        if current is None:return
        if current['InvocationID']!=observed['InvocationID']:
            raise JobError('recovery_required','Native job invocation changed')
        try:
            subprocess.run(['/usr/bin/systemctl','stop',unit],check=True,capture_output=True,timeout=5)
        except (OSError,subprocess.SubprocessError) as exc:
            raise JobError('recovery_required','Native cgroup stop unconfirmed') from exc
        current=self._native_observe(meta)
        if current is not None and (current['ActiveState'] not in ('inactive','failed') or current.get('ControlGroup')):
            raise JobError('recovery_required','Native cgroup termination unconfirmed')

    def _spawn_native(self,key,command,owner,host_id,execution_timeout,retention_ttl,fingerprint,
                      account,cwd,authority,authority_deadline,authority_check):
        from frp_control_locks import fsync_dir
        fsync_dir(self.root)
        started=_now();nonce=uuid.uuid4().hex
        meta={'job_key':key,'owner':owner,'host_id':host_id,'state':'STARTING','fingerprint':fingerprint,
              'pid':None,'pgid':None,'pid_start_ticks':None,'started_at':started,
              'deadline_at':started+min(execution_timeout,max(0,authority_deadline-time.monotonic())),
              'retention_ttl':retention_ttl,'finished_at':None,'exit_status':None,'signal':None,'reason':None,
              'stop_requested':False,'input_total':0,'stdin_open':False,
              'native':{'nonce':nonce,'invocation':None,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                        'account':account.name,'identity':account.approved_identity,'authority':authority}}
        self._save(meta)
        self._native_authorities[key]=(authority_deadline,authority_check)
        jdir=self._dir(key)
        try:
            with open(jdir/'stdout','xb') as out,open(jdir/'stderr','xb') as err:
                os.fchmod(out.fileno(),0o600);os.fchmod(err.fileno(),0o600)
                options=account.launch_options()
                remaining=min(execution_timeout,authority_deadline-time.monotonic())
                if remaining<=2 or not authority_check():
                    raise JobError('forbidden','Native execution authority expired or revoked')
                # A fixed OS ceiling is independent of Agent connectivity. The
                # owner also checks the absolute monotonic authority deadline.
                # No renewable long-job claim is advertised by this primitive.
                unit=self._native_unit(meta)
                runtime_limit=max(.001,remaining-2)
                argv=native_launch_argv(
                    unit,nonce,account,sorted(set(options['extra_groups'])|{account.gid}),cwd,command,jdir,
                    runtime_limit=runtime_limit,start_deadline=authority_deadline-runtime_limit-1)
                # out and err only receive launch errors of systemd-run itself.
                proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,close_fds=True)
                self._procs[key]=proc;self._native_submissions.add(key)
            # Preserve STARTING until systemd reports an actual invocation.
            return self._public(self._refresh(key))
        except BaseException:
            # Never erase an uncertain native launch. Monitor/recovery fences
            # it and an independent OS maximum bounds a submitted unit.
            self._native_authorities.pop(key,None)
            raise

    def _native_finish(self,meta,state,*,exit_status=None,sig=None,reason=None,observed=None):
        self._native_stop(meta,observed)
        key=meta['job_key'];proc=self._procs.get(key)
        self._close_stdin(key)
        if proc is not None:
            try:proc.wait(timeout=3)
            except subprocess.TimeoutExpired as exc:
                raise JobError('recovery_required','Native submission outcome unconfirmed') from exc
            self._procs.pop(key,None)
        self._native_authorities.pop(key,None)
        self._native_submissions.discard(key)
        self._truncate_outputs(key)
        meta.update(state=state,exit_status=exit_status,signal=sig,reason=reason,finished_at=_now(),stdin_open=False)
        self._save(meta)
        # Only release an exact failed unit after the owner terminal receipt
        # is durable. Never clear unrelated unit failure state.
        self._cleanup_native_unit(meta)
        return meta

    def _cleanup_native_unit(self,meta):
        try:
            current=self._native_observe(meta)
            if current is not None and current['ActiveState']=='failed' and not current.get('ControlGroup'):
                subprocess.run(['/usr/bin/systemctl','reset-failed',self._native_unit(meta)],
                               check=True,capture_output=True,timeout=3)
        except (JobError,OSError,subprocess.SubprocessError):
            # A durable receipt remains authoritative. Retry on recovery or
            # retention sweep; never substitute a different unit by name.
            _LOG.warning('Native terminal unit cleanup unconfirmed')

    def _refresh_native(self,meta):
        key=meta['job_key'];native=meta['native'];proc=self._procs.get(key)
        if native['boot']!=Path('/proc/sys/kernel/random/boot_id').read_text().strip():
            return self._native_finish(meta,'UNKNOWN',reason='boot_changed')
        observed=self._native_observe(meta,allow_pending=True)
        if observed is not None and observed['InvocationID']=='':
            # Submitted but not yet assigned an invocation: not absence and
            # not a running identity. Keep STARTING.
            return meta
        if observed is None:
            if proc is not None and proc.poll() is None:
                # A pending systemd-run submission is not proof of absence.
                return meta
            return self._native_finish(meta,'UNKNOWN',reason='native_outcome_unconfirmed')
        if not native['invocation']:
            native['invocation']=observed['InvocationID'];meta['state']='RUNNING';self._save(meta)
        if observed['ActiveState'] in ('failed','inactive') or observed.get('SubState')=='exited':
            code=observed.get('ExecMainCode');status=observed.get('ExecMainStatus');result=observed.get('Result')
            if result=='timeout':return self._native_finish(meta,'TIMEOUT',reason='native_execution_deadline',observed=observed)
            if code=='1' and status is not None and status.isdecimal():
                # 125 is the selected-account pre-exec guard rejection;
                # systemd also uses 200+ for setup failures. These overlap
                # with possible shell exit codes: preserve the actual status
                # but do not claim the workload executed in ambiguous cases.
                if int(status)==125 or int(status)>=200:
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
        if any((self._dir(key)/name).stat().st_size>self.output_limit for name in ('stdout','stderr')):
            return self._native_finish(meta,'OUTPUT_LIMIT',reason='output_limit',observed=observed)
        return meta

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
            if meta.get("native"):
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
                with self._lock:
                    keys = [m["job_key"] for m in self._all_meta() if m.get("state") in ACTIVE_STATES]
                for key in keys:
                    self._refresh(key)
            except Exception as exc:  # noqa: BLE001 - monitor must survive a bad job; keep it visible
                self.monitor_errors += 1
                self.last_monitor_error = "%s: %s" % (type(exc).__name__, exc)
                _LOG.error("job monitor iteration failed: %s", self.last_monitor_error)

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
        self._owned(key, owner)
        wait = max(0, min(int(wait_ms or 0), MAX_POLL_WAIT_MS)) / 1000.0
        end = time.monotonic() + wait
        while True:
            with self._lock:
                self._refresh(key)
                meta = self._owned(key, owner)
                out = self._page(key, "stdout", stdout_cursor)
                err = self._page(key, "stderr", stderr_cursor)
            fresh = out["data_b64"] or err["data_b64"]
            if meta["state"] in TERMINAL_STATES or fresh or time.monotonic() >= end:
                break
            time.sleep(0.05)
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
            view = memoryview(bytes(data))
            deadline = time.monotonic() + 5
            try:
                while view:
                    _, ready, _ = select.select([], [fd], [], 0.2)
                    if ready:
                        n = os.write(fd, view[:4096])
                        view = view[n:]
                    elif time.monotonic() > deadline:
                        raise JobError("timeout", "job stdin is not draining")
            except BrokenPipeError as exc:
                self._close_stdin(key)
                raise JobError("closed", "job closed its stdin") from exc
            meta["input_total"] += len(data)
            if eof:
                self._close_stdin(key)
                meta["stdin_open"] = False
            self._save(meta)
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
                return self._public(self._native_finish(meta,"STOPPED",reason="stop_requested",observed=self._native_observe(meta)))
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
                    if meta.get('native') and meta['native']['boot']==Path('/proc/sys/kernel/random/boot_id').read_text().strip():
                        self._cleanup_native_unit(meta)
                    continue
                key = meta["job_key"]
                if meta.get("native"):
                    result=self._refresh_native(meta)
                    (completed if result["state"]=="DONE" else unknown).append(key)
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
                    if meta.get('native') and meta['native']['boot']==Path('/proc/sys/kernel/random/boot_id').read_text().strip():
                        self._cleanup_native_unit(meta)
                    shutil.rmtree(str(self._dir(meta["job_key"])), ignore_errors=True)
                    removed.append(meta["job_key"])
        return sorted(removed)

    def detach(self) -> None:
        """Simulate/perform Agent exit: stop supervising without killing jobs."""
        self._stop_evt.set()
        if self._monitor.is_alive():
            self._monitor.join(timeout=2)
        with self._lock:
            for key in list(self._procs):
                self._close_stdin(key)
            self._procs.clear()
            self._native_authorities.clear()
            self._native_submissions.clear()

    def shutdown_children(self) -> None:
        """Kill every still-active job of this root (tests/service shutdown) and stop monitoring."""
        self._stop_evt.set()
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
                    if meta.get("native"):
                        self._native_finish(meta,"UNKNOWN",reason="owner_shutdown",observed=self._native_observe(meta))
                    else:
                        _signal_group(meta["pgid"], signal.SIGKILL)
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

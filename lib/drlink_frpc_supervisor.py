#!/usr/bin/env python3
"""Linux frpc child isolation inside the existing drlink-client unit.

Canonical TOML stays authoritative. Derived private files reuse existing auth;
there is no management listener or credential. Only changed proxies restart.
"""
from __future__ import annotations
import ctypes
import hashlib
import json
import logging
import os
import re
import selectors
import signal
import subprocess
import struct
import time
from pathlib import Path

LOG = logging.getLogger(__name__)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def process_start(pid):
    try:
        return Path('/proc/%d/stat' % pid).read_text().rsplit(')',1)[1].split()[19]
    except (OSError, IndexError):
        return ''


def split_config(text):
    # The canonical renderer emits one flat [[proxies]] table per service.
    # Refuse unfamiliar nested layouts rather than silently changing meaning.
    sections=text.split('[[proxies]]')
    common=sections[0].strip()+'\n'
    if 'serverAddr' not in common or 'auth.token' not in common:
        raise ValueError('missing common FRP configuration')
    if re.search(r'^\s*\[',common,re.M) or 'webServer.' in common:
        raise ValueError('configuration requires the legacy FRP runtime')
    result={}
    for section in sections[1:]:
        if re.search(r'^\s*\[',section,re.M):
            raise ValueError('unsupported nested proxy configuration')
        names=re.findall(r'^name\s*=\s*("[^"\n]+")\s*$',section,re.M)
        if len(names)!=1:
            raise ValueError('invalid proxy name')
        name=json.loads(names[0])
        if name in result:raise ValueError('duplicate proxy name')
        result[name]=common+'\n[[proxies]]\n'+section.strip()+'\n'
    if not result:result['']=common  # Management-only connection.
    return result


def reject_detached_rollback_candidate(text):
    """A detached candidate draft is never ordinary auto-restart authority."""
    common=text.split("[[proxies]]",1)[0]
    if re.search(r"^\s*metadatas\.drlinkRollbackStage\s*=",common,re.M):
        raise ValueError("detached Port rollback candidate requires dedicated execution owner")


def suppress_retired_proxy_config(text,records):
    """Filter only the explicitly retired legacy proxy and its historical alias."""
    if not records:
        return text
    sections=text.split("[[proxies]]")
    # Validate the original flat canonical generation first.
    split_config(text)
    kept=[sections[0]]
    for section in sections[1:]:
        # The stock renderer emits flat scalar fields; use the same grammar
        # on supported Python versions (no Python 3.11-only tomllib).
        proxy={}
        for key in ("name","type","localIP","localPort","remotePort"):
            matches=re.findall(r"^"+key+r"\s*=\s*(.+?)\s*$",section,re.M)
            if len(matches)!=1:
                raise ValueError("invalid canonical proxy endpoint")
            proxy[key]=json.loads(matches[0])
        name=proxy["name"]
        remove=False
        for record in records.values():
            intent=record["intent"]
            from drlink_v24_runtime import remote_service_proxy_id
            suffix="-"+remote_service_proxy_id(intent["name"])
            canonical=intent["proxy_name"]
            if not canonical.endswith(suffix):
                raise ValueError("invalid retirement proxy identity")
            alias=canonical[:-len(suffix)]+"-"+intent["name"].lower()
            if name in (canonical,alias):
                if (proxy.get("type"),proxy.get("localIP"),proxy.get("localPort"),proxy.get("remotePort"))!=(
                        "tcp",intent["target_host"],intent["target_port"],intent["port"]):
                    raise ValueError("retired proxy identity conflicts with rendered endpoint")
                remove=True
            elif "release" not in record and proxy.get("remotePort")==intent["port"]:
                raise ValueError("retained retirement Port conflicts with another proxy")
        if not remove:
            kept.append(section)
    return "[[proxies]]".join(kept)


def installed_port_retirement_records(config):
    # Only the actual native Linux Agent reads its canonical control DB.
    # Isolated supervisor fixtures and other callers never touch host state.
    if Path(config)!=Path("/etc/frp/frpc.toml"):
        return {}
    from drlink_control_db import open_control_db_readonly
    from frp_frontend import agent_port_web_executions
    from drlink_control_db import ControlPlaneError
    import sqlite3
    try:
        conn=open_control_db_readonly("/")
        try:
            return agent_port_web_executions(conn)
        finally:
            conn.close()
    except (ControlPlaneError,sqlite3.Error) as exc:
        raise ValueError("Agent retirement authority unavailable") from exc


def private_write(path, text):
    tmp=path.with_name(path.name+'.tmp')
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w') as f:
            f.write(text);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)


class Child:
    def __init__(self, name, text, directory, binary):
        self.text=text;self.name=name;self.connected=False;self.ready=False;self.buffer=b''
        self.path=directory/(digest(name)+'.toml')
        private_write(self.path,text)
        self.process=None
        try:
            self.process=subprocess.Popen([binary,'-c',str(self.path)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            self.start=process_start(self.process.pid)
            os.set_blocking(self.process.stdout.fileno(),False)
        except BaseException:
            if self.process is not None:
                self.stop()
            else:
                self.path.unlink(missing_ok=True)
            raise
    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=3)
        self.process.stdout.close();self.path.unlink(missing_ok=True)
    def consume(self, data):
        self.buffer+=data
        while b'\n' in self.buffer:
            raw,self.buffer=self.buffer.split(b'\n',1)
            line=raw.decode(errors='replace').lower()
            # Parse each child's current connection epoch independently.
            if 'login to server success' in line:
                self.connected=True;self.ready=not self.name
            elif any(x in line for x in ('login server failed','login to server failed','session closed','control worker is closed','try to reconnect','try to connect to server','connect to server error','read from control stream closed')):
                self.connected=False;self.ready=False
            elif '[%s]' % self.name.lower() in line:
                if 'start proxy success' in line:self.ready=self.connected
                elif any(x in line for x in ('start proxy error','start proxy failed','stop proxy')):self.ready=False
        if len(self.buffer)>65536:self.buffer=b''  # Never persist raw FRP output.



class PrivateWebRelayAgent:
    """One-shot POSIX Agent lifecycle for an isolated native relay.

    Uses the existing signed management acquisition and stock frpc. Does not
    join the ordinary client's auto-restart supervisor: a lost private session
    must be retired by the Server and receive a new lease. Explicit installed
    qualification uses this class; ordinary Agent selection is unchanged.
    Caller schedules reconcile and owns revocation.
    """
    INSTALLED_WORKSPACE=Path('/var/lib/drlink/runtime/private-web-relay')
    INSTALLED_BINARY=Path('/usr/local/bin/frpc')

    @classmethod
    def provision_installed_attempt(cls, attempt_id):
        """Create only new, canonical owner-only material; never repair or reuse it."""
        import stat
        import sys
        from frp_control_locks import fsync_dir
        if (sys.platform != 'linux' or os.geteuid() != 0
                or not isinstance(attempt_id, str)
                or not re.fullmatch(r'[0-9a-f]{32}', attempt_id)):
            raise ValueError('installed private Relay attempt identity invalid')
        base = cls.INSTALLED_WORKSPACE
        # Validate every existing ancestor before creating a child. Never
        # chmod/chown existing shared state or follow an alternate path.
        for path in reversed(base.parents):
            try:
                info = path.lstat()
            except FileNotFoundError:
                if path != base.parent:
                    raise
                path.mkdir(mode=0o700)
                if not fsync_dir(path.parent):
                    raise ValueError('private Relay runtime durability unavailable')
                info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or path.resolve(strict=True) != path):
                raise ValueError('installed private Relay workspace ancestry unavailable')
        base.mkdir(mode=0o700,exist_ok=True)
        info = base.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o700
                or base.resolve(strict=True) != base):
            raise ValueError('installed private Relay workspace parent must be owner-only')
        if not fsync_dir(base.parent):
            raise ValueError('private Relay runtime durability unavailable')
        attempt = base / ('attempt-' + attempt_id)
        # An existing attempt is permanently consumed, including after a
        # crash before the signed reservation response. No retry or cleanup.
        attempt.mkdir(mode=0o700)
        if not fsync_dir(base):
            raise ValueError('private Relay attempt durability unavailable')
        return attempt

    def __init__(self,root,*,workspace,binary,installed=False):
        import stat
        import sys
        self.root=Path(root).resolve(strict=True)
        self.workspace=Path(workspace)
        self.binary=Path(binary)
        self.installed=installed
        if self.root==Path('/'):
            if (installed is not True or sys.platform!='linux' or os.geteuid()!=0
                    or self.binary!=self.INSTALLED_BINARY
                    or self.workspace.parent!=self.INSTALLED_WORKSPACE
                    or not re.fullmatch(r'attempt-[0-9a-f]{32}',self.workspace.name)):
                raise ValueError('installed private Agent relay requires explicit canonical qualification workspace')
            for parent in self.workspace.parents:
                info=parent.lstat()
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
                        or info.st_mode&0o022 or parent.resolve(strict=True)!=parent):
                    raise ValueError('installed private Agent workspace ancestry unavailable')
            if stat.S_IMODE(self.INSTALLED_WORKSPACE.stat().st_mode)!=0o700:
                raise ValueError('installed private Agent workspace parent must be owner-only')
        elif installed:
            raise ValueError('installed private Agent relay cannot bind isolated root')
        if (os.name!='posix'
                or not self.workspace.is_absolute()
                or self.workspace.resolve(strict=True)!=self.workspace
                or self.root not in self.workspace.parents):
            raise ValueError('private Agent relay requires isolated native workspace')
        info=self.workspace.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise ValueError('private Agent relay workspace is not owner-only')
        if not self.binary.is_absolute() or self.binary.resolve(strict=True)!=self.binary:
            raise ValueError('private Agent frpc path must be exact')
        info=self.binary.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
                or not info.st_mode&0o111):
            raise ValueError('private Agent frpc must be root-controlled and executable')
        self._binary_identity=(info.st_dev,info.st_ino)
        self._attempted=False
        self._lease_id=None
        self._lease_receipt=None
        self._deadline=None
        self._operational_deadline=None
        self._expires_at=None
        self._directory=None
        self._process=None
        self._child_group=None
        self._retired=False
        self._serving_selection_digest=None
        self._promotion_attempted=False

    def local_current(self):
        """Only local ownership/deadline evidence; never Server admission."""
        receipt=self._lease_receipt or {}
        return (self._attempted and not self._retired and self._process is not None
                and self._process.poll() is None and time.time()<self._expires_at
                and time.monotonic()<self._deadline
                and time.time()<receipt.get('renew_until',self._expires_at)
                and time.monotonic()<(getattr(self,'_operational_deadline',None) or self._deadline))

    def observe_serving_promotion(self,*,promote=False):
        """Use authenticated management only; no cached preparation becomes serving."""
        import drlink_mgmt_sync as mgmt
        if not self.local_current() or 'replacement' not in self._lease_receipt:
            raise ValueError('private Agent replacement is not locally current')
        if promote:
            if getattr(self,'_promotion_attempted',False) or getattr(self,'_serving_selection_digest',None) is not None:
                raise ValueError('private Agent promotion already consumed')
            self._promotion_attempted=True
        receipt=mgmt.request_private_web_relay_promotion(root=str(self.root),
            lease=self._lease_receipt,promote=promote)
        if not self.local_current():
            raise ValueError('private Agent deadline passed during promotion observation')
        previous=getattr(self,'_serving_selection_digest',None)
        if receipt['promotion_state']!='UNVERIFIED':
            digest=receipt['selection_digest']
            if previous is not None and digest!=previous:
                raise ValueError('private Agent serving promotion changed')
            self._serving_selection_digest=digest
            if receipt['renew_until']>self._lease_receipt['renew_until']:
                self._operational_deadline=min(self._deadline,time.monotonic()+
                    receipt['renew_until']-time.time())
                self._lease_receipt={**self._lease_receipt,'renew_until':receipt['renew_until']}
        elif previous is not None:
            raise ValueError('private Agent serving promotion unconfirmed')
        return receipt

    def start(self,lease,*,control_tls_name=None):
        """Acquire once through verified HTTPS; do not retry ambiguous delivery."""
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        if self._attempted or self._retired:
            raise ValueError('private Agent relay requires a new lease lifecycle')
        self._attempted=True
        try:
            if not isinstance(lease,dict):
                raise ValueError('private Agent relay receipt unavailable')
            self._lease_id=lease['lease_id']
            self._expires_at=lease['expires_at']
            remaining=self._expires_at-time.time()
            if not 0<remaining<=3600:
                raise ValueError('private Agent relay lease expired')
            self._deadline=time.monotonic()+remaining
            self._lease_receipt=dict(lease)
            operational=lease.get('renew_until',self._expires_at)
            if type(operational) is not int or not time.time()<operational<=self._expires_at:
                raise ValueError('private Agent operational deadline invalid')
            self._operational_deadline=min(self._deadline,time.monotonic()+operational-time.time())
            if getattr(self,'installed',False) and 'control_endpoint' not in lease:
                raise ValueError('installed Agent requires signed shared control endpoint')
            issued=mgmt.request_private_web_relay_material(root=str(self.root),
                lease=lease,control_tls_name=control_tls_name)
            connection=issued.pop('connection')
            leaf=x509.load_pem_x509_certificate(issued['certificate'].encode('ascii'))
            self._directory,paths=frontend.stage_private_web_relay_material(
                self.workspace,issued,expected_certificate_sha256=leaf.fingerprint(hashes.SHA256()).hex())
            text=frontend.render_web_relay_agent_connection(connection,
                owner_id=lease['owner_id'],agent_material=paths)
            path=self._directory.write_file('frpc.toml',text.encode('utf-8'))
            info=self.binary.stat()
            if ((info.st_dev,info.st_ino)!=self._binary_identity or info.st_uid!=0
                    or info.st_mode&0o022):
                raise ValueError('private Agent frpc identity changed')
            if (time.time()>=operational or time.monotonic()>=self._operational_deadline
                    or time.time()>=self._expires_at or time.monotonic()>=self._deadline):
                raise ValueError('private Agent relay lease expired before launch')
            self._process=subprocess.Popen([str(self.binary),'-c',str(path)],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                cwd=self._directory.name,close_fds=True,start_new_session=True)
            self._child_group=self._process.pid
            # Child creation is not proof of authenticated Login or Proxy
            # registration. The Server's native inventory owns that evidence.
            if self._process.poll() is not None:
                raise ValueError('private Agent relay child exited during launch')
            return {'lease_id':self._lease_id,'state':'CHILD_STARTED','activation':'NOT_ACTIVE'}
        except BaseException:
            self.stop()
            raise

    def stop(self):
        """Stop only the directly owned child; retain files if exit is uncertain."""
        self._retired=True
        process=self._process
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        if process is not None and process.poll() is None:
            raise ValueError('private Agent relay exit unconfirmed')
        group=getattr(self,'_child_group',None)
        if group is not None:
            try:
                os.killpg(group,0)
            except ProcessLookupError:
                self._child_group=None
            else:
                raise ValueError('private Agent process group remains')
        self._process=None
        if self._directory is not None:
            self._directory.cleanup()
            if Path(self._directory.name).exists():
                raise ValueError('private Agent relay cleanup unconfirmed')
            self._directory=None
        return {'lease_id':self._lease_id,'state':'RETIRE_REQUIRED','activation':'NOT_ACTIVE'}

    def reconcile(self,*,authority_current=None):
        """Observe authenticated Server lease authority; fail closed on loss."""
        native_authority=authority_current is None
        if native_authority:
            import drlink_mgmt_sync as mgmt
            def authority_current(_):
                promoted=getattr(self,'_serving_selection_digest',None)
                if promoted is not None:
                    receipt=self.observe_serving_promotion()
                    return (receipt['promotion_state'] in ('SERVING','SETTLED')
                            and receipt['selection_digest']==promoted)
                preparation='replacement' in (self._lease_receipt or {})
                receipt=mgmt.request_private_web_relay_lease_action(root=str(self.root),
                    lease=self._lease_receipt,action='status',
                    **({'observe_preparation':True} if preparation else {}))
                field='preparation_current' if preparation else 'authority_current'
                return receipt[field] and receipt['runtime_claimed']
        if not callable(authority_current):
            raise ValueError('private Agent relay authority observation required')
        try:
            valid=(self._attempted and not self._retired and self._process is not None
                   and self._process.poll() is None and time.time()<self._expires_at
                   and time.monotonic()<self._deadline)
            if valid:
                receipt=self._lease_receipt or {}
                until=receipt.get('renew_until',self._expires_at)
                deadline=getattr(self,'_operational_deadline',None) or self._deadline
                valid=time.time()<until and time.monotonic()<deadline
                if (valid and native_authority and 'renew_until' in receipt
                        and ('replacement' not in receipt or getattr(self,'_serving_selection_digest',None) is not None)
                        and until<self._expires_at
                        and min(until-time.time(),deadline-time.monotonic())<=300):
                    renewed=mgmt.request_private_web_relay_renewal(root=str(self.root),lease=receipt)
                    # Lost/delayed receipt is not authority to replay or
                    # revive a locally expired runtime.
                    if time.time()>=until or time.monotonic()>=deadline:
                        raise ValueError('local relay deadline passed during renewal')
                    self._operational_deadline=min(self._deadline,
                        time.monotonic()+renewed['renew_until']-time.time())
                    self._lease_receipt=renewed
                valid=valid and authority_current(self._lease_id) is True
                # A bounded network observation can return after the local
                # hard/operational deadline. Never revive the child then.
                valid=(valid and time.time()<self._expires_at and time.monotonic()<self._deadline
                    and time.time()<self._lease_receipt.get('renew_until',self._expires_at)
                    and time.monotonic()<(getattr(self,'_operational_deadline',None) or self._deadline))
        except Exception:
            valid=False
        if not valid:
            return self.stop()
        return {'lease_id':self._lease_id,'state':'CHILD_STARTED','activation':'NOT_ACTIVE'}


    def revoke(self):
        """Stop locally even if the authenticated Server revocation fails.

        No retry or replacement grant. An uncertain Server result keeps
        retirement required and the Server's lease quarantined.
        """
        import drlink_mgmt_sync as mgmt
        self.stop()
        if self._lease_receipt is None:
            raise ValueError('private Agent relay receipt unavailable')
        return mgmt.request_private_web_relay_lease_action(root=str(self.root),
            lease=self._lease_receipt,action='revoke')


class ConfigWatch:
    """Linux directory watch handles atomic config replacement.

    Periodic stat reconciliation remains the recovery path for overflow,
    lost watches, unavailable inotify or changes to the parent directory.
    """
    MASK = 0x00000FCC  # ATTRIB, CLOSE_WRITE, MOVED_FROM/TO, CREATE, DELETE, DELETE_SELF, MOVE_SELF

    def __init__(self, config):
        self.config = config
        self.fd = None
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            init = libc.inotify_init1
            init.argtypes = [ctypes.c_int]
            init.restype = ctypes.c_int
            add = libc.inotify_add_watch
            add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            add.restype = ctypes.c_int
            fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
            if fd >= 0:
                if add(fd, os.fsencode(config.parent), self.MASK) >= 0:
                    self.fd = fd
                else:
                    os.close(fd)
        except (AttributeError, OSError) as exc:
            LOG.debug("configuration event watch unavailable; using stat reconciliation (%s)", type(exc).__name__)

    def drain(self):
        changed = False
        lost = False
        # Bound work per turn during unrelated directory activity.
        for _ in range(4):
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            except OSError:
                return True, True
            if not data:
                return True, True
            offset = 0
            while offset + 16 <= len(data):
                _, mask, _, length = struct.unpack_from("=iIII", data, offset)
                offset += 16
                name = data[offset:offset + length].split(b"\0", 1)[0]
                offset += length
                if mask & (0x4000 | 0x8000 | 0x400 | 0x800):
                    changed = True
                    lost = lost or bool(mask & (0x8000 | 0x400 | 0x800))
                elif name == os.fsencode(self.config.name):
                    changed = True
        return changed, lost

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def _rollback_native_file(path,*,secret=False):
    """Exact root-owned native input; never repair or follow a changed path."""
    import stat
    path=Path(path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError("rollback native input path changed")
    for parent in path.parents:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError("rollback native input ancestry changed")
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
            or (secret and info.st_mode&0o077)):
        raise ValueError("rollback native input ownership changed")
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def _rollback_transport_identity(wire):
    import ssl
    common=wire.split("[[proxies]]",1)[0]
    matches=re.findall(r'^transport\.tls\.trustedCaFile\s*=\s*("[^"\n]+")\s*$',common,re.M)
    if len(matches)!=1:
        raise ValueError("rollback native trust unavailable")
    ca=Path(json.loads(matches[0]))
    before=_rollback_native_file(ca)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(ca))
    if not context.get_ca_certs() or _rollback_native_file(ca)!=before:
        raise ValueError("rollback native trust changed")
    return before


class OneShotRollbackChild:
    """Separate from canonical proxy children: no retry and no serving claim."""
    def __init__(self,launch,context,directory,binary):
        self.launch=dict(launch)
        self.child=None
        self.ready_seen=False
        self.failed=False
        self._log_tail=b""
        self._login_buffer=b""
        self.run_id=None
        self.adoption=None
        self.deadline=time.monotonic()+max(0,launch["expires_at"]-time.time())
        if self.deadline<=time.monotonic():
            raise ValueError("rollback candidate expired before spawn")
        # The consumed SQLite record precedes this unique private directory.
        # Never reuse unknown cold material or restart a failed child.
        self.directory=directory/("rollback-"+launch["grant_digest"])
        self.directory.mkdir(mode=0o700)
        from frp_control_locks import fsync_dir
        if not fsync_dir(directory):
            raise ValueError("rollback attempt directory durability unavailable")
        try:
            self.child=Child(context["proxy_name"],context["wire"],self.directory,binary)
        except BaseException:
            # Only remove the empty directory we just created. Never reuse
            # an ambiguous attempt or delete another child's material.
            if not any(self.directory.iterdir()):
                self.directory.rmdir()
            raise
        self.wire_digest=digest(context["wire"])
        if not self.child.start or self.child.process.poll() is not None:
            self.stop()
            raise ValueError("rollback candidate child unavailable")

    def current(self):
        child=self.child
        if (child is None or self.failed or time.monotonic()>=self.deadline
                or time.time()>=(self.adoption["expires_at"] if self.adoption else self.launch["expires_at"])
                or child.process.poll() is not None
                or process_start(child.process.pid)!=child.start):
            return False
        if self.ready_seen and not child.ready:
            return False
        self.ready_seen|=child.ready
        return True

    def observation(self):
        if not self.current():
            raise ValueError("rollback candidate child not current")
        child=self.child
        result={"version":1,"state":"CANDIDATE_CHILD_OBSERVED","activation":"NOT_ACTIVE",
            "grant_digest":self.launch["grant_digest"],"stage_digest":self.launch["stage_digest"],
            "boot_id":self.launch["boot_id"],"invocation":self.launch["invocation"],
            "parent_pid":os.getpid(),"parent_start":process_start(os.getpid()),
            "pid":child.process.pid,"process_start":child.start,"proxy_name":child.name,
            "configuration_digest":self.wire_digest,"local_ready":bool(child.ready and self.run_id),
            "run_id":self.run_id,"expires_at":self.launch["expires_at"],"observed_at":int(time.time())}
        if self.adoption is not None:
            result.update(adoption_digest=self.adoption["digest"],adoption_expires_at=self.adoption["expires_at"])
        return result

    def adopt(self,lease):
        """Continue only a live child before its old absolute AND monotonic expiry."""
        from frp_frontend import _rollback_child_identity,_web_ingress_digest
        if not self.current() or not self.run_id or not self.child.ready:
            raise ValueError("rollback child cannot be revived")
        prior=self.adoption
        if lease==prior:
            return
        if (lease["grant_digest"]!=self.launch["grant_digest"] or lease["stage_digest"]!=self.launch["stage_digest"]
                or lease["sequence"]!=(prior["sequence"]+1 if prior else 1)
                or lease["previous_digest"]!=(prior["digest"] if prior else None)
                or lease["child_identity"]!=_web_ingress_digest(_rollback_child_identity(self.observation()))
                or not lease["issued_at"]<=time.time()<lease["expires_at"]
                or lease["expires_at"]<=(prior["expires_at"] if prior else self.launch["expires_at"])
                or prior is not None and any(lease[k]!=prior[k] for k in ("effect_digest","child_identity","native_identity"))):
            raise ValueError("rollback child adoption authority changed")
        # Extend by only the authorized wall-clock delta, never reset an
        # already expired monotonic deadline or absorb a clock rollback.
        old_expiry=prior["expires_at"] if prior else self.launch["expires_at"]
        self.deadline=min(self.deadline+lease["expires_at"]-old_expiry,
            time.monotonic()+max(0,lease["expires_at"]-time.time()))
        self.adoption=dict(lease)

    def consume(self,data):
        # Do not persist native logs, which could contain login metadata.
        child=self.child
        child.consume(data)
        self._login_buffer+=data
        while b"\n" in self._login_buffer:
            raw,self._login_buffer=self._login_buffer.split(b"\n",1)
            if b"login to server success" in raw:
                match=re.search(rb"login to server success, get run id \[([A-Za-z0-9._-]{1,128})\]",raw)
                if match is None or self.run_id is not None:
                    self.failed=True
                else:
                    self.run_id=match.group(1).decode("ascii")
        if len(self._login_buffer)>65536:
            self.failed=True
            self._login_buffer=b""
        scan=(self._log_tail+data).lower()
        for marker in (b"login server failed",b"login to server failed",b"session closed",
                b"control worker is closed",b"try to reconnect",b"start proxy error",
                b"start proxy failed",b"read from control stream closed"):
            if marker in scan:
                self.failed=True
        self._log_tail=scan[-128:]
        self.ready_seen|=child.ready

    def stop(self):
        if self.child is not None:
            self.child.stop()
            self.child=None
        # Only this attempt's directory, and only after direct child exit.
        self.directory.rmdir()

    def installed_process_current(self,binary_identity):
        """Actual child/parent/executable and private configuration, no log inference."""
        if not self.current():
            return False
        try:
            proc=Path("/proc")/str(self.child.process.pid)
            exe=(proc/"exe").stat()
            fields=(proc/"stat").read_text().rsplit(")",1)[1].split()
            config=self.child.path
            before=_rollback_native_file(config,secret=True)
            return ((exe.st_dev,exe.st_ino)==binary_identity[:2]
                and int(fields[1])==os.getpid() and fields[0]!="Z"
                and digest(config.read_text(encoding="utf-8"))==self.wire_digest
                and _rollback_native_file(config,secret=True)==before and self.current())
        except (OSError,ValueError,IndexError):
            return False


class Supervisor:
    HEARTBEAT = 1.0  # live_status requires a fresh (<3 second) receipt.
    RESTART_DELAY = 5.0

    def __init__(self, config, directory, binary='/usr/local/bin/frpc'):
        self.config=Path(config);self.directory=Path(directory);self.binary=binary
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_uid!=os.geteuid():
            raise ValueError('unsafe runtime directory')
        os.chmod(self.directory,0o700)
        self.children={};self.config_hash='';self.selector=selectors.DefaultSelector();self.retry_after={}
        self._watch = ConfigWatch(self.config)
        if self._watch.fd is not None:
            self.selector.register(self._watch.fd, selectors.EVENT_READ, self._watch)
        self._fingerprint = None
        self._retirement_records = None
        self._reconcile_needed = True
        self._last_status = None
        self._next_status = 0.0
        self._next_check = 0.0
        self._rollback_child=None
        self._rollback_next_check=0.0
        self._rollback_seen=set()

    def _stat_config(self):
        try:
            st = self.config.stat()
            return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
        except OSError:
            return None

    def _unregister(self, fileobj):
        try:
            self.selector.unregister(fileobj)
        except KeyError:
            return False  # EOF already removed the registration.
        return True

    def reconcile(self):
        # Save the pre-read fingerprint so a racing replacement is detected.
        fingerprint = self._stat_config()
        text=self.config.read_text()
        reject_detached_rollback_candidate(text)
        records=installed_port_retirement_records(self.config)
        effective=suppress_retired_proxy_config(text,records)
        desired=split_config(effective)
        # Parse the entire generation before changing any live child.
        for name in set(self.retry_after) - set(desired):
            self.retry_after.pop(name)
        for name,c in list(self.children.items()):
            dead = c.process.poll() is not None
            if name not in desired or desired[name]!=c.text or dead:
                self._unregister(c.process.stdout);c.stop();del self.children[name]
                if dead and name in desired:
                    self.retry_after[name]=time.monotonic()+self.RESTART_DELAY
        for name,text_child in desired.items():
            if name not in self.children and time.monotonic()>=self.retry_after.get(name,0):
                c=Child(name,text_child,self.directory,self.binary)
                try:
                    self.selector.register(c.process.stdout,selectors.EVENT_READ,c)
                except BaseException:
                    c.stop()
                    raise
                self.children[name]=c
                self.retry_after.pop(name, None)
        self.config_hash=digest(text) if effective==text and set(self.children)==set(desired) else ''
        self._fingerprint = fingerprint
        self._retirement_records = records
        self._reconcile_needed = False

    def _stop_rollback_child(self):
        candidate=self._rollback_child
        if candidate is None:
            return
        if candidate.child is not None:
            self._unregister(candidate.child.process.stdout)
        candidate.stop()
        self._rollback_child=None
        (self.directory/"rollback-child.json").unlink(missing_ok=True)

    def _rollback_authority(self):
        """Existing installed supervisor only; locks span consume and spawn."""
        import sys
        from drlink_control_plane import ControlPlane
        from drlink_control_db import open_control_db_readonly
        from drlink_agent_lifecycle import load_lifecycle_intent
        from drlink_mcp_tls import _native_boot_id
        from frp_frontend import (agent_rollback_launches,agent_rollback_launch_context,
            consume_agent_rollback_launch,agent_rollback_adoption)
        from frp_control_locks import ExclusiveFileLock
        from contextlib import ExitStack
        from drlink_v24_runtime import _client_state_path
        if (self.config!=Path("/etc/frp/frpc.toml") or self.directory!=Path("/etc/frp/runtime-proxies")
                or Path(self.binary)!=Path("/usr/local/bin/frpc")
                or os.geteuid()!=0 or sys.platform!="linux"):
            return
        invocation=os.environ.get("INVOCATION_ID","")
        if not re.fullmatch(r"[0-9a-f]{32}",invocation) or load_lifecycle_intent("/")!="running":
            self._stop_rollback_child()
            return
        # Cheap idle read; no writable DB or crypto unless an actual attempt exists.
        conn=open_control_db_readonly("/")
        try:
            launches=agent_rollback_launches(conn)
        finally:
            conn.close()
        boot=_native_boot_id()
        now=time.time()
        candidate=self._rollback_child
        if candidate is not None:
            launch=launches.get(candidate.launch["grant_digest"])
            if (not candidate.current() or launch!={**candidate.launch,"state":"CONSUMED"}
                    or launch["boot_id"]!=boot or launch["invocation"]!=invocation):
                self._stop_rollback_child()
                return
        else:
            matches=[r for r in launches.values() if r["state"]=="PENDING"
                and r["grant_digest"] not in self._rollback_seen
                and r["invocation"]==invocation and r["boot_id"]==boot
                and 0<=now-r["observed_at"]<5 and now<r["expires_at"]]
            if len(matches)!=1:
                return
            launch=matches[0]
        state_path=_client_state_path("/")
        with ExitStack() as locks:
            # Spawn requires exclusive existing lifecycle locks. A running
            # candidate only observes a coherent read snapshot and unchanged
            # files: the signed heartbeat itself owns the upgrade lock.
            if candidate is None:
                for name in ("client-software-upgrade.lock","client-synchronize.lock","client-runtime-apply.lock"):
                    locks.enter_context(ExclusiveFileLock(state_path.with_name(name),timeout=0))
            if any(os.path.lexists(state_path.with_name(name)) for name in ("apply-pending.json","enroll-pending.json")):
                raise ValueError("rollback Agent transaction pending")
            inputs=tuple(_rollback_native_file(path,secret=secret) for path,secret in (
                (self.config,True),(state_path,True),(Path("/etc/frp/client-identity.key"),True),
                (Path(self.binary),False)))
            plane=ControlPlane("/",read_only=candidate is not None)
            try:
                if candidate is not None:
                    plane.conn.execute("BEGIN")
                    if agent_rollback_launches(plane.conn).get(launch["grant_digest"])!=launch:
                        raise ValueError("rollback candidate authority changed")
                    retained=agent_rollback_adoption(plane,launch)
                    lease=retained["lease"] if retained else None
                    if candidate.adoption is not None and lease is None:
                        raise ValueError("rollback child adoption withdrawn")
                    context=agent_rollback_launch_context(plane,launch,root="/",adoption=lease)
                    if (digest(context["wire"])!=candidate.wire_digest
                            or _rollback_transport_identity(context["wire"])!=candidate.trust_identity
                            or inputs!=candidate.input_identity
                            or tuple(_rollback_native_file(path,secret=secret) for path,secret in (
                                (self.config,True),(state_path,True),(Path("/etc/frp/client-identity.key"),True),
                                (Path(self.binary),False)))!=inputs
                            or not candidate.installed_process_current(inputs[-1])):
                        raise ValueError("rollback candidate inputs changed")
                    if lease is not None:
                        candidate.adopt(lease)
                    return
                # Validate the trusted CA before consuming the grant. Re-read
                # all inputs before spawning under the same owner locks.
                context=agent_rollback_launch_context(plane,launch,root="/")
                trust=_rollback_transport_identity(context["wire"])
                if (context["proxy_name"] in self.children or self.config_hash!=digest(self.config.read_text())
                        or not self.children or not all(c.ready and c.process.poll() is None for c in self.children.values())):
                    raise ValueError("canonical Agent generation unavailable")
                raw=subprocess.check_output(["/usr/bin/systemctl","show","drlink-client.service",
                    "-p","MainPID","-p","InvocationID","-p","KillMode"],text=True,timeout=3)
                unit=dict(line.split("=",1) for line in raw.splitlines() if "=" in line)
                if (unit.get("MainPID")!=str(os.getpid()) or unit.get("InvocationID")!=invocation
                        or unit.get("KillMode")!="control-group"):
                    raise ValueError("rollback candidate requires exact installed supervisor unit")
                self._rollback_seen.add(launch["grant_digest"])
                consumed=consume_agent_rollback_launch(plane,launch,invocation=invocation,boot_id=boot,root="/")
                if consumed!=context or tuple(_rollback_native_file(path,secret=secret) for path,secret in (
                        (self.config,True),(state_path,True),(Path("/etc/frp/client-identity.key"),True),
                        (Path(self.binary),False)))!=inputs or _rollback_transport_identity(context["wire"])!=trust:
                    raise ValueError("rollback inputs changed before spawn")
                candidate=OneShotRollbackChild(launch,context,self.directory,self.binary)
                candidate.input_identity=inputs
                candidate.trust_identity=trust
                self._rollback_child=candidate
                try:
                    if not candidate.installed_process_current(inputs[-1]):
                        raise ValueError("rollback native child identity changed")
                    self.selector.register(candidate.child.process.stdout,selectors.EVENT_READ,candidate)
                except BaseException:
                    self._stop_rollback_child()
                    raise
            finally:
                if plane.conn.in_transaction:
                    plane._rollback_open_transaction()
                plane.close()

    def _tick_rollback(self):
        now=time.monotonic()
        if self._rollback_child is not None and not self._rollback_child.current():
            self._stop_rollback_child()
        if now<self._rollback_next_check:
            return
        self._rollback_next_check=now+1
        try:
            self._rollback_authority()
            if self._rollback_child is not None:
                private_write(self.directory/"rollback-child.json",
                    json.dumps(self._rollback_child.observation(),sort_keys=True,separators=(",",":")))
        except Exception:
            # Failure cannot affect siblings or authorize another launch.
            self._stop_rollback_child()
            LOG.debug("Port rollback candidate authority unavailable")

    def snapshot(self):
        return dict(pid=os.getpid(),start=process_start(os.getpid()),invocation=os.environ.get('INVOCATION_ID',''),config_hash=self.config_hash,updated=time.time(),children={name:dict(pid=c.process.pid,start=c.start,ready=bool(c.connected and c.ready and c.process.poll() is None)) for name,c in self.children.items()})

    def _publish(self):
        snap = self.snapshot()
        # Compare semantic state, not the timestamp. A bounded heartbeat
        # preserves the existing fresh-status contract even during idle.
        state = {k: v for k, v in snap.items() if k != "updated"}
        now = time.monotonic()
        if state != self._last_status or now >= self._next_status:
            private_write(self.directory/'status.json',json.dumps(snap))
            self._last_status = state
            self._next_status = now + self.HEARTBEAT
        return snap

    def _tick(self):
        now = time.monotonic()
        if now >= self._next_check:
            self._next_check = now + self.HEARTBEAT
            if self._stat_config() != self._fingerprint:
                self._reconcile_needed = True
            try:
                if installed_port_retirement_records(self.config)!=self._retirement_records:
                    self._reconcile_needed = True
            except (OSError,ValueError):
                # No new child may be created from an unknown retirement floor.
                self.config_hash=''
                self._reconcile_needed=True
            if any(c.process.poll() is not None for c in self.children.values()):
                self._reconcile_needed = True
        if self._reconcile_needed or any(t <= now for t in self.retry_after.values()):
            try:
                self.reconcile()
            except (OSError, ValueError):
                # Preserve existing children but never announce invalid config
                # as ready. Retry at the next bounded timer or config event.
                self.config_hash = ''
                self._reconcile_needed = False
                self._fingerprint = None
                for name, t in list(self.retry_after.items()):
                    if t <= now:
                        self.retry_after[name] = now + self.HEARTBEAT
        self._tick_rollback()
        snap = self._publish()
        return snap

    def _wait(self):
        now = time.monotonic()
        deadline = min(self._next_check, self._next_status,
                       min(self.retry_after.values(), default=float("inf")))
        for key,_ in self.selector.select(max(0.0, deadline - now)):
            if key.data is self._watch:
                changed, lost = self._watch.drain()
                self._reconcile_needed |= changed
                if lost:
                    self._unregister(self._watch.fd)
                    self._watch.close()
                continue
            child = key.data
            try:
                data=os.read(key.fileobj.fileno(),65536)
            except BlockingIOError:
                LOG.debug("FRP child readiness consumed without data")
                continue
            if isinstance(child,OneShotRollbackChild):
                if data:
                    child.consume(data)
                else:
                    child.failed=True
                    self._unregister(key.fileobj)
                continue
            if data:
                child.consume(data)
            else:
                # EOF stays readable forever. Unregister immediately rather
                # than spin; the next timer observes the actual child exit.
                self._unregister(key.fileobj)
                child.connected = child.ready = False
                self._reconcile_needed = True

    def close(self):
        self._stop_rollback_child()
        for c in self.children.values():c.stop()
        self.children.clear();self.selector.close()
        self._watch.close()

    def run(self):
        stopping=False
        def stop(*_):
            nonlocal stopping
            stopping=True
        signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
        announced=''
        try:
            while not stopping:
                snap=self._tick()
                # Existing installer journal readers retain their startup contract.
                if snap['config_hash'] and snap['children'] and all(c['ready'] for c in snap['children'].values()):
                    epoch=digest(json.dumps(snap['children'],sort_keys=True)+self.config_hash)
                    if epoch!=announced:
                        print('login to server success',flush=True)
                        for name in self.children:
                            if name:print('[%s] start proxy success' % name,flush=True)
                        announced=epoch
                else:announced=''
                self._wait()
        finally:
            self.close();(self.directory/'status.json').unlink(missing_ok=True)


def read_installed_rollback_child_observation(invocation):
    """No process start or permission change; reject stale/cold status."""
    from drlink_mcp_tls import _native_boot_id
    if os.geteuid()!=0 or not re.fullmatch(r"[0-9a-f]{32}",invocation):
        return None
    base=Path("/etc/frp/runtime-proxies")
    path=base/"rollback-child.json"
    try:
        before=_rollback_native_file(path,secret=True)
        if before[2]>8192:
            return None
        status=json.loads(path.read_text(encoding="utf-8"))
        if (_rollback_native_file(path,secret=True)!=before or status["invocation"]!=invocation
                or status["boot_id"]!=_native_boot_id() or status["local_ready"] is not True
                or not 0<=time.time()-status["observed_at"]<3
                or time.time()>=status.get("adoption_expires_at",status["expires_at"])
                or not re.fullmatch(r"[0-9a-f]{64}",status["grant_digest"])
                or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",status["run_id"])
                or type(status["pid"]) is not int or status["pid"]<=1
                or type(status["parent_pid"]) is not int or status["parent_pid"]<=1
                or process_start(status["pid"])!=status["process_start"]
                or process_start(status["parent_pid"])!=status["parent_start"]):
            return None
        proc=Path("/proc")/str(status["pid"])
        binary=_rollback_native_file(Path("/usr/local/bin/frpc"))
        exe=(proc/"exe").stat()
        fields=(proc/"stat").read_text().rsplit(")",1)[1].split()
        parent_args=(Path("/proc")/str(status["parent_pid"])/"cmdline").read_bytes().split(b"\0")
        if ((exe.st_dev,exe.st_ino)!=binary[:2] or int(fields[1])!=status["parent_pid"] or fields[0]=="Z"
                or b"/usr/local/lib/drlink/drlink_frpc_supervisor.py" not in parent_args):
            return None
        config=base/("rollback-"+status["grant_digest"])/(digest(status["proxy_name"])+".toml")
        cfg_identity=_rollback_native_file(config,secret=True)
        args=(proc/"cmdline").read_bytes().split(b"\0")
        if (args!=[b"/usr/local/bin/frpc",b"-c",os.fsencode(config),b""]
                or digest(config.read_text(encoding="utf-8"))!=status["configuration_digest"]
                or _rollback_native_file(config,secret=True)!=cfg_identity
                or process_start(status["pid"])!=status["process_start"]
                or process_start(status["parent_pid"])!=status["parent_start"]):
            return None
        return status
    except (ValueError,OSError,KeyError,TypeError,IndexError):
        return None


def live_status(config, invocation):
    """Root-owned fresh exact-config/parent/child generation proof, fail closed."""
    config=Path(config);path=config.parent/'runtime-proxies/status.json'
    try:
        for p in (path,path.parent):
            st=p.lstat()
            if p.is_symlink() or st.st_uid!=os.geteuid() or st.st_mode&0o077:return None
        s=json.loads(path.read_text())
        if s['invocation']!=invocation or not invocation or not 0<=time.time()-s['updated']<3:return None
        if not s['start'] or process_start(s['pid'])!=s['start']:return None
        if s['config_hash']!=digest(config.read_text()):return None
        expected=set(split_config(config.read_text()))
        if set(s['children'])!=expected:return None
        for c in s['children'].values():
            if not c['ready'] or not c['start'] or process_start(c['pid'])!=c['start']:return None
            stat=Path('/proc/%d/stat'%c['pid']).read_text().rsplit(')',1)[1].split()
            if int(stat[1])!=s['pid'] or stat[0]=='Z':return None
        return s
    except (OSError,ValueError,KeyError,TypeError):return None


if __name__=='__main__':
    os.umask(0o077)
    config=Path('/etc/frp/frpc.toml')
    # Preserve explicitly provisioned legacy authenticated Admin API settings.
    text=config.read_text()
    reject_detached_rollback_candidate(text)
    if re.search(r'^\s*webServer\.',text,re.M):
        if installed_port_retirement_records(config):
            raise ValueError("Retained Port retirement requires native supervised runtime")
        os.execv('/usr/local/bin/frpc',['frpc','-c',str(config)])
    Supervisor(config,config.parent/'runtime-proxies').run()

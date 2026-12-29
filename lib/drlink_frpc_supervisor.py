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


ACCOUNT='drlink-frpc'
CHILD_DIRECTORY=Path('/run/drlink-frpc')
INSTALLED_CONFIG=Path('/etc/frp/frpc.toml')


def status_file(config, directory=None):
    """Renewed every second, so an installed Agent keeps it in memory and not on its disk."""
    if Path(config)==INSTALLED_CONFIG:return CHILD_DIRECTORY/'status/status.json'
    return Path(directory or Path(config).parent/'runtime-proxies')/'status.json'


def account():
    """The account frpc runs as. Only root can and must change to it."""
    if os.geteuid()!=0:return None
    import pwd
    try:return pwd.getpwnam(ACCOUNT)
    except KeyError:raise ValueError('system account %s is missing; run the Agent update again' % ACCOUNT) from None


def child_directory(user):
    CHILD_DIRECTORY.mkdir(mode=0o750,exist_ok=True)
    st=CHILD_DIRECTORY.lstat()
    if not CHILD_DIRECTORY.is_dir() or CHILD_DIRECTORY.is_symlink() or st.st_uid!=0:raise ValueError('unsafe runtime directory')
    os.chown(CHILD_DIRECTORY,0,user.pw_gid);os.chmod(CHILD_DIRECTORY,0o750)
    return CHILD_DIRECTORY


def drop_privileges(user):
    # Between fork and exec: the network-facing program never holds root.
    os.setgroups([]);os.setgid(user.pw_gid);os.setuid(user.pw_uid)
    ctypes.CDLL(None).prctl(38,1,0,0,0)  # PR_SET_NO_NEW_PRIVS


class Child:
    def __init__(self, name, text, directory, binary):
        self.text=text;self.name=name;self.connected=False;self.ready=False;self.buffer=b''
        user=account()
        if user is not None:
            directory=child_directory(user)
            # The CA is public, but its directory is not reachable without root.
            for ca in set(re.findall(r'^transport\.tls\.trustedCaFile = ("[^"\n]+")$',text,re.M)):
                copy=directory/(digest(ca)+'.crt')
                private_write(copy,Path(json.loads(ca)).read_text());os.chown(copy,0,user.pw_gid);os.chmod(copy,0o640)
                text=text.replace('transport.tls.trustedCaFile = '+ca,'transport.tls.trustedCaFile = '+json.dumps(str(copy)))
        self.path=directory/(digest(name)+'.toml')
        private_write(self.path,text)
        if user is not None:os.chown(self.path,0,user.pw_gid);os.chmod(self.path,0o640)
        self.process=subprocess.Popen([binary,'-c',str(self.path)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
            preexec_fn=(lambda: drop_privileges(user)) if user is not None else None)
        self.start=process_start(self.process.pid)
        os.set_blocking(self.process.stdout.fileno(),False)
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


class Supervisor:
    HEARTBEAT = 1.0  # live_status requires a fresh (<3 second) receipt.
    RESTART_DELAY = 5.0

    def __init__(self, config, directory, binary='/usr/local/bin/frpc'):
        self.config=Path(config);self.directory=Path(directory);self.binary=binary
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_uid!=os.geteuid():
            raise ValueError('unsafe runtime directory')
        os.chmod(self.directory,0o700)
        self.status=status_file(self.config,self.directory)
        if self.status.parent!=self.directory:
            self.status.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            os.chmod(self.status.parent,0o700)
            (self.directory/'status.json').unlink(missing_ok=True)  # of an earlier version
        self.children={};self.config_hash='';self.selector=selectors.DefaultSelector();self.retry_after={}
        self._watch = ConfigWatch(self.config)
        if self._watch.fd is not None:
            self.selector.register(self._watch.fd, selectors.EVENT_READ, self._watch)
        self._fingerprint = None
        self._reconcile_needed = True
        self._last_status = self._status_problem = None
        self._problem = None
        self._next_status = 0.0
        self._next_check = 0.0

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
        text=self.config.read_text();desired=split_config(text)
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
        self.config_hash=digest(text) if set(self.children)==set(desired) else ''
        self._fingerprint = fingerprint
        self._reconcile_needed = False
        self._problem = None

    def snapshot(self):
        return dict(pid=os.getpid(),start=process_start(os.getpid()),invocation=os.environ.get('INVOCATION_ID',''),config_hash=self.config_hash,updated=time.time(),children={name:dict(pid=c.process.pid,start=c.start,ready=bool(c.connected and c.ready and c.process.poll() is None)) for name,c in self.children.items()})

    def _publish(self):
        snap = self.snapshot()
        # Compare semantic state, not the timestamp. A bounded heartbeat
        # preserves the existing fresh-status contract even during idle.
        state = {k: v for k, v in snap.items() if k != "updated"}
        now = time.monotonic()
        if (state != self._last_status and not self._status_problem) or now >= self._next_status:
            self._next_status = now + self.HEARTBEAT
            path = self.status
            try:
                if state == self._last_status and not self._status_problem and path.exists():
                    os.utime(path)  # still the same: only its age changes
                else:
                    private_write(path,json.dumps(snap))
            except OSError as exc:
                # A full or read-only disk must not end the connections: they are the way in to repair it.
                if str(exc) != self._status_problem:
                    self._status_problem = str(exc)
                    print('WARNING: the status of the connections cannot be stored: %s' % exc, flush=True)
            else:
                self._last_status, self._status_problem = state, None
        return snap

    def _tick(self):
        now = time.monotonic()
        if now >= self._next_check:
            self._next_check = now + self.HEARTBEAT
            if self._stat_config() != self._fingerprint:
                self._reconcile_needed = True
            if any(c.process.poll() is not None for c in self.children.values()):
                self._reconcile_needed = True
        if self._reconcile_needed or any(t <= now for t in self.retry_after.values()):
            try:
                self.reconcile()
            except (OSError, ValueError) as exc:
                if str(exc) != self._problem:
                    self._problem = str(exc)
                    print('ERROR: the configuration is not in effect: %s' % exc, flush=True)
                # Preserve existing children but never announce invalid config
                # as ready. Retry at the next bounded timer or config event.
                self.config_hash = ''
                self._reconcile_needed = False
                self._fingerprint = None
                for name, t in list(self.retry_after.items()):
                    if t <= now:
                        self.retry_after[name] = now + self.HEARTBEAT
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
            if data:
                child.consume(data)
            else:
                # EOF stays readable forever. Unregister immediately rather
                # than spin; the next timer observes the actual child exit.
                self._unregister(key.fileobj)
                child.connected = child.ready = False
                self._reconcile_needed = True

    def close(self):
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
            self.close();self.status.unlink(missing_ok=True)


def live_status(config, invocation):
    """Root-owned fresh exact-config/parent/child generation proof, fail closed."""
    config=Path(config);path=status_file(config)
    try:
        for p in (path,path.parent):
            st=p.lstat()
            if p.is_symlink() or st.st_uid!=os.geteuid() or st.st_mode&0o077:return None
        # The age of the file alone counts: it is renewed every second, while the time inside is the one of the
        # last change and lies in the future for as long as the clock was set back.
        s=json.loads(path.read_text());updated=path.stat().st_mtime
        if s['invocation']!=invocation or not invocation or not 0<=time.time()-updated<3:return None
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
    config=INSTALLED_CONFIG
    # Preserve explicitly provisioned legacy authenticated Admin API settings.
    if re.search(r'^\s*webServer\.',config.read_text(),re.M):
        os.execv('/usr/local/bin/frpc',['frpc','-c',str(config)])
    Supervisor(config,config.parent/'runtime-proxies').run()

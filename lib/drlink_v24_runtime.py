#!/usr/bin/env python3
"""Agent Remote Service ↔ frpc runtime reconciler.

Desired Agent Remote Services are projected into client-state.json and
frpc.toml, preserving unrelated legacy proxies. HEALTHY requires a successful
runtime apply (unless DRLINK_SKIP_ACTIVATION is set for unit tests).
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import stat
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

from drlink_control_db import ControlPlaneError, utc_now_iso

_LOG = logging.getLogger(__name__)

V24_SERVICE_PREFIX = "rs-"
SERVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")


def remote_service_proxy_id(name: str) -> str:
    """Stable frpc/client-state service id for a v2.4 Remote Service."""
    raw = re.sub(r"[^a-z0-9._-]+", "-", str(name or "").strip().lower()).strip("-._")
    if not raw:
        raw = "svc"
    candidate = (V24_SERVICE_PREFIX + raw)[:32]
    if not SERVICE_ID_RE.fullmatch(candidate):
        candidate = (V24_SERVICE_PREFIX + re.sub(r"[^a-z0-9]+", "", raw) + "x")[:32]
    return candidate


def runtime_should_apply() -> bool:
    return str(os.environ.get("DRLINK_SKIP_ACTIVATION") or "").strip().lower() not in (
        "1",
        "yes",
        "y",
        "true",
    )


def _base(root: Optional[str]) -> Path:
    return Path(root) if root else Path("/")


def _client_state_path(root: Optional[str] = None) -> Path:
    import drlink_v24 as v24

    for path in v24._agent_state_file_candidates(
        "etc/frp/client-state.json", "client-state.json", root
    ):
        if path.is_file():
            return path
    return _base(root) / "etc/frp/client-state.json"


def _frpc_toml_path(root: Optional[str] = None) -> Path:
    import drlink_v24 as v24

    for path in v24._agent_state_file_candidates("etc/frp/frpc.toml", "frpc.toml", root):
        if path.is_file():
            return path
    return _base(root) / "etc/frp/frpc.toml"


def load_client_state(root: Optional[str] = None, *, strict: bool = False) -> dict:
    path = _client_state_path(root)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("state is not an object")
        # Historical unversioned projections remain readable. The installed
        # Agent writer and Doctor define schema 1; no explicit future version
        # may be projected or advertised as verified by this reader.
        if "schema_version" in data:
            version = data["schema_version"]
            if type(version) is not int or version != 1:
                raise ValueError("unknown Agent state schema")
        if "services" in data and not isinstance(data["services"], dict):
            raise ValueError("services is not a map")
        return data
    except (OSError, ValueError) as exc:
        if strict:
            raise ControlPlaneError(
                "RECOVERY_REQUIRED: STATE_SCHEMA_UNSUPPORTED: preserve client-state.json and use a compatible product"
            ) from exc
        return {}


def _read_protected_execution_state(root=None):
    """Read existing Linux Agent state through the owner-private boundary."""
    if not sys.platform.startswith('linux'):
        raise ControlPlaneError('Local execution identity provider is not qualified')
    base = _base(root).absolute()
    path = base / 'etc/frp/client-state.json'
    if _client_state_path(root).absolute() != path:
        raise ControlPlaneError('Execution state must belong to the local Agent')
    for directory in (base, base/'etc', path.parent):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ControlPlaneError('Unsafe execution state directory')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                or info.st_nlink != 1):
            raise ControlPlaneError('Unsafe execution state ownership or mode')
        raw = stream.read(2*1024*1024+1)
        after = os.fstat(stream.fileno())
        observed = path.lstat()
        def token(st):
            return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if len(raw)>2*1024*1024 or token(info)!=token(after) or token(after)!=token(observed):
            raise ControlPlaneError('Execution state changed during read')
    def unique(items):
        result = {}
        for key,value in items:
            if key in result:
                raise ValueError('duplicate state key')
            result[key] = value
        return result
    try:
        state = json.loads(raw,object_pairs_hook=unique)
        if (not isinstance(state,dict) or type(state.get('schema_version',1)) is not int
                or state.get('schema_version',1)!=1 or not isinstance(state.get('services',{}),dict)):
            raise ValueError('unsupported state')
        machine = state.get('machine_id') or state.get('id')
        if not isinstance(machine,str) or not machine or len(machine)>128:
            raise ValueError('missing enrolled identity')
    except (ValueError,TypeError,UnicodeError) as exc:
        raise ControlPlaneError('Invalid local execution state') from exc
    return path,state,machine


def load_approved_agent_execution(root=None):
    """Return only the approved identity for this existing enrolled Agent."""
    _,state,machine = _read_protected_execution_state(root)
    return usable_execution_profile(state,machine,root)


UEI_SECURITY_FLOOR = 2


def agent_execution_floor_required(state_path):
    path=Path(state_path)
    try:
        path.lstat()
    except FileNotFoundError:return False
    if not path.is_file() or path.is_symlink():
        raise ControlPlaneError("Unsafe Agent state for execution floor")
    def unique(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("duplicate state key")
            result[key]=value
        return result
    try:state=json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=unique)
    except (OSError,ValueError,UnicodeError) as exc:
        raise ControlPlaneError("Unable to verify Agent execution floor") from exc
    if not isinstance(state,dict):raise ControlPlaneError("Invalid Agent state")
    return "execution_identity" in state


def assert_agent_execution_candidate_compatible(state_path,candidate,*,bundle=False):
    from drlink_control_db import assert_execution_candidate_contract
    if agent_execution_floor_required(state_path):
        assert_execution_candidate_contract(candidate,"agent",bundle=bundle)


def assert_agent_execution_payload_compatible(state_path,payload):
    """Keep approved/withdrawn Agent state out of incompatible software."""
    from drlink_control_db import payload_floor_constant
    if not agent_execution_floor_required(state_path):return
    lib=Path(payload)/"usr/local/lib/drlink"
    if min(payload_floor_constant(lib/name) for name in ("drlink_v24_runtime.py","drlink_ai_agent.py"))<UEI_SECURITY_FLOOR:
        raise ControlPlaneError("UEI_SECURITY_FLOOR: incompatible Agent execution payload; no downgrade or rollback allowed")


def _approved_agent_record(state,machine):
    import drlink_v24 as v24
    import hashlib,re
    if "execution_identity" not in state:
        return None
    record=state["execution_identity"]
    # Earlier source checkpoints stored null on withdrawal. Retain denial
    # and derive a distinct review token, never mistake it for first setup.
    if record is None:
        return {"machine_id":machine,"generation":hashlib.sha256(
            ("withdrawn-agent:"+machine).encode()).hexdigest(),"profile":None}
    if (not isinstance(record,dict) or set(record) not in
            ({"machine_id","profile"},{"machine_id","generation","profile"})
            or record["machine_id"]!=machine):
        raise ControlPlaneError("Execution approval belongs to a different Agent")
    profile=record["profile"]
    if profile is not None:
        profile=v24.normalize_approved_execution_profile(profile)
    generation=record.get("generation",profile["generation"] if profile else None)
    if (not isinstance(generation,str) or not re.fullmatch("[0-9a-f]{64}",generation)
            or profile is not None and profile["generation"]!=generation):
        raise ControlPlaneError("Invalid Agent execution approval generation")
    return {"machine_id":machine,"generation":generation,"profile":profile}


def load_agent_execution_record(root=None):
    _,state,machine=_read_protected_execution_state(root)
    return _approved_agent_record(state,machine)


def agent_execution_report(root=None):
    """What the Server tells its operator about the approval here; None when it cannot be read.

    ``managed`` is what the Server needs to decide: the accounts of this host, a block by its own
    administrator, and which decision this Agent has carried out.
    """
    from drlink_mcp_full_control import approved_accounts
    try:
        record=load_agent_execution_record(root)
        receipt=execution_policy_receipt(root)
        profile=record["profile"] if record and not receipt["blocked"] else None
        report={"state":"approved" if profile else "withdrawn" if record else "none",
                "refused":approved_accounts(profile)[1] if profile else {}}
    except (ControlPlaneError,OSError,ValueError,KeyError):
        return None
    try:accounts=reportable_accounts()
    except Exception:accounts=[]      # a fault in the list of accounts never stops a heartbeat
    report["managed"]={"version":1,"accounts":accounts,"blocked":receipt["blocked"],
        "generation":profile["generation"] if profile else None,
        "policy":{key:receipt[key] for key in ("serial","id","state","reason")} if receipt["serial"] else None}
    return report


_REMOTE_FILESYSTEMS=("nfs","cifs","smb","autofs","fuse","afs","ceph","glusterfs","9p","lustre")
_remote_homes={"thread":None,"due":0.0,"known":{}}


def _remote_mounts() -> dict:
    """Mount point -> whether a look at it can wait for another machine; read without touching any of them."""
    try:lines=Path("/proc/self/mounts").read_text(encoding="utf-8",errors="replace").splitlines()
    except OSError:return {}
    return {fields[1].replace("\\040"," "):fields[2].startswith(_REMOTE_FILESYSTEMS)
            for fields in map(str.split,lines) if len(fields)>2}


def _account_identity_digest(name):
    import drlink_mcp_full_control as full
    try:return full.identity_digest(full._local_account_identity(name))
    except (full.FullControlDenied,OSError):return None


def reportable_accounts() -> list:
    """Existing accounts of this host that a person or a service could run commands with, and root.

    A heartbeat never waits for a home on another machine: those are looked at every ten minutes beside it.
    """
    import pwd,threading,time
    users=[user for user in sorted(pwd.getpwall(),key=lambda user:(user.pw_uid!=0,user.pw_uid))
           if user.pw_uid<60000 and user.pw_dir not in ("","/")
           and Path(user.pw_shell or "/bin/sh").name not in ("nologin","false","sync","shutdown","halt")]
    mounts=_remote_mounts()
    def remote(home):
        at=max((point for point in mounts if home==point or home.startswith(point.rstrip("/")+"/")),key=len,default=None)
        return at is not None and mounts[at]
    away=[user.pw_name for user in users if remote(user.pw_dir)]
    thread=_remote_homes["thread"]
    if away and (thread is None or not thread.is_alive()) and time.monotonic()>=_remote_homes["due"]:
        _remote_homes["due"]=time.monotonic()+600
        def look():
            for name in away:_remote_homes["known"][name]=_account_identity_digest(name)
        thread=_remote_homes["thread"]=threading.Thread(target=look,daemon=True)
        thread.start();thread.join(2)
    found=[]
    for user in users:
        identity=_remote_homes["known"].get(user.pw_name) if user.pw_name in away else _account_identity_digest(user.pw_name)
        if identity:found.append({"name":user.pw_name,"uid":user.pw_uid,"home":user.pw_dir,"identity":identity})
    return found[:128]


# -- decisions of the Server about AI execution on this host ------------------
# The Server decides which accounts AI operations may use here. This Agent takes a decision only from
# the signed answer to its own heartbeat, checks that it was made for this host, this enrollment and
# after every decision it knows, and then stores it as its own approval, which is what it enforces.
# An administrator of this host can always stop AI operations here; only one of this host lifts that.

def _execution_policy_path(root=None) -> Path:
    return _base(root)/"etc/frp/client-execution-policy.json"


def agent_execution_enrollment(root=None) -> str:
    """Digest of the identity that this enrollment of the host signs with, as the Server computes it."""
    import hashlib
    import drlink_mgmt_sync as mgmt
    public=mgmt.MGMT.canonicalize_pubkey_from_private(mgmt._identity_key_path(root))
    return hashlib.sha256(public.encode("utf-8")).hexdigest()


def execution_policy_receipt(root=None) -> dict:
    """What this Agent last heard from its Server about AI execution, and whether it is blocked here.

    A record of an earlier enrollment says nothing about this one, except that a block goes on.
    """
    receipt=_stored_execution_receipt(root)
    if receipt is None:
        # An approval that an earlier release withdrew here was a decision of this host's administrator.
        record=load_agent_execution_record(root)
        return dict(_NO_RECEIPT,blocked=record is not None and record["profile"] is None)
    if receipt["enrollment"]!=agent_execution_enrollment(root):
        return dict(_NO_RECEIPT,blocked=receipt["blocked"])
    return receipt


_NO_RECEIPT={"version":1,"enrollment":"","serial":0,"id":"","state":"none","reason":"","blocked":False}


def _stored_execution_receipt(root=None):
    """The record as it is on disk, for whichever enrollment; None when there is none."""
    path=_execution_policy_path(root)
    try:
        info=path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=path.parent.stat().st_uid or info.st_mode&0o077:
        raise ControlPlaneError("Unsafe record of the Server's execution decisions")
    receipt=json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(receipt,dict) or set(receipt)!=set(_NO_RECEIPT) or type(receipt["serial"]) is not int
            or type(receipt["blocked"]) is not bool or receipt["version"]!=1):
        raise ControlPlaneError("Invalid record of the Server's execution decisions")
    return receipt


def execution_blocked(root=None) -> bool:
    """Whether an administrator of this host stopped AI operations. A record that cannot be read stops them too."""
    try:
        receipt=_stored_execution_receipt(root)
    except Exception:
        return True
    return receipt is not None and receipt["blocked"]


def local_execution_receipt(root=None) -> dict:
    """The record for an administrator of this host: a damaged one must not stand in the way of a stop."""
    try:
        return execution_policy_receipt(root)
    except Exception:
        return dict(_NO_RECEIPT,state="unreadable",blocked=execution_blocked(root))


def usable_execution_profile(state,machine,root=None):
    """The approval that a command may use now. The stop of this host counts before its approval is gone."""
    return None if execution_blocked(root) else _approved_profile_from_state(state,machine)


def _store_execution_receipt(root,receipt):
    from frp_control_locks import durable_replace
    path=_execution_policy_path(root)
    fd,tmp=tempfile.mkstemp(prefix=path.name+".",suffix=".tmp",dir=str(path.parent))
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as stream:
            stream.write(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
            stream.flush();os.fsync(stream.fileno())
        durable_replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return receipt


def _execution_policy_lock(root):
    from frp_control_locks import ExclusiveFileLock
    return ExclusiveFileLock(_execution_policy_path(root).with_name("client-execution-policy.lock"))


def _checked_execution_policy(message) -> dict:
    """The decision of a signed answer in its one exact shape."""
    def digest(value):
        return isinstance(value,str) and re.fullmatch("[0-9a-f]{64}",value)
    if (not isinstance(message,dict) or set(message)!={"version","host","enrollment","serial","id","policy"}
            or message["version"]!=1 or type(message["serial"]) is not int or not 0<message["serial"]<2**62
            or not digest(message["id"]) or not digest(message["enrollment"]) or not isinstance(message["host"],str)):
        raise ControlPlaneError("The Server sent a decision about AI execution in an unknown form")
    policy=message["policy"]
    if policy is None:
        return message
    if (not isinstance(policy,dict) or set(policy)!={"default","accounts"} or not isinstance(policy["accounts"],dict)
            or not 1<=len(policy["accounts"])<=128 or policy["default"] not in policy["accounts"]
            or any(not isinstance(spec,dict) or set(spec)!={"administrative","roots","cwd","identity"}
                   or type(spec["administrative"]) is not bool or not digest(spec["identity"])
                   for spec in policy["accounts"].values())):
        raise ControlPlaneError("The Server sent a decision about AI execution in an unknown form")
    return message


def _approval_of_policy(message) -> dict:
    """The approval record that carries out a decision; every account must still be the one that was chosen."""
    import drlink_mcp_full_control as full
    policy=message["policy"]
    for name,spec in sorted(policy["accounts"].items()):
        try:identity=full._local_account_identity(name)
        except full.FullControlDenied as exc:
            raise ControlPlaneError("Account %s cannot be used: %s"%(name,exc)) from exc
        if full.identity_digest(identity)!=spec["identity"]:
            raise ControlPlaneError("Account %s is not the one that was chosen on the Server; it has changed since"%name)
        if identity["uid"]==0 and not spec["administrative"]:
            raise ControlPlaneError("Account %s is an administrator and was not approved as one"%name)
    try:
        return full.approve_execution_profile(policy["default"],{name:{key:spec[key] for key in ("administrative","roots","cwd")}
            for name,spec in policy["accounts"].items()},generation=message["id"])
    except full.FullControlDenied as exc:
        raise ControlPlaneError("The approved directories cannot be used on this host: %s"%exc) from exc


def apply_execution_policy(message,root=None) -> dict:
    """Carry out one decision of the Server. Returns the receipt; a decision that is not for this host,
    or that an earlier one of the Server replaced, raises and changes nothing."""
    message=_checked_execution_policy(message)
    with _execution_policy_lock(root):
        _,_,machine=_read_protected_execution_state(root)
        enrollment=agent_execution_enrollment(root)
        if message["host"]!=machine:
            raise ControlPlaneError("The Server sent a decision that was made for another host")
        if message["enrollment"]!=enrollment:
            raise ControlPlaneError("The Server sent a decision that was made for an earlier enrollment of this host")
        receipt=execution_policy_receipt(root)
        if message["serial"]<receipt["serial"] or (message["serial"]==receipt["serial"] and message["id"]!=receipt["id"]):
            raise ControlPlaneError("The Server sent a decision that a later one has replaced")
        record=load_agent_execution_record(root)
        held=record["profile"] if record else None
        if _stored_execution_receipt(root) is None:
            # First, so that an interruption below is not read as a withdrawal that was made on this host.
            _store_execution_receipt(root,dict(receipt,enrollment=enrollment))
        receipt=dict(receipt,version=1,enrollment=enrollment,serial=message["serial"],id=message["id"],reason="")
        token,generation=agent_enrollment_token(root),record["generation"] if record else None

        def end_held():
            if held is not None:
                persist_approved_agent_execution(root,None,expected_generation=generation)

        if receipt["blocked"]:
            end_held()
            return _store_execution_receipt(root,dict(receipt,state="blocked",reason="blocked by an administrator of this host"))
        if message["policy"] is None:
            end_held()
            return _store_execution_receipt(root,dict(receipt,state="withdrawn"))
        if held is not None and held["generation"]==message["id"]:
            return _store_execution_receipt(root,dict(receipt,state="applied"))
        try:
            profile=_approval_of_policy(message)
        except ControlPlaneError as exc:
            # A later decision replaces the earlier one also when it cannot be carried out.
            end_held()
            return _store_execution_receipt(root,dict(receipt,state="refused",reason=str(exc)[:300]))
        persist_approved_agent_execution(root,profile,expected_generation=generation,expected_enrollment=token)
        return _store_execution_receipt(root,dict(receipt,state="applied"))


def set_execution_block(blocked,root=None) -> dict:
    """The emergency stop of this host, and its end. Ending it approves nothing by itself: the present
    decision of the Server applies again with the next heartbeat."""
    if os.geteuid()!=0:
        raise ControlPlaneError("This needs an administrator of this host")
    def known_enrollment():
        try:return agent_execution_enrollment(root)
        except Exception:return ""         # a stop does not need the identity of this host
    def end_approval():
        record=load_agent_execution_record(root)
        if record is not None and record["profile"] is not None:
            persist_approved_agent_execution(root,None,expected_generation=record["generation"])
    with _execution_policy_lock(root):
        receipt=dict(local_execution_receipt(root),blocked=bool(blocked),state="blocked" if blocked else "none",reason="")
        receipt["enrollment"]=receipt["enrollment"] or known_enrollment()
        if not blocked:
            end_approval()                 # what was approved before the stop does not come back with its end
            return _store_execution_receipt(root,receipt)
        _store_execution_receipt(root,receipt)     # from here on no command starts or goes on
        try:end_approval()
        except Exception as exc:
            # An update can hold the state of the Agent for minutes, and a damaged one cannot be changed.
            logging.getLogger(__name__).info("the stored approval is removed later: %s",exc)
    return receipt


def _approved_profile_from_state(state,machine):
    record=_approved_agent_record(state,machine)
    return record["profile"] if record else None


def _execution_approval_lock(path):
    """Innermost Agent lock: held for one read-and-write of the state, nothing else."""
    from frp_control_locks import ExclusiveFileLock
    return ExclusiveFileLock(path.with_name('client-execution-approval.lock'))


def _write_agent_state_keeping_approval(path, data, *, text=None):
    """Write Agent state built from an earlier read without reviving its approval.

    Only persist_approved_agent_execution changes execution_identity. A runtime
    apply, its rollback and a snapshot restore keep the record that is on disk
    at write time. An unreadable file holds no record.
    ``text`` is written byte for byte when its record still matches that one.
    """
    key, missing = 'execution_identity', object()
    with _execution_approval_lock(path):
        try:
            live = json.loads(path.read_text(encoding='utf-8')) if path.is_file() else {}
        except ValueError:
            live = {}
        if data.get(key, missing) != live.get(key, missing):
            data = dict(data)
            data.pop(key, None)
            if key in live:
                data[key] = live[key]
            text = None
        if text is None:
            _atomic_write_json(path, data)
        else:
            _atomic_write_text(path, text)


def agent_enrollment_token(root=None):
    """Which enrollment this host has now. A removal and a new enrollment give another one,
    although the host and its machine ID stay the same."""
    import hashlib
    path,_,machine = _read_protected_execution_state(root)
    try:
        key = path.with_name('client-identity.pub').read_bytes()
    except OSError as exc:
        raise ControlPlaneError('This Agent has no enrollment identity') from exc
    return hashlib.sha256(machine.encode()+b'\0'+key).hexdigest()


def _no_installation_running(root, needed=True):
    """Hold the lock of installations and removals for the moment of the write; never wait for one."""
    import contextlib
    from frp_control_locks import ExclusiveFileLock, LockTimeout
    named = os.environ.get('DRLINK_HOST_ROLE_LOCK_FILE')
    if not needed or (not named and _base(root).absolute() != Path('/')):
        return contextlib.nullcontext()
    path = Path(named or '/run/drlink-host-role-install.lock')
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ControlPlaneError('Unsafe installation lock path')

    @contextlib.contextmanager
    def held():
        lock = ExclusiveFileLock(path, timeout=0)
        try:
            lock.__enter__()
        except LockTimeout as exc:
            raise ControlPlaneError('An installation, update or removal is running on this host. Nothing was saved. '
                                    'The Agent tries again by itself.') from exc
        try:
            yield
        finally:
            lock.__exit__(None, None, None)
    return held()


def persist_approved_agent_execution(root, profile, *, expected_generation, expected_enrollment=None):
    """The one writer of the approval on this host; the caller owns what was decided.

    ``expected_enrollment`` is the agent_enrollment_token of the review: an answer
    that was given for an enrollment that is gone is never saved for its successor.
    A withdrawal (``profile`` None) only takes away: it needs neither, so that it works
    on a host whose enrollment is damaged or whose installation does not end.

    Only ``apply_execution_policy`` (a verified decision of the Server) and ``set_execution_block``
    call it, never an execution request. Missing approval and any
    uncertain replacement remain denied; retain unrelated service state.
    """
    import drlink_v24 as v24
    import drlink_mcp_full_control as full
    from frp_control_locks import ExclusiveFileLock
    if os.geteuid()!=0:
        raise ControlPlaneError('Execution setup requires the local operator')
    def still_the_reviewed_enrollment():
        if profile is not None and expected_enrollment is not None and agent_enrollment_token(root)!=expected_enrollment:
            raise ControlPlaneError('This host was enrolled again after the review. Nothing was saved. '
                                    'Approve it again on the Server.')
    path,_,_ = _read_protected_execution_state(root)
    still_the_reviewed_enrollment()
    with ExclusiveFileLock(path.with_name('client-software-upgrade.lock')), \
         ExclusiveFileLock(path.with_name('client-synchronize.lock')), \
         _execution_approval_lock(path), \
         _no_installation_running(root, needed=profile is not None):
        path,state,machine = _read_protected_execution_state(root)
        still_the_reviewed_enrollment()
        current = _approved_agent_record(state,machine)
        original = json.dumps(state,sort_keys=True,separators=(',',':'))
        if (current['generation'] if current else None)!=expected_generation:
            raise ControlPlaneError('Execution approval changed; review current setup')
        if profile is None:
            import secrets
            generation=secrets.token_hex(32)
        else:
            profile = v24.normalize_approved_execution_profile(profile)
            generation=profile['generation']
            if current is not None and generation==current['generation'] and profile!=current['profile']:
                raise ControlPlaneError('Changed execution approval needs a new generation')
            for name in profile['accounts']:
                full.approved_execution_account(profile,name)
        record={'machine_id':machine,'generation':generation,'profile':profile}
        state['execution_identity']=record
        observed_path,observed,observed_machine = _read_protected_execution_state(root)
        if (observed_path!=path or observed_machine!=machine or
                json.dumps(observed,sort_keys=True,separators=(',',':'))!=original):
            raise ControlPlaneError('Agent state changed before execution setup commit')
        _atomic_write_json(path,state,durable=True)
        if load_agent_execution_record(root)!=record:
            raise ControlPlaneError('Execution approval persistence could not be verified')
    return profile


def _atomic_write_json(path: Path, data: dict, *, durable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        if durable:
            from frp_control_locks import durable_replace
            durable_replace(tmp,path)
        else:
            os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _atomic_write_text(path: Path, text: str, *, durable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        if durable:
            from frp_control_locks import durable_replace
            durable_replace(tmp,path)
        else:
            os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _token_from_toml(path: Path) -> str:
    if not path.is_file():
        return ""
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r'^\s*auth\.token\s*=\s*"(.*)"\s*$', line)
        if m:
            return m.group(1)
    return ""


def render_frpc_toml_text(
    *,
    server: str,
    server_port: int,
    token: str,
    host_id: str,
    services: dict,
    transport: str = "tcp",
    ca_file: str = "",
    customer_proxy=None,
) -> str:
    transport = (transport or "tcp").strip().lower() or "tcp"
    lines = [
        'serverAddr = "%s"' % server,
        "serverPort = %s" % int(server_port),
        "",
        'auth.method = "token"',
        'auth.token = "%s"' % token,
        "",
        "transport.tls.enable = true",
    ]
    if transport == "wss":
        lines.extend(
            [
                'transport.protocol = "wss"',
                'transport.tls.trustedCaFile = "%s"' % ca_file,
            ]
        )
    if customer_proxy is not None:
        # The saved Agent customer proxy must survive every runtime render;
        # dropping it silently sends the FRP control dial out Direct.
        import drlink_agent_proxy as _agent_proxy

        lines.extend(_agent_proxy.frpc_transport_lines(customer_proxy))
    for sid, item in sorted(services.items(), key=lambda kv: str(kv[0])):
        if not isinstance(item, dict):
            continue
        if item.get("enabled", True) is False:
            continue
        remote_port = item.get("remote_port")
        local_port = item.get("local_port")
        local_ip = item.get("local_ip") or "127.0.0.1"
        if remote_port is None or local_port is None:
            continue
        proxy_name = "%s-%s" % (host_id, item.get("id") or sid)
        lines.extend(
            [
                "",
                "[[proxies]]",
                'name = "%s"' % proxy_name,
                'type = "tcp"',
                'localIP = "%s"' % local_ip,
                "localPort = %s" % int(local_port),
                "remotePort = %s" % int(remote_port),
            ]
        )
    return "\n".join(lines) + "\n"


def _load_customer_proxy(root):
    """Return (saved Agent customer proxy or None, error text).

    A present but unreadable proxy setting is an error, never "no proxy":
    falling back to Direct would bypass the customer's egress boundary.
    """
    try:
        import drlink_agent_proxy as agent_proxy
    except ImportError:
        try:
            present = os.path.lexists(_client_state_path(root).with_name("agent-proxy.json"))
        except OSError:
            present = True
        if present:
            return None, "customer proxy support files are missing"
        return None, ""
    try:
        return agent_proxy.load_proxy(root), ""
    except agent_proxy.ProxyConfigError as exc:
        return None, "customer proxy configuration is invalid: %s" % exc
    except OSError as exc:
        return None, "customer proxy configuration is unreadable: %s" % exc.__class__.__name__


def validate_frpc_toml_text(text: str) -> None:
    if "serverAddr" not in text or "auth.token" not in text:
        raise ControlPlaneError("Generated frpc configuration is missing required fields")
    if "[[proxies]]" in text and "remotePort" not in text:
        raise ControlPlaneError("Generated frpc configuration has proxies without remotePort")


def dependency_problem(plane_db, row, *, root: Optional[str] = None, identity: Optional[dict] = None) -> Optional[str]:
    """Why this Remote Service leads nowhere, or to another device than the one that is meant; None when it does not."""
    import drlink_v24 as v24

    return v24._service_dependency_status(plane_db, row["service_object"]) or v24._destination_dependency_status(
        plane_db, row["destination"], root=root, destination_client_id=row["destination_client_id"], identity=identity)


def build_desired_runtime_services(
    plane_db,
    state: dict,
    *,
    root: Optional[str] = None,
    only_name: Optional[str] = None,
) -> dict:
    """Merge legacy client-state services with v2.4 Remote Services."""
    pending_web_names={row["name"].casefold() for row in plane_db.conn.execute(
        "SELECT name FROM agent_object_catalog WHERE kind='pending-web-publication'")}
    pending_web_proxy_ids=pending_web_names|{remote_service_proxy_id(name).casefold() for name in pending_web_names}
    services = {}
    rows = list(
        plane_db.conn.execute(
            "SELECT * FROM agent_remote_services WHERE delete_pending = 0 ORDER BY name"
        )
    )
    # Pending deletion still owns the legacy alias: never project it again.
    canonical_names = {
        str(row["name"]).strip().lower()
        for row in plane_db.conn.execute("SELECT name FROM agent_remote_services")
    }
    raw = state.get("services") if isinstance(state.get("services"), dict) else {}
    for sid, rec in raw.items():
        if not isinstance(rec, dict):
            continue
        sid_s = str(sid)
        # Once an enrolled/bootstrap service has been projected into the
        # canonical Agent Remote Service catalog, the DB row owns runtime
        # generation. Emitting both forms would bind the same public port twice.
        if (sid_s.strip().lower() in canonical_names
                or sid_s.strip().casefold() in pending_web_proxy_ids
                or str(rec.get("id") or sid_s).strip().casefold() in pending_web_proxy_ids):
            continue
        # Drop prior v2.4 projections; rebuild from desired DB.
        if sid_s.startswith(V24_SERVICE_PREFIX) or rec.get("v24_remote_service"):
            continue
        services[sid_s] = dict(rec)
        services[sid_s]["id"] = services[sid_s].get("id") or sid_s

    import drlink_v24 as v24

    # Operation-local only: never retain identity across lifecycle/CLI calls.
    identity = None
    for row in rows:
        name = str(row["name"])
        if name.casefold() in pending_web_names:
            raise ControlPlaneError("Conflicting Port and FQDN Remote Service identities; synchronize before runtime apply")
        if only_name is not None and name.lower() != only_name.lower():
            continue
        proxy_id = remote_service_proxy_id(name)
        enabled = bool(row["enabled"]) and str(row["status"] or "") != "DISABLED"
        endpoint_port = row["endpoint_port"]
        # Dependency / offline pending → do not emit a live proxy. The dependency
        # itself decides, never the stored reason: that is text for people, and it
        # also holds runtime verification results, which are no dependency failure.
        if not enabled:
            continue
        if endpoint_port is None or int(row["pending_allocation"] or 0):
            continue
        if identity is None:
            identity = v24.load_agent_identity(root)
        if dependency_problem(plane_db, row, root=root, identity=identity):
            continue
        # Resolve local target from desired row fields stored at set time via catalog.
        target_host = "127.0.0.1"
        target_port = None
        sobj = None
        try:
            cat = plane_db.conn.execute(
                "SELECT payload FROM agent_object_catalog WHERE kind='service-object' AND name=? COLLATE NOCASE",
                (row["service_object"],),
            ).fetchone()
            sobj = json.loads(cat["payload"]) if cat else v24.get_service_object(plane_db, row["service_object"])
            if sobj is not None:
                target_port = int(sobj["port"] if not isinstance(sobj, dict) else sobj.get("port"))
            dest = str(row["destination"] or "")
            host_name = identity.get("hostname") or identity.get("label") or ""
            self_machine_id = str(identity.get("machine_id") or "").strip()
            bound_client_id = str(row["destination_client_id"] or "").strip()
            self_bound = bool(self_machine_id and bound_client_id == self_machine_id)
            if (
                not self_bound
                and dest
                and host_name
                and dest.lower() != host_name.lower()
                and dest.lower() not in ("this-host", "this_host", "self")
            ):
                # Routed destination: local_ip is the destination address.
                obj = plane_db.get_object(dest) if hasattr(plane_db, "get_object") else None
                if obj and obj["type"] in ("host", "fqdn"):
                    vals = plane_db._object_values(obj["id"])
                    if vals:
                        target_host = vals[0]
                else:
                    cat = plane_db.conn.execute(
                        "SELECT payload FROM agent_object_catalog WHERE kind='network-object' AND name=? COLLATE NOCASE",
                        (dest,),
                    ).fetchone()
                    catalog_vals = []
                    if cat:
                        try:
                            payload = json.loads(cat["payload"] or "{}")
                        except (TypeError, ValueError):
                            payload = {}
                        catalog_vals = [str(v) for v in (payload.get("values") or []) if v not in (None, "")]
                    if catalog_vals:
                        target_host = catalog_vals[0]
                    else:
                        target_host = dest
        except Exception as exc:
            _LOG.warning("cannot resolve enrolled Remote Service target %s (%s); omitting runtime row",
                         row["name"], type(exc).__name__)
            continue
        if target_port is None:
            continue
        services[proxy_id] = {
            "id": proxy_id,
            "name": name,
            "preset": "custom",
            "protocol": "tcp",
            "local_ip": target_host,
            "local_port": int(target_port),
            "remote_port": int(endpoint_port),
            "enabled": True,
            "v24_remote_service": True,
            "pool_class": row["pool_class"] or "normal",
        }
    return services


def _frpc_proxy_names(host_id: str, services: dict) -> set:
    return {
        "%s-%s" % (host_id, rec.get("id") or sid)
        for sid, rec in services.items()
        if isinstance(rec, dict) and rec.get("enabled", True) is not False
    }


def _stop_frpc_for_recovery(root: Optional[str] = None) -> None:
    """Stop the Agent connection: the last resort when a withdrawn service may still be reachable."""
    if root and str(root).rstrip("/") not in ("", "/"):
        return  # Isolated test root: never operate a host unit.
    common = Path(__file__).resolve().with_name("frp-client-common.sh")
    try:
        subprocess.run(
            ["bash", "-c", 'source "$1"; frp_client_stop', "drlink-recovery", str(common)],
            check=True, capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ControlPlaneError("Agent stop/disable could not be verified") from exc


def _restart_frpc(root: Optional[str] = None) -> None:
    if str(os.environ.get("FRP_SKIP_SYSTEMD") or "").strip() == "1":
        return
    if root and str(root).rstrip("/") not in ("", "/"):
        # Disposable test root — do not touch host systemd.
        return
    if str(os.environ.get("DRLINK_FAULT_RUNTIME_RESTART") or "").strip().lower() in (
        "1",
        "yes",
        "y",
        "true",
    ):
        raise ControlPlaneError("frpc reload/restart failed (injected fault)")
    try:
        subprocess.run(
            ["systemctl", "restart", "drlink-client"],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except FileNotFoundError:
        try:
            subprocess.run(
                ["launchctl", "kickstart", "-k", "system/com.datarelay.drlink.frpc"],
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )
        except FileNotFoundError:
            return
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or exc.stdout or str(exc)).strip()
            raise ControlPlaneError("failed to restart macOS Agent runtime: %s" % detail) from exc
        return
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip()
        raise ControlPlaneError("failed to restart drlink-client: %s" % detail) from exc


def _agent_binary(root: Optional[str] = None) -> str:
    """The installed frpc; on macOS it lies with the state of the Agent."""
    if sys.platform == 'darwin':
        return str(_client_state_path(root).parent / 'bin' / 'frpc')
    return '/usr/local/bin/frpc'


def _agent_service_instance() -> tuple:
    """(pid, invocation) of the running Agent connection service; (0, '') when it does not run.

    The process itself has to be the supervisor: metadata of the unit alone is no evidence of what runs.
    """
    try:
        if sys.platform == 'darwin':
            out = subprocess.check_output(['launchctl', 'print', 'system/' + _DARWIN_FRPC_LABEL],
                                          text=True, timeout=5, stderr=subprocess.DEVNULL)
            top = dict(re.findall(r'(?m)^\t(state|pid) = (\S+)$', out))
            if top.get('state') != 'running':
                return 0, ''
            pid, invocation = int(top.get('pid') or 0), ''
            command = subprocess.check_output(['/bin/ps', '-o', 'command=', '-p', str(pid)], text=True, timeout=5)
        elif sys.platform.startswith('linux'):
            out = subprocess.check_output(['systemctl', 'show', 'drlink-client', '-p', 'ActiveState', '-p',
                                           'InvocationID', '-p', 'MainPID'], text=True, timeout=5)
            data = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
            pid, invocation = int(data.get('MainPID') or 0), data.get('InvocationID') or ''
            if data.get('ActiveState') != 'active' or not re.fullmatch(r'[0-9a-f]{32}', invocation):
                return 0, ''
            command = Path('/proc/%d/cmdline' % pid).read_bytes().replace(b'\0', b' ').decode('utf-8', 'replace')
        else:
            return 0, ''  # Windows has its own native path.
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0, ''
    return (pid, invocation) if 'drlink_frpc_supervisor.py' in command else (0, '')


def live_services(root: Optional[str] = None) -> Optional[dict]:
    """What runs now for each proxy name (see ``drlink_frpc_supervisor.live_state``); None without proof."""
    from drlink_frpc_supervisor import live_state

    pid, invocation = _agent_service_instance()
    return live_state(_frpc_toml_path(root), invocation, pid) if pid else None


def _injected_fault(*names) -> bool:
    return any(str(os.environ.get('DRLINK_FAULT_RUNTIME_' + name) or '').strip().lower() in ('1', 'yes', 'true', 'y')
               for name in names)


def _current_runtime_ready(root, host_id, expected) -> bool:
    """True when every service of ``expected`` is up now with its present settings.

    Without services: when the Agent has a connection to the Server.
    """
    if _injected_fault('VERIFY', 'RESTART', 'CONFIG'):
        return False
    if _isolated_skip_fixture(root):
        return True  # Exact isolated, activation-disabled test fixture only.
    live = live_services(root)
    if live is None:
        return False
    names = _frpc_proxy_names(host_id, expected)
    if not names:
        return any(state['connected'] for state in live.values())
    return all(name in live and live[name]['ready'] and live[name]['current'] for name in names)


def _changed_proxies(before: Optional[str], after: str) -> tuple:
    """(names to start with new settings, names that must go away, whether the common settings changed)."""
    from drlink_frpc_supervisor import common_text, split_config

    new = split_config(after)
    try:
        old = split_config(before or '')
    except ValueError:
        return set(new), set(), False
    common = common_text(before) != common_text(after)
    return {name for name in new if old.get(name) != new[name]}, set(old) - set(new), common


def _await_services(root, changed: set, removed: set, *, timeout_seconds=60) -> tuple:
    """Wait for the services that this change touches. Returns ({name: why it is not up}, names still there).

    Services that it does not touch are neither waited for nor able to fail it. A service that the Server refuses
    is not waited for to the end: the supervisor goes on asking, and its status says why.
    """
    until, refused = time.monotonic() + timeout_seconds, {}
    while True:
        live, now = live_services(root), time.monotonic()
        if live is not None:
            waiting = {name: live.get(name) or {} for name in changed
                       if not (live.get(name) or {}).get('ready') or not live[name]['current']}
            left = {name for name in removed if name in live}
            for name in set(refused) - set(waiting):
                refused.pop(name)
            for name, state in waiting.items():
                if state.get('reason') and state.get('connected') and state.get('current'):
                    refused.setdefault(name, now)
            if not left and all(now - refused.get(name, now) >= _REFUSED_SECONDS for name in waiting):
                return {name: state.get('reason') or 'it did not start in time' for name, state in waiting.items()}, left
        if now >= until:
            if live is None:
                raise ControlPlaneError('The Agent service does not report the state of its connections.')
            return {name: state.get('reason') or 'it did not start in %d seconds' % timeout_seconds
                    for name, state in waiting.items()}, left
        time.sleep(.2)


_REFUSED_SECONDS = 12.0
_DARWIN_FRPC_LABEL = 'com.datarelay.drlink.frpc'


def _agent_runtime_intent_snapshot(plane_db) -> tuple:
    """Fields that authorize the exact Agent proxy set and public endpoints."""
    return tuple(tuple(row) for row in plane_db.conn.execute(
        "SELECT name, destination, destination_client_id, service_object, "
        "enabled, endpoint_port, pending_allocation, delete_pending, "
        "pool_class, enrollment_seed, updated_at, rowid "
        "FROM agent_remote_services ORDER BY name"
    ))


def _prior_exact_proxy_present(toml_text: str, host_id: str, proxy_id: str,
                               prior: dict) -> bool:
    """Check all required fields in one rendered TOML proxy block."""
    try:
        required = {
            'name = "%s-%s"' % (host_id, proxy_id),
            'type = "tcp"',
            'localIP = "%s"' % prior['local_ip'],
            'localPort = %s' % int(prior['local_port']),
            'remotePort = %s' % int(prior['remote_port']),
        }
    except (KeyError, TypeError, ValueError):
        return False
    return any(required.issubset(set(block.splitlines()))
               for block in toml_text.split('[[proxies]]')[1:])


def apply_agent_runtime(
    plane_db,
    *,
    root: Optional[str] = None,
    names: Optional[list] = None,
    force_reapply: bool = False,
    before_generation_change=None,
) -> dict:
    """Serialize all Agent runtime applies through activation and restart.

    A signed delete can commit while another apply is restarting FRP. Its own
    apply waits here and must correct the final generation before delete can
    report success. The lock is separate from SQLite: drlink-client's
    ExecStartPre writes the DB, so holding BEGIN IMMEDIATE through restart
    would deadlock. Keep the lock inode for concurrent waiters.
    """
    if not runtime_should_apply():
        return {"ok": True, "skipped": True, "applied": [], "removed": [], "generation": 0}
    if plane_db.conn.in_transaction:
        # Public set/unset and Bundle Apply commit desired state before this
        # boundary. Waiting for the runtime lock while holding a DB writer
        # would invert the order against restart's DB-writing ExecStartPre.
        return {
            "ok": False, "applied": [], "removed": [], "generation": 0,
            "error": "Agent runtime activation requires committed intent; retry after the control transaction",
        }
    from frp_control_locks import ExclusiveFileLock, LockTimeout

    lock_path = _client_state_path(root).with_name('client-runtime-apply.lock')
    try:
        with ExclusiveFileLock(lock_path, timeout=180):
            return _apply_agent_runtime_serialized(
                plane_db, root=root, names=names, force_reapply=force_reapply,
                before_generation_change=before_generation_change)
    except LockTimeout:
        return {
            "ok": False, "applied": [], "removed": [], "generation": 0,
            "error": "Agent runtime activation is busy; retry synchronization",
        }


def _apply_agent_runtime_serialized(
    plane_db,
    *,
    root: Optional[str] = None,
    names: Optional[list] = None,
    force_reapply: bool = False,
    before_generation_change=None,
) -> dict:
    """Render the wanted Remote Services and put those that changed into effect, each on its own.

    ``ok``: the configuration is stored, what was withdrawn is gone, and the shared settings work. ``failed`` names the
    services that are not up although they are wanted, each with its reason; they are tried again without another
    command, and no other service is touched by it. ``status`` of each service is recorded accordingly.
    """
    if not runtime_should_apply():
        return {"ok": True, "skipped": True, "applied": [], "removed": [], "generation": 0}

    try:
        state = load_client_state(root, strict=True)
    except ControlPlaneError as exc:
        return {"ok": False, "applied": [], "removed": [], "error": str(exc), "generation": 0}
    if not state:
        return {
            "ok": False,
            "applied": [],
            "removed": [],
            "error": "client-state.json is missing; cannot apply Remote Service runtime",
            "generation": 0,
        }

    customer_proxy, proxy_error = _load_customer_proxy(root)
    if proxy_error:
        return {
            "ok": False, "applied": [], "removed": [], "generation": 0,
            "error": proxy_error,
        }

    prev_toml = _frpc_toml_path(root)
    prev_state_path = _client_state_path(root)
    backup_toml = None
    backup_state = None
    try:
        if prev_toml.is_file():
            backup_toml = prev_toml.read_text(encoding="utf-8")
        if prev_state_path.is_file():
            backup_state = prev_state_path.read_text(encoding="utf-8")
    except OSError:
        pass

    intent_snapshot = _agent_runtime_intent_snapshot(plane_db)
    desired = build_desired_runtime_services(plane_db, state, root=root)
    if _agent_runtime_intent_snapshot(plane_db) != intent_snapshot:
        return {
            "ok": False, "applied": [], "removed": [], "generation": 0,
            "error": "Agent Remote Service intent changed during runtime projection; retry synchronization",
        }
    if names is not None:
        want = {remote_service_proxy_id(n) for n in names}
        # Still keep legacy + selected; drop other v24 not in names only when names filter set
        # for full reconcile names is None.
        filtered = {}
        for sid, rec in desired.items():
            if not rec.get("v24_remote_service") or sid in want:
                filtered[sid] = rec
        desired = filtered

    host_id = _state_host_id(state)

    if names is None and backup_toml is not None:
        # A transiently incomplete catalog must not replace a previously
        # installed enrollment proxy with a smaller, otherwise valid FRP
        # generation. The signed Server revoke path clears its endpoint (or
        # marks deletion) before runtime projection, so it remains removable.
        previous = state.get("services") if isinstance(state.get("services"), dict) else {}
        for row in plane_db.conn.execute(
            "SELECT name, endpoint_port FROM agent_remote_services WHERE "
            "enrollment_seed=1 AND enabled=1 AND delete_pending=0 AND "
            "pending_allocation=0 AND endpoint_port IS NOT NULL ORDER BY name"
        ):
            proxy_id = remote_service_proxy_id(row["name"])
            old = previous.get(proxy_id)
            if not isinstance(old, dict) or not old.get("v24_remote_service"):
                continue
            try:
                prior_port = int(old["remote_port"])
            except (KeyError, TypeError, ValueError):
                continue
            if prior_port != int(row["endpoint_port"]):
                continue
            if not _prior_exact_proxy_present(backup_toml, host_id, proxy_id, old):
                continue
            if (proxy_id not in desired
                    and _current_runtime_ready(root, host_id, {proxy_id: old})):
                error = ("Runtime projection incomplete for %s; previous "
                         "generation preserved" % row["name"])
                changed = _transition_runtime_service(
                    plane_db, row["name"], "DEGRADED", error, utc_now_iso(),
                    expected={"enrollment_seed": 1, "enabled": 1, "delete_pending": 0,
                              "pending_allocation": 0, "endpoint_port": row["endpoint_port"]})
                plane_db.commit_if_autonomous()
                current = plane_db.conn.execute(
                    "SELECT enabled, delete_pending, pending_allocation, endpoint_port "
                    "FROM agent_remote_services WHERE name=? COLLATE NOCASE", (row["name"],)
                ).fetchone()
                if (changed and current is not None and current['enabled']
                        and not current['delete_pending'] and not current['pending_allocation']
                        and current['endpoint_port'] == row['endpoint_port']):
                    return {
                        "ok": False, "applied": [], "removed": [], "generation": 0,
                        "error": error,
                    }

    token = _token_from_toml(prev_toml)
    if not token:
        return {
            "ok": False,
            "applied": [],
            "removed": [],
            "error": "Link Control token unavailable; cannot regenerate frpc.toml",
            "generation": 0,
        }

    server = str(state.get("frp_server") or "").strip()
    server_port = int(state.get("frp_server_port") or 0)
    transport = str(state.get("frp_transport") or "tcp").strip().lower() or "tcp"
    if not server or server_port < 1:
        return {
            "ok": False,
            "applied": [],
            "removed": [],
            "error": "frp server endpoint missing from client-state",
            "generation": 0,
        }

    if transport not in ("tcp", "wss"):
        return {
            "ok": False,
            "applied": [],
            "removed": [],
            "error": "unsupported Link Control transport '%s' (expected tcp or wss)" % transport,
            "generation": 0,
        }

    ca_file = ""
    if transport == "wss":
        # Bind WSS trust to this Agent's existing state layout. Linux keeps
        # the CA under /etc/drlink; macOS maps both into the same flat state
        # directory (including an overridden FRP_MACOS_STATE_ROOT).
        state_path = _client_state_path(root)
        linux_state_path = _base(root) / "etc/frp/client-state.json"
        ca_path = (_base(root) / "etc/drlink/allocator-ca.crt"
                   if state_path == linux_state_path
                   else state_path.with_name("allocator-ca.crt"))
        # Never rewrite a working WSS runtime with an empty trust anchor.
        if not ca_path.is_file():
            return {
                "ok": False,
                "applied": [],
                "removed": [],
                "error": "the CA of the Link Server is required for Link Control over WSS",
                "generation": 0,
            }
        ca_file = str(ca_path)

    new_state = dict(state)
    new_state["services"] = desired
    new_state["management_only"] = not any(
        isinstance(r, dict) and r.get("enabled", True) is not False for r in desired.values()
    )

    real_runtime = not root or str(root).rstrip('/') in ('', '/')
    failed = {}

    def refuse(message):
        return {"ok": False, "applied": [], "removed": [], "generation": 0, "error": message}

    try:
        toml_text = render_frpc_toml_text(
            server=server,
            server_port=server_port,
            token=token,
            host_id=host_id,
            services=desired,
            transport=transport,
            ca_file=ca_file,
            customer_proxy=customer_proxy,
        )
        validate_frpc_toml_text(toml_text)
        changed, removed, common_changed = _changed_proxies(backup_toml, toml_text)
        if _injected_fault('CONFIG'):
            raise ControlPlaneError("invalid generated runtime config (injected fault)")
    except (ControlPlaneError, ValueError) as exc:
        return refuse(str(exc))
    stale = "Agent Remote Service intent changed before runtime activation; retry synchronization"
    if _agent_runtime_intent_snapshot(plane_db) != intent_snapshot:
        return refuse(stale)

    # Nothing to change and everything up: metadata alone never touches a connection.
    if not force_reapply and toml_text == backup_toml and _current_runtime_ready(root, host_id, desired):
        metadata_updated = state != new_state
        if metadata_updated:
            _write_agent_state_keeping_approval(prev_state_path, new_state)
        if names is None:
            mark_runtime_status(plane_db, ok=True)
        return {'ok': True, 'no_change': True, 'metadata_updated': metadata_updated,
                'applied': [], 'removed': [], 'failed': {}, 'error': '', 'generation': 0,
                'host_id': host_id, 'toml': str(prev_toml)}

    running = real_runtime and bool(_agent_service_instance()[0])
    if running and common_changed:
        # Every service depends on these settings, and none can be connected twice. So they are proven with a
        # connection of their own before the ones that work are given up.
        from drlink_frpc_supervisor import probe
        problem = probe(toml_text, prev_toml.parent / 'runtime-proxies', _agent_binary(root))
        if problem:
            return refuse("The new connection settings do not work, so the present ones stay in use: %s." % problem)
    if _agent_runtime_intent_snapshot(plane_db) != intent_snapshot:
        return refuse(stale)  # the probe may have taken a while

    touched = [rec.get("name") for sid, rec in desired.items() if isinstance(rec, dict) and rec.get("name")
               and "%s-%s" % (host_id, rec.get("id") or sid) in changed]
    # A caller that kept these services HEALTHY because their proof still held publishes first that it does not.
    if before_generation_change is not None and (touched or force_reapply):
        before_generation_change(touched)
    with plane_db.batch():
        for name in touched:
            plane_db.conn.execute('UPDATE agent_remote_services SET runtime_verified = 0 '
                                  'WHERE delete_pending = 0 AND name = ? COLLATE NOCASE', (name,))
    withdrawn = removed | {name for name in changed if backup_toml and 'name = "%s"' % name in backup_toml}
    try:
        _write_agent_state_keeping_approval(prev_state_path, new_state)
        _atomic_write_text(prev_toml, toml_text)
    except Exception as exc:
        # The running services still follow the previous file. That is right unless it holds something withdrawn.
        try:
            if backup_state is not None:
                _write_agent_state_keeping_approval(prev_state_path, json.loads(backup_state), text=backup_state)
        except Exception as again:
            exc = RuntimeError("%s; the previous state file could not be written back either (%s)" % (exc, again))
        if withdrawn:
            return refuse("%s %s" % (exc, _stop_for_withdrawn(plane_db, root)))
        return refuse(str(exc))
    try:
        if not running:
            _restart_frpc(root)
        if _injected_fault('RESTART', 'VERIFY'):
            raise ControlPlaneError("Agent runtime activation failed (injected fault)")
        if real_runtime:
            failed, left = _await_services(root, changed, removed)
            if left:
                return refuse("A withdrawn service is still running. " + _stop_for_withdrawn(plane_db, root))
    except Exception as exc:
        # The configuration is stored and is what is wanted; the service manager and the supervisor go on with it.
        # A restart cannot bring back what was withdrawn. Whether an old process still runs is not known here.
        if running and removed:
            return refuse("%s %s" % (exc, _stop_for_withdrawn(plane_db, root)))
        return refuse(str(exc))
    if names is None:
        if real_runtime:
            mark_runtime_status(plane_db, ok=True)
        else:
            current_ready = _current_runtime_ready(root, host_id, desired)
            mark_runtime_status(
                plane_db, ok=current_ready,
                reason="Runtime proxy is not ready in the active generation."
                if not current_ready else "",
            )
    failed = {rec.get("name") or sid: failed["%s-%s" % (host_id, rec.get("id") or sid)]
              for sid, rec in desired.items()
              if isinstance(rec, dict) and "%s-%s" % (host_id, rec.get("id") or sid) in failed}

    applied = [
        sid
        for sid, rec in desired.items()
        if isinstance(rec, dict) and rec.get("v24_remote_service")
    ]
    generation = int(os.environ.get("DRLINK_RUNTIME_GENERATION") or 0) + 1
    return {
        "ok": True,
        "applied": applied,
        "removed": sorted(removed),
        "failed": failed,
        "error": "",
        "generation": generation,
        "host_id": host_id,
        "toml": str(prev_toml),
    }


def _stop_for_withdrawn(plane_db, root) -> str:
    """End every connection because a withdrawn one may still be open. Returns what the operator has to know."""
    problems = []
    try:
        _stop_frpc_for_recovery(root)
    except Exception:
        problems.append("the Agent could not be stopped, so the withdrawn service may still be reachable")
    try:
        _invalidate_runtime_for_restrictive_recovery(plane_db)
        plane_db.commit_if_autonomous()
    except Exception:
        problems.append("the status of the services could not be stored")
    return "RECOVERY_REQUIRED: " + ("; ".join(problems) if problems else
                                    "the Agent was stopped. Repair the cause, then run: sudo drlink system resume")


def _configured_v24_runtime_ports(root: Optional[str] = None) -> dict:
    """Map the exact Remote Services *included* in the installed frpc generation.

    The runtime only verifies proxies rendered in client-state/frpc.toml.
    Excluded rows (missing Service Object, invalid destination, mismatched
    endpoint, or stale projection) are not proven HEALTHY merely because
    the new frpc process successfully registered other proxies.
    """
    state = load_client_state(root)
    services = state.get("services")
    if not isinstance(services, dict):
        return {}
    included = {}
    for sid, record in services.items():
        if not isinstance(record, dict) or not record.get("v24_remote_service"):
            continue
        if record.get("enabled", True) is False:
            continue
        name = str(record.get("name") or "").strip()
        if not name or str(sid) != remote_service_proxy_id(name):
            continue
        if str(record.get("id") or sid) != str(sid):
            continue
        try:
            port = int(record["remote_port"])
            local_port = int(record["local_port"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (1 <= port <= 65535 and 1 <= local_port <= 65535):
            continue
        key = name.lower()
        if key not in included:
            included[key] = port
        elif included[key] != port:
            # Ambiguous local projection must never authorize verification.
            included[key] = None
    return included


def _isolated_skip_fixture(root: Optional[str]) -> bool:
    fixture = str(root or '').rstrip('/')
    return bool(fixture and fixture != '/'
                and fixture == str(os.environ.get('FRP_DEPLOY_TEST_ROOT') or '').rstrip('/')
                and not runtime_should_apply())


def _runtime_reason(state) -> str:
    said = str((state or {}).get('reason') or '')
    return "Runtime proxy is not ready in the active generation%s." % (": " + said if said else "")


def _services_not_up(root) -> dict:
    """{service name in lower case: reason} for installed services that do not run as configured now."""
    if root and str(root).rstrip('/') not in ('', '/'):
        return {}  # no process runs below a test root
    state = load_client_state(root)
    services = state.get('services') if isinstance(state.get('services'), dict) else {}
    host_id, live = _state_host_id(state), live_services(root)
    found = {}
    for sid, rec in services.items():
        if not isinstance(rec, dict) or not rec.get('name') or rec.get('enabled', True) is False:
            continue
        now = (live or {}).get('%s-%s' % (host_id, rec.get('id') or sid)) or {}
        if not now.get('ready') or not now.get('current'):
            found[str(rec['name']).lower()] = _runtime_reason(now)
    return found


def _state_host_id(state: dict) -> str:
    host_id = str(state.get("host_id") or "").strip()
    machine_id = str(state.get("machine_id") or "")
    return host_id or "%s-%s" % (state.get("hostname") or "host", machine_id[:8] if machine_id else "local")


def mark_runtime_status(plane_db, *, ok: bool, reason: str = "", generation: int = 0,
                        everything: bool = False) -> None:
    """Record what an apply did. Each service follows its own proof; after a failure the ones that still run as
    configured stay as they are, unless ``everything`` says that no claim can stand."""
    now = utc_now_iso()
    with plane_db.batch():
        if ok:
            installed = _configured_v24_runtime_ports(getattr(plane_db, "root", None))
            rows = list(plane_db.conn.execute(
                "SELECT name, status, reason, runtime_verified, endpoint_port, pending_allocation "
                "FROM agent_remote_services WHERE delete_pending = 0 AND enabled = 1"
            ))
            # Strictly disposable test roots may simulate successful activation
            # without launching an FRP process. Preserve this historical
            # deterministic fixture contract, but NEVER allow a real Agent or an
            # arbitrary DRLINK_SKIP_ACTIVATION setting to bypass actual rendered
            # proxy/port verification. These results are not release E2E evidence.
            isolated_skip_fixture = _isolated_skip_fixture(getattr(plane_db, 'root', None))
            why_not = _services_not_up(getattr(plane_db, 'root', None))
            if isolated_skip_fixture:
                for row in rows:
                    if row["endpoint_port"] is not None and not int(row["pending_allocation"] or 0):
                        installed[str(row["name"]).lower()] = int(row["endpoint_port"])
            for row in rows:
                name = str(row["name"] or "")
                local_port = row["endpoint_port"]
                bound_port = installed.get(name.lower())
                in_generation = (
                    local_port is not None
                    and bound_port is not None
                    and int(row["pending_allocation"] or 0) == 0
                    and int(local_port) == bound_port
                )
                old_reason = str(row["reason"] or "")
                allow_promotion = (
                    not old_reason
                    or old_reason.lower().startswith("runtime")
                    or "activation" in old_reason.lower()
                ) and "unreachable" not in old_reason.lower()
                if in_generation and allow_promotion and name.lower() in why_not:
                    _transition_runtime_service(plane_db, name, "DEGRADED", why_not[name.lower()], now)
                elif in_generation and allow_promotion:
                    # Called only after apply_agent_runtime verified this generation.
                    _transition_runtime_service(plane_db, name, "HEALTHY", "", now)
                elif (
                    str(row["status"] or "").upper() == "HEALTHY"
                    or int(row["runtime_verified"] or 0)
                    or (
                        not in_generation and local_port is not None
                        and int(row["pending_allocation"] or 0) == 0
                        and allow_promotion
                    )
                ):
                    # Reconciled/activated runtime cannot retain a falsely HEALTHY
                    # row that has no current proxy. Keep specific dependency errors.
                    why = old_reason
                    if not why or allow_promotion:
                        why = "Runtime proxy is not present in the verified generation."
                    _transition_runtime_service(plane_db, name, "DEGRADED", why, now)
        else:
            brief = reason or "Runtime activation pending or failed"
            if brief.startswith("ERROR:"):
                brief = brief.split("\n", 2)[0]
            rows = plane_db.conn.execute(
                "SELECT name, status, runtime_verified FROM agent_remote_services WHERE delete_pending=0 AND enabled=1 "
                "AND endpoint_port IS NOT NULL AND pending_allocation=0"
            ).fetchall()
            root = getattr(plane_db, "root", None)
            still_up = set()
            if not everything and (not root or str(root).rstrip("/") in ("", "/")):
                still_up = set(_configured_v24_runtime_ports(root)) - set(_services_not_up(root))
            for row in rows:
                if (str(row["name"]).lower() in still_up and str(row["status"]).upper() == "HEALTHY"
                        and row["runtime_verified"]):
                    continue
                _transition_runtime_service(plane_db, row["name"], "DEGRADED", brief[:500], now)


def _invalidate_runtime_for_restrictive_recovery(plane_db) -> None:
    """Mark every live Remote Service unverified through the audited transition writer."""
    now = utc_now_iso()
    with plane_db.batch():
        rows = plane_db.conn.execute(
            "SELECT name, enabled FROM agent_remote_services WHERE delete_pending=0"
        ).fetchall()
        for row in rows:
            _transition_runtime_service(
                plane_db, row["name"], "DISABLED" if not row["enabled"] else "DEGRADED",
                "Restrictive runtime recovery required", now,
                expected={"delete_pending": 0})


def _transition_runtime_service(plane_db, name: str, status: str, reason: str, now: str,
                                expected: Optional[dict] = None) -> bool:
    """Apply a runtime status only against the current row state under the writer lock."""
    import drlink_transitions as transitions

    with plane_db.batch():
        row = plane_db.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)
        ).fetchone()
        if row is None:
            return False
        if any(key not in row.keys() or row[key] != value
               for key, value in (expected or {}).items()):
            return False
        transitions.transition(
            plane_db.conn, "agent_remote_services", name,
            frm=str(row["status"] or "").upper(), frm_reason=str(row["reason"] or ""),
            to=status, reason=reason,
            updates={"runtime_verified": 1 if status == "HEALTHY" else 0,
                     "updated_at": now})
    return True


def desired_runtime_drift(
    plane_db, name: str, *, root: Optional[str] = None,
) -> bool:
    """True when the catalog now desires a different runtime than the installed record.

    An online Server catalog edit (for example a Service Object port) changes the
    desired runtime of an already-published Remote Service while the Agent stays
    connected. The status-only verification path must not keep re-verifying the old
    installed target in that case: only the full reconciliation can apply the edit.
    A missing record is not drift (that is a missing proxy, which keeps its own
    status-only handling), and neither is a disabled/deleted service. A proxy that
    is still installed although its destination or Service Object went away is.
    """
    row = plane_db.conn.execute(
        "SELECT * FROM agent_remote_services "
        "WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    if row is None or not row['enabled'] or row['delete_pending']:
        return False
    actual_root = root if root is not None else getattr(plane_db, 'root', None)
    if _isolated_skip_fixture(actual_root):
        return False
    state = load_client_state(actual_root)
    proxy_id = remote_service_proxy_id(name)
    record = (state.get('services') or {}).get(proxy_id)
    if not record:
        return False
    desired = build_desired_runtime_services(
        plane_db, state, root=actual_root, only_name=name
    ).get(proxy_id)
    if desired is None:
        return bool(dependency_problem(plane_db, row, root=actual_root))
    return record != desired


TARGET_PROBE_SECONDS = 300.0
_target_answered = {}  # (host, port) of a target on another host -> when it last answered


def _listens_locally(host, port):
    """True when the kernel lists a listener for this loopback target (no connection is made)."""
    import ipaddress
    try:
        address = ipaddress.ip_address('127.0.0.1' if host == 'localhost' else host)
        if not address.is_loopback:
            return False
        for table in ('/proc/net/tcp', '/proc/net/tcp6'):
            with open(table, encoding='ascii') as lines:
                for line in lines:
                    fields = line.split()
                    if fields[3] != '0A' or int(fields[1].rpartition(':')[2], 16) != port:
                        continue
                    raw = bytes.fromhex(fields[1].rpartition(':')[0])
                    words = b''.join(raw[i:i + 4][::-1] if sys.byteorder == 'little' else raw[i:i + 4]
                                     for i in range(0, len(raw), 4))
                    bound = ipaddress.ip_address(words)
                    bound = getattr(bound, 'ipv4_mapped', None) or bound
                    if bound == address or (bound.is_unspecified and (bound.version == address.version
                                                                      or bound.version == 6)):
                        return True
    except (OSError, ValueError, IndexError):
        return False
    return False


def target_answers(host, port):
    """Whether something accepts connections at a published target.

    A registered proxy says nothing about its target. A local target is looked up, so its service sees no
    connection. A target on another host is connected to at most every TARGET_PROBE_SECONDS while it answers,
    and counts as gone only after two attempts.
    """
    host, port = str(host), int(port)
    if _listens_locally(host, port):
        return True
    now, key = time.monotonic(), (host, port)
    if now - _target_answered.get(key, float('-inf')) < TARGET_PROBE_SECONDS:
        return True
    from drlink_v24 import _probe_tcp
    if _probe_tcp(host, port, 1.0) or _probe_tcp(host, port, 1.0):
        _target_answered[key] = now
        return True
    _target_answered.pop(key, None)
    return False


def verified_remote_service_status(
    plane_db, name: str, *, root: Optional[str] = None,
    allow_unverified: bool = False,
) -> tuple[str, str]:
    """Read this service's proof, rather than aggregate runtime apply success."""
    row = plane_db.conn.execute(
        "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    missing = "Runtime proxy is not present in the verified generation."
    if row is None or not row['enabled'] or row['delete_pending']:
        return 'DEGRADED', missing
    actual_root = root if root is not None else getattr(plane_db, 'root', None)
    # A proxy can remain correctly registered while its local target is down.
    # An earlier unreachable-target verdict must not be promoted by a Server
    # heartbeat until that same target accepts a connection again.
    if allow_unverified and 'unreachable' in str(row['reason'] or '').lower():
        current = load_client_state(actual_root)
        target = (current.get('services') or {}).get(remote_service_proxy_id(name))
        try:
            with socket.create_connection(
                (str(target['local_ip']), int(target['local_port'])), timeout=0.2
            ):
                pass
        except (OSError, TypeError, ValueError, KeyError):
            return 'DEGRADED', str(row['reason'] or missing)
    if _isolated_skip_fixture(actual_root):
        # Same strictly isolated historical fixture contract as mark_runtime_status.
        return ('HEALTHY', '') if row['endpoint_port'] is not None and not row['pending_allocation'] else ('DEGRADED', missing)
    state = load_client_state(actual_root)
    proxy_id = remote_service_proxy_id(name)
    record = (state.get('services') or {}).get(proxy_id)
    desired = build_desired_runtime_services(
        plane_db, state, root=actual_root, only_name=name
    ).get(proxy_id)
    installed = _configured_v24_runtime_ports(actual_root)
    if (not record or not desired or record != desired or row['pending_allocation']
            or row['endpoint_port'] is None
            or installed.get(name.lower()) != int(row['endpoint_port'])):
        return 'DEGRADED', missing
    if not allow_unverified and (
        str(row['status']).upper() != 'HEALTHY' or not row['runtime_verified']
    ):
        return 'DEGRADED', str(row['reason'] or 'Runtime activation pending.')
    host_id = _state_host_id(state)
    try:
        config = _frpc_toml_path(actual_root).read_text(encoding='utf-8')
    except OSError:
        return 'DEGRADED', missing
    required = ('name = "%s-%s"' % (host_id, proxy_id),
                'localIP = "%s"' % record['local_ip'],
                'localPort = %s' % record['local_port'],
                'remotePort = %s' % record['remote_port'])
    if not any(all(line in block.splitlines() for line in required)
               for block in config.split('[[proxies]]')[1:]):
        return 'DEGRADED', missing
    # Persisted status and a rendered TOML never prove a live proxy on any
    # platform. Linux has current systemd/connection-epoch proof; hosts without
    # an equivalent native proof must remain DEGRADED rather than replaying a
    # stale success from a previous process generation.
    if not _current_runtime_ready(actual_root, host_id, {proxy_id: record}):
        live = live_services(actual_root) if not actual_root or str(actual_root).rstrip('/') in ('', '/') else None
        return 'DEGRADED', _runtime_reason((live or {}).get('%s-%s' % (host_id, proxy_id)))
    if not target_answers(record['local_ip'], record['local_port']):
        from drlink_v24 import DESTINATION_UNREACHABLE_REASON
        return 'DEGRADED', DESTINATION_UNREACHABLE_REASON
    return 'HEALTHY', ''

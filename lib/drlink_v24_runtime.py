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
    return _approved_profile_from_state(state,machine)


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


def assert_agent_execution_candidate_compatible(state_path,candidate,*,bundle=False,
                                                port_db=None,installed_module=None):
    from drlink_control_db import assert_execution_candidate_contract
    if port_db is not None:
        from frp_frontend import assert_port_transition_candidate_compatible
        assert_port_transition_candidate_compatible(port_db,installed_module,candidate,bundle=bundle)
    if agent_execution_floor_required(state_path):
        assert_execution_candidate_contract(candidate,"agent",bundle=bundle)


def assert_agent_execution_payload_compatible(state_path,payload,*,port_db=None,installed_module=None):
    """Keep approved/withdrawn Agent state out of incompatible software."""
    from drlink_control_db import payload_floor_constant
    if port_db is not None:
        from frp_frontend import assert_port_transition_payload_compatible
        assert_port_transition_payload_compatible(port_db,installed_module,payload)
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


def persist_approved_agent_execution(root, profile, *, expected_generation):
    """Existing local configuration transaction; caller owns reviewed setup.

    Do not call from a remote execution request. Missing approval and any
    uncertain replacement remain denied; retain unrelated service state.
    """
    import drlink_v24 as v24
    import drlink_mcp_full_control as full
    from frp_control_locks import ExclusiveFileLock
    if os.geteuid()!=0:
        raise ControlPlaneError('Execution setup requires the local operator')
    path,_,_ = _read_protected_execution_state(root)
    with ExclusiveFileLock(path.with_name('client-software-upgrade.lock')), \
         ExclusiveFileLock(path.with_name('client-synchronize.lock')), \
         _execution_approval_lock(path):
        path,state,machine = _read_protected_execution_state(root)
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
    reload_admin: Optional[dict] = None,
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
    if reload_admin:
        # Only preserve an already-provisioned, authenticated loopback admin
        # listener. The renderer itself never opens a new management port.
        lines.extend([
            "",
            'webServer.addr = "127.0.0.1"',
            "webServer.port = %d" % int(reload_admin["port"]),
            "webServer.user = %s" % json.dumps(reload_admin["user"]),
            "webServer.password = %s" % json.dumps(reload_admin["password"]),
        ])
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


def render_port_rollback_candidate(canonical,state,stage):
    """Detached single-proxy draft; no config write or start authority.

    Reuse the exact installed common transport. Never copy other proxies or
    admin listeners, interpolate shell text, or add unreviewed metadata.
    """
    from frp_frontend import _validate_port_rollback_generation
    from drlink_frpc_supervisor import split_config
    _validate_port_rollback_generation(stage)
    intent=stage["intent"]
    candidate=stage["candidate"]["registry_service"]
    name=intent["candidate_proxy_name"]
    # Flat canonical TOML only; ordinary supervisor has the same boundary.
    children=split_config(canonical)
    common=canonical.split("[[proxies]]",1)[0].strip()
    if (name in children or intent["candidate_proxy_id"] in state.get("services",{})
            or re.search(r"^\s*(?:metadatas|user|includes)\b",common,re.M)
            or state.get("host_id")!=name.rsplit("-"+intent["candidate_proxy_id"],1)[0]):
        raise ValueError("Port rollback candidate collides with canonical Agent runtime")
    # Do not permit numeric collision with any surviving native proxy.
    for child_name,text in children.items():
        if not child_name:
            continue
        ports=re.findall(r"^remotePort\s*=\s*(\d+)\s*$",text,re.M)
        if len(ports)!=1 or int(ports[0])==intent["candidate_port"]:
            raise ValueError("Port rollback candidate conflicts with Agent runtime Port")
    if any(isinstance(item,dict) and item.get("remote_port")==intent["candidate_port"]
            for item in state.get("services",{}).values()):
        raise ValueError("Port rollback candidate conflicts with Agent state Port")
    # Only a digest/challenge marker goes in this inert draft. The enrolled
    # signature is returned separately over the signed management lifecycle.
    draft=common+"\n\n"+'metadatas.drlinkRollbackStage = '+json.dumps(stage["digest"])+"\n"
    draft+='[[proxies]]\nname = '+json.dumps(name)+"\n"
    draft+='type = "tcp"\nlocalIP = '+json.dumps(candidate["local_ip"])+"\n"
    draft+="localPort = %d\nremotePort = %d\n"%(candidate["local_port"],candidate["remote_port"])
    if set(split_config(draft))!={name}:
        raise ValueError("Port rollback draft identity changed")
    return draft


def render_port_rollback_registration_candidate(canonical,state,record,proof,*,public_key):
    """Build an exact signed candidate wire config, never write or start it."""
    import hashlib
    from frp_frontend import _validate_port_rollback_registration_proof
    from drlink_frpc_supervisor import split_config
    _validate_port_rollback_registration_proof(proof,record,public_key=public_key)
    draft=render_port_rollback_candidate(canonical,state,record["stage"])
    if hashlib.sha256(draft.encode("utf-8")).hexdigest()!=record["ack"]["configuration_digest"]:
        raise ValueError("Port rollback registration draft changed")
    # A bearer proof in native login metadata must never travel over an
    # unverified control transport. Do not silently repair/fallback to Direct.
    common,section=draft.split("[[proxies]]",1)
    if (len(re.findall(r"^transport\.tls\.enable\s*=\s*true\s*$",common,re.M))!=1
            or len(re.findall(r'^transport\.tls\.trustedCaFile\s*=\s*"[^"\n]+"\s*$',common,re.M))!=1):
        raise ValueError("Port rollback registration requires verified native TLS")
    wire=common+'metadatas.drlinkRollbackExecution = '+json.dumps(json.dumps(proof,
        sort_keys=True,separators=(",",":")))+"\n[[proxies]]"+section
    if set(split_config(wire))!={proof["proxy_name"]}:
        raise ValueError("Port rollback registration wire identity changed")
    return wire


def render_port_rollback_restart_registration_candidate(canonical,state,stage,request,ack,grant,proof,*,public_key,fresh=True):
    """Detached fresh restart wire; old registration proof is not reused."""
    import hashlib
    from frp_frontend import validate_rollback_restart_registration_proof
    from drlink_frpc_supervisor import split_config
    validate_rollback_restart_registration_proof(proof,request,ack,grant,public_key=public_key,fresh=fresh)
    intent=stage["intent"]
    if (stage["digest"]!=request["stage_digest"] or intent["digest"]!=request["intent_digest"]
            or (proof["proxy_name"],proof["remote_port"])!=(intent["candidate_proxy_name"],intent["candidate_port"])):
        raise ValueError("restart wire candidate changed")
    draft=render_port_rollback_candidate(canonical,state,stage)
    if hashlib.sha256(draft.encode()).hexdigest()!=ack["configuration_digest"]:
        raise ValueError("restart wire configuration changed")
    common,section=draft.split("[[proxies]]",1)
    if (len(re.findall(r"^transport\.tls\.enable\s*=\s*true\s*$",common,re.M))!=1
            or len(re.findall(r'^transport\.tls\.trustedCaFile\s*=\s*"[^"\n]+"\s*$',common,re.M))!=1):
        raise ValueError("restart registration requires verified native TLS")
    # Reuse the authenticated native marker with a distinct proof domain.
    # Only the new bounded restart gate accepts this shape; no data admission.
    wire=common+'metadatas.drlinkRollbackExecution = '+json.dumps(json.dumps(proof,
        sort_keys=True,separators=(",",":")))+"\n[[proxies]]"+section
    if set(split_config(wire))!={proof["proxy_name"]}:
        raise ValueError("restart registration wire identity changed")
    return wire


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


def build_desired_runtime_services(
    plane_db,
    state: dict,
    *,
    root: Optional[str] = None,
    only_name: Optional[str] = None,
) -> dict:
    """Merge legacy client-state services with v2.4 Remote Services."""
    from frp_frontend import agent_port_web_executions
    retired=agent_port_web_executions(plane_db.conn)
    retired_ports={r["intent"]["port"] for r in retired.values() if "release" not in r}
    retired_proxy_ids=set(retired)|{remote_service_proxy_id(name).casefold() for name in retired}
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
                or sid_s.strip().lower() in retired_proxy_ids
                or sid_s.strip().casefold() in pending_web_proxy_ids
                or str(rec.get("id") or sid_s).strip().casefold() in pending_web_proxy_ids):
            continue
        if rec.get("remote_port") in retired_ports:
            raise ControlPlaneError("Retained Port retirement conflicts with legacy projection")
        # Drop prior v2.4 projections; rebuild from desired DB.
        if sid_s.startswith(V24_SERVICE_PREFIX) or rec.get("v24_remote_service"):
            continue
        services[sid_s] = dict(rec)
        services[sid_s]["id"] = services[sid_s].get("id") or sid_s

    # Operation-local only: never retain identity across lifecycle/CLI calls.
    identity = None
    for row in rows:
        name = str(row["name"])
        if name.casefold() in retired:
            continue
        if name.casefold() in pending_web_names:
            raise ControlPlaneError("Conflicting Port and FQDN Remote Service identities; synchronize before runtime apply")
        if row["endpoint_port"] in retired_ports:
            raise ControlPlaneError("Retained Port retirement conflicts with another service")
        if only_name is not None and name.lower() != only_name.lower():
            continue
        proxy_id = remote_service_proxy_id(name)
        enabled = bool(row["enabled"]) and str(row["status"] or "") != "DISABLED"
        endpoint_port = row["endpoint_port"]
        reason = str(row["reason"] or "")
        # Dependency / offline pending → do not emit a live proxy. Runtime
        # verification reasons are not dependency failures: synchronize
        # deliberately clears runtime_verified before applying the next
        # generation, and the Server may answer "Runtime verification is
        # missing." during that bounded window. Treating any generic
        # "missing" text as a dependency removes valid enrolled proxies from
        # the desired generation and makes synchronization fail itself.
        if not enabled:
            continue
        if endpoint_port is None or int(row["pending_allocation"] or 0):
            continue
        reason_l = reason.lower()
        dependency_reason = reason_l.startswith(
            ("required ", "bound managed host ", "remote service destination ")
        )
        if dependency_reason and (
            "missing" in reason_l or "invalid" in reason_l or "udp" in reason_l
        ):
            continue
        # Resolve local target from desired row fields stored at set time via catalog.
        target_host = "127.0.0.1"
        target_port = None
        sobj = None
        try:
            import drlink_v24 as v24

            cat = plane_db.conn.execute(
                "SELECT payload FROM agent_object_catalog WHERE kind='service-object' AND name=? COLLATE NOCASE",
                (row["service_object"],),
            ).fetchone()
            sobj = json.loads(cat["payload"]) if cat else v24.get_service_object(plane_db, row["service_object"])
            if sobj is not None:
                target_port = int(sobj["port"] if not isinstance(sobj, dict) else sobj.get("port"))
            dest = str(row["destination"] or "")
            if identity is None:
                identity = v24.load_agent_identity(root)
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


def _trusted_existing_frpc_admin(path: Path, config_text: Optional[str]) -> Optional[dict]:
    """Recognize a *preexisting* owner-provisioned secure local reload API.

    Never mint credentials, open ports or accept unauthenticated/wildcard
    webServer settings through a configuration replay. This parser is intentionally
    narrow: unexpected webServer fields disable this optimization.
    """
    if not config_text:
        return None
    try:
        metadata = path.lstat()
        folder = path.parent.stat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_mode & 0o077
            or metadata.st_nlink != 1
            or metadata.st_uid != os.geteuid()
            or folder.st_uid != os.geteuid()
            or folder.st_mode & 0o022
        ):
            return None
    except OSError:
        return None
    pairs = {}
    # Ignore sections after the first proxy table for admin eligibility:
    # webServer fields may not be forged as apparent top-level settings
    # inside a proxy record.
    for raw in config_text.split("\n[[proxies]]", 1)[0].splitlines():
        line = raw.strip()
        if not line.startswith("webServer."):
            continue
        m = re.fullmatch(
            r"webServer\.(addr|port|user|password)\s*=\s*(.+)", line
        )
        if not m or m.group(1) in pairs:
            return None
        key, value = m.groups()
        try:
            decoded = int(value) if key == "port" else json.loads(value)
        except (ValueError, TypeError, json.JSONDecodeError):
            return None
        pairs[key] = decoded
    if set(pairs) != {"addr", "port", "user", "password"}:
        return None
    if pairs["addr"] != "127.0.0.1":
        return None
    if not isinstance(pairs["port"], int) or isinstance(pairs["port"], bool):
        return None
    if not 1024 <= pairs["port"] <= 65535:
        return None
    user, password = pairs["user"], pairs["password"]
    if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", user):
        return None
    if (not isinstance(password, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{40,128}", password)
            or len(set(password)) < 16):
        return None
    return pairs


def _unchanged_frpc_common(prev_text: str, next_text: str) -> bool:
    """Hot reload changes *only* proxy declarations, never common settings."""
    return (prev_text.split("\n[[proxies]]", 1)[0].strip()
            == next_text.split("\n[[proxies]]", 1)[0].strip())


def _frpc_running_invocation_id() -> str:
    """Systemd current process generation; never trust an earlier start."""
    try:
        result = subprocess.check_output(
            ["systemctl", "show", "drlink-client",
             "-p", "ActiveState", "-p", "InvocationID"],
            timeout=5, text=True,
        )
        state = dict(line.split("=", 1) for line in result.splitlines() if "=" in line)
        if state.get("ActiveState") == "active":
            candidate = state.get("InvocationID") or ""
            if re.fullmatch(r"[0-9a-f]{32}", candidate):
                return candidate
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _frpc_proxy_names(host_id: str, services: dict) -> set[str]:
    return {
        "%s-%s" % (host_id, rec.get("id") or sid)
        for sid, rec in services.items()
        if isinstance(rec, dict) and rec.get("enabled", True) is not False
    }


def _reload_frpc_authenticated(
    path: Path, *, root: Optional[str], host_id: str, expected: dict,
    removed_names: Optional[set[str]] = None,
) -> None:
    """Reload over an existing authenticated local API and verify fresh state.

    No secret or raw admin response is included in public errors. Rejected,
    missing or stale admin endpoint fails closed rather than restarting all
    unrelated active Remote Services.
    """
    # The active FRP process generation must not change during hot reload.
    # Mac/non-systemd instances must first implement equivalent native proof.
    real_runtime = not root or str(root).rstrip("/") in ("", "/")
    prior_invocation = _frpc_running_invocation_id() if real_runtime else "unit-fixture"
    if not prior_invocation:
        raise ControlPlaneError(
            "Authenticated local frpc reload requires a verified running Agent generation."
        )
    binary = Path("/usr/local/bin/frpc")
    if not binary.is_file():
        raise ControlPlaneError("Authenticated local frpc reload is unavailable; no broad restart performed.")
    for op in ("verify", "reload", "status"):
        try:
            completed = subprocess.run(
                [str(binary), op, "-c", str(path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ControlPlaneError(
                "Authenticated local frpc %s could not be completed; check system diagnostics." % op
            ) from exc
        if completed.returncode != 0:
            raise ControlPlaneError(
                "Authenticated local frpc %s was rejected or failed; no broad restart performed." % op
            )
        if op == "status":
            # Status must unambiguously contain a separate healthy row for
            # every desired proxy. A CLI exit 0 by itself is not evidence.
            lines = (completed.stdout or "").splitlines()
            if removed_names:
                for name in removed_names:
                    for line in lines:
                        words = line.split()
                        if words and words[0] == name:
                            # A removed proxy must not remain in the active
                            # Admin inventory, even as Error: it could later
                            # reconnect without operator authorization.
                            raise ControlPlaneError(
                                "Authenticated reload retained a removed live proxy."
                            )
            for sid, rec in expected.items():
                if not isinstance(rec, dict) or rec.get("enabled", True) is False:
                    continue
                name = "%s-%s" % (host_id, rec.get("id") or sid)
                entries = [line.split() for line in lines
                           if line.split() and line.split()[0] == name]
                if len(entries) != 1 or not any(
                    value.lower() in ("running", "online") for value in entries[0][1:]
                ):
                    raise ControlPlaneError(
                        "Authenticated local frpc status did not verify all expected proxies."
                    )
    if real_runtime and _frpc_running_invocation_id() != prior_invocation:
        raise ControlPlaneError(
            "Authenticated local frpc reload changed the Agent process generation."
        )
    if not _current_runtime_ready(root, host_id, expected):
        raise ControlPlaneError(
            "Authenticated local frpc reload lacks verified current-generation proxy evidence."
        )


def _stop_frpc_for_recovery(root: Optional[str] = None) -> None:
    """Fail closed using the existing verified Agent stop/disable contract."""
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


def _proxy_endpoint_signature(sid, rec):
    if not isinstance(rec, dict) or rec.get("enabled", True) is False:
        return None
    try:
        return (str(rec.get("id") or sid), str(rec["local_ip"]),
                int(rec["local_port"]), int(rec["remote_port"]))
    except (KeyError, TypeError, ValueError):
        return None


def _authorized_prior_services(prior, current):
    """Keep only previously present, still-identical authorized endpoints."""
    safe = {}
    restrictive = False
    for sid, rec in prior.items():
        signature = _proxy_endpoint_signature(sid, rec)
        candidate = current.get(sid)
        if signature is None:
            if isinstance(rec, dict) and rec.get("enabled", True) is False and candidate == rec:
                safe[sid] = candidate
            elif isinstance(rec, dict) and rec.get("enabled", True) is not False:
                restrictive = True
            continue
        if _proxy_endpoint_signature(sid, candidate) == signature:
            safe[sid] = candidate
        else:
            restrictive = True
    return safe, restrictive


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


def _runtime_log_cursor() -> str:
    common = Path(__file__).resolve().with_name('frp-client-common.sh')
    try:
        cursor = subprocess.check_output(
            ['bash', '-c', 'source "$1"; frp_client_journal_cursor',
             'drlink-runtime-cursor', str(common)], text=True, timeout=15).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise ControlPlaneError('Agent runtime generation evidence is unavailable') from exc
    if not cursor:
        raise ControlPlaneError('Agent runtime generation evidence is unavailable')
    return cursor


def _supervisor_process_running(pid):
    # The unit template may exec the legacy frpc binary for an existing Admin
    # configuration. Unit metadata alone is not evidence of the live runtime.
    try:
        args = Path('/proc/%d/cmdline' % int(pid)).read_bytes().split(b'\0')
        return b'/usr/local/lib/drlink/drlink_frpc_supervisor.py' in args
    except (OSError, ValueError, TypeError):
        return False


def _supervised_invocation(root=None):
    if (root and str(root).rstrip('/') not in ('', '/')) or not sys.platform.startswith('linux'):
        return ''
    try:
        props = subprocess.check_output(
            ['systemctl', 'show', 'drlink-client', '-p', 'ActiveState', '-p', 'InvocationID', '-p', 'ExecStart', '-p', 'MainPID'],
            text=True, timeout=5)
        data = dict(line.split('=', 1) for line in props.splitlines() if '=' in line)
        if (data.get('ActiveState') == 'active'
                and 'drlink_frpc_supervisor.py' in data.get('ExecStart', '')
                and _supervisor_process_running(data.get('MainPID'))
                and re.fullmatch(r'[0-9a-f]{32}', data.get('InvocationID', ''))
                and _trusted_existing_frpc_admin(_frpc_toml_path(root), _frpc_toml_path(root).read_text()) is None):
            return data['InvocationID']
    except (OSError, subprocess.SubprocessError):
        pass
    return ''


def _wait_supervised_runtime(root, host_id, desired, *, timeout_seconds=60):
    import time
    # Explicit fault injection must terminate the public operation rather than
    # consume the primary and rollback wait windows (S-021).
    if str(os.environ.get("DRLINK_FAULT_RUNTIME_RESTART") or "").strip().lower() in (
        "1", "yes", "y", "true"
    ):
        raise ControlPlaneError("Agent runtime restart failed (injected fault)")
    until = time.monotonic() + timeout_seconds
    while time.monotonic() < until:
        if _current_runtime_ready(root, host_id, desired):
            return
        time.sleep(.2)
    raise ControlPlaneError('Isolated proxy generation could not be verified; previous configuration will be restored')


_FRPC_CONN_LOST_MARKERS = (
    'login server failed', 'login to server failed', 'session closed',
    'control worker is closed', 'try to reconnect', 'try to connect to server',
    'connect to server error', 'read from control stream closed',
)
# A healthy Agent can run for days: later per-connection log noise may push the
# last "login to server success" line out of a fixed-size tail. The tail is
# therefore widened step by step until a connection boundary is visible. If no
# boundary is found even in the widest window the proof stays absent (fail
# closed) -- nothing is ever inferred from missing evidence.
_DARWIN_LOG_WINDOWS = (524288, 4194304, 16777216)
_JOURNAL_WINDOWS = (2000, 20000, 100000)


def _has_connection_boundary(logs) -> bool:
    """True when ``logs`` holds a login success or a connection-lost line."""
    for line in logs:
        lower = line.lower()
        if 'login to server success' in lower or any(m in lower for m in _FRPC_CONN_LOST_MARKERS):
            return True
    return False


def _log_epoch_ready(logs, host_id, expected) -> bool:
    """True when the latest frpc connection epoch in ``logs`` proves every expected proxy."""
    # Only this live process generation and its latest connection epoch can
    # establish continuity. A success from a prior connection is insufficient.
    connected = False
    epoch = []
    for line in logs:
        lower = line.lower()
        if 'login to server success' in lower:
            connected = True
            epoch = []
        elif any(marker in lower for marker in _FRPC_CONN_LOST_MARKERS):
            connected = False
            epoch = []
        elif connected:
            epoch.append(line)
    if not connected:
        return False
    for sid, rec in expected.items():
        if not isinstance(rec, dict) or rec.get('enabled', True) is False:
            continue
        name = '%s-%s' % (host_id, rec.get('id') or sid)
        mentions = []
        for line in epoch:
            removed = re.search(r'proxy removed:\s*\[([^\]]*)\]', line)
            if removed and name in removed.group(1).split():
                mentions.append('proxy removed')
            elif '[%s]' % name in line and any(
                event in line.lower() for event in ('start proxy', 'stop proxy')
            ):
                mentions.append(line)
        if not mentions or 'start proxy success' not in mentions[-1].lower():
            return False
    return True


_ANSI_ESCAPE = re.compile(r'\x1b\[[0-9;]*m')
_FRPC_LOG_TIME = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})')
_DARWIN_FRPC_LABEL = 'com.datarelay.drlink.frpc'


def _darwin_runtime_ready(root, host_id, expected) -> bool:
    """macOS proof bound to the live launchd-owned frpc process.

    launchctl job presence alone could admit a stale or absent proxy, so the proof
    requires (1) the launchd job to be running with a pid, (2) that pid to be the
    frpc binary, and (3) the connection epoch to come only from log lines written
    at or after that process started. Any parsing or I/O problem fails closed.
    """
    import time

    try:
        out = subprocess.check_output(
            ['launchctl', 'print', 'system/' + _DARWIN_FRPC_LABEL],
            text=True, timeout=5, stderr=subprocess.DEVNULL)
        top = dict(re.findall(r'(?m)^\t(state|pid) = (\S+)$', out))
        if top.get('state') != 'running' or not (top.get('pid') or '').isdigit():
            return False
        pid = top['pid']
        env = dict(os.environ, LC_ALL='C', LANG='C')
        comm = subprocess.check_output(
            ['ps', '-o', 'comm=', '-p', pid], text=True, timeout=5, env=env).strip()
        if os.path.basename(comm) != 'frpc':
            return False
        lstart = subprocess.check_output(
            ['ps', '-o', 'lstart=', '-p', pid], text=True, timeout=5, env=env)
        started = time.mktime(time.strptime(' '.join(lstart.split()), '%a %b %d %H:%M:%S %Y'))
        log_path = _frpc_toml_path(root).parent / 'logs' / 'frpc.out.log'
        size = log_path.stat().st_size
        started_text = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started))
        for window in _DARWIN_LOG_WINDOWS:
            with open(log_path, 'rb') as handle:
                handle.seek(max(0, size - window))
                raw = handle.read().decode('utf-8', 'replace')
            current = []
            for line in raw.splitlines():
                line = _ANSI_ESCAPE.sub('', line)
                stamp = _FRPC_LOG_TIME.match(line)
                if stamp and stamp.group(1) >= started_text:
                    current.append(line)
            if _has_connection_boundary(current):
                return _log_epoch_ready(current, host_id, expected)
            if window >= size:
                return False  # the whole log was scanned: no connection proof
        return False
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return False


def _current_runtime_ready(root, host_id, expected) -> bool:
    if any(str(os.environ.get(key) or '').lower() in ('1', 'yes', 'true', 'y')
           for key in ('DRLINK_FAULT_RUNTIME_VERIFY', 'DRLINK_FAULT_RUNTIME_RESTART', 'DRLINK_FAULT_RUNTIME_CONFIG')):
        return False
    if _isolated_skip_fixture(root):
        return True  # Exact isolated, activation-disabled test fixture only.
    if sys.platform == 'darwin':
        return _darwin_runtime_ready(root, host_id, expected)
    if not sys.platform.startswith('linux'):
        # Python-on-Windows has no bound current-process proof and fails closed.
        # Windows PowerShell has its separate native path.
        return False
    try:
        props = subprocess.check_output(
            ['systemctl', 'show', 'drlink-client', '-p', 'ActiveState', '-p', 'InvocationID', '-p', 'ExecStart', '-p', 'MainPID'],
            text=True, timeout=5)
        data = dict(line.split('=', 1) for line in props.splitlines() if '=' in line)
        invocation = data.get('InvocationID', '')
        if data.get('ActiveState') != 'active' or not re.fullmatch(r'[0-9a-f]{32}', invocation):
            return False
        if ('drlink_frpc_supervisor.py' in data.get('ExecStart', '')
                and _supervisor_process_running(data.get('MainPID'))
                and _trusted_existing_frpc_admin(_frpc_toml_path(root), _frpc_toml_path(root).read_text()) is None):
            from drlink_frpc_supervisor import live_status
            return live_status(_frpc_toml_path(root), invocation) is not None
        for window in _JOURNAL_WINDOWS:
            logs = subprocess.check_output(
                ['journalctl', '_SYSTEMD_INVOCATION_ID=' + invocation, '-n', str(window), '--no-pager'],
                text=True, timeout=30).splitlines()
            if _has_connection_boundary(logs):
                return _log_epoch_ready(logs, host_id, expected)
            if len(logs) < window:
                return False  # the whole invocation journal was read
        return False
    except (OSError, subprocess.SubprocessError):
        return False


def verify_runtime_proxies(
    *,
    root: Optional[str],
    host_id: str,
    expected: dict,
    toml_text: str,
    since_cursor: Optional[str] = None,
) -> None:
    if str(os.environ.get("DRLINK_FAULT_RUNTIME_VERIFY") or "").strip().lower() in (
        "1",
        "yes",
        "y",
        "true",
    ):
        raise ControlPlaneError("runtime activation could not be verified")
    v24_names = []
    for sid, rec in expected.items():
        if not isinstance(rec, dict) or rec.get("enabled", True) is False:
            continue
        if not rec.get("v24_remote_service"):
            continue
        proxy_name = "%s-%s" % (host_id, rec.get("id") or sid)
        v24_names.append((proxy_name, int(rec["remote_port"])))
        needle_name = 'name = "%s"' % proxy_name
        needle_port = "remotePort = %s" % int(rec["remote_port"])
        if needle_name not in toml_text or needle_port not in toml_text:
            raise ControlPlaneError(
                "runtime activation could not be verified for proxy '%s'" % proxy_name
            )
    if not root or str(root).rstrip('/') in ('', '/'):
        if not since_cursor:
            raise ControlPlaneError('Agent runtime activation lacks fresh generation evidence')
        names = ['%s-%s' % (host_id, rec.get('id') or sid)
                 for sid, rec in expected.items()
                 if isinstance(rec, dict) and rec.get('enabled', True) is not False]
        common = Path(__file__).resolve().with_name('frp-client-common.sh')
        try:
            subprocess.run(
                ['bash', '-c', 'source "$1"; shift; wait_for_proxies "$@"',
                 'drlink-runtime-verify', str(common), '--since-cursor=' + since_cursor, *names],
                check=True, capture_output=True, text=True, timeout=90)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ControlPlaneError('Agent connection and proxy activation could not be verified for the new runtime generation') from exc


def _agent_runtime_intent_snapshot(plane_db) -> tuple:
    """Fields that authorize the exact Agent proxy set and public endpoints."""
    from frp_frontend import _PORT_WEB_AGENT_EXECUTION_PREFIX
    return (tuple(tuple(row) for row in plane_db.conn.execute(
        "SELECT key,value FROM system_meta WHERE key GLOB ? ORDER BY key",
        (_PORT_WEB_AGENT_EXECUTION_PREFIX+"*",))),tuple(tuple(row) for row in plane_db.conn.execute(
        "SELECT name, destination, destination_client_id, service_object, "
        "enabled, endpoint_port, pending_allocation, delete_pending, "
        "pool_class, enrollment_seed, updated_at, rowid "
        "FROM agent_remote_services ORDER BY name"
    )))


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
    """Render + apply frpc runtime for desired Remote Services.

    Returns {ok, applied, removed, error, generation}.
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

    host_id = str(state.get("host_id") or "").strip()
    if not host_id:
        machine_id = str(state.get("machine_id") or "")
        hostname = str(state.get("hostname") or "host")
        host_id = "%s-%s" % (hostname, machine_id[:8] if machine_id else "local")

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
            from frp_frontend import agent_port_web_executions
            if row["name"].casefold() in agent_port_web_executions(plane_db.conn):
                continue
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
            "error": "FRP token unavailable; cannot regenerate frpc.toml",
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
            "error": "unsupported FRP transport '%s' (expected tcp or wss)" % transport,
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
                "error": "allocator CA is required for WSS FRP control",
                "generation": 0,
            }
        ca_file = str(ca_path)

    new_state = dict(state)
    new_state["services"] = desired
    new_state["management_only"] = not any(
        isinstance(r, dict) and r.get("enabled", True) is not False for r in desired.values()
    )

    restart_attempted = False
    reload_attempted = False
    isolated_attempted = False
    hot_reload_admin = _trusted_existing_frpc_admin(prev_toml, backup_toml)
    artifacts_written = False
    try:
        toml_text = render_frpc_toml_text(
            server=server,
            server_port=server_port,
            token=token,
            host_id=host_id,
            services=desired,
            transport=transport,
            ca_file=ca_file,
            reload_admin=hot_reload_admin,
            customer_proxy=customer_proxy,
        )
        validate_frpc_toml_text(toml_text)
        if _agent_runtime_intent_snapshot(plane_db) != intent_snapshot:
            return {
                "ok": False, "applied": [], "removed": [], "generation": 0,
                "error": "Agent Remote Service intent changed before runtime activation; retry synchronization",
            }
        if str(os.environ.get("DRLINK_FAULT_RUNTIME_CONFIG") or "").strip().lower() in (
            "1",
            "yes",
            "y",
            "true",
        ):
            raise ControlPlaneError("invalid generated runtime config (injected fault)")

        # Updating Agent metadata does not require restarting every live FRP
        # proxy when the complete rendered TOML and the verified live proxy
        # generation are unchanged. A previous state-only comparison caused
        # unnecessary full restarts during synchronization and interrupted
        # otherwise unrelated public Remote Services.
        #
        # Real hosts must still pass _current_runtime_ready (current systemd
        # InvocationID plus proxy successes in this connection epoch). Merely
        # observing client-state on disk never proves runtime HEALTHY.
        if (not force_reapply and toml_text == backup_toml
                and _current_runtime_ready(root, host_id, desired)):
            metadata_updated = state != new_state
            if metadata_updated:
                artifacts_written = True
                _write_agent_state_keeping_approval(prev_state_path, new_state)
            if names is None:
                mark_runtime_status(plane_db, ok=True)
            return {'ok': True, 'no_change': True, 'metadata_updated': metadata_updated,
                    'applied': [], 'removed': [], 'error': '', 'generation': 0,
                    'host_id': host_id, 'toml': str(prev_toml)}

        real_runtime = not root or str(root).rstrip('/') in ('', '/')
        # A previously provisioned strongly authenticated loopback admin API
        # permits narrowly scoped proxy updates without disrupting unrelated
        # running FRP connections. This cannot bootstrap/create the API; its
        # first enablement is a separate, explicitly authorized change.
        reload_safe = (
            hot_reload_admin is not None and not force_reapply
            and backup_toml is not None
            and _unchanged_frpc_common(backup_toml, toml_text)
            and _current_runtime_ready(root, host_id, state.get("services") or {})
        )
        isolated_runtime = bool(_supervised_invocation(root))
        cursor = _runtime_log_cursor() if real_runtime and not reload_safe and not isolated_runtime else None
        # The journal cursor and authenticated reload probe may take time.
        # Do not write files from a desired set built before a concurrent
        # signed delete, disable, or endpoint change. We cannot hold a DB
        # write lock across systemctl restart: its ExecStartPre writes this DB.
        if _agent_runtime_intent_snapshot(plane_db) != intent_snapshot:
            return {
                "ok": False, "applied": [], "removed": [], "generation": 0,
                "error": "Agent Remote Service intent changed before runtime activation; retry synchronization",
            }
        # The unchanged-runtime shortcut above was not taken: this apply really
        # replaces the generation. A caller that deliberately kept verified
        # services HEALTHY because live proof still held (explicit synchronize of
        # an unchanged service) must now fail closed first, and publish that, so no
        # reader ever sees HEALTHY with runtime_verified=0 across the restart. This
        # is the last intent-snapshot comparison, so the hook may rewrite status.
        if before_generation_change is not None:
            before_generation_change()
        # Any changed generation invalidates prior verification until fresh
        # runtime and registered-proxy evidence is obtained.
        # Refresh all included rows after the complete generation is verified.
        with plane_db.batch():
            plane_db.conn.execute(
                'UPDATE agent_remote_services SET runtime_verified = 0 WHERE delete_pending = 0')
        artifacts_written = True
        _write_agent_state_keeping_approval(prev_state_path, new_state)
        _atomic_write_text(prev_toml, toml_text)
        if isolated_runtime:
            isolated_attempted = True
            _wait_supervised_runtime(root, host_id, desired)
        elif reload_safe:
            reload_attempted = True
            _reload_frpc_authenticated(
                prev_toml, root=root, host_id=host_id, expected=desired,
                removed_names=(
                    _frpc_proxy_names(host_id, state.get("services") or {})
                    - _frpc_proxy_names(host_id, desired)
                ),
            )
        else:
            restart_attempted = True
            _restart_frpc(root)
            verify_runtime_proxies(
                root=root, host_id=host_id, expected=desired,
                toml_text=toml_text, since_cursor=cursor
            )
        if names is None:
            # Fresh activation proves this apply, but a long-lived HEALTHY bit
            # also needs proof that these proxies belong to the process and
            # connection epoch still running now. Native hosts without that
            # second proof remain DEGRADED for lifecycle verification.
            current_ready = _current_runtime_ready(root, host_id, desired)
            mark_runtime_status(
                plane_db, ok=current_ready,
                reason="Runtime proxy is not ready in the active generation."
                if not current_ready else "",
            )
    except Exception as exc:
        # Re-evaluate committed intent at the failure boundary. Restoring
        # old bytes is only safe when every previously enabled endpoint is
        # still authorized. A signed delete/disable or changed target/port
        # must never be undone by runtime rollback.
        try:
            current_intent = _agent_runtime_intent_snapshot(plane_db)
            fresh = build_desired_runtime_services(plane_db, state, root=root)
            safe_services, restrictive = _authorized_prior_services(
                state.get("services") or {}, fresh)
            if _agent_runtime_intent_snapshot(plane_db) != current_intent:
                safe_services, restrictive = {}, True
        except Exception:
            safe_services, restrictive = {}, True
        if restrictive:
            recovery_errors = []
            # The existing runtime may still contain a withdrawn endpoint.
            # Stop/disable instead of restarting the unauthorized generation.
            # This is intentionally stricter than additive hot-reload rollback.
            try:
                _stop_frpc_for_recovery(root)
            except Exception:
                recovery_errors.append("Agent stop/disable could not be verified")
            try:
                # A second restriction can be committed while stop waits.
                # Never write a projection derived before that restriction.
                current_intent = _agent_runtime_intent_snapshot(plane_db)
                fresh = build_desired_runtime_services(plane_db, state, root=root)
                safe_services, _ = _authorized_prior_services(safe_services, fresh)
                if _agent_runtime_intent_snapshot(plane_db) != current_intent:
                    safe_services = {}
                safe_state = dict(state, services=safe_services)
                safe_state["management_only"] = not any(
                    _proxy_endpoint_signature(sid, rec) is not None
                    for sid, rec in safe_services.items())
                safe_toml = render_frpc_toml_text(
                    server=server, server_port=server_port, token=token,
                    host_id=host_id, services=safe_services, transport=transport,
                    ca_file=ca_file, reload_admin=hot_reload_admin)
                validate_frpc_toml_text(safe_toml)
                _atomic_write_text(prev_toml, safe_toml)
                _write_agent_state_keeping_approval(prev_state_path, safe_state)
            except Exception:
                recovery_errors.append("restrictive configuration could not be persisted")
            try:
                _invalidate_runtime_for_restrictive_recovery(plane_db)
                plane_db.commit_if_autonomous()
            except Exception:
                recovery_errors.append("runtime status could not be invalidated")
            details = "; ".join(recovery_errors) if recovery_errors else (
                "Agent stopped; restrictive configuration preserved; synchronize and resume after recovery")
            return {"ok": False, "applied": [], "removed": [], "generation": 0,
                    "error": str(exc) + " RECOVERY_REQUIRED: " + details}

        # Rollback saved files first. A failed authenticated hot reload must
        # NEVER silently fall back to a full process restart: that would flap
        # unrelated Remote Services and defeat the continuity boundary.
        rollback_error = ""
        try:
            if artifacts_written and backup_state is not None:
                _write_agent_state_keeping_approval(
                    prev_state_path, json.loads(backup_state), text=backup_state)
            if artifacts_written and backup_toml is not None:
                _atomic_write_text(prev_toml, backup_toml)
            if isolated_attempted and backup_toml is not None:
                # Do not repeat a full 60-second wait after the first failure:
                # preserve a bounded recovery attempt and return a truthful
                # RECOVERY_REQUIRED status when prior runtime is unverified.
                _wait_supervised_runtime(
                    root, host_id, state.get('services') or {}, timeout_seconds=15)
            elif restart_attempted and backup_toml is not None:
                _restart_frpc(root)
            elif reload_attempted and backup_toml is not None:
                _reload_frpc_authenticated(
                    prev_toml, root=root, host_id=host_id,
                    expected=state.get("services") or {},
                    removed_names=(
                        _frpc_proxy_names(host_id, desired)
                        - _frpc_proxy_names(host_id, state.get("services") or {})
                    ),
                )
        except Exception:
            rollback_error = (
                " RECOVERY_REQUIRED: the previous authenticated runtime "
                "configuration could not be verified after rollback."
            )
        return {
            "ok": False,
            "applied": [],
            "removed": [],
            "error": str(exc) + rollback_error,
            "generation": 0,
        }

    applied = [
        sid
        for sid, rec in desired.items()
        if isinstance(rec, dict) and rec.get("v24_remote_service")
    ]
    generation = int(os.environ.get("DRLINK_RUNTIME_GENERATION") or 0) + 1
    return {
        "ok": True,
        "applied": applied,
        "removed": [],
        "error": "",
        "generation": generation,
        "host_id": host_id,
        "toml": str(prev_toml),
    }


def execute_agent_port_web_retirement(plane,intent,grant,*,root=None):
    """Retire one native supervised proxy; never restart the shared Agent.

    A durable DB guard is committed first. A crash between state and TOML
    writes leaves the supervisor suppression in force. No old config rollback.
    """
    import time
    import drlink_frpc_supervisor as supervisor
    from frp_frontend import (agent_port_web_executions,arm_agent_port_web_execution,
        _validate_port_web_execution,_validate_port_web_agent_absence)
    from frp_control_locks import ExclusiveFileLock
    _validate_port_web_execution(grant,intent)
    if not runtime_should_apply():
        raise ControlPlaneError("Native Port retirement runtime unavailable")
    path=_frpc_toml_path(root)
    state_path=_client_state_path(root)
    with ExclusiveFileLock(state_path.with_name("client-synchronize.lock"),timeout=0), \
         ExclusiveFileLock(state_path.with_name("client-runtime-apply.lock"),timeout=0):
        invocation=_supervised_invocation(root)
        if not invocation:
            raise ControlPlaneError("Native per-proxy Agent supervisor required")
        original=path.read_text(encoding="utf-8")
        state=load_client_state(root,strict=True)
        prior=supervisor.live_status(path,invocation)
        armed=agent_port_web_executions(plane.conn).get(intent["name"].casefold())
        if armed is None and prior is None:
            raise ControlPlaneError("Current Agent generation unavailable")
        if armed is not None and armed["intent"]!=intent:
            raise ControlPlaneError("Retained Port retirement identity changed")
        proxy_id=remote_service_proxy_id(intent["name"])
        old=state.get("services",{}).get(proxy_id)
        if old is not None and (old.get("local_ip"),old.get("local_port"),old.get("remote_port"))!=(
                intent["target_host"],intent["target_port"],intent["port"]):
            raise ControlPlaneError("Installed legacy proxy endpoint changed")
        if armed is None and old is None:
            raise ControlPlaneError("Installed legacy proxy unavailable")
        expected=supervisor.suppress_retired_proxy_config(original,{intent["name"].casefold():{"intent":intent}})
        if armed is None and expected==original:
            raise ControlPlaneError("Exact legacy runtime proxy unavailable")
        arm_agent_port_web_execution(plane,intent,grant,root=root)
        # Never put an old proxy back, even after the grant expires.
        desired=dict(state.get("services") or {})
        for key,rec in list(desired.items()):
            if key.casefold() in (intent["name"].casefold(),proxy_id.casefold()):
                if (rec.get("local_ip"),rec.get("local_port"),rec.get("remote_port"))!=(
                        intent["target_host"],intent["target_port"],intent["port"]):
                    raise ControlPlaneError("Legacy alias endpoint changed")
                desired.pop(key)
            elif rec.get("remote_port")==intent["port"]:
                raise ControlPlaneError("Retained Port is present under another proxy")
        if path.read_text(encoding="utf-8")!=original or _supervised_invocation(root)!=invocation:
            raise ControlPlaneError("Agent generation changed during retirement")
        if expected!=original:
            _atomic_write_text(path,expected,durable=True)
        next_state={**state,"services":desired,"management_only":not any(
            rec.get("enabled",True) is not False for rec in desired.values())}
        if state!=next_state:
            _atomic_write_json(state_path,next_state,durable=True)
        _transition_runtime_service(plane,intent["name"],"DEGRADED","Legacy Port retirement retained.",utc_now_iso())
        plane.commit_if_autonomous()
        # Native supervisor stops the owned child and preserves all siblings.
        # Verify same invocation, exact current config and sibling process IDs.
        deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            observed=supervisor.live_status(path,invocation)
            if observed is not None:
                if (_supervised_invocation(root)!=invocation or path.read_text(encoding="utf-8")!=expected
                        or intent["proxy_name"] in observed["children"]):
                    raise ControlPlaneError("Agent retirement generation changed")
                if prior is not None:
                    for name,child in prior["children"].items():
                        if name and name in supervisor.split_config(expected):
                            current=observed["children"].get(name)
                            if current is None or (current["pid"],current["start"])!=(child["pid"],child["start"]):
                                raise ControlPlaneError("Unrelated Agent proxy generation changed")
                receipt={"version":1,"state":"AGENT_PROXY_ABSENT","publication_id":intent["publication_id"],
                    "intent_digest":intent["digest"],"invocation":invocation,
                    "config_sha256":supervisor.digest(expected),"observed_at":int(time.time())}
                return _validate_port_web_agent_absence(receipt,intent)
            time.sleep(.2)
        raise ControlPlaneError("Agent proxy absence not yet verified; suppression retained")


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


def mark_runtime_status(plane_db, *, ok: bool, reason: str = "", generation: int = 0) -> None:
    from frp_frontend import agent_port_web_executions
    retired=agent_port_web_executions(plane_db.conn)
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
            if isolated_skip_fixture:
                for row in rows:
                    if row["endpoint_port"] is not None and not int(row["pending_allocation"] or 0):
                        installed[str(row["name"]).lower()] = int(row["endpoint_port"])
            for row in rows:
                name = str(row["name"] or "")
                if name.casefold() in retired:
                    _transition_runtime_service(plane_db,name,"DEGRADED","Legacy Port retirement retained.",now)
                    continue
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
                if in_generation and allow_promotion:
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
                "SELECT name FROM agent_remote_services WHERE delete_pending=0 AND enabled=1 "
                "AND endpoint_port IS NOT NULL AND pending_allocation=0"
            ).fetchall()
            for row in rows:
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
    A missing record or desired entry is not drift (that is a missing proxy, which
    keeps its own status-only handling), and neither is a disabled/deleted service.
    """
    row = plane_db.conn.execute(
        "SELECT enabled, delete_pending FROM agent_remote_services "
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
    return bool(desired) and record != desired


def verified_remote_service_status(
    plane_db, name: str, *, root: Optional[str] = None,
    allow_unverified: bool = False,
) -> tuple[str, str]:
    """Read this service's proof, rather than aggregate runtime apply success."""
    row = plane_db.conn.execute(
        "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    from frp_frontend import agent_port_web_executions
    if name.casefold() in agent_port_web_executions(plane_db.conn):
        return "DEGRADED","Legacy Port retirement retained."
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
    host_id = str(state.get('host_id') or '').strip()
    if not host_id:
        machine_id = str(state.get('machine_id') or '')
        host_id = '%s-%s' % (state.get('hostname') or 'host', machine_id[:8] if machine_id else 'local')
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
        return 'DEGRADED', 'Runtime proxy is not ready in the active generation.'
    return 'HEALTHY', ''


def remove_remote_service_from_runtime(
    plane_db,
    name: str,
    *,
    root: Optional[str] = None,
) -> dict:
    """Remove one Remote Service proxy and re-apply runtime."""
    # Desired row may already be deleted; temporarily ensure absence then reconcile.
    return apply_agent_runtime(plane_db, root=root)

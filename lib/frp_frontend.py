#!/usr/bin/env python3
"""Generate the isolated nginx config used in Enterprise single-443 mode.

FRP 0.71.0 WebSocket path is the compile-time constant FrpWebsocketPath
('/~!frp'). That path is not a server configuration key in v0.71.0.
"""
from __future__ import annotations

import sys
if sys.version_info < (3, 7):
    sys.stderr.write('ERROR: python 3.7 or newer is required\n')
    raise SystemExit(1)

import argparse
import json
import hashlib
import glob
import tempfile
import stat
import ipaddress
import os
import re
import logging
from pathlib import Path
from frp_control_locks import lstat_if_present,readlink_if_present

_LOG = logging.getLogger(__name__)

# pkg/util/net/websocket.go in fatedier/frp v0.71.0
FRP_WEBSOCKET_PATH = '/~!frp'
DEFAULT_BACKEND_CONTROL_PORT = 7000
DEFAULT_ALLOCATOR_LISTEN_PORT = 6099
DEFAULT_FRONTEND_PORT = 443
DEFAULT_MCP_BRIDGE_PORT = 6103
DEFAULT_SNI_HTTP_PORT = 6443
DEFAULT_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS = 3600
MIN_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS = 60
MAX_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS = 86400
# Internal TLS identity for the loopback allocator backend. nginx
# proxy_ssl_verify matches DNS names, not iPAddress SANs, so the frontend
# verifies DNS:localhost rather than the public IP/hostname. This is not a
# user-configurable public option.
ALLOCATOR_BACKEND_TLS_NAME = 'localhost'

_SAFE_HOST = re.compile(r'^[A-Za-z0-9._:\[\]-]+$')


def relay_qualification_port(cfg):
    """Explicit installed qualification selection, never public activation."""
    from frp_infrastructure_ports import web_relay_port_pool, service_port_range
    key='web_relay_qualification_http_port'
    if key not in cfg:
        return None
    port=cfg[key]
    pool=web_relay_port_pool(cfg)
    lo,hi=service_port_range(cfg)
    if (normalize_deployment_mode(cfg.get('deployment_mode'))!='single443'
            or not pool or type(port) is not int or not 1024<port<=65535
            or lo<=port<=hi or port in pool
            or port in set(_external_reserved_ports(cfg))|{6443,6103}):
        raise ValueError('invalid explicit installed Relay qualification port')
    return port


def relay_installed_http_port(cfg):
    """Explicit single443 product candidate selection, distinct from fixture.

    This setting is internal to the installed lifecycle. It is not a
    default, CLI activation command, or permission to bypass route proof.
    """
    from frp_infrastructure_ports import (web_relay_port_pool, service_port_range,
        tcp_relay_port_range, infrastructure_ports, cfg_frontend_listen_port)
    public=cfg.get('web_relay_public_ingress',False)
    if type(public) is not bool:
        raise ValueError('invalid installed public Web selection')
    qualification=relay_qualification_port(cfg)
    if not public:
        return qualification
    if (qualification is not None or normalize_deployment_mode(cfg.get('deployment_mode'))!='single443'
            or cfg_frontend_listen_port(cfg)!=443
            or cfg.get('frp_control_public_port',443)!=443
            or not web_relay_port_pool(cfg)
            or any(lo<=80<=hi or lo<=443<=hi for lo,hi in
                   (service_port_range(cfg),tcp_relay_port_range(cfg)))
            or 80 in infrastructure_ports(cfg)):
        raise ValueError('public Web ingress requires disjoint canonical single443 topology')
    return 80


def installed_relay_selection():
    """Read one canonical Server selection without deriving a new authority."""
    if sys.platform!='linux' or os.geteuid()!=0:
        raise ValueError('installed Relay selection requires native Server root')
    path=Path('/etc/drlink/config.json')
    for parent in path.parents:
        info=parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
                or info.st_mode&0o022 or parent.resolve(strict=True)!=parent):
            raise ValueError('installed Server config ancestry untrusted')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'r',encoding='utf-8') as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0
                or info.st_mode&0o022 or info.st_size>1024*1024):
            raise ValueError('installed Server config ownership unavailable')
        cfg=json.loads(stream.read(1024*1024+1),object_pairs_hook=_unique_json)
    if not isinstance(cfg,dict):
        raise ValueError('invalid installed Server configuration')
    return relay_installed_http_port(cfg)


class InstalledNativeSourceTopology:
    """Exact pre-provisioned source socket boundary for an installed owner.

    Observation never grants activation. Explicit preparation creates only
    the dedicated account and runtime paths; never borrow the ordinary nginx
    account or change shared /run/drlink ancestry used by other services.
    """
    DIRECTORY=Path('/run/drlink-frontend-source')
    TEMP_DIRECTORY=Path('/run/drlink-frontend-source-tmp')
    TEMP_SUBDIRS=('body','proxy','fastcgi','uwsgi','scgi')
    ACCOUNT='drlink-frontend-source'

    def __init__(self):
        self.identity=self._observe()
        self.temp_identity=self._observe_temp(self.identity[0],self.identity[1])

    @staticmethod
    def _provision_directory(path, uid, gid, mode):
        """Create an exact new directory; do not repair a foreign one."""
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            created=False
        else:
            created=True
        if created:
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                os.fchown(fd,uid,gid)
                os.fchmod(fd,mode)
            finally:
                os.close(fd)
        info=path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or path.resolve(strict=True)!=path
                or (info.st_uid,info.st_gid)!=(uid,gid)
                or stat.S_IMODE(info.st_mode)!=mode):
            raise ValueError('installed source runtime directory ownership mismatch')

    @classmethod
    def provision(cls, *, create_account=False):
        """Explicit native Server preparation; no Relay admission or reload."""
        import grp
        import pwd
        import subprocess
        from frp_infrastructure_ports import web_relay_port_pool
        if sys.platform!='linux' or os.geteuid()!=0:
            raise ValueError('installed source preparation requires native Server root')
        config=Path('/etc/drlink/config.json')
        for path in config.parents:
            info=path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
                    or info.st_mode&0o022 or path.resolve(strict=True)!=path):
                raise ValueError('installed Server config ancestry untrusted')
        info=config.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0
                or info.st_mode&0o022 or config.resolve(strict=True)!=config):
            raise ValueError('installed Server config ownership unavailable')
        cfg=json.loads(config.read_text(encoding='utf-8'),object_pairs_hook=_unique_json)
        if (normalize_deployment_mode(cfg.get('deployment_mode'))!='single443'
                or not web_relay_port_pool(cfg)):
            raise ValueError('installed source preparation requires explicit single443 Relay pool')
        for path in set(cls.DIRECTORY.parents)|set(cls.TEMP_DIRECTORY.parents):
            info=path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
                    or info.st_mode&0o022 or path.resolve(strict=True)!=path):
                raise ValueError('installed source runtime ancestry untrusted')
        try:
            account=pwd.getpwnam(cls.ACCOUNT)
        except KeyError:
            if not create_account:
                raise ValueError('dedicated source account not provisioned') from None
            try:
                existing_group=grp.getgrnam(cls.ACCOUNT)
            except KeyError:
                existing_group=None
            if existing_group is not None:
                raise ValueError('unexpected existing source group')
            # This is an explicitly selected installation operation, never
            # performed by the boot/runtime preparation path.
            subprocess.run(['/usr/sbin/useradd','--system','--user-group',
                '--no-create-home','--home-dir','/nonexistent','--shell',
                '/sbin/nologin',cls.ACCOUNT],check=True,timeout=30)
            account=pwd.getpwnam(cls.ACCOUNT)
        group=grp.getgrgid(account.pw_gid)
        if (account.pw_name!=cls.ACCOUNT or group.gr_name!=cls.ACCOUNT
                or account.pw_uid<=0 or account.pw_gid<=0
                or account.pw_shell not in ('/sbin/nologin','/usr/sbin/nologin')
                or any(member!=cls.ACCOUNT for member in group.gr_mem)
                or any(other.pw_name!=cls.ACCOUNT and
                    (other.pw_uid==account.pw_uid or other.pw_gid==account.pw_gid)
                    for other in pwd.getpwall())):
            raise ValueError('installed source account is not dedicated and non-login')
        uid,gid=account.pw_uid,account.pw_gid
        cls._provision_directory(cls.DIRECTORY,uid,gid,0o700)
        cls._provision_directory(cls.TEMP_DIRECTORY,0,gid,0o750)
        for name in cls.TEMP_SUBDIRS:
            cls._provision_directory(cls.TEMP_DIRECTORY/name,uid,gid,0o700)
        return cls()

    @classmethod
    def _observe(cls):
        import grp
        import pwd
        if sys.platform!='linux':
            raise ValueError('installed source topology requires native Linux')
        account=pwd.getpwnam(cls.ACCOUNT)
        group=grp.getgrgid(account.pw_gid)
        if (account.pw_name!=cls.ACCOUNT or group.gr_name!=cls.ACCOUNT
                or account.pw_uid<=0 or account.pw_gid<=0):
            raise ValueError('installed source worker must have dedicated non-root identity')
        for parent in cls.DIRECTORY.parents:
            info=parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
                    or info.st_mode&0o022 or parent.resolve(strict=True)!=parent):
                raise ValueError('installed source socket ancestry untrusted')
        info=cls.DIRECTORY.lstat()
        if (not stat.S_ISDIR(info.st_mode) or cls.DIRECTORY.resolve(strict=True)!=cls.DIRECTORY
                or (info.st_uid,info.st_gid)!=(account.pw_uid,account.pw_gid)
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise ValueError('installed source directory must be worker-only')
        for name in ('management.sock','relay.sock','web-tls.sock'):
            item=lstat_if_present(cls.DIRECTORY/name)
            if item is not None and (not stat.S_ISSOCK(item.st_mode) or item.st_uid not in (0,account.pw_uid)):
                raise ValueError('unsafe retained installed source socket')
        return (account.pw_uid,account.pw_gid,info.st_dev,info.st_ino)

    @classmethod
    def _observe_temp(cls,uid,gid):
        # The root master uses a separate scratch tree, not the worker-owned
        # socket directory or a path below the root-only persistent state.
        # The worker may write only the five request-buffer subdirectories.
        # Require pre-existing exact directories; never mkdir/chown here.
        identities=[]
        for parent in cls.TEMP_DIRECTORY.parents:
            info=parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
                    or info.st_mode&0o022 or parent.resolve(strict=True)!=parent):
                raise ValueError('installed frontend scratch ancestry untrusted')
        for path,owner,mode in (
                (cls.TEMP_DIRECTORY,(0,gid),0o750),
                *((cls.TEMP_DIRECTORY/name,(uid,gid),0o700) for name in cls.TEMP_SUBDIRS)):
            info=path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or path.resolve(strict=True)!=path
                    or (info.st_uid,info.st_gid)!=owner
                    or stat.S_IMODE(info.st_mode)!=mode):
                raise ValueError('installed frontend scratch directory ownership mismatch')
            identities.append((info.st_dev,info.st_ino))
        return tuple(identities)

    @property
    def uid(self):
        return self.identity[0]

    def current(self):
        try:
            return (self._observe()==self.identity
                    and self._observe_temp(*self.identity[:2])==self.temp_identity)
        except (OSError,ValueError,KeyError):
            return False


def normalize_deployment_mode(value):
    text = str(value or 'direct').strip().lower().replace('-', '').replace('_', '')
    if text in ('single443', 'enterprise', 'enterprisesingle443'):
        return 'single443'
    if text in ('direct', ''):
        return 'direct'
    raise ValueError('deployment_mode must be direct or single443')


def normalize_transport(value, mode='direct'):
    text = str(value or '').strip().lower()
    if not text:
        return 'wss' if mode == 'single443' else 'tcp'
    if text == 'wss':
        return 'wss'
    if text == 'tcp':
        return 'tcp'
    raise ValueError('frp_transport must be tcp or wss')


def _require_host(value, name):
    host = str(value or '').strip()
    if not host or not _SAFE_HOST.fullmatch(host):
        raise ValueError('%s is invalid' % name)
    return host


def _require_port(value, name):
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError('%s must be a TCP port' % name) from exc
    if not 1 <= port <= 65535:
        raise ValueError('%s must be a TCP port' % name)
    return port


def _require_abs_path(value, name):
    path = str(value or '').strip()
    if not path.startswith('/') or '..' in path.split('/'):
        raise ValueError('%s must be an absolute path' % name)
    return path


def find_stream_module_path():
    """Return the installed nginx stream module without consulting host config."""
    configured = str(os.environ.get('DRLINK_NGINX_STREAM_MODULE') or '').strip()
    candidates = ([configured] if configured else []) + [
        '/usr/lib/nginx/modules/ngx_stream_module.so',
        '/usr/lib64/nginx/modules/ngx_stream_module.so',
        '/usr/lib/x86_64-linux-gnu/nginx/modules/ngx_stream_module.so',
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return ''


def service_sni_routes_from_db(root):
    """Read enabled HTTPS publication hostname→port routes from the Control DB."""
    from drlink_control_db import db_path
    from drlink_control_plane import ControlPlane

    database = Path(db_path(root))
    if not database.is_file():
        return {}
    plane = ControlPlane(str(root), read_only=True)
    try:
        return _legacy_service_sni_routes(plane)
    finally:
        plane.close()


def _legacy_service_sni_routes(plane):
    result={}
    for row in plane.conn.execute(
            "SELECT public_hostname, public_port FROM published_services "
            "WHERE service_type='https' AND enabled=1 AND released=0 "
            "AND public_hostname IS NOT NULL AND public_port IS NOT NULL "
            "ORDER BY public_hostname COLLATE NOCASE"):
        name=_require_host(row['public_hostname'],'legacy HTTPS hostname').lower()
        if name in result:
            raise ValueError('duplicate legacy HTTPS authority')
        result[name]=_require_port(row['public_port'],'legacy HTTPS port')
    return result


def existing_web_frontend_review(plane,cfg,*,reserved_ports=()):
    """Non-secret exact existing route identities from the same DB snapshot."""
    root=Path(plane.root or '/')
    legacy=(_legacy_service_sni_routes(plane) if
            cfg.get('remote_service_sni_enabled') is True else {})
    if any(_web_ingress_name(name)!=name for name in legacy):
        raise ValueError('invalid legacy SNI identity for public Web coexistence')
    return {'legacy_sni':legacy,'external_digest':external_ingress_plan(root,
        reserved_ports=reserved_ports,frontend_port=int(cfg.get('frp_control_public_port') or 443),
        mcp_authority_reviewed=True,validate_material=False)['digest']}



def _web_ingress_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True).encode('ascii')).hexdigest()


def _web_ingress_name(value):
    from frp_hostname import normalize_public_hostname
    name = normalize_public_hostname(value)
    if not name or name != value:
        raise ValueError('web ingress requires a canonical assigned FQDN')
    return name


def web_ingress_reserved_hosts(plane, *, config=None, include_legacy_routes=True, exclude_migration=None, include_migrations=True):
    """Shared reservation/reconciliation authority inventory.

    Use the caller's existing database snapshot, and include every configured,
    pending and active control alias as well as operator-managed vhosts.
    """
    import drlink_mcp_tls as tls
    import frp_server_config as server_config
    from frp_hostname import normalize_stored_public_hostname
    from urllib.parse import urlsplit
    root = Path(plane.root or '/')
    if config is None:
        config = server_config.load_config(root/'etc/drlink/config.json')
    reserved = set()
    def add(value):
        if value is None or value == '':
            return
        if not isinstance(value,str):
            raise ValueError('Server authority hostname invalid')
        try:
            host = normalize_stored_public_hostname(value)
        except ValueError:
            # IP literals and legacy single-label control identities cannot
            # collide with a canonical FQDN reservation.
            return
        if host:
            reserved.add(host)
    for key in ('public_ip','public_host','public_hostname','bootstrap_hostname',
                'public_url_host','enrollment_public_host'):
        add(config.get(key))
    for key in ('allocator_public_url','bootstrap_public_url'):
        value=config.get(key)
        if value:
            parsed=urlsplit(value)
            if not parsed.hostname:
                raise ValueError('invalid Server public URL authority')
            add(parsed.hostname)
    ports = _external_reserved_ports(config)
    # Do not use the display reader's fallback to default on malformed data.
    state_row = plane.conn.execute("SELECT value FROM system_meta WHERE key=?", (tls.META_KEY,)).fetchone()
    state = json.loads(state_row[0], object_pairs_hook=_unique_json) if state_row else {}
    if not isinstance(state,dict):
        raise ValueError('MCP TLS authority metadata invalid')
    pending = state.get('pending_intent')
    if pending is None:
        pending = {}
    active_path = tls.active_dir(root) / 'meta.json'
    active = json.loads(active_path.read_text(), object_pairs_hook=_unique_json) if active_path.exists() else {}
    if not isinstance(pending,dict) or not isinstance(active,dict):
        raise ValueError('MCP TLS authority metadata invalid')
    for name in (state.get('hostname'), pending.get('hostname'), active.get('hostname')):
        if name is not None and not isinstance(name,str):
            raise ValueError('MCP TLS authority hostname invalid')
        add(name)
    # MCP authority was checked using this connection's snapshot above.
    # Do not reopen the DB on a different snapshot while holding a write lock.
    external = external_ingress_plan(root,reserved_hosts=reserved,reserved_ports=ports,
        frontend_port=int(config.get('frp_control_public_port') or 443),mcp_authority_reviewed=True,validate_material=False)
    reserved.update(external['hosts'])
    reserved.update(entry['hostname'] for entry in external['entries'])
    if include_legacy_routes:
        for row in plane.conn.execute(
            "SELECT public_hostname FROM published_services WHERE publication_mode='port' "
            "AND released=0 AND public_hostname IS NOT NULL"):
            add(row['public_hostname'])
    if include_migrations:
        reserved.update(m["review"]["candidate"]["hostname"] for sid,m in _port_web_migrations(plane).items()
                        if sid!=exclude_migration)
    return reserved


def choose_web_publication_hostname(plane,owner_id,name,*,config,hostname=None,existing=None,exclude_migration=None):
    """Canonical pending assignment. Migration preview must not exclude the old port row."""
    from frp_hostname import normalize_public_hostname
    from frp_server_config import publication_domain
    reserved=web_ingress_reserved_hosts(plane,config=config,exclude_migration=exclude_migration)
    domain=publication_domain(config)
    def unavailable(candidate):
        return candidate in reserved or plane.conn.execute(
            "SELECT 1 FROM published_services WHERE public_hostname=? COLLATE NOCASE "
            "AND released=0 AND id<>? LIMIT 1",(candidate,existing or "")).fetchone() is not None
    if hostname is None or hostname=="auto":
        if not domain:
            raise ValueError("Set Server publication-domain before automatic FQDN allocation")
        label=re.sub(r"[^a-z0-9-]+","-",name.lower()).strip("-") or "service"
        room=min(63,252-len(domain))
        if room<16:
            raise ValueError("Publication domain leaves insufficient room for a DNS label")
        for attempt in range(17):
            suffix="" if attempt==0 else "-"+hashlib.sha256(
                ("%s:%s:%d"%(owner_id,name.casefold(),attempt)).encode()).hexdigest()[:12]
            candidate=normalize_public_hostname(label[:room-len(suffix)].rstrip("-")+suffix+"."+domain)
            if not unavailable(candidate):
                return candidate,"auto"
        raise ValueError("Unable to reserve a unique automatic FQDN")
    candidate=normalize_public_hostname(hostname)
    if not candidate or unavailable(candidate):
        raise ValueError("Public hostname is reserved or already assigned")
    return candidate,"explicit"


def _port_web_migration_registry(plane,cfg):
    root=Path(plane.root or "/").resolve()
    registry=Path(cfg["registry_file"])
    if not registry.is_absolute() or root!=Path("/") and root not in registry.resolve().parents:
        raise ValueError("invalid authoritative registry path")
    return registry


def _read_port_web_migration_registry(path):
    state=json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=_unique_json)
    if not isinstance(state,dict) or state.get("schema_version")!=2 or not isinstance(state.get("clients"),dict):
        raise ValueError("invalid authoritative registry inventory")
    return state


def _review_port_web_migration_locked(plane,owner_id,name,*,hostname,cfg,state,exclude_migration=None):
    """One owned SQLite snapshot and caller-observed exact registry."""
    from frp_server_config import load_config
    from drlink_mgmt_sync import (_require_managed_host,pending_web_service_review,
        pending_web_destination_review,conflicting_remote_service_binding)
    from drlink_upgrade_reconcile import resolve_authoritative_remote_target
    from drlink_v24_runtime import remote_service_proxy_id
    from drlink_runtime_policy import expected_proxy_name,build_proxy_map
    from drlink_mcp_tls import select_remote_service_certificate,McpTlsError
    from frp_infrastructure_ports import (web_relay_port_pool,coerce_port,protected_listen_ports,
        is_tcp_relay_port)
    if not plane.conn.in_transaction:
        raise ValueError("migration requires owned policy snapshot")
    root=Path(plane.root or "/").resolve()
    config_path=root/"etc/drlink/config.json"
    owner=_require_managed_host(plane,owner_id)
    row=plane.conn.execute(
        "SELECT p.*,m.destination_name,m.destination_client_id,m.service_object_id,m.pool_class,"
        "m.pending_allocation,m.delete_pending,m.runtime_verified,m.status AS runtime_status,"
        "o.name AS object_name FROM published_services p JOIN remote_service_meta m ON m.service_id=p.id "
        "JOIN service_objects o ON o.id=m.service_object_id "
        "WHERE p.client_id=? AND p.name=? COLLATE NOCASE AND p.released=0",
        (owner_id,name)).fetchone()
    if row is None or row["publication_mode"]!="port" or row["public_port"] is None:
        raise ValueError("existing Port Remote Service required")
    if row["pending_allocation"] or row["delete_pending"] or row["pool_class"]!="normal":
        raise ValueError("Port service is pending, deleting or Fixed TCP")
    if plane.conn.execute("SELECT 1 FROM managed_remote_service_requests WHERE client_id=? "
            "AND name=? COLLATE NOCASE AND status='PENDING'",(owner_id,row["name"])).fetchone():
        raise ValueError("pending managed request conflicts with migration")
    port=row["public_port"]
    # A matching SQL/registry row is not authority to replace a
    # listener that now collides with the configured infrastructure.
    protected=protected_listen_ports(cfg)
    for key in ("allocator_public_port","frp_control_public_port"):
        endpoint_port=coerce_port(cfg.get(key))
        if endpoint_port is not None:
            protected.add(endpoint_port)
    if port in protected or is_tcp_relay_port(port,cfg):
        raise ValueError("existing Port service conflicts with infrastructure or Fixed TCP pool")
    claim=plane.conn.execute("SELECT client_id,service_id,service_name FROM port_reservations "
        "WHERE public_port=? AND released=0",(port,)).fetchall()
    if len(claim)!=1 or (claim[0]["client_id"],claim[0]["service_id"],
            str(claim[0]["service_name"]).casefold())!=(owner_id,row["id"],row["name"].casefold()):
        raise ValueError("exact existing port reservation unavailable")
    proxy_id=remote_service_proxy_id(row["name"])
    matches=[]
    for client_id,client in state["clients"].items():
        if not isinstance(client,dict) or not isinstance(client.get("services"),dict):
            raise ValueError("invalid registry service inventory")
        for sid,service in client["services"].items():
            if not isinstance(service,dict):
                raise ValueError("invalid registry service record")
            if coerce_port(service.get("remote_port"))==port:
                matches.append((client_id,sid,service))
    if len(matches)!=1 or matches[0][:2]!=(owner_id,proxy_id):
        raise ValueError("exact existing registry ownership unavailable")
    legacy=matches[0][2]
    expected={"name":row["name"],"protocol":"tcp","local_ip":row["target_host"],
        "local_port":row["target_port"],"remote_port":port,"enabled":bool(row["enabled"]),
        "v24_remote_service":True,"pool_class":"normal"}
    if any(legacy.get(k)!=v for k,v in expected.items()) or type(legacy.get("enabled")) is not bool:
        raise ValueError("existing registry endpoint differs from publication")
    target=resolve_authoritative_remote_target(plane,destination=row["destination_name"],
        owner_client_id=owner_id,service_name=row["object_name"])
    service=target["service_object"]
    if (service["type"]!="tcp" or service["application"] not in ("http","https")
            or (target["target_host"],target["target_port"],target["target_mode"],
                target.get("destination_client_id"),service["id"])!=(
                row["target_host"],row["target_port"],row["target_mode"],
                row["destination_client_id"],row["service_object_id"])):
        raise ValueError("explicit HTTP/HTTPS object and unchanged effective target required")
    duplicate=conflicting_remote_service_binding(plane,owner_id=owner_id,name=row["name"],
        destination=row["destination_name"],service=row["object_name"],
        service_object_id=service["id"],target=target)
    if duplicate:
        raise ValueError("duplicate effective binding: "+duplicate)
    proxy=expected_proxy_name(owner["hostname"] or "",owner_id,proxy_id)
    mapped=build_proxy_map(plane).get(proxy)
    if not mapped or mapped["published_id"]!=row["id"] or mapped["client_id"]!=owner_id:
        raise ValueError("canonical policy proxy ownership unavailable")
    def frontend_authority():
        return {"frontend":existing_web_frontend_review(plane,cfg,reserved_ports=(port,)),
                "reserved_hosts":sorted(web_ingress_reserved_hosts(plane,config=cfg,exclude_migration=exclude_migration))}
    prior_frontend=frontend_authority()
    assigned,host_intent=choose_web_publication_hostname(plane,owner_id,row["name"],
        config=cfg,hostname=hostname,exclude_migration=exclude_migration)
    app=service["application"]
    blockers=[]
    try:
        if relay_installed_http_port(cfg)!=80:
            blockers.append("PUBLIC_INGRESS_NOT_SELECTED")
        if not web_relay_port_pool(cfg):
            blockers.append("PRIVATE_RELAY_POOL_NOT_CONFIGURED")
    except ValueError:
        blockers.append("INVALID_INGRESS_TOPOLOGY")
    cert=None
    if app=="https":
        try:
            cert=select_remote_service_certificate(root,assigned)
        except McpTlsError:
            blockers.append("CERTIFICATE_SCOPE_INVALID")
        if cert is None:
            blockers.append("CERTIFICATE_REQUIRED")
    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    if not epoch or not epoch[0]:
        raise ValueError("Server epoch unavailable")
    review={"schema_version":1,"state":"REVIEW_ONLY","activation":"NOT_ACTIVE",
        "server_epoch":epoch[0],"revision":plane.current_revision(),
        "config_digest":_web_ingress_digest(cfg),
        "frontend_digest":_web_ingress_digest(prior_frontend),"owner_id":owner_id,
        "source":{"id":row["id"],"generation":row["row_version"],"name":row["name"],
            "port":port,"hostname":row["public_hostname"],"enabled":bool(row["enabled"]),
            "runtime_verified":bool(row["runtime_verified"]),"status":row["runtime_status"],
            "proxy_name":proxy,"registry_digest":_web_ingress_digest(expected)},
        "candidate":{"hostname":assigned,"hostname_intent":host_intent,
            "application":app,"public_scheme":app,"tls_mode":"server" if app=="https" else None,
            "desired_enabled":bool(row["enabled"]),"public_port":None,
            "origin_host":assigned,"origin_tls_name":assigned if app=="https" else None,
            "origin_trust":"CANDIDATE_MATERIAL_REQUIRED" if app=="https" else "NOT_REQUIRED",
            "certificate":None if cert is None else {k:cert[k] for k in
                ("scope_id","revision","fingerprint_sha256","chain_sha256","not_after")}},
        "selector":{"service":pending_web_service_review(service),
            "destination":pending_web_destination_review(plane,owner_id,row["destination_name"],resolved=target)},
        "blockers":blockers+["REPLACEMENT_RUNTIME_AND_CUTOVER_NOT_QUALIFIED"]}
    if load_config(config_path)!=cfg or frontend_authority()!=prior_frontend:
        raise ValueError("Server configuration or frontend authority changed during migration review")
    review["digest"]=_web_ingress_digest(review)
    return review


def review_port_web_migration(plane,owner_id,name,*,hostname="auto"):
    """Read-only exact replacement review, never reserves or retires a port."""
    from frp_control_locks import ExclusiveFileLock,registry_lock_path,LockTimeout,acquire_lifecycle_lock
    from frp_server_config import load_config
    from drlink_control_db import ControlPlaneError
    root=Path(plane.root or "/").resolve()
    try:
        if plane.conn.in_transaction:
            raise ValueError("migration review requires an independent snapshot")
        cfg=load_config(root/"etc/drlink/config.json")
        registry=_port_web_migration_registry(plane,cfg)
        with acquire_lifecycle_lock(root),ExclusiveFileLock(registry_lock_path(root,registry)):
            if load_config(root/"etc/drlink/config.json")!=cfg:
                raise ValueError("Server configuration changed during migration review")
            state=_read_port_web_migration_registry(registry)
            plane.conn.execute("BEGIN")
            try:
                return _review_port_web_migration_locked(plane,owner_id,name,hostname=hostname,cfg=cfg,state=state)
            finally:
                plane._rollback_open_transaction()
    except (OSError,ValueError,TypeError,KeyError,LockTimeout) as exc:
        raise ControlPlaneError("Migration review failed: "+str(exc)) from exc


def assert_port_web_migration_review_current(plane,review):
    """A read-only stale-review detector for a future verified cutover writer."""
    if not isinstance(review,dict) or review.get("state")!="REVIEW_ONLY":
        raise ValueError("invalid migration review")
    candidate=review["candidate"]
    current=review_port_web_migration(plane,review["owner_id"],review["source"]["name"],
        hostname="auto" if candidate["hostname_intent"]=="auto" else candidate["hostname"])
    if current!=review:
        raise ValueError("Port to FQDN review is stale")
    return current


_PORT_WEB_MIGRATION_PREFIX="port_web_migration:"


def _port_web_migrations(plane):
    """Durable, non-secret source-linked preparations; reject ambiguous records."""
    result={}
    names=set()
    for row in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                                  (_PORT_WEB_MIGRATION_PREFIX+"*",)):
        record=json.loads(row["value"],object_pairs_hook=_unique_json)
        if (not isinstance(record,dict) or set(record)!={"schema_version","state","review","origin","digest"}
                or type(record["schema_version"]) is not int or record["schema_version"]!=1
                or record["state"]!="PREPARED"
                or record["digest"]!=_web_ingress_digest({k:v for k,v in record.items() if k!="digest"})):
            raise ValueError("invalid Port migration preparation")
        review=record["review"]
        if (not isinstance(review,dict) or review.get("state")!="REVIEW_ONLY"
                or review.get("activation")!="NOT_ACTIVE"
                or review.get("digest")!=_web_ingress_digest({k:v for k,v in review.items() if k!="digest"})):
            raise ValueError("invalid prepared Port migration review")
        sid=review["source"]["id"]
        name=_web_ingress_name(review["candidate"]["hostname"])
        if row["key"]!=_PORT_WEB_MIGRATION_PREFIX+sid or sid in result or name in names:
            raise ValueError("ambiguous prepared Port migration identity")
        names.add(name);result[sid]=record
    return result


def assert_port_web_migration_release_unfenced(plane, *, owner_id, publication_id=None, name=None):
    """Ordinary release cannot retire the old endpoint of a retained migration.

    Check inside the caller's write transaction, before allocator side effects.
    Revocation/disable is distinct from release and must remain available.
    """
    from drlink_control_db import ControlPlaneError
    if not plane.conn.in_transaction:
        raise ControlPlaneError("Port migration release requires an owned transaction")
    try:
        records=_port_web_migrations(plane)
        for sid,hold in _port_rollback_holds(plane).items():
            intent=hold["request"]["intent"]
            if (intent["owner_id"]==owner_id and (publication_id is None or sid==publication_id)
                    and (name is None or intent["name"].casefold()==name.casefold())):
                raise ControlPlaneError("Port rollback quarantine retained; ordinary endpoint release denied")
        for sid,hold in _port_finalization_holds(plane).items():
            if (hold["owner_id"]==owner_id and (publication_id is None or sid==publication_id)
                    and (name is None or hold["name"].casefold()==name.casefold())):
                raise ControlPlaneError("Port finalization quarantine is retained; ordinary endpoint release denied")
        for sid, record in records.items():
            review=record["review"]
            if (review["owner_id"]==owner_id
                    and (publication_id is None or sid==publication_id)
                    and (name is None or review["source"]["name"].casefold()==name.casefold())):
                raise ControlPlaneError("Port migration is retained; resolve it before ordinary endpoint release")
    except (ValueError,TypeError,KeyError) as exc:
        raise ControlPlaneError("Port migration inventory is invalid; endpoint release denied") from exc


def _current_prepared_port_web_migration(plane,record,*,cfg,state):
    """Re-observe exact source and candidate without extending authority."""
    review=record["review"]
    source=review["source"]
    candidate=review["candidate"]
    hold=_port_rollback_holds(plane).get(source["id"])
    if hold is not None:
        state=_rollback_effect_predecessor(plane,hold,state)
    current=_review_port_web_migration_locked(plane,review["owner_id"],source["name"],
        hostname="auto" if candidate["hostname_intent"]=="auto" else candidate["hostname"],
        cfg=cfg,state=state,exclude_migration=source["id"])
    # The preparation itself advances policy revision; all authority-bearing
    # source, dependency, frontend, registry and candidate fields stay exact.
    # Once native retirement is authorized, legacy health observations no
    # longer establish Web authority. All structural fields, including enabled,
    # source generation, reservation, registry and selector, remain exact.
    execution=_port_web_execution(plane,source["id"])
    if execution is not None:
        current={**current,"source":{**current["source"],
            **{k:source[k] for k in ("runtime_verified","status")}}}
    if {k:v for k,v in current.items() if k not in ("revision","digest")}!={
            k:v for k,v in review.items() if k not in ("revision","digest")}:
        raise ValueError("prepared Port migration authority changed")
    from frp_hostname import normalize_web_origin_fields
    origin=record["origin"]
    if normalize_web_origin_fields(origin,application=candidate["application"],tls_mode=candidate["tls_mode"])!=origin:
        raise ValueError("prepared Port migration origin changed")
    if candidate["application"]=="https":
        import drlink_mcp_tls as tls
        if not origin.get("origin_trust_ref"):
            raise ValueError("prepared HTTPS migration requires named Server origin trust")
        tls._read_reviewed_origin_trust(plane.root,origin["origin_trust_ref"])
    return current


def prepare_port_web_migration(plane,review,*,origin_fields=None):
    """Reserve exact successor FQDN without replacing the original Port row.

    Explicit operator preparation, not cutover. The existing native Lease
    lifecycle may provision a separate child only after exact current review.
    No existing Web lease may be invalidated implicitly by this operation.
    """
    from frp_control_locks import ExclusiveFileLock,registry_lock_path,acquire_lifecycle_lock
    from frp_server_config import load_config
    from frp_hostname import normalize_web_origin_fields
    from drlink_control_db import ControlPlaneError
    root=Path(plane.root or "/").resolve()
    cfg=load_config(root/"etc/drlink/config.json")
    registry=_port_web_migration_registry(plane,cfg)
    if plane.conn.in_transaction:
        raise ValueError("migration preparation requires independent transaction")
    with acquire_lifecycle_lock(root),ExclusiveFileLock(registry_lock_path(root,registry)):
        assert_web_relay_quiescent(root)
        state=_read_port_web_migration_registry(registry)
        def writer():
            if _port_web_migrations(plane):
                raise ControlPlaneError("Resolve the retained Port migration before preparing another")
            source=review["source"];candidate=review["candidate"]
            current=_review_port_web_migration_locked(plane,review["owner_id"],source["name"],
                hostname="auto" if candidate["hostname_intent"]=="auto" else candidate["hostname"],
                cfg=cfg,state=state)
            if current!=review:
                raise ControlPlaneError("Port to FQDN review is stale; no changes applied")
            if (review["blockers"]!=["REPLACEMENT_RUNTIME_AND_CUTOVER_NOT_QUALIFIED"]
                    or not source["enabled"] or not source["runtime_verified"] or source["status"]!="HEALTHY"):
                raise ControlPlaneError("Verified serving Port and eligible FQDN are required")
            origin=normalize_web_origin_fields(origin_fields or {},application=candidate["application"],
                                               tls_mode=candidate["tls_mode"])
            record={"schema_version":1,"state":"PREPARED","review":review,"origin":origin}
            record["digest"]=_web_ingress_digest(record)
            _current_prepared_port_web_migration(plane,record,cfg=cfg,state=state)
            if _read_port_web_migration_registry(registry)!=state:
                raise ControlPlaneError("Port registry changed during preparation")
            plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
                (_PORT_WEB_MIGRATION_PREFIX+source["id"],json.dumps(record,sort_keys=True,separators=(",",":"))))
            return {"entity":{"type":"published-service","id":source["id"],"name":source["name"]},
                    "operation":"prepare-port-web-migration","after":"Reserved reviewed FQDN; retained Port unchanged",
                    "migration":record}
        return plane._mutate("prepare Port to FQDN migration","Prepare exact parallel replacement",writer)["migration"]


_PORT_WEB_CUTOVER_PREFIX="port_web_cutover:"


def _port_web_cutover(plane,publication_id):
    """Separate operation state: never change the immutable parallel Plan."""
    row=plane.conn.execute("SELECT value FROM system_meta WHERE key=?",
        (_PORT_WEB_CUTOVER_PREFIX+publication_id,)).fetchone()
    if row is None:
        return None
    record=json.loads(row[0],object_pairs_hook=_unique_json)
    if (not isinstance(record,dict)
            or set(record)!={"schema_version","state","review","expires_at","digest"}
            or type(record["schema_version"]) is not int or record["schema_version"]!=1
            or record["state"] not in ("REQUESTED","LEGACY_FENCED")
            or type(record["expires_at"]) is not int
            or record["digest"]!=_web_ingress_digest({k:v for k,v in record.items() if k!="digest"})):
        raise ValueError("invalid Port cutover operation")
    review=record["review"]
    if (not isinstance(review,dict) or review.get("publication_id")!=publication_id
            or review.get("digest")!=_web_ingress_digest({k:v for k,v in review.items() if k!="digest"})):
        raise ValueError("invalid Port cutover review")
    preparation=_port_web_migrations(plane).get(publication_id)
    if preparation is None or preparation["digest"]!=review.get("preparation_digest"):
        raise ValueError("Port cutover preparation unavailable")
    return record


def port_web_legacy_fenced(plane,publication_id):
    """Sticky even after native lease loss; no implicit raw Port fallback."""
    record=_port_web_cutover(plane,publication_id)
    if ((record is not None and record["state"]=="LEGACY_FENCED")
            or publication_id in _port_finalization_records(plane)):
        return True
    if _read_port_web_operation(plane,_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX,publication_id) is not None:
        hold=_port_rollback_holds(plane).get(publication_id)
        if hold is None:
            raise ValueError("orphan rollback publication history")
        return _rollback_publication_preparation(plane,publication_id,hold) is not None
    return False


def _legacy_port_registration_targets(plane):
    """Exact sticky name/port floor, independent of mutable Agent health."""
    from drlink_v24_runtime import remote_service_proxy_id
    from drlink_runtime_policy import build_proxy_map
    result=[]
    for sid,preparation in _port_web_migrations(plane).items():
        if not port_web_legacy_fenced(plane,sid):
            continue
        source=preparation["review"]["source"]
        suffix="-"+remote_service_proxy_id(source["name"])
        if not source["proxy_name"].endswith(suffix):
            raise ValueError("invalid retained legacy registration identity")
        aliases={source["proxy_name"],source["proxy_name"][:-len(suffix)]+"-"+source["name"].lower()}
        # Include renamed current owner aliases as well as the original names.
        aliases.update(name for name,mapped in build_proxy_map(plane).items()
                       if mapped["published_id"]==sid)
        result.append({"publication_id":sid,"names":sorted(aliases),"port":source["port"]})
    return result


def main_frps_registration_allowed(plane,content):
    """Main FRPS NewProxy guard; no new general registration authority."""
    if not isinstance(content,dict):
        raise ValueError("invalid main FRPS registration")
    name=content.get("proxy_name")
    kind=content.get("proxy_type")
    port=content.get("remote_port",0)
    if (not isinstance(name,str) or not 1<=len(name)<=256
            or not isinstance(kind,str) or not kind
            or type(port) is not int or not 0<=port<=65535):
        raise ValueError("invalid main FRPS registration")
    owns=not plane.conn.in_transaction
    if owns:
        plane.conn.execute("BEGIN")
    try:
        targets=_legacy_port_registration_targets(plane)
        retired=_port_finalization_records(plane)
        if any(name in h["target"]["names"] for h in retired.values()):
            return False
        targets.extend(h["target"] for h in retired.values() if h["state"]!="RELEASED")
        targets.extend({"names":sorted(set(h["request"]["review"]["retired_names"])|
                {h["request"]["intent"]["candidate_proxy_name"]}),
            "port":h["request"]["intent"]["candidate_port"]} for h in _port_rollback_holds(plane).values())
        for target in targets:
            if (name in target["names"] or port==target["port"]
                    or kind in ("tcp","udp") and port==0):
                return False
        from drlink_runtime_policy import build_proxy_map
        fqdn={row[0] for row in plane.conn.execute(
            "SELECT id FROM published_services WHERE released=0 AND publication_mode='fqdn'")}
        # The compensation ID namespace cannot be a generic unknown-proxy
        # fallback after withdrawal. Preserve an existing explicitly mapped
        # ordinary service with a coincidental legacy suffix.
        candidate_namespace=bool(re.search(r"-rs-rb-[0-9a-f]{26}$",name))
        if fqdn or candidate_namespace:
            mapped=build_proxy_map(plane).get(name)
            if candidate_namespace and mapped is None:
                return False
            if mapped is not None and mapped["published_id"] in fqdn:
                return False
        return True
    finally:
        if owns:
            plane._rollback_open_transaction()


_MAIN_FRPS_JOURNAL=Path("/run/drlink/main-frps-registration.jsonl")
_MAIN_FRPS_CONFIG=Path("/etc/frp/frps.toml")
_MAIN_FRPS_BINARY=Path("/usr/local/bin/frps")
_MAIN_FRPS_CALLBACK_PORT=6101
_MAIN_FRPS_MAX_JOURNAL=64*1024*1024
# Official executable members of the repository-qualified FRP v0.71.0
# Linux archives. The callback ordering proof depends on that exact source.
_MAIN_FRPS_QUALIFIED_SHA256=frozenset((
    "b95dee2bf29a021c562565cdf2116376b9fa7590361bd36ef57041a04d0e6654",
    "68263b9cab7d9a570593fd8e0593c5a4bafdd35f0dc386e9814ade063ffa6120",
))


def _main_frps_binary_identity(*,hash_bytes=False):
    path=_MAIN_FRPS_BINARY
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        def identity(info):
            return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or before.st_mode&0o022
                or before.st_size>128*1024*1024):
            raise ValueError("untrusted main FRPS executable")
        digest=None
        if hash_bytes:
            h=hashlib.sha256()
            with os.fdopen(fd,"rb",closefd=False) as stream:
                for chunk in iter(lambda:stream.read(1024*1024),b""):
                    h.update(chunk)
            digest=h.hexdigest()
        if identity(os.fstat(fd))!=identity(before) or identity(path.lstat())!=identity(before):
            raise ValueError("main FRPS executable changed")
        return {"file":identity(before),"sha256":digest}
    finally:
        os.close(fd)


def _main_frps_config_identity():
    """Exact canonical single plugin; reject a later mutating plugin."""
    config=_MAIN_FRPS_CONFIG
    fd=os.open(config,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=0
                or before.st_mode&0o022 or before.st_nlink!=1 or before.st_size>1024*1024):
            raise ValueError("untrusted main FRPS configuration")
        with os.fdopen(fd,"rb",closefd=False) as stream:
            raw=stream.read(1024*1024+1)
        after=os.fstat(fd)
        def identity(info):
            return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]
        if (len(raw)!=before.st_size or identity(before)!=identity(after)
                or identity(config.lstat())!=identity(before)):
            raise ValueError("main FRPS configuration changed")
        text=raw.decode("utf-8")
        sections=text.split("[[httpPlugins]]")
        plugin=[line.strip() for line in sections[-1].splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
        expected=['name = "frp-access"','addr = "127.0.0.1:%d"'%_MAIN_FRPS_CALLBACK_PORT,
                  'path = "/access-auth"','ops = ["NewProxy", "CloseProxy", "NewUserConn"]']
        if (len(sections)!=2 or plugin!=expected
                or len(re.findall(r"^\s*\[\[\s*httpPlugins\s*\]\]",text,re.M))!=1
                or re.search(r"^\s*httpPlugins\s*=",sections[0],re.M)):
            return None
        return {"file":identity(before),"sha256":hashlib.sha256(raw).hexdigest()}
    finally:
        os.close(fd)


def _main_frps_unit_prestart():
    """Only the canonical systemd ExecStartPre process may initialize history."""
    import subprocess
    keys=("Id","ActiveState","SubState","MainPID","ControlPID","InvocationID")
    output=subprocess.run(["/usr/bin/systemctl","--system","show","drlink-server.service",
        "--no-pager",*["--property="+key for key in keys]],check=True,
        capture_output=True,text=True,timeout=5).stdout
    fields={}
    for line in output.splitlines():
        key,sep,value=line.partition("=")
        if not sep or key not in keys or key in fields:
            raise ValueError("invalid main FRPS prestart identity")
        fields[key]=value
    if (fields.get("Id")!="drlink-server.service" or fields.get("ActiveState")!="activating"
            or fields.get("SubState")!="start-pre" or fields.get("MainPID")!="0"
            or fields.get("ControlPID")!=str(os.getpid())):
        raise ValueError("main FRPS journal requires owned prestart")
    invocation=fields.get("InvocationID") or ""
    if invocation and (not re.fullmatch(r"[0-9a-f]{32}",invocation)
            or invocation!=os.environ.get("INVOCATION_ID")):
        raise ValueError("main FRPS invocation changed")
    return invocation


def _main_frps_journal_parent():
    parent=_MAIN_FRPS_JOURNAL.parent
    info=parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
        raise ValueError("unsafe main FRPS journal directory")
    return parent


def record_main_frps_prestart():
    """Initialize an empty generation journal before the official FRPS exec.

    This is not a new service or management listener. The /run journal is not
    restored from backups. Older unsupported native identities cannot qualify
    absence, but may still use the read-only registration fence.
    """
    import time
    from drlink_mcp_tls import _native_boot_id
    from frp_control_locks import ExclusiveFileLock,durable_replace
    if os.geteuid()!=0 or sys.platform!="linux":
        raise ValueError("main FRPS prestart requires installed root service")
    config=_main_frps_config_identity()
    if config is None:
        return False  # legacy config never qualifies independent absence
    invocation=_main_frps_unit_prestart()
    _MAIN_FRPS_JOURNAL.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    parent=_main_frps_journal_parent()
    binary=_main_frps_binary_identity(hash_bytes=True)
    tracking=bool(invocation and hasattr(os,"pidfd_open") and hasattr(time,"CLOCK_BOOTTIME")
        and binary["sha256"] in _MAIN_FRPS_QUALIFIED_SHA256)
    header={"version":1,"kind":"MAIN_FRPS_START","boot_id":_native_boot_id(),
            "invocation":invocation,"config":config,"binary":binary,"tracking":tracking,
            "prepared_ticks":int(time.clock_gettime(time.CLOCK_BOOTTIME)*os.sysconf("SC_CLK_TCK"))
                if tracking else 0}
    with ExclusiveFileLock(_MAIN_FRPS_JOURNAL.with_suffix(".lock"),timeout=5):
        fd,tmp=tempfile.mkstemp(prefix=".main-frps-start-",dir=str(parent))
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as stream:
                stream.write(json.dumps(header,sort_keys=True,separators=(",",":"))+"\n")
                stream.flush();os.fsync(stream.fileno())
            if not durable_replace(tmp,_MAIN_FRPS_JOURNAL):
                raise ValueError("main FRPS journal durability unavailable")
        finally:
            try:
                Path(tmp).unlink()
            except FileNotFoundError:
                pass
    return tracking


def _open_main_frps_journal(*,append=False):
    _main_frps_journal_parent()
    fd=os.open(_MAIN_FRPS_JOURNAL,(os.O_RDWR|os.O_APPEND if append else os.O_RDONLY)|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077
                or info.st_nlink!=1):
            raise ValueError("unsafe main FRPS journal")
        return os.fdopen(fd,"a+b" if append else "rb")
    except BaseException:
        os.close(fd)
        raise


def _read_main_frps_header(stream):
    from drlink_mcp_tls import _native_boot_id
    stream.seek(0)
    raw=stream.readline(8193)
    if not raw.endswith(b"\n") or len(raw)>8192:
        raise ValueError("invalid main FRPS journal header")
    record=json.loads(raw,object_pairs_hook=_unique_json)
    if (not isinstance(record,dict) or set(record)!={"version","kind","boot_id","invocation",
            "config","binary","tracking","prepared_ticks"} or type(record["version"]) is not int
            or record["version"]!=1 or record["kind"]!="MAIN_FRPS_START"
            or type(record["tracking"]) is not bool or type(record["prepared_ticks"]) is not int
            or record["prepared_ticks"]<0 or record["boot_id"]!=_native_boot_id()
            or record["config"]!=_main_frps_config_identity() or record["config"] is None
            or not isinstance(record["binary"],dict) or set(record["binary"])!={"file","sha256"}
            or record["binary"]["file"]!=_main_frps_binary_identity()["file"]
            or not isinstance(record["binary"]["sha256"],str)
            or not re.fullmatch(r"[0-9a-f]{64}",record["binary"]["sha256"])
            or not isinstance(record["invocation"],str)
            or record["tracking"] and (not re.fullmatch(r"[0-9a-f]{32}",record["invocation"])
                or record["binary"]["sha256"] not in _MAIN_FRPS_QUALIFIED_SHA256)):
        raise ValueError("main FRPS start authority changed")
    return record


def _main_frps_native_identity(header):
    from drlink_mcp_tls import NativeSystemdFrontendIdentity
    class MainFrpsIdentity(NativeSystemdFrontendIdentity):
        UNIT="drlink-server.service"
        CONFIG=_MAIN_FRPS_CONFIG
        BINARY=_MAIN_FRPS_BINARY
    if not header["tracking"]:
        raise ValueError("main FRPS generation does not support native proof")
    import subprocess
    try:
        identity=MainFrpsIdentity()
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        raise ValueError("main FRPS native generation unavailable") from exc
    try:
        if (identity.unit[1]!=header["invocation"] or int(identity.start)<header["prepared_ticks"]
                or not identity.current()):
            raise ValueError("main FRPS native generation changed")
        return identity
    except BaseException:
        identity.close()
        raise


def _main_frps_registration_event(op,content,request_id):
    """Only non-secret native correlation fields enter the generation journal."""
    if not isinstance(content,dict) or op not in ("NewProxy","CloseProxy"):
        raise ValueError("invalid main FRPS callback")
    user=content.get("user")
    run=user.get("run_id") if isinstance(user,dict) else None
    name=content.get("proxy_name")
    if (not isinstance(run,str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",run)
            or not isinstance(request_id,str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",request_id)
            or not isinstance(name,str) or not 1<=len(name)<=256):
        raise ValueError("invalid main FRPS callback identity")
    result={"op":op,"request_id":request_id,"run_id":run,"name":name}
    if op=="NewProxy":
        kind=content.get("proxy_type")
        port=content.get("remote_port",0)
        if not isinstance(kind,str) or not kind or type(port) is not int or not 0<=port<=65535:
            raise ValueError("invalid main FRPS callback endpoint")
        result.update(proxy_type=kind,port=port)
    return result


def main_frps_registration_callback(plane,op,content,request_id,connection):
    """Journal every native permit before returning it; never trust a remote claim.

    The journal lock also serializes absence observation with a callback that
    read the pre-fence policy snapshot but has not returned its permit yet.
    """
    from frp_control_locks import ExclusiveFileLock
    if Path(plane.root or "/").resolve()!=Path("/"):
        # Isolated test roots exercise only the real SQLite registration gate.
        return op=="CloseProxy" or (not _main_frps_rollback_registration_marker(content)
            and main_frps_registration_allowed(plane,content))
    _main_frps_journal_parent()
    with ExclusiveFileLock(_MAIN_FRPS_JOURNAL.with_suffix(".lock"),timeout=2):
        with _open_main_frps_journal(append=True) as stream:
            header=_read_main_frps_header(stream)
            if not header["tracking"]:
                return op=="CloseProxy" or (not _main_frps_rollback_registration_marker(content)
                    and main_frps_registration_allowed(plane,content))
            identity=_main_frps_native_identity(header)
            try:
                peer=LinuxRelayProcessPeer(identity.pid,expected_executable=_MAIN_FRPS_BINARY,
                                           expected_uid=0)
                if not peer.callback(connection,callback_port=_MAIN_FRPS_CALLBACK_PORT):
                    raise ValueError("main FRPS callback transport identity unavailable")
                event=_main_frps_registration_event(op,content,request_id)
                candidate=op=="NewProxy" and _main_frps_rollback_registration_marker(content)
                if op=="NewProxy":
                    if candidate:
                        if not _main_frps_rollback_registration_allowed(plane,content,header,identity,stream,event):
                            return False
                        # Candidate never uses the ordinary untracked journal
                        # fallback. The native permit must be durable.
                        event_bytes=(json.dumps(event,sort_keys=True,separators=(",",":"))+"\n").encode("utf-8")
                        if os.fstat(stream.fileno()).st_size+len(event_bytes)>_MAIN_FRPS_MAX_JOURNAL:
                            return False
                    elif not main_frps_registration_allowed(plane,content):
                        return False
                if not identity.current():
                    raise ValueError("main FRPS generation changed before permit")
                # If a very long generation exhausts the bounded journal, its
                # proof is permanently unavailable until a natural restart.
                # Preserve normal registration without claiming missing events.
                if os.fstat(stream.fileno()).st_size<=_MAIN_FRPS_MAX_JOURNAL:
                    stream.write((json.dumps(event,sort_keys=True,separators=(",",":"))+"\n").encode("utf-8"))
                    stream.flush();os.fsync(stream.fileno())
                return True
            finally:
                identity.close()


def _main_frps_registration_pending(stream,target):
    """Conservative multiset of native permits versus post-removal notifications.

    FRP 0.71.0 calls NewProxy before RegisterProxy, and CloseProxy after both
    native proxy close and manager deletion. A failed registration may never
    emit CloseProxy: retain its permit rather than infer successful removal.
    """
    seen={}
    groups={}
    if os.fstat(stream.fileno()).st_size>_MAIN_FRPS_MAX_JOURNAL:
        raise ValueError("main FRPS registration history exceeds bound")
    for index,raw in enumerate(stream):
        if index>=262144 or len(raw)>8192 or not raw.endswith(b"\n"):
            raise ValueError("invalid main FRPS registration history")
        event=json.loads(raw,object_pairs_hook=_unique_json)
        if not isinstance(event,dict):
            raise ValueError("invalid main FRPS registration event")
        content={"user":{"run_id":event.get("run_id")},"proxy_name":event.get("name"),
                 "proxy_type":event.get("proxy_type"),"remote_port":event.get("port",0)}
        expected=_main_frps_registration_event(event.get("op"),content,event.get("request_id"))
        if expected!=event:
            raise ValueError("invalid main FRPS registration event")
        rid=event["request_id"]
        if rid in seen:
            if seen[rid]!=event:
                raise ValueError("ambiguous main FRPS callback replay")
            # Multiple permits might be consumed; count each. Multiple close
            # deliveries cannot independently prove removal of multiple proxies.
            if event["op"]=="CloseProxy":
                continue
        seen[rid]=event
        key=(event["run_id"],event["name"])
        group=groups.setdefault(key,{"count":0,"relevant":False})
        if event["op"]=="NewProxy":
            group["count"]+=1
            group["relevant"]|=(event["name"] in target["names"] or event["port"]==target["port"]
                or event["proxy_type"] in ("tcp","udp") and event["port"]==0)
        else:
            group["count"]-=1
            if group["count"]<0:
                raise ValueError("unmatched native FRPS close notification")
            if group["count"]==0:
                group["relevant"]=False
    return sum(group["count"] for group in groups.values() if group["relevant"])


def _legacy_port_kernel_empty(port):
    """Independent dual-stack socket observation, including accepted streams."""
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError("invalid legacy Port")
    for table in ("/proc/net/tcp","/proc/net/tcp6","/proc/net/udp","/proc/net/udp6"):
        with open(table,encoding="ascii") as stream:
            next(stream)
            for index,line in enumerate(stream):
                if index>=262144:
                    raise ValueError("native socket inventory exceeds bound")
                parts=line.split()
                if len(parts)<10:
                    raise ValueError("invalid native socket inventory")
                if int(parts[1].rsplit(":",1)[1],16)==port:
                    return False
    return True


def _main_frps_journal_identity(stream):
    info=os.fstat(stream.fileno())
    return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]


_PORT_WEB_SERVER_ABSENCE_PREFIX="port_web_server_absence:"


def _validate_main_frps_absence(observation,sid):
    fields={"version","state","publication_id","intent_digest","agent_result_digest","target_digest",
            "boot_id","invocation","pid","process_start","config_sha256","binary_sha256",
            "journal_identity","observed_at","digest"}
    if (not isinstance(observation,dict) or set(observation)!=fields
            or type(observation["version"]) is not int or observation["version"]!=1
            or observation["state"]!="SERVER_ABSENCE_OBSERVED" or observation["publication_id"]!=sid
            or any(not isinstance(observation[k],str) or not re.fullmatch(r"[0-9a-f]{64}",observation[k])
                for k in ("intent_digest","agent_result_digest","target_digest","config_sha256","digest"))
            or observation["binary_sha256"] not in _MAIN_FRPS_QUALIFIED_SHA256
            or not isinstance(observation["boot_id"],str)
            or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",observation["boot_id"])
            or not isinstance(observation["invocation"],str) or not re.fullmatch(r"[0-9a-f]{32}",observation["invocation"])
            or type(observation["pid"]) is not int or observation["pid"]<=1
            or not isinstance(observation["process_start"],str) or not re.fullmatch(r"[0-9]+",observation["process_start"])
            or not isinstance(observation["journal_identity"],list) or len(observation["journal_identity"])!=5
            or any(type(v) is not int or v<0 for v in observation["journal_identity"])
            or type(observation["observed_at"]) is not int or observation["observed_at"]<=0
            or observation["digest"]!=_web_ingress_digest({k:v for k,v in observation.items() if k!="digest"})):
        raise ValueError("invalid retained Server absence observation")
    return observation


def record_main_frps_legacy_absence(plane,sid):
    """Persist a historical observation; final release must obtain a new proof."""
    from drlink_control_db import NoOpMutation
    prior=_read_port_web_operation(plane,_PORT_WEB_SERVER_ABSENCE_PREFIX,sid)
    if prior is not None:
        _validate_main_frps_absence(prior,sid)
        # Do not turn repeated idle reconciliation into full history scans.
        # This is historical evidence, not a current socket or release claim.
        return prior
    observation=_validate_main_frps_absence(observe_main_frps_legacy_absence(plane,sid),sid)
    def write():
        execution=_port_web_execution(plane,sid)
        targets=[r for r in _legacy_port_registration_targets(plane) if r["publication_id"]==sid]
        if (execution is None or execution["result"] is None or len(targets)!=1
                or observation["intent_digest"]!=execution["intent"]["digest"]
                or observation["agent_result_digest"]!=_web_ingress_digest(execution["result"])
                or observation["target_digest"]!=_web_ingress_digest(targets[0])):
            raise ValueError("Server absence observation identity changed")
        if _read_port_web_operation(plane,_PORT_WEB_SERVER_ABSENCE_PREFIX,sid) is not None:
            raise NoOpMutation("Server absence observation already retained")
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
            (_PORT_WEB_SERVER_ABSENCE_PREFIX+sid,json.dumps(observation,sort_keys=True,separators=(",",":"))))
        return {"entity":{"type":"published-service","id":sid},"operation":"observe-main-frps-absence",
                "observation":observation}
    try:
        return plane.operate("observe main FRPS absence","Historical native drain proof; Port remains reserved",write)["observation"]
    except NoOpMutation:
        return _validate_main_frps_absence(_read_port_web_operation(plane,_PORT_WEB_SERVER_ABSENCE_PREFIX,sid),sid)


def observe_main_frps_legacy_absence(plane,sid):
    """Native independent absence observation, not release or conversion authority.

    Must be called outside an SQLite transaction; the journal lock fences an
    already admitted callback. A later release transaction must revalidate
    this exact generation, the durable execution and all reservation state.
    """
    import time
    from frp_control_locks import ExclusiveFileLock
    if Path(plane.root or "/").resolve()!=Path("/") or plane.conn.in_transaction:
        raise ValueError("main FRPS absence requires installed independent observation")
    _main_frps_journal_parent()
    with ExclusiveFileLock(_MAIN_FRPS_JOURNAL.with_suffix(".lock"),timeout=2):
        with _open_main_frps_journal() as stream:
            header=_read_main_frps_header(stream)
            identity=_main_frps_native_identity(header)
            try:
                plane.conn.execute("BEGIN")
                try:
                    hold=_port_finalization_holds(plane).get(sid)
                    record=hold["execution"] if hold is not None else _port_web_execution(plane,sid)
                    targets=[hold["target"]] if hold is not None else [
                        r for r in _legacy_port_registration_targets(plane) if r["publication_id"]==sid]
                    if record is None or record["result"] is None or len(targets)!=1:
                        raise ValueError("exact Agent retirement receipt unavailable")
                    target=targets[0]
                    intent=record["intent"]
                    row=plane.conn.execute("SELECT client_id,public_port,row_version,released,publication_mode "
                        "FROM published_services WHERE id=?",(sid,)).fetchone()
                    reservations=plane.conn.execute("SELECT client_id,service_id,service_name FROM port_reservations "
                        "WHERE public_port=? AND released=0",(target["port"],)).fetchall()
                    if hold is not None:
                        _assert_port_release_sqlite_current(plane,hold)
                    elif (row is None or tuple(row)!=(intent["owner_id"],intent["port"],intent["generation"],0,"port")
                            or len(reservations)!=1 or tuple(reservations[0])!=(intent["owner_id"],sid,intent["name"])):
                        raise ValueError("exact original Port reservation unavailable")
                    pending=_main_frps_registration_pending(stream,target)
                    if (pending or not _legacy_port_kernel_empty(target["port"])
                            or not _web_relay_port_unoccupied(target["port"])
                            or not identity.current()
                            or not _legacy_port_kernel_empty(target["port"])
                            or header["config"]!=_main_frps_config_identity()
                            or header["binary"]["file"]!=_main_frps_binary_identity()["file"]
                            or not identity.current()
                            or os.stat(_MAIN_FRPS_JOURNAL,follow_symlinks=False).st_ino!=os.fstat(stream.fileno()).st_ino):
                        raise ValueError("main FRPS registration or socket drain not established")
                    result={"version":1,"state":"SERVER_ABSENCE_OBSERVED","publication_id":sid,
                            "intent_digest":record["intent"]["digest"],
                            "agent_result_digest":_web_ingress_digest(record["result"]),
                            "target_digest":_web_ingress_digest(target),
                            "boot_id":header["boot_id"],"invocation":header["invocation"],
                            "pid":identity.pid,"process_start":identity.start,
                            "config_sha256":header["config"]["sha256"],
                            "binary_sha256":header["binary"]["sha256"],
                            "journal_identity":_main_frps_journal_identity(stream),
                            "observed_at":int(time.time())}
                    result["digest"]=_web_ingress_digest(result)
                    return result
                finally:
                    plane._rollback_open_transaction()
            finally:
                identity.close()


def review_port_web_finalization(plane,sid):
    """Detached successor plan, exact cohort and same-ID conversion review.

    A savepoint projects the canonical pending-FQDN row and released SQL
    reservation, then unconditionally rolls it back. No registry, frontend,
    signed scope, live scheduler, policy revision or allocation changes.
    Finalization must later re-observe native absence and commit both native
    adoption and registry/DB recovery under the existing lifecycle authority.
    """
    if plane.conn.in_transaction:
        raise ValueError("Port finalization review requires independent transaction")
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        return _review_port_web_finalization_locked(plane,sid,require_live_cutover=True)
    finally:
        plane._rollback_open_transaction()


def _review_port_web_finalization_locked(plane,sid,*,require_live_cutover):
    """Rebuild exact detached data authority in the caller's transaction.

    Only the initial review consumes the still-ACTIVE predecessor journal.
    A resource stage may recheck the same immutable source and plan without
    requiring the already captured predecessor to be the sole journal entry.
    This is data-only: native ownership must be independently established.
    """
    from copy import deepcopy
    from frp_hostname import normalize_stored_public_hostname
    from drlink_control_db import utc_now_iso
    from frp_server_config import load_config
    if not plane.conn.in_transaction:
        raise ValueError("Port finalization requires an owned policy transaction")
    if _port_rollback_holds(plane):
        raise ValueError("Port rollback quarantine prevents competing finalization")
    cutover=_port_web_cutover(plane,sid)
    preparation=_port_web_migrations(plane).get(sid)
    execution=_port_web_execution(plane,sid)
    observation=_validate_main_frps_absence(
        _read_port_web_operation(plane,_PORT_WEB_SERVER_ABSENCE_PREFIX,sid),sid)
    targets=[r for r in _legacy_port_registration_targets(plane) if r["publication_id"]==sid]
    if (cutover is None or cutover["state"]!="LEGACY_FENCED" or preparation is None
            or execution is None or execution["result"] is None or len(targets)!=1
            or observation["intent_digest"]!=execution["intent"]["digest"]
            or observation["agent_result_digest"]!=_web_ingress_digest(execution["result"])
            or observation["target_digest"]!=_web_ingress_digest(targets[0])):
        raise ValueError("Port finalization authority unavailable")
    if require_live_cutover:
        if _review_port_web_cutover_locked(plane,sid)!=cutover["review"]:
            raise ValueError("Port finalization native predecessor changed")
    else:
        cfg=load_config(Path(plane.root or "/")/"etc/drlink/config.json")
        if not _managed_relay_selected(plane,cfg):
            raise ValueError("Port finalization installed selection changed")
        state=_read_port_web_migration_registry(_port_web_migration_registry(plane,cfg))
        _current_prepared_port_web_migration(plane,preparation,cfg=cfg,state=state)
    prior=plan_pending_web_ingress(plane)
    if prior["digest"]!=cutover["review"]["plan_digest"]:
        raise ValueError("Port finalization prior plan changed")
    records,_=_web_relay_leases_locked(plane)
    bindings={}
    cohort={}
    for lid,lease in sorted(records.items()):
        if (lease["phase"]!="RESERVED" or _web_relay_role(records,lease)!="SERVING"
                or "runtime_claim" not in lease or "direct_ingress" in lease
                or "port_finalization_authority" in lease or "rollback_publication_authority" in lease
                or web_relay_effective_plan_digest(lease)!=prior["digest"]):
            raise ValueError("Port finalization requires settled serving cohort")
        owned=_web_relay_publication_bindings(lease)
        if set(owned)&set(bindings):
            raise ValueError("duplicate Port finalization binding")
        bindings.update(owned)
        cohort[lid]={"owner_id":lease["scope"]["owner_id"],"scope_digest":lease["scope"]["digest"],
            "claim_id":lease["runtime_claim"]["claim_id"],"lease_digest":_web_ingress_digest(lease)}
    validate_web_ingress_relay_bindings(prior,bindings)
    source=preparation["review"]["source"]
    candidate=preparation["review"]["candidate"]
    owner=preparation["review"]["owner_id"]
    source_row=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    intent={k:candidate[k] for k in ("application","public_scheme","tls_mode","hostname_intent","desired_enabled")}
    intent.update(preparation["origin"])
    plane.conn.execute("SAVEPOINT port_finalization_preview")
    try:
        changed=plane.conn.execute(
            "UPDATE port_reservations SET released=1 WHERE public_port=? AND client_id=? "
            "AND service_id=? AND service_name=? AND released=0",
            (source["port"],owner,sid,source["name"]))
        if changed.rowcount!=1:
            raise ValueError("original Port reservation changed")
        changed=plane.conn.execute(
            "UPDATE published_services SET service_type='tcp',publication_mode='fqdn',public_port=NULL,"
            "public_hostname=?,publication_intent_json=?,enabled=0,row_version=row_version+1,updated_at=? "
            "WHERE id=? AND client_id=? AND row_version=? AND released=0 AND publication_mode='port' "
            "AND public_port=? AND enabled=1",
            (candidate["hostname"],json.dumps(intent,sort_keys=True,separators=(",",":")),
                utc_now_iso(),sid,owner,source["generation"],source["port"]))
        if changed.rowcount!=1:
            raise ValueError("original publication changed")
        changed=plane.conn.execute(
            "UPDATE remote_service_meta SET status='DEGRADED',pending_allocation=1,runtime_verified=0,"
            "reason='Shared web ingress not qualified.' WHERE service_id=? AND delete_pending=0",
            (sid,))
        if changed.rowcount!=1:
            raise ValueError("original Remote Service metadata changed")
        for prefix in (_PORT_WEB_MIGRATION_PREFIX,_PORT_WEB_CUTOVER_PREFIX,
                       _PORT_WEB_RETIRE_PREFIX,_PORT_WEB_EXECUTION_PREFIX):
            if plane.conn.execute("DELETE FROM system_meta WHERE key=?",(prefix+sid,)).rowcount!=1:
                raise ValueError("original migration transaction changed")
        successor=plan_pending_web_ingress(plane)
        projected_row=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    finally:
        plane.conn.execute("ROLLBACK TO SAVEPOINT port_finalization_preview")
        plane.conn.execute("RELEASE SAVEPOINT port_finalization_preview")
    # A real configuration mutation advances the canonical revision once.
    successor["revision"]=prior["revision"]+1
    successor["digest"]=_web_ingress_digest({k:v for k,v in successor.items() if k!="digest"})
    before={r["id"]:r for r in prior["routes"]}
    after={r["id"]:r for r in successor["routes"]}
    if set(before)!=set(after) or sid not in before or any(before[k]!=after[k] for k in before if k!=sid):
        raise ValueError("Port finalization changed unrelated route authority")
    old,new=before[sid],after[sid]
    expected={k:v for k,v in old.items() if k!="migration_digest"}
    expected["generation"]=source["generation"]+1
    if new!=expected or new["state"]!="REVIEWED_INTENT":
        raise ValueError("Port finalization changed the reviewed FQDN route")
    # Only the original legacy SNI and its hostname reservation may disappear.
    expected_topology=deepcopy(prior["topology"])
    old_host=normalize_stored_public_hostname(source["hostname"]) if source["hostname"] else None
    old_frontend=expected_topology.get("existing_frontend",{})
    legacy=old_frontend.get("legacy_sni",{})
    if old_host in legacy:
        if legacy[old_host]!=source["port"]:
            raise ValueError("old SNI is not the reviewed source")
        del legacy[old_host]
    actual_hosts=set(successor["topology"]["reserved_authorities"])
    prior_hosts=set(expected_topology["reserved_authorities"])
    if actual_hosts-prior_hosts or prior_hosts-actual_hosts not in (set(),{old_host}):
        raise ValueError("Port finalization changed unrelated reserved authorities")
    expected_topology["reserved_authorities"]=sorted(actual_hosts)
    if successor["topology"]!=expected_topology:
        raise ValueError("Port finalization changed unrelated frontend topology")
    projected_bindings=deepcopy(bindings)
    projected_bindings[sid]["generation"]=new["generation"]
    validate_web_ingress_relay_bindings(successor,projected_bindings)
    successor_scopes=_project_port_finalization_scopes(sid,prior,successor,records,
        bindings,projected_bindings)
    result={"version":1,"state":"REVIEW_ONLY","activation":"NOT_ACTIVE","publication_id":sid,
            "cutover_digest":cutover["digest"],"absence_digest":observation["digest"],
            "prior_plan":prior,"successor_plan":successor,"cohort":cohort,
            "prior_bindings":bindings,"successor_bindings":projected_bindings,
            "successor_scope_digests":{lid:scope["digest"] for lid,scope in successor_scopes.items()},
            "prior_publication_digest":_web_ingress_digest(dict(source_row)),
            "successor_publication":{k:projected_row[k] for k in ("id","client_id","name",
                "row_version","publication_mode","public_port","public_hostname","publication_intent_json",
                "service_type","target_host","target_port","target_mode","enabled","released")},
            "release_candidate":{"owner_id":owner,"name":source["name"],"port":source["port"],
                                 "publication_id":sid,"registry_digest":source["registry_digest"]}}
    result["digest"]=_web_ingress_digest(result)
    return result


_PORT_FINALIZATION_HOLD_PREFIX="port_web_finalization_hold:"


def _port_finalization_records(plane):
    """Durable cross-authority quarantine, independent of a live lease.

    A released SQL row alone cannot free a legacy numeric endpoint. Records
    survive process restarts and must be resolved by an explicit transaction.
    """
    holds={}
    names=set()
    ports=set()
    for row in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                                  (_PORT_FINALIZATION_HOLD_PREFIX+"*",)):
        record=json.loads(row[1],object_pairs_hook=_unique_json)
        fields={"version","state","publication_id","owner_id","name","port","generation",
                "server_epoch","target","registry_digest","review_digest","plan_digest",
                "execution","absence","native_commit","digest"}
        if isinstance(record,dict) and record.get("state") in ("REGISTRY_RETIRING","RELEASED"):
            fields.add("registry_retirement")
        if isinstance(record,dict) and record.get("state")=="RELEASED":
            fields.add("release_absence")
        if isinstance(record,dict) and "cold_retirement" in record:
            fields.add("cold_retirement")
        if isinstance(record,dict) and "frontend_predecessors" in record:
            fields.add("frontend_predecessors")
        if (not isinstance(record,dict) or set(record)!=fields
                or type(record["version"]) is not int or record["version"]!=1
                or record["state"] not in ("PREPARED","JOURNAL_CONFIRMED","COLD_CONFIRMED","REGISTRY_RETIRING","RELEASED")
                or record["digest"]!=_web_ingress_digest({k:v for k,v in record.items() if k!="digest"})
                or any(not isinstance(record[k],str) or not record[k] for k in
                    ("publication_id","owner_id","name","server_epoch"))
                or any(not isinstance(record[k],str) or not re.fullmatch(r"[0-9a-f]{64}",record[k])
                    for k in ("registry_digest","review_digest","plan_digest"))
                or type(record["generation"]) is not int or record["generation"]<1
                or type(record["port"]) is not int or not 1<=record["port"]<=65535):
            raise ValueError("invalid Port finalization quarantine")
        sid=record["publication_id"]
        target=record["target"]
        execution=record["execution"]
        if (not isinstance(target,dict) or set(target)!={"publication_id","names","port"}
                or target["publication_id"]!=sid or target["port"]!=record["port"]
                or not isinstance(target["names"],list) or not target["names"]
                or any(not isinstance(n,str) or not n or len(n)>256 for n in target["names"])
                or target["names"]!=sorted(set(target["names"]))
                or not isinstance(execution,dict) or set(execution)!={"intent","grant","result"}):
            raise ValueError("invalid Port finalization retired target")
        intent=execution["intent"]
        _validate_port_web_execution(execution["grant"],intent)
        _validate_port_web_agent_absence(execution["result"],intent)
        absence=_validate_main_frps_absence(record["absence"],sid)
        commit=record["native_commit"]
        if (any(intent[k]!=record[k] for k in ("publication_id","owner_id","name","port","server_epoch"))
                or intent["generation"]+1!=record["generation"]
                or intent["proxy_name"] not in target["names"]
                or absence["intent_digest"]!=intent["digest"]
                or absence["agent_result_digest"]!=_web_ingress_digest(execution["result"])
                or absence["target_digest"]!=_web_ingress_digest(target)
                or not isinstance(commit,dict)
                or not isinstance(commit.get("intent_digest"),str)
                or not re.fullmatch(r"[0-9a-f]{64}",commit["intent_digest"])):
            raise ValueError("Port finalization quarantine identity changed")
        _validate_web_relay_commit_receipt(commit,commit.get("intent_digest"))
        if "frontend_predecessors" in record:
            _validate_port_frontend_predecessors(record,record["frontend_predecessors"])
        if "cold_retirement" in record:
            _validate_port_cold_retirement(record,record["cold_retirement"])
            if record["state"]=="PREPARED":
                raise ValueError("Port cold retirement cannot remain prepared")
        elif record["state"]=="COLD_CONFIRMED":
            raise ValueError("Port cold retirement receipt missing")
        if "registry_retirement" in record:
            retirement=record["registry_retirement"]
            if (not isinstance(retirement,dict) or set(retirement)!={"version","source_digest","reserved",
                    "predecessor_digest","absence","digest"}
                    or type(retirement["version"]) is not int or retirement["version"]!=1
                    or type(retirement["reserved"]) is not bool
                    or any(not isinstance(retirement[k],str) or not re.fullmatch(r"[0-9a-f]{64}",retirement[k])
                        for k in ("source_digest","predecessor_digest","digest"))
                    or retirement["digest"]!=_web_ingress_digest({k:v for k,v in retirement.items() if k!="digest"})):
                raise ValueError("invalid Port registry retirement intent")
            _assert_port_release_absence(record,retirement["absence"],fresh=False)
        if "release_absence" in record:
            _assert_port_release_absence(record,record["release_absence"],fresh=False)
            if record["release_absence"]["observed_at"]<record["registry_retirement"]["absence"]["observed_at"]:
                raise ValueError("Port release observation predates registry retirement")
        if (commit["boot_id"]!=absence["boot_id"] or row[0]!=_PORT_FINALIZATION_HOLD_PREFIX+sid
                or sid in holds or record["state"]!="RELEASED" and record["port"] in ports
                or names.intersection(target["names"])):
            raise ValueError("ambiguous Port finalization quarantine")
        holds[sid]=record
        if record["state"]!="RELEASED":
            ports.add(record["port"])
        names.update(target["names"])
    return holds


# Installed payload capability for the existing verified-update/restore gates.
PORT_TRANSITION_RESTORE_FLOOR = 18


def has_port_transition_state(conn):
    """Any migration authority, including retired names and Agent guards."""
    if conn is None:
        return False
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_meta'").fetchone():
        return False
    return conn.execute("SELECT 1 FROM system_meta WHERE key GLOB 'port_web_*' "
        "OR (key GLOB 'web_relay_lease:*' AND (instr(value,?)>0 OR instr(value,?)>0)) LIMIT 1",
        ('"rollback_publication_authority"','"native_boot"')).fetchone() is not None


def port_transition_update_floor_required(db, installed_module):
    """Read retained migration authority before selecting executable payloads."""
    import sqlite3
    from contextlib import closing
    from drlink_control_db import payload_floor_constant
    db=Path(db)
    try:
        if lstat_if_present(db) is None:
            if payload_floor_constant(Path(installed_module),name="PORT_TRANSITION_RESTORE_FLOOR"):
                raise ValueError("current Port transition history missing")
            return False
        if db.is_symlink() or not db.is_file():
            raise ValueError("unsafe Port transition inventory")
        with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as conn:
            if (payload_floor_constant(Path(installed_module),name="PORT_TRANSITION_RESTORE_FLOOR")
                    and not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_meta'").fetchone()):
                raise ValueError("current Port transition inventory missing")
            return has_port_transition_state(conn)
    except (OSError,ValueError,sqlite3.Error) as exc:
        raise ValueError("PORT_TRANSITION_FLOOR: "+str(exc)) from exc


def assert_port_transition_candidate_compatible(db,installed_module,candidate,*,bundle=False):
    if not port_transition_update_floor_required(db,installed_module):
        return
    from drlink_control_db import execution_candidate_members,_floor_constant_from_bytes
    member="lib/frp_frontend.py"
    data=execution_candidate_members(candidate,(member,),bundle=bundle).get(member,b"")
    if _floor_constant_from_bytes(data,"PORT_TRANSITION_RESTORE_FLOOR")<PORT_TRANSITION_RESTORE_FLOOR:
        raise ValueError("PORT_TRANSITION_FLOOR: incompatible candidate before bootstrap")


def assert_port_transition_payload_compatible(db,installed_module,payload):
    if not port_transition_update_floor_required(db,installed_module):
        return
    from drlink_control_db import payload_floor_constant
    module=Path(payload)/"usr/local/lib/drlink/frp_frontend.py"
    if payload_floor_constant(module,name="PORT_TRANSITION_RESTORE_FLOOR")<PORT_TRANSITION_RESTORE_FLOOR:
        raise ValueError("PORT_TRANSITION_FLOOR: incompatible staged payload; no downgrade or rollback allowed")


def port_transition_restore_inventory(conn):
    return _port_transition_settled_inventory(conn)


def _port_transition_settled_inventory(conn,*,allow_rollback_review=False):
    """Only settled, validated Server tombstones are ordinary restore evidence.

    Unfinished cutovers or local Agent guards are not reusable activation
    authority. An exact RELEASED history must survive even when the old
    numeric endpoint has since been assigned to a different service.
    """
    from types import SimpleNamespace
    if not has_port_transition_state(conn):
        return {}
    # Even an orphaned new lane receipt is unresolved transition history.
    # Ordinary restore must never discard it by treating the absence of
    # the publication marker as a settled/legacy installation.
    if conn.execute("SELECT 1 FROM system_meta WHERE key GLOB 'web_relay_lease:*' "
            "AND (instr(value,?)>0 OR instr(value,?)>0) LIMIT 1",
            ('"rollback_publication_authority"','"native_boot"')).fetchone():
        raise ValueError("Rollback publication lane or native boot authority requires reviewed recovery")
    keys=(_PORT_FINALIZATION_HOLD_PREFIX+"*",_PORT_WEB_SERVER_ABSENCE_PREFIX+"*",_PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX+"*")
    if allow_rollback_review:
        keys+=(_PORT_WEB_ROLLBACK_PREFIX+"*",)
    if conn.execute("SELECT 1 FROM system_meta WHERE key GLOB 'port_web_*' AND "
            + " AND ".join("key NOT GLOB ?" for _ in keys)+" LIMIT 1",keys).fetchone():
        raise ValueError("Port migration or Agent retirement guard requires reviewed recovery")
    if allow_rollback_review:
        for key,value in conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                (_PORT_WEB_ROLLBACK_PREFIX+"*",)):
            _validate_port_rollback_record(json.loads(value,object_pairs_hook=_unique_json),
                key[len(_PORT_WEB_ROLLBACK_PREFIX):])
    history=_port_finalization_records(SimpleNamespace(conn=conn))
    initial={}
    for key,value in conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_SERVER_ABSENCE_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_SERVER_ABSENCE_PREFIX):]
        observation=_validate_main_frps_absence(json.loads(value,object_pairs_hook=_unique_json),sid)
        hold=history.get(sid)
        if (hold is None or observation["observed_at"]>hold["absence"]["observed_at"]
                or any(observation[k]!=hold["absence"][k] for k in
                    ("intent_digest","agent_result_digest","target_digest"))):
            raise ValueError("Port absence history requires reviewed recovery")
        initial[sid]=observation
    if set(initial)!=set(history):
        raise ValueError("Port absence history incomplete; reviewed recovery required")
    for sid,record in history.items():
        if record["state"]!="RELEASED":
            raise ValueError("Port finalization quarantine requires reviewed recovery")
        owner,name=record["owner_id"],record["name"]
        if conn.execute("SELECT 1 FROM published_services WHERE released=0 "
                "AND (id=? OR (client_id=? AND name=? COLLATE NOCASE)) "
                "AND (publication_mode!='fqdn' OR public_port IS NOT NULL OR enabled!=0) LIMIT 1",
                (sid,owner,name)).fetchone():
            raise ValueError("Retired legacy Port publication cannot be restored")
        if conn.execute("SELECT 1 FROM port_reservations WHERE released=0 "
                "AND (service_id=? OR (client_id=? AND service_name=? COLLATE NOCASE)) LIMIT 1",
                (sid,owner,name)).fetchone():
            raise ValueError("Retired legacy Port reservation cannot be restored")
    result={sid:{"hold":record,"initial_absence":initial[sid]} for sid,record in history.items()}
    for key,raw in conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX+"*",)):
        value=interrupted_rollback_withdrawal_history(SimpleNamespace(conn=conn),
            key[len(_PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX):])
        if value is None or key in result:
            raise ValueError("interrupted rollback withdrawal history key changed")
        result[key]=value
    return result


def assert_port_transition_restore_floor(current_conn,candidate_conn):
    """No ordinary restore may erase, introduce or regress transition history.

    Introducing history from a different installation and compensating a
    retained migration require a separately reviewed cross-authority path.
    """
    current=port_transition_restore_inventory(current_conn)
    candidate=port_transition_restore_inventory(candidate_conn)
    if current!=candidate:
        raise ValueError("Port transition history differs; reviewed recovery required")
    return current


def _port_finalization_holds(plane):
    return {sid:r for sid,r in _port_finalization_records(plane).items() if r["state"]!="RELEASED"}


def _assert_port_release_absence(hold,observation,*,fresh=True):
    import time
    actual=_validate_main_frps_absence(observation,hold["publication_id"])
    old=hold["absence"]
    if (any(actual[k]!=old[k] for k in ("intent_digest","agent_result_digest","target_digest"))
            or actual["observed_at"]<old["observed_at"]
            or fresh and not 0<=int(time.time())-actual["observed_at"]<=90):
        raise ValueError("fresh exact Port release absence unavailable")
    return actual


def assert_port_legacy_name_not_retired(plane,owner_id,name):
    from drlink_control_db import ControlPlaneError
    if any(r["owner_id"]==owner_id and r["name"].casefold()==name.casefold()
           for r in _port_finalization_records(plane).values()):
        raise ControlPlaneError("Retired legacy Port name requires reviewed rollback")


def port_finalization_quarantined_ports(plane):
    return {r["port"] for r in _port_finalization_holds(plane).values()}


def _read_port_finalization_records(root):
    import sqlite3
    from contextlib import closing
    from types import SimpleNamespace
    from drlink_control_db import db_path
    path=db_path(root)
    try:
        path.stat()
    except FileNotFoundError:
        return {}
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as conn:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_meta'").fetchone() is None:
            raise ValueError("Port finalization quarantine inventory unavailable")
        return _port_finalization_records(SimpleNamespace(conn=conn))


def read_port_finalization_holds(root):
    return {sid:r for sid,r in _read_port_finalization_records(root).items() if r["state"]!="RELEASED"}


def read_port_finalization_quarantined_ports(root):
    return {hold["port"] for hold in read_port_finalization_holds(root).values()}


def _port_release_registry_projection(hold,state):
    from frp_infrastructure_ports import coerce_port
    from drlink_v24_runtime import remote_service_proxy_id
    from drlink_runtime_policy import expected_proxy_name
    if not isinstance(state,dict) or not isinstance(state.get("clients"),dict):
        raise ValueError("Port finalization registry inventory unavailable")
    intent=hold["execution"]["intent"]
    expected={"name":hold["name"],"protocol":"tcp","local_ip":intent["target_host"],
        "local_port":intent["target_port"],"remote_port":hold["port"],
        "enabled":True,"v24_remote_service":True,"pool_class":"normal"}
    proxy_id=remote_service_proxy_id(hold["name"])
    matches=[]
    named=[]
    for owner,client in state["clients"].items():
        if not isinstance(client,dict) or not isinstance(client.get("services"),dict):
            raise ValueError("Port finalization registry service inventory unavailable")
        for name,service in client["services"].items():
            if not isinstance(service,dict):
                raise ValueError("Port finalization registry service record unavailable")
            if (owner==hold["owner_id"] and (name.casefold() in (proxy_id.casefold(),hold["name"].casefold())
                    or str(service.get("name","")).casefold()==hold["name"].casefold())
                    or expected_proxy_name(client.get("hostname") or "",owner,name) in hold["target"]["names"]):
                named.append((owner,name,service))
            if coerce_port(service.get("remote_port"))==hold["port"]:
                matches.append((owner,name,service))
    reserved=hold["port"] in {coerce_port(p) for p in state.get("reserved",[])}
    if not matches and not named and not reserved:
        return {"state":"ABSENT","source_digest":None,"reserved":False}
    if (len(matches)!=1 or matches!=named or matches[0][:2]!=(hold["owner_id"],proxy_id)
            or _web_ingress_digest(expected)!=hold["registry_digest"]
            or any(matches[0][2].get(k)!=v for k,v in expected.items())
            or type(matches[0][2].get("enabled")) is not bool):
        raise ValueError("Port finalization quarantine registry projection must be preserved")
    return {"state":"ORIGINAL","source_digest":_web_ingress_digest(matches[0][2]),"reserved":reserved}


def _port_release_registry_successor(hold,state):
    from copy import deepcopy
    from frp_infrastructure_ports import coerce_port
    from drlink_v24_runtime import remote_service_proxy_id
    if hold["state"]!="REGISTRY_RETIRING":
        raise ValueError("Port registry retirement not authorized")
    projection=_port_release_registry_projection(hold,state)
    if projection["state"]=="ABSENT":
        return deepcopy(state)
    retirement=hold["registry_retirement"]
    if projection!={"state":"ORIGINAL","source_digest":retirement["source_digest"],"reserved":retirement["reserved"]}:
        raise ValueError("Port registry retirement source changed")
    result=deepcopy(state)
    del result["clients"][hold["owner_id"]]["services"][remote_service_proxy_id(hold["name"])]
    if "reserved" in result:
        result["reserved"]=[p for p in result["reserved"] if coerce_port(p)!=hold["port"]]
    if _port_release_registry_projection(hold,result)["state"]!="ABSENT":
        raise ValueError("Port registry retirement projection incomplete")
    return result


def assert_port_finalization_registry_preserved(root,state,*,previous=None):
    """Ordinary writes cannot remove a held projection or revive a retired name."""
    records=_read_port_finalization_records(root)
    for hold in records.values():
        if hold["state"]=="RELEASED":
            # Numeric reuse is legitimate; only the retired identity is sticky.
            from drlink_v24_runtime import remote_service_proxy_id
            from drlink_runtime_policy import expected_proxy_name
            for owner,client in state.get("clients",{}).items():
                for key,value in client.get("services",{}).items():
                    if (owner==hold["owner_id"] and (
                            key.casefold() in (hold["name"].casefold(),remote_service_proxy_id(hold["name"]).casefold())
                            or str(value.get("name","")).casefold()==hold["name"].casefold())
                            or expected_proxy_name(client.get("hostname") or "",owner,key) in hold["target"]["names"]):
                        raise ValueError("Retired legacy Port name cannot be restored")
            continue
        projection=_port_release_registry_projection(hold,state)
        if hold["state"]=="REGISTRY_RETIRING":
            # Ordinary writers may preserve either already-observed exact
            # half of the transaction, never move between them.
            if (previous is None or projection!=_port_release_registry_projection(hold,previous)
                    or projection["state"]=="ORIGINAL" and projection!={
                        "state":"ORIGINAL","source_digest":hold["registry_retirement"]["source_digest"],
                        "reserved":hold["registry_retirement"]["reserved"]}):
                raise ValueError("Port finalization quarantine registry projection must be preserved")
        elif projection["state"]!="ORIGINAL":
            raise ValueError("Port finalization quarantine registry projection must be preserved")


def _port_finalization_store_hold(plane,record):
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (_PORT_FINALIZATION_HOLD_PREFIX+record["publication_id"],
         json.dumps(record,sort_keys=True,separators=(",",":"))))


def _write_port_finalization_sqlite_preparation(plane,review,consents,*,native_intent,native_commit,native_journal=None):
    """Owned write transaction only; no registry write or serving grant.

    Native owner is responsible for live proof before and after this writer.
    The same-ID canonical publication, full PREPARED cohort and durable Port
    quarantine are indivisible. SQL release is not allocator availability.
    """
    from drlink_control_db import utc_now_iso
    if not plane.conn.in_transaction:
        raise ValueError("Port finalization requires owned SQLite transaction")
    assert_port_finalization_data_current(plane,review,consents)
    sid=review["publication_id"]
    if _port_finalization_holds(plane):
        raise ValueError("existing Port finalization quarantine requires resolution")
    records,_=_web_relay_leases_locked(plane)
    prepared=prepare_port_finalization_lease_authorities(review,consents,records,
        native_intent=native_intent,native_commit=native_commit)
    release=review["release_candidate"]
    pub=review["successor_publication"]
    execution=_port_web_execution(plane,sid)
    targets=[r for r in _legacy_port_registration_targets(plane) if r["publication_id"]==sid]
    if len(targets)!=1:
        raise ValueError("exact Port finalization target unavailable")
    row=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    if row is None or _web_ingress_digest(dict(row))!=review["prior_publication_digest"]:
        raise ValueError("Port finalization publication changed")
    hold={"version":1,"state":"PREPARED","publication_id":sid,"owner_id":release["owner_id"],
        "name":release["name"],"port":release["port"],"generation":pub["row_version"],
        "server_epoch":review["prior_plan"]["server_epoch"],"target":targets[0],
        "registry_digest":release["registry_digest"],"review_digest":review["digest"],
        "plan_digest":review["successor_plan"]["digest"],"execution":execution,
        "absence":native_intent["absence"],"native_commit":native_commit}
    if native_journal is not None:
        import drlink_mcp_tls as tls
        if (native_journal.get("resource_phase")!="ACTIVE"
                or native_journal.get("port_finalization_transition")!=native_intent
                or native_journal["resource_record"]["digest"]!=native_intent["resource_digest"]
                or native_journal["web_predecessor"]["resource_record"]["digest"]!=native_intent["predecessor_resource_digest"]):
            raise ValueError("Port finalization predecessor journal changed")
        receipts=tls._web_worker_receipts(native_journal)
        if not receipts or any(r["boot_id"]!=native_commit["boot_id"] for r in receipts):
            raise ValueError("Port finalization predecessor worker identity unavailable")
        predecessor={"version":1,"boot_id":native_commit["boot_id"],
            "workers":[list(w) for w in sorted({tuple(w) for r in receipts for w in r["workers"]})],
            "resource_digests":sorted([native_journal["resource_record"]["digest"],
                *(p["resource_record"]["digest"] for p in tls._retained_web_snapshots(native_journal))])}
        predecessor["digest"]=_web_ingress_digest(predecessor)
        _validate_port_frontend_predecessors(hold,predecessor)
        hold["frontend_predecessors"]=predecessor
    hold["digest"]=_web_ingress_digest(hold)
    _port_finalization_store_hold(plane,hold)
    if _port_finalization_holds(plane)!={sid:hold}:
        raise ValueError("Port finalization quarantine write unconfirmed")
    if plane.conn.execute("UPDATE port_reservations SET released=1 WHERE public_port=? AND client_id=? "
            "AND service_id=? AND service_name=? AND released=0",
            (hold["port"],hold["owner_id"],sid,hold["name"])).rowcount!=1:
        raise ValueError("Port finalization reservation changed")
    if plane.conn.execute("UPDATE published_services SET service_type=?,publication_mode=?,public_port=NULL,"
            "public_hostname=?,publication_intent_json=?,enabled=0,row_version=?,updated_at=? "
            "WHERE id=? AND client_id=? AND row_version=? AND released=0 AND publication_mode='port' "
            "AND public_port=? AND enabled=1",
            (pub["service_type"],pub["publication_mode"],pub["public_hostname"],pub["publication_intent_json"],
             pub["row_version"],utc_now_iso(),sid,hold["owner_id"],hold["generation"]-1,hold["port"])).rowcount!=1:
        raise ValueError("Port finalization source publication changed")
    if plane.conn.execute("UPDATE remote_service_meta SET status='DEGRADED',pending_allocation=1,runtime_verified=0,"
            "reason='Shared web ingress not qualified.' WHERE service_id=? AND delete_pending=0",(sid,)).rowcount!=1:
        raise ValueError("Port finalization source metadata changed")
    for prefix in (_PORT_WEB_MIGRATION_PREFIX,_PORT_WEB_CUTOVER_PREFIX,
                   _PORT_WEB_RETIRE_PREFIX,_PORT_WEB_EXECUTION_PREFIX):
        if plane.conn.execute("DELETE FROM system_meta WHERE key=?",(prefix+sid,)).rowcount!=1:
            raise ValueError("Port finalization original migration authority changed")
    for lease in prepared.values():
        _web_relay_store_lease(plane,lease)
    if _web_relay_leases_locked(plane)[0]!=prepared:
        raise ValueError("Port finalization prepared cohort incomplete")
    actual=plan_pending_web_ingress(plane)
    actual["revision"]+=1
    actual["digest"]=_web_ingress_digest({k:v for k,v in actual.items() if k!="digest"})
    if actual!=review["successor_plan"]:
        raise ValueError("Port finalization SQLite successor differs from review")
    return {"entity":{"type":"published-service","id":sid},"operation":"prepare-port-finalization",
        "hold":hold,"prepared_leases":prepared}


def _assert_port_release_sqlite_current(plane,hold):
    if not plane.conn.in_transaction or _port_finalization_holds(plane).get(hold["publication_id"])!=hold:
        raise ValueError("Port release quarantine changed")
    sid=hold["publication_id"]
    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    row=plane.conn.execute("SELECT client_id,name,public_port,row_version,released,publication_mode,enabled "
        "FROM published_services WHERE id=?",(sid,)).fetchone()
    if (epoch is None or epoch[0]!=hold["server_epoch"] or row is None
            or tuple(row)!=(hold["owner_id"],hold["name"],None,hold["generation"],0,"fqdn",0)
            or plane.conn.execute("SELECT 1 FROM port_reservations WHERE public_port=? AND released=0",
                                  (hold["port"],)).fetchone()
            or plane.conn.execute("SELECT 1 FROM published_services WHERE public_port=? AND released=0",
                                  (hold["port"],)).fetchone()):
        raise ValueError("Port release canonical publication or reservation changed")
    return hold


def _prepare_port_registry_retirement(plane,hold,state,*,absence,predecessor_digest):
    _assert_port_release_sqlite_current(plane,hold)
    _assert_port_release_absence(hold,absence)
    if hold["state"] not in ("JOURNAL_CONFIRMED","COLD_CONFIRMED"):
        raise ValueError("Port registry retirement requires native-confirmed hold")
    projection=_port_release_registry_projection(hold,state)
    if projection["state"]!="ORIGINAL":
        raise ValueError("Port registry original source unavailable")
    retirement={"version":1,"source_digest":projection["source_digest"],"reserved":projection["reserved"],
        "predecessor_digest":predecessor_digest,"absence":absence}
    retirement["digest"]=_web_ingress_digest(retirement)
    value={**hold,"state":"REGISTRY_RETIRING","registry_retirement":retirement}
    value["digest"]=_web_ingress_digest({k:v for k,v in value.items() if k!="digest"})
    _port_finalization_store_hold(plane,value)
    _assert_port_release_sqlite_current(plane,value)
    return value


def _commit_port_registry_retirement(plane,hold,state,*,absence,predecessor_digest):
    _assert_port_release_sqlite_current(plane,hold)
    _assert_port_release_absence(hold,absence)
    if (hold["state"]!="REGISTRY_RETIRING"
            or hold["registry_retirement"]["predecessor_digest"]!=predecessor_digest
            or absence["observed_at"]<hold["registry_retirement"]["absence"]["observed_at"]
            or _port_release_registry_projection(hold,state)["state"]!="ABSENT"):
        raise ValueError("Port registry retirement evidence incomplete")
    value={**hold,"state":"RELEASED","release_absence":absence}
    value["digest"]=_web_ingress_digest({k:v for k,v in value.items() if k!="digest"})
    _port_finalization_store_hold(plane,value)
    if (_port_finalization_records(plane).get(hold["publication_id"])!=value
            or hold["port"] in port_finalization_quarantined_ports(plane)):
        raise ValueError("Port numeric release ledger unconfirmed")
    return value


def _port_release_predecessor_identity(hold):
    # Stable identity across the live and cold proofs; the proofs themselves
    # separately establish all actual worker and resource absence.
    return _web_ingress_digest({"publication_id":hold["publication_id"],
        "review_digest":hold["review_digest"],"native_commit":hold["native_commit"]})


def _validate_port_frontend_predecessors(hold,evidence):
    if (not isinstance(evidence,dict) or set(evidence)!={"version","boot_id","workers","resource_digests","digest"}
            or type(evidence["version"]) is not int or evidence["version"]!=1
            or evidence["boot_id"]!=hold["native_commit"]["boot_id"]
            or not isinstance(evidence["resource_digests"],list) or len(evidence["resource_digests"])<2
            or evidence["resource_digests"]!=sorted(set(evidence["resource_digests"]))
            or any(not isinstance(d,str) or not re.fullmatch(r"[0-9a-f]{64}",d) for d in evidence["resource_digests"])
            or evidence["digest"]!=_web_ingress_digest({k:v for k,v in evidence.items() if k!="digest"})):
        raise ValueError("invalid Port finalization predecessor evidence")
    _validate_web_relay_commit_receipt({"schema_version":1,"intent_digest":hold["native_commit"]["intent_digest"],
        "boot_id":evidence["boot_id"],"workers":evidence["workers"]},hold["native_commit"]["intent_digest"])
    if {tuple(w) for w in evidence["workers"]}&{tuple(w) for w in hold["native_commit"]["workers"]}:
        raise ValueError("Port finalization predecessor worker overlap")
    return evidence


def _validate_port_cold_retirement(hold,receipt):
    fields={"version","state","predecessor_digest","frontend_sha256","boot_id",
        "invocation","master_pid","master_start","workers","resource_digests","observed_at","digest"}
    if (not isinstance(receipt,dict) or set(receipt)!=fields or type(receipt["version"]) is not int
            or receipt["version"]!=1 or receipt["state"]!="COLD_RETIRED"
            or receipt["predecessor_digest"]!=_port_release_predecessor_identity(hold)
            or "frontend_predecessors" not in hold
            or receipt["resource_digests"]!=hold["frontend_predecessors"]["resource_digests"]
            or not isinstance(receipt["frontend_sha256"],str) or not re.fullmatch(r"[0-9a-f]{64}",receipt["frontend_sha256"])
            or not isinstance(receipt["invocation"],str) or not re.fullmatch(r"[0-9a-f]{32}",receipt["invocation"])
            or type(receipt["master_pid"]) is not int or receipt["master_pid"]<=1
            or not isinstance(receipt["master_start"],str) or not re.fullmatch(r"[0-9]+",receipt["master_start"])
            or not isinstance(receipt["resource_digests"],list) or len(receipt["resource_digests"])<2
            or len(set(receipt["resource_digests"]))!=len(receipt["resource_digests"])
            or any(not isinstance(d,str) or not re.fullmatch(r"[0-9a-f]{64}",d) for d in receipt["resource_digests"])
            or type(receipt["observed_at"]) is not int or receipt["observed_at"]<hold["absence"]["observed_at"]
            or receipt["digest"]!=_web_ingress_digest({k:v for k,v in receipt.items() if k!="digest"})):
        raise ValueError("invalid Port cold retirement receipt")
    _validate_web_relay_commit_receipt({"schema_version":1,"intent_digest":hold["native_commit"]["intent_digest"],
        "boot_id":receipt["boot_id"],"workers":receipt["workers"]},hold["native_commit"]["intent_digest"])
    if (receipt["boot_id"]==hold["native_commit"]["boot_id"]
            and {tuple(w) for w in receipt["workers"]}&{
                tuple(w) for w in [*hold["frontend_predecessors"]["workers"],*hold["native_commit"]["workers"]]}):
        raise ValueError("Port cold retirement reused a predecessor worker")
    return receipt


def _port_cold_frontend_identity(generation,raw):
    import drlink_mcp_tls as tls
    workers=frozenset(generation._workers())
    expected=tls._expected_relay_generation(raw,[])
    digest=hashlib.sha256(raw).hexdigest()
    if (not workers or generation.reload_pending or generation.previous_workers
            or generation._worker_overlap is not None or getattr(generation,"_retained_worker_overlaps",[])
            or generation.verified_generation!=(digest,workers)
            or generation.verified_web_review is not None or generation.verified_web_peer is not None
            or generation.path.read_bytes()!=raw or not generation._master_current()
            or not generation._source_boundary_current(workers,expected)
            or generation._workers()!=workers):
        raise ValueError("Port cold clean frontend proof unavailable")
    return {"frontend_sha256":digest,"boot_id":tls._native_boot_id(),
        "invocation":generation.owner.unit[1],"master_pid":generation.owner.pid,
        "master_start":generation.owner.start,"workers":[list(w) for w in sorted(workers)]}


def record_port_finalization_cold_retirement(plane,allocator,generation):
    """Capture the existing exact cold recovery result before journal removal.

    Called only after actual strict native reload, negative route verification,
    and removal of all receipted Web paths. No registry write or release here.
    """
    import time
    import drlink_mcp_tls as tls
    from drlink_frpc_supervisor import process_start
    tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
    if (generation.base!=Path("/") or Path(plane.root or "/").resolve()!=Path("/")
            or plane.conn.in_transaction):
        raise ValueError("Port cold retirement requires installed recovery owner")
    record=tls._read_private_relay_frontend_journal(generation.base)
    transition=(record or {}).get("port_finalization_transition")
    if transition is None:
        return None
    sid=transition["publication_id"]
    with allocator.registry_lock():
        hold=_port_finalization_holds(plane).get(sid)
        if hold is None:
            return None
        if (record["resource_phase"]!="RETIRING" or record["current_reviews"]
                or record["current_web_review"] is not None
                or transition["digest"]!=hold["native_commit"]["intent_digest"]
                or transition["review_digest"]!=hold["review_digest"]
                or record.get("port_finalization_commit",hold["native_commit"])!=hold["native_commit"]
                or hold["state"] not in ("PREPARED","COLD_CONFIRMED")
                    and "cold_retirement" not in hold
                    and record.get("port_finalization_commit")!=hold["native_commit"]):
            raise ValueError("Port cold retirement native transition changed")
        snapshots=[record["resource_record"],*(p["resource_record"] for p in tls._retained_web_snapshots(record))]
        evidence=_validate_port_frontend_predecessors(hold,hold.get("frontend_predecessors"))
        def previous_absent():
            return (evidence["boot_id"]!=tls._native_boot_id()
                or not any(process_start(pid)==start for pid,start in
                    [*evidence["workers"],*hold["native_commit"]["workers"]]))
        if (sorted(p["digest"] for p in snapshots)!=evidence["resource_digests"]
                or not previous_absent()):
            raise ValueError("Port cold retirement exact predecessor worker absence unavailable")
        raw=record["candidate"]
        if (not all(tls._web_resource_paths_absent(p) for p in snapshots)
                or tls._read_web_resource_inventory(generation.base)
                or generation.render_candidate([])[0]!=raw):
            raise ValueError("Port cold retirement resource absence unavailable")
        identity=_port_cold_frontend_identity(generation,raw)
        receipt={"version":1,"state":"COLD_RETIRED","predecessor_digest":_port_release_predecessor_identity(hold),
            **identity,"resource_digests":sorted(p["digest"] for p in snapshots),"observed_at":int(time.time())}
        receipt["digest"]=_web_ingress_digest(receipt)
        _validate_port_cold_retirement(hold,receipt)
        def writer():
            _assert_port_release_sqlite_current(plane,hold)
            if (any(lease["phase"]!="RETIRING" for lease in _web_relay_leases_locked(plane)[0].values())
                    or tls._read_private_relay_frontend_journal(generation.base)!=record
                    or _port_cold_frontend_identity(generation,raw)!=identity
                    or not previous_absent()
                    or not all(tls._web_resource_paths_absent(p) for p in snapshots)):
                raise ValueError("Port cold retirement authority changed")
            return _write_port_cold_retirement(plane,hold,receipt)
        return plane.operate("record Port cold retirement",
            "Retain exact retired frontend evidence without restoring or granting old leases",writer)


def _write_port_cold_retirement(plane,hold,receipt):
    _assert_port_release_sqlite_current(plane,hold)
    _validate_port_cold_retirement(hold,receipt)
    if any(l["phase"]!="RETIRING" for l in _web_relay_leases_locked(plane)[0].values()):
        raise ValueError("Port cold retirement requires quarantined private leases")
    value={**hold,"cold_retirement":receipt}
    if hold["state"]=="PREPARED":
        value["state"]="COLD_CONFIRMED"
    value["digest"]=_web_ingress_digest({k:v for k,v in value.items() if k!="digest"})
    _port_finalization_store_hold(plane,value)
    _assert_port_release_sqlite_current(plane,value)
    return value


def _live_port_release_predecessor_digest(generation,hold):
    """Independent absence of all old frontend workers and owned paths.

    A reaped bit, scheduler receipt or historical absence alone is not a
    release grant. Require exact live installed configuration and proof.
    """
    import drlink_mcp_tls as tls
    from drlink_frpc_supervisor import process_start
    if type(generation) is not tls.NativeInstalledRelayFrontendGeneration or generation.base!=Path("/"):
        raise ValueError("Port release requires installed native frontend owner")
    record=tls._read_private_relay_frontend_journal(generation.base)
    if (record is None or record.get("resource_phase")!="ACTIVE"
            or record.get("port_finalization_commit")!=hold["native_commit"]
            or record.get("port_finalization_transition",{}).get("review_digest")!=hold["review_digest"]
            or record["current_web_review"]["plan_digest"]!=hold["plan_digest"]
            or record["port_finalization_transition"]["publication_id"]!=hold["publication_id"]):
        raise ValueError("Port release native journal authority unavailable")
    priors=tls._retained_web_snapshots(record)
    receipts=tls._web_worker_receipts(record)
    if (not priors or not receipts or any(not p["reaped"] or p.get("scheduler_drained") is not True
            or not tls._web_resource_paths_absent(p["resource_record"]) for p in priors)
            or any(r["boot_id"]!=tls._native_boot_id() for r in receipts)):
        raise ValueError("Port release predecessor resources not reaped")
    retired={tuple(w) for r in receipts for w in r["workers"]}
    workers=frozenset(generation._workers())
    current=record["resource_record"]
    expected=tls._expected_relay_generation(record["candidate"],record["current_reviews"],record["current_web_review"])
    if (not workers or retired&workers or any(process_start(pid)==start for pid,start in retired)
            or generation.reload_pending or generation.previous_workers
            or generation._worker_overlap is not None or getattr(generation,"_retained_worker_overlaps",[])
            or generation.path.read_bytes()!=record["candidate"]
            or generation.verified_generation!=(record["candidate_sha256"],workers)
            or generation.verified_web_review!=record["current_web_review"]
            or generation.verified_web_peer is None or not generation.verified_web_peer.current()
            or not generation._master_current() or not generation._source_boundary_current(workers,expected)
            or tls._read_web_resource_inventory(generation.base)!={current["transaction_id"]:current}):
        raise ValueError("Port release exact predecessor worker absence unavailable")
    tls._require_installed_web_transaction(generation,record,current)
    if (generation._workers()!=workers or tls._read_private_relay_frontend_journal(generation.base)!=record
            or any(process_start(pid)==start for pid,start in retired)):
        raise ValueError("Port release native predecessor proof changed")
    return _port_release_predecessor_identity(hold)


class NativePortRegistryRetirement:
    """Exact live release/retry owner; no installed dispatch or public API.

    The supervisor and lifecycle locks enclose the registry transaction.
    Native absence is observed before preparation and again after durable
    registry readback. The sticky name fence and numeric hold survive every
    intermediate write. A retry accepts only the retained original or absent
    projection; it never rewinds an unrelated registry change.
    """
    def __init__(self,plane,allocator,generation,*,current):
        import drlink_mcp_tls as tls
        if (type(generation) is not tls.NativeInstalledRelayFrontendGeneration
                or generation.base!=Path("/") or Path(plane.root or "/").resolve()!=Path("/")
                or not callable(current)):
            raise ValueError("Port release requires installed native transaction owner")
        tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
        self.plane,self.allocator,self.generation,self.current=plane,allocator,generation,current

    def _cold_candidate(self,hold):
        import drlink_mcp_tls as tls
        from drlink_frpc_supervisor import process_start
        _validate_port_cold_retirement(hold,hold["cold_retirement"])
        evidence=_validate_port_frontend_predecessors(hold,hold["frontend_predecessors"])
        if (evidence["boot_id"]==tls._native_boot_id()
                and any(process_start(pid)==start for pid,start in
                    [*evidence["workers"],*hold["native_commit"]["workers"]])):
            raise ValueError("Port cold recovery predecessor worker reappeared")
        if (tls._read_private_relay_frontend_journal(self.generation.base) is not None
                or tls._read_web_resource_inventory(self.generation.base)
                or any(lease["phase"]!="RETIRING" for lease in _web_relay_leases_locked(self.plane)[0].values())
                or self.current(hold) is not True):
            raise ValueError("Port cold recovery requires retired private authority")
        raw=self.generation.render_candidate([])[0]
        if self.generation.path.read_bytes()!=raw:
            raise ValueError("Port cold recovery requires exact canonical empty frontend")
        return raw

    def _qualify_cold(self,hold):
        import drlink_mcp_tls as tls
        raw=self._cold_candidate(hold)
        # If the exact retired generation is still live, re-observe it.
        # Otherwise require a fresh native reload and all prior workers gone;
        # a new process cannot inherit a historical configuration receipt.
        receipt=hold["cold_retirement"]
        try:
            identity=_port_cold_frontend_identity(self.generation,raw)
        except ValueError:
            identity=None
        if identity!={k:receipt[k] for k in ("frontend_sha256","boot_id","invocation",
                "master_pid","master_start","workers")}:
            self.generation.reload_exact()
        if not self.generation.verify_exact(tls._expected_relay_generation(raw,[])):
            raise ValueError("Port cold recovery fresh native proof unavailable")
        self._cold_verified=_port_cold_frontend_identity(self.generation,raw)

    def proof(self,hold):
        if self.current(hold) is not True:
            raise ValueError("Port release serving authority changed")
        if "cold_retirement" in hold:
            raw=self._cold_candidate(hold)
            if _port_cold_frontend_identity(self.generation,raw)!=getattr(self,"_cold_verified",None):
                raise ValueError("Port cold recovery native generation changed")
            return _port_release_predecessor_identity(hold)
        return _live_port_release_predecessor_digest(self.generation,hold)

    def run(self,sid):
        from frp_control_locks import acquire_lifecycle_lock
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("Port release requires independent transaction")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            hold=_port_finalization_holds(plane).get(sid)
            if hold is None or hold["state"] not in ("JOURNAL_CONFIRMED","COLD_CONFIRMED","REGISTRY_RETIRING"):
                raise ValueError("Port release native-confirmed quarantine unavailable")
            plane.conn.execute("BEGIN")
            try:
                _assert_port_release_sqlite_current(plane,hold)
            finally:
                plane._rollback_open_transaction()
            if "cold_retirement" in hold:
                self._qualify_cold(hold)
            predecessor=self.proof(hold)
            state=self.allocator.load_registry()
            if hold["state"] in ("JOURNAL_CONFIRMED","COLD_CONFIRMED"):
                absence=observe_main_frps_legacy_absence(plane,sid)
                if self.proof(hold)!=predecessor:
                    raise ValueError("Port release predecessor changed before preparation")
                def prepare():
                    return _prepare_port_registry_retirement(plane,hold,state,
                        absence=absence,predecessor_digest=predecessor)
                hold=plane.operate("prepare Port registry retirement","Retain numeric quarantine and exact registry CAS",prepare)
            if hold["registry_retirement"]["predecessor_digest"]!=predecessor:
                raise ValueError("Port release retained predecessor identity changed")
            # Re-observe even on a retry after a prior ambiguous registry
            # write; absence is never inherited from the prepared record.
            observe_main_frps_legacy_absence(plane,sid)
            if self.proof(hold)!=predecessor or self.allocator.load_registry()!=state:
                raise ValueError("Port release authority changed before registry retirement")
            successor=_port_release_registry_successor(hold,state)
            self.allocator.commit_port_finalization_registry(self,hold,state,successor)
            if self.allocator.load_registry()!=successor or self.proof(hold)!=predecessor:
                raise ValueError("Port registry retirement readback unconfirmed")
            absence=observe_main_frps_legacy_absence(plane,sid)
            if self.proof(hold)!=predecessor:
                raise ValueError("Port release predecessor changed after registry retirement")
            def commit():
                if self.allocator.load_registry()!=successor:
                    raise ValueError("Port registry changed before numeric release")
                return _commit_port_registry_retirement(plane,hold,successor,
                    absence=absence,predecessor_digest=predecessor)
            released=plane.operate("confirm Port registry retirement",
                "Release exact numeric endpoint; retain retired name tombstone",commit)
            if (_port_finalization_records(plane).get(sid)!=released
                    or self.allocator.load_registry()!=successor):
                raise ValueError("Port numeric release readback unconfirmed")
            return released


def _assert_port_finalization_hold_current(plane,review,prepared,hold):
    if not plane.conn.in_transaction:
        raise ValueError("Port finalization hold requires coherent SQLite snapshot")
    sid=review["publication_id"]
    if (_port_finalization_holds(plane)!={sid:hold}
            or hold["review_digest"]!=review["digest"]
            or hold["plan_digest"]!=review["successor_plan"]["digest"]
            or _web_relay_leases_locked(plane)[0]!=prepared
            or plan_pending_web_ingress(plane)!=review["successor_plan"]):
        raise ValueError("Port finalization prepared authority changed")
    row=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    if row is None or {k:row[k] for k in review["successor_publication"]}!=review["successor_publication"]:
        raise ValueError("Port finalization successor publication changed")
    if plane.conn.execute("SELECT 1 FROM port_reservations WHERE public_port=? AND released=0",
                          (hold["port"],)).fetchone():
        raise ValueError("Port finalization quarantined port was reallocated")
    return hold


def _write_port_finalization_journal_confirmation(plane,review,consents,prepared,hold,*,native_intent,native_commit,journal):
    """Keep numeric quarantine even after exact journal confirmation.

    Registry reconciliation and release require their own fresh independent
    native absence observation. This operation cannot make a port allocatable.
    """
    if hold["state"]!="PREPARED" or hold["native_commit"]!=native_commit:
        raise ValueError("Port finalization quarantine is not prepared")
    _assert_port_finalization_hold_current(plane,review,prepared,hold)
    committed=confirm_port_finalization_lease_authorities(review,consents,prepared,
        native_intent=native_intent,native_commit=native_commit,journal=journal)
    confirmed={**hold,"state":"JOURNAL_CONFIRMED"}
    confirmed["digest"]=_web_ingress_digest({k:v for k,v in confirmed.items() if k!="digest"})
    _port_finalization_store_hold(plane,confirmed)
    for lease in committed.values():
        _web_relay_store_lease(plane,lease)
    _assert_port_finalization_hold_current(plane,review,committed,confirmed)
    return {"entity":{"type":"published-service","id":hold["publication_id"]},
        "operation":"confirm-port-finalization-journal","hold":confirmed,"committed_leases":committed}


def assert_port_finalization_data_current(plane,review,consents):
    """Data-only detached recheck for the exact native resource owner."""
    assert_port_finalization_consents(review,consents)
    if plane.conn.in_transaction:
        fresh=_review_port_web_finalization_locked(plane,review["publication_id"],require_live_cutover=False)
    else:
        plane.conn.execute("BEGIN IMMEDIATE")
        try:
            fresh=_review_port_web_finalization_locked(plane,review["publication_id"],require_live_cutover=False)
        finally:
            plane._rollback_open_transaction()
    if fresh!=review:
        raise ValueError("Port finalization detached data authority changed")
    return fresh


def project_port_finalization_legacy_sni(review,observed):
    """Remove only the already reviewed legacy SNI from detached render input."""
    port_finalization_candidate(review)
    before=review["prior_plan"]["topology"]["existing_frontend"]["legacy_sni"]
    after=review["successor_plan"]["topology"]["existing_frontend"]["legacy_sni"]
    removed=set(before)-set(after)
    if (observed!=before or set(after)-set(before) or len(removed)>1
            or any(after[k]!=before[k] for k in after)
            or any(before[k]!=review["release_candidate"]["port"] for k in removed)):
        raise ValueError("Port finalization detached legacy SNI changed")
    return dict(after)


def _project_port_finalization_scopes(sid,prior,successor,records,prior_bindings,successor_bindings):
    """Derive a separate effective policy scope, not a replacement wire scope.

    Preserve original signed material/transport identity, ports, owner, epoch,
    selector and target. Only the reviewed publication generation and the
    complete global plan digest can change. Never write a lease here.
    """
    from copy import deepcopy
    validate_web_ingress_relay_bindings(prior,prior_bindings)
    validate_web_ingress_relay_bindings(successor,successor_bindings)
    if (prior["server_epoch"]!=successor["server_epoch"]
            or set(prior_bindings)!=set(successor_bindings) or sid not in prior_bindings
            or any(prior_bindings[rid]!=successor_bindings[rid] for rid in prior_bindings if rid!=sid)
            or successor_bindings[sid]!={**prior_bindings[sid],
                "generation":prior_bindings[sid]["generation"]+1}):
        raise ValueError("Port finalization changes unreviewed transport bindings")
    projected={}
    seen=set()
    for lid,lease in sorted(records.items()):
        scope=_web_relay_effective_scope(lease)
        _validate_web_relay_scope(scope)
        if (lease["lease_id"]!=lid or scope["plan_digest"]!=prior["digest"]
                or scope["server_epoch"]!=prior["server_epoch"]):
            raise ValueError("Port finalization prior effective scope changed")
        next_scope=deepcopy(scope)
        next_scope["plan_digest"]=successor["digest"]
        for proxy,route in scope["routes"].items():
            rid=route["publication_id"]
            actual={"owner_id":route["owner_id"],"generation":route["generation"],
                "proxy_name":route["proxy_name"],"selector_digest":route["selector_digest"],
                "address":"127.0.0.1","port":route["relay_port"]}
            if (rid in seen or actual!=prior_bindings.get(rid)
                    or proxy!=route["proxy_name"] or scope["owner_id"]!=route["owner_id"]):
                raise ValueError("Port finalization prior route binding changed")
            seen.add(rid)
            if rid==sid:
                next_scope["routes"][proxy]["generation"]=successor_bindings[sid]["generation"]
        next_scope["digest"]=_web_ingress_digest({k:v for k,v in next_scope.items() if k!="digest"})
        if _web_relay_scope_ports(next_scope)!=_web_relay_scope_ports(scope):
            raise ValueError("Port finalization changed private transport ports")
        projected[lid]=next_scope
    if seen!=set(prior_bindings):
        raise ValueError("Port finalization incomplete projected scope cohort")
    return projected


_PORT_FINALIZATION_FIELDS=frozenset(("finalization_review_digest","prior_plan_digest",
    "successor_plan_digest","cohort_digest","binding_digest"))


def port_finalization_candidate(review):
    """Opaque immutable consent target; never a runtime or release grant."""
    if (not isinstance(review,dict) or review.get("state")!="REVIEW_ONLY"
            or review.get("activation")!="NOT_ACTIVE"
            or review.get("digest")!=_web_ingress_digest({k:v for k,v in review.items() if k!="digest"})):
        raise ValueError("invalid Port finalization review")
    result={"finalization_review_digest":review["digest"],
        "prior_plan_digest":review["prior_plan"]["digest"],
        "successor_plan_digest":review["successor_plan"]["digest"],
        "cohort_digest":_web_ingress_digest(review["cohort"]),
        "binding_digest":_web_ingress_digest(review["successor_bindings"])}
    if not valid_port_finalization_candidate(result):
        raise ValueError("invalid Port finalization candidate")
    return result


def valid_port_finalization_candidate(value):
    return (isinstance(value,dict) and set(value)==_PORT_FINALIZATION_FIELDS
        and all(isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) for v in value.values())
        and value["prior_plan_digest"]!=value["successor_plan_digest"])


def _port_finalization_lease_identity(lease):
    return {"owner_id":lease["scope"]["owner_id"],"scope_digest":lease["scope"]["digest"],
        "claim_id":lease["runtime_claim"]["claim_id"],"lease_digest":_web_ingress_digest(lease)}


def _assert_port_finalization_cohort(plane,review,records):
    if (not records or review["cohort"]!={lid:_port_finalization_lease_identity(lease)
            for lid,lease in records.items()}
            or plan_pending_web_ingress(plane)!=review["prior_plan"]):
        raise ValueError("Port finalization serving cohort changed")
    projected=_project_port_finalization_scopes(review["publication_id"],review["prior_plan"],
        review["successor_plan"],records,review["prior_bindings"],review["successor_bindings"])
    if review["successor_scope_digests"]!={lid:scope["digest"] for lid,scope in projected.items()}:
        raise ValueError("Port finalization successor scope projection changed")


def assert_port_finalization_consents(review,consents):
    """All exact current owners must consent; opaque plan review is not activation."""
    candidate=port_finalization_candidate(review)
    cohort=review["cohort"]
    if not cohort or not isinstance(consents,dict) or set(consents)!=set(cohort):
        raise ValueError("Port finalization requires every serving owner consent")
    owners=set()
    for lid,item in consents.items():
        expected={"protocol_version":6,"lease_id":lid,
            "server_epoch":review["prior_plan"]["server_epoch"],
            **cohort[lid],**candidate,"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"}
        expected["digest"]=_web_ingress_digest(expected)
        if item!=expected or item["owner_id"] in owners:
            raise ValueError("Port finalization consent does not match exact cohort")
        owners.add(item["owner_id"])
    result={"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE",
        "candidate":candidate,"consent_digests":{lid:consents[lid]["digest"] for lid in sorted(consents)}}
    result["digest"]=_web_ingress_digest(result)
    return result


def build_port_finalization_native_intent(review,consents,*,before,after,
        predecessor,snapshot,historical_absence,fresh_absence,control_reviews,serving_anchors=None):
    """Construct the exact journal intent for a separately staged native generation.

    This is not a live effect or evidence that the successor was installed.
    The native transaction owner must obtain these inputs from the owned
    resources and independently observed FRPS generation under its locks.
    """
    import time
    from copy import deepcopy
    if not 0<=int(time.time())-fresh_absence.get("observed_at",0)<=90:
        raise ValueError("fresh main FRPS absence required")
    result={"version":1,"state":"PREPARED_NOT_ACTIVE","review_digest":review["digest"],
        "publication_id":review["publication_id"],
        "review":deepcopy(review),"consents":deepcopy(consents),
        "control_reviews":deepcopy(control_reviews),"serving_anchors":deepcopy(serving_anchors),
        "authorization":assert_port_finalization_consents(review,consents),
        "before":deepcopy(before),"after":deepcopy(after),
        "predecessor_resource_digest":predecessor["digest"],"resource_digest":snapshot["digest"],
        "transaction_id":snapshot["transaction_id"],"prior_sha256":snapshot["prior_sha256"],
        "candidate_sha256":snapshot["candidate_sha256"],"historical_absence":deepcopy(historical_absence),
        "absence":deepcopy(fresh_absence)}
    result["digest"]=_web_ingress_digest(result)
    _validate_port_finalization_native_intent(result,review,consents,
        predecessor=predecessor,snapshot=snapshot)
    return result


def _validate_port_finalization_native_intent(intent,review,consents,*,predecessor=None,snapshot=None):
    import drlink_mcp_tls as tls
    fields={"version","state","review_digest","publication_id","authorization","before","after",
        "review","consents","control_reviews","serving_anchors","predecessor_resource_digest","resource_digest","transaction_id","prior_sha256","candidate_sha256",
        "historical_absence","absence","digest"}
    def digest(v):return isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) is not None
    if (not isinstance(intent,dict) or set(intent)!=fields or type(intent["version"]) is not int
            or intent["version"]!=1 or intent["state"]!="PREPARED_NOT_ACTIVE"
            or intent["review_digest"]!=review["digest"] or intent["publication_id"]!=review["publication_id"]
            or intent["review"]!=review or intent["consents"]!=consents
            or intent["authorization"]!=assert_port_finalization_consents(review,consents)
            or not all(digest(intent[k]) for k in ("predecessor_resource_digest","resource_digest",
                "prior_sha256","candidate_sha256","digest"))
            or intent["predecessor_resource_digest"]==intent["resource_digest"]
            or intent["prior_sha256"]==intent["candidate_sha256"]
            or not isinstance(intent["transaction_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",intent["transaction_id"])
            or intent["digest"]!=_web_ingress_digest({k:v for k,v in intent.items() if k!="digest"})):
        raise ValueError("invalid Port finalization native intent")
    controls=intent["control_reviews"]
    tls._relay_frontend_review_digest(controls)
    if (not isinstance(controls,list) or len(controls)!=len(review["cohort"])
            or {r["lease_id"] for r in controls}!=set(review["cohort"])
            or any(r["owner_id"]!=review["cohort"][r["lease_id"]]["owner_id"]
                or r["scope_digest"]!=review["cohort"][r["lease_id"]]["scope_digest"]
                or r["server_epoch"]!=review["prior_plan"]["server_epoch"] for r in controls)):
        raise ValueError("Port finalization native control cohort changed")
    if intent["serving_anchors"] is not None:
        tls._relay_anchor_digest(controls,intent["serving_anchors"])
    sid=intent["publication_id"]
    old=_validate_main_frps_absence(intent["historical_absence"],sid)
    fresh=_validate_main_frps_absence(intent["absence"],sid)
    if (old["digest"]!=review["absence_digest"] or fresh["observed_at"]<old["observed_at"]
            or any(old[k]!=fresh[k] for k in ("intent_digest","agent_result_digest","target_digest"))):
        raise ValueError("Port finalization FRPS absence identity changed")
    before,after=intent["before"],intent["after"]
    tls._web_frontend_review_digest(before);tls._web_frontend_review_digest(after)
    if (before["plan_digest"]!=review["prior_plan"]["digest"]
            or after["plan_digest"]!=review["successor_plan"]["digest"]
            or before["server_epoch"]!=review["prior_plan"]["server_epoch"]
            or after["server_epoch"]!=before["server_epoch"]
            or before.get("socket_generation")==after.get("socket_generation")
            or after.get("socket_generation")!=intent["transaction_id"]
            or {k:v for k,v in before.items() if k not in ("plan_digest","socket_generation","routes")}!=
                {k:v for k,v in after.items() if k not in ("plan_digest","socket_generation","routes")}):
        raise ValueError("Port finalization native frontend scope changed")
    prior_routes={r["publication_id"]:r for r in before["routes"]}
    next_routes={r["publication_id"]:r for r in after["routes"]}
    owners={v["owner_id"]:lid for lid,v in review["cohort"].items()}
    if (set(prior_routes)!=set(review["prior_bindings"]) or set(next_routes)!=set(prior_routes)
            or sid not in prior_routes):
        raise ValueError("Port finalization native route set changed")
    for rid,route in prior_routes.items():
        binding=review["prior_bindings"][rid]
        expected={k:binding[k] for k in ("owner_id","proxy_name","generation","selector_digest")}
        expected.update(relay_port=binding["port"],lease_id=owners[binding["owner_id"]])
        if any(route[k]!=v for k,v in expected.items()):
            raise ValueError("Port finalization native predecessor binding changed")
        projected={**route,"generation":review["successor_bindings"][rid]["generation"]}
        if next_routes[rid]!=projected:
            raise ValueError("Port finalization native successor route changed")
    if predecessor is not None:
        if (predecessor["digest"]!=intent["predecessor_resource_digest"]
                or predecessor["digest"]!=_web_ingress_digest({k:v for k,v in predecessor.items() if k!="digest"})
                or predecessor["plan_digest"]!=before["plan_digest"]
                or predecessor["candidate_sha256"]!=intent["prior_sha256"]
                or predecessor["phase"]!="STAGED" or predecessor["pending"] is not None
                or predecessor.get("socket_generation")!=before.get("socket_generation")
                or predecessor.get("boot_id",fresh["boot_id"])!=fresh["boot_id"]):
            raise ValueError("Port finalization predecessor resource changed")
    if snapshot is not None:
        if (snapshot["digest"]!=intent["resource_digest"]
                or snapshot["digest"]!=_web_ingress_digest({k:v for k,v in snapshot.items() if k!="digest"})
                or any(snapshot[k]!=intent[k] for k in ("transaction_id","prior_sha256","candidate_sha256"))
                or snapshot["plan_digest"]!=after["plan_digest"] or snapshot["phase"]!="STAGED"
                or snapshot.get("port_finalization_successor")!=port_finalization_candidate(review)
                or snapshot["pending"] is not None or snapshot.get("socket_generation")!=after["socket_generation"]
                or snapshot.get("boot_id",fresh["boot_id"])!=fresh["boot_id"]):
            raise ValueError("Port finalization successor resource changed")
    return intent


def confirm_port_finalization_lease_authorities(review,consents,prepared,*,native_intent,native_commit,journal):
    """Derive COMMITTED cohort only from exact durable ACTIVE journal receipt.

    Pure transformation for the later native transaction owner. It neither
    writes SQLite nor makes resources current; installed callers must read
    and verify the actual journal and native workers before using this set.
    """
    from copy import deepcopy
    _validate_port_finalization_native_intent(native_intent,review,consents,
        predecessor=journal["web_predecessor"]["resource_record"],snapshot=journal["resource_record"])
    _validate_web_relay_commit_receipt(native_commit,native_intent["digest"])
    if (journal.get("resource_phase")!="ACTIVE" or journal.get("port_finalization_transition")!=native_intent
            or journal.get("port_finalization_commit")!=native_commit
            or journal.get("current_web_review")!=native_intent["after"]
            or journal.get("previous_web_review")!=native_intent["before"]
            or journal.get("candidate_sha256")!=native_intent["candidate_sha256"]
            or journal.get("previous_sha256")!=native_intent["prior_sha256"]
            or journal.get("previous_reviews")!=native_intent["control_reviews"]
            or journal.get("current_reviews")!=native_intent["control_reviews"]
            or journal.get("previous_serving_anchors")!=native_intent["serving_anchors"]
            or journal.get("current_serving_anchors")!=native_intent["serving_anchors"]
            or native_commit["boot_id"]!=native_intent["absence"]["boot_id"]
            or journal.get("worker_predecessor",{}).get("boot_id")!=native_commit["boot_id"]
            or {tuple(w) for w in journal["worker_predecessor"]["workers"]}&{tuple(w) for w in native_commit["workers"]}):
        raise ValueError("Port finalization durable native journal commit unavailable")
    prior={lid:{k:v for k,v in lease.items() if k!="port_finalization_authority"} for lid,lease in prepared.items()}
    expected=prepare_port_finalization_lease_authorities(review,consents,prior,
        native_intent=native_intent,native_commit=native_commit)
    if expected!=prepared:
        raise ValueError("Port finalization prepared cohort changed")
    result=deepcopy(prepared)
    for lease in result.values():
        authority=lease["port_finalization_authority"]
        authority["state"]="COMMITTED"
        authority["digest"]=_web_ingress_digest({k:v for k,v in authority.items() if k!="digest"})
        _validate_port_finalization_lease_authority(lease)
    return result


def authenticated_port_finalization(plane,verifier,headers,raw,*,authorize,observe):
    """Reuse enrolled signed status/promote transport; v6 is consent only.

    The installed native owner supplies its current review and verified lease.
    No new lease, native configuration, revision, reservation or port effect.
    The caller retains receipts only in the live owner's memory.
    """
    return _authenticated_port_transition_consent(plane,verifier,headers,raw,
        authorize=authorize,observe=observe,rollback=False)


def authenticated_rollback_publication(plane,verifier,headers,raw,*,authorize,observe):
    """v7 signed consent boundary; native owner selects, never activates here."""
    return _authenticated_port_transition_consent(plane,verifier,headers,raw,
        authorize=authorize,observe=observe,rollback=True)


def _authenticated_port_transition_consent(plane,verifier,headers,raw,*,authorize,observe,rollback):
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    if (not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or plane.conn.in_transaction
            or type(authorize) is not bool or not callable(observe)
            or not isinstance(raw,bytes) or not 0<len(raw)<=4096):
        raise ValueError("invalid Port finalization consent boundary")
    request=json.loads(raw.decode("utf-8"),object_pairs_hook=_unique_json)
    fields={"protocol_version","lease_id","server_epoch","scope_digest"}
    version=7 if rollback else 6
    candidate_fields=_ROLLBACK_PUBLICATION_CONSENT_FIELDS if rollback else _PORT_FINALIZATION_FIELDS
    validate_candidate=valid_rollback_publication_candidate if rollback else valid_port_finalization_candidate
    if (not isinstance(request,dict) or set(request)!=(fields|candidate_fields if authorize else fields)
            or type(request["protocol_version"]) is not int or request["protocol_version"]!=version
            or not isinstance(request["lease_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",request["lease_id"])
            or not isinstance(request["scope_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",request["scope_digest"])
            or not isinstance(request["server_epoch"],str) or not request["server_epoch"]
            or authorize and not validate_candidate({k:request[k] for k in candidate_fields})):
        raise ValueError("invalid Port finalization request")
    op=identity.MGMT_OP_WEB_RELAY_PROMOTE if authorize else identity.MGMT_OP_WEB_RELAY_STATUS
    path="/v1/web-relay/promote" if authorize else "/v1/web-relay/status"
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=op,method="POST",path=path)
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    observed,review=observe(auth.machine_id,request)
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        plane.conn.execute("BEGIN")
        try:
            records,_=_web_relay_leases_locked(plane)
            lease=records.get(request["lease_id"])
            if (lease is None or lease["scope"]["owner_id"]!=auth.machine_id
                    or lease["scope"]["server_epoch"]!=request["server_epoch"]
                    or lease["scope"]["digest"]!=request["scope_digest"]
                    or (lease!=observed if rollback else not _web_relay_runtime_same(lease,observed))
                    or _relay_management_identity(state.get("clients",{}).get(auth.machine_id))!=_relay_management_identity(auth.client)):
                raise ValueError("Port finalization serving scope changed")
            _review_current_web_relay_scope_locked(plane,auth,lease,state)
            effective=web_relay_effective_plan_digest(lease)
            candidate=None
            if review is not None:
                if rollback:
                    assert_rollback_publication_cohort(plane,review,records)
                    candidate=rollback_publication_candidate(review)
                else:
                    _assert_port_finalization_cohort(plane,review,records)
                    candidate=port_finalization_candidate(review)
            if authorize:
                if candidate is None or any(request[k]!=v for k,v in candidate.items()):
                    raise ValueError("Port finalization consent candidate changed")
                receipt={**request,**_port_finalization_lease_identity(lease),
                    "state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"}
                receipt["digest"]=_web_ingress_digest(receipt)
                reply=receipt
            else:
                receipt=None
                reply={**request,"owner_id":auth.machine_id,"expires_at":lease["expires_at"],
                    "original_plan_digest":lease["scope"]["plan_digest"],"effective_plan_digest":effective,
                    "candidate":candidate,"activation":"NOT_ACTIVE"}
                authority=lease.get("rollback_publication_authority" if rollback else "port_finalization_authority")
                if authority is not None:
                    if authority["state"]!="COMMITTED" or candidate is not None:
                        raise ValueError("Port transition committed scope unavailable")
                    if not rollback and "rollback_publication_authority" in lease:
                        raise ValueError("Port finalization superseded by rollback publication")
                    reply["committed"]=authority["candidate"]
        finally:
            plane._rollback_open_transaction()
    if authorize or rollback:
        # Native generation and candidate are re-observed after authentication
        # and snapshot validation. A stale receipt is never accepted.
        fresh_lease,fresh_review=observe(auth.machine_id,request)
        if fresh_review!=review or fresh_lease!=lease:
            raise ValueError("Port finalization native authority changed")
    return receipt,mgmt._with_response_mac(reply,auth)


def _review_port_web_cutover_locked(plane,publication_id):
    """Exact durable candidate identity, NOT a live Scheduler receipt."""
    import drlink_mcp_tls as tls
    from frp_server_config import load_config
    if not plane.conn.in_transaction:
        raise ValueError("Port cutover requires coherent policy snapshot")
    root=Path(plane.root or "/").resolve()
    cfg=load_config(root/"etc/drlink/config.json")
    if not _managed_relay_selected(plane,cfg):
        raise ValueError("installed public Web selection unavailable")
    preparation=_port_web_migrations(plane).get(publication_id)
    if preparation is None:
        raise ValueError("Port migration preparation unavailable")
    plan=plan_pending_web_ingress(plane)
    routes=[r for r in plan["routes"] if r["id"]==publication_id]
    if (len(routes)!=1 or routes[0]["state"]!="REVIEWED_INTENT"
            or routes[0].get("migration_digest")!=preparation["digest"]):
        raise ValueError("prepared FQDN authority unavailable")
    route=routes[0]
    journal=tls._read_private_relay_frontend_journal(root)
    try:
        frontend_sha=tls._issuance_digest(root/"etc/drlink/frontend.conf")
    except tls.McpTlsError as exc:
        raise ValueError("active native Web frontend identity unavailable") from exc
    if (journal is None or journal.get("schema_version")!=3
            or journal.get("resource_phase")!="ACTIVE"
            or journal["resource_record"].get("boot_id")!=tls._native_boot_id()
            or tls._read_web_resource_inventory(root)!=tls._web_active_resource_inventory(journal)
            or frontend_sha!=journal["candidate_sha256"]):
        raise ValueError("active native Web generation unavailable")
    web=journal["current_web_review"]
    tls._web_frontend_review_digest(web)
    if (web.get("public_http") is not True or web["plan_digest"]!=plan["digest"]
            or web["server_epoch"]!=plan["server_epoch"]):
        raise ValueError("active Web plan changed")
    serving=[r for r in web["routes"] if r["publication_id"]==publication_id]
    if len(serving)!=1:
        raise ValueError("exact active FQDN route unavailable")
    selected=serving[0]
    if any(selected.get(k)!=route.get(k) for k in
            ("hostname","owner_id","proxy_name","generation","selector_digest","application",
             "public_scheme","tls_mode","certificate","origin_tls_name","origin_trust_sha256")):
        raise ValueError("active FQDN route changed")
    leases,_=_web_relay_leases_locked(plane)
    lease=leases.get(selected["lease_id"])
    if lease is None:
        raise ValueError("active FQDN lease unavailable")
    binding=lease["scope"]["routes"].get(route["proxy_name"])
    if (binding is None or binding["relay_port"]!=selected["relay_port"]
            or not assert_current_public_web_admission(plane,binding,lease)):
        raise ValueError("active FQDN lease binding changed")
    if ("direct_ingress" in lease or "replacement" in lease and "promotion_anchor" not in lease
            or set(leases)!={r["lease_id"] for r in web["routes"]}):
        raise ValueError("settled Web serving cohort required")
    result={"schema_version":1,"state":"REVIEW_ONLY","activation":"NOT_ACTIVE",
        "publication_id":publication_id,"preparation_digest":preparation["digest"],
        "owner_id":route["owner_id"],"source_port":preparation["review"]["source"]["port"],
        "hostname":route["hostname"],"server_epoch":plan["server_epoch"],
        "plan_digest":plan["digest"],"lease_id":lease["lease_id"],
        "scope_digest":lease["scope"]["digest"],"claim_id":lease["runtime_claim"]["claim_id"],
        "resource_digest":journal["resource_record"]["digest"],"frontend_sha256":journal["candidate_sha256"],
        "boot_id":tls._native_boot_id()}
    result["digest"]=_web_ingress_digest(result)
    return result


def review_port_web_cutover(plane,publication_id):
    if plane.conn.in_transaction:
        raise ValueError("Port cutover review requires independent snapshot")
    plane.conn.execute("BEGIN")
    try:
        return _review_port_web_cutover_locked(plane,publication_id)
    finally:
        plane._rollback_open_transaction()


def request_port_web_cutover(plane,publication_id,digest):
    """Confirmed operator intent; only the native owner may fence admissions."""
    import time
    from frp_control_locks import acquire_lifecycle_lock,ExclusiveFileLock,registry_lock_path
    from frp_server_config import load_config
    root=Path(plane.root or "/").resolve()
    cfg=load_config(root/"etc/drlink/config.json")
    registry=_port_web_migration_registry(plane,cfg)
    if plane.conn.in_transaction:
        raise ValueError("Port cutover request requires independent transaction")
    with acquire_lifecycle_lock(root),ExclusiveFileLock(registry_lock_path(root,registry)):
        def write():
            current=_review_port_web_cutover_locked(plane,publication_id)
            if current["digest"]!=digest:
                raise ValueError("Port cutover review changed")
            old=_port_web_cutover(plane,publication_id)
            if old is not None:
                raise ValueError("Port cutover request retained; resolve it explicitly")
            record={"schema_version":1,"state":"REQUESTED","review":current,
                    "expires_at":int(time.time())+600}
            record["digest"]=_web_ingress_digest(record)
            plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
                (_PORT_WEB_CUTOVER_PREFIX+publication_id,json.dumps(record,sort_keys=True,separators=(",",":"))))
            return {"entity":{"type":"published-service","id":publication_id},
                    "operation":"request-port-cutover","cutover":record}
        return plane.operate("request Port cutover","Request reviewed legacy admission fence",write)["cutover"]


def cancel_requested_port_web_cutover(plane,publication_id,digest):
    """Cancel only unexecuted intent; never automatically reopen a fenced Port."""
    def write():
        current=_port_web_cutover(plane,publication_id)
        if current is None or current["digest"]!=digest or current["state"]!="REQUESTED":
            raise ValueError("unexecuted Port cutover request unavailable")
        plane.conn.execute("DELETE FROM system_meta WHERE key=?",(_PORT_WEB_CUTOVER_PREFIX+publication_id,))
        return {"state":"CANCELLED","activation":"NOT_ACTIVE"}
    return plane.operate("cancel Port cutover","Cancel unexecuted legacy fence request",write)


def fence_reviewed_port_web_cutover(plane,allocator,request,*,native_current):
    """Internal native owner CAS. No release, conversion, or connection drain claim.

    The callback only rechecks the exact local Scheduler/generation observation;
    it performs no registry I/O or network operation under the write lock.
    """
    import time
    from frp_control_locks import acquire_lifecycle_lock
    root=Path(plane.root or "/").resolve()
    sid=request["review"]["publication_id"]
    if plane.conn.in_transaction or not callable(native_current):
        raise ValueError("Port cutover requires independent native owner transaction")
    with acquire_lifecycle_lock(root),allocator.registry_lock():
        def write():
            current=_port_web_cutover(plane,sid)
            if (current!=request or current["state"]!="REQUESTED"
                    or int(time.time())>=current["expires_at"]
                    or _review_port_web_cutover_locked(plane,sid)!=current["review"]
                    or native_current() is not True):
                raise ValueError("Port cutover native authority changed")
            fenced={**current,"state":"LEGACY_FENCED"}
            fenced["digest"]=_web_ingress_digest({k:v for k,v in fenced.items() if k!="digest"})
            plane.conn.execute("UPDATE system_meta SET value=? WHERE key=?",
                (json.dumps(fenced,sort_keys=True,separators=(",",":")),_PORT_WEB_CUTOVER_PREFIX+sid))
            return {"entity":{"type":"published-service","id":sid},
                    "operation":"fence-legacy-port","cutover":fenced}
        return plane.operate("fence legacy Port admission","Fence new legacy connections; retain source reservation",write)["cutover"]


_PORT_WEB_RETIRE_PREFIX="port_web_retire:"
_PORT_WEB_AGENT_RETIRE_PREFIX="port_web_agent_retire:"


def validate_port_web_retirement_intent(intent):
    """Typed non-executable instruction, bound to one legacy endpoint."""
    fields={"version","state","owner_id","publication_id","generation","server_epoch",
        "name","proxy_name","port","target_host","target_port","cutover_digest",
        "lease_id","scope_digest","claim_id","digest"}
    if (not isinstance(intent,dict) or set(intent)!=fields
            or type(intent["version"]) is not int or intent["version"]!=1
            or intent["state"]!="PREPARE_RETIREMENT"
            or intent["digest"]!=_web_ingress_digest({k:v for k,v in intent.items() if k!="digest"})
            or not all(isinstance(intent[k],str) and intent[k] for k in
                ("publication_id","server_epoch","name","proxy_name","target_host","claim_id"))
            or not all(isinstance(intent[k],str) and re.fullmatch(r"[0-9a-f]{32}",intent[k])
                for k in ("owner_id","lease_id"))
            or not all(isinstance(intent[k],str) and re.fullmatch(r"[0-9a-f]{64}",intent[k])
                for k in ("cutover_digest","scope_digest","digest"))
            or type(intent["generation"]) is not int or intent["generation"]<1
            or any(type(intent[k]) is not int or not 1<=intent[k]<=65535 for k in ("port","target_port"))):
        raise ValueError("invalid Port retirement intent")
    return intent


def _port_web_retirement_intent_locked(plane,auth):
    """Only the authenticated owner of a current fenced preparation."""
    if not plane.conn.in_transaction:
        raise ValueError("Port retirement requires coherent policy snapshot")
    migrations=_port_web_migrations(plane)
    rollback_holds=_port_rollback_holds(plane)
    for sid,preparation in migrations.items():
        if sid in rollback_holds:
            continue
        review=preparation["review"]
        if review["owner_id"]!=auth.machine_id:
            continue
        cutover=_port_web_cutover(plane,sid)
        if cutover is None or cutover["state"]!="LEGACY_FENCED":
            continue
        live=_review_port_web_cutover_locked(plane,sid)
        if live!=cutover["review"]:
            raise ValueError("fenced replacement authority changed")
        leases,_=_web_relay_leases_locked(plane)
        lease=leases[live["lease_id"]]
        if lease["scope"]["enrollment_binding"]!=_relay_management_identity(auth.client):
            raise ValueError("Port retirement enrollment changed")
        source=review["source"];selector=review["selector"]
        intent={"version":1,"state":"PREPARE_RETIREMENT","owner_id":auth.machine_id,
            "publication_id":sid,"generation":source["generation"],"server_epoch":live["server_epoch"],
            "name":source["name"],"proxy_name":source["proxy_name"],"port":source["port"],
            "target_host":selector["destination"]["target_host"],"target_port":selector["service"]["port"],
            "cutover_digest":cutover["digest"],"lease_id":live["lease_id"],
            "scope_digest":live["scope_digest"],"claim_id":live["claim_id"]}
        intent["digest"]=_web_ingress_digest(intent)
        return validate_port_web_retirement_intent(intent)
    return None


def port_web_retirement_intent(plane,auth):
    if plane.conn.in_transaction:
        raise ValueError("Port retirement delivery requires independent snapshot")
    plane.conn.execute("BEGIN")
    try:
        return _port_web_retirement_intent_locked(plane,auth)
    finally:
        plane._rollback_open_transaction()


def _validate_port_web_retirement_ack(ack):
    if (not isinstance(ack,dict) or set(ack)!={"version","state","publication_id","intent_digest"}
            or type(ack["version"]) is not int or ack["version"]!=1
            or ack["state"]!="INTENT_STORED"
            or not isinstance(ack["publication_id"],str) or not ack["publication_id"]
            or not isinstance(ack["intent_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",ack["intent_digest"])):
        raise ValueError("invalid Port retirement acknowledgement")
    return ack


def acknowledge_port_web_retirement_intent(plane,auth,ack):
    """A receipt records only durable delivery, never Agent/FRPS absence."""
    from drlink_control_db import NoOpMutation
    _validate_port_web_retirement_ack(ack)
    def write():
        intent=_port_web_retirement_intent_locked(plane,auth)
        if (intent is None or ack["publication_id"]!=intent["publication_id"]
                or ack["intent_digest"]!=intent["digest"]):
            raise ValueError("Port retirement acknowledgement changed or not owned")
        key=_PORT_WEB_RETIRE_PREFIX+intent["publication_id"]
        record={"intent":intent,"ack":ack}
        row=plane.conn.execute("SELECT value FROM system_meta WHERE key=?",(key,)).fetchone()
        if row is not None:
            if json.loads(row[0],object_pairs_hook=_unique_json)!=record:
                raise ValueError("different Port retirement receipt retained")
            raise NoOpMutation("Port retirement receipt unchanged")
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
            (key,json.dumps(record,sort_keys=True,separators=(",",":"))))
        return {"entity":{"type":"published-service","id":intent["publication_id"]},
                "operation":"ack-port-retirement-intent","ack":ack}
    try:
        return plane.operate("ack Port retirement intent","Agent stored exact retirement intent; no absence claim",write)["ack"]
    except NoOpMutation:
        return ack


def store_agent_port_web_retirement_intent(plane,intent,*,root=None):
    """Persist a verified heartbeat directive after checking the local endpoint.

    No desired service mutation, runtime apply, or proxy stop is authorized by
    the delivery phase. A later retirement transaction must consume it.
    """
    import drlink_v24 as v24
    import drlink_v24_runtime as runtime
    from drlink_control_db import NoOpMutation
    from drlink_runtime_policy import expected_proxy_name
    validate_port_web_retirement_intent(intent)
    identity=v24.load_agent_identity(root)
    if (identity.get("machine_id")!=intent["owner_id"]
            or expected_proxy_name(identity.get("hostname") or "",intent["owner_id"],
                runtime.remote_service_proxy_id(intent["name"]))!=intent["proxy_name"]):
        raise ValueError("Port retirement Agent identity changed")
    def write():
        armed=agent_port_web_executions(plane.conn).get(intent["name"].casefold())
        if armed is not None and "release" in armed:
            raise ValueError("Agent Port release already adopted; retired intent cannot be replayed")
        row=plane.conn.execute("SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE",
            (intent["name"],)).fetchone()
        if (row is None or row["name"]!=intent["name"] or not row["enabled"]
                or row["endpoint_port"]!=intent["port"] or row["pending_allocation"]
                or row["delete_pending"] or row["pool_class"]!="normal"):
            raise ValueError("local Port retirement endpoint changed")
        if armed is not None and armed["intent"]==intent:
            stored=_read_port_web_operation(plane,_PORT_WEB_AGENT_RETIRE_PREFIX,intent["publication_id"])
            if stored is None or stored["intent"]!=intent:
                raise ValueError("local Port retirement receipt unavailable")
            raise NoOpMutation("Port retirement intent already armed")
        state=runtime.load_client_state(root,strict=True)
        desired=runtime.build_desired_runtime_services(plane,state,root=root,only_name=intent["name"])
        proxy=desired.get(runtime.remote_service_proxy_id(intent["name"]))
        if (not proxy or proxy["local_ip"]!=intent["target_host"]
                or proxy["local_port"]!=intent["target_port"] or proxy["remote_port"]!=intent["port"]):
            raise ValueError("local Port retirement target changed")
        key=_PORT_WEB_AGENT_RETIRE_PREFIX+intent["publication_id"]
        ack={"version":1,"state":"INTENT_STORED","publication_id":intent["publication_id"],
            "intent_digest":intent["digest"]}
        record={"intent":intent,"ack":ack}
        existing=plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_AGENT_RETIRE_PREFIX+"*",)).fetchall()
        same=False
        for prior in existing:
            saved=json.loads(prior["value"],object_pairs_hook=_unique_json)
            if prior["key"]==key and saved==record:
                same=True
                continue
            retained=agent_port_web_executions(plane.conn).get(saved["intent"]["name"].casefold())
            if retained is None or retained["intent"]!=saved["intent"] or "release" not in retained:
                raise ValueError("different local Port retirement intent retained")
        if same:
            raise NoOpMutation("Port retirement intent unchanged")
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
            (key,json.dumps(record,sort_keys=True,separators=(",",":"))))
        return {"entity":{"type":"published-service","id":intent["publication_id"]},
                "operation":"store-port-retirement-intent","ack":ack}
    try:
        return plane.operate("store Port retirement intent","Retain signed retirement identity without proxy effects",write)["ack"]
    except NoOpMutation:
        return {"version":1,"state":"INTENT_STORED","publication_id":intent["publication_id"],
                "intent_digest":intent["digest"]}


_PORT_WEB_EXECUTION_PREFIX="port_web_execution:"
_PORT_WEB_AGENT_EXECUTION_PREFIX="port_web_agent_execution:"


def _read_port_web_operation(plane,prefix,sid):
    row=plane.conn.execute("SELECT value FROM system_meta WHERE key=?",(prefix+sid,)).fetchone()
    return json.loads(row[0],object_pairs_hook=_unique_json) if row is not None else None


def _validate_port_web_execution(grant,intent):
    validate_port_web_retirement_intent(intent)
    if (not isinstance(grant,dict) or set(grant)!={"version","state","intent_digest",
            "issued_at","expires_at","digest"}
            or type(grant["version"]) is not int or grant["version"]!=1
            or grant["state"]!="EXECUTE_RETIREMENT" or grant["intent_digest"]!=intent["digest"]
            or type(grant["issued_at"]) is not int or type(grant["expires_at"]) is not int
            or grant["expires_at"]-grant["issued_at"]!=90
            or grant["digest"]!=_web_ingress_digest({k:v for k,v in grant.items() if k!="digest"})):
        raise ValueError("invalid Port retirement execution")
    return grant


def _port_web_execution(plane,sid):
    """Sticky authorization identity; expiry controls delivery, never reopening."""
    record=_read_port_web_operation(plane,_PORT_WEB_EXECUTION_PREFIX,sid)
    if record is None:
        return None
    stored=_read_port_web_operation(plane,_PORT_WEB_RETIRE_PREFIX,sid)
    cutover=_port_web_cutover(plane,sid)
    if (not isinstance(stored,dict) or set(stored)!={"intent","ack"}
            or not isinstance(record,dict) or set(record)!={"intent","grant","result"}
            or record["intent"]!=stored["intent"] or cutover is None
            or cutover["state"]!="LEGACY_FENCED"
            or record["intent"]["cutover_digest"]!=cutover["digest"]
            or record["intent"]["publication_id"]!=sid
            or _validate_port_web_retirement_ack(stored["ack"])["intent_digest"]!=record["intent"]["digest"]
            or stored["ack"]["publication_id"]!=sid):
        raise ValueError("Port retirement execution authority changed")
    _validate_port_web_execution(record["grant"],record["intent"])
    if record["result"] is not None:
        _validate_port_web_agent_absence(record["result"],record["intent"])
    return record


def authorize_port_web_execution(plane,allocator,cutover,*,native_current):
    """Only the installed live frontend owner may authorize actual retirement."""
    import time
    from frp_control_locks import acquire_lifecycle_lock
    from drlink_control_db import NoOpMutation
    sid=cutover["review"]["publication_id"]
    if plane.conn.in_transaction or not callable(native_current):
        raise ValueError("independent Port execution transaction required")
    with acquire_lifecycle_lock(Path(plane.root or "/").resolve()),allocator.registry_lock():
        def write():
            current=_port_web_cutover(plane,sid)
            stored=_read_port_web_operation(plane,_PORT_WEB_RETIRE_PREFIX,sid)
            if (current!=cutover or current["state"]!="LEGACY_FENCED"
                    or stored is None or _review_port_web_cutover_locked(plane,sid)!=current["review"]
                    or native_current() is not True):
                raise ValueError("Port retirement native authority unavailable")
            intent=validate_port_web_retirement_intent(stored["intent"])
            ack=_validate_port_web_retirement_ack(stored["ack"])
            if (ack["publication_id"]!=sid or ack["intent_digest"]!=intent["digest"]
                    or intent["publication_id"]!=sid or intent["cutover_digest"]!=current["digest"]):
                raise ValueError("Port retirement receipt changed")
            prior=_port_web_execution(plane,sid)
            now=int(time.time())
            if prior is not None and (prior["result"] is not None or prior["grant"]["expires_at"]>now+45):
                raise NoOpMutation("Port retirement execution already retained")
            grant={"version":1,"state":"EXECUTE_RETIREMENT","intent_digest":intent["digest"],
                   "issued_at":now,"expires_at":now+90}
            grant["digest"]=_web_ingress_digest(grant)
            record={"intent":intent,"grant":grant,"result":None}
            plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (_PORT_WEB_EXECUTION_PREFIX+sid,json.dumps(record,sort_keys=True,separators=(",",":"))))
            from drlink_upgrade_reconcile import _transition_server_service
            _transition_server_service(plane,sid,"DEGRADED","Legacy Port retirement retained.",
                updates={"runtime_verified":0})
            return {"entity":{"type":"published-service","id":sid},"operation":"authorize-port-retirement","record":record}
        try:
            return plane.operate("authorize Port retirement","Authorize exact native Agent retirement; retain Port",write)["record"]
        except NoOpMutation:
            return _port_web_execution(plane,sid)


def port_web_execution_delivery(plane,auth,intent):
    """Nonce-bound management delivery follows a fresh native owner observation."""
    import time
    if intent is None:
        return None
    if plane.conn.in_transaction:
        raise ValueError("Port execution delivery requires independent snapshot")
    plane.conn.execute("BEGIN")
    try:
        record=_port_web_execution(plane,intent["publication_id"])
        if (record is None or record["intent"]!=intent or intent["owner_id"]!=auth.machine_id
                or record["result"] is not None
                or not record["grant"]["issued_at"]<=int(time.time())<record["grant"]["expires_at"]
                or _port_web_retirement_intent_locked(plane,auth)!=intent):
            return None
        return record["grant"]
    finally:
        plane._rollback_open_transaction()


def _validate_agent_port_release(receipt,intent):
    """Non-secret, same-ID release handoff carried by authenticated heartbeat."""
    from drlink_mgmt_sync import pending_web_catalog_records,MgmtSyncError
    fields={"version","state","owner_id","publication_id","server_epoch","intent_digest",
        "retired_port","release_digest","publication","digest"}
    version=receipt.get("version") if isinstance(receipt,dict) else None
    if version==2:
        fields.add("retirement_epoch")
    if (not isinstance(receipt,dict) or set(receipt)!=fields
            or type(version) is not int or version not in (1,2)
            or receipt["state"]!="PORT_RELEASED"
            or any(receipt[k]!=intent[k] for k in ("owner_id","publication_id"))
            or (version==1 and receipt["server_epoch"]!=intent["server_epoch"])
            or (version==2 and (receipt["retirement_epoch"]!=intent["server_epoch"]
                or not isinstance(receipt["server_epoch"],str) or not receipt["server_epoch"]
                or receipt["server_epoch"]==intent["server_epoch"]))
            or receipt["intent_digest"]!=intent["digest"]
            or type(receipt["retired_port"]) is not int or receipt["retired_port"]!=intent["port"]
            or not isinstance(receipt["release_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",receipt["release_digest"])
            or receipt["digest"]!=_web_ingress_digest({k:v for k,v in receipt.items() if k!="digest"})):
        raise ValueError("invalid Agent Port release receipt")
    pub=receipt["publication"]
    try:
        _,records=pending_web_catalog_records({"pendingWebPublicationCAS":1,
            "pendingWebPublicationEpoch":receipt["server_epoch"],"ownedPendingWebPublications":[pub]})
    except MgmtSyncError as exc:
        raise ValueError("invalid Agent Port release FQDN projection") from exc
    if (records!=[pub] or pub["id"]!=intent["publication_id"] or pub["name"]!=intent["name"]
            or pub["generation"]<intent["generation"]+1):
        raise ValueError("Agent Port release publication changed")
    return receipt


def requested_agent_port_releases(root):
    """Request only locally armed, not-yet-adopted release receipts."""
    from drlink_control_db import db_path,open_control_db_readonly
    path=db_path(root)
    try:
        path.stat()
    except FileNotFoundError:
        return []
    conn=open_control_db_readonly(root)
    try:
        records=agent_port_web_executions(conn)
        return sorted(r["intent"]["digest"] for r in records.values() if "release" not in r)[:64]
    finally:
        conn.close()


def port_release_delivery(plane,auth,requested,*,rebind_epoch=None):
    """Only exact enrolled owner and current FQDN identity; no native effects."""
    import drlink_mgmt_sync as mgmt
    if (not isinstance(requested,list) or len(requested)>64
            or any(not isinstance(d,str) or not re.fullmatch(r"[0-9a-f]{64}",d) for d in requested)
            or len(set(requested))!=len(requested) or plane.conn.in_transaction
            or auth.allocator is None):
        raise ValueError("invalid Agent Port release request")
    if not requested:
        return []
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        if _relay_management_identity(state.get("clients",{}).get(auth.machine_id))!=_relay_management_identity(auth.client):
            raise ValueError("Agent Port release enrollment changed")
        plane.conn.execute("BEGIN")
        try:
            epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()[0]
            # The historical retirement epoch is immutable. Only an Agent
            # explicitly negotiating epoch-bound v2 may observe its release
            # in a new lifetime, and only in the same heartbeat snapshot epoch.
            if rebind_epoch is not None and rebind_epoch!=epoch:
                return []
            result=[]
            for sid,hold in _port_finalization_records(plane).items():
                intent=hold["execution"]["intent"]
                rebound=hold["server_epoch"]!=epoch
                if (hold["state"]!="RELEASED" or hold["owner_id"]!=auth.machine_id
                        or (rebound and rebind_epoch!=epoch) or intent["digest"] not in requested):
                    continue
                row=plane.conn.execute("SELECT p.*,m.destination_name,o.name AS service_name "
                    "FROM published_services p LEFT JOIN remote_service_meta m ON m.service_id=p.id "
                    "LEFT JOIN service_objects o ON o.id=m.service_object_id "
                    "WHERE p.id=? AND p.client_id=? AND p.released=0 AND p.publication_mode='fqdn'",
                    (sid,auth.machine_id)).fetchone()
                if (row is None or row["name"]!=hold["name"] or row["public_port"] is not None
                        or int(row["row_version"])<hold["generation"] or row["enabled"]!=0
                        or _pending_fqdn_port_claim_conflicts(plane,sid,hold["owner_id"],hold["name"])):
                    continue
                pub={"id":sid,"name":row["name"],"generation":int(row["row_version"]),
                    "public_hostname":row["public_hostname"],"public_port":None,"publication_mode":"fqdn",
                    "state":"PENDING_INGRESS","destination":row["destination_name"],"service":row["service_name"],
                    "server_epoch":epoch,**mgmt._pending_web_intent_projection(row["publication_intent_json"])}
                receipt={"version":1,"state":"PORT_RELEASED","owner_id":auth.machine_id,"publication_id":sid,
                    "server_epoch":epoch,"intent_digest":intent["digest"],"retired_port":hold["port"],
                    "release_digest":hold["digest"],"publication":pub}
                if rebound:
                    receipt.update(version=2,retirement_epoch=intent["server_epoch"])
                receipt["digest"]=_web_ingress_digest(receipt)
                result.append(_validate_agent_port_release(receipt,intent))
            return result
        finally:
            plane._rollback_open_transaction()


def adopt_agent_port_release(plane,receipt,*,root=None,observed_epoch=None):
    """Atomically replace the retired local Port row with the FQDN projection.

    Only the authenticated lifecycle caller may supply a receipt. Keep the
    original execution guard forever; the numeric floor is removed only by
    this exact release observation. No local FRP restart or publication write.
    """
    import drlink_v24 as v24
    import drlink_v24_runtime as runtime
    from drlink_control_db import utc_now_iso
    from frp_control_locks import ExclusiveFileLock
    root=root if root is not None else plane.root
    if plane.conn.in_transaction:
        raise ValueError("Agent Port release requires independent transaction")
    state_path=runtime._client_state_path(root)
    with ExclusiveFileLock(state_path.with_name("client-synchronize.lock"),timeout=0), \
         ExclusiveFileLock(state_path.with_name("client-runtime-apply.lock"),timeout=0):
        if not isinstance(receipt,dict) or not isinstance(receipt.get("publication_id"),str):
            raise ValueError("invalid Agent Port release receipt")
        sid=receipt["publication_id"]
        def writer():
            records=agent_port_web_executions(plane.conn)
            matches=[r for r in records.values() if r["intent"]["publication_id"]==sid]
            if len(matches)!=1:
                raise ValueError("Agent Port release requires exact armed intent")
            record=matches[0]
            intent=record["intent"]
            _validate_agent_port_release(receipt,intent)
            if receipt["version"]==2 and observed_epoch!=receipt["server_epoch"]:
                raise ValueError("Agent Port release requires authenticated current epoch")
            if v24.load_agent_identity(root).get("machine_id")!=intent["owner_id"]:
                raise ValueError("Agent Port release owner changed")
            existing=record.get("release")
            if existing is not None:
                if existing["release_digest"]!=receipt["release_digest"]:
                    raise ValueError("Agent Port release history changed")
                # A repeat must never overwrite a later catalog or revive a row.
                return False
            row=plane.conn.execute("SELECT name,endpoint_port,pending_allocation,delete_pending,pool_class,runtime_verified "
                "FROM agent_remote_services WHERE name=? COLLATE NOCASE",(intent["name"],)).fetchone()
            if row is None or tuple(row)!=(intent["name"],intent["port"],0,0,"normal",0):
                raise ValueError("Agent Port release local endpoint changed")
            pub=receipt["publication"]
            cached=plane.conn.execute("SELECT name,payload FROM agent_object_catalog "
                "WHERE kind='pending-web-publication' AND name=? COLLATE NOCASE",(intent["name"],)).fetchall()
            if len(cached)>1:
                raise ValueError("Agent Port release ambiguous cached FQDN")
            if cached:
                prior=json.loads(cached[0]["payload"],object_pairs_hook=_unique_json)
                epochs={intent["server_epoch"],receipt["server_epoch"]}
                # A same-generation old-epoch cache may only differ in epoch.
                # Never overwrite a newer generation or an unrelated lifetime.
                comparable={**prior,"server_epoch":pub["server_epoch"]}
                if (prior["id"]!=sid or prior["server_epoch"] not in epochs
                        or prior["generation"]>pub["generation"]
                        or prior["generation"]==pub["generation"] and comparable!=pub):
                    raise ValueError("Agent Port release cached FQDN changed")
            plane.conn.execute("DELETE FROM agent_object_catalog WHERE kind='pending-web-publication' AND name=? COLLATE NOCASE",
                (intent["name"],))
            plane.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES(?,?,?,?)",
                ("pending-web-publication",pub["name"],json.dumps(pub,sort_keys=True),utc_now_iso()))
            if plane.conn.execute("DELETE FROM agent_remote_services WHERE name=? COLLATE NOCASE",
                                  (intent["name"],)).rowcount!=1:
                raise ValueError("Agent Port release row changed")
            updated={**record,"release":receipt}
            plane.conn.execute("UPDATE system_meta SET value=? WHERE key=?",
                (json.dumps(updated,sort_keys=True,separators=(",",":")),_PORT_WEB_AGENT_EXECUTION_PREFIX+sid))
            if agent_port_web_executions(plane.conn).get(intent["name"].casefold())!=updated:
                raise ValueError("Agent Port release local guard unconfirmed")
            return True
        return plane.operate("adopt Port release","Same-ID FQDN projection; retain legacy-name suppression",writer)


def agent_port_web_executions(conn):
    """Authoritative sticky local guard, read by renderer and native supervisor."""
    result={}
    for row in conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                            (_PORT_WEB_AGENT_EXECUTION_PREFIX+"*",)):
        record=json.loads(row[1],object_pairs_hook=_unique_json)
        if not isinstance(record,dict) or set(record) not in ({"intent","grant"},{"intent","grant","release"}):
            raise ValueError("invalid local Port retirement execution")
        intent=validate_port_web_retirement_intent(record["intent"])
        _validate_port_web_execution(record["grant"],intent)
        if "release" in record:
            _validate_agent_port_release(record["release"],intent)
        if row[0]!=_PORT_WEB_AGENT_EXECUTION_PREFIX+intent["publication_id"] or intent["name"].casefold() in result:
            raise ValueError("ambiguous local Port retirement execution")
        result[intent["name"].casefold()]=record
    return result


def arm_agent_port_web_execution(plane,intent,grant,*,root=None):
    """Commit suppression before touching runtime files; never clear on failure."""
    import time
    from drlink_control_db import NoOpMutation
    from drlink_v24 import load_agent_identity
    _validate_port_web_execution(grant,intent)
    if not grant["issued_at"]<=int(time.time())<grant["expires_at"]:
        raise ValueError("Port retirement execution expired")
    if load_agent_identity(root).get("machine_id")!=intent["owner_id"]:
        raise ValueError("Port retirement owner changed")
    sid=intent["publication_id"]
    def write():
        stored=_read_port_web_operation(plane,_PORT_WEB_AGENT_RETIRE_PREFIX,sid)
        if stored is None or stored["intent"]!=intent or stored["ack"]["intent_digest"]!=intent["digest"]:
            raise ValueError("local Port retirement intent not stored")
        records=agent_port_web_executions(plane.conn)
        existing=records.get(intent["name"].casefold())
        if existing is not None:
            if existing["intent"]!=intent:
                raise ValueError("local Port retirement execution changed")
            raise NoOpMutation("Port retirement execution already armed")
        # Recheck the original desired service at the durable transition.
        row=plane.conn.execute("SELECT enabled,endpoint_port,pending_allocation,delete_pending,pool_class "
            "FROM agent_remote_services WHERE name=? COLLATE NOCASE",(intent["name"],)).fetchone()
        if row is None or tuple(row)!=(1,intent["port"],0,0,"normal"):
            raise ValueError("local Port retirement endpoint changed")
        import drlink_v24_runtime as runtime
        desired=runtime.build_desired_runtime_services(plane,runtime.load_client_state(root,strict=True),
            root=root,only_name=intent["name"])
        proxy=desired.get(runtime.remote_service_proxy_id(intent["name"]))
        if proxy is None or (proxy["local_ip"],proxy["local_port"],proxy["remote_port"])!=(
                intent["target_host"],intent["target_port"],intent["port"]):
            raise ValueError("local Port retirement target changed")
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
            (_PORT_WEB_AGENT_EXECUTION_PREFIX+sid,json.dumps({"intent":intent,"grant":grant},
                sort_keys=True,separators=(",",":"))))
        return {"entity":{"type":"published-service","id":sid},"operation":"arm-port-retirement"}
    try:
        plane.operate("arm Port retirement","Persist exact local suppression before runtime effect",write)
    except NoOpMutation:
        pass


def _validate_port_web_agent_absence(result,intent):
    if (not isinstance(result,dict) or set(result)!={"version","state","publication_id","intent_digest",
            "invocation","config_sha256","observed_at"}
            or type(result["version"]) is not int or result["version"]!=1
            or result["state"]!="AGENT_PROXY_ABSENT" or result["publication_id"]!=intent["publication_id"]
            or result["intent_digest"]!=intent["digest"]
            or not isinstance(result["invocation"],str) or not re.fullmatch(r"[0-9a-f]{32}",result["invocation"])
            or not isinstance(result["config_sha256"],str) or not re.fullmatch(r"[0-9a-f]{64}",result["config_sha256"])
            or type(result["observed_at"]) is not int):
        raise ValueError("invalid Agent Port retirement absence")
    return result


def acknowledge_port_web_agent_absence(plane,auth,result):
    """Agent observation only. The independent Server proof is still required."""
    import time
    from drlink_control_db import NoOpMutation
    if not isinstance(result,dict) or not isinstance(result.get("publication_id"),str):
        raise ValueError("invalid Agent Port retirement result")
    sid=result["publication_id"]
    def write():
        record=_port_web_execution(plane,sid)
        if record is None or record["intent"]["owner_id"]!=auth.machine_id:
            raise ValueError("Port retirement result not owned")
        _validate_port_web_agent_absence(result,record["intent"])
        if record["result"]==result:
            raise NoOpMutation("Port retirement result unchanged")
        if record["result"] is not None and result["observed_at"]<record["result"]["observed_at"]:
            raise ValueError("stale Port retirement result")
        if not 0<=int(time.time())-result["observed_at"]<=90:
            raise ValueError("Agent Port retirement observation expired")
        # An absence result remains admissible after lease loss, but is never
        # authority to release or automatically reopen the original Port.
        leases,_=_web_relay_leases_locked(plane)
        lease=leases.get(record["intent"]["lease_id"])
        if lease is None or lease["scope"]["enrollment_binding"]!=_relay_management_identity(auth.client):
            raise ValueError("Port retirement result enrollment unavailable")
        record={**record,"result":result}
        plane.conn.execute("UPDATE system_meta SET value=? WHERE key=?",
            (json.dumps(record,sort_keys=True,separators=(",",":")),_PORT_WEB_EXECUTION_PREFIX+sid))
        return {"entity":{"type":"published-service","id":sid},"operation":"observe-agent-proxy-absence","result":result}
    try:
        return plane.operate("observe Agent Port absence","Record Agent proof; no Server absence or release claim",write)["result"]
    except NoOpMutation:
        return result


def review_port_web_rollback(plane,owner_id,name,*,candidate_port=None):
    """Read-only input; exact review is rebuilt by every later operation."""
    from frp_control_locks import acquire_lifecycle_lock,ExclusiveFileLock,registry_lock_path
    from frp_server_config import load_config
    root=Path(plane.root or "/").resolve()
    path=root/"etc/drlink/config.json"
    if plane.conn.in_transaction:
        raise ValueError("Port rollback review requires independent snapshot")
    cfg=load_config(path)
    registry=_port_web_migration_registry(plane,cfg)
    with acquire_lifecycle_lock(root),ExclusiveFileLock(registry_lock_path(root,registry)):
        if load_config(path)!=cfg:
            raise ValueError("Port rollback configuration changed")
        state=_read_port_web_migration_registry(registry)
        plane.conn.execute("BEGIN")
        try:
            review=_review_port_web_rollback_locked(plane,owner_id,name,candidate_port=candidate_port,
                cfg=cfg,state=state)
            if load_config(path)!=cfg or _read_port_web_migration_registry(registry)!=state:
                raise ValueError("Port rollback review authority changed")
            return review
        finally:
            plane._rollback_open_transaction()


def _port_rollback_source_row(plane,owner_id,name):
    row=plane.conn.execute("SELECT p.*,m.destination_name,m.destination_client_id,"
        "m.service_object_id,m.pool_class,m.pending_allocation,m.delete_pending,"
        "o.name AS object_name FROM published_services p "
        "JOIN remote_service_meta m ON m.service_id=p.id JOIN service_objects o ON o.id=m.service_object_id "
        "WHERE p.client_id=? AND p.name=? COLLATE NOCASE AND p.released=0",
        (owner_id,name)).fetchone()
    return row


def _review_port_web_rollback_locked(plane,owner_id,name,*,candidate_port,cfg,state):
    """Existing lifecycle + registry lock and caller-owned SQLite snapshot."""
    from frp_infrastructure_ports import (service_port_range,protected_listen_ports,
        is_tcp_relay_port,coerce_port)
    from drlink_mgmt_sync import (pending_web_service_review,pending_web_destination_review,
        conflicting_remote_service_binding)
    from drlink_upgrade_reconcile import resolve_authoritative_remote_target
    if not plane.conn.in_transaction:
        raise ValueError("Port rollback requires owned transaction")
    if _port_rollback_holds(plane):
        raise ValueError("Port rollback quarantine requires exact recovery")
    row=_port_rollback_source_row(plane,owner_id,name)
    if row is None or row["delete_pending"] or row["pool_class"]!="normal":
        raise ValueError("exact current Port rollback publication unavailable")
    sid=row["id"]
    preparation=_port_web_migrations(plane).get(sid)
    hold=_port_finalization_records(plane).get(sid)
    if (preparation is None)==(hold is None):
        raise ValueError("exact one retained Port transition required")
    if plane.conn.execute("SELECT 1 FROM managed_remote_service_requests "
            "WHERE client_id=? AND name=? COLLATE NOCASE AND status='PENDING'",
            (owner_id,row["name"])).fetchone():
        raise ValueError("pending managed request conflicts with rollback")
    if preparation is not None:
        cutover=_port_web_cutover(plane,sid)
        if cutover is None or cutover["state"]!="LEGACY_FENCED":
            raise ValueError("rollback requires a fenced Port preparation")
        _current_prepared_port_web_migration(plane,preparation,cfg=cfg,state=state)
        source=preparation["review"]["source"]
        original_port=source["port"]
        if candidate_port is not None and (type(candidate_port) is not int or candidate_port!=original_port):
            raise ValueError("fenced rollback retains its original reservation")
        selected_port=original_port
        targets=[r for r in _legacy_port_registration_targets(plane) if r["publication_id"]==sid]
        if len(targets)!=1:
            raise ValueError("exact fenced rollback registration identity unavailable")
        execution=_port_web_execution(plane,sid)
        history={"preparation_digest":preparation["digest"],"cutover_digest":cutover["digest"],
            "execution_digest":None if execution is None else _web_ingress_digest(execution)}
        retired_names=targets[0]["names"]
        phase="LEGACY_FENCED"
        allocation="RETAINED"
    else:
        if (hold["state"]!="RELEASED" or hold["owner_id"]!=owner_id
                or hold["name"]!=row["name"] or row["publication_mode"]!="fqdn"
                or row["public_port"] is not None or row["enabled"]!=0
                or int(row["row_version"])<hold["generation"]):
            raise ValueError("settled RELEASED FQDN rollback required")
        _port_transition_settled_inventory(plane.conn,allow_rollback_review=True)
        original_port=hold["port"]
        selected_port=candidate_port
        history={"release_digest":hold["digest"],"retirement_epoch":hold["server_epoch"],
            "execution_digest":_web_ingress_digest(hold["execution"])}
        retired_names=hold["target"]["names"]
        phase="RELEASED"
        allocation="NEW_RESERVATION_REQUIRED"
        if selected_port is None:
            raise ValueError("RELEASED rollback requires explicit candidate Port review")
        if type(selected_port) is not int:
            raise ValueError("invalid rollback candidate Port")
        lo,hi=service_port_range(cfg)
        if not lo<=selected_port<=hi:
            raise ValueError("rollback candidate outside normal service range")
        used=set()
        for value in state.get("reserved",[]):
            port=coerce_port(value)
            if port is None:
                raise ValueError("invalid registry reservation inventory")
            used.add(port)
        for client in state["clients"].values():
            if not isinstance(client,dict) or not isinstance(client.get("services"),dict):
                raise ValueError("invalid registry service inventory")
            for service in client["services"].values():
                if not isinstance(service,dict):
                    raise ValueError("invalid registry service record")
                port=coerce_port(service.get("remote_port"))
                if port is not None:
                    used.add(port)
        if (selected_port in used or selected_port in protected_listen_ports(cfg)
                or selected_port in web_relay_protected_ports(plane)
                or is_tcp_relay_port(selected_port,cfg)
                or selected_port in {coerce_port(cfg.get(k)) for k in
                    ("allocator_public_port","frp_control_public_port")}
                or plane.conn.execute("SELECT 1 FROM port_reservations WHERE public_port=? AND released=0",
                    (selected_port,)).fetchone()
                or plane.conn.execute("SELECT 1 FROM published_services WHERE public_port=? AND released=0",
                    (selected_port,)).fetchone()):
            raise ValueError("rollback candidate Port already reserved or protected")
        execution=hold["execution"]
    target=resolve_authoritative_remote_target(plane,destination=row["destination_name"],
        owner_client_id=owner_id,service_name=row["object_name"])
    obj=target["service_object"]
    if (obj["type"]!="tcp" or (obj["id"],target["target_host"],target["target_port"],
            target["target_mode"],target.get("destination_client_id"))!=(
            row["service_object_id"],row["target_host"],row["target_port"],
            row["target_mode"],row["destination_client_id"])):
        raise ValueError("rollback current effective selector changed")
    if conflicting_remote_service_binding(plane,owner_id=owner_id,name=row["name"],
            destination=row["destination_name"],service=row["object_name"],
            service_object_id=obj["id"],target=target):
        raise ValueError("duplicate effective rollback binding")
    retirement=None if execution is None else {"intent_digest":execution["intent"]["digest"],
        "result_digest":None if execution["result"] is None else _web_ingress_digest(execution["result"]),
        "grant_expires_at":execution["grant"]["expires_at"]}
    owner_binding=_relay_management_identity(state["clients"].get(owner_id))
    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    if not epoch or not epoch[0]:
        raise ValueError("Server epoch unavailable")
    # Future compensation must use a new generation-scoped proxy identity.
    # Derive it from the same authoritative owner/publication and epoch;
    # never restore a historical registration name from a backup.
    from drlink_runtime_policy import expected_proxy_name,build_proxy_map
    owner=plane.conn.execute("SELECT hostname FROM clients WHERE id=?",(owner_id,)).fetchone()
    if owner is None:
        raise ValueError("Port rollback owner unavailable")
    candidate_id=_port_rollback_proxy_id(owner_id,sid,epoch[0],int(row["row_version"])+1)
    candidate_name=expected_proxy_name(owner["hostname"] or "",owner_id,candidate_id)
    historical={name for item in _port_finalization_records(plane).values() for name in item["target"]["names"]}
    historical.update(name for item in _legacy_port_registration_targets(plane) for name in item["names"])
    if candidate_name in historical or candidate_name in build_proxy_map(plane) or candidate_name in retired_names:
        raise ValueError("Port rollback candidate proxy identity already retained")
    for mid,client in state["clients"].items():
        if not isinstance(client,dict) or not isinstance(client.get("services"),dict):
            raise ValueError("invalid registry service inventory")
        for key in client["services"]:
            if ((mid==owner_id and str(key).casefold()==candidate_id)
                    or expected_proxy_name(client.get("hostname") or "",mid,key)==candidate_name):
                raise ValueError("Port rollback candidate proxy identity already registered")
    frontend=existing_web_frontend_review(plane,cfg,reserved_ports=(selected_port,))
    plan=plan_pending_web_ingress(plane)
    review={"version":1,"state":"REVIEW_ONLY","activation":"NOT_ACTIVE","phase":phase,
        "owner_id":owner_id,"publication_id":sid,"name":row["name"],
        "generation":int(row["row_version"]),"server_epoch":epoch[0],
        "revision":plane.current_revision(),"history":history,
        "source_digest":_web_ingress_digest(dict(row)),
        "config_digest":_web_ingress_digest(cfg),"registry_digest":_web_ingress_digest(state),
        "enrollment_binding":owner_binding,"frontend_digest":_web_ingress_digest(frontend),
        "plan_digest":plan["digest"],
        "selector":{"service":pending_web_service_review(obj),
            "destination":pending_web_destination_review(plane,owner_id,row["destination_name"],resolved=target)},
        "original_port":original_port,"candidate_port":selected_port,
        "candidate_proxy_id":candidate_id,"candidate_proxy_name":candidate_name,
        "allocation":allocation,"retired_names":retired_names,
        "agent_execution_retained":execution is not None,"retirement":retirement,
        "blockers":["REVIEWED_ROLLBACK_INTENT_REQUIRED","CURRENT_NATIVE_PROOF_REQUIRED",
            "ENROLLED_AGENT_COMPENSATION_REQUIRED"]+
            (["NEW_ALLOCATOR_RESERVATION_REQUIRED"] if phase=="RELEASED" else [])}
    review["digest"]=_web_ingress_digest(review)
    return review


_PORT_WEB_ROLLBACK_PREFIX="port_web_rollback:"
_PORT_WEB_AGENT_ROLLBACK_PREFIX="port_web_agent_rollback:"
_PORT_WEB_ROLLBACK_TTL=600


def _port_rollback_proxy_id(owner_id,sid,epoch,generation):
    """32-character service-id namespace; collision checks remain mandatory."""
    return "rs-rb-"+_web_ingress_digest({"owner_id":owner_id,"publication_id":sid,
        "server_epoch":epoch,"generation":generation})[:26]


def _port_rollback_intent(review,issued_at,nonce):
    retirement=review["retirement"] or {}
    intent={"version":1,"state":"PREPARE_ROLLBACK","activation":"NOT_ACTIVE",
        **{k:review[k] for k in ("owner_id","publication_id","name","generation",
            "server_epoch","phase","original_port","candidate_port","candidate_proxy_id","candidate_proxy_name")},
        "next_generation":review["generation"]+1,"review_digest":review["digest"],
        "retirement_intent_digest":retirement.get("intent_digest"),
        "retirement_result_digest":retirement.get("result_digest"),
        "release_digest":review["history"].get("release_digest"),
        "issued_at":issued_at,"expires_at":issued_at+_PORT_WEB_ROLLBACK_TTL,"nonce":nonce}
    intent["digest"]=_web_ingress_digest(intent)
    return _validate_port_rollback_intent(intent)


def _validate_port_rollback_intent(intent):
    fields={"version","state","activation","owner_id","publication_id","name","generation",
        "server_epoch","phase","original_port","candidate_port","candidate_proxy_id","candidate_proxy_name",
        "next_generation","review_digest",
        "retirement_intent_digest","retirement_result_digest","release_digest",
        "issued_at","expires_at","nonce","digest"}
    def digest(value):
        return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{64}",value)
    if (not isinstance(intent,dict) or set(intent)!=fields
            or type(intent["version"]) is not int or intent["version"]!=1
            or intent["state"]!="PREPARE_ROLLBACK" or intent["activation"]!="NOT_ACTIVE"
            or not all(isinstance(intent[k],str) and 0<len(intent[k])<=256 for k in
                ("owner_id","publication_id","name","server_epoch"))
            or not re.fullmatch(r"[0-9a-f]{32}",intent["owner_id"])
            or not isinstance(intent["nonce"],str) or not re.fullmatch(r"[0-9a-f]{32}",intent["nonce"])
            or type(intent["generation"]) is not int or intent["generation"]<1
            or type(intent["next_generation"]) is not int or intent["next_generation"]!=intent["generation"]+1
            or intent["candidate_proxy_id"]!=_port_rollback_proxy_id(intent["owner_id"],intent["publication_id"],
                intent["server_epoch"],intent["next_generation"])
            or not isinstance(intent["candidate_proxy_name"],str)
            or not 1<=len(intent["candidate_proxy_name"])<=256
            or not intent["candidate_proxy_name"].endswith("-"+intent["candidate_proxy_id"])
            or any(type(intent[k]) is not int or not 1<=intent[k]<=65535 for k in
                ("original_port","candidate_port"))
            or not digest(intent["review_digest"])
            or any(intent[k] is not None and not digest(intent[k]) for k in
                ("retirement_intent_digest","retirement_result_digest","release_digest"))
            or (intent["retirement_result_digest"] is not None and intent["retirement_intent_digest"] is None)
            or intent["phase"] not in ("LEGACY_FENCED","RELEASED")
            or (intent["phase"]=="LEGACY_FENCED" and (
                intent["release_digest"] is not None or intent["original_port"]!=intent["candidate_port"]))
            or (intent["phase"]=="RELEASED" and any(intent[k] is None for k in
                ("release_digest","retirement_intent_digest","retirement_result_digest")))
            or type(intent["issued_at"]) is not int or type(intent["expires_at"]) is not int
            or intent["expires_at"]-intent["issued_at"]!=_PORT_WEB_ROLLBACK_TTL
            or intent["digest"]!=_web_ingress_digest({k:v for k,v in intent.items() if k!="digest"})):
        raise ValueError("invalid Port rollback intent")
    return intent


def _validate_port_rollback_ack(ack,intent):
    _validate_port_rollback_intent(intent)
    fields={"version","state","publication_id","intent_digest","server_epoch","generation",
        "local_state","retirement_intent_digest","release_digest","observed_at","digest"}
    if (not isinstance(ack,dict) or set(ack)!=fields
            or type(ack["version"]) is not int or ack["version"]!=1 or ack["state"]!="OBSERVED_NOT_ACTIVE"
            or any(ack[k]!=intent[k] for k in ("publication_id","server_epoch","generation"))
            or type(ack["generation"]) is not int or ack["intent_digest"]!=intent["digest"]
            or type(ack["observed_at"]) is not int
            or not intent["issued_at"]<=ack["observed_at"]<intent["expires_at"]
            or ack["local_state"] not in ("PORT_NOT_ARMED","PORT_ARMED","FQDN_ADOPTED")
            or (ack["local_state"]=="PORT_NOT_ARMED" and (
                intent["phase"]!="LEGACY_FENCED" or intent["retirement_result_digest"] is not None
                or ack["retirement_intent_digest"] is not None or ack["release_digest"] is not None))
            or (ack["local_state"]=="PORT_ARMED" and (
                intent["phase"]!="LEGACY_FENCED" or intent["retirement_intent_digest"] is None
                or ack["retirement_intent_digest"]!=intent["retirement_intent_digest"]
                or ack["release_digest"] is not None))
            or (ack["local_state"]=="FQDN_ADOPTED" and (
                intent["phase"]!="RELEASED" or ack["retirement_intent_digest"]!=intent["retirement_intent_digest"]
                or ack["release_digest"]!=intent["release_digest"]))
            or ack["digest"]!=_web_ingress_digest({k:v for k,v in ack.items() if k!="digest"})):
        raise ValueError("invalid Port rollback observation")
    return ack


def _validate_port_rollback_record(record,sid):
    if (not isinstance(record,dict) or set(record)!={"review","intent","ack"}
            or not isinstance(record["review"],dict)):
        raise ValueError("invalid retained Port rollback request")
    intent=_validate_port_rollback_intent(record["intent"])
    review=record["review"]
    if (intent["publication_id"]!=sid or review.get("digest")!=intent["review_digest"]
            or review["digest"]!=_web_ingress_digest({k:v for k,v in review.items() if k!="digest"})
            or review.get("state")!="REVIEW_ONLY" or review.get("activation")!="NOT_ACTIVE"
            or _port_rollback_intent(review,intent["issued_at"],intent["nonce"])!=intent):
        raise ValueError("retained Port rollback review changed")
    if record["ack"] is not None:
        _validate_port_rollback_ack(record["ack"],intent)
    return record


def _port_rollback_record(plane,sid):
    record=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_PREFIX,sid)
    return None if record is None else _validate_port_rollback_record(record,sid)


def _port_rollback_snapshot(plane,writer,*,write=False):
    """Canonical lifecycle -> registry -> SQLite order for all review CAS."""
    from frp_control_locks import acquire_lifecycle_lock,ExclusiveFileLock,registry_lock_path
    from frp_server_config import load_config
    root=Path(plane.root or "/").resolve()
    path=root/"etc/drlink/config.json"
    if plane.conn.in_transaction:
        raise ValueError("Port rollback requires independent transaction")
    cfg=load_config(path)
    registry=_port_web_migration_registry(plane,cfg)
    with acquire_lifecycle_lock(root),ExclusiveFileLock(registry_lock_path(root,registry)):
        state=_read_port_web_migration_registry(registry)
        def checked():
            if load_config(path)!=cfg:
                raise ValueError("Port rollback configuration changed")
            result=writer(cfg,state)
            if load_config(path)!=cfg or _read_port_web_migration_registry(registry)!=state:
                raise ValueError("Port rollback review authority changed")
            return result
        if write:
            return plane.operate("Port rollback review","Non-executable reviewed rollback coordination",checked)
        plane.conn.execute("BEGIN")
        try:
            return checked()
        finally:
            plane._rollback_open_transaction()


def _assert_port_rollback_current(plane,record,cfg,state,now):
    intent=record["intent"]
    if not intent["issued_at"]<=now<intent["expires_at"]:
        raise ValueError("Port rollback request expired")
    current=_review_port_web_rollback_locked(plane,intent["owner_id"],intent["name"],
        candidate_port=intent["candidate_port"],cfg=cfg,state=state)
    if current!=record["review"]:
        raise ValueError("Port rollback request is stale; review again")
    return current


def request_port_web_rollback(plane,owner_id,name,digest,*,candidate_port=None):
    """Retain a bounded, explicitly reviewed intent; never an execution grant."""
    import time,secrets
    def writer(cfg,state):
        if _port_rollback_holds(plane):
            raise ValueError("Port rollback quarantine requires exact recovery")
        review=_review_port_web_rollback_locked(plane,owner_id,name,candidate_port=candidate_port,
            cfg=cfg,state=state)
        if review["digest"]!=digest:
            raise ValueError("Port rollback review changed")
        sid=review["publication_id"]
        prior=_port_rollback_record(plane,sid)
        now=int(time.time())
        for key,value in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                (_PORT_WEB_ROLLBACK_PREFIX+"*",)):
            other=_validate_port_rollback_record(json.loads(value,object_pairs_hook=_unique_json),
                key[len(_PORT_WEB_ROLLBACK_PREFIX):])
            if other["intent"]["publication_id"]!=sid and now<other["intent"]["expires_at"]:
                raise ValueError("another Port rollback request retained")
        if prior is not None and now<prior["intent"]["expires_at"]:
            if prior["review"]!=review:
                raise ValueError("active Port rollback request retained; cancel explicitly")
            return prior
        record={"review":review,"intent":_port_rollback_intent(review,now,secrets.token_hex(16)),"ack":None}
        _validate_port_rollback_record(record,sid)
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (_PORT_WEB_ROLLBACK_PREFIX+sid,json.dumps(record,sort_keys=True,separators=(",",":"))))
        return record
    return _port_rollback_snapshot(plane,writer,write=True)


def cancel_port_web_rollback(plane,sid,digest):
    """Cancel only non-executable preparation; never touch old history/guards."""
    def writer(cfg,state):
        if sid in _port_rollback_holds(plane):
            raise ValueError("Port rollback reservation retained; ordinary cancellation denied")
        record=_port_rollback_record(plane,sid)
        if record is None or record["intent"]["digest"]!=digest:
            raise ValueError("Port rollback request changed")
        plane.conn.execute("DELETE FROM system_meta WHERE key=?",(_PORT_WEB_ROLLBACK_PREFIX+sid,))
        return {"state":"CANCELLED","activation":"NOT_ACTIVE"}
    return _port_rollback_snapshot(plane,writer,write=True)


def port_rollback_delivery(plane,auth,epoch,ack=None):
    """Authenticated, same-enrollment and same-epoch observation exchange only."""
    import time
    if auth.allocator is None or not isinstance(epoch,str) or not epoch:
        raise ValueError("Port rollback enrolled epoch required")
    def writer(cfg,state):
        binding=_relay_management_identity(auth.client)
        if (auth.allocator.load_registry()!=state
                or _relay_management_identity(state["clients"].get(auth.machine_id))!=binding):
            raise ValueError("Port rollback enrollment changed")
        current=[]
        for key,value in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                (_PORT_WEB_ROLLBACK_PREFIX+"*",)):
            record=_validate_port_rollback_record(json.loads(value,object_pairs_hook=_unique_json),
                key[len(_PORT_WEB_ROLLBACK_PREFIX):])
            intent=record["intent"]
            if (intent["publication_id"] in _port_rollback_holds(plane)
                    or intent["owner_id"]!=auth.machine_id or intent["server_epoch"]!=epoch
                    or record["review"]["enrollment_binding"]!=binding
                    or not intent["issued_at"]<=int(time.time())<intent["expires_at"]):
                continue
            try:
                _assert_port_rollback_current(plane,record,cfg,state,int(time.time()))
            except ValueError:
                continue
            current.append(record)
        if ack is not None:
            if not isinstance(ack,dict):
                raise ValueError("invalid Port rollback observation")
            current=[r for r in current if r["intent"]["publication_id"]==ack.get("publication_id")
                and r["intent"]["digest"]==ack.get("intent_digest")]
            if len(current)!=1:
                raise ValueError("Port rollback observation not owned or stale")
            record=current[0]
            _validate_port_rollback_ack(ack,record["intent"])
            if record["ack"] is not None and record["ack"]!=ack:
                raise ValueError("Port rollback observation changed; request a new review")
            if record["ack"] is None:
                record={**record,"ack":ack}
                plane.conn.execute("UPDATE system_meta SET value=? WHERE key=?",
                    (json.dumps(record,sort_keys=True,separators=(",",":")),
                        _PORT_WEB_ROLLBACK_PREFIX+record["intent"]["publication_id"]))
            return {"port_web_rollback_intent":record["intent"],"port_web_rollback_ack":ack}
        if len(current)!=1:
            return {}
        record=current[0]
        result={"port_web_rollback_intent":record["intent"]}
        if record["ack"] is not None:
            result["port_web_rollback_ack"]=record["ack"]
        return result
    return _port_rollback_snapshot(plane,writer,write=ack is not None)


def observe_port_rollback_candidate_absence(plane,record):
    """Independent native point-in-time absence of candidate Port/old aliases.

    RELEASED uses the new candidate number, not a legitimately reused
    historical Port. No socket reservation or admission permission is created.
    """
    import time
    from frp_control_locks import ExclusiveFileLock
    if Path(plane.root or "/").resolve()!=Path("/") or plane.conn.in_transaction:
        raise ValueError("Port rollback absence requires installed independent observation")
    intent=record["intent"]
    _validate_port_rollback_record(record,intent["publication_id"])
    target={"names":sorted(set(record["review"]["retired_names"])|{intent["candidate_proxy_name"]}),
        "port":intent["candidate_port"]}
    _main_frps_journal_parent()
    with ExclusiveFileLock(_MAIN_FRPS_JOURNAL.with_suffix(".lock"),timeout=2):
        with _open_main_frps_journal() as stream:
            header=_read_main_frps_header(stream)
            identity=_main_frps_native_identity(header)
            try:
                if (_main_frps_registration_pending(stream,target)
                        or not _legacy_port_kernel_empty(target["port"])
                        or not _web_relay_port_unoccupied(target["port"])
                        or not identity.current()
                        or not _legacy_port_kernel_empty(target["port"])
                        or header["config"]!=_main_frps_config_identity()
                        or header["binary"]["file"]!=_main_frps_binary_identity()["file"]
                        or not identity.current()
                        or os.stat(_MAIN_FRPS_JOURNAL,follow_symlinks=False).st_ino!=os.fstat(stream.fileno()).st_ino):
                    raise ValueError("Port rollback candidate native absence not established")
                proof={"version":1,"state":"CANDIDATE_ABSENT_NOT_RESERVED",
                    "intent_digest":intent["digest"],"target_digest":_web_ingress_digest(target),
                    "boot_id":header["boot_id"],"invocation":header["invocation"],
                    "pid":identity.pid,"process_start":identity.start,
                    "config_sha256":header["config"]["sha256"],
                    "binary_sha256":header["binary"]["sha256"],
                    "journal_identity":_main_frps_journal_identity(stream),"observed_at":int(time.time())}
                proof["digest"]=_web_ingress_digest(proof)
                return proof
            finally:
                identity.close()


def _validate_port_rollback_native_proof(record,proof,*,fresh=True):
    import time
    intent=record['intent']
    sid=intent['publication_id']
    target={"names":sorted(set(record["review"]["retired_names"])|{intent["candidate_proxy_name"]}),
        "port":intent["candidate_port"]}
    # Reuse the strict native receipt validator rather than accept arbitrary
    # callback data. This is a read-only probe, not a persisted grant.
    fields={"version","state","intent_digest","target_digest","boot_id","invocation","pid",
        "process_start","config_sha256","binary_sha256","journal_identity","observed_at","digest"}
    if (not isinstance(proof,dict) or set(proof)!=fields
            or proof["state"]!="CANDIDATE_ABSENT_NOT_RESERVED"
            or proof["intent_digest"]!=intent["digest"] or proof["target_digest"]!=_web_ingress_digest(target)
            or proof["digest"]!=_web_ingress_digest({k:v for k,v in proof.items() if k!="digest"})):
        raise ValueError("Port rollback native candidate proof changed")
    compatible={**{k:proof[k] for k in fields-{"digest","state"}},
        "state":"SERVER_ABSENCE_OBSERVED","publication_id":sid,
        "agent_result_digest":intent["retirement_result_digest"]}
    compatible["digest"]=_web_ingress_digest(compatible)
    _validate_main_frps_absence(compatible,sid)
    if fresh and not 0<=int(time.time())-proof["observed_at"]<=10:
        raise ValueError("Port rollback native candidate proof expired")
    return proof


def review_port_rollback_readiness(plane,sid,*,native_current,native_observe=None):
    """Two exact CAS snapshots bracketing fresh native checks; never grants apply.

    Prior observations and even an unexpired request cannot authorize a
    registration. An armed Agent needs independent retirement completion.
    An in-flight old grant must never race compensation.
    """
    import time
    if not callable(native_current):
        raise ValueError("Port rollback requires native owner observation")
    observe=native_observe or observe_port_rollback_candidate_absence
    def read(cfg,state):
        record=_port_rollback_record(plane,sid)
        if record is None:
            raise ValueError("Port rollback request unavailable")
        _assert_port_rollback_current(plane,record,cfg,state,int(time.time()))
        return record
    record=_port_rollback_snapshot(plane,read)
    intent=record["intent"]
    if record["ack"] is None:
        return {"state":"AGENT_OBSERVATION_PENDING","activation":"NOT_ACTIVE"}
    if (record["ack"]["local_state"]=="PORT_NOT_ARMED" or
            intent["retirement_result_digest"] is None):
        return {"state":"AGENT_RETIREMENT_PENDING","activation":"NOT_ACTIVE"}
    # The prior grant may have escaped on the wire before this request.
    if intent["phase"]=="LEGACY_FENCED" and int(time.time())<record["review"]["retirement"]["grant_expires_at"]:
        return {"state":"PRIOR_GRANT_DRAIN_PENDING","activation":"NOT_ACTIVE"}
    if native_current(record) is not True:
        raise ValueError("Port rollback native frontend authority unavailable")
    proof=observe(plane,record)
    _validate_port_rollback_native_proof(record,proof)
    def final(cfg,state):
        if (read(cfg,state)!=record or native_current(record) is not True
                or not 0<=int(time.time())-proof["observed_at"]<=10):
            raise ValueError("Port rollback authority changed after native observation")
        return {"state":"CANDIDATE_OBSERVED_NOT_ACTIVE","activation":"NOT_ACTIVE",
            "intent_digest":intent["digest"],"observation_digest":proof["digest"]}
    return _port_rollback_snapshot(plane,final)


_PORT_WEB_ROLLBACK_HOLD_PREFIX="port_web_rollback_hold:"


def _validate_port_rollback_hold(hold,sid):
    fields={"version","state","request","claim","registry_before","proof","digest"}
    if isinstance(hold,dict) and hold.get("state")=="ABORTING":
        fields.add("abort_proof")
    if (not isinstance(hold,dict) or set(hold)!=fields
            or type(hold["version"]) is not int or hold["version"]!=1
            or hold["state"] not in ("PREPARED","RESERVED","ABORTING")
            or hold["digest"]!=_web_ingress_digest({k:v for k,v in hold.items() if k!="digest"})):
        raise ValueError("invalid Port rollback reservation")
    record=_validate_port_rollback_record(hold["request"],sid)
    intent=record["intent"]
    if (record["ack"] is None or record["ack"]["local_state"] not in ("PORT_ARMED","FQDN_ADOPTED")
            or intent["retirement_result_digest"] is None):
        raise ValueError("Port rollback reservation lacks Agent retirement proof")
    _validate_port_rollback_native_proof(record,hold["proof"],fresh=False)
    if (not intent["issued_at"]<=hold["proof"]["observed_at"]<intent["expires_at"]
            or hold["proof"]["observed_at"]<record["ack"]["observed_at"]
            or (intent["phase"]=="LEGACY_FENCED" and
                hold["proof"]["observed_at"]<record["review"]["retirement"]["grant_expires_at"])):
        raise ValueError("Port rollback reservation historical observation changed")
    if hold["state"]=="ABORTING":
        _validate_port_rollback_native_proof(record,hold["abort_proof"],fresh=False)
        if hold["abort_proof"]["observed_at"]<hold["proof"]["observed_at"]:
            raise ValueError("Port rollback abort observation predates reservation")
    claim=hold["claim"]
    if (not isinstance(claim,dict) or set(claim)!={"public_port","client_id","service_id",
            "service_name","released","created_at"}
            or type(claim["public_port"]) is not int or type(claim["released"]) is not int
            or (claim["public_port"],claim["client_id"],claim["service_id"],claim["service_name"],claim["released"])!=(
                intent["candidate_port"],intent["owner_id"],sid,intent["name"],0)
            or not isinstance(claim["created_at"],str) or not claim["created_at"]):
        raise ValueError("invalid Port rollback SQLite reservation")
    before=hold["registry_before"]
    if not isinstance(before,dict) or set(before)!={"state","service_digest","reserved_count"}:
        raise ValueError("invalid Port rollback registry predecessor")
    if intent["phase"]=="RELEASED":
        if before!={"state":"ABSENT","service_digest":None,"reserved_count":0}:
            raise ValueError("released Port rollback requires fresh reservation")
    elif (before["state"]!="RETAINED" or not isinstance(before["service_digest"],str)
            or not re.fullmatch(r"[0-9a-f]{64}",before["service_digest"])
            or type(before["reserved_count"]) is not int or before["reserved_count"] not in (0,1)):
        raise ValueError("fenced Port rollback requires original registry reservation")
    return hold


_PORT_WEB_ROLLBACK_EFFECT_PREFIX="port_web_rollback_effect:"


def _validate_rollback_correlated_proof(proof,record,*,fresh=True):
    import time
    stage=record["stage"];intent=stage["intent"];grant=record["grant"]
    child=_validate_port_rollback_child_receipt(record["child"],record,fresh=fresh)
    native=grant["native"]
    fields={"version","state","activation","publication_id","grant_digest","stage_digest",
        "run_id","request_id","proxy_name","port","listener","boot_id","invocation",
        "pid","process_start","journal_identity","observed_at","agent_child_digest","digest"}
    if (not isinstance(proof,dict) or set(proof)!=fields or type(proof["version"]) is not int
            or proof["version"]!=1 or proof["state"]!="CANDIDATE_CORRELATED"
            or proof["activation"]!="NOT_ACTIVE" or proof["publication_id"]!=intent["publication_id"]
            or proof["grant_digest"]!=grant["digest"] or proof["stage_digest"]!=stage["digest"]
            or proof["agent_child_digest"]!=_web_ingress_digest(child)
            or proof["run_id"]!=child["observation"]["run_id"]
            or proof["proxy_name"]!=intent["candidate_proxy_name"]
            or type(proof["port"]) is not int or proof["port"]!=intent["candidate_port"]
            or any(proof[k]!=native[k] for k in ("boot_id","invocation","pid","process_start"))
            or not isinstance(proof["request_id"],str) or not proof["request_id"]
            or not isinstance(proof["journal_identity"],list) or len(proof["journal_identity"])!=5
            or any(type(v) is not int or v<0 for v in proof["journal_identity"])
            or proof["journal_identity"][:2]!=native["journal_identity"][:2]
            or proof["journal_identity"][2]<native["journal_identity"][2]
            or type(proof["observed_at"]) is not int
            or not child["observation"]["observed_at"]<=proof["observed_at"]<grant["expires_at"]
            or proof["digest"]!=_web_ingress_digest({k:v for k,v in proof.items() if k!="digest"})):
        raise ValueError("invalid correlated rollback effect proof")
    listener=proof["listener"]
    if (not isinstance(listener,dict) or set(listener)!={"family","address","inode"}
            or listener["family"] not in ("tcp","tcp6")
            or not isinstance(listener["address"],str)
            or not re.fullmatch(r"[0-9A-Fa-f]{8}" if listener["family"]=="tcp" else r"[0-9A-Fa-f]{32}",listener["address"])
            or type(listener["inode"]) is not int or listener["inode"]<=0):
        raise ValueError("invalid correlated rollback listener")
    if fresh and (not 0<=int(time.time())-proof["observed_at"]<5 or time.time()>=grant["expires_at"]):
        raise ValueError("correlated rollback effect proof expired")
    return proof


def _rollback_effect(plane,sid,hold):
    raw=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_EFFECT_PREFIX,sid)
    if raw is None:
        return None
    fields={"version","state","activation","hold_digest","stage_digest","grant_digest",
        "child","proof","prior_service","candidate_service","digest"}
    if (not isinstance(raw,dict) or set(raw)!=fields or type(raw["version"]) is not int
            or raw["version"]!=1 or raw["state"] not in ("APPLYING","REGISTRY_COMMITTED","REVERSING")
            or raw["activation"]!="NOT_ACTIVE" or hold["state"]!="RESERVED"
            or raw["hold_digest"]!=hold["digest"]
            or raw["digest"]!=_web_ingress_digest({k:v for k,v in raw.items() if k!="digest"})):
        raise ValueError("invalid retained rollback effect")
    record=_port_rollback_generation(plane,sid,hold)
    if record is None or "grant" not in record or "child" not in record:
        raise ValueError("rollback effect has no exact generation")
    if (raw["stage_digest"]!=record["stage"]["digest"] or raw["grant_digest"]!=record["grant"]["digest"]
            or {k:v for k,v in raw["child"]["observation"].items() if k!="observed_at"}!=
                {k:v for k,v in record["child"]["observation"].items() if k!="observed_at"}):
        raise ValueError("rollback effect generation changed")
    _validate_rollback_correlated_proof(raw["proof"],{**record,"child":raw["child"]},fresh=False)
    intent=record["stage"]["intent"]
    candidate={**record["stage"]["candidate"]["registry_service"],"name":intent["candidate_proxy_id"]}
    if raw["candidate_service"]!=candidate:
        raise ValueError("rollback effect candidate projection changed")
    prior=raw["prior_service"]
    if intent["phase"]=="RELEASED":
        if prior is not None:
            raise ValueError("rollback effect RELEASED predecessor changed")
    elif not isinstance(prior,dict) or _web_ingress_digest(prior)!=hold["registry_before"]["service_digest"]:
        raise ValueError("rollback effect fenced predecessor changed")
    return raw


def _store_rollback_effect(plane,sid,value):
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (_PORT_WEB_ROLLBACK_EFFECT_PREFIX+sid,json.dumps(value,sort_keys=True,separators=(",",":"))))


def _rollback_effect_state(effect,state):
    result={**effect,"state":state}
    result["digest"]=_web_ingress_digest({k:v for k,v in result.items() if k!="digest"})
    return result


def _rollback_effect_registry_views(hold,effect,state):
    """Exact reversible service projection, never overwrite unrelated rows."""
    from copy import deepcopy
    from drlink_v24_runtime import remote_service_proxy_id
    from frp_infrastructure_ports import coerce_port
    intent=hold["request"]["intent"]
    owner=intent["owner_id"];key=intent["candidate_proxy_id"];port=intent["candidate_port"]
    prior_key=remote_service_proxy_id(intent["name"])
    if key==prior_key:
        raise ValueError("rollback effect proxy identity collision")
    from drlink_runtime_policy import expected_proxy_name
    old=deepcopy(state)
    client=old["clients"][owner]
    if expected_proxy_name(client.get("hostname") or "",owner,key)!=intent["candidate_proxy_name"]:
        raise ValueError("rollback effect candidate hostname changed")
    services=client["services"]
    side="PREDECESSOR"
    if key in services:
        if services[key]!=effect["candidate_service"] or prior_key in services:
            raise ValueError("rollback effect candidate registry changed")
        side="CANDIDATE"
        del services[key]
        if effect["prior_service"] is not None:
            services[prior_key]=deepcopy(effect["prior_service"])
    if _port_rollback_registry_successor(hold,old)!=old or services.get(prior_key)!=effect["prior_service"]:
        raise ValueError("rollback effect predecessor reservation changed")
    successor=deepcopy(old)
    services=successor["clients"][owner]["services"]
    if effect["prior_service"] is not None:
        del services[prior_key]
    services[key]=deepcopy(effect["candidate_service"])
    if side=="CANDIDATE" and successor!=state:
        raise ValueError("rollback effect registry projection ambiguous")
    for mid,client in successor["clients"].items():
        for sid,svc in client["services"].items():
            if (mid,sid)==(owner,key):
                continue
            if (coerce_port(svc.get("remote_port"))==port or
                    expected_proxy_name(client.get("hostname") or "",mid,sid)==intent["candidate_proxy_name"]):
                raise ValueError("rollback effect competing registry identity")
    return old,successor,side


_PORT_WEB_ROLLBACK_ADOPTION_PREFIX="port_web_rollback_adoption:"
_PORT_WEB_AGENT_ROLLBACK_ADOPTION_PREFIX="port_web_agent_rollback_adoption:"
_ROLLBACK_ADOPTION_TTL=60


def _rollback_child_identity(observation):
    return {k:v for k,v in observation.items() if k not in
        ("observed_at","adoption_digest","adoption_expires_at")}


def _validate_rollback_adoption_lease(lease,record,*,effect=None,fresh=False):
    """Bounded continuation of an existing child; never registration authority."""
    import time
    stage=record["stage"];intent=stage["intent"];grant=record["grant"]
    fields={"version","state","activation","owner_id","publication_id","server_epoch","generation",
        "stage_digest","grant_digest","effect_digest","child_identity","native_identity",
        "sequence","previous_digest","issued_at","expires_at","digest"}
    if (not isinstance(lease,dict) or set(lease)!=fields or type(lease["version"]) is not int
            or lease["version"]!=1 or lease["state"]!="RETAIN_EXISTING_CHILD"
            or lease["activation"]!="NOT_ACTIVE"
            or any(lease[k]!=intent[k] for k in ("owner_id","publication_id","server_epoch"))
            or type(lease["generation"]) is not int or lease["generation"]!=intent["next_generation"]
            or lease["stage_digest"]!=stage["digest"] or lease["grant_digest"]!=grant["digest"]
            or any(not isinstance(lease[k],str) or not re.fullmatch(r"[0-9a-f]{64}",lease[k])
                for k in ("effect_digest","child_identity","native_identity"))
            or type(lease["sequence"]) is not int or lease["sequence"]<1
            or (lease["previous_digest"] is not None and
                (not isinstance(lease["previous_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",lease["previous_digest"])))
            or (lease["sequence"]==1)!=(lease["previous_digest"] is None)
            or type(lease["issued_at"]) is not int or type(lease["expires_at"]) is not int
            or not grant["issued_at"]<=lease["issued_at"]<lease["expires_at"]<=stage["expires_at"]
            or lease["expires_at"]-lease["issued_at"]>_ROLLBACK_ADOPTION_TTL
            or lease["sequence"]==1 and lease["issued_at"]>=grant["expires_at"]
            or lease["digest"]!=_web_ingress_digest({k:v for k,v in lease.items() if k!="digest"})):
        raise ValueError("invalid rollback adoption lease")
    if effect is not None and (effect["state"]!="REGISTRY_COMMITTED"
            or lease["effect_digest"]!=effect["digest"]
            or lease["child_identity"]!=_web_ingress_digest(_rollback_child_identity(effect["child"]["observation"]))
            or lease["native_identity"]!=_rollback_adoption_native_identity(effect["proof"])):
        raise ValueError("rollback adoption effect changed")
    if fresh and not lease["issued_at"]<=int(time.time())<lease["expires_at"]:
        raise ValueError("rollback adoption lease expired")
    return lease


def _rollback_adoption_native_identity(proof):
    return _web_ingress_digest({k:proof[k] for k in
        ("run_id","request_id","proxy_name","port","listener","boot_id","invocation","pid","process_start")})


def _rollback_adoption_signature_message(receipt):
    import frp_mgmt_auth as mgmt
    return mgmt.canonical_json({"domain":"drlink.port-rollback.adopted-child.v1",
        "receipt":{k:v for k,v in receipt.items() if k!="signature"}})


def _validate_rollback_adoption_receipt(receipt,lease,record,*,public_key=None,fresh=False):
    import base64,time
    import frp_mgmt_auth as mgmt
    _validate_rollback_adoption_lease(lease,record)
    if (not isinstance(receipt,dict) or set(receipt)!={"lease_digest","observation","signature"}
            or receipt["lease_digest"]!=lease["digest"]):
        raise ValueError("invalid rollback adoption receipt")
    obs=receipt["observation"]
    if not isinstance(obs,dict) or obs.get("adoption_digest")!=lease["digest"] or obs.get("adoption_expires_at")!=lease["expires_at"]:
        raise ValueError("rollback adoption child lease changed")
    identity=_rollback_child_identity(obs)
    # Identity includes all original typed observation fields except time.
    # Compare to the immutable signed child anchor, not an arbitrary process.
    if (set(obs)!=set(identity)|{"observed_at","adoption_digest","adoption_expires_at"}
            or _web_ingress_digest(identity)!=lease["child_identity"]
            or type(obs["observed_at"]) is not int
            or not lease["issued_at"]<=obs["observed_at"]<lease["expires_at"]):
        raise ValueError("rollback adopted child identity changed")
    if fresh and (not 0<=int(time.time())-obs["observed_at"]<5 or time.time()>=lease["expires_at"]):
        raise ValueError("rollback adopted child observation expired")
    sig=receipt["signature"]
    try:
        if not isinstance(sig,str) or not 1<=len(sig)<=160:
            raise ValueError("signature length")
        raw=base64.b64decode(sig,validate=True)
        if not 8<=len(raw)<=80 or base64.b64encode(raw).decode("ascii")!=sig:
            raise ValueError("signature encoding")
    except (ValueError,TypeError) as exc:
        raise ValueError("invalid rollback adoption signature") from exc
    if public_key is not None and not mgmt.verify_signature(public_key,_rollback_adoption_signature_message(receipt),sig):
        raise ValueError("rollback adoption signature rejected")
    return receipt


def _rollback_adoption(plane,sid,hold,effect=None):
    value=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_ADOPTION_PREFIX,sid)
    if value is None:
        return None
    if effect is None:
        effect=_rollback_effect(plane,sid,hold)
    if effect is None or effect["state"]!="REGISTRY_COMMITTED":
        raise ValueError("rollback adoption requires committed disabled registry")
    if not isinstance(value,dict) or set(value)!={"lease","receipt"}:
        raise ValueError("invalid retained rollback adoption")
    record=_port_rollback_generation(plane,sid,hold)
    _validate_rollback_adoption_lease(value["lease"],record,effect=effect)
    if value["receipt"] is not None:
        _validate_rollback_adoption_receipt(value["receipt"],value["lease"],record)
    return value


def _store_rollback_adoption(plane,sid,value):
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (_PORT_WEB_ROLLBACK_ADOPTION_PREFIX+sid,json.dumps(value,sort_keys=True,separators=(",",":"))))


def _new_rollback_adoption_lease(record,effect,previous,proof):
    import time
    now=int(time.time());stage=record["stage"];intent=stage["intent"];grant=record["grant"]
    prior=previous["lease"] if previous else None
    if _rollback_adoption_native_identity(proof)!=_rollback_adoption_native_identity(effect["proof"]):
        raise ValueError("rollback adoption native identity changed")
    if prior is not None and (previous["receipt"] is None or now>=prior["expires_at"]):
        raise ValueError("rollback adoption prior lease not acknowledged or expired")
    lease={"version":1,"state":"RETAIN_EXISTING_CHILD","activation":"NOT_ACTIVE",
        **{k:intent[k] for k in ("owner_id","publication_id","server_epoch")},
        "generation":intent["next_generation"],"stage_digest":stage["digest"],"grant_digest":grant["digest"],
        "effect_digest":effect["digest"],"child_identity":_web_ingress_digest(_rollback_child_identity(effect["child"]["observation"])),
        "native_identity":_rollback_adoption_native_identity(proof),
        "sequence":prior["sequence"]+1 if prior else 1,"previous_digest":prior["digest"] if prior else None,
        "issued_at":now,"expires_at":min(now+_ROLLBACK_ADOPTION_TTL,stage["expires_at"])}
    if lease["expires_at"]<=(prior["expires_at"] if prior else grant["expires_at"]):
        raise ValueError("rollback adoption cannot extend current bounded deadline")
    lease["digest"]=_web_ingress_digest(lease)
    return _validate_rollback_adoption_lease(lease,record,effect=effect,fresh=True)


def _validate_rollback_adopted_native_proof(proof,record,effect,adoption,*,public_key,fresh=True):
    """Fresh, exact continuation observation; no new registration authority."""
    import time
    lease=adoption["lease"]
    receipt=adoption["receipt"]
    _validate_rollback_adoption_lease(lease,record,effect=effect,fresh=fresh)
    _validate_rollback_adoption_receipt(receipt,lease,record,public_key=public_key,fresh=fresh)
    baseline=effect["proof"]
    if (not isinstance(proof,dict) or set(proof)!=set(baseline)|{"adoption_digest"}
            or proof["state"]!="ADOPTED_CHILD_CORRELATED"
            or proof["adoption_digest"]!=lease["digest"]
            or proof["agent_child_digest"]!=_web_ingress_digest(receipt)
            or proof["digest"]!=_web_ingress_digest({k:v for k,v in proof.items() if k!="digest"})
            or type(proof["observed_at"]) is not int
            or not receipt["observation"]["observed_at"]<=proof["observed_at"]<lease["expires_at"]
            or fresh and not 0<=int(time.time())-proof["observed_at"]<5
            or not isinstance(proof["journal_identity"],list) or len(proof["journal_identity"])!=5
            or any(type(v) is not int or v<0 for v in proof["journal_identity"])
            or proof["journal_identity"][:2]!=baseline["journal_identity"][:2]
            or proof["journal_identity"][2]<baseline["journal_identity"][2]
            or any(proof[k]!=baseline[k] for k in baseline if k not in
                ("state","agent_child_digest","observed_at","journal_identity","digest"))):
        raise ValueError("rollback adopted native proof changed")
    return proof


def _project_rollback_frontend_cohort(sid,prior,successor,records):
    """Exact route subtraction, never alter signed wire scope or release ports.

    A retained lane keeps its original private ports and material. A lane
    with no surviving routes must be independently drained and reaped; it
    cannot be represented as an invalid empty serving scope.
    """
    import time
    from copy import deepcopy
    before={r["id"]:r for r in prior["routes"]}
    after={r["id"]:r for r in successor["routes"]}
    if (len(before)!=len(prior["routes"]) or len(after)!=len(successor["routes"])
            or sid not in before or set(after)!=set(before)-{sid}
            or any(after[k]!=before[k] for k in after)
            or prior["server_epoch"]!=successor["server_epoch"]):
        raise ValueError("rollback successor changed unrelated route authority")
    if not records:
        return {"mode":"COLD","cohort":{},"prior_bindings":{},"successor_bindings":{},"lanes":{}}
    bindings={};cohort={};lanes={};scopes={}
    owners=set()
    for lid,lease in sorted(records.items()):
        scope=_web_relay_effective_scope(lease)
        if (lease["lease_id"]!=lid or lease["phase"]!="RESERVED"
                or "rollback_publication_authority" in lease
                or _web_relay_role(records,lease)!="SERVING" or "runtime_claim" not in lease
                or "direct_ingress" in lease or scope["owner_id"] in owners
                or scope["server_epoch"]!=prior["server_epoch"] or scope["plan_digest"]!=prior["digest"]
                or not lease["created_at"]<=int(time.time())<web_relay_operational_deadline(lease)):
            raise ValueError("rollback cutover requires exact settled serving cohort")
        owners.add(scope["owner_id"])
        owned=_web_relay_publication_bindings(lease)
        if set(owned)&set(bindings):
            raise ValueError("rollback cutover duplicate publication binding")
        bindings.update(owned)
        cohort[lid]=_port_finalization_lease_identity(lease)
        scopes[lid]=scope
    validate_web_ingress_relay_bindings(prior,bindings)
    if sid not in bindings:
        raise ValueError("rollback cutover serving target binding unavailable")
    remaining={rid:binding for rid,binding in bindings.items() if rid!=sid}
    if remaining:
        validate_web_ingress_relay_bindings(successor,remaining)
    elif any(r["state"]!="DESIRED_DISABLED" for r in successor["routes"]):
        raise ValueError("rollback cutover successor binding set incomplete")
    for lid,scope in scopes.items():
        lease=records[lid]
        next_scope=deepcopy(scope)
        removed=[r for r in scope["routes"].values() if r["publication_id"]==sid]
        if len(removed)>1:
            raise ValueError("rollback cutover ambiguous target route")
        for route in removed:
            if scope["routes"].get(route["proxy_name"])!=route:
                raise ValueError("rollback cutover target proxy changed")
            del next_scope["routes"][route["proxy_name"]]
        # Never release a listener based only on this detached projection.
        # Wire ports remain quarantined even if the effective scope shrinks.
        wire_ports=sorted(_web_relay_scope_ports(lease["scope"]))
        if next_scope["routes"]:
            next_scope["plan_digest"]=successor["digest"]
            next_scope["digest"]=_web_ingress_digest({k:v for k,v in next_scope.items() if k!="digest"})
            _validate_web_relay_scope(next_scope)
            if not set(_web_relay_scope_ports(next_scope)).issubset(wire_ports):
                raise ValueError("rollback cutover changed private wire ports")
            action="RETAIN"
        else:
            next_scope=None
            action="RETIRE"
        lanes[lid]={"action":action,"wire_scope_digest":lease["scope"]["digest"],
            "effective_scope_digest":scope["digest"],"successor_scope":next_scope,
            "removed_publications":[r["publication_id"] for r in removed],
            "quarantined_wire_ports":wire_ports}
    return {"mode":"LIVE" if remaining else "LIVE_LAST_ROUTE","cohort":cohort,
        "prior_bindings":bindings,"successor_bindings":remaining,"lanes":lanes}


def _project_rollback_publication_sqlite(plane,hold,stage):
    """Project a disabled same-ID Port row and plan; always unwind the savepoint.

    No serving permission is created. Historical operation values are
    identified before temporary removal from the active route inventory.
    Actual publication commit must retain them as immutable retirement history.
    """
    if not plane.conn.in_transaction:
        raise ValueError("rollback publication preview requires owned SQLite snapshot")
    plane.conn.execute("SAVEPOINT rollback_publication_preview")
    try:
        intent=stage["intent"];sid=intent["publication_id"]
        source=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
        meta=plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()
        if (not plane.conn.in_transaction or source is None or meta is None
                or source["row_version"]!=intent["generation"] or source["client_id"]!=intent["owner_id"]
                or source["name"]!=intent["name"] or source["released"] or meta["delete_pending"]):
            raise ValueError("rollback publication source changed")
        candidate=stage["candidate"]["publication"]
        history={}
        if intent["phase"]=="LEGACY_FENCED":
            for prefix in (_PORT_WEB_MIGRATION_PREFIX,_PORT_WEB_CUTOVER_PREFIX,
                    _PORT_WEB_RETIRE_PREFIX,_PORT_WEB_EXECUTION_PREFIX):
                row=plane.conn.execute("SELECT value FROM system_meta WHERE key=?",(prefix+sid,)).fetchone()
                if row is None:
                    raise ValueError("rollback publication history unavailable")
                history[prefix]=_web_ingress_digest(json.loads(row[0],object_pairs_hook=_unique_json))
                if plane.conn.execute("DELETE FROM system_meta WHERE key=?",(prefix+sid,)).rowcount!=1:
                    raise ValueError("rollback publication history changed")
        else:
            history[_PORT_FINALIZATION_HOLD_PREFIX]=intent["release_digest"]
        if plane.conn.execute("UPDATE published_services SET service_type=?,publication_mode='port',"
                "public_port=?,public_hostname=NULL,publication_intent_json=NULL,enabled=0,row_version=? "
                "WHERE id=? AND client_id=? AND name=? AND row_version=? AND released=0",
                (candidate["service_type"],candidate["public_port"],candidate["row_version"],
                 sid,intent["owner_id"],intent["name"],intent["generation"])).rowcount!=1:
            raise ValueError("rollback publication projection changed")
        if plane.conn.execute("UPDATE remote_service_meta SET status='DEGRADED',pending_allocation=0,runtime_verified=0,"
                "reason='Compensating Port generation not qualified.' WHERE service_id=? AND delete_pending=0",
                (sid,)).rowcount!=1:
            raise ValueError("rollback publication metadata changed")
        projected=dict(plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone())
        if any(projected[k]!=v for k,v in candidate.items()):
            raise ValueError("rollback publication projection differs from staged candidate")
        if dict(plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",
                (intent["candidate_port"],)).fetchone())!=hold["claim"]:
            raise ValueError("rollback publication numeric claim changed")
        return (projected,dict(plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()),
                history,plan_pending_web_ingress(plane))

    finally:
        plane.conn.execute("ROLLBACK TO SAVEPOINT rollback_publication_preview")
        plane.conn.execute("RELEASE SAVEPOINT rollback_publication_preview")


def _review_rollback_publication_locked(plane,hold,cfg,state):
    """Detached actual SQL projection and full native Web cohort impact."""
    from copy import deepcopy
    if not plane.conn.in_transaction:
        raise ValueError("rollback publication review requires owned SQLite snapshot")
    _assert_port_rollback_generation_current(plane,hold,cfg,state)
    sid=hold["request"]["intent"]["publication_id"]
    record=_port_rollback_generation(plane,sid,hold)
    effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    if effect is None or effect["state"]!="REGISTRY_COMMITTED" or adoption is None or adoption["receipt"] is None:
        raise ValueError("rollback publication requires adopted disabled candidate")
    lease=adoption["lease"]
    key=state["clients"][hold["request"]["intent"]["owner_id"]]["mgmt_pubkey"]
    _validate_rollback_adoption_lease(lease,record,effect=effect,fresh=True)
    _validate_rollback_adoption_receipt(adoption["receipt"],lease,record,public_key=key,fresh=True)
    if _rollback_effect_registry_views(hold,effect,state)[2]!="CANDIDATE":
        raise ValueError("rollback publication candidate registry missing")
    prior=plan_pending_web_ingress(plane)
    records,_=_web_relay_leases_locked(plane)
    source=dict(plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone())
    source_meta=dict(plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone())
    projected,projected_meta,history,successor=_project_rollback_publication_sqlite(plane,hold,record["stage"])
    successor["revision"]=prior["revision"]+1
    successor["digest"]=_web_ingress_digest({k:v for k,v in successor.items() if k!="digest"})
    # Only the exact original legacy HTTPS authority may disappear from
    # the topology; never reintroduce a fenced legacy SNI on compensation.
    expected=deepcopy(prior["topology"])
    old_host=source["public_hostname"]
    legacy=expected.get("existing_frontend",{}).get("legacy_sni",{})
    if old_host in legacy:
        if legacy[old_host]!=source["public_port"]:
            raise ValueError("rollback publication legacy SNI changed")
        del legacy[old_host]
    actual_hosts=set(successor["topology"]["reserved_authorities"])
    prior_hosts=set(expected["reserved_authorities"])
    if actual_hosts-prior_hosts or prior_hosts-actual_hosts not in (set(),{old_host}):
        raise ValueError("rollback publication changed unrelated reserved authority")
    expected["reserved_authorities"]=sorted(actual_hosts)
    if successor["topology"]!=expected:
        raise ValueError("rollback publication changed unrelated frontend topology")
    projection=_project_rollback_frontend_cohort(sid,prior,successor,records)
    result={"version":1,"state":"REVIEW_ONLY","activation":"NOT_ACTIVE","publication_id":sid,
        "hold_digest":hold["digest"],"effect_digest":effect["digest"],"stage_digest":record["stage"]["digest"],
        "child_identity":lease["child_identity"],"native_identity":lease["native_identity"],
        "prior_publication_digest":_web_ingress_digest(source),"prior_metadata_digest":_web_ingress_digest(source_meta),
        "successor_publication":projected,"successor_metadata":projected_meta,"historical_records":history,
        "prior_plan":prior,"successor_plan":successor,**projection}
    result["digest"]=_web_ingress_digest(result)
    return result


_ROLLBACK_PUBLICATION_CONSENT_FIELDS=frozenset((
    "rollback_review_digest","prior_plan_digest","successor_plan_digest",
    "cohort_digest","lane_digest","binding_digest"))


def valid_rollback_publication_candidate(value):
    return (isinstance(value,dict) and set(value)==_ROLLBACK_PUBLICATION_CONSENT_FIELDS
        and all(isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) for v in value.values())
        and value["prior_plan_digest"]!=value["successor_plan_digest"])


def rollback_publication_candidate(review):
    """Bind the adopted Port child and exact all-owner route subtraction.

    A receipt for Port-to-FQDN finalization cannot authorize the opposite
    transition. No candidate, including a cold one, grants data admission.
    """
    if (not isinstance(review,dict) or type(review.get("version")) is not int
            or review["version"]!=1 or review.get("state")!="REVIEW_ONLY"
            or review.get("activation")!="NOT_ACTIVE"
            or review.get("digest")!=_web_ingress_digest({k:v for k,v in review.items() if k!="digest"})):
        raise ValueError("invalid rollback publication consent review")
    prior=review["prior_plan"];successor=review["successor_plan"]
    cohort=review["cohort"];lanes=review["lanes"]
    mode=review["mode"]
    if (prior["server_epoch"]!=successor["server_epoch"]
            or successor["revision"]!=prior["revision"]+1
            or any(plan["digest"]!=_web_ingress_digest({k:v for k,v in plan.items() if k!="digest"})
                for plan in (prior,successor))
            or not isinstance(cohort,dict) or not isinstance(lanes,dict)
            or set(cohort)!=set(lanes)
            or mode not in ("COLD","LIVE","LIVE_LAST_ROUTE")
            or (mode=="COLD")!= (not cohort)
            or (mode=="LIVE")!=bool(review["successor_bindings"])
            or mode=="COLD" and review["prior_bindings"]):
        raise ValueError("invalid rollback publication consent cohort")
    result={"rollback_review_digest":review["digest"],
        "prior_plan_digest":prior["digest"],"successor_plan_digest":successor["digest"],
        "cohort_digest":_web_ingress_digest(cohort),"lane_digest":_web_ingress_digest(lanes),
        "binding_digest":_web_ingress_digest(review["successor_bindings"])}
    if not valid_rollback_publication_candidate(result):
        raise ValueError("invalid rollback publication consent candidate")
    return result


def assert_rollback_publication_cohort(plane,review,records):
    """Recompute from current SQLite serving records, never trust a cached review."""
    if not plane.conn.in_transaction:
        raise ValueError("rollback publication cohort requires owned SQLite snapshot")
    rollback_publication_candidate(review)
    if plan_pending_web_ingress(plane)!=review["prior_plan"]:
        raise ValueError("rollback publication consent prior plan changed")
    projected=_project_rollback_frontend_cohort(review["publication_id"],
        review["prior_plan"],review["successor_plan"],records)
    if any(review[k]!=v for k,v in projected.items()):
        raise ValueError("rollback publication consent cohort changed")


def assert_rollback_publication_consents(review,consents):
    """Validate exact retained authenticated receipts, not caller-provided grants.

    The native owner must acquire and retain receipts through the signed
    management boundary, then independently re-observe the live cohort.
    Cold reviews have no serving owners; they still require native proof.
    """
    candidate=rollback_publication_candidate(review)
    cohort=review["cohort"]
    if not isinstance(consents,dict) or set(consents)!=set(cohort):
        raise ValueError("rollback publication requires every serving owner consent")
    owners=set()
    for lid,item in consents.items():
        expected={"protocol_version":7,"lease_id":lid,
            "server_epoch":review["prior_plan"]["server_epoch"],
            **cohort[lid],**candidate,"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"}
        expected["digest"]=_web_ingress_digest(expected)
        if (not isinstance(item,dict) or type(item.get("protocol_version")) is not int
                or item!=expected or item["owner_id"] in owners):
            raise ValueError("rollback publication consent does not match exact cohort")
        owners.add(item["owner_id"])
    result={"state":"AUTHORIZED_NOT_ACTIVE" if cohort else "COLD_NO_SERVING_COHORT",
        "activation":"NOT_ACTIVE","candidate":candidate,
        "consent_digests":{lid:consents[lid]["digest"] for lid in sorted(consents)}}
    result["digest"]=_web_ingress_digest(result)
    return result


_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX="port_web_rollback_publication:"
_PORT_WEB_ROLLBACK_RECOVERY_PREFIX="port_web_rollback_recovery:"


def _validate_rollback_cold_frontend_receipt(value):
    """Historical native identity, not reusable evidence of current workers."""
    fields={"frontend_sha256","boot_id","invocation","master_pid","master_start","workers"}
    if (not isinstance(value,dict) or set(value)!=fields
            or not isinstance(value["frontend_sha256"],str)
            or not re.fullmatch(r"[0-9a-f]{64}",value["frontend_sha256"])
            or not isinstance(value["boot_id"],str) or not value["boot_id"]
            or not isinstance(value["invocation"],str) or not value["invocation"]
            or type(value["master_pid"]) is not int or value["master_pid"]<=0
            or not isinstance(value["master_start"],str) or not value["master_start"]):
        raise ValueError("invalid rollback cold frontend identity")
    _validate_web_relay_commit_receipt({"schema_version":1,"intent_digest":value["frontend_sha256"],
        "boot_id":value["boot_id"],"workers":value["workers"]},value["frontend_sha256"])
    return value


def _rollback_publication_preparation(plane,sid,hold):
    """Read a durable non-serving SQL commit; all old guards remain retained.

    No receipt in this ledger is executable after a restart. A later
    dedicated serving/recovery transaction must establish fresh authority.
    """
    value=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX,sid)
    if value is None:
        return None
    if isinstance(value,dict) and value.get("state") in _LAST_ROUTE_STATES:
        return _validate_last_route_publication(plane,sid,hold,value)
    live=isinstance(value,dict) and value.get("state") in ("SQL_PREPARED_LIVE","JOURNAL_CONFIRMED_LIVE")
    fields={"version","state","activation","publication_id","hold_digest","review","native_proof","consent","digest"}
    fields|=({"native_intent","native_commit","predecessor_workers","history_archive","lane_receipts"}
             if live else {"cold_frontend"})
    if live and "released_lanes" in value:
        fields.add("released_lanes")
    if (not isinstance(value,dict) or set(value)!=fields or type(value["version"]) is not int
            or value["version"]!=1 or not live and value["state"]!="SQL_COMMITTED_COLD"
            or value["activation"]!="NOT_ACTIVE" or value["publication_id"]!=sid
            or hold is None or hold["state"]!="RESERVED" or value["hold_digest"]!=hold["digest"]
            or value["digest"]!=_web_ingress_digest({k:v for k,v in value.items() if k!="digest"})):
        raise ValueError("invalid rollback publication preparation")
    intent=hold["request"]["intent"]
    review=value["review"]
    record=_port_rollback_generation(plane,sid,hold)
    effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    if (review["mode"]!=("LIVE" if live else "COLD")
            or not live and intent["phase"]!="RELEASED"
            or review["publication_id"]!=sid or review["hold_digest"]!=hold["digest"]
            or record is None or effect is None or adoption is None or adoption["receipt"] is None
            or review["effect_digest"]!=effect["digest"] or review["stage_digest"]!=record["stage"]["digest"]
            or review["child_identity"]!=adoption["lease"]["child_identity"]
            or review["native_identity"]!=adoption["lease"]["native_identity"]
            or value["consent"]!=assert_rollback_publication_consents(review,
                value["native_intent"]["consents"] if live else {})):
        raise ValueError("rollback publication preparation identity changed")
    _validate_rollback_adopted_native_proof(value["native_proof"],record,effect,adoption,
        public_key=None,fresh=False)
    if live:
        native=value["native_intent"]
        _validate_rollback_publication_native_intent(native,review,native["consents"])
        _validate_rollback_adopted_native_proof(native["native_proof"],record,effect,adoption,
            public_key=None,fresh=False)
        commit=_validate_web_relay_commit_receipt(value["native_commit"],native["digest"])
        workers=_validate_web_relay_commit_receipt(value["predecessor_workers"],native["digest"])
        if (commit["boot_id"]!=value["native_proof"]["boot_id"] or workers["boot_id"]!=commit["boot_id"]
                or {tuple(w) for w in workers["workers"]}&{tuple(w) for w in commit["workers"]}
                or not isinstance(value["lane_receipts"],dict) or set(value["lane_receipts"])!=set(review["cohort"])
                or any(not isinstance(d,str) or not re.fullmatch(r"[0-9a-f]{64}",d)
                       for d in value["lane_receipts"].values())):
            raise ValueError("rollback publication live journal or cohort identity changed")
        if "released_lanes" in value:
            _validate_rollback_released_lanes(value)
    else:
        _validate_rollback_cold_frontend_receipt(value["cold_frontend"])
        if value["cold_frontend"]["boot_id"]!=value["native_proof"]["boot_id"]:
            raise ValueError("rollback publication native boot changed")
    candidate=record["stage"]["candidate"]["publication"]
    if any(review["successor_publication"].get(k)!=v for k,v in candidate.items()):
        raise ValueError("rollback publication prepared projection changed")
    if intent["phase"]=="RELEASED":
        old=_port_finalization_records(plane).get(sid)
        if (old is None or old["state"]!="RELEASED" or old["digest"]!=intent["release_digest"]
                or review["historical_records"]!={_PORT_FINALIZATION_HOLD_PREFIX:old["digest"]}
                or live and value["history_archive"]!={}):
            raise ValueError("rollback publication retirement history changed")
    else:
        archive=value["history_archive"]
        prefixes=(_PORT_WEB_MIGRATION_PREFIX,_PORT_WEB_CUTOVER_PREFIX,
                  _PORT_WEB_RETIRE_PREFIX,_PORT_WEB_EXECUTION_PREFIX)
        if (not live or not isinstance(archive,dict) or set(archive)!=set(prefixes)
                or {k:_web_ingress_digest(v) for k,v in archive.items()}!=review["historical_records"]
                or any(_read_port_web_operation(plane,k,sid) is not None for k in prefixes)
                or {"preparation_digest":archive[_PORT_WEB_MIGRATION_PREFIX]["digest"],
                    "cutover_digest":archive[_PORT_WEB_CUTOVER_PREFIX]["digest"],
                    "execution_digest":_web_ingress_digest(archive[_PORT_WEB_EXECUTION_PREFIX])}
                   !=hold["request"]["review"]["history"]):
            raise ValueError("rollback publication immutable fenced history changed")
    return value


_LAST_ROUTE_STATES=("LAST_ROUTE_DRAINING","LAST_ROUTE_COLD_RETIRED","SQL_COMMITTED_LAST_ROUTE")


def _last_route_lease_identity(lease):
    prior={k:v for k,v in lease.items() if k!="retirement_receipt"}
    return _port_finalization_lease_identity({**prior,"phase":"RESERVED"})


def _validate_last_route_publication(plane,sid,hold,value):
    """Historical all-owner last-route selection; never executable credentials."""
    import drlink_mcp_tls as tls
    fields={"version","state","activation","publication_id","hold_digest","review","native_proof",
        "consent","consents","frontend","cold_frontend","history_archive","retired_leases","digest"}
    if (set(value)!=fields or type(value["version"]) is not int or value["version"]!=2
            or value["state"] not in _LAST_ROUTE_STATES or value["activation"]!="NOT_ACTIVE"
            or value["publication_id"]!=sid or hold is None or hold["state"]!="RESERVED"
            or value["hold_digest"]!=hold["digest"]
            or value["digest"]!=_web_ingress_digest({k:v for k,v in value.items() if k!="digest"})):
        raise ValueError("invalid last-route rollback publication")
    review=value["review"]
    if (review["mode"]!="LIVE_LAST_ROUTE" or review["publication_id"]!=sid or review["hold_digest"]!=hold["digest"]
            or len(review["cohort"])!=1 or review["successor_bindings"]
            or any(l["action"]!="RETIRE" for l in review["lanes"].values())
            or value["consent"]!=assert_rollback_publication_consents(review,value["consents"])):
        raise ValueError("last-route rollback consent changed")
    record=_port_rollback_generation(plane,sid,hold)
    effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    if (record is None or effect is None or adoption is None or adoption["receipt"] is None
            or review["effect_digest"]!=effect["digest"] or review["stage_digest"]!=record["stage"]["digest"]
            or review["child_identity"]!=adoption["lease"]["child_identity"]
            or review["native_identity"]!=adoption["lease"]["native_identity"]
            or any(review["successor_publication"].get(k)!=v for k,v in record["stage"]["candidate"]["publication"].items())):
        raise ValueError("last-route rollback adopted identity changed")
    _validate_rollback_adopted_native_proof(value["native_proof"],record,effect,adoption,public_key=None,fresh=False)
    front=value["frontend"];web=front["web"]
    if (set(front)!={"sha256","web","controls","anchors","resources","workers"}
            or not re.fullmatch(r"[0-9a-f]{64}",front["sha256"])
            or tls._web_frontend_review_digest(web) is None or web["plan_digest"]!=review["prior_plan"]["digest"]
            or web["server_epoch"]!=review["prior_plan"]["server_epoch"]
            or {r["publication_id"] for r in web["routes"]}!=set(review["prior_bindings"])
            or len(web["routes"])!=1 or web["routes"][0]["publication_id"]!=sid
            or {r["lease_id"] for r in front["controls"]}!=set(review["cohort"])):
        raise ValueError("last-route rollback native frontend changed")
    controls=front["controls"]
    tls._relay_frontend_review_digest(controls)
    if front["anchors"] is not None:
        tls._relay_anchor_digest(controls,front["anchors"])
    validate_web_relay_control_routes(controls,public_host=controls[0]["control_host"],
        frontend_port=controls[0]["control_port"],serving_anchors=front["anchors"])
    binding=review["prior_bindings"][sid];route=web["routes"][0]
    lid=route["lease_id"]
    if (lid not in review["cohort"] or route["relay_port"]!=binding["port"]
            or any(route[k]!=binding[k] for k in ("owner_id","generation","proxy_name","selector_digest"))
            or controls[0]["lease_id"]!=lid or controls[0]["owner_id"]!=review["cohort"][lid]["owner_id"]
            or controls[0]["scope_digest"]!=review["cohort"][lid]["scope_digest"]
            or controls[0]["server_epoch"]!=web["server_epoch"]):
        raise ValueError("last-route rollback route/control binding changed")
    resources=front["resources"]
    if (not isinstance(resources,list) or not 1<=len(resources)<=16
            or resources!=sorted(set(resources))
            or any(not re.fullmatch(r"[0-9a-f]{64}",d) for d in resources)):
        raise ValueError("last-route rollback resource inventory changed")
    workers=_rollback_recovery_workers(front["workers"])
    if value["native_proof"]["boot_id"] not in workers:
        raise ValueError("last-route rollback worker inventory changed")
    if value["state"]=="LAST_ROUTE_DRAINING":
        if value["cold_frontend"] is not None:
            raise ValueError("last-route rollback cold proof premature")
    else:
        cold=_validate_rollback_cold_frontend_receipt(value["cold_frontend"])
        if {tuple(w) for w in cold["workers"]}&{tuple(w) for w in workers.get(cold["boot_id"],[])}:
            raise ValueError("last-route rollback reused old worker")
    archive=value["history_archive"]
    if value["state"]!="SQL_COMMITTED_LAST_ROUTE":
        if archive or value["retired_leases"]:
            raise ValueError("last-route rollback commit evidence premature")
    else:
        if hold["request"]["intent"]["phase"]=="LEGACY_FENCED":
            prefixes=(_PORT_WEB_MIGRATION_PREFIX,_PORT_WEB_CUTOVER_PREFIX,_PORT_WEB_RETIRE_PREFIX,_PORT_WEB_EXECUTION_PREFIX)
            if (set(archive)!=set(prefixes)
                    or {k:_web_ingress_digest(v) for k,v in archive.items()}!=review["historical_records"]
                    or any(_read_port_web_operation(plane,k,sid) is not None for k in prefixes)
                    or {"preparation_digest":archive[_PORT_WEB_MIGRATION_PREFIX]["digest"],
                        "cutover_digest":archive[_PORT_WEB_CUTOVER_PREFIX]["digest"],
                        "execution_digest":_web_ingress_digest(archive[_PORT_WEB_EXECUTION_PREFIX])}
                        !=hold["request"]["review"]["history"]):
                raise ValueError("last-route rollback historical archive changed")
        else:
            prior=_port_finalization_records(plane).get(sid)
            if (archive or prior is None or prior["state"]!="RELEASED"
                    or prior["digest"]!=hold["request"]["intent"]["release_digest"]
                    or review["historical_records"]!={_PORT_FINALIZATION_HOLD_PREFIX:prior["digest"]}):
                raise ValueError("last-route rollback RELEASED history changed")
        retired=value["retired_leases"]
        if set(retired)!=set(review["cohort"]):
            raise ValueError("last-route rollback retired cohort changed")
        for lid,lease in retired.items():
            _assert_last_route_retired_lease(review,lid,lease,require_receipt=True)
    return value


def _assert_last_route_retired_lease(review,lid,lease,*,require_receipt=False):
    if (lease["lease_id"]!=lid or lease["phase"]!="RETIRING"
            or _last_route_lease_identity(lease)!=review["cohort"][lid]):
        raise ValueError("last-route rollback retained lease changed")
    if require_receipt:
        receipt=lease.get("retirement_receipt")
        if (not isinstance(receipt,dict) or set(receipt)!={"claim_id","scope_digest","material_digest","direct_digest","retired_at"}
                or receipt["claim_id"]!=lease["runtime_claim"]["claim_id"]
                or receipt["scope_digest"]!=lease["scope"]["digest"]
                or receipt["material_digest"]!=_web_ingress_digest(lease["material_receipt"])
                or receipt["direct_digest"]!=_web_ingress_digest(lease.get("direct_ingress",{}))
                or type(receipt["retired_at"]) is not int or receipt["retired_at"]<lease["runtime_claim"]["claimed_at"]):
            raise ValueError("last-route rollback local retirement receipt missing")


def _last_route_frontend_inventory(journal):
    import drlink_mcp_tls as tls
    if (journal is None or journal["schema_version"]!=3
            or any("rollback_publication_transition" in p for p in tls._retained_web_snapshots(journal))
            or "rollback_publication_transition" in journal):
        raise ValueError("last-route rollback requires exact native Web journal")
    return [journal["resource_record"],*(p["resource_record"] for p in tls._retained_web_snapshots(journal))]


def _write_last_route_selection(plane,hold,cfg,state,review,consents,proof,journal,workers):
    """Fence exact single serving cohort and preserve selection before retirement."""
    import drlink_mcp_tls as tls
    from copy import deepcopy
    if not plane.conn.in_transaction or review["mode"]!="LIVE_LAST_ROUTE":
        raise ValueError("last-route rollback requires owned selected transaction")
    sid=review["publication_id"]
    if (_port_rollback_holds(plane).get(sid)!=hold
            or _rollback_publication_preparation(plane,sid,hold) is not None
            or _review_rollback_publication_locked(plane,hold,cfg,state)!=review
            or journal["resource_phase"]!="ACTIVE" or journal["current_web_review"]["plan_digest"]!=review["prior_plan"]["digest"]):
        raise ValueError("last-route rollback selected predecessor changed")
    records,_=_web_relay_leases_locked(plane)
    assert_rollback_publication_cohort(plane,review,records)
    consent=assert_rollback_publication_consents(review,consents)
    record=_port_rollback_generation(plane,sid,hold);effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    _validate_rollback_adopted_native_proof(proof,record,effect,adoption,
        public_key=state["clients"][hold["request"]["intent"]["owner_id"]]["mgmt_pubkey"])
    snapshots=_last_route_frontend_inventory(journal)
    if (journal["current_reviews"]!=[l["material_receipt"]["control_review"] for l in records.values()]
            or not workers or journal["resource_record"]["boot_id"]!=proof["boot_id"]):
        raise ValueError("last-route rollback current native owner changed")
    historical={}
    for receipt in tls._web_worker_receipts(journal):
        historical.setdefault(receipt["boot_id"],set()).update(tuple(w) for w in receipt["workers"])
    historical.setdefault(proof["boot_id"],set()).update(tuple(w) for w in workers)
    front={"sha256":journal["candidate_sha256"],"web":deepcopy(journal["current_web_review"]),
        "controls":deepcopy(journal["current_reviews"]),"anchors":deepcopy(journal.get("current_serving_anchors")),
        "resources":sorted(p["digest"] for p in snapshots),
        "workers":{b:[list(w) for w in sorted(items)] for b,items in historical.items()}}
    value={"version":2,"state":"LAST_ROUTE_DRAINING","activation":"NOT_ACTIVE","publication_id":sid,
        "hold_digest":hold["digest"],"review":deepcopy(review),"native_proof":deepcopy(proof),
        "consent":consent,"consents":deepcopy(consents),"frontend":front,"cold_frontend":None,
        "history_archive":{},"retired_leases":{}}
    value["digest"]=_web_ingress_digest(value)
    _validate_last_route_publication(plane,sid,hold,value)
    for lease in records.values():
        _web_relay_store_lease(plane,{**lease,"phase":"RETIRING"})
    _store_live_rollback_publication(plane,sid,value)
    if _rollback_publication_preparation(plane,sid,hold)!=value:
        raise ValueError("last-route rollback selection readback changed")
    _web_relay_leases_locked(plane)
    return value


def pending_last_route_publication(plane):
    """At most one existing hold owns an unfinished last-route retirement."""
    matches=[]
    for sid,hold in _port_rollback_holds(plane).items():
        value=_rollback_publication_preparation(plane,sid,hold)
        if value is not None and value["state"] in _LAST_ROUTE_STATES[:2]:
            matches.append((hold,value))
    if len(matches)>1:
        raise ValueError("ambiguous last-route rollback selection")
    return matches[0] if matches else None


def assert_last_route_active_journal(value,journal):
    front=value["frontend"]
    snapshots=_last_route_frontend_inventory(journal)
    if (journal["resource_phase"]!="ACTIVE" or journal["candidate_sha256"]!=front["sha256"]
            or journal["current_web_review"]!=front["web"] or journal["current_reviews"]!=front["controls"]
            or journal.get("current_serving_anchors")!=front["anchors"]
            or sorted(p["digest"] for p in snapshots)!=front["resources"]):
        raise ValueError("last-route rollback selected active journal changed")
    return snapshots


def _assert_last_route_retirement_journal(value,journal):
    front=value["frontend"]
    snapshots=_last_route_frontend_inventory(journal)
    if (journal["resource_phase"]!="RETIRING" or journal["current_reviews"]
            or journal["current_web_review"] is not None
            or journal["previous_sha256"]!=front["sha256"]
            or journal["previous_web_review"]!=front["web"]
            or journal["previous_reviews"]!=front["controls"]
            or journal.get("previous_serving_anchors")!=front["anchors"]
            or sorted(p["digest"] for p in snapshots)!=front["resources"]):
        raise ValueError("last-route rollback retirement journal changed")
    return snapshots


def _write_last_route_cold_retirement(plane,hold,value,journal,identity):
    if not plane.conn.in_transaction or _rollback_publication_preparation(plane,value["publication_id"],hold)!=value:
        raise ValueError("last-route rollback retirement ownership changed")
    _assert_last_route_retirement_journal(value,journal)
    _validate_rollback_cold_frontend_receipt(identity)
    if identity["frontend_sha256"]!=journal["candidate_sha256"]:
        raise ValueError("last-route rollback cold frontend digest changed")
    records,_=_web_relay_leases_locked(plane)
    if set(records)!=set(value["review"]["cohort"]):
        raise ValueError("last-route rollback retirement cohort missing")
    if value["state"]=="LAST_ROUTE_COLD_RETIRED":
        return value
    retired={**value,"state":"LAST_ROUTE_COLD_RETIRED","cold_frontend":identity}
    retired["digest"]=_web_ingress_digest({k:v for k,v in retired.items() if k!="digest"})
    _validate_last_route_publication(plane,value["publication_id"],hold,retired)
    _store_live_rollback_publication(plane,value["publication_id"],retired,previous=value)
    return retired


def record_last_route_cold_retirement(plane,allocator,generation):
    """Called only after actual clean native proof and path retirement, before journal deletion."""
    import drlink_mcp_tls as tls
    from drlink_frpc_supervisor import process_start
    tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
    if generation.base!=Path("/") or Path(plane.root or "/").resolve()!=Path("/") or plane.conn.in_transaction:
        raise ValueError("last-route rollback requires installed retirement owner")
    with allocator.registry_lock():
        selected=pending_last_route_publication(plane)
        if selected is None:
            return None
        hold,value=selected
        journal=tls._read_private_relay_frontend_journal(generation.base)
        snapshots=_assert_last_route_retirement_journal(value,journal)
        def observe():
            identity=_port_cold_frontend_identity(generation,journal["candidate"])
            if (generation.render_candidate([])[0]!=journal["candidate"]
                    or any(process_start(pid)==start for pid,start in value["frontend"]["workers"].get(identity["boot_id"],[]))
                    or not all(tls._web_resource_paths_absent(p) for p in snapshots)
                    or tls._read_web_resource_inventory(generation.base)
                    or tls._read_private_relay_frontend_journal(generation.base)!=journal):
                raise ValueError("last-route rollback cold resource absence unavailable")
            return identity
        identity=observe()
        def writer():
            if observe()!=identity:
                raise ValueError("last-route rollback cold proof changed")
            result=_write_last_route_cold_retirement(plane,hold,value,journal,identity)
            if observe()!=identity or _rollback_publication_preparation(plane,value["publication_id"],hold)!=result:
                raise ValueError("last-route rollback cold proof readback changed")
            return result
        return plane.operate("confirm last Web route retirement","Preserve independent cold proof",writer)


def _write_last_route_publication(plane,hold,value,cfg,state):
    """Only a disabled same-ID Port commit; no historical Grant replay or admission."""
    from copy import deepcopy
    sid=value["publication_id"];review=value["review"]
    if (not plane.conn.in_transaction or value["state"]!="LAST_ROUTE_COLD_RETIRED"
            or _port_rollback_holds(plane).get(sid)!=hold
            or _rollback_publication_preparation(plane,sid,hold)!=value
            or _web_ingress_digest(cfg)!=hold["request"]["review"]["config_digest"]
            or plan_pending_web_ingress(plane)!=review["prior_plan"]):
        raise ValueError("last-route rollback cold selection or plan changed")
    record=_port_rollback_generation(plane,sid,hold);effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    client=state["clients"][hold["request"]["intent"]["owner_id"]]
    if (_rollback_effect_registry_views(hold,effect,state)[2]!="CANDIDATE"
            or _relay_management_identity(client)!=hold["request"]["review"]["enrollment_binding"]):
        raise ValueError("last-route rollback registry or enrollment changed")
    _validate_rollback_adopted_native_proof(value["native_proof"],record,effect,adoption,
        public_key=client["mgmt_pubkey"],fresh=False)
    records,_=_web_relay_leases_locked(plane)
    if set(records)!=set(review["cohort"]):
        raise ValueError("last-route rollback private cohort missing")
    for lid,lease in records.items():
        _assert_last_route_retired_lease(review,lid,lease,require_receipt=True)
    pub=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    meta=plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()
    claim=plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",(hold["claim"]["public_port"],)).fetchone()
    if (pub is None or meta is None or claim is None or dict(claim)!=hold["claim"]
            or _web_ingress_digest(dict(pub))!=review["prior_publication_digest"]
            or _web_ingress_digest(dict(meta))!=review["prior_metadata_digest"]):
        raise ValueError("last-route rollback canonical predecessor changed")
    archive={}
    if hold["request"]["intent"]["phase"]=="LEGACY_FENCED":
        for prefix in (_PORT_WEB_MIGRATION_PREFIX,_PORT_WEB_CUTOVER_PREFIX,_PORT_WEB_RETIRE_PREFIX,_PORT_WEB_EXECUTION_PREFIX):
            old=_read_port_web_operation(plane,prefix,sid)
            if old is None or _web_ingress_digest(old)!=review["historical_records"].get(prefix):
                raise ValueError("last-route rollback fenced history changed")
            archive[prefix]=old
            if plane.conn.execute("DELETE FROM system_meta WHERE key=?",(prefix+sid,)).rowcount!=1:
                raise ValueError("last-route rollback archive CAS changed")
    desired=review["successor_publication"];metadata=review["successor_metadata"]
    if plane.conn.execute("UPDATE published_services SET service_type=?,publication_mode='port',public_port=?,"
            "public_hostname=NULL,publication_intent_json=NULL,enabled=0,row_version=? WHERE id=? AND client_id=? "
            "AND name=? AND row_version=? AND released=0",
            (desired["service_type"],desired["public_port"],desired["row_version"],sid,desired["client_id"],
             desired["name"],desired["row_version"]-1)).rowcount!=1:
        raise ValueError("last-route rollback publication CAS changed")
    if plane.conn.execute("UPDATE remote_service_meta SET status=?,pending_allocation=?,runtime_verified=?,reason=? "
            "WHERE service_id=? AND delete_pending=0",(metadata["status"],metadata["pending_allocation"],
             metadata["runtime_verified"],metadata["reason"],sid)).rowcount!=1:
        raise ValueError("last-route rollback metadata CAS changed")
    committed={**value,"state":"SQL_COMMITTED_LAST_ROUTE","history_archive":archive,"retired_leases":deepcopy(records)}
    committed["digest"]=_web_ingress_digest({k:v for k,v in committed.items() if k!="digest"})
    _store_live_rollback_publication(plane,sid,committed,previous=value)
    _assert_live_rollback_publication_sqlite(plane,hold,committed,records,predict_revision=True)
    return {"entity":{"type":"published-service","id":sid},"state":committed["state"],
        "activation":"NOT_ACTIVE","preparation":committed}


def _validate_rollback_released_lanes(value):
    """Historical exact private lease teardown, not a reusable grant."""
    released=value["released_lanes"]
    review=value["review"]
    if (value["state"]!="JOURNAL_CONFIRMED_LIVE" or value["native_intent"]["version"]!=2
            or not isinstance(released,dict) or not released
            or not set(released)<=set(review["cohort"])):
        raise ValueError("invalid rollback released lane inventory")
    for lid,lease in released.items():
        lane=_validate_rollback_publication_lease_authority(lease)
        authority=lease["rollback_publication_authority"]
        receipt=lease.get("retirement_receipt")
        if (lease["lease_id"]!=lid or lease["phase"]!="RETIRING"
                or lane["action"]!="RETIRE" or lane!=review["lanes"][lid]
                or authority["state"]!="COMMITTED" or authority["publication_id"]!=value["publication_id"]
                or authority["digest"]!=value["lane_receipts"][lid]
                or authority["native_intent_digest"]!=value["native_intent"]["digest"]
                or authority["native_commit"]!=value["native_commit"]
                or not isinstance(receipt,dict) or set(receipt)!={"claim_id","scope_digest","material_digest","direct_digest","retired_at"}
                or receipt["claim_id"]!=lease["runtime_claim"]["claim_id"]
                or receipt["scope_digest"]!=lease["scope"]["digest"]
                or receipt["material_digest"]!=_web_ingress_digest(lease["material_receipt"])
                or receipt["direct_digest"]!=_web_ingress_digest(lease.get("direct_ingress",{}))
                or type(receipt["retired_at"]) is not int or receipt["retired_at"]<lease["runtime_claim"]["claimed_at"]):
            raise ValueError("rollback released lane identity changed")
    return released


def _archive_rollback_empty_lane(plane,hold,publication,lease):
    """Archive exact independently retired lane in the same release transaction."""
    from copy import deepcopy
    sid=publication["publication_id"];lid=lease["lease_id"]
    if (not plane.conn.in_transaction or _rollback_publication_preparation(plane,sid,hold)!=publication
            or _rollback_publication_recovery(plane,sid,hold) is not None
            or _web_relay_leases_locked(plane)[0].get(lid)!=lease
            or lid in publication.get("released_lanes",{})):
        raise ValueError("rollback empty lane release authority changed")
    updated={**publication,"released_lanes":{**publication.get("released_lanes",{}),lid:deepcopy(lease)}}
    updated["digest"]=_web_ingress_digest({k:v for k,v in updated.items() if k!="digest"})
    _validate_rollback_released_lanes(updated)
    _store_live_rollback_publication(plane,sid,updated,previous=publication)
    if _rollback_publication_preparation(plane,sid,hold)!=updated:
        raise ValueError("rollback empty lane retirement archive readback changed")
    return updated


def _assert_committed_cold_publication_sqlite(plane,hold,prepared,epoch):
    """Post-commit authority uses the successor, never the old FQDN row."""
    sid=hold["request"]["intent"]["publication_id"]
    actual_epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    pub=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    meta=plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()
    claim=plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",
        (hold["claim"]["public_port"],)).fetchone()
    recovery=_rollback_publication_recovery(plane,sid,hold)
    if (prepared.get("state") not in ("SQL_COMMITTED_COLD","SQL_COMMITTED_LAST_ROUTE") and (
                prepared.get("state") not in ("SQL_PREPARED_LIVE","JOURNAL_CONFIRMED_LIVE")
                or recovery is None or recovery["state"]!="COLD_RETIRED"
                or recovery["sql_preparation_digest"]!=prepared["digest"])
            or not plane.conn.in_transaction
            or not isinstance(epoch,str) or not epoch
            or actual_epoch is None or actual_epoch[0]!=epoch
            or _port_rollback_holds(plane).get(sid)!=hold
            or _rollback_publication_preparation(plane,sid,hold)!=prepared
            or pub is None or dict(pub)!=prepared["review"]["successor_publication"]
            or meta is None or dict(meta)!=prepared["review"]["successor_metadata"]
            or claim is None or dict(claim)!=hold["claim"]
            or _web_relay_leases_locked(plane)[0]):
        raise ValueError("rollback committed cold successor or epoch changed")
    return True


def _write_cold_rollback_publication(plane,hold,cfg,state,review,proof,cold_frontend):
    """Canonical same-ID SQL commit, not registration or data admission.

    The native owner supplies independently observed current cold frontend
    and adopted child proof while holding lifecycle and registry ownership.
    Keep the original hold/effect/adoption/tombstones intact, including the
    numeric reservation and both registration/data fences.
    """
    if not plane.conn.in_transaction:
        raise ValueError("rollback publication commit requires owned SQLite transaction")
    sid=hold["request"]["intent"]["publication_id"]
    if (_port_rollback_holds(plane).get(sid)!=hold
            or _rollback_publication_preparation(plane,sid,hold) is not None
            or hold["request"]["intent"]["phase"]!="RELEASED" or review["mode"]!="COLD"):
        raise ValueError("rollback publication commit requires exact uncommitted cold RELEASED owner")
    if _review_rollback_publication_locked(plane,hold,cfg,state)!=review:
        raise ValueError("rollback publication selected review changed")
    consent=assert_rollback_publication_consents(review,{})
    # Desired enablement is independent of canonical serving authority:
    # RELEASED FQDN rows can retain an enabled intent while no native route
    # is installed. Require the exact disabled SQL predecessor and empty
    # live cohort instead; the installed owner independently proves absence.
    target=[r for r in review["prior_plan"]["routes"] if r["id"]==sid]
    if len(target)!=1 or _web_relay_leases_locked(plane)[0]:
        raise ValueError("rollback cold target or cohort changed")
    record=_port_rollback_generation(plane,sid,hold)
    effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    key=state["clients"][hold["request"]["intent"]["owner_id"]]["mgmt_pubkey"]
    _validate_rollback_adopted_native_proof(proof,record,effect,adoption,public_key=key)
    _validate_rollback_cold_frontend_receipt(cold_frontend)
    if cold_frontend["boot_id"]!=proof["boot_id"]:
        raise ValueError("rollback publication native boot changed")
    pub=review["successor_publication"];meta=review["successor_metadata"]
    if plane.conn.execute("UPDATE published_services SET service_type=?,publication_mode='port',"
            "public_port=?,public_hostname=NULL,publication_intent_json=NULL,enabled=0,row_version=? "
            "WHERE id=? AND client_id=? AND name=? AND row_version=? AND released=0 "
            "AND publication_mode='fqdn' AND enabled=0 AND public_port IS NULL",
            (pub["service_type"],pub["public_port"],pub["row_version"],sid,pub["client_id"],
             pub["name"],pub["row_version"]-1)).rowcount!=1:
        raise ValueError("rollback cold publication CAS changed")
    if plane.conn.execute("UPDATE remote_service_meta SET status=?,pending_allocation=?,runtime_verified=?,reason=? "
            "WHERE service_id=? AND delete_pending=0",
            (meta["status"],meta["pending_allocation"],meta["runtime_verified"],meta["reason"],sid)).rowcount!=1:
        raise ValueError("rollback cold publication metadata CAS changed")
    if (dict(plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone())!=pub
            or dict(plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone())!=meta
            or dict(plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",(pub["public_port"],)).fetchone())!=hold["claim"]):
        raise ValueError("rollback cold publication readback differs from review")
    value={"version":1,"state":"SQL_COMMITTED_COLD","activation":"NOT_ACTIVE",
        "publication_id":sid,"hold_digest":hold["digest"],"review":review,
        "native_proof":proof,"cold_frontend":cold_frontend,"consent":consent}
    value["digest"]=_web_ingress_digest(value)
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
        (_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX+sid,json.dumps(value,sort_keys=True,separators=(",",":"))))
    if (_rollback_publication_preparation(plane,sid,hold)!=value
            or _web_relay_leases_locked(plane)[0]):
        raise ValueError("rollback cold publication preparation readback changed")
    actual=plan_pending_web_ingress(plane)
    actual["revision"]+=1
    actual["digest"]=_web_ingress_digest({k:v for k,v in actual.items() if k!="digest"})
    if actual!=review["successor_plan"]:
        raise ValueError("rollback cold publication successor differs from review")
    return {"entity":{"type":"published-service","id":sid},"operation":"prepare-cold-rollback-publication",
        "state":value["state"],"activation":"NOT_ACTIVE","preparation":value}


def _store_live_rollback_publication(plane,sid,value,*,previous=None):
    """CAS one shared receipt; the caller owns the same SQLite transaction."""
    encoded=json.dumps(value,sort_keys=True,separators=(",",":"))
    key=_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX+sid
    if previous is None:
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",(key,encoded))
    elif plane.conn.execute("UPDATE system_meta SET value=? WHERE key=? AND value=?",
            (encoded,key,json.dumps(previous,sort_keys=True,separators=(",",":")))).rowcount!=1:
        raise ValueError("rollback publication shared receipt changed")


def _write_live_rollback_publication(plane,hold,cfg,state,review,consents,*,native_intent,native_commit,
                                     native_proof,native_journal):
    """Atomic disabled Port successor + complete PREPARED Web cohort.

    Called only by the selected installed native owner after independent
    ACTIVE proof. The compensation child still has no data admission.
    """
    if not plane.conn.in_transaction:
        raise ValueError("rollback live publication requires owned SQLite transaction")
    sid=hold["request"]["intent"]["publication_id"]
    intent=hold["request"]["intent"]
    if (_port_rollback_holds(plane).get(sid)!=hold or review["mode"]!="LIVE"
            or _rollback_publication_preparation(plane,sid,hold) is not None
            or _review_rollback_publication_locked(plane,hold,cfg,state)!=review):
        raise ValueError("rollback live publication selected review changed")
    record=_port_rollback_generation(plane,sid,hold)
    effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    key=state["clients"][intent["owner_id"]]["mgmt_pubkey"]
    _validate_rollback_adopted_native_proof(native_proof,record,effect,adoption,public_key=key)
    _validate_rollback_adopted_native_proof(native_intent["native_proof"],record,effect,adoption,
        public_key=key,fresh=False)
    if (native_journal.get("resource_phase")!="ACTIVE"
            or "rollback_publication_commit" in native_journal
            or native_journal.get("rollback_publication_transition")!=native_intent):
        raise ValueError("rollback live publication requires uncommitted exact ACTIVE journal")
    records,_=_web_relay_leases_locked(plane)
    prepared=prepare_rollback_publication_lease_authorities(review,consents,records,
        native_intent=native_intent,native_commit=native_commit)
    # Validate the exact native/worker receipt shape without treating it
    # as a durable commit. Confirmation reads the real committed journal.
    confirm_rollback_publication_lease_authorities(review,consents,prepared,
        native_intent=native_intent,native_commit=native_commit,
        journal={**native_journal,"rollback_publication_commit":native_commit})
    worker=native_journal["worker_predecessor"]
    predecessor_workers={"schema_version":1,"intent_digest":native_intent["digest"],
        "boot_id":worker["boot_id"],"workers":worker["workers"]}
    archive={}
    if intent["phase"]=="LEGACY_FENCED":
        for prefix in (_PORT_WEB_MIGRATION_PREFIX,_PORT_WEB_CUTOVER_PREFIX,
                       _PORT_WEB_RETIRE_PREFIX,_PORT_WEB_EXECUTION_PREFIX):
            value=_read_port_web_operation(plane,prefix,sid)
            if value is None or _web_ingress_digest(value)!=review["historical_records"].get(prefix):
                raise ValueError("rollback live publication fenced history changed")
            archive[prefix]=value
            if plane.conn.execute("DELETE FROM system_meta WHERE key=?",(prefix+sid,)).rowcount!=1:
                raise ValueError("rollback live publication history CAS changed")
    pub=review["successor_publication"];meta=review["successor_metadata"]
    prior=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    prior_meta=plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()
    if (prior is None or prior_meta is None or _web_ingress_digest(dict(prior))!=review["prior_publication_digest"]
            or _web_ingress_digest(dict(prior_meta))!=review["prior_metadata_digest"]):
        raise ValueError("rollback live publication predecessor changed")
    if plane.conn.execute("UPDATE published_services SET service_type=?,publication_mode='port',"
            "public_port=?,public_hostname=NULL,publication_intent_json=NULL,enabled=0,row_version=? "
            "WHERE id=? AND client_id=? AND name=? AND row_version=? AND released=0",
            (pub["service_type"],pub["public_port"],pub["row_version"],sid,pub["client_id"],
             pub["name"],pub["row_version"]-1)).rowcount!=1:
        raise ValueError("rollback live publication CAS changed")
    if plane.conn.execute("UPDATE remote_service_meta SET status=?,pending_allocation=?,runtime_verified=?,reason=? "
            "WHERE service_id=? AND delete_pending=0",
            (meta["status"],meta["pending_allocation"],meta["runtime_verified"],meta["reason"],sid)).rowcount!=1:
        raise ValueError("rollback live publication metadata CAS changed")
    value={"version":1,"state":"SQL_PREPARED_LIVE","activation":"NOT_ACTIVE","publication_id":sid,
        "hold_digest":hold["digest"],"review":review,"native_proof":native_proof,
        "consent":assert_rollback_publication_consents(review,consents),"native_intent":native_intent,
        "native_commit":native_commit,"predecessor_workers":predecessor_workers,"history_archive":archive,
        "lane_receipts":{lid:l["rollback_publication_authority"]["digest"] for lid,l in prepared.items()}}
    value["digest"]=_web_ingress_digest(value)
    _store_live_rollback_publication(plane,sid,value)
    for lease in prepared.values():
        _web_relay_store_lease(plane,lease)
    _assert_live_rollback_publication_sqlite(plane,hold,value,prepared,predict_revision=True)
    return {"entity":{"type":"published-service","id":sid},"operation":"prepare-live-rollback-publication",
        "state":value["state"],"activation":"NOT_ACTIVE","preparation":value,"prepared_leases":prepared}


def _assert_live_rollback_publication_sqlite(plane,hold,value,leases,*,predict_revision=False):
    sid=value["publication_id"];review=value["review"]
    pub=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    meta=plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()
    claim=plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",
                            (hold["claim"]["public_port"],)).fetchone()
    if (not plane.conn.in_transaction or _port_rollback_holds(plane).get(sid)!=hold
            or _rollback_publication_preparation(plane,sid,hold)!=value
            or pub is None or dict(pub)!=review["successor_publication"]
            or meta is None or dict(meta)!=review["successor_metadata"]
            or claim is None or dict(claim)!=hold["claim"]
            or _web_relay_leases_locked(plane)[0]!=leases):
        raise ValueError("rollback live publication durable authority changed")
    actual=plan_pending_web_ingress(plane)
    if predict_revision:
        actual["revision"]+=1
        actual["digest"]=_web_ingress_digest({k:v for k,v in actual.items() if k!="digest"})
    if actual!=review["successor_plan"]:
        raise ValueError("rollback live publication successor differs from review")


def _write_live_rollback_journal_confirmation(plane,hold,value,prepared,*,journal):
    """Distinct transaction: only exact durable native receipt can commit lanes."""
    if (value["state"]!="SQL_PREPARED_LIVE"
            or _rollback_publication_recovery(plane,value["publication_id"],hold) is not None):
        raise ValueError("rollback live publication is not prepared or is quarantined")
    _assert_live_rollback_publication_sqlite(plane,hold,value,prepared)
    native=value["native_intent"]
    committed=confirm_rollback_publication_lease_authorities(value["review"],native["consents"],prepared,
        native_intent=native,native_commit=value["native_commit"],journal=journal)
    if value["predecessor_workers"]!={"schema_version":1,"intent_digest":native["digest"],
            "boot_id":journal["worker_predecessor"]["boot_id"],"workers":journal["worker_predecessor"]["workers"]}:
        raise ValueError("rollback live publication predecessor cohort changed")
    confirmed={**value,"state":"JOURNAL_CONFIRMED_LIVE",
        "lane_receipts":{lid:l["rollback_publication_authority"]["digest"] for lid,l in committed.items()}}
    confirmed["digest"]=_web_ingress_digest({k:v for k,v in confirmed.items() if k!="digest"})
    _store_live_rollback_publication(plane,value["publication_id"],confirmed,previous=value)
    for lease in committed.values():
        _web_relay_store_lease(plane,lease)
    _assert_live_rollback_publication_sqlite(plane,hold,confirmed,committed)
    return {"entity":{"type":"published-service","id":value["publication_id"]},
        "operation":"confirm-live-rollback-publication","preparation":confirmed,"committed_leases":committed}


def _rollback_recovery_workers(value):
    """Historical boot/PID/start identities; never a signal target."""
    if not isinstance(value,dict) or not 1<=len(value)<=8:
        raise ValueError("invalid rollback recovery worker inventory")
    for boot,workers in value.items():
        if (not isinstance(boot,str) or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",boot)
                or boot=="00000000-0000-0000-0000-000000000000"
                or not isinstance(workers,list) or not 1<=len(workers)<=4096
                or any(not isinstance(w,list) or len(w)!=2 or type(w[0]) is not int or w[0]<=1
                    or not isinstance(w[1],str) or not re.fullmatch(r"[0-9]+",w[1]) for w in workers)
                or workers!=sorted(workers) or len({tuple(w) for w in workers})!=len(workers)):
            raise ValueError("invalid rollback recovery worker inventory")
    return value


def _rollback_publication_recovery(plane,sid,hold):
    value=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_RECOVERY_PREFIX,sid)
    if value is None:
        return None
    record=_port_rollback_generation(plane,sid,hold)
    effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    prepared=_rollback_publication_preparation(plane,sid,hold)
    return _validate_rollback_recovery_record(value,sid,hold,record,effect,adoption,prepared)


def _validate_rollback_recovery_record(value,sid,hold,record,effect,adoption,prepared):
    fields={"version","state","activation","publication_id","hold_digest","native_intent",
        "sql_preparation_digest","journal_commit","resource_digests","workers","cold_frontend","digest"}
    if (not isinstance(value,dict) or set(value)!=fields or type(value["version"]) is not int
            or value["version"]!=1 or value["state"] not in ("QUARANTINED","COLD_RETIRED")
            or value["activation"]!="NOT_ACTIVE" or value["publication_id"]!=sid
            or hold is None or hold["state"]!="RESERVED" or value["hold_digest"]!=hold["digest"]
            or value["digest"]!=_web_ingress_digest({k:v for k,v in value.items() if k!="digest"})):
        raise ValueError("invalid rollback frontend recovery record")
    native=value["native_intent"];review=native["review"]
    _validate_rollback_publication_native_intent(native,review,native["consents"])
    if (review["publication_id"]!=sid or review["hold_digest"]!=hold["digest"]
            or record is None or effect is None or adoption is None or adoption["receipt"] is None
            or review["stage_digest"]!=record["stage"]["digest"] or review["effect_digest"]!=effect["digest"]
            or review["native_identity"]!=adoption["lease"]["native_identity"]
            or review["child_identity"]!=adoption["lease"]["child_identity"]):
        raise ValueError("rollback frontend recovery hold changed")
    _validate_rollback_adopted_native_proof(native["native_proof"],record,effect,adoption,
        public_key=None,fresh=False)
    if (value["sql_preparation_digest"]!=(prepared["digest"] if prepared else None)
            or prepared is not None and (prepared["state"] not in ("SQL_PREPARED_LIVE","JOURNAL_CONFIRMED_LIVE")
                or prepared["native_intent"]!=native)
            or value["journal_commit"] is not None and (prepared is None
                or value["journal_commit"]!=prepared["native_commit"])
            or prepared is not None and prepared["state"]=="JOURNAL_CONFIRMED_LIVE"
                and value["journal_commit"]!=prepared["native_commit"]):
        raise ValueError("rollback frontend recovery SQL or journal authority changed")
    resources=value["resource_digests"]
    if (not isinstance(resources,list) or not 2<=len(resources)<=16
            or any(not isinstance(d,str) or not re.fullmatch(r"[0-9a-f]{64}",d) for d in resources)
            or resources!=sorted(set(resources))
            or not {native["resource_digest"],native["predecessor_resource_digest"]}<=set(resources)):
        raise ValueError("rollback frontend recovery resource identity changed")
    workers=_rollback_recovery_workers(value["workers"])
    boot=native["native_proof"]["boot_id"]
    if boot not in workers:
        raise ValueError("rollback frontend recovery predecessor workers missing")
    if prepared is not None:
        required={tuple(w) for r in (prepared["native_commit"],prepared["predecessor_workers"]) for w in r["workers"]}
        if not required<={tuple(w) for w in workers[boot]}:
            raise ValueError("rollback frontend recovery SQL worker evidence missing")
    if value["state"]=="QUARANTINED":
        if value["cold_frontend"] is not None:
            raise ValueError("rollback recovery retirement proof premature")
    else:
        cold=_validate_rollback_cold_frontend_receipt(value["cold_frontend"])
        if {tuple(w) for w in cold["workers"]}&{tuple(w) for w in workers.get(cold["boot_id"],[])}:
            raise ValueError("rollback recovery reused a retired worker")
    return value


_PORT_WEB_ROLLBACK_WITHDRAWING_PREFIX="port_web_rollback_withdrawing:"
_PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX="port_web_rollback_withdrawn:"


def _validate_interrupted_rollback_withdrawal(value,sid,*,terminal=False):
    """Audit history only; never grant registration or replay a native intent."""
    fields={"version","state","activation","hold","generation","effect","adoption",
            "recovery","epoch","cold_frontend","absence","digest"}
    if terminal:
        fields|={"final_epoch","final_absence"}
    if (not isinstance(value,dict) or set(value)!=fields or type(value["version"]) is not int
            or value["version"]!=1 or value["state"]!=("WITHDRAWN" if terminal else "WITHDRAWING")
            or value["activation"]!="NOT_ACTIVE"
            or value["digest"]!=_web_ingress_digest({k:v for k,v in value.items() if k!="digest"})
            or not isinstance(value["epoch"],str) or not value["epoch"]):
        raise ValueError("invalid interrupted rollback withdrawal history")
    hold=_validate_port_rollback_hold(value["hold"],sid)
    record=value["generation"];effect=value["effect"];adoption=value["adoption"]
    if (hold["state"]!="RESERVED" or not isinstance(record,dict)
            or set(record)!={"stage","ack","grant","child"}):
        raise ValueError("interrupted rollback historical generation changed")
    stage=_validate_port_rollback_generation(record["stage"])
    if (stage["intent"]!=hold["request"]["intent"] or stage["reservation_digest"]!=hold["digest"]
            or stage["selector"]!=hold["request"]["review"]["selector"]):
        raise ValueError("interrupted rollback historical reservation changed")
    _validate_port_rollback_generation_ack(record["ack"],stage)
    _validate_port_rollback_registration_grant(record["grant"],record,hold)
    _validate_port_rollback_child_receipt(record["child"],record)
    effect_fields={"version","state","activation","hold_digest","stage_digest","grant_digest",
        "child","proof","prior_service","candidate_service","digest"}
    if (not isinstance(effect,dict) or set(effect)!=effect_fields
            or effect["version"]!=1 or effect["state"]!="REGISTRY_COMMITTED"
            or effect["activation"]!="NOT_ACTIVE" or effect["hold_digest"]!=hold["digest"]
            or effect["stage_digest"]!=stage["digest"] or effect["grant_digest"]!=record["grant"]["digest"]
            or effect["digest"]!=_web_ingress_digest({k:v for k,v in effect.items() if k!="digest"})):
        raise ValueError("interrupted rollback historical registry effect changed")
    _validate_rollback_correlated_proof(effect["proof"],{**record,"child":effect["child"]},fresh=False)
    if (effect["candidate_service"]!={**stage["candidate"]["registry_service"],"name":stage["intent"]["candidate_proxy_id"]}
            or {k:v for k,v in effect["child"]["observation"].items() if k!="observed_at"}!=
                {k:v for k,v in record["child"]["observation"].items() if k!="observed_at"}
            or (stage["intent"]["phase"]=="RELEASED" and effect["prior_service"] is not None)
            or (stage["intent"]["phase"]=="LEGACY_FENCED" and
                _web_ingress_digest(effect["prior_service"])!=hold["registry_before"]["service_digest"])):
        raise ValueError("interrupted rollback historical registry projection changed")
    recovery=_validate_rollback_recovery_record(value["recovery"],sid,hold,record,effect,adoption,None)
    cold=_validate_rollback_cold_frontend_receipt(value["cold_frontend"])
    absence=_validate_port_rollback_native_proof(hold["request"],value["absence"],fresh=False)
    deadline=max(record["grant"]["expires_at"],adoption["lease"]["expires_at"])
    if (recovery["state"]!="COLD_RETIRED" or absence["boot_id"]!=cold["boot_id"]
            or absence["observed_at"]<deadline
            or {tuple(w) for w in cold["workers"]}&{tuple(w) for w in recovery["workers"].get(cold["boot_id"],[])}):
        raise ValueError("interrupted rollback historical retirement changed")
    if terminal:
        final=_validate_port_rollback_native_proof(hold["request"],value["final_absence"],fresh=False)
        if (not isinstance(value["final_epoch"],str) or not value["final_epoch"]
                or final["observed_at"]<absence["observed_at"]):
            raise ValueError("interrupted rollback final absence changed")
    return value


def interrupted_rollback_withdrawal_history(plane,digest):
    value=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX,digest)
    if value is None:
        return None
    if not isinstance(value,dict) or not isinstance(value.get("hold"),dict):
        raise ValueError("invalid interrupted rollback terminal history")
    intent=value["hold"]["request"]["intent"]
    if intent["digest"]!=digest:
        raise ValueError("interrupted rollback withdrawal history key changed")
    return _validate_interrupted_rollback_withdrawal(value,intent["publication_id"],terminal=True)


def _interrupted_rollback_withdrawal(plane,sid,hold):
    value=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_WITHDRAWING_PREFIX,sid)
    if value is None:
        return None
    _validate_interrupted_rollback_withdrawal(value,sid)
    original=value["hold"]
    if (hold is None or hold["request"]!=original["request"] or hold["claim"]!=original["claim"]
            or hold["registry_before"]!=original["registry_before"] or hold["proof"]!=original["proof"]
            or hold["state"] not in ("RESERVED","ABORTING")
            or _port_rollback_generation(plane,sid,hold)!=value["generation"]
            or _rollback_publication_recovery(plane,sid,hold) is not None
            or _rollback_publication_preparation(plane,sid,hold) is not None):
        raise ValueError("interrupted rollback withdrawal authority changed")
    effect=_rollback_effect(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold,effect)
    if (effect not in (None,value["effect"],_rollback_effect_state(value["effect"],"REVERSING"))
            or adoption!=(value["adoption"] if effect==value["effect"] else None)
            or hold["state"]=="ABORTING" and effect is not None):
        raise ValueError("interrupted rollback withdrawal effect changed")
    return value


def _begin_interrupted_rollback_withdrawal(plane,hold,recovery,epoch,cold,absence):
    """Move a retired pre-SQL journal to a non-executable withdrawal ledger.

    The numeric hold is untouched until the existing registry reversal and
    abort CAS complete. Every old receipt is retained before removing the
    active recovery marker; the ledger blocks all new forward effects.
    """
    sid=hold["request"]["intent"]["publication_id"]
    if (not plane.conn.in_transaction or _port_rollback_holds(plane).get(sid)!=hold
            or _rollback_publication_recovery(plane,sid,hold)!=recovery
            or recovery["state"]!="COLD_RETIRED" or recovery["sql_preparation_digest"] is not None
            or _rollback_publication_preparation(plane,sid,hold) is not None
            or _web_relay_leases_locked(plane)[0]
            or plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()[0]!=epoch):
        raise ValueError("interrupted rollback requires retired pre-SQL authority")
    _assert_rollback_recovery_data(plane,hold,recovery)
    _validate_port_rollback_native_proof(hold["request"],absence)
    value={"version":1,"state":"WITHDRAWING","activation":"NOT_ACTIVE","hold":hold,
        "generation":_port_rollback_generation(plane,sid,hold),
        "effect":_rollback_effect(plane,sid,hold),"adoption":_rollback_adoption(plane,sid,hold),
        "recovery":recovery,"epoch":epoch,"cold_frontend":cold,"absence":absence}
    value["digest"]=_web_ingress_digest(value)
    _validate_interrupted_rollback_withdrawal(value,sid)
    if _read_port_web_operation(plane,_PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX,hold["request"]["intent"]["digest"]) is not None:
        raise ValueError("interrupted rollback selection already withdrawn")
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
        (_PORT_WEB_ROLLBACK_WITHDRAWING_PREFIX+sid,json.dumps(value,sort_keys=True,separators=(",",":"))))
    if plane.conn.execute("DELETE FROM system_meta WHERE key=?",
            (_PORT_WEB_ROLLBACK_RECOVERY_PREFIX+sid,)).rowcount!=1:
        raise ValueError("interrupted rollback recovery CAS changed")
    if _interrupted_rollback_withdrawal(plane,sid,hold)!=value:
        raise ValueError("interrupted rollback withdrawal readback changed")
    return value


def _rollback_recovery_snapshots(journal):
    import drlink_mcp_tls as tls
    if (journal is None or journal.get("schema_version")!=3
            or journal.get("rollback_publication_transition") is None
            or any("rollback_publication_transition" in p for p in tls._retained_web_snapshots(journal))):
        raise ValueError("rollback recovery requires exact current reverse journal")
    return [journal["resource_record"],*(p["resource_record"] for p in tls._retained_web_snapshots(journal))]


def _assert_rollback_recovery_data(plane,hold,value):
    """Same disabled successor or unchanged predecessor and numeric claim."""
    sid=value["publication_id"];review=value["native_intent"]["review"]
    pub=plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()
    meta=plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()
    claim=plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",
        (hold["claim"]["public_port"],)).fetchone()
    if pub is None or meta is None or claim is None or dict(claim)!=hold["claim"]:
        raise ValueError("rollback recovery publication or numeric claim changed")
    if value["sql_preparation_digest"] is None:
        if (_web_ingress_digest(dict(pub))!=review["prior_publication_digest"]
                or _web_ingress_digest(dict(meta))!=review["prior_metadata_digest"]):
            raise ValueError("rollback recovery predecessor publication changed")
    elif dict(pub)!=review["successor_publication"] or dict(meta)!=review["successor_metadata"]:
        raise ValueError("rollback recovery disabled successor changed")


def _assert_rollback_recovery_journal(value,journal):
    snapshots=_rollback_recovery_snapshots(journal)
    if (journal["rollback_publication_transition"]!=value["native_intent"]
            or journal.get("rollback_publication_commit")!=value["journal_commit"]
            or sorted(p["digest"] for p in snapshots)!=value["resource_digests"]):
        raise ValueError("rollback recovery retained journal changed")
    return snapshots


def _write_rollback_frontend_quarantine(plane,journal,*,boot_id,running_workers=(),prestart=False):
    """Atomic evidence and RETIRING cohort before rewriting native journal.

    Called under the installed lifecycle/registry lock. A prior-boot receipt
    is history only, and an uncommitted same-boot prestart cannot guess the
    unknown candidate worker cohort.
    """
    import drlink_mcp_tls as tls
    if not plane.conn.in_transaction:
        raise ValueError("rollback frontend quarantine requires owned SQLite transaction")
    snapshots=_rollback_recovery_snapshots(journal)
    native=journal["rollback_publication_transition"];review=native["review"];sid=review["publication_id"]
    _validate_rollback_publication_native_intent(native,review,native["consents"],
        predecessor=journal["web_predecessor"]["resource_record"],snapshot=journal["resource_record"])
    hold=_port_rollback_holds(plane).get(sid)
    if hold is None or hold["digest"]!=review["hold_digest"]:
        raise ValueError("rollback frontend quarantine hold unavailable")
    prior=_rollback_publication_recovery(plane,sid,hold)
    if prior is not None:
        _assert_rollback_recovery_journal(prior,journal)
        _assert_rollback_recovery_data(plane,hold,prior)
        if any(l["phase"]!="RETIRING" for l in _web_relay_leases_locked(plane)[0].values()):
            raise ValueError("rollback recovery cohort no longer quarantined")
        return prior
    if journal["resource_phase"] not in ("APPLYING","ACTIVE"):
        raise ValueError("rollback retirement journal lacks prior durable quarantine")
    prepared=_rollback_publication_preparation(plane,sid,hold)
    commit=journal.get("rollback_publication_commit")
    if prepared is not None and prepared["native_intent"]!=native:
        raise ValueError("rollback recovery native SQL intent changed")
    if commit is not None and (prepared is None or commit!=prepared["native_commit"]):
        raise ValueError("rollback recovery journal commit without exact SQL preparation")
    if prestart and boot_id==native["native_proof"]["boot_id"] and prepared is None:
        raise ValueError("same-boot uncertain rollback requires live native worker observation")
    workers={}
    def add(boot,items):
        if items:
            workers.setdefault(boot,set()).update(tuple(w) for w in items)
    for receipt in tls._web_worker_receipts(journal):
        add(receipt["boot_id"],receipt["workers"])
    if prepared is not None:
        for receipt in (prepared["native_commit"],prepared["predecessor_workers"]):
            add(receipt["boot_id"],receipt["workers"])
    add(boot_id,running_workers)
    value={"version":1,"state":"QUARANTINED","activation":"NOT_ACTIVE","publication_id":sid,
        "hold_digest":hold["digest"],"native_intent":native,
        "sql_preparation_digest":prepared["digest"] if prepared else None,"journal_commit":commit,
        "resource_digests":sorted(p["digest"] for p in snapshots),
        "workers":{b:[list(w) for w in sorted(items)] for b,items in workers.items()},"cold_frontend":None}
    value["digest"]=_web_ingress_digest(value)
    _assert_rollback_recovery_data(plane,hold,value)
    records,_=_web_relay_leases_locked(plane)
    released=set(prepared.get("released_lanes",{})) if prepared else set()
    if set(records)!=set(review["cohort"])-released:
        raise ValueError("rollback recovery serving cohort changed")
    for lid,lease in records.items():
        identity=_port_finalization_lease_identity(lease)
        if any(identity[k]!=review["cohort"][lid][k] for k in ("owner_id","scope_digest","claim_id")):
            raise ValueError("rollback recovery lease identity changed")
        _web_relay_store_lease(plane,{**lease,"phase":"RETIRING"})
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
        (_PORT_WEB_ROLLBACK_RECOVERY_PREFIX+sid,json.dumps(value,sort_keys=True,separators=(",",":"))))
    if _rollback_publication_recovery(plane,sid,hold)!=value or any(
            l["phase"]!="RETIRING" for l in _web_relay_leases_locked(plane)[0].values()):
        raise ValueError("rollback recovery quarantine readback changed")
    return value


def quarantine_rollback_frontend(plane,journal,*,boot_id,running_workers=(),prestart=False):
    return plane.operate("quarantine reverse frontend",
        "Preserve native reverse evidence and retire entire private cohort without serving",
        lambda:_write_rollback_frontend_quarantine(plane,journal,boot_id=boot_id,
            running_workers=running_workers,prestart=prestart))


def _write_rollback_frontend_retired(plane,hold,value,journal,identity):
    """Persist independently proved cold retirement, never commit or replay lanes."""
    if not plane.conn.in_transaction or _rollback_publication_recovery(plane,value["publication_id"],hold)!=value:
        raise ValueError("rollback recovery retirement requires exact durable quarantine")
    _assert_rollback_recovery_journal(value,journal)
    _assert_rollback_recovery_data(plane,hold,value)
    if journal["resource_phase"]!="RETIRING" or journal["current_reviews"] or journal["current_web_review"] is not None:
        raise ValueError("rollback recovery frontend is not retiring")
    _validate_rollback_cold_frontend_receipt(identity)
    if identity["frontend_sha256"]!=journal["candidate_sha256"]:
        raise ValueError("rollback recovery cold frontend digest changed")
    if any(l["phase"]!="RETIRING" for l in _web_relay_leases_locked(plane)[0].values()):
        raise ValueError("rollback recovery private cohort not quarantined")
    if value["state"]=="COLD_RETIRED":
        return value
    retired={**value,"state":"COLD_RETIRED","cold_frontend":identity}
    retired["digest"]=_web_ingress_digest({k:v for k,v in retired.items() if k!="digest"})
    if plane.conn.execute("UPDATE system_meta SET value=? WHERE key=? AND value=?",
        (json.dumps(retired,sort_keys=True,separators=(",",":")),
         _PORT_WEB_ROLLBACK_RECOVERY_PREFIX+value["publication_id"],
         json.dumps(value,sort_keys=True,separators=(",",":")))).rowcount!=1:
        raise ValueError("rollback recovery retirement CAS changed")
    if _rollback_publication_recovery(plane,value["publication_id"],hold)!=retired:
        raise ValueError("rollback recovery retirement readback changed")
    return retired


def record_rollback_frontend_retirement(plane,allocator,generation):
    """Installed-only independent worker, path and clean frontend evidence."""
    import drlink_mcp_tls as tls
    from drlink_frpc_supervisor import process_start
    tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
    if generation.base!=Path("/") or Path(plane.root or "/").resolve()!=Path("/") or plane.conn.in_transaction:
        raise ValueError("rollback frontend retirement requires installed recovery owner")
    with allocator.registry_lock():
        journal=tls._read_private_relay_frontend_journal(generation.base)
        snapshots=_rollback_recovery_snapshots(journal)
        sid=journal["rollback_publication_transition"]["review"]["publication_id"]
        hold=_port_rollback_holds(plane).get(sid)
        value=_rollback_publication_recovery(plane,sid,hold)
        if value is None:
            raise ValueError("rollback frontend retirement lacks durable quarantine")
        _assert_rollback_recovery_journal(value,journal)
        raw=journal["candidate"]
        def observe():
            identity=_port_cold_frontend_identity(generation,raw)
            if (generation.render_candidate([])[0]!=raw
                    or any(process_start(pid)==start for pid,start in value["workers"].get(identity["boot_id"],[]))
                    or not all(tls._web_resource_paths_absent(p) for p in snapshots)
                    or tls._read_web_resource_inventory(generation.base)
                    or tls._read_private_relay_frontend_journal(generation.base)!=journal):
                raise ValueError("rollback frontend retirement absence unavailable")
            return identity
        identity=observe()
        def writer():
            if observe()!=identity:
                raise ValueError("rollback frontend retirement proof changed")
            result=_write_rollback_frontend_retired(plane,hold,value,journal,identity)
            if observe()!=identity:
                raise ValueError("rollback frontend retirement proof changed during commit")
            return result
        return plane.operate("confirm reverse frontend retirement",
            "Retain cold retirement without Port admission or numeric release",writer)


def _rollback_effect_predecessor(plane,hold,state):
    effect=_rollback_effect(plane,hold["request"]["intent"]["publication_id"],hold)
    if effect is None:
        return state
    prior,_,side=_rollback_effect_registry_views(hold,effect,state)
    if effect["state"]=="REGISTRY_COMMITTED" and side!="CANDIDATE":
        raise ValueError("rollback effect committed registry missing")
    return prior


def _port_rollback_holds(plane):
    result={}
    ports=set()
    names=set()
    for key,value in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_HOLD_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_ROLLBACK_HOLD_PREFIX):]
        hold=_validate_port_rollback_hold(json.loads(value,object_pairs_hook=_unique_json),sid)
        intent=hold["request"]["intent"]
        if (sid in result or intent["candidate_port"] in ports or intent["candidate_proxy_name"] in names
                or _port_rollback_record(plane,sid)!=hold["request"]):
            raise ValueError("ambiguous Port rollback reservation")
        result[sid]=hold
        ports.add(intent["candidate_port"])
        names.add(intent["candidate_proxy_name"])
    # A generation is subordinate to the exact existing hold, never a
    # separate authority. Validate linkage even on allocator/FRPS reads.
    for key, in plane.conn.execute("SELECT key FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_GENERATION_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_ROLLBACK_GENERATION_PREFIX):]
        if sid not in result or _port_rollback_generation(plane,sid,result[sid]) is None:
            raise ValueError("orphan Port rollback generation")
    for key, in plane.conn.execute("SELECT key FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_EFFECT_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_ROLLBACK_EFFECT_PREFIX):]
        if sid not in result or _rollback_effect(plane,sid,result[sid]) is None:
            raise ValueError("orphan Port rollback effect")
    for key, in plane.conn.execute("SELECT key FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_ADOPTION_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_ROLLBACK_ADOPTION_PREFIX):]
        if sid not in result or _rollback_adoption(plane,sid,result[sid]) is None:
            raise ValueError("orphan Port rollback adoption")
    for key, in plane.conn.execute("SELECT key FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX):]
        if sid not in result or _rollback_publication_preparation(plane,sid,result[sid]) is None:
            raise ValueError("orphan rollback publication preparation")
    for key, in plane.conn.execute("SELECT key FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_RECOVERY_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_ROLLBACK_RECOVERY_PREFIX):]
        if sid not in result or _rollback_publication_recovery(plane,sid,result[sid]) is None:
            raise ValueError("orphan rollback frontend recovery")
    for key, in plane.conn.execute("SELECT key FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_ROLLBACK_WITHDRAWING_PREFIX+"*",)):
        sid=key[len(_PORT_WEB_ROLLBACK_WITHDRAWING_PREFIX):]
        if sid not in result or _interrupted_rollback_withdrawal(plane,sid,result[sid]) is None:
            raise ValueError("orphan interrupted rollback withdrawal")
    return result


def _pending_fqdn_port_claim_conflicts(plane,sid,owner,name):
    """Serving/read-only exception for the exact reserve-only rollback claim.

    A held number is not a legacy publication. Preserve the existing FQDN
    plan while the reservation transaction is pending, including ABORTING.
    Any extra, foreign or unreceipted SQL claim still invalidates the route.
    Mutation, restore and ordinary cancellation keep their strict guards.
    """
    rows=plane.conn.execute("SELECT * FROM port_reservations WHERE released=0 AND "
        "(service_id=? OR (client_id=? AND service_name=? COLLATE NOCASE))",
        (sid,owner,name)).fetchall()
    if not rows:
        return False
    if len(rows)!=1:
        return True
    hold=_port_rollback_holds(plane).get(sid)
    if hold is None:
        return True
    intent=hold["request"]["intent"]
    old=_port_finalization_records(plane).get(sid)
    return not (intent["phase"]=="RELEASED" and intent["owner_id"]==owner
        and intent["name"]==name and dict(rows[0])==hold["claim"]
        and old is not None and old["state"]=="RELEASED" and old["digest"]==intent["release_digest"])


def port_rollback_candidate_fenced(plane,proxy_name):
    """Registration is never data access; hold dominates any ordinary map."""
    if not isinstance(proxy_name,str) or not re.search(r"-rs-rb-[0-9a-f]{26}$",proxy_name):
        return False
    return any(hold["request"]["intent"]["candidate_proxy_name"]==proxy_name
        for hold in _port_rollback_holds(plane).values())


def port_rollback_quarantined_ports(plane):
    return {h["claim"]["public_port"] for h in _port_rollback_holds(plane).values()}


def read_port_rollback_holds(root):
    import sqlite3
    from contextlib import closing
    from types import SimpleNamespace
    from drlink_control_db import db_path
    path=db_path(root)
    try:
        path.stat()
    except FileNotFoundError:
        return {}
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as conn:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_meta'").fetchone() is None:
            raise ValueError("Port rollback reservation inventory unavailable")
        return _port_rollback_holds(SimpleNamespace(conn=conn))


def _port_rollback_registry_projection(record,state):
    """Exact numeric and name projection. No candidate service is admitted."""
    from frp_infrastructure_ports import coerce_port
    from drlink_runtime_policy import expected_proxy_name
    from drlink_v24_runtime import remote_service_proxy_id
    intent=record["intent"]
    owner,sid,port=intent["owner_id"],intent["publication_id"],intent["candidate_port"]
    if not isinstance(state,dict) or not isinstance(state.get("clients"),dict):
        raise ValueError("Port rollback registry inventory unavailable")
    if _relay_management_identity(state["clients"].get(owner))!=record["review"]["enrollment_binding"]:
        raise ValueError("Port rollback registry enrollment changed")
    matches=[]
    count=0
    reserved=state.get("reserved",[])
    if not isinstance(reserved,list):
        raise ValueError("invalid Port rollback registry reserved list")
    for value in reserved:
        parsed=coerce_port(value)
        if parsed is None:
            raise ValueError("invalid Port rollback registry reservation")
        count+=int(parsed==port)
    if count>1:
        raise ValueError("ambiguous Port rollback registry reservation")
    for mid,client in state["clients"].items():
        if not isinstance(client,dict) or not isinstance(client.get("services"),dict):
            raise ValueError("invalid Port rollback registry service inventory")
        for key,service in client["services"].items():
            if not isinstance(key,str) or not isinstance(service,dict):
                raise ValueError("invalid Port rollback registry service record")
            name=expected_proxy_name(client.get("hostname") or "",mid,key)
            if (name==intent["candidate_proxy_name"] or
                    (mid==owner and key.casefold()==intent["candidate_proxy_id"])):
                raise ValueError("Port rollback candidate proxy cannot be registered before apply")
            if coerce_port(service.get("remote_port"))==port:
                matches.append((mid,key,service))
    if intent["phase"]=="RELEASED":
        if matches:
            raise ValueError("Port rollback candidate already owned by a registry service")
        return {"state":"HELD" if count else "ABSENT","service_digest":None,"reserved_count":count}
    if len(matches)!=1 or matches[0][:2]!=(owner,remote_service_proxy_id(intent["name"])):
        raise ValueError("Port rollback original registry ownership changed")
    return {"state":"RETAINED","service_digest":_web_ingress_digest(matches[0][2]),"reserved_count":count}


def _port_rollback_registry_successor(hold,state):
    from copy import deepcopy
    current=_port_rollback_registry_projection(hold["request"],state)
    if hold["request"]["intent"]["phase"]=="LEGACY_FENCED":
        if current!=hold["registry_before"]:
            raise ValueError("Port rollback retained registry endpoint changed")
        return deepcopy(state)
    result=deepcopy(state)
    reserved={"state":"HELD","service_digest":None,"reserved_count":1}
    if current not in (hold["registry_before"],reserved):
        raise ValueError("Port rollback registry reservation changed")
    if hold["state"]=="ABORTING":
        if current==reserved:
            from frp_infrastructure_ports import coerce_port
            result["reserved"]=[p for p in result["reserved"] if coerce_port(p)!=hold["claim"]["public_port"]]
    elif current==hold["registry_before"]:
        result.setdefault("reserved",[]).append(hold["claim"]["public_port"])
    return result


def assert_port_rollback_registry_preserved(root,state,*,previous=None):
    """Ordinary writes cannot cross either side of a durable compensation."""
    from drlink_control_db import db_path
    from types import SimpleNamespace
    from contextlib import closing
    import sqlite3
    path=db_path(root)
    try:
        path.stat()
    except FileNotFoundError:
        return
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as conn:
        conn.execute("BEGIN")
        plane=SimpleNamespace(conn=conn)
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_meta'").fetchone() is None:
            raise ValueError("Port rollback reservation inventory unavailable")
        for sid,hold in _port_rollback_holds(plane).items():
            effect=_rollback_effect(plane,sid,hold)
            if effect is not None:
                _,_,side=_rollback_effect_registry_views(hold,effect,state)
                if previous is None or side!=_rollback_effect_registry_views(hold,effect,previous)[2]:
                    raise ValueError("Port rollback effect registry side must be preserved")
                if effect["state"]=="REGISTRY_COMMITTED" and side!="CANDIDATE":
                    raise ValueError("Port rollback committed candidate must be preserved")
            else:
                _assert_reserve_only_registry_preserved(hold,state,previous)


def _assert_reserve_only_registry_preserved(hold,state,previous):
    projection=_port_rollback_registry_projection(hold["request"],state)
    if hold["state"] in ("PREPARED","ABORTING"):
        allowed=[hold["registry_before"]]
        if hold["request"]["intent"]["phase"]=="RELEASED":
            allowed.append({"state":"HELD","service_digest":None,"reserved_count":1})
        if (projection not in allowed or previous is None
                or projection!=_port_rollback_registry_projection(hold["request"],previous)):
            raise ValueError("Port rollback registry reservation must be preserved")
    else:
        expected=hold["registry_before"] if hold["request"]["intent"]["phase"]=="LEGACY_FENCED" else {
            "state":"HELD","service_digest":None,"reserved_count":1}
        if projection!=expected:
            raise ValueError("Port rollback registry reservation must be preserved")


def _assert_port_rollback_recovery_epoch(plane,hold,epoch):
    """Old-epoch history is never executable. Only exact cold withdrawal is eligible."""
    row=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    intent=hold["request"]["intent"]
    if _rollback_publication_preparation(plane,intent["publication_id"],hold) is not None:
        raise ValueError("rollback publication committed; dedicated serving recovery required")
    if (not isinstance(epoch,str) or not epoch or row is None or row[0]!=epoch
            or epoch==intent["server_epoch"] or _web_relay_leases_locked(plane)[0]):
        raise ValueError("rollback recovery requires exact new epoch and empty private lease inventory")
    source=_port_rollback_source_row(plane,intent["owner_id"],intent["name"])
    if source is None or _web_ingress_digest(dict(source))!=hold["request"]["review"]["source_digest"]:
        raise ValueError("rollback recovery predecessor changed")
    return epoch


def _assert_port_rollback_hold_sqlite(plane,hold,*,release_only=False,recovery_epoch=None):
    record=hold["request"]
    intent=record["intent"]
    sid=intent["publication_id"]
    if (_rollback_publication_preparation(plane,sid,hold) is not None
            or _rollback_publication_recovery(plane,sid,hold) is not None):
        raise ValueError("rollback publication committed or quarantined; dedicated serving recovery required")
    row=_port_rollback_source_row(plane,intent["owner_id"],intent["name"])
    withdrawal=_interrupted_rollback_withdrawal(plane,sid,hold)
    if withdrawal is not None:
        if not release_only or _web_relay_leases_locked(plane)[0]:
            raise ValueError("interrupted rollback withdrawal retained; forward effects denied")
        _assert_rollback_recovery_data(plane,hold,withdrawal["recovery"])
    if recovery_epoch is not None:
        if not release_only:
            raise ValueError("rollback recovery cannot authorize forward effects")
        _assert_port_rollback_recovery_epoch(plane,hold,recovery_epoch)
    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    if (row is None or row["id"]!=sid or epoch is None
            or epoch[0]!=(recovery_epoch if recovery_epoch is not None else intent["server_epoch"])
            or (not release_only and (_web_ingress_digest(dict(row))!=record["review"]["source_digest"]
                or plane.current_revision()!=record["review"]["revision"]))):
        raise ValueError("Port rollback held source or generation changed")
    claim=plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",
        (intent["candidate_port"],)).fetchone()
    if claim is None or dict(claim)!=hold["claim"]:
        raise ValueError("Port rollback SQLite reservation changed")
    from drlink_upgrade_reconcile import resolve_authoritative_remote_target
    from drlink_mgmt_sync import pending_web_service_review,pending_web_destination_review
    if not release_only:
        target=resolve_authoritative_remote_target(plane,destination=row["destination_name"],
            owner_client_id=intent["owner_id"],service_name=row["object_name"])
        selector={"service":pending_web_service_review(target["service_object"]),
            "destination":pending_web_destination_review(plane,intent["owner_id"],row["destination_name"],resolved=target)}
        if selector!=record["review"]["selector"]:
            raise ValueError("Port rollback held selector changed")
    if intent["phase"]=="LEGACY_FENCED":
        prep=_port_web_migrations(plane).get(sid)
        cut=_port_web_cutover(plane,sid)
        execution=_port_web_execution(plane,sid)
        if (row["publication_mode"]!="port" or row["public_port"]!=intent["original_port"]
                or prep is None or cut is None or execution is None or
                {"preparation_digest":prep["digest"],"cutover_digest":cut["digest"],
                 "execution_digest":_web_ingress_digest(execution)}!=record["review"]["history"]):
            raise ValueError("Port rollback fenced history changed")
    else:
        old=_port_finalization_records(plane).get(sid)
        if (row["publication_mode"]!="fqdn" or row["public_port"] is not None or row["enabled"]!=0
                or old is None or old["state"]!="RELEASED" or old["digest"]!=intent["release_digest"]):
            raise ValueError("Port rollback RELEASED history changed")
        if plane.conn.execute("SELECT 1 FROM published_services WHERE public_port=? AND released=0",
                (intent["candidate_port"],)).fetchone():
            raise ValueError("Port rollback candidate publication conflict")


def _store_port_rollback_hold(plane,hold):
    sid=hold["request"]["intent"]["publication_id"]
    _validate_port_rollback_hold(hold,sid)
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (_PORT_WEB_ROLLBACK_HOLD_PREFIX+sid,json.dumps(hold,sort_keys=True,separators=(",",":"))))


def _prepare_port_rollback_reservation(plane,record,cfg,state,proof):
    """Atomic numeric claim + durable quarantine before any registry effect."""
    import time
    from drlink_control_db import utc_now_iso
    intent=record["intent"]
    sid=intent["publication_id"]
    if not plane.conn.in_transaction or _port_rollback_holds(plane) or _port_finalization_holds(plane):
        raise ValueError("Port rollback requires independent settled reservation transaction")
    if _port_rollback_record(plane,sid)!=record:
        raise ValueError("Port rollback retained request changed")
    _assert_port_rollback_current(plane,record,cfg,state,int(time.time()))
    _validate_port_rollback_native_proof(record,proof)
    before=_port_rollback_registry_projection(record,state)
    if intent["phase"]=="RELEASED":
        if before["state"]!="ABSENT":
            raise ValueError("Port rollback candidate registry reservation unavailable")
        port=intent["candidate_port"]
        changed=plane.conn.execute("INSERT INTO port_reservations(public_port,client_id,service_id,service_name,released,created_at) "
            "VALUES(?,?,?,?,0,?) ON CONFLICT(public_port) DO UPDATE SET client_id=excluded.client_id,"
            "service_id=excluded.service_id,service_name=excluded.service_name,released=0,created_at=excluded.created_at "
            "WHERE port_reservations.released=1",(port,intent["owner_id"],sid,intent["name"],utc_now_iso()))
        if changed.rowcount!=1:
            raise ValueError("Port rollback candidate SQLite reservation unavailable")
    claim=plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",
        (intent["candidate_port"],)).fetchone()
    if claim is None:
        raise ValueError("Port rollback original SQLite reservation unavailable")
    hold={"version":1,"state":"PREPARED","request":record,"claim":dict(claim),
        "registry_before":before,"proof":proof}
    hold["digest"]=_web_ingress_digest(hold)
    _store_port_rollback_hold(plane,hold)
    _assert_port_rollback_hold_sqlite(plane,hold)
    return hold


def _commit_port_rollback_reservation(plane,hold,state):
    if not plane.conn.in_transaction:
        raise ValueError("Port rollback reservation commit requires owned transaction")
    sid=hold["request"]["intent"]["publication_id"]
    if _port_rollback_holds(plane).get(sid)!=hold:
        raise ValueError("Port rollback reservation changed before commit")
    _assert_port_rollback_hold_sqlite(plane,hold)
    if hold["state"]=="ABORTING" or _port_rollback_registry_successor(hold,state)!=state:
        raise ValueError("Port rollback registry reservation not durable")
    if hold["state"]=="RESERVED":
        return hold
    result={**hold,"state":"RESERVED"}
    result["digest"]=_web_ingress_digest({k:v for k,v in result.items() if k!="digest"})
    _store_port_rollback_hold(plane,result)
    return result


_PORT_WEB_ROLLBACK_GENERATION_PREFIX="port_web_rollback_generation:"
_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX="port_web_agent_rollback_generation:"


def _rollback_generation_candidate(intent,selector):
    """Exact non-serving successor projection, not a generic Registry service."""
    from drlink_mgmt_sync import validate_pending_web_selector_review,MgmtSyncError
    try:
        validate_pending_web_selector_review(selector)
    except MgmtSyncError as exc:
        raise ValueError("invalid Port rollback generation selector") from exc
    destination=selector["destination"]
    service=selector["service"]
    if service["type"]!="tcp" or service["application"] not in ("http","https"):
        raise ValueError("rollback generation requires reviewed Web Service Object")
    # Keep the canonical publication name and ID. The distinct runtime ID is
    # deliberately not an ordinary legacy alias or an enrollment seed.
    return {"publication_id":intent["publication_id"],"owner_id":intent["owner_id"],
        "name":intent["name"],"generation":intent["next_generation"],
        "proxy_id":intent["candidate_proxy_id"],"proxy_name":intent["candidate_proxy_name"],
        "registry_service":{"name":intent["name"],"protocol":"tcp",
            "local_ip":destination["target_host"],"local_port":service["port"],
            "remote_port":intent["candidate_port"],"preset":"custom","enabled":False,
            "v24_remote_service":True,"pool_class":"normal"},
        "publication":{"id":intent["publication_id"],"client_id":intent["owner_id"],
            "name":intent["name"],"row_version":intent["next_generation"],"publication_mode":"port",
            "service_type":"tcp","target_mode":destination["target_mode"],
            "target_host":destination["target_host"],"target_port":service["port"],
            "public_port":intent["candidate_port"],"public_hostname":None,"enabled":0,"released":0},
        "selector_digest":_web_ingress_digest(selector)}


def _validate_port_rollback_generation(stage):
    fields={"version","state","activation","intent","reservation_digest","selector",
        "candidate","challenge","issued_at","expires_at","native_proof_digest","digest"}
    if (not isinstance(stage,dict) or set(stage)!=fields or type(stage["version"]) is not int
            or stage["version"]!=1 or stage["state"]!="STAGE_GENERATION"
            or stage["activation"]!="NOT_ACTIVE"
            or any(not isinstance(stage[k],str) or not re.fullmatch(r"[0-9a-f]{64}",stage[k])
                for k in ("reservation_digest","native_proof_digest","challenge","digest"))
            or type(stage["issued_at"]) is not int or type(stage["expires_at"]) is not int
            or not 0<stage["expires_at"]-stage["issued_at"]<=120
            or stage["digest"]!=_web_ingress_digest({k:v for k,v in stage.items() if k!="digest"})):
        raise ValueError("invalid Port rollback generation stage")
    intent=_validate_port_rollback_intent(stage["intent"])
    if (not intent["issued_at"]<=stage["issued_at"]<stage["expires_at"]<=intent["expires_at"]
            or stage["candidate"]!=_rollback_generation_candidate(intent,stage["selector"])):
        raise ValueError("Port rollback generation projection changed")
    return stage


def _rollback_generation_signature_message(receipt):
    import frp_mgmt_auth as mgmt
    # Domain separation from management HTTP requests, retirement and release.
    return mgmt.canonical_json({"domain":"drlink.port-rollback.generation-observation.v1",
        "observation":{k:v for k,v in receipt.items() if k!="signature"}})


def _validate_port_rollback_generation_ack(ack,stage,*,public_key=None):
    import base64
    import frp_mgmt_auth as mgmt
    _validate_port_rollback_generation(stage)
    intent=stage["intent"]
    fields={"version","state","activation","stage_digest","owner_id","publication_id",
        "server_epoch","generation","candidate_digest","configuration_digest",
        "observed_at","signature"}
    if (not isinstance(ack,dict) or set(ack)!=fields or type(ack["version"]) is not int
            or ack["version"]!=1 or ack["state"]!="GENERATION_STAGED"
            or ack["activation"]!="NOT_ACTIVE"
            or any(ack[k]!=intent[k] for k in ("owner_id","publication_id","server_epoch"))
            or type(ack["generation"]) is not int or ack["generation"]!=intent["next_generation"]
            or ack["stage_digest"]!=stage["digest"]
            or ack["candidate_digest"]!=_web_ingress_digest(stage["candidate"])
            or not isinstance(ack["configuration_digest"],str)
            or not re.fullmatch(r"[0-9a-f]{64}",ack["configuration_digest"])
            or type(ack["observed_at"]) is not int
            or not stage["issued_at"]<=ack["observed_at"]<stage["expires_at"]
            or not isinstance(ack["signature"],str) or not 1<=len(ack["signature"])<=160):
        raise ValueError("invalid Port rollback generation observation")
    try:
        signature=base64.b64decode(ack["signature"],validate=True)
        if not 8<=len(signature)<=80 or base64.b64encode(signature).decode("ascii")!=ack["signature"]:
            raise ValueError("invalid signature encoding")
    except (ValueError,TypeError) as exc:
        raise ValueError("invalid Port rollback generation signature") from exc
    if public_key is not None and not mgmt.verify_signature(public_key,
            _rollback_generation_signature_message(ack),ack["signature"]):
        raise ValueError("Port rollback generation signature rejected")
    return ack


def _port_rollback_generation(plane,sid,hold=None):
    record=_read_port_web_operation(plane,_PORT_WEB_ROLLBACK_GENERATION_PREFIX,sid)
    if record is None:
        return None
    if not isinstance(record,dict) or set(record) not in ({"stage","ack"},{"stage","ack","grant"},{"stage","ack","grant","child"}):
        raise ValueError("invalid retained rollback generation")
    stage=_validate_port_rollback_generation(record["stage"])
    if hold is None:
        hold=_port_rollback_holds(plane).get(sid)
    if (hold is None or hold["state"] not in ("RESERVED","ABORTING")
            or stage["intent"]["publication_id"]!=sid
            or stage["intent"]!=hold["request"]["intent"]
            or stage["selector"]!=hold["request"]["review"]["selector"]):
        raise ValueError("Port rollback generation has no exact reservation")
    # ABORTING retains the prior RESERVED digest; no effect has been granted.
    reserved={k:v for k,v in hold.items() if k not in ("abort_proof","digest")}
    reserved["state"]="RESERVED"
    if stage["reservation_digest"]!=_web_ingress_digest(reserved):
        raise ValueError("Port rollback generation reservation changed")
    if record["ack"] is not None:
        _validate_port_rollback_generation_ack(record["ack"],stage)
    if "grant" in record:
        _validate_port_rollback_registration_grant(record["grant"],record,hold)
    if "child" in record:
        _validate_port_rollback_child_receipt(record["child"],record)
    return record


def _store_port_rollback_generation(plane,sid,record):
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (_PORT_WEB_ROLLBACK_GENERATION_PREFIX+sid,json.dumps(record,sort_keys=True,separators=(",",":"))))


def _assert_port_rollback_generation_current(plane,hold,cfg,state):
    """Recheck the existing reserved predecessor, not an arbitrary candidate."""
    if hold["state"]!="RESERVED":
        raise ValueError("Port rollback generation requires RESERVED claim")
    _assert_port_rollback_hold_sqlite(plane,hold)
    state=_rollback_effect_predecessor(plane,hold,state)
    if (_web_ingress_digest(cfg)!=hold["request"]["review"]["config_digest"]
            or _port_rollback_registry_successor(hold,state)!=state
            or plan_pending_web_ingress(plane)["digest"]!=hold["request"]["review"]["plan_digest"]):
        raise ValueError("Port rollback generation predecessor changed")
    intent=hold["request"]["intent"]
    from drlink_runtime_policy import build_proxy_map
    if intent["candidate_proxy_name"] in build_proxy_map(plane):
        raise ValueError("Port rollback candidate already mapped by ordinary policy")


def _stage_port_rollback_generation(plane,hold,cfg,state,proof):
    """Persist a detached exact successor under the existing native owner."""
    import time,secrets
    sid=hold["request"]["intent"]["publication_id"]
    if not plane.conn.in_transaction or _port_rollback_holds(plane).get(sid)!=hold:
        raise ValueError("Port rollback generation reservation changed")
    _assert_port_rollback_generation_current(plane,hold,cfg,state)
    intent=hold["request"]["intent"]
    now=int(time.time())
    if not intent["issued_at"]<=now<intent["expires_at"]:
        raise ValueError("Port rollback generation requires unexpired review")
    _validate_port_rollback_native_proof(hold["request"],proof)
    if proof["observed_at"]<hold["proof"]["observed_at"]:
        raise ValueError("Port rollback generation observation predates reservation")
    prior=_port_rollback_generation(plane,sid,hold)
    if prior is not None and "grant" in prior:
        raise ValueError("Port rollback registration grant retained; no stage renewal")
    if prior is not None and now<prior["stage"]["expires_at"]:
        return prior
    # Renew only this non-executable stage, after fresh native proof.
    # A later actual execution grant must never use this renewal path.
    selector=hold["request"]["review"]["selector"]
    stage={"version":1,"state":"STAGE_GENERATION","activation":"NOT_ACTIVE",
        "intent":intent,"reservation_digest":hold["digest"],"selector":selector,
        "candidate":_rollback_generation_candidate(intent,selector),
        "challenge":secrets.token_hex(32),"issued_at":now,"expires_at":min(now+120,intent["expires_at"]),
        "native_proof_digest":proof["digest"]}
    stage["digest"]=_web_ingress_digest(stage)
    _validate_port_rollback_generation(stage)
    result={"stage":stage,"ack":None}
    _store_port_rollback_generation(plane,sid,result)
    return result


def _validate_port_rollback_registration_grant(grant,record,hold=None):
    stage=_validate_port_rollback_generation(record["stage"])
    ack=_validate_port_rollback_generation_ack(record["ack"],stage)
    fields={"version","state","activation","stage_digest","ack_digest","challenge",
        "issued_at","expires_at","native","digest"}
    if (not isinstance(grant,dict) or set(grant)!=fields or type(grant["version"]) is not int
            or grant["version"]!=1 or grant["state"]!="REGISTER_CANDIDATE"
            or grant["activation"]!="NOT_ACTIVE" or grant["stage_digest"]!=stage["digest"]
            or grant["ack_digest"]!=_web_ingress_digest(ack)
            or not isinstance(grant["challenge"],str) or not re.fullmatch(r"[0-9a-f]{64}",grant["challenge"])
            or type(grant["issued_at"]) is not int or type(grant["expires_at"]) is not int
            or not ack["observed_at"]<=grant["issued_at"]<grant["expires_at"]<=stage["expires_at"]
            or grant["expires_at"]-grant["issued_at"]>60
            or grant["digest"]!=_web_ingress_digest({k:v for k,v in grant.items() if k!="digest"})):
        raise ValueError("invalid Port rollback candidate registration grant")
    native=grant["native"]
    intent=stage["intent"]
    if hold is not None:
        _validate_port_rollback_native_proof(hold["request"],native,fresh=False)
    else:
        # The Agent does not possess the Server review ledger. Verify the
        # typed native receipt and exact intent; the enrolled Server MAC
        # authenticates the original target and generation observation.
        fields={"version","state","intent_digest","target_digest","boot_id","invocation","pid",
            "process_start","config_sha256","binary_sha256","journal_identity","observed_at","digest"}
        if (not isinstance(native,dict) or set(native)!=fields
                or native["state"]!="CANDIDATE_ABSENT_NOT_RESERVED"
                or native["intent_digest"]!=intent["digest"]
                or native["digest"]!=_web_ingress_digest({k:v for k,v in native.items() if k!="digest"})):
            raise ValueError("invalid Port rollback registration native receipt")
        compatible={**{k:native[k] for k in fields-{"digest","state"}},
            "state":"SERVER_ABSENCE_OBSERVED","publication_id":intent["publication_id"],
            "agent_result_digest":intent["retirement_result_digest"]}
        compatible["digest"]=_web_ingress_digest(compatible)
        _validate_main_frps_absence(compatible,intent["publication_id"])
    if not ack["observed_at"]<=native["observed_at"]<=grant["issued_at"] or grant["issued_at"]-native["observed_at"]>10:
        raise ValueError("Port rollback registration native observation changed")
    return grant


def _authorize_port_rollback_registration(plane,hold,cfg,state,proof,stage_digest):
    """Explicit installed-owner effect; authorizes one candidate bind only."""
    import time,secrets
    sid=hold["request"]["intent"]["publication_id"]
    if not plane.conn.in_transaction or _port_rollback_holds(plane).get(sid)!=hold:
        raise ValueError("Port rollback registration reservation changed")
    _assert_port_rollback_generation_current(plane,hold,cfg,state)
    record=_port_rollback_generation(plane,sid,hold)
    if record is None or record["stage"]["digest"]!=stage_digest or record["ack"] is None:
        raise ValueError("Port rollback registration requires exact signed stage")
    client=state["clients"][hold["request"]["intent"]["owner_id"]]
    _validate_port_rollback_generation_ack(record["ack"],record["stage"],public_key=client["mgmt_pubkey"])
    now=int(time.time())
    if not record["stage"]["issued_at"]<=now<record["stage"]["expires_at"]:
        raise ValueError("Port rollback registration stage expired")
    _validate_port_rollback_native_proof(hold["request"],proof)
    if "grant" in record:
        # An uncertain prior permit is never reissued or replaced, including
        # after FRPS restart. Only the original native generation can consume.
        prior=record["grant"]
        if not prior["issued_at"]<=now<prior["expires_at"]:
            raise ValueError("Port rollback registration grant expired; no reissue")
        native=prior["native"]
        if (any(native[k]!=proof[k] for k in ("boot_id","invocation","pid","process_start",
                "config_sha256","binary_sha256")) or native["journal_identity"][:2]!=proof["journal_identity"][:2]
                or proof["journal_identity"][2]<native["journal_identity"][2]):
            raise ValueError("Port rollback registration native generation changed; no reissue")
        return record
    grant={"version":1,"state":"REGISTER_CANDIDATE","activation":"NOT_ACTIVE",
        "stage_digest":stage_digest,"ack_digest":_web_ingress_digest(record["ack"]),
        "challenge":secrets.token_hex(32),"issued_at":now,
        "expires_at":min(now+60,record["stage"]["expires_at"]),"native":proof}
    grant["digest"]=_web_ingress_digest(grant)
    _validate_port_rollback_registration_grant(grant,record,hold)
    result={**record,"grant":grant}
    _store_port_rollback_generation(plane,sid,result)
    return result


def _rollback_registration_signature_message(receipt):
    import frp_mgmt_auth as mgmt
    return mgmt.canonical_json({"domain":"drlink.port-rollback.candidate-registration.v1",
        "registration":{k:v for k,v in receipt.items() if k!="signature"}})


def _validate_port_rollback_registration_proof(proof,record,*,public_key=None):
    import base64
    import frp_mgmt_auth as mgmt
    grant=_validate_port_rollback_registration_grant(record["grant"],record)
    stage=record["stage"];intent=stage["intent"]
    fields={"version","stage_digest","grant_digest","owner_id","publication_id","server_epoch",
        "generation","proxy_name","remote_port","configuration_digest","signature"}
    if (not isinstance(proof,dict) or set(proof)!=fields or type(proof["version"]) is not int
            or proof["version"]!=1 or proof["stage_digest"]!=stage["digest"]
            or proof["grant_digest"]!=grant["digest"]
            or any(proof[k]!=intent[k] for k in ("owner_id","publication_id","server_epoch"))
            or type(proof["generation"]) is not int or proof["generation"]!=intent["next_generation"]
            or proof["proxy_name"]!=intent["candidate_proxy_name"]
            or type(proof["remote_port"]) is not int or proof["remote_port"]!=intent["candidate_port"]
            or proof["configuration_digest"]!=record["ack"]["configuration_digest"]
            or not isinstance(proof["signature"],str) or not 1<=len(proof["signature"])<=160):
        raise ValueError("invalid Port rollback registration proof")
    try:
        signature=base64.b64decode(proof["signature"],validate=True)
        if not 8<=len(signature)<=80 or base64.b64encode(signature).decode("ascii")!=proof["signature"]:
            raise ValueError("invalid signature encoding")
    except (ValueError,TypeError) as exc:
        raise ValueError("invalid Port rollback registration proof signature") from exc
    if public_key is not None and not mgmt.verify_signature(public_key,
            _rollback_registration_signature_message(proof),proof["signature"]):
        raise ValueError("Port rollback registration signature rejected")
    return proof


def _sign_port_rollback_registration(record,key_path):
    import frp_mgmt_auth as mgmt
    grant=_validate_port_rollback_registration_grant(record["grant"],record)
    stage=record["stage"];intent=stage["intent"]
    proof={"version":1,"stage_digest":stage["digest"],"grant_digest":grant["digest"],
        **{k:intent[k] for k in ("owner_id","publication_id","server_epoch")},
        "generation":intent["next_generation"],"proxy_name":intent["candidate_proxy_name"],
        "remote_port":intent["candidate_port"],"configuration_digest":record["ack"]["configuration_digest"]}
    proof["signature"]=mgmt.management_request_signer(key_path)(_rollback_registration_signature_message(proof))
    return _validate_port_rollback_registration_proof(proof,record,
        public_key=mgmt.canonicalize_pubkey_from_private(key_path))


def _main_frps_rollback_registration_marker(content):
    user=content.get("user") if isinstance(content,dict) else None
    metas=user.get("metas") if isinstance(user,dict) else None
    return isinstance(metas,dict) and any(k in metas for k in
        ("drlinkRollbackStage","drlinkRollbackExecution"))


def _main_frps_rollback_registration_allowed(plane,content,header,identity,stream,event):
    """Narrow native candidate bind; never a NewUserConn policy grant.

    Called only under the authenticated current native callback and journal
    lock. The durable NewProxy permit is written by the caller before reply.
    No registry lock here: the existing native owner locks registry before
    the journal, so use the same SQLite read snapshot and double-read files.
    """
    import time
    from frp_server_config import load_config
    if plane.conn.in_transaction or not header["tracking"]:
        return False
    if (event["op"]!="NewProxy" or event["proxy_type"]!="tcp"
            or content.get("group") or content.get("group_key")):
        return False
    user=content.get("user")
    metas=user.get("metas") if isinstance(user,dict) else None
    if (not isinstance(metas,dict) or set(metas)!={"drlinkRollbackStage","drlinkRollbackExecution"}
            or user.get("user") not in ("",None)
            or not isinstance(metas["drlinkRollbackExecution"],str)
            or len(metas["drlinkRollbackExecution"])>2048):
        return False
    proof=json.loads(metas["drlinkRollbackExecution"],object_pairs_hook=_unique_json)
    if not isinstance(proof,dict):
        return False
    plane.conn.execute("BEGIN")
    try:
        holds=_port_rollback_holds(plane)
        matches=[(sid,h) for sid,h in holds.items()
            if h["request"]["intent"]["candidate_proxy_name"]==event["name"]
            and h["request"]["intent"]["candidate_port"]==event["port"]]
        if len(matches)!=1:
            return False
        sid,hold=matches[0]
        record=_port_rollback_generation(plane,sid,hold)
        if hold["state"]!="RESERVED" or record is None or "grant" not in record:
            return False
        if _rollback_effect(plane,sid,hold) is not None:
            return False
        grant=record["grant"];stage=record["stage"]
        if (metas["drlinkRollbackStage"]!=stage["digest"]
                or not grant["issued_at"]<=int(time.time())<grant["expires_at"]):
            return False
        cfg_path=Path(plane.root or "/")/"etc/drlink/config.json"
        cfg=load_config(cfg_path)
        registry=_port_web_migration_registry(plane,cfg)
        state=_read_port_web_migration_registry(registry)
        _assert_port_rollback_generation_current(plane,hold,cfg,state)
        client=state["clients"][stage["intent"]["owner_id"]]
        if (_relay_management_identity(client)!=hold["request"]["review"]["enrollment_binding"]
                or any(mid!=stage["intent"]["owner_id"] and isinstance(other,dict)
                    and other.get("mgmt_status")=="enrolled"
                    and other.get("mgmt_fingerprint")==client.get("mgmt_fingerprint")
                    for mid,other in state["clients"].items())):
            return False
        _validate_port_rollback_generation_ack(record["ack"],stage,public_key=client["mgmt_pubkey"])
        _validate_port_rollback_registration_proof(proof,record,public_key=client["mgmt_pubkey"])
        native=grant["native"];journal=_main_frps_journal_identity(stream)
        if (native["boot_id"]!=header["boot_id"] or native["invocation"]!=header["invocation"]
                or native["pid"]!=identity.pid or native["process_start"]!=identity.start
                or native["config_sha256"]!=header["config"]["sha256"]
                or native["binary_sha256"]!=header["binary"]["sha256"]
                or native["journal_identity"][:2]!=journal[:2]
                or journal[2]<native["journal_identity"][2]
                or journal[2]>=_MAIN_FRPS_MAX_JOURNAL or not identity.current()):
            return False
        # Existing journal validates all events and pending native permits.
        # A candidate name is single-use in this FRPS generation, even after
        # CloseProxy. A lost reply never authorizes another RunID.
        target={"names":sorted(set(hold["request"]["review"]["retired_names"])|{event["name"]}),
            "port":event["port"]}
        offset=stream.tell()
        if _main_frps_registration_pending(stream,target):
            return False
        stream.seek(offset)
        for raw in stream:
            if json.loads(raw,object_pairs_hook=_unique_json).get("name")==event["name"]:
                return False
        return (identity.current() and load_config(cfg_path)==cfg
            and _read_port_web_migration_registry(registry)==state
            and int(time.time())<grant["expires_at"])
    finally:
        plane._rollback_open_transaction()


def _rollback_child_signature_message(receipt):
    import frp_mgmt_auth as mgmt
    return mgmt.canonical_json({"domain":"drlink.port-rollback.candidate-child.v1",
        "receipt":{k:v for k,v in receipt.items() if k!="signature"}})


def _validate_port_rollback_child_receipt(receipt,record,*,public_key=None,fresh=False):
    import base64,time
    import frp_mgmt_auth as mgmt
    grant=_validate_port_rollback_registration_grant(record["grant"],record)
    stage=record["stage"];intent=stage["intent"]
    if (not isinstance(receipt,dict) or set(receipt)!={"observation","owner_id","publication_id",
            "server_epoch","generation","signature"}
            or any(receipt[k]!=intent[k] for k in ("owner_id","publication_id","server_epoch"))
            or type(receipt["generation"]) is not int or receipt["generation"]!=intent["next_generation"]):
        raise ValueError("invalid rollback child receipt")
    obs=receipt["observation"]
    fields={"version","state","activation","grant_digest","stage_digest","boot_id","invocation",
        "parent_pid","parent_start","pid","process_start","proxy_name","configuration_digest",
        "local_ready","run_id","expires_at","observed_at"}
    if (not isinstance(obs,dict) or set(obs)!=fields or type(obs["version"]) is not int or obs["version"]!=1
            or obs["state"]!="CANDIDATE_CHILD_OBSERVED" or obs["activation"]!="NOT_ACTIVE"
            or obs["local_ready"] is not True or obs["grant_digest"]!=grant["digest"]
            or obs["stage_digest"]!=stage["digest"] or obs["proxy_name"]!=intent["candidate_proxy_name"]
            or obs["expires_at"]!=grant["expires_at"] or type(obs["observed_at"]) is not int
            or not grant["issued_at"]<=obs["observed_at"]<grant["expires_at"]
            or not isinstance(obs["boot_id"],str) or not re.fullmatch(r"[0-9a-f-]{36}",obs["boot_id"])
            or not isinstance(obs["invocation"],str) or not re.fullmatch(r"[0-9a-f]{32}",obs["invocation"])
            or any(type(obs[k]) is not int or obs[k]<=1 for k in ("pid","parent_pid"))
            or obs["pid"]==obs["parent_pid"]
            or any(not isinstance(obs[k],str) or not re.fullmatch(r"[0-9]+",obs[k]) for k in ("process_start","parent_start"))
            or not isinstance(obs["configuration_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",obs["configuration_digest"])
            or not isinstance(obs["run_id"],str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",obs["run_id"])):
        raise ValueError("invalid rollback child observation")
    if fresh and (not 0<=int(time.time())-obs["observed_at"]<5 or time.time()>=grant["expires_at"]):
        raise ValueError("rollback child observation expired")
    sig=receipt["signature"]
    if not isinstance(sig,str) or not 1<=len(sig)<=160:
        raise ValueError("invalid rollback child signature")
    try:
        raw=base64.b64decode(sig,validate=True)
        if not 8<=len(raw)<=80 or base64.b64encode(raw).decode("ascii")!=sig:
            raise ValueError("invalid signature encoding")
    except (ValueError,TypeError) as exc:
        raise ValueError("invalid rollback child signature") from exc
    if public_key is not None and not mgmt.verify_signature(public_key,_rollback_child_signature_message(receipt),sig):
        raise ValueError("rollback child signature rejected")
    return receipt


def sign_agent_rollback_child_observation(plane,stage,grant,observation,*,root=None):
    """Bind a locally verified child observation to the enrolled registration."""
    import frp_mgmt_auth as mgmt
    from drlink_mgmt_sync import _identity_key_path
    launch=agent_rollback_launches(plane.conn).get(grant["digest"])
    if (launch is None or launch["state"]!="CONSUMED"
            or any(launch[k]!=observation[k] for k in ("boot_id","invocation","grant_digest","stage_digest","expires_at"))):
        raise ValueError("rollback child does not own consumed launch")
    context=agent_rollback_launch_context(plane,launch,root=root)
    if hashlib.sha256(context["wire"].encode("utf-8")).hexdigest()!=observation["configuration_digest"]:
        raise ValueError("rollback child configuration changed")
    intent=stage["intent"]
    local=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,intent["publication_id"])
    record={"stage":stage,"ack":local["ack"],"grant":grant}
    receipt={"observation":observation,**{k:intent[k] for k in ("owner_id","publication_id","server_epoch")},
        "generation":intent["next_generation"]}
    key=_identity_key_path(root)
    receipt["signature"]=mgmt.management_request_signer(key)(_rollback_child_signature_message(receipt))
    return _validate_port_rollback_child_receipt(receipt,record,
        public_key=mgmt.canonicalize_pubkey_from_private(key),fresh=True)


def _rollback_candidate_registration_event(stream,record):
    """Exactly one unclosed native permit; historical aliases remain absent."""
    intent=record["stage"]["intent"]
    name=intent["candidate_proxy_name"];port=intent["candidate_port"]
    offset=stream.tell()
    if _main_frps_registration_pending(stream,{"names":[name],"port":port})!=1:
        raise ValueError("rollback candidate registration not uniquely pending")
    stream.seek(offset)
    matches=[]
    for raw in stream:
        event=json.loads(raw,object_pairs_hook=_unique_json)
        if event["name"]==name:
            matches.append(event)
    if (len(matches)!=1 or matches[0]["op"]!="NewProxy"
            or matches[0]["proxy_type"]!="tcp" or matches[0]["port"]!=port):
        raise ValueError("rollback candidate registration history changed")
    return matches[0]


def _main_frps_candidate_listener(identity,port,*,expected_uid=0):
    """Read exact native listener inode ownership without connecting to it."""
    if type(port) is not int or not 1<=port<=65535 or not identity.current():
        raise ValueError("rollback native listener identity unavailable")
    def snapshot():
        found=[]
        for table in ("/proc/net/tcp","/proc/net/tcp6","/proc/net/udp","/proc/net/udp6"):
            with open(table,encoding="ascii") as stream:
                next(stream)
                for index,line in enumerate(stream):
                    if index>=262144:
                        raise ValueError("native listener inventory exceeds bound")
                    parts=line.split()
                    if len(parts)<10:
                        raise ValueError("invalid native listener inventory")
                    address,number=parts[1].rsplit(":",1)
                    if int(number,16)!=port:
                        continue
                    if table.endswith(("udp","udp6")) or parts[3]!="0A" or int(parts[7])!=expected_uid or int(parts[9])<=0:
                        raise ValueError("rollback candidate has ambiguous socket ownership")
                    found.append({"family":table.rsplit("/",1)[-1],"address":address,"inode":int(parts[9])})
        if len(found)!=1:
            raise ValueError("rollback candidate listener not uniquely observed")
        return found[0]
    before=snapshot()
    target="socket:[%d]"%before["inode"]
    with os.scandir("/proc/%d/fd"%identity.pid) as entries:
        if not any(readlink_if_present(entry.path)==target for entry in entries):
            raise ValueError("rollback candidate listener is not owned by current FRPS")
    if snapshot()!=before or not identity.current():
        raise ValueError("rollback candidate listener changed")
    return before


def observe_port_rollback_candidate_registration(plane,sid,grant_digest,*,adoption=None):
    """Independent installed permit + listener observation, NOT data admission.

    The journal identifies the RunID that received the one-shot permit and
    procfs identifies the exact current FRPS listener. A fresh signed Agent
    observation can corroborate that RunID; neither observation alone is
    serving authority or an independent native inventory RunID binding.
    """
    import time
    from frp_control_locks import ExclusiveFileLock
    from frp_server_config import load_config
    if Path(plane.root or "/").resolve()!=Path("/") or plane.conn.in_transaction:
        raise ValueError("rollback registration observation requires installed independent owner")
    cfg_path=Path("/etc/drlink/config.json")
    with ExclusiveFileLock(_MAIN_FRPS_JOURNAL.with_suffix(".lock"),timeout=2):
        with _open_main_frps_journal() as stream:
            header=_read_main_frps_header(stream)
            identity=_main_frps_native_identity(header)
            try:
                plane.conn.execute("BEGIN")
                try:
                    hold=_port_rollback_holds(plane).get(sid)
                    if hold is None or hold["state"]!="RESERVED":
                        raise ValueError("rollback candidate reservation unavailable")
                    record=_port_rollback_generation(plane,sid,hold)
                    if record is None or record.get("grant",{}).get("digest")!=grant_digest:
                        raise ValueError("rollback candidate grant changed")
                    grant=record["grant"];native=grant["native"]
                    retained=_rollback_adoption(plane,sid,hold)
                    if adoption is not None:
                        if retained!=adoption or adoption["receipt"] is None:
                            raise ValueError("rollback adopted native observation changed")
                        _validate_rollback_adoption_lease(adoption["lease"],record,fresh=True)
                        expires=adoption["lease"]["expires_at"]
                    else:
                        if retained is not None or not grant["issued_at"]<=int(time.time())<grant["expires_at"]:
                            raise ValueError("rollback candidate grant expired or adopted")
                        expires=grant["expires_at"]
                    cfg=load_config(cfg_path)
                    registry=_port_web_migration_registry(plane,cfg)
                    state=_read_port_web_migration_registry(registry)
                    _assert_port_rollback_generation_current(plane,hold,cfg,state)
                    intent=record["stage"]["intent"]
                    client=state["clients"][intent["owner_id"]]
                    _validate_port_rollback_generation_ack(record["ack"],record["stage"],public_key=client["mgmt_pubkey"])
                    journal=_main_frps_journal_identity(stream)
                    if (native["boot_id"]!=header["boot_id"] or native["invocation"]!=header["invocation"]
                            or native["pid"]!=identity.pid or native["process_start"]!=identity.start
                            or native["config_sha256"]!=header["config"]["sha256"]
                            or native["binary_sha256"]!=header["binary"]["sha256"]
                            or native["journal_identity"][:2]!=journal[:2] or journal[2]<native["journal_identity"][2]):
                        raise ValueError("rollback candidate native generation changed")
                    offset=stream.tell()
                    target={"names":sorted(set(hold["request"]["review"]["retired_names"])|{intent["candidate_proxy_name"]}),
                        "port":intent["candidate_port"]}
                    if _main_frps_registration_pending(stream,target)!=1:
                        raise ValueError("rollback candidate native permit cohort changed")
                    stream.seek(offset)
                    event=_rollback_candidate_registration_event(stream,record)
                    listener=_main_frps_candidate_listener(identity,intent["candidate_port"])
                    if (not identity.current() or _main_frps_journal_identity(stream)!=journal
                            or header["config"]!=_main_frps_config_identity()
                            or header["binary"]["file"]!=_main_frps_binary_identity()["file"]
                            or load_config(cfg_path)!=cfg or _read_port_web_migration_registry(registry)!=state
                            or not port_rollback_candidate_fenced(plane,intent["candidate_proxy_name"])
                            or time.time()>=expires):
                        raise ValueError("rollback candidate observation authority changed")
                    child=record.get("child")
                    if adoption is not None:
                        _validate_rollback_adoption_receipt(adoption["receipt"],adoption["lease"],record,
                            public_key=client["mgmt_pubkey"],fresh=True)
                        if adoption["receipt"]["observation"]["run_id"]!=event["run_id"]:
                            raise ValueError("rollback adopted Agent and native FRPS RunID mismatch")
                    elif child is not None:
                        _validate_port_rollback_child_receipt(child,record,public_key=client["mgmt_pubkey"],fresh=True)
                        if child["observation"]["run_id"]!=event["run_id"]:
                            raise ValueError("rollback Agent and native FRPS RunID mismatch")
                    receipt={"version":1,"state":"CANDIDATE_CORRELATED" if child is not None else "CANDIDATE_LISTENER_OBSERVED","activation":"NOT_ACTIVE",
                        "publication_id":sid,"grant_digest":grant_digest,"stage_digest":record["stage"]["digest"],
                        "run_id":event["run_id"],"request_id":event["request_id"],
                        "proxy_name":event["name"],"port":event["port"],"listener":listener,
                        "boot_id":native["boot_id"],"invocation":native["invocation"],
                        "pid":identity.pid,"process_start":identity.start,
                        "journal_identity":journal,"observed_at":int(time.time())}
                    if adoption is not None:
                        receipt["state"]="ADOPTED_CHILD_CORRELATED"
                        receipt["adoption_digest"]=adoption["lease"]["digest"]
                        receipt["agent_child_digest"]=_web_ingress_digest(adoption["receipt"])
                    elif child is not None:
                        receipt["agent_child_digest"]=_web_ingress_digest(child)
                    receipt["digest"]=_web_ingress_digest(receipt)
                    return receipt
                finally:
                    plane._rollback_open_transaction()
            finally:
                identity.close()


def port_rollback_adoption_delivery(plane,auth,epoch,receipt=None):
    """Only disclose a selected owner's current continuation lease, never renew it."""
    import time
    if auth.allocator is None or not epoch:
        raise ValueError("rollback adoption requires enrolled epoch")
    def writer(cfg,state):
        client=state["clients"].get(auth.machine_id)
        if (_relay_management_identity(client)!=_relay_management_identity(auth.client)
                or auth.allocator.load_registry()!=state
                or any(mid!=auth.machine_id and isinstance(other,dict) and other.get("mgmt_status")=="enrolled"
                    and other.get("mgmt_fingerprint")==client.get("mgmt_fingerprint")
                    for mid,other in state["clients"].items())):
            raise ValueError("rollback adoption enrollment changed")
        current=[]
        for sid,hold in _port_rollback_holds(plane).items():
            intent=hold["request"]["intent"]
            if (intent["owner_id"]!=auth.machine_id or intent["server_epoch"]!=epoch
                    or hold["request"]["review"]["enrollment_binding"]!=_relay_management_identity(client)):
                continue
            if (_rollback_publication_preparation(plane,sid,hold) is not None
                    or _rollback_publication_recovery(plane,sid,hold) is not None
                    or _interrupted_rollback_withdrawal(plane,sid,hold) is not None):
                continue
            adoption=_rollback_adoption(plane,sid,hold)
            if adoption is None or not adoption["lease"]["issued_at"]<=int(time.time())<adoption["lease"]["expires_at"]:
                continue
            _assert_port_rollback_generation_current(plane,hold,cfg,state)
            current.append((sid,hold,adoption))
        if len(current)!=1:
            if receipt is not None:
                raise ValueError("rollback adoption receipt not owned or expired")
            return {}
        sid,hold,adoption=current[0]
        record=_port_rollback_generation(plane,sid,hold)
        if receipt is not None:
            _validate_rollback_adoption_receipt(receipt,adoption["lease"],record,
                public_key=client["mgmt_pubkey"],fresh=True)
            prior=adoption["receipt"]
            if prior is not None and receipt["observation"]["observed_at"]<prior["observation"]["observed_at"]:
                raise ValueError("rollback adoption observation regressed")
            adoption={**adoption,"receipt":receipt}
            _store_rollback_adoption(plane,sid,adoption)
        result={"port_web_rollback_adoption":adoption["lease"]}
        if receipt is not None:
            result["port_web_rollback_adoption_receipt"]=receipt
        return result
    return _port_rollback_snapshot(plane,writer,write=receipt is not None)


def port_rollback_generation_delivery(plane,auth,epoch,ack=None,*,registration_capable=False,child_receipt=None):
    """Existing signed HTTPS lifecycle only, with separate portable proof."""
    import time
    if auth.allocator is None or not epoch:
        raise ValueError("Port rollback generation requires enrolled epoch")
    def writer(cfg,state):
        client=state["clients"].get(auth.machine_id)
        if (auth.allocator.load_registry()!=state or
                _relay_management_identity(client)!=_relay_management_identity(auth.client)
                or any(mid!=auth.machine_id and isinstance(other,dict)
                    and other.get("mgmt_status")=="enrolled"
                    and other.get("mgmt_fingerprint")==client.get("mgmt_fingerprint")
                    for mid,other in state["clients"].items())):
            raise ValueError("Port rollback generation enrollment changed")
        current=[]
        for sid,hold in _port_rollback_holds(plane).items():
            intent=hold["request"]["intent"]
            if (hold["state"]!="RESERVED" or intent["owner_id"]!=auth.machine_id
                    or intent["server_epoch"]!=epoch
                    or hold["request"]["review"]["enrollment_binding"]!=_relay_management_identity(client)):
                continue
            record=_port_rollback_generation(plane,sid,hold)
            if record is None or not record["stage"]["issued_at"]<=int(time.time())<record["stage"]["expires_at"]:
                continue
            try:
                _assert_port_rollback_generation_current(plane,hold,cfg,state)
            except ValueError:
                continue
            current.append(record)
        if len(current)!=1:
            if ack is not None or child_receipt is not None:
                raise ValueError("Port rollback generation observation not owned or stale")
            return {}
        record=current[0]
        stage=record["stage"]
        if ack is not None:
            _validate_port_rollback_generation_ack(ack,stage,public_key=client["mgmt_pubkey"])
            if record["ack"] is not None and record["ack"]!=ack:
                raise ValueError("Port rollback generation observation changed")
            if record["ack"] is None:
                record={**record,"ack":ack}
                _store_port_rollback_generation(plane,stage["intent"]["publication_id"],record)
        result={"port_web_rollback_generation":stage}
        if record["ack"] is not None:
            # Recheck retained signature against current enrollment before
            # every readback; an ordinary digest is not authentication.
            _validate_port_rollback_generation_ack(record["ack"],stage,public_key=client["mgmt_pubkey"])
            result["port_web_rollback_generation_ack"]=record["ack"]
        hold=_port_rollback_holds(plane).get(stage["intent"]["publication_id"])
        adopted=_rollback_adoption(plane,stage["intent"]["publication_id"],hold) if hold else None
        if child_receipt is not None:
            if registration_capable is not True or "grant" not in record:
                raise ValueError("rollback child receipt requires registered candidate grant")
            _validate_port_rollback_child_receipt(child_receipt,record,public_key=client["mgmt_pubkey"],fresh=True)
            prior=record.get("child")
            if prior is not None:
                old=prior["observation"];new=child_receipt["observation"]
                if (_rollback_child_identity(old)!=_rollback_child_identity(new)
                        or new["observed_at"]<old["observed_at"]):
                    raise ValueError("rollback child observation identity changed")
            if adopted is not None:
                # The selected owner may issue the lease while this heartbeat
                # is in flight. Echo exact signed current identity, never
                # overwrite the adoption anchor or return registration authority.
                if _web_ingress_digest(_rollback_child_identity(child_receipt["observation"]))!=adopted["lease"]["child_identity"]:
                    raise ValueError("rollback child adoption identity changed")
            else:
                record={**record,"child":child_receipt}
                _store_port_rollback_generation(plane,stage["intent"]["publication_id"],record)
            result["port_web_rollback_child_receipt"]=child_receipt
        if (registration_capable is True and "grant" in record and adopted is None
                and record["grant"]["issued_at"]<=int(time.time())<record["grant"]["expires_at"]):
            result["port_web_rollback_registration_grant"]=record["grant"]
        return result
    return _port_rollback_snapshot(plane,writer,write=ack is not None or child_receipt is not None)


def store_agent_port_rollback_generation(plane,stage,*,root=None,observed_epoch):
    """Stage one signed native child configuration; never start or edit FRPC."""
    import time
    import drlink_v24 as v24
    import drlink_v24_runtime as runtime
    import frp_mgmt_auth as mgmt
    from drlink_mgmt_sync import _identity_key_path
    from frp_control_locks import ExclusiveFileLock
    from drlink_runtime_policy import expected_proxy_name
    _validate_port_rollback_generation(stage)
    intent=stage["intent"]
    sid=intent["publication_id"]
    identity=v24.load_agent_identity(root)
    if (observed_epoch!=intent["server_epoch"] or identity.get("machine_id")!=intent["owner_id"]
            or expected_proxy_name(identity.get("hostname") or "",intent["owner_id"],
                intent["candidate_proxy_id"])!=intent["candidate_proxy_name"]
            or plane.conn.in_transaction):
        raise ValueError("Port rollback generation Agent identity or epoch changed")
    path=runtime._client_state_path(root)
    with ExclusiveFileLock(path.with_name("client-synchronize.lock"),timeout=0), \
         ExclusiveFileLock(path.with_name("client-runtime-apply.lock"),timeout=0):
        def writer():
            now=int(time.time())
            if not stage["issued_at"]<=now<stage["expires_at"]:
                raise ValueError("Port rollback generation stage expired")
            observation=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_PREFIX,sid)
            if (not isinstance(observation,dict) or set(observation)!={"intent","ack"}
                    or observation["intent"]!=intent):
                raise ValueError("Port rollback generation local observation unavailable")
            ack=_validate_port_rollback_ack(observation["ack"],intent)
            guard=agent_port_web_executions(plane.conn).get(intent["name"].casefold())
            if (guard is None or guard["intent"]["digest"]!=intent["retirement_intent_digest"]
                    or guard["intent"]["publication_id"]!=sid
                    or ack["local_state"] not in ("PORT_ARMED","FQDN_ADOPTED")
                    or ("release" in guard)!=(intent["phase"]=="RELEASED")):
                raise ValueError("Port rollback generation local retirement guard changed")
            # Recheck current local row/catalog, not merely the previous ACK.
            row=plane.conn.execute("SELECT name,endpoint_port,pending_allocation,delete_pending,pool_class "
                "FROM agent_remote_services WHERE name=? COLLATE NOCASE",(intent["name"],)).fetchone()
            if intent["phase"]=="LEGACY_FENCED":
                if row is None or tuple(row)!=(intent["name"],intent["original_port"],0,0,"normal"):
                    raise ValueError("Port rollback generation local endpoint changed")
            else:
                pub=v24.pending_web_agent_record(plane,intent["name"])
                if (row is not None or pub is None or pub["id"]!=sid or pub["generation"]!=intent["generation"]
                        or pub["server_epoch"]!=observed_epoch
                        or guard["release"]["release_digest"]!=intent["release_digest"]):
                    raise ValueError("Port rollback generation local FQDN changed")
            # For compensation, retain exact original target. A changed
            # destination requires a separately reviewed Agent target contract.
            candidate=stage["candidate"]["registry_service"]
            if (candidate["local_ip"],candidate["local_port"])!=(guard["intent"]["target_host"],guard["intent"]["target_port"]):
                raise ValueError("Port rollback generation target differs from retired Agent endpoint")
            state=runtime.load_client_state(root,strict=True)
            config=runtime._frpc_toml_path(root).read_text(encoding="utf-8")
            draft=runtime.render_port_rollback_candidate(config,state,stage)
            draft_digest=hashlib.sha256(draft.encode("utf-8")).hexdigest()
            key_path=_identity_key_path(root)
            public_key=mgmt.canonicalize_pubkey_from_private(key_path)
            prior=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,sid)
            if prior is not None:
                if not isinstance(prior,dict) or set(prior) not in ({"stage","ack"},{"stage","ack","registration"}):
                    raise ValueError("invalid local Port rollback generation")
                old=_validate_port_rollback_generation(prior["stage"])
                _validate_port_rollback_generation_ack(prior["ack"],old,public_key=public_key)
                if "registration" in prior:
                    registration=prior["registration"]
                    if not isinstance(registration,dict) or set(registration)!={"grant","proof"}:
                        raise ValueError("invalid retained local Port registration proof")
                    old_record={"stage":old,"ack":prior["ack"],"grant":registration["grant"]}
                    _validate_port_rollback_registration_proof(registration["proof"],old_record,public_key=public_key)
                    if old!=stage and (old["intent"]==intent or now<registration["grant"]["expires_at"]):
                        raise ValueError("local Port rollback registration grant retained")
                if old["intent"]["publication_id"]!=sid:
                    raise ValueError("local Port rollback generation identity changed")
                if old==stage:
                    if prior["ack"]["configuration_digest"]!=draft_digest:
                        raise ValueError("Port rollback generation local configuration changed")
                    return prior["ack"]
                if now<old["expires_at"]:
                    raise ValueError("different local rollback generation retained")
            receipt={"version":1,"state":"GENERATION_STAGED","activation":"NOT_ACTIVE",
                "stage_digest":stage["digest"],"owner_id":intent["owner_id"],"publication_id":sid,
                "server_epoch":observed_epoch,"generation":intent["next_generation"],
                "candidate_digest":_web_ingress_digest(stage["candidate"]),
                "configuration_digest":draft_digest,"observed_at":now}
            receipt["signature"]=mgmt.management_request_signer(key_path)(
                _rollback_generation_signature_message(receipt))
            _validate_port_rollback_generation_ack(receipt,stage,public_key=public_key)
            plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX+sid,json.dumps({"stage":stage,"ack":receipt},
                    sort_keys=True,separators=(",",":"))))
            return receipt
        return plane.operate("stage Port rollback generation","Signed detached native candidate; no runtime change",writer)


def store_agent_port_rollback_registration(plane,stage,grant,*,root=None,observed_epoch):
    """Persist exact enrolled proof for the one-shot native candidate owner.

    This is not a process start. The ordinary supervisor still rejects the
    detached configuration; the dedicated owner must recheck all state and
    verified native transport at the eventual start boundary.
    """
    import time
    import drlink_v24 as v24
    import drlink_v24_runtime as runtime
    import frp_mgmt_auth as mgmt
    from drlink_mgmt_sync import _identity_key_path
    from frp_control_locks import ExclusiveFileLock
    _validate_port_rollback_generation(stage)
    intent=stage["intent"];sid=intent["publication_id"]
    if (observed_epoch!=intent["server_epoch"] or
            v24.load_agent_identity(root).get("machine_id")!=intent["owner_id"]):
        raise ValueError("Port rollback registration Agent identity changed")
    # Existing generation storage revalidates local row, guard and draft.
    ack=store_agent_port_rollback_generation(plane,stage,root=root,observed_epoch=observed_epoch)
    record={"stage":stage,"ack":ack,"grant":grant}
    _validate_port_rollback_registration_grant(grant,record)
    path=runtime._client_state_path(root)
    with ExclusiveFileLock(path.with_name("client-synchronize.lock"),timeout=0), \
         ExclusiveFileLock(path.with_name("client-runtime-apply.lock"),timeout=0):
        def writer():
            now=int(time.time())
            if not grant["issued_at"]<=now<grant["expires_at"]:
                raise ValueError("Port rollback registration grant expired")
            local=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,sid)
            if (not isinstance(local,dict) or local.get("stage")!=stage or local.get("ack")!=ack):
                raise ValueError("Port rollback registration local generation changed")
            canonical=runtime._frpc_toml_path(root).read_text(encoding="utf-8")
            state=runtime.load_client_state(root,strict=True)
            draft=runtime.render_port_rollback_candidate(canonical,state,stage)
            if hashlib.sha256(draft.encode("utf-8")).hexdigest()!=ack["configuration_digest"]:
                raise ValueError("Port rollback registration draft changed")
            key=_identity_key_path(root)
            public_key=mgmt.canonicalize_pubkey_from_private(key)
            _validate_port_rollback_generation_ack(ack,stage,public_key=public_key)
            prior=local.get("registration")
            if prior is not None:
                if prior["grant"]!=grant:
                    raise ValueError("different local Port rollback registration grant retained")
                return _validate_port_rollback_registration_proof(prior["proof"],record,public_key=public_key)
            proof=_sign_port_rollback_registration(record,key)
            local={**local,"registration":{"grant":grant,"proof":proof}}
            plane.conn.execute("UPDATE system_meta SET value=? WHERE key=?",
                (json.dumps(local,sort_keys=True,separators=(",",":")),_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX+sid))
            return proof
        return plane.operate("prepare Port rollback registration","Retain one signed candidate proof; no runtime start",writer)


_PORT_WEB_AGENT_ROLLBACK_LAUNCH_PREFIX="port_web_agent_rollback_launch:"


def _validate_agent_rollback_launch(value,key):
    fields={"version","state","publication_id","grant_digest","stage_digest","boot_id",
        "invocation","observed_at","expires_at"}
    if (not isinstance(value,dict) or set(value)!=fields or type(value["version"]) is not int
            or value["version"]!=1 or value["state"] not in ("PENDING","CONSUMED","WITHDRAWN")
            or not isinstance(value["publication_id"],str) or not value["publication_id"]
            or any(not isinstance(value[k],str) or not re.fullmatch(r"[0-9a-f]{64}",value[k])
                for k in ("grant_digest","stage_digest"))
            or key!=_PORT_WEB_AGENT_ROLLBACK_LAUNCH_PREFIX+value["grant_digest"]
            or not isinstance(value["boot_id"],str) or not re.fullmatch(r"[0-9a-f-]{36}",value["boot_id"])
            or not isinstance(value["invocation"],str) or not re.fullmatch(r"[0-9a-f]{32}",value["invocation"])
            or type(value["observed_at"]) is not int or type(value["expires_at"]) is not int
            or not 0<value["expires_at"]-value["observed_at"]<=60):
        raise ValueError("invalid local Port rollback launch")
    return value


def agent_rollback_launches(conn):
    result={}
    for key,raw in conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
            (_PORT_WEB_AGENT_ROLLBACK_LAUNCH_PREFIX+"*",)):
        value=_validate_agent_rollback_launch(json.loads(raw,object_pairs_hook=_unique_json),key)
        result[value["grant_digest"]]=value
    return result


def _write_agent_rollback_launch(plane,value):
    key=_PORT_WEB_AGENT_ROLLBACK_LAUNCH_PREFIX+value["grant_digest"]
    _validate_agent_rollback_launch(value,key)
    plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key,json.dumps(value,sort_keys=True,separators=(",",":"))))


def retain_agent_rollback_launch(plane,stage,grant,*,invocation,boot_id):
    """Retain a fresh authenticated delivery; never refresh or reset a consumed attempt."""
    import time
    sid=stage["intent"]["publication_id"]
    def writer():
        now=int(time.time())
        local=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,sid)
        if (not isinstance(local,dict) or local.get("stage")!=stage
                or local.get("registration",{}).get("grant")!=grant):
            raise ValueError("Port rollback launch lacks retained signed registration")
        _validate_port_rollback_registration_grant(grant,{"stage":stage,"ack":local["ack"]})
        prior=agent_rollback_launches(plane.conn).get(grant["digest"])
        if prior is not None:
            return prior
        if not grant["issued_at"]<=now<grant["expires_at"]:
            raise ValueError("Port rollback launch grant expired")
        for value in agent_rollback_launches(plane.conn).values():
            if value["state"] in ("PENDING","CONSUMED") and now<value["expires_at"]:
                raise ValueError("another Port rollback launch retained")
        value={"version":1,"state":"PENDING","publication_id":sid,"grant_digest":grant["digest"],
            "stage_digest":stage["digest"],"boot_id":boot_id,"invocation":invocation,
            "observed_at":now,"expires_at":grant["expires_at"]}
        _write_agent_rollback_launch(plane,value)
        return value
    return plane.operate("retain rollback launch","Retain fresh native candidate delivery",writer)


def withdraw_agent_rollback_launches(plane,*,keep=None):
    """Authenticated omission or local shutdown fences only candidate attempts."""
    pending=[r for r in agent_rollback_launches(plane.conn).values()
        if r["state"]!="WITHDRAWN" and r["grant_digest"]!=keep]
    if not pending:
        return
    def writer():
        for r in agent_rollback_launches(plane.conn).values():
            if r["state"]!="WITHDRAWN" and r["grant_digest"]!=keep:
                _write_agent_rollback_launch(plane,{**r,"state":"WITHDRAWN"})
    plane.operate("withdraw rollback launch","Fence detached candidate; preserve consumed history",writer)


def agent_rollback_adoption(plane,launch):
    """Local continuation record cannot arm or revive a launch."""
    value=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_ADOPTION_PREFIX,launch["grant_digest"])
    if value is None:
        return None
    sid=launch["publication_id"]
    local=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,sid)
    if not isinstance(local,dict) or set(local)!={"stage","ack","registration"}:
        raise ValueError("rollback local adoption generation unavailable")
    record={"stage":local["stage"],"ack":local["ack"],"grant":local["registration"]["grant"]}
    if (not isinstance(value,dict) or set(value)!={"lease","observation"}
            or launch["state"]!="CONSUMED"):
        raise ValueError("rollback adoption requires consumed launch")
    lease=_validate_rollback_adoption_lease(value["lease"],record)
    if (lease["grant_digest"]!=launch["grant_digest"] or lease["stage_digest"]!=launch["stage_digest"]
            or value["observation"]["boot_id"]!=launch["boot_id"]
            or value["observation"]["invocation"]!=launch["invocation"]
            or _web_ingress_digest(_rollback_child_identity(value["observation"]))!=lease["child_identity"]):
        raise ValueError("rollback local adoption identity changed")
    return value


def retain_agent_rollback_adoption(plane,lease,observation,*,root=None,observed_epoch):
    """Persist a fresh authenticated lease only for the still-live exact child.

    Supervisor independently checks the process and its previous monotonic
    deadline before applying. The ledger never allows another process start.
    """
    import time
    import drlink_v24 as v24
    sid=lease["publication_id"]
    def writer():
        local=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,sid)
        if not isinstance(local,dict) or set(local)!={"stage","ack","registration"}:
            raise ValueError("rollback local adoption generation unavailable")
        record={"stage":local["stage"],"ack":local["ack"],"grant":local["registration"]["grant"]}
        _validate_rollback_adoption_lease(lease,record,fresh=True)
        if (lease["server_epoch"]!=observed_epoch or
                v24.load_agent_identity(root).get("machine_id")!=lease["owner_id"]):
            raise ValueError("rollback local adoption epoch or owner changed")
        launch=agent_rollback_launches(plane.conn).get(lease["grant_digest"])
        if launch is None or launch["state"]!="CONSUMED":
            raise ValueError("rollback adoption requires consumed launch")
        if (not isinstance(observation,dict) or observation.get("local_ready") is not True
                or not 0<=int(time.time())-observation["observed_at"]<3
                or any(observation[k]!=launch[k] for k in ("boot_id","invocation","grant_digest","stage_digest","expires_at"))
                or _web_ingress_digest(_rollback_child_identity(observation))!=lease["child_identity"]):
            raise ValueError("rollback adoption local live child changed")
        prior=agent_rollback_adoption(plane,launch)
        if prior is not None and prior["lease"]==lease:
            # A response may be repeated before the supervisor applies it.
            if observation.get("adoption_digest") not in (lease["digest"],lease["previous_digest"]):
                raise ValueError("rollback adoption local observation changed")
            return prior
        if prior is None:
            if (lease["sequence"]!=1 or "adoption_digest" in observation
                    or time.time()>=launch["expires_at"]):
                raise ValueError("rollback adoption original child expired")
        else:
            old=prior["lease"]
            if (lease["sequence"]!=old["sequence"]+1 or lease["previous_digest"]!=old["digest"]
                    or observation.get("adoption_digest")!=old["digest"]
                    or observation.get("adoption_expires_at")!=old["expires_at"]
                    or time.time()>=old["expires_at"] or lease["issued_at"]<old["issued_at"]
                    or lease["expires_at"]<=old["expires_at"]
                    or any(lease[k]!=old[k] for k in ("effect_digest","child_identity","native_identity"))):
                raise ValueError("rollback adoption renewal is stale or changed")
        value={"lease":lease,"observation":observation}
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (_PORT_WEB_AGENT_ROLLBACK_ADOPTION_PREFIX+launch["grant_digest"],json.dumps(value,sort_keys=True,separators=(",",":"))))
        return value
    return plane.operate("retain rollback adoption","Preserve exact existing child without spawn authority",writer)


def sign_agent_rollback_adoption_receipt(plane,lease,observation,*,root=None):
    import frp_mgmt_auth as mgmt
    from drlink_mgmt_sync import _identity_key_path
    launch=agent_rollback_launches(plane.conn).get(lease["grant_digest"])
    if launch is None or launch["state"]!="CONSUMED":
        raise ValueError("rollback adoption requires consumed launch")
    prior=agent_rollback_adoption(plane,launch)
    if prior is None or prior["lease"]!=lease:
        raise ValueError("rollback adoption lease not retained")
    context=agent_rollback_launch_context(plane,launch,root=root,adoption=lease)
    if hashlib.sha256(context["wire"].encode("utf-8")).hexdigest()!=observation["configuration_digest"]:
        raise ValueError("rollback adopted configuration changed")
    local=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,launch["publication_id"])
    record={"stage":local["stage"],"ack":local["ack"],"grant":local["registration"]["grant"]}
    receipt={"lease_digest":lease["digest"],"observation":observation}
    key=_identity_key_path(root)
    receipt["signature"]=mgmt.management_request_signer(key)(_rollback_adoption_signature_message(receipt))
    return _validate_rollback_adoption_receipt(receipt,lease,record,
        public_key=mgmt.canonicalize_pubkey_from_private(key),fresh=True)


def agent_rollback_launch_context(plane,launch,*,root=None,adoption=None):
    """Reconstruct the exact wire config under the caller's local runtime locks."""
    import time
    import drlink_v24 as v24
    import drlink_v24_runtime as runtime
    import frp_mgmt_auth as mgmt
    from drlink_mgmt_sync import _identity_key_path
    sid=launch["publication_id"]
    local=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_GENERATION_PREFIX,sid)
    if not isinstance(local,dict) or set(local)!={"stage","ack","registration"}:
        raise ValueError("local rollback registration unavailable")
    stage=local["stage"];intent=stage["intent"];registration=local["registration"]
    grant=registration["grant"]
    if adoption is not None:
        retained=agent_rollback_adoption(plane,launch)
        if retained is None or retained["lease"]!=adoption:
            raise ValueError("rollback local adoption authority changed")
        _validate_rollback_adoption_lease(adoption,{"stage":stage,"ack":local["ack"],"grant":grant},fresh=True)
    if (stage["digest"]!=launch["stage_digest"] or grant["digest"]!=launch["grant_digest"]
            or grant["expires_at"]!=launch["expires_at"]
            or not grant["issued_at"]<=int(time.time())<(adoption["expires_at"] if adoption is not None else grant["expires_at"])
            or v24.load_agent_identity(root).get("machine_id")!=intent["owner_id"]):
        raise ValueError("local rollback launch authority changed")
    observation=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_PREFIX,sid)
    if not isinstance(observation,dict) or observation.get("intent")!=intent:
        raise ValueError("local rollback observation changed")
    _validate_port_rollback_ack(observation["ack"],intent)
    guard=agent_port_web_executions(plane.conn).get(intent["name"].casefold())
    if (guard is None or guard["intent"]["digest"]!=intent["retirement_intent_digest"]
            or guard["intent"]["publication_id"]!=sid
            or ("release" in guard)!=(intent["phase"]=="RELEASED")):
        raise ValueError("local rollback retirement guard changed")
    row=plane.conn.execute("SELECT name,endpoint_port,pending_allocation,delete_pending,pool_class "
        "FROM agent_remote_services WHERE name=? COLLATE NOCASE",(intent["name"],)).fetchone()
    if intent["phase"]=="LEGACY_FENCED":
        if row is None or tuple(row)!=(intent["name"],intent["original_port"],0,0,"normal"):
            raise ValueError("local rollback endpoint changed")
    else:
        pub=v24.pending_web_agent_record(plane,intent["name"])
        if (row is not None or pub is None or pub["id"]!=sid or pub["generation"]!=intent["generation"]
                or pub["server_epoch"]!=intent["server_epoch"]
                or guard["release"]["release_digest"]!=intent["release_digest"]):
            raise ValueError("local rollback FQDN changed")
    candidate=stage["candidate"]["registry_service"]
    if (candidate["local_ip"],candidate["local_port"])!=(guard["intent"]["target_host"],guard["intent"]["target_port"]):
        raise ValueError("local rollback target changed")
    key=_identity_key_path(root)
    public_key=mgmt.canonicalize_pubkey_from_private(key)
    _validate_port_rollback_generation_ack(local["ack"],stage,public_key=public_key)
    record={"stage":stage,"ack":local["ack"],"grant":grant}
    wire=runtime.render_port_rollback_registration_candidate(
        runtime._frpc_toml_path(root).read_text(encoding="utf-8"),
        runtime.load_client_state(root,strict=True),record,registration["proof"],public_key=public_key)
    return {"wire":wire,"proxy_name":intent["candidate_proxy_name"],"expires_at":grant["expires_at"]}


def consume_agent_rollback_launch(plane,launch,*,invocation,boot_id,root=None):
    """Durable consume before process creation; a crash cannot replay the launch."""
    import time
    def writer():
        current=agent_rollback_launches(plane.conn).get(launch["grant_digest"])
        if (current!=launch or launch["state"]!="PENDING" or launch["invocation"]!=invocation
                or launch["boot_id"]!=boot_id or not 0<=time.time()-launch["observed_at"]<5
                or time.time()>=launch["expires_at"]):
            raise ValueError("Port rollback launch unavailable or consumed")
        context=agent_rollback_launch_context(plane,launch,root=root)
        _write_agent_rollback_launch(plane,{**launch,"state":"CONSUMED"})
        return context
    return plane.operate("consume rollback launch","Consume before one-shot child creation",writer)


def _prepare_port_rollback_abort(plane,hold,proof,*,recovery_epoch=None):
    """Mark an exact non-executable hold for withdrawal before registry writes."""
    sid=hold["request"]["intent"]["publication_id"]
    if not plane.conn.in_transaction or _port_rollback_holds(plane).get(sid)!=hold:
        raise ValueError("Port rollback abort reservation changed")
    _assert_port_rollback_hold_sqlite(plane,hold,release_only=True,recovery_epoch=recovery_epoch)
    _validate_port_rollback_native_proof(hold["request"],proof)
    if _rollback_effect(plane,sid,hold) is not None:
        raise ValueError("rollback registry effect must be reversed before reservation withdrawal")
    generation=_port_rollback_generation(plane,sid,hold)
    if generation is not None and "grant" in generation:
        # Candidate may have been registered: never release before the exact
        # grant expires and an independent native absence is observed.
        if proof["observed_at"]<generation["grant"]["expires_at"]:
            raise ValueError("Port rollback registration grant drain pending")
    if hold["state"]=="ABORTING":
        return hold
    result={**hold,"state":"ABORTING","abort_proof":proof}
    result["digest"]=_web_ingress_digest({k:v for k,v in result.items() if k!="digest"})
    _store_port_rollback_hold(plane,result)
    return result


def _commit_port_rollback_abort(plane,hold,state,*,recovery_epoch=None,final_absence=None):
    """Clear only the reserve-only transaction; never clear retirement history."""
    intent=hold["request"]["intent"]
    sid=intent["publication_id"]
    if (not plane.conn.in_transaction or hold["state"]!="ABORTING"
            or _port_rollback_holds(plane).get(sid)!=hold
            or _port_rollback_registry_successor(hold,state)!=state):
        raise ValueError("Port rollback abort registry or reservation changed")
    _assert_port_rollback_hold_sqlite(plane,hold,release_only=True,recovery_epoch=recovery_epoch)
    withdrawal=_interrupted_rollback_withdrawal(plane,sid,hold)
    if withdrawal is not None:
        if _rollback_effect(plane,sid,hold) is not None or _rollback_adoption(plane,sid,hold) is not None:
            raise ValueError("interrupted rollback effect still retained")
        _validate_port_rollback_native_proof(hold["request"],final_absence)
        final={**withdrawal,"state":"WITHDRAWN","final_epoch":recovery_epoch or intent["server_epoch"],
            "final_absence":final_absence}
        final["digest"]=_web_ingress_digest({k:v for k,v in final.items() if k!="digest"})
        _validate_interrupted_rollback_withdrawal(final,sid,terminal=True)
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
            (_PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX+intent["digest"],json.dumps(final,sort_keys=True,separators=(",",":"))))
        if plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                (_PORT_WEB_ROLLBACK_WITHDRAWING_PREFIX+sid,)).rowcount!=1:
            raise ValueError("interrupted rollback withdrawal CAS changed")
    if intent["phase"]=="RELEASED":
        if plane.conn.execute("UPDATE port_reservations SET released=1 WHERE public_port=? "
                "AND client_id=? AND service_id=? AND service_name=? AND released=0",
                (intent["candidate_port"],intent["owner_id"],sid,intent["name"])).rowcount!=1:
            raise ValueError("Port rollback abort SQLite reservation changed")
    if _port_rollback_generation(plane,sid,hold) is not None:
        if plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                (_PORT_WEB_ROLLBACK_GENERATION_PREFIX+sid,)).rowcount!=1:
            raise ValueError("Port rollback generation withdrawal changed")
    for prefix in (_PORT_WEB_ROLLBACK_HOLD_PREFIX,_PORT_WEB_ROLLBACK_PREFIX):
        if plane.conn.execute("DELETE FROM system_meta WHERE key=?",(prefix+sid,)).rowcount!=1:
            raise ValueError("Port rollback abort request changed")
    return {"state":"ABORTED","activation":"NOT_ACTIVE","publication_id":sid,
        "intent_digest":intent["digest"]}


class NativePortRollbackReservation:
    """Installed owner of non-executable compensation reservation/recovery.

    No candidate service projection or grant is created. A PREPARED hold
    survives every registry/mirror failure, expiry and restart. Recovery
    re-observes native absence, never treats a historical receipt as proof.
    """
    def __init__(self,plane,allocator,generation,*,current):
        import drlink_mcp_tls as tls
        if (type(generation) is not tls.NativeInstalledRelayFrontendGeneration
                or generation.base!=Path("/") or Path(plane.root or "/").resolve()!=Path("/")
                or not callable(current)):
            raise ValueError("Port rollback requires installed native reservation owner")
        tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
        self.plane,self.allocator,self.generation,self.current=plane,allocator,generation,current

    def _withdrawal_epoch(self,hold):
        sid=hold["request"]["intent"]["publication_id"]
        pending=_interrupted_rollback_withdrawal(self.plane,sid,hold)
        if pending is not None and getattr(self,"_interrupted_selection",None)!=pending["digest"]:
            raise ValueError("interrupted rollback requires selected cold withdrawal")
        epoch=getattr(self,"_recovery_epoch",None)
        if epoch is not None:
            from frp_server_config import load_config
            _assert_port_rollback_recovery_epoch(self.plane,hold,epoch)
            cfg=load_config(self.generation.base/"etc/drlink/config.json")
            if (_web_ingress_digest(cfg)!=hold["request"]["review"]["config_digest"]
                    or self.current(hold["request"]) is not True):
                raise ValueError("rollback recovery native authority changed")
        return epoch

    def assert_current(self,hold):
        from frp_server_config import load_config
        plane=self.plane
        sid=hold["request"]["intent"]["publication_id"]
        if (_port_rollback_holds(plane).get(sid)!=hold
                or (hold["state"]!="ABORTING" and
                    _web_ingress_digest(load_config(self.generation.base/"etc/drlink/config.json"))!=
                    hold["request"]["review"]["config_digest"])
                or self.current(hold["request"]) is not True):
            raise ValueError("Port rollback native reservation authority changed")
        cfg=load_config(self.generation.base/"etc/drlink/config.json")
        if Path(self.allocator.registry_file).resolve()!=_port_web_migration_registry(plane,cfg).resolve():
            raise ValueError("Port rollback allocator registry identity changed")
        _assert_port_rollback_hold_sqlite(plane,hold,release_only=hold["state"]=="ABORTING",
            recovery_epoch=self._withdrawal_epoch(hold) if hold["state"]=="ABORTING" else None)

    def run(self,sid,digest):
        import time
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("Port rollback reservation requires independent transaction")
        path=self.generation.base/"etc/drlink/config.json"
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            cfg=load_config(path)
            registry=_port_web_migration_registry(plane,cfg)
            if (Path(self.allocator.registry_file).resolve()!=registry.resolve()
                    or registry.is_symlink() or not registry.is_file()):
                raise ValueError("Port rollback allocator registry identity changed")
            state=self.allocator.load_registry()
            if _read_port_web_migration_registry(registry)!=state:
                raise ValueError("Port rollback canonical registry changed")
            hold=_port_rollback_holds(plane).get(sid)
            record=_port_rollback_record(plane,sid)
            if record is None or record["intent"]["digest"]!=digest:
                raise ValueError("Port rollback reservation request changed")
            if hold is not None and hold["state"]=="ABORTING":
                raise ValueError("Port rollback abort is retained; reservation cannot resume")
            if self.current(record) is not True:
                raise ValueError("Port rollback native reservation owner unavailable")
            if hold is None:
                if (record["ack"] is None or record["ack"]["local_state"]=="PORT_NOT_ARMED"
                        or record["intent"]["retirement_result_digest"] is None
                        or (record["intent"]["phase"]=="LEGACY_FENCED"
                            and int(time.time())<record["review"]["retirement"]["grant_expires_at"])):
                    raise ValueError("Port rollback Agent retirement or prior grant drain pending")
                # Before creating a durable claim, the existing registry and
                # legacy mirror must both show the original exact projection.
                before=_port_rollback_registry_projection(record,state)
                mirror=registry.resolve().parent.parent/"registry.json"
                if mirror!=registry.resolve() and os.path.lexists(mirror):
                    if mirror.is_symlink() or not mirror.is_file() or _port_rollback_registry_projection(
                            record,_read_port_web_migration_registry(mirror))!=before:
                        raise ValueError("Port rollback legacy registry predecessor changed")
                if registry.is_symlink() or not registry.is_file():
                    raise ValueError("Port rollback live registry unavailable")
                proof=observe_port_rollback_candidate_absence(plane,record)
                def prepare():
                    if (load_config(path)!=cfg or self.allocator.load_registry()!=state
                            or self.current(record) is not True):
                        raise ValueError("Port rollback authority changed before claim")
                    return _prepare_port_rollback_reservation(plane,record,cfg,state,proof)
                hold=plane.operate("prepare Port rollback reservation","Retain numeric candidate quarantine",prepare)
            return self._reconcile_registry(hold)

    def stage_generation(self,sid,digest,*,registration_stage=None):
        """Exact candidate stage or explicit single-use registration grant."""

        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("Port rollback generation requires independent transaction")
        path=self.generation.base/"etc/drlink/config.json"
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            cfg=load_config(path)
            registry=_port_web_migration_registry(plane,cfg)
            if (Path(self.allocator.registry_file).resolve()!=registry.resolve()
                    or registry.is_symlink() or not registry.is_file()):
                raise ValueError("Port rollback generation registry identity changed")
            hold=_port_rollback_holds(plane).get(sid)
            if hold is None or hold["state"]!="RESERVED" or hold["request"]["intent"]["digest"]!=digest:
                raise ValueError("Port rollback generation reservation unavailable")
            self.assert_current(hold)
            if _rollback_effect(plane,sid,hold) is not None:
                raise ValueError("rollback registry effect requires exact recovery")
            state=self.allocator.load_registry()
            mirror=registry.resolve().parent.parent/"registry.json"
            if mirror!=registry.resolve() and os.path.lexists(mirror):
                if mirror.is_symlink() or not mirror.is_file():
                    raise ValueError("Port rollback generation legacy registry unavailable")
                legacy=_read_port_web_migration_registry(mirror)
                if _port_rollback_registry_successor(hold,legacy)!=legacy:
                    raise ValueError("Port rollback generation legacy reservation changed")
            proof=observe_port_rollback_candidate_absence(plane,hold["request"])
            def writer():
                self.assert_current(hold)
                if load_config(path)!=cfg or self.allocator.load_registry()!=state:
                    raise ValueError("Port rollback generation authority changed")
                if registration_stage is not None:
                    return _authorize_port_rollback_registration(plane,hold,cfg,state,proof,registration_stage)
                return _stage_port_rollback_generation(plane,hold,cfg,state,proof)
            return plane.operate("stage Port rollback generation" if registration_stage is None else
                "authorize Port rollback candidate registration","Retain exact candidate authority; no data admission",writer)

    def assert_effect_current(self,hold,effect,proof,*,reverse=False):
        """Revalidate exact durable effect and independent observation at each CAS."""
        from frp_server_config import load_config
        plane=self.plane;sid=hold["request"]["intent"]["publication_id"]
        cfg=load_config(self.generation.base/"etc/drlink/config.json")
        if (_port_rollback_holds(plane).get(sid)!=hold
                or _rollback_effect(plane,sid,hold)!=effect
                or self.current(hold["request"]) is not True
                or Path(self.allocator.registry_file).resolve()!=_port_web_migration_registry(plane,cfg).resolve()):
            raise ValueError("rollback registry effect owner changed")
        if reverse:
            _assert_port_rollback_hold_sqlite(plane,hold,release_only=True,recovery_epoch=self._withdrawal_epoch(hold))
            row=_port_rollback_source_row(plane,hold["request"]["intent"]["owner_id"],hold["request"]["intent"]["name"])
            if _web_ingress_digest(dict(row))!=hold["request"]["review"]["source_digest"]:
                raise ValueError("rollback registry effect predecessor changed")
            _validate_port_rollback_native_proof(hold["request"],proof)
            record=_port_rollback_generation(plane,sid,hold)
            if proof["observed_at"]<record["grant"]["expires_at"] or effect["state"]!="REVERSING":
                raise ValueError("rollback registry effect grant drain pending")
        else:
            _assert_port_rollback_generation_current(plane,hold,cfg,self.allocator.load_registry())
            record=_port_rollback_generation(plane,sid,hold)
            state=self.allocator.load_registry()
            client=state["clients"][hold["request"]["intent"]["owner_id"]]
            _validate_port_rollback_child_receipt(record["child"],record,public_key=client["mgmt_pubkey"],fresh=True)
            _validate_port_rollback_child_receipt(effect["child"],record,public_key=client["mgmt_pubkey"])
            _validate_rollback_correlated_proof(proof,record)
            if (effect["state"]=="REVERSING" or any(proof[k]!=effect["proof"][k] for k in
                    ("run_id","request_id","listener","boot_id","invocation","pid","process_start"))):
                raise ValueError("rollback registry effect native identity changed")
        return True

    def reconcile_generation_registry(self,sid,digest,grant_digest,*,reverse=False):
        """Actual disabled successor registry CAS, with crash-safe exact reversal.

        Publication/lease/frontend and data admission remain unchanged. The
        effect ledger is subordinate to the original hold, never a grant.
        """
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        from drlink_v24_runtime import remote_service_proxy_id
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("rollback registry effect requires independent transaction")
        path=self.generation.base/"etc/drlink/config.json"
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            cfg=load_config(path)
            registry=_port_web_migration_registry(plane,cfg)
            if (Path(self.allocator.registry_file).resolve()!=registry.resolve()
                    or registry.is_symlink() or not registry.is_file()):
                raise ValueError("rollback registry effect registry identity changed")
            hold=_port_rollback_holds(plane).get(sid)
            if (hold is None or hold["state"]!="RESERVED"
                    or hold["request"]["intent"]["digest"]!=digest or self.current(hold["request"]) is not True):
                raise ValueError("rollback registry effect reservation changed")
            record=_port_rollback_generation(plane,sid,hold)
            if record is None or record.get("grant",{}).get("digest")!=grant_digest or "child" not in record:
                raise ValueError("rollback registry effect requires exact correlated generation")
            effect=_rollback_effect(plane,sid,hold)
            state=self.allocator.load_registry()
            if reverse:
                if effect is None:
                    raise ValueError("rollback registry effect unavailable for reversal")
                _assert_port_rollback_hold_sqlite(plane,hold,release_only=True,recovery_epoch=self._withdrawal_epoch(hold))
                proof=observe_port_rollback_candidate_absence(plane,hold["request"])
                _validate_port_rollback_native_proof(hold["request"],proof)
                adoption=_rollback_adoption(plane,sid,hold,effect)
                if proof["observed_at"]<max(record["grant"]["expires_at"],
                        adoption["lease"]["expires_at"] if adoption else 0):
                    raise ValueError("rollback registry effect grant drain pending")
                _rollback_effect_registry_views(hold,effect,state)
                def prepare_reverse():
                    if (_rollback_effect(plane,sid,hold)!=effect or self.current(hold["request"]) is not True
                            or self.allocator.load_registry()!=state):
                        raise ValueError("rollback registry reversal authority changed")
                    if _rollback_adoption(plane,sid,hold,effect)!=adoption:
                        raise ValueError("rollback adoption changed before reversal")
                    if adoption is not None:
                        if plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                                (_PORT_WEB_ROLLBACK_ADOPTION_PREFIX+sid,)).rowcount!=1:
                            raise ValueError("rollback adoption withdrawal changed")
                    changed=_rollback_effect_state(effect,"REVERSING")
                    _store_rollback_effect(plane,sid,changed)
                    self.assert_effect_current(hold,changed,proof,reverse=True)
                    return changed
                if effect["state"]!="REVERSING":
                    effect=plane.operate("prepare rollback registry reversal","Retain exact compensation until native absence",prepare_reverse)
            else:
                self.assert_current(hold)
                if _rollback_adoption(plane,sid,hold,effect) is not None:
                    raise ValueError("rollback adopted generation requires continuation owner")
                proof=observe_port_rollback_candidate_registration(plane,sid,grant_digest)
                _validate_rollback_correlated_proof(proof,record)
                if effect is None:
                    intent=record["stage"]["intent"]
                    _assert_port_rollback_generation_current(plane,hold,cfg,state)
                    prior=state["clients"][intent["owner_id"]]["services"].get(remote_service_proxy_id(intent["name"]))
                    effect={"version":1,"state":"APPLYING","activation":"NOT_ACTIVE","hold_digest":hold["digest"],
                        "stage_digest":record["stage"]["digest"],"grant_digest":grant_digest,"child":record["child"],
                        "proof":proof,"prior_service":prior,
                        "candidate_service":{**record["stage"]["candidate"]["registry_service"],"name":intent["candidate_proxy_id"]}}
                    effect["digest"]=_web_ingress_digest(effect)
                    _rollback_effect_registry_views(hold,effect,state)
                    def prepare():
                        if (_rollback_effect(plane,sid,hold) is not None or self.current(hold["request"]) is not True
                                or self.allocator.load_registry()!=state or load_config(path)!=cfg):
                            raise ValueError("rollback registry effect preparation changed")
                        _store_rollback_effect(plane,sid,effect)
                        self.assert_effect_current(hold,effect,proof)
                        return effect
                    effect=plane.operate("prepare rollback registry effect","Retain exact disabled successor before registry writes",prepare)
            self.assert_effect_current(hold,effect,proof,reverse=reverse)
            prior,successor,_=_rollback_effect_registry_views(hold,effect,state)
            target=prior if reverse else successor
            self.allocator.commit_port_rollback_effect_registry(self,hold,effect,state,target,proof,reverse=reverse)
            proof=(observe_port_rollback_candidate_absence(plane,hold["request"]) if reverse else
                observe_port_rollback_candidate_registration(plane,sid,grant_digest))
            def commit():
                self.assert_effect_current(hold,effect,proof,reverse=reverse)
                if self.allocator.load_registry()!=target:
                    raise ValueError("rollback registry effect live readback changed")
                mirror=registry.resolve().parent.parent/"registry.json"
                if mirror!=registry.resolve() and os.path.lexists(mirror):
                    if mirror.is_symlink() or not mirror.is_file():
                        raise ValueError("rollback registry effect mirror unavailable")
                    _,_,side=_rollback_effect_registry_views(hold,effect,_read_port_web_migration_registry(mirror))
                    if side!=("PREDECESSOR" if reverse else "CANDIDATE"):
                        raise ValueError("rollback registry effect mirror readback changed")
                if reverse:
                    if plane.conn.execute("DELETE FROM system_meta WHERE key=?",(_PORT_WEB_ROLLBACK_EFFECT_PREFIX+sid,)).rowcount!=1:
                        raise ValueError("rollback registry effect reversal changed")
                    return {"state":"REGISTRY_REVERSED","activation":"NOT_ACTIVE"}
                changed=_rollback_effect_state(effect,"REGISTRY_COMMITTED")
                _store_rollback_effect(plane,sid,changed)
                return changed
            return plane.operate("commit rollback registry effect","Retain disabled registry or exact predecessor",commit)

    def adopt_existing_child(self,sid,digest,grant_digest):
        """Explicit selected owner: continuation only, no new native registration."""
        import time
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("rollback adoption requires independent transaction")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            hold=_port_rollback_holds(plane).get(sid)
            if hold is None or hold["request"]["intent"]["digest"]!=digest or hold["state"]!="RESERVED":
                raise ValueError("rollback adoption reservation changed")
            self.assert_current(hold)
            effect=_rollback_effect(plane,sid,hold)
            if effect is None or effect["state"]!="REGISTRY_COMMITTED":
                raise ValueError("rollback adoption requires committed disabled registry")
            record=_port_rollback_generation(plane,sid,hold)
            if record["grant"]["digest"]!=grant_digest:
                raise ValueError("rollback adoption grant changed")
            prior=_rollback_adoption(plane,sid,hold,effect)
            cfg=load_config(self.generation.base/"etc/drlink/config.json")
            state=self.allocator.load_registry()
            registry=_port_web_migration_registry(plane,cfg)
            if registry.is_symlink() or not registry.is_file() or _rollback_effect_registry_views(hold,effect,state)[2]!="CANDIDATE":
                raise ValueError("rollback adoption registry unavailable")
            mirror=registry.resolve().parent.parent/"registry.json"
            if mirror!=registry.resolve() and os.path.lexists(mirror):
                if mirror.is_symlink() or not mirror.is_file() or _rollback_effect_registry_views(
                        hold,effect,_read_port_web_migration_registry(mirror))[2]!="CANDIDATE":
                    raise ValueError("rollback adoption registry mirror unavailable")
            # Idempotent delivery of an unacknowledged lease, not a renewal.
            if prior is not None and prior["receipt"] is None:
                _validate_rollback_adoption_lease(prior["lease"],record,effect=effect,fresh=True)
                return prior
            proof=observe_port_rollback_candidate_registration(plane,sid,grant_digest,adoption=prior)
            client=state["clients"][hold["request"]["intent"]["owner_id"]]
            if prior is None:
                _validate_port_rollback_child_receipt(record["child"],record,public_key=client["mgmt_pubkey"],fresh=True)
                _validate_rollback_correlated_proof(proof,record)
            else:
                _validate_rollback_adopted_native_proof(proof,record,effect,prior,
                    public_key=client["mgmt_pubkey"])
            lease=_new_rollback_adoption_lease(record,effect,prior,proof)
            value={"lease":lease,"receipt":None}
            def writer():
                self.assert_current(hold)
                if (_rollback_effect(plane,sid,hold)!=effect or _rollback_adoption(plane,sid,hold,effect)!=prior
                        or _port_rollback_generation(plane,sid,hold)!=record
                        or load_config(self.generation.base/"etc/drlink/config.json")!=cfg
                        or self.allocator.load_registry()!=state
                        or not 0<=int(time.time())-proof["observed_at"]<5
                        or time.time()>=(prior["lease"]["expires_at"] if prior else record["grant"]["expires_at"])):
                    raise ValueError("rollback adoption authority changed before commit")
                _assert_port_rollback_generation_current(plane,hold,cfg,state)
                _validate_rollback_adoption_lease(lease,record,effect=effect,fresh=True)
                _store_rollback_adoption(plane,sid,value)
                return value
            return plane.operate("adopt existing rollback child","Retain bounded exact child; no data admission",writer)

    def review_publication_successor(self,sid,digest,grant_digest):
        """Selected current owner; detached SQL/route/lease projection only."""
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("rollback publication review requires independent transaction")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            hold=_port_rollback_holds(plane).get(sid)
            if hold is None or hold["request"]["intent"]["digest"]!=digest or hold["state"]!="RESERVED":
                raise ValueError("rollback publication reservation changed")
            self.assert_current(hold)
            record=_port_rollback_generation(plane,sid,hold)
            effect=_rollback_effect(plane,sid,hold)
            adoption=_rollback_adoption(plane,sid,hold,effect)
            if (record is None or record.get("grant",{}).get("digest")!=grant_digest
                    or effect is None or effect["state"]!="REGISTRY_COMMITTED"
                    or adoption is None or adoption["receipt"] is None):
                raise ValueError("rollback publication requires current adopted child")
            cfg=load_config(self.generation.base/"etc/drlink/config.json")
            state=self.allocator.load_registry()
            registry=_port_web_migration_registry(plane,cfg)
            mirror=registry.resolve().parent.parent/"registry.json"
            if (registry.is_symlink() or not registry.is_file()
                    or mirror!=registry.resolve() and os.path.lexists(mirror)
                    and (mirror.is_symlink() or not mirror.is_file() or _rollback_effect_registry_views(
                        hold,effect,_read_port_web_migration_registry(mirror))[2]!="CANDIDATE")):
                raise ValueError("rollback publication registry authority unavailable")
            proof=observe_port_rollback_candidate_registration(plane,sid,grant_digest,adoption=adoption)
            key=state["clients"][hold["request"]["intent"]["owner_id"]]["mgmt_pubkey"]
            _validate_rollback_adopted_native_proof(proof,record,effect,adoption,public_key=key)
            plane.conn.execute("BEGIN IMMEDIATE")
            try:
                self.assert_current(hold)
                result=_review_rollback_publication_locked(plane,hold,cfg,state)
                if (_rollback_adoption(plane,sid,hold,effect)!=adoption
                        or self.allocator.load_registry()!=state
                        or load_config(self.generation.base/"etc/drlink/config.json")!=cfg):
                    raise ValueError("rollback publication review authority changed")
                _validate_rollback_adopted_native_proof(proof,record,effect,adoption,public_key=key)
            finally:
                plane._rollback_open_transaction()
            self.assert_current(hold)
            return result

    def commit_cold_publication(self,sid,digest,grant_digest,review_digest):
        """Explicit native cold RELEASED transaction; keep successor disabled."""
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("rollback publication commit requires independent owner")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            hold=_port_rollback_holds(plane).get(sid)
            if hold is None or hold["request"]["intent"]["digest"]!=digest:
                raise ValueError("rollback publication reservation changed")
            retained=_rollback_publication_preparation(plane,sid,hold)
            if retained is not None:
                record=_port_rollback_generation(plane,sid,hold)
                if (retained["state"]!="SQL_COMMITTED_COLD" or retained["review"]["digest"]!=review_digest
                        or record["grant"]["digest"]!=grant_digest):
                    raise ValueError("rollback publication committed selection changed")
                # Historical readback, not current serving authority. Never
                # replay the commit or reuse the expired registration grant.
                plane.conn.execute("BEGIN IMMEDIATE")
                try:
                    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()[0]
                    _assert_committed_cold_publication_sqlite(plane,hold,retained,epoch)
                finally:
                    plane._rollback_open_transaction()
                return {"state":retained["state"],"activation":"NOT_ACTIVE","preparation":retained}
            if hold["request"]["intent"]["phase"]!="RELEASED":
                raise ValueError("rollback cold commit requires RELEASED predecessor")
            self.assert_current(hold)
            record=_port_rollback_generation(plane,sid,hold)
            effect=_rollback_effect(plane,sid,hold)
            adoption=_rollback_adoption(plane,sid,hold,effect)
            if (record is None or record.get("grant",{}).get("digest")!=grant_digest
                    or effect is None or effect["state"]!="REGISTRY_COMMITTED"
                    or adoption is None or adoption["receipt"] is None):
                raise ValueError("rollback publication requires current adopted child")
            if _web_relay_leases_locked(plane)[0]:
                raise ValueError("rollback cold commit cannot replace live Web cohort")
            cfg_path=self.generation.base/"etc/drlink/config.json"
            cfg=load_config(cfg_path)
            state=self.allocator.load_registry()
            registry=_port_web_migration_registry(plane,cfg)
            mirror=registry.resolve().parent.parent/"registry.json"
            def registry_current():
                return (not registry.is_symlink() and registry.is_file()
                    and _read_port_web_migration_registry(registry)==state
                    and self.allocator.load_registry()==state
                    and _rollback_effect_registry_views(hold,effect,state)[2]=="CANDIDATE"
                    and (mirror==registry.resolve() or not os.path.lexists(mirror)
                        or (not mirror.is_symlink() and mirror.is_file()
                            and _rollback_effect_registry_views(hold,effect,_read_port_web_migration_registry(mirror))[2]=="CANDIDATE")))
            if not registry_current():
                raise ValueError("rollback publication registry authority unavailable")
            raw=self.generation.render_candidate([])[0]
            cold=_port_cold_frontend_identity(self.generation,raw)
            proof=observe_port_rollback_candidate_registration(plane,sid,grant_digest,adoption=adoption)
            key=state["clients"][hold["request"]["intent"]["owner_id"]]["mgmt_pubkey"]
            def native_current():
                if (self.current(hold["request"]) is not True or load_config(cfg_path)!=cfg
                        or not registry_current() or self.generation.render_candidate([])[0]!=raw
                        or _port_cold_frontend_identity(self.generation,raw)!=cold):
                    raise ValueError("rollback cold native authority changed")
                _validate_rollback_adopted_native_proof(proof,record,effect,adoption,public_key=key)
            def writer():
                self.assert_current(hold)
                native_current()
                review=_review_rollback_publication_locked(plane,hold,cfg,state)
                if review["digest"]!=review_digest:
                    raise ValueError("rollback publication selected review changed")
                result=_write_cold_rollback_publication(plane,hold,cfg,state,review,proof,cold)
                native_current()
                return result
            result=plane._mutate("prepare cold rollback publication",
                "Commit same-ID disabled Port generation; retain all native and allocator fences",writer)
            prepared=result["preparation"]
            if (plane.current_revision()!=prepared["review"]["successor_plan"]["revision"]
                    or plan_pending_web_ingress(plane)!=prepared["review"]["successor_plan"]
                    or _port_rollback_holds(plane).get(sid)!=hold
                    or _rollback_publication_preparation(plane,sid,hold)!=prepared
                    or not registry_current()):
                raise ValueError("rollback cold SQL commit readback changed")
            return result

    def review_committed_cold_recovery(self,sid,preparation_digest,current_epoch):
        """Fresh restart observation; no replay, registry write or data grant.

        The previous boot/epoch observations are immutable history only.
        This selects the current disabled successor after the old bounded
        child authority has drained and proves fresh native absence.
        """
        import time
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("rollback committed recovery requires independent owner")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            hold=_port_rollback_holds(plane).get(sid)
            prepared=_rollback_publication_preparation(plane,sid,hold)
            if prepared is None or prepared["digest"]!=preparation_digest:
                raise ValueError("rollback committed recovery preparation changed")
            record=_port_rollback_generation(plane,sid,hold)
            effect=_rollback_effect(plane,sid,hold)
            adoption=_rollback_adoption(plane,sid,hold,effect)
            deadline=max(record["grant"]["expires_at"],adoption["lease"]["expires_at"])
            if time.time()<deadline:
                raise ValueError("rollback committed recovery prior grant drain pending")
            cfg_path=self.generation.base/"etc/drlink/config.json"
            cfg=load_config(cfg_path)
            registry=_port_web_migration_registry(plane,cfg)
            mirror=registry.resolve().parent.parent/"registry.json"
            state=self.allocator.load_registry()
            raw=self.generation.render_candidate([])[0]
            cold=_port_cold_frontend_identity(self.generation,raw)
            intent=hold["request"]["intent"]
            def current():
                if (self.current(hold["request"]) is not True or load_config(cfg_path)!=cfg
                        or _web_ingress_digest(cfg)!=hold["request"]["review"]["config_digest"]
                        or Path(self.allocator.registry_file).resolve()!=registry.resolve()
                        or registry.is_symlink() or not registry.is_file()
                        or _read_port_web_migration_registry(registry)!=state
                        or self.allocator.load_registry()!=state
                        or _rollback_effect_registry_views(hold,effect,state)[2]!="CANDIDATE"
                        or _relay_management_identity(state["clients"][intent["owner_id"]])!=hold["request"]["review"]["enrollment_binding"]
                        or (mirror!=registry.resolve() and os.path.lexists(mirror)
                            and (mirror.is_symlink() or not mirror.is_file() or _rollback_effect_registry_views(
                                hold,effect,_read_port_web_migration_registry(mirror))[2]!="CANDIDATE"))
                        or self.generation.render_candidate([])[0]!=raw
                        or _port_cold_frontend_identity(self.generation,raw)!=cold):
                    raise ValueError("rollback committed recovery native or registry authority changed")
            def snapshot():
                plane.conn.execute("BEGIN IMMEDIATE")
                try:
                    _assert_committed_cold_publication_sqlite(plane,hold,prepared,current_epoch)
                    current()
                    return plan_pending_web_ingress(plane)
                finally:
                    plane._rollback_open_transaction()
            prior=snapshot()
            proof=observe_port_rollback_candidate_absence(plane,hold["request"])
            _validate_port_rollback_native_proof(hold["request"],proof)
            _validate_rollback_cold_frontend_receipt(cold)
            if proof["boot_id"]!=cold["boot_id"] or proof["observed_at"]<deadline:
                raise ValueError("rollback committed recovery absence predates drain or boot changed")
            if snapshot()!=prior:
                raise ValueError("rollback committed recovery plan changed")
            _validate_port_rollback_native_proof(hold["request"],proof)
            result={"version":1,"state":"COLD_RECOVERY_OBSERVED","activation":"NOT_ACTIVE",
                "publication_id":sid,"preparation_digest":prepared["digest"],
                "retained_epoch":intent["server_epoch"],"current_epoch":current_epoch,
                "plan_digest":prior["digest"],"cold_frontend":cold,"absence":proof}
            recovery=_rollback_publication_recovery(plane,sid,hold)
            if recovery is not None:
                result["retirement_digest"]=recovery["digest"]
            result["digest"]=_web_ingress_digest(result)
            return result

    def observe_registration(self,sid,digest,grant_digest):
        """Read-only exact selected-owner observation; never switch frontend."""
        from frp_control_locks import acquire_lifecycle_lock
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("rollback candidate observation requires independent transaction")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            hold=_port_rollback_holds(plane).get(sid)
            if hold is None or hold["state"]!="RESERVED" or hold["request"]["intent"]["digest"]!=digest:
                raise ValueError("rollback candidate observation reservation changed")
            self.assert_current(hold)
            receipt=observe_port_rollback_candidate_registration(plane,sid,grant_digest)
            self.assert_current(hold)
            return receipt

    def withdraw_interrupted_frontend(self,sid,digest,current_epoch):
        """Explicit cold pre-SQL cancellation; resume the exact interrupted CAS."""
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        import drlink_mcp_tls as tls
        from drlink_frpc_supervisor import process_start
        plane=self.plane
        if plane.conn.in_transaction or getattr(self,"_interrupted_selection",None) is not None:
            raise ValueError("interrupted rollback requires independent cold owner")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            hold=_port_rollback_holds(plane).get(sid)
            if hold is None or hold["request"]["intent"]["digest"]!=digest:
                raise ValueError("interrupted rollback selection changed")
            recovery=_rollback_publication_recovery(plane,sid,hold)
            pending=_interrupted_rollback_withdrawal(plane,sid,hold)
            if (recovery is None)==(pending is None):
                raise ValueError("interrupted rollback exact retained recovery unavailable")
            retained=recovery if recovery is not None else pending["recovery"]
            if retained["state"]!="COLD_RETIRED" or retained["sql_preparation_digest"] is not None:
                raise ValueError("interrupted rollback requires retired pre-SQL authority")
            cfg_path=self.generation.base/"etc/drlink/config.json"
            cfg=load_config(cfg_path)
            registry=_port_web_migration_registry(plane,cfg)
            state=self.allocator.load_registry()
            mirror=registry.resolve().parent.parent/"registry.json"
            raw=self.generation.render_candidate([])[0]
            cold=_port_cold_frontend_identity(self.generation,raw)
            original=hold["request"]
            effect=_rollback_effect(plane,sid,hold)
            client=state["clients"][original["intent"]["owner_id"]]
            def current():
                epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
                return (epoch is not None and epoch[0]==current_epoch
                    and self.current(original) is True
                    and _web_ingress_digest(cfg)==original["review"]["config_digest"]
                    and load_config(cfg_path)==cfg and self.allocator.load_registry()==state
                    and Path(self.allocator.registry_file).resolve()==registry.resolve()
                    and not registry.is_symlink() and _read_port_web_migration_registry(registry)==state
                    and _relay_management_identity(client)==original["review"]["enrollment_binding"]
                    and not _web_relay_leases_locked(plane)[0]
                    and tls._read_private_relay_frontend_journal(self.generation.base) is None
                    and not tls._read_web_resource_inventory(self.generation.base)
                    and self.generation.render_candidate([])[0]==raw
                    and _port_cold_frontend_identity(self.generation,raw)==cold
                    and not any(process_start(pid)==start for pid,start in retained["workers"].get(cold["boot_id"],[])))
            if not current():
                raise ValueError("interrupted rollback cold authority changed")
            if effect is not None:
                _rollback_effect_registry_views(hold,effect,state)
                if mirror!=registry.resolve() and os.path.lexists(mirror):
                    if mirror.is_symlink() or not mirror.is_file():
                        raise ValueError("interrupted rollback registry mirror unavailable")
                    _rollback_effect_registry_views(hold,effect,_read_port_web_migration_registry(mirror))
            else:
                _port_rollback_registry_successor(hold,state)
            record=_port_rollback_generation(plane,sid,hold)
            adoption=_rollback_adoption(plane,sid,hold,effect) if recovery is not None else pending["adoption"]
            proof=observe_port_rollback_candidate_absence(plane,original)
            _validate_port_rollback_native_proof(original,proof)
            if proof["boot_id"]!=cold["boot_id"] or proof["observed_at"]<max(
                    record["grant"]["expires_at"],adoption["lease"]["expires_at"]):
                raise ValueError("interrupted rollback prior grant drain or boot proof pending")
            if recovery is not None:
                _validate_rollback_adopted_native_proof(retained["native_intent"]["native_proof"],
                    record,effect,adoption,public_key=client["mgmt_pubkey"],fresh=False)
                def writer():
                    if not current():
                        raise ValueError("interrupted rollback cold authority changed before archive")
                    result=_begin_interrupted_rollback_withdrawal(plane,hold,recovery,current_epoch,cold,proof)
                    if not current():
                        raise ValueError("interrupted rollback cold authority changed during archive")
                    return result
                pending=plane.operate("select interrupted rollback withdrawal",
                    "Preserve pre-SQL recovery and adopted native history before reversal",writer)
            else:
                _assert_rollback_recovery_data(plane,hold,retained)
                if not current():
                    raise ValueError("interrupted rollback cold authority changed on retry")
        # Reuse existing mirror/live Registry CAS and numeric abort. They
        # independently acquire the same locks and re-observe native absence.
        self._interrupted_selection=pending["digest"]
        if current_epoch!=original["intent"]["server_epoch"]:
            self._recovery_epoch=current_epoch
        original_current=self.current
        # During the separate CAS steps preserve the exact cold generation
        # and fresh epoch, without pinning the Registry to its old side.
        def cold_current(item):
            epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
            live=load_config(cfg_path)
            observed=_read_port_web_migration_registry(registry)
            return (original_current(item) is True and epoch is not None and epoch[0]==current_epoch
                and live==cfg and Path(self.allocator.registry_file).resolve()==registry.resolve()
                and not registry.is_symlink()
                and _relay_management_identity(observed["clients"].get(original["intent"]["owner_id"]))==
                    original["review"]["enrollment_binding"]
                and tls._read_private_relay_frontend_journal(self.generation.base) is None
                and not tls._read_web_resource_inventory(self.generation.base)
                and not _web_relay_leases_locked(plane)[0]
                and _port_cold_frontend_identity(self.generation,raw)==cold
                and not any(process_start(pid)==start for pid,start in retained["workers"].get(cold["boot_id"],[])))
        self.current=cold_current
        try:
            if _rollback_effect(plane,sid,hold) is not None:
                self.reconcile_generation_registry(sid,digest,record["grant"]["digest"],reverse=True)
            result=self.abort(sid,digest)
            archived=interrupted_rollback_withdrawal_history(plane,digest)
            if archived is None or archived["hold"]["request"]["intent"]["publication_id"]!=sid:
                raise ValueError("interrupted rollback terminal history unavailable")
            return {**result,"state":"INTERRUPTED_WITHDRAWN","history_digest":archived["digest"]}
        finally:
            self.current=original_current
            self._recovery_epoch=None
            self._interrupted_selection=None

    def recover_stale_epoch(self,sid,digest,current_epoch):
        """Explicit selected cold owner: reverse old effects, then withdraw.

        Preserve all original history and guard identities. The fresh epoch
        is a recovery target, never a substitute for the old signed epoch.
        Each existing reverse/abort CAS rechecks it and independent absence.
        No native registration, lease renewal or serving authority is issued.
        """
        plane=self.plane
        if plane.conn.in_transaction or getattr(self,"_recovery_epoch",None) is not None:
            raise ValueError("rollback epoch recovery requires independent owner")
        hold=_port_rollback_holds(plane).get(sid)
        if hold is None or hold["request"]["intent"]["digest"]!=digest:
            raise ValueError("rollback epoch recovery request changed")
        _assert_port_rollback_recovery_epoch(plane,hold,current_epoch)
        self._recovery_epoch=current_epoch
        try:
            self._withdrawal_epoch(hold)
            effect=_rollback_effect(plane,sid,hold)
            if effect is not None:
                record=_port_rollback_generation(plane,sid,hold)
                self.reconcile_generation_registry(sid,digest,record["grant"]["digest"],reverse=True)
            result=self.abort(sid,digest)
            return {**result,"state":"STALE_EPOCH_RECOVERED","recovery_epoch":current_epoch,
                "retained_epoch":hold["request"]["intent"]["server_epoch"]}
        finally:
            self._recovery_epoch=None

    def abort(self,sid,digest):
        """Explicit withdrawal only; expiry alone never releases a claim."""
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        plane=self.plane
        if plane.conn.in_transaction:
            raise ValueError("Port rollback abort requires independent transaction")
        with acquire_lifecycle_lock(self.generation.base,timeout=30),self.allocator.remote_service_transaction():
            cfg=load_config(self.generation.base/"etc/drlink/config.json")
            registry=_port_web_migration_registry(plane,cfg)
            if (Path(self.allocator.registry_file).resolve()!=registry.resolve()
                    or registry.is_symlink() or not registry.is_file()):
                raise ValueError("Port rollback abort registry identity changed")
            hold=_port_rollback_holds(plane).get(sid)
            if hold is None or hold["request"]["intent"]["digest"]!=digest:
                raise ValueError("Port rollback abort request changed")
            record=hold["request"]
            if self.current(record) is not True:
                raise ValueError("Port rollback native abort owner unavailable")
            # Unrelated revision/selector drift may invalidate compensation but
            # does not authorize retaining an unused numeric claim forever.
            # Historical identity, actual claim and native absence stay exact.
            recovery_epoch=self._withdrawal_epoch(hold)
            _assert_port_rollback_hold_sqlite(plane,hold,release_only=True,recovery_epoch=recovery_epoch)
            state=self.allocator.load_registry()
            _port_rollback_registry_successor(hold,state)
            proof=observe_port_rollback_candidate_absence(plane,record)
            def prepare():
                if self.current(record) is not True or self.allocator.load_registry()!=state:
                    raise ValueError("Port rollback abort authority changed")
                return _prepare_port_rollback_abort(plane,hold,proof,recovery_epoch=recovery_epoch)
            hold=plane.operate("prepare Port rollback abort","Retain quarantine through explicit withdrawal",prepare)
            return self._reconcile_registry(hold)

    def _reconcile_registry(self,hold):
        """Called under the same lifecycle and allocator transaction."""
        plane=self.plane
        if _rollback_effect(plane,hold["request"]["intent"]["publication_id"],hold) is not None:
            raise ValueError("rollback registry effect requires exact recovery")
        record=hold["request"]
        self.assert_current(hold)
        proof=observe_port_rollback_candidate_absence(plane,record)
        _validate_port_rollback_native_proof(record,proof)
        self.assert_current(hold)
        state=self.allocator.load_registry()
        successor=_port_rollback_registry_successor(hold,state)
        self.allocator.commit_port_rollback_registry(self,hold,state,successor)
        self.assert_current(hold)
        proof=observe_port_rollback_candidate_absence(plane,record)
        _validate_port_rollback_native_proof(record,proof)
        self.assert_current(hold)
        def commit():
            # The final durable transition revalidates current authority in
            # its own SQLite transaction, not only at pre-write observation.
            self.assert_current(hold)
            _validate_port_rollback_native_proof(record,proof)
            if self.allocator.load_registry()!=successor:
                raise ValueError("Port rollback registry reservation readback changed")
            return (_commit_port_rollback_abort(plane,hold,successor,recovery_epoch=self._withdrawal_epoch(hold),final_absence=proof)
                    if hold["state"]=="ABORTING" else _commit_port_rollback_reservation(plane,hold,successor))
        if hold["state"]=="ABORTING":
            return plane.operate("commit Port rollback abort","Withdraw only reserve-only transaction",commit)
        return plane.operate("commit Port rollback reservation","Retain non-executable exact reservation",commit)


def store_agent_port_rollback_observation(plane,intent,*,root=None,observed_epoch):
    """Persist local state observation only; never change desired/runtime state."""
    import time
    import drlink_v24 as v24
    import drlink_v24_runtime as runtime
    from frp_control_locks import ExclusiveFileLock
    _validate_port_rollback_intent(intent)
    from drlink_runtime_policy import expected_proxy_name
    identity=v24.load_agent_identity(root)
    if (observed_epoch!=intent["server_epoch"] or identity.get("machine_id")!=intent["owner_id"]
            or expected_proxy_name(identity.get("hostname") or "",intent["owner_id"],
                intent["candidate_proxy_id"])!=intent["candidate_proxy_name"]
            or plane.conn.in_transaction):
        raise ValueError("Port rollback Agent identity or epoch changed")
    state_path=runtime._client_state_path(root)
    sid=intent["publication_id"]
    with ExclusiveFileLock(state_path.with_name("client-synchronize.lock"),timeout=0), \
         ExclusiveFileLock(state_path.with_name("client-runtime-apply.lock"),timeout=0):
        def writer():
            now=int(time.time())
            if not intent["issued_at"]<=now<intent["expires_at"]:
                raise ValueError("Port rollback request expired")
            guards=agent_port_web_executions(plane.conn)
            if any(item["intent"]["proxy_name"]==intent["candidate_proxy_name"] for item in guards.values()):
                raise ValueError("Port rollback candidate proxy identity already retained locally")
            state=runtime.load_client_state(root,strict=True)
            if intent["candidate_proxy_id"] in state.get("services",{}):
                raise ValueError("Port rollback candidate proxy identity already configured locally")
            guard=guards.get(intent["name"].casefold())
            row=plane.conn.execute("SELECT name,endpoint_port,pending_allocation,delete_pending,pool_class "
                "FROM agent_remote_services WHERE name=? COLLATE NOCASE",(intent["name"],)).fetchone()
            local_state="PORT_NOT_ARMED"
            retired=None
            release=None
            if guard is not None:
                old=guard["intent"]
                if (old["publication_id"]!=sid or old["owner_id"]!=intent["owner_id"]
                        or old["digest"]!=intent["retirement_intent_digest"]
                        or old["port"]!=intent["original_port"]):
                    raise ValueError("Port rollback Agent guard changed")
                retired=old["digest"]
                local_state="PORT_ARMED"
                if "release" in guard:
                    release=guard["release"]["release_digest"]
                    local_state="FQDN_ADOPTED"
            if intent["phase"]=="LEGACY_FENCED":
                if row is None or tuple(row)!=(intent["name"],intent["original_port"],0,0,"normal"):
                    raise ValueError("Port rollback local endpoint changed")
            else:
                pub=v24.pending_web_agent_record(plane,intent["name"])
                if (row is not None or pub is None or pub["id"]!=sid
                        or pub["generation"]!=intent["generation"]
                        or pub["server_epoch"]!=observed_epoch):
                    raise ValueError("Port rollback current FQDN adoption required")
            ack={"version":1,"state":"OBSERVED_NOT_ACTIVE","publication_id":sid,
                "intent_digest":intent["digest"],"server_epoch":observed_epoch,
                "generation":intent["generation"],"local_state":local_state,
                "retirement_intent_digest":retired,"release_digest":release,"observed_at":now}
            ack["digest"]=_web_ingress_digest(ack)
            _validate_port_rollback_ack(ack,intent)
            key=_PORT_WEB_AGENT_ROLLBACK_PREFIX+sid
            prior=_read_port_web_operation(plane,_PORT_WEB_AGENT_ROLLBACK_PREFIX,sid)
            if prior is not None:
                if not isinstance(prior,dict) or set(prior)!={"intent","ack"}:
                    raise ValueError("invalid local Port rollback observation")
                old=_validate_port_rollback_intent(prior["intent"])
                _validate_port_rollback_ack(prior["ack"],old)
                if old["publication_id"]!=sid:
                    raise ValueError("local Port rollback observation identity changed")
                if old==intent:
                    if any(prior["ack"][k]!=ack[k] for k in
                            ("local_state","retirement_intent_digest","release_digest")):
                        raise ValueError("local Port rollback observation changed")
                    return prior["ack"]
                if now<old["expires_at"]:
                    raise ValueError("different local Port rollback request retained")
            plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key,json.dumps({"intent":intent,"ack":ack},sort_keys=True,separators=(",",":"))))
            return ack
        return plane.operate("observe Port rollback","Retain local observation; no proxy effect",writer)


def cancel_prepared_port_web_migration(plane,*,publication_id,digest):
    """Withdraw a preparation only after every private runtime is absent."""
    from frp_control_locks import ExclusiveFileLock,registry_lock_path,acquire_lifecycle_lock
    from frp_server_config import load_config
    from drlink_control_db import ControlPlaneError
    root=Path(plane.root or "/").resolve()
    cfg=load_config(root/"etc/drlink/config.json")
    registry=_port_web_migration_registry(plane,cfg)
    if plane.conn.in_transaction:
        raise ValueError("migration cancellation requires independent transaction")
    with acquire_lifecycle_lock(root),ExclusiveFileLock(registry_lock_path(root,registry)):
        assert_web_relay_quiescent(root)
        def writer():
            record=_port_web_migrations(plane).get(publication_id)
            if record is None or record["digest"]!=digest:
                raise ControlPlaneError("Port migration preparation changed; review again")
            if _port_web_cutover(plane,publication_id) is not None:
                raise ControlPlaneError("Port cutover request or fence retained; resolve it before cancellation")
            plane.conn.execute("DELETE FROM system_meta WHERE key=?",(_PORT_WEB_MIGRATION_PREFIX+publication_id,))
            return {"entity":{"type":"published-service","id":publication_id},
                    "operation":"cancel-port-web-migration","after":"Withdrew unexposed FQDN; retained Port unchanged",
                    "state":"CANCELLED","activation":"NOT_ACTIVE"}
        return plane._mutate("cancel Port to FQDN migration","Withdraw exact retired preparation",writer)


_UNREAD_WEB_INGRESS_CERTS = object()


def plan_pending_web_ingress(plane, *, records=_UNREAD_WEB_INGRESS_CERTS):
    """Read-only route reconciliation input, never an activation receipt."""
    import drlink_mcp_tls as tls
    import drlink_mgmt_sync as mgmt
    import drlink_runtime_policy as policy
    from drlink_control_db import ControlPlaneError
    from drlink_upgrade_reconcile import resolve_authoritative_remote_target
    from drlink_v24_runtime import remote_service_proxy_id
    from frp_hostname import WEB_ORIGIN_FIELDS, normalize_web_origin_fields
    import frp_server_config as server_config

    autonomous = not plane.conn.in_transaction
    if autonomous:
        plane.conn.execute('BEGIN')
    try:
        epoch_row = plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
        if not epoch_row or not epoch_row[0]:
            raise ValueError('Server epoch unavailable for web ingress review')
        epoch = epoch_row[0]
        revision = plane.current_revision()
        cfg = server_config.load_config(Path(plane.root or '/') / 'etc/drlink/config.json')
        migrations = _port_web_migrations(plane)
        reserved = web_ingress_reserved_hosts(plane,config=cfg,include_migrations=False)
        migration_hosts = {m["review"]["candidate"]["hostname"]:sid for sid,m in migrations.items()}
        proxies = policy.build_proxy_map(plane)
        topology = {'deployment_mode': normalize_deployment_mode(cfg.get('deployment_mode')),
                    'reserved_authorities': sorted(reserved),
                    'idle_timeout_seconds': remote_service_idle_timeout_seconds(cfg)}
        if cfg.get('web_relay_public_ingress') is True:
            if relay_installed_http_port(cfg)!=80:
                raise ValueError('public Web topology unavailable')
            topology['public_http']=True
            topology['existing_frontend']=existing_web_frontend_review(plane,cfg)
        if records is _UNREAD_WEB_INGRESS_CERTS:
            try:
                records = tls.remote_service_certificate_status(plane.root)
            except (tls.McpTlsError, OSError):
                records = None
        routes = []
        seen = set()
        observed_migrations=set()
        for row in plane.conn.execute(
                "SELECT p.*,m.destination_name,m.destination_client_id,m.service_object_id,"
                "m.pending_allocation,m.delete_pending,m.runtime_verified,o.name AS service_name "
                "FROM published_services p LEFT JOIN remote_service_meta m ON m.service_id=p.id "
                "LEFT JOIN service_objects o ON o.id=m.service_object_id "
                "WHERE p.released=0 AND (p.publication_mode='fqdn' OR "
                "EXISTS (SELECT 1 FROM system_meta k WHERE k.key=?||p.id)) ORDER BY p.id",
                (_PORT_WEB_MIGRATION_PREFIX,)):
            migration=migrations.get(row['id'])
            assigned=(migration['review']['candidate']['hostname'] if migration else row['public_hostname'])
            route = {'id':row['id'], 'generation':int(row['row_version']), 'owner_id':row['client_id'],
                     'name':row['name'], 'hostname':assigned, 'state':'PENDING_INGRESS',
                     'activation':'NOT_ACTIVE', 'blockers':[]}
            routes.append(route)
            if migration:
                observed_migrations.add(row['id'])
                route['migration_digest']=migration['digest']
            try:
                host = _web_ingress_name(assigned)
                if (host in reserved or host in seen
                        or host in migration_hosts and migration_hosts[host]!=row['id']):
                    raise ValueError('hostname conflicts with another or reserved authority')
                seen.add(host)
                if migration:
                    # Never relax the ordinary pending-FQDN invariant. A
                    # parallel route is a distinct, explicit reviewed intent
                    # on the same source ID with independent private ports.
                    registry=_port_web_migration_registry(plane,cfg)
                    state=_read_port_web_migration_registry(registry)
                    _current_prepared_port_web_migration(plane,migration,cfg=cfg,state=state)
                    if _read_port_web_migration_registry(registry)!=state:
                        raise ValueError('Port registry changed during replacement review')
                    candidate=migration['review']['candidate']
                    intent={k:candidate[k] for k in ('application','public_scheme','tls_mode','hostname_intent','desired_enabled')}
                    intent.update(migration['origin'])
                else:
                    if row['public_port'] is not None or row['enabled'] or row['runtime_verified']:
                        raise ValueError('pending publication has unexpected runtime exposure')
                    if _pending_fqdn_port_claim_conflicts(plane,row['id'],row['client_id'],row['name']):
                        raise ValueError('pending publication has existing public port reservation')
                    if row['delete_pending'] or not row['pending_allocation'] or not row['service_name']:
                        raise ValueError('pending publication metadata is incomplete')
                    intent = json.loads(row['publication_intent_json'])
                base_fields={'application','public_scheme','tls_mode','hostname_intent','desired_enabled'}
                if (not isinstance(intent,dict) or not base_fields.issubset(intent)
                        or set(intent)-base_fields-set(WEB_ORIGIN_FIELDS)
                        or type(intent['desired_enabled']) is not bool
                        or intent['hostname_intent'] not in ('auto','explicit')):
                    raise ValueError('invalid pending publication intent')
                app, scheme, mode = intent['application'],intent['public_scheme'],intent['tls_mode']
                if (app not in ('http','https') or not (
                        (scheme == 'http' and mode is None) or
                        (scheme == 'https' and mode == 'server') or
                        (scheme == 'https' and mode == 'passthrough' and app == 'https'))):
                    raise ValueError('invalid pending publication protocol combination')
                origin={k:intent[k] for k in WEB_ORIGIN_FIELDS if k in intent}
                if normalize_web_origin_fields(origin,application=app,tls_mode=mode)!=origin:
                    raise ValueError('invalid canonical origin override')
                route.update(application=app,public_scheme=scheme,tls_mode=mode,
                             desired_enabled=intent['desired_enabled'])
                owner = mgmt._require_managed_host(plane,row['client_id'])
                target = resolve_authoritative_remote_target(plane,destination=row['destination_name'],
                    owner_client_id=row['client_id'],service_name=row['service_name'])
                service = target['service_object']
                if (service['type'] != 'tcp' or service['id'] != row['service_object_id'] or
                        (target['target_host'],target['target_port'],target['target_mode'],
                         target.get('destination_client_id')) !=
                        (row['target_host'],row['target_port'],row['target_mode'],row['destination_client_id'])):
                    raise ValueError('authoritative target changed; review pending publication again')
                proxy = policy.expected_proxy_name(owner['hostname'] or '',row['client_id'],
                                                    remote_service_proxy_id(row['name']))
                mapped = proxies.get(proxy)
                if not mapped or mapped['published_id'] != row['id'] or mapped['client_id'] != row['client_id']:
                    raise ValueError('publication has no unique canonical policy proxy')
                route.update(proxy_name=proxy,selector={
                    'service':mgmt.pending_web_service_review(service),
                    'destination':mgmt.pending_web_destination_review(plane,row['client_id'],
                                                                      row['destination_name'],resolved=target)})
                route['selector_digest'] = _web_ingress_digest(route['selector'])
                if not intent['desired_enabled']:
                    route['state'] = 'DESIRED_DISABLED'
                    continue
                if scheme == 'https' and mode == 'server':
                    if records is None:
                        raise ValueError('staged certificate inventory unavailable')
                    selected = tls._select_remote_service_certificate_from_records(host,records)
                    if not selected:
                        raise ValueError('covering staged certificate missing')
                    route['certificate'] = {key:selected[key] for key in ('scope_id','fingerprint_sha256','chain_sha256','not_after')}
                    # Fence ABA: a rollback to the identical certificate must
                    # not make a previously retired reviewed lease current.
                    route['certificate_revision'] = selected.get('revision') or selected['fingerprint_sha256']
                # Origin identity is independent of the public hostname and
                # transport selector. Overrides never choose another relay.
                route['origin_host'] = origin.get('origin_host',host) if mode!='passthrough' else None
                route['origin_tls_name'] = origin.get('origin_tls_name',host) if app=='https' and mode!='passthrough' else None
                route['origin_trust'] = ('CANDIDATE_MATERIAL_REQUIRED' if route['origin_tls_name'] else 'NOT_REQUIRED')
                if origin.get('origin_trust_ref'):
                    _, trust = tls._read_reviewed_origin_trust(plane.root,origin['origin_trust_ref'])
                    route.update(origin_trust='SERVER_MANAGED',origin_trust_ref=trust['reference'],
                                 origin_trust_sha256=trust['sha256'])
                route['state'] = 'REVIEWED_INTENT'
            except (ControlPlaneError, tls.McpTlsError, TypeError, ValueError, KeyError) as exc:
                route['blockers'].append(str(exc))
        for sid in sorted(set(migrations)-observed_migrations):
            migration=migrations[sid]
            review=migration['review']
            routes.append({'id':sid,'generation':review['source']['generation'],'owner_id':review['owner_id'],
                'name':review['source']['name'],'hostname':review['candidate']['hostname'],
                'state':'PENDING_INGRESS','activation':'NOT_ACTIVE','migration_digest':migration['digest'],
                'blockers':['prepared Port migration source is absent']})
        plan = {'schema_version':1,'server_epoch':epoch,'revision':revision,
                'activation':'NOT_ACTIVE','transport':'LOOPBACK_QUALIFICATION_ONLY',
                'topology':topology,'routes':routes}
        plan['digest'] = _web_ingress_digest(plan)
        return plan
    finally:
        if autonomous:
            plane._rollback_open_transaction()


def review_web_certificate_successor(plane, *, inventory, candidate, base_revision):
    """Project a certificate-only successor from one owned SQL snapshot.

    A detached review is not an admission or activation grant. No other
    plan fields may change, including disabled routes, origin trust and
    routes covered by a more-specific certificate. Wildcards can affect
    multiple owners; the exact complete affected set is returned.
    """
    if not plane.conn.in_transaction:
        raise ValueError('certificate successor requires coherent policy snapshot')
    scope=candidate['scope_id']
    matches=[r for r in inventory if r['scope_id']==scope]
    if (len(matches)!=1 or matches[0]['state']!='STAGED'
            or matches[0]['revision']!=base_revision
            or candidate['state']!='STAGED' or candidate['revision']==base_revision
            or candidate['sans']!=matches[0]['sans']):
        raise ValueError('certificate successor scope or revision changed')
    prior=plan_pending_web_ingress(plane,records=inventory)
    if any('migration_digest' in r and (r.get('certificate') or {}).get('scope_id')==scope
           for r in prior['routes']):
        raise ValueError('certificate change requires resolving the prepared Port migration')
    projected=[r for r in inventory if r['scope_id']!=scope]+[candidate]
    successor=plan_pending_web_ingress(plane,records=projected)
    if {k:v for k,v in prior.items() if k not in ('routes','digest')}!={
            k:v for k,v in successor.items() if k not in ('routes','digest')}:
        raise ValueError('certificate successor changed plan topology')
    before={r['id']:r for r in prior['routes']}
    after={r['id']:r for r in successor['routes']}
    if set(before)!=set(after):
        raise ValueError('certificate successor changed publication set')
    affected=[]
    expected={k:candidate[k] for k in ('scope_id','fingerprint_sha256','chain_sha256','not_after')}
    for rid,old in before.items():
        new=after[rid]
        if old['state']=='DESIRED_DISABLED':
            if old!=new:
                raise ValueError('certificate successor changed disabled route')
            continue
        if old['state']!='REVIEWED_INTENT' or old['blockers'] or new['state']!='REVIEWED_INTENT' or new['blockers']:
            raise ValueError('certificate successor requires complete reviewed plan')
        if old.get('certificate',{}).get('scope_id')!=scope:
            if old!=new:
                raise ValueError('certificate successor changed unrelated route')
            continue
        if (old['certificate_revision']!=base_revision or new.get('certificate_revision')!=candidate['revision']
                or new.get('certificate')!=expected or
                {k:v for k,v in old.items() if k not in ('certificate','certificate_revision')}!=
                {k:v for k,v in new.items() if k not in ('certificate','certificate_revision')}):
            raise ValueError('certificate successor changed reviewed route authority')
        affected.append(rid)
    if not affected or prior['digest']==successor['digest']:
        raise ValueError('certificate successor has no reviewed serving scope')
    return {'schema_version':1,'state':'NOT_ACTIVE','scope_id':scope,
            'base_revision':base_revision,'candidate_revision':candidate['revision'],
            'prior':prior,'successor':successor,'affected_publications':sorted(affected)}


def review_web_certificate_lease_set(plane, allocator, certificate_review, *, leases,
                                     relay_bindings, control_reviews):
    """Fence the complete serving cohort for a detached certificate generation.

    Caller owns the supervisor and lifecycle locks. This is not a lease grant.
    """
    if plane.conn.in_transaction:
        raise ValueError('certificate lease review requires independent snapshot')
    with allocator.registry_lock():
        state=allocator.load_registry()
        plane.conn.execute('BEGIN')
        try:
            return _review_web_certificate_lease_set_locked(plane,allocator,state,certificate_review,
                leases=leases,relay_bindings=relay_bindings,control_reviews=control_reviews)
        finally:
            plane._rollback_open_transaction()


def _review_web_certificate_lease_set_locked(plane,allocator,state,certificate_review,*,
                                            leases,relay_bindings,control_reviews):
    import drlink_mcp_tls as tls
    import drlink_mgmt_sync as mgmt
    if not plane.conn.in_transaction:
        raise ValueError('certificate cohort requires owned policy snapshot')
    review=tls.assert_retained_web_certificate_successor_current(plane,certificate_review)
    records,_=_web_relay_leases_locked(plane)
    observed={item['lease_id']:item for item in leases}
    if not records or len(observed)!=len(leases) or records!=observed:
        raise ValueError('certificate successor requires exact complete durable lease cohort')
    bindings={}
    controls=[]
    for lid,lease in sorted(records.items()):
        scope=lease['scope']
        control=lease.get('material_receipt',{}).get('control_review')
        if (lease['phase']!='RESERVED' or _web_relay_role(records,lease)!='SERVING'
                or 'replacement' in lease and 'promotion_anchor' not in lease
                or 'direct_ingress' in lease or 'runtime_claim' not in lease
                or "port_finalization_authority" in lease or "rollback_publication_authority" in lease
                or control is None or web_relay_effective_plan_digest(lease)!=review['prior']['digest']):
            raise ValueError('certificate successor requires settled claimed serving leases')
        owner=scope['owner_id']
        if 'renew_until' in lease:
            head=_managed_relay_head(plane,owner,scope['server_epoch'])
            if (head is None or head['state']!='RESERVED' or head['lease_id']!=lid
                    or head['plan_digest']!=scope['plan_digest']
                    or head.get('replacement')!=lease.get('replacement')
                    or head['owner_binding']!=scope['enrollment_binding']):
                raise ValueError('certificate successor requires settled managed attempt')
        auth=mgmt.MgmtAuthContext(owner,state['clients'][owner],'',0,allocator=allocator)
        _review_current_web_relay_scope_locked(plane,auth,lease,state)
        owned=_web_relay_publication_bindings(lease)
        if set(bindings)&set(owned):
            raise ValueError('certificate successor duplicate lease publication')
        bindings.update(owned)
        controls.append(control)
    if (bindings!=relay_bindings or sorted(controls,key=lambda r:r['lease_id'])!=
            sorted(control_reviews,key=lambda r:r['lease_id'])):
        raise ValueError('certificate successor serving bindings or control reviews changed')
    validate_web_ingress_relay_bindings(review['prior'],bindings)
    validate_web_ingress_relay_bindings(review['successor'],bindings)
    # Bind immutable identities and operational lifetime without
    # duplicating credentials or changing a signed scope.
    receipt={'schema_version':1,'state':'NOT_ACTIVE',
        'certificate_review_digest':review['digest'],
        'prior_plan_digest':review['prior']['digest'],
        'successor_plan_digest':review['successor']['digest'],
        'lease_digests':{lid:_web_ingress_digest(lease) for lid,lease in sorted(records.items())},
        'lease_identities':{lid:{'owner_id':lease['scope']['owner_id'],
            'scope_digest':lease['scope']['digest'],'server_epoch':lease['scope']['server_epoch']}
            for lid,lease in sorted(records.items())},
        'binding_digest':_web_ingress_digest(bindings)}
    receipt['digest']=_web_ingress_digest(receipt)
    return receipt


def assert_pending_web_ingress_plan_current(plane, plan):
    """Re-review the exact route, selector and cert fingerprint before use."""
    if plan_pending_web_ingress(plane) != plan:
        raise ValueError('web ingress review is stale; regenerate candidate')


def _candidate_path(path, field):
    path = _require_abs_path(path, field)
    if not _EXTERNAL_PATH.fullmatch(path):
        raise ValueError('%s contains unsupported nginx path characters' % field)
    return path


def validate_web_ingress_relay_bindings(plan, relay_bindings, *, reserved_ports=()):
    """Validate all candidate transport identities before generating either half."""
    if not isinstance(plan,dict) or plan.get('schema_version') != 1 or (
            plan.get('activation') != 'NOT_ACTIVE' or
            plan.get('transport') != 'LOOPBACK_QUALIFICATION_ONLY' or
            plan.get('digest') != _web_ingress_digest({k:v for k,v in plan.items() if k!='digest'})):
        raise ValueError('invalid web ingress candidate plan')
    selected = [r for r in plan['routes'] if r['state'] != 'DESIRED_DISABLED']
    if not selected or any(r['state'] != 'REVIEWED_INTENT' or r['blockers'] for r in selected):
        raise ValueError('web ingress candidate contains unresolved routes')
    if not isinstance(relay_bindings,dict) or set(relay_bindings) != {r['id'] for r in selected}:
        raise ValueError('relay binding set must match reviewed publications exactly')
    used = set(reserved_ports)
    for route in selected:
        binding = relay_bindings[route['id']]
        if (not isinstance(binding,dict) or set(binding) != {'owner_id','generation','proxy_name','selector_digest','address','port'}
                or binding['owner_id'] != route['owner_id'] or binding['generation'] != route['generation']
                or binding['proxy_name'] != route['proxy_name']
                or binding['selector_digest'] != route['selector_digest'] or binding['address'] != '127.0.0.1'
                or type(binding['port']) is not int or not 1024 < binding['port'] <= 65535
                or binding['port'] in used):
            raise ValueError('invalid, conflicting or stale qualification relay binding')
        used.add(binding['port'])
    return selected


def validate_isolated_web_destinations(value,ipv6):
    """Optional explicit fixture addresses, never wildcard/public addresses."""
    if not isinstance(value,dict) or not value or set(value)-{'ipv4','ipv6'}:
        raise ValueError('invalid isolated web destination set')
    result={}
    for family,raw in value.items():
        if not isinstance(raw,str) or '%' in raw:
            raise ValueError('invalid isolated web destination address')
        ip=ipaddress.ip_address(raw)
        if family=='ipv4':
            valid=ip.version==4 and any(ip in ipaddress.ip_network(cidr)
                for cidr in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
        else:
            valid=ipv6 is True and ip.version==6 and ip in ipaddress.ip_network('fc00::/7')
        if not valid:
            raise ValueError('web destination must be an explicit private fixture address')
        result[family]=str(ip)
    return result


def native_web_acme_http_block(root,hostname):
    """Exact-name, challenge-only HTTP vhost; never an application proxy."""
    import drlink_mcp_tls as tls
    hostname=_web_ingress_name(hostname)
    webroot=_candidate_path(str(tls.native_web_acme_root(root,hostname)),'native_acme_webroot')
    return """
    server {
        listen 0.0.0.0:80;
        server_name %s;
        if ($host != %s) { return 421; }
        location ^~ /.well-known/acme-challenge/ {
            default_type text/plain;
            root %s;
            try_files $uri =404;
            allow all;
        }
        location / {
            return 404;
        }
    }
""" % (hostname,hostname,webroot)


def _render_web_ingress_fragments(selected, *, relay_bindings, certificate_files,
                                  origin_trust_files, http_port, internal_listen,
                                  tls_socket, tls_internal_port, native_socket_dir,
                                  http_v6, idle, public_http=False, socket_generation=None):
    """One route renderer for both isolated candidate and shared frontend.

    The callers own listener topology, exact reviewed binding validation,
    certificate material lifetime and generation transactions.
    """
    import drlink_mcp_tls as tls
    from frp_hostname import normalize_web_origin_fields
    native=native_socket_dir is not None
    stream_routes,blocks,names=[],[],set()
    for route in sorted(selected,key=lambda r:r['hostname']):
        hostname = _web_ingress_name(route['hostname'])
        if hostname in names:
            raise ValueError('duplicate candidate hostname')
        names.add(hostname)
        port = relay_bindings[route['id']]['port']
        endpoint='127.0.0.1:%d'%port
        if native:
            endpoint='unix:'+native_ingress_socket_path(native_socket_dir,{'publication_id':route['id']},socket_generation=socket_generation)
        scheme, mode, app = route['public_scheme'],route['tls_mode'],route['application']
        if scheme == 'https' and mode == 'passthrough' and app == 'https':
            stream_routes.append('        %s %s;' % (hostname,endpoint))
            continue
        if not ((scheme == 'http' and mode is None) or (scheme == 'https' and mode == 'server')):
            raise ValueError('invalid web ingress candidate protocol')
        origin=normalize_web_origin_fields({'origin_host':route.get('origin_host') or hostname,
            'origin_tls_name':route.get('origin_tls_name'),'origin_trust_ref':route.get('origin_trust_ref')},
            application=app,tls_mode=mode)
        cert_config = ''
        listen = '0.0.0.0:80' if public_http else '127.0.0.1:%d' % http_port
        if scheme == 'https':
            stream_routes.append('        %s %s;' % (hostname,
                'unix:'+tls_socket if native else '127.0.0.1:%d'%tls_internal_port))
            listen = internal_listen
            expected = route['certificate']
            files = certificate_files.get(expected['scope_id'])
            if not isinstance(files,dict) or set(files) != {'certificate','private_key'}:
                raise ValueError('covering certificate files unavailable in candidate')
            cert = _candidate_path(files['certificate'],'certificate')
            key = _candidate_path(files['private_key'],'private_key')
            meta = tls.validate_remote_service_certificate(
                tls._read_remote_service_material(cert,nofollow=True),
                tls._read_remote_service_material(key,secret=True,nofollow=True),hostname=hostname)
            if (meta['fingerprint_sha256'] != expected['fingerprint_sha256']
                    or hashlib.sha256(meta['fullchain_pem']).hexdigest() != expected['chain_sha256']):
                raise ValueError('candidate certificate does not match reviewed fingerprint or chain')
            cert_config = ('        ssl_certificate %s;\n        ssl_certificate_key %s;\n'
                           '        ssl_protocols TLSv1.2 TLSv1.3;\n'
                           '        if ($ssl_server_name !~* "^%s$") { return 421; }\n'
                           % (cert,key,re.escape(hostname)))
        origin_tls = ''
        if app == 'https':
            trust = origin_trust_files.get(route['id'])
            if not trust:
                raise ValueError('verified HTTPS origin requires explicit candidate trust material')
            trust = _candidate_path(trust,'origin_trust')
            if not Path(trust).is_file() or Path(trust).is_symlink():
                raise ValueError('candidate origin trust material unavailable')
            if route.get('origin_trust_ref'):
                _, view=tls._validated_origin_trust(tls._read_remote_service_material(trust,nofollow=True))
                if view['sha256']!=route.get('origin_trust_sha256'):
                    raise ValueError('candidate named origin trust does not match reviewed fingerprint')
            tls_name = origin['origin_tls_name']
            if not native:
                origin_tls = ('            proxy_ssl_server_name on;\n'
                              '            proxy_ssl_name %s;\n'
                              '            proxy_ssl_verify on;\n'
                              '            proxy_ssl_trusted_certificate %s;\n'
                              '            proxy_ssl_verify_depth 5;\n' % (tls_name,trust))
            # Native Unix transport carries HTTP and the trusted source
            # header to the admission broker. Only that broker initiates
            # verified origin TLS after the canonical policy decision.
        elif app != 'http':
            raise ValueError('invalid candidate origin application')
        blocks.append('''
    server {
        listen %(listen)s;
%(http_v6)s        server_name %(host)s;
%(source_restore)s%(cert)s\
        if ($host != %(host)s) { return 421; }
        if ($http_host !~* "^%(host_regex)s(?::[0-9]{1,5})?$") { return 421; }
        location / {
            proxy_pass %(application)s://%(endpoint)s;
%(proxy_bind)s
            proxy_http_version 1.1;
            proxy_set_header Host %(origin_host)s;
            proxy_set_header Forwarded "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-Proto %(scheme)s;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_connect_timeout 5s;
            proxy_read_timeout %(idle)ds;
            proxy_send_timeout %(idle)ds;
%(origin_tls)s\
        }
    }
''' % {'listen':listen,'host':hostname,'host_regex':re.escape(hostname),'cert':cert_config,
       'application':'http' if native else app,'endpoint':endpoint+(':' if native else ''),'scheme':scheme,'origin_tls':origin_tls,'idle':idle,
       'http_v6':http_v6 if scheme=='http' else '',
       'proxy_bind':'' if native else '            proxy_bind $remote_addr;',
       'source_restore':('        set_real_ip_from unix:;\n        real_ip_header proxy_protocol;\n' if native and scheme=='https' else ''),
       'origin_host':origin['origin_host']})
    return stream_routes,blocks,names


def render_web_ingress_candidate(plan, *, relay_bindings, certificate_files=None,
                                 origin_trust_files=None, http_port, https_port,
                                 tls_internal_port, stream_module_path,
                                 pid_path, temp_root, error_log='stderr', native_socket_dir=None, native_ipv6=False):
    """Pure nginx renderer for an isolated loopback qualification lane.

    Explicit candidate bindings represent separately provisioned test TCP
    relays, not allocation authority. No public listener, transparent/nonlocal
    binding, firewall, kernel routes, or live frontend is modified. The
    existing FRP NewUserConn policy must admit each backend connection.
    """
    listeners = [http_port,https_port,tls_internal_port]
    if any(type(port) is not int or not 1024 < port <= 65535 for port in listeners) or len(set(listeners)) != 3:
        raise ValueError('qualification listeners require distinct unprivileged ports')
    selected = validate_web_ingress_relay_bindings(plan,relay_bindings,reserved_ports=listeners)
    idle = remote_service_idle_timeout_seconds({'remote_service_idle_timeout_seconds':
                                                plan['topology']['idle_timeout_seconds']})
    module = _candidate_path(stream_module_path,'stream_module_path')
    if not Path(module).is_file():
        raise ValueError('nginx stream module unavailable')
    pid_path = _candidate_path(pid_path,'pid_path')
    temp_root = _candidate_path(temp_root,'temp_root')
    error_log = _require_error_log(error_log)
    if error_log not in ('stderr','/dev/stderr','stdout','/dev/stdout'):
        error_log = _candidate_path(error_log,'error_log')
    certificate_files = certificate_files or {}
    origin_trust_files = origin_trust_files or {}
    native=native_socket_dir is not None
    if type(native_ipv6) is not bool or (native_ipv6 and not native):
        raise ValueError('IPv6 candidate requires native source transport')
    http_v6='        listen [::1]:%d;\n'%http_port if native_ipv6 else ''
    default_http_v6='        listen [::1]:%d default_server ipv6only=on;\n'%http_port if native_ipv6 else ''
    https_v6='        listen [::1]:%d ipv6only=on;\n'%https_port if native_ipv6 else ''
    if native:
        native_socket_dir=_candidate_path(str(native_socket_dir),'native ingress directory')
        # This renderer remains a fixture candidate. The runtime separately
        # verifies the dedicated worker directory and exact generation.
        if any(r['application']=='https' and r['tls_mode']!='passthrough'
               and (r.get('origin_trust')!='SERVER_MANAGED'
                    or not r.get('origin_trust_ref')
                    or not r.get('origin_trust_sha256')) for r in selected):
            raise ValueError('native HTTPS origin requires reviewed Server-managed trust')
        tls_socket=_candidate_path(str(Path(native_socket_dir)/'web-tls.sock'),'native TLS termination socket')
        if len(os.fsencode(tls_socket))>100:
            raise ValueError('native TLS termination socket path too long')
    stream_protocol='        proxy_protocol on;\n' if native else '        proxy_bind $remote_addr;\n'
    internal_listen='unix:'+tls_socket+' ssl proxy_protocol' if native else '127.0.0.1:%d ssl'%tls_internal_port
    stream_routes,blocks,_=_render_web_ingress_fragments(selected,
        relay_bindings=relay_bindings,certificate_files=certificate_files,
        origin_trust_files=origin_trust_files,http_port=http_port,
        internal_listen=internal_listen,tls_socket=tls_socket if native else None,
        tls_internal_port=tls_internal_port,native_socket_dir=native_socket_dir,
        http_v6=http_v6,idle=idle)
    # The legacy loopback fixture binds both hops to the actual socket peer.
    # Native candidate mode instead uses isolated Unix worker-only transport
    # and no upstream keepalive pool; never trust public forwarded headers.
    return '''load_module %(module)s;
pid %(pid)s;
error_log %(error)s warn;
daemon off;
worker_processes 1;
events { worker_connections 1024; }
stream {
    map $ssl_preread_server_name $web_upstream {
        default "";
%(stream)s
    }
    server {
        listen 127.0.0.1:%(https)d;
%(https_v6)s        ssl_preread on;
%(stream_protocol)s        proxy_pass $web_upstream;
        proxy_connect_timeout 5s;
        proxy_timeout %(idle)ds;
    }
}
http {
    access_log off;
    server_tokens off;
    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' close;
    }
    client_body_temp_path %(temp)s/body;
    proxy_temp_path %(temp)s/proxy;
    server {
        listen 127.0.0.1:%(http)d default_server;
%(default_http_v6)s        server_name _;
        return 421;
    }
    server {
        listen %(internal_listen)s default_server;
        ssl_reject_handshake on;
    }
%(blocks)s
}
''' % {'module':module,'pid':pid_path,'error':error_log,'stream':'\n'.join(stream_routes),
       'https':https_port,'http':http_port,'internal_listen':internal_listen,
       'stream_protocol':stream_protocol,'https_v6':https_v6,'default_http_v6':default_http_v6,
       'temp':temp_root,'blocks':''.join(blocks),'idle':idle}





def _relay_management_identity(client):
    """Private enrollment binding, never a credential or public receipt."""
    import frp_mgmt_auth as mgmt
    if not isinstance(client,dict) or client.get('mgmt_status')!='enrolled':
        raise ValueError('relay requires explicitly enrolled management identity')
    if client.get('mgmt_alg')!=mgmt.MGMT_ALG:
        raise ValueError('relay management identity algorithm mismatch')
    try:
        fingerprint=mgmt.pubkey_fingerprint(client.get('mgmt_pubkey') or '')
    except (ValueError,TypeError,RuntimeError,OSError) as exc:
        raise ValueError('invalid relay management public key') from exc
    mac=client.get('mgmt_mac_key')
    if (fingerprint!=client.get('mgmt_fingerprint') or not isinstance(mac,str)
            or not re.fullmatch(r'[0-9a-f]{64}',mac)):
        raise ValueError('invalid relay management identity')
    return _web_ingress_digest({'fingerprint':fingerprint,
        'enrolled_at':client.get('mgmt_enrolled_at'),
        'response_key_digest':hashlib.sha256(mac.encode('ascii')).hexdigest()})


def review_authenticated_web_relay_scope(plane, auth, plan, *, relay_bindings,
                                         control_port, callback_port, inventory_port):
    """Review one private stock-FRP lane per authenticated owner/session.

    Internal management lifecycle caller must consume the signed nonce before
    any effect and establish session-exclusive TLS/token material. This function
    performs no allocation, credential issuance or activation.
    """
    import drlink_mgmt_sync as mgmt
    if not isinstance(auth,mgmt.MgmtAuthContext) or auth.allocator is None:
        raise ValueError('relay scope requires authenticated enrolled owner context')
    if plane.conn.in_transaction:
        raise ValueError('relay scope review requires registry lock before SQLite snapshot')
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        plane.conn.execute('BEGIN')
        try:
            return _review_web_relay_scope_locked(plane,auth,plan,state=state,
                relay_bindings=relay_bindings,control_port=control_port,
                callback_port=callback_port,inventory_port=inventory_port)
        finally:
            plane._rollback_open_transaction()


def _web_relay_forbidden_ports(plane, *, registry=None):
    import frp_server_config as server_config
    from frp_infrastructure_ports import infrastructure_ports, service_port_range, tcp_relay_port_range
    cfg=server_config.load_config(Path(plane.root or '/')/'etc/drlink/config.json')
    forbidden=infrastructure_ports(cfg) | {80,443}
    for lo,hi in (service_port_range(cfg),tcp_relay_port_range(cfg)):
        forbidden.update(range(lo,hi+1))
    forbidden.update(int(row[0]) for row in plane.conn.execute(
        "SELECT public_port FROM port_reservations WHERE released=0 AND public_port IS NOT NULL"))
    forbidden.update(int(row[0]) for row in plane.conn.execute(
        "SELECT public_port FROM published_services WHERE released=0 AND public_port IS NOT NULL"))
    forbidden.update(_external_reserved_ports(cfg,include_web_relay_pool=False))
    if registry is not None:
        from frp_infrastructure_ports import coerce_port
        for item in registry.get('reserved') or []:
            port=coerce_port(item)
            if port is None:
                raise ValueError('invalid registry port reservation')
            forbidden.add(port)
        for client in registry['clients'].values():
            if not isinstance(client,dict) or not isinstance(client.get('services',{}),dict):
                raise ValueError('invalid registry service inventory')
            for service in client.get('services',{}).values():
                if not isinstance(service,dict):
                    raise ValueError('invalid registry service inventory')
                if service.get('remote_port') is not None:
                    port=coerce_port(service['remote_port'])
                    if port is None:
                        raise ValueError('invalid registry service port')
                    forbidden.add(port)
    external=external_ingress_plan(Path(plane.root or '/'),
        frontend_port=int(cfg.get('frp_control_public_port') or 443),mcp_authority_reviewed=True,validate_material=False)
    forbidden.update(external['backend_ports'])
    return forbidden


def public_web_port_conflicts(plane,registry,cfg):
    """One canonical configured ownership check for preflight and admission.

    Only report conflict classes and ports; not registry client identities or
    raw configuration. The caller owns the relevant snapshot. This does not
    inspect live sockets, prove frontend ownership or authorize activation.
    """
    from frp_infrastructure_ports import coerce_port
    if not isinstance(registry,dict) or not isinstance(registry.get('clients'),dict):
        raise ValueError('invalid registry public port inventory')
    conflicts={}
    def add(value,source):
        port=coerce_port(value)
        if port is None:
            raise ValueError('invalid registry public port inventory')
        if port in (80,443):
            conflicts.setdefault(port,set()).add(source)
    reserved=registry.get('reserved',[])
    if not isinstance(reserved,list):
        raise ValueError('invalid registry public port inventory')
    for port in reserved:
        add(port,'REGISTRY_RESERVATION')
    for client in registry['clients'].values():
        if not isinstance(client,dict) or not isinstance(client.get('services',{}),dict):
            raise ValueError('invalid registry service inventory')
        for service in client.get('services',{}).values():
            if not isinstance(service,dict):
                raise ValueError('invalid registry service inventory')
            if service.get('remote_port') is not None:
                add(service['remote_port'],'REGISTRY_SERVICE')
    for table,source in (('port_reservations','SQL_PORT_RESERVATION'),
                         ('published_services','SQL_PUBLICATION')):
        for row in plane.conn.execute(
                'SELECT public_port FROM '+table+' WHERE released=0 AND public_port IS NOT NULL'):
            add(row[0],source)
    for port in external_ingress_plan(Path(plane.root or '/'),
            frontend_port=int(cfg.get('frp_control_public_port') or 443),
            mcp_authority_reviewed=True,validate_material=False)['backend_ports']:
        add(port,'EXTERNAL_BACKEND')
    return [{'port':port,'sources':sorted(sources)} for port,sources in sorted(conflicts.items())]


def review_public_web_port_ownership(plane,cfg):
    """Read-only, bounded snapshot review; uncertainty is never availability."""
    from frp_server_config import load_config
    root=Path(plane.root or '/').resolve()
    registry=_port_web_migration_registry(plane,cfg)
    if plane.conn.in_transaction:
        raise ValueError('independent port ownership review required')
    state=_read_port_web_migration_registry(registry)
    plane.conn.execute('BEGIN')
    try:
        conflicts=public_web_port_conflicts(plane,state,cfg)
        if (_read_port_web_migration_registry(registry)!=state
                or load_config(root/'etc/drlink/config.json')!=cfg):
            raise ValueError('public port ownership review changed')
        return {'state':'CONFLICT' if conflicts else 'NO_CONFIGURED_CONFLICT',
                'conflicts':conflicts,'live_listener_proof':'NOT_TESTED'}
    finally:
        plane._rollback_open_transaction()


def assert_public_web_ports_available(plane,registry):
    from frp_server_config import load_config
    if Path(plane.root or '/').resolve()!=Path('/') or installed_relay_selection()!=80:
        raise ValueError('public Web requires exact installed selection')
    cfg=load_config(Path('/etc/drlink/config.json'))
    if relay_installed_http_port(cfg)!=80:
        raise ValueError('public Web selection changed')
    if public_web_port_conflicts(plane,registry,cfg):
        raise ValueError('public Web listener overlaps existing publication authority')


def _review_web_relay_scope_locked(plane,auth,plan,*,state,relay_bindings,
                                  control_port,callback_port,inventory_port):
    """Registry lock and SQLite transaction are owned by the caller."""
    import drlink_mgmt_sync as mgmt
    if not plane.conn.in_transaction:
        raise ValueError('relay scope requires an owned SQLite snapshot')
    owner_id=auth.machine_id
    clients=state.get('clients')
    if not isinstance(clients,dict):
        raise ValueError('relay management identity inventory unavailable')
    client=clients.get(owner_id)
    identity=_relay_management_identity(client)
    if identity!=_relay_management_identity(auth.client):
        raise ValueError('relay owner enrollment changed after authentication')
    if any(mid!=owner_id and isinstance(other,dict)
           and other.get('mgmt_status')=='enrolled'
           and other.get('mgmt_fingerprint')==client['mgmt_fingerprint']
           for mid,other in clients.items()):
        raise ValueError('relay management identity is shared across owners')
    mgmt._require_managed_host(plane,owner_id)
    assert_pending_web_ingress_plan_current(plane,plan)
    forbidden=_web_relay_forbidden_ports(plane,registry=state)
    ports=(control_port,callback_port,inventory_port)
    if (any(type(x) is not int or not 1024<x<=65535 or x in forbidden for x in ports)
            or len(set(ports))!=len(ports)):
        raise ValueError('relay control/callback/inventory port is reserved or duplicated')
    forbidden.update(ports)
    selected=[r for r in plan['routes'] if r['owner_id']==owner_id
              and r['state']!='DESIRED_DISABLED']
    migrations=_port_web_migrations(plane)
    for route in selected:
        if 'migration_digest' in route:
            record=migrations.get(route['id'])
            if record is None or record['digest']!=route['migration_digest']:
                raise ValueError('Port migration preparation changed')
            from frp_server_config import load_config
            cfg=load_config(Path(plane.root or '/')/'etc/drlink/config.json')
            _current_prepared_port_web_migration(plane,record,cfg=cfg,state=state)
    if not selected:
        raise ValueError('owner has no reviewed enabled web publication')
    owner_plan={**plan,'routes':selected}
    owner_plan['digest']=_web_ingress_digest({k:v for k,v in owner_plan.items() if k!='digest'})
    selected=validate_web_ingress_relay_bindings(owner_plan,relay_bindings,reserved_ports=forbidden)
    routes={}
    for route in selected:
        proxy=route['proxy_name']
        if proxy in routes or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',proxy):
            raise ValueError('invalid or duplicate canonical relay proxy name')
        target=route['selector']['destination']
        routes[proxy]={'publication_id':route['id'],'owner_id':owner_id,
            'generation':route['generation'],'server_epoch':plan['server_epoch'],
            'proxy_name':proxy,'selector_digest':route['selector_digest'],
            'relay_port':relay_bindings[route['id']]['port'],
            'target_mode':target['target_mode'],'target_host':target['target_host'],
            'target_port':route['selector']['service']['port']}
    scope={'schema_version':1,'state':'NOT_ACTIVE','owner_id':owner_id,
           'enrollment_binding':identity,'server_epoch':plan['server_epoch'],
           'plan_digest':plan['digest'],'control_port':control_port,
           'callback_port':callback_port,'inventory_port':inventory_port,'routes':routes}
    scope['digest']=_web_ingress_digest(scope)
    return scope


def assert_web_relay_scope_current(plane,auth,plan,scope):
    """Rebuild private scope from current authority before provisioning."""
    _validate_web_relay_scope(scope)
    bindings={r['publication_id']:{'owner_id':r['owner_id'],
        'generation':r['generation'],'proxy_name':r['proxy_name'],
        'selector_digest':r['selector_digest'],'address':'127.0.0.1','port':r['relay_port']}
        for r in scope['routes'].values()}
    current=review_authenticated_web_relay_scope(plane,auth,plan,relay_bindings=bindings,
        control_port=scope['control_port'],callback_port=scope['callback_port'],
        inventory_port=scope['inventory_port'])
    if current!=scope:
        raise ValueError('relay owner scope changed after review')


def _validate_web_relay_scope(scope):
    """Validate an internal scope object, not an external authentication proof."""
    if (not isinstance(scope,dict) or scope.get('schema_version')!=1
            or scope.get('state')!='NOT_ACTIVE'
            or scope.get('digest')!=_web_ingress_digest({k:v for k,v in scope.items() if k!='digest'})
            or not isinstance(scope.get('routes'),dict) or not scope['routes']):
        raise ValueError('invalid reviewed relay owner scope')



_WEB_RELAY_LEASE_PREFIX = 'web_relay_lease:'
_WEB_RELAY_LEASE_PHASES = frozenset(('RESERVED','RETIRING'))
_WEB_RELAY_LEASE_PATH = '/v1/web-relay/session'


def _web_relay_scope_ports(scope):
    _validate_web_relay_scope(scope)
    ports=[scope[k] for k in ('control_port','callback_port','inventory_port')]
    ports.extend(r['relay_port'] for r in scope['routes'].values())
    if (any(type(p) is not int or not 1024<p<=65535 for p in ports)
            or len(set(ports))!=len(ports)):
        raise ValueError('invalid durable relay port scope')
    return ports


def _web_relay_lease_ports(lease):
    """The existing allocator protects auxiliary fixture ports with the lease."""
    scope=lease['scope']
    ports=_web_relay_scope_ports(scope)
    direct=lease.get('direct_ingress',{})
    if (not isinstance(direct,dict) or len(direct)>len(scope['routes'])
            or direct and 'runtime_claim' not in lease):
        raise ValueError('invalid retained direct ingress set')
    for proxy,receipt in direct.items():
        route=scope['routes'].get(proxy)
        if (route is None or not isinstance(receipt,dict) or set(receipt)!={
                'address','port','inode','device','route_digest','claim_id'}
                or receipt['route_digest']!=_web_ingress_digest(route)
                or receipt['claim_id']!=lease['runtime_claim']['claim_id']
                or type(receipt['port']) is not int or not 1024<receipt['port']<=65535
                or type(receipt['inode']) is not int or receipt['inode']<=0
                or type(receipt['device']) is not int or receipt['device']<0):
            raise ValueError('invalid retained direct ingress receipt')
        address=ipaddress.ip_address(receipt['address'])
        if validate_isolated_web_destinations({'ipv%d'%address.version:receipt['address']},
                address.version==6)!={'ipv%d'%address.version:receipt['address']}:
            raise ValueError('noncanonical direct ingress address')
        ports.append(receipt['port'])
    if len(ports)!=len(set(ports)):
        raise ValueError('duplicate retained direct ingress port')
    return ports


# Renewable leases retain the existing maximum one-hour credential lifetime.
# The shorter operational deadline can advance only within that fixed cap.
_WEB_RELAY_RENEW_WINDOW=900
_WEB_RELAY_CREDENTIAL_MAX=3600


def web_relay_operational_deadline(lease):
    return lease.get('renew_until',lease['expires_at'])


def _web_relay_certificate_runtime_digest(lease):
    # All authority-bearing runtime fields are immutable after settled claim.
    # Operational renewal and retirement do not change the signed identity.
    keys=('schema_version','lease_id','scope','created_at','expires_at','material_receipt',
          'runtime_claim','replacement','promotion_intent','promotion_commit','promotion_anchor')
    return _web_ingress_digest({k:lease[k] for k in keys if k in lease})


def _port_finalization_project_scope(lease,publication_id,source_generation,successor_digest):
    """Compute effective policy identity without changing the signed wire scope."""
    from copy import deepcopy
    if (not isinstance(publication_id,str) or not publication_id
            or type(source_generation) is not int or source_generation<0
            or not isinstance(successor_digest,str) or not re.fullmatch(r"[0-9a-f]{64}",successor_digest)):
        raise ValueError("invalid Port finalization projection identity")
    scope=deepcopy(lease["scope"])
    _validate_web_relay_scope(scope)
    scope["plan_digest"]=successor_digest
    matches=[r for r in scope["routes"].values() if r["publication_id"]==publication_id]
    if len(matches)>1 or matches and matches[0]["generation"]!=source_generation:
        raise ValueError("Port finalization route generation changed")
    if matches:
        matches[0]["generation"]=source_generation+1
    scope["digest"]=_web_ingress_digest({k:v for k,v in scope.items() if k!="digest"})
    return scope


def _validate_port_finalization_lease_authority(lease):
    """Validate a retained native transition receipt; PREPARED is never serving.

    The existing certificate authority, if present, is the previous effective
    plan, not a second concurrent writer. The original FRPS wire scope and
    material are immutable. This record is not a native activation proof.
    """
    prior=_validated_certificate_plan_digest(lease)
    authority=lease.get("port_finalization_authority")
    if authority is None:
        return None
    fields={"version","state","publication_id","source_generation","candidate","consent",
        "projected_scope_digest","runtime_digest","prior_certificate_digest","native_intent_digest",
        "native_commit","digest"}
    def digest(v):return isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) is not None
    if (not isinstance(authority,dict) or set(authority)!=fields
            or type(authority["version"]) is not int or authority["version"]!=1
            or authority["state"] not in ("PREPARED","COMMITTED")
            or not all(digest(authority[k]) for k in ("projected_scope_digest","runtime_digest",
                "native_intent_digest","digest"))
            or authority["digest"]!=_web_ingress_digest({k:v for k,v in authority.items() if k!="digest"})
            or not valid_port_finalization_candidate(authority["candidate"])
            or authority["candidate"]["prior_plan_digest"]!=prior
            or authority["runtime_digest"]!=_web_relay_certificate_runtime_digest(lease)
            or authority["prior_certificate_digest"]!=_web_ingress_digest(lease.get("certificate_authority"))
            or "runtime_claim" not in lease or "direct_ingress" in lease
            or "control_review" not in lease.get("material_receipt",{})
            or "replacement" in lease and "promotion_anchor" not in lease
            or "certificate_authority" in lease and lease["certificate_authority"]["state"]!="COMMITTED"):
        raise ValueError("invalid Port finalization lease authority")
    consent=authority["consent"]
    scope=lease["scope"]
    expected={"protocol_version":6,"lease_id":lease["lease_id"],"server_epoch":scope["server_epoch"],
        "owner_id":scope["owner_id"],"scope_digest":scope["digest"],
        "claim_id":lease["runtime_claim"]["claim_id"],"lease_digest":consent.get("lease_digest") if isinstance(consent,dict) else None,
        **authority["candidate"],"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"}
    expected["digest"]=_web_ingress_digest(expected)
    if consent!=expected or not digest(expected["lease_digest"]):
        raise ValueError("Port finalization lease consent changed")
    _validate_web_relay_commit_receipt(authority["native_commit"],authority["native_intent_digest"])
    projected=_port_finalization_project_scope(lease,authority["publication_id"],
        authority["source_generation"],authority["candidate"]["successor_plan_digest"])
    if projected["digest"]!=authority["projected_scope_digest"]:
        raise ValueError("Port finalization effective scope changed")
    return projected


def prepare_port_finalization_lease_authorities(review,consents,records,*,native_intent,native_commit):
    """Build the exact all-owner PREPARED ledger set, no DB or native write.

    The native journal owner must retain this complete set in a single
    transaction after exact ACTIVE proof, then separately confirm its journal
    commit. A prepared ledger never changes the effective plan or admission.
    """
    from copy import deepcopy
    candidate=port_finalization_candidate(review)
    assert_port_finalization_consents(review,consents)
    _validate_port_finalization_native_intent(native_intent,review,consents)
    if sorted(native_intent["control_reviews"],key=lambda r:r["lease_id"])!=sorted(
            [lease["material_receipt"]["control_review"] for lease in records.values()],key=lambda r:r["lease_id"]):
        raise ValueError("Port finalization retained control review changed")
    _validate_web_relay_commit_receipt(native_commit,native_intent["digest"])
    if (native_commit["boot_id"]!=native_intent["absence"]["boot_id"]
            or set(records)!=set(review["cohort"])
            or any(_port_finalization_lease_identity(lease)!=review["cohort"][lid]
                or "port_finalization_authority" in lease or "rollback_publication_authority" in lease for lid,lease in records.items())):
        raise ValueError("Port finalization exact native cohort changed")
    source_generation=review["successor_publication"]["row_version"]-1
    projected=_project_port_finalization_scopes(review["publication_id"],review["prior_plan"],
        review["successor_plan"],records,review["prior_bindings"],review["successor_bindings"])
    if {lid:scope["digest"] for lid,scope in projected.items()}!=review["successor_scope_digests"]:
        raise ValueError("Port finalization successor projection changed")
    updated={}
    for lid,lease in records.items():
        authority={"version":1,"state":"PREPARED","publication_id":review["publication_id"],
            "source_generation":source_generation,"candidate":deepcopy(candidate),"consent":deepcopy(consents[lid]),
            "projected_scope_digest":projected[lid]["digest"],"runtime_digest":_web_relay_certificate_runtime_digest(lease),
            "prior_certificate_digest":_web_ingress_digest(lease.get("certificate_authority")),
            "native_intent_digest":native_intent["digest"],"native_commit":deepcopy(native_commit)}
        authority["digest"]=_web_ingress_digest(authority)
        value={**deepcopy(lease),"port_finalization_authority":authority}
        _validate_port_finalization_lease_authority(value)
        updated[lid]=value
    return updated


def _rollback_lane_projection(lease,sid,successor_digest):
    """Subtract exactly one publication from prior effective, not wire, scope."""
    from copy import deepcopy
    if "rollback_publication_authority" in lease:
        raise ValueError("rollback publication requires lease rollover")
    prior=_web_relay_effective_scope(lease)
    scope=deepcopy(prior)
    removed=[r["publication_id"] for r in scope["routes"].values() if r["publication_id"]==sid]
    if len(removed)>1:
        raise ValueError("ambiguous rollback lane target")
    scope["routes"]={k:v for k,v in scope["routes"].items() if v["publication_id"]!=sid}
    if scope["routes"]:
        scope["plan_digest"]=successor_digest
        scope["digest"]=_web_ingress_digest({k:v for k,v in scope.items() if k!="digest"})
        _validate_web_relay_scope(scope)
    else:
        scope=None
    return {"action":"RETAIN" if scope is not None else "RETIRE",
        "wire_scope_digest":lease["scope"]["digest"],"effective_scope_digest":prior["digest"],
        "successor_scope":scope,"removed_publications":removed,
        "quarantined_wire_ports":sorted(_web_relay_scope_ports(lease["scope"]))}


def _validate_rollback_publication_lease_authority(lease):
    """Validate a single durable lane receipt, not an installed native proof.

    Wire identity remains immutable and all original ports remain allocated.
    PREPARED and RETIRE never provide an effective serving scope.
    """
    if "rollback_publication_authority" not in lease:
        return None
    authority=lease["rollback_publication_authority"]
    prior={k:v for k,v in lease.items() if k!="rollback_publication_authority"}
    fields={"version","state","publication_id","candidate","consent","lane",
        "runtime_digest","prior_authority_digest","native_intent_digest","native_commit","digest"}
    def digest(v):
        return isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) is not None
    if (not isinstance(authority,dict) or set(authority)!=fields
            or type(authority["version"]) is not int or authority["version"]!=1
            or authority["state"] not in ("PREPARED","COMMITTED")
            or not isinstance(authority["publication_id"],str) or not authority["publication_id"]
            or not all(digest(authority[k]) for k in ("runtime_digest","prior_authority_digest","native_intent_digest","digest"))
            or authority["digest"]!=_web_ingress_digest({k:v for k,v in authority.items() if k!="digest"})
            or not valid_rollback_publication_candidate(authority["candidate"])
            or authority["candidate"]["prior_plan_digest"]!=web_relay_effective_plan_digest(prior)
            or authority["runtime_digest"]!=_web_relay_certificate_runtime_digest(prior)
            or authority["prior_authority_digest"]!=_web_ingress_digest({
                k:prior[k] for k in ("certificate_authority","port_finalization_authority") if k in prior})
            or "runtime_claim" not in prior or "direct_ingress" in prior
            or "control_review" not in prior.get("material_receipt",{})
            or "replacement" in prior and "promotion_anchor" not in prior):
        raise ValueError("invalid rollback publication lease authority")
    scope=lease["scope"];consent=authority["consent"]
    expected={"protocol_version":7,"lease_id":lease["lease_id"],"server_epoch":scope["server_epoch"],
        "owner_id":scope["owner_id"],"scope_digest":scope["digest"],
        "claim_id":lease["runtime_claim"]["claim_id"],
        "lease_digest":consent.get("lease_digest") if isinstance(consent,dict) else None,
        **authority["candidate"],"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"}
    expected["digest"]=_web_ingress_digest(expected)
    if consent!=expected or not digest(expected["lease_digest"]):
        raise ValueError("rollback publication lease consent changed")
    _validate_web_relay_commit_receipt(authority["native_commit"],authority["native_intent_digest"])
    lane=_rollback_lane_projection(prior,authority["publication_id"],authority["candidate"]["successor_plan_digest"])
    if authority["lane"]!=lane:
        raise ValueError("rollback publication effective lane changed")
    if authority["state"]=="COMMITTED" and lane["action"]=="RETIRE" and lease["phase"]!="RETIRING":
        raise ValueError("rollback retired lane must remain fenced")
    return lane


def rollback_publication_control_projection(review,controls,anchors):
    """Exact SNI subtraction; never remove an unrelated serving owner."""
    import drlink_mcp_tls as tls
    rollback_publication_candidate(review)
    if review["mode"]!="LIVE" or {r["lease_id"] for r in controls}!=set(review["cohort"]) or len(controls)!=len(review["cohort"]):
        raise ValueError("rollback publication native control cohort changed")
    tls._relay_frontend_review_digest(controls)
    if anchors is not None:
        tls._relay_anchor_digest(controls,anchors)
    retired={lid for lid,lane in review["lanes"].items() if lane["action"]=="RETIRE"}
    if len(retired)>1 or any(review["lanes"][lid]["removed_publications"]!=[review["publication_id"]] for lid in retired):
        raise ValueError("rollback publication control subtraction changed")
    current=[r for r in controls if r["lease_id"] not in retired]
    next_anchors=[a for a in anchors or [] if a["material_receipt"]["control_review"]["lease_id"] not in retired] or None
    if not current:
        raise ValueError("rollback publication last control requires clean retirement")
    owners=web_relay_serving_control_reviews(current,serving_anchors=next_anchors)
    if ({r["lease_id"] for r in owners.values()}!=set(review["cohort"])-retired
            or set(owners)!={b["owner_id"] for b in review["successor_bindings"].values()}
            or any(r["owner_id"]!=review["cohort"][r["lease_id"]]["owner_id"]
                or r["scope_digest"]!=review["cohort"][r["lease_id"]]["scope_digest"] for r in controls)):
        raise ValueError("rollback publication successor control owner changed")
    return current,next_anchors


def rollback_publication_native_controls(intent):
    """Version 1 historical receipts retained all controls; v2 subtracts."""
    if intent["version"]==1:
        return intent["control_reviews"],intent["serving_anchors"]
    if intent["version"]!=2:
        raise ValueError("invalid rollback native control version")
    return rollback_publication_control_projection(intent["review"],intent["control_reviews"],intent["serving_anchors"])


def build_rollback_publication_native_intent(review,consents,*,before,after,predecessor,snapshot,
        native_proof,control_reviews,serving_anchors=None,remove_empty_control=False):
    """Bind exact route-subtraction resources, prior controls, and adopted child.

    LIVE_LAST_ROUTE uses a separate clean frontend retirement transaction.
    Keeping the controls here is intentional: retired lanes are drained
    and reaped later, never freed by an HTTP route removal.
    """
    import time
    from copy import deepcopy
    if (not isinstance(native_proof,dict) or type(native_proof.get("observed_at")) is not int
            or not 0<=int(time.time())-native_proof["observed_at"]<5):
        raise ValueError("fresh rollback adopted child proof required")
    result={"version":2 if remove_empty_control else 1,"state":"PREPARED_NOT_ACTIVE","review":deepcopy(review),
        "consents":deepcopy(consents),"authorization":assert_rollback_publication_consents(review,consents),
        "before":deepcopy(before),"after":deepcopy(after),
        "predecessor_resource_digest":predecessor["digest"],"resource_digest":snapshot["digest"],
        "transaction_id":snapshot["transaction_id"],"prior_sha256":snapshot["prior_sha256"],
        "candidate_sha256":snapshot["candidate_sha256"],"native_proof":deepcopy(native_proof),
        "control_reviews":deepcopy(control_reviews),"serving_anchors":deepcopy(serving_anchors)}
    result["digest"]=_web_ingress_digest(result)
    return _validate_rollback_publication_native_intent(result,review,consents,
        predecessor=predecessor,snapshot=snapshot)


def _validate_rollback_publication_native_intent(intent,review,consents,*,predecessor=None,snapshot=None):
    import drlink_mcp_tls as tls
    fields={"version","state","review","consents","authorization","before","after",
        "predecessor_resource_digest","resource_digest","transaction_id","prior_sha256","candidate_sha256",
        "native_proof","control_reviews","serving_anchors","digest"}
    def digest(v):
        return isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) is not None
    if (not isinstance(intent,dict) or set(intent)!=fields
            or type(intent["version"]) is not int or intent["version"] not in (1,2)
            or intent["state"]!="PREPARED_NOT_ACTIVE" or review["mode"]!="LIVE"
            or intent["review"]!=review or intent["consents"]!=consents
            or intent["authorization"]!=assert_rollback_publication_consents(review,consents)
            or not all(digest(intent[k]) for k in ("predecessor_resource_digest","resource_digest",
                "prior_sha256","candidate_sha256","digest"))
            or intent["predecessor_resource_digest"]==intent["resource_digest"]
            or intent["prior_sha256"]==intent["candidate_sha256"]
            or not isinstance(intent["transaction_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",intent["transaction_id"])
            or intent["digest"]!=_web_ingress_digest({k:v for k,v in intent.items() if k!="digest"})):
        raise ValueError("invalid rollback publication native intent")
    proof=intent["native_proof"]
    # The installed owner must additionally verify the signed adopted child
    # and independently re-observe the actual FRPS journal/listener.
    if (not isinstance(proof,dict) or proof.get("state")!="ADOPTED_CHILD_CORRELATED"
            or proof.get("digest")!=_web_ingress_digest({k:v for k,v in proof.items() if k!="digest"})
            or _rollback_adoption_native_identity(proof)!=review["native_identity"]
            or type(proof.get("observed_at")) is not int):
        raise ValueError("rollback publication native child identity changed")
    controls=intent["control_reviews"]
    tls._relay_frontend_review_digest(controls)
    if (not isinstance(controls,list) or len(controls)!=len(review["cohort"])
            or {r["lease_id"] for r in controls}!=set(review["cohort"])
            or any(r["owner_id"]!=review["cohort"][r["lease_id"]]["owner_id"]
                or r["scope_digest"]!=review["cohort"][r["lease_id"]]["scope_digest"]
                or r["server_epoch"]!=review["prior_plan"]["server_epoch"] for r in controls)):
        raise ValueError("rollback publication native control cohort changed")
    if intent["serving_anchors"] is not None:
        tls._relay_anchor_digest(controls,intent["serving_anchors"])
    validate_web_relay_control_routes(controls,public_host=controls[0]["control_host"],
        frontend_port=controls[0]["control_port"],serving_anchors=intent["serving_anchors"])
    current,_=rollback_publication_native_controls(intent)
    if intent["version"]==2 and current==controls:
        raise ValueError("rollback publication control subtraction requires empty lane")
    before,after=intent["before"],intent["after"]
    if tls._web_frontend_review_digest(before) is None or tls._web_frontend_review_digest(after) is None:
        raise ValueError("rollback publication requires live native reviews")
    if (before["plan_digest"]!=review["prior_plan"]["digest"]
            or after["plan_digest"]!=review["successor_plan"]["digest"]
            or before["server_epoch"]!=review["prior_plan"]["server_epoch"]
            or after["server_epoch"]!=before["server_epoch"]
            or before.get("socket_generation")==after.get("socket_generation")
            or after.get("socket_generation")!=intent["transaction_id"]
            or {k:v for k,v in before.items() if k not in ("plan_digest","socket_generation","routes")}!=
                {k:v for k,v in after.items() if k not in ("plan_digest","socket_generation","routes")}):
        raise ValueError("rollback publication native frontend scope changed")
    sid=review["publication_id"]
    old={r["publication_id"]:r for r in before["routes"]}
    new={r["publication_id"]:r for r in after["routes"]}
    owners={v["owner_id"]:lid for lid,v in review["cohort"].items()}
    if (set(old)!=set(review["prior_bindings"]) or set(new)!=set(review["successor_bindings"])
            or set(new)!=set(old)-{sid} or any(new[k]!=old[k] for k in new)):
        raise ValueError("rollback publication native successor route changed")
    for rid,route in old.items():
        binding=review["prior_bindings"][rid]
        expected={k:binding[k] for k in ("owner_id","proxy_name","generation","selector_digest")}
        expected.update(relay_port=binding["port"],lease_id=owners[binding["owner_id"]])
        if any(route[k]!=v for k,v in expected.items()):
            raise ValueError("rollback publication native predecessor binding changed")
    for snap,digest_key,web in ((predecessor,"predecessor_resource_digest",before),
                                (snapshot,"resource_digest",after)):
        if snap is None:
            continue
        if (snap["digest"]!=intent[digest_key]
                or snap["digest"]!=_web_ingress_digest({k:v for k,v in snap.items() if k!="digest"})
                or snap["plan_digest"]!=web["plan_digest"] or snap["phase"]!="STAGED"
                or snap["pending"] is not None or snap.get("socket_generation")!=web["socket_generation"]
                or snap.get("boot_id",proof["boot_id"])!=proof["boot_id"]):
            raise ValueError("rollback publication native resource identity changed")
        expected_sockets={native_ingress_socket_path(snap["directory"],r,
            socket_generation=web["socket_generation"]) for r in web["routes"]}
        if set(snap["sockets"])!=expected_sockets:
            raise ValueError("rollback publication native resource sockets changed")
    if predecessor is not None and predecessor["candidate_sha256"]!=intent["prior_sha256"]:
        raise ValueError("rollback publication predecessor config changed")
    if snapshot is not None and (any(snapshot[k]!=intent[k] for k in ("transaction_id","prior_sha256","candidate_sha256"))
            or snapshot.get("rollback_publication_successor")!=rollback_publication_candidate(review)):
        raise ValueError("rollback publication successor config changed")
    return intent


def prepare_rollback_publication_lease_authorities(review,consents,records,*,native_intent,native_commit):
    """Exact all-owner PREPARED set. Does not write DB or activate a lane."""
    from copy import deepcopy
    candidate=rollback_publication_candidate(review)
    _validate_rollback_publication_native_intent(native_intent,review,consents)
    _validate_web_relay_commit_receipt(native_commit,native_intent["digest"])
    if (native_commit["boot_id"]!=native_intent["native_proof"]["boot_id"]
            or set(records)!=set(review["cohort"])
            or any(_port_finalization_lease_identity(lease)!=review["cohort"][lid]
                or "rollback_publication_authority" in lease or lease["phase"]!="RESERVED"
                or "control_review" not in lease.get("material_receipt",{}) for lid,lease in records.items())
            or sorted(native_intent["control_reviews"],key=lambda r:r["lease_id"])!=sorted(
                [lease["material_receipt"]["control_review"] for lease in records.values()],key=lambda r:r["lease_id"])):
        raise ValueError("rollback publication exact native cohort changed")
    projection=_project_rollback_frontend_cohort(review["publication_id"],review["prior_plan"],
        review["successor_plan"],records)
    if any(review[k]!=v for k,v in projection.items()):
        raise ValueError("rollback publication successor cohort changed")
    updated={}
    for lid,lease in records.items():
        authority={"version":1,"state":"PREPARED","publication_id":review["publication_id"],
            "candidate":deepcopy(candidate),"consent":deepcopy(consents[lid]),"lane":deepcopy(review["lanes"][lid]),
            "runtime_digest":_web_relay_certificate_runtime_digest(lease),
            "prior_authority_digest":_web_ingress_digest({
                k:lease[k] for k in ("certificate_authority","port_finalization_authority") if k in lease}),
            "native_intent_digest":native_intent["digest"],"native_commit":deepcopy(native_commit)}
        authority["digest"]=_web_ingress_digest(authority)
        value={**deepcopy(lease),"rollback_publication_authority":authority}
        _validate_rollback_publication_lease_authority(value)
        updated[lid]=value
    return updated


def confirm_rollback_publication_lease_authorities(review,consents,prepared,*,native_intent,native_commit,journal):
    """Derive exact committed lanes only after a distinct durable journal confirmation.

    Installed caller must independently validate the actual native owner,
    resource files and worker receipt before and during its SQL transaction.
    """
    from copy import deepcopy
    _validate_rollback_publication_native_intent(native_intent,review,consents,
        predecessor=journal["web_predecessor"]["resource_record"],snapshot=journal["resource_record"])
    _validate_web_relay_commit_receipt(native_commit,native_intent["digest"])
    workers=journal.get("worker_predecessor",{})
    _validate_web_relay_commit_receipt({"schema_version":1,"intent_digest":native_intent["digest"],
        "boot_id":workers.get("boot_id"),"workers":workers.get("workers")},native_intent["digest"])
    if (journal.get("resource_phase")!="ACTIVE" or journal.get("rollback_publication_transition")!=native_intent
            or journal.get("rollback_publication_commit")!=native_commit
            or journal.get("current_web_review")!=native_intent["after"]
            or journal.get("previous_web_review")!=native_intent["before"]
            or journal.get("candidate_sha256")!=native_intent["candidate_sha256"]
            or journal.get("previous_sha256")!=native_intent["prior_sha256"]
            or journal.get("previous_reviews")!=native_intent["control_reviews"]
            or journal.get("current_reviews")!=rollback_publication_native_controls(native_intent)[0]
            or journal.get("previous_serving_anchors")!=native_intent["serving_anchors"]
            or journal.get("current_serving_anchors")!=rollback_publication_native_controls(native_intent)[1]
            or native_commit["boot_id"]!=native_intent["native_proof"]["boot_id"]
            or workers["boot_id"]!=native_commit["boot_id"]
            or {tuple(w) for w in workers["workers"]}&{tuple(w) for w in native_commit["workers"]}):
        raise ValueError("rollback publication durable native journal commit unavailable")
    prior={lid:{k:v for k,v in lease.items() if k!="rollback_publication_authority"}
        for lid,lease in prepared.items()}
    if prepare_rollback_publication_lease_authorities(review,consents,prior,
            native_intent=native_intent,native_commit=native_commit)!=prepared:
        raise ValueError("rollback publication prepared cohort changed")
    result=deepcopy(prepared)
    for lease in result.values():
        authority=lease["rollback_publication_authority"]
        authority["state"]="COMMITTED"
        if authority["lane"]["action"]=="RETIRE":
            lease["phase"]="RETIRING"
        authority["digest"]=_web_ingress_digest({k:v for k,v in authority.items() if k!="digest"})
        _validate_rollback_publication_lease_authority(lease)
    return result


def web_relay_effective_plan_digest(lease):
    """Return only a serving-effective plan, never a prepared DB receipt."""
    if "rollback_publication_authority" in lease:
        lane=_validate_rollback_publication_lease_authority(lease)
        if lease["rollback_publication_authority"]["state"]!="COMMITTED":
            raise ValueError("rollback publication authority awaits durable journal commit")
        if lane["action"]!="RETAIN":
            raise ValueError("rollback publication retired lane has no serving authority")
        return lane["successor_scope"]["plan_digest"]
    effective=_validated_certificate_plan_digest(lease)
    if ('certificate_authority' in lease
            and lease['certificate_authority']['state']!='COMMITTED'):
        raise ValueError('certificate lease authority awaits durable journal commit')
    if "port_finalization_authority" in lease:
        projected=_validate_port_finalization_lease_authority(lease)
        if lease["port_finalization_authority"]["state"]!="COMMITTED":
            raise ValueError("Port finalization authority awaits durable journal commit")
        return projected["plan_digest"]
    return effective


def _validated_certificate_plan_digest(lease):
    """Original signed scope or a separately committed certificate-only binding.

    The signed scope, Agent credential, enrollment and runtime claim stay
    byte-identical. Only the exact successor plan authorized by that owner
    and the native commit may be reviewed; never infer equivalence from a
    changed plan or a certificate fingerprint alone.
    """
    scope=lease['scope']
    if 'certificate_authority' not in lease:
        return scope['plan_digest']
    authority=lease['certificate_authority']
    fields={'schema_version','state','prior_plan_digest','plan_digest','runtime_digest',
            'consent','native_commit','intent_digest','digest'}
    def digest(v):
        return isinstance(v,str) and re.fullmatch(r'[0-9a-f]{64}',v) is not None
    if (not isinstance(authority,dict) or set(authority)!=fields
            or type(authority['schema_version']) is not int or authority['schema_version']!=2
            or authority['state'] not in ('PREPARED','COMMITTED')
            or not all(digest(authority[k]) for k in ('prior_plan_digest','plan_digest',
                'runtime_digest','intent_digest','digest'))
            or authority['digest']!=_web_ingress_digest({k:v for k,v in authority.items() if k!='digest'})
            or authority['prior_plan_digest']==authority['plan_digest']
            or authority['runtime_digest']!=_web_relay_certificate_runtime_digest(lease)
            or 'direct_ingress' in lease or 'runtime_claim' not in lease
            or 'control_review' not in lease.get('material_receipt',{})
            or 'replacement' in lease and 'promotion_anchor' not in lease):
        raise ValueError('invalid committed certificate lease authority')
    _validate_web_relay_commit_receipt(authority['native_commit'],authority['intent_digest'])
    consent=authority['consent']
    if (not isinstance(consent,dict) or set(consent)!={'protocol_version','lease_id','server_epoch',
            'scope_digest','certificate_review_digest','lease_set_digest','successor_plan_digest',
            'candidate_sha256','owner_id','lease_digest','state','activation','digest'}
            or type(consent['protocol_version']) is not int or consent['protocol_version']!=5
            or consent['digest']!=_web_ingress_digest({k:v for k,v in consent.items() if k!='digest'})
            or not all(digest(consent[k]) for k in ('certificate_review_digest','lease_set_digest',
                'successor_plan_digest','candidate_sha256','lease_digest','digest'))
            or consent['lease_id']!=lease['lease_id'] or consent['owner_id']!=scope['owner_id']
            or consent['server_epoch']!=scope['server_epoch'] or consent['scope_digest']!=scope['digest']
            or consent['successor_plan_digest']!=authority['plan_digest']
            or consent['state']!='AUTHORIZED_NOT_ACTIVE' or consent['activation']!='NOT_ACTIVE'):
        raise ValueError('certificate lease consent identity changed')
    return authority['plan_digest']


def _web_relay_effective_scope(lease):
    scope=lease['scope']
    effective=web_relay_effective_plan_digest(lease)
    if "rollback_publication_authority" in lease:
        return _validate_rollback_publication_lease_authority(lease)["successor_scope"]
    if "port_finalization_authority" in lease:
        return _validate_port_finalization_lease_authority(lease)
    if effective==scope['plan_digest']:
        return scope
    projection={**scope,'plan_digest':effective}
    projection['digest']=_web_ingress_digest({k:v for k,v in projection.items() if k!='digest'})
    return projection


def web_relay_policy_route(lease,wire):
    if not isinstance(wire,dict) or lease["scope"]["routes"].get(wire.get("proxy_name"))!=wire:
        raise ValueError("relay signed wire route changed")
    if "port_finalization_authority" not in lease and "rollback_publication_authority" not in lease:
        web_relay_effective_plan_digest(lease)
        return wire
    effective=_web_relay_effective_scope(lease)["routes"].get(wire["proxy_name"])
    if effective is None:
        raise ValueError("relay route retired by rollback publication")
    return effective


def _web_relay_runtime_same(current,observed):
    """Ignore only monotonic extension of the renewable operational deadline.

    Both caller and durable record must retain the identical immutable
    runtime/material/scope identity. Never accept a rollback of the deadline.
    """
    if not isinstance(current,dict) or not isinstance(observed,dict):
        return False
    if current==observed:
        return True
    if 'renew_until' not in current or 'renew_until' not in observed:
        return False
    return (current['renew_until']>=observed['renew_until']
            and {k:v for k,v in current.items() if k!='renew_until'}==
                {k:v for k,v in observed.items() if k!='renew_until'})


def _web_relay_serving_observation_same(current,observed):
    """Keep read-only serving checks stable across additive anchor settlement.

    An in-flight callback can hold the exact previously committed lease
    while the supervisor publishes its newly settled retirement receipt.
    Validate that receipt and compare the entire previous identity (including
    the promotion commit). Writers still use the strict runtime CAS.
    """
    if _web_relay_runtime_same(current,observed):
        return True
    if (not isinstance(current,dict) or not isinstance(observed,dict)
            or 'promotion_anchor' not in current or 'promotion_anchor' in observed
            or 'promotion_commit' not in observed):
        return False
    try:
        _validate_web_relay_promotion_anchor(current)
        return _web_relay_runtime_same({k:v for k,v in current.items() if k!='promotion_anchor'},observed)
    except (ValueError,KeyError,TypeError):
        return False


def _validate_web_relay_replacement(receipt):
    if (not isinstance(receipt,dict) or set(receipt)!={
            'predecessor_lease_id','predecessor_scope_digest','predecessor_attempt','attempt'}
            or not isinstance(receipt['predecessor_lease_id'],str)
            or not re.fullmatch(r'[0-9a-f]{32}',receipt['predecessor_lease_id'])
            or not isinstance(receipt['predecessor_scope_digest'],str)
            or not re.fullmatch(r'[0-9a-f]{64}',receipt['predecessor_scope_digest'])):
        raise ValueError('invalid relay replacement receipt')
    prior=_managed_relay_identity(receipt['predecessor_attempt'])
    current=_managed_relay_identity(receipt['attempt'])
    if prior['sequence']>=current['sequence'] or prior['attempt_id']==current['attempt_id']:
        raise ValueError('invalid relay replacement attempt order')
    return receipt


def _web_relay_predecessor_matches(lease,receipt):
    return (lease is not None and lease['lease_id']==receipt['predecessor_lease_id']
            and lease['scope']['digest']==receipt['predecessor_scope_digest']
            and 'renew_until' in lease and 'runtime_claim' in lease
            and 'control_review' in lease.get('material_receipt',{})
            and ('replacement' not in lease or 'promotion_anchor' in lease)
            and ('promotion_anchor' not in lease or lease['replacement']['attempt']==receipt['predecessor_attempt']))


def _web_relay_same_replacement_scope(prior,candidate):
    # Initial replacement changes transport ports only, not route selection,
    # enrollment or the reviewed publication intent.
    def scope_identity(lease):
        scope=_web_relay_effective_scope(lease)
        return {**{k:v for k,v in scope.items() if k not in (
                    'digest','control_port','callback_port','inventory_port','routes')},
                'routes':{name:{k:v for k,v in route.items() if k!='relay_port'}
                          for name,route in scope['routes'].items()}}
    return scope_identity(prior)==scope_identity(candidate)


def _web_relay_publication_bindings(lease):
    return {r['publication_id']:{'owner_id':r['owner_id'],'generation':r['generation'],
            'proxy_name':r['proxy_name'],'selector_digest':r['selector_digest'],
            'address':'127.0.0.1','port':r['relay_port']}
            for r in _web_relay_effective_scope(lease)['routes'].values()}


def project_web_relay_promotion_bindings(bindings,predecessor,candidate):
    """Detached candidate projection, never a serving or callback grant."""
    from copy import deepcopy
    link=_validate_web_relay_replacement(candidate.get('replacement'))
    if (not _web_relay_predecessor_matches(predecessor,link)
            or not _web_relay_same_replacement_scope(predecessor,candidate)
            or 'runtime_claim' not in candidate
            or 'control_review' not in candidate.get('material_receipt',{})
            or 'direct_ingress' in predecessor or 'direct_ingress' in candidate):
        raise ValueError('Web promotion requires exact claimed pair')
    old=_web_relay_publication_bindings(predecessor)
    new=_web_relay_publication_bindings(candidate)
    owner=predecessor['scope']['owner_id']
    if (not isinstance(bindings,dict) or not old or set(old)!=set(new)
            or {rid:r for rid,r in bindings.items() if r['owner_id']==owner}!=old
            or set(r['port'] for r in old.values())&set(r['port'] for r in new.values())
            or set(r['port'] for rid,r in bindings.items() if rid not in old)&
                set(r['port'] for r in new.values())):
        raise ValueError('Web promotion binding differs from serving pair')
    return deepcopy({**bindings,**new})


def _validate_web_relay_promotion_intent_shape(intent):
    """Non-secret intent identity shared by ledger and frontend journal."""
    hex32={'transaction_id','predecessor_claim_id','candidate_claim_id'}
    hex64={'prior_sha256','candidate_sha256','previous_web_digest',
           'current_web_digest','predecessor_material_digest','candidate_material_digest'}
    if (not isinstance(intent,dict) or set(intent)!=hex32|hex64|{'schema_version'}
            or type(intent['schema_version']) is not int or intent['schema_version']!=1
            or any(not isinstance(intent[k],str) or not re.fullmatch(r'[0-9a-f]{32}',intent[k])
                   for k in hex32)
            or any(not isinstance(intent[k],str) or not re.fullmatch(r'[0-9a-f]{64}',intent[k])
                   for k in hex64)
            or intent['prior_sha256']==intent['candidate_sha256']
            or intent['previous_web_digest']==intent['current_web_digest']):
        raise ValueError('invalid durable relay promotion intent')
    return intent


def _validate_web_relay_promotion_intent(intent,prior,candidate):
    """Validate exact immutable pair identity; not an admission grant."""
    _validate_web_relay_promotion_intent_shape(intent)
    if ('runtime_claim' not in prior or 'runtime_claim' not in candidate
            or intent['predecessor_claim_id']!=prior['runtime_claim']['claim_id']
            or intent['candidate_claim_id']!=candidate['runtime_claim']['claim_id']
            or intent['predecessor_material_digest']!=_web_ingress_digest(prior['material_receipt'])
            or intent['candidate_material_digest']!=_web_ingress_digest(candidate['material_receipt'])):
        raise ValueError('invalid durable relay promotion intent')
    return intent


def record_web_relay_promotion_intent(plane,allocator,predecessor,candidate,*,
        previous_web_review,current_web_review,prior_sha256,candidate_sha256,
        transaction_id,observe_ready):
    """Write one exact candidate intent in the existing operational ledger.

    The internal owner holds the supervisor lock and supplies the detached
    candidate review and a fresh native readiness observation. Neither this
    writer nor its receipt changes the serving selection, opens a listener,
    consumes a management request, or authorizes candidate traffic. The
    eventual frontend transaction must bind both review and config digests.
    A cold restart quarantines the pair rather than replaying this intent.
    """
    import drlink_mgmt_sync as mgmt
    from drlink_mcp_tls import _web_promotion_review_digests
    if plane.conn.in_transaction or not callable(observe_ready):
        raise ValueError('relay promotion intent requires independent ownership')
    if (not isinstance(predecessor,dict) or not isinstance(candidate,dict)
            or not _web_relay_predecessor_matches(predecessor,
                _validate_web_relay_replacement(candidate.get('replacement')))
            or not _web_relay_same_replacement_scope(predecessor,candidate)
            or 'runtime_claim' not in candidate or 'promotion_intent' in candidate
            or 'control_review' not in candidate.get('material_receipt',{})):
        raise ValueError('relay promotion pair unavailable')
    previous_digest,current_digest=_web_promotion_review_digests(
        previous_web_review,current_web_review,predecessor,candidate)
    if current_web_review['socket_generation']!=transaction_id:
        raise ValueError('relay promotion resource transaction changed')
    intent={'schema_version':1,'transaction_id':transaction_id,
            'prior_sha256':prior_sha256,'candidate_sha256':candidate_sha256,
            'previous_web_digest':previous_digest,'current_web_digest':current_digest,
            'predecessor_claim_id':predecessor['runtime_claim']['claim_id'],
            'candidate_claim_id':candidate['runtime_claim']['claim_id'],
            'predecessor_material_digest':_web_ingress_digest(predecessor['material_receipt']),
            'candidate_material_digest':_web_ingress_digest(candidate['material_receipt'])}
    _validate_web_relay_promotion_intent(intent,predecessor,candidate)
    # Readiness can perform native/registry observations: never call it
    # from inside the allocator lock or a SQLite write transaction.
    observed=observe_ready()
    if not _web_relay_runtime_same(observed,candidate):
        raise ValueError('relay promotion native readiness changed')
    with allocator.registry_lock():
        state=allocator.load_registry()
        def writer():
            records,_=_web_relay_leases_locked(plane)
            prior=records.get(predecessor['lease_id'])
            current=records.get(candidate['lease_id'])
            if (not _web_relay_runtime_same(prior,predecessor)
                    or current!=candidate or observed!=current):
                raise ValueError('relay promotion pair changed after observation')
            scope=current['scope']
            owner=scope['owner_id']
            auth=mgmt.MgmtAuthContext(owner,state['clients'][owner],'',0,allocator=allocator)
            _review_current_web_relay_scope_locked(plane,auth,prior,state)
            _review_current_web_relay_scope_locked(plane,auth,current,state,preparation=True)
            _validate_web_relay_promotion_intent(intent,prior,current)
            updated={**current,'promotion_intent':intent}
            _web_relay_store_lease(plane,updated)
            return updated
        return plane.operate('web-relay-promotion-intent',
                             'Recorded exact candidate promotion intent; not active',writer)


def _validate_web_relay_promotion_commit(receipt,intent):
    return _validate_web_relay_commit_receipt(receipt,_web_ingress_digest(intent))


def _validate_web_relay_commit_receipt(receipt,intent_digest):
    if (not isinstance(receipt,dict) or set(receipt)!={
            'schema_version','intent_digest','boot_id','workers'}
            or type(receipt['schema_version']) is not int or receipt['schema_version']!=1
            or receipt['intent_digest']!=intent_digest
            or not isinstance(receipt['boot_id'],str)
            or not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}',receipt['boot_id'])
            or receipt['boot_id']=='00000000-0000-0000-0000-000000000000'
            or not isinstance(receipt['workers'],list) or not 1<=len(receipt['workers'])<=256
            or any(not isinstance(w,list) or len(w)!=2 or type(w[0]) is not int or w[0]<=1
                   or not isinstance(w[1],str) or not re.fullmatch(r'[0-9]+',w[1])
                   for w in receipt['workers'])
            or receipt['workers']!=sorted(receipt['workers'])
            or len({w[0] for w in receipt['workers']})!=len(receipt['workers'])):
        raise ValueError('invalid durable relay promotion commit')
    return receipt


def commit_web_relay_promotion(plane,allocator,predecessor,candidate,*,generation,peer):
    """Commit exactly one serving selection after the ACTIVE native proof.

    Caller owns the existing supervisor and frontend lifecycle transaction.
    No scheduler or listener is transferred here. On uncertainty the caller
    must fence both generations; cold recovery never replays a commit.
    """
    from pathlib import Path
    import drlink_mcp_tls as tls
    import drlink_mgmt_sync as mgmt
    if (plane.conn.in_transaction
            or type(generation) not in (tls.NativeRelayFrontendGeneration,
                                        tls.NativeInstalledRelayFrontendGeneration)
            or generation.base!=Path(plane.root or '/').resolve()
            or peer is None or peer.generation is not generation
            or generation.base==Path('/') and (
                type(generation) is not tls.NativeInstalledRelayFrontendGeneration
                or type(peer) is not NativeWebIngressFrontendPeer)):
        raise ValueError('relay promotion requires native generation owner')
    intent=_validate_web_relay_promotion_intent(candidate.get('promotion_intent'),predecessor,candidate)
    if 'promotion_commit' in candidate:
        raise ValueError('relay promotion already committed')
    def proof():
        record=tls._read_private_relay_frontend_journal(generation.base)
        workers=generation._admission_workers()
        if (record is None or record.get('resource_phase')!='ACTIVE'
                or record.get('promotion_intent')!=intent
                or record['candidate_sha256']!=intent['candidate_sha256']
                or generation.path.read_bytes()!=record['candidate']
                or not workers or generation.reload_pending
                or generation.verified_generation!=(intent['candidate_sha256'],frozenset(workers))
                or generation.verified_web_review!=record['current_web_review']
                or generation.verified_web_peer is not peer or peer.digest!=intent['candidate_sha256']
                or not generation._master_current() or not peer.current()):
            raise ValueError('relay promotion native generation proof unavailable')
        before,after,_=tls._validate_web_promotion_journal(record)
        if (tls._web_promotion_review_digests(before,after,predecessor,candidate)!=(
                intent['previous_web_digest'],intent['current_web_digest'])
                or any(r['material_receipt']['control_review'] not in record['promotion_controls']
                       for r in (predecessor,candidate))
                or {tuple(w) for w in record['worker_predecessor']['workers']}&workers):
            raise ValueError('relay promotion exact cohort changed')
        return record,{'schema_version':1,'intent_digest':_web_ingress_digest(intent),
                       'boot_id':tls._native_boot_id(),'workers':[list(w) for w in sorted(workers)]}
    observed,receipt=proof()
    _validate_web_relay_promotion_commit(receipt,intent)
    with allocator.registry_lock():
        state=allocator.load_registry()
        def writer():
            records,_=_web_relay_leases_locked(plane)
            prior=records.get(predecessor['lease_id'])
            current=records.get(candidate['lease_id'])
            if (not _web_relay_runtime_same(prior,predecessor) or current!=candidate
                    or _web_relay_role(records,prior)!='SERVING'
                    or _web_relay_role(records,current)!='PREPARING'):
                raise ValueError('relay promotion pair changed before commit')
            scope=current['scope']
            owner=scope['owner_id']
            auth=mgmt.MgmtAuthContext(owner,state['clients'][owner],'',0,allocator=allocator)
            _review_current_web_relay_scope_locked(plane,auth,prior,state)
            _review_current_web_relay_scope_locked(plane,auth,current,state,preparation=True)
            if proof()!=(observed,receipt):
                raise ValueError('relay promotion proof changed before commit')
            updated={**current,'promotion_commit':receipt}
            _web_relay_store_lease(plane,updated)
            return updated
        return plane.operate('web-relay-promotion-commit',
            'Committed exact serving lease selection; predecessor drain only',writer)


def _validate_web_relay_promotion_anchor(lease):
    """Bounded receipt of the exact predecessor's completed retirement.

    Preserve the signed replacement link and original promotion evidence.
    Do not recursively embed old leases or retain old port reservations.
    """
    anchor=lease['promotion_anchor']
    link=_validate_web_relay_replacement(lease.get('replacement'))
    intent=_validate_web_relay_promotion_intent_shape(lease.get('promotion_intent'))
    commit=_validate_web_relay_promotion_commit(lease.get('promotion_commit'),intent)
    if (not isinstance(anchor,dict) or set(anchor)!={
            'schema_version','predecessor_material','predecessor_retirement','commit_digest','digest'}
            or type(anchor['schema_version']) is not int or anchor['schema_version']!=1
            or anchor['digest']!=_web_ingress_digest({k:v for k,v in anchor.items() if k!='digest'})
            or anchor['commit_digest']!=_web_ingress_digest(commit)
            or 'runtime_claim' not in lease or 'material_receipt' not in lease
            or intent['candidate_claim_id']!=lease['runtime_claim']['claim_id']
            or intent['candidate_material_digest']!=_web_ingress_digest(lease['material_receipt'])):
        raise ValueError('invalid durable relay promotion anchor')
    material=anchor['predecessor_material']
    if (not isinstance(material,dict) or set(material)!={
            'csr_sha256','agent_certificate_sha256','server_certificate_sha256','issued_at','control_review'}
            or _web_ingress_digest(material)!=intent['predecessor_material_digest']):
        raise ValueError('invalid durable relay predecessor material binding')
    prior=material['control_review']
    retired=anchor['predecessor_retirement']
    current=lease['material_receipt']['control_review']
    if (not isinstance(prior,dict) or not isinstance(retired,dict)
            or set(retired)!={'claim_id','scope_digest','material_digest','direct_digest','retired_at'}
            or retired['claim_id']!=intent['predecessor_claim_id']
            or retired['scope_digest']!=link['predecessor_scope_digest']
            or retired['material_digest']!=intent['predecessor_material_digest']
            or retired['direct_digest']!=_web_ingress_digest({})
            or type(retired['retired_at']) is not int or retired['retired_at']<lease['created_at']
            or prior.get('lease_id')!=link['predecessor_lease_id']
            or prior.get('scope_digest')!=link['predecessor_scope_digest']
            or any(prior.get(k)!=current[k] for k in ('owner_id','server_epoch','control_host','control_port'))
            or prior.get('private_port')==current['private_port']
            or 'replacement' in prior and prior['replacement']['attempt']!=link['predecessor_attempt']):
        raise ValueError('invalid durable relay predecessor retirement binding')
    validate_web_relay_control_routes([prior],public_host=current['control_host'],
        frontend_port=current['control_port'],retained_replacement=prior.get('replacement'))
    return anchor


def _web_relay_role(records,lease):
    if any(r.get('replacement',{}).get('predecessor_lease_id')==lease['lease_id']
           and 'promotion_commit' in r and 'promotion_anchor' not in r for r in records.values()):
        return 'DRAINING'
    if 'replacement' in lease:
        return 'SERVING' if 'promotion_commit' in lease else 'PREPARING'
    return 'SERVING'


def _web_relay_owner_records(records,owner):
    return [r for r in records.values() if r['scope']['owner_id']==owner]


def _web_relay_retained_owner(records,owner):
    """Never choose a preparation-only successor; retain exact serving identity."""
    owned=_web_relay_owner_records(records,owner)
    return next((r for r in owned if _web_relay_role(records,r)=='SERVING'),None)


def _web_relay_leases_locked(plane):
    """Operational reservations only, never a policy or activation authority."""
    records={}
    used=set()
    owners={}
    for row in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                                  (_WEB_RELAY_LEASE_PREFIX+'*',)):
        lease=json.loads(row['value'],object_pairs_hook=_unique_json)
        fields={'schema_version','lease_id','phase','scope','created_at','expires_at'}
        if (not isinstance(lease,dict) or set(lease)-{'material_receipt','runtime_claim','direct_ingress','retirement_receipt','renew_until','replacement','promotion_intent','promotion_commit','promotion_anchor','certificate_authority','port_finalization_authority','rollback_publication_authority'}!=fields
                or type(lease['schema_version']) is not int or lease['schema_version']!=1
                or not isinstance(lease['lease_id'],str)
                or not re.fullmatch(r'[0-9a-f]{32}',lease['lease_id'])
                or row['key']!=_WEB_RELAY_LEASE_PREFIX+lease['lease_id']
                or lease['phase'] not in _WEB_RELAY_LEASE_PHASES
                or type(lease['created_at']) is not int or type(lease['expires_at']) is not int
                or lease['expires_at']<=lease['created_at']):
            raise ValueError('invalid durable web relay lease; refuse allocation')
        if 'renew_until' in lease and (
                type(lease['renew_until']) is not int
                or not lease['created_at']<lease['renew_until']<=lease['expires_at']
                or lease['expires_at']-lease['created_at']!=_WEB_RELAY_CREDENTIAL_MAX):
            raise ValueError('invalid renewable relay lifetime')
        if 'material_receipt' in lease:
            receipt=lease['material_receipt']
            digests={'csr_sha256','agent_certificate_sha256','server_certificate_sha256'}
            if (not isinstance(receipt,dict) or set(receipt)-{'control_review'}!=digests|{'issued_at'}
                    or type(receipt['issued_at']) is not int
                    or not lease['created_at']<=receipt['issued_at']<lease['expires_at']
                    or any(not isinstance(receipt[k],str) or not re.fullmatch(r'[0-9a-f]{64}',receipt[k])
                           for k in digests)):
                raise ValueError('invalid relay material issuance receipt')
            if 'control_review' in receipt:
                review=receipt['control_review']
                if (not isinstance(review,dict)
                        or validate_web_relay_control_routes([review],public_host=review.get('control_host'),
                            frontend_port=review.get('control_port'),
                            retained_replacement=lease.get('replacement'))!={review.get('control_tls_name'):lease['scope']['control_port']}
                        or review['lease_id']!=lease['lease_id']
                        or review['owner_id']!=lease['scope']['owner_id']
                        or review['server_epoch']!=lease['scope']['server_epoch']
                        or review['scope_digest']!=lease['scope']['digest']
                        or review.get('replacement')!=lease.get('replacement')):
                    raise ValueError('invalid retained relay control review')
        if 'runtime_claim' in lease:
            claim=lease['runtime_claim']
            if ('material_receipt' not in lease or not _valid_web_relay_runtime_claim(claim)
                    or not lease['material_receipt']['issued_at']<=claim['claimed_at']<lease['expires_at']):
                raise ValueError('invalid durable relay runtime claim')
        if 'retirement_receipt' in lease:
            receipt=lease['retirement_receipt']
            if (lease['phase']!='RETIRING' or 'runtime_claim' not in lease
                    or not isinstance(receipt,dict) or set(receipt)!={'claim_id','scope_digest',
                        'material_digest','direct_digest','retired_at'}
                    or receipt['claim_id']!=lease['runtime_claim']['claim_id']
                    or receipt['scope_digest']!=lease['scope']['digest']
                    or receipt['material_digest']!=_web_ingress_digest(lease['material_receipt'])
                    or receipt['direct_digest']!=_web_ingress_digest(lease.get('direct_ingress',{}))
                    or type(receipt['retired_at']) is not int
                    or receipt['retired_at']<lease['runtime_claim']['claimed_at']):
                raise ValueError('invalid durable relay retirement receipt')
        if 'promotion_intent' in lease and 'replacement' not in lease:
            raise ValueError('relay promotion intent requires a replacement candidate')
        if 'promotion_commit' in lease:
            if 'promotion_intent' not in lease:
                raise ValueError('relay promotion commit requires exact intent')
            _validate_web_relay_promotion_commit(lease['promotion_commit'],lease['promotion_intent'])
        if 'promotion_anchor' in lease:
            _validate_web_relay_promotion_anchor(lease)
        if 'certificate_authority' in lease:
            # Prepared receipts retain ports for quarantine/recovery, but
            # cannot enter any effective-plan or admission check.
            _validated_certificate_plan_digest(lease)
        if "port_finalization_authority" in lease:
            _validate_port_finalization_lease_authority(lease)
        if "rollback_publication_authority" in lease:
            _validate_rollback_publication_lease_authority(lease)
        scope=lease['scope']
        ports=_web_relay_lease_ports(lease)
        owner=scope.get('owner_id')
        if not isinstance(owner,str) or not owner or used.intersection(ports):
            raise ValueError('conflicting durable web relay lease; refuse allocation')
        owners.setdefault(owner,[]).append(lease)
        used.update(ports)
        records[lease['lease_id']]=lease
    authorities={lid:l["rollback_publication_authority"] for lid,l in records.items()
                 if "rollback_publication_authority" in l}
    if authorities or plane.conn.execute("SELECT 1 FROM system_meta WHERE key GLOB ? OR key GLOB ? LIMIT 1",
            (_PORT_WEB_ROLLBACK_PUBLICATION_PREFIX+"*",_PORT_WEB_ROLLBACK_RECOVERY_PREFIX+"*")).fetchone():
        retained={}
        recoveries={}
        for sid,hold in _port_rollback_holds(plane).items():
            recovery=_rollback_publication_recovery(plane,sid,hold)
            if recovery is not None:
                recoveries[sid]=recovery
            publication=_rollback_publication_preparation(plane,sid,hold)
            if publication is not None and publication["state"] in _LAST_ROUTE_STATES:
                cohort=publication["review"]["cohort"]
                if publication["state"]!="SQL_COMMITTED_LAST_ROUTE" and set(records)!=set(cohort):
                    raise ValueError("last-route rollback retirement cohort incomplete")
                for lid in set(records)&set(cohort):
                    _assert_last_route_retired_lease(publication["review"],lid,records[lid])
                    if publication["state"]=="SQL_COMMITTED_LAST_ROUTE" and records[lid]!=publication["retired_leases"][lid]:
                        raise ValueError("last-route rollback archived lease changed")
            if publication is not None and publication["state"] in ("SQL_PREPARED_LIVE","JOURNAL_CONFIRMED_LIVE"):
                retained[sid]=publication
        for lid,authority in authorities.items():
            publication=retained.get(authority["publication_id"])
            if (publication is None or publication["lane_receipts"].get(lid)!=authority["digest"]
                    or publication["native_intent"]["digest"]!=authority["native_intent_digest"]
                    or publication["native_commit"]!=authority["native_commit"]
                    or authority["state"]!=("PREPARED" if publication["state"]=="SQL_PREPARED_LIVE" else "COMMITTED")):
                raise ValueError("rollback publication lane lacks exact shared durable receipt")
        for sid,publication in retained.items():
            lids=set(publication["lane_receipts"])
            cold=recoveries.get(sid,{}).get("state")=="COLD_RETIRED"
            released=set(publication.get("released_lanes",{}))
            if (released&set(records)
                    or (publication["state"]=="SQL_PREPARED_LIVE" or publication["native_intent"]["version"]==2)
                        and not cold and not lids-released<=set(records)
                    or any(lid not in authorities or authorities[lid]["publication_id"]!=sid
                           for lid in lids&set(records))):
                raise ValueError("rollback publication shared durable cohort incomplete")
        for sid,recovery in recoveries.items():
            lids=set(recovery["native_intent"]["review"]["cohort"])-set(retained.get(sid,{}).get("released_lanes",{}))
            if (recovery["state"]=="QUARANTINED" and not lids<=set(records)
                    or any(records[lid]["phase"]!="RETIRING" for lid in lids&set(records))):
                raise ValueError("rollback frontend recovery cohort not quarantined")
    for owner,owned in owners.items():
        candidates=[r for r in owned if 'replacement' in r and 'promotion_anchor' not in r]
        if any(r['replacement']['predecessor_lease_id'] in records for r in owned
                if 'promotion_anchor' in r):
            raise ValueError('released relay predecessor remains reserved')
        if not candidates:
            if len(owned)!=1:
                raise ValueError('conflicting durable web relay lease; refuse allocation')
            anchor=owned[0]
            if 'promotion_anchor' in anchor:
                head=_managed_relay_head(plane,owner,anchor['scope']['server_epoch'])
                if (head is None or head['owner_binding']!=anchor['scope']['enrollment_binding']
                        or head['plan_digest']!=(anchor['scope']['plan_digest'] if head['lease_id']==anchor['lease_id']
                                                else web_relay_effective_plan_digest(anchor))
                        or not (head['lease_id']==anchor['lease_id']
                            and head.get('replacement')==anchor['replacement']
                            and (head['state']=='RESERVED' or anchor['phase']=='RETIRING')
                            or head['state']=='CANCELLED' and head['lease_id'] not in records
                            and head.get('replacement') is not None
                            and _web_relay_predecessor_matches(anchor,head['replacement']))):
                    raise ValueError('retained relay promotion anchor head changed')
            continue
        if len(owned)!=2 or len(candidates)!=1:
            raise ValueError('invalid retained relay replacement pair')
        candidate=candidates[0]
        link=_validate_web_relay_replacement(candidate['replacement'])
        predecessor=records.get(link['predecessor_lease_id'])
        if (not _web_relay_predecessor_matches(predecessor,link)
                or predecessor not in owned or 'renew_until' not in candidate
                or candidate['created_at']<predecessor['runtime_claim']['claimed_at']
                or not _web_relay_same_replacement_scope(predecessor,candidate)
                or 'direct_ingress' in predecessor or 'direct_ingress' in candidate
                or 'material_receipt' in candidate
                    and 'control_review' not in candidate['material_receipt']):
            raise ValueError('invalid retained relay replacement binding')
        if 'promotion_intent' in candidate:
            _validate_web_relay_promotion_intent(candidate['promotion_intent'],predecessor,candidate)
        head=_managed_relay_head(plane,owner,candidate['scope']['server_epoch'])
        if (head is None or head['lease_id']!=candidate['lease_id']
                or head['attempt']!=link['attempt'] or head.get('replacement')!=link
                or head['owner_binding']!=candidate['scope']['enrollment_binding']
                or head['plan_digest']!=candidate['scope']['plan_digest']
                or head['state']=='CANCELLED' and candidate['phase']!='RETIRING'):
            raise ValueError('retained relay replacement head changed')
    return records,used


def web_relay_leased_ports(plane):
    # Legacy setters use this exact SQLite snapshot, not a second inventory.
    # Empty installs avoid decoding any records; corruption is fail-closed.
    return _web_relay_leases_locked(plane)[1]


def web_relay_protected_ports(plane):
    """Pool plus retained leases, including quarantine outside current config."""
    from frp_infrastructure_ports import web_relay_port_pool
    from frp_server_config import load_config
    path=Path(plane.root or '/')/'etc/drlink/config.json'
    try:
        configured=web_relay_port_pool(load_config(path))
    except FileNotFoundError:
        configured=set()
    return configured|web_relay_leased_ports(plane)|port_finalization_quarantined_ports(plane)|port_rollback_quarantined_ports(plane)


def read_web_relay_port_inventory(root):
    """One read-only snapshot of private pool ports and auxiliary Direct ports.

    Both remain protected by the allocator. Only the original private relay
    scope must be contained in its configured pool; Direct fixture ports
    must stay disjoint. No DB initialization or policy-plane construction.
    """
    import sqlite3
    from contextlib import closing
    from types import SimpleNamespace
    from drlink_control_db import db_path
    path=db_path(root)
    try:
        path.stat()
    except FileNotFoundError:
        return set(),set()
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',
                                 uri=True,timeout=2)) as conn:
        conn.row_factory=sqlite3.Row
        records,used=_web_relay_leases_locked(SimpleNamespace(conn=conn))
        pool_ports={port for lease in records.values() for port in _web_relay_scope_ports(lease['scope'])}
        return pool_ports,used-pool_ports


def read_web_relay_leased_ports(root):
    """Protect all durable ports, including quarantined Direct reservations."""
    private,direct=read_web_relay_port_inventory(root)
    return private|direct


def assert_web_relay_quiescent(root,*,allow_legacy_unreadable=False):
    """Maintenance must never erase a retained lease or frontend journal.

    Read-only guard for the existing upgrade/restore lifecycle. A pool alone
    is not activation. Legacy corrupt-current restore remains available only
    when the readable configuration has no private pool and there is no
    durable frontend ownership evidence. Never replay an archived lease.
    """
    import sqlite3
    from contextlib import closing
    from drlink_control_db import db_path
    from frp_server_config import load_config
    base=Path(root).resolve()
    directory=base/'etc/drlink'
    for name in ('private-relay-frontend-transition.json','private-web-resource-ownership.json'):
        if lstat_if_present(directory/name) is not None:
            raise ValueError('private Relay recovery required before maintenance')
    frontend=directory/'frontend.conf'
    try:
        observed=lstat_if_present(frontend)
        if observed is None:
            _LOG.debug('No frontend configuration retained at maintenance preflight')
        else:
            if not stat.S_ISREG(observed.st_mode):
                raise ValueError('private Relay frontend evidence unavailable before maintenance')
            def identity(info):
                return (info.st_dev,info.st_ino,info.st_mode,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
            with os.fdopen(os.open(frontend,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
                if identity(os.fstat(stream.fileno()))!=identity(observed):
                    raise ValueError('private Relay frontend evidence unavailable before maintenance')
                for line in stream:
                    if (b'DRLINK_PRIVATE_RELAY_CONTROL_SHA256=' in line
                            or b'DRLINK_PRIVATE_WEB_INGRESS_SHA256=' in line):
                        raise ValueError('private Relay frontend retirement required before maintenance')
                if (identity(os.fstat(stream.fileno()))!=identity(observed)
                        or identity(frontend.lstat())!=identity(observed)):
                    raise ValueError('private Relay frontend evidence changed before maintenance')
    except OSError as exc:
        raise ValueError('private Relay frontend evidence unavailable before maintenance') from exc
    legacy=False
    try:
        cfg=load_config(directory/'config.json')
        legacy=not any(k in cfg for k in ('web_relay_port_start','web_relay_port_end'))
    except FileNotFoundError:
        legacy=True
    except (OSError,ValueError) as exc:
        raise ValueError('Server configuration unreadable before Relay maintenance') from exc
    path=db_path(str(base))
    try:
        path.stat()
    except FileNotFoundError:
        if not legacy:
            raise ValueError('private Relay lease inventory unavailable before maintenance')
        return
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as conn:
            found=conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_meta'").fetchone()
            if found is None:
                if legacy:
                    return
                raise ValueError('private Relay lease inventory unavailable before maintenance')
            from types import SimpleNamespace
            if _port_finalization_holds(SimpleNamespace(conn=conn)):
                raise ValueError("Port finalization quarantine requires explicit recovery before maintenance")
            if _port_rollback_holds(SimpleNamespace(conn=conn)):
                raise ValueError("Port rollback quarantine requires explicit recovery before maintenance")
            retained=conn.execute("SELECT 1 FROM system_meta WHERE key GLOB ? LIMIT 1",
                                  (_WEB_RELAY_LEASE_PREFIX+'*',)).fetchone()
    except sqlite3.Error as exc:
        if allow_legacy_unreadable and legacy:
            return
        raise ValueError('private Relay lease inventory unavailable before maintenance') from exc
    if retained is not None:
        raise ValueError('private Relay leases must be retired and released before maintenance')


def _web_relay_store_lease(plane,lease):
    with plane.batch():
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES (?,?) "
                           "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (_WEB_RELAY_LEASE_PREFIX+lease['lease_id'],
                            json.dumps(lease,sort_keys=True,separators=(',',':'))))


def _web_relay_port_unoccupied(port):
    """Conservative dual-stack bind check; no SO_REUSEPORT or fallback.

    This is a point-in-time availability check, not a socket reservation.
    The supervisor must reject actual bind failure and retire the lease.
    """
    import socket
    sockets=[]
    try:
        for family,addr in ((socket.AF_INET,('0.0.0.0',port)),
                            (socket.AF_INET6,('::',port))):
            sock=socket.socket(family,socket.SOCK_STREAM)
            sockets.append(sock)
            if family==socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            sock.bind(addr)
        return True
    except OSError:
        return False
    finally:
        for sock in sockets:
            sock.close()


_MANAGED_RELAY_ATTEMPT_PREFIX='web_relay_attempt:'
_MANAGED_RELAY_MAX_SEQUENCE=2**63-2


def _managed_relay_identity(value):
    if (not isinstance(value,dict) or set(value)!={'attempt_id','sequence'}
            or not isinstance(value['attempt_id'],str)
            or not re.fullmatch(r'[0-9a-f]{32}',value['attempt_id'])
            or type(value['sequence']) is not int
            or not 1<=value['sequence']<=_MANAGED_RELAY_MAX_SEQUENCE):
        raise ValueError('invalid managed relay attempt identity')
    return value


def _managed_relay_head(plane,owner,epoch):
    row=plane.conn.execute("SELECT value FROM system_meta WHERE key=?",
                           (_MANAGED_RELAY_ATTEMPT_PREFIX+owner,)).fetchone()
    if row is None:
        return None
    record=json.loads(row[0],object_pairs_hook=_unique_json)
    if (not isinstance(record,dict) or set(record)-{'replacement'}!={'server_epoch','owner_binding',
            'attempt','plan_digest','lease_id','state'}
            or not isinstance(record['server_epoch'],str) or not record['server_epoch']
            or not isinstance(record['owner_binding'],str) or not re.fullmatch(r'[0-9a-f]{64}',record['owner_binding'])
            or not isinstance(record['plan_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',record['plan_digest'])
            or record['state'] not in ('RESERVED','CANCELLED')
            or record['lease_id'] is not None and (not isinstance(record['lease_id'],str)
                or not re.fullmatch(r'[0-9a-f]{32}',record['lease_id']))
            or record['state']=='RESERVED' and record['lease_id'] is None):
        raise ValueError('invalid durable managed relay head')
    _managed_relay_identity(record['attempt'])
    if 'replacement' in record:
        link=_validate_web_relay_replacement(record['replacement'])
        if link['attempt']!=record['attempt'] or record['lease_id']==link['predecessor_lease_id']:
            raise ValueError('invalid managed relay replacement head')
    return record if record['server_epoch']==epoch else None


def _managed_relay_store_head(plane,owner,record):
    with plane.batch():
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES (?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (_MANAGED_RELAY_ATTEMPT_PREFIX+owner,json.dumps(record,sort_keys=True,separators=(',',':'))))


def _managed_relay_next(head):
    seq=1 if head is None else head['attempt']['sequence']+1
    if seq>_MANAGED_RELAY_MAX_SEQUENCE:
        raise ValueError('managed relay attempt sequence exhausted')
    return seq


def _managed_relay_selected(plane,cfg):
    return (Path(plane.root or '/').resolve()==Path('/')
            and relay_installed_http_port(cfg)==80 and installed_relay_selection()==80)


def _managed_replacement_anchor(plane,auth,plan,records,head,prior,attempt):
    owned=_web_relay_owner_records(records,auth.machine_id)
    if (len(owned)!=1 or prior is None or prior not in owned or head is None
            or head['owner_binding']!=_relay_management_identity(auth.client)
            or web_relay_effective_plan_digest(prior)!=plan['digest']
            or head['plan_digest']!=(prior['scope']['plan_digest'] if head['lease_id']==prior['lease_id']
                                    else web_relay_effective_plan_digest(prior))
            or attempt['sequence']!=_managed_relay_next(head)):
        raise ValueError('managed replacement predecessor changed')
    if (head['state']=='RESERVED' and head['lease_id']==prior['lease_id']
            and head.get('replacement')==prior.get('replacement')
            and ('replacement' not in prior or 'promotion_anchor' in prior)):
        prior_attempt=head['attempt']
    elif (head['state']=='CANCELLED' and head.get('replacement') is not None
            and head['lease_id'] not in records
            and _web_relay_predecessor_matches(prior,head['replacement'])):
        prior_attempt=head['replacement']['predecessor_attempt']
    else:
        raise ValueError('managed replacement attempt conflict')
    link=_validate_web_relay_replacement({
        'predecessor_lease_id':prior['lease_id'],'predecessor_scope_digest':prior['scope']['digest'],
        'predecessor_attempt':prior_attempt,'attempt':attempt})
    if not _web_relay_predecessor_matches(prior,link) or 'direct_ingress' in prior:
        raise ValueError('managed replacement requires claimed Web-only predecessor')
    return link


def _allocate_web_relay_lease(plane,auth,plan,*,private_ports,lease_seconds,shared_control=False,
                              managed_attempt=None,renewable=False,predecessor_lease=None,replacement_link=None):
    """Internal writer after existing management nonce consumption.

    private_ports is an explicit Server-owned pool, never supplied by Agent.
    No default pool, credential issuance, listener start or public port row.
    Expired, stale and retiring leases still own their ports until reaped.
    """
    import secrets
    import time
    from drlink_mgmt_sync import MgmtAuthContext
    if not isinstance(auth,MgmtAuthContext) or auth.allocator is None or plane.conn.in_transaction:
        raise ValueError('relay allocation requires authenticated owner and independent transaction')
    if (not isinstance(private_ports,(list,tuple,range)) or not private_ports
            or len(private_ports)>65535 or any(type(p) is not int or not 1024<p<=65535 for p in private_ports)
            or len(set(private_ports))!=len(private_ports)):
        raise ValueError('invalid explicit Server private relay pool')
    if type(lease_seconds) is not int or not 60<=lease_seconds<=3600:
        raise ValueError('invalid web relay lease duration')
    if type(renewable) is not bool or renewable and managed_attempt is None:
        raise ValueError('renewal requires fenced managed reservation')
    if predecessor_lease is not None and (not renewable or not shared_control
            or not isinstance(predecessor_lease,dict)) or replacement_link is not None and predecessor_lease is None:
        raise ValueError('replacement requires exact managed renewable predecessor')
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        def writer():
            from drlink_mcp_tls import _issuance_receipt_path
            if os.path.lexists(_issuance_receipt_path(plane.root)):
                raise ValueError('TLS issuance owns temporary frontend; relay admission unavailable')
            records,used=_web_relay_leases_locked(plane)
            if pending_last_route_publication(plane) is not None:
                raise ValueError("last-route rollback retirement owns private cohort")
            owned=_web_relay_owner_records(records,auth.machine_id)
            if predecessor_lease is None and owned:
                raise ValueError('owner already holds relay lease; retire it before reprovisioning')
            replacement=None
            assert_pending_web_ingress_plan_current(plane,plan)
            selected=[r for r in plan['routes'] if r['owner_id']==auth.machine_id
                      and r['state']!='DESIRED_DISABLED']
            if not selected or any(r['state']!='REVIEWED_INTENT' or r['blockers'] for r in selected):
                raise ValueError('owner relay routes are not ready for lease review')
            if not isinstance(state.get('clients'),dict):
                raise ValueError('relay management identity inventory unavailable')
            from frp_infrastructure_ports import web_relay_port_pool
            from frp_server_config import load_config
            cfg=load_config(Path(plane.root or '/')/'etc/drlink/config.json')
            configured=web_relay_port_pool(cfg)
            if managed_attempt is not None:
                _managed_relay_identity(managed_attempt)
                if not shared_control or not _managed_relay_selected(plane,cfg):
                    raise ValueError('managed relay lifecycle unavailable')
                head=_managed_relay_head(plane,auth.machine_id,plan['server_epoch'])
                if managed_attempt['sequence']!=_managed_relay_next(head):
                    raise ValueError('managed relay attempt already consumed or stale')
                if predecessor_lease is not None:
                    prior=records.get(predecessor_lease.get('lease_id'))
                    if not _web_relay_runtime_same(prior,predecessor_lease):
                        raise ValueError('managed replacement predecessor changed')
                    replacement=_managed_replacement_anchor(plane,auth,plan,records,head,prior,managed_attempt)
                    if replacement_link is not None and replacement!=replacement_link:
                        raise ValueError('signed replacement predecessor receipt changed')
                    _review_current_web_relay_scope_locked(plane,auth,prior,state)
            # Fixture callers may supply an isolated explicit pool. An
            # installed root must have an exact configured pool.
            if configured or Path(plane.root or '/').resolve()==Path('/'):
                if not configured or set(private_ports)!=configured:
                    raise ValueError('private relay pool differs from Server configuration')
            reserved=_web_relay_forbidden_ports(plane,registry=state)
            forbidden=reserved|used
            if set(private_ports)&reserved:
                raise ValueError('explicit private relay pool overlaps existing infrastructure')
            ports=[]
            for port in sorted(private_ports):
                if port not in forbidden and _web_relay_port_unoccupied(port):
                    ports.append(port)
                    if len(ports)==len(selected)+3:
                        break
            if len(ports)!=len(selected)+3:
                raise ValueError('private relay port pool exhausted')
            bindings={r['id']:{'owner_id':r['owner_id'],'generation':r['generation'],
                'proxy_name':r['proxy_name'],'selector_digest':r['selector_digest'],
                'address':'127.0.0.1','port':port} for r,port in zip(selected,ports[3:])}
            scope=_review_web_relay_scope_locked(plane,auth,plan,state=state,
                relay_bindings=bindings,control_port=ports[0],callback_port=ports[1],inventory_port=ports[2])
            now=int(time.time())
            lease={'schema_version':1,'lease_id':secrets.token_hex(16),'phase':'RESERVED',
                'scope':scope,'created_at':now,'expires_at':now+lease_seconds}
            if renewable:
                lease['expires_at']=now+_WEB_RELAY_CREDENTIAL_MAX
                lease['renew_until']=now+_WEB_RELAY_RENEW_WINDOW
            if replacement is not None:
                if not _web_relay_same_replacement_scope(prior,lease):
                    raise ValueError('managed replacement changed reviewed route scope')
                lease['replacement']=replacement
            _web_relay_store_lease(plane,lease)
            if managed_attempt is not None:
                head_record={'server_epoch':plan['server_epoch'],'owner_binding':_relay_management_identity(auth.client),
                    'attempt':managed_attempt,'plan_digest':plan['digest'],
                    'lease_id':lease['lease_id'],'state':'RESERVED'}
                if replacement is not None:
                    head_record['replacement']=replacement
                _managed_relay_store_head(plane,auth.machine_id,head_record)
            if shared_control:
                return lease,review_web_relay_control_endpoint(plane,lease,config=cfg)
            return lease
        return plane.operate('web-relay-reserve','Reserved private relay ports; not active',writer)


def review_authenticated_web_relay_plan(plane,verifier,headers,raw,*,private_ports,available):
    """Authenticated owner-only readiness for the existing reserve CAS.

    No route details, credentials, other-owner readiness or public activation.
    The digest is an opaque exact global plan binding, not a new authority.
    """
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    from frp_infrastructure_ports import web_relay_port_pool
    from frp_server_config import load_config
    if (not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or
            not isinstance(raw,bytes) or len(raw)>4096 or type(available) is not bool):
        raise ValueError('invalid private relay review')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    if (not isinstance(request,dict) or set(request)!={'protocol_version'}
            or type(request['protocol_version']) is not int or request['protocol_version'] not in (1,2,3)):
        raise ValueError('invalid private relay review request')
    version=request['protocol_version']
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=identity.MGMT_OP_WEB_RELAY_REVIEW,
                                    method='POST',path='/v1/web-relay/review')
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        plane.conn.execute('BEGIN')
        try:
            if _relay_management_identity(state.get('clients',{}).get(auth.machine_id))!=_relay_management_identity(auth.client):
                raise ValueError('relay enrollment changed after authentication')
            plan=plan_pending_web_ingress(plane)
            records,used=_web_relay_leases_locked(plane)
            selected=[r for r in plan['routes'] if r['owner_id']==auth.machine_id
                      and r['state']!='DESIRED_DISABLED']
            if len(selected)>256:
                raise ValueError('private relay route bound exceeded')
            cfg=load_config(Path(plane.root or '/')/'etc/drlink/config.json')
            pool=web_relay_port_pool(cfg)
            forbidden=_web_relay_forbidden_ports(plane,registry=state)
            configured=bool(pool and set(private_ports)==pool and not pool&forbidden
                            and normalize_deployment_mode(cfg.get('deployment_mode'))=='single443')
            unique_identity=not any(mid!=auth.machine_id and isinstance(other,dict)
                and other.get('mgmt_status')=='enrolled'
                and other.get('mgmt_fingerprint')==auth.client['mgmt_fingerprint']
                for mid,other in state.get('clients',{}).items())
            from drlink_mcp_tls import _issuance_receipt_path
            ready=(available and not os.path.lexists(_issuance_receipt_path(plane.root))
                and configured and unique_identity and bool(selected) and
                all(r['state']=='REVIEWED_INTENT' and not r['blockers'] for r in selected) and
                len(pool-used)>=len(selected)+3)
            existing=_web_relay_retained_owner(records,auth.machine_id)
            result='RETIRE_REQUIRED' if existing else 'REVIEWED_INTENT' if ready else 'NOT_READY'
            retained=None
            if existing is not None:
                scope=existing['scope']
                retained={'lease_id':existing['lease_id'],'owner_id':auth.machine_id,
                    'server_epoch':scope['server_epoch'],'scope_digest':scope['digest'],
                    'expires_at':existing['expires_at']}
            reply={'protocol_version':version,'owner_id':auth.machine_id,
                'server_epoch':plan['server_epoch'],'plan_digest':plan['digest'],'state':result,
                'route_count':len(selected),'activation':'NOT_ACTIVE','retained_lease':retained}
            if version>=2:
                managed=_managed_relay_selected(plane,cfg)
                reply['managed_lifecycle']=managed
                if not managed and result=='REVIEWED_INTENT':
                    reply['state']='NOT_READY'
                if version==3:
                    head=_managed_relay_head(plane,auth.machine_id,plan['server_epoch'])
                    reply['managed_next_sequence']=_managed_relay_next(head) if managed else None
            return mgmt._with_response_mac(reply,auth)
        finally:
            plane._rollback_open_transaction()


def reserve_authenticated_web_relay_lease(plane,verifier,headers,raw,*,plan,private_ports,lease_seconds=900,shared_control=False,owned_predecessor=None):
    """Internal signed request entry point, not registered on the installed API.

    Request binds exactly the reviewed Server epoch and plan digest. Reuse
    existing enrolled ECDSA verification and durable management nonce admission;
    never use a bearer token or a caller-supplied authenticated identity.
    """
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    if not isinstance(verifier,mgmt.AllocatorMgmtVerifier):
        raise ValueError('private relay lease requires production management verifier')
    if not isinstance(raw,bytes) or len(raw)>4096:
        raise ValueError('invalid private relay request')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    if not isinstance(request,dict) or type(request.get('protocol_version')) is not int:
        raise ValueError('private relay request does not match reviewed intent')
    version=request['protocol_version']
    managed_attempt=None
    expected={'protocol_version':version,'server_epoch':plan['server_epoch'],'plan_digest':plan['digest']}
    link=None
    if version in (2,3,4):
        managed_attempt=_managed_relay_identity(request.get('managed_attempt'))
        expected['managed_attempt']=managed_attempt
    if version==4:
        link=_validate_web_relay_replacement(request.get('replacement'))
        if link['attempt']!=managed_attempt or not shared_control or not callable(owned_predecessor):
            raise ValueError('managed replacement native ownership unavailable')
        expected['replacement']=link
    if version not in (1,2,3,4) or request!=expected:
        raise ValueError('private relay request does not match reviewed intent')
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=identity.MGMT_OP_WEB_RELAY_RESERVE,
                                      method='POST',path=_WEB_RELAY_LEASE_PATH)
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    prior=None
    if link is not None:
        prior=owned_predecessor(auth.machine_id,link)
        if (not _web_relay_predecessor_matches(prior,link)
                or prior['scope']['owner_id']!=auth.machine_id):
            raise ValueError('managed replacement native predecessor unavailable')
    result=_allocate_web_relay_lease(plane,auth,plan,private_ports=private_ports,
        lease_seconds=lease_seconds,shared_control=shared_control,managed_attempt=managed_attempt,
        renewable=version in (3,4),predecessor_lease=prior,replacement_link=link)
    lease,review=result if shared_control else (result,None)
    # No internal port or enrollment information in the signed receipt.
    reply={'lease_id':lease['lease_id'],'state':'NOT_ACTIVE',
        'expires_at':lease['expires_at'],'server_epoch':lease['scope']['server_epoch'],
        'owner_id':lease['scope']['owner_id'],'scope_digest':lease['scope']['digest']}
    if managed_attempt is not None:
        reply['managed_attempt']=managed_attempt
    if version in (3,4):
        reply['renew_until']=lease['renew_until']
    if link is not None:
        reply['replacement']=lease['replacement']
    if review is not None:
        reply['control_endpoint']={k:review[k] for k in ('control_host','control_port','control_tls_name')}
        reply['control_endpoint']['review_digest']=review['digest']
    return lease,mgmt._with_response_mac(reply,auth)


def assert_current_public_web_admission(plane,binding,lease):
    """Recheck a supervisor-owned installed admission inside the policy snapshot.

    A bare pending binding, high-port fixture, or durable lease by itself
    is never an activation grant. The caller is the private callback after
    native peer/source and scheduler proof, not a management API.
    """
    import time
    from frp_server_config import load_config
    if not plane.conn.in_transaction:
        raise ValueError('web admission requires coherent policy snapshot')
    cfg=load_config(Path(plane.root or '/')/'etc/drlink/config.json')
    if not _managed_relay_selected(plane,cfg):
        raise ValueError('installed public Web selection unavailable')
    if not isinstance(lease,dict) or not isinstance(binding,dict):
        raise ValueError('verified lease and binding required')
    records,_=_web_relay_leases_locked(plane)
    current=records.get(lease.get('lease_id'))
    if (not _web_relay_serving_observation_same(current,lease) or current['phase']!='RESERVED'
            or _web_relay_role(records,current)!='SERVING' or 'runtime_claim' not in current
            or 'control_review' not in current.get('material_receipt',{})
            or not current['created_at']<=int(time.time())<web_relay_operational_deadline(current)):
        raise ValueError('verified Web lease is not current')
    scope=_web_relay_effective_scope(current)
    if scope['routes'].get(binding.get('proxy_name'))!=binding:
        raise ValueError('verified Web lease route mismatch')
    plan=plan_pending_web_ingress(plane)
    if (web_relay_effective_plan_digest(current)!=plan['digest'] or scope['server_epoch']!=plan['server_epoch']
            or plan['topology'].get('public_http') is not True):
        raise ValueError('verified Web plan changed')
    selected=[r for r in plan['routes'] if r['id']==binding['publication_id']]
    if (len(selected)!=1 or selected[0]['state']!='REVIEWED_INTENT'
            or selected[0].get('desired_enabled') is not True
            or selected[0]['owner_id']!=scope['owner_id']
            or selected[0]['proxy_name']!=binding['proxy_name']
            or selected[0]['generation']!=binding['generation']
            or selected[0]['selector_digest']!=binding['selector_digest']):
        raise ValueError('verified Web route is not enabled and current')
    return True


def _web_relay_authority_current(plane,allocator,lease,*,preparation=False,draining=False):
    """Current-authority callback, false on expiry, revoke or changed route."""
    import time
    import drlink_mgmt_sync as mgmt
    try:
        if plane.conn.in_transaction:
            return False
        with allocator.registry_lock():
            state=allocator.load_registry()
            plane.conn.execute('BEGIN')
            try:
                records,_=_web_relay_leases_locked(plane)
                current=records.get(lease['lease_id'])
                same=(_web_relay_runtime_same if preparation or draining
                      else _web_relay_serving_observation_same)
                if (not same(current,lease) or current['phase']!='RESERVED'
                        or not current['created_at']<=int(time.time())<web_relay_operational_deadline(current)):
                    return False
                scope=current['scope']
                client=state['clients'][scope['owner_id']]
                auth=mgmt.MgmtAuthContext(scope['owner_id'],client,'',0,allocator=allocator)
                _review_current_web_relay_scope_locked(plane,auth,current,state,
                    preparation=preparation,draining=draining)
                return True
            finally:
                plane._rollback_open_transaction()
    except Exception:
        return False


def web_relay_lease_current(plane,allocator,lease):
    return _web_relay_authority_current(plane,allocator,lease)


def web_relay_preparation_current(plane,allocator,lease):
    """Control/child preparation only; public authority always rejects this pair."""
    return _web_relay_authority_current(plane,allocator,lease,preparation=True)


def web_relay_draining_current(plane,allocator,lease):
    """Predecessor runtime only; never authorizes a new callback/admission."""
    return _web_relay_authority_current(plane,allocator,lease,draining=True)


def _valid_web_relay_runtime_claim(claim):
    """Historical claims remain readable but cannot prove a native reboot."""
    if (not isinstance(claim,dict) or set(claim) not in (
            {"claim_id","claimed_at"},{"claim_id","claimed_at","native_boot"})
            or not isinstance(claim["claim_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",claim["claim_id"])
            or type(claim["claimed_at"]) is not int):
        return False
    native=claim.get("native_boot")
    return "native_boot" not in claim or (isinstance(native,dict)
        and set(native)=={"host_digest","boot_id"}
        and isinstance(native["host_digest"],str) and re.fullmatch(r"[0-9a-f]{64}",native["host_digest"])
        and isinstance(native["boot_id"],str) and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",native["boot_id"])
        and native["boot_id"]!="00000000-0000-0000-0000-000000000000")


def installed_relay_boot_identity():
    """Canonical native Allocator, same host and volatile runtime mount.

    Never persist or expose the raw machine identity. A noncanonical mount,
    missing identity or unknown service owner is not reboot evidence.
    """
    import drlink_mcp_tls as tls
    tls._require_installed_source_service("drlink-allocator.service")
    path=Path("/etc/machine-id")
    if path.resolve(strict=True)!=path:
        raise ValueError("native relay machine identity is not canonical")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError("native relay machine identity unavailable")
        raw=stream.read(128).strip()
    if not re.fullmatch(rb"[0-9a-f]{32}",raw) or raw==b"0"*32:
        raise ValueError("native relay machine identity unavailable")
    run=Path("/run")
    workspace=Path("/run/drlink/allocator")
    if (run.resolve(strict=True)!=run or workspace.resolve(strict=True)!=workspace
            or not os.path.ismount(run) or os.path.ismount(workspace)
            or os.path.ismount(workspace.parent)
            or workspace.stat().st_dev!=run.stat().st_dev):
        raise ValueError("native relay volatile workspace unavailable")
    # Read the kernel mount table, not a filesystem naming convention.
    with open("/proc/self/mountinfo",encoding="ascii") as stream:
        mounts=[]
        for i,line in enumerate(stream):
            if i>=65536:
                raise ValueError("native mount inventory exceeds bound")
            left,sep,right=line.partition(" - ")
            fields=left.split();fs=right.split()
            if not sep or len(fields)<6 or not fs:
                raise ValueError("native mount inventory unavailable")
            if fields[4]=="/run":
                mounts.append((fields[3],fs[0]))
            elif fields[4]=="/run/drlink" or fields[4].startswith("/run/drlink/allocator/") or fields[4]=="/run/drlink/allocator":
                raise ValueError("native relay workspace has nested mount")
        if mounts!=[("/", "tmpfs")]:
            raise ValueError("native relay workspace is not on canonical volatile mount")
    for parent in (run,workspace.parent):
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError("native relay workspace ancestry changed")
    info=workspace.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o700:
        raise ValueError("native relay workspace ownership changed")
    return {"host_digest":hashlib.sha256(b"drlink-private-relay-host-v1:"+raw).hexdigest(),
            "boot_id":tls._native_boot_id()}


def rebooted_web_relay_claim(plane,lease,identity):
    """Only an exact same-host, same-epoch, earlier native boot can retire a claim."""
    claim=lease.get("runtime_claim")
    if not _valid_web_relay_runtime_claim(claim) or "native_boot" not in claim:
        return False
    old=claim["native_boot"]
    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    return (lease["phase"]=="RETIRING" and "direct_ingress" not in lease
        and old["host_digest"]==identity["host_digest"] and old["boot_id"]!=identity["boot_id"]
        and epoch is not None and epoch[0]==lease["scope"]["server_epoch"])


def claim_web_relay_runtime(plane,allocator,lease,*,preparation_predecessor=None):
    """Durable one-shot child-start admission; never a listener or policy grant.

    A crash at any point after this commit makes the lane non-resumable.
    A cold supervisor must quarantine it, not repeat the claim or issue new
    material on the same lease. Keep the exact updated lease for callbacks.
    """
    import secrets
    import time
    import drlink_mgmt_sync as mgmt
    if plane.conn.in_transaction:
        raise ValueError('relay runtime claim requires independent transaction')
    native=None
    if Path(plane.root or '/').resolve()==Path('/'):
        try:
            native=installed_relay_boot_identity()
        except (OSError,ValueError):
            # Legacy/noncanonical volatile layout can still serve using the
            # existing claim contract, but cannot claim reboot retirement.
            _LOG.warning('Native relay boot evidence unavailable; cold claims remain quarantined')
    with allocator.registry_lock():
        state=allocator.load_registry()
        def writer():
            records,_=_web_relay_leases_locked(plane)
            current=records.get(lease['lease_id'])
            if current!=lease or 'material_receipt' not in current or 'runtime_claim' in current:
                raise ValueError('relay runtime claim conflict or already claimed')
            owner=current['scope']['owner_id']
            auth=mgmt.MgmtAuthContext(owner,state['clients'][owner],'',0,allocator=allocator)
            preparation=preparation_predecessor is not None
            if preparation:
                link=current.get('replacement')
                if (link is None or not _web_relay_predecessor_matches(preparation_predecessor,link)
                        or not _web_relay_runtime_same(records.get(link['predecessor_lease_id']),
                                                       preparation_predecessor)):
                    raise ValueError('relay preparation predecessor runtime changed')
            _review_current_web_relay_scope_locked(plane,auth,current,state,preparation=preparation)
            now=int(time.time())
            if not current['material_receipt']['issued_at']<=now<web_relay_operational_deadline(current):
                raise ValueError('relay runtime claim expired')
            claim={'claim_id':secrets.token_hex(16),'claimed_at':now}
            if native is not None:
                if installed_relay_boot_identity()!=native:
                    raise ValueError('native relay boot identity changed before claim')
                claim['native_boot']=native
            current={**current,'runtime_claim':claim}
            _web_relay_store_lease(plane,current)
            return current
        return plane.operate('web-relay-runtime-claim','Claimed private relay child lifetime; not active',writer)


def retain_direct_ingress(plane,allocator,lease,owner):
    """Persist an already-owned isolated listener before scheduling it.

    No new allocator, public publication or runtime grant. A crash after
    this commit keeps the extra port in the same existing lease quarantine.
    """
    import time
    from copy import deepcopy
    if (Path(plane.root or '/').resolve()==Path('/') or plane.conn.in_transaction
            or not isinstance(owner,NativeDirectIngressListener)):
        raise ValueError('direct ingress requires isolated lease owner')
    with allocator.registry_lock():
        state=allocator.load_registry()
        def writer():
            records,used=_web_relay_leases_locked(plane)
            current=records.get(lease['lease_id'])
            proxy=owner.route['proxy_name']
            if (current!=lease or current['phase']!='RESERVED'
                    or 'runtime_claim' not in current or 'certificate_authority' in current or
                    not current['created_at']<=int(time.time())<web_relay_operational_deadline(current)
                    or proxy in current.get('direct_ingress',{})
                    or not owner.current(current['scope']['routes'].get(proxy))):
                raise ValueError('direct ingress lease or listener changed')
            import drlink_mgmt_sync as mgmt
            scope=current['scope']
            auth=mgmt.MgmtAuthContext(scope['owner_id'],state['clients'][scope['owner_id']],
                                      '',0,allocator=allocator)
            _review_current_web_relay_scope_locked(plane,auth,current,state)
            plan=plan_pending_web_ingress(plane)
            matches=[r for r in plan['routes'] if r['id']==owner.route['publication_id']
                     and r['state']=='REVIEWED_INTENT' and r['tls_mode']=='passthrough'
                     and r['application']=='https' and r['selector_digest']==owner.route['selector_digest']]
            if len(matches)!=1 or plan['digest']!=scope['plan_digest']:
                raise ValueError('direct ingress requires current raw passthrough route')
            port=owner.endpoint[1]
            if port in (used|_web_relay_forbidden_ports(plane,registry=state)
                        |web_relay_protected_ports(plane)):
                raise ValueError('direct ingress port already reserved')
            updated=deepcopy(current)
            updated.setdefault('direct_ingress',{})[proxy]={
                'address':str(ipaddress.ip_address(owner.endpoint[0])),
                'port':port,'device':owner.identity[0],'inode':owner.identity[1],
                'route_digest':_web_ingress_digest(owner.route),
                'claim_id':current['runtime_claim']['claim_id']}
            _web_relay_lease_ports(updated)
            _web_relay_store_lease(plane,updated)
            return updated
        return plane.operate('web-relay-direct-retain','Retained isolated direct fixture port; not active',writer)


def retire_web_relay_lease(plane,allocator,lease_id,*,expected_scope_digest):
    """Durably deny future callbacks before supervised process teardown.

    Idempotent exact-lease transition, including expired or old-epoch records.
    No listener, credential or process effects occur in this transaction.
    """
    if plane.conn.in_transaction:
        raise ValueError('relay retirement requires independent transaction')
    with allocator.registry_lock():
        def writer():
            records,_=_web_relay_leases_locked(plane)
            lease=records.get(lease_id)
            if not lease or lease['scope']['digest']!=expected_scope_digest:
                raise ValueError('relay lease retirement conflict')
            if lease['phase']!='RETIRING':
                lease={**lease,'phase':'RETIRING'}
                _web_relay_store_lease(plane,lease)
            return lease
        return plane.operate('web-relay-retire','Retiring private relay; ports quarantined',writer)



def _cancel_managed_relay_attempt(plane,auth,request):
    """Consume an exact attempt before or after reserve, atomically with lease retirement.

    One high-water record per owner/epoch. Older delayed reservations are
    rejected even after their leases have been released. No retry of reserve.
    """
    attempt=_managed_relay_identity(request['managed_attempt'])
    epoch=request['server_epoch']
    digest=request['plan_digest']
    link=request.get('replacement')
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        def writer():
            binding=_relay_management_identity(auth.client)
            if _relay_management_identity(state.get('clients',{}).get(auth.machine_id))!=binding:
                raise ValueError('relay enrollment changed after authentication')
            row=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
            if row is None or row[0]!=epoch:
                raise ValueError('managed relay epoch changed')
            head=_managed_relay_head(plane,auth.machine_id,epoch)
            records,_=_web_relay_leases_locked(plane)
            owned=_web_relay_owner_records(records,auth.machine_id)
            existing=records.get(head['lease_id']) if head is not None else None
            if head is not None and head['attempt']==attempt:
                if (head['plan_digest']!=digest or head['owner_binding']!=binding
                        or link is not None and head.get('replacement')!=link):
                    raise ValueError('managed relay cancellation scope changed')
                if existing is None and owned and (
                        head.get('replacement') is None
                        or len(owned)!=1
                        or not _web_relay_predecessor_matches(owned[0],head['replacement'])):
                    raise ValueError('managed relay cancellation lease conflict')
                if existing is not None and (existing not in owned
                        or existing['scope']['server_epoch']!=epoch
                        or existing['scope']['plan_digest']!=digest
                        or existing.get('replacement')!=head.get('replacement')):
                    raise ValueError('managed relay cancellation lease conflict')
                record={**head,'state':'CANCELLED'}
            elif link is not None and attempt['sequence']==_managed_relay_next(head):
                prior=records.get(link['predecessor_lease_id'])
                if prior is None:
                    # A stopped predecessor may have been released while
                    # cancellation delivery was uncertain. The owner may
                    # consume only its next attempt, bound to exact old head;
                    # no lease is retired and no old runtime is reconstructed.
                    if (owned or head is None or head['owner_binding']!=binding
                            or head['plan_digest']!=digest
                            or not (head['lease_id']==link['predecessor_lease_id']
                                    and head['attempt']==link['predecessor_attempt']
                                    and 'replacement' not in head
                                    or head['state']=='CANCELLED'
                                    and head.get('replacement') is not None
                                    and all(head['replacement'][k]==link[k] for k in (
                                        'predecessor_lease_id','predecessor_scope_digest','predecessor_attempt'))
                                    and head['lease_id'] not in records)):
                        raise ValueError('managed replacement cancellation predecessor unavailable')
                else:
                    expected=_managed_replacement_anchor(plane,auth,{'digest':digest},records,head,prior,attempt)
                    if expected!=link:
                        raise ValueError('managed replacement cancellation scope changed')
                # Do not retire the predecessor when the next reservation
                # has not occurred. Consume only the candidate sequence.
                existing=None
                record={'server_epoch':epoch,'owner_binding':binding,'attempt':attempt,
                        'plan_digest':digest,'lease_id':None,'state':'CANCELLED','replacement':link}
            elif link is None and attempt['sequence']==_managed_relay_next(head) and not owned:
                record={'server_epoch':epoch,'owner_binding':binding,'attempt':attempt,
                        'plan_digest':digest,'lease_id':None,'state':'CANCELLED'}
            else:
                raise ValueError('managed relay cancellation conflicts with current attempt')
            if existing is not None and existing['phase']!='RETIRING':
                _web_relay_store_lease(plane,{**existing,'phase':'RETIRING'})
            _managed_relay_store_head(plane,auth.machine_id,record)
            reply={'protocol_version':request['protocol_version'],'owner_id':auth.machine_id,'server_epoch':epoch,
                    'plan_digest':digest,'managed_attempt':attempt,'state':'CANCELLED',
                    'lease_id':record['lease_id'],'lease_retained':existing is not None,
                    'activation':'NOT_ACTIVE'}
            if link is not None:
                reply['replacement']=link
            return reply
        return plane.operate('web-relay-attempt-cancel','Fenced managed relay attempt',writer)


def renew_authenticated_web_relay_lease(plane,verifier,headers,raw,*,owned_lease):
    """Signed owner-only renewal of one existing live managed runtime.

    No new credential, scope, port, configuration revision or runtime claim.
    Dispatch must hold its supervisor ownership lock and verify the native
    process and frontend before invoking this writer.
    """
    import time
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    from frp_server_config import load_config
    if (not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or plane.conn.in_transaction
            or not isinstance(raw,bytes) or not 0<len(raw)<=4096
            or not callable(owned_lease)):
        raise ValueError('invalid relay renewal boundary')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    if (not isinstance(request,dict) or set(request)!={
            'protocol_version','lease_id','server_epoch','scope_digest','expected_until'}
            or type(request['protocol_version']) is not int or request['protocol_version']!=1
            or not isinstance(request['lease_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',request['lease_id'])
            or not isinstance(request['scope_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',request['scope_digest'])
            or not isinstance(request['server_epoch'],str)
            or type(request['expected_until']) is not int):
        raise ValueError('invalid relay renewal request')
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=identity.MGMT_OP_WEB_RELAY_RENEW,
                                    method='POST',path='/v1/web-relay/renew')
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    observed=owned_lease(request['lease_id'])
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        def writer():
            cfg=load_config(Path(plane.root or '/')/'etc/drlink/config.json')
            if not _managed_relay_selected(plane,cfg):
                raise ValueError('managed renewal selection unavailable')
            records,_=_web_relay_leases_locked(plane)
            lease=records.get(request['lease_id'])
            if (not _web_relay_runtime_same(lease,observed)
                    or lease['scope']['owner_id']!=auth.machine_id
                    or lease['scope']['server_epoch']!=request['server_epoch']
                    or lease['scope']['digest']!=request['scope_digest']
                    or lease.get('renew_until')!=request['expected_until']
                    or 'runtime_claim' not in lease
                    or 'control_review' not in lease.get('material_receipt',{})):
                raise ValueError('relay renewal identity or deadline conflict')
            _review_current_web_relay_scope_locked(plane,auth,lease,state)
            head=_managed_relay_head(plane,auth.machine_id,request['server_epoch'])
            if (head is None or head['owner_binding']!=_relay_management_identity(auth.client)
                    or head['plan_digest']!=(lease['scope']['plan_digest'] if head['lease_id']==lease['lease_id']
                                               else web_relay_effective_plan_digest(lease))
                    or not (head['state']=='RESERVED' and head['lease_id']==lease['lease_id']
                            or head.get('replacement') is not None
                            and _web_relay_predecessor_matches(lease,head['replacement']))):
                raise ValueError('managed renewal attempt changed')
            now=int(time.time())
            if not lease['created_at']<=now<lease['renew_until']:
                raise ValueError('relay renewal deadline expired')
            until=min(lease['expires_at'],now+_WEB_RELAY_RENEW_WINDOW)
            if until<=lease['renew_until']:
                raise ValueError('relay renewal cannot extend current deadline')
            updated={**lease,'renew_until':until}
            _web_relay_store_lease(plane,updated)
            return updated,mgmt._with_response_mac({
                'lease_id':lease['lease_id'],'owner_id':auth.machine_id,
                'server_epoch':request['server_epoch'],'scope_digest':request['scope_digest'],
                'expires_at':lease['expires_at'],'renew_until':until,
                'previous_until':request['expected_until'],'state':'RENEWED',
                'activation':'NOT_ACTIVE'},auth)
        return plane.operate('web-relay-renew','Extended existing private relay operational deadline',writer)


def observe_authenticated_web_certificate_successor(plane,verifier,headers,raw,*,observe):
    """Signed v5 owner-only discovery, never stage, select or replay a write."""
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    if (not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or plane.conn.in_transaction
            or not isinstance(raw,bytes) or not 0<len(raw)<=4096 or not callable(observe)):
        raise ValueError('invalid certificate status boundary')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    if (not isinstance(request,dict) or set(request)!={'protocol_version','lease_id','server_epoch','scope_digest'}
            or type(request['protocol_version']) is not int or request['protocol_version']!=5
            or not isinstance(request['lease_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',request['lease_id'])
            or not isinstance(request['scope_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',request['scope_digest'])
            or not isinstance(request['server_epoch'],str) or not request['server_epoch']):
        raise ValueError('invalid certificate status request')
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=identity.MGMT_OP_WEB_RELAY_STATUS,
                                    method='POST',path='/v1/web-relay/status')
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    observed,stage=observe(auth.machine_id,request)
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        plane.conn.execute('BEGIN')
        try:
            records,_=_web_relay_leases_locked(plane)
            lease=records.get(request['lease_id'])
            if (lease is None or lease['scope']['owner_id']!=auth.machine_id
                    or lease['scope']['server_epoch']!=request['server_epoch']
                    or lease['scope']['digest']!=request['scope_digest']
                    or not _web_relay_runtime_same(lease,observed)
                    or _relay_management_identity(state.get('clients',{}).get(auth.machine_id))!=_relay_management_identity(auth.client)):
                raise ValueError('certificate status serving scope changed')
            _review_current_web_relay_scope_locked(plane,auth,lease,state)
            web_relay_effective_plan_digest(lease) # validate entire authority chain
            # v5 is strictly the certificate-only layer. v6 owns the later
            # Port transition; never misrepresent it as certificate consent.
            effective=_validated_certificate_plan_digest(lease)
            candidate=None
            if stage is not None:
                if "port_finalization_authority" in lease or "rollback_publication_authority" in lease:
                    raise ValueError("certificate succession requires lease rollover")
                cohort=stage['lease_set']
                if (cohort['prior_plan_digest']!=effective
                        or cohort['lease_digests']!={lid:_web_ingress_digest(item) for lid,item in sorted(records.items())}):
                    raise ValueError('certificate status staged cohort changed')
                candidate={'certificate_review_digest':cohort['certificate_review_digest'],
                    'lease_set_digest':cohort['digest'],'successor_plan_digest':cohort['successor_plan_digest'],
                    'candidate_sha256':stage['candidate_sha256']}
            authority=lease.get('certificate_authority')
            committed=None if authority is None else {k:authority['consent'][k] for k in (
                'certificate_review_digest','lease_set_digest','successor_plan_digest','candidate_sha256')}
            return mgmt._with_response_mac({**request,'owner_id':auth.machine_id,
                'expires_at':lease['expires_at'],'original_plan_digest':lease['scope']['plan_digest'],
                'effective_plan_digest':effective,'candidate':candidate,'committed':committed,
                'activation':'NOT_ACTIVE'},auth)
        finally:
            plane._rollback_open_transaction()


def authorize_web_certificate_successor(plane,verifier,headers,raw,*,review_current,owned_lease):
    """Authenticate one owner's exact certificate-only generation consent.

    Internal protocol v5 promotion prerequisite. The native supervisor owns
    the staged candidate and retains this non-secret receipt in memory only.
    Nonce admission is durable; consent is never replayed after owner restart.
    This does not issue a new scope, renew a lease, or activate a listener.
    """
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    if (not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or plane.conn.in_transaction
            or not isinstance(raw,bytes) or not 0<len(raw)<=4096
            or not callable(review_current) or not callable(owned_lease)):
        raise ValueError('invalid certificate successor consent boundary')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    digests={'scope_digest','certificate_review_digest','lease_set_digest',
             'successor_plan_digest','candidate_sha256'}
    if (not isinstance(request,dict) or set(request)!=digests|{
            'protocol_version','lease_id','server_epoch'}
            or type(request['protocol_version']) is not int or request['protocol_version']!=5
            or not isinstance(request['lease_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',request['lease_id'])
            or not isinstance(request['server_epoch'],str) or not request['server_epoch']
            or any(not isinstance(request[k],str) or not re.fullmatch(r'[0-9a-f]{64}',request[k])
                   for k in digests)):
        raise ValueError('invalid certificate successor consent request')
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=identity.MGMT_OP_WEB_RELAY_PROMOTE,
                                    method='POST',path='/v1/web-relay/promote')
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    observed=owned_lease(request['lease_id'])
    current=review_current()
    cohort=current['lease_set']
    expected={'certificate_review_digest':cohort['certificate_review_digest'],
              'lease_set_digest':cohort['digest'],'successor_plan_digest':cohort['successor_plan_digest'],
              'candidate_sha256':current['candidate_sha256']}
    if any(request[k]!=v for k,v in expected.items()):
        raise ValueError('certificate successor consent candidate changed')
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        plane.conn.execute('BEGIN')
        try:
            records,_=_web_relay_leases_locked(plane)
            lease=records.get(request['lease_id'])
            if (lease is None or lease!=observed or lease['scope']['owner_id']!=auth.machine_id
                    or lease['scope']['server_epoch']!=request['server_epoch']
                    or lease['scope']['digest']!=request['scope_digest']
                    or cohort['lease_digests']!={lid:_web_ingress_digest(item) for lid,item in sorted(records.items())}
                    or _relay_management_identity(state['clients'][auth.machine_id])!=_relay_management_identity(auth.client)):
                raise ValueError('certificate successor consent lease cohort changed')
            _review_current_web_relay_scope_locked(plane,auth,lease,state)
            receipt={**request,'owner_id':auth.machine_id,'lease_digest':_web_ingress_digest(lease),
                'state':'AUTHORIZED_NOT_ACTIVE','activation':'NOT_ACTIVE'}
            receipt['digest']=_web_ingress_digest(receipt)
        finally:
            plane._rollback_open_transaction()
    if review_current()!=current:
        raise ValueError('certificate successor consent authority changed after verification')
    return receipt,mgmt._with_response_mac(receipt,auth)


def assert_web_certificate_successor_consents(current,consents):
    """Require the complete exact cohort; one owner's consent cannot cover another."""
    cohort=current['lease_set']
    if not isinstance(consents,dict) or set(consents)!=set(cohort['lease_digests']):
        raise ValueError('certificate successor requires every serving owner consent')
    owners=set()
    for lid,receipt in consents.items():
        fields={'protocol_version','lease_id','server_epoch','scope_digest','certificate_review_digest',
            'lease_set_digest','successor_plan_digest','candidate_sha256','owner_id','lease_digest',
            'state','activation','digest'}
        if (not isinstance(receipt,dict) or set(receipt)!=fields
                or receipt['digest']!=_web_ingress_digest({k:v for k,v in receipt.items() if k!='digest'})
                or type(receipt['protocol_version']) is not int or receipt['protocol_version']!=5
                or receipt['lease_id']!=lid or receipt['lease_digest']!=cohort['lease_digests'][lid]
                or {k:receipt[k] for k in ('owner_id','scope_digest','server_epoch')}!=cohort['lease_identities'][lid]
                or receipt['certificate_review_digest']!=cohort['certificate_review_digest']
                or receipt['lease_set_digest']!=cohort['digest']
                or receipt['successor_plan_digest']!=cohort['successor_plan_digest']
                or receipt['candidate_sha256']!=current['candidate_sha256']
                or receipt['state']!='AUTHORIZED_NOT_ACTIVE' or receipt['activation']!='NOT_ACTIVE'
                or not isinstance(receipt['owner_id'],str) or receipt['owner_id'] in owners):
            raise ValueError('certificate successor consent does not match current generation')
        owners.add(receipt['owner_id'])
    result={'schema_version':1,'state':'AUTHORIZED_NOT_ACTIVE','lease_set_digest':cohort['digest'],
            'candidate_sha256':current['candidate_sha256'],
            'consent_digests':{lid:consents[lid]['digest'] for lid in sorted(consents)}}
    result['digest']=_web_ingress_digest(result)
    return result


def assert_rollback_publication_data_current(plane,review,consents):
    """Recheck detached data under the existing lifecycle ownership."""
    from frp_server_config import load_config
    assert_rollback_publication_consents(review,consents)
    cfg_path=Path(plane.root or "/")/"etc/drlink/config.json"
    cfg=load_config(cfg_path)
    registry=_port_web_migration_registry(plane,cfg)
    state=_read_port_web_migration_registry(registry)
    own=not plane.conn.in_transaction
    if own:
        plane.conn.execute("BEGIN IMMEDIATE")
    try:
        hold=_port_rollback_holds(plane).get(review["publication_id"])
        if (hold is None or _review_rollback_publication_locked(plane,hold,cfg,state)!=review
                or load_config(cfg_path)!=cfg or _read_port_web_migration_registry(registry)!=state):
            raise ValueError("rollback publication detached data authority changed")
    finally:
        if own:
            plane._rollback_open_transaction()
    return review


def project_rollback_publication_legacy_sni(review,observed):
    rollback_publication_candidate(review)
    before=review["prior_plan"]["topology"]["existing_frontend"]["legacy_sni"]
    after=review["successor_plan"]["topology"]["existing_frontend"]["legacy_sni"]
    if (observed!=before or set(after)-set(before) or len(set(before)-set(after))>1
            or any(before[k]!=v for k,v in after.items())):
        raise ValueError("rollback publication detached legacy SNI changed")
    return dict(after)


def observe_rollback_publication_child(plane,review):
    sid=review["publication_id"]
    hold=_port_rollback_holds(plane).get(sid)
    if hold is None:
        raise ValueError("rollback publication hold unavailable")
    record=_port_rollback_generation(plane,sid,hold)
    adoption=_rollback_adoption(plane,sid,hold)
    if record is None or adoption is None or adoption["receipt"] is None:
        raise ValueError("rollback publication adopted child unavailable")
    return observe_port_rollback_candidate_registration(plane,sid,record["grant"]["digest"],adoption=adoption)


class NativePortFinalizationTransition:
    """Dedicated installed native owner; never an HTTP or CLI release grant.

    Native ACTIVE proof precedes the atomic canonical SQLite conversion and
    PREPARED cohort. The original registry and numeric quarantine survive
    both commits; release/recovery is a separate independently proven phase.
    """
    def __init__(self,plane,allocator,*,generation,resources,predecessor,review,consents,
                 staged_intent,leases,control_reviews,serving_anchors=None):
        import drlink_mcp_tls as tls
        from copy import deepcopy
        if (type(generation) is not tls.NativeInstalledRelayFrontendGeneration
                or generation.base!=Path("/") or Path(plane.root or "/").resolve()!=generation.base
                or type(resources) is not NativeWebIngressResources
                or type(predecessor) is not NativeWebIngressResources
                or resources.root!=generation.base or predecessor.root!=generation.base
                or resources.installed_generation is not generation
                or predecessor.installed_generation is not generation
                or resources.peer is None or resources.peer.generation is not generation
                or resources.transferred or not predecessor.transferred
                or resources.predecessor_digest!=predecessor.record_digest
                or resources.port_finalization_review!=review
                or resources.port_finalization_consents!=consents
                or predecessor.plan!=review["prior_plan"] or resources.plan!=review["successor_plan"]
                or predecessor.bindings!=review["prior_bindings"]
                or resources.bindings!=review["successor_bindings"]):
            raise ValueError("Port finalization requires exact installed native resource owners")
        tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
        self.plane=plane
        self.allocator=allocator
        self.generation=generation
        self.resources=resources
        self.predecessor=predecessor
        self.review,self.consents,self.staged_intent=deepcopy((review,consents,staged_intent))
        self.leases,self.control_reviews,self.serving_anchors=deepcopy((leases,control_reviews,serving_anchors))
        self.intent=None
        self.hold=None
        self.prepared_leases=None
        self.committed_leases=None
        self.commit_receipt=None
        self.assert_current()

    def _assert_current_locked(self,state):
        import drlink_mgmt_sync as mgmt
        plane=self.plane
        if not plane.conn.in_transaction:
            raise ValueError("Port finalization requires an owned data snapshot")
        assert_port_finalization_data_current(plane,self.review,self.consents)
        records,_=_web_relay_leases_locked(plane)
        if (records!={l["lease_id"]:l for l in self.leases}
                or len(records)!=len(self.leases)
                or sorted(self.control_reviews,key=lambda r:r["lease_id"])!=sorted(
                    [l["material_receipt"]["control_review"] for l in records.values()],
                    key=lambda r:r["lease_id"])):
            raise ValueError("Port finalization serving cohort changed")
        for lease in records.values():
            owner=lease["scope"]["owner_id"]
            auth=mgmt.MgmtAuthContext(owner,state["clients"][owner],"",0,allocator=self.allocator)
            _review_current_web_relay_scope_locked(plane,auth,lease,state)
        self.resources.assert_record_current()

    def assert_current(self):
        if self.plane.conn.in_transaction:
            raise ValueError("Port finalization requires independent data review")
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            self.plane.conn.execute("BEGIN IMMEDIATE")
            try:
                self._assert_current_locked(state)
            finally:
                self.plane._rollback_open_transaction()
        return True

    def build_intent(self,before,after,snapshot,controls,anchors):
        import drlink_mcp_tls as tls
        if (self.intent is not None or controls!=self.control_reviews or anchors!=self.serving_anchors
                or snapshot["digest"]!=self.resources.record_digest):
            raise ValueError("Port finalization native intent owner changed")
        self.assert_current()
        predecessor=tls._read_web_resource_record(self.generation.base,self.predecessor.transaction_id)
        staged=self.staged_intent
        _validate_port_finalization_native_intent(staged,self.review,self.consents,
            predecessor=predecessor,snapshot=snapshot)
        if (staged["before"]!=before or staged["after"]!=after
                or staged["control_reviews"]!=controls or staged["serving_anchors"]!=anchors):
            raise ValueError("Port finalization staged native intent changed")
        self.intent=build_port_finalization_native_intent(self.review,self.consents,
            before=before,after=after,predecessor=predecessor,snapshot=snapshot,
            historical_absence=staged["historical_absence"],
            fresh_absence=observe_main_frps_legacy_absence(self.plane,self.review["publication_id"]),
            control_reviews=controls,serving_anchors=anchors)
        return self.intent

    def _native_proof(self,*,confirmed):
        import drlink_mcp_tls as tls
        generation=self.generation
        resources=self.resources
        record=tls._read_private_relay_frontend_journal(generation.base)
        workers=frozenset(generation._admission_workers())
        if (record is None or record.get("resource_phase")!="ACTIVE"
                or record.get("port_finalization_transition")!=self.intent
                or (record.get("port_finalization_commit")!=self.commit_receipt if confirmed
                    else "port_finalization_commit" in record)
                or record["resource_record"]["digest"]!=resources.record_digest
                or record["candidate_sha256"]!=resources.candidate_sha256
                or generation.path.read_bytes()!=record["candidate"]
                or not workers or generation.reload_pending
                or generation.verified_generation!=(resources.candidate_sha256,workers)
                or generation.verified_web_review!=record["current_web_review"]
                or generation.verified_web_peer is not resources.peer
                or not generation._master_current() or not resources.peer.current()
                or not generation._source_boundary_current(workers,tls._expected_relay_generation(
                    record["candidate"],self.control_reviews,record["current_web_review"]))
                or {tuple(w) for w in record["worker_predecessor"]["workers"]}&workers):
            raise ValueError("Port finalization exact native ACTIVE proof unavailable")
        resources.assert_record_current()
        tls._require_installed_web_transaction(generation,record,record["resource_record"],stage=resources)
        receipt={"schema_version":1,"intent_digest":self.intent["digest"],
            "boot_id":tls._native_boot_id(),"workers":[list(w) for w in sorted(workers)]}
        _validate_web_relay_commit_receipt(receipt,self.intent["digest"])
        if receipt["boot_id"]!=self.intent["absence"]["boot_id"] or confirmed and receipt!=self.commit_receipt:
            raise ValueError("Port finalization native worker cohort changed")
        return record,receipt

    def commit(self):
        if self.plane.conn.in_transaction or self.intent is None or self.commit_receipt is not None:
            raise ValueError("Port finalization commit ownership unavailable")
        observed,commit=self._native_proof(confirmed=False)
        plane=self.plane
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            # Fresh independent proof after native reload, while the original
            # registration fence and allocator reservation are still present.
            fresh=observe_main_frps_legacy_absence(plane,self.review["publication_id"])
            prior=self.intent["absence"]
            if (fresh["observed_at"]<prior["observed_at"] or any(fresh[k]!=prior[k] for k in
                    ("boot_id","invocation","pid","process_start","config_sha256","binary_sha256",
                     "intent_digest","agent_result_digest","target_digest"))):
                raise ValueError("Port finalization main FRPS generation changed")
            def writer():
                self._assert_current_locked(state)
                if self._native_proof(confirmed=False)!=(observed,commit):
                    raise ValueError("Port finalization native proof changed before SQLite preparation")
                result=_write_port_finalization_sqlite_preparation(plane,self.review,self.consents,
                    native_intent=self.intent,native_commit=commit,native_journal=observed)
                if self._native_proof(confirmed=False)!=(observed,commit):
                    raise ValueError("Port finalization native proof changed during SQLite preparation")
                return result
            result=plane._mutate("prepare Port finalization",
                "Convert exact publication and retain complete prepared lease cohort and numeric quarantine",writer)
            if (plane.current_revision()!=self.review["successor_plan"]["revision"]
                    or plan_pending_web_ingress(plane)!=self.review["successor_plan"]
                    or _port_finalization_holds(plane)!={self.review["publication_id"]:result["hold"]}
                    or _web_relay_leases_locked(plane)[0]!=result["prepared_leases"]
                    or self.allocator.load_registry()!=state):
                raise ValueError("Port finalization SQLite preparation readback changed")
        self.hold=result["hold"]
        self.prepared_leases=result["prepared_leases"]
        self.commit_receipt=commit
        return commit

    def confirm_journal_commit(self):
        import drlink_mgmt_sync as mgmt
        plane=self.plane
        if (plane.conn.in_transaction or self.commit_receipt is None or self.prepared_leases is None
                or self.hold is None or self.committed_leases is not None):
            raise ValueError("Port finalization journal confirmation ownership unavailable")
        observed=self._native_proof(confirmed=True)
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            def writer():
                if self._native_proof(confirmed=True)!=observed:
                    raise ValueError("Port finalization durable journal proof changed")
                result=_write_port_finalization_journal_confirmation(plane,self.review,self.consents,
                    self.prepared_leases,self.hold,native_intent=self.intent,
                    native_commit=self.commit_receipt,journal=observed[0])
                for lease in result["committed_leases"].values():
                    owner=lease["scope"]["owner_id"]
                    auth=mgmt.MgmtAuthContext(owner,state["clients"][owner],"",0,allocator=self.allocator)
                    _review_current_web_relay_scope_locked(plane,auth,lease,state)
                if self._native_proof(confirmed=True)!=observed:
                    raise ValueError("Port finalization durable journal proof changed during confirmation")
                return result
            result=plane.operate("confirm Port finalization journal",
                "Commit exact effective lease cohort; numeric Port remains quarantined",writer)
            if (_web_relay_leases_locked(plane)[0]!=result["committed_leases"]
                    or _port_finalization_holds(plane)!={self.review["publication_id"]:result["hold"]}
                    or self._native_proof(confirmed=True)!=observed
                    or self.allocator.load_registry()!=state):
                raise ValueError("Port finalization journal confirmation readback changed")
        self.hold=result["hold"]
        self.committed_leases=result["committed_leases"]
        self.resources.port_finalization_commit=self.commit_receipt
        return True


class NativeRollbackPublicationTransition:
    """Dedicated installed native owner; never an HTTP or CLI release grant.

    Native ACTIVE proof precedes the atomic canonical SQLite conversion and
    PREPARED cohort. The original registry and numeric quarantine survive
    both commits; release/recovery is a separate independently proven phase.
    """
    def __init__(self,plane,allocator,*,generation,resources,predecessor,review,consents,
                 staged_intent,leases,control_reviews,serving_anchors=None):
        import drlink_mcp_tls as tls
        from copy import deepcopy
        if (type(generation) is not tls.NativeInstalledRelayFrontendGeneration
                or generation.base!=Path("/") or Path(plane.root or "/").resolve()!=generation.base
                or type(resources) is not NativeWebIngressResources
                or type(predecessor) is not NativeWebIngressResources
                or resources.root!=generation.base or predecessor.root!=generation.base
                or resources.installed_generation is not generation
                or predecessor.installed_generation is not generation
                or resources.peer is None or resources.peer.generation is not generation
                or resources.transferred or not predecessor.transferred
                or resources.predecessor_digest!=predecessor.record_digest
                or review["mode"]!="LIVE"
                or resources.rollback_publication_review!=review
                or resources.rollback_publication_consents!=consents
                or predecessor.plan!=review["prior_plan"] or resources.plan!=review["successor_plan"]
                or predecessor.bindings!=review["prior_bindings"]
                or resources.bindings!=review["successor_bindings"]):
            raise ValueError("rollback publication requires exact installed native resource owners")
        tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
        self.plane=plane
        self.allocator=allocator
        self.generation=generation
        self.resources=resources
        self.predecessor=predecessor
        self.review,self.consents,self.staged_intent=deepcopy((review,consents,staged_intent))
        self.leases,self.control_reviews,self.serving_anchors=deepcopy((leases,control_reviews,serving_anchors))
        self.current_controls,self.current_anchors=rollback_publication_control_projection(review,self.control_reviews,self.serving_anchors)
        self.intent=None
        self.hold=None
        self.preparation=None
        self.registry_state=None
        self.prepared_leases=None
        self.committed_leases=None
        self.commit_receipt=None
        self.assert_current()

    def _assert_current_locked(self,state):
        import drlink_mgmt_sync as mgmt
        plane=self.plane
        if not plane.conn.in_transaction:
            raise ValueError("rollback publication requires an owned data snapshot")
        assert_rollback_publication_data_current(plane,self.review,self.consents)
        records,_=_web_relay_leases_locked(plane)
        if (records!={l["lease_id"]:l for l in self.leases}
                or len(records)!=len(self.leases)
                or sorted(self.control_reviews,key=lambda r:r["lease_id"])!=sorted(
                    [l["material_receipt"]["control_review"] for l in records.values()],
                    key=lambda r:r["lease_id"])):
            raise ValueError("rollback publication serving cohort changed")
        for lease in records.values():
            owner=lease["scope"]["owner_id"]
            auth=mgmt.MgmtAuthContext(owner,state["clients"][owner],"",0,allocator=self.allocator)
            _review_current_web_relay_scope_locked(plane,auth,lease,state)
        self.resources.assert_record_current()

    def assert_current(self):
        if self.plane.conn.in_transaction:
            raise ValueError("rollback publication requires independent data review")
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            self.plane.conn.execute("BEGIN IMMEDIATE")
            try:
                self._assert_current_locked(state)
            finally:
                self.plane._rollback_open_transaction()
        return True

    def build_intent(self,before,after,snapshot,controls,anchors):
        import drlink_mcp_tls as tls
        if (self.intent is not None or controls!=self.current_controls or anchors!=self.current_anchors
                or snapshot["digest"]!=self.resources.record_digest):
            raise ValueError("rollback publication native intent owner changed")
        self.assert_current()
        predecessor=tls._read_web_resource_record(self.generation.base,self.predecessor.transaction_id)
        staged=self.staged_intent
        _validate_rollback_publication_native_intent(staged,self.review,self.consents,
            predecessor=predecessor,snapshot=snapshot)
        if (staged["before"]!=before or staged["after"]!=after
                or staged["control_reviews"]!=self.control_reviews or staged["serving_anchors"]!=self.serving_anchors
                or rollback_publication_native_controls(staged)!=(controls,anchors)):
            raise ValueError("rollback publication staged native intent changed")
        self.intent=build_rollback_publication_native_intent(self.review,self.consents,
            before=before,after=after,predecessor=predecessor,snapshot=snapshot,
            native_proof=observe_rollback_publication_child(self.plane,self.review),
            control_reviews=self.control_reviews,serving_anchors=self.serving_anchors,
            remove_empty_control=self.current_controls!=self.control_reviews)
        return self.intent

    def _native_proof(self,*,confirmed):
        import drlink_mcp_tls as tls
        generation=self.generation
        resources=self.resources
        record=tls._read_private_relay_frontend_journal(generation.base)
        workers=frozenset(generation._admission_workers())
        if (record is None or record.get("resource_phase")!="ACTIVE"
                or record.get("rollback_publication_transition")!=self.intent
                or (record.get("rollback_publication_commit")!=self.commit_receipt if confirmed
                    else "rollback_publication_commit" in record)
                or record["resource_record"]["digest"]!=resources.record_digest
                or record["candidate_sha256"]!=resources.candidate_sha256
                or generation.path.read_bytes()!=record["candidate"]
                or not workers or generation.reload_pending
                or generation.verified_generation!=(resources.candidate_sha256,workers)
                or generation.verified_web_review!=record["current_web_review"]
                or generation.verified_web_peer is not resources.peer
                or not generation._master_current() or not resources.peer.current()
                or not generation._source_boundary_current(workers,tls._expected_relay_generation(
                    record["candidate"],self.current_controls,record["current_web_review"]))
                or {tuple(w) for w in record["worker_predecessor"]["workers"]}&workers):
            raise ValueError("rollback publication exact native ACTIVE proof unavailable")
        resources.assert_record_current()
        tls._require_installed_web_transaction(generation,record,record["resource_record"],stage=resources)
        receipt={"schema_version":1,"intent_digest":self.intent["digest"],
            "boot_id":tls._native_boot_id(),"workers":[list(w) for w in sorted(workers)]}
        _validate_web_relay_commit_receipt(receipt,self.intent["digest"])
        if receipt["boot_id"]!=self.intent["native_proof"]["boot_id"] or confirmed and receipt!=self.commit_receipt:
            raise ValueError("rollback publication native worker cohort changed")
        return record,receipt

    def commit(self):
        if self.plane.conn.in_transaction or self.intent is None or self.commit_receipt is not None:
            raise ValueError("rollback publication commit ownership unavailable")
        observed,commit=self._native_proof(confirmed=False)
        plane=self.plane
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            from frp_server_config import load_config
            cfg=load_config(Path(plane.root or "/")/"etc/drlink/config.json")
            proof=observe_rollback_publication_child(plane,self.review)
            hold=_port_rollback_holds(plane).get(self.review["publication_id"])
            def writer():
                self._assert_current_locked(state)
                if self._native_proof(confirmed=False)!=(observed,commit):
                    raise ValueError("rollback publication native proof changed before SQLite preparation")
                result=_write_live_rollback_publication(plane,hold,cfg,state,self.review,self.consents,
                    native_intent=self.intent,native_commit=commit,native_proof=proof,native_journal=observed)
                if self._native_proof(confirmed=False)!=(observed,commit):
                    raise ValueError("rollback publication native proof changed during SQLite preparation")
                return result
            result=plane._mutate("prepare rollback publication",
                "Convert exact publication and retain complete prepared lease cohort and numeric quarantine",writer)
            if (plane.current_revision()!=self.review["successor_plan"]["revision"]
                    or plan_pending_web_ingress(plane)!=self.review["successor_plan"]
                    or _port_rollback_holds(plane).get(self.review["publication_id"])!=hold
                    or _web_relay_leases_locked(plane)[0]!=result["prepared_leases"]
                    or self.allocator.load_registry()!=state):
                raise ValueError("rollback publication SQLite preparation readback changed")
        self.hold=hold
        self.preparation=result["preparation"]
        self.registry_state=state
        self.prepared_leases=result["prepared_leases"]
        self.commit_receipt=commit
        return commit

    def confirm_journal_commit(self):
        import drlink_mgmt_sync as mgmt
        plane=self.plane
        if (plane.conn.in_transaction or self.commit_receipt is None or self.prepared_leases is None
                or self.hold is None or self.committed_leases is not None):
            raise ValueError("rollback publication journal confirmation ownership unavailable")
        observed=self._native_proof(confirmed=True)
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            if state!=self.registry_state:
                raise ValueError("rollback publication registry changed before confirmation")
            def writer():
                if self._native_proof(confirmed=True)!=observed:
                    raise ValueError("rollback publication durable journal proof changed")
                result=_write_live_rollback_journal_confirmation(plane,self.hold,self.preparation,
                    self.prepared_leases,journal=observed[0])
                for lease in result["committed_leases"].values():
                    if lease["phase"]=="RETIRING":
                        if self.review["lanes"][lease["lease_id"]]["action"]!="RETIRE":
                            raise ValueError("rollback publication unrelated lane retired")
                        continue
                    owner=lease["scope"]["owner_id"]
                    auth=mgmt.MgmtAuthContext(owner,state["clients"][owner],"",0,allocator=self.allocator)
                    _review_current_web_relay_scope_locked(plane,auth,lease,state)
                if self._native_proof(confirmed=True)!=observed:
                    raise ValueError("rollback publication durable journal proof changed during confirmation")
                return result
            result=plane.operate("confirm rollback publication journal",
                "Commit exact effective lease cohort; numeric Port remains quarantined",writer)
            if (_web_relay_leases_locked(plane)[0]!=result["committed_leases"]
                    or _port_rollback_holds(plane).get(self.review["publication_id"])!=self.hold
                    or self._native_proof(confirmed=True)!=observed
                    or self.allocator.load_registry()!=state):
                raise ValueError("rollback publication journal confirmation readback changed")
        self.preparation=result["preparation"]
        self.committed_leases=result["committed_leases"]
        self.resources.rollback_publication_commit=self.commit_receipt
        return True


class NativeWebCertificateTransition:
    """One exact native certificate successor transaction, no installed dispatch.

    The existing supervisor and lifecycle transaction own this object.
    Detached consent does not select material. ACTIVE native proof precedes
    the selected certificate write and atomic all-owner ledger update.
    Any uncertain cross-authority commit retains both generations for the
    ordinary fail-closed retirement path; never replay or invent rollback.
    """
    def __init__(self,plane,allocator,*,generation,resources,predecessor,review,cohort,consents,
                 leases,control_reviews,serving_anchors=None):
        from copy import deepcopy
        import drlink_mcp_tls as tls
        if (type(generation) not in (tls.NativeRelayFrontendGeneration,tls.NativeInstalledRelayFrontendGeneration)
                or generation.base!=Path(plane.root or '/').resolve()
                or type(resources) is not NativeWebIngressResources
                or type(predecessor) is not NativeWebIngressResources
                or resources.root!=generation.base or predecessor.root!=generation.base
                or resources.peer is None or resources.peer.generation is not generation
                or resources.transferred or not predecessor.transferred
                or resources.predecessor_digest!=predecessor.record_digest
                or resources.certificate_successor!=review
                or resources.certificate_lease_set_digest!=cohort['digest']
                or predecessor.plan!=review['prior'] or resources.plan!=review['successor']
                or predecessor.bindings!=resources.bindings):
            raise ValueError('certificate transition requires exact native resource owners')
        if generation.base==Path('/'):
            tls._installed_control_transaction_owner(generation.base,generation.reload_exact,generation.verify_exact)
        self.plane=plane
        self.allocator=allocator
        self.generation=generation
        self.resources=resources
        self.predecessor=predecessor
        self.review,self.cohort,self.consents=deepcopy((review,cohort,consents))
        self.leases,self.control_reviews,self.serving_anchors=deepcopy((leases,control_reviews,serving_anchors))
        self.intent=None
        self.prepared_leases=None
        self.committed_leases=None
        self.commit_receipt=None
        self.assert_current()

    def assert_current(self):
        fresh=review_web_certificate_lease_set(self.plane,self.allocator,self.review,
            leases=self.leases,relay_bindings=self.resources.bindings,control_reviews=self.control_reviews)
        if fresh!=self.cohort:
            raise ValueError('certificate transition serving cohort changed')
        self.resources.assert_record_current()
        return assert_web_certificate_successor_consents(
            {'lease_set':fresh,'candidate_sha256':self.resources.candidate_sha256},self.consents)

    def build_intent(self,before,after,snapshot,controls,anchors):
        import drlink_mcp_tls as tls
        if (self.intent is not None or controls!=self.control_reviews or anchors!=self.serving_anchors
                or snapshot['digest']!=self.resources.record_digest):
            raise ValueError('certificate transition intent owner changed')
        self.assert_current()
        self.intent=tls._web_certificate_transition_intent(self.review,self.cohort,self.consents,
            before,after,snapshot,control_reviews=controls,serving_anchors=anchors)
        return self.intent

    def commit(self):
        import drlink_mcp_tls as tls
        from copy import deepcopy
        plane=self.plane
        generation=self.generation
        resources=self.resources
        intent=self.intent
        if plane.conn.in_transaction or intent is None or self.commit_receipt is not None:
            raise ValueError('certificate transition commit ownership unavailable')
        def native_proof():
            record=tls._read_private_relay_frontend_journal(generation.base)
            workers=generation._admission_workers()
            if (record is None or record.get('resource_phase')!='ACTIVE'
                    or record.get('certificate_transition')!=intent or 'certificate_commit' in record
                    or record['resource_record']['digest']!=resources.record_digest
                    or record['candidate_sha256']!=resources.candidate_sha256
                    or generation.path.read_bytes()!=record['candidate']
                    or not workers or generation.reload_pending
                    or generation.verified_generation!=(resources.candidate_sha256,frozenset(workers))
                    or generation.verified_web_review!=record['current_web_review']
                    or generation.verified_web_peer is not resources.peer
                    or not generation._master_current() or not resources.peer.current()
                    or {tuple(w) for w in record['worker_predecessor']['workers']}&workers):
                raise ValueError('certificate transition exact native ACTIVE proof unavailable')
            resources.assert_record_current()
            if generation.base==Path('/'):
                tls._require_installed_web_transaction(generation,record,record['resource_record'],stage=resources)
            receipt={'schema_version':1,'intent_digest':_web_ingress_digest(intent),
                     'boot_id':tls._native_boot_id(),'workers':[list(w) for w in sorted(workers)]}
            tls._validate_web_certificate_transition_commit(receipt,intent)
            return record,receipt
        observed,commit=native_proof()
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            def writer():
                fresh=_review_web_certificate_lease_set_locked(plane,self.allocator,state,self.review,
                    leases=self.leases,relay_bindings=resources.bindings,control_reviews=self.control_reviews)
                if (fresh!=self.cohort or assert_web_certificate_successor_consents(
                        {'lease_set':fresh,'candidate_sha256':resources.candidate_sha256},self.consents)!=intent['authorization']
                        or native_proof()!=(observed,commit)):
                    raise ValueError('certificate transition authority changed before selection')
                scope=intent['scope_id']
                record,pending=tls._read_retained_certificate_successor(generation.base,scope,
                    intent['base_revision'],intent['candidate_revision'])
                selected=tls._selected_retained_certificate_record(generation.base,scope,record,pending)
                path=tls._remote_service_store(generation.base)/(scope+'.json')
                # Atomic material record first; any subsequent DB or journal
                # uncertainty invalidates old scopes and is quarantined, not
                # automatically reversed over possibly committed material.
                tls._write_remote_service_record(path,selected)
                if plan_pending_web_ingress(plane)!=self.review['successor']:
                    raise ValueError('certificate selected plan differs from signed successor')
                updated={}
                for lease in self.leases:
                    lid=lease['lease_id']
                    authority={'schema_version':2,'state':'PREPARED','prior_plan_digest':fresh['prior_plan_digest'],
                        'plan_digest':fresh['successor_plan_digest'],
                        'runtime_digest':_web_relay_certificate_runtime_digest(lease),
                        'consent':deepcopy(self.consents[lid]),'native_commit':deepcopy(commit),
                        'intent_digest':commit['intent_digest']}
                    authority['digest']=_web_ingress_digest(authority)
                    value={**lease,'certificate_authority':authority}
                    _validated_certificate_plan_digest(value)
                    _web_relay_store_lease(plane,value)
                    updated[lid]=value
                # This first DB transaction only retains the new authority.
                # A durable journal receipt is required before the second
                # transaction may make any of these scopes effective.
                if _web_relay_leases_locked(plane)[0]!=updated:
                    raise ValueError('certificate successor lease preparation incomplete')
                if native_proof()!=(observed,commit):
                    raise ValueError('certificate transition native proof changed before commit')
                return updated
            updated=plane.operate('web-certificate-generation-prepare',
                'Selected reviewed certificate and retained prepared authority for every lease; no serving grant',writer)
            if _web_relay_leases_locked(plane)[0]!=updated or plan_pending_web_ingress(plane)!=self.review['successor']:
                raise ValueError('certificate generation commit readback unconfirmed')
        self.prepared_leases=updated
        self.commit_receipt=commit
        return commit

    def confirm_journal_commit(self):
        import drlink_mcp_tls as tls
        import drlink_mgmt_sync as mgmt
        generation=self.generation
        plane=self.plane
        resources=self.resources
        if (plane.conn.in_transaction or self.commit_receipt is None or self.prepared_leases is None
                or self.committed_leases is not None):
            raise ValueError('certificate transition journal confirmation ownership unavailable')
        def proof():
            record=tls._read_private_relay_frontend_journal(generation.base)
            workers=generation._admission_workers()
            if (record is None or record.get('resource_phase')!='ACTIVE'
                    or record.get('certificate_transition')!=self.intent
                    or record.get('certificate_commit')!=self.commit_receipt
                    or record['resource_record']['digest']!=resources.record_digest
                    or record['candidate_sha256']!=resources.candidate_sha256
                    or generation.path.read_bytes()!=record['candidate']
                    or {tuple(w) for w in self.commit_receipt['workers']}!=workers
                    or self.commit_receipt['boot_id']!=tls._native_boot_id()
                    or generation.reload_pending
                    or generation.verified_generation!=(resources.candidate_sha256,frozenset(workers))
                    or generation.verified_web_review!=record['current_web_review']
                    or generation.verified_web_peer is not resources.peer
                    or not generation._master_current() or not resources.peer.current()):
                raise ValueError('certificate transition durable journal commit unavailable')
            resources.assert_record_current()
            return record
        observed=proof()
        with self.allocator.registry_lock():
            state=self.allocator.load_registry()
            def finalize():
                if (_web_relay_leases_locked(plane)[0]!=self.prepared_leases
                        or plan_pending_web_ingress(plane)!=self.review['successor']
                        or proof()!=observed):
                    raise ValueError('certificate transition prepared cohort changed')
                updated={}
                for lid,lease in self.prepared_leases.items():
                    authority={k:v for k,v in lease['certificate_authority'].items() if k!='digest'}
                    if authority['state']!='PREPARED':
                        raise ValueError('certificate authority not prepared')
                    authority['state']='COMMITTED'
                    authority['digest']=_web_ingress_digest(authority)
                    value={**lease,'certificate_authority':authority}
                    _web_relay_store_lease(plane,value)
                    updated[lid]=value
                if _web_relay_leases_locked(plane)[0]!=updated:
                    raise ValueError('certificate transition finalized cohort incomplete')
                for value in updated.values():
                    owner=value['scope']['owner_id']
                    auth=mgmt.MgmtAuthContext(owner,state['clients'][owner],'',0,allocator=self.allocator)
                    _review_current_web_relay_scope_locked(plane,auth,value,state)
                if proof()!=observed:
                    raise ValueError('certificate transition journal proof changed before finalization')
                return updated
            updated=plane.operate('web-certificate-generation-finalize',
                'Confirmed exact durable native journal and finalized all certificate authorities',finalize)
            if _web_relay_leases_locked(plane)[0]!=updated or proof()!=observed:
                raise ValueError('certificate transition finalization readback unconfirmed')
        self.committed_leases=updated
        resources.certificate_commit=self.commit_receipt
        return True


def authenticated_web_relay_promotion(plane,verifier,headers,raw,*,promote=None,observe):
    """Exact signed successor promotion or read-only reconciliation.

    The qualified native lifecycle owns the mutation; no material is
    returned, and status never stages, reloads or retries a promotion.
    Consume the existing management nonce before invoking either observer.
    """
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    if (not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or plane.conn.in_transaction
            or not isinstance(raw,bytes) or not 0<len(raw)<=4096
            or not callable(observe) or promote is not None and not callable(promote)):
        raise ValueError('invalid relay promotion boundary')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    fields={'protocol_version','lease_id','server_epoch','scope_digest','replacement'}
    if (not isinstance(request,dict) or set(request)!=fields
            or type(request['protocol_version']) is not int or request['protocol_version']!=4
            or not isinstance(request['lease_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',request['lease_id'])
            or not isinstance(request['scope_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',request['scope_digest'])
            or not isinstance(request['server_epoch'],str) or not request['server_epoch']):
        raise ValueError('invalid relay promotion request')
    link=_validate_web_relay_replacement(request['replacement'])
    if request['lease_id']==link['predecessor_lease_id'] or request['scope_digest']==link['predecessor_scope_digest']:
        raise ValueError('relay promotion identity collision')
    op=identity.MGMT_OP_WEB_RELAY_PROMOTE if promote is not None else identity.MGMT_OP_WEB_RELAY_STATUS
    path='/v1/web-relay/promote' if promote is not None else '/v1/web-relay/status'
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=op,method='POST',path=path)
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    def snapshot(*,observed=None,admit=False):
        with auth.allocator.registry_lock():
            state=auth.allocator.load_registry()
            plane.conn.execute('BEGIN')
            try:
                if _relay_management_identity(state.get('clients',{}).get(auth.machine_id))!=_relay_management_identity(auth.client):
                    raise ValueError('relay enrollment changed after authentication')
                records,_=_web_relay_leases_locked(plane)
                lease=records.get(request['lease_id'])
                if (lease is None or lease['scope']['owner_id']!=auth.machine_id
                        or lease['scope']['server_epoch']!=request['server_epoch']
                        or lease['scope']['digest']!=request['scope_digest']
                        or lease.get('replacement')!=link):
                    raise ValueError('relay promotion scope conflict')
                if admit:
                    if ('promotion_intent' in lease or 'promotion_commit' in lease
                            or 'runtime_claim' not in lease):
                        raise ValueError('relay promotion already consumed or unavailable')
                    _review_current_web_relay_scope_locked(plane,auth,lease,state,preparation=True)
                    return lease
                status='UNVERIFIED'
                digest=None
                routes=[]
                try:
                    _review_current_web_relay_scope_locked(plane,auth,lease,state)
                    if (not _web_relay_serving_observation_same(lease,observed)
                            or 'promotion_commit' not in lease):
                        raise ValueError('relay promotion serving proof unavailable')
                    projection=web_relay_committed_control_projection(records,lease)
                    digest=_web_ingress_digest(projection)
                    status='SETTLED' if 'promotion_anchor' in lease else 'SERVING'
                    routes=[{'publication_id':r['publication_id'],'generation':r['generation']}
                            for r in sorted(lease['scope']['routes'].values(),key=lambda r:r['publication_id'])]
                    if not routes:
                        raise ValueError('relay promotion routes unavailable')
                except (ValueError,KeyError,TypeError):
                    status='UNVERIFIED'
                    digest=None
                    routes=[]
                return mgmt._with_response_mac({
                    'protocol_version':4,'lease_id':lease['lease_id'],'owner_id':auth.machine_id,
                    'server_epoch':request['server_epoch'],'scope_digest':request['scope_digest'],
                    'replacement':link,'expires_at':lease['expires_at'],
                    'renew_until':lease['renew_until'],'phase':lease['phase'],
                    'promotion_state':status,'selection_digest':digest,'ready_routes':routes,
                    'activation':'NOT_ACTIVE'},auth)
            finally:
                plane._rollback_open_transaction()
    if promote is not None:
        lease=snapshot(admit=True)
        promote(lease)
    try:
        observed=observe(auth.machine_id,request)
    except Exception:
        observed=None
    return snapshot(observed=observed)


def authenticated_web_relay_lease_action(plane,verifier,headers,raw,*,action,observe_ingress=None,observe_preparation=None):
    """Signed, owner-scoped status or durable revocation.

    Status never returns credentials or a public traffic grant. Revocation
    may retire an expired/stale scope but never release its reserved ports.
    Both operations consume the existing management nonce before effects.
    """
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    if action not in ('status','revoke'):
        raise ValueError('unknown relay lease action')
    if not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or plane.conn.in_transaction:
        raise ValueError('relay lease action requires enrolled management verifier')
    if not isinstance(raw,bytes) or not 0<len(raw)<=4096:
        raise ValueError('invalid relay lease action request')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    if action=='revoke' and isinstance(request,dict) and request.get('protocol_version') in (2,3):
        fields={'protocol_version','server_epoch','plan_digest','managed_attempt'}
        if request['protocol_version']==3:
            fields.add('replacement')
            link=_validate_web_relay_replacement(request.get('replacement'))
            if link['attempt']!=request.get('managed_attempt'):
                raise ValueError('managed replacement cancellation attempt mismatch')
        if (type(request['protocol_version']) is not int
                or set(request)!=fields
                or not isinstance(request['server_epoch'],str) or not request['server_epoch']
                or not isinstance(request['plan_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',request['plan_digest'])):
            raise ValueError('invalid managed relay cancellation request')
        _managed_relay_identity(request['managed_attempt'])
        auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=identity.MGMT_OP_WEB_RELAY_REVOKE,
                                         method='POST',path='/v1/web-relay/revoke')
        mgmt._require_managed_host(plane,auth.machine_id)
        mgmt._commit_auth_nonce(verifier,auth)
        return mgmt._with_response_mac(_cancel_managed_relay_attempt(plane,auth,request),auth)
    preparation=(action=='status' and isinstance(request,dict) and request.get('protocol_version')==3)
    fields={'protocol_version','lease_id','server_epoch','scope_digest'}
    if preparation:
        fields.add('replacement')
        link=_validate_web_relay_replacement(request.get('replacement'))
    if (not isinstance(request,dict) or set(request)!=fields
            or type(request['protocol_version']) is not int or request['protocol_version'] not in ((1,2,3) if action=='status' else (1,))
            or not isinstance(request['lease_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',request['lease_id'])
            or not isinstance(request['scope_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',request['scope_digest'])
            or not isinstance(request['server_epoch'],str)):
        raise ValueError('invalid relay lease action scope')
    if preparation and (request['lease_id']==link['predecessor_lease_id']
            or request['scope_digest']==link['predecessor_scope_digest']):
        raise ValueError('relay preparation status identity collision')
    op=identity.MGMT_OP_WEB_RELAY_STATUS if action=='status' else identity.MGMT_OP_WEB_RELAY_REVOKE
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=op,method='POST',
                                      path='/v1/web-relay/'+action)
    mgmt._require_managed_host(plane,auth.machine_id)
    mgmt._commit_auth_nonce(verifier,auth)
    observed=None
    if request['protocol_version']==2 and callable(observe_ingress):
        try:
            # The native observer runs outside the registry/SQLite snapshot.
            # It must match the authenticated owner before looking at a lane.
            observed=observe_ingress(auth.machine_id,request)
        except Exception:
            observed=None
    if preparation and callable(observe_preparation):
        try:
            observed=observe_preparation(auth.machine_id,request)
        except Exception:
            observed=None
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        def evaluate():
            current=state.get('clients',{}).get(auth.machine_id)
            if _relay_management_identity(current)!=_relay_management_identity(auth.client):
                raise ValueError('relay enrollment changed after authentication')
            records,_=_web_relay_leases_locked(plane)
            lease=records.get(request['lease_id'])
            if (lease is None or lease['scope']['owner_id']!=auth.machine_id
                    or lease['scope']['server_epoch']!=request['server_epoch']
                    or lease['scope']['digest']!=request['scope_digest']):
                raise ValueError('relay lease action scope conflict')
            if preparation and lease.get('replacement')!=link:
                raise ValueError('relay preparation status pair changed')
            preparation_current=False
            if action=='revoke':
                if lease['phase']!='RETIRING':
                    lease={**lease,'phase':'RETIRING'}
                    _web_relay_store_lease(plane,lease)
                current_authority=False
            else:
                try:
                    _review_current_web_relay_scope_locked(plane,auth,lease,state,preparation=preparation)
                    current_authority=not preparation
                    # Never report candidate preparation as public authority.
                    # Reconcile the observer against the exact durable claim.
                    preparation_current=(preparation and 'runtime_claim' in lease
                        and isinstance(observed,dict) and set(observed)=={'lease','ready'}
                        and type(observed['ready']) is bool
                        and _web_relay_runtime_same(lease,observed['lease']))
                except Exception:
                    current_authority=False
            reply={
                'lease_id':lease['lease_id'],'owner_id':auth.machine_id,
                'server_epoch':request['server_epoch'],'scope_digest':request['scope_digest'],
                'expires_at':lease['expires_at'],'phase':lease['phase'],
                'authority_current':current_authority,
                'runtime_claimed':'runtime_claim' in lease,
                'activation':'NOT_ACTIVE'}
            if request['protocol_version']==2:
                ready=[]
                if (current_authority and 'runtime_claim' in lease and observed is not None
                        and _web_relay_runtime_same(lease,observed)):
                    ready=[{'publication_id':r['publication_id'],'generation':r['generation']}
                           for r in sorted(lease['scope']['routes'].values(),
                                           key=lambda r:r['publication_id'])]
                reply.update(protocol_version=2,ingress_state='INGRESS_READY' if ready else 'UNVERIFIED',
                             ready_routes=ready)
            elif preparation:
                ready=[]
                if preparation_current and observed['ready']:
                    ready=[{'publication_id':r['publication_id'],'generation':r['generation']}
                           for r in sorted(lease['scope']['routes'].values(),
                                           key=lambda r:r['publication_id'])]
                reply.update(protocol_version=3,replacement=link,
                    preparation_current=preparation_current,
                    preparation_state='PREPARED' if ready else 'UNVERIFIED',ready_routes=ready)
            return mgmt._with_response_mac(reply,auth)
        if action=='revoke':
            return plane.operate('web-relay-owner-revoke','Owner retired private relay; ports quarantined',evaluate)
        plane.conn.execute('BEGIN')
        try:
            return evaluate()
        finally:
            plane._rollback_open_transaction()


def record_web_relay_runtime_retired(plane,allocator,lease,*,local_absence):
    """Record completed owned runtime teardown, not frontend or policy authority.

    Persist only after exact local child, callback, scheduler, material and
    Direct listener retirement. A cold owner still needs fresh frontend
    and port absence evidence. A crash before this commit stays quarantined.
    """
    import time
    if plane.conn.in_transaction or not callable(local_absence):
        raise ValueError('relay retirement receipt requires supervised teardown')
    with allocator.registry_lock():
        def writer():
            records,_=_web_relay_leases_locked(plane)
            current=records.get(lease['lease_id'])
            if (current!=lease or current['phase']!='RETIRING'
                    or 'runtime_claim' not in current or local_absence(current) is not True):
                raise ValueError('relay retirement receipt conflict')
            if 'retirement_receipt' in current:
                return current
            current={**current,'retirement_receipt':{
                'claim_id':current['runtime_claim']['claim_id'],
                'scope_digest':current['scope']['digest'],
                'material_digest':_web_ingress_digest(current['material_receipt']),
                'direct_digest':_web_ingress_digest(current.get('direct_ingress',{})),
                'retired_at':max(int(time.time()),current['runtime_claim']['claimed_at'])}}
            _web_relay_store_lease(plane,current)
            return current
        return plane.operate('web-relay-runtime-retired','Recorded completed private runtime teardown',writer)


def release_retired_web_relay_lease(plane,allocator,lease,*,supervisor_absence):
    """Reclaim only after trusted supervisor confirms the exact lane is gone.

    The absence callback is internal, never a request boolean. It must confirm
    child/process tree, ingress mapping and session material teardown. After
    crash/restore, uncertainty keeps ports quarantined. A free bind alone is
    not proof of teardown. Pending FQDN policy is unaffected.
    """
    if plane.conn.in_transaction or not callable(supervisor_absence):
        raise ValueError('relay release requires supervised teardown')
    with allocator.registry_lock():
        def writer():
            records,_=_web_relay_leases_locked(plane)
            current=records.get(lease['lease_id'])
            if current!=lease or current['phase']!='RETIRING':
                raise ValueError('relay lease release conflict')
            reverse_archive=None
            for sid,hold in _port_rollback_holds(plane).items():
                recovery=_rollback_publication_recovery(plane,sid,hold)
                publication=_rollback_publication_preparation(plane,sid,hold)
                if (publication is not None and publication["state"] in _LAST_ROUTE_STATES[:2]
                        and current["lease_id"] in publication["review"]["cohort"]):
                    raise ValueError("last-route rollback must commit disabled successor before lease release")
                if (recovery is not None and current["lease_id"] in recovery["native_intent"]["review"]["cohort"]
                        and recovery["state"]!="COLD_RETIRED"
                        or publication is not None and publication["state"]=="SQL_PREPARED_LIVE"
                        and current["lease_id"] in publication["lane_receipts"]
                        and (recovery is None or recovery["state"]!="COLD_RETIRED")):
                    raise ValueError("rollback frontend recovery must prove cold retirement before release")
                if (publication is not None and publication.get("native_intent",{}).get("version")==2
                        and current["lease_id"] in publication["lane_receipts"] and recovery is None):
                    if (publication["state"]!="JOURNAL_CONFIRMED_LIVE"
                            or publication["review"]["lanes"][current["lease_id"]]["action"]!="RETIRE"
                            or "retirement_receipt" not in current):
                        raise ValueError("rollback live release requires exact empty lane retirement")
                    reverse_archive=(hold,publication)
            if any(r.get('replacement',{}).get('predecessor_lease_id')==current['lease_id']
                   for r in records.values()):
                raise ValueError('relay replacement must retire before predecessor release')
            if supervisor_absence(current) is not True:
                raise ValueError('private relay teardown is not confirmed')
            if any(not _direct_ingress_kernel_absent(r['port'],r['inode'])
                    for r in current.get('direct_ingress',{}).values()):
                raise ValueError('retired direct ingress kernel listener remains')
            if not all(_web_relay_port_unoccupied(p) for p in _web_relay_lease_ports(current)):
                raise ValueError('retired relay ports remain occupied')
            if reverse_archive is not None:
                _archive_rollback_empty_lane(plane,*reverse_archive,current)
            if 'replacement' in current:
                if 'promotion_commit' in current and 'promotion_anchor' not in current:
                    # Whole-pair quarantine cannot restore prior admission.
                    prior=records.get(current['replacement']['predecessor_lease_id'])
                    if prior is None or prior['phase']!='RETIRING':
                        raise ValueError('promoted relay pair requires predecessor quarantine')
                # Closing a never-activated candidate consumes its attempt
                # permanently while retaining the predecessor anchor.
                head=_managed_relay_head(plane,current['scope']['owner_id'],
                                         current['scope']['server_epoch'])
                if head is None:
                    raise ValueError('relay replacement release head changed')
                if head['lease_id']==current['lease_id'] and head.get('replacement')==current['replacement']:
                    _managed_relay_store_head(plane,current['scope']['owner_id'],
                                              {**head,'state':'CANCELLED'})
                elif not ('promotion_anchor' in current and head['state']=='CANCELLED'
                        and head['lease_id'] not in records and head.get('replacement') is not None
                        and _web_relay_predecessor_matches(current,head['replacement'])):
                    raise ValueError('relay replacement release head changed')
            plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                               (_WEB_RELAY_LEASE_PREFIX+current['lease_id'],))
            if reverse_archive is not None:
                remaining,_=_web_relay_leases_locked(plane)
                if current["lease_id"] in remaining:
                    raise ValueError("rollback empty lane release readback changed")
            return {'lease_id':current['lease_id'],'state':'RELEASED'}
        return plane.operate('web-relay-release','Released retired private relay ports',writer)


def release_promoted_web_relay_predecessor(plane,allocator,predecessor,successor,*,supervisor_absence):
    """Atomic exact predecessor release and successor anchor persistence.

    Only the existing lifecycle owner may supply the combined absence proof:
    removed SNI, all old cohorts/resources, exact local runtime retirement.
    This writer is not a dispatch operation or an alternative to that proof.
    The live successor's immutable signed material is never rewritten.
    """
    from copy import deepcopy
    import drlink_mgmt_sync as mgmt
    if plane.conn.in_transaction or not callable(supervisor_absence):
        raise ValueError('promoted predecessor release requires supervised teardown')
    with allocator.registry_lock():
        state=allocator.load_registry()
        def writer():
            records,_=_web_relay_leases_locked(plane)
            prior=records.get(predecessor['lease_id'])
            current=records.get(successor['lease_id'])
            if (prior!=predecessor or prior['phase']!='RETIRING'
                    or 'retirement_receipt' not in prior
                    or not _web_relay_runtime_same(current,successor)
                    or 'promotion_commit' not in current or 'promotion_anchor' in current
                    or _web_relay_role(records,prior)!='DRAINING'
                    or _web_relay_role(records,current)!='SERVING'
                    or not _web_relay_predecessor_matches(prior,current['replacement'])):
                raise ValueError('promoted predecessor release pair changed')
            owner=current['scope']['owner_id']
            auth=mgmt.MgmtAuthContext(owner,state['clients'][owner],'',0,allocator=allocator)
            _review_current_web_relay_scope_locked(plane,auth,current,state)
            intent=_validate_web_relay_promotion_intent(current['promotion_intent'],prior,current)
            _validate_web_relay_promotion_commit(current['promotion_commit'],intent)
            if supervisor_absence(prior,current) is not True:
                raise ValueError('promoted predecessor teardown is not confirmed')
            if not all(_web_relay_port_unoccupied(p) for p in _web_relay_lease_ports(prior)):
                raise ValueError('promoted predecessor ports remain occupied')
            anchor={'schema_version':1,
                'predecessor_material':deepcopy(prior['material_receipt']),
                'predecessor_retirement':deepcopy(prior['retirement_receipt']),
                'commit_digest':_web_ingress_digest(current['promotion_commit'])}
            anchor['digest']=_web_ingress_digest(anchor)
            updated={**current,'promotion_anchor':anchor}
            _validate_web_relay_promotion_anchor(updated)
            _web_relay_store_lease(plane,updated)
            plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                               (_WEB_RELAY_LEASE_PREFIX+prior['lease_id'],))
            # Re-read within the transaction: no dangling pair or high-water
            # change is allowed to become visible on commit.
            retained,_=_web_relay_leases_locked(plane)
            if (prior['lease_id'] in retained or retained.get(updated['lease_id'])!=updated
                    or _web_relay_retained_owner(retained,owner)!=updated):
                raise ValueError('promoted predecessor release unconfirmed')
            return updated
        return plane.operate('web-relay-promoted-predecessor-release',
            'Released exact retired predecessor and retained serving anchor',writer)


def recover_web_relay_leases(plane,allocator):
    """Cold supervisor recovery: quarantine all persisted leases before reuse.

    Do not resume saved credentials or infer that a prior child is dead merely
    because the supervisor restarted. Restored old-epoch records also retire.
    Teardown and exact absence confirmation are separate steps.
    """
    if plane.conn.in_transaction:
        raise ValueError('relay recovery requires independent transaction')
    with allocator.registry_lock():
        return _recover_web_relay_leases_locked(plane)


def _recover_web_relay_leases_locked(plane):
    """The caller owns the canonical registry lock; never release a port."""
    if plane.conn.in_transaction:
        raise ValueError('relay recovery requires independent transaction')
    def writer():
        records,_=_web_relay_leases_locked(plane)
        retired=[]
        for lease in records.values():
            lease={**lease,'phase':'RETIRING'}
            _web_relay_store_lease(plane,lease)
            retired.append(lease)
        return retired
    return plane.operate('web-relay-recover','Quarantined recovered private relay leases',writer)




def review_web_relay_control_endpoint(plane,lease,*,config=None):
    """Review a distinct TLS identity for stock FRP over existing single443.

    The Agent connects to the existing control DNS name; only its TLS SNI
    differs. No per-session DNS record, public listener or plaintext fallback.
    This is an endpoint review, not evidence of installed routing.
    Caller owns the authoritative lease snapshot.
    """
    import frp_server_config as server_config
    from frp_infrastructure_ports import web_relay_port_pool
    records,_=_web_relay_leases_locked(plane)
    if not isinstance(lease,dict) or records.get(lease.get('lease_id'))!=lease or lease['phase']!='RESERVED':
        raise ValueError('private relay control endpoint requires exact retained lease')
    import time
    if not lease['created_at']<=int(time.time())<web_relay_operational_deadline(lease):
        raise ValueError('private relay control endpoint lease expired')
    if config is None:
        config=server_config.load_config(Path(plane.root or '/')/'etc/drlink/config.json')
    if normalize_deployment_mode(config.get('deployment_mode'))!='single443':
        raise ValueError('Direct control topology cannot multiplex private relay without reviewed migration')
    host=_web_ingress_name(server_config.control_host(config))
    port=config.get('frp_control_public_port',DEFAULT_FRONTEND_PORT)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError('invalid existing public control port')
    pool=web_relay_port_pool(config)
    if not pool or not set(_web_relay_scope_ports(lease['scope']))<=pool:
        raise ValueError('relay control endpoint requires configured private pool')
    # Do not add a transient alias to the global pending-plan digest: issuing
    # another lease must not by itself invalidate every reviewed route.
    name=_web_ingress_name('drlink-relay-'+lease['lease_id']+'.'+host)
    reserved=web_ingress_reserved_hosts(plane,config=config)
    reserved.update(str(row[0]).lower() for row in plane.conn.execute(
        "SELECT public_hostname FROM published_services WHERE released=0 AND public_hostname IS NOT NULL"))
    if name in reserved:
        raise ValueError('relay control SNI conflicts with an existing authority')
    scope=lease['scope']
    review={'schema_version':1,'activation':'NOT_ACTIVE','deployment_mode':'single443',
            'lease_id':lease['lease_id'],'owner_id':scope['owner_id'],
            'server_epoch':scope['server_epoch'],'scope_digest':scope['digest'],
            'control_host':host,'control_port':port,'control_tls_name':name,
            'private_port':scope['control_port']}
    if 'replacement' in lease:
        from copy import deepcopy
        review['replacement']=deepcopy(lease['replacement'])
    review['digest']=_web_ingress_digest(review)
    return review


def web_relay_serving_anchor_projection(lease):
    """Project only the immutable, non-secret settled ledger evidence.

    A projection is render/recovery input, not authorization to start a
    child, publish a route, or admit a connection. The lifecycle owner
    must still establish current durable lease and native generation proof.
    """
    from copy import deepcopy
    _validate_web_relay_promotion_anchor(lease)
    return deepcopy({k:lease[k] for k in (
        'created_at','replacement','runtime_claim','material_receipt',
        'promotion_intent','promotion_commit','promotion_anchor')})


def _validate_web_relay_committed_selection(selection):
    """Immutable committed selection; deliberately not a retirement receipt."""
    fields={'created_at','replacement','runtime_claim','material_receipt',
            'promotion_intent','promotion_commit','predecessor_material'}
    if not isinstance(selection,dict) or set(selection)!=fields:
        raise ValueError('invalid committed relay selection')
    link=_validate_web_relay_replacement(selection['replacement'])
    intent=_validate_web_relay_promotion_intent_shape(selection['promotion_intent'])
    _validate_web_relay_promotion_commit(selection['promotion_commit'],intent)
    claim=selection['runtime_claim']
    material=selection['material_receipt']
    prior_material=selection['predecessor_material']
    material_fields={'csr_sha256','agent_certificate_sha256','server_certificate_sha256',
                     'issued_at','control_review'}
    if (not _valid_web_relay_runtime_claim(claim)
            or claim['claim_id']!=intent['candidate_claim_id']
            or not isinstance(material,dict) or set(material)!=material_fields
            or not isinstance(prior_material,dict) or set(prior_material)!=material_fields
            or _web_ingress_digest(material)!=intent['candidate_material_digest']
            or _web_ingress_digest(prior_material)!=intent['predecessor_material_digest']
            or type(selection['created_at']) is not int
            or type(material['issued_at']) is not int or type(claim['claimed_at']) is not int
            or not selection['created_at']<=material['issued_at']<=claim['claimed_at']):
        raise ValueError('committed relay selection material changed')
    prior=prior_material['control_review']
    current=material['control_review']
    if (not isinstance(prior,dict) or not isinstance(current,dict)
            or prior.get('lease_id')!=link['predecessor_lease_id']
            or prior.get('scope_digest')!=link['predecessor_scope_digest']
            or current.get('replacement')!=link
            or current.get('lease_id')==prior.get('lease_id')
            or current.get('scope_digest')==prior.get('scope_digest')
            or any(prior.get(k)!=current.get(k) for k in
                   ('owner_id','server_epoch','control_host','control_port'))
            or prior.get('private_port')==current.get('private_port')
            or 'replacement' in prior and prior['replacement']['attempt']!=link['predecessor_attempt']):
        raise ValueError('committed relay selection predecessor changed')
    for review in (prior,current):
        validate_web_relay_control_routes([review],public_host=current['control_host'],
            frontend_port=current['control_port'],retained_replacement=review.get('replacement'))
    return prior,current


def web_relay_committed_control_projection(records,successor):
    """Derive a stable selection from the existing validated ledger snapshot.

    The caller must own the registry/supervisor locks and reobserve runtime
    authority. This projection stays byte-identical when the predecessor is
    independently retired. It is neither an admission nor a port-free proof.
    """
    from copy import deepcopy
    current=records.get(successor['lease_id'])
    if (current!=successor or 'promotion_commit' not in current
            or _web_relay_role(records,current)!='SERVING'
            or current['phase']=='RETIRING'):
        raise ValueError('committed relay selection is not current')
    if 'promotion_anchor' in current:
        _validate_web_relay_promotion_anchor(current)
        predecessor_material=current['promotion_anchor']['predecessor_material']
    else:
        prior=records.get(current['replacement']['predecessor_lease_id'])
        if (not _web_relay_predecessor_matches(prior,current['replacement'])
                or _web_relay_role(records,prior)!='DRAINING'):
            raise ValueError('committed relay selection pair unavailable')
        _validate_web_relay_promotion_intent(current['promotion_intent'],prior,current)
        predecessor_material=prior['material_receipt']
    projection=deepcopy({k:current[k] for k in (
        'created_at','replacement','runtime_claim','material_receipt',
        'promotion_intent','promotion_commit')})
    projection['predecessor_material']=deepcopy(predecessor_material)
    _validate_web_relay_committed_selection(projection)
    return projection


def web_relay_committed_removal_reviews(previous,current,*,previous_anchors=None,
                                        current_anchors=None,selection):
    """Exact one-control removal after durable promotion, without inventing retirement."""
    try:
        prior,candidate=_validate_web_relay_committed_selection(selection)
        if (prior not in previous or candidate not in previous
                or current!=[r for r in previous if r!=prior]
                or len(current)!=len(previous)-1):
            return False
        before=web_relay_serving_control_reviews(previous,serving_anchors=previous_anchors)
        after=web_relay_serving_control_reviews(current,serving_anchors=current_anchors)
        owner=candidate['owner_id']
        if before.get(owner)!=prior:
            return False
        expected=[a for a in previous_anchors or []
                  if a['material_receipt']['control_review']['owner_id']!=owner]+[selection]
        expected.sort(key=lambda a:a['material_receipt']['control_review']['lease_id'])
        return current_anchors==expected and after=={**before,owner:candidate}
    except (ValueError,KeyError,TypeError):
        return False


def _web_relay_reviewed_anchors(reviews,anchors):
    """Bounded exact selection context; no recursive historical lease chain."""
    if anchors is None:
        return {}
    if not isinstance(anchors,(tuple,list)) or len(anchors)>len(reviews):
        raise ValueError('invalid settled relay anchor collection')
    result={}
    fields={'created_at','replacement','runtime_claim','material_receipt',
            'promotion_intent','promotion_commit','promotion_anchor'}
    for anchor in anchors:
        if not isinstance(anchor,dict):
            raise ValueError('invalid relay selection projection')
        if set(anchor)==fields:
            _validate_web_relay_promotion_anchor(anchor)
        elif set(anchor)==fields-{'promotion_anchor'}|{'predecessor_material'}:
            _validate_web_relay_committed_selection(anchor)
        else:
            raise ValueError('invalid relay selection projection')
        current=anchor['material_receipt']['control_review']
        link=anchor['replacement']
        claim=anchor['runtime_claim']
        if (type(anchor['created_at']) is not int
                or not _valid_web_relay_runtime_claim(claim)
                or not anchor['created_at']<=anchor['material_receipt']['issued_at']<=claim['claimed_at']
                or current not in reviews or current.get('replacement')!=link
                or current['owner_id'] in result
                or any(r['lease_id']==link['predecessor_lease_id'] for r in reviews)):
            raise ValueError('settled relay anchor is not an exact retained control review')
        result[current['owner_id']]=current
    return result


def web_relay_serving_control_reviews(reviews,*,retained_replacement=None,serving_anchors=None):
    """Select serving predecessor only in an exact linked control pair.

    A candidate review authorizes a control mapping, never a Web binding.
    The isolated singleton exception is for the lease ledger's own receipt
    validation only. Rendering must supply the actual predecessor review.
    """
    if retained_replacement is not None and serving_anchors is not None:
        raise ValueError('receipt validation cannot select settled relay anchors')
    anchors=_web_relay_reviewed_anchors(reviews,serving_anchors)
    groups={}
    for review in reviews:
        groups.setdefault(review['owner_id'],[]).append(review)
    serving={}
    pairs=0
    for owner,group in groups.items():
        anchor=anchors.get(owner)
        linked=[r for r in group if 'replacement' in r and r!=anchor]
        if anchor is not None and len(group)==1:
            serving[owner]=anchor
            continue
        if not linked:
            if len(group)!=1:
                raise ValueError('private relay control owner collision')
            serving[owner]=group[0]
            continue
        if len(linked)!=1:
            raise ValueError('private relay control replacement collision')
        candidate=linked[0]
        link=_validate_web_relay_replacement(candidate['replacement'])
        if (candidate['lease_id']==link['predecessor_lease_id']
                or candidate['scope_digest']==link['predecessor_scope_digest']):
            raise ValueError('private relay control replacement identity collision')
        if len(group)==1 and retained_replacement==link:
            serving[owner]=candidate
            continue
        if len(group)!=2 or retained_replacement is not None:
            raise ValueError('private relay control predecessor unavailable')
        prior=next(r for r in group if r is not candidate)
        if (prior['lease_id']!=link['predecessor_lease_id']
                or 'replacement' in prior and (prior!=anchor
                    or prior['replacement']['attempt']!=link['predecessor_attempt'])
                or prior['scope_digest']!=link['predecessor_scope_digest']
                or prior['server_epoch']!=candidate['server_epoch']
                or prior['control_host']!=candidate['control_host']
                or prior['control_port']!=candidate['control_port']
                or prior['private_port']==candidate['private_port']):
            raise ValueError('private relay control replacement binding changed')
        pairs+=1
        if pairs>1:
            raise ValueError('only one control replacement may be prepared')
        serving[owner]=prior
    return serving


def web_relay_control_successor_reviews(previous,current,*,serving_anchors=None):
    """Same serving reviews, with at most one exact linked control addition/removal."""
    try:
        before=web_relay_serving_control_reviews(previous,serving_anchors=serving_anchors)
        after=web_relay_serving_control_reviews(current,serving_anchors=serving_anchors)
        if previous==current:
            return before==after
        if before!=after:
            return False
        a={r['lease_id']:r for r in previous}
        b={r['lease_id']:r for r in current}
        if len(a)!=len(previous) or len(b)!=len(current):
            return False
        if any(a[k]!=b[k] for k in a.keys()&b.keys()):
            return False
        delta=[r for k,r in a.items() if k not in b]+[r for k,r in b.items() if k not in a]
        return len(delta)==1 and 'replacement' in delta[0]
    except (ValueError,KeyError,TypeError):
        return False


def validate_web_relay_control_routes(reviews,*,public_host,frontend_port,reserved_ports=(),reserved_hosts=(),retained_replacement=None,serving_anchors=None):
    """Pure frontend input validator; never discover or activate routes.

    A trusted lifecycle must re-review exact live claims and child ownership
    before passing this internal projection. An ordinary user SNI map cannot
    use the private control route input as an activation authority.
    """
    if reviews is None:
        return {}
    if not isinstance(reviews,(list,tuple)) or len(reviews)>256:
        raise ValueError('invalid private relay control review collection')
    host=_web_ingress_name(public_host)
    fields={'schema_version','activation','deployment_mode','lease_id','owner_id',
            'server_epoch','scope_digest','control_host','control_port','control_tls_name','private_port','digest'}
    used_names={str(h).lower() for h in reserved_hosts if h}|{host}
    used_ports=set(reserved_ports)|{frontend_port}
    routes={}
    for r in reviews:
        if (not isinstance(r,dict) or set(r)-{'replacement'}!=fields
                or type(r['schema_version']) is not int or r['schema_version']!=1
                or r['activation']!='NOT_ACTIVE' or r['deployment_mode']!='single443'
                or r['digest']!=_web_ingress_digest({k:v for k,v in r.items() if k!='digest'})
                or not isinstance(r['lease_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',r['lease_id'])
                or not isinstance(r['owner_id'],str) or not re.fullmatch(r'[0-9a-f]{32}',r['owner_id'])
                or not isinstance(r['server_epoch'],str) or not r['server_epoch']
                or not isinstance(r['scope_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',r['scope_digest'])
                or r['control_host']!=host or type(r['control_port']) is not int or r['control_port']!=frontend_port
                or r['control_tls_name']!='drlink-relay-'+r['lease_id']+'.'+host
                or _web_ingress_name(r['control_tls_name'])!=r['control_tls_name']
                or r['control_tls_name'] in used_names
                or type(r['private_port']) is not int or not 1024<r['private_port']<=65535
                or r['private_port'] in used_ports):
            raise ValueError('private relay control review or route collision')
        used_names.add(r['control_tls_name'])
        used_ports.add(r['private_port'])
        routes[r['control_tls_name']]=r['private_port']
    web_relay_serving_control_reviews(reviews,retained_replacement=retained_replacement,serving_anchors=serving_anchors)
    return routes


def _web_relay_csr_subject(owner_id,lease_id):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    if (not isinstance(owner_id,str) or not re.fullmatch(r'[0-9a-f]{32}',owner_id)
            or not isinstance(lease_id,str) or not re.fullmatch(r'[0-9a-f]{32}',lease_id)):
        raise ValueError('invalid relay certificate subject')
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,owner_id+'-'+lease_id[:16])])


def _web_relay_public_key_bytes(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)


def _web_relay_read_csr(csr_pem,owner_id,lease_id):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    if not isinstance(csr_pem,str) or not 0<len(csr_pem)<=4096:
        raise ValueError('invalid relay CSR size')
    try:
        csr=x509.load_pem_x509_csr(csr_pem.encode('ascii'))
        key=csr.public_key()
        if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
                or not csr.is_signature_valid or csr.subject!=_web_relay_csr_subject(owner_id,lease_id)
                or len(csr.extensions)!=0):
            raise ValueError('relay CSR identity or proof of possession mismatch')
        return csr
    except (ValueError,TypeError,UnicodeError) as exc:
        raise ValueError('invalid scoped relay CSR') from exc


def new_web_relay_agent_csr(owner_id,lease_id):
    """Return an ephemeral local private key and the CSR, never a key in a request."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key=ec.generate_private_key(ec.SECP256R1())
    csr=x509.CertificateSigningRequestBuilder().subject_name(
        _web_relay_csr_subject(owner_id,lease_id)).sign(key,hashes.SHA256())
    return key,csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


def _web_relay_tls_name(name):
    from cryptography import x509
    from frp_hostname import normalize_public_hostname
    if not isinstance(name,str) or not name:
        raise ValueError('missing reviewed relay TLS identity')
    try:
        address=ipaddress.ip_address(name)
    except ValueError:
        if normalize_public_hostname(name)!=name:
            raise ValueError('relay TLS identity must be canonical DNS or IP')
        return x509.DNSName(name)
    if str(address)!=name:
        raise ValueError('relay TLS address must be canonical')
    return x509.IPAddress(address)


def _build_web_relay_session_material(lease,csr,*,control_tls_name,now):
    """One lease, two exclusive trust roots, no persisted CA signing keys.

    Caller must own the reviewed lease transaction. Nothing is written to
    disk or installed in system trust. Never use the enrollment/MCP CA.
    """
    import secrets
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    scope=lease['scope']
    end=datetime.fromtimestamp(lease['expires_at'],timezone.utc)
    start=datetime.fromtimestamp(now,timezone.utc)-timedelta(seconds=30)
    if not lease['created_at']<=now<web_relay_operational_deadline(lease) or web_relay_operational_deadline(lease)-now<60:
        raise ValueError('relay lease no longer permits material issuance')
    identity=_web_relay_tls_name(control_tls_name)
    def cert_base(subject,issuer,key):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(key).serial_number(x509.random_serial_number())
                .not_valid_before(start).not_valid_after(end))
    def authority(role):
        key=ec.generate_private_key(ec.SECP256R1())
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
            'DRLink relay '+role+' '+lease['lease_id'])])
        cert=(cert_base(subject,subject,key.public_key())
              .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
              .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True)
              .sign(key,hashes.SHA256()))
        return key,cert
    def leaf(subject,key,issuer,ca_key,eku,san=None):
        builder=(cert_base(subject,issuer.subject,key)
                 .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
                 .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),critical=True)
                 .add_extension(x509.ExtendedKeyUsage([eku]),critical=True))
        if san is not None:
            builder=builder.add_extension(x509.SubjectAlternativeName([san]),critical=False)
        return builder.sign(ca_key,hashes.SHA256())
    agent_ca_key,agent_ca=authority('client')
    server_ca_key,server_ca=authority('server')
    server_key=ec.generate_private_key(ec.SECP256R1())
    server_cert=leaf(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,control_tls_name[:64])]),
                     server_key.public_key(),server_ca,server_ca_key,ExtendedKeyUsageOID.SERVER_AUTH,identity)
    agent_cert=leaf(csr.subject,csr.public_key(),agent_ca,agent_ca_key,ExtendedKeyUsageOID.CLIENT_AUTH)
    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode('ascii')
    token=secrets.token_hex(32)
    server={'token':token,'certificate':pem(server_cert),
            'private_key':server_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode('ascii'),
            'peer_ca':pem(agent_ca),'inventory_password':secrets.token_hex(32),
            'callback_path':'/'+secrets.token_hex(24)}
    agent={'protocol_version':1,'lease_id':lease['lease_id'],'owner_id':scope['owner_id'],
           'server_epoch':scope['server_epoch'],'scope_digest':scope['digest'],
           'expires_at':lease['expires_at'],'control_tls_name':control_tls_name,
           'token':token,'certificate':pem(agent_cert),'peer_ca':pem(server_ca),
           'certificate_issuer':pem(agent_ca)}
    receipt={'csr_sha256':hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest(),
             'agent_certificate_sha256':agent_cert.fingerprint(hashes.SHA256()).hex(),
             'server_certificate_sha256':server_cert.fingerprint(hashes.SHA256()).hex(),
             'issued_at':now}
    return server,agent,receipt


def validate_web_relay_agent_material(key,response,*,owner_id,lease_id,server_epoch,scope_digest,
                                      control_tls_name,now,replacement=None):
    """Validate an already authenticated management reply before local staging.

    The caller must verify the exact management response MAC and request nonce
    over verified HTTPS first. This is not a substitute for that authority.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    fields={'protocol_version','lease_id','owner_id','server_epoch','scope_digest',
            'expires_at','control_tls_name','token','certificate','peer_ca','certificate_issuer'}
    version=1
    if replacement is not None:
        replacement=_validate_web_relay_replacement(replacement)
        if (lease_id==replacement['predecessor_lease_id']
                or scope_digest==replacement['predecessor_scope_digest']):
            raise ValueError('relay material replacement identity collision')
        version=2
        fields.add('replacement')
    if (not isinstance(response,dict) or set(response)-{'connection'}!=fields
            or type(response['protocol_version']) is not int or response['protocol_version']!=version
            or replacement is not None and (response.get('replacement')!=replacement or 'connection' not in response)
            or any(response[k]!=v for k,v in {'owner_id':owner_id,'lease_id':lease_id,
                'server_epoch':server_epoch,'scope_digest':scope_digest,
                'control_tls_name':control_tls_name}.items())
            or type(response['expires_at']) is not int or not now<response['expires_at']<=now+3600
            or not isinstance(response['token'],str) or not re.fullmatch(r'[0-9a-f]{64}',response['token'])):
        raise ValueError('relay material response scope mismatch')
    _web_relay_tls_name(control_tls_name)
    def cert(name):
        value=response[name]
        if not isinstance(value,str) or not 0<len(value)<=8192 or value.count('-----BEGIN CERTIFICATE-----')!=1:
            raise ValueError('invalid relay certificate material')
        return x509.load_pem_x509_certificate(value.encode('ascii'))
    leaf,issuer,peer=cert('certificate'),cert('certificate_issuer'),cert('peer_ca')
    def check_ca(ca):
        pub=ca.public_key()
        constraints=ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage=ca.extensions.get_extension_for_class(x509.KeyUsage).value
        if (not isinstance(pub,ec.EllipticCurvePublicKey) or not isinstance(pub.curve,ec.SECP256R1)
                or ca.subject!=ca.issuer or not constraints.ca or constraints.path_length!=0
                or not usage.key_cert_sign):
            raise ValueError('invalid exclusive relay trust root')
        pub.verify(ca.signature,ca.tbs_certificate_bytes,ec.ECDSA(ca.signature_hash_algorithm))
    def timestamp(cert,name):
        from datetime import timezone
        value=getattr(cert,name+'_utc',None)
        if value is None:
            value=getattr(cert,name).replace(tzinfo=timezone.utc)
        return int(value.timestamp())
    for item in (leaf,issuer,peer):
        if not timestamp(item,'not_valid_before')<=now<timestamp(item,'not_valid_after')==response['expires_at']:
            raise ValueError('relay certificate validity differs from lease')
    check_ca(issuer)
    check_ca(peer)
    if _web_relay_public_key_bytes(issuer.public_key())==_web_relay_public_key_bytes(peer.public_key()):
        raise ValueError('relay peer trust roots must be exclusive')
    if (leaf.subject!=_web_relay_csr_subject(owner_id,lease_id) or leaf.issuer!=issuer.subject
            or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)!=[ExtendedKeyUsageOID.CLIENT_AUTH]
            or _web_relay_public_key_bytes(leaf.public_key())!=_web_relay_public_key_bytes(key.public_key())):
        raise ValueError('relay client certificate is not bound to local key')
    issuer.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,ec.ECDSA(leaf.signature_hash_algorithm))
    result={'token':response['token'],'certificate':response['certificate'],
            'peer_ca':response['peer_ca'],'private_key':key}
    if 'connection' in response:
        connection=validate_web_relay_agent_connection(response['connection'])
        if connection['control_tls_name']!=control_tls_name:
            raise ValueError('relay control identity differs from certificate review')
        result['connection']=connection
    return result



_WEB_RELAY_MATERIAL_PATH = '/v1/web-relay/material'


def _review_current_web_relay_scope_locked(plane,auth,lease,state,*,preparation=False,draining=False):
    import time
    scope=lease['scope']
    records,_=_web_relay_leases_locked(plane)
    expected='PREPARING' if preparation else 'DRAINING' if draining else 'SERVING'
    if (preparation and draining or lease['phase']!='RESERVED'
            or records.get(lease['lease_id'])!=lease or _web_relay_role(records,lease)!=expected
            or scope['owner_id']!=auth.machine_id
            or not lease['created_at']<=int(time.time())<web_relay_operational_deadline(lease)):
        raise ValueError('relay lease is not current')
    if draining:
        current=_web_relay_retained_owner(records,scope['owner_id'])
        if (current is None or current['phase']!='RESERVED'
                or not current['created_at']<=int(time.time())<web_relay_operational_deadline(current)):
            raise ValueError('relay drain successor is not current')
    if preparation:
        link=lease['replacement']
        prior=records.get(link['predecessor_lease_id'])
        if records.get(lease['lease_id'])!=lease or not _web_relay_predecessor_matches(prior,link):
            raise ValueError('relay preparation pair changed')
        _review_current_web_relay_scope_locked(plane,auth,prior,state)
    from frp_infrastructure_ports import web_relay_port_pool
    from frp_server_config import load_config
    configured=web_relay_port_pool(load_config(Path(plane.root or '/')/'etc/drlink/config.json'))
    if configured or Path(plane.root or '/').resolve()==Path('/'):
        if not set(_web_relay_scope_ports(scope))<=configured:
            raise ValueError('relay lease ports no longer belong to configured pool')
    plan=plan_pending_web_ingress(plane)
    bindings=_web_relay_publication_bindings(lease)
    reviewed=_review_web_relay_scope_locked(plane,auth,plan,state=state,relay_bindings=bindings,
        control_port=scope['control_port'],callback_port=scope['callback_port'],
        inventory_port=scope['inventory_port'])
    if reviewed!=_web_relay_effective_scope(lease):
        raise ValueError('relay lease authority changed')
    control_review=lease.get('material_receipt',{}).get('control_review')
    if control_review is not None and review_web_relay_control_endpoint(plane,lease)!=control_review:
        raise ValueError('relay shared control endpoint changed')


def issue_authenticated_web_relay_material(plane,verifier,headers,raw,*,control_tls_name=None,control_endpoint=None,isolated_control=False,shared_control=False,owned_predecessor=None):
    """Internal lifecycle entry; no installed listener or API registration.

    A future qualified supervisor supplies the Server-owned TLS identity and
    stages the returned private Server material before allowing delivery over
    authenticated HTTPS. The one-shot receipt commits before material leaves
    this transaction. Lost delivery requires retiring the lane, never reissue.
    """
    import time
    import drlink_mgmt_sync as mgmt
    import frp_mgmt_auth as identity
    if not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or plane.conn.in_transaction:
        raise ValueError('relay material requires enrolled management verifier and owned transaction')
    if not isinstance(raw,bytes) or not 0<len(raw)<=8192:
        raise ValueError('invalid relay material request size')
    request=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
    fields={'protocol_version','lease_id','server_epoch','scope_digest','csr_pem'}
    if shared_control:
        fields.add('control_review_digest')
    version=request.get('protocol_version') if isinstance(request,dict) else None
    preparation=version==2
    link=None
    if preparation:
        if not shared_control or not callable(owned_predecessor):
            raise ValueError('relay material preparation requires native owner')
        fields.add('replacement')
        link=_validate_web_relay_replacement(request.get('replacement'))
    if (not isinstance(request,dict) or set(request)!=fields
            or type(version) is not int or version not in (1,2)
            or not isinstance(request['lease_id'],str)
            or not re.fullmatch(r'[0-9a-f]{32}',request['lease_id'])
            or not isinstance(request['scope_digest'],str)
            or not re.fullmatch(r'[0-9a-f]{64}',request['scope_digest'])
            or not isinstance(request['server_epoch'],str)):
        raise ValueError('invalid relay material request')
    if isolated_control:
        if Path(plane.root or '/').resolve()==Path('/') or control_endpoint is not None or control_tls_name!='127.0.0.1':
            raise ValueError('isolated relay endpoint requires private native fixture root')
    if shared_control:
        if isolated_control or control_endpoint is not None or control_tls_name is not None:
            raise ValueError('shared relay control identity must derive from Server authority')
    else:
        _web_relay_tls_name(control_tls_name)
    auth=mgmt._authenticate_mgmt_api(verifier,headers,raw,op=identity.MGMT_OP_WEB_RELAY_MATERIAL,
                                      method='POST',path=_WEB_RELAY_MATERIAL_PATH)
    mgmt._require_managed_host(plane,auth.machine_id)
    csr=_web_relay_read_csr(request['csr_pem'],auth.machine_id,request['lease_id'])
    mgmt._commit_auth_nonce(verifier,auth)
    prior=None
    if preparation:
        prior=owned_predecessor(auth.machine_id,link)
        if (not _web_relay_predecessor_matches(prior,link)
                or prior['scope']['owner_id']!=auth.machine_id):
            raise ValueError('relay material predecessor proof unavailable')
    with auth.allocator.registry_lock():
        state=auth.allocator.load_registry()
        def writer():
            records,_=_web_relay_leases_locked(plane)
            lease=records.get(request['lease_id'])
            if (not lease or lease['scope']['owner_id']!=auth.machine_id
                    or lease['scope']['server_epoch']!=request['server_epoch']
                    or lease['scope']['digest']!=request['scope_digest']):
                raise ValueError('relay material lease conflict')
            if preparation and (lease.get('replacement')!=link
                    or not _web_relay_runtime_same(records.get(link['predecessor_lease_id']),prior)):
                raise ValueError('relay material preparation pair changed')
            _review_current_web_relay_scope_locked(plane,auth,lease,state,preparation=preparation)
            if 'material_receipt' in lease:
                raise ValueError('relay material already issued; retire lease before reprovisioning')
            review=review_web_relay_control_endpoint(plane,lease) if shared_control else None
            if review is not None and request['control_review_digest']!=review['digest']:
                raise ValueError('shared relay control review changed since reservation')
            tls_name=review['control_tls_name'] if review else control_tls_name
            server,agent,receipt=_build_web_relay_session_material(lease,csr,
                control_tls_name=tls_name,now=int(time.time()))
            if review:
                receipt['control_review']=review
                endpoint={'host':review['control_host'],'port':review['control_port']}
            else:
                endpoint=({'host':'127.0.0.1','port':lease['scope']['control_port']}
                          if isolated_control else control_endpoint)
            if endpoint is not None:
                if not isinstance(endpoint,dict) or set(endpoint)!={'host','port'}:
                    raise ValueError('invalid reviewed relay control endpoint')
                agent['connection']=web_relay_agent_connection(lease['scope'],
                    control_host=endpoint['host'],control_public_port=endpoint['port'],
                    control_tls_name=tls_name)
            if preparation:
                # Bind both managed attempts into the signed material reply,
                # not just the independently allocated candidate lease.
                agent.update(protocol_version=2,replacement=link)
            lease={**lease,'material_receipt':receipt}
            _web_relay_store_lease(plane,lease)
            # Keep secret objects in this return value only. operate's audit
            # records its fixed summary and never the returned material.
            return {'lease':lease,'server_material':server,
                    'agent_response':mgmt._with_response_mac(agent,auth)}
        return plane.operate('web-relay-material','Issued exclusive relay material; not active',writer)



class PrivateRelayMaterialDirectory:
    """Explicit owner-only POSIX resources; no recursive/finalizer deletion.

    The owner must prove child retirement before calling cleanup. A replaced
    file, unknown entry or incomplete write retains the directory for recovery.
    """
    _names=frozenset(('token','session.crt','session.key','peer-ca.crt','frpc.toml','frps.toml'))

    def __init__(self,workspace):
        import tempfile
        from frp_control_locks import fsync_dir
        self.base=Path(workspace)
        self.base_identity=self._directory_identity(self.base)
        self.name=tempfile.mkdtemp(prefix='relay-',dir=self.base)
        self.path=Path(self.name)
        self.identity=self._directory_identity(self.path)
        self.files={}
        self.removed=False
        if not fsync_dir(self.base):
            raise ValueError('relay material directory durability unavailable')

    @staticmethod
    def _directory_identity(path):
        info=path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o700 or path.resolve(strict=True)!=path):
            raise ValueError('relay material directory identity unavailable')
        return info.st_dev,info.st_ino

    def _check_directory(self):
        if (self._directory_identity(self.base)!=self.base_identity
                or self._directory_identity(self.path)!=self.identity):
            raise ValueError('relay material directory replaced')

    def write_file(self,name,payload):
        from frp_control_locks import fsync_dir
        if name not in self._names or name in self.files or not isinstance(payload,bytes) or len(payload)>1024*1024:
            raise ValueError('invalid relay material write')
        self._check_directory()
        path=self.path/name
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            info=os.fstat(stream.fileno())
        self.files[name]=(info.st_dev,info.st_ino,hashlib.sha256(payload).hexdigest())
        if not fsync_dir(self.path):
            raise ValueError('relay material durability unavailable')
        return str(path)

    def _check_file(self,name):
        fd=os.open(self.path/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                    or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1
                    or info.st_size>1024*1024):
                raise ValueError('relay material file ownership changed')
            value=stream.read(1024*1024+1)
            after=os.fstat(stream.fileno())
        if ((info.st_dev,info.st_ino,hashlib.sha256(value).hexdigest())!=self.files[name]
                or (after.st_size,after.st_mtime_ns)!=(info.st_size,info.st_mtime_ns)):
            raise ValueError('relay material file replaced or modified')

    def cleanup(self):
        from frp_control_locks import fsync_dir
        if self._directory_identity(self.base)!=self.base_identity:
            raise ValueError('relay material workspace replaced')
        if not self.removed:
            self._check_directory()
            if {entry.name for entry in self.path.iterdir()}!=set(self.files):
                raise ValueError('unknown or missing relay material entry')
            # Validate the complete set before deleting any object.
            for name in self.files:
                self._check_file(name)
            for name in list(self.files):
                self._check_file(name)
                (self.path/name).unlink()
                del self.files[name]
            if not fsync_dir(self.path):
                raise ValueError('relay material retirement durability unavailable')
            self.path.rmdir()
            self.removed=True
        if lstat_if_present(self.path) is not None:
            raise ValueError('relay material path remains')
        if not fsync_dir(self.base):
            raise ValueError('relay material retirement durability unavailable')


def stage_private_web_relay_material(workspace,material,*,expected_certificate_sha256):
    """Stage validated material in a supervisor-owned ephemeral POSIX directory.

    This helper does not start FRP, add trust roots to the OS, or choose a
    runtime location. The qualified supervisor supplies an existing private
    runtime workspace outside backup/support trees, retains the returned
    directory handle for the entire child lifetime, and retires the lease
    before cleanup. On Windows a native ACL-owned staging path is required;
    never fall back to a potentially world-readable POSIX emulation.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    if os.name!='posix':
        raise ValueError('native private relay material staging requires POSIX permissions')
    base=Path(workspace)
    if not base.is_absolute() or base.resolve(strict=True)!=base:
        raise ValueError('relay staging workspace must be an exact absolute private directory')
    info=base.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700:
        raise ValueError('relay staging workspace must be owner-only')
    required={'token','certificate','private_key','peer_ca'}
    if (not isinstance(material,dict) or not required<=set(material)
            or set(material)-required-{'inventory_password','callback_path'}
            or not isinstance(material['token'],str)
            or not re.fullmatch(r'[0-9a-f]{64}',material['token'])
            or not isinstance(expected_certificate_sha256,str)
            or not re.fullmatch(r'[0-9a-f]{64}',expected_certificate_sha256)):
        raise ValueError('invalid private relay staging material')
    cert=x509.load_pem_x509_certificate(material['certificate'].encode('ascii'))
    if cert.fingerprint(hashes.SHA256()).hex()!=expected_certificate_sha256:
        raise ValueError('relay staging certificate differs from reviewed receipt')
    key=material['private_key']
    if isinstance(key,str):
        key=serialization.load_pem_private_key(key.encode('ascii'),password=None)
    if (not isinstance(key,ec.EllipticCurvePrivateKey) or not isinstance(key.curve,ec.SECP256R1)
            or _web_relay_public_key_bytes(key.public_key())!=_web_relay_public_key_bytes(cert.public_key())):
        raise ValueError('relay staging certificate and private key mismatch')
    ca=x509.load_pem_x509_certificate(material['peer_ca'].encode('ascii'))
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('relay staging peer trust root is not a CA')
    payloads={'token':material['token'].encode('ascii'),
              'certificate':cert.public_bytes(serialization.Encoding.PEM),
              'private_key':key.private_bytes(serialization.Encoding.PEM,
                 serialization.PrivateFormat.PKCS8,serialization.NoEncryption()),
              'peer_ca':ca.public_bytes(serialization.Encoding.PEM)}
    names={'token':'token','certificate':'session.crt','private_key':'session.key','peer_ca':'peer-ca.crt'}
    directory=PrivateRelayMaterialDirectory(base)
    try:
        paths={field:directory.write_file(names[field],payload)
               for field,payload in payloads.items()}
        return directory,paths
    except BaseException:
        directory.cleanup()
        raise


def _web_relay_material_paths(m):
    required={'token','certificate','private_key','peer_ca'}
    if not isinstance(m,dict) or set(m)!=required:
        raise ValueError('relay session TLS/token material incomplete')
    result={}
    for k,v in m.items():
        if (not isinstance(v,str) or not (v.startswith('/') or re.match(r'^[A-Za-z]:[\\/]',v))
                or any(ord(c)<32 or ord(c)==127 for c in v)
                or '..' in re.split(r'[\\/]',v)):
            raise ValueError('invalid absolute relay session material path')
        result[k]=v
    if len(set(result.values()))!=len(required):
        raise ValueError('relay session material paths overlap')
    return result

def _web_relay_auth_tls(m):
    q=json.dumps
    return ['auth.method = "token"',
            'auth.tokenSource.type = "file"',
            'auth.tokenSource.file.path = '+q(m['token']),
            'auth.additionalScopes = ["HeartBeats", "NewWorkConns"]',
            'transport.tls.certFile = '+q(m['certificate']),
            'transport.tls.keyFile = '+q(m['private_key']),
            'transport.tls.trustedCaFile = '+q(m['peer_ca'])]

def render_web_relay_server_config(scope, *, server_material,callback_path,inventory_password):
    """Render the private Server lane without Agent paths or secrets."""
    _validate_web_relay_scope(scope)
    if not isinstance(callback_path,str) or not re.fullmatch(r'/[a-zA-Z0-9_-]{16,128}',callback_path):
        raise ValueError('relay callback path must be scoped')
    if not isinstance(inventory_password,str) or not re.fullmatch(r'[0-9a-f]{64}',inventory_password):
        raise ValueError('private native inventory requires a session-specific password')
    sm=_web_relay_material_paths(server_material)
    q=json.dumps
    routes=scope['routes']
    server=['bindAddr = "127.0.0.1"','bindPort = %d'%scope['control_port'],
            'maxPortsPerClient = %d'%len(routes),'detailedErrorsToClient = false',
            'proxyBindAddr = "127.0.0.1"','transport.tls.force = true',
            'transport.heartbeatTimeout = 90',
            'allowPorts = [%s]'%', '.join('{ single = %d }'%r['relay_port'] for r in routes.values()),
            *_web_relay_auth_tls(sm),'webServer.addr = "127.0.0.1"',
            'webServer.port = %d'%scope['inventory_port'],
            'webServer.user = "drlink-relay"','webServer.password = '+q(inventory_password),
            '[[httpPlugins]]','name = "drlink-session-access"',
            'addr = "127.0.0.1:%d"'%scope['callback_port'],'path = '+q(callback_path),
            'ops = ["Login", "Ping", "NewWorkConn", "NewProxy", "CloseProxy", "NewUserConn"]']
    return '\n'.join(server)+'\n'



def web_relay_agent_connection(scope, *, control_host, control_public_port, control_tls_name):
    """Owner-only connection projection, excluding Server private metadata.

    The lifecycle supplies an already reviewed control mapping. This function
    does not create that mapping or attest public reachability.
    """
    _validate_web_relay_scope(scope)
    connection={'control_host':control_host,'control_port':control_public_port,
        'control_tls_name':control_tls_name,
        'routes':[{'proxy_name':name,'target_host':r['target_host'],
                   'target_port':r['target_port'],'relay_port':r['relay_port']}
                  for name,r in sorted(scope['routes'].items())]}
    return validate_web_relay_agent_connection(connection)


def validate_web_relay_agent_connection(connection):
    if not isinstance(connection,dict) or set(connection)!={
            'control_host','control_port','control_tls_name','routes'}:
        raise ValueError('invalid private relay connection projection')
    for field in ('control_host','control_tls_name'):
        value=connection[field]
        if not isinstance(value,str) or _require_host(value,field)!=value:
            raise ValueError('invalid relay control identity')
        _web_relay_tls_name(value)
    if type(connection['control_port']) is not int or not 1<=connection['control_port']<=65535:
        raise ValueError('invalid relay control port')
    routes=connection['routes']
    if not isinstance(routes,list) or not 1<=len(routes)<=256:
        raise ValueError('invalid private relay route count')
    names,ports=set(),set()
    for r in routes:
        if (not isinstance(r,dict) or set(r)!={'proxy_name','target_host','target_port','relay_port'}
                or not isinstance(r['proxy_name'],str)
                or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',r['proxy_name'])
                or r['proxy_name'] in names or type(r['target_port']) is not int
                or not 1<=r['target_port']<=65535 or type(r['relay_port']) is not int
                or not 1024<r['relay_port']<=65535 or r['relay_port'] in ports
                or not isinstance(r['target_host'],str)
                or _require_host(r['target_host'],'relay target')!=r['target_host']):
            raise ValueError('invalid or duplicate private relay route')
        names.add(r['proxy_name'])
        ports.add(r['relay_port'])
    from copy import deepcopy
    return deepcopy(connection)


def render_web_relay_agent_connection(connection, *, owner_id,agent_material):
    """Render only the MAC-verified Agent projection; never accept arbitrary TOML."""
    connection=validate_web_relay_agent_connection(connection)
    if not isinstance(owner_id,str) or not re.fullmatch(r'[0-9a-f]{32}',owner_id):
        raise ValueError('invalid private relay owner')
    am=_web_relay_material_paths(agent_material)
    q=json.dumps
    agent=['serverAddr = '+q(connection['control_host']),
           'serverPort = %d'%connection['control_port'],
           'clientID = '+q(owner_id),
           'loginFailExit = true',
           'transport.tls.enable = true',
           'transport.tls.disableCustomTLSFirstByte = true',
           'transport.tls.serverName = '+q(connection['control_tls_name']),
           'transport.heartbeatInterval = 30','transport.heartbeatTimeout = 90',
           *_web_relay_auth_tls(am)]
    for r in connection['routes']:
        agent+=['[[proxies]]','name = '+q(r['proxy_name']),'type = "tcp"',
                'localIP = '+q(r['target_host']),'localPort = %d'%r['target_port'],
                'remotePort = %d'%r['relay_port']]
    return '\n'.join(agent)+'\n'


def render_web_relay_agent_config(scope, *, control_host,control_public_port,control_tls_name,agent_material):
    """Render the matching Agent lane; caller supplies authenticated endpoint and scope."""
    connection=web_relay_agent_connection(scope,control_host=control_host,
        control_public_port=control_public_port,control_tls_name=control_tls_name)
    return render_web_relay_agent_connection(connection,owner_id=scope['owner_id'],agent_material=agent_material)


def render_web_relay_session_configs(scope, *, control_host, control_public_port,
                                     control_tls_name, server_material, agent_material,
                                     callback_path, inventory_password):
    """Render the two native configs without starting either process."""
    return (render_web_relay_server_config(scope,server_material=server_material,
                callback_path=callback_path,inventory_password=inventory_password),
            render_web_relay_agent_config(scope,control_host=control_host,
                control_public_port=control_public_port,control_tls_name=control_tls_name,
                agent_material=agent_material))


def web_relay_callback_binding(scope, *, authenticated_run_id, op, content):
    """Exact RunID/proxy admission for a future private session callback.

    The RunID must come from trusted native control ownership after successful
    Login. Never learn it from HTTP UserInfo, Login hooks or claimed metadata.
    Returns a route binding, not policy ALLOW. Login itself is not admitted
    here because the stock FRP hook precedes its authentication verifier.
    """
    _validate_web_relay_scope(scope)
    if (not isinstance(authenticated_run_id,str) or not authenticated_run_id
            or not isinstance(content,dict) or op not in
            ('Ping','NewWorkConn','NewProxy','CloseProxy','NewUserConn')):
        raise ValueError('relay callback requires verified control session')
    user=content.get('user')
    if (not isinstance(user,dict) or user.get('run_id')!=authenticated_run_id
            or user.get('user') not in ('',None)):
        raise ValueError('relay callback control session mismatch')
    if op=='NewWorkConn' and content.get('run_id')!=authenticated_run_id:
        raise ValueError('relay work connection control session mismatch')
    if op in ('Ping','NewWorkConn'):
        return None
    route=scope['routes'].get(content.get('proxy_name'))
    if route is None:
        raise ValueError('relay callback proxy is not owned by this session')
    if op in ('NewProxy','NewUserConn') and content.get('proxy_type')!='tcp':
        raise ValueError('relay callback proxy type mismatch')
    if op=='NewProxy' and (type(content.get('remote_port')) is not int
            or content['remote_port']!=route['relay_port']
            or any(content.get(k) for k in ('group','group_key','custom_domains','subdomain',
                    'locations','sk','allow_users','multiplexer'))):
        raise ValueError('relay callback port or proxy mode mismatch')
    if op=='NewUserConn':
        addr=content.get('remote_addr')
        if not isinstance(addr,str) or not addr:
            raise ValueError('relay callback socket source unavailable')
        if addr.startswith('['):
            match=re.fullmatch(r'\[([0-9a-fA-F:]+)\]:([0-9]+)',addr)
        else:
            match=re.fullmatch(r'([0-9.]+):([0-9]+)',addr)
        if not match or not 1<=int(match[2])<=65535:
            raise ValueError('invalid relay callback socket source')
        ipaddress.ip_address(match[1])
    return dict(route)



def _linux_tcp_socket_identity(local, remote):
    """Exact Linux INET_DIAG query (not a host-wide /proc/net/tcp scan).

    Only the IPv4 loopback control/callback lane is supported here. Return
    socket uid/inode/cookie, or fail closed on an ambiguous kernel response.
    This is a local control-plane operation, not a payload inspection path.
    """
    import socket
    import struct
    import secrets
    if sys.platform!='linux' or not hasattr(socket,'AF_NETLINK'):
        raise ValueError('native relay peer verification requires Linux')
    def endpoint(value):
        if (not isinstance(value,tuple) or len(value)!=2
                or value[0]!='127.0.0.1' or type(value[1]) is not int
                or not 1<=value[1]<=65535):
            raise ValueError('relay peer must be exact IPv4 loopback socket')
        return value[1]
    sport,dport=endpoint(local),endpoint(remote)
    if sport==dport:
        raise ValueError('invalid relay socket tuple')
    # linux/sock_diag.h, linux/inet_diag.h, linux/netlink.h.
    # SOCK_DIAG_BY_FAMILY=20, NETLINK_SOCK_DIAG=4, TCP_ESTABLISHED=1.
    # inet_diag_sockid uses network-order ports/addresses, native if/cookie.
    sockid=(struct.pack('!HH',sport,dport)
            +socket.inet_aton(local[0])+bytes(12)
            +socket.inet_aton(remote[0])+bytes(12)
            +struct.pack('=III',0,0xffffffff,0xffffffff))
    request=struct.pack('=BBBBI',socket.AF_INET,socket.IPPROTO_TCP,0,0,1<<1)+sockid
    seq=secrets.randbits(32) or 1
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,4) as diag:
        diag.settimeout(0.5)
        diag.bind((0,0))
        # The kernel supplies the reply port ID. Do not use a caller-provided
        # process address or netlink multicast membership.
        port_id=diag.getsockname()[0]
        packet=struct.pack('=IHHII',16+len(request),20,1,seq,port_id)+request
        diag.sendto(packet,(0,0))
        response,ancillary,flags,sender=diag.recvmsg(65536)
    if (sender!=(0,0) or ancillary or flags & (socket.MSG_TRUNC|socket.MSG_CTRUNC)
            or len(response)<16):
        raise ValueError('invalid kernel relay socket receipt')
    length,kind,nflags,rseq,rpid=struct.unpack_from('=IHHII',response)
    # A point query must return one inet_diag_msg, not a dump/multipart reply.
    if (kind!=20 or nflags&2 or rseq!=seq or rpid not in (0,port_id)
            or length<16+72 or length>len(response)
            or len(response)!=((length+3)&~3)):
        raise ValueError('relay TCP socket is unavailable or ambiguous')
    msg=response[16:length]
    if (msg[0]!=socket.AF_INET or msg[1]!=1
            or msg[4:8]!=sockid[:4]
            or msg[8:40]!=sockid[4:36]):
        raise ValueError('kernel relay socket tuple mismatch')
    cookie=struct.unpack_from('=II',msg,44)
    uid,inode=struct.unpack_from('=II',msg,64)
    if inode==0 or cookie==(0xffffffff,0xffffffff):
        raise ValueError('kernel relay socket identity unavailable')
    return uid,inode,cookie


class LinuxRelayProcessPeer:
    """Bind an existing callback/inventory socket to one supervised FRPS process.

    Construct from the actual child process and executable identity, never a
    PID supplied by a remote client. No ptrace, process signaling, namespace
    changes, permission changes or socket duplication is performed. The native
    supervisor must retire this object when the child exits. Existing procfs
    and sock_diag access must suffice; otherwise deny, never loosen permissions.
    """
    def __init__(self,pid,*,expected_executable,expected_uid):
        from drlink_frpc_supervisor import process_start
        if (sys.platform!='linux' or type(pid) is not int or pid<=1
                or type(expected_uid) is not int or not 0<=expected_uid<2**32-1):
            raise ValueError('invalid supervised native relay identity')
        self._pid=pid
        self._uid=expected_uid
        executable=Path(expected_executable)
        if not executable.is_absolute():
            raise ValueError('native relay executable path must be absolute')
        info=executable.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_mode&0o022
                or info.st_uid!=0):
            raise ValueError('native relay executable is not root-controlled')
        self._exe=(info.st_dev,info.st_ino)
        self._start=process_start(pid)
        self._netns=os.stat('/proc/self/ns/net').st_ino
        if not self._start or not self._current():
            raise ValueError('native relay process identity unavailable')

    def _current(self):
        from drlink_frpc_supervisor import process_start
        try:
            base=Path('/proc')/str(self._pid)
            info=(base/'exe').stat()
            return (process_start(self._pid)==self._start
                and (info.st_dev,info.st_ino)==self._exe
                and (base/'ns/net').stat().st_ino==self._netns)
        except (OSError,ValueError,IndexError):
            return False

    def owns(self,connection,*,peer_port,expected_local_port=None):
        """True only if the exact reverse TCP tuple is still owned by FRPS."""
        import socket
        try:
            if (not self._current() or connection.family!=socket.AF_INET
                    or connection.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM
                    or connection.getsockopt(socket.SOL_SOCKET,socket.SO_PROTOCOL)!=socket.IPPROTO_TCP):
                return False
            local,remote=connection.getsockname(),connection.getpeername()
            if (local[0]!='127.0.0.1' or remote[0]!='127.0.0.1'
                    or type(peer_port) is not int or remote[1]!=peer_port
                    or (expected_local_port is not None and local[1]!=expected_local_port)):
                return False
            identity=_linux_tcp_socket_identity(remote,local)
            if identity[0]!=self._uid:
                return False
            # Inspect only this supervised process's descriptor links. Recheck
            # the kernel cookie and process generation after the lookup.
            target='socket:[%d]'%identity[1]
            found=False
            with os.scandir('/proc/%d/fd'%self._pid) as entries:
                for entry in entries:
                    if readlink_if_present(entry.path)==target:
                        found=True
                        break
            return (found and self._current()
                and _linux_tcp_socket_identity(remote,local)==identity)
        except (OSError,ValueError,TypeError,IndexError,AttributeError):
            return False

    def listening_ports_current(self,ports):
        """Observe exact loopback TCP listeners of this native child; no probe connection."""
        try:
            if (not self._current() or not isinstance(ports,(list,tuple,set))
                    or not ports or len(ports)>256
                    or any(type(port) is not int or not 1024<port<=65535 for port in ports)):
                return False
            wanted=set(ports)
            def snapshot():
                found={}
                for table in ('/proc/net/tcp','/proc/net/tcp6'):
                    with open(table,encoding='ascii') as stream:
                        next(stream)
                        for index,line in enumerate(stream):
                            if index>=262144:
                                raise ValueError('listener inventory exceeds bound')
                            parts=line.split()
                            if len(parts)<10:
                                raise ValueError('invalid listener inventory')
                            address,port=parts[1].rsplit(':',1)
                            port=int(port,16)
                            if parts[3]!='0A' or port not in wanted:
                                continue
                            if (table!='/proc/net/tcp' or address!='0100007F'
                                    or int(parts[7])!=self._uid or port in found
                                    or int(parts[9])<=0):
                                raise ValueError('ambiguous or foreign Relay listener')
                            found[port]='socket:[%d]'%int(parts[9])
                return found
            before=snapshot()
            if set(before)!=wanted:
                return False
            owned=set()
            with os.scandir('/proc/%d/fd'%self._pid) as entries:
                for entry in entries:
                    target=readlink_if_present(entry.path)
                    if target is not None and target in before.values():
                        owned.add(target)
            return owned==set(before.values()) and snapshot()==before and self._current()
        except (OSError,ValueError,TypeError,IndexError,StopIteration):
            return False

    def callback(self,connection,*,callback_port):
        """Transport adapter for make_handler's private relay session lane."""
        try:
            return self.owns(connection,peer_port=connection.getpeername()[1],
                             expected_local_port=callback_port)
        except (OSError,TypeError,ValueError,IndexError):
            return False




def _native_socket_generation(value):
    if value is not None and (not isinstance(value,str) or not re.fullmatch(r'[0-9a-f]{32}',value)):
        raise ValueError('invalid native Web socket generation')
    return value


def native_web_tls_socket_path(directory,*,socket_generation=None):
    generation=_native_socket_generation(socket_generation)
    name='web-tls.sock' if generation is None else (
        'web-tls-'+hashlib.sha256(generation.encode()).hexdigest()[:24]+'.sock')
    path=_candidate_path(str(Path(directory)/name),'native TLS termination socket')
    if len(os.fsencode(path))>100:
        raise ValueError('native TLS termination socket path too long')
    return path


def native_ingress_socket_path(directory,route,*,socket_generation=None):
    generation=_native_socket_generation(socket_generation)
    identity=route['publication_id'] if generation is None else generation+':'+route['publication_id']
    name='web-'+hashlib.sha256(identity.encode()).hexdigest()[:24]+'.sock'
    path=_candidate_path(str(Path(directory)/name),'native ingress socket')
    if len(os.fsencode(path))>100:
        raise ValueError('native ingress socket path too long')
    return path


class NativeWebIngressResources:
    """Explicit native owner of newly allocated socket and material inodes.

    No auto-finalizer: uncertainty must preserve exact recovery evidence.
    Only a caller holding the generation lifecycle can clean these resources.
    The pre-existing dedicated worker account/directory is never modified.
    """
    def __init__(self,plane,plan,*,workspace,relay_bindings,directory,worker_uid,http_port,prior_sha256,ipv6=False,destinations=None,installed_generation=None,predecessor=None,certificate_successor=None,certificate_lease_set_digest=None,
                 port_finalization_review=None,port_finalization_consents=None,
                 rollback_publication_review=None,rollback_publication_consents=None):
        import secrets
        import drlink_mcp_tls as tls
        from copy import deepcopy
        root=Path(plane.root or '/').resolve(strict=True)
        workspace=Path(workspace)
        directory=Path(directory)
        if root==Path('/'):
            if (type(installed_generation) is not tls.NativeInstalledRelayFrontendGeneration
                    or workspace!=Path('/run/drlink/allocator')
                    or directory!=InstalledNativeSourceTopology.DIRECTORY):
                raise ValueError('installed web resources require canonical native owner')
            tls._installed_control_transaction_owner(root,installed_generation.reload_exact,
                                                     installed_generation.verify_exact)
            owned_directory,owned_uid,_=installed_generation._source_topology()
            if directory!=owned_directory or worker_uid!=owned_uid:
                raise ValueError('installed web resources require exact worker topology')
            receipt=installed_generation.verified_generation
            if (installed_generation.reload_pending or receipt is None
                    or receipt!=(prior_sha256,frozenset(installed_generation._workers()))
                    or not receipt[1]
                    or hashlib.sha256(installed_generation.path.read_bytes()).hexdigest()!=prior_sha256
                    or not installed_generation._master_current()):
                raise ValueError('installed web resources require exact prior running generation')
        elif installed_generation is not None:
            raise ValueError('installed web resources cannot bind isolated root')
        public_http=(root==Path('/') and http_port==80 and installed_relay_selection()==80)
        if public_http!=(plan.get('topology',{}).get('public_http') is True):
            raise ValueError('Web resource listener selection differs from reviewed plan')
        if public_http and (ipv6 or destinations is not None):
            raise ValueError('installed public Web candidate supports IPv4 only')
        if (sys.platform!='linux' or not workspace.is_absolute()
                or workspace.resolve(strict=True)!=workspace or root not in workspace.parents
                or not directory.is_absolute() or directory.resolve(strict=True)!=directory
                or root not in directory.parents or type(worker_uid) is not int or worker_uid<=0
                or os.geteuid() not in (0,worker_uid)
                or type(http_port) is not int or not (public_http or 1024<http_port<=65535) or type(ipv6) is not bool):
            raise ValueError('isolated web resource ownership unavailable')
        info=workspace.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError('web material workspace must be owner-only')
        info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=worker_uid or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError('web socket directory must be worker-only')
        for parent in directory.parents:
            info_parent=parent.stat()
            if info_parent.st_uid not in (0,worker_uid) or (
                    info_parent.st_mode&0o022 and not (info_parent.st_uid==0 and info_parent.st_mode&stat.S_ISVTX)):
                raise ValueError('web socket ancestry unavailable')
        selected=validate_web_ingress_relay_bindings(plan,relay_bindings,reserved_ports=(http_port,))
        if len(selected)>256 or any(r.get('origin_tls_name') and r.get('origin_trust')!='SERVER_MANAGED'
                                    for r in selected):
            raise ValueError('native web resource scope unavailable')
        if rollback_publication_review is not None:
            review=rollback_publication_review
            if (certificate_successor is not None or certificate_lease_set_digest is not None
                    or port_finalization_review is not None or port_finalization_consents is not None
                    or predecessor is None or not public_http or review["mode"]!="LIVE"
                    or predecessor.plan!=review["prior_plan"] or predecessor.bindings!=review["prior_bindings"]
                    or plan!=review["successor_plan"] or relay_bindings!=review["successor_bindings"]):
                raise ValueError("rollback publication requires exact retained-lane predecessor")
            assert_rollback_publication_data_current(plane,review,rollback_publication_consents)
        elif rollback_publication_consents is not None:
            raise ValueError("rollback publication consent without review")
        elif port_finalization_review is not None:
            if (certificate_successor is not None or certificate_lease_set_digest is not None
                    or predecessor is None or not public_http
                    or predecessor.plan!=port_finalization_review["prior_plan"]
                    or predecessor.bindings!=port_finalization_review["prior_bindings"]
                    or plan!=port_finalization_review["successor_plan"]
                    or relay_bindings!=port_finalization_review["successor_bindings"]):
                raise ValueError("Port finalization requires exact public serving predecessor")
            assert_port_finalization_data_current(plane,port_finalization_review,port_finalization_consents)
        elif port_finalization_consents is not None:
            raise ValueError("Port finalization consent without review")
        elif certificate_successor is None:
            assert_pending_web_ingress_plan_current(plane,plan)
        else:
            fresh=tls.assert_retained_web_certificate_successor_current(plane,certificate_successor)
            if (predecessor is None or predecessor.plan!=fresh['prior'] or plan!=fresh['successor']
                    or predecessor.bindings!=relay_bindings):
                raise ValueError('certificate successor differs from exact serving resources')
        if (certificate_successor is None and certificate_lease_set_digest is not None
                or certificate_successor is not None and (
                    not isinstance(certificate_lease_set_digest,str)
                    or not re.fullmatch(r'[0-9a-f]{64}',certificate_lease_set_digest))):
            raise ValueError('certificate generation requires complete serving lease review')
        self.certificate_successor=deepcopy(certificate_successor)
        self.certificate_lease_set_digest=certificate_lease_set_digest
        self.rollback_publication_review=deepcopy(rollback_publication_review)
        self.rollback_publication_consents=deepcopy(rollback_publication_consents)
        self.port_finalization_review=deepcopy(port_finalization_review)
        self.port_finalization_consents=deepcopy(port_finalization_consents)
        self.root=root
        self.installed_generation=installed_generation
        self.boot_id=tls._native_boot_id() if root==Path('/') else None
        self.directory=directory
        self.directory_identity=(info.st_dev,info.st_ino)
        self.uid=worker_uid
        self.plan=deepcopy(plan)
        self.bindings=deepcopy(relay_bindings)
        self.http_port=http_port
        self.public_http=public_http
        self.ipv6=ipv6
        self.destinations=validate_isolated_web_destinations(destinations,ipv6) if destinations is not None else None
        self.transaction_id=secrets.token_hex(16)
        self.socket_generation=self.transaction_id
        self.prior_sha256=prior_sha256
        self.candidate_sha256=None
        self.material_dir=workspace/('shared-web-'+self.transaction_id)
        self.material_identity=None
        self.record_digest=None
        self.pending={'kind':'directory','path':str(self.material_dir)}
        self.files={}
        self.listeners={}
        self.socket_paths={}
        self.peer=None
        self.transferred=False
        self.cert_files={}
        self.trust_files={}
        self.selected=deepcopy(selected)
        if not isinstance(prior_sha256,str) or not re.fullmatch(r'[0-9a-f]{64}',prior_sha256):
            raise ValueError('invalid prior web generation identity')
        self.predecessor_digest=None
        if predecessor is None:
            if tls._read_private_relay_frontend_journal(root) is not None:
                raise ValueError('prior frontend journal requires recovery')
        else:
            # The existing resource owner, not a requested digest alone,
            # must still serve the exact committed predecessor.
            if (type(predecessor) is not NativeWebIngressResources
                    or predecessor.root!=root or predecessor.directory!=directory
                    or predecessor.uid!=worker_uid or not predecessor.transferred
                    or predecessor.peer is None or predecessor.candidate_sha256!=prior_sha256
                    or predecessor.installed_generation is not installed_generation
                    or not predecessor.peer.current()):
                raise ValueError('web successor requires exact serving predecessor')
            predecessor.assert_record_current()
            self.predecessor_digest=predecessor.record_digest
        # Persist intent before creating any resource. A crash between an
        # exclusive create and its inode receipt is explicitly uncertain.
        self._persist()
        self.material_dir.mkdir(mode=0o700)
        material_info=self.material_dir.lstat()
        self.material_identity=(material_info.st_dev,material_info.st_ino)
        self._complete_creation(self.material_dir.parent)

    def _record(self):
        result={'schema_version':1,'transaction_id':self.transaction_id,
            'plan_digest':self.plan['digest'],'prior_sha256':self.prior_sha256,
            'socket_generation':self.socket_generation,
            'candidate_sha256':self.candidate_sha256,
            'phase':'STAGED' if self.candidate_sha256 is not None else 'STAGING',
            'directory':str(self.directory),'directory_identity':list(self.directory_identity),
            'material_dir':str(self.material_dir),
            'material_identity':list(self.material_identity) if self.material_identity is not None else None,
            'worker_uid':self.uid,'files':{str(k):list(v) for k,v in self.files.items()},
            'sockets':{str(k):list(v) for k,v in self.socket_paths.items()},'pending':self.pending}
        if self.root==Path('/'):
            result['boot_id']=self.boot_id
        if getattr(self,'certificate_successor',None) is not None:
            result['certificate_successor']={'review_digest':self.certificate_successor['digest'],
                'prior_plan_digest':self.certificate_successor['prior']['digest'],
                'lease_set_digest':self.certificate_lease_set_digest}
        if getattr(self,"port_finalization_review",None) is not None:
            result["port_finalization_successor"]=port_finalization_candidate(self.port_finalization_review)
        if getattr(self,"rollback_publication_review",None) is not None:
            result["rollback_publication_successor"]=rollback_publication_candidate(self.rollback_publication_review)
        return result

    def _persist(self):
        import drlink_mcp_tls as tls
        self.record_digest=tls._store_web_resource_record(self.root,self._record(),
            previous_digest=self.record_digest,installed_generation=getattr(self,'installed_generation',None),
            predecessor_digest=(getattr(self,'predecessor_digest',None) if self.record_digest is None else None))

    def _complete_creation(self,parent):
        from frp_control_locks import fsync_dir
        if not fsync_dir(parent):
            raise OSError('web resource directory durability unavailable')
        self.pending=None
        self._persist()

    def _begin_creation(self,kind,path):
        if self.pending is not None or self.candidate_sha256 is not None:
            raise ValueError('web resource creation already pending or sealed')
        self.pending={'kind':kind,'path':str(path)}
        self._persist()

    def assert_record_current(self):
        import drlink_mcp_tls as tls
        record=tls._read_web_resource_record(self.root,self.transaction_id)
        if record is None or record['digest']!=self.record_digest or {
                k:v for k,v in record.items() if k!='digest'}!=self._record():
            raise ValueError('durable web resource ownership changed')

    def _directory_current(self):
        if self.root==Path('/'):
            try:
                import drlink_mcp_tls as tls
                tls._installed_web_resource_owner(self.root,self._record(),self.installed_generation)
            except (OSError,ValueError,TypeError,AttributeError,tls.McpTlsError):
                return False
        info=self.directory.lstat()
        return (self.directory.resolve(strict=True)==self.directory and stat.S_ISDIR(info.st_mode)
                and (info.st_dev,info.st_ino)==self.directory_identity and info.st_uid==self.uid
                and stat.S_IMODE(info.st_mode)==0o700)

    def _material_current(self):
        info=self.material_dir.lstat()
        return (self.material_dir.resolve(strict=True)==self.material_dir and stat.S_ISDIR(info.st_mode)
                and (info.st_dev,info.st_ino)==self.material_identity
                and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700)

    def provision(self,plane):
        import socket
        if (Path(plane.root or '/').resolve()!=self.root or self.files or self.listeners
                or not self._directory_current() or not self._material_current()):
            raise ValueError('web resources already provisioned or replaced')
        def write(name,data):
            path=self.material_dir/name
            self._begin_creation('file',path)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as stream:
                info=os.fstat(stream.fileno())
                self.files[path]=(info.st_dev,info.st_ino,hashlib.sha256(data).hexdigest())
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            self._complete_creation(self.material_dir)
            return str(path)
        if (self.certificate_successor is not None or getattr(self,"port_finalization_review",None) is not None
                or getattr(self,"rollback_publication_review",None) is not None):
            self._assert_plan_current(plane)
        self.cert_files,self.trust_files,_=_materialize_web_ingress_material(
            plane,self.plan,root=self.root,write=write,certificate_successor=self.certificate_successor)
        for route in self.selected:
            rid=route['id']
            path=Path(native_ingress_socket_path(self.directory,{'publication_id':rid},socket_generation=self.socket_generation))
            if not self._directory_current():
                raise ValueError('web socket directory changed')
            listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            self.listeners[rid]=listener
            # bind never replaces a retained filesystem entry.
            self._begin_creation('socket',path)
            listener.bind(str(path))
            info=path.lstat()
            self.socket_paths[path]=(info.st_dev,info.st_ino)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.geteuid():
                raise ValueError('new web listener ownership changed')
            # Only the newly created socket inode is made accessible to the
            # existing dedicated worker, never the directory/account itself.
            if os.geteuid()==0:
                os.chown(path,self.uid,-1,follow_symlinks=False)
            os.chmod(path,0o600)
            info=path.lstat()
            if ((info.st_dev,info.st_ino)!=self.socket_paths[path]
                    or info.st_uid!=self.uid or stat.S_IMODE(info.st_mode)!=0o600):
                raise ValueError('web listener permissions unavailable')
            listener.listen(128)
            self._complete_creation(self.directory)
        self._assert_plan_current(plane)

    def _assert_plan_current(self,plane):
        if getattr(self,"rollback_publication_review",None) is not None:
            if getattr(self,"rollback_publication_commit",None) is not None:
                import drlink_mcp_tls as tls
                record=tls._read_private_relay_frontend_journal(self.root)
                if (record is None or record.get("resource_phase")!="ACTIVE"
                        or record.get("rollback_publication_commit")!=self.rollback_publication_commit
                        or record["resource_record"]["digest"]!=self.record_digest):
                    raise ValueError("rollback publication committed resource changed")
                assert_pending_web_ingress_plan_current(plane,self.plan)
            else:
                assert_rollback_publication_data_current(plane,self.rollback_publication_review,
                    self.rollback_publication_consents)
            return
        if getattr(self,"port_finalization_review",None) is not None:
            if getattr(self,"port_finalization_commit",None) is not None:
                import drlink_mcp_tls as tls
                record=tls._read_private_relay_frontend_journal(self.root)
                if (record is None or record.get("resource_phase")!="ACTIVE"
                        or record.get("port_finalization_commit")!=self.port_finalization_commit
                        or record["resource_record"]["digest"]!=self.record_digest):
                    raise ValueError("Port finalization committed resource changed")
                assert_pending_web_ingress_plan_current(plane,self.plan)
            else:
                assert_port_finalization_data_current(plane,self.port_finalization_review,
                    self.port_finalization_consents)
            return
        if getattr(self,'certificate_successor',None) is None:
            assert_pending_web_ingress_plan_current(plane,self.plan)
        elif getattr(self,'certificate_commit',None) is not None:
            import drlink_mcp_tls as tls
            record=tls._read_private_relay_frontend_journal(self.root)
            if (record is None or record.get('resource_phase')!='ACTIVE'
                    or record.get('certificate_commit')!=self.certificate_commit
                    or record['resource_record']['digest']!=self.record_digest):
                raise ValueError('certificate resource committed generation changed')
            assert_pending_web_ingress_plan_current(plane,self.plan)
        else:
            import drlink_mcp_tls as tls
            fresh=tls.assert_retained_web_certificate_successor_current(plane,self.certificate_successor)
            if self.plan!=fresh['successor']:
                raise ValueError('detached certificate resource plan changed')

    def review(self,plane):
        if Path(plane.root or '/').resolve()!=self.root:
            raise ValueError('web resource control plane changed')
        self._assert_plan_current(plane)
        return self._review_owned_resources()

    def _review_owned_resources(self):
        from copy import deepcopy
        self.assert_record_current()
        if self.pending is not None:
            raise ValueError('web resource creation remains uncertain')
        if not self._directory_current() or not self._material_current():
            raise ValueError('web resource directory changed')
        for path,(dev,ino,digest) in self.files.items():
            info=path.lstat()
            if (not stat.S_ISREG(info.st_mode) or (info.st_dev,info.st_ino)!=(dev,ino)
                    or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600
                    or hashlib.sha256(path.read_bytes()).hexdigest()!=digest):
                raise ValueError('web material identity changed')
        if set(self.listeners)!={r['id'] for r in self.selected}:
            raise ValueError('web listener set incomplete')
        # Re-use the exact kernel/filesystem listener verification.
        checker=NativeWebIngressFrontendPeer.__new__(NativeWebIngressFrontendPeer)
        checker.uid=self.uid
        checker.installed_resources=self if self.root==Path('/') else None
        for rid,listener in self.listeners.items():
            path=native_ingress_socket_path(self.directory,{'publication_id':rid},socket_generation=self.socket_generation)
            identity=checker._listener_identity(listener,path)
            if identity[:2]!=self.socket_paths[Path(path)]:
                raise ValueError('web listener identity changed')
        result={'plan':self.plan,'relay_bindings':self.bindings,
            'certificate_files':self.cert_files,'origin_trust_files':self.trust_files,
            'http_port':self.http_port,'ipv6':self.ipv6,'socket_generation':self.socket_generation}
        if getattr(self,'public_http',False):
            if installed_relay_selection()!=80:
                raise ValueError('installed public Web selection changed')
            result['public_http']=True
        if self.destinations is not None:
            result['destinations']=self.destinations
        return deepcopy(result)

    def assert_installed_render_input(self,topology,web):
        # Only this resource owner supplies the reviewed paths and receipts.
        import drlink_mcp_tls as tls
        if (self.root!=Path('/') or type(self.installed_generation) is not tls.NativeInstalledRelayFrontendGeneration
                or self.installed_generation.topology is not topology
                or self.transferred or self._review_owned_resources()!=web):
            raise ValueError('installed Web render input differs from owned resources')
        material_paths=set(web['origin_trust_files'].values())
        for files in web['certificate_files'].values():
            if not isinstance(files,dict) or set(files)!={'certificate','private_key'}:
                raise ValueError('installed Web certificate paths unavailable')
            material_paths.update(files.values())
        if material_paths!={str(path) for path in self.files}:
            raise ValueError('installed Web material paths differ from receipted files')
        return True

    def prepare_peer(self,generation,digest):
        if self.root==Path('/') and generation is not self.installed_generation:
            raise ValueError('installed web resource generation changed')
        if self.peer is not None or self.transferred:
            raise ValueError('web resources already assigned')
        self.assert_record_current()
        self.peer=NativeWebIngressFrontendPeer(generation,self.directory,plan=self.plan,
            relay_bindings=self.bindings,config_sha256=digest,worker_uid=self.uid,
            route_listeners=self.listeners,installed_resources=self if self.root==Path('/') else None,
            socket_generation=self.socket_generation)
        self.candidate_sha256=digest
        self._persist()
        return self.peer

    def transfer(self,peer):
        if (getattr(self,'certificate_successor',None) is not None
                and getattr(self,'certificate_commit',None) is None):
            raise ValueError('detached certificate generation cannot transfer before authority commit')
        if (getattr(self,'port_finalization_review',None) is not None
                and getattr(self,'port_finalization_commit',None) is None):
            raise ValueError('detached Port finalization cannot transfer before authority commit')
        if (getattr(self,"rollback_publication_review",None) is not None
                and getattr(self,"rollback_publication_commit",None) is None):
            raise ValueError("detached rollback publication cannot transfer before authority commit")
        self.assert_record_current()
        if self.transferred or self.candidate_sha256!=peer.digest or peer is not self.peer or not peer.current():
            raise ValueError('web resource handoff lacks verified generation')
        # A successful probe is not sufficient: the exact candidate must
        # have committed ACTIVE before its accept FDs change owners.
        import drlink_mcp_tls as tls
        record=tls._read_private_relay_frontend_journal(self.root)
        if (record is None or record['schema_version']!=3
                or record['resource_phase']!='ACTIVE'
                or record['candidate_sha256']!=peer.digest
                or record['resource_record']['digest']!=self.record_digest
                or record['current_web_review']!=peer.generation.verified_web_review
                or record.get('certificate_commit')!=getattr(self,'certificate_commit',None)
                or record.get('port_finalization_commit')!=getattr(self,'port_finalization_commit',None)
                or record.get('rollback_publication_commit')!=getattr(self,'rollback_publication_commit',None)
                or record['candidate']!=peer.generation.path.read_bytes()):
            raise ValueError('web resource handoff lacks committed active generation')
        self.transferred=True

    def close_untransferred(self):
        if self.transferred:
            raise ValueError('web listeners belong to ingress scheduler')
        for listener in self.listeners.values():
            listener.close()

    def discard_unpublished_successor(self):
        """Close this candidate only, preserving its still-serving predecessor."""
        import drlink_mcp_tls as tls
        if not self.predecessor_digest or self.transferred:
            raise ValueError('web resource is not an unpublished successor')
        self.assert_record_current()
        self.close_untransferred()
        record=tls._read_web_resource_record(self.root,self.transaction_id)
        observed=(self.root/'etc/drlink/frontend.conf').read_bytes()
        tls._discard_unpublished_web_candidate(self.root,record,observed,
            installed_generation=self.installed_generation)

    def remove_closed_listeners(self):
        """Remove only our recorded inodes after the owning FD has closed."""
        if not self._directory_current() or any(l.fileno()!=-1 for l in self.listeners.values()):
            raise ValueError('web listener teardown unconfirmed')
        with open('/proc/net/unix',encoding='ascii') as table:
            live={parts[7] for parts in (line.split() for line in table) if len(parts)==8}
        for path,identity in self.socket_paths.items():
            if str(path) in live:
                raise ValueError('web listener kernel path remains live')
            info=lstat_if_present(path)
            if info is not None and (not stat.S_ISSOCK(info.st_mode) or (info.st_dev,info.st_ino)!=identity):
                raise ValueError('web listener path replaced or still live')
        for path,identity in self.socket_paths.items():
            info=lstat_if_present(path)
            if info is not None:
                if (info.st_dev,info.st_ino)!=identity or not stat.S_ISSOCK(info.st_mode):
                    raise ValueError('web listener changed before removal')
                path.unlink()

    def remove_material(self):
        """Caller must first prove no running or recoverable config uses it."""
        import drlink_mcp_tls as tls
        from frp_control_locks import fsync_dir
        self.assert_record_current()
        if self.pending is not None:
            raise ValueError('uncertain web resource creation requires recovery')
        if not self._material_current():
            raise ValueError('web material directory changed')
        entries=set(self.material_dir.iterdir())
        if entries-set(self.files):
            raise ValueError('unexpected web material entry')
        for path in entries:
            info=path.lstat()
            if (not stat.S_ISREG(info.st_mode) or (info.st_dev,info.st_ino)!=self.files[path][:2]):
                raise ValueError('web material path replaced')
        for path in entries:
            path.unlink()
        self.material_dir.rmdir()
        if not fsync_dir(self.material_dir.parent) or not fsync_dir(self.directory):
            raise OSError('web resource retirement durability unavailable')
        if any(path.exists() or path.is_symlink() for path in self.socket_paths):
            raise ValueError('web resource socket remains')
        tls._clear_web_resource_record(self.root,self.record_digest)


class NativeWebIngressFrontendPeer:
    """A dedicated Unix listener, restricted to owned nginx workers."""
    def __init__(self,generation,directory,*,plan,relay_bindings,config_sha256,worker_uid,route_listeners,installed_resources=None,socket_generation=None):
        import drlink_mcp_tls as tls
        self.directory=Path(directory)
        if not isinstance(generation,tls.NativeRelayFrontendGeneration):
            raise ValueError('native ingress requires exact frontend authority')
        if generation.base==Path('/'):
            if (type(generation) is not tls.NativeInstalledRelayFrontendGeneration
                    or type(installed_resources) is not NativeWebIngressResources
                    or installed_resources.installed_generation is not generation
                    or installed_resources.root!=Path('/')
                    or installed_resources.directory!=self.directory
                    or installed_resources.uid!=worker_uid
                    or installed_resources.plan!=plan or installed_resources.bindings!=relay_bindings
                    or installed_resources.socket_generation!=socket_generation
                    or installed_resources.listeners is not route_listeners
                    or installed_resources.pending is not None
                    or installed_resources.peer is not None
                    or installed_resources.transferred
                    or installed_resources.candidate_sha256 is not None
                    or not installed_resources._directory_current()):
                raise ValueError('installed ingress requires exact staged Web resource owner')
            installed_resources.assert_record_current()
        elif installed_resources is not None:
            raise ValueError('installed Web resources cannot bind isolated peer')
        if (type(worker_uid) is not int or worker_uid<=0
                or not isinstance(config_sha256,str) or not re.fullmatch(r'[0-9a-f]{64}',config_sha256)
                or self.directory.resolve(strict=True)!=self.directory
                or generation.base not in self.directory.parents):
            raise ValueError('native ingress requires exact isolated frontend authority')
        self.generation=generation
        self.installed_resources=installed_resources
        self.socket_generation=_native_socket_generation(socket_generation)
        self.digest=config_sha256
        self.uid=worker_uid
        info=self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=worker_uid or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError('native ingress requires worker-only directory')
        self.identity=(info.st_dev,info.st_ino)
        for parent in self.directory.parents:
            info=parent.stat()
            if info.st_uid not in (0,worker_uid) or (
                    info.st_mode&0o022 and not (info.st_uid==0 and info.st_mode&stat.S_ISVTX)):
                raise ValueError('native ingress socket ancestry unavailable')
        selected=validate_web_ingress_relay_bindings(plan,relay_bindings)
        if not isinstance(route_listeners,dict) or set(route_listeners)!={r['id'] for r in selected}:
            raise ValueError('native ingress requires exact reviewed route listener set')
        self.plan_digest=plan['digest']
        self.routes={r['id']:(r['owner_id'],r['proxy_name'],r['generation'],
                            r['selector_digest'],relay_bindings[r['id']]['port'],plan['server_epoch'])
                     for r in selected}
        self.listeners={}
        for publication_id,listener in route_listeners.items():
            if not isinstance(publication_id,str) or not publication_id:
                raise ValueError('invalid native ingress publication identity')
            path=native_ingress_socket_path(self.directory,{'publication_id':publication_id},socket_generation=self.socket_generation)
            identity=self._listener_identity(listener,path)
            if identity in [entry[2] for entry in self.listeners.values()]:
                raise ValueError('duplicate native ingress listener identity')
            self.listeners[publication_id]=(listener,path,identity)

    def _installed_receipt_current(self):
        # Shared immutable receipt; not proof of candidate activation.
        if self.generation.base!=Path('/'):
            return True
        import drlink_mcp_tls as tls
        try:
            owner=self.installed_resources
            if (type(owner) is not NativeWebIngressResources
                    or owner.installed_generation is not self.generation
                    or owner.peer is not self or owner.candidate_sha256!=self.digest
                    or owner.pending is not None or owner.plan['digest']!=self.plan_digest
                    or owner.socket_generation!=self.socket_generation
                    or owner.directory!=self.directory or owner.uid!=self.uid
                    or owner.directory_identity!=self.identity
                    or not owner._directory_current()
                    or set(owner.listeners)!=set(self.listeners)
                    or set(owner.socket_paths)!={Path(item[1]) for item in self.listeners.values()}
                    or any(owner.listeners[rid] is not item[0]
                           or owner.socket_paths.get(Path(item[1]))!=item[2][:2]
                           for rid,item in self.listeners.items())):
                return False
            owner.assert_record_current()
            return True
        except (OSError,ValueError,TypeError,KeyError,AttributeError,tls.McpTlsError):
            return False

    def _listener_identity(self,listener,path):
        import socket
        if (not isinstance(listener,socket.socket) or listener.family!=socket.AF_UNIX
                or listener.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM
                or listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=1
                or listener.getsockname()!=path):
            raise ValueError('native ingress listener mismatch')
        info=Path(path).lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in (0,self.uid):
            raise ValueError('native ingress listener ownership unavailable')
        if getattr(self,'installed_resources',None) is not None and (
                info.st_uid!=self.uid or stat.S_IMODE(info.st_mode)!=0o600):
            raise ValueError('installed ingress listener permissions changed')
        kernel=os.fstat(listener.fileno())
        # Refuse path replacement or ambiguous kernel listeners. A UNIX
        # filesystem inode is distinct from the kernel socket inode.
        matches=[]
        with open('/proc/net/unix',encoding='ascii') as table:
            for line in table:
                parts=line.split()
                if len(parts)==8 and parts[7]==path and parts[4]=='0001' and int(parts[3],16)&0x10000:
                    matches.append(int(parts[6]))
        if matches!=[kernel.st_ino]:
            raise ValueError('native ingress listener kernel identity unavailable')
        return (info.st_dev,info.st_ino,kernel.st_dev,kernel.st_ino)

    def _route_listener_current(self,route,listener=None):
        try:
            publication_id=route['publication_id']
            owned,path,identity=self.listeners[publication_id]
            expected=(route['owner_id'],route['proxy_name'],route['generation'],
                      route['selector_digest'],route['relay_port'],route['server_epoch'])
            return (self.routes[publication_id]==expected
                    and (listener is None or listener is owned)
                    and self._listener_identity(owned,path)==identity)
        except (OSError,ValueError,KeyError,TypeError):
            return False

    def current(self):
        if not self._installed_receipt_current():
            return False
        info=self.directory.lstat()
        review=self.generation.verified_web_review
        if (not isinstance(review,dict) or review['plan_digest']!=self.plan_digest
                or review.get('socket_generation')!=self.socket_generation):
            return False
        routes={r['publication_id']:(r['owner_id'],r['proxy_name'],r['generation'],
                    r['selector_digest'],r['relay_port'],review['server_epoch']) for r in review['routes']}
        if routes!=self.routes:
            return False
        return (self.directory.resolve(strict=True)==self.directory
                and (info.st_dev,info.st_ino)==self.identity
                and info.st_uid==self.uid and stat.S_IMODE(info.st_mode)==0o700
                and not self.generation.reload_pending
                and self.generation.verified_generation==(self.digest,frozenset(self.generation._admission_workers()))
                and hashlib.sha256(self.generation.path.read_bytes()).hexdigest()==self.digest)

    def receipt(self,connection,route):
        import socket
        import struct
        from drlink_frpc_supervisor import process_start
        if (not self.current() or not self._route_listener_current(route) or connection.family!=socket.AF_UNIX
                or connection.getsockname()!=native_ingress_socket_path(self.directory,route,socket_generation=self.socket_generation)):
            raise ValueError('native ingress peer route mismatch')
        pid,uid,_=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        start=process_start(pid)
        workers=frozenset(self.generation._admission_workers())
        if (uid!=self.uid or not start or (pid,start) not in workers
                or self.generation.verified_generation!=(self.digest,workers)
                or process_start(pid)!=start):
            raise ValueError('native ingress peer is not owned frontend worker')
        return pid,uid,start

    def accept(self,listener,route):
        if not self.current() or not self._route_listener_current(route,listener):
            raise ValueError('native ingress listener ownership changed')
        connection,_=listener.accept()
        try:
            return connection,self.receipt(connection,route)
        except BaseException:
            connection.close()
            raise

    def verify(self,connection,route,receipt):
        try:
            return self.receipt(connection,route)==receipt
        except (OSError,ValueError,KeyError,TypeError):
            return False


def _read_native_ingress_source(connection,mode,*,deadline=None):
    """Source framing only after exact Unix peer authentication.

    Strip the stream PROXY v1 envelope; HTTP uses the worker-generated
    X-Real-IP header, read without consuming request bytes. HTTPS-origin
    routes use the same framing, then a separate verified TLS transport.
    No upstream connection pool is eligible for this adapter.
    """
    import socket
    import time
    deadline=min(time.monotonic()+3,deadline) if deadline is not None else time.monotonic()+3
    previous=connection.gettimeout()
    try:
        if mode=='TLS_PASSTHROUGH':
            data=bytearray()
            while len(data)<108:
                remaining=deadline-time.monotonic()
                if remaining<=0:
                    raise ValueError('native ingress frame timeout')
                connection.settimeout(remaining)
                byte=connection.recv(1)
                if not byte:
                    break
                data.extend(byte)
                if data.endswith(b'\r\n'):
                    break
            match=re.fullmatch(rb'PROXY (TCP4|TCP6) ([0-9A-Fa-f:.]+) ([0-9A-Fa-f:.]+) ([0-9]{1,5}) ([0-9]{1,5})\r\n',bytes(data))
            if not match:
                raise ValueError('invalid native ingress PROXY frame')
            family=4 if match[1]==b'TCP4' else 6
            source,dest=(ipaddress.ip_address(v.decode('ascii')) for v in (match[2],match[3]))
            if source.version!=family or dest.version!=family or not all(1<=int(p)<=65535 for p in (match[4],match[5])):
                raise ValueError('native ingress PROXY tuple mismatch')
        elif mode=='HTTP':
            while time.monotonic()<deadline:
                connection.settimeout(max(.001,deadline-time.monotonic()))
                data=connection.recv(16385,socket.MSG_PEEK)
                end=data.find(b'\r\n\r\n')
                if end>=0:
                    if end>16384:
                        raise ValueError('native ingress header exceeds bound')
                    break
                if not data or len(data)>=16385:
                    raise ValueError('native ingress header unavailable')
                time.sleep(.01)
            else:
                raise ValueError('native ingress header timeout')
            lines=data[:end].split(b'\r\n')
            if not re.fullmatch(rb'[A-Z]{1,32} [^\x00-\x20\x7f]+ HTTP/1\.[01]',lines[0]):
                raise ValueError('invalid native ingress request line')
            values=[]
            for line in lines[1:]:
                name,sep,value=line.partition(b':')
                if not sep or not re.fullmatch(rb"[!#$%&'*+.^_|\x60~0-9A-Za-z-]+",name):
                    raise ValueError('invalid native ingress header')
                if name.lower()==b'x-real-ip':
                    values.append(value.strip().decode('ascii'))
            if len(values)!=1 or '%' in values[0]:
                raise ValueError('ambiguous native ingress source')
            source=ipaddress.ip_address(values[0])
        else:
            raise ValueError('unsupported native ingress framing')
        if isinstance(source,ipaddress.IPv6Address) and source.ipv4_mapped is not None:
            source=source.ipv4_mapped
        if source.is_unspecified or source.is_multicast or source.is_loopback or source.is_link_local:
            raise ValueError('nonlocal ingress source unavailable')
        return str(source)
    finally:
        connection.settimeout(previous)


def native_origin_tls_context(root, route, *, installed_peer=None):
    """Build exact reviewed origin trust, not a public/system-CA fallback."""
    import ssl
    import drlink_mcp_tls as tls
    from frp_hostname import normalize_web_origin_fields
    if root and Path(root).resolve()==Path('/'):
        if (type(installed_peer) is not NativeWebIngressFrontendPeer
                or type(installed_peer.generation) is not tls.NativeInstalledRelayFrontendGeneration
                or installed_peer.generation.base!=Path('/')
                or not installed_peer.current()
                or not installed_peer.installed_resources.transferred
                or route not in installed_peer.installed_resources.plan['routes']):
            raise ValueError('installed HTTPS origin requires current owned Web route')
    elif installed_peer is not None:
        raise ValueError('installed HTTPS origin peer cannot bind isolated route')
    if (not root or route.get('state')!='REVIEWED_INTENT'
            or route.get('application')!='https'
            or route.get('tls_mode')=='passthrough'
            or route.get('origin_trust')!='SERVER_MANAGED'
            or not isinstance(route.get('origin_trust_sha256'),str)
            or not re.fullmatch(r'[0-9a-f]{64}',route['origin_trust_sha256'])):
        raise ValueError('native HTTPS origin review unavailable')
    fields=normalize_web_origin_fields({
        'origin_tls_name':route.get('origin_tls_name'),
        'origin_trust_ref':route.get('origin_trust_ref')},
        application='https',tls_mode=route.get('tls_mode'))
    if set(fields)!={'origin_tls_name','origin_trust_ref'}:
        raise ValueError('native HTTPS origin identity unavailable')
    raw,_=tls._read_reviewed_origin_trust(root,fields['origin_trust_ref'],
                                         expected_sha256=route['origin_trust_sha256'])
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.check_hostname=True
    context.verify_mode=ssl.CERT_REQUIRED
    if hasattr(context,'hostname_checks_common_name'):
        context.hostname_checks_common_name=False
    context.load_verify_locations(cadata=raw.decode('ascii'))
    context.set_alpn_protocols(['http/1.1'])
    return context,fields['origin_tls_name']


def relay_verified_https_origin(ingress, upstream, *, context, hostname,
                                authorize_fn, idle_timeout):
    """Explicit TLS-aware transport for an already admitted HTTP stream.

    No TLS socket is passed to the raw-FD relay. asyncio owns only the two
    exact connected sockets, performs the authenticated TLS handshake, then
    copies bounded chunks with backpressure and independent revocation/idle
    checks. No DNS lookup, extra connection, pool, or plaintext fallback.
    """
    import asyncio
    import ssl
    import time
    import frp_egress_runtime as runtime
    from frp_egress_control import (AUDIT_UPSTREAM_CLOSED,
        AUDIT_POLICY_REVOKED,AUDIT_IDLE_TIMEOUT,AUDIT_RELAY_FAILURE)
    if (not isinstance(context,ssl.SSLContext) or not context.check_hostname
            or context.verify_mode!=ssl.CERT_REQUIRED
            or context.minimum_version<ssl.TLSVersion.TLSv1_2
            or not isinstance(hostname,str) or not hostname
            or not callable(authorize_fn)
            or not isinstance(idle_timeout,(int,float)) or not 0<idle_timeout<=86400):
        raise ValueError('verified origin TLS transport requires strict admission')

    async def run():
        writers=[]
        tasks=set()
        outcome=AUDIT_RELAY_FAILURE
        last_activity=time.monotonic()

        def allowed():
            try:
                return authorize_fn() is True
            except Exception:
                return False

        async def copy(reader,writer):
            nonlocal last_activity
            while True:
                data=await reader.read(runtime.RELAY_BUF)
                if not data:
                    return
                writer.write(data)
                await writer.drain()
                last_activity=time.monotonic()

        async def monitor():
            while True:
                if not allowed():
                    return AUDIT_POLICY_REVOKED
                if time.monotonic()-last_activity>=idle_timeout:
                    return AUDIT_IDLE_TIMEOUT
                await asyncio.sleep(min(runtime.SESSION_REVALIDATE_INTERVAL,idle_timeout))

        try:
            if not allowed():
                return AUDIT_POLICY_REVOKED
            upstream.setblocking(False)
            # A deadline bounds the handshake; there is no application data
            # until verification succeeds and authority is checked again.
            upstream_reader,upstream_writer=await asyncio.wait_for(
                asyncio.open_connection(sock=upstream,ssl=context,server_hostname=hostname,
                                        ssl_handshake_timeout=5.0,limit=runtime.RELAY_BUF),5.0)
            writers.append(upstream_writer)
            if not allowed():
                return AUDIT_POLICY_REVOKED
            ssl_object=upstream_writer.get_extra_info('ssl_object')
            if (ssl_object is None or ssl_object.selected_alpn_protocol() not in (None,'http/1.1')
                    or not any(kind=='DNS' for kind,_ in ssl_object.getpeercert().get('subjectAltName',()))):
                return AUDIT_RELAY_FAILURE
            ingress.setblocking(False)
            ingress_reader,ingress_writer=await asyncio.open_connection(
                sock=ingress,limit=runtime.RELAY_BUF)
            writers.append(ingress_writer)
            for writer in writers:
                writer.transport.set_write_buffer_limits(high=runtime.RELAY_MAX_BUFFER,
                                                         low=runtime.RELAY_BUF)
            if not allowed():
                return AUDIT_POLICY_REVOKED
            last_activity=time.monotonic()
            request=asyncio.ensure_future(copy(ingress_reader,upstream_writer))
            response=asyncio.ensure_future(copy(upstream_reader,ingress_writer))
            watch=asyncio.ensure_future(monitor())
            tasks={request,response,watch}
            while tasks:
                done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
                if watch in done:
                    outcome=watch.result()
                    return outcome
                if response in done:
                    response.result()
                    if not allowed():
                        return AUDIT_POLICY_REVOKED
                    if not request.done():
                        request.cancel()
                    # drain() alone only reaches the low water mark. Close
                    # the plaintext response stream gracefully so the final
                    # buffered bytes are not discarded; keep the monitor
                    # active and impose a finite close deadline.
                    ingress_writer.close()
                    closing=asyncio.ensure_future(ingress_writer.wait_closed())
                    tasks.add(closing)
                    finished,_=await asyncio.wait({closing,watch},timeout=5.0,
                                                  return_when=asyncio.FIRST_COMPLETED)
                    if watch in finished:
                        return watch.result()
                    if closing not in finished:
                        return AUDIT_RELAY_FAILURE
                    closing.result()
                    return AUDIT_UPSTREAM_CLOSED
                if request in done:
                    request.result()
                    # TLS transports cannot safely half-close the raw FD.
                    # HTTP framing completes the request; await the response
                    # or the bounded idle/revocation monitor.
                    tasks.remove(request)
            return outcome
        except (OSError,ValueError,asyncio.TimeoutError):
            return AUDIT_RELAY_FAILURE
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks,return_exceptions=True)
            # Abort instead of flushing queued application bytes after
            # revocation or an uncertain TLS/transport failure.
            for writer in writers:
                writer.transport.abort()
            for conn in (ingress,upstream):
                conn.close()

    try:
        return asyncio.run(run())
    finally:
        # Includes loop-creation/handshake errors before writer ownership.
        ingress.close()
        upstream.close()


def _direct_ingress_kernel_absent(port,inode):
    """Conservative dual-stack kernel check, including replacement listeners."""
    try:
        for table in ('/proc/net/tcp','/proc/net/tcp6'):
            with open(table,encoding='ascii') as stream:
                for line in list(stream)[1:]:
                    parts=line.split()
                    if len(parts)<10:
                        return False
                    if parts[3]=='0A' and (int(parts[1].rsplit(':',1)[1],16)==port
                            or int(parts[9])==inode):
                        return False
        return True
    except (OSError,ValueError,IndexError):
        return False


class NativeDirectIngressListener:
    """Owner-transferred raw TCP fixture listener, never an installed port grant.

    The native supervisor validates the exact route and port authority before
    creating this receipt. No caller-provided source address is trusted.
    """
    def __init__(self,listener,route):
        import socket
        import threading
        from copy import deepcopy
        self.listener=listener
        self.route=deepcopy(route)
        self.retired=threading.Event()
        self._accept_lock=threading.Lock()
        self._scheduler=None
        self.endpoint=listener.getsockname()
        self.family=listener.family
        self.identity=self._identity()
        address=ipaddress.ip_address(self.endpoint[0])
        validate_isolated_web_destinations(
            {'ipv%d'%address.version:str(address)},address.version==6)
        if not 1024<self.endpoint[1]<=65535:
            raise ValueError('direct fixture port unavailable')
        # No shared kernel listener or implicit dual-stack binding.
        if (listener.getsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT)
                or self.family==socket.AF_INET6
                and not listener.getsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY)):
            raise ValueError('direct fixture listener is not exclusive')
        listener.setblocking(False)

    def _identity(self):
        import socket
        if (self.listener.family not in (socket.AF_INET,socket.AF_INET6)
                or self.listener.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM
                or self.listener.getsockopt(socket.SOL_SOCKET,socket.SO_PROTOCOL)!=socket.IPPROTO_TCP
                or self.listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=1):
            raise ValueError('direct fixture requires a TCP listener')
        info=os.fstat(self.listener.fileno())
        if not stat.S_ISSOCK(info.st_mode):
            raise ValueError('direct fixture socket identity unavailable')
        return (info.st_dev,info.st_ino)

    def current(self,route):
        import socket
        try:
            return (not self.retired.is_set() and route==self.route
                    and self.listener.family==self.family
                    and self.listener.gettimeout()==0.0
                    and self.listener.getsockname()==self.endpoint
                    and self._identity()==self.identity
                    and not self.listener.getsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT)
                    and (self.family!=socket.AF_INET6 or self.listener.getsockopt(
                        socket.IPPROTO_IPV6,socket.IPV6_V6ONLY)==1))
        except (OSError,ValueError):
            return False

    def claim_scheduler(self,scheduler):
        with self._accept_lock:
            if self._scheduler is not None or not self.current(self.route):
                raise ValueError('direct fixture already scheduled or retired')
            self._scheduler=scheduler

    def accept(self,route,scheduler):
        with self._accept_lock:
            if self._scheduler is not scheduler or scheduler is None or not self.current(route):
                raise ValueError('direct fixture accept owner unavailable')
            conn,_=self.listener.accept()
            try:
                conn.settimeout(3)
                receipt=(os.fstat(conn.fileno()).st_ino,conn.getsockname(),conn.getpeername())
                if not self.verify(conn,route,receipt,scheduler):
                    raise ValueError('direct fixture connection receipt unavailable')
                return conn,receipt
            except BaseException:
                conn.close()
                raise

    def verify(self,conn,route,receipt,scheduler):
        try:
            local=conn.getsockname()
            return (self._scheduler is scheduler and scheduler is not None
                    and self.current(route) and conn.family==self.family
                    and local==self.endpoint
                    and receipt==(os.fstat(conn.fileno()).st_ino,local,conn.getpeername()))
        except (OSError,ValueError):
            return False

    def retire(self):
        self.retired.set()
        with self._accept_lock:
            self.listener.close()

    def absent(self):
        # Closed local descriptor is insufficient if a duplicated or
        # independently replaced listener still holds the reserved port.
        if not self.retired.is_set() or self.listener.fileno()!=-1:
            return False
        return _direct_ingress_kernel_absent(self.endpoint[1],self.identity[1])


class NativeWebIngressSourceBindings:
    """Exact one-use ingress-to-stock-FRPS TCP source correlation.

    The broker owns the actual accepted ingress socket and the downstream
    socket. Register the reserved ephemeral source port before connect: the
    native FRP callback may arrive before connect() returns. A matching
    callback is usable only while both sockets are owned and the downstream
    socket is connected to the exact supervised FRPS child. No HTTP header,
    caller-supplied address or loopback fallback supplies a policy identity.

    Source correlation alone is not an activation grant. The common
    Remote Access evaluator denies pending publications unless the installed
    public scheduler and exact durable lease separately prove admission.
    """
    def __init__(self,scope,*,authority_current,peer_current,capacity=128):
        import threading
        _validate_web_relay_scope(scope)
        if (not callable(authority_current) or not callable(peer_current)
                or type(capacity) is not int or not 1<=capacity<=256):
            raise ValueError('invalid ingress source binding authority')
        from copy import deepcopy
        self.scope=deepcopy(scope)
        self.authority_current=authority_current
        self.peer_current=peer_current
        self.capacity=capacity
        self.lock=threading.Lock()
        self.pending={}
        self.closed=False

    @staticmethod
    def _tcp_source(connection):
        import socket
        if (connection.family not in (socket.AF_INET,socket.AF_INET6)
                or connection.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM
                or connection.getsockopt(socket.SOL_SOCKET,socket.SO_PROTOCOL)!=socket.IPPROTO_TCP
                or connection.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)):
            raise ValueError('ingress source requires a connected TCP socket')
        addr=connection.getpeername()
        ip=ipaddress.ip_address(addr[0])
        if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip=ip.ipv4_mapped
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            raise ValueError('nonlocal ingress source unavailable')
        if not 1<=addr[1]<=65535:
            raise ValueError('invalid accepted ingress peer port')
        return str(ip)

    def accept_direct(self,listener,proxy_name,*,owner,scheduler,accepted):
        """Accept one connection on an owned, already provisioned TCP listener.

        The caller selects the reviewed per-route listener. This method does
        not bind, publish, or choose a public port. No source metadata is
        accepted from the client. Hostname multiplexing needs a separate
        trusted transport adapter.
        """
        import socket
        route=self.scope['routes'].get(proxy_name)
        if (not isinstance(owner,NativeDirectIngressListener) or owner.listener is not listener
                or not owner.current(route) or proxy_name not in self.scope['routes'] or self.closed
                or listener.family not in (socket.AF_INET,socket.AF_INET6)
                or listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=1
                or listener.getsockopt(socket.SOL_SOCKET,socket.SO_PROTOCOL)!=socket.IPPROTO_TCP
                or self.authority_current() is not True):
            raise ValueError('direct ingress listener or authority unavailable')
        conn,receipt=accepted
        try:
            if not owner.verify(conn,route,receipt,scheduler):
                raise ValueError('direct ingress connection ownership changed')
            source=self._tcp_source(conn)
            local=conn.getsockname()
            bound=listener.getsockname()
            if local[1]!=bound[1] or (
                    not ipaddress.ip_address(bound[0]).is_unspecified and local[0]!=bound[0]):
                raise ValueError('accepted ingress listener changed')
            def source_proof():
                return owner.verify(conn,route,receipt,scheduler) and self._tcp_source(conn)==source
            if not source_proof():
                raise ValueError('direct ingress ownership changed')
            return self._connect(conn,proxy_name,source,source_proof=source_proof)
        except BaseException:
            conn.close()
            raise

    def accept_frontend(self,listener,proxy_name,*,frontend_peer,mode,accepted,policy_route=None):
        if (not isinstance(frontend_peer,NativeWebIngressFrontendPeer)
                or self.closed or proxy_name not in self.scope['routes']
                or self.authority_current() is not True):
            raise ValueError('native frontend ingress authority unavailable')
        route=self.scope['routes'][proxy_name]
        ingress,receipt=accepted
        try:
            if policy_route is None:
                policy_route=route
            if (not isinstance(policy_route,dict) or
                    {k:v for k,v in policy_route.items() if k!="generation"}!={k:v for k,v in route.items() if k!="generation"}
                    or type(policy_route.get("generation")) is not int
                    or policy_route["generation"] not in (route["generation"],route["generation"]+1)):
                raise ValueError("native frontend policy route changed transport")
            if not frontend_peer._route_listener_current(policy_route,listener) or not frontend_peer.verify(ingress,policy_route,receipt):
                raise ValueError('native frontend ingress ownership changed')
            source=_read_native_ingress_source(ingress,mode)
            if not frontend_peer.verify(ingress,policy_route,receipt):
                raise ValueError('native frontend ingress peer changed')
            return self._connect(ingress,proxy_name,source,
                source_proof=lambda:frontend_peer.verify(ingress,policy_route,receipt))
        except BaseException:
            ingress.close()
            raise

    def _connect(self,ingress,proxy_name,source,*,source_proof=None):
        import socket
        import time
        route=self.scope['routes'].get(proxy_name)
        if route is None or self.authority_current() is not True:
            raise ValueError('ingress route authority unavailable')
        upstream=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        record=None
        try:
            upstream.settimeout(3)
            # Explicitly do not use SO_REUSEADDR/PORT: ownership of this
            # reserved source port must remain exclusive through callback.
            upstream.bind(('127.0.0.1',0))
            local=upstream.getsockname()
            key=(proxy_name,local[1])
            import threading
            record={'ingress':ingress,'upstream':upstream,'source':source,
                    'route':route,'deadline':time.monotonic()+10,'consumed':False,
                    'decision':None,'decided':threading.Event(),'source_proof':source_proof}
            with self.lock:
                if self.closed or len(self.pending)>=self.capacity or key in self.pending:
                    raise ValueError('ingress source correlation capacity unavailable')
                self.pending[key]=record
            upstream.connect(('127.0.0.1',route['relay_port']))
            if self.authority_current() is not True:
                raise ValueError('ingress route authority changed')
            return key,ingress,upstream
        except BaseException:
            if record is not None:
                with self.lock:
                    if self.pending.get(key) is record:
                        self.pending.pop(key)
            upstream.close()
            raise

    def consume(self,route,remote_addr):
        """Consume the exact native NewUserConn correlation, never a grant."""
        import time
        if not isinstance(route,dict) or not isinstance(remote_addr,str):
            raise ValueError('invalid ingress callback correlation')
        match=re.fullmatch(r'127\.0\.0\.1:([0-9]{1,5})',remote_addr)
        if not match or not 1<=int(match[1])<=65535:
            raise ValueError('ingress callback has no owned downstream socket')
        key=(route.get('proxy_name'),int(match[1]))
        with self.lock:
            record=self.pending.get(key)
            if (self.closed or record is None or record['consumed']
                    or record['deadline']<=time.monotonic()
                    or record['route']!=route or self.scope['routes'].get(key[0])!=route):
                raise ValueError('ingress callback correlation unavailable')
            # Consume before external checks. A failed or duplicate callback
            # can never re-use the same reservation.
            record['consumed']=True
            upstream=record['upstream']
            ingress=record['ingress']
            peer=self.peer_current()
            if (self.authority_current() is not True
                    or not isinstance(peer,LinuxRelayProcessPeer)
                    or (record['source_proof']() is not True if record.get('source_proof') is not None
                        else self._tcp_source(ingress)!=record['source'])
                    or upstream.getsockname()!=('127.0.0.1',key[1])
                    or not peer.owns(upstream,peer_port=route['relay_port'],expected_local_port=key[1])):
                raise ValueError('ingress callback kernel peer proof failed')
            return record['source']

    def complete(self,route,remote_addr,allowed):
        """Record only the existing policy evaluator's decision."""
        import time
        match=re.fullmatch(r'127\.0\.0\.1:([0-9]{1,5})',remote_addr)
        if not match or type(allowed) is not bool:
            return False
        key=(route.get('proxy_name'),int(match[1]))
        with self.lock:
            record=self.pending.get(key)
            if (self.closed or record is None or record['route']!=route
                    or not record['consumed'] or record['decision'] is not None
                    or record['deadline']<=time.monotonic()):
                return False
            record['decision']=allowed
            record['decided'].set()
            return True

    def wait_admission(self,key,ingress,upstream):
        """Do not copy any application data before canonical admission."""
        import time
        with self.lock:
            record=self.pending.get(key)
            if (self.closed or record is None or record['ingress'] is not ingress
                    or record['upstream'] is not upstream):
                return False
            event=record['decided']
            remaining=max(0,record['deadline']-time.monotonic())
        if not event.wait(remaining):
            return False
        with self.lock:
            return (not self.closed and self.pending.get(key) is record
                    and record['consumed'] and record['decision'] is True
                    and record['deadline']>time.monotonic()
                    and self.authority_current() is True)

    def empty(self):
        with self.lock:
            return not self.pending

    def close_connection(self,key,ingress,upstream):
        with self.lock:
            record=self.pending.get(key)
            if (record is None or record['ingress'] is not ingress
                    or record['upstream'] is not upstream):
                raise ValueError('ingress connection ownership mismatch')
            self.pending.pop(key)
            # Close while holding the correlation lock so a consumed port
            # cannot be reassigned while another callback is checking it.
            for conn in (ingress,upstream):
                conn.close()

    def retire(self):
        import socket
        with self.lock:
            self.closed=True
            for record in self.pending.values():
                record['decided'].set()
                # Wake the owner without closing an fd while its native
                # relay might still be using it. The owning worker closes
                # both sockets; release must observe the registry empty.
                for conn in (record['ingress'],record['upstream']):
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError as exc:
                        _LOG.debug('Retired connection shutdown not confirmed; owner must close: %s',type(exc).__name__)


def read_private_native_relay_inventory(scope,peer,*,inventory_password):
    """Read only the exact supervised FRPS's private native client registry.

    Authenticate the connected kernel socket before sending the Basic secret.
    Never follow redirects, environment proxy configuration or reconnect to a
    replacement process. The password is passed only in memory from the
    owner-only session configuration; never expose it in a receipt or log.
    """
    import base64
    import http.client
    import time
    _validate_web_relay_scope(scope)
    if not isinstance(peer,LinuxRelayProcessPeer):
        raise ValueError('native inventory requires supervised process identity')
    if not isinstance(inventory_password,str) or not re.fullmatch(r'[0-9a-f]{64}',inventory_password):
        raise ValueError('invalid private native inventory credentials')
    port=scope['inventory_port']
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
    try:
        conn.connect()
        conn.auto_open=0
        # TCP connect may finish before the supervised child accepts.
        # Observe only this already-connected socket, without sending
        # credentials or reconnecting while ownership is unconfirmed.
        connected=conn.sock
        deadline=time.monotonic()+0.5
        while not peer.owns(connected,peer_port=port):
            if (conn.sock is not connected or not peer._current()
                    or time.monotonic()>=deadline):
                raise ValueError('native inventory process identity mismatch')
            time.sleep(0.01)
        if conn.sock is not connected:
            raise ValueError('native inventory process identity mismatch')
        authorization='Basic '+base64.b64encode(
            ('drlink-relay:'+inventory_password).encode('ascii')).decode('ascii')
        conn.request('GET','/api/clients',headers={'Authorization':authorization,
            'Accept':'application/json','Connection':'keep-alive'})
        response=conn.getresponse()
        if (response.status!=200 or conn.sock is not connected
                or not peer.owns(connected,peer_port=port)):
            raise ValueError('native inventory response is not authenticated')
        raw=response.read(1024*1024+1)
        if len(raw)>1024*1024:
            raise ValueError('native inventory response exceeds bound')
        inventory=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_json)
        if not isinstance(inventory,list) or len(inventory)>32:
            raise ValueError('invalid native inventory response')
        return inventory
    except (OSError,ValueError,http.client.HTTPException) as exc:
        # Do not propagate HTTP payloads, credentials or private paths.
        raise ValueError('private native relay inventory unavailable') from exc
    finally:
        conn.close()


class WebRelaySessionFence:
    """One-shot native session state, used only behind a private callback boundary.

    A failed Login consumes the lane, not an owner's enrollment. The supervisor
    must retire and reprovision the isolated lane on disconnect, rejection or
    restart. Do not construct this from a callback request. Native inventory
    must be obtained from that exact FRPS process over an authenticated local
    channel; a payload supplied by frpc is not inventory.
    """
    def __init__(self,scope):
        import threading
        from copy import deepcopy
        _validate_web_relay_scope(scope)
        self._scope=deepcopy(scope)
        self._lock=threading.RLock()
        self._login_seen=False
        self._run_id=None
        self._retired=False

    def retire(self):
        with self._lock:
            self._retired=True

    @property
    def retired(self):
        with self._lock:
            return self._retired

    def review_login(self,content):
        """Pre-auth hook: reject reuse; never infer authenticated RunID."""
        with self._lock:
            if self._retired or self._login_seen:
                raise ValueError('relay session must be reprovisioned before Login')
            if (not isinstance(content,dict) or content.get('client_id')!=self._scope['owner_id']
                    or content.get('user') not in ('',None) or content.get('run_id')
                    or content.get('client_spec') not in (None,{})):
                raise ValueError('relay Login identity or reconnect mismatch')
            self._login_seen=True

    def bind_native_control(self,inventory):
        """Bind only one exact online FRP native client registry record.

        The native API exposes online and RunID but not ControlID. This is why
        every subsequent Login, including a same-RunID reconnect, is refused
        in the one-shot lane. Inventory loss or disagreement retires it.
        """
        with self._lock:
            if self._retired or not self._login_seen:
                raise ValueError('relay Login not reviewed or lane retired')
            if not isinstance(inventory,list) or any(not isinstance(r,dict) for r in inventory):
                self._retired=True
                raise ValueError('native relay inventory unavailable')
            online=[r for r in inventory if r.get('online') is True]
            if len(online)!=1:
                self._retired=True
                raise ValueError('native relay control is not exclusive and online')
            row=online[0]
            run_id=row.get('runID')
            if (row.get('clientID')!=self._scope['owner_id'] or row.get('user')!=''
                    or not isinstance(run_id,str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',run_id)
                    or (self._run_id is not None and self._run_id!=run_id)):
                self._retired=True
                raise ValueError('native relay control identity changed')
            self._run_id=run_id

    def online_control_current(self,inventory):
        """Read-only status; never bind or retire a session from a display query."""
        with self._lock:
            if (self._retired or not self._login_seen or not self._run_id
                    or not isinstance(inventory,list)
                    or any(not isinstance(row,dict) for row in inventory)):
                return False
            online=[row for row in inventory if row.get('online') is True]
            return (len(online)==1 and online[0].get('clientID')==self._scope['owner_id']
                    and online[0].get('user')=='' and online[0].get('runID')==self._run_id)

    def callback_binding(self,op,content):
        with self._lock:
            if self._retired or not self._run_id:
                raise ValueError('relay callback has no verified online control')
            return web_relay_callback_binding(self._scope,authenticated_run_id=self._run_id,
                                              op=op,content=content)


def prepare_web_relay_fixture(plane, plan, *, workspace, relay_bindings, control_ports,
                              access_ports, reserved_ports=()):
    """Materialize isolated FRPS/frpc configs for native transport qualification.

    Stock FRP 0.71.0 TCP listeners all use the instance's ProxyBindAddr.
    Rebinding the installed instance would break existing public services.
    For this fixture only, use an independent loopback instance per reviewed
    route with one allowed port and a fresh, route-scoped token. No live
    control endpoint, shared product token or Agent runtime is modified.
    Pending canonical policy remains disabled; a positive native policy
    fixture must use its own explicitly configured test publication.
    """
    import tempfile
    import secrets
    import frp_server_config as server_config
    from frp_infrastructure_ports import infrastructure_ports, service_port_range, tcp_relay_port_range

    if not plane.root or Path(plane.root).resolve() == Path('/'):
        raise ValueError('relay fixture requires an isolated native fixture root')
    root = Path(plane.root).resolve(strict=True)
    fixture_root = os.environ.get('FRP_DEPLOY_TEST_ROOT')
    if not fixture_root or Path(fixture_root).resolve(strict=True) != root:
        raise ValueError('relay fixture requires an explicitly selected native test root')
    workspace = Path(workspace).resolve(strict=True)
    if workspace != root and root not in workspace.parents:
        raise ValueError('relay workspace must be inside the fixture root')
    info = workspace.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('relay workspace must be owner-only')
    assert_pending_web_ingress_plan_current(plane,plan)
    cfg = server_config.load_config(root/'etc/drlink/config.json')
    forbidden = set(reserved_ports) | infrastructure_ports(cfg) | {80,443}
    for low,high in (service_port_range(cfg),tcp_relay_port_range(cfg)):
        forbidden.update(range(low,high+1))
    forbidden.update(int(r[0]) for r in plane.conn.execute(
        "SELECT public_port FROM port_reservations WHERE released=0 AND public_port IS NOT NULL"))
    selected = validate_web_ingress_relay_bindings(plan,relay_bindings,reserved_ports=forbidden)
    ids = {r['id'] for r in selected}
    if not isinstance(control_ports,dict) or not isinstance(access_ports,dict) or (
            set(control_ports)!=ids or set(access_ports)!=ids):
        raise ValueError('control and access ports must match reviewed routes')
    used = forbidden | {b['port'] for b in relay_bindings.values()}
    for ports in (control_ports,access_ports):
        for port in ports.values():
            if type(port) is not int or not 1024 < port <= 65535 or port in used:
                raise ValueError('relay fixture control/access port is reserved or duplicated')
            used.add(port)

    directory = tempfile.TemporaryDirectory(prefix='web-relay-',dir=str(workspace))
    base = Path(directory.name)

    def write(path,data):
        fd = os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(data.encode('utf-8'))
            stream.flush()
            os.fsync(stream.fileno())

    try:
        routes = {}
        for route in selected:
            rid = route['id']
            binding = relay_bindings[rid]
            target = route['selector']['destination']
            # Only a local origin is supported by this native fixture. Never
            # silently dial a real customer endpoint from a test candidate.
            if target['target_mode'] != 'self' or target['target_host'] != '127.0.0.1':
                raise ValueError('relay fixture requires a reviewed this-host loopback origin')
            local_port = route['selector']['service']['port']
            if type(local_port) is not int or not 1024 < local_port <= 65535 or local_port in used:
                raise ValueError('relay fixture origin port conflicts with a candidate listener')
            proxy = route['proxy_name']
            if not isinstance(proxy,str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',proxy):
                raise ValueError('invalid reviewed relay proxy identity')
            item = base/hashlib.sha256(rid.encode('utf-8')).hexdigest()
            item.mkdir(mode=0o700)
            token = item/'token'
            write(token,secrets.token_hex(32))
            # Fixture TLS uses an ephemeral leaf and trust anchor issued only
            # for this loopback control path. No production PKI is read.
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
            from datetime import datetime, timedelta, timezone
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'drlink-relay-fixture')])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1))
                    .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
                    .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
                    .sign(key,hashes.SHA256()))
            cert_path,key_path = item/'control.crt',item/'control.key'
            write(cert_path,cert.public_bytes(serialization.Encoding.PEM).decode('ascii'))
            write(key_path,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()).decode('ascii'))
            # TOML quoted strings are emitted via JSON escaping; the file
            # paths are absolute and no secrets appear in the config text.
            q = json.dumps
            server = '\n'.join([
                'bindAddr = "127.0.0.1"',
                'bindPort = %d' % control_ports[rid],
                'proxyBindAddr = "127.0.0.1"',
                'auth.method = "token"',
                'auth.tokenSource.type = "file"',
                'auth.tokenSource.file.path = %s' % q(str(token)),
                'auth.additionalScopes = ["HeartBeats", "NewWorkConns"]',
                'transport.tls.force = true',
                'transport.tls.certFile = %s' % q(str(cert_path)),
                'transport.tls.keyFile = %s' % q(str(key_path)),
                'allowPorts = [{ single = %d }]' % binding['port'],
                '[[httpPlugins]]',
                'name = "frp-access"',
                'addr = "127.0.0.1:%d"' % access_ports[rid],
                'path = "/access-auth"',
                'ops = ["NewProxy", "NewUserConn"]',
            ])+'\n'
            agent = '\n'.join([
                'serverAddr = "127.0.0.1"',
                'serverPort = %d' % control_ports[rid],
                'auth.method = "token"',
                'auth.tokenSource.type = "file"',
                'auth.tokenSource.file.path = %s' % q(str(token)),
                'auth.additionalScopes = ["HeartBeats", "NewWorkConns"]',
                'transport.tls.enable = true',
                'transport.tls.trustedCaFile = %s' % q(str(cert_path)),
                'transport.tls.serverName = "127.0.0.1"',
                '[[proxies]]',
                'name = %s' % q(proxy),
                'type = "tcp"',
                'localIP = "127.0.0.1"',
                'localPort = %d' % local_port,
                'remotePort = %d' % binding['port'],
            ])+'\n'
            write(item/'frps.toml',server)
            write(item/'frpc.toml',agent)
            routes[rid] = {'proxy_name':proxy,'publication_id':rid,'owner_id':route['owner_id'],
                'generation':route['generation'],'selector_digest':route['selector_digest'],
                'server_epoch':plan['server_epoch'],'target_host':target['target_host'],
                'target_mode':target['target_mode'],'target_port':local_port,
                'control_port':control_ports[rid],'access_port':access_ports[rid],
                'relay_port':binding['port'],'frps_config':str(item/'frps.toml'),
                'frpc_config':str(item/'frpc.toml'),
                'frps_sha256':hashlib.sha256(server.encode('utf-8')).hexdigest(),
                'frpc_sha256':hashlib.sha256(agent.encode('utf-8')).hexdigest()}
        assert_pending_web_ingress_plan_current(plane,plan)
        manifest={'state':'NOT_ACTIVE','transport':'LOOPBACK_QUALIFICATION_ONLY',
                  'plan_digest':plan['digest'],'routes':routes}
        write(base/'manifest.json',json.dumps(manifest,sort_keys=True,indent=2))
        return directory,manifest
    except Exception:
        directory.cleanup()
        raise


def _materialize_web_ingress_material(plane,plan,*,root,write,origin_trust_files=None,certificate_successor=None):
    """Copy only reviewed staged material into caller-owned private files."""
    import drlink_mcp_tls as tls
    cert_files, trust_files, trust_digests = {}, {}, {}
    supplied = origin_trust_files or {}
    required = {r['id'] for r in plan['routes'] if r['state']=='REVIEWED_INTENT' and r.get('origin_tls_name')}
    named = {r['id'] for r in plan['routes'] if r['id'] in required and r.get('origin_trust_ref')}
    if not isinstance(supplied,dict) or set(supplied)!=required-named:
        raise ValueError('candidate origin trust set must match reviewed HTTPS origins')
    for route in plan['routes']:
        if route['state']!='REVIEWED_INTENT':
            continue
        if 'certificate' in route:
            expected = route['certificate']
            scope = expected['scope_id']
            if certificate_successor is not None and route['id'] in certificate_successor['affected_publications']:
                cert,key=tls._reviewed_retained_certificate_material(plane,certificate_successor,route['hostname'])
            else:
                cert,key = tls._reviewed_remote_service_material(plane.root,route['hostname'],
                    {**expected,'revision':route['certificate_revision']})
            if scope not in cert_files:
                cert_files[scope] = {'certificate':write(scope+'.crt',cert),
                                     'private_key':write(scope+'.key',key)}
        if route['id'] in required:
            if route['id'] in named:
                raw,_ = tls._read_reviewed_origin_trust(plane.root,route['origin_trust_ref'],
                    expected_sha256=route['origin_trust_sha256'])
            else:
                source = Path(supplied[route['id']]).resolve(strict=True)
                if root not in source.parents or Path(supplied[route['id']]).is_symlink():
                    raise ValueError('candidate origin trust file must belong to the fixture root')
                raw = tls._read_remote_service_material(source,nofollow=True)
                # Fixture-only explicit CA path; named references cannot be overridden.
                tls._strict_remote_service_chain(raw)
            digest = hashlib.sha256(raw).hexdigest()
            trust_digests[route['id']] = digest
            trust_files[route['id']] = write('trust-'+hashlib.sha256(route['id'].encode()).hexdigest()+'.pem',raw)
    return cert_files,trust_files,trust_digests


def prepare_web_ingress_candidate(plane, plan, *, workspace, relay_bindings,
                                  origin_trust_files=None, http_port, https_port,
                                  tls_internal_port, stream_module_path, native_socket_dir=None, native_ipv6=False,
                                  certificate_successor=None):
    """Materialize an isolated candidate under an explicit native fixture root.

    The returned TemporaryDirectory owns every derived file and must stay
    alive for the test. This is deliberately unavailable for the installed
    root; it cannot publish a route or replace live frontend/certificate files.
    """
    import tempfile
    import drlink_mcp_tls as tls

    if not plane.root or Path(plane.root).resolve() == Path('/'):
        raise ValueError('candidate materialization requires an isolated native fixture root')
    root = Path(plane.root).resolve(strict=True)
    workspace = Path(workspace).resolve(strict=True)
    if workspace != root and root not in workspace.parents:
        raise ValueError('candidate workspace must be inside the fixture root')
    info = workspace.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('candidate workspace must be owner-only')
    if native_socket_dir is not None:
        native_socket_dir=Path(native_socket_dir)
        if (not native_socket_dir.is_absolute()
                or native_socket_dir.resolve(strict=True)!=native_socket_dir
                or root not in native_socket_dir.parents):
            raise ValueError('native ingress directory must belong to the fixture root')
        info=native_socket_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid==0 or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError('native ingress requires pre-provisioned worker-only directory')
    def recheck():
        if certificate_successor is None:
            assert_pending_web_ingress_plan_current(plane,plan)
        else:
            fresh=tls.review_retained_web_certificate_successor(plane,scope=certificate_successor['scope_id'],
                revision=certificate_successor['base_revision'],candidate_revision=certificate_successor['candidate_revision'])
            if fresh!=certificate_successor or plan!=fresh['successor']:
                raise ValueError('detached certificate successor changed')
    recheck()
    directory = tempfile.TemporaryDirectory(prefix='web-ingress-',dir=str(workspace))
    base = Path(directory.name)

    def write(name, data):
        path = base/name
        fd = os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return str(path)

    try:
        cert_files,trust_files,trust_digests=_materialize_web_ingress_material(
            plane,plan,root=root,write=write,origin_trust_files=origin_trust_files,certificate_successor=certificate_successor)
        (base/'nginx').mkdir(mode=0o700)
        rendered = render_web_ingress_candidate(plan,relay_bindings=relay_bindings,
            certificate_files=cert_files,origin_trust_files=trust_files,
            http_port=http_port,https_port=https_port,tls_internal_port=tls_internal_port,
            stream_module_path=stream_module_path,pid_path=str(base/'nginx.pid'),temp_root=str(base/'nginx'),
            native_socket_dir=native_socket_dir,native_ipv6=native_ipv6)
        # Recheck all selectors, topology, and staged cert selection after the
        # candidate copies. A concurrent rotation cannot silently replace them.
        recheck()
        config_path = write('nginx.conf',rendered.encode('utf-8'))
        manifest = {'state':'NOT_ACTIVE','transport':plan['transport'],'plan_digest':plan['digest'],
                    'config_sha256':hashlib.sha256(rendered.encode('utf-8')).hexdigest(),
                    'relay_bindings_digest':_web_ingress_digest(relay_bindings),
                    'origin_trust_sha256':trust_digests,
                    'native_source_transport':native_socket_dir is not None,'native_ipv6':native_ipv6}
        write('manifest.json',json.dumps(manifest,sort_keys=True,indent=2).encode('utf-8'))
        return directory, config_path, manifest
    except Exception:
        directory.cleanup()
        raise


def remote_service_idle_timeout_seconds(config):
    """Validate the idle timeout for shared-443 TLS passthrough routes."""
    value = config.get(
        'remote_service_idle_timeout_seconds',
        DEFAULT_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS,
    )
    if type(value) is not int or not (
        MIN_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS
        <= value
        <= MAX_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS
    ):
        raise ValueError(
            'remote_service_idle_timeout_seconds must be an integer from %d to %d'
            % (MIN_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS, MAX_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS)
        )
    return value


def _require_error_log(value):
    """Allow absolute paths or nginx special targets (stderr / syslog:...)."""
    text = str(value or '').strip()
    if text in ('stderr', '/dev/stderr', 'stdout', '/dev/stdout'):
        return text
    if text.startswith('syslog:'):
        if '..' in text or any(ch in text for ch in '\r\n\x00'):
            raise ValueError('error_log syslog target is invalid')
        return text
    return _require_abs_path(text, 'error_log')


def _mcp_location_block(mcp_bridge_port):
    """Shared /mcp + OAuth locations for private-CA and public-MCP server blocks."""
    return '''
        location = /mcp {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Authorization $http_authorization;
            proxy_set_header MCP-Protocol-Version $http_mcp_protocol_version;
            proxy_set_header Mcp-Method $http_mcp_method;
            proxy_set_header Mcp-Name $http_mcp_name;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_read_timeout 3600s;
            proxy_send_timeout 3600s;
            proxy_connect_timeout 10s;
            proxy_buffering off;
            proxy_request_buffering off;
            add_header X-Accel-Buffering no;
            client_max_body_size 2m;
        }

        location = /.well-known/oauth-protected-resource {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
        }

        location = /.well-known/oauth-protected-resource/mcp {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
        }

        location = /.well-known/oauth-authorization-server {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
        }

        location = /oauth/token {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Authorization $http_authorization;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
        }

        location = /oauth/authorize {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
        }

        location = /oauth/continue {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
        }

        location = /oauth/register {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
            client_max_body_size 64k;
        }

        location = /register {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
            client_max_body_size 64k;
        }

        location = /oauth/revoke {
            proxy_pass http://127.0.0.1:%(port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Authorization $http_authorization;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_connect_timeout 10s;
        }
''' % {'port': mcp_bridge_port}


def validate_pinned_endpoint_roles(*, allocator_url, control_host, frontend_port,
                                   mcp_hostname, mcp_mode):
    """Reject incompatible TLS identities before publishing a frontend.

    TLS certificate selection occurs at SNI/port, before an HTTP path is
    available. A public MCP leaf cannot satisfy a Private CA pinned allocator
    or WSS Agent using the same authority. Do not silently change Agent trust.
    PRIVATE_CA mode deliberately uses the existing DRLink CA.
    """
    from urllib.parse import urlsplit

    if str(mcp_mode or "").upper() not in ("AUTO_ACME", "USER_CERTIFICATE"):
        return
    def normalize(host):
        return str(host or "").strip().strip("[]").rstrip(".").casefold()
    mcp = normalize(mcp_hostname)
    if not mcp:
        return
    allocator = urlsplit(str(allocator_url or ""))
    allocator_collision = (
        allocator.scheme.lower() == "https"
        and normalize(allocator.hostname) == mcp
        and (allocator.port or 443) == int(frontend_port)
    )
    if normalize(control_host) == mcp or allocator_collision:
        raise ValueError(
            "ENDPOINT_TLS_ROLE_CONFLICT: public MCP TLS authority %s:%s overlaps "
            "the Private CA pinned allocator or relay. Configure distinct "
            "MCP and Agent authorities with the existing CA and matching SAN; "
            "do not disable TLS verification." % (mcp, frontend_port)
        )


EXTERNAL_VHOST_REL = 'etc/drlink/frontend-external-vhosts.json'
_EXTERNAL_HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_EXTERNAL_PATH = re.compile(r'/[A-Za-z0-9_./-]+$')


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate external vhost configuration key')
        result[key] = value
    return result


def _load_external_document(root='/'):
    """Protected operator intent, independent of generated frontend bytes."""
    base = Path(root).absolute()
    path = base / EXTERNAL_VHOST_REL
    uid = 0 if base == Path('/') else os.geteuid()
    try:
        path.lstat()
    except FileNotFoundError:
        return {'schema_version': 1, 'vhosts': []}
    # Production parents must be root-controlled. Isolated test roots are
    # owned by the test executor and never read real /etc.
    for directory in (base, base / 'etc', path.parent):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return {'schema_version': 1, 'vhosts': []}
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
            raise ValueError('external vhost directory must be trusted and not writable by group/other')
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {'schema_version': 1, 'vhosts': []}
    except OSError as exc:
        raise ValueError('external vhost configuration cannot be opened safely') from exc
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError('external vhost configuration must be a trusted regular 0600 file')
        data = handle.read(65537)
    if len(data) > 65536:
        raise ValueError('external vhost configuration exceeds 64 KiB')
    doc = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_json)
    if (not isinstance(doc, dict) or type(doc.get('schema_version')) is not int
            or doc['schema_version'] not in (1, 2)
            or set(doc) != ({'schema_version', 'vhosts'} if doc['schema_version']==1 else
                            {'schema_version', 'vhosts', 'includes', 'health_checks'})):
        raise ValueError('unsupported external vhost schema')
    if doc['schema_version']==2:
        paths=doc['includes']
        checks=doc['health_checks']
        if (not isinstance(paths,list) or len(paths)>32
                or any(not isinstance(v,str) for v in paths) or len(set(paths))!=len(paths)
                or not isinstance(checks,dict) or len(checks)>64):
            raise ValueError('invalid external ingress extension')
        for path in paths:
            if _native_include_path(path)!=path:
                raise ValueError("manifest include must be an unquoted literal")
        for host,check in checks.items():
            if (not _EXTERNAL_HOST.fullmatch(host) or not isinstance(check,dict)
                    or set(check)-{'ca_file'}!={'path'}
                    or not isinstance(check['path'],str)
                    or not re.fullmatch(r'/[A-Za-z0-9_./?&=%+~-]*',check['path'])
                    or len(check['path'])>512
                    or 'ca_file' in check and (not isinstance(check['ca_file'],str)
                                               or not _EXTERNAL_PATH.fullmatch(check['ca_file']))):
                raise ValueError('invalid external ingress health check')
    return doc


def load_external_vhosts(root='/', *, reserved_hosts=(), reserved_ports=()):
    """Existing fixed-schema reverse-proxy interface, unchanged."""
    base=Path(root).absolute()
    doc=_load_external_document(base)
    entries = doc['vhosts']
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError('external vhosts must be a list of at most 32 entries')
    used = {str(h).lower().rstrip('.') for h in reserved_hosts if h}
    ports = set(reserved_ports) | {80, 443, 6099, 6101, 6102, 6103, 7000}
    output = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {'hostname', 'certificate', 'private_key', 'backend_port'}:
            raise ValueError('external vhost requires hostname, certificate, private_key, backend_port only')
        host = entry['hostname']
        if not isinstance(host, str) or not _EXTERNAL_HOST.fullmatch(host) or host in used:
            raise ValueError('external vhost hostname invalid or conflicts with DRLink/another vhost')
        used.add(host)
        port = entry['backend_port']
        if type(port) is not int or not 1024 < port <= 65535 or port in ports:
            raise ValueError('external vhost backend port conflicts with DRLink or is invalid')
        for key in ('certificate', 'private_key'):
            value = entry[key]
            if not isinstance(value, str) or not _EXTERNAL_PATH.fullmatch(value) or '..' in value.split('/'):
                raise ValueError('external vhost TLS path invalid')
        if base == Path('/'):
            validate_external_tls_paths(entry)
        output.append(entry)
    return tuple(output)



# Native HTTP server fragments are a second form of the same operator-owned
# intent. Never copy their contents into the live generated file. The bounded
# parser below is for ownership, literal include discovery and offline syntax
# validation; nginx itself remains the grammar and activation authority.
_NATIVE_INCLUDE_BEGIN='# DRLINK_EXTERNAL_INCLUDE_BEGIN'
_NATIVE_INCLUDE_END='# DRLINK_EXTERNAL_INCLUDE_END'
_NATIVE_INCLUDE_DIGEST='# DRLINK_EXTERNAL_INCLUDE_SHA256='
_NGINX_TOKEN=re.compile(r"""#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|(?:\\.|[$]\{[^{}\s]+\}|[^\s{};"'\\])+""",re.S)


def _nginx_nodes(text):
    """Return directive name, args, children, byte-independent text spans."""
    if '\0' in text or len(text)>4*1024*1024:
        raise ValueError('invalid or oversized nginx configuration')
    tokens=[]
    end=0
    for m in _NGINX_TOKEN.finditer(text):
        if text[end:m.start()].strip():
            raise ValueError('unsupported nginx syntax during ingress review')
        end=m.end()
        if not m.group().startswith('#'):
            tokens.append((m.group(),m.start(),m.end()))
    if text[end:].strip():
        raise ValueError('unsupported nginx syntax during ingress review')
    root=[]
    stack=[root]
    opening=[]
    args=[]
    for value,start,end in tokens:
        if value in ('{',';'):
            if not args:
                raise ValueError('invalid nginx directive boundary')
            node=[args[0][0],[v[0] for v in args[1:]],None,args[0][1],end]
            stack[-1].append(node)
            args=[]
            if value=='{':
                if len(stack)>=40:
                    raise ValueError('nginx block depth exceeds ingress review bound')
                node[2]=[]
                opening.append(node)
                stack.append(node[2])
        elif value=='}':
            if args or len(stack)==1:
                raise ValueError('invalid nginx block boundary')
            opening.pop()[4]=end
            stack.pop()
        else:
            args.append((value,start,end))
    if args or len(stack)!=1:
        raise ValueError('incomplete nginx configuration')
    return root


def _nginx_literal(value):
    if len(value)>=2 and value[0]==value[-1] and value[0] in ("'",'"'):
        value=value[1:-1]
    return value


def _native_include_path(value):
    value=_nginx_literal(value)
    if (not re.fullmatch(r'/[A-Za-z0-9_./*?-]+',value)
            or str(Path(value))!=value or '..' in Path(value).parts or '.' in Path(value).parts
            or any(c in str(Path(value).parent) for c in '*?')):
        raise ValueError('external include must be an absolute literal path or basename glob')
    return value


def _trusted_include_file(path,root):
    """No writable, symlinked or unowned configuration inputs."""
    path=Path(path)
    base=Path(root).absolute() if root is not None else None
    if base is not None and base!=Path('/') and base not in path.parents:
        raise ValueError('external include escapes isolated root')
    resolved=path.resolve(strict=True)
    if resolved!=path:
        raise ValueError('external include symlinks are not supported')
    uid=0 if base==Path('/') else os.geteuid()
    for directory in path.parents:
        if base is not None and directory!=base and base not in directory.parents:
            continue
        # Syntax-only copies have already passed the root-specific review.
        if base is None:
            break
        info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or info.st_mode&0o022:
            raise ValueError('external include directory is not trusted')
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as handle:
        info=os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_mode&0o022
                or info.st_nlink!=1):
            raise ValueError('external include file is not trusted')
        data=handle.read(1024*1024+1)
    if len(data)>1024*1024:
        raise ValueError('external include exceeds size bound')
    return data.decode('utf-8')


def _expand_native_includes(text,root,*,seen=None,inventory=None,depth=0):
    """Expand only in a review/syntax copy; the live config uses native include."""
    if depth>12:
        raise ValueError('external include nesting exceeds bound')
    seen=set() if seen is None else seen
    inventory={} if inventory is None else inventory
    replacements=[]
    def walk(nodes):
        for name,args,children,start,end in nodes:
            if name=='include':
                if children is not None or len(args)!=1:
                    raise ValueError('invalid nginx include directive')
                pattern=_native_include_path(args[0])
                files=sorted(glob.glob(pattern))
                if not files or len(files)>128:
                    raise ValueError('external include has no files or exceeds bound')
                pieces=[]
                for filename in files:
                    if filename in seen or filename in inventory or len(inventory)>=128:
                        raise ValueError('duplicate, recursive or excessive external include')
                    raw=_trusted_include_file(filename,root)
                    seen.add(filename)
                    inventory[filename]=hashlib.sha256(raw.encode()).hexdigest()
                    pieces.append(_expand_native_includes(raw,root,seen=seen,
                        inventory=inventory,depth=depth+1))
                    seen.remove(filename)
                replacements.append((start,end,'\n'+'\n'.join(pieces)+'\n'))
            elif children is not None:
                walk(children)
    walk(_nginx_nodes(text))
    for start,end,replacement in sorted(replacements,reverse=True):
        text=text[:start]+replacement+text[end:]
    if len(text)>4*1024*1024:
        raise ValueError('expanded nginx configuration exceeds bound')
    return text


def _nginx_shape(nodes):
    return [(name,args,None if children is None else _nginx_shape(children))
            for name,args,children,_,_ in nodes]


def _review_inline_http_servers(text,nodes,*,projection=None,relay_owned=False):
    """Refuse to discard an unregistered inline HTTP virtual host.

    Previous generated product roles may have changed since activation;
    identify their actual generated role, not the current hostname. For
    schema-1 generated external servers, prove the complete generated shape
    so that an explicit manifest removal remains supported.
    """
    owned=set()
    for name,_,children,_,_ in nodes:
        if name!='http' or children is None:
            continue
        prior_end=0
        for name,args,body,start,end in children:
            preceding=text[prior_end:start]
            prior_end=end
            if name!='server' or body is None:
                continue
            if projection is not None and projection[0]<start<end<=projection[1]:
                continue
            if relay_owned:
                # Entire previous generation is already bound to the protected
                # journal's exact candidate/prior bytes, including Web blocks.
                continue
            names=[_nginx_literal(v) for k,values,inner,_,_ in body
                   if k=='server_name' and inner is None for v in values]
            locations={tuple(_nginx_literal(v) for v in values)
                       for k,values,inner,_,_ in body if k=='location' and inner is not None}
            role=None
            if (('=',FRP_WEBSOCKET_PATH) in locations
                    and ('=','/bootstrap/install-relay') in locations):
                role='control'
            elif ('# MCP public TLS (SNI).' in preceding and ('=','/mcp') in locations
                    and ('=','/bootstrap/install-relay') in locations):
                role='mcp'
            elif ('# HTTP-01 only:' in preceding
                    and ('^~','/.well-known/acme-challenge/') in locations):
                role='acme'
            if role:
                if role in owned or not names or (role!='acme' and len(names)!=1):
                    raise ValueError('ambiguous existing product HTTP authority; preserve prior frontend')
                owned.add(role)
                continue
            if not names and not args and body and all(
                    k=='listen' and inner is None for k,_,inner,_,_ in body):
                # A listener-only config declares no application authority.
                continue
            if ('# Operator-managed HTTPS virtual host, rendered from protected JSON.' in preceding
                    and '# DRLINK_EXTERNAL_VHOST_SHA256=' in text):
                flat={k:values for k,values,inner,_,_ in body if inner is None}
                proxies=[values for k,_,inner,_,_ in body if k=='location' and inner is not None
                         for directive,values,child,_,_ in inner
                         if directive=='proxy_pass' and child is None]
                listen=flat.get('listen',[])
                cert=flat.get('ssl_certificate',[])
                key=flat.get('ssl_certificate_key',[])
                if (len(names)==len(cert)==len(key)==len(proxies)==1
                        and len(listen) in (2,3) and listen[1:] in (['ssl'],['ssl','proxy_protocol'])
                        and (listen[0].isdigit() or listen[0].startswith(('127.0.0.1:','unix:')))
                        and len(proxies[0])==1):
                    backend=re.fullmatch(r'http://127\.0\.0\.1:([0-9]+)',proxies[0][0])
                    if backend:
                        entry={'hostname':names[0],'certificate':cert[0],'private_key':key[0],
                               'backend_port':int(backend.group(1))}
                        source='        set_real_ip_from unix:;\n        real_ip_header proxy_protocol;\n'
                        binding='        if ($host != $ssl_server_name) { return 421; }\n'
                        for restore in ('',source):
                            for guard in ('',binding):
                                canonical=_nginx_nodes(external_vhost_blocks([entry],listen[0],
                                    source_restore=restore,host_binding=guard,listen_suffix=' '.join(listen[1:])))
                                if _nginx_shape([[name,args,body,start,end]])==_nginx_shape(canonical):
                                    break
                            else:
                                continue
                            break
                        else:
                            raise ValueError('unmanaged inline HTTP virtual host; preserve prior frontend')
                        continue
            raise ValueError('unmanaged inline HTTP virtual host; move it to a reviewed native include before regeneration')


_NATIVE_PROJECTION_DIGEST='# DRLINK_EXTERNAL_PROJECTED_SHA256='


def _external_projection_span(text):
    if _NATIVE_PROJECTION_DIGEST not in text:
        return None
    matches=list(re.finditer(r'(?m)^    '+re.escape(_NATIVE_PROJECTION_DIGEST)+
                           r'([0-9a-f]{64})\n',text))
    begin=text.find(_NATIVE_INCLUDE_BEGIN)
    end=text.find(_NATIVE_INCLUDE_END)
    if len(matches)!=1 or begin<0 or not begin<matches[0].start()<end:
        raise ValueError('malformed external ingress projection marker')
    body_start=matches[0].end()
    # The end marker is indented by four spaces, outside the body digest.
    body_end=end-4
    if text[body_end:end]!='    ' or body_end<body_start:
        raise ValueError('malformed external ingress projection boundary')
    body=text[body_start:body_end]
    if hashlib.sha256(body.encode()).hexdigest()!=matches[0].group(1):
        raise ValueError('external ingress projection changed; preserve prior frontend')
    return body_start,body_end


def _native_loopback_backends(text):
    """Reserve literal local upstream ports in the existing allocator inventory."""
    ports=set()
    def walk(nodes):
        for name,args,children,_,_ in nodes:
            if name in ('proxy_pass','fastcgi_pass','uwsgi_pass','scgi_pass','grpc_pass') and len(args)==1:
                value=_nginx_literal(args[0])
                m=re.fullmatch(r'(?:(?:https?|grpcs?)://)?(?:127\.0\.0\.1|localhost|\[::1\]):([0-9]+)(?:/.*)?',value)
                if m:
                    ports.add(_require_port(int(m.group(1)),'external native backend'))
            if children is not None:
                walk(children)
    walk(_nginx_nodes(text))
    return ports


def _project_native_http_servers(plan,listen,*,source_restore='',host_binding='',listen_suffix='ssl'):
    """Compile reviewed native HTTPS listeners onto the existing shared HTTP hop.

    The operator source and manifest are untouched. HTTP-only servers retain
    their public listener. The generated projection is hash-bound separately
    from source identity; no arbitrary mixed listener or competing trust rule.
    """
    native=plan['native']
    if not native:
        return ''
    replacements=[]
    def assert_trust(nodes):
        for key,args,body,_,_ in nodes:
            if key in ('set_real_ip_from','real_ip_header','real_ip_recursive'):
                raise ValueError('external native server overrides shared source authority')
            if body is not None:
                assert_trust(body)
    for name,args,children,start,end in _nginx_nodes(native):
        listens=[n for n in children if n[0]=='listen']
        encrypted=[n for n in listens if 'ssl' in n[1][1:]]
        if not encrypted:
            continue
        if len(listens)!=1 or len(encrypted)!=1:
            raise ValueError('mixed native HTTP and HTTPS listeners require separate server blocks')
        if source_restore:
            assert_trust(children)
        _,values,_,a,b=encrypted[0]
        flags=' http2' if 'http2' in values[1:] else ''
        replacements.append((a,b,'listen '+str(listen)+' '+listen_suffix+flags+';\n'+source_restore+host_binding))
    for a,b,value in sorted(replacements,reverse=True):
        native=native[:a]+value+native[b:]
    return native if native.endswith('\n') else native+'\n'


def _render_native_ingress(plan,*,listen=None,source_restore='',host_binding='',listen_suffix='ssl'):
    if not plan['paths']:
        return ''
    prefix='\n    '+_NATIVE_INCLUDE_BEGIN+'\n    '+_NATIVE_INCLUDE_DIGEST+plan['native_digest']+'\n'
    if listen is None:
        return prefix+''.join('    include %s;\n'%path for path in plan['paths'])+'    '+_NATIVE_INCLUDE_END+'\n'
    body=_project_native_http_servers(plan,listen,source_restore=source_restore,
                                    host_binding=host_binding,listen_suffix=listen_suffix)
    return prefix+'    '+_NATIVE_PROJECTION_DIGEST+hashlib.sha256(body.encode()).hexdigest()+'\n'+body+'    '+_NATIVE_INCLUDE_END+'\n'


def _legacy_http_includes(root,doc):
    path=Path(root)/'etc/drlink/frontend.conf'
    if not path.exists() and not path.is_symlink():
        return []
    if path.is_symlink():
        raise ValueError('generated frontend must not be a symlink')
    text=path.read_text(encoding='utf-8')
    if not re.search(r'\b(?:http|include)\s',text) and _NATIVE_INCLUDE_BEGIN not in text:
        return []
    nodes=_nginx_nodes(text)
    projection=_external_projection_span(text)
    relay_owned=False
    if '# DRLINK_PRIVATE_WEB_INGRESS_SHA256=' in text:
        import drlink_mcp_tls as tls
        journal=tls._read_private_relay_frontend_journal(Path(root))
        relay_owned=journal is not None and text.encode() in (journal['previous'],journal['candidate'])
        if not relay_owned:
            raise ValueError('external ingress review requires exact retained Relay journal')
    _review_inline_http_servers(text,nodes,projection=projection,relay_owned=relay_owned)
    begin=text.find(_NATIVE_INCLUDE_BEGIN)
    end=text.find(_NATIVE_INCLUDE_END)
    if (begin>=0 or end>=0) and (begin<0 or end<=begin
            or text.count(_NATIVE_INCLUDE_BEGIN)!=1 or text.count(_NATIVE_INCLUDE_END)!=1
            or doc['schema_version']!=2):
        raise ValueError('managed external include intent missing or malformed')
    result=[]
    def walk(nodes,context=()):
        for name,args,children,start,stop in nodes:
            if name=='include':
                if context!=('http',) or children is not None or len(args)!=1:
                    raise ValueError('unmanaged include outside HTTP scope; preserve prior frontend')
                value=_native_include_path(args[0])
                if begin>=0 and begin<start<end:
                    # Explicitly empty schema-2 intent removes the generated
                    # include block. Otherwise refuse unregistered additions
                    # in the generated block rather than silently dropping them.
                    if doc.get('includes') and value not in doc['includes']:
                        raise ValueError('unregistered include inside generated external section')
                else:
                    result.append(value)
            elif children is not None:
                walk(children,context+(name,))
    walk(nodes)
    return list(dict.fromkeys(result))


def _native_external_servers(expanded,root,*,reserved_hosts,frontend_port,validate_material=True):
    """Accept exact named HTTP/HTTPS servers; no global/default authority."""
    used=set()
    forbidden={str(h).lower().rstrip('.') for h in reserved_hosts if h}
    hosts=set()
    tls=[]
    for name,args,children,_,_ in _nginx_nodes(expanded):
        if name!='server' or args or children is None:
            raise ValueError('external HTTP include must contain server blocks only')
        directives={}
        for key,values,body,_,_ in children:
            if body is None:
                directives.setdefault(key,[]).append([_nginx_literal(v) for v in values])
        names=directives.get('server_name',[])
        listeners=directives.get('listen',[])
        if len(names)!=1 or not names[0] or not listeners:
            raise ValueError('external server requires explicit names and listeners')
        names=names[0]
        if any(not _EXTERNAL_HOST.fullmatch(h) or h in forbidden for h in names):
            raise ValueError('external server name conflicts with product authority')
        for listener in listeners:
            if not listener or not re.fullmatch(r'(?:0\.0\.0\.0:|\*:)?[0-9]+',listener[0]):
                raise ValueError('external listener must use shared IPv4 wildcard')
            port=int(listener[0].split(':')[-1])
            encrypted='ssl' in listener[1:]
            if (set(listener[1:])-{'ssl','http2'} or port not in (80,frontend_port)
                    or encrypted!=(port==frontend_port)):
                raise ValueError('external listener conflicts with shared HTTPS authority')
            for host in names:
                if (host,port) in used:
                    raise ValueError('duplicate external server name and listener')
                used.add((host,port))
                hosts.add(host)
                if not encrypted:
                    continue
                cert=directives.get('ssl_certificate',[])
                key=directives.get('ssl_certificate_key',[])
                if (len(cert)!=1 or len(key)!=1 or len(cert[0])!=1 or len(key[0])!=1
                        or not _EXTERNAL_PATH.fullmatch(cert[0][0])
                        or not _EXTERNAL_PATH.fullmatch(key[0][0])
                        or any('..' in Path(v).parts for v in (cert[0][0],key[0][0]))):
                    raise ValueError('external HTTPS server requires explicit TLS material')
                entry={'hostname':host,'certificate':cert[0][0],'private_key':key[0][0]}
                if Path(root).absolute()!=Path('/') and any(
                        Path(root).absolute() not in Path(entry[k]).parents for k in ('certificate','private_key')):
                    raise ValueError('external TLS material escapes isolated root')
                if validate_material:
                    validate_external_vhost_material([entry],root)
                tls.append(entry)
    return hosts,tls,used


def external_ingress_plan(root='/',*,reserved_hosts=(),reserved_ports=(),frontend_port=443,
                          include_legacy=True,intent_root=None,legacy_root=None,authority_root=None,
                          mcp_authority_reviewed=False,validate_material=True):
    """One canonical read-only review for generation, migration and restore."""
    intent_root=root if intent_root is None else intent_root
    legacy_root=root if legacy_root is None else legacy_root
    authority_root=root if authority_root is None else authority_root
    doc=_load_external_document(intent_root)
    entries=load_external_vhosts(intent_root,reserved_hosts=reserved_hosts,reserved_ports=reserved_ports)
    if not mcp_authority_reviewed:
        validate_external_mcp_authority(entries,authority_root)
    if validate_material:
        validate_external_vhost_material(entries,root)
    configured=list(doc.get('includes',[]))
    legacy=_legacy_http_includes(legacy_root,doc) if include_legacy else []
    paths=list(dict.fromkeys(configured+legacy))
    if len(paths)>32:
        raise ValueError('external include path limit exceeded')
    inventory={}
    native=''
    if paths:
        native=_expand_native_includes('\n'.join('include %s;'%p for p in paths),root,inventory=inventory)
    hosts,tls,listeners=_native_external_servers(native,root,
        reserved_hosts=(*reserved_hosts,*(e['hostname'] for e in entries)),frontend_port=frontend_port,
        validate_material=validate_material)
    if _native_loopback_backends(native)&(set(reserved_ports)|{80,443,6099,6101,6102,6103,7000}):
        raise ValueError('external native backend port conflicts with product infrastructure')
    if not mcp_authority_reviewed:
        validate_external_mcp_authority([{'hostname':h} for h in hosts],authority_root)
    all_tls=[*entries,*tls]
    if len(listeners)+len(entries)>128:
        raise ValueError('external ingress listener limit exceeded')
    checks=doc.get('health_checks',{})
    if set(checks)-{e['hostname'] for e in all_tls}:
        raise ValueError('external health check must identify a registered HTTPS hostname')
    for check in checks.values():
        if 'ca_file' in check:
            _trusted_include_file(check['ca_file'],root)
    native_digest=hashlib.sha256(json.dumps({'paths':paths,'files':inventory},
                sort_keys=True,separators=(',',':')).encode()).hexdigest() if paths else None
    digest=(hashlib.sha256(json.dumps({'vhosts':entries,'native':native_digest,'health_checks':checks},
            sort_keys=True,separators=(',',':')).encode()).hexdigest()
            if paths or checks else external_vhost_digest(entries))
    return {'document':doc,'entries':entries,'paths':paths,'legacy':legacy,'hosts':hosts,
            'tls':all_tls,'checks':checks,'native_digest':native_digest,'digest':digest,
            'native':native, 'backend_ports':_native_loopback_backends(native)|{e['backend_port'] for e in entries},
            'listeners':listeners|{(e['hostname'],frontend_port) for e in entries},
            'port':frontend_port}


def external_ingress_for_root(root,*,reserved_hosts=()):
    roles=external_reserved_roles(root)
    cfg=Path(root)/'etc/drlink/config.json'
    port=443
    if cfg.is_file():
        import frp_server_config
        port=int(frp_server_config.load_config(cfg).get('frp_control_public_port') or 443)
    return external_ingress_plan(root,reserved_hosts=(*roles[0],*reserved_hosts),
                                  reserved_ports=roles[1],frontend_port=port)


def _external_active_listeners(root):
    """Derive public HTTP/SNI listeners from exact generated mapping."""
    path=Path(root)/'etc/drlink/frontend.conf'
    if not path.is_file():
        return set()
    raw=path.read_text(encoding='utf-8')
    _external_projection_span(raw)
    text=_expand_native_includes(raw,root)
    nodes=_nginx_nodes(text)
    listeners=set()
    mapping={}
    public_ports=set()
    for name,_,children,_,_ in nodes:
        if name!='stream' or children is None:
            continue
        for directive,args,body,_,_ in children:
            if directive=='map' and args==['$ssl_preread_server_name','$drlink_sni_upstream']:
                mapping={key:_nginx_literal(values[0]) for key,values,inner,_,_ in body
                         if key!='default' and len(values)==1 and inner is None}
            if directive=='server' and body and any(k=='proxy_pass' and a==['$drlink_sni_upstream'] for k,a,_,_,_ in body):
                for k,a,_,_,_ in body:
                    if k=='listen' and a:
                        port=_nginx_literal(a[0]).split(':')[-1]
                        if port.isdigit():
                            public_ports.add(int(port))
    for name,_,children,_,_ in nodes:
        if name!='http' or children is None:
            continue
        for name,_,server,_,_ in children:
            if name!='server' or server is None:
                continue
            names=[_nginx_literal(v) for k,args,body,_,_ in server
                   if k=='server_name' and body is None for v in args]
            for k,args,body,_,_ in server:
                if k!='listen' or body is not None or not args:
                    continue
                endpoint=_nginx_literal(args[0])
                port=endpoint.split(':')[-1]
                for host in names:
                    if port.isdigit() and (not mapping or 'ssl' not in args[1:]):
                        listeners.add((host,int(port)))
                    if 'ssl' in args[1:] and mapping.get(host)==endpoint:
                        listeners.update((host,p) for p in public_ports)
    return listeners


def _external_https_observation(entry,check,port):
    """Observe verified leaf, hostname, routing and auth challenge; no secrets."""
    import http.client
    import socket
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    host=entry['hostname']
    result={'tls':False,'status':None,'auth_scheme':None,'leaf':None,'failure':None}
    try:
        expected=x509.load_pem_x509_certificate(
            Path(entry['certificate']).read_bytes()).fingerprint(hashes.SHA256()).hex()
        context=ssl.create_default_context(cafile=check.get('ca_file'))
        if hasattr(ssl,'TLSVersion'):
            context.minimum_version=ssl.TLSVersion.TLSv1_2
        with socket.create_connection(('127.0.0.1',port),timeout=2) as raw:
            with context.wrap_socket(raw,server_hostname=host) as tls:
                result['leaf']=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                if result['leaf']!=expected:
                    result['failure']='TLS_LEAF_MISMATCH'
                    return result
                result['tls']=True
                authority=host if port==443 else '%s:%s'%(host,port)
                tls.sendall(('GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'%
                    (check.get('path','/'),authority)).encode('ascii'))
                response=http.client.HTTPResponse(tls)
                try:
                    response.begin()
                    result['status']=int(response.status)
                    location=response.getheader('Location')
                    if location is not None:
                        result['redirect_digest']=hashlib.sha256(location.encode()).hexdigest()
                    challenge=response.getheader('WWW-Authenticate') or ''
                    match=re.match(r'[A-Za-z][A-Za-z0-9_-]*',challenge)
                    if match:
                        result['auth_scheme']=match.group().lower()
                    if not 200<=response.status<500:
                        result['failure']='HTTP_UNHEALTHY'
                finally:
                    response.close()
    except ssl.SSLCertVerificationError:
        result['failure']='TLS_VERIFY_FAILED'
    except ssl.SSLError:
        result['failure']='TLS_HANDSHAKE_FAILED'
    except (OSError,http.client.HTTPException,ValueError):
        result['failure']='HTTP_UNREACHABLE' if result['tls'] else 'TLS_UNREACHABLE'
    return result


def _external_http_observation(host):
    import http.client
    connection=http.client.HTTPConnection('127.0.0.1',80,timeout=2)
    result={'tls':False,'status':None,'auth_scheme':None,'leaf':None,'failure':None,
            'redirect_digest':None}
    try:
        connection.request('GET','/',headers={'Host':host,'Connection':'close'})
        response=connection.getresponse()
        result['status']=response.status
        challenge=response.getheader('WWW-Authenticate') or ''
        match=re.match(r'[A-Za-z][A-Za-z0-9_-]*',challenge)
        if match:
            result['auth_scheme']=match.group().lower()
        location=response.getheader('Location')
        if location is not None:
            result['redirect_digest']=hashlib.sha256(location.encode()).hexdigest()
        if not 200<=response.status<500:
            result['failure']='HTTP_UNHEALTHY'
        response.close()
    except (OSError,http.client.HTTPException,ValueError):
        result['failure']='HTTP_UNREACHABLE'
    finally:
        connection.close()
    return result


def external_ingress_health_snapshot(root,*,require_rendered=False,plan=None):
    """Read-only differential baseline/verification of all registered services."""
    from concurrent.futures import ThreadPoolExecutor
    plan=external_ingress_for_root(root) if plan is None else plan
    result={'schema_version':1,'digest':plan['digest'],'port':plan['port'],
            'listeners':sorted([list(v) for v in plan['listeners']]),'observations':{}}
    if not plan['listeners']:
        return result
    active=_external_active_listeners(root)
    if require_rendered:
        text=(Path(root)/'etc/drlink/frontend.conf').read_text(encoding='utf-8')
        markers=[line.strip() for line in text.splitlines() if line.strip().startswith('# DRLINK_EXTERNAL_VHOST_SHA256=')]
        native_markers=[line.strip() for line in text.splitlines() if line.strip().startswith(_NATIVE_INCLUDE_DIGEST)]
        if (markers!=['# DRLINK_EXTERNAL_VHOST_SHA256='+plan['digest']]
                or not plan['listeners']<=active
                or plan['paths'] and native_markers!=[_NATIVE_INCLUDE_DIGEST+plan['native_digest']]):
            raise ValueError('external ingress generation does not contain reviewed intent')
    def observe(entry):
        h=entry['hostname']
        check=plan['checks'].get(h,{})
        if (h,plan['port']) not in active:
            return h,{'tls':False,'status':None,'auth_scheme':None,'leaf':None,
                      'failure':'NOT_PRESENT'}
        return h,_external_https_observation(entry,check,plan['port'])
    def observe_http(host):
        if (host,80) not in active:
            return 'http://'+host,{'tls':False,'status':None,'auth_scheme':None,'leaf':None,
                      'failure':'NOT_PRESENT','redirect_digest':None}
        return 'http://'+host,_external_http_observation(host)
    with ThreadPoolExecutor(max_workers=8) as pool:
        result['observations']=dict(pool.map(observe,plan['tls']))
        result['observations'].update(pool.map(observe_http,
            sorted(h for h,p in plan['listeners'] if p==80)))
    return result


def compare_external_ingress_health(before,after,*,rollback=False):
    """Pre-existing outage is explicit, never counted as a new healthy result."""
    if (before['schema_version']!=1 or after['schema_version']!=1
            or before['digest']!=after['digest']
            or before['listeners']!=after['listeners']
            or set(before['observations'])!=set(after['observations'])):
        raise ValueError('external ingress intent changed across activation')
    existing=[]
    failures=[]
    for host,now in after['observations'].items():
        prior=before['observations'][host]
        if now['failure'] is None:
            if prior['failure'] is None and (
                    now['status']!=prior['status'] or now['auth_scheme']!=prior['auth_scheme']
                    or now['leaf']!=prior['leaf']
                    or now.get('redirect_digest')!=prior.get('redirect_digest')):
                failures.append(host+': HTTP/auth routing changed')
        elif rollback and prior['failure']==now['failure']=='NOT_PRESENT':
            existing.append(host+': NOT_PRESENT before change')
        elif (prior['failure'] not in (None,'NOT_PRESENT')
                and prior['failure']==now['failure'] and prior['tls']==now['tls']
                and prior['leaf']==now['leaf']
                and prior['status']==now['status']
                and prior['auth_scheme']==now['auth_scheme']
                and prior.get('redirect_digest')==now.get('redirect_digest')):
            existing.append(host+': '+now['failure'])
        else:
            failures.append(host+': '+now['failure'])
    return {'preexisting':existing,'regressions':failures}


def verify_external_ingress_after(root,before,*,timeout=10,rollback=False):
    """Allow graceful workers to converge; never disable TLS verification."""
    import time
    deadline=time.monotonic()+timeout
    while True:
        after=external_ingress_health_snapshot(root,require_rendered=not rollback)
        outcome=compare_external_ingress_health(before,after,rollback=rollback)
        if not outcome['regressions']:
            for item in outcome['preexisting']:
                print('EXTERNAL_INGRESS_PREEXISTING='+item,file=sys.stderr)
            return outcome
        if time.monotonic()>=deadline:
            raise ValueError('external ingress regression: '+'; '.join(outcome['regressions']))
        time.sleep(.2)


def reload_frontend_generation(root,*,timeout=10):
    """Graceful ordinary reload with independent exact active worker proof.

    Installed service selection is the existing systemd identity (including
    older kernels without pidfd); isolated fixtures bind their exact master.
    This never replaces the stricter reviewed Relay generation lifecycle.
    """
    import signal
    import subprocess
    import time
    from drlink_frpc_supervisor import process_start
    import drlink_mcp_tls as tls
    base=Path(root).resolve()
    pidfile=base/'run/drlink/frontend/nginx.pid'
    config=base/'etc/drlink/frontend.conf'
    installed=base==Path('/')
    unit=None
    if installed:
        owner=tls.NativeSystemdFrontendIdentity
        unit=owner._unit()
        pid=unit[0]
        binary_identity=owner._installed_files()
    else:
        pid=int(pidfile.read_text().strip())
        info=(Path('/proc')/str(pid)/'exe').stat()
        binary_identity=(info.st_dev,info.st_ino)
    start=process_start(pid)
    proc=Path('/proc')/str(pid)
    def master_current():
        try:
            if pid<=1 or not start or not tls._native_frontend_process_matches(
                    pid,start,binary_identity,config):
                return False
            if installed:
                return (owner._unit()==unit and owner._installed_files()==binary_identity
                        and owner._root_master(pid) and owner._cgroup_matches(pid,unit[2]))
            return int(pidfile.read_text().strip())==pid
        except (OSError,ValueError,IndexError,subprocess.SubprocessError):
            return False
    def workers():
        if not master_current():
            raise ValueError('frontend master identity changed')
        children=(proc/'task'/str(pid)/'children').read_text().split()
        result=set()
        for item in children:
            child=int(item)
            path=Path('/proc')/item
            try:
                title=(path/'cmdline').read_bytes().split(b'\0')[0]
                born=process_start(child)
                info=(path/'exe').stat()
            except (FileNotFoundError, ProcessLookupError):
                # Partial observation is never a new cohort.
                return None
            if (not born or (info.st_dev,info.st_ino)!=binary_identity
                    or installed and not owner._cgroup_matches(child,unit[2])):
                return None
            if title==b'nginx: worker process':
                result.add((child,born))
            elif title!=b'nginx: worker process is shutting down':
                # Nonworker children (cache managers, loaders) can exist on
                # operator sites. Do not count them as workers.
                if title not in (b'nginx: cache manager process',b'nginx: cache loader process'):
                    return None
        if not master_current() or (proc/'task'/str(pid)/'children').read_text().split()!=children:
            return None
        return result
    before=workers()
    if not before:
        raise ValueError('frontend prior worker generation unavailable')
    fd=None
    try:
        if not installed and hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'):
            fd=os.pidfd_open(pid)
        if not master_current() or workers()!=before:
            raise ValueError('frontend master or worker generation changed before reload')
        if installed:
            # Preserve the established canonical service reload and old
            # kernel support. Never fall back to a raw installed PID signal.
            subprocess.run(['systemctl','reload',owner.UNIT],check=True,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        elif fd is not None:
            signal.pidfd_send_signal(fd,signal.SIGHUP)
        else:
            os.kill(pid,signal.SIGHUP)
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            current=workers()
            if current and not current&before and workers()==current:
                return
            time.sleep(.05)
        raise ValueError('frontend reload did not produce a new worker generation')
    finally:
        if fd is not None:
            os.close(fd)



def persist_external_include_migration(root,rendered):
    """Durable add-only intent migration before generated bytes are replaced.

    Failure leaves the old working frontend in place. On rollback the newly
    recorded operator intent is still safe and must not be deleted.
    """
    from frp_control_locks import ExclusiveFileLock,durable_replace
    base=Path(root).absolute()
    path=base/EXTERNAL_VHOST_REL
    # No external include in the candidate: no migration or new state.
    if _NATIVE_INCLUDE_DIGEST not in rendered:
        return
    with ExclusiveFileLock(path.with_suffix('.lock')):
        plan=external_ingress_for_root(base)
        if _NATIVE_INCLUDE_DIGEST+str(plan['native_digest']) not in rendered:
            raise ValueError('external include changed during generation')
        doc=plan['document']
        if plan['paths']==doc.get('includes',[]):
            return
        updated={'schema_version':2,'vhosts':doc['vhosts'],'includes':plan['paths'],
                 'health_checks':doc.get('health_checks',{})}
        fd,name=tempfile.mkstemp(prefix='.external-ingress-',dir=str(path.parent))
        try:
            with os.fdopen(fd,'w',encoding='utf-8') as handle:
                json.dump(updated,handle,sort_keys=True,indent=2)
                handle.write('\n')
                handle.flush()
                os.fsync(handle.fileno())
            if _load_external_document(base)!=doc:
                raise ValueError('operator ingress intent changed during migration')
            if not durable_replace(name,path):
                raise OSError('external ingress migration durability unconfirmed')
        finally:
            if os.path.exists(name):
                os.unlink(name)


def validate_external_tls_paths(entry):
    """Require root-controlled existing TLS files, including Certbot symlinks."""
    for key in ('certificate', 'private_key'):
        original = Path(entry[key])
        try:
            resolved = original.resolve(strict=True)
            for ancestor in set(original.parents) | set(resolved.parents):
                info = ancestor.stat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise ValueError('external vhost TLS directory is not root-controlled')
            info = resolved.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('external vhost TLS material is not root-controlled')
            if key == 'private_key' and info.st_mode & 0o077:
                raise ValueError('external vhost private key must be root-only')
        except OSError as exc:
            raise ValueError('external vhost TLS material unavailable') from exc


def validate_external_tls_identity(entry):
    """Validate leaf SAN, validity and matching key; nginx -t alone cannot."""
    from datetime import datetime, timezone
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:
        raise ValueError('python3-cryptography required for external HTTPS identity validation') from exc
    host = entry['hostname']
    try:
        cert = x509.load_pem_x509_certificate(Path(entry['certificate']).read_bytes())
        key = serialization.load_pem_private_key(Path(entry['private_key']).read_bytes(), password=None)
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = sans.value.get_values_for_type(x509.DNSName)
    except Exception as exc:
        raise ValueError('external vhost TLS material or DNS SAN invalid for %s' % host) from exc
    def matches(name):
        name = name.lower()
        return name == host or (name.startswith('*.') and
                               host.split('.', 1)[1] == name[2:])
    if not any(matches(name) for name in names):
        raise ValueError('external vhost certificate DNS SAN does not match %s' % host)
    now = datetime.now(timezone.utc)
    start = getattr(cert, 'not_valid_before_utc', None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    end = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    if not start <= now < end:
        raise ValueError('external vhost certificate is outside its validity period for %s' % host)
    encoding = serialization.Encoding.DER
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    if cert.public_key().public_bytes(encoding, fmt) != key.public_key().public_bytes(encoding, fmt):
        raise ValueError('external vhost certificate/private key mismatch for %s' % host)


def validate_external_vhost_material(entries, root):
    """Validate real material; isolated structural fixtures never read live /etc."""
    base = Path(root).absolute()
    for entry in entries:
        if base == Path('/'):
            validate_external_tls_paths(entry)
            validate_external_tls_identity(entry)
        elif all(base in Path(entry[key]).parents for key in ('certificate', 'private_key')):
            # Live isolated nginx tests use certificates inside their own tree.
            validate_external_tls_identity(entry)


def validate_external_mcp_authority(entries, root):
    """Reserve configured, pending and active MCP names even before TLS activation."""
    if not entries:
        return
    import sqlite3

    base = Path(root).absolute()
    db = base / 'var/lib/drlink/drlink.db'
    state = {}
    if db.exists():
        try:
            conn = sqlite3.connect(db.as_uri() + '?mode=ro', uri=True, timeout=5)
            try:
                row = conn.execute('SELECT value FROM system_meta WHERE key = ?',
                                   ('mcp_tls',)).fetchone()
                state = json.loads(row[0]) if row else {}
            finally:
                conn.close()
        except (sqlite3.Error, OSError, ValueError, TypeError) as exc:
            raise ValueError('external vhost cannot verify MCP TLS intent') from exc
    if not isinstance(state, dict):
        raise ValueError('invalid MCP TLS intent')
    hosts = [state.get('hostname')]
    pending = state.get('pending_intent')
    if pending is not None:
        if not isinstance(pending, dict):
            raise ValueError('invalid pending MCP TLS intent')
        hosts.append(pending.get('hostname'))
    active = base / 'var/lib/drlink/tls/mcp/active/meta.json'
    if active.exists():
        try:
            meta = json.loads(active.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise ValueError('invalid active MCP TLS metadata') from exc
        if not isinstance(meta, dict):
            raise ValueError('invalid active MCP TLS metadata')
        hosts.append(meta.get('hostname'))
    if any(host is not None and not isinstance(host, str) for host in hosts):
        raise ValueError('invalid MCP TLS hostname')
    reserved = {host.strip().lower().rstrip('.') for host in hosts if host}
    if any(entry['hostname'] in reserved for entry in entries):
        raise ValueError('external vhost hostname conflicts with MCP TLS authority')


def external_reserved_roles(root):
    """Derive extra reserved aliases/ports from the canonical Server config."""
    import frp_server_config as server_config
    path = Path(root) / 'etc/drlink/config.json'
    if not path.is_file():
        return (), ()
    cfg = server_config.load_config(path)
    hosts = (server_config.control_host(cfg), server_config.public_hostname(cfg),
             server_config.bootstrap_hostname(cfg), server_config.public_url_host(cfg))
    return hosts, _external_reserved_ports(cfg)


def _external_reserved_ports(cfg, *, include_web_relay_pool=True):
    from frp_infrastructure_ports import infrastructure_ports, tcp_relay_port_range, web_relay_port_pool
    ports = list(infrastructure_ports(cfg))
    if include_web_relay_pool:
        ports.extend(web_relay_port_pool(cfg))
    lo, hi = tcp_relay_port_range(cfg)
    ports.extend(range(lo, hi + 1))
    for key in ('egress_listen_port', 'allocator_public_port', 'listen_port'):
        if cfg.get(key):
            ports.append(_require_port(cfg[key], key))
    for start, end in (('port_start', 'port_end'),):
        if cfg.get(start) and cfg.get(end):
            lo, hi = _require_port(cfg[start], start), _require_port(cfg[end], end)
            ports.extend(range(lo, hi + 1))
    return ports


def external_vhost_digest(entries):
    if not entries:
        return 'ABSENT'
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()


def external_vhost_blocks(entries, port, *, source_restore="", host_binding="", listen_suffix="ssl"):
    return ''.join("""
    # Operator-managed HTTPS virtual host, rendered from protected JSON.
    server {
        listen %(port)s %(listen_suffix)s;
        server_name %(hostname)s;
        ssl_certificate %(certificate)s;
        ssl_certificate_key %(private_key)s;
        ssl_protocols TLSv1.2 TLSv1.3;
%(source_restore)s%(host_binding)s        location / {
            proxy_pass http://127.0.0.1:%(backend_port)s;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_read_timeout 3600s;
            proxy_buffering off;
        }
    }
""" % dict(entry, port=port, source_restore=source_restore, host_binding=host_binding,
           listen_suffix=listen_suffix) for entry in entries)


def render_nginx_conf(
    public_host,
    frontend_port,
    allocator_listen_port,
    control_listen_port,
    ca_cert,
    server_cert,
    server_key,
    pid_path='/run/drlink/frontend/nginx.pid',
    error_log='stderr',
    temp_root='/var/lib/drlink/nginx',
    websocket_path=FRP_WEBSOCKET_PATH,
    mcp_bridge_port=DEFAULT_MCP_BRIDGE_PORT,
    mcp_tls_hostname='',
    mcp_tls_cert='',
    mcp_tls_key='',
    acme_webroot='',
    acme_http_port=80,
    acme_http_hostname='',
    acme_http_preserve_hostname='',
    external_root=None,
    external_reserved_hosts=(),
    external_reserved_ports=(),
    service_sni_routes=None,
    relay_control_reviews=None,
    relay_serving_anchors=None,
    isolated_source_socket_dir=None,
    isolated_source_worker=None,
    installed_source_topology=None,
    reviewed_web_ingress=None,
    installed_web_resources=None,
    stream_module_path='',
    sni_http_port=DEFAULT_SNI_HTTP_PORT,
    service_idle_timeout_seconds=DEFAULT_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS,
):
    host = _require_host(public_host, 'public_host')
    frontend_port = _require_port(frontend_port, 'frontend_port')
    allocator_listen_port = _require_port(allocator_listen_port, 'allocator_listen_port')
    control_listen_port = _require_port(control_listen_port, 'control_listen_port')
    ca_cert = _require_abs_path(ca_cert, 'ca_cert')
    server_cert = _require_abs_path(server_cert, 'server_cert')
    server_key = _require_abs_path(server_key, 'server_key')
    pid_path = _require_abs_path(pid_path, 'pid_path')
    error_log = _require_error_log(error_log)
    temp_root = _require_abs_path(temp_root, 'temp_root')
    mcp_bridge_port = _require_port(mcp_bridge_port, "mcp_bridge_port")
    if websocket_path != FRP_WEBSOCKET_PATH:
        raise ValueError('FRP 0.71.0 WebSocket path is fixed at %s' % FRP_WEBSOCKET_PATH)

    mcp_host = str(mcp_tls_hostname or '').strip()
    mcp_cert = str(mcp_tls_cert or '').strip()
    mcp_key = str(mcp_tls_key or '').strip()
    webroot = str(acme_webroot or '').strip()
    http_port = int(acme_http_port or 80)
    challenge_host = str(acme_http_hostname or '').strip()
    if challenge_host:
        challenge_host = _require_host(challenge_host, 'acme_http_hostname')
    preserve_host=str(acme_http_preserve_hostname or '').strip()
    if preserve_host:
        preserve_host=_require_host(preserve_host,'acme_http_preserve_hostname')
        if not webroot or preserve_host!=mcp_host:
            raise ValueError('preserved HTTP-01 authority must be the existing MCP hostname')
    if mcp_host:
        mcp_host = _require_host(mcp_host, 'mcp_tls_hostname')
    if mcp_cert:
        mcp_cert = _require_abs_path(mcp_cert, 'mcp_tls_cert')
    if mcp_key:
        mcp_key = _require_abs_path(mcp_key, 'mcp_tls_key')
    if webroot:
        webroot = _require_abs_path(webroot, 'acme_webroot')
    public_mcp = bool(mcp_host and mcp_cert and mcp_key)
    external = ''
    entries = ()
    ingress=None
    external_digest='ABSENT'
    if external_root is not None:
        ingress=external_ingress_plan(external_root,
            reserved_hosts=(host,mcp_host,challenge_host,preserve_host,*external_reserved_hosts),
            reserved_ports=(frontend_port,allocator_listen_port,control_listen_port,
                            mcp_bridge_port,http_port,sni_http_port,*external_reserved_ports),
            frontend_port=frontend_port)
        entries=ingress['entries']
        external_digest=ingress['digest']
        external=external_vhost_blocks(entries,frontend_port)+_render_native_ingress(ingress)
        if relay_control_reviews and ingress['legacy']:
            raise ValueError('migrate external ingress intent through ordinary frontend before Relay activation')

    routes = {}
    for raw_name, raw_port in (service_sni_routes or {}).items():
        route_name = _require_host(raw_name, 'service_sni_hostname').lower()
        route_port = _require_port(raw_port, 'service_sni_port')
        if route_name in routes:
            raise ValueError('service SNI hostname is duplicated')
        routes[route_name] = route_port
    # Control-only mTLS lanes are distinct from service passthrough routes.
    # The installed writer does not supply these reviews until the lifecycle
    # and original-source coexistence qualification is complete.
    legacy_routes=dict(routes)
    external_names={entry['hostname'] for entry in entries}|(ingress['hosts'] if ingress else set())
    external_tls_names={e['hostname'] for e in ingress['tls']} if ingress else set()
    external_backends=ingress['backend_ports'] if ingress else set()
    coexistence=installed_source_topology is not None
    if relay_control_reviews and coexistence and (legacy_routes or external_names):
        if installed_relay_selection()!=80:
            raise ValueError('existing frontend coexistence requires explicit public selection')
        if any(_web_ingress_name(name)!=name for name in legacy_routes):
            raise ValueError('invalid legacy service SNI authority')
        if set(legacy_routes.values()) & {frontend_port,allocator_listen_port,
                    control_listen_port,mcp_bridge_port,http_port,sni_http_port,
                    *external_backends}:
            raise ValueError('legacy service SNI conflicts with infrastructure port')
    if external_names & set(legacy_routes):
        raise ValueError('external vhost conflicts with legacy service SNI')
    if set(legacy_routes.values()) & external_backends:
        raise ValueError('external backend port conflicts with legacy service SNI')
    if relay_control_reviews:
        if external and not coexistence:
            raise ValueError('private relay shared frontend with external vhosts not qualified')
        relay_routes=validate_web_relay_control_routes(relay_control_reviews,
            serving_anchors=relay_serving_anchors,public_host=host,frontend_port=frontend_port,
            reserved_hosts=(mcp_host,challenge_host,*external_reserved_hosts,*external_names,*routes),
            reserved_ports=(allocator_listen_port,control_listen_port,mcp_bridge_port,http_port,
                            sni_http_port,*routes.values(),*external_backends))
        routes.update(relay_routes)
    source_dir=None
    worker_directive=''
    web_stream=[]
    web_http=''
    web_tls_socket=None
    installed_web=installed_web_resources is not None
    if installed_web and (
            type(installed_web_resources) is not NativeWebIngressResources
            or external_root is None or Path(external_root).resolve()!=Path('/')
            or type(installed_source_topology) is not InstalledNativeSourceTopology
            or reviewed_web_ingress is None):
        raise ValueError('installed Web render requires exact resource and topology owner')
    if reviewed_web_ingress is not None and (
            external_root is None or not relay_control_reviews
            or (not coexistence and (service_sni_routes or external))
            or (not installed_web and (Path(external_root).resolve()==Path('/')
                or not isolated_source_socket_dir or not isolated_source_worker))):
        raise ValueError('reviewed web ingress requires exact shared source topology')
    if installed_web:
        installed_web_resources.assert_installed_render_input(installed_source_topology,reviewed_web_ingress)
    if installed_source_topology is not None:
        # This internal typed input cannot be selected by ordinary config,
        # CLI or a request. Existing installed web/activation gates remain.
        if (type(installed_source_topology) is not InstalledNativeSourceTopology
                or external_root is None or Path(external_root).resolve()!=Path('/')
                or not relay_control_reviews or (reviewed_web_ingress is not None and not installed_web)
                or isolated_source_socket_dir is not None or isolated_source_worker is not None
                or not installed_source_topology.current()):
            raise ValueError('installed private control source topology unavailable')
        source_dir=installed_source_topology.DIRECTORY
        temp_root=_require_abs_path(installed_source_topology.TEMP_DIRECTORY,'installed_source_temp_root')
        worker_directive=('user '+installed_source_topology.ACCOUNT+' '+
                          installed_source_topology.ACCOUNT+';\n')
    elif isolated_source_socket_dir is not None or isolated_source_worker is not None:
        # Only a separately provisioned isolated worker/socket directory is
        # eligible. No installed trust or worker permissions are changed here.
        import grp
        import pwd
        import stat
        if (not isinstance(isolated_source_socket_dir,(str,Path))
                or not relay_control_reviews or service_sni_routes or external
                or external_root is None or Path(external_root).resolve()==Path('/')
                or not isinstance(isolated_source_worker,str)
                or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',isolated_source_worker)):
            raise ValueError('source-preserving private control requires isolated dedicated topology')
        account=pwd.getpwnam(isolated_source_worker)
        group=grp.getgrgid(account.pw_gid).gr_name
        if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',group):
            raise ValueError('invalid dedicated source worker group')
        source_dir=Path(isolated_source_socket_dir)
        root=Path(external_root).resolve()
        if (account.pw_uid==0 or not source_dir.is_absolute()
                or source_dir.resolve(strict=True)!=source_dir or root not in source_dir.parents
                or not re.fullmatch(r'/[A-Za-z0-9_./-]+',str(source_dir))
                or len(os.fsencode(str(source_dir/'management.sock')))>100):
            raise ValueError('invalid isolated source socket directory')
        info=source_dir.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=account.pw_uid
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise ValueError('source socket directory must be dedicated worker-only')
        for parent in source_dir.parents:
            st=parent.stat()
            if st.st_uid not in (0,account.pw_uid) or (
                    st.st_mode&0o022 and not (st.st_uid==0 and st.st_mode&stat.S_ISVTX)):
                raise ValueError('source socket directory ancestry is not trusted')
        for name in ('management.sock','relay.sock'):
            path=source_dir/name
            try:
                st=path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISSOCK(st.st_mode) or st.st_uid not in (0,account.pw_uid):
                raise ValueError('unsafe retained private source socket')
        worker_directive='user '+isolated_source_worker+' '+group+';\n'
    if reviewed_web_ingress is not None:
        # Internal candidate input, never an installed config setting.
        # Public plan/bindings must be re-read by the lifecycle owner.
        web=reviewed_web_ingress
        web_fields={'plan','relay_bindings','certificate_files','origin_trust_files','http_port','ipv6'}
        public_http=isinstance(web,dict) and web.get('public_http') is True
        if (not isinstance(web,dict) or set(web)-{'socket_generation'} not in (web_fields,web_fields|{'destinations'},web_fields|{'public_http'})
                or ('public_http' in web and not (public_http and installed_web
                    and installed_relay_selection()==80 and web['http_port']==80
                    and web['plan']['topology'].get('public_http') is True
                    and frontend_port==443 and http_port==80 and web['ipv6'] is False))
                or type(web['ipv6']) is not bool
                or not isinstance(web['certificate_files'],dict)
                or not isinstance(web['origin_trust_files'],dict)
                or type(web['http_port']) is not int or not (public_http or 1024<web['http_port']<=65535)):
            raise ValueError('invalid isolated shared web ingress review')
        socket_generation=_native_socket_generation(web.get('socket_generation'))
        if 'socket_generation' in web and socket_generation is None:
            raise ValueError('missing Web socket generation')
        destinations=validate_isolated_web_destinations(web['destinations'],web['ipv6']) if 'destinations' in web else {}
        web_port=web['http_port']
        reserved={frontend_port,allocator_listen_port,control_listen_port,mcp_bridge_port,
                  http_port,sni_http_port,*routes.values(),*external_reserved_ports}
        if public_http:
            # Only the existing ACME listener may share public HTTP.
            if web_port in {frontend_port,allocator_listen_port,control_listen_port,
                            mcp_bridge_port,sni_http_port,*routes.values(),*external_reserved_ports}:
                raise ValueError('public Web HTTP port conflicts with another authority')
        elif web_port in reserved:
            raise ValueError('shared web HTTP port conflicts with reserved listener')
        selected=validate_web_ingress_relay_bindings(web['plan'],web['relay_bindings'],
                                                     reserved_ports=reserved|{web_port})
        if public_http!=(web['plan']['topology'].get('public_http') is True):
            raise ValueError('Web listener scope differs from reviewed plan')
        if public_http and web['plan']['topology'].get('existing_frontend')!={
                'legacy_sni':legacy_routes,'external_digest':external_digest}:
            raise ValueError('existing frontend routes differ from reviewed public plan')
        if not public_http and (legacy_routes or external_names):
            raise ValueError('high-port Web qualification does not coexist with legacy routes')
        if web['plan']['topology']['deployment_mode']!='single443':
            raise ValueError('shared web ingress requires single443 plan')
        reviewed_owners=web_relay_serving_control_reviews(relay_control_reviews,serving_anchors=relay_serving_anchors)
        if (set(reviewed_owners)!={r['owner_id'] for r in selected}
                or any(r['server_epoch']!=web['plan']['server_epoch'] for r in relay_control_reviews)):
            raise ValueError('shared web ingress owner or Server epoch mismatch')
        required_certs={r['certificate']['scope_id'] for r in selected if 'certificate' in r}
        required_trust={r['id'] for r in selected if r.get('origin_tls_name')}
        if set(web['certificate_files'])!=required_certs or set(web['origin_trust_files'])!=required_trust:
            raise ValueError('shared web material set must match reviewed routes')
        occupied={host.lower(),mcp_host.lower(),challenge_host.lower(),
                  *routes,*external_names,*(str(h).lower() for h in external_reserved_hosts)}
        if any(r['hostname'] in occupied for r in selected):
            raise ValueError('shared web hostname conflicts with control authority')
        if any(r['application']=='https' and r['tls_mode']!='passthrough'
               and (r.get('origin_trust')!='SERVER_MANAGED'
                    or not r.get('origin_trust_ref') or not r.get('origin_trust_sha256')) for r in selected):
            raise ValueError('native HTTPS origin requires reviewed Server-managed trust')
        web_tls_socket=native_web_tls_socket_path(source_dir,socket_generation=socket_generation)
        if len(os.fsencode(web_tls_socket))>100:
            raise ValueError('shared web termination socket path too long')
        # No caller-supplied material outside this fixture. The shared route
        # helper still validates exact staged fingerprints and trust digest.
        material=list(web['origin_trust_files'].values())
        for files in web['certificate_files'].values():
            if not isinstance(files,dict):
                raise ValueError('invalid shared web certificate material')
            material.extend(files.values())
        material_root=installed_web_resources.material_dir if installed_web else root
        for value in material:
            path=Path(value)
            if (not path.is_absolute() or path.resolve(strict=True)!=path
                    or material_root not in path.parents or not path.is_file()):
                raise ValueError('shared web material must belong to exact owned workspace')
        listen='unix:'+web_tls_socket+' ssl proxy_protocol'
        # Keep the legacy loopback listeners. Add only explicit fixture
        # destinations, never an extra IPv4 wildcard or dual-stack wildcard.
        extra_http=[]
        if web['ipv6']:
            extra_http.append('[::1]:%d'%web_port)
        if 'ipv4' in destinations:
            extra_http.append('%s:%d'%(destinations['ipv4'],web_port))
        if 'ipv6' in destinations:
            extra_http.append('[%s]:%d'%(destinations['ipv6'],web_port))
        http_v6=''.join('        listen %s;\n'%endpoint for endpoint in extra_http)
        web_stream,blocks,_=_render_web_ingress_fragments(selected,
            relay_bindings=web['relay_bindings'],certificate_files=web['certificate_files'],
            origin_trust_files=web['origin_trust_files'],http_port=web_port,
            internal_listen=listen,tls_socket=web_tls_socket,tls_internal_port=None,
            native_socket_dir=source_dir,http_v6=http_v6,public_http=public_http,
            socket_generation=socket_generation,
            idle=remote_service_idle_timeout_seconds({
                'remote_service_idle_timeout_seconds':web['plan']['topology']['idle_timeout_seconds']}))
        web_http=''.join(blocks)
        native_acme_hosts=[r['hostname'] for r in selected
            if public_http and r['public_scheme']=='https' and r['tls_mode']=='server']
        if native_acme_hosts:
            web_http+=''.join(native_web_acme_http_block(Path(external_root).resolve(),h) for h in sorted(native_acme_hosts))
        if native_acme_hosts or any(r['public_scheme']=='http' for r in selected):
            web_http=('\n    server {\n        listen %s default_server;\n%s'
                      '        server_name _;\n        return 421;\n    }\n'
                      %('0.0.0.0:80' if public_http else '127.0.0.1:%d'%web_port,
                        ''.join('        listen %s default_server%s;\n'%(
                          endpoint,' ipv6only=on' if endpoint.startswith('[') else '')
                          for endpoint in extra_http)))+web_http
        if any(r['tls_mode']=='server' for r in selected):
            web_http=('\n    server {\n        listen %s default_server;\n'
                      '        ssl_reject_handshake on;\n    }\n'%listen)+web_http
    stream_block = ''
    load_module = ''
    http_frontend_listen = str(frontend_port)
    host_binding = ''
    source_restore=''
    if routes:
        service_idle_timeout_seconds = remote_service_idle_timeout_seconds(
            {'remote_service_idle_timeout_seconds': service_idle_timeout_seconds}
        )
        module = _require_abs_path(stream_module_path, 'stream_module_path')
        if not Path(module).is_file():
            raise ValueError('nginx stream module is unavailable for service SNI routing')
        sni_http_port = _require_port(sni_http_port, 'sni_http_port')
        if sni_http_port == frontend_port or sni_http_port in routes.values():
            raise ValueError('service SNI internal port conflicts with a public listener')
        control_names = {host.lower()}
        from frp_pki import is_ip_address
        if is_ip_address(host):
            raise ValueError('shared-443 service SNI requires a DNS control hostname')
        if public_mcp:
            control_names.add(mcp_host.lower())
        if set(routes).intersection(control_names):
            raise ValueError('service SNI hostname conflicts with a control hostname')
        if external_names & (set(routes)|control_names):
            raise ValueError('external vhost conflicts with shared TLS authority')
        control_names.update(external_tls_names)
        route_lines = [
            '        %s 127.0.0.1:%s;' % (name, port)
            for name, port in sorted(routes.items())
        ]
        route_lines.extend(
            '        %s 127.0.0.1:%s;' % (name, sni_http_port)
            for name in sorted(control_names)
        )
        load_module = 'load_module %s;\n' % module
        stream_block = '''\nstream {
    # Empty default has no upstream; nginx closes unknown and absent SNI.
    map $ssl_preread_server_name $drlink_sni_upstream {
        default "";
%s
    }
    server {
        listen %s;
        ssl_preread on;
        proxy_pass $drlink_sni_upstream;
        proxy_connect_timeout 5s;
        proxy_timeout %ss;
    }
}
''' % ('\n'.join(route_lines), frontend_port, service_idle_timeout_seconds)
        http_frontend_listen = '127.0.0.1:%s' % sni_http_port
        if entries:
            host_binding='        if ($host != $ssl_server_name) { return 421; }\n'
        if source_dir is not None:
            # A private Unix boundary is essential: no TCP listener accepts
            # untrusted client-supplied PROXY headers. Stock FRPS receives
            # raw TLS after the inner stream removes the trusted envelope.
            management_socket='unix:'+str(source_dir/'management.sock')
            relay_socket='unix:'+str(source_dir/'relay.sock')
            first=['        %s %s;'%(name,relay_socket) for name in sorted(routes)]
            first.extend('        %s %s;'%(name,management_socket) for name in sorted(control_names))
            first.extend(web_stream)
            second=['        %s 127.0.0.1:%d;'%(name,port) for name,port in sorted(routes.items())]
            shared_v6=('        listen [::1]:%d ipv6only=on;\n'%frontend_port
                       if reviewed_web_ingress is not None and reviewed_web_ingress['ipv6'] else '')
            if reviewed_web_ingress is not None and 'ipv6' in destinations:
                shared_v6+='        listen [%s]:%d ipv6only=on;\n'%(destinations['ipv6'],frontend_port)
            stream_block = '''
stream {
    map $ssl_preread_server_name $drlink_sni_upstream {
        default "";
%s
    }
    map $ssl_preread_server_name $drlink_relay_raw_upstream {
        default "";
%s
    }
    server {
        listen %s;
%s        ssl_preread on;
        proxy_pass $drlink_sni_upstream;
        proxy_protocol on;
        proxy_connect_timeout 5s;
        proxy_timeout %ss;
    }
    server {
        listen %s proxy_protocol;
        ssl_preread on;
        proxy_pass $drlink_relay_raw_upstream;
        proxy_protocol off;
        proxy_connect_timeout 5s;
        proxy_timeout %ss;
    }
}
''' % ('\n'.join(first),'\n'.join(second),frontend_port,shared_v6,service_idle_timeout_seconds,
       relay_socket,service_idle_timeout_seconds)
            http_frontend_listen=management_socket
            source_restore='        set_real_ip_from unix:;\n        real_ip_header proxy_protocol;\n'
        host_binding = '''\
        # Control-plane TLS SNI and HTTP Host must select the same authority.
        if ($host != $ssl_server_name) {
            return 421;
        }
'''

    mcp_block = _mcp_location_block(mcp_bridge_port)
    allocator_block = allocator_proxy_locations(allocator_listen_port, ca_cert)

    # When a dedicated MCP public certificate is active, keep /mcp on the
    # private-CA server only when the MCP hostname equals the control host
    # (same SNI). Otherwise FRP/WSS retain the private CA leaf unchanged and
    # MCP is served from a separate SNI server_name with the public cert.
    include_mcp_on_control = (not public_mcp) or (mcp_host == host)
    control_mcp = mcp_block if include_mcp_on_control else ''

    acme_server = ''
    if webroot:
        acme_server = '''
    # HTTP-01 only: no open application endpoint on TCP/80.
    server {
        listen %s;
        server_name %s;

        location ^~ /.well-known/acme-challenge/ {
            default_type text/plain;
            root %s;
            allow all;
        }

        location / {
            return 404;
        }
    }
''' % (http_port, ' '.join(dict.fromkeys(n for n in (challenge_host or mcp_host or host,preserve_host) if n)), webroot)

    tls_listen_suffix='ssl proxy_protocol' if source_dir is not None else 'ssl'
    if ingress is not None and external_digest!='ABSENT':
        external_binding=('        if ($host != $ssl_server_name) { return 421; }\n'
                          if routes else '')
        external='\n    # DRLINK_EXTERNAL_VHOST_SHA256='+external_digest+'\n'+external_vhost_blocks(
            entries,http_frontend_listen,source_restore=source_restore,
            host_binding=external_binding,listen_suffix=tls_listen_suffix)
        external+=_render_native_ingress(ingress,listen=http_frontend_listen if routes else None,
            source_restore=source_restore,host_binding=external_binding,listen_suffix=tls_listen_suffix)
    host_binding=source_restore+host_binding
    public_mcp_server = ''
    if public_mcp and mcp_host != host:
        public_mcp_server = '''
    # MCP public TLS (SNI). Does not replace the Private CA leaf used by /~!frp.
    server {
        listen %s %s;
        server_name %s;

        ssl_certificate %s;
        ssl_certificate_key %s;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers off;
%s
%s
%s
        location / {
            return 404;
        }
    }
''' % (http_frontend_listen, tls_listen_suffix, mcp_host, mcp_cert, mcp_key, host_binding, mcp_block, allocator_block)
    elif public_mcp and mcp_host == host:
        # Same hostname: present the public MCP certificate on the control
        # server block instead of the private CA leaf for this server_name.
        # FRP clients that require the private CA must use a distinct control
        # identity (IP / alternate name) — documented product constraint.
        server_cert = mcp_cert
        server_key = mcp_key

    # Exact-match FRP WebSocket path. The '!' in /~!frp is not special in nginx
    # prefix/exact locations; quoting still keeps the config unambiguous.
    # Allocator endpoints are an anchored allowlist so arbitrary paths are not
    # proxied to localhost services. Exact '=' locations outrank this regex.
    if installed_web:
        installed_web_resources.assert_installed_render_input(installed_source_topology,reviewed_web_ingress)
    return '''\
%s\
pid %s;
error_log %s warn;
worker_processes 1;
%sdaemon off;

events {
    worker_connections 1024;
}

http {
    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' close;
    }

    client_body_temp_path %s/body;
    proxy_temp_path %s/proxy;
    fastcgi_temp_path %s/fastcgi;
    uwsgi_temp_path %s/uwsgi;
    scgi_temp_path %s/scgi;
    access_log off;
    server_tokens off;
    client_max_body_size 1m;
%s
    server {
        listen %s %s;
        server_name %s;

        ssl_certificate %s;
        ssl_certificate_key %s;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers off;
%s

        location = "%s" {
            proxy_pass http://127.0.0.1:%s;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header Host $host;
            proxy_read_timeout 3600s;
            proxy_send_timeout 3600s;
            proxy_connect_timeout 10s;
            proxy_buffering off;
            proxy_request_buffering off;
        }

        # Allocator backend is always loopback HTTPS. Verify DNS:localhost
        # (present on every project leaf) because nginx proxy_ssl_verify does
        # not reliably match iPAddress SANs such as the public IP.
        # Management routes are a second anchored allowlist, not /v1/.
%s
%s
        location / {
            return 404;
        }
    }
%s%s
}
%s
''' % (
        load_module,
        pid_path,
        error_log,
        worker_directive,
        temp_root,
        temp_root,
        temp_root,
        temp_root,
        temp_root,
        acme_server,
        http_frontend_listen,
        tls_listen_suffix,
        host,
        server_cert,
        server_key,
        host_binding,
        websocket_path,
        control_listen_port,
        allocator_block,
        control_mcp,
        public_mcp_server,
        external+web_http,
        stream_block,
    )


def _allocator_https_proxy_location(directive, allocator_listen_port, ca_cert, *,
                                   redact_access=False, tunnel=False):
    """Loopback HTTPS proxy with the same TLS and trusted-source headers.

    directive is a full nginx location matcher, for example
    'location = /v1/catalog' or a regex location. proxy_pass has no URI
    replacement, so method, path, body, and management-auth headers reach
    the allocator unchanged.
    """
    tunnel_headers = '''
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header Proxy-Authorization $http_proxy_authorization;
            proxy_set_header X-DRLink-Install-Target $http_x_drlink_install_target;
''' if tunnel else ''
    return '''
        %s {
            %s
            proxy_pass https://127.0.0.1:%s;
            proxy_http_version 1.1;
%s
            proxy_ssl_trusted_certificate %s;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_name %s;
            proxy_ssl_server_name on;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_read_timeout 180s;
            proxy_send_timeout 180s;
            proxy_connect_timeout 10s;
            proxy_buffering off;
            # Stream bounded management bodies; workers cannot spool into
            # the installer's root-private nginx temporary directory.
            proxy_request_buffering off;
        }''' % (
        directive,
        'access_log off;' if redact_access else '',
        allocator_listen_port,
        tunnel_headers,
        ca_cert,
        ALLOCATOR_BACKEND_TLS_NAME,
    )


def allocator_proxy_locations(allocator_listen_port, ca_cert):
    """Anchored public allocator routes. Unrelated /v1/* paths stay closed."""
    # remote-services/<name> is one path segment. Exact routes are listed
    # separately so /v1/profiles and other allocator internals do not match.
    management = (
        'location ~ ^/v1/(?:catalog|remote-services-status|remote-services|agent-lifecycle|'
        'ai-jobs/claim|ai-jobs/complete|install-grant(?:/close)?|remote-services/[^/]+|web-publications(?:/[^/]+)?|'
        'web-relay/(?:review|session|material|status|renew|revoke|promote))$'
    )
    return (
        # Stock Nginx rejects authority-form CONNECT before location routing.
        # Use an ordinary fixed-path GET Upgrade and preserve the grant headers.
        _allocator_https_proxy_location(
            'location = /bootstrap/install-relay',
            allocator_listen_port, ca_cert, tunnel=True,
        )
        +
        _allocator_https_proxy_location(
            'location ~ "^/(?:[A-Za-z0-9_-]{8}|bootstrap/(?:entry/(?:request|redeem)|install-grant))$"',
            allocator_listen_port, ca_cert, redact_access=True,
        )
        + _allocator_https_proxy_location(
            'location ~ ^/(ca\\.crt|healthz|enroll(?:/preflight)?|bootstrap/redeem|i/[^/?#]+|artifacts(?:/.*)?)$',
            allocator_listen_port,
            ca_cert,
        )
        + _allocator_https_proxy_location(
            'location = /enroll/compensate', allocator_listen_port, ca_cert,
        )
        + _allocator_https_proxy_location(management, allocator_listen_port, ca_cert)
    )


def rewrite_listen_for_syntax_check(text, listen_host='127.0.0.1', listen_port=49152):
    """Rewrite listen so nginx -t does not bind the production frontend port.

    nginx -t opens listen sockets. Using public TCP/443 fails in isolated tests
    (EACCES) and on live reinstall/migration (EADDRINUSE while frps or the
    running frontend still owns 443).
    """
    host = _require_host(listen_host, 'syntax_check_listen_host')
    port = _require_port(listen_port, 'syntax_check_listen_port')
    # Preserve endpoint identity across virtual hosts, including the default
    # server and proxy_protocol options. Never touch an owned Unix socket.
    # All candidate listeners become distinct loopback TCP endpoints.
    if _NATIVE_INCLUDE_BEGIN in text or re.search(r'\binclude\s',text):
        text=_expand_native_includes(text,None)
    assigned={}
    found_ssl=False
    replacements=[]
    def rewrite(nodes):
        nonlocal found_ssl
        for name,args,children,start,end in nodes:
            if name=='listen':
                if not args:
                    raise ValueError('missing syntax-check listener')
                target=_nginx_literal(args[0])
                flags=args[1:]
                found_ssl=found_ssl or 'ssl' in flags
                endpoint='0.0.0.0:'+target if target.isdigit() else target
                if endpoint not in assigned:
                    candidate=port+len(assigned)
                    if candidate>65535:
                        raise ValueError('syntax-check listener range exhausted')
                    assigned[endpoint]=candidate
                flags=[f for f in flags if not f.startswith('ipv6only=')]
                suffix=' '+ ' '.join(flags) if flags else ''
                replacements.append((start,end,'listen %s:%s%s;'%(host,assigned[endpoint],suffix)))
            elif children is not None:
                rewrite(children)
    rewrite(_nginx_nodes(text))
    if not found_ssl:
        raise ValueError('frontend config is missing a listen ... ssl directive')
    for start,end,value in sorted(replacements,reverse=True):
        text=text[:start]+value+text[end:]
    return text


def write_syntax_check_conf(src, dest, listen_host='127.0.0.1', listen_port=49152):
    text = Path(src).read_text(encoding='utf-8')
    rewritten = rewrite_listen_for_syntax_check(text, listen_host, listen_port)
    path = Path(dest)
    tmp = path.with_name(path.name + '.tmp.%s' % os.getpid())
    tmp.write_text(rewritten, encoding='utf-8')
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return str(path)


def write_nginx_conf(dest, **kwargs):
    path = Path(dest)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = render_nginx_conf(**kwargs)
    if kwargs.get('external_root') is not None:
        persist_external_include_migration(kwargs['external_root'],text)
    tmp = path.with_name(path.name + '.tmp.%s' % os.getpid())
    tmp.write_text(text, encoding='utf-8')
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return str(path)


def verify_frontend_proxy(public_host, frontend_port, ca_cert, expected_fingerprint, timeout=8):
    """Verified TLS GET /healthz and /ca.crt through the public frontend.

    Never disables certificate verification. Returns (ok, message).
    """
    # Local imports keep the config-writer usable without doctor on PATH.
    import frp_doctor  # noqa: WPS433

    host = str(public_host or '').strip()
    ca_path = str(ca_cert or '').strip()
    if not host:
        return False, 'public host is missing'
    if not ca_path or not Path(ca_path).is_file():
        return False, 'CA certificate is missing'
    try:
        port = int(frontend_port)
    except (TypeError, ValueError):
        return False, 'frontend port is invalid'
    expected = str(expected_fingerprint or '').replace(':', '').strip().lower()
    if not expected:
        try:
            expected = frp_doctor.fingerprint_cert_file(ca_path)[0] or ''
        except Exception:
            expected = ''
    if not expected:
        return False, 'expected CA fingerprint is missing'

    health = frp_doctor.https_loopback_get(host, port, '/healthz', ca_path, timeout=timeout)
    if not health.get('ok'):
        return False, 'frontend /healthz failed (%s)' % (
            health.get('error_class') or health.get('detail') or 'unreachable'
        )

    ca_resp = frp_doctor.https_loopback_get(host, port, '/ca.crt', ca_path, timeout=timeout)
    if not ca_resp.get('ok') and not ca_resp.get('body'):
        return False, 'frontend /ca.crt failed (%s)' % (
            ca_resp.get('error_class') or ca_resp.get('detail') or 'unreachable'
        )
    verdict = frp_doctor.classify_frontend_ca_body(
        ca_resp.get('body'),
        ca_resp.get('content_type') or '',
        expected,
    )
    if not verdict.get('ok'):
        return False, 'frontend /ca.crt invalid (%s)' % (
            verdict.get('error_class') or verdict.get('detail') or 'NOT_A_CA'
        )
    return True, 'frontend proxy health and CA fingerprint verified'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Write the single-443 nginx frontend config')
    parser.add_argument('--dest', default='')
    parser.add_argument('--syntax-check-from', default='')
    parser.add_argument('--syntax-check-port', type=int, default=0)
    parser.add_argument('--verify-proxy', action='store_true')
    parser.add_argument('--public-host', default='')
    parser.add_argument('--frontend-port', type=int, default=DEFAULT_FRONTEND_PORT)
    parser.add_argument('--allocator-listen-port', type=int, default=0)
    parser.add_argument('--control-listen-port', type=int, default=0)
    parser.add_argument('--ca-cert', default='')
    parser.add_argument('--server-cert', default='')
    parser.add_argument('--server-key', default='')
    parser.add_argument('--expected-fingerprint', default='')
    parser.add_argument('--pid-path', default='/run/drlink/frontend/nginx.pid')
    parser.add_argument('--error-log', default='stderr')
    parser.add_argument('--temp-root', default='/var/lib/drlink/nginx')
    parser.add_argument('--mcp-tls-hostname', default='')
    parser.add_argument('--mcp-tls-cert', default='')
    parser.add_argument('--mcp-tls-key', default='')
    parser.add_argument('--acme-webroot', default='')
    parser.add_argument('--acme-http-port', type=int, default=80)
    parser.add_argument('--external-root', default=None)
    parser.add_argument('--external-intent-digest', action='store_true')
    parser.add_argument('--external-health-snapshot', action='store_true')
    parser.add_argument('--external-health-verify', default='')
    parser.add_argument('--external-health-rollback', action='store_true')
    parser.add_argument('--reload-frontend', action='store_true')
    parser.add_argument('--assert-web-relay-quiescent', action='store_true')
    parser.add_argument('--recover-installed-web-before-start', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--provision-installed-source-topology', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--prepare-selected-installed-source-topology', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--installed-relay-selection', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--create-source-account', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--service-routes-root', default='')
    parser.add_argument('--record-main-frps-prestart', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.record_main_frps_prestart:
        record_main_frps_prestart()
        return
    if args.installed_relay_selection or args.prepare_selected_installed_source_topology:
        if (args.create_source_account or args.provision_installed_source_topology
                or args.recover_installed_web_before_start):
            parser.error('conflicting installed Relay preparation operations')
        try:
            port=installed_relay_selection()
            if port is not None:
                if args.prepare_selected_installed_source_topology:
                    InstalledNativeSourceTopology.provision(create_account=False)
                else:
                    print(port)
        except (OSError,ValueError,KeyError) as exc:
            parser.exit(1,'ERROR: %s\n'%exc)
        return
    if args.create_source_account and not args.provision_installed_source_topology:
        parser.error('source account creation requires explicit topology preparation')
    if args.provision_installed_source_topology:
        if args.recover_installed_web_before_start:
            parser.error('source preparation and frontend recovery are separate operations')
        import subprocess
        try:
            InstalledNativeSourceTopology.provision(create_account=args.create_source_account)
        except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
            parser.exit(1,'ERROR: %s\n'%exc)
        return
    if args.recover_installed_web_before_start:
        import drlink_mcp_tls as tls
        # Ordinary installs (including older systemd) do not need the
        # installed-generation identity check unless relay evidence exists.
        try:
            tls.recover_installed_web_before_start()
        except (OSError,ValueError,tls.McpTlsError) as exc:
            parser.exit(1,'ERROR: %s\n'%exc)
        return
    if args.assert_web_relay_quiescent:
        if args.external_root is None:
            parser.error('--external-root is required for Relay maintenance validation')
        try:
            assert_web_relay_quiescent(args.external_root)
        except (OSError,ValueError) as exc:
            parser.exit(1,'ERROR: %s\n'%exc)
        return
    if args.reload_frontend:
        if args.external_root is None:
            parser.error('--external-root is required for frontend reload')
        reload_frontend_generation(args.external_root)
        return
    if args.external_intent_digest or args.external_health_snapshot or args.external_health_verify:
        if args.external_root is None:
            parser.error('--external-root is required for external intent validation')
        if args.external_health_snapshot:
            print(json.dumps(external_ingress_health_snapshot(args.external_root),sort_keys=True))
        elif args.external_health_verify:
            before=json.loads(Path(args.external_health_verify).read_text(encoding='utf-8'))
            outcome=verify_external_ingress_after(args.external_root,before,rollback=args.external_health_rollback)
            print('EXTERNAL_INGRESS_REGRESSION=NONE')
            if outcome['preexisting']:
                print('EXTERNAL_INGRESS_STATUS=PREEXISTING_FAILURES')
        else:
            print(external_ingress_for_root(args.external_root)['digest'])
        return
    if args.verify_proxy:
        ok, message = verify_frontend_proxy(
            args.public_host,
            args.frontend_port,
            args.ca_cert,
            args.expected_fingerprint,
        )
        if not ok:
            sys.stderr.write('ERROR: %s\n' % message)
            raise SystemExit(1)
        sys.stdout.write('%s\n' % message)
        return
    if args.syntax_check_from:
        if not args.dest:
            parser.error('--dest is required with --syntax-check-from')
        port = args.syntax_check_port or (49152 + (os.getpid() % 10000))
        write_syntax_check_conf(args.syntax_check_from, args.dest, listen_port=port)
        return
    if not args.dest:
        parser.error('--dest is required unless --verify-proxy is set')
    missing = [
        name for name, value in (
            ('--public-host', args.public_host),
            ('--allocator-listen-port', args.allocator_listen_port),
            ('--control-listen-port', args.control_listen_port),
            ('--ca-cert', args.ca_cert),
            ('--server-cert', args.server_cert),
            ('--server-key', args.server_key),
        ) if not value
    ]
    if missing:
        parser.error('missing required arguments: %s' % ', '.join(missing))
    roles = external_reserved_roles(args.external_root) if args.external_root is not None else ((), ())
    routes = service_sni_routes_from_db(args.service_routes_root) if args.service_routes_root else {}
    write_nginx_conf(
        args.dest,
        public_host=args.public_host,
        frontend_port=args.frontend_port,
        allocator_listen_port=args.allocator_listen_port,
        control_listen_port=args.control_listen_port,
        ca_cert=args.ca_cert,
        server_cert=args.server_cert,
        server_key=args.server_key,
        pid_path=args.pid_path,
        error_log=args.error_log,
        temp_root=args.temp_root,
        mcp_tls_hostname=args.mcp_tls_hostname,
        mcp_tls_cert=args.mcp_tls_cert,
        mcp_tls_key=args.mcp_tls_key,
        acme_webroot=args.acme_webroot,
        acme_http_port=args.acme_http_port,
        external_root=args.external_root,
        external_reserved_hosts=roles[0], external_reserved_ports=roles[1],
        service_sni_routes=routes,
        stream_module_path=find_stream_module_path() if routes else '',
    )


if __name__ == '__main__':
    main()

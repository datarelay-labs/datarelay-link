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
import contextlib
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


def normalize_deployment_mode(value):
    text = str(value or 'direct').strip().lower().replace('-', '').replace('_', '')
    if text in ('single443', 'enterprise', 'enterprisesingle443'):
        return 'single443'
    if text in ('direct', ''):
        return 'direct'
    raise ValueError('deployment_mode must be direct or single443')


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


# A public DNS name may be 253 bytes long. nginx's default hash buckets (64)
# refuse the generated relay control names and any longer published name.
NGINX_STREAM_NAME_HASH = '    map_hash_bucket_size 512;\n    map_hash_max_size 8192;\n'
NGINX_HTTP_NAME_HASH = '    server_names_hash_bucket_size 512;\n    server_names_hash_max_size 8192;\n'


def find_stream_module_path():
    """Return an installed nginx stream module that can read the TLS server name.

    nginx 1.14 of Enterprise Linux 8 ships a stream module without ssl_preread,
    which refuses the whole configuration, so its presence alone is not enough.
    """
    configured = str(os.environ.get('DRLINK_NGINX_STREAM_MODULE') or '').strip()
    if configured and Path(configured).is_file():
        return configured
    candidates = [
        '/usr/lib/nginx/modules/ngx_stream_module.so',
        '/usr/lib64/nginx/modules/ngx_stream_module.so',
        '/usr/lib/x86_64-linux-gnu/nginx/modules/ngx_stream_module.so',
    ]
    for candidate in candidates:
        if Path(candidate).is_file() and b'ssl_preread' in Path(candidate).read_bytes():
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


def _web_ingress_name(value):
    from frp_hostname import normalize_public_hostname
    name = normalize_public_hostname(value)
    if not name or name != value:
        raise ValueError('web ingress requires a canonical assigned FQDN')
    return name


def web_ingress_reserved_hosts(plane, *, config=None, include_legacy_routes=True, exclude_migration=None, own_service=None):
    """Shared reservation/reconciliation authority inventory.

    Use the caller's existing database snapshot, and include every configured,
    pending and active control alias as well as operator-managed vhosts. The
    name that ``own_service`` already carries on its Port is its own to keep.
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
            "AND released=0 AND public_hostname IS NOT NULL AND id<>?", (own_service or "",)):
            add(row['public_hostname'])
    from drlink_web_names import names
    from drlink_web_publication import moving
    reserved.update(m["hostname"] for sid,m in moving(plane).items() if sid!=exclude_migration)
    # A name being replaced still serves, so nobody else can have it.
    reserved.update(old["hostname"] for record in names(plane).values() for old in record["previous"])
    return reserved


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


def _is_web_publishing_server(body):
    """A generated server in front of the web relay: it uses only this product's sockets."""
    listens=[values[0] for k,values,inner,_,_ in body if k=='listen' and inner is None and values]
    if listens and set(listens)=={'unix:'+WEB_FRONTEND_RUNTIME+'/web-tls.sock'}:
        return True
    targets=[values for k,_,inner,_,_ in body if k=='location' and inner is not None
             for directive,values,child,_,_ in inner if directive=='proxy_pass' and child is None]
    return bool(targets) and all(values==['http://unix:'+WEB_RELAY_RUNTIME+'/http.sock:'] for values in targets)


def _review_inline_http_servers(text,nodes,*,projection=None):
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
            if _is_web_publishing_server(body):
                continue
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
    def walk(nodes,parent=''):
        for name,args,children,_,_ in nodes:
            if name=='server' and parent=='upstream' and args:
                m=re.fullmatch(r'(?:127\.0\.0\.1|localhost|\[::1\]):([0-9]+)',_nginx_literal(args[0]))
                if m:
                    ports.add(_require_port(int(m.group(1)),'external native backend'))
            if name in ('proxy_pass','fastcgi_pass','uwsgi_pass','scgi_pass','grpc_pass') and len(args)==1:
                value=_nginx_literal(args[0])
                m=re.fullmatch(r'(?:(?:https?|grpcs?)://)?(?:127\.0\.0\.1|localhost|\[::1\]):([0-9]+)(?:/.*)?',value)
                if m:
                    ports.add(_require_port(int(m.group(1)),'external native backend'))
            if children is not None:
                walk(children,name)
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
        if name!='server':
            continue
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
    key=(str(root),hashlib.sha256(text.encode()).digest(),json.dumps(doc,sort_keys=True))
    known=_LEGACY_INCLUDE_REVIEWS.get(key)
    if known is not None:
        return list(known)
    result=_review_legacy_http_includes(root,doc,text)
    if len(_LEGACY_INCLUDE_REVIEWS)>=16:
        _LEGACY_INCLUDE_REVIEWS.clear()
    _LEGACY_INCLUDE_REVIEWS[key]=tuple(result)
    return result


_LEGACY_INCLUDE_REVIEWS={}


def _review_legacy_http_includes(root,doc,text):
    nodes=_nginx_nodes(text)
    projection=_external_projection_span(text)
    _review_inline_http_servers(text,nodes,projection=projection)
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


# Declarations that open no listener, name no host and define no variable. An
# operator's site file needs them at HTTP level, for example its own rate limit.
_NATIVE_HTTP_DECLARATIONS=frozenset(('limit_req_zone','limit_conn_zone','upstream','log_format','proxy_cache_path'))


def _native_external_servers(expanded,root,*,reserved_hosts,frontend_port,validate_material=True):
    """Accept exact named HTTP/HTTPS servers; no global/default authority."""
    used=set()
    forbidden={str(h).lower().rstrip('.') for h in reserved_hosts if h}
    hosts=set()
    tls=[]
    for name,args,children,_,_ in _nginx_nodes(expanded):
        if name in _NATIVE_HTTP_DECLARATIONS:
            continue
        if name!='server' or args or children is None:
            raise ValueError('external HTTP include must contain server blocks and '
                             'supporting declarations only, not "%s"'%name)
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

    Failure leaves the old working frontend in place. A rollback to a release
    that knows includes keeps the newly recorded operator intent; for an older
    one see return_external_intent.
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


def return_external_intent(root,payload):
    """Give a restored release that knows only schema 1 an intent it can read.

    It refuses every frontend change and every update while it finds the later
    schema. Its own includes are in the generated configuration that came back
    with it, and the next upgrade records them again. The replaced document is kept.
    """
    from frp_control_locks import ExclusiveFileLock,durable_replace
    base=Path(root).absolute()
    path,older=base/EXTERNAL_VHOST_REL,Path(payload)/'usr/local/lib/drlink/frp_frontend.py'
    if not path.is_file() or not older.is_file() or b'def persist_external_include_migration(' in older.read_bytes():
        return False
    with ExclusiveFileLock(path.with_suffix('.lock')):
        doc=json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(doc,dict) or doc.get('schema_version')!=2:
            return False
        kept=path.with_name(path.name+'.newer-release')
        os.replace(path,kept)
        if doc.get('vhosts'):
            fd,name=tempfile.mkstemp(prefix='.external-ingress-',dir=str(path.parent))
            with os.fdopen(fd,'w',encoding='utf-8') as handle:
                json.dump({'schema_version':1,'vhosts':doc['vhosts']},handle,sort_keys=True,indent=2)
                handle.write('\n')
            if not durable_replace(name,path):
                raise OSError('external ingress intent durability unconfirmed')
    return True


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


def validate_external_tls_identity(entry, *, in_service=False):
    """Validate leaf SAN, validity and matching key; nginx -t alone cannot.

    An expired certificate of a vhost that is served already is reported. It must
    not stop the changes of all others, for instance their certificate renewal.
    """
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
        if not in_service:
            raise ValueError('external vhost certificate is outside its validity period for %s' % host)
        sys.stderr.write('WARNING: the certificate of the external vhost %s is outside its validity period\n' % host)
    encoding = serialization.Encoding.DER
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    if cert.public_key().public_bytes(encoding, fmt) != key.public_key().public_bytes(encoding, fmt):
        raise ValueError('external vhost certificate/private key mismatch for %s' % host)


def validate_external_vhost_material(entries, root):
    """Validate real material; isolated structural fixtures never read live /etc."""
    base = Path(root).absolute()
    try:
        served = (base / 'etc/drlink/frontend.conf').read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError):
        served = ''
    for entry in entries:
        in_service = all('%s %s;' % (word, entry[key]) in served for word, key in (
            ('server_name', 'hostname'), ('ssl_certificate', 'certificate')))
        if base == Path('/'):
            validate_external_tls_paths(entry)
            validate_external_tls_identity(entry, in_service=in_service)
        elif all(base in Path(entry[key]).parents for key in ('certificate', 'private_key')):
            # Live isolated nginx tests use certificates inside their own tree.
            validate_external_tls_identity(entry, in_service=in_service)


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


def _external_reserved_ports(cfg):
    from frp_infrastructure_ports import infrastructure_ports, tcp_relay_port_range
    ports = list(infrastructure_ports(cfg))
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


WEB_FRONTEND_ACCOUNT = 'drlink-frontend'
# Below the frontend's runtime directory. systemd gives that directory itself
# back to root on every start and reload.
WEB_FRONTEND_RUNTIME = '/run/drlink-frontend/web'
WEB_RELAY_RUNTIME = '/run/drlink-relay'


def prepare_runtime(root='/'):
    """Local sockets of web publishing: the workers own them, and only the relay may connect."""
    import grp
    import pwd
    base=Path(WEB_FRONTEND_RUNTIME)
    if _web_publishing_settings(root) is None:
        return
    worker=pwd.getpwnam(WEB_FRONTEND_ACCOUNT)
    base.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.chown(base,worker.pw_uid,grp.getgrnam('drlink-relay').gr_gid)
    os.chmod(base,0o710)
    (base/'tmp').mkdir(mode=0o700,exist_ok=True)
    os.chown(base/'tmp',worker.pw_uid,worker.pw_gid)


def _web_publishing_settings(root):
    from drlink_web_publication import frontend_settings
    try:
        config=json.loads((Path(root)/'etc/drlink/config.json').read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None
    return frontend_settings(root,config)


def _web_publishing_marker(settings):
    from drlink_web_publication import settings_marker
    return settings_marker(settings)


def _nginx_can_reject_handshakes():
    """ssl_reject_handshake exists since nginx 1.19.4; Ubuntu 22.04 and Enterprise Linux 8 have less."""
    import shutil
    import subprocess
    nginx=shutil.which('nginx') or '/usr/sbin/nginx'
    try:
        shown=subprocess.run([nginx,'-v'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=10,check=False).stdout
    except (OSError,subprocess.SubprocessError):
        return True
    version=re.search(rb'nginx/(\d+)\.(\d+)\.(\d+)',shown)
    return version is None or tuple(map(int,version.groups()))>=(1,19,4)


def _web_publishing_servers(settings,root,*,http_port):
    """Servers in front of the web relay. They hold certificates, not routes.

    A published name, its Agent and its policy never appear here, so nginx is
    reloaded for certificates only.
    """
    from drlink_mcp_tls import acme_webroot
    relay="""
        location %%s {
            proxy_pass http://unix:%s/http.sock:;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-DRLink-Source $remote_addr;
            proxy_set_header X-DRLink-Scheme %%s;
            proxy_set_header Forwarded "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto %%s;
            proxy_set_header X-Forwarded-Host "";
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_connect_timeout 5s;
            proxy_read_timeout 86400s;
            proxy_send_timeout 86400s;
        }
""" % WEB_RELAY_RUNTIME
    servers=[]
    listen='unix:'+WEB_FRONTEND_RUNTIME+'/web-tls.sock ssl proxy_protocol'
    if settings['scopes']:
        # A name that no certificate covers gets no answer.
        path=_require_abs_path(settings['scopes'][0]['file'],'web_certificate')
        refuse='ssl_reject_handshake on;' if _nginx_can_reject_handshakes() else (
            'ssl_certificate %s;\n        ssl_certificate_key %s;\n        return 444;' % (path,path))
        servers.append("""
    server {
        listen %s default_server;
        %s
    }
""" % (listen,refuse))
        # Their own certificate is withdrawn, expired or damaged. No wildcard may stand in for it.
        for name in settings.get('refused',()):
            servers.append("""
    server {
        listen %s;
        server_name %s;
        %s
    }
""" % (listen,_web_ingress_name(name),refuse))
    for scope in settings['scopes']:
        # A wildcard certificate covers one label; nginx's own wildcard would match several.
        names=['~^[^.]+\\.%s$' % re.escape(_web_ingress_name(name[2:])).replace('\\-','-') if name.startswith('*.')
               else _web_ingress_name(name) for name in scope['names']]
        path=_require_abs_path(scope['file'],'web_certificate')
        servers.append("""
    # Published web names covered by one certificate.
    server {
        listen %s;
        server_name %s;
        ssl_certificate %s;
        ssl_certificate_key %s;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers off;
        set_real_ip_from unix:;
        real_ip_header proxy_protocol;
        client_max_body_size 0;
        if ($host != $ssl_server_name) { return 421; }
%s    }
""" % (listen,' '.join(names),path,path,relay%('/','https','https')))
    if settings['http']:
        # A challenge this Server did not write belongs to the published origin.
        servers.append("""
    # Plain HTTP for published names. The relay redirects those served by HTTPS.
    server {
        listen %s default_server;
%s        server_name _;
        client_max_body_size 0;
        location ^~ /.well-known/acme-challenge/ {
            default_type text/plain;
            root %s;
            try_files $uri @published;
        }
%s%s    }
""" % (http_port,'        listen [::]:%s default_server ipv6only=on;\n'%http_port if settings['http6'] else '',
       _require_abs_path(str(acme_webroot(root)),'acme_webroot'),relay%('/','http','http'),relay%('@published','http','http')))
    return ''.join(servers)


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
    web_publishing=None,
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
        if web_publishing is None:
            web_publishing=_web_publishing_settings(external_root)

    worker_directive=''
    web_marker=''
    if web_publishing is not None:
        web_marker=_web_publishing_marker(web_publishing)+'\n'
    routes = {}
    for raw_name, raw_port in (service_sni_routes or {}).items():
        route_name = _require_host(raw_name, 'service_sni_hostname').lower()
        route_port = _require_port(raw_port, 'service_sni_port')
        if route_name in routes:
            raise ValueError('service SNI hostname is duplicated')
        routes[route_name] = route_port
    external_names={entry['hostname'] for entry in entries}|(ingress['hosts'] if ingress else set())
    external_tls_names={e['hostname'] for e in ingress['tls']} if ingress else set()
    external_backends=ingress['backend_ports'] if ingress else set()
    if external_names & set(routes):
        raise ValueError('external vhost conflicts with legacy service SNI')
    if set(routes.values()) & external_backends:
        raise ValueError('external backend port conflicts with legacy service SNI')
    if web_publishing is not None:
        # Agents' names are private to the relay, which every name not listed
        # here reaches. Workers need an account of their own: the relay trusts
        # the visitor address they report.
        worker_directive='user %s;\n' % WEB_FRONTEND_ACCOUNT
        temp_root=WEB_FRONTEND_RUNTIME+'/tmp'
    stream_block = ''
    load_module = ''
    http_frontend_listen = str(frontend_port)
    host_binding = ''
    control_host_binding = ''
    source_restore=''
    proxied=web_publishing is not None
    if proxied and not stream_module_path:
        stream_module_path=find_stream_module_path()
        if not stream_module_path:
            raise ValueError('web publishing needs the nginx stream module')
    if routes or proxied:
        service_idle_timeout_seconds = remote_service_idle_timeout_seconds(
            {'remote_service_idle_timeout_seconds': service_idle_timeout_seconds}
        )
        module = _require_abs_path(stream_module_path, 'stream_module_path')
        if not Path(module).is_file():
            raise ValueError('nginx stream module is unavailable for service SNI routing')
        sni_http_port = _require_port(sni_http_port, 'sni_http_port')
        if sni_http_port == frontend_port or sni_http_port in routes.values():
            raise ValueError('service SNI internal port conflicts with a public listener')
        # A name that already reaches management through the ordinary HTTPS
        # default keeps doing so once the shared port selects by SNI.
        from frp_pki import is_ip_address
        control_names = {host.lower()}
        for alias in external_reserved_hosts:
            alias=str(alias or '').strip().rstrip('.').lower()
            if alias and not is_ip_address(alias) and alias!=mcp_host.lower():
                control_names.add(_require_host(alias,'control hostname alias'))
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
        absent_sni=''
        if is_ip_address(host):
            # A client that connects by address sends no SNI. Only that empty
            # name selects management; an unknown name is still closed.
            absent_sni='        "" 127.0.0.1:%s;\n' % sni_http_port
        load_module = 'load_module %s;\n' % module
        stream_block = '''\nstream {
%s    # Empty default has no upstream; nginx closes unknown names. Absent SNI
    # is closed too unless the control address is an IP literal.
    map $ssl_preread_server_name $drlink_sni_upstream {
        default "";
%s%s
    }
    server {
        listen %s;
        ssl_preread on;
        proxy_pass $drlink_sni_upstream;
        proxy_connect_timeout 5s;
        proxy_timeout %ss;
    }
}
''' % (NGINX_STREAM_NAME_HASH,absent_sni,'\n'.join(route_lines), frontend_port, service_idle_timeout_seconds)
        http_frontend_listen = '127.0.0.1:%s' % sni_http_port
        if entries:
            host_binding='        if ($host != $ssl_server_name) { return 421; }\n'
        if proxied:
            # Every local hop carries the visitor's address, over Unix sockets
            # only: no TCP listener accepts a client-supplied PROXY header.
            # Stock FRPS receives raw TLS after the second hop removes it.
            management_socket='unix:'+WEB_FRONTEND_RUNTIME+'/management.sock'
            relay_socket='unix:'+WEB_FRONTEND_RUNTIME+'/port-services.sock'
            first=['        %s %s;'%(name,relay_socket) for name in sorted(routes)]
            first.extend('        %s %s;'%(name,management_socket) for name in sorted(control_names))
            if is_ip_address(host):
                first.append('        "" %s;'%management_socket)
            second=['        %s 127.0.0.1:%d;'%(name,port) for name,port in sorted(routes.items())]
            shared_v6=('        listen [::]:%d ipv6only=on;\n'%frontend_port if web_publishing['ipv6'] else '')
            stream_block = '''
stream {
%s    map $ssl_preread_server_name $drlink_sni_upstream {
        default unix:%s;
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
''' % (NGINX_STREAM_NAME_HASH,WEB_RELAY_RUNTIME+'/tls.sock','\n'.join(first),'\n'.join(second),frontend_port,shared_v6,service_idle_timeout_seconds,
       relay_socket,service_idle_timeout_seconds)
            http_frontend_listen=management_socket
            source_restore='        set_real_ip_from unix:;\n        real_ip_header proxy_protocol;\n'
        host_binding = '''\
        # Control-plane TLS SNI and HTTP Host must select the same authority.
        if ($host != $ssl_server_name) {
            return 421;
        }
'''
        control_host_binding = host_binding
        if is_ip_address(host):
            literal='[%s]'%host if ':' in host else host
            control_host_binding = '''\
        # No SNI is sent to an address: it must then be the requested Host.
        set $drlink_tls_authority $ssl_server_name;
        if ($drlink_tls_authority = "") {
            set $drlink_tls_authority "%s";
        }
        if ($host != $drlink_tls_authority) {
            return 421;
        }
''' % literal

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

    tls_listen_suffix='ssl proxy_protocol' if proxied else 'ssl'
    if ingress is not None and external_digest!='ABSENT':
        external_binding=('        if ($host != $ssl_server_name) { return 421; }\n'
                          if routes or proxied else '')
        external='\n    # DRLINK_EXTERNAL_VHOST_SHA256='+external_digest+'\n'+external_vhost_blocks(
            entries,http_frontend_listen,source_restore=source_restore,
            host_binding=external_binding,listen_suffix=tls_listen_suffix)
        external+=_render_native_ingress(ingress,listen=http_frontend_listen if routes or proxied else None,
            source_restore=source_restore,host_binding=external_binding,listen_suffix=tls_listen_suffix)
    host_binding=source_restore+host_binding
    control_host_binding=source_restore+control_host_binding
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
    web_http=''
    if proxied:
        web_http=_web_publishing_servers(web_publishing,external_root,http_port=http_port)
    return web_marker+'''\
%s\
pid %s;
error_log %s warn;
worker_processes %s;
%sdaemon off;

events {
    worker_connections %s;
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
        'auto' if proxied else 1,
        worker_directive,
        8192 if proxied else 1024,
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
        control_host_binding,
        websocket_path,
        control_listen_port,
        allocator_block,
        control_mcp,
        public_mcp_server,
        external+(NGINX_HTTP_NAME_HASH+web_http if web_http else ''),
        stream_block,
    )


def _allocator_https_proxy_location(directive, allocator_listen_port, ca_cert, *,
                                   redact_access=False, tunnel=False, body=None):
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
            proxy_request_buffering off;%s
        }''' % (
        directive,
        'access_log off;' if redact_access else '',
        allocator_listen_port,
        tunnel_headers,
        ca_cert,
        ALLOCATOR_BACKEND_TLS_NAME,
        '\n            client_max_body_size %s;' % body if body else '',
    )


def allocator_proxy_locations(allocator_listen_port, ca_cert):
    """Anchored public allocator routes. Unrelated /v1/* paths stay closed."""
    # remote-services/<name> is one path segment. Exact routes are listed
    # separately so /v1/profiles and other allocator internals do not match.
    management = (
        'location ~ ^/v1/(?:catalog|remote-services-status|remote-services|agent-lifecycle|'
        'ai-jobs/claim|install-grant(?:/close)?|remote-services/[^/]+|web-publications(?:/[^/]+)?|web-connection)$'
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
        + _allocator_https_proxy_location(
            # The result of a file tool; the size is AI_JOB_COMPLETION_MAX_BYTES of the allocator.
            'location = /v1/ai-jobs/complete', allocator_listen_port, ca_cert, body='1536k',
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
    parser.add_argument('--service-routes-root', default='')
    parser.add_argument('--prepare-runtime', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.prepare_runtime:
        prepare_runtime()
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

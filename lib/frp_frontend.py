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
import stat
import ipaddress
import os
import re
from pathlib import Path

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
_LISTEN_SSL_RE = re.compile(r'^(\s*)listen\s+\S+\s+ssl;', re.M)
_LISTEN_PLAIN_RE = re.compile(r'^(\s*)listen\s+(\S+);', re.M)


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
        return {
            str(row['public_hostname']): int(row['public_port'])
            for row in plane.conn.execute(
                "SELECT public_hostname, public_port FROM published_services "
                "WHERE service_type='https' AND enabled=1 AND released=0 "
                "AND public_hostname IS NOT NULL AND public_port IS NOT NULL "
                "ORDER BY public_hostname COLLATE NOCASE"
            )
        }
    finally:
        plane.close()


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


def load_external_vhosts(root='/', *, reserved_hosts=(), reserved_ports=()):
    """Opt-in, fixed-schema operator input; never parse arbitrary nginx text."""
    base = Path(root).absolute()
    path = base / EXTERNAL_VHOST_REL
    uid = 0 if base == Path('/') else os.geteuid()
    try:
        path.lstat()
    except FileNotFoundError:
        return ()
    # Production parents must be root-controlled. Isolated test roots are
    # owned by the test executor and never read real /etc.
    for directory in (base, base / 'etc', path.parent):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return ()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
            raise ValueError('external vhost directory must be trusted and not writable by group/other')
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ()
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
    if not isinstance(doc, dict) or set(doc) != {'schema_version', 'vhosts'} or type(doc['schema_version']) is not int or doc['schema_version'] != 1:
        raise ValueError('unsupported external vhost schema')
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
    return hosts, ports


FRONTEND_CONF_REL = 'etc/drlink/frontend.conf'
OPERATOR_INCLUDE_MARKER = '# Operator-managed include, preserved by DRLink.'
_OPERATOR_INCLUDE = re.compile(r'include\s+(\S+)\s*;')


def load_operator_includes(root='/'):
    """Return the include files an operator added to the installed frontend.

    The generator never emits an include, so every one found in the live
    configuration belongs to the operator (for example other HTTPS sites that
    share TCP/443). Every re-render replaces the whole file; dropping the line
    would take those sites offline. Only a plain absolute file at http level is
    carried over. Anything else is refused before the live file is replaced.
    """
    base = Path(root).absolute()
    try:
        text = (base / FRONTEND_CONF_REL).read_text(encoding='utf-8')
    except FileNotFoundError:
        return ()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError('installed frontend configuration cannot be read') from exc
    blocks, found = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('include') and line[7:8] in ('', ' ', '\t'):
            match = _OPERATOR_INCLUDE.fullmatch(line.split('#', 1)[0].strip())
            path = match.group(1) if match else ''
            if blocks != ['http'] or not _EXTERNAL_PATH.fullmatch(path) or '..' in path.split('/'):
                raise ValueError(
                    'unsupported include in %s: "%s". Use one absolute file path without '
                    'wildcards, directly inside the http block' % ('/' + FRONTEND_CONF_REL, line))
            if path not in found:
                found.append(path)
        elif line.endswith('{'):
            blocks.append(line[:-1].strip())
        elif line == '}' and blocks:
            blocks.pop()
    for path in found:
        validate_operator_include(path, trusted=base == Path('/'))
    return tuple(found)


def validate_operator_include(path, *, trusted=True):
    """Require an existing file that only root can change (production roots)."""
    try:
        resolved = Path(path).resolve(strict=True)
        info = resolved.stat()
        safe = stat.S_ISREG(info.st_mode)
        if trusted:
            safe = safe and info.st_uid == 0 and not info.st_mode & 0o022
            for ancestor in set(Path(path).parents) | set(resolved.parents):
                parent = ancestor.stat()
                safe = safe and parent.st_uid == 0 and not parent.st_mode & 0o022
    except OSError as exc:
        raise ValueError('frontend include %s is unavailable' % path) from exc
    if not safe:
        raise ValueError('frontend include %s must be a root-owned file that others cannot write' % path)


def operator_include_block(paths):
    return ''.join('\n    %s\n    include %s;\n' % (OPERATOR_INCLUDE_MARKER, path) for path in paths)


def external_vhost_digest(entries):
    if not entries:
        return 'ABSENT'
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()


def external_vhost_blocks(entries, port):
    return ''.join("""
    # Operator-managed HTTPS virtual host, rendered from protected JSON.
    server {
        listen %(port)s ssl;
        server_name %(hostname)s;
        ssl_certificate %(certificate)s;
        ssl_certificate_key %(private_key)s;
        ssl_protocols TLSv1.2 TLSv1.3;
        location / {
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
""" % dict(entry, port=port) for entry in entries)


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
    external_root=None,
    external_reserved_hosts=(),
    external_reserved_ports=(),
    service_sni_routes=None,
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
    if external_root is not None:
        entries = load_external_vhosts(
            external_root, reserved_hosts=(host, mcp_host, challenge_host, *external_reserved_hosts),
            reserved_ports=(frontend_port, allocator_listen_port, control_listen_port,
                            mcp_bridge_port, http_port, *external_reserved_ports))
        validate_external_mcp_authority(entries, external_root)
        validate_external_vhost_material(entries, external_root)
        external = external_vhost_blocks(entries, frontend_port)
        if entries:
            external = '\n    # DRLINK_EXTERNAL_VHOST_SHA256=' + external_vhost_digest(entries) + '\n' + external
        operator_includes = load_operator_includes(external_root)
        if operator_includes and service_sni_routes:
            raise ValueError(
                'frontend include %s cannot be combined with shared-443 Remote Service hostnames: '
                'both need TCP/443' % operator_includes[0])
        external += operator_include_block(operator_includes)

    routes = {}
    for raw_name, raw_port in (service_sni_routes or {}).items():
        route_name = _require_host(raw_name, 'service_sni_hostname').lower()
        route_port = _require_port(raw_port, 'service_sni_port')
        if route_name in routes:
            raise ValueError('service SNI hostname is duplicated')
        routes[route_name] = route_port
    stream_block = ''
    load_module = ''
    http_frontend_listen = str(frontend_port)
    host_binding = ''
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
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError('shared-443 service SNI requires a DNS control hostname')
        if public_mcp:
            control_names.add(mcp_host.lower())
        if set(routes).intersection(control_names):
            raise ValueError('service SNI hostname conflicts with a control hostname')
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
''' % (http_port, challenge_host or mcp_host or host, webroot)

    public_mcp_server = ''
    if public_mcp and mcp_host != host:
        public_mcp_server = '''
    # MCP public TLS (SNI). Does not replace the Private CA leaf used by /~!frp.
    server {
        listen %s ssl;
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
''' % (http_frontend_listen, mcp_host, mcp_cert, mcp_key, host_binding, mcp_block, allocator_block)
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
    return '''\
%s\
pid %s;
error_log %s warn;
worker_processes 1;
daemon off;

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
        listen %s ssl;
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
        temp_root,
        temp_root,
        temp_root,
        temp_root,
        temp_root,
        acme_server,
        http_frontend_listen,
        host,
        server_cert,
        server_key,
        host_binding,
        websocket_path,
        control_listen_port,
        allocator_block,
        control_mcp,
        public_mcp_server,
        external,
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
        'ai-jobs/claim|ai-jobs/complete|install-grant(?:/close)?|remote-services/[^/]+)$'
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
    # Preserve virtual hosts sharing the same listener in validation.
    ssl_ports = {}

    def _ssl_sub(match):
        target = match.group(0).strip()
        p = ssl_ports.setdefault(target, port + len(ssl_ports))
        return '%slisten %s:%s ssl;' % (match.group(1), host, p)

    rewritten = _LISTEN_SSL_RE.sub(_ssl_sub, text)
    if not ssl_ports:
        raise ValueError('frontend config is missing a listen ... ssl directive')

    # Plain HTTP (ACME) listens — bind loopback only for syntax check.
    http_offset = 0

    def _plain_sub(match):
        nonlocal http_offset
        indent, target = match.group(1), match.group(2)
        # Skip already-rewritten ssl listens (pattern is non-ssl only).
        if 'ssl' in target:
            return match.group(0)
        p = port + 100 + http_offset
        http_offset += 1
        return '%slisten %s:%s;' % (indent, host, p)

    rewritten = _LISTEN_PLAIN_RE.sub(_plain_sub, rewritten)
    return rewritten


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
    parser.add_argument('--service-routes-root', default='')
    args = parser.parse_args(argv)
    if args.external_intent_digest:
        if args.external_root is None:
            parser.error('--external-root is required for external intent validation')
        roles = external_reserved_roles(args.external_root)
        entries = load_external_vhosts(
            args.external_root, reserved_hosts=roles[0], reserved_ports=roles[1])
        validate_external_mcp_authority(entries, args.external_root)
        validate_external_vhost_material(entries, args.external_root)
        load_operator_includes(args.external_root)
        print(external_vhost_digest(entries))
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

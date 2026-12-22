#!/usr/bin/env python3
"""Shared server config helpers for public IP vs optional public hostname.

control_host  — FRP control / infrastructure endpoint (public_ip, legacy public_host)
access_host   — user-facing published-service endpoint (public_hostname or control_host)
public_url_host — install-time canonical host for Enrollment/Management HTTPS,
                  allocator URL, Server-local installer links, Zero-Touch commands,
                  and status/help public links (domain or IP, chosen once at install)

public_hostname is an optional DNS alias for published-service access and may
also be selected as public_url_host. It must never become the default FRP
control destination or PKI identity by itself.

bootstrap_hostname is an optional Zero-Touch HTTPS authority override.
When absent, inherit public_hostname; if neither is set, use the allocator
HTTPS authority. A hostname alone does not prove route or TLS readiness.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse


def durable_replace(tmp, path):
    """Shared durable replace (lib/frp_control_locks.py)."""
    mod = sys.modules.get('frp_control_locks')
    if mod is None:
        spec = importlib.util.spec_from_file_location(
            'frp_control_locks', str(Path(__file__).resolve().parent / 'frp_control_locks.py')
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules['frp_control_locks'] = mod
        spec.loader.exec_module(mod)
    return mod.durable_replace(tmp, path)


# DNS hostname: labels of [A-Za-z0-9-] separated by dots; no scheme/port/path.
_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$'
)
_UNSAFE_HOST_CHARS = set(' \t\r\n/;|&$`<>\'"\\@?#%{}[]()=+~*^!')


class ConfigError(ValueError):
    pass


def ensure_frps_allowed_pool(text, start, end):
    """Extend a generated legacy top-level allowPorts with the declared pool.

    Preserve credentials, plugins and existing ranges verbatim. An absent/empty
    allow-list already permits every port. Unsupported syntax fails the upgrade
    rather than silently replacing an operator's restrictions.
    """
    if not (isinstance(start, int) and isinstance(end, int)
            and 1 <= start <= end <= 65535):
        raise ConfigError('invalid Fixed TCP pool')
    # Generated allowPorts precedes TOML tables. Never edit a plugin/table key.
    top = re.split(r'^\s*\[', text, maxsplit=1, flags=re.M)[0]
    matches = list(re.finditer(r'^\s*allowPorts\s*=\s*\[', top, re.M))
    if not matches:
        return text
    if len(matches) != 1:
        raise ConfigError('duplicate FRPS allowPorts')
    begin = matches[0].end()
    close = begin
    comment = False
    while close < len(text):
        char = text[close]
        if char == '\n':
            comment = False
        elif not comment:
            if char == '#':
                comment = True
            elif char == ']':
                break
        close += 1
    if close == len(text):
        raise ConfigError('unterminated FRPS allowPorts')
    body = text[begin:close]
    clean = re.sub(r'#[^\n]*', '', body).strip()
    if not clean:
        return text
    entries = []
    pos = 0
    pattern = re.compile(r'\s*\{([^{}]*)\}\s*(,|$)')
    while pos < len(clean):
        match = pattern.match(clean, pos)
        if not match:
            raise ConfigError('unsupported FRPS allowPorts syntax')
        fields = {}
        for field in match[1].split(','):
            part = re.fullmatch(r'\s*(start|end|single)\s*=\s*([0-9]+)\s*', field)
            if not part or part[1] in fields:
                raise ConfigError('invalid FRPS allowed port range')
            fields[part[1]] = int(part[2])
        if set(fields) == {'single'}:
            low = high = fields['single']
        elif set(fields) == {'start', 'end'}:
            low, high = fields['start'], fields['end']
        else:
            raise ConfigError('invalid FRPS allowed port range')
        if not 1 <= low <= high <= 65535:
            raise ConfigError('invalid FRPS allowed port bounds')
        entries.append((low, high))
        pos = match.end()
        if not clean[pos:].strip():
            break
    needed = start
    for low, high in sorted(entries):
        if low <= needed <= high:
            needed = high + 1
    if needed > end:
        return text
    # Insert before the closing bracket on its own line for multiline arrays;
    # comments and a pre-existing trailing comma remain valid TOML.
    addition = '{ start = %d, end = %d }' % (start, end)
    separator = '' if clean.endswith(',') else ','
    if '\n' in body:
        # Place a missing comma before any trailing inline comment.
        if separator:
            tokens = list(re.finditer(r'\}', re.sub(r'#[^\n]*', lambda m: ' ' * len(m[0]), body)))
            last = tokens[-1].end()
            body = body[:last] + ',' + body[last:]
        return text[:begin] + body + ' ' + addition + '\n' + text[close:]
    return text[:close] + separator + ' ' + addition + text[close:]


def _strip(value):
    if value is None:
        return ''
    return str(value).strip()


def is_ip_literal(value):
    text = _strip(value)
    if not text:
        return False
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1]
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def validate_public_ip(value, *, required=True, allow_hostname=False):
    """Validate a public IP (or legacy hostname when allow_hostname=True)."""
    text = _strip(value)
    if not text:
        if required:
            raise ConfigError('public IP is required')
        return ''
    if any(ch in text for ch in _UNSAFE_HOST_CHARS) or '/' in text:
        raise ConfigError('public IP contains invalid characters')
    if is_ip_literal(text):
        # Normalize bracketed IPv6 input to bare form for storage.
        if text.startswith('[') and text.endswith(']'):
            return text[1:-1]
        return text
    if allow_hostname:
        validate_public_hostname(text, required=True)
        return text
    raise ConfigError('public IP must be an IPv4 or IPv6 address')


def validate_public_hostname(value, *, required=False):
    """Validate an optional DNS hostname (not an IP, URL, or host:port)."""
    text = _strip(value)
    if not text:
        if required:
            raise ConfigError('public hostname is required')
        return ''
    lowered = text.lower()
    if lowered.startswith(('http://', 'https://')):
        raise ConfigError('public hostname must not include a URL scheme')
    if any(ch in text for ch in _UNSAFE_HOST_CHARS):
        raise ConfigError('public hostname contains invalid characters')
    if '@' in text or '/' in text or '?' in text or '#' in text:
        raise ConfigError('public hostname must be a bare DNS name')
    if ':' in text:
        raise ConfigError('public hostname must not include a port')
    if is_ip_literal(text):
        raise ConfigError('public hostname must be a DNS name, not an IP address')
    if not _HOSTNAME_RE.fullmatch(text):
        raise ConfigError('public hostname is not a valid DNS name')
    return text.lower()


def control_host(cfg):
    """Canonical FRP control host: public_ip preferred, then legacy public_host."""
    if not isinstance(cfg, dict):
        raise ConfigError('server config is not an object')
    for key in ('public_ip', 'public_host'):
        value = _strip(cfg.get(key))
        if value:
            return value
    raise ConfigError('public_ip is not configured')


def validate_publication_domain(value):
    """A DNS suffix for new web publication intent, never a control authority."""
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("publication domain must be a DNS name")
    module = sys.modules.get("frp_hostname")
    if module is None:
        spec = importlib.util.spec_from_file_location(
            "frp_hostname", Path(__file__).resolve().parent / "frp_hostname.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    try:
        domain = module.normalize_public_hostname(value)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if not domain:
        raise ConfigError("publication domain must be a DNS name")
    return domain


def publication_domain(cfg):
    """Return explicit publication suffix; never inherit infrastructure names."""
    if not isinstance(cfg, dict) or not cfg.get("publication_domain"):
        return ""
    return validate_publication_domain(cfg["publication_domain"])


def set_publication_domain(cfg, domain):
    previous = cfg.get("publication_domain", "")
    if domain == "":
        cfg.pop("publication_domain", None)
    else:
        cfg["publication_domain"] = validate_publication_domain(domain)
    return previous


def set_web_relay_pool(cfg, start=None, end=None):
    """Set both bounds atomically in memory; the canonical writer fences leases."""
    from frp_infrastructure_ports import web_relay_port_pool
    keys=("web_relay_port_start","web_relay_port_end")
    previous={key:cfg[key] for key in keys if key in cfg}
    proposed=dict(cfg)
    if start is None and end is None:
        for key in keys:
            proposed.pop(key,None)
    else:
        proposed.update(zip(keys,(start,end)))
    try:
        web_relay_port_pool(proposed)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    for key in keys:
        if key in proposed:
            cfg[key]=proposed[key]
        else:
            cfg.pop(key,None)
    return previous


def public_hostname(cfg):
    if not isinstance(cfg, dict):
        return ''
    try:
        return validate_public_hostname(cfg.get('public_hostname') or '', required=False)
    except ConfigError:
        # Persisted invalid values should not crash readers; treat as unset.
        return ''


def bootstrap_hostname(cfg):
    """Explicit Zero-Touch HTTPS hostname override."""
    if not isinstance(cfg, dict):
        return ''
    try:
        return validate_public_hostname(cfg.get('bootstrap_hostname') or '', required=False)
    except ConfigError:
        return ''


def public_url_host(cfg):
    """Install-time canonical host for user-facing public HTTPS / ZT / installer URLs.

    Preference: explicit public_url_host (or legacy enrollment_public_host),
    then allocator_public_url authority, then public_hostname, then control IP.
    """
    if not isinstance(cfg, dict):
        return ''
    for key in ('public_url_host', 'enrollment_public_host'):
        value = _strip(cfg.get(key))
        if not value:
            continue
        if is_ip_literal(value):
            return validate_public_ip(value, required=True)
        try:
            return validate_public_hostname(value, required=True)
        except ConfigError:
            return value
    url = _strip(cfg.get('allocator_public_url') or '')
    if url:
        try:
            host = urlparse(url).hostname or ''
        except Exception:
            host = ''
        host = _strip(host)
        if host:
            if is_ip_literal(host):
                return host
            try:
                return validate_public_hostname(host, required=True)
            except ConfigError:
                return host
    alias = public_hostname(cfg)
    if alias:
        return alias
    try:
        return control_host(cfg)
    except ConfigError:
        return ''


def short_url_hostname(cfg):
    """Optional entry hostname override; not evidence of TLS peer trust.

    When absent, inherit the public hostname before allocator HTTPS authority.
    """
    return bootstrap_hostname(cfg) or public_hostname(cfg)


def bootstrap_authority(cfg):
    """Explicit edge hostname, inherited public DNS + allocator port, or allocator authority."""
    allocator = urlparse(_strip(cfg.get('allocator_public_url')))
    if allocator.scheme != 'https' or not allocator.netloc or allocator.username or allocator.password or allocator.query or allocator.fragment:
        raise ValueError('valid HTTPS allocator public URL is required')
    explicit = _strip(cfg.get('bootstrap_hostname'))
    if explicit:
        return validate_public_hostname(explicit, required=True)
    inherited = _strip(cfg.get('public_hostname'))
    if inherited:
        host = validate_public_hostname(inherited, required=True)
        return '%s:%s' % (host, allocator.port) if allocator.port not in (None, 443) else host
    return allocator.netloc


def access_host(cfg):
    """User-facing access host: optional hostname, else control host."""
    alias = public_hostname(cfg)
    if alias:
        return alias
    return control_host(cfg)


def resolve_public_endpoint_host(cfg=None, *, root=None, fallback=""):
    """Resolve the operator-facing public endpoint host for Remote Services.

    Prefer an explicit DRLINK_HOST override, then configured public_hostname,
    then the control/public IP. Never invent ``drlink.local`` as a public
    Internet target unless that name is actually configured.
    """
    env = _strip(os.environ.get("DRLINK_HOST") or "")
    if env:
        return env
    # None is the installed host, not an instruction to skip its configuration.
    # Isolated callers continue to resolve only inside their explicit test root.
    root = root if root is not None else "/"
    data = cfg if isinstance(cfg, dict) else None
    if data is None and root is not None:
        path = Path(root) / "etc/drlink/config.json"
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                loaded = None
            if isinstance(loaded, dict):
                data = loaded
    if data is None:
        # Agent Host: public_hostname may live in client-state.
        if root is not None:
            for rel in ("etc/frp/client-state.json", "client-state.json"):
                path = Path(root) / rel
                if not path.is_file():
                    continue
                try:
                    state = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(state, dict):
                    alias = _strip(state.get("public_hostname") or "")
                    if alias:
                        return alias
                    server = _strip(state.get("frp_server") or state.get("server") or "")
                    if server:
                        return server
        fb = _strip(fallback)
        return fb
    alias = public_hostname(data)
    if alias:
        return alias
    host = control_host(data)
    if host:
        return host
    return _strip(fallback)


def format_host_for_url(host):
    text = _strip(host)
    if not text:
        return text
    if text.startswith('[') and text.endswith(']'):
        return text
    if is_ip_literal(text) and ':' in text:
        return '[%s]' % text
    return text


def format_host_port(host, port):
    return '%s:%s' % (format_host_for_url(host), port)


def format_http_url(scheme, host, port):
    return '%s://%s' % (scheme, format_host_port(host, port))


def dns_record_guidance(hostname, public_ip):
    """Return multi-line DNS configuration guidance for operators."""
    hostname = validate_public_hostname(hostname, required=True)
    ip = _strip(public_ip)
    record_type = 'A'
    if is_ip_literal(ip):
        try:
            parsed = ipaddress.ip_address(ip[1:-1] if ip.startswith('[') else ip)
            if isinstance(parsed, ipaddress.IPv6Address):
                record_type = 'AAAA'
        except ValueError:
            pass
    lines = [
        'Public hostname configured.',
        '',
        'Create this DNS record:',
        '',
        '  Type  : %s' % record_type,
        '  Name  : %s' % hostname,
        '  Value : %s' % ip,
        '',
        'DNS records are managed outside Data Relay Link.',
        '',
        'The Public IP remains available while DNS propagates.',
    ]
    return '\n'.join(lines)


def https_passthrough_guidance(hostname):
    host = validate_public_hostname(hostname, required=True)
    return (
        'TLS is passed through to the target HTTPS service.\n'
        '\n'
        'To avoid certificate warnings, the target service certificate\n'
        'must be valid for %s.' % host
    )


def render_access_lines(control, alias, remote_port, *, preset='custom'):
    """Preferred hostname + IP fallback connection lines for one service."""
    control = _strip(control)
    alias = _strip(alias)
    port = int(remote_port)
    preferred = alias if alias and alias != control else ''
    lines = []

    def endpoint(host, kind):
        if kind == 'ssh':
            return 'ssh -p %s <username>@%s' % (port, host)
        if kind == 'http':
            return format_http_url('http', host, port)
        if kind == 'https':
            return format_http_url('https', host, port)
        return format_host_port(host, port)

    kind = 'custom'
    if preset == 'ssh':
        kind = 'ssh'
    elif preset == 'http':
        kind = 'http'
    elif preset == 'https':
        kind = 'https'

    if preferred:
        lines.append('  Preferred:')
        lines.append('    %s' % endpoint(preferred, kind))
        lines.append('  Fallback:')
        lines.append('    %s' % endpoint(control, kind))
    else:
        lines.append('  %s' % endpoint(control, kind))
    return lines


def resolve_dns_addresses(hostname, timeout=2.0):
    """Best-effort DNS lookup. Returns (addresses, error_message)."""
    host = validate_public_hostname(hostname, required=True)
    previous = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(float(timeout))
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return [], str(exc)
    except OSError as exc:
        return [], str(exc)
    finally:
        socket.setdefaulttimeout(previous)
    seen = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    return seen, ''


def assess_dns(hostname, public_ip, timeout=2.0):
    """Return status dict: NOT_CONFIGURED|PENDING|READY|MISMATCH (+ details)."""
    alias = _strip(hostname)
    if not alias:
        return {
            'status': 'NOT_CONFIGURED',
            'message': 'public hostname is not configured',
            'addresses': [],
        }
    try:
        alias = validate_public_hostname(alias, required=True)
    except ConfigError as exc:
        return {
            'status': 'MISMATCH',
            'message': str(exc),
            'addresses': [],
        }
    addresses, err = resolve_dns_addresses(alias, timeout=timeout)
    if err or not addresses:
        return {
            'status': 'PENDING',
            'message': err or 'hostname does not resolve yet',
            'addresses': [],
        }
    ip = _strip(public_ip)
    if ip.startswith('[') and ip.endswith(']'):
        ip = ip[1:-1]
    if ip and ip in addresses:
        return {
            'status': 'READY',
            'message': 'hostname resolves and includes the configured public IP',
            'addresses': addresses,
        }
    return {
        'status': 'MISMATCH',
        'message': 'hostname resolves but does not include the configured public IP',
        'addresses': addresses,
    }


def load_config(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ConfigError('server config is not an object')
    return data


def _read_server_execution_config(root):
    """Protected snapshot of the existing Server configuration authority."""
    import os,stat
    from drlink_mcp_full_control import _strict_profile_json,FullControlDenied
    base=Path(root or "/").absolute()
    if base.resolve(strict=True)!=base:
        raise ConfigError("Server execution root must be canonical")
    path=base/"etc/drlink/config.json"
    for directory in (path.parent,*path.parent.parents):
        info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            if not (directory==Path("/tmp") and info.st_uid==0 and stat.S_ISDIR(info.st_mode) and info.st_mode&stat.S_ISVTX):
                raise ConfigError("Unsafe Server execution config directory")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_nlink!=1:
            raise ConfigError("Unsafe Server execution config")
        raw=stream.read(2*1024*1024+1)
        def token(st):
            return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if len(raw)>2*1024*1024 or token(info)!=token(os.fstat(stream.fileno())) or token(info)!=token(path.lstat()):
            raise ConfigError("Server execution config changed during read")
    try:
        config=_strict_profile_json(raw.decode("utf-8"))
        if not isinstance(config,dict):raise ValueError("Invalid config")
    except (FullControlDenied,ValueError,TypeError,UnicodeError) as exc:
        raise ConfigError("Invalid Server execution config") from exc
    return path,config,token(info)


def _server_execution_record(config):
    import re
    import drlink_v24 as v24
    from drlink_control_db import ControlPlaneError
    if "server_execution_identity" not in config:
        return None
    record=config["server_execution_identity"]
    try:
        if not isinstance(record,dict) or set(record)!={"machine_id","generation","profile"}:
            raise ValueError("Invalid Server approval record")
        machine=Path("/etc/machine-id").read_text().strip()
        generation=record["generation"]
        if (not re.fullmatch("[0-9a-f]{32}",machine) or record["machine_id"]!=machine
                or not isinstance(generation,str) or not re.fullmatch("[0-9a-f]{64}",generation)):
            raise ValueError("Foreign or invalid Server approval generation")
        profile=record["profile"]
        if profile is not None:
            profile=v24.normalize_approved_execution_profile(profile)
            if profile["generation"]!=generation:
                raise ValueError("Server profile generation mismatch")
        return {"machine_id":machine,"generation":generation,"profile":profile}
    except (ValueError,TypeError,UnicodeError,ControlPlaneError) as exc:
        raise ConfigError("Invalid Server execution approval") from exc


def load_server_execution_record(root=None):
    """Missing record is legacy; explicit withdrawal is a durable denial."""
    _,config,_=_read_server_execution_config(root)
    return _server_execution_record(config)


def server_execution_migration_required(root=None):
    """A retained approval/withdrawal marker fences every legacy execution path.

    Missing configuration is tolerated only for pre-migration compatibility
    and isolated test roots. Invalid configuration fails closed.
    """
    import os
    base=Path(root or "/").absolute()
    path=base/"etc/drlink/config.json"
    try:path.lstat()
    except FileNotFoundError:return False
    if os.geteuid()==0:
        _,config,_=_read_server_execution_config(base)
    else:
        config=load_config(path)
    if "server_execution_identity" not in config:return False
    _server_execution_record(config)
    return True


def server_execution_floor_required(root=None):
    """Read only; a retained local marker or negotiated DB authority sets the floor."""
    import sqlite3
    from drlink_control_db import has_uei_execution_state
    base=Path(root or "/").absolute()
    if server_execution_migration_required(base):return True
    db=base/"var/lib/drlink/drlink.db"
    try:db.lstat()
    except FileNotFoundError:return False
    if not db.is_file() or db.is_symlink():
        raise ConfigError("Unsafe control database for execution floor")
    try:
        conn=sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)
        try:return has_uei_execution_state(conn)
        finally:conn.close()
    except sqlite3.Error as exc:
        raise ConfigError("Unable to verify retained execution authority") from exc



def server_legacy_execution_disabled(root=None):
    from drlink_control_db import uei_legacy_disabled
    import sqlite3
    if server_execution_migration_required(root):return True
    db=Path(root or "/")/"var/lib/drlink/drlink.db"
    try:db.lstat()
    except FileNotFoundError:return False
    if db.is_symlink() or not db.is_file():raise ConfigError("Unsafe control database")
    try:
        conn=sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)
        try:return uei_legacy_disabled(conn)
        finally:conn.close()
    except sqlite3.Error as exc:raise ConfigError("Unable to verify execution cutover") from exc


def assert_server_execution_candidate_compatible(root,candidate,*,bundle=False):
    from drlink_control_db import assert_execution_candidate_contract
    from frp_frontend import assert_port_transition_candidate_compatible
    base=Path(root or "/").absolute()
    assert_port_transition_candidate_compatible(base/"var/lib/drlink/drlink.db",
        base/"usr/local/lib/drlink/frp_frontend.py",candidate,bundle=bundle)
    if server_execution_floor_required(root):
        assert_execution_candidate_contract(candidate,"server",bundle=bundle)


def _prior_release_enforces_record(lib,directives):
    """The first release line with approval records (480df97d) before the current contract.

    It reads the same record, denies after a withdrawal and ends running jobs, but
    declares its floor only in drlink_control_db and uses another watchdog. A failed
    or undone upgrade from it must be able to return.
    """
    from drlink_control_db import payload_floor_constant,UEI_SECURITY_FLOOR
    try:
        source=(lib/"drlink_mcp_full_control.py").read_bytes()
    except OSError:
        return False
    return (payload_floor_constant(lib/"drlink_control_db.py")>=UEI_SECURITY_FLOOR
            and b"\ndef server_execution_approval(" in b"\n"+source
            and {"Type=notify","NotifyAccess=main","WatchdogSec=15",
                 "RuntimeDirectory=drlink-mcp-control"}<=set(directives))


def assert_server_execution_payload_compatible(root,payload):
    """Supported software updates/rollbacks may not erase the execution floor."""
    from drlink_control_db import payload_floor_constant,UEI_SECURITY_FLOOR
    from frp_frontend import assert_port_transition_payload_compatible
    base=Path(root or "/").absolute()
    assert_port_transition_payload_compatible(base/"var/lib/drlink/drlink.db",
        base/"usr/local/lib/drlink/frp_frontend.py",payload)
    if not server_execution_floor_required(root):return
    payload=Path(payload)
    lib=payload/"usr/local/lib/drlink"
    unit=payload/"etc/systemd/system/drlink-mcp-bridge.service"
    try:
        directives=unit.read_text(encoding="utf-8").splitlines() if unit.is_file() and not unit.is_symlink() else []
    except OSError:directives=[]
    if _prior_release_enforces_record(lib,directives):return
    if (min(payload_floor_constant(lib/name) for name in
            ("drlink_control_db.py","drlink_mcp_control.py"))<UEI_SECURITY_FLOOR
            or not {"Type=notify","NotifyAccess=main","WatchdogSec=6s",
                    "Environment=DRLINK_MCP_NATIVE_OWNER_UNIT=drlink-mcp-bridge.service"}<=set(directives)):
        raise ConfigError("UEI_SECURITY_FLOOR: incompatible Server execution payload; no downgrade or rollback allowed")


def persist_server_execution_approval(root, *, expected_generation, default=None, accounts=None, reviewed_profile=None, generation=None):
    """Local operator transaction only. No remote request may call this writer.

    Every replacement/withdrawal allocates a fresh generation under the
    existing lifecycle lock. The caller supplies reviewed account settings,
    never a reusable approval record or an inferred service account.
    """
    import os,secrets
    from frp_control_locks import acquire_lifecycle_lock
    from drlink_mcp_full_control import approve_execution_profile,approved_execution_account
    if os.geteuid()!=0:
        raise ConfigError("Server execution approval requires the local operator")
    if (default is None)!=(accounts is None):
        raise ConfigError("Supply reviewed default and accounts, or explicit withdrawal")
    base=Path(root or "/").absolute()
    _read_server_execution_config(base)
    with acquire_lifecycle_lock(base):
        path,config,stamp=_read_server_execution_config(base)
        current=_server_execution_record(config)
        if (current["generation"] if current else None)!=expected_generation:
            raise ConfigError("Server execution approval changed; review current generation")
        profile=None if accounts is None else approve_execution_profile(default,accounts,generation=generation)
        if profile is not None:
            if reviewed_profile is not None and (profile["default"]!=reviewed_profile["default"]
                    or profile["accounts"]!=reviewed_profile["accounts"]):
                raise ConfigError("Local identity changed after review")
            for name in profile["accounts"]:approved_execution_account(profile,name)
        generation=profile["generation"] if profile is not None else secrets.token_hex(32)
        record={"machine_id":Path("/etc/machine-id").read_text().strip(),
                "generation":generation,"profile":profile}
        proposed=dict(config,server_execution_identity=record)
        _server_execution_record(proposed)
        observed_path,observed,observed_stamp=_read_server_execution_config(base)
        if observed_path!=path or observed_stamp!=stamp or observed!=config:
            raise ConfigError("Server configuration changed before execution approval commit")
        atomic_write_config(path,proposed,_execution_transition=(current,record))
        if load_server_execution_record(base)!=record:
            raise ConfigError("Server execution approval persistence unconfirmed")
        return record


_LEGACY_PROFILE_DROPIN="etc/systemd/system/drlink-mcp-bridge.service.d/zz-native-full-control.conf"
_LEGACY_ROLLOUT_BACKUPS="var/backups/drlink-native-mcp"
_MIGRATION_RECEIPT="execution-migration.json"
_READ_ONLY_PERMISSIONS={"host-info","process-read","file-read"}


class ExecutionMigrationRefused(ConfigError):
    """No verified prior approval: nothing is created and the owner must approve locally."""


def _refuse(reason):
    raise ExecutionMigrationRefused(reason)


def _legacy_dropin_evidence(base):
    """Return (values, sha256) of the unmodified operator-managed legacy profile."""
    import hashlib
    from drlink_mcp_full_control import (FullControlDenied,read_managed_profile,
        managed_profile_environment,validate_managed_full_control_environment)
    try:
        values=read_managed_profile(base)
        if values is None:_refuse("no legacy execution profile is installed")
        values=validate_managed_full_control_environment(values)
        raw=(base/_LEGACY_PROFILE_DROPIN).read_bytes()
        if managed_profile_environment(raw)!=values:_refuse("legacy execution profile changed while being read")
    except (FullControlDenied,OSError) as exc:
        _refuse("legacy execution profile is not a verified managed profile: "+type(exc).__name__)
    return values,hashlib.sha256(raw).hexdigest()


def _legacy_rollout_receipt(base,digest):
    """The newest rollout receipt must still be the applied one for this exact profile."""
    import json,stat
    root=base/_LEGACY_ROLLOUT_BACKUPS
    try:
        info=root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            _refuse("rollout receipt directory is not trusted")
        names=sorted(path.name for path in root.iterdir() if path.is_dir() and not path.is_symlink())
    except OSError:
        _refuse("no operator rollout receipt")
    for name in reversed(names):
        path=root/name/"receipt.json"
        if not path.exists() and not path.is_symlink():continue
        try:
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size>1<<20:
                _refuse("an operator rollout receipt is not trusted")
            receipt=json.loads(path.read_text(encoding="utf-8"))
        except (OSError,ValueError):
            _refuse("an operator rollout receipt cannot be read")
        files=receipt.get("files") if isinstance(receipt,dict) else None
        entry=files.get(_LEGACY_PROFILE_DROPIN) if isinstance(files,dict) else None
        if receipt.get("version")!=1 or receipt.get("service")!="drlink-mcp-bridge.service" or not isinstance(entry,dict):
            continue
        if receipt.get("status")!="applied":
            _refuse("the latest operator rollout was rolled back or withdrawn")
        if entry.get("after")!=digest:
            _refuse("the installed profile does not match its operator rollout receipt")
        return name
    _refuse("no operator rollout receipt")


def _legacy_account_settings(values):
    """Exactly the accounts, roots and directories the legacy profile already allowed."""
    import pwd
    from drlink_mcp_full_control import _profile_accounts,legacy_execution_account
    prefix="DRLINK_MCP_SERVER_"
    entries=_profile_accounts(values)
    allowed=values[prefix+"ALLOWED_ROOTS"].split(os.pathsep)
    administrative=values[prefix+"ADMIN_ENABLED"]=="1"
    settings={}
    for name,spec in entries.items():
        try:entry=pwd.getpwnam(name)
        except KeyError:_refuse("a legacy execution account no longer exists")
        if spec["uid"] is not None and spec["uid"]!=entry.pw_uid:_refuse("a legacy execution account UID changed")
        if entry.pw_uid==0 and not administrative:_refuse("legacy administrative opt-in is not enabled")
        roots=list(spec.get("roots") or allowed)
        if not all(any(root==item or root.startswith(item.rstrip("/")+"/") for item in allowed) for root in roots):
            _refuse("an account root exceeds the legacy allowed roots")
        settings[name]={"administrative":entry.pw_uid==0,"roots":roots,"cwd":spec.get("cwd") or entry.pw_dir}
    default=legacy_execution_account(values)
    if default is None and len(settings)==1:default=next(iter(settings))
    if default not in settings:_refuse("the legacy profile has no single default account")
    return default,settings


def _legacy_rule_expired(value,now):
    from datetime import datetime,timezone
    if value is None:return False
    try:when=datetime.fromisoformat(str(value).replace("Z","+00:00"))
    except ValueError:return True
    if when.tzinfo is None:when=when.replace(tzinfo=timezone.utc)
    return when<=now


def _legacy_rule_plan(base,values,default,settings):
    """Unbound Server rules that were effective before the upgrade, plus live bound rules."""
    from datetime import datetime,timezone
    import drlink_v24 as v24
    from drlink_control_plane import ControlPlane
    from drlink_mcp_full_control import legacy_execution_rule_ids
    frozen=legacy_execution_rule_ids(values)
    reader=values.get("DRLINK_MCP_SERVER_READ_USER") or None
    now=datetime.now(timezone.utc)
    plane=ControlPlane(str(base),read_only=True)
    try:
        rules=[]
        for rule_id,fingerprint in v24.snapshot_legacy_server_execution_rules(plane).items():
            if not fingerprint or (frozen is not None and frozen.get(rule_id)!=fingerprint):continue
            row=plane.conn.execute("SELECT * FROM ai_policy_rules WHERE id=?",(rule_id,)).fetchone()
            if row is None or _legacy_rule_expired(row["expires_at"],now):continue
            if v24._ai_rule_permissions(plane,row)<=_READ_ONLY_PERMISSIONS and (
                    reader!=default or settings[default]["administrative"]):continue
            rules.append({"id":rule_id,"name":row["name"],"row_version":row["row_version"]})
        bound=plane.conn.execute("SELECT COUNT(*) FROM ai_policy_rules WHERE destination_ref_kind='server' "
                                 "AND execution_json IS NOT NULL AND enabled=1").fetchone()[0]
    finally:
        plane.close()
    return rules,bound


def _bind_legacy_rules(base,rules,account):
    """Bind each previously effective legacy rule to the one account it already used."""
    import drlink_v24 as v24
    from drlink_control_plane import ControlPlane
    plane=ControlPlane(str(base))
    try:
        for item in rules:
            row=plane.conn.execute("SELECT row_version,execution_json FROM ai_policy_rules WHERE id=?",
                                   (item["id"],)).fetchone()
            if row is None or row["execution_json"] is not None or row["row_version"]!=item["row_version"]:
                raise ConfigError("AI Access rule changed during execution approval migration")
            v24.set_ai_access_rule(plane,item["name"],execution={"default":account,"accounts":[account]},confirm=True)
    finally:
        plane.close()


def _write_migration_receipt(snapshot,receipt):
    """Owner-private proof that this snapshot's upgrade created exactly this approval."""
    import json
    path=Path(snapshot)/_MIGRATION_RECEIPT
    temporary=path.with_name(path.name+".tmp")
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as stream:
        json.dump(receipt,stream,sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary,path)


def snapshot_owns_execution_migration(root,snapshot):
    """True only if the live approval is the one this snapshot's own upgrade migrated."""
    import json,stat
    try:
        path=Path(snapshot)/_MIGRATION_RECEIPT
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077:return False
        receipt=json.loads(path.read_text(encoding="utf-8"))
        live=load_server_execution_record(root)
    except (OSError,ValueError,ConfigError):
        return False
    return bool(live and live["profile"] is not None and isinstance(receipt,dict)
                and receipt.get("version")==1 and receipt.get("generation")==live["generation"]
                and receipt.get("machine_id")==live["machine_id"])


def migrate_legacy_server_execution_approval(root=None,*,snapshot=None):
    """Carry a verified operator approval into the protected approval record.

    Nothing is inferred or widened: the account set, roots, default directory,
    administrative intent and effective AI Access rules are exactly those of the
    unmodified operator-applied profile. A present record (approved or withdrawn),
    a missing/stale receipt, an expired or revoked grant or any mismatch creates
    nothing; the owner then approves locally with `drlink system execution configure`.
    """
    import secrets
    base=Path(root or "/").absolute()
    try:
        if server_execution_migration_required(base):
            return {"status":"SKIPPED","reason":"a local execution approval record already exists"}
        values,digest=_legacy_dropin_evidence(base)
        receipt=_legacy_rollout_receipt(base,digest)
        if os.geteuid()!=0:_refuse("migration requires the local operator")
        default,settings=_legacy_account_settings(values)
        rules,bound=_legacy_rule_plan(base,values,default,settings)
        if not rules and not bound:_refuse("no effective AI Access grant used the legacy profile")
    except ExecutionMigrationRefused as exc:
        return {"status":"REFUSED","reason":str(exc)}
    from drlink_mcp_full_control import FullControlDenied,approve_execution_profile
    generation=secrets.token_hex(32)
    try:
        reviewed=approve_execution_profile(default,settings,generation=generation)
        if snapshot:
            _write_migration_receipt(snapshot,{"version":1,"generation":generation,"rollout":receipt,
                "machine_id":Path("/etc/machine-id").read_text().strip(),"profile_sha256":digest,
                "rules":[item["id"] for item in rules]})
        _bind_legacy_rules(base,rules,default)
        record=persist_server_execution_approval(base,expected_generation=None,default=default,
            accounts=settings,reviewed_profile=reviewed,generation=generation)
    except FullControlDenied as exc:
        raise ConfigError(str(exc)) from exc
    return {"status":"MIGRATED","reason":"verified operator approval carried over","generation":record["generation"],
            "accounts":sorted(settings),"default":default,"rules":len(rules)}


def _migration_cli(argv):
    import argparse
    parser=argparse.ArgumentParser(description="Server execution approval upgrade migration")
    parser.add_argument("action",choices=("migrate-execution-approval",))
    parser.add_argument("--root",default="/")
    parser.add_argument("--snapshot")
    args=parser.parse_args(argv)
    try:result=migrate_legacy_server_execution_approval(args.root,snapshot=args.snapshot)
    except (ConfigError,OSError,ValueError) as exc:
        print("EXECUTION_APPROVAL_MIGRATION=FAILED reason=%s"%exc)
        return 1
    print("EXECUTION_APPROVAL_MIGRATION=%s reason=%s"%(result["status"],result["reason"]))
    if result["status"]=="MIGRATED":
        print("EXECUTION_APPROVAL_ACCOUNTS=%s default=%s rules=%d"%(
            ",".join(result["accounts"]),result["default"],result["rules"]))
    if result["status"]=="REFUSED":
        print("EXECUTION_APPROVAL_OWNER_ACTION=sudo drlink system execution configure")
    return 0


def _reapply_config_egress_permissions(path):
    """Preserve drlink-egress readability after config.json inode replacement."""
    try:
        here = Path(__file__).resolve().parent
        candidates = [
            here / 'frp_egress_control.py',
            Path('/usr/local/lib/drlink/frp_egress_control.py'),
        ]
        for candidate in candidates:
            if not candidate.is_file():
                continue
            import importlib.util
            spec = importlib.util.spec_from_file_location('frp_egress_control', str(candidate))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            mod.reapply_egress_runtime_permissions(config_path=Path(path), parents=True)
            return
    except Exception:
        return


_REINSTALL_WEB_FIELDS=(
    "publication_domain","remote_service_sni_enabled","remote_service_idle_timeout_seconds",
    "tcp_relay_port_start","tcp_relay_port_end","web_relay_port_start","web_relay_port_end",
    "web_relay_qualification_http_port","web_relay_public_ingress",
)


def preserve_reinstall_web_config(existing,candidate):
    """Preserve explicit publication intent and reject incompatible reinstall."""
    from frp_frontend import relay_installed_http_port,remote_service_idle_timeout_seconds
    from frp_infrastructure_ports import web_relay_port_pool,assert_service_range_not_overlapping_tcp_relay_pool
    result=dict(candidate)
    for key in _REINSTALL_WEB_FIELDS:
        if key in existing:
            result[key]=existing[key]
    publication_domain(result)
    if "remote_service_sni_enabled" in result and type(result["remote_service_sni_enabled"]) is not bool:
        raise ConfigError("invalid retained Remote Service SNI setting")
    remote_service_idle_timeout_seconds(result)
    assert_service_range_not_overlapping_tcp_relay_pool(result)
    web_relay_port_pool(result)
    relay_installed_http_port(result)
    return result


def assert_private_web_relay_config_change(path,cfg):
    """Validate the configured pool before canonical Server config replacement.

    Caller owns lifecycle serialization. No activation or port allocation.
    Retiring leases also reserve their ports. Private scope ports must stay
    inside the pool; auxiliary Direct receipts stay outside all conflicting
    listener/range authorities until confirmed teardown.
    """
    path=Path(path)
    root=path.resolve().parent.parent.parent
    old=load_config(path) if path.is_file() else {}
    fields=("web_relay_port_start","web_relay_port_end","web_relay_qualification_http_port","web_relay_public_ingress")
    if not any(k in old or k in cfg for k in fields):
        return
    from frp_infrastructure_ports import (web_relay_port_pool,coerce_port,infrastructure_ports,
                                          service_port_range,tcp_relay_port_range)
    from frp_frontend import (read_web_relay_port_inventory,external_ingress_plan,
                              _external_reserved_ports,relay_installed_http_port,
                              assert_web_relay_quiescent,port_transition_quarantine_sources)
    selected=relay_installed_http_port(cfg)
    if relay_installed_http_port(old)!=selected:
        assert_web_relay_quiescent(str(root))
    pool=web_relay_port_pool(cfg)
    leased,direct=read_web_relay_port_inventory(str(root))
    if selected is not None and selected in direct:
        raise ConfigError("qualification HTTP port overlaps retained Direct ingress reservation")
    if not leased<=pool:
        raise ConfigError("private relay leases must be retired before changing pool")
    if direct:
        forbidden=infrastructure_ports(cfg)|{80,443}|pool
        forbidden.update(_external_reserved_ports(cfg,include_web_relay_pool=False))
        for lo,hi in (service_port_range(cfg),tcp_relay_port_range(cfg)):
            forbidden.update(range(lo,hi+1))
        if direct&forbidden:
            raise ConfigError("configuration overlaps retained Direct ingress reservation")
    if not pool:
        return
    reserved=pool|direct|({selected} if selected is not None else set())
    if selected==80:
        reserved.add(443)
    registry=Path(cfg.get("registry_file") or root/"var/lib/drlink/runtime/client-inventory.json")
    if not registry.is_absolute() or (root!=Path("/") and root not in registry.resolve().parents):
        raise ConfigError("private relay registry path differs from Server root")
    if registry.exists():
        state=json.loads(registry.read_text(encoding="utf-8"))
        if not isinstance(state,dict) or not isinstance(state.get("clients"),dict):
            raise ConfigError("invalid private relay registry inventory")
        occupied={coerce_port(p) for p in state.get("reserved",[])}
        for client in state["clients"].values():
            for svc in client.get("services",{}).values():
                occupied.add(coerce_port(svc.get("remote_port")))
        if reserved&occupied:
            raise ConfigError("private relay reservation overlaps an existing public reservation")
    if reserved&external_ingress_plan(root,frontend_port=int(cfg.get("frp_control_public_port") or 443))["backend_ports"]:
        raise ConfigError("private relay reservation overlaps external vhost backend")
    # Include canonical public-port ownership, not just registry projection.
    import sqlite3
    from contextlib import closing
    from types import SimpleNamespace
    from drlink_control_db import db_path
    db=db_path(str(root))
    if db.exists():
        with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as conn:
            conn.row_factory=sqlite3.Row
            conn.execute("BEGIN")
            if reserved.intersection(port_transition_quarantine_sources(SimpleNamespace(conn=conn))):
                raise ConfigError("private relay reservation overlaps retained Port transition quarantine")
            for table in ("port_reservations","published_services"):
                occupied={r[0] for r in conn.execute(
                    "SELECT public_port FROM "+table+" WHERE released=0 AND public_port IS NOT NULL")}
                if reserved&occupied:
                    raise ConfigError("private relay reservation overlaps existing SQLite public port")


def atomic_write_config(path, cfg, *, _execution_transition=None, review_only=False):
    """Check and optionally commit under the same canonical ownership locks."""
    path=Path(path)
    old=load_config(path) if path.name=="config.json" and path.parent.name=="drlink" and path.is_file() else {}
    marker="server_execution_identity"
    if (marker in old)!=(marker in cfg) or old.get(marker)!=cfg.get(marker):
        if (_execution_transition is None or marker not in cfg
                or _execution_transition!=(_server_execution_record(old),_server_execution_record(cfg))):
            raise ConfigError("Server execution approval requires its local generation transaction")
    fields=("web_relay_port_start","web_relay_port_end","web_relay_qualification_http_port","web_relay_public_ingress")
    if path.name!="config.json" or path.parent.name!="drlink" or not any(k in old or k in cfg for k in fields):
        if review_only:
            return None
        return _atomic_write_config_unlocked(path,cfg)
    # The existing caller owns the lifecycle lock. Serialize the check and
    # rename against lease admission and the legacy public-port writers.
    import sqlite3
    from contextlib import ExitStack,closing
    from frp_control_locks import ExclusiveFileLock
    from drlink_control_db import db_path
    root=path.resolve().parent.parent.parent
    default=root/"var/lib/drlink/runtime/client-inventory.json"
    registry=Path(old.get("registry_file") or default).resolve()
    if Path(cfg.get("registry_file") or default).resolve()!=registry:
        raise ConfigError("private relay configuration cannot move registry authority")
    if root!=Path("/") and root not in registry.parents:
        raise ConfigError("private relay registry path differs from Server root")
    with ExitStack() as stack:
        stack.enter_context(ExclusiveFileLock(registry.parent/"registry.lock"))
        if path.is_file() and load_config(path)!=old:
            raise ConfigError("Server configuration changed before private relay review")
        db=db_path(str(root))
        if db.exists():
            conn=stack.enter_context(closing(sqlite3.connect(db.resolve().as_uri()+"?mode=rw",
                uri=True,timeout=2)))
            conn.execute("BEGIN IMMEDIATE")
            stack.callback(conn.rollback)
        assert_private_web_relay_config_change(path,cfg)
        if review_only:
            return None
        return _atomic_write_config_unlocked(path,cfg)


def _atomic_write_config_unlocked(path,cfg):
    payload = json.dumps(cfg, indent=2, sort_keys=True) + '\n'
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        # config.json carries the server's identity, ports and trust anchors;
        # a lost rename would silently restore a superseded configuration on
        # the next boot.
        durable_replace(tmp, path)
        if path.name == 'config.json':
            _reapply_config_egress_permissions(path)
    finally:
        primary_error=sys.exc_info()[1]
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            # Atomic rename normally consumes the temporary file.
            tmp=None
        except OSError as exc:
            if primary_error is not None:
                # Preserve the original write error; expose cleanup failure
                # through the chained exception instead of reporting success.
                raise ConfigError("Server configuration write and temporary cleanup failed") from primary_error
            raise ConfigError("Unable to remove temporary Server configuration") from exc


def set_public_hostname(cfg, hostname):
    """Mutate cfg in place: set or clear public_hostname. Returns previous value."""
    previous = _strip(cfg.get('public_hostname') or '')
    text = _strip(hostname)
    if not text:
        cfg.pop('public_hostname', None)
        return previous
    cfg['public_hostname'] = validate_public_hostname(text, required=True)
    return previous


def set_bootstrap_hostname(cfg, hostname):
    """Mutate cfg in place: set or clear bootstrap_hostname. Returns previous value.

    Does not create DNS records, issue certificates, open firewall ports, or
    configure ACME. Operator owns public TLS termination for this name.
    """
    previous = _strip(cfg.get('bootstrap_hostname') or '')
    text = _strip(hostname)
    if not text:
        cfg.pop('bootstrap_hostname', None)
        return previous
    cfg['bootstrap_hostname'] = validate_public_hostname(text, required=True)
    return previous


def deploy_root():
    return os.environ.get('FRP_DEPLOY_TEST_ROOT', '')


def config_path(root=None):
    if root is None:
        root = deploy_root()
    return Path(root + '/etc/drlink/config.json')


if __name__=="__main__":
    raise SystemExit(_migration_cli(sys.argv[1:]))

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
import secrets
import socket
import stat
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


class UnreadableLiveConfig(ConfigError):
    """config.json exists but is not a JSON object: the live approval state is unknown."""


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


_EXEC_RECORD_KEY = 'server_execution_identity'
_EXEC_RECORD_FIELDS = {'machine_id', 'generation', 'profile'}
_EXEC_GENERATION_RE = re.compile(r'^[0-9a-f]{64}$')
_EXEC_CONFIG_MAX_BYTES = 2 * 1024 * 1024
_EXEC_CONTROL_DB_REL = 'usr/local/lib/drlink/drlink_control_db.py'
_ABSENT = object()


def _sibling_module(name):
    """Import a lib/ sibling by file location, so tools need no installed sys.path."""
    mod = sys.modules.get(name)
    if mod is not None:
        return mod
    lib_dir = str(Path(__file__).resolve().parent)
    if lib_dir not in sys.path:
        sys.path.insert(0, lib_dir)
    spec = importlib.util.spec_from_file_location(name, str(Path(lib_dir) / (name + '.py')))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _machine_id():
    try:
        value = Path('/etc/machine-id').read_text(encoding='utf-8').strip()
    except OSError as exc:
        raise ConfigError('server execution approval: /etc/machine-id is unreadable') from exc
    if not value:
        raise ConfigError('server execution approval: /etc/machine-id is empty')
    return value


def _read_server_execution_config(root):
    """Protected read of etc/drlink/config.json -> (path, config, stamp).

    The approval record decides who may run commands, so it is read only from a
    regular file that nobody but its owner (root, or the running account in a
    test tree) can have changed: no symlink, no hard link, no group/other write,
    bounded size, and the same inode before and after the read.
    """
    path = Path(root or '/') / 'etc/drlink/config.json'
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
    except FileNotFoundError:
        return path, {}, None
    except OSError as exc:
        raise ConfigError('server execution approval: config.json is unreadable: %s' % exc.strerror) from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ConfigError('server execution approval: config.json is not a regular file')
        if before.st_nlink != 1:
            raise ConfigError('server execution approval: config.json has more than one hard link')
        if before.st_uid not in (0, os.geteuid()):
            raise ConfigError('server execution approval: config.json is not owned by root')
        if before.st_mode & 0o022:
            raise ConfigError('server execution approval: config.json is group- or world-writable')
        if before.st_size > _EXEC_CONFIG_MAX_BYTES:
            raise ConfigError('server execution approval: config.json is too large')
        with os.fdopen(os.dup(fd), 'rb') as handle:
            raw = handle.read(_EXEC_CONFIG_MAX_BYTES + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    stamp = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    if stamp != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ConfigError('server execution approval: config.json changed while it was read')
    try:
        config = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as exc:
        raise UnreadableLiveConfig('server execution approval: config.json is not valid JSON') from exc
    if not isinstance(config, dict):
        raise UnreadableLiveConfig('server execution approval: config.json must be an object')
    return path, config, stamp


def _server_execution_record(config):
    """Validated approval record of a parsed config, or None when it has none.

    A present but malformed record is an error, never "no record": reading an
    invalid record as legacy would silently lift a withdrawal.
    """
    value = config.get(_EXEC_RECORD_KEY, _ABSENT)
    if value is _ABSENT:
        return None
    if not isinstance(value, dict) or set(value) != _EXEC_RECORD_FIELDS:
        raise ConfigError('server execution approval record is malformed')
    generation = value['generation']
    if not isinstance(generation, str) or not _EXEC_GENERATION_RE.match(generation):
        raise ConfigError('server execution approval record has an invalid approval generation')
    if value['machine_id'] != _machine_id():
        raise ConfigError('server execution approval record belongs to another machine')
    profile = value['profile']
    if profile is not None:
        try:
            profile = _sibling_module('drlink_v24').normalize_approved_execution_profile(profile)
        except Exception as exc:
            raise ConfigError('server execution approval record has an invalid profile') from exc
        if profile['generation'] != generation:
            raise ConfigError('server execution approval profile does not match the record approval generation')
    return {'machine_id': value['machine_id'], 'generation': generation, 'profile': profile}


def load_server_execution_record(root=None):
    """Approval record of this server: {machine_id, generation, profile} or None.

    profile None is a withdrawal, a durable denial that outlives a restore.
    """
    return _server_execution_record(_read_server_execution_config(root)[1])


def server_execution_floor_required(root=None):
    """True once a record (active or withdrawn) is retained on this server."""
    return load_server_execution_record(root) is not None


def assert_server_execution_payload_compatible(root, payload):
    """Refuse software below the UEI security floor once an approval record exists.

    payload is a tree laid out like the installed root (a rollback snapshot's
    files directory). Its floor is read as text; the payload is never imported.
    """
    try:
        required = server_execution_floor_required(root)
    except UnreadableLiveConfig:
        # The live state is unknown. assert_restore_record_compatible then allows
        # only a restore that cannot widen anything, so the floor is not the gate.
        return
    if not required:
        return
    control_db = _sibling_module('drlink_control_db')
    declared = control_db.payload_floor_constant(Path(payload) / _EXEC_CONTROL_DB_REL)
    if declared < control_db.UEI_SECURITY_FLOOR:
        raise ConfigError(
            'UEI_SECURITY_FLOOR: the software to restore declares floor %d, below the required %d '
            'for a server that retains an execution approval record'
            % (declared, control_db.UEI_SECURITY_FLOOR))


def assert_restore_record_compatible(root, snapshot_config):
    """Check a config.json about to be restored against the live approval record.

    A restore may bring back the same approval state. It may not introduce an
    approval the live server never granted, erase a retained record, restore a
    different approval generation, or turn a withdrawal back into an approval.
    An unreadable or malformed record on either side refuses (fail closed).
    """
    snap = _server_execution_record(snapshot_config)
    try:
        live = load_server_execution_record(root)
    except UnreadableLiveConfig as exc:
        # A destroyed config.json is what restore exists to repair, so it is not
        # a blanket refusal. With the live approval unknown, only a restore that
        # cannot widen anything is allowed: no record, or a withdrawal.
        if snap is not None and snap['profile'] is not None:
            raise ConfigError(
                'the live approval state cannot be read (%s); restore cannot bring back an '
                'active approval over it' % exc) from exc
        return
    if live is None and snap is None:
        return
    if live is None:
        raise ConfigError(
            'the config to restore carries an execution approval that this server never granted '
            '(approval generation %s); restore cannot create an approval' % snap['generation'][:12])
    if snap is None:
        raise ConfigError(
            'UEI_SECURITY_FLOOR: the config to restore carries no execution approval record, '
            'which would lower the security floor this server retains')
    if snap['generation'] != live['generation']:
        raise ConfigError(
            'the config to restore has a different approval generation (%s) than the live server (%s); '
            'restore cannot bring back a replaced or withdrawn approval'
            % (snap['generation'][:12], live['generation'][:12]))
    if live['profile'] is None and snap['profile'] is not None:
        raise ConfigError('the live approval is withdrawn; restore cannot bring the approval back')
    if snap['profile'] != live['profile']:
        raise ConfigError('the config to restore changes the approved execution profile of this approval generation')


def _guard_execution_record(path, cfg, transition):
    """Refuse an ordinary config.json write that changes the approval record."""
    if not (path.name == 'config.json' and path.parent.name == 'drlink' and path.parent.parent.name == 'etc'):
        return
    try:
        current = json.loads(path.read_text(encoding='utf-8')).get(_EXEC_RECORD_KEY, _ABSENT)
    except (OSError, ValueError, AttributeError):
        current = _ABSENT
    proposed = cfg.get(_EXEC_RECORD_KEY, _ABSENT)
    if transition is None:
        if current != proposed:
            raise ConfigError('server_execution_identity changes only through the local approval writer')
        return
    expected, replacement = transition
    if current != (_ABSENT if expected is None else expected):
        raise ConfigError('server execution approval changed since it was read; retry with the current approval generation')
    if proposed != replacement:
        raise ConfigError('server execution approval transition does not match the config being written')


def persist_server_execution_approval(root=None, *, expected_generation=None, profile=None):
    """Local operator writer of the approval record (root only).

    Every call allocates a fresh approval generation, so a replacement and a
    withdrawal can never be confused with an older state. profile is an
    approved-profile dict without its generation; None records a withdrawal.
    expected_generation is a compare-and-set on the live record (None = none yet).
    """
    if os.geteuid() != 0:
        raise ConfigError('the server execution approval can only be changed by the local operator (root)')
    root = Path(root or '/')
    locks = _sibling_module('frp_control_locks')
    with locks.mutation_lock(root):
        path, config, _stamp = _read_server_execution_config(root)
        current = _server_execution_record(config)
        live_generation = current['generation'] if current else None
        if live_generation != expected_generation:
            raise ConfigError('server execution approval changed since it was read; retry with the current approval generation')
        generation = secrets.token_hex(32)
        stored = None
        if profile is not None:
            stored = dict(profile, generation=generation)
        record = {'machine_id': _machine_id(), 'generation': generation, 'profile': stored}
        replacement = _server_execution_record({_EXEC_RECORD_KEY: record})
        updated = dict(config)
        updated[_EXEC_RECORD_KEY] = record
        previous = config.get(_EXEC_RECORD_KEY)
        atomic_write_config(path, updated, _execution_transition=(previous, record))
        return replacement


def atomic_write_config(path, cfg, *, _execution_transition=None):
    path = Path(path)
    _guard_execution_record(path, cfg, _execution_transition)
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
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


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

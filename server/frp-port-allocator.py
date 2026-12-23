#!/usr/bin/env python3
import sys
if sys.version_info < (3, 7):
    sys.stderr.write('ERROR: python 3.7 or newer is required\n')
    raise SystemExit(1)
import argparse
import base64
import fcntl
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import select
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

LOCK = threading.Lock()
MAX_CLOCK_SKEW = 300
MGMT_NONCE_TTL = 900
# Idle AI claim polls (AI_AGENT_IDLE_POLL_SECONDS in lib/drlink_ai_agent.py)
# must fit inside the non-evictable replay horizon (2 * MAX_CLOCK_SKEW)
# without crowding out operator management requests. Evicting a nonce that
# is still inside that horizon would re-enable a valid signed replay.
AI_IDLE_POLL_SECONDS = 2.0
MGMT_NONCE_RESERVE = (2 * 100 * 8) + int((2 * MAX_CLOCK_SKEW) / 5) + 64
MAX_NONCES_PER_CLIENT = int((2 * MAX_CLOCK_SKEW) / AI_IDLE_POLL_SECONDS) + MGMT_NONCE_RESERVE
REGISTRY_SCHEMA_VERSION = 2
SERVICE_ID_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,31}$')
MAX_SERVICES = 32
MAX_NAME_LEN = 64
MAX_HOST_LEN = 253
ALLOWED_PRESETS = ('ssh', 'http', 'https', 'custom')
ALLOWED_PROTOCOLS = ('tcp',)
NONCE_RE = re.compile(r'^[0-9a-f]{64}$')
ENROLL_OPERATION_ID_RE = re.compile(r'^[0-9a-f]{32}$')
BOOTSTRAP_TICKET_PREFIX = 'bt1'
BOOTSTRAP_ID_HEX_LEN = 16
BOOTSTRAP_SECRET_HEX_LEN = 64
BOOTSTRAP_TICKET_MAX_LEN = 160
COMPACT_CREDENTIAL_BYTES = 16
COMPACT_CREDENTIAL_RE = re.compile(r'^[A-Za-z0-9_-]{22}$')
BOOTSTRAP_ALLOCATE_ATTEMPTS = 8
BOOTSTRAP_DUMMY_HASH = '0' * 64
HEX_RE = re.compile(r'^[0-9a-f]+$')
MACHINE_ID_MAX_LEN = 128
# Bounded Zero-Touch issuance (server-enforced; not CLI-only).
ZERO_TOUCH_MAX_PER_ISSUE = 10
ZERO_TOUCH_MAX_ACTIVE_UNUSED = 10
ZERO_TOUCH_USE_COUNT = 1
ZERO_TOUCH_DEFAULT_TTL_SEC = 3600
ZERO_TOUCH_MAX_TTL_SEC = 24 * 3600
HOSTNAME_MAX_LEN = 253
# Request body already caps at 64KiB; also bound idle reads and fan-out.
ALLOCATOR_REQUEST_TIMEOUT_SEC = 30
# A request whose body is refused is still answered only after its declared
# body (up to this bound) has been consumed. Replying and closing while the
# peer is still streaming resets the connection, which a streaming reverse
# proxy (nginx proxy_request_buffering off) reports as 502 instead of the
# real 4xx. Matches the frontend client_max_body_size.
ALLOCATOR_REJECTED_BODY_DRAIN_LIMIT = 1024 * 1024
# Wall-clock cap for reading a refused body; a slow sender must not hold a
# handler slot for the per-read socket timeout times the number of reads.
ALLOCATOR_REJECTED_BODY_DRAIN_DEADLINE_SEC = 5.0
# TLS handshake runs in a worker after accept(); keep this short so stalled
# ClientHello cannot monopolize the accept loop or hold slots for long.
ALLOCATOR_TLS_HANDSHAKE_TIMEOUT_SEC = float(
    os.environ.get('FRP_ALLOCATOR_TLS_HANDSHAKE_TIMEOUT_SEC', '8')
)
ALLOCATOR_MAX_CONCURRENT = 32
_REQUEST_SLOTS = threading.BoundedSemaphore(ALLOCATOR_MAX_CONCURRENT)
# Installer relays are long-lived and share the allocator worker pool with
# enrollment and management APIs. Keep a fixed part of that pool available to
# ordinary requests, and prevent one grant from occupying every relay slot.
INSTALL_RELAY_MAX_CONCURRENT = 8
INSTALL_RELAY_MAX_PER_GRANT = 2


class InstallRelayLimiter:
    """Bound long-lived installer tunnels globally and for each grant."""

    def __init__(self, maximum=INSTALL_RELAY_MAX_CONCURRENT,
                 per_grant=INSTALL_RELAY_MAX_PER_GRANT):
        self.maximum = int(maximum)
        self.per_grant = int(per_grant)
        self._lock = threading.Lock()
        self._active = 0
        self._by_grant = {}

    def acquire(self, grant_id):
        key = str(grant_id)
        with self._lock:
            count = self._by_grant.get(key, 0)
            if self._active >= self.maximum or count >= self.per_grant:
                return False
            self._active += 1
            self._by_grant[key] = count + 1
            return True

    def release(self, grant_id):
        key = str(grant_id)
        with self._lock:
            count = self._by_grant.get(key, 0)
            if count <= 0:
                return
            if count <= 1:
                self._by_grant.pop(key, None)
            else:
                self._by_grant[key] = count - 1
            self._active -= 1


_INSTALL_RELAY_LIMITER = InstallRelayLimiter()


def _load_mgmt_auth():
    candidates = [
        Path(__file__).resolve().parent / 'frp_mgmt_auth.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_mgmt_auth.py',
    ]
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_mgmt_auth', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError('missing frp_mgmt_auth.py')


MGMT = _load_mgmt_auth()


def _load_service_profiles():
    for path in (
        Path(__file__).resolve().parent / 'frp_service_profiles.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_service_profiles.py',
    ):
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_service_profiles', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


PROF = _load_service_profiles()


def _load_client_registry():
    candidates = [
        Path(__file__).resolve().parent / 'frp_client_registry.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_client_registry.py',
        Path('/usr/local/lib/drlink/frp_client_registry.py'),
    ]
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_client_registry', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError('missing frp_client_registry.py')


CREG = _load_client_registry()


def _load_runtime_policy():
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    candidates = [
        Path(__file__).resolve().parent / 'drlink_runtime_policy.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'drlink_runtime_policy.py',
        Path('/usr/local/lib/drlink/drlink_runtime_policy.py'),
    ]
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'drlink_runtime_policy.py')
        candidates.insert(0, Path(root) / 'lib' / 'drlink_runtime_policy.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('drlink_runtime_policy', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


RP = _load_runtime_policy()


def _load_mgmt_sync():
    candidates = [
        Path(__file__).resolve().parent / 'drlink_mgmt_sync.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'drlink_mgmt_sync.py',
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT') or ''
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'drlink_mgmt_sync.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('drlink_mgmt_sync', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


MGMT_SYNC = _load_mgmt_sync()


def _load_install_grant_module():
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT') or ''
    candidates = [
        Path(__file__).resolve().parent.parent / 'lib' / 'drlink_install_grant.py',
        Path('/usr/local/lib/drlink/drlink_install_grant.py'),
    ]
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink/drlink_install_grant.py')
        candidates.insert(0, Path(root) / 'lib/drlink_install_grant.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('drlink_install_grant', path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules['drlink_install_grant'] = mod
            spec.loader.exec_module(mod)
            return mod
    return None


INSTALL_GRANT = (getattr(MGMT_SYNC, 'INSTALL_GRANT', None)
                 or _load_install_grant_module())
INSTALL_EGRESS_LOCK = threading.Lock()


def _install_egress_gateway(allocator):
    """Lazily bind installer tunnels to the allocator's existing Egress engine."""
    with INSTALL_EGRESS_LOCK:
        existing = getattr(allocator, '_install_egress_gateway', None)
        if existing is not None:
            return existing
        path = Path(__file__).resolve().parent / 'frp-egress-gateway.py'
        spec = importlib.util.spec_from_file_location('frp_egress_gateway_install', path)
        if spec is None or spec.loader is None:
            raise RuntimeError('Controlled Egress gateway is unavailable')
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        cache = module.PolicyCache(Path(allocator.config_path))
        gateway = module.GatewayState(cache)
        allocator._install_egress_gateway = (module, gateway)
        return allocator._install_egress_gateway


def _open_control_plane(cfg, *, spool_maintenance=None):
    if RP is None:
        return None
    try:
        if spool_maintenance is not None:
            return RP.open_plane(cfg, spool_maintenance=spool_maintenance)
        return RP.open_plane(cfg)
    except Exception as exc:
        print('allocator control-plane open failed: %s' % exc, flush=True)
        return None


def _note_best_effort_failure(action, exc):
    """Record a failed best-effort step without request data or credentials."""
    print('allocator %s failed: %s' % (action, type(exc).__name__), flush=True)


def _close_control_plane(plane, context):
    """Close a request-owned plane without hiding cleanup failures in logs."""
    try:
        plane.close()
    except Exception as exc:
        print('allocator control-plane close failed during %s: %s' % (context, exc), flush=True)


def enrollment_service_projection(existing_services, requested):
    """Match a client's promoted proxy keys back to its enrollment Service IDs.

    Promotion changes the engine key, not the user's endpoint ownership. Only
    adopt the exact derived key with the same public name from this client's
    existing inventory; arbitrary same-name records cannot claim a reservation.
    """
    from drlink_v24_runtime import remote_service_proxy_id

    services = dict(existing_services or {})
    for spec in requested:
        sid = spec['id']
        if sid in services:
            continue
        proxy_id = remote_service_proxy_id(sid)
        previous = services.get(proxy_id)
        if (
            isinstance(previous, dict)
            and previous.get('v24_remote_service') is True
            and str(previous.get('name') or '').casefold() == sid.casefold()
        ):
            services[sid] = services.pop(proxy_id)
    return services


def sync_enrollment_to_control_plane(cfg, client, machine_id, *, before_commit=None):
    """Persist enrolled client inventory into SQLite (authoritative).

    The allocator may also maintain a derived enrollment inventory projection
    under /var/lib/drlink/runtime/ for transport/reconcile, but SQLite is SSOT.
    """
    if RP is None or not isinstance(client, dict) or not machine_id:
        return False
    try:
        plane = RP.open_plane(cfg)
    except Exception as exc:
        print('allocator control-plane open failed: %s' % exc, flush=True)
        return False
    try:
        addresses = []
        observed = client.get('observed') if isinstance(client.get('observed'), dict) else {}
        for key in ('source_ip', 'last_source_ip'):
            addr = str(observed.get(key) or client.get(key) or '').strip()
            if addr:
                addresses.append({'address': addr, 'active': True})
        hostname = str(client.get('hostname') or '')
        label = str(client.get('label') or hostname or '')
        RP.sync_enrolled_client(
            plane,
            client_id=str(machine_id),
            hostname=hostname,
            label=label,
            description=str(client.get('note') or client.get('description') or ''),
            services=client.get('services') if isinstance(client.get('services'), dict) else {},
            addresses=addresses,
            connected=True,
            before_commit=before_commit,
        )
        return True
    except Exception as exc:
        print('allocator control-plane sync failed: %s' % exc, flush=True)
        return False
    finally:
        _close_control_plane(plane, 'enrollment sync')


def verify_sqlite_apply_authority(cfg, machine_id, services):
    """Confirm allocator inventory agrees with canonical publication rows.

    Read only, one SQLite snapshot. This is not a cross-store transaction;
    a subsequent operator mutation can still invalidate the observation.
    """
    if RP is None:
        raise ValueError('SQLite authority unavailable')
    from drlink_v24 import enrolled_destination_reference
    from drlink_upgrade_reconcile import is_v24_runtime_projection

    plane = None
    try:
        plane = RP.ControlPlane(RP.root_from_cfg(cfg), read_only=True)
        plane.conn.execute("BEGIN")
        rows = {str(r['name']).casefold(): r for r in plane.conn.execute(
            "SELECT p.*, m.delete_pending FROM published_services p "
            "LEFT JOIN remote_service_meta m ON m.service_id=p.id "
            "WHERE p.client_id=? AND p.released=0", (machine_id,))}
        expected_enabled = set()
        for sid, rec in services.items():
            if not isinstance(rec, dict):
                raise ValueError('invalid inventory record')
            name = (str(rec.get('name') or sid) if is_v24_runtime_projection(
                sid, rec, plane=plane, client_id=machine_id) else str(sid)).casefold()
            row = rows.get(name)
            enabled = rec.get('enabled') is not False
            if enabled:
                expected_enabled.add(name)
            if row is None or bool(row['enabled']) != enabled or row['delete_pending']:
                raise ValueError('SQLite publication missing, disabled or pending deletion')
            if coerce_port(row['public_port']) != coerce_port(rec.get('remote_port')):
                raise ValueError('SQLite reservation differs')
            if enabled:
                host, _ = enrolled_destination_reference(rec.get('local_ip'))
                if (str(row['target_host']) != host
                        or coerce_port(row['target_port']) != coerce_port(rec.get('local_port'))):
                    raise ValueError('SQLite publication target differs')
        if {name for name, row in rows.items() if row['enabled'] and not row['delete_pending']} != expected_enabled:
            raise ValueError('SQLite enabled publication scope differs')
    except Exception as exc:
        raise ValueError('SQLite publication authority unavailable or inconsistent') from exc
    finally:
        if plane is not None:
            plane.close()


def _load_machine_id():
    for path in (
        Path(__file__).resolve().parent / 'frp_machine_id.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_machine_id.py',
        Path('/usr/local/lib/drlink/frp_machine_id.py'),
    ):
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_machine_id', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


MID = _load_machine_id()

def _load_bounded():
    for path in (
        Path(__file__).resolve().parent / 'frp_bounded_server.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_bounded_server.py',
        Path('/usr/local/lib/drlink/frp_bounded_server.py'),
    ):
        if path.is_file():
            # ControlPlane imports parked_slot by its canonical module
            # name. Use the same module instance so its thread-local active
            # slot and shared parked cap refer to this allocator.
            name = 'frp_bounded_server'
            previous = sys.modules.get(name)
            if previous is not None and Path(previous.__file__).resolve() == path.resolve():
                return previous
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            try:
                spec.loader.exec_module(mod)
            except BaseException:
                if previous is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = previous
                raise
            return mod
    return None

BOUNDED = _load_bounded()
BOUNDED_LOAD_ERROR = (
    None if BOUNDED is not None else "ERROR: missing frp_bounded_server.py; refusing unbounded server"
)



def _load_health_check():
    candidates = [
        Path(__file__).resolve().parent / 'frp_health_check.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_health_check.py',
        Path('/usr/local/lib/drlink/frp_health_check.py'),
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'frp_health_check.py')
        candidates.insert(0, Path(root) / 'lib' / 'frp_health_check.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_health_check', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


HC = _load_health_check()


def _load_enrollment_lifecycle():
    candidates = [
        Path(__file__).resolve().parent / 'frp_enrollment_lifecycle.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_enrollment_lifecycle.py',
        Path('/usr/local/lib/drlink/frp_enrollment_lifecycle.py'),
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'frp_enrollment_lifecycle.py')
        candidates.insert(0, Path(root) / 'lib' / 'frp_enrollment_lifecycle.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_enrollment_lifecycle', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


ELC = _load_enrollment_lifecycle()


def _load_control_locks():
    candidates = [
        Path(__file__).resolve().parent / 'frp_control_locks.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_control_locks.py',
        Path('/usr/local/lib/drlink/frp_control_locks.py'),
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'frp_control_locks.py')
        candidates.insert(0, Path(root) / 'lib' / 'frp_control_locks.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_control_locks', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError('missing frp_control_locks.py')


CLOCKS = _load_control_locks()


def _load_zero_touch():
    candidates = [
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_zero_touch.py',
        Path('/usr/local/lib/drlink/frp_zero_touch.py'),
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'frp_zero_touch.py')
        candidates.insert(0, Path(root) / 'lib' / 'frp_zero_touch.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_zero_touch', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


ZT = _load_zero_touch()


def _load_qualified_artifacts():
    candidates = [
        Path(__file__).resolve().parent.parent / 'lib' / 'drlink_qualified_artifacts.py',
        Path('/usr/local/lib/drlink/drlink_qualified_artifacts.py'),
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'drlink_qualified_artifacts.py')
        candidates.insert(0, Path(root) / 'lib' / 'drlink_qualified_artifacts.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location(
                'drlink_qualified_artifacts', path
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


QA = _load_qualified_artifacts()


def _load_pki():
    candidates = [
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_pki.py',
        Path('/usr/local/lib/drlink/frp_pki.py'),
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'frp_pki.py')
        candidates.insert(0, Path(root) / 'lib' / 'frp_pki.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_pki', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


PKI = _load_pki()


def unsupported_registry_message(state=None):
    version = None
    if isinstance(state, dict) and 'schema_version' in state:
        version = state.get('schema_version')
    shown = 1 if version is None else version
    return (
        f'unsupported registry schema version {shown}. '
        'This release requires registry schema version 2. '
        'Back up the existing registry and redeploy/reset it explicitly before continuing.'
    )


class RegistrySchemaError(ValueError):
    pass


class ServiceValidationError(ValueError):
    pass


class PortRangeExhausted(RuntimeError):
    pass


class FileLock:
    """Exclusive filesystem lock. Released automatically on process death."""

    def __init__(self, path):
        self.path = Path(path)
        self.fd = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        except Exception:
            os.close(self.fd)
            self.fd = None
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None
        return False


def api_error(message, error_class):
    return {'error': str(message), 'error_class': error_class}


def classify_auth_error(error):
    text = str(error or '').lower()
    if 'revoked' in text:
        return 'REVOKED'
    if 'replay' in text:
        return 'REPLAY_REJECTED'
    if 'nonce store full' in text:
        return 'NONCE_STORE_FULL'
    return 'AUTH_FAILED'


def registry_lock_path(registry_file):
    return Path(registry_file).resolve().parent / 'registry.lock'


def _test_before_registry_write(path):
    """Production no-op. Unit tests may replace this symbol."""
    return None


def _test_before_nonce_write(path):
    """Production no-op. Unit tests may replace this symbol to fail nonce persist."""
    return None


def _test_enrollment_failure_point(point):
    """Production no-op. Unit tests may raise to inject AFTER_* failures."""
    return None


def _pair_write_pause_hook():
    """Pause between the two durable writes of an enrollment pair.

    Production no-op unless both hook paths are set. Tests use it to prove a
    concurrent backup cannot observe a half-written pair: the writer signals
    readiness while still holding the control locks and waits for a go file.
    """
    ready = os.environ.get('FRP_ENROLLMENT_PAIR_HOOK_READY', '')
    go = os.environ.get('FRP_ENROLLMENT_PAIR_HOOK_GO', '')
    if not ready or not go:
        return
    Path(ready).write_text('ready\n', encoding='utf-8')
    deadline = time.time() + float(os.environ.get('FRP_ENROLLMENT_PAIR_HOOK_WAIT', '10'))
    while time.time() < deadline:
        if Path(go).is_file():
            return
        time.sleep(0.05)


def utc_now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def empty_registry():
    return {
        'schema_version': REGISTRY_SCHEMA_VERSION,
        'reserved': [],
        'clients': {},
    }


def load_json(path, default=None):
    p = Path(path)
    if not p.exists():
        if default is None:
            raise FileNotFoundError(path)
        return default
    with p.open('r', encoding='utf-8') as f:
        return json.load(f)


def atomic_write_json(path, data, mode=0o600, *, compact=False):
    p = Path(path)
    path_s = str(p)
    if path_s.endswith('mgmt-nonces.json') or path_s.endswith('mgmt-nonces.json.tmp') or p.name.startswith('mgmt-nonces.json.'):
        _test_before_nonce_write(path_s)
    else:
        _test_before_registry_write(path_s)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=p.name + '.', suffix='.tmp', dir=str(p.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            if compact:
                json.dump(data, f, separators=(',', ':'), sort_keys=True)
            else:
                json.dump(data, f, indent=2, sort_keys=True)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        try:
            CLOCKS.durable_replace(tmp, p)
        except Exception:
            # Fallback keeps prior semantics on exotic/unsupported filesystems.
            os.replace(tmp, p)
        tmp = None  # durable_replace/replace consumed the temp path
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)


def read_text(path):
    return Path(path).read_text(encoding='utf-8').strip()


def read_project_version(root=''):
    """Return installed PROJECT_VERSION for health/compatibility checks."""
    candidates = []
    if root:
        candidates.append(Path(root) / 'etc/drlink/version')
    candidates.extend(
        [
            Path('/etc/drlink/version'),
            Path(__file__).resolve().parent.parent / 'VERSION',
        ]
    )
    for path in candidates:
        try:
            present = path.is_file()
        except OSError:
            continue
        if not present:
            continue
        try:
            for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
                key, sep, value = line.partition('=')
                if sep and key.strip() == 'PROJECT_VERSION':
                    return value.strip()
        except OSError:
            continue
    return ''


def parse_project_version(text):
    text = str(text or '').strip()
    parts = []
    for piece in text.split('.'):
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    return tuple(parts) if parts else None


def canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def hmac_hex(secret, message):
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def rollback_paths_or_raise(paths, cause):
    failures = []
    for path in paths:
        if path is None:
            continue
        try:
            Path(path).unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            failures.append(type(exc).__name__)
    if failures:
        kinds = ','.join(sorted(set(failures)))
        raise RuntimeError(
            'BOOTSTRAP_TICKET_ROLLBACK_INCOMPLETE: write_error=%s cleanup_error=%s' %
            (type(cause).__name__, kinds)
        ) from None


def unlink_quiet(path):
    try:
        Path(path).unlink(missing_ok=True)
    except OSError as exc:
        _note_best_effort_failure('file removal', exc)


def hash_bootstrap_secret(secret):
    return hashlib.sha256(secret.encode('ascii')).hexdigest()


class BootstrapPathExists(Exception):
    """Derived ticket or enrollment path is already occupied."""


def entry_locator_index_path(bootstrap_dir, locator):
    """Separate routing namespace: never look up a locator as a bt1 secret."""
    if ZT is None or not ZT.is_bootstrap_locator(locator):
        return None
    digest = hashlib.sha256(locator.encode('ascii')).hexdigest()
    return Path(bootstrap_dir) / 'entry-locators' / (digest + '.json')


def _valid_entry_locator_record(record, now):
    return (isinstance(record, dict)
            and set(record) == {'schema', 'ticket_id', 'platform', 'expires_at'}
            and type(record['schema']) is int and record['schema'] == 1
            and isinstance(record['ticket_id'], str)
            and re.fullmatch(r'[0-9a-f]{16}', record['ticket_id']) is not None
            and record['platform'] in ('linux', 'macos', 'windows')
            and type(record['expires_at']) is int and record['expires_at'] > now)


def claim_entry_locator(bootstrap_dir, ticket_id, platform, expires_at, *, now=None):
    """Atomically reserve an immutable, secret-free routing index.

    The caller must pair it with its issuance transaction. It grants no
    authority to redeem a ticket. Expired entries are not silently reused.
    """
    now = int(time.time()) if now is None else now
    record = {'schema': 1, 'ticket_id': ticket_id, 'platform': platform,
              'expires_at': expires_at}
    if ZT is None or not _valid_entry_locator_record(record, now):
        raise ValueError('invalid bootstrap locator record')
    directory = Path(bootstrap_dir) / 'entry-locators'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for _ in range(BOOTSTRAP_ALLOCATE_ATTEMPTS):
        locator = ZT.new_bootstrap_locator()
        target = entry_locator_index_path(bootstrap_dir, locator)
        if target is None:
            continue
        fd, temporary = tempfile.mkstemp(prefix='.claim-', dir=str(directory))
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                json.dump(record, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                # Publish fully written data without replacing an existing
                # locator, even when separate processes race to allocate it.
                os.link(temporary, str(target))
            except FileExistsError:
                continue
            CLOCKS.fsync_dir(directory)
            return locator
        finally:
            os.unlink(temporary)
    raise BootstrapPathExists('unable to claim unique bootstrap locator')


def resolve_entry_locator(bootstrap_dir, request_target, *, now=None):
    """Resolve only the exact root-path target; no query or platform override."""
    now = int(time.time()) if now is None else now
    if not isinstance(request_target, str) or not request_target.startswith('/'):
        return None
    target = entry_locator_index_path(bootstrap_dir, request_target[1:])
    if target is None:
        return None
    try:
        fd = os.open(str(target), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            raw = stream.read(513)
        if len(raw) > 512:
            return None
        record = json.loads(raw.decode('utf-8'))
    except (OSError, ValueError, UnicodeError):
        return None
    return record if _valid_entry_locator_record(record, now) else None


def generate_compact_bootstrap_credential():
    """128-bit CSPRNG capability, unpadded base64url (22 chars)."""
    token = base64.urlsafe_b64encode(
        secrets.token_bytes(COMPACT_CREDENTIAL_BYTES)
    ).decode('ascii').rstrip('=')
    if not COMPACT_CREDENTIAL_RE.fullmatch(token):
        raise RuntimeError('compact bootstrap credential encoding failed')
    return token


def compact_bootstrap_record_id(credential):
    return hash_bootstrap_secret(credential)[:BOOTSTRAP_ID_HEX_LEN]


def short_handle_index_path(bootstrap_dir, handle_id):
    text = str(handle_id or '').lower()
    if len(text) != BOOTSTRAP_ID_HEX_LEN or not HEX_RE.fullmatch(text):
        return None
    return Path(bootstrap_dir) / 'handles' / (text + '.json')


def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')


def _b64url_decode(text):
    raw = str(text or '')
    pad = '=' * ((4 - (len(raw) % 4)) % 4)
    return base64.urlsafe_b64decode(raw + pad)


BOOTSTRAP_WRAP_VERSION = 2
BOOTSTRAP_WRAP_AAD = b'bt1-wrap-v2'
BOOTSTRAP_WRAP_KDF_DOMAIN = b'drlink-bt1-wrap-v2'
BOOTSTRAP_WRAP_ENC_INFO = b'bt1-enc'
BOOTSTRAP_WRAP_MAC_INFO = b'bt1-mac'
BOOTSTRAP_WRAP_KEY_NAME = 'bt1-wrap.key'


def _bootstrap_wrap_keys(secret, salt):
    """Domain-separated AES and HMAC keys. PBKDF2 and HMAC are stdlib; AES is OpenSSL."""
    material = str(secret or '').encode('utf-8')
    if not material or not isinstance(salt, (bytes, bytearray)) or len(salt) != 16:
        raise ValueError('bootstrap wrap secret is unavailable')
    prk = hashlib.pbkdf2_hmac(
        'sha256',
        material,
        BOOTSTRAP_WRAP_KDF_DOMAIN + bytes(salt),
        MGMT.OPENSSL_PBKDF2_ITER,
        dklen=32,
    )
    enc_key = hmac.new(prk, BOOTSTRAP_WRAP_ENC_INFO, hashlib.sha256).digest()
    mac_key = hmac.new(prk, BOOTSTRAP_WRAP_MAC_INFO, hashlib.sha256).digest()
    return enc_key, mac_key


def wrap_bootstrap_ticket(raw_ticket, secret):
    """Encrypt a raw bt1 credential. The JSON value is not the plaintext ticket.

    Encrypt-then-MAC: OpenSSL AES-256-CBC via the management helper, then
    HMAC-SHA256. The MAC is checked before decrypt.
    """
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = _bootstrap_wrap_keys(secret, salt)
    ciphertext = MGMT._aes256_cbc(str(raw_ticket).encode('utf-8'), enc_key, iv, True)
    mac = hmac.new(
        mac_key, BOOTSTRAP_WRAP_AAD + salt + iv + ciphertext, hashlib.sha256
    ).hexdigest()
    return {
        'v': BOOTSTRAP_WRAP_VERSION,
        'salt': _b64url_encode(salt),
        'iv': _b64url_encode(iv),
        'ct': _b64url_encode(ciphertext),
        'mac': mac,
    }


def unwrap_bootstrap_ticket(blob, secret):
    """Return the raw bt1 credential, or None when the wrap is unusable."""
    if not isinstance(blob, dict):
        return None
    try:
        if int(blob.get('v') or 0) != BOOTSTRAP_WRAP_VERSION:
            return None
        salt = _b64url_decode(blob.get('salt'))
        iv = _b64url_decode(blob.get('iv'))
        ciphertext = _b64url_decode(blob.get('ct'))
        mac = str(blob.get('mac') or '').strip().lower()
        if (
            len(salt) != 16
            or len(iv) != 16
            or not ciphertext
            or len(mac) != 64
            or not HEX_RE.fullmatch(mac)
        ):
            return None
        enc_key, mac_key = _bootstrap_wrap_keys(secret, salt)
        expected = hmac.new(
            mac_key, BOOTSTRAP_WRAP_AAD + salt + iv + ciphertext, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, mac):
            return None
        return MGMT._aes256_cbc(ciphertext, enc_key, iv, False).decode('utf-8')
    except Exception:
        return None


def bootstrap_wrap_matches_record(raw_ticket, record):
    parsed = parse_bootstrap_ticket(raw_ticket)
    if not parsed or not isinstance(record, dict):
        return False
    ticket_id, secret = parsed
    if ticket_id != str(record.get('id') or '').strip().lower():
        return False
    stored = str(record.get('secret_hash') or '')
    if len(stored) != 64 or not HEX_RE.fullmatch(stored):
        return False
    return hmac.compare_digest(hash_bootstrap_secret(secret), stored)


def _read_text_secret(path):
    try:
        return Path(path).read_text(encoding='utf-8').strip()
    except FileNotFoundError:
        return ''


def bootstrap_wrap_secret(cfg=None, bootstrap_dir=None, create=False):
    """Secret used to encrypt recoverable bt1 material.

    Prefer the server token. When a caller has no token, use a 0600 key file
    outside the ticket JSON so issuance can still recover the credential.
    """
    if isinstance(cfg, dict):
        token_path = str(cfg.get('token_file') or '').strip()
        if token_path:
            secret = _read_text_secret(token_path)
            if secret:
                return secret
    if bootstrap_dir is None and isinstance(cfg, dict):
        bootstrap_dir = cfg.get('bootstrap_dir')
    if not bootstrap_dir:
        return ''
    key_path = Path(bootstrap_dir) / BOOTSTRAP_WRAP_KEY_NAME
    ensure_secret_dir(key_path.parent, 0o700)
    secret = _read_text_secret(key_path)
    if secret or not create:
        return secret
    secret = secrets.token_hex(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(key_path), flags, 0o600)
    except FileExistsError:
        return _read_text_secret(key_path)
    try:
        payload = (secret + '\n').encode('ascii')
        offset = 0
        while offset < len(payload):
            try:
                written = os.write(fd, payload[offset:])
            except InterruptedError:
                continue
            if written <= 0:
                raise OSError('bootstrap wrap-key write made no progress')
            offset += written
        os.fsync(fd)
        os.close(fd)
        fd = None
    except Exception as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            key_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as cleanup_exc:
            raise RuntimeError(
                'BOOTSTRAP_WRAP_KEY_ROLLBACK_INCOMPLETE: write_error=%s cleanup_error=%s' %
                (type(exc).__name__, type(cleanup_exc).__name__)
            ) from None
        raise
    return secret


def windows_renderer_inputs_from_cfg(cfg):
    """Non-secret Windows stage-1 inputs. None when the host cannot render yet."""
    if not isinstance(cfg, dict) or ZT is None or PKI is None:
        return None
    allocator = str(cfg.get('allocator_public_url') or '').strip()
    try:
        installer = QA.agent_installer_url(allocator, 'windows') if QA else ''
    except Exception:
        return None
    ca_path = str(cfg.get('tls_ca_cert') or '').strip()
    if not allocator.lower().startswith('https://') or not installer.lower().startswith('https://'):
        return None
    try:
        if not ca_path or not Path(ca_path).is_file():
            return None
        ca_fp = PKI.fingerprint_from_cert_file(ca_path)
    except OSError:
        return None
    except Exception:
        return None
    if not ca_fp or len(str(ca_fp)) != 64:
        return None
    return {
        'allocator_url': allocator,
        'allocator_ca_sha256': str(ca_fp).strip().lower(),
        'installer_url': installer,
    }


def load_presented_bootstrap(bootstrap_dir, raw, read_record):
    """Resolve a presented bt1 secret or a short-URL handle for GET /i/.

    Returns (ticket_id, record, path, matched). A 22-char handle is lookup
    only. /bootstrap/redeem must not treat it as the bt1 secret.
    """
    text = raw.strip() if isinstance(raw, str) else ''
    parsed = parse_bootstrap_ticket(text)
    if parsed:
        ticket_id, secret = parsed
        provided = hash_bootstrap_secret(secret)
        record, path = read_record(ticket_id)
        stored = BOOTSTRAP_DUMMY_HASH
        if isinstance(record, dict):
            candidate = str(record.get('secret_hash') or '')
            if HEX_RE.fullmatch(candidate) and len(candidate) == 64:
                stored = candidate
        matched = bool(isinstance(record, dict) and hmac.compare_digest(provided, stored))
        return ticket_id, record if matched else None, path, matched
    if COMPACT_CREDENTIAL_RE.fullmatch(text):
        provided = hash_bootstrap_secret(text)
        stored = BOOTSTRAP_DUMMY_HASH
        ticket_id = ''
        index_path = short_handle_index_path(bootstrap_dir, provided[:BOOTSTRAP_ID_HEX_LEN])
        index = None
        if index_path is not None and index_path.is_file():
            try:
                index = load_json(index_path)
            except Exception:
                index = None
        if isinstance(index, dict):
            candidate = str(index.get('handle_hash') or '')
            if HEX_RE.fullmatch(candidate) and len(candidate) == 64:
                stored = candidate
            ticket_id = str(index.get('ticket_id') or '')
        handle_ok = hmac.compare_digest(provided, stored)
        record, path = (None, None)
        if handle_ok and ticket_id:
            record, path = read_record(ticket_id)
        record_hash = ''
        if isinstance(record, dict):
            record_hash = str(record.get('short_handle_hash') or '')
        record_ok = bool(
            HEX_RE.fullmatch(record_hash)
            and len(record_hash) == 64
            and hmac.compare_digest(provided, record_hash)
        )
        matched = bool(handle_ok and record_ok)
        return ticket_id, record if matched else None, path, matched
    hmac.compare_digest(BOOTSTRAP_DUMMY_HASH, BOOTSTRAP_DUMMY_HASH)
    return '', None, None, False


class ZeroTouchCapacityError(RuntimeError):
    """Raised when Zero-Touch issuance would exceed server-side ceilings."""

    def __init__(self, message, *, active_unused=0, max_issuable=0, requested=0):
        super().__init__(message)
        self.active_unused = int(active_unused)
        self.max_issuable = int(max_issuable)
        self.requested = int(requested)


def normalize_zero_touch_ttl(ttl):
    """Normalize Zero-Touch TTL. Default 1h; reject <=0 or >24h."""
    if ttl is None or ttl == '':
        return ZERO_TOUCH_DEFAULT_TTL_SEC
    try:
        seconds = int(ttl)
    except (TypeError, ValueError) as exc:
        raise ValueError('invalid Zero-Touch TTL') from exc
    if seconds <= 0:
        raise ValueError('Zero-Touch TTL must be positive')
    if seconds > ZERO_TOUCH_MAX_TTL_SEC:
        raise ValueError(
            'Zero-Touch TTL must be at most 24h (%s seconds)'
            % ZERO_TOUCH_MAX_TTL_SEC
        )
    return seconds


def bootstrap_ticket_is_active_unused(record, now=None):
    """True when a ticket counts toward the active-unused ceiling."""
    if not isinstance(record, dict):
        return False
    now = int(now if now is not None else time.time())
    if record.get('revoked_at') or record.get('completed_at'):
        return False
    try:
        expires_at = int(record.get('expires_at', 0) or 0)
    except (TypeError, ValueError):
        return False
    if expires_at <= now:
        return False
    return True


def count_active_unused_bootstrap_tickets(bootstrap_dir, now=None):
    """Count valid unused (not consumed/revoked/expired) Zero-Touch tickets."""
    bootstrap_dir = Path(bootstrap_dir)
    now = int(now if now is not None else time.time())
    count = 0
    try:
        entries = list(bootstrap_dir.glob('*.json'))
    except OSError as exc:
        raise RuntimeError('cannot enumerate bootstrap tickets; refusing capacity calculation') from exc
    for path in entries:
        try:
            record = load_json(path)
        except (OSError, ValueError, UnicodeError) as exc:
            # Capacity must not be understated when persisted ticket state is
            # unreadable. Refuse issuance until the operator repairs the file.
            raise RuntimeError('cannot read bootstrap ticket %s; refusing capacity calculation' % path) from exc
        if bootstrap_ticket_is_active_unused(record, now=now):
            count += 1
    return count


def max_issuable_zero_touch_tickets(bootstrap_dir, now=None):
    active = count_active_unused_bootstrap_tickets(bootstrap_dir, now=now)
    remaining = ZERO_TOUCH_MAX_ACTIVE_UNUSED - active
    if remaining < 0:
        remaining = 0
    return min(ZERO_TOUCH_MAX_PER_ISSUE, remaining), active


def assert_zero_touch_issuance_capacity(bootstrap_dir, requested, now=None):
    """Fail closed before any issuance when capacity is insufficient."""
    requested = int(requested)
    if requested <= 0:
        raise ValueError('Zero-Touch issuance count must be positive')
    if requested > ZERO_TOUCH_MAX_PER_ISSUE:
        raise ZeroTouchCapacityError(
            'Zero-Touch issuance rejects requests above %s tickets per issue '
            '(requested=%s).'
            % (ZERO_TOUCH_MAX_PER_ISSUE, requested),
            active_unused=count_active_unused_bootstrap_tickets(bootstrap_dir, now=now),
            max_issuable=ZERO_TOUCH_MAX_PER_ISSUE,
            requested=requested,
        )
    max_ok, active = max_issuable_zero_touch_tickets(bootstrap_dir, now=now)
    if requested > max_ok:
        raise ZeroTouchCapacityError(
            'Zero-Touch capacity exceeded.\n'
            'ACTIVE_UNUSED=%s\n'
            'MAX_ACTIVE_UNUSED=%s\n'
            'MAX_ISSUABLE=%s\n'
            'REQUESTED=%s\n'
            'Issued: 0'
            % (active, ZERO_TOUCH_MAX_ACTIVE_UNUSED, max_ok, requested),
            active_unused=active,
            max_issuable=max_ok,
            requested=requested,
        )
    return max_ok, active


def revoke_bootstrap_tickets_by_batch(bootstrap_dir, batch_id, now_iso=None):
    """Revoke unused tickets sharing batch_id. Does not touch enrolled clients."""
    batch_id = str(batch_id or '').strip()
    if not batch_id:
        raise ValueError('batch_id is required')
    bootstrap_dir = Path(bootstrap_dir)
    now_iso = now_iso or utc_now_iso()
    revoked = []
    write_failures = []
    try:
        entries = list(bootstrap_dir.glob('*.json'))
    except OSError as exc:
        raise RuntimeError('cannot enumerate bootstrap tickets; refusing batch revocation') from exc
    for path in entries:
        try:
            record = load_json(path)
        except (OSError, ValueError, UnicodeError) as exc:
            raise RuntimeError('cannot read bootstrap ticket %s; refusing batch revocation' % path) from exc
        if not isinstance(record, dict):
            continue
        if str(record.get('batch_id') or '') != batch_id:
            continue
        if record.get('completed_at') or record.get('revoked_at'):
            continue
        record['revoked_at'] = now_iso
        try:
            atomic_write_json(path, record, mode=0o600)
        except OSError as exc:
            write_failures.append(type(exc).__name__)
            continue
        revoked.append(str(record.get('id') or path.stem))
    if write_failures:
        kinds = ','.join(sorted(set(write_failures)))
        raise RuntimeError(
            'failed to persist %d bootstrap ticket revocation(s); refusing to report batch revocation success '
            '(error_types=%s)' % (len(write_failures), kinds)
        ) from None
    return revoked


def parse_bootstrap_ticket(raw):
    """Return (ticket_id, secret) for a bt1 credential, or None.

    The 22-char short-URL handle is not a bt1 secret. Resolve it with
    load_presented_bootstrap. Never raises on malformed input.
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        return None
    ticket = raw.strip()
    if not ticket or len(ticket) > BOOTSTRAP_TICKET_MAX_LEN:
        return None
    parts = ticket.split('.')
    if len(parts) != 3:
        return None
    prefix, ticket_id, secret = parts
    if prefix != BOOTSTRAP_TICKET_PREFIX:
        return None
    if len(ticket_id) != BOOTSTRAP_ID_HEX_LEN or len(secret) != BOOTSTRAP_SECRET_HEX_LEN:
        return None
    if not HEX_RE.fullmatch(ticket_id) or not HEX_RE.fullmatch(secret):
        return None
    return ticket_id.lower(), secret.lower()


def bootstrap_dir_from_cfg(cfg):
    configured = str((cfg or {}).get('bootstrap_dir') or '').strip()
    if configured:
        return Path(configured)
    enrollments = str((cfg or {}).get('enrollments_dir') or '').strip()
    if enrollments:
        return Path(enrollments).resolve().parent / 'bootstrap'
    return Path('/var/lib/drlink/bootstrap')


def ensure_secret_dir(path, mode=0o700):
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    required_flags = ('O_DIRECTORY', 'O_NOFOLLOW')
    if any(not hasattr(os, flag) for flag in required_flags):
        raise OSError('safe secret directory open flags are unavailable')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(str(p), flags)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise NotADirectoryError(str(p))
        os.fchmod(fd, mode)
        if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
            raise PermissionError('private directory mode was not applied')
    finally:
        os.close(fd)
    return p


def enrollment_file_path(enrollments_dir, enrollment_id):
    if not enrollment_id or any(c not in '0123456789abcdef' for c in enrollment_id.lower()):
        return None
    return Path(enrollments_dir) / (enrollment_id.lower() + '.json')


def bootstrap_file_path(bootstrap_dir, ticket_id):
    if not ticket_id or not HEX_RE.fullmatch(str(ticket_id).lower()):
        return None
    if len(ticket_id) != BOOTSTRAP_ID_HEX_LEN:
        return None
    return Path(bootstrap_dir) / (ticket_id.lower() + '.json')


def cleanup_expired_bootstrap_tickets(
    bootstrap_dir, now=None, keep_id=None, cfg=None, force=False, already_locked=False
):
    """Pair-aware retention cleanup for terminal enrollment metadata.

    Active / in-retention terminal records are preserved. keep_id is accepted
    for call-site compatibility and is unused (cleanup never targets active rows).

    already_locked=True when the caller already holds registry.lock (e.g.
    /bootstrap/redeem). Retention must not reacquire the flock in that case.

    cfg carries the retention policy. Without it there is nothing to enforce, so
    cleanup is skipped rather than run against a substituted default.
    """
    del keep_id
    if ELC is None or not cfg:
        return
    try:
        ELC.maybe_run_retention_cleanup(
            cfg,
            force=force,
            audit_emit=ELC.load_audit_emit(),
            now=now,
            already_locked=already_locked,
        )
    except Exception as exc:
        print(
            'allocator enrollment retention cleanup failed (%s)' % type(exc).__name__,
            flush=True,
        )
        return


def enrollment_state_dir(enrollments_dir, cfg=None):
    """Directory holding registry.json and the control-state lock files."""
    registry_file = str((cfg or {}).get('registry_file') or '').strip()
    if registry_file:
        return Path(registry_file).resolve().parent
    return Path(enrollments_dir).resolve().parent


def _prepare_bootstrap_ticket_pair(
    services, ttl, note='', label='', batch_id='', windows_inputs=None, wrap_secret='', entry_platform=None
):
    """Build enrollment+ticket records, bt1 secret, and display-once short handle.

    The persisted ticket keeps the 256-bit bt1 verifier. The 22-char handle is
    short-URL-only and is not written except as a hash plus a non-secret index.
    """
    services = normalize_services(services)
    ttl = normalize_zero_touch_ttl(ttl)
    note = str(note or '')
    label = str(label or '')
    batch_id = str(batch_id or '').strip()
    enrollment_id = secrets.token_hex(8)
    enroll_secret = secrets.token_hex(32)
    ticket_id = secrets.token_hex(8)
    raw_ticket = None
    legacy_fields = {}
    if entry_platform is None:
        # Historical compatibility fixtures and existing lifecycle readers.
        # New public issuance never creates a legacy credential or handle.
        ticket_secret = secrets.token_hex(32)
        raw_ticket = '%s.%s.%s' % (BOOTSTRAP_TICKET_PREFIX, ticket_id, ticket_secret)
        short_handle = generate_compact_bootstrap_credential()
        if not str(wrap_secret or '').strip():
            raise RuntimeError('bootstrap ticket wrap secret is unavailable')
        legacy_fields = {
            'secret_hash': hash_bootstrap_secret(ticket_secret),
            'short_handle_hash': hash_bootstrap_secret(short_handle),
            'bt1_wrapped': wrap_bootstrap_ticket(raw_ticket, wrap_secret),
            '_short_handle': short_handle,
        }
    now = int(time.time())
    expires_at = now + ttl
    enroll_record = {
        'id': enrollment_id,
        'secret': enroll_secret,
        'created_at': utc_now_iso(),
        'expires_at': expires_at,
        'expires_at_iso': datetime.fromtimestamp(
            expires_at, timezone.utc
        ).replace(microsecond=0).isoformat().replace('+00:00', 'Z'),
        'bound_machine_id': None,
        'used_at': None,
        'note': note,
        'label': label,
        'authorized_services': services,
    }
    ticket_record = {
        'schema': 1,
        'id': ticket_id,
        **legacy_fields,
        'enrollment_id': enrollment_id,
        'created_at': utc_now_iso(),
        'expires_at': expires_at,
        'bound_machine_id': None,
        'completed_at': None,
        'note': note,
        'label': label,
        'services': services,
        'use_count_max': ZERO_TOUCH_USE_COUNT,
    }
    if batch_id:
        ticket_record['batch_id'] = batch_id
    if entry_platform is None and windows_inputs and ZT is not None:
        script = ZT.render_short_url_windows_bootstrap_script(
            windows_inputs['allocator_url'],
            windows_inputs['allocator_ca_sha256'],
            raw_ticket,
            windows_inputs['installer_url'],
        )
        ticket_record['windows_renderer'] = {
            'version': 1,
            'allocator_url': windows_inputs['allocator_url'],
            'allocator_ca_sha256': windows_inputs['allocator_ca_sha256'],
            'installer_url': windows_inputs['installer_url'],
            'stage1_sha256': hashlib.sha256(script.encode('utf-8')).hexdigest(),
        }
    return raw_ticket, enroll_record, ticket_record


def _persist_bootstrap_ticket_pair(enrollments_dir, bootstrap_dir, enroll_record, ticket_record):
    """Write enrollment+ticket pair. Caller must hold control locks."""
    public_ticket = {
        key: value
        for key, value in ticket_record.items()
        if not str(key).startswith('_')
    }
    enroll_path = enrollment_file_path(enrollments_dir, enroll_record['id'])
    ticket_path = bootstrap_file_path(bootstrap_dir, public_ticket['id'])
    handle_hash = str(public_ticket.get('short_handle_hash') or '')
    index_path = None
    if HEX_RE.fullmatch(handle_hash) and len(handle_hash) == 64:
        index_path = short_handle_index_path(bootstrap_dir, handle_hash[:BOOTSTRAP_ID_HEX_LEN])
    if enroll_path is None or ticket_path is None or (
            index_path is None and 'entry_approval' not in public_ticket):
        raise RuntimeError('failed to allocate bootstrap ticket paths')
    if enroll_path.exists() or ticket_path.exists() or (index_path is not None and index_path.exists()):
        raise BootstrapPathExists('bootstrap ticket path already exists')
    if index_path is not None:
        ensure_secret_dir(index_path.parent, 0o700)
    try:
        atomic_write_json(enroll_path, enroll_record, mode=0o600)
        try:
            os.chmod(str(enroll_path), 0o600)
        except OSError:
            pass
        _pair_write_pause_hook()
        atomic_write_json(ticket_path, public_ticket, mode=0o600)
        try:
            os.chmod(str(ticket_path), 0o600)
        except OSError:
            pass
        if index_path is not None:
            atomic_write_json(
                index_path,
                {'ticket_id': public_ticket['id'], 'handle_hash': handle_hash},
                mode=0o600,
            )
    except Exception as exc:
        rollback_paths_or_raise((index_path, ticket_path, enroll_path), exc)
        raise
    return enroll_path, ticket_path


def _allocate_and_persist_bootstrap_ticket_pair(
    enrollments_dir,
    bootstrap_dir,
    services,
    ttl,
    note='',
    label='',
    batch_id='',
    windows_inputs=None,
    wrap_secret='',
    entry_platform=None,
    entry_proxy='',
):
    """Persist one pair, retrying when the ticket or handle path already exists."""
    # Owner-approved, credential-free customer proxy for this enrollment only.
    if entry_proxy and ZT is None:
        raise ValueError('customer proxy requires the Zero-Touch module')
    customer_proxy = ZT.entry_proxy(entry_proxy) if ZT is not None else ''
    last = None
    for _attempt in range(BOOTSTRAP_ALLOCATE_ATTEMPTS):
        raw_ticket, enroll_record, ticket_record = _prepare_bootstrap_ticket_pair(
            services,
            ttl,
            note=note,
            label=label,
            batch_id=batch_id,
            windows_inputs=windows_inputs,
            wrap_secret=wrap_secret,
            entry_platform=entry_platform,
        )
        locator_path = None
        if entry_platform is not None:
            # Issuance authorizes one first-claim Agent for the scoped enrollment.
            locator = claim_entry_locator(bootstrap_dir, ticket_record['id'],
                                          entry_platform, ticket_record['expires_at'])
            locator_path = entry_locator_index_path(bootstrap_dir, locator)
            ticket_record['entry_approval'] = {'platform': entry_platform, 'authorization': 'first-claim',
                                               'candidates': {}, 'customer_proxy': customer_proxy}
            ticket_record['entry_locator_hash'] = hashlib.sha256(locator.encode('ascii')).hexdigest()
            ticket_record['_entry_locator'] = locator
            enroll_record['entry_ticket_id'] = ticket_record['id']
        try:
            _persist_bootstrap_ticket_pair(
                enrollments_dir, bootstrap_dir, enroll_record, ticket_record
            )
            return raw_ticket, enroll_record, ticket_record
        except BootstrapPathExists as exc:
            if locator_path is not None:
                rollback_paths_or_raise((locator_path,), exc)
            last = exc
            continue
        except Exception as exc:
            if locator_path is not None:
                rollback_paths_or_raise((locator_path,), exc)
            raise
    raise RuntimeError('failed to allocate a unique bootstrap ticket') from last


def issue_bootstrap_ticket(
    enrollments_dir,
    bootstrap_dir,
    services,
    ttl,
    note='',
    label='',
    cfg=None,
    *,
    batch_id='',
    requested_count=1,
    entry_platform=None,
    entry_proxy='',
):
    """Create a hashed bootstrap ticket plus a normal enrollment record.

    Does not allocate a public port. Caller must have already validated
    `services` with normalize_services(); re-normalizing here keeps the ticket
    scope byte-identical to what /enroll compares a request against.

    The enrollment record and the bootstrap ticket are one logical pair. Both
    durable writes happen under lifecycle → control-state → registry locks (the
    documented order backup and restore use), so a concurrent backup archives
    either the pre-create state or the complete pair, never one half.

    Retention cleanup uses the caller's server cfg. Callers must pass cfg= to
    get their configured enrollment_retention_days; a cfg synthesized here
    would silently fall back to the 30-day default.

    Capacity ceilings (max 10/issue, max 10 active unused) are enforced under
    the same locks so concurrent issuers cannot bypass them.
    """
    enrollments_dir = Path(enrollments_dir)
    bootstrap_dir = ensure_secret_dir(bootstrap_dir, 0o700)
    enrollments_dir = ensure_secret_dir(enrollments_dir, 0o700)
    cleanup_cfg = None
    if cfg:
        cleanup_cfg = dict(cfg)
        cleanup_cfg['enrollments_dir'] = str(enrollments_dir)
        cleanup_cfg['bootstrap_dir'] = str(bootstrap_dir)
    state_dir = enrollment_state_dir(enrollments_dir, cfg)
    lock_timeout = float(
        os.environ.get('FRP_ENROLLMENT_LOCK_TIMEOUT')
        or CLOCKS.DEFAULT_TIMEOUT_SEC
    )
    now = int(time.time())
    windows_inputs = windows_renderer_inputs_from_cfg(cfg) if entry_platform is None else None
    wrap_secret = bootstrap_wrap_secret(cfg, bootstrap_dir, create=True) if entry_platform is None else ''
    with CLOCKS.acquire_state_dir_control_locks(state_dir, timeout=lock_timeout):
        cleanup_expired_bootstrap_tickets(
            bootstrap_dir, now, cfg=cleanup_cfg, force=True, already_locked=True
        )
        assert_zero_touch_issuance_capacity(
            bootstrap_dir, int(requested_count or 1), now=now
        )
        return _allocate_and_persist_bootstrap_ticket_pair(
            enrollments_dir,
            bootstrap_dir,
            services,
            ttl,
            note=note,
            label=label,
            batch_id=batch_id,
            windows_inputs=windows_inputs,
            wrap_secret=wrap_secret,
            entry_platform=entry_platform,
            entry_proxy=entry_proxy,
        )


def issue_bootstrap_ticket_batch(
    enrollments_dir,
    bootstrap_dir,
    rows,
    ttl,
    cfg=None,
    *,
    batch_id=None,
    entry_platform=None,
):
    """Issue N unique single-use tickets under one capacity reservation.

    rows: list of dicts with keys services, note, label.
    Rejects the entire request (issues 0) when capacity is insufficient.
    """
    rows = list(rows or [])
    count = len(rows)
    if count == 0:
        raise ValueError('Zero-Touch batch is empty')
    ttl = normalize_zero_touch_ttl(ttl)
    batch_id = str(batch_id or secrets.token_hex(8))
    enrollments_dir = Path(enrollments_dir)
    bootstrap_dir = ensure_secret_dir(bootstrap_dir, 0o700)
    enrollments_dir = ensure_secret_dir(enrollments_dir, 0o700)
    cleanup_cfg = None
    if cfg:
        cleanup_cfg = dict(cfg)
        cleanup_cfg['enrollments_dir'] = str(enrollments_dir)
        cleanup_cfg['bootstrap_dir'] = str(bootstrap_dir)
    state_dir = enrollment_state_dir(enrollments_dir, cfg)
    lock_timeout = float(
        os.environ.get('FRP_ENROLLMENT_LOCK_TIMEOUT')
        or CLOCKS.DEFAULT_TIMEOUT_SEC
    )
    now = int(time.time())
    windows_inputs = windows_renderer_inputs_from_cfg(cfg) if entry_platform is None else None
    wrap_secret = bootstrap_wrap_secret(cfg, bootstrap_dir, create=True) if entry_platform is None else ''
    issued = []
    created_paths = []
    with CLOCKS.acquire_state_dir_control_locks(state_dir, timeout=lock_timeout):
        cleanup_expired_bootstrap_tickets(
            bootstrap_dir, now, cfg=cleanup_cfg, force=True, already_locked=True
        )
        assert_zero_touch_issuance_capacity(bootstrap_dir, count, now=now)
        try:
            for row in rows:
                raw_ticket, enroll_record, ticket_record = (
                    _allocate_and_persist_bootstrap_ticket_pair(
                        enrollments_dir,
                        bootstrap_dir,
                        row.get('services') or [],
                        ttl,
                        note=row.get('note') or '',
                        label=row.get('label') or '',
                        batch_id=batch_id,
                        windows_inputs=windows_inputs,
                        wrap_secret=wrap_secret,
                        entry_platform=entry_platform,
                    )
                )
                enroll_path = enrollment_file_path(enrollments_dir, enroll_record['id'])
                ticket_path = bootstrap_file_path(bootstrap_dir, ticket_record['id'])
                handle_hash = str(ticket_record.get('short_handle_hash') or '')
                index_path = short_handle_index_path(
                    bootstrap_dir, handle_hash[:BOOTSTRAP_ID_HEX_LEN]
                )
                locator_path = entry_locator_index_path(bootstrap_dir, ticket_record.get('_entry_locator'))
                created_paths.append((enroll_path, ticket_path, index_path, locator_path))
                issued.append((raw_ticket, enroll_record, ticket_record))
        except Exception as exc:
            rollback_paths = []
            for enroll_path, ticket_path, index_path, locator_path in created_paths:
                rollback_paths.extend((locator_path, index_path, ticket_path, enroll_path))
            rollback_paths_or_raise(rollback_paths, exc)
            raise
    return batch_id, issued


def port_is_available(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', int(port)))
        return True
    except OSError:
        return False
    finally:
        s.close()


def encrypt_token(token, secret):
    return MGMT.encrypt_token_pbkdf2(token, secret)


def cfg_public_host(cfg):
    """FRP control host: public_ip preferred, then legacy public_host."""
    for key in ('public_ip', 'public_host'):
        value = cfg.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    raise RuntimeError('public_host is not configured')


def cfg_public_hostname(cfg):
    value = cfg.get('public_hostname')
    if value is None:
        return ''
    text = str(value).strip()
    return text


def cfg_bootstrap_hostname(cfg):
    value = cfg.get('bootstrap_hostname') or cfg.get('public_hostname')
    if value is None:
        return ''
    return str(value).strip().lower()


SHORT_URL_PATH_RE = re.compile(r'^/i/([^/]+)$')


def redact_allocator_log_path(raw_path):
    """Redact sensitive /i/<ticket> path segments for allocator access logs."""
    text = str(raw_path or '/')
    if ZT is not None:
        return ZT.redact_text(text)
    return re.sub(r'(/i/)[^/?\s#]+', r'\1<redacted>', text, flags=re.IGNORECASE)


def cfg_frp_control_public_port(cfg):
    port = coerce_port(cfg.get('frp_control_public_port'))
    if port is not None:
        return port
    port = coerce_port(cfg.get('control_port'))
    if port is not None:
        return port
    raise RuntimeError('frp_control_public_port is not configured')


def cfg_frp_control_listen_port(cfg):
    port = coerce_port(cfg.get('frp_control_listen_port'))
    if port is not None:
        return port
    port = coerce_port(cfg.get('control_port'))
    if port is not None:
        return port
    return None


def cfg_allocator_listen_port(cfg):
    port = coerce_port(cfg.get('allocator_listen_port'))
    if port is not None:
        return port
    return coerce_port(cfg.get('listen_port'))


def cfg_deployment_mode(cfg):
    raw = str(cfg.get('deployment_mode') or 'direct').strip().lower()
    compact = raw.replace('-', '').replace('_', '')
    if compact in ('single443', 'enterprise', 'enterprisesingle443'):
        return 'single443'
    return 'direct'


def cfg_frp_transport(cfg):
    explicit = str(cfg.get('frp_transport') or '').strip().lower()
    if explicit == 'wss':
        return 'wss'
    if explicit == 'tcp':
        return 'tcp'
    if cfg_deployment_mode(cfg) == 'single443':
        return 'wss'
    return 'tcp'


def coerce_port(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 1 <= value <= 65535 else None
    text = str(value).strip()
    if not text or not re.fullmatch(r'[0-9]+', text):
        return None
    port = int(text)
    if 1 <= port <= 65535:
        return port
    return None


def require_registry_v2(state):
    if not isinstance(state, dict):
        raise RegistrySchemaError(unsupported_registry_message(state))
    version = state.get('schema_version')
    if version != REGISTRY_SCHEMA_VERSION:
        raise RegistrySchemaError(unsupported_registry_message(state))
    clients = state.get('clients', {})
    if clients is None:
        clients = {}
    if not isinstance(clients, dict):
        raise RegistrySchemaError(unsupported_registry_message(state))
    for client in clients.values():
        if not isinstance(client, dict):
            raise RegistrySchemaError(unsupported_registry_message(state))
        if 'ssh_port' in client or 'https_port' in client:
            raise RegistrySchemaError(
                'unsupported registry schema version 2. '
                'Legacy SSH/HTTPS fields are present. '
                'Back up the existing registry and redeploy/reset it explicitly before continuing.'
            )
        services = client.get('services', {})
        if services is None:
            services = {}
        if not isinstance(services, dict):
            raise RegistrySchemaError(unsupported_registry_message(state))
    reserved = state.get('reserved', [])
    if reserved is None:
        reserved = []
    if not isinstance(reserved, list):
        raise RegistrySchemaError(unsupported_registry_message(state))
    return state


def _load_infrastructure_ports():
    candidates = [
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_infrastructure_ports.py',
        Path('/usr/local/lib/drlink/frp_infrastructure_ports.py'),
    ]
    root = os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
    if root:
        candidates.insert(0, Path(root) / 'usr/local/lib/drlink' / 'frp_infrastructure_ports.py')
        candidates.insert(0, Path(root) / 'lib' / 'frp_infrastructure_ports.py')
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_infrastructure_ports', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


INFRA = _load_infrastructure_ports()


def infrastructure_protected_ports(cfg):
    """Canonical infrastructure ports that must never be allocated as services."""
    if INFRA is not None:
        return set(INFRA.infrastructure_ports(cfg)) | INFRA.web_relay_port_pool(cfg)
    protected = set()
    for port in (
        cfg_allocator_listen_port(cfg) if cfg else None,
        cfg_frp_control_listen_port(cfg) if cfg else None,
        coerce_port((cfg or {}).get('listen_port')) if cfg else None,
        coerce_port((cfg or {}).get('egress_listen_port')) if cfg else None,
    ):
        if port is not None:
            protected.add(port)
    if cfg:
        addr = str(cfg.get('access_plugin_addr') or '127.0.0.1:6101').strip()
        if ':' in addr:
            port = coerce_port(addr.rsplit(':', 1)[-1])
            if port is not None:
                protected.add(port)
    return protected


def validate_registry_invariants(state, cfg=None):
    """Fail closed on severe registry corruption. Do not silently repair."""
    state = require_registry_v2(state)
    # Group structure / membership referential integrity (canonical helper
    # shared with doctor, restore preflight, and the group tooling).
    creg = _load_client_registry_for_invariants()
    if creg is None:
        raise RegistrySchemaError(
            'REGISTRY_INVALID: frp_client_registry.py is unavailable'
        )
    try:
        creg.validate_group_invariants(state)
    except creg.GroupInvariantError as exc:
        raise RegistrySchemaError('REGISTRY_INVALID: %s' % exc) from exc
    seen_ports = {}
    port_start = None
    port_end = None
    protected = set()
    if cfg:
        try:
            port_start = int(cfg.get('port_start'))
            port_end = int(cfg.get('port_end'))
        except (TypeError, ValueError):
            port_start = None
            port_end = None
        protected = infrastructure_protected_ports(cfg)
    for item in state.get('reserved') or []:
        port = coerce_port(item)
        if port is not None:
            seen_ports[port] = ('reserved', None)
    for mid, client in (state.get('clients') or {}).items():
        if not isinstance(client, dict):
            raise RegistrySchemaError('REGISTRY_INVALID: client record is not an object')
        status = client.get('mgmt_status')
        if status is not None and status not in ('enrolled', 'legacy', 'revoked'):
            raise RegistrySchemaError('REGISTRY_INVALID: invalid management identity status')
        services = client.get('services') or {}
        if not isinstance(services, dict):
            raise RegistrySchemaError('REGISTRY_INVALID: client services must be a map')
        seen_ids = set()
        for sid, svc in services.items():
            key = str(sid).strip().lower()
            if key in seen_ids:
                raise RegistrySchemaError('REGISTRY_INVALID: duplicate service id for client')
            seen_ids.add(key)
            if not isinstance(svc, dict):
                raise RegistrySchemaError('REGISTRY_INVALID: service record is not an object')
            port = coerce_port(svc.get('remote_port'))
            if port is None:
                continue
            # reserved[] is the held-port bookkeeping list and commonly overlaps
            # active service remote_ports. Collision is only when another
            # non-reserved owner already claims the port (doctor parity).
            if port in seen_ports and seen_ports[port][0] != 'reserved':
                raise RegistrySchemaError('REGISTRY_INVALID: duplicate public port ownership')
            seen_ports[port] = (mid, key)
            in_service_range = (
                port_start is not None
                and port_end is not None
                and port_start <= port <= port_end
            )
            in_fixed_range = False
            if INFRA is not None:
                try:
                    in_fixed_range = bool(INFRA.is_tcp_relay_port(port, cfg))
                except Exception:
                    in_fixed_range = False
            elif 6200 <= port <= 6299:
                in_fixed_range = True
            # Published service pool or dedicated Fixed TCP pool (including
            # legacy untagged Custom TCP records that already hold 6200-6299).
            if not (in_service_range or in_fixed_range):
                if port_start is not None and port_end is not None:
                    raise RegistrySchemaError(
                        'REGISTRY_INVALID: allocated port outside configured range'
                    )
            if port in protected:
                raise RegistrySchemaError('REGISTRY_INVALID: allocated port collides with a reserved control port')
    # Derived FRP proxy names must be unique (hostname + machine_id[:8] + service).
    # Last-write-wins map assignment would silently mis-authorize.
    acl = _load_access_control_for_invariants()
    if acl is not None:
        try:
            acl.validate_proxy_name_uniqueness(state)
        except acl.AccessError as exc:
            raise RegistrySchemaError('REGISTRY_INVALID: %s' % exc) from exc
    return state


_ACL_FOR_INVARIANTS = None
_CREG_FOR_INVARIANTS = None


def _load_client_registry_for_invariants():
    global _CREG_FOR_INVARIANTS
    if _CREG_FOR_INVARIANTS is not None:
        return _CREG_FOR_INVARIANTS
    for path in (
        Path(__file__).resolve().parent / 'frp_client_registry.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_client_registry.py',
        Path('/usr/local/lib/drlink/frp_client_registry.py'),
    ):
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_client_registry', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _CREG_FOR_INVARIANTS = mod
            return mod
    return None


def _load_access_control_for_invariants():
    global _ACL_FOR_INVARIANTS
    if _ACL_FOR_INVARIANTS is not None:
        return _ACL_FOR_INVARIANTS
    for path in (
        Path(__file__).resolve().parent / 'frp_access_control.py',
        Path(__file__).resolve().parent.parent / 'lib' / 'frp_access_control.py',
        Path('/usr/local/lib/drlink/frp_access_control.py'),
    ):
        if path.is_file():
            spec = importlib.util.spec_from_file_location('frp_access_control', path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _ACL_FOR_INVARIANTS = mod
            return mod
    return None


def used_ports_from_state(state):
    used = set()
    for item in state.get('reserved') or []:
        port = coerce_port(item)
        if port is not None:
            used.add(port)
    for client in (state.get('clients') or {}).values():
        if not isinstance(client, dict):
            continue
        services = client.get('services') or {}
        if not isinstance(services, dict):
            continue
        for svc in services.values():
            if not isinstance(svc, dict):
                continue
            port = coerce_port(svc.get('remote_port'))
            if port is not None:
                used.add(port)
    return used


def valid_local_ip(value):
    text = str(value).strip()
    if not text or len(text) > MAX_HOST_LEN:
        return False
    if any(c in text for c in ' \t\r\n/\\;|&$`\'"<>'):
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        pass
    if text.lower() == 'localhost':
        return True
    if re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?', text):
        return True
    return False


def normalize_service(raw):
    if not isinstance(raw, dict):
        raise ServiceValidationError('each service must be an object')

    sid = str(raw.get('id', '')).strip().lower()
    if not sid:
        raise ServiceValidationError('service id is required')
    if not SERVICE_ID_RE.fullmatch(sid):
        raise ServiceValidationError(
            'invalid service id; use [a-z0-9][a-z0-9._-]{0,31}'
        )

    protocol = str(raw.get('protocol', 'tcp') or 'tcp').strip().lower()
    if protocol not in ALLOWED_PROTOCOLS:
        raise ServiceValidationError('only tcp services are supported')

    preset = str(raw.get('preset', 'custom') or 'custom').strip().lower()
    if preset not in ALLOWED_PRESETS:
        raise ServiceValidationError('invalid service preset')

    default_name = {
        'ssh': 'SSH',
        'http': 'HTTP',
        'https': 'HTTPS',
    }.get(preset, sid)
    name = str(raw.get('name', '') or default_name).strip() or default_name
    try:
        name = CREG.validate_text_field(name, 'service name', MAX_NAME_LEN, required=True)
    except ValueError as exc:
        raise ServiceValidationError(str(exc))

    local_ip = str(raw.get('local_ip', '') or '').strip()
    if not local_ip:
        raise ServiceValidationError('local_ip is required')
    if not valid_local_ip(local_ip):
        raise ServiceValidationError('invalid local_ip')

    local_port = coerce_port(raw.get('local_port'))
    if local_port is None:
        raise ServiceValidationError('invalid local_port; must be an integer 1-65535')

    service = {
        'id': sid,
        'name': name,
        'protocol': 'tcp',
        'local_ip': local_ip,
        'local_port': local_port,
        'preset': preset,
    }
    if 'ssh_user' in raw:
        raise ServiceValidationError('ssh_user is not supported; configure SSH login on the SSH client')
    if 'health_check' in raw:
        if HC is None:
            raise ServiceValidationError('health_check helpers unavailable')
        try:
            HC.copy_health_check(raw, service)
        except HC.HealthCheckError as exc:
            raise ServiceValidationError(str(exc)) from exc
    return service


def normalize_services(raw_services):
    if raw_services is None:
        raise ServiceValidationError('services is required')
    if not isinstance(raw_services, list):
        raise ServiceValidationError('services must be a list')
    if len(raw_services) > MAX_SERVICES:
        raise ServiceValidationError('too many services in one enrollment request')

    normalized = []
    seen = set()
    for item in raw_services:
        service = normalize_service(item)
        if service['id'] in seen:
            raise ServiceValidationError(f'duplicate service id: {service["id"]}')
        seen.add(service['id'])
        normalized.append(service)
    return normalized


SERVICE_SCOPE_FIELDS = (
    'id',
    'name',
    'protocol',
    'local_ip',
    'local_port',
    'preset',
    'health_check',
)


def service_scope_key(service):
    """Canonical comparable form of one service for authorization scope checks."""
    if not isinstance(service, dict):
        return None
    canonical = {
        field: service[field]
        for field in SERVICE_SCOPE_FIELDS
        if field in service
    }
    return canonical_json(canonical)


def services_match_authorized(requested, authorized):
    """Exact (order-independent) match of requested services against ticket scope."""
    if not isinstance(requested, list) or not isinstance(authorized, list):
        return False
    if len(requested) != len(authorized):
        return False
    want = {}
    for svc in authorized:
        key = service_scope_key(svc)
        if key is None:
            return False
        sid = str(svc.get('id', ''))
        if sid in want:
            return False
        want[sid] = key
    got = {}
    for svc in requested:
        key = service_scope_key(svc)
        if key is None:
            return False
        sid = str(svc.get('id', ''))
        if sid in got:
            return False
        got[sid] = key
    return got == want


class Allocator:
    # Each request exclusively owns its plane, including during a held claim.
    # Only idle, fully checked planes are retained.
    AI_JOB_PLANE_IDLE_MAX = 32

    def __init__(self, config_path, *, initial_cfg=None):
        self._ai_job_planes = []
        self._ai_job_planes_lock = threading.Lock()
        self._request_spool_maintenance = RP.RequestSpoolMaintenance() if RP is not None else None
        # SQLite has one writer. Limit simultaneous request initialization
        # (including persistent PRAGMAs) before entering its busy handler.
        # No plane, transaction or Registry Lock is shared or retained here.
        self._ai_init_gate = threading.BoundedSemaphore(2)
        self.config_path = config_path
        self._cfg_mtime_ns = None
        self._entry_rate_lock = threading.Lock()
        self._entry_rate_window = -1
        self._entry_rate_total = 0
        self._entry_rate_sources = {}
        self.cfg = {}
        self._apply_config(initial_cfg if initial_cfg is not None else load_json(config_path), force_paths=True)
        ensure_secret_dir(self.enrollments_dir, 0o700)
        ensure_secret_dir(self.bootstrap_dir, 0o700)

    def open_ai_request_plane(self):
        # Existing bounded ingress owns the waiting request. Only serialize
        # initialization, not signature verification, claims or completions.
        with self._ai_init_gate:
            return _open_control_plane(self.cfg,
                spool_maintenance=self._request_spool_maintenance)

    def _config_mtime_ns(self):
        try:
            return Path(self.config_path).stat().st_mtime_ns
        except OSError:
            return None

    def _apply_config(self, cfg, force_paths=False):
        """Apply config dict. Path fields are sticky unless force_paths=True."""
        if not isinstance(cfg, dict):
            raise TypeError('config must be a JSON object')
        if force_paths or not self.cfg:
            self.registry_file = cfg['registry_file']
            self.enrollments_dir = Path(cfg['enrollments_dir'])
            self.bootstrap_dir = bootstrap_dir_from_cfg(cfg)
            self.token_file = cfg['token_file']
            self.nonce_file = Path(self.registry_file).resolve().parent / 'mgmt-nonces.json'
        self.cfg = cfg
        self._cfg_mtime_ns = self._config_mtime_ns()

    def reload_cfg_if_changed(self):
        """Refresh in-memory config when config.json changes on disk.

        hostname tools update disk without restarting the
        allocator. Short-URL scripts and advertised endpoints must see the
        latest hostname and allocator settings without a restart.
        """
        mtime_ns = self._config_mtime_ns()
        if mtime_ns is None or mtime_ns == self._cfg_mtime_ns:
            return False
        try:
            cfg = load_json(self.config_path)
        except (OSError, json.JSONDecodeError, TypeError):
            return False
        self._apply_config(cfg, force_paths=False)
        return True

    def registry_lock(self):
        if getattr(self, '_remote_service_owner', None) == threading.get_ident():
            return nullcontext()
        return FileLock(registry_lock_path(self.registry_file))

    @contextmanager
    def remote_service_transaction(self):
        # Enrollment already uses registry -> SQLite order. Keep that order
        # for compound publication writes, with same-thread nested helpers.
        if getattr(self, '_remote_service_owner', None) == threading.get_ident():
            yield
            return
        with LOCK:
            with self.registry_lock():
                self._remote_service_owner = threading.get_ident()
                try:
                    yield
                finally:
                    self._remote_service_owner = None

    def registry_present(self):
        return Path(self.registry_file).exists()

    def load_registry(self):
        """Load derived enrollment inventory projection.

        Missing file is corruption for allocator transport (rebuild from
        SQLite / re-enroll). The file is not policy authority.
        """
        path = Path(self.registry_file)
        if not path.exists():
            legacy = path.parent.parent / 'registry.json'
            if path.name == 'client-inventory.json' and legacy.is_file():
                path.parent.mkdir(parents=True, exist_ok=True)
                import shutil
                shutil.copy2(legacy, path)
        if not Path(self.registry_file).exists():
            raise RegistrySchemaError(
                'client inventory projection is missing (rebuild from SQLite control plane)'
            )
        try:
            state = load_json(self.registry_file)
        except (OSError, json.JSONDecodeError) as exc:
            raise RegistrySchemaError('unable to read enrollment inventory projection') from exc
        require_registry_v2(state)
        return validate_registry_invariants(state, self.cfg)

    def save_registry(self, state):
        state = dict(state)
        state['schema_version'] = REGISTRY_SCHEMA_VERSION
        require_registry_v2(state)
        validate_registry_invariants(state, self.cfg)
        try:
            from frp_frontend import assert_port_finalization_registry_preserved
            if RP is None:
                raise ValueError("SQLite authority unavailable")
            root=RP.root_from_cfg(self.cfg)
            from frp_frontend import (read_port_finalization_holds,read_port_rollback_holds,
                                      assert_port_rollback_registry_preserved)
            holds=read_port_finalization_holds(root)
            rollback=read_port_rollback_holds(root)
            previous=self.load_registry() if (any(h["state"]=="REGISTRY_RETIRING" for h in holds.values())
                or bool(rollback)) else None
            assert_port_finalization_registry_preserved(root,state,previous=previous)
            assert_port_rollback_registry_preserved(root,state,previous=previous)
        except Exception as exc:
            raise RegistrySchemaError("Port finalization quarantine registry authority unavailable: %s" % exc) from exc
        Path(self.registry_file).parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.registry_file, state)

    def commit_port_finalization_registry(self,owner,hold,original,successor):
        """Dedicated, exact CAS; no optional bypass on ordinary save_registry."""
        from frp_frontend import (NativePortRegistryRetirement,_port_finalization_holds,
            _port_release_registry_successor,_port_release_registry_projection,_port_rollback_holds)
        from frp_control_locks import fsync_dir
        if (type(owner) is not NativePortRegistryRetirement or owner.allocator is not self
                or getattr(self,"_remote_service_owner",None)!=threading.get_ident()
                or owner.plane.conn.in_transaction
                or _port_rollback_holds(owner.plane)
                or _port_finalization_holds(owner.plane).get(hold["publication_id"])!=hold
                or owner.proof(hold)!=hold["registry_retirement"]["predecessor_digest"]
                or self.load_registry()!=original
                or _port_release_registry_successor(hold,original)!=successor):
            raise RegistrySchemaError("Port registry retirement exact owner or CAS unavailable")
        live=Path(self.registry_file)
        if live.is_symlink() or not live.is_file():
            raise RegistrySchemaError("Port registry retirement live projection unavailable")
        require_registry_v2(successor)
        validate_registry_invariants(successor,self.cfg)
        # The legacy mirror can be used by load_registry after loss of the
        # live file. Retire its exact matching endpoint first; leave all
        # unrelated records as-is. Ambiguous mirror ownership fails closed.
        legacy=live.resolve().parent.parent/"registry.json"
        mirrors=[]
        if legacy!=live.resolve() and os.path.lexists(legacy):
            if legacy.is_symlink() or not legacy.is_file():
                raise RegistrySchemaError("Port registry retirement legacy projection unavailable")
            prior=load_json(legacy)
            require_registry_v2(prior)
            projected=_port_release_registry_successor(hold,prior)
            validate_registry_invariants(projected,self.cfg)
            mirrors.append((legacy,prior,projected))
        for path,before,after in [*mirrors,(live,original,successor)]:
            if load_json(path)!=before:
                raise RegistrySchemaError("Port registry retirement projection changed")
            if before!=after:
                atomic_write_json(path,after)
            if load_json(path)!=after or not fsync_dir(path.parent):
                raise RegistrySchemaError("Port registry retirement durability unconfirmed")
        if (self.load_registry()!=successor or _port_release_registry_projection(hold,successor)["state"]!="ABSENT"
                or owner.proof(hold)!=hold["registry_retirement"]["predecessor_digest"]):
            raise RegistrySchemaError("Port registry retirement readback changed")

    def commit_port_rollback_registry(self,owner,hold,original,successor):
        """Exact reserve-only CAS; never create the candidate proxy/service."""
        from frp_frontend import (NativePortRollbackReservation,_port_rollback_holds,
            _port_rollback_registry_successor,assert_port_finalization_registry_preserved)
        from frp_control_locks import fsync_dir
        sid=hold["request"]["intent"]["publication_id"]
        if (type(owner) is not NativePortRollbackReservation or owner.allocator is not self
                or getattr(self,"_remote_service_owner",None)!=threading.get_ident()
                or owner.plane.conn.in_transaction
                or _port_rollback_holds(owner.plane).get(sid)!=hold
                or self.load_registry()!=original
                or _port_rollback_registry_successor(hold,original)!=successor):
            raise RegistrySchemaError("Port rollback reservation exact owner or CAS unavailable")
        owner.assert_current(hold)
        live=Path(self.registry_file)
        if live.is_symlink() or not live.is_file():
            raise RegistrySchemaError("Port rollback live registry unavailable")
        require_registry_v2(successor)
        validate_registry_invariants(successor,self.cfg)
        assert_port_finalization_registry_preserved(owner.plane.root,successor,previous=original)
        legacy=live.resolve().parent.parent/"registry.json"
        projections=[]
        if legacy!=live.resolve() and os.path.lexists(legacy):
            if legacy.is_symlink() or not legacy.is_file():
                raise RegistrySchemaError("Port rollback legacy registry unavailable")
            prior=load_json(legacy)
            require_registry_v2(prior)
            projected=_port_rollback_registry_successor(hold,prior)
            validate_registry_invariants(projected,self.cfg)
            assert_port_finalization_registry_preserved(owner.plane.root,projected,previous=prior)
            projections.append((legacy,prior,projected))
        for path,before,after in [*projections,(live,original,successor)]:
            owner.assert_current(hold)
            if load_json(path)!=before:
                raise RegistrySchemaError("Port rollback registry projection changed")
            if before!=after:
                atomic_write_json(path,after)
            if load_json(path)!=after or not fsync_dir(path.parent):
                raise RegistrySchemaError("Port rollback registry durability unconfirmed")
        owner.assert_current(hold)
        if self.load_registry()!=successor:
            raise RegistrySchemaError("Port rollback registry readback changed")

    def commit_port_rollback_effect_registry(self,owner,hold,effect,original,successor,proof,*,reverse=False):
        """Only exact selected owner may cross the two durable registry sides."""
        from frp_frontend import (NativePortRollbackReservation,_port_rollback_holds,_rollback_effect,
            _rollback_effect_registry_views,assert_port_finalization_registry_preserved)
        from frp_control_locks import fsync_dir
        sid=hold["request"]["intent"]["publication_id"]
        if (type(owner) is not NativePortRollbackReservation or owner.allocator is not self
                or getattr(self,"_remote_service_owner",None)!=threading.get_ident()
                or owner.plane.conn.in_transaction or _port_rollback_holds(owner.plane).get(sid)!=hold
                or _rollback_effect(owner.plane,sid,hold)!=effect or self.load_registry()!=original):
            raise RegistrySchemaError("rollback registry effect exact owner or CAS unavailable")
        owner.assert_effect_current(hold,effect,proof,reverse=reverse)
        old,new,_=_rollback_effect_registry_views(hold,effect,original)
        if successor!=(old if reverse else new):
            raise RegistrySchemaError("rollback registry effect projection changed")
        live=Path(self.registry_file)
        if live.is_symlink() or not live.is_file():
            raise RegistrySchemaError("rollback registry effect live registry unavailable")
        mirror=live.resolve().parent.parent/"registry.json"
        projections=[]
        if mirror!=live.resolve() and os.path.lexists(mirror):
            if mirror.is_symlink() or not mirror.is_file():
                raise RegistrySchemaError("rollback registry effect legacy registry unavailable")
            prior=load_json(mirror)
            old,new,_=_rollback_effect_registry_views(hold,effect,prior)
            projections.append((mirror,prior,old if reverse else new))
        for path,before,after in [*projections,(live,original,successor)]:
            require_registry_v2(after)
            validate_registry_invariants(after,self.cfg)
            assert_port_finalization_registry_preserved(owner.plane.root,after,previous=before)
            owner.assert_effect_current(hold,effect,proof,reverse=reverse)
            if load_json(path)!=before:
                raise RegistrySchemaError("rollback registry effect CAS changed")
            if before!=after:
                atomic_write_json(path,after)
            if load_json(path)!=after or not fsync_dir(path.parent):
                raise RegistrySchemaError("rollback registry effect durability unconfirmed")
        owner.assert_effect_current(hold,effect,proof,reverse=reverse)
        if self.load_registry()!=successor:
            raise RegistrySchemaError("rollback registry effect readback changed")

    def used_ports(self, state):
        return used_ports_from_state(state)

    def protected_ports(self):
        protected=infrastructure_protected_ports(self.cfg)
        # The private web relay ledger is operational SQLite state, not an
        # allocator registry projection. Hold the existing registry transaction
        # while choosing/reserving a port. Do not infer free from corrupt state.
        try:
            from frp_frontend import (read_web_relay_leased_ports,relay_installed_http_port,
                                      read_port_finalization_quarantined_ports,read_port_rollback_holds)
            if RP is None:
                raise ValueError("SQLite authority unavailable")
            root=RP.root_from_cfg(self.cfg)
            # Read current pool authority even if the allocator's in-memory
            # config snapshot predates a canonical config rename.
            from frp_server_config import load_config
            path=Path(root or '/')/'etc/drlink/config.json'
            try:
                current=load_config(path)
                protected.update(INFRA.web_relay_port_pool(current))
                selected=relay_installed_http_port(current)
                if selected is not None:
                    protected.add(selected)
            except FileNotFoundError:
                # Retain in-memory protected ports and still verify the DB.
                current=None
            protected.update(read_web_relay_leased_ports(root))
            protected.update(read_port_finalization_quarantined_ports(root))
            protected.update(h["claim"]["public_port"] for h in read_port_rollback_holds(root).values())
        except Exception as exc:
            raise RegistrySchemaError("Private web relay port inventory unavailable") from exc
        return protected

    def allocate_port(self, used, *, start=None, end=None):
        protected = self.protected_ports()
        start = int(self.cfg['port_start'] if start is None else start)
        end = int(self.cfg['port_end'] if end is None else end)
        for port in range(start, end + 1):
            if port in used or port in protected:
                continue
            if not port_is_available(port):
                continue
            return port
        raise PortRangeExhausted('No available FRP service ports')

    def pool_port_range(self, pool_class):
        """Return (start, end) for normal FRP services or Fixed TCP Remote Services."""
        if str(pool_class or '').strip().lower() == 'fixed-tcp':
            if INFRA is not None:
                return INFRA.tcp_relay_port_range(self.cfg)
            return 6200, 6299
        return int(self.cfg['port_start']), int(self.cfg['port_end'])

    def reserve_remote_service_endpoint(
        self,
        machine_id,
        service_name,
        pool_class,
        *,
        local_ip='127.0.0.1',
        local_port=22,
        preserve_port=None,
        proxy_id=None,
        extra_used=None,
        enabled=True,
        require_exact_port=False,
    ):
        """Authoritatively allocate/reserve a Remote Service endpoint in the registry.

        Uses the same used_ports / protected_ports / port_is_available path as
        enrollment allocation. Projects the reservation onto the client service map.
        """
        from drlink_v24_runtime import remote_service_proxy_id

        sid = proxy_id or remote_service_proxy_id(service_name)
        pool = 'fixed-tcp' if str(pool_class or '').strip().lower() == 'fixed-tcp' else 'normal'
        with self.remote_service_transaction():
            state = self.load_registry()
            clients = state.setdefault('clients', {})
            client = clients.get(machine_id)
            if not isinstance(client, dict):
                raise RegistrySchemaError('unknown client identity for endpoint reservation')
            if not isinstance(client.get('services'), dict):
                client['services'] = {}
            services = client['services']
            used = self.used_ports(state)
            if extra_used:
                for item in extra_used:
                    port = coerce_port(item)
                    if port is not None:
                        used.add(port)
            # Ports held only in reserved[] remain blocked.
            for item in state.get('reserved') or []:
                port = coerce_port(item)
                if port is not None:
                    used.add(port)

            previous = services.get(sid) if isinstance(services.get(sid), dict) else {}
            displaced_port = None
            remote_port = coerce_port(preserve_port)
            if remote_port is None:
                remote_port = coerce_port(previous.get('remote_port'))
            start, end = self.pool_port_range(pool)
            if remote_port is not None:
                # Reuse only when still free or already owned by this proxy id.
                owner = None
                for mid, other in (state.get('clients') or {}).items():
                    for osid, svc in ((other.get('services') or {}).items()):
                        if coerce_port((svc or {}).get('remote_port')) == remote_port:
                            owner = (mid, osid)
                            break
                    if owner:
                        break
                if owner and owner != (machine_id, sid):
                    # First v2.4 edit of an enrolled service changes its engine
                    # proxy key (ssh -> rs-ssh), not its public endpoint. Adopt
                    # only the same authenticated client's same named legacy
                    # service, inside this registry transaction. Other services
                    # and other clients retain exclusive ownership.
                    legacy_id = owner[1]
                    legacy = services.get(legacy_id)
                    if (
                        owner[0] == machine_id
                        and str(legacy_id).casefold() == str(service_name).casefold()
                        and isinstance(legacy, dict)
                        and not legacy.get('v24_remote_service')
                        and (
                            sid not in services
                            or (
                                sid == remote_service_proxy_id(service_name)
                                and previous.get('v24_remote_service') is True
                                and previous.get('enabled') is False
                                and str(previous.get('name') or '').casefold()
                                == str(service_name).casefold()
                            )
                        )
                        and start <= remote_port <= end
                        and remote_port not in self.protected_ports()
                    ):
                        # Recovery can leave an older disabled projection beside
                        # the current legacy reservation. The explicit Server
                        # port wins over that same-service inactive projection.
                        displaced_port = coerce_port(previous.get('remote_port'))
                        services.pop(legacy_id)
                        owner = (machine_id, sid)
                    else:
                        remote_port = None
                elif remote_port in self.protected_ports():
                    remote_port = None
                elif remote_port < start or remote_port > end:
                    remote_port = None
                elif remote_port in used and owner != (machine_id, sid):
                    remote_port = None
                elif owner != (machine_id, sid) and not port_is_available(remote_port):
                    remote_port = None
            if require_exact_port and (coerce_port(preserve_port) is None or remote_port != coerce_port(preserve_port)):
                # All edits so far are in the in-memory registry. Fail before
                # saving or allocating a substitute endpoint.
                raise RegistrySchemaError("Exact endpoint restoration unavailable")
            if remote_port is None:
                # Exclude our previous port from "used" so allocate can reclaim it.
                prev_port = coerce_port(previous.get('remote_port'))
                alloc_used = set(used)
                if prev_port is not None:
                    alloc_used.discard(prev_port)
                remote_port = self.allocate_port(alloc_used, start=start, end=end)
                used.add(remote_port)

            stored = {
                'name': str(service_name),
                'protocol': 'tcp',
                'local_ip': str(local_ip or '127.0.0.1'),
                'local_port': int(local_port),
                'remote_port': int(remote_port),
                'preset': 'custom',
                'enabled': bool(enabled),
                'v24_remote_service': True,
                'pool_class': pool,
            }
            services[sid] = stored
            # Keep reserved[] in sync for bookkeeping consumers.
            reserved = list(state.get('reserved') or [])
            if displaced_port is not None and displaced_port != int(remote_port):
                still_owned = any(
                    coerce_port((record or {}).get('remote_port')) == displaced_port
                    for other in clients.values()
                    for record in (other.get('services') or {}).values()
                )
                if not still_owned:
                    reserved = [item for item in reserved
                                if coerce_port(item) != displaced_port]
                    state['reserved'] = reserved
            if int(remote_port) not in [coerce_port(x) for x in reserved]:
                reserved.append(int(remote_port))
                state['reserved'] = reserved
            self.save_registry(state)
            # Mirror legacy registry.json when the live inventory path differs.
            try:
                live = Path(self.registry_file).resolve()
                legacy = live.parent.parent / 'registry.json'
                if legacy != live and legacy.parent.is_dir():
                    atomic_write_json(str(legacy), state)
            except OSError:
                pass
            return {
                'proxy_id': sid,
                'remote_port': int(remote_port),
                'pool_class': pool,
            }

    def release_remote_service_endpoint(self, machine_id, service_name, *, proxy_id=None):
        """Release a v2.4 Remote Service endpoint from the authoritative registry."""
        from drlink_v24_runtime import remote_service_proxy_id

        sid = proxy_id or remote_service_proxy_id(service_name)
        with self.remote_service_transaction():
            state = self.load_registry()
            clients = state.setdefault('clients', {})
            client = clients.get(machine_id)
            if not isinstance(client, dict):
                return {'released_port': None, 'proxy_id': sid}
            services = client.get('services') or {}
            if not isinstance(services, dict):
                return {'released_port': None, 'proxy_id': sid}
            prev = services.pop(sid, None)
            released = coerce_port((prev or {}).get('remote_port')) if isinstance(prev, dict) else None
            # Drop from reserved[] only when no other owner still uses the port.
            if released is not None:
                still_used = False
                for other in (state.get('clients') or {}).values():
                    for svc in ((other.get('services') or {}).values()):
                        if coerce_port((svc or {}).get('remote_port')) == released:
                            still_used = True
                            break
                    if still_used:
                        break
                if not still_used:
                    reserved = []
                    for item in state.get('reserved') or []:
                        if coerce_port(item) != released:
                            reserved.append(item)
                    state['reserved'] = reserved
            client['services'] = services
            self.save_registry(state)
            try:
                live = Path(self.registry_file).resolve()
                legacy = live.parent.parent / 'registry.json'
                if legacy != live and legacy.parent.is_dir():
                    atomic_write_json(str(legacy), state)
            except OSError:
                pass
            return {'released_port': released, 'proxy_id': sid}

    def enrollment_path(self, enrollment_id):
        if not enrollment_id or any(c not in '0123456789abcdef' for c in enrollment_id.lower()):
            return None
        return self.enrollments_dir / f'{enrollment_id.lower()}.json'

    def load_enrollment(self, enrollment_id):
        path = self.enrollment_path(enrollment_id)
        if path is None or not path.exists():
            return None, path
        return load_json(path), path

    def save_enrollment(self, path, record):
        atomic_write_json(path, record)

    def bootstrap_path(self, ticket_id):
        return bootstrap_file_path(self.bootstrap_dir, ticket_id)

    def load_bootstrap(self, ticket_id):
        path = self.bootstrap_path(ticket_id)
        if path is None or not path.exists():
            return None, path
        try:
            return load_json(path), path
        except (OSError, json.JSONDecodeError):
            return None, path

    def save_bootstrap(self, path, record):
        atomic_write_json(path, record, mode=0o600)

    def enrollment_transaction_path(self, enrollment_id):
        """Return the bounded journal path for one enrollment credential."""
        directory = self.enrollments_dir / '.transactions'
        directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(directory), 0o700)
        except OSError as exc:
            _note_best_effort_failure('enrollment journal directory permission', exc)
        digest = hashlib.sha256(str(enrollment_id).encode('utf-8')).hexdigest()
        return directory / (digest + '.json')

    def write_enrollment_transaction(self, path, journal):
        atomic_write_json(path, journal, mode=0o600)
        try:
            os.chmod(str(path), 0o600)
        except OSError as exc:
            _note_best_effort_failure('enrollment journal permission', exc)

    def enrollment_control_plane_client_exists(self, machine_id):
        if RP is None:
            return None
        plane = None
        try:
            plane = RP.open_plane(self.cfg)
            return plane.conn.execute(
                'SELECT 1 FROM clients WHERE id=?', (str(machine_id),)
            ).fetchone() is not None
        except Exception:
            return None
        finally:
            if plane is not None:
                _close_control_plane(plane, 'enrollment client lookup')

    def recover_initial_enrollment_transaction(self, machine_id, enrollment_id):
        """Reconcile a journaled initial enrollment without guessing authority.

        A matching registry and canonical SQLite projection can finish the
        enrollment record/ticket commit. If SQLite never acquired a client and
        the registry still exactly matches the journaled intent, the registry
        half may be rolled back. Any later or ambiguous state remains blocked.
        """
        path = self.enrollment_transaction_path(enrollment_id)
        if not path.exists():
            return None
        try:
            if path.stat().st_size > 32768:
                raise ValueError('journal exceeds size limit')
            journal = load_json(path)
            if (not isinstance(journal, dict)
                    or journal.get('schema_version') != 1
                    or type(journal.get('schema_version')) is not int
                    or journal.get('machine_id') != str(machine_id)
                    or journal.get('enrollment_id') != str(enrollment_id)
                    or journal.get('phase') not in (
                        'prepared', 'registry_committed', 'sqlite_committed',
                        'record_committed', 'ticket_consumed')):
                raise ValueError('unsupported or mismatched journal')
            services_sha256 = journal.get('services_sha256')
            if not isinstance(services_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', services_sha256):
                raise ValueError('invalid service digest')
            request_sha256 = journal.get('request_sha256')
            if not isinstance(request_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', request_sha256):
                raise ValueError('invalid request digest')
        except Exception as exc:
            return 'RECOVERY_REQUIRED: preserve initial enrollment journal (%s)' % exc

        state = self.load_registry()
        client = (state.get('clients') or {}).get(machine_id)
        registry_matches = (
            isinstance(client, dict)
            and hashlib.sha256(canonical_json(client.get('services') or {}).encode('utf-8')).hexdigest()
            == services_sha256
        )
        sqlite_matches = False
        if registry_matches:
            try:
                verify_sqlite_apply_authority(self.cfg, machine_id, client.get('services') or {})
                sqlite_matches = self.enrollment_control_plane_client_exists(machine_id) is True
            except Exception:
                sqlite_matches = False

        record, record_path = self.load_enrollment(enrollment_id)
        if record is None or record_path is None:
            return 'RECOVERY_REQUIRED: enrollment record is missing; preserve the journal'
        if record.get('bound_machine_id') not in (None, machine_id):
            return 'RECOVERY_REQUIRED: enrollment record is bound elsewhere; preserve the journal'

        if registry_matches and sqlite_matches:
            record['bound_machine_id'] = machine_id
            record['used_at'] = record.get('used_at') or journal.get('committed_at') or utc_now_iso()
            record['last_used_at'] = record.get('last_used_at') or record['used_at']
            operation_id = journal.get('operation_id')
            if operation_id:
                record['operation_id'] = operation_id
            else:
                record.pop('operation_id', None)
            try:
                self.save_enrollment(record_path, record)
                self.write_enrollment_transaction(path, dict(journal, phase='record_committed'))
                if not self.complete_bootstrap_for_enrollment(enrollment_id, machine_id):
                    return 'RECOVERY_REQUIRED: bootstrap ticket completion failed; preserve the journal'
                self.write_enrollment_transaction(path, dict(journal, phase='ticket_consumed'))
                unlink_quiet(path)
                return {'recovered': True, 'request_sha256': request_sha256}
            except Exception:
                return 'RECOVERY_REQUIRED: could not complete enrollment record/ticket; preserve the journal'

        sqlite_exists = self.enrollment_control_plane_client_exists(machine_id)
        if not registry_matches and client is None and sqlite_exists is False:
            # The operation stopped before either durable client projection.
            unlink_quiet(path)
            return False
        if (registry_matches and not sqlite_matches and sqlite_exists is False
                and journal.get('sqlite_prior_client') is False):
            # SQLite's transaction did not commit. Remove only the exact
            # journal-owned registry generation; never overwrite newer state.
            state.setdefault('clients', {}).pop(machine_id, None)
            self.save_registry(state)
            unlink_quiet(path)
            return False
        return 'RECOVERY_REQUIRED: registry and SQLite do not prove one enrollment generation; preserve the journal'

    def cleanup_expired_bootstrap_tickets(
        self, now=None, keep_id=None, force=False, already_locked=False
    ):
        cleanup_expired_bootstrap_tickets(
            self.bootstrap_dir,
            now,
            keep_id=keep_id,
            cfg=self.cfg,
            force=force,
            already_locked=already_locked,
        )

    def issue_bootstrap_ticket(self, services, ttl, note='', label='', *, batch_id='', requested_count=1, entry_platform=None, entry_proxy=''):
        ensure_secret_dir(self.bootstrap_dir, 0o700)
        return issue_bootstrap_ticket(
            self.enrollments_dir,
            self.bootstrap_dir,
            services,
            ttl,
            note,
            label=label,
            cfg=self.cfg,
            batch_id=batch_id,
            requested_count=requested_count,
            entry_platform=entry_platform,
            entry_proxy=entry_proxy,
        )

    def issue_bootstrap_ticket_batch(self, rows, ttl, *, batch_id=None, entry_platform=None):
        ensure_secret_dir(self.bootstrap_dir, 0o700)
        return issue_bootstrap_ticket_batch(
            self.enrollments_dir,
            self.bootstrap_dir,
            rows,
            ttl,
            cfg=self.cfg,
            batch_id=batch_id,
            entry_platform=entry_platform,
        )

    def count_active_unused_bootstrap_tickets(self, now=None):
        return count_active_unused_bootstrap_tickets(self.bootstrap_dir, now=now)

    def max_issuable_zero_touch_tickets(self, now=None):
        return max_issuable_zero_touch_tickets(self.bootstrap_dir, now=now)

    def revoke_bootstrap_tickets_by_batch(self, batch_id):
        return revoke_bootstrap_tickets_by_batch(self.bootstrap_dir, batch_id)

    def _invalid_ticket_response(self):
        return 403, api_error('bootstrap ticket is invalid', 'BOOTSTRAP_TICKET_INVALID')

    def entry_rate_limited(self, source, now=None):
        # Bound both per-peer and aggregate work, including unsuccessful GETs.
        # A fixed-size window cannot accumulate unbounded attacker state.
        window = int((time.monotonic() if now is None else now) // 60)
        with self._entry_rate_lock:
            if window != self._entry_rate_window:
                self._entry_rate_window = window
                self._entry_rate_total = 0
                self._entry_rate_sources.clear()
            if self._entry_rate_total >= 600:
                return True
            key = str(source or 'unknown')
            hits = self._entry_rate_sources.get(key, 0)
            if hits >= 60:
                return True
            self._entry_rate_sources[key] = hits + 1
            self._entry_rate_total += 1
            return False

    def _entry_active_ticket(self, locator, *, allow_completed=False):
        idx = resolve_entry_locator(self.bootstrap_dir, '/' + locator)
        if not idx:
            return None, None
        record, path = self.load_bootstrap(idx['ticket_id'])
        if (not isinstance(record, dict) or record.get('revoked_at') or
                (record.get('completed_at') and not allow_completed) or
                type(record.get('expires_at')) is not int or record['expires_at'] <= int(time.time())):
            return None, None
        approval = record.get('entry_approval')
        if (not isinstance(approval, dict) or approval.get('authorization') != 'first-claim' or
                approval.get('platform') != idx['platform'] or
                record.get('expires_at') != idx['expires_at'] or
                record.get('entry_locator_hash') != hashlib.sha256(locator.encode('ascii')).hexdigest()):
            return None, None
        return record, path

    def _entry_claim_identity(self, action, payload):
        if not isinstance(payload, dict):
            raise ValueError('invalid claim')
        if set(payload) != {'locator', 'machine_id', 'hostname', 'public_key',
                            'nonce', 'timestamp', 'signature'}:
            raise ValueError('invalid claim fields')
        if not ZT.is_bootstrap_locator(payload['locator']):
            raise ValueError('invalid locator')
        if type(payload['timestamp']) is not int or abs(int(time.time()) - payload['timestamp']) > MAX_CLOCK_SKEW:
            raise ValueError('invalid claim timestamp')
        if not isinstance(payload['nonce'], str) or not NONCE_RE.fullmatch(payload['nonce']):
            raise ValueError('invalid claim nonce')
        if not isinstance(payload['signature'], str) or len(payload['signature']) > 256:
            raise ValueError('invalid claim signature')
        machine = MID.validate_machine_id(payload['machine_id'], required=True)
        hostname = CREG.validate_hostname(payload['hostname'])
        if machine != payload['machine_id'] or hostname != payload['hostname']:
            raise ValueError('noncanonical identity')
        if not isinstance(payload['public_key'], str) or len(payload['public_key']) > 2048:
            raise ValueError('invalid public key')
        pem = MGMT.canonicalize_pubkey_pem(payload['public_key'])
        if not MGMT.verify_signature(pem, ZT.entry_claim_message(action, payload), payload['signature']):
            raise ValueError('invalid claim proof')
        return machine, hostname, pem, MGMT.pubkey_fingerprint(pem)

    def request_entry_registration(self, payload):
        """Bind an issued one-time enrollment to the first signed Agent claim."""
        try:
            machine, hostname, pem, fingerprint = self._entry_claim_identity('request', payload)
            with LOCK:
                with self.registry_lock():
                    record, path = self._entry_active_ticket(payload['locator'])
                    if record is None:
                        return self._invalid_ticket_response()
                    approval = record['entry_approval']
                    candidates = approval.get('candidates')
                    if not isinstance(candidates, dict):
                        return self._invalid_ticket_response()
                    enrollment, _ = self.load_enrollment(record.get('enrollment_id'))
                    if (not isinstance(enrollment, dict) or enrollment.get('entry_ticket_id') != record.get('id') or
                            enrollment.get('revoked_at') or enrollment.get('used_at') or
                            type(enrollment.get('expires_at')) is not int or enrollment['expires_at'] <= int(time.time())):
                        return self._invalid_ticket_response()
                    registered = self.load_registry().get('clients', {}).get(machine)
                    if registered and (registered.get('mgmt_status') == 'revoked' or
                                       registered.get('mgmt_fingerprint') != fingerprint):
                        return self._invalid_ticket_response()
                    approved = approval.get('approved')
                    if approved is not None and (not isinstance(approved, dict) or
                            approved.get('fingerprint') != fingerprint or
                            approved.get('machine_id') != machine):
                        return self._invalid_ticket_response()
                    existing = candidates.get(fingerprint)
                    if existing is not None:
                        if (not isinstance(existing, dict) or existing.get('machine_id') != machine or
                                existing.get('public_key') != pem):
                            return self._invalid_ticket_response()
                    else:
                        if candidates:
                            return self._invalid_ticket_response()
                        existing = {'machine_id': machine, 'hostname': hostname, 'public_key': pem,
                                    'challenge': secrets.token_hex(32)}
                        candidates[fingerprint] = existing
                    challenge = existing.get('challenge')
                    if not isinstance(challenge, str) or not NONCE_RE.fullmatch(challenge):
                        return self._invalid_ticket_response()
                    if approved is None:
                        approved = {'machine_id': machine, 'fingerprint': fingerprint}
                        approval['approved'] = approved
                        approval['candidates'] = {fingerprint: existing}
                    self.save_bootstrap(path, record)
                    return 200, {'status': 'approved',
                                 'fingerprint': fingerprint, 'challenge': challenge}
        except (ValueError, TypeError, KeyError, RuntimeError):
            return self._invalid_ticket_response()
        except OSError:
            return 500, api_error('registration state unavailable', 'SERVER_MUTATION_FAILED')

    def redeem_entry_registration(self, payload):
        """Release the scoped Enrollment Code only after approval + fresh proof."""
        try:
            machine, _hostname, pem, fingerprint = self._entry_claim_identity('redeem', payload)
            with LOCK:
                with self.registry_lock():
                    record, path = self._entry_active_ticket(payload['locator'])
                    if record is None:
                        return self._invalid_ticket_response()
                    approval = record['entry_approval']
                    if approval.get('approved') != {'machine_id': machine, 'fingerprint': fingerprint}:
                        return self._invalid_ticket_response()
                    candidate = approval.get('candidates', {}).get(fingerprint)
                    if (not isinstance(candidate, dict) or candidate.get('public_key') != pem or
                            candidate.get('machine_id') != machine or
                            candidate.get('challenge') != payload['nonce'] or
                            record.get('bound_machine_id') not in (None, '', machine)):
                        return self._invalid_ticket_response()
                    eid = record.get('enrollment_id')
                    enrollment, _ = self.load_enrollment(eid)
                    if (not isinstance(enrollment, dict) or enrollment.get('entry_ticket_id') != record.get('id') or
                            enrollment.get('revoked_at') or enrollment.get('used_at') or
                            type(enrollment.get('expires_at')) is not int or enrollment['expires_at'] <= int(time.time())):
                        return self._invalid_ticket_response()
                    if not re.fullmatch(r'[0-9a-f]{64}', str(enrollment.get('secret') or '')):
                        return self._invalid_ticket_response()
                    services = normalize_services(record.get('services'))
                    candidate['challenge'] = secrets.token_hex(32)
                    record['bound_machine_id'] = machine
                    self.save_bootstrap(path, record)
                    return 200, {'enrollment_code': eid + '.' + enrollment['secret'],
                                 'services': services, 'note': str(record.get('note') or '')}
        except (ValueError, TypeError, KeyError, RuntimeError, AttributeError):
            return self._invalid_ticket_response()
        except OSError:
            return 500, api_error('registration state unavailable', 'SERVER_MUTATION_FAILED')

    def _entry_enrollment_proof(self, record, payload, timestamp, body, headers):
        if 'entry_ticket_id' not in record:
            return True
        ticket, _ = self.load_bootstrap(record.get('entry_ticket_id'))
        try:
            if (not isinstance(ticket, dict) or ticket.get('revoked_at') or
                    ticket.get('enrollment_id') != record.get('id') or
                    ticket.get('bound_machine_id') != payload.get('machine_id') or
                    type(ticket.get('expires_at')) is not int or ticket['expires_at'] <= int(time.time())):
                return False
            approved = ticket['entry_approval']['approved']
            pem = MGMT.canonicalize_pubkey_pem(payload['mgmt_pubkey'])
            fingerprint = MGMT.pubkey_fingerprint(pem)
            if approved != {'machine_id': payload.get('machine_id'), 'fingerprint': fingerprint}:
                return False
            proof = headers.get('X-Entry-Key-Proof', '')
            if not isinstance(proof, str) or not proof or len(proof) > 256:
                return False
            return MGMT.verify_signature(pem, ZT.entry_enroll_message(record['id'], timestamp, body), proof)
        except Exception:
            return False

    def short_url_bootstrap_available(self, raw_ticket):
        """Return True only for a short handle when GET /i/<handle> is valid.

        Read-only: never binds machine ID, never sets completed_at, never
        mutates enrollment/bootstrap records.
        """
        if ZT is None or not ZT.COMPACT_CREDENTIAL_RE.fullmatch(str(raw_ticket or '')):
            return False
        _ticket_id, record, _path, matched = load_presented_bootstrap(
            self.bootstrap_dir,
            raw_ticket if isinstance(raw_ticket, str) else '',
            self.load_bootstrap,
        )
        if not matched or not isinstance(record, dict):
            return False
        now = int(time.time())
        try:
            expires_at = int(record.get('expires_at', 0))
        except (TypeError, ValueError):
            expires_at = 0
        if now > expires_at:
            return False
        if record.get('revoked_at') or record.get('completed_at') or 'entry_approval' in record:
            return False
        return True

    def _credential_for_stage1(self, presented):
        """Internal bt1 embedded in a served stage-1 script.

        The short handle resolves only a valid wrapped internal bt1.
        Legacy plaintext/raw-ticket short-URL compatibility is not supported.
        """
        if ZT is None or not ZT.COMPACT_CREDENTIAL_RE.fullmatch(str(presented or '')):
            return None
        _ticket_id, record, _path, matched = load_presented_bootstrap(
            self.bootstrap_dir,
            presented if isinstance(presented, str) else '',
            self.load_bootstrap,
        )
        if not matched or not isinstance(record, dict):
            return None
        if 'entry_approval' in record or not isinstance(record.get('bt1_wrapped'), dict):
            return None
        raw = unwrap_bootstrap_ticket(
            record['bt1_wrapped'],
            bootstrap_wrap_secret(
                {'token_file': getattr(self, 'token_file', '')},
                self.bootstrap_dir,
                create=False,
            ),
        )
        return raw if bootstrap_wrap_matches_record(raw, record) else None

    def build_short_url_script(self, raw_ticket, platform='linux'):
        """Build the generic short-URL bootstrap script, or None on failure."""
        if ZT is None or PKI is None:
            return None
        credential = self._credential_for_stage1(raw_ticket)
        if not credential:
            return None
        if platform == 'windows':
            frozen = self._frozen_windows_stage1(raw_ticket, credential)
            if frozen is not False:
                return frozen
        return self._render_bootstrap_script(platform, credential)

    def build_entry_script(self, locator):
        if ZT is None or not ZT.is_bootstrap_locator(locator):
            return None
        record, _path = self._entry_active_ticket(locator, allow_completed=True)
        if record is None:
            return None
        approval = record['entry_approval']
        return self._render_bootstrap_script(
            approval['platform'], None, entry_locator=locator,
            customer_proxy=approval.get('customer_proxy') or '')

    def _render_bootstrap_script(self, platform, credential, *, entry_locator=None, customer_proxy=''):
        self.reload_cfg_if_changed()
        allocator = str(self.cfg.get('allocator_public_url') or '').strip()
        try:
            installer = QA.agent_installer_url(allocator, platform) if QA else ''
        except Exception:
            return None
        if not installer or QA.is_forbidden_public_installer_url(installer):
            return None
        ca_path = str(self.cfg.get('tls_ca_cert') or '').strip()
        if not allocator.lower().startswith('https://'):
            return None
        if not installer.lower().startswith('https://'):
            return None
        if not ca_path or not Path(ca_path).is_file():
            return None
        try:
            ca_fp = PKI.fingerprint_from_cert_file(ca_path)
        except Exception:
            return None
        if not ca_fp:
            return None
        try:
            entry_kwargs = ({'entry_locator': entry_locator,
                             'ca_pem': Path(ca_path).read_text(encoding='ascii')}
                            if entry_locator is not None else {})
            if platform == 'windows':
                return ZT.render_short_url_windows_bootstrap_script(
                    allocator, ca_fp, credential, installer,
                    customer_proxy=customer_proxy, **entry_kwargs
                )
            provenance = None
            # Public DNS aliases can differ from the allocator's pinned-IP
            # origin. Carry the locally verified candidate identity in stage 1
            # instead of falling back to the installer's older embedded HEAD.
            if urlparse(installer).path == '/artifacts/agent/bootstrap-client.sh':
                if QA is None:
                    return None
                artifact_root = QA.installed_root()
                try:
                    artifact = QA.lookup_installed(artifact_root, 'agent-installer', 'linux', 'any')
                    manifest = QA.load_manifest(artifact_root)
                    if manifest.get('qualification_status') != 'PASS':
                        return None
                    provenance = {**manifest, 'sha256': artifact['sha256']}
                    if artifact.get('source_head') != manifest.get('source_head'):
                        return None
                except QA.ArtifactError:
                    return None
            return ZT.render_short_url_bootstrap_script(
                allocator, ca_fp, credential, installer,
                qualified_provenance=provenance, customer_proxy=customer_proxy,
                **entry_kwargs,
            )
        except (ValueError, OSError):
            return None

    def _frozen_windows_stage1(self, raw_ticket, credential):
        """Replay a frozen Windows stage-1 script.

        Returns the verified script, None to fail closed, or False when the
        record has no frozen renderer and the dynamic path may be used.
        The script embeds the recovered internal bt1, not the short handle.
        """
        _ticket_id, record, _path, matched = load_presented_bootstrap(
            self.bootstrap_dir,
            raw_ticket if isinstance(raw_ticket, str) else '',
            self.load_bootstrap,
        )
        if not matched or not isinstance(record, dict):
            return None
        renderer = record.get('windows_renderer')
        if not isinstance(renderer, dict):
            return False
        try:
            version = int(renderer.get('version') or 0)
        except (TypeError, ValueError):
            return None
        if version != 1 or ZT is None or not credential:
            return None
        try:
            script = ZT.render_short_url_windows_bootstrap_script(
                str(renderer.get('allocator_url') or ''),
                str(renderer.get('allocator_ca_sha256') or ''),
                credential,
                str(renderer.get('installer_url') or ''),
            )
        except ValueError:
            return None
        digest = hashlib.sha256(script.encode('utf-8')).hexdigest()
        stored = str(renderer.get('stage1_sha256') or '')
        if len(stored) != 64 or not hmac.compare_digest(digest, stored.lower()):
            return None
        return script

    def open_bootstrap_install_grant(self, body, *, peer_host, plane):
        """Issue pre-Python installer authority from one live Zero-Touch ticket.

        The ticket is checked and bound to this machine but not consumed. The
        grant scope comes only from Server configuration for the selected OS
        family; caller-provided repositories are deliberately ignored.
        """
        if INSTALL_GRANT is None or MGMT_SYNC is None:
            return 503, api_error('installation grants are unavailable', 'SERVER_MUTATION_FAILED')
        try:
            payload = json.loads(body.decode('utf-8'))
            if not isinstance(payload, dict):
                raise ValueError('invalid JSON')
            presented = str(payload.get('ticket') or '')
            parsed = parse_bootstrap_ticket(presented)
            if not parsed:
                return self._invalid_ticket_response()
            raw_machine_id = str(payload.get('machine_id') or '').strip()
            if MID is not None:
                machine_id = MID.validate_machine_id(raw_machine_id, required=True)
            else:
                machine_id = raw_machine_id
                if (not machine_id or len(machine_id) > MACHINE_ID_MAX_LEN or
                        any(c in machine_id for c in '\r\n/\\')):
                    raise ValueError('invalid machine_id')
            family = str(payload.get('os_family') or '').strip().lower()
            configured = self.cfg.get('install_repository_allowlist')
            allowlist = (configured if isinstance(configured, dict)
                         else MGMT_SYNC.DEFAULT_INSTALL_REPOSITORIES)
            repositories = allowlist.get(family) if family else None
            if not isinstance(repositories, (list, tuple)) or not repositories:
                return 400, api_error('Server has no repository scope for this OS family',
                                      'AUTH_FAILED')
            repositories = [
                '%s:%d' % item for item in INSTALL_GRANT._validate_repositories(repositories)
            ]
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return 400, api_error(str(exc) or 'invalid installation grant request', 'AUTH_FAILED')

        ticket_id, ticket_secret = parsed
        now = int(time.time())
        holder_id = 'bootstrap:' + hashlib.sha256(
            (ticket_id + ':' + machine_id).encode('utf-8')
        ).hexdigest()
        try:
            with LOCK:
                with self.registry_lock():
                    self.cleanup_expired_bootstrap_tickets(
                        keep_id=ticket_id, force=True, already_locked=True
                    )
                    record, path = self.load_bootstrap(ticket_id)
                    if not bootstrap_wrap_matches_record(
                            'bt1.%s.%s' % (ticket_id, ticket_secret), record):
                        return self._invalid_ticket_response()
                    if 'entry_approval' in record or not isinstance(record.get('bt1_wrapped'), dict):
                        return self._invalid_ticket_response()
                    if record.get('revoked_at'):
                        return 403, api_error('bootstrap ticket has been revoked',
                                              'BOOTSTRAP_TICKET_REVOKED')
                    if record.get('completed_at'):
                        return 409, api_error('bootstrap ticket has already completed enrollment',
                                              'BOOTSTRAP_TICKET_USED')
                    try:
                        ticket_expires = int(record.get('expires_at') or 0)
                    except (TypeError, ValueError):
                        ticket_expires = 0
                    if now > ticket_expires:
                        return 410, api_error('bootstrap ticket has expired',
                                              'BOOTSTRAP_TICKET_EXPIRED')
                    bound = str(record.get('bound_machine_id') or '')
                    if bound and bound != machine_id:
                        return 409, api_error('bootstrap ticket is bound to another machine',
                                              'BOOTSTRAP_TICKET_BOUND')
                    enrollment_id = str(record.get('enrollment_id') or '')
                    enrollment, _enrollment_path = self.load_enrollment(enrollment_id)
                    if not isinstance(enrollment, dict):
                        return self._invalid_ticket_response()
                    try:
                        enrollment_expires = int(enrollment.get('expires_at') or 0)
                    except (TypeError, ValueError):
                        enrollment_expires = 0
                    if (enrollment.get('revoked_at') or enrollment.get('used_at') or
                            now > enrollment_expires):
                        return 410, api_error('enrollment authority has expired or been revoked',
                                              'BOOTSTRAP_TICKET_EXPIRED')
                    enrollment_bound = str(enrollment.get('bound_machine_id') or '')
                    if enrollment_bound and enrollment_bound != machine_id:
                        return 409, api_error('enrollment authority is bound to another machine',
                                              'BOOTSTRAP_TICKET_BOUND')
                    if not bound:
                        record['bound_machine_id'] = machine_id
                        self.save_bootstrap(path, record)
                    store = INSTALL_GRANT.store_path_for(plane)
                    INSTALL_GRANT.purge_expired_grants(plane=plane, store_path=store, now=now)
                    grant = INSTALL_GRANT.open_grant(
                        holder_kind='enrollment', holder_id=holder_id,
                        source_ip=str(peer_host or ''), repositories=repositories,
                        lifetime_sec=900, plane=plane, store_path=store, now=now,
                    )
                    record['install_grant_holder_id'] = holder_id
                    try:
                        self.save_bootstrap(path, record)
                    except OSError:
                        INSTALL_GRANT.close_grant(
                            grant['id'], plane=plane, store_path=store, now=now,
                        )
                        raise
                    return 200, {
                        'grant_id': grant['id'],
                        'session_secret': grant['session_secret'],
                        'expires_at': int(grant['expires_at']),
                        'lifetime_sec': int(grant['lifetime_sec']),
                        'repositories': list(grant['repositories']),
                        'proxy': MGMT_SYNC._install_grant_proxy_endpoint(self.cfg),
                    }
        except INSTALL_GRANT.GrantBusyError:
            return 503, api_error('installation grant store is temporarily busy', 'SERVER_BUSY')
        except (INSTALL_GRANT.GrantError, OSError, RegistrySchemaError, ValueError) as exc:
            return 500, api_error(str(exc) or 'installation grant could not be opened',
                                  'SERVER_MUTATION_FAILED')

    def redeem_bootstrap(self, body):
        """Bind a bootstrap ticket to the first machine and return enrollment data."""
        try:
            payload = json.loads(body.decode())
        except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
            return 400, api_error('invalid JSON', 'ZERO_TOUCH_INPUT_INVALID')
        if not isinstance(payload, dict):
            return 400, api_error('invalid JSON', 'ZERO_TOUCH_INPUT_INVALID')

        raw_ticket = payload.get('ticket')
        if raw_ticket is None:
            raw_ticket = payload.get('bootstrap_ticket')
        presented = raw_ticket if isinstance(raw_ticket, str) else ''
        machine_id = str(payload.get('machine_id', '') or '').strip()
        hostname = str(payload.get('hostname', '') or '').strip()
        if MID is not None:
            try:
                machine_id = MID.validate_machine_id(machine_id, required=True)
            except MID.MachineIdError as exc:
                code = 'ZERO_TOUCH_INPUT_INVALID'
                return 400, api_error(str(exc), code)
        else:
            if not machine_id:
                return 400, api_error('machine_id is required', 'ZERO_TOUCH_INPUT_INVALID')
            if len(machine_id) > MACHINE_ID_MAX_LEN or any(c in machine_id for c in '\r\n/\\'):
                return 400, api_error('invalid machine_id', 'ZERO_TOUCH_INPUT_INVALID')
        try:
            hostname = CREG.validate_hostname(hostname)
        except ValueError:
            return 400, api_error('invalid hostname', 'ZERO_TOUCH_INPUT_INVALID')

        parsed = parse_bootstrap_ticket(presented)
        if not parsed:
            hmac.compare_digest(BOOTSTRAP_DUMMY_HASH, BOOTSTRAP_DUMMY_HASH)
        try:
            with LOCK:
                with self.registry_lock():
                    ticket_id = parsed[0] if parsed else ''
                    # Retention must not reacquire registry.lock (nested flock deadlock).
                    self.cleanup_expired_bootstrap_tickets(
                        keep_id=ticket_id, force=True, already_locked=True
                    )
                    record = None
                    path = None
                    stored_hash = BOOTSTRAP_DUMMY_HASH
                    provided_hash = BOOTSTRAP_DUMMY_HASH
                    if parsed:
                        ticket_id, ticket_secret = parsed
                        provided_hash = hash_bootstrap_secret(ticket_secret)
                        record, path = self.load_bootstrap(ticket_id)
                        if isinstance(record, dict):
                            candidate = str(record.get('secret_hash') or '')
                            if HEX_RE.fullmatch(candidate) and len(candidate) == 64:
                                stored_hash = candidate
                    if not parsed or not hmac.compare_digest(provided_hash, stored_hash):
                        return self._invalid_ticket_response()
                    if not isinstance(record, dict):
                        return self._invalid_ticket_response()
                    # Only records issued with the current protected short-handle
                    # flow are redeemable. Old unwrapped records are unsupported.
                    if 'entry_approval' in record or not isinstance(record.get('bt1_wrapped'), dict):
                        return self._invalid_ticket_response()

                    now = int(time.time())
                    try:
                        expires_at = int(record.get('expires_at', 0))
                    except (TypeError, ValueError):
                        expires_at = 0
                    if now > expires_at:
                        return 410, api_error(
                            'bootstrap ticket has expired',
                            'BOOTSTRAP_TICKET_EXPIRED',
                        )

                    if record.get('revoked_at'):
                        return 403, api_error(
                            'bootstrap ticket has been revoked',
                            'BOOTSTRAP_TICKET_REVOKED',
                        )

                    if record.get('completed_at'):
                        return 409, api_error(
                            'bootstrap ticket has already completed enrollment',
                            'BOOTSTRAP_TICKET_USED',
                        )

                    bound = record.get('bound_machine_id')
                    if bound and bound != machine_id:
                        return 409, api_error(
                            'bootstrap ticket is bound to another machine',
                            'BOOTSTRAP_TICKET_BOUND',
                        )

                    enrollment_id = str(record.get('enrollment_id') or '')
                    enroll_record, enroll_path = self.load_enrollment(enrollment_id)
                    if not enroll_record:
                        return self._invalid_ticket_response()
                    try:
                        enroll_expires = int(enroll_record.get('expires_at', 0))
                    except (TypeError, ValueError):
                        enroll_expires = 0
                    if now > enroll_expires:
                        return 410, api_error(
                            'bootstrap ticket has expired',
                            'BOOTSTRAP_TICKET_EXPIRED',
                        )

                    try:
                        services = normalize_services(record.get('services'))
                    except ServiceValidationError:
                        return self._invalid_ticket_response()

                    if not bound:
                        record['bound_machine_id'] = machine_id
                        self.save_bootstrap(path, record)

                    enroll_secret = str(enroll_record.get('secret') or '')
                    if not enroll_secret:
                        return self._invalid_ticket_response()
                    enrollment_code = '%s.%s' % (
                        str(enroll_record.get('id') or enrollment_id),
                        enroll_secret,
                    )
                    return 200, {
                        'enrollment_code': enrollment_code,
                        'services': services,
                        'note': str(record.get('note') or ''),
                    }
        except RegistrySchemaError:
            return 500, api_error(
                'registry schema is invalid', 'REGISTRY_INVALID'
            )
        except OSError:
            return 500, api_error(
                'failed to persist bootstrap ticket', 'SERVER_MUTATION_FAILED'
            )

    def complete_bootstrap_for_enrollment(self, enrollment_id, machine_id):
        """Mark the matching bootstrap ticket completed/consumed after enrollment.

        Same-machine redeem remains allowed until this runs. After
        completed_at is set, further redeem attempts fail with
        BOOTSTRAP_TICKET_USED.

        Returns True when the ticket is consumed, already consumed, or no
        matching bootstrap ticket exists (manual enrollment). Returns False
        when a matching ticket exists but completion could not be persisted.
        Callers must fail closed on False so enrollment success never leaves
        a reusable ticket.
        """
        if not enrollment_id:
            return True
        try:
            entries = list(self.bootstrap_dir.glob('*.json'))
        except OSError:
            return False
        now_iso = utc_now_iso()
        for path in entries:
            try:
                record = load_json(path)
            except (OSError, ValueError, UnicodeError) as exc:
                # Unknown ticket state may include the enrollment being
                # completed; do not report success while a reusable ticket
                # could not be inspected.
                print(
                    'cannot inspect bootstrap ticket during enrollment completion (%s)'
                    % type(exc).__name__,
                    flush=True,
                )
                return False
            if not isinstance(record, dict):
                continue
            if str(record.get('enrollment_id') or '') != str(enrollment_id):
                continue
            bound = record.get('bound_machine_id')
            if bound and bound != machine_id:
                continue
            if record.get('completed_at'):
                return True
            holder_id = str(record.get('install_grant_holder_id') or '')
            if holder_id and INSTALL_GRANT is not None:
                plane = _open_control_plane(self.cfg)
                if plane is None:
                    return False
                try:
                    store = INSTALL_GRANT.store_path_for(plane)
                    INSTALL_GRANT.revoke_grants_for_holder(
                        'enrollment', holder_id, plane=plane, store_path=store,
                    )
                except Exception:
                    return False
                finally:
                    _close_control_plane(plane, 'bootstrap completion')
            record['completed_at'] = now_iso
            if not bound:
                record['bound_machine_id'] = machine_id
            try:
                self.save_bootstrap(path, record)
            except OSError:
                return False
            return True
        return True

    def cleanup_expired_enrollments(self):
        now = int(time.time())
        # Enrollment/bootstrap metadata uses pair-aware retention (default 30d).
        # Do not independently delete enrollment files; that left orphan tickets.
        # Startup may overlap the restore/old allocator's registry lock.
        # Do not rewrite its nonce snapshot or block service startup under
        # restore; the next authenticated request prunes under that lock.
        try:
            with CLOCKS.ExclusiveFileLock(registry_lock_path(self.registry_file), timeout=0):
                self.expire_nonces(now)
        except CLOCKS.LockTimeout:
            print('WARNING: management nonce cleanup deferred until registry is available', flush=True)
        self.cleanup_expired_bootstrap_tickets(now, force=True)

    def load_nonces(self):
        path = self.nonce_file
        if not path.exists():
            return {'schema_version': 1, 'nonces': {}}
        try:
            data = load_json(path)
        except (OSError, json.JSONDecodeError) as exc:
            raise RegistrySchemaError('unable to read an existing management nonce store') from exc
        if not isinstance(data, dict):
            raise RegistrySchemaError('unable to read an existing management nonce store')
        nonces = data.get('nonces')
        if not isinstance(nonces, dict):
            raise RegistrySchemaError('unable to read an existing management nonce store')
        return {'schema_version': 1, 'nonces': nonces}

    def save_nonces(self, data):
        atomic_write_json(self.nonce_file, data, compact=True)

    def expire_nonces(self, now=None):
        now = int(now if now is not None else time.time())
        data = self.load_nonces()
        nonces = data['nonces']
        changed = False
        for key, exp in list(nonces.items()):
            try:
                expiry = int(exp)
            except (TypeError, ValueError):
                nonces.pop(key, None)
                changed = True
                continue
            if expiry < now:
                nonces.pop(key, None)
                changed = True
        if changed:
            self.save_nonces(data)
        return data

    def check_nonce(self, machine_id, nonce, now):
        """Return an error string if the nonce is unusable. Do not persist yet.

        Persistence happens in commit_nonce() after a successful registry save
        so a failed mutation does not burn a valid signed request.
        """
        if not NONCE_RE.fullmatch(nonce or ''):
            return 'invalid nonce'
        data = self.expire_nonces(now)
        nonces = data['nonces']
        key = f'{machine_id}:{nonce}'
        if key in nonces:
            return 'replayed request'
        return None

    def commit_nonce(self, machine_id, nonce, now):
        """Persist a nonce after the matching mutation has been committed.

        Never evict a nonce that is still inside the replay-protection horizon
        (MAX_CLOCK_SKEW). When the per-client cap is exhausted by still-valid
        entries, reject new signed requests with a bounded-resource error
        instead of re-enabling replay of an earlier request.
        """
        if not NONCE_RE.fullmatch(nonce or ''):
            return 'invalid nonce'
        data = self.expire_nonces(now)
        return self._commit_checked_nonce_data(data, machine_id, nonce, now)

    def _commit_checked_nonce_data(self, data, machine_id, nonce, now):
        # A caller may reuse a snapshot only inside the same registry lock.
        # Generic check-then-commit callers still reload before committing.
        nonces = data['nonces']
        key = f'{machine_id}:{nonce}'
        if key in nonces:
            return 'replayed request'
        prefix = machine_id + ':'
        # Expiry timestamps are absolute; an entry remains replay-blocking while
        # now < exp. A signed request accepted with future skew can remain
        # cryptographically valid for up to 2*MAX_CLOCK_SKEW after commit, so
        # never drop entries younger than that under size pressure.
        protect_after_commit = 2 * MAX_CLOCK_SKEW
        horizon_floor = now + (MGMT_NONCE_TTL - protect_after_commit)
        owned = [(k, expiry) for k, expiry in nonces.items() if k.startswith(prefix)]
        # Sorting is only needed for eviction. Retain legacy sorting/error
        # behavior for non-integer legacy/corrupt store values.
        if len(owned) >= MAX_NONCES_PER_CLIENT or any(type(expiry) is not int for _, expiry in owned):
            owned.sort(key=lambda item: item[1])
        while len(owned) >= MAX_NONCES_PER_CLIENT:
            old_key, old_exp = owned[0]
            # Still inside the signature acceptance window → refuse eviction.
            if old_exp > horizon_floor:
                return 'nonce store full; retry later'
            owned.pop(0)
            nonces.pop(old_key, None)
        nonces[key] = now + MGMT_NONCE_TTL
        self.save_nonces(data)
        return None

    @contextmanager
    def ai_nonce_admission(self):
        """One request-owned snapshot, protected by the existing registry lock.

        Preserve signature -> nonce check -> trusted host -> durable commit.
        Never retain data after the lock exits, use across requests, or expose
        it to general management mutations. Expiry cleanup remains the same
        durable operation as check_nonce(), including its error behavior.
        """
        with self.registry_lock():
            checked = None
            active = True
            def check(machine_id, nonce, now):
                nonlocal checked
                if not active or checked is not None:
                    raise RuntimeError("invalid nonce admission lifecycle")
                if not NONCE_RE.fullmatch(nonce or ''):
                    return 'invalid nonce'
                data = self.expire_nonces(now)
                if f'{machine_id}:{nonce}' in data['nonces']:
                    return 'replayed request'
                checked = (machine_id, nonce, now, data)
                return None
            def commit(machine_id, nonce, now):
                nonlocal checked
                if not active or checked is None or checked[:3] != (machine_id, nonce, now):
                    raise RuntimeError("nonce admission snapshot mismatch")
                data = checked[3]
                checked = None
                return self._commit_checked_nonce_data(data, machine_id, nonce, now)
            try:
                yield check, commit
            finally:
                active = False
                checked = None

    def consume_nonce(self, machine_id, nonce, now):
        """Replay defense: a captured signed request cannot be reused.

        Nonces are stored as machine_id:nonce -> expiry. Entries expire after
        MGMT_NONCE_TTL seconds (900), which is longer than MAX_CLOCK_SKEW so a
        request stays non-replayable for its entire accepted timestamp window.
        Per-client count is capped; entries still inside the skew window are
        never evicted — capacity exhaustion returns a transient error instead.

        Callers that need check-then-commit around a registry mutation should
        use check_nonce() + commit_nonce() instead.
        """
        error = self.check_nonce(machine_id, nonce, now)
        if error:
            return error
        return self.commit_nonce(machine_id, nonce, now)

    @staticmethod
    def mgmt_status(client):
        if not isinstance(client, dict):
            return 'legacy'
        status = client.get('mgmt_status')
        if status in ('enrolled', 'legacy', 'revoked'):
            return status
        if client.get('mgmt_pubkey'):
            return 'enrolled'
        return 'legacy'

    def register_mgmt_identity(self, client, payload, enrollment_secret, machine_id):
        raw = payload.get('mgmt_pubkey')
        if raw in (None, ''):
            if not client.get('mgmt_status'):
                client['mgmt_status'] = self.mgmt_status(client)
            return None, None
        try:
            pem = MGMT.canonicalize_pubkey_pem(raw)
            fingerprint = MGMT.pubkey_fingerprint(pem)
        except Exception:
            return None, 'invalid management public key'
        alg = str(payload.get('mgmt_alg') or MGMT.MGMT_ALG).strip().lower()
        if alg != MGMT.MGMT_ALG:
            return None, 'unsupported management signature algorithm'
        mac = MGMT.derive_mac_key(enrollment_secret, machine_id)
        now_iso = utc_now_iso()
        existing_pem = client.get('mgmt_pubkey')
        status = self.mgmt_status(client)
        same = False
        if status == 'enrolled' and existing_pem:
            try:
                same = MGMT.canonicalize_pubkey_pem(existing_pem) == pem
            except Exception:
                same = False
        client['mgmt_pubkey'] = pem
        client['mgmt_alg'] = MGMT.MGMT_ALG
        client['mgmt_fingerprint'] = fingerprint
        client['mgmt_status'] = 'enrolled'
        client['mgmt_mac_key'] = mac
        if not same:
            client['mgmt_enrolled_at'] = now_iso
        client['mgmt_revoked_at'] = None
        return mac, None

    def verify_mgmt_against_client(self, client, machine_id, headers, body, op=None, method=None, path=None,
                                   nonce_check=None):
        try:
            ts = int(str(headers.get('X-Timestamp') or headers.get('X-Mgmt-Timestamp') or ''))
        except Exception:
            return 'invalid timestamp', None, None
        nonce = str(headers.get('X-Mgmt-Nonce') or '').strip().lower()
        signature = str(headers.get('X-Mgmt-Signature') or '').strip()
        if not signature:
            return 'missing signature', None, None
        now = int(time.time())
        if abs(now - ts) > MAX_CLOCK_SKEW:
            return 'request timestamp outside allowed window', None, None
        if not isinstance(client, dict):
            return 'unknown client identity', None, None
        status = self.mgmt_status(client)
        if status == 'revoked':
            return (
                "this client's management identity has been revoked. "
                'Run the server enrollment command to create a new Enrollment Code, '
                'then re-enroll this client.'
            ), None, None
        if status != 'enrolled' or not client.get('mgmt_pubkey'):
            return 'this client does not have a management identity', None, None
        sign_op = op if op is not None else MGMT.MGMT_OP_ENROLL
        message = MGMT.signed_message(
            machine_id, body, ts, nonce, op=sign_op, method=method, path=path
        )
        try:
            ok = MGMT.verify_signature(client['mgmt_pubkey'], message, signature)
        except ValueError as exc:
            return str(exc), None, None
        if not ok:
            return 'invalid signature', None, None
        nonce_error = (nonce_check or self.check_nonce)(machine_id, nonce, now)
        if nonce_error:
            return nonce_error, None, None
        return None, now, nonce

    def verify_request(self, enrollment_id, timestamp, signature, body):
        record, path = self.load_enrollment(enrollment_id)
        if not record:
            return None, None, 'unknown enrollment id'

        now = int(time.time())
        try:
            ts = int(timestamp)
        except Exception:
            return None, None, 'invalid timestamp'

        if abs(now - ts) > MAX_CLOCK_SKEW:
            return None, None, 'request timestamp outside allowed window'
        if record.get('revoked_at'):
            return None, None, 'enrollment code revoked'
        if now > int(record.get('expires_at', 0)):
            return None, None, 'enrollment code expired'

        secret = record.get('secret', '')
        expected = hmac_hex(secret, timestamp + '\n' + body.decode())
        if not hmac.compare_digest(expected, signature or ''):
            return None, None, 'invalid signature'
        # used_at is intentionally NOT rejected here: enroll() distinguishes
        # exact lost-response idempotent retry from authority-changing reuse.
        return record, path, None

    def preflight_enrollment(self, enrollment_id, timestamp, signature, body):
        """Validate a Manual Enrollment Code without consuming or binding it.

        Fresh interactive installs call this before service selection. Crash-safe
        pending recovery intentionally bypasses this endpoint and uses the exact
        committed-request replay path in enroll(), so a lost response remains
        recoverable without making a consumed code reusable as a new credential.
        """
        record, _path, error = self.verify_request(
            enrollment_id, timestamp, signature, body
        )
        if error:
            lowered = str(error).lower()
            if 'expired' in lowered:
                cls = 'ENROLLMENT_CODE_EXPIRED'
            elif 'revoked' in lowered:
                cls = 'ENROLLMENT_CODE_REVOKED'
            else:
                cls = 'AUTH_FAILED'
            return 403, api_error(error, cls)
        try:
            payload = json.loads(body.decode('utf-8'))
            if not isinstance(payload, dict):
                raise ValueError('invalid preflight payload')
            if str(payload.get('purpose') or '') != 'fresh-manual-enrollment':
                raise ValueError('invalid preflight purpose')
            raw_machine_id = str(payload.get('machine_id') or '').strip()
            if MID is not None:
                machine_id = MID.validate_machine_id(raw_machine_id, required=True)
            else:
                if not raw_machine_id:
                    raise ValueError('machine_id is required')
                if (
                    len(raw_machine_id) > MACHINE_ID_MAX_LEN
                    or any(c in raw_machine_id for c in '\r\n/\\')
                    or any(ord(c) < 0x20 or (0x7F <= ord(c) <= 0x9F) for c in raw_machine_id)
                ):
                    raise ValueError('invalid machine_id')
                machine_id = raw_machine_id
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return 400, api_error(str(exc) or 'invalid preflight payload', 'AUTH_FAILED')
        except Exception as exc:
            # Machine-id validators use their own exception type. Treat any
            # validation failure as a bounded input error, never a 500.
            return 400, api_error(str(exc) or 'invalid machine_id', 'AUTH_FAILED')

        # A consumed Enrollment Code is never a fresh-install credential. Exact
        # lost-response recovery is handled only by enroll() with the already
        # committed registry identity/request.
        if record.get('used_at'):
            return 403, api_error(
                'enrollment code already used', 'ENROLLMENT_CODE_USED'
            )
        bound_machine_id = str(record.get('bound_machine_id') or '').strip()
        if bound_machine_id and bound_machine_id != machine_id:
            return 403, api_error(
                'enrollment code is already bound to another machine',
                'ENROLLMENT_CODE_BOUND',
            )
        return 200, {'valid': True, 'status': 'ready'}

    def _used_enrollment_idempotent_replay(
        self, client, record, payload, requested, *, journal_recovery=False
    ):
        """Allow only the original enrollment operation to replay after commit.

        New clients bind the first successful enrollment to operation_id. A
        consumed code may replay only when that same operation_id, management
        identity, and enabled service set are presented again. Legacy records
        without an operation_id keep the older same-key/same-services fallback
        solely for crash recovery compatibility.
        """
        if not isinstance(client, dict):
            return None, 'enrollment code already used'
        raw = payload.get('mgmt_pubkey')
        stored_pem = client.get('mgmt_pubkey')
        presented_operation_id = str(payload.get('operation_id') or '').strip().lower()
        stored_operation_id = str((record or {}).get('operation_id') or '').strip().lower()

        if stored_operation_id:
            if (
                not ENROLL_OPERATION_ID_RE.fullmatch(presented_operation_id)
                or presented_operation_id != stored_operation_id
            ):
                return None, 'enrollment code already used'
        elif presented_operation_id:
            # The consumed legacy record cannot prove that this new operation
            # id belonged to the original successful request.
            return None, 'enrollment code already used'

        # A consumed Enrollment Code is no longer an authorization credential.
        # The only permitted exception is exact lost-response recovery by the
        # management identity that was established by the successful request.
        #
        # Legacy/no-key clients cannot prove that distinction: after public
        # uninstall the same machine_id and service set may be recreated, so
        # accepting "no key == no key" would make a consumed code reusable.
        if (raw in (None, '') or not stored_pem) and not journal_recovery:
            return None, 'enrollment code already used'
        if not journal_recovery:
            try:
                presented = MGMT.canonicalize_pubkey_pem(raw)
                stored = MGMT.canonicalize_pubkey_pem(stored_pem)
            except Exception:
                return None, 'enrollment code already used'
            if presented != stored:
                return None, 'enrollment code already used'
            presented_alg = str(payload.get('mgmt_alg') or MGMT.MGMT_ALG).strip().lower()
            stored_alg = str(client.get('mgmt_alg') or MGMT.MGMT_ALG).strip().lower()
            if presented_alg != MGMT.MGMT_ALG or stored_alg != MGMT.MGMT_ALG:
                return None, 'enrollment code already used'

        existing = client.get('services') or {}
        if not isinstance(existing, dict):
            return None, 'enrollment code already used'
        enabled_ids = {
            sid for sid, rec in existing.items()
            if isinstance(rec, dict) and rec.get('enabled')
        }
        requested_ids = {spec['id'] for spec in requested}
        if enabled_ids != requested_ids:
            return None, 'enrollment code already used'
        allocated = []
        for spec in requested:
            prev = existing.get(spec['id']) or {}
            if not isinstance(prev, dict) or not prev.get('enabled'):
                return None, 'enrollment code already used'
            try:
                prev_port = int(prev.get('local_port'))
                want_port = int(spec['local_port'])
            except (TypeError, ValueError):
                return None, 'enrollment code already used'
            if (
                str(prev.get('local_ip') or '') != str(spec.get('local_ip') or '')
                or prev_port != want_port
                or str(prev.get('preset') or '') != str(spec.get('preset') or '')
            ):
                return None, 'enrollment code already used'
            remote_port = coerce_port(prev.get('remote_port'))
            if remote_port is None:
                return None, 'enrollment code already used'
            allocated.append({'id': spec['id'], 'remote_port': remote_port})
        return allocated, None

    def reconcile_client_registry(self, machine_id, headers, body, peer_host=None):
        registry_service_ids = []
        response_mac_key = None
        pending_nonce = None
        recovery_receipt = None
        try:
            with LOCK:
                with self.registry_lock():
                    state = self.load_registry()
                    client = (state.get('clients') or {}).get(machine_id)
                    error, _now, pending_nonce = self.verify_mgmt_against_client(
                        client, machine_id, headers, body
                    )
                    if error:
                        return 403, api_error(error, classify_auth_error(error))
                    if not isinstance(client, dict):
                        return 403, api_error('unknown client identity', 'AUTH_FAILED')

                    services = client.get('services') or {}
                    if not isinstance(services, dict):
                        services = {}
                    registry_service_ids = sorted(str(sid) for sid in services.keys())
                    services_sha256 = hashlib.sha256(
                        canonical_json(services).encode('utf-8')
                    ).hexdigest()
                    # This is a read-only recovery query, not an enrollment
                    # replay. Compare the authenticated original intent to
                    # current authority under the same registry lock. Never
                    # overwrite a subsequent operator change.
                    payload = json.loads(body.decode('utf-8'))
                    preflight_receipt = None
                    if 'apply_preflight' in payload:
                        try:
                            preflight = payload['apply_preflight']
                            op = payload.get('operation_id')
                            if (not isinstance(preflight, dict)
                                    or type(preflight.get('schema_version')) is not int
                                    or preflight.get('schema_version') != 1
                                    or not isinstance(op, str)
                                    or not ENROLL_OPERATION_ID_RE.fullmatch(op)):
                                raise ValueError('invalid Apply preflight')
                            verify_sqlite_apply_authority(self.cfg, machine_id, services)
                            preflight_receipt = {
                                'operation_id': op,
                                'request_nonce': str(headers.get('X-Mgmt-Nonce') or ''),
                                'apply_preflight_verified': True,
                                'services_sha256': services_sha256,
                            }
                        except (ValueError, TypeError, KeyError):
                            return 409, api_error(
                                'current Server/SQLite authority cannot be proven for Apply; preserve journal',
                                'RECOVERY_REQUIRED',
                            )
                    if 'apply_recovery' in payload and preflight_receipt is not None:
                        return 400, api_error('invalid combined Apply recovery request', 'AUTH_FAILED')
                    if 'apply_recovery' in payload:
                        try:
                            recovery = payload['apply_recovery']
                            op = payload.get('operation_id')
                            if (not isinstance(recovery, dict)
                                    or recovery.get('schema_version') != 1
                                    or type(recovery.get('schema_version')) is not int
                                    or not isinstance(op, str)
                                    or not ENROLL_OPERATION_ID_RE.fullmatch(op)):
                                raise ValueError('invalid recovery request')
                            prior_digest = recovery.get('expected_prior_services_sha256')
                            if (prior_digest is not None
                                    and (not isinstance(prior_digest, str)
                                         or not re.fullmatch(r'[0-9a-f]{64}', prior_digest))):
                                raise ValueError('invalid prior authority digest')
                            verify_sqlite_apply_authority(self.cfg, machine_id, services)
                            if (prior_digest is not None
                                    and hmac.compare_digest(prior_digest, services_sha256)):
                                recovery_receipt = {
                                    'operation_id': op,
                                    'request_nonce': str(headers.get('X-Mgmt-Nonce') or ''),
                                    'apply_prior_authority_verified': True,
                                }
                            else:
                                requested = normalize_services(payload.get('services'))
                                existing = enrollment_service_projection(services, requested)
                                enabled = {sid for sid, rec in existing.items()
                                           if isinstance(rec, dict) and rec.get('enabled') is True}
                                if enabled != {spec['id'] for spec in requested}:
                                    raise ValueError('enabled service set differs')
                                ports = recovery.get('expected_ports')
                                if not isinstance(ports, dict):
                                    raise ValueError('invalid reservation evidence')
                                for sid, port in ports.items():
                                    rec = existing.get(sid)
                                    if (type(port) is not int or not isinstance(rec, dict)
                                            or coerce_port(rec.get('remote_port')) != port):
                                        raise ValueError('reservation differs')
                                allocated = []
                                for spec in requested:
                                    sid = spec['id']
                                    actual = normalize_service(dict(existing[sid], id=sid))
                                    if actual != spec:
                                        raise ValueError('service target or scope differs')
                                    port = coerce_port(existing[sid].get('remote_port'))
                                    if port is None:
                                        raise ValueError('missing reservation')
                                    allocated.append({'id': sid, 'remote_port': port})
                                recovery_receipt = {
                                    'operation_id': op,
                                    'request_nonce': str(headers.get('X-Mgmt-Nonce') or ''),
                                    'services': allocated,
                                    'apply_recovery_verified': True,
                                }
                        except (ValueError, TypeError, KeyError, ServiceValidationError):
                            return 409, api_error(
                                'current Server authority does not match pending Apply; preserve journal',
                                'RECOVERY_REQUIRED',
                            )

                    if pending_nonce:
                        nonce_error = self.commit_nonce(
                            machine_id, pending_nonce, int(time.time())
                        )
                        if nonce_error:
                            return 403, api_error(
                                nonce_error, classify_auth_error(nonce_error)
                            )

                    response_mac_key = client.get('mgmt_mac_key')
        except RegistrySchemaError as exc:
            print('allocator registry error: %s' % exc, flush=True)
            return 500, api_error(
                'registry schema is invalid', 'REGISTRY_INVALID'
            )
        except OSError as exc:
            print('allocator persist error: %s' % exc, flush=True)
            return 500, api_error(
                'failed to persist registry', 'SERVER_MUTATION_FAILED'
            )
        except RuntimeError as exc:
            print('allocator runtime error: %s' % exc, flush=True)
            return 500, api_error(
                'internal server error', 'SERVER_MUTATION_FAILED'
            )

        if not response_mac_key:
            return 500, api_error(
                'management response authentication is not available',
                'SERVER_MUTATION_FAILED',
            )

        response_payload = {
            'frp_server': cfg_public_host(self.cfg),
            'frp_server_port': cfg_frp_control_public_port(self.cfg),
            'frp_transport': cfg_frp_transport(self.cfg),
            'registry_service_ids': registry_service_ids,
        }
        response_payload['services_sha256'] = services_sha256
        response_payload['public_hostname'] = cfg_public_hostname(self.cfg)
        if recovery_receipt is not None:
            response_payload.update(recovery_receipt)
        if preflight_receipt is not None:
            response_payload.update(preflight_receipt)
        # Bind the signed response to the authenticated request that produced it.
        response_payload['request_nonce'] = str(headers.get('X-Mgmt-Nonce') or '').strip().lower()
        response_payload['response_hmac'] = MGMT.hmac_hex(
            response_mac_key, canonical_json(response_payload)
        )
        return 200, response_payload

    def enroll(self, enrollment_id, timestamp, signature, body, headers=None, peer_host=None,
               compensation_only=False):
        headers = headers or {}
        identity_auth = str(headers.get('X-Mgmt-Auth') or '').strip() == '1'
        source_ip = CREG.request_source_ip(peer_host, headers)

        record = None
        enroll_path = None
        if not identity_auth:
            record, enroll_path, error = self.verify_request(
                enrollment_id, timestamp, signature, body
            )
            if error:
                return 403, api_error(error, classify_auth_error(error))

        try:
            payload = json.loads(body.decode())
        except json.JSONDecodeError:
            return 400, api_error('invalid JSON', 'AUTH_FAILED')
        if not isinstance(payload, dict):
            return 400, api_error('invalid JSON', 'AUTH_FAILED')

        machine_id = str(payload.get('machine_id', '')).strip()
        hostname = str(payload.get('hostname', '')).strip()
        operation_id = str(payload.get('operation_id') or '').strip().lower()
        if operation_id and not ENROLL_OPERATION_ID_RE.fullmatch(operation_id):
            return 400, api_error(
                'operation_id must be 32 lowercase hexadecimal characters',
                'AUTH_FAILED',
            )
        expected_services_sha256 = payload.get('expected_services_sha256')
        if expected_services_sha256 is not None and (
                not identity_auth or not operation_id
                or not isinstance(expected_services_sha256, str)
                or not re.fullmatch(r'[0-9a-f]{64}', expected_services_sha256)):
            return 400, api_error('invalid Apply authority compare-and-swap', 'AUTH_FAILED')
        if MID is not None:
            try:
                machine_id = MID.validate_machine_id(machine_id, required=True)
            except MID.MachineIdError as exc:
                return 400, api_error(str(exc), 'AUTH_FAILED')
        else:
            if not machine_id:
                return 400, api_error('machine_id is required', 'AUTH_FAILED')
            if len(machine_id) > MACHINE_ID_MAX_LEN or any(c in machine_id for c in '\r\n/\\'):
                return 400, api_error('invalid machine_id', 'AUTH_FAILED')
            if any(ord(c) < 0x20 or (0x7F <= ord(c) <= 0x9F) for c in machine_id):
                return 400, api_error('invalid machine_id', 'AUTH_FAILED')
        try:
            hostname = CREG.validate_hostname(hostname)
        except ValueError:
            return 400, api_error('invalid hostname', 'AUTH_FAILED')

        if compensation_only:
            if (not identity_auth or str(headers.get('X-Mgmt-Reconcile') or '').strip() == '1'
                    or not isinstance(payload.get('apply_compensation'), dict)
                    or 'apply_recovery' in payload):
                return 400, api_error('invalid authenticated compensation request', 'AUTH_FAILED')
        elif 'apply_compensation' in payload:
            return 400, api_error('conditional compensation requires its dedicated endpoint', 'AUTH_FAILED')
        if identity_auth and str(headers.get('X-Mgmt-Reconcile') or '').strip() == '1':
            return self.reconcile_client_registry(machine_id, headers, body, peer_host)
        if 'apply_recovery' in payload:
            return 400, api_error('Apply recovery requires authenticated read-only reconciliation', 'AUTH_FAILED')

        try:
            requested = normalize_services(payload.get('services'))
        except ServiceValidationError as exc:
            cls = 'SERVICE_ALREADY_EXISTS' if 'duplicate' in str(exc).lower() else 'AUTH_FAILED'
            return 400, api_error(str(exc), cls)

        issued_mac = None
        pending_nonce = None
        allocated = []
        response_mac_key = None
        authority_receipt = None
        journal_recovery = False
        journal_request_sha256 = None
        compensation = payload.get('apply_compensation')
        if 'apply_compensation' in payload and (not identity_auth or not isinstance(compensation, dict)):
            return 400, api_error('invalid authenticated compensation request', 'AUTH_FAILED')

        try:
            with LOCK:
                with self.registry_lock():
                    if not identity_auth:
                        recovery_error = self.recover_initial_enrollment_transaction(
                            machine_id, enrollment_id
                        )
                        if isinstance(recovery_error, str):
                            return 409, api_error(recovery_error, 'RECOVERY_REQUIRED')
                        if isinstance(recovery_error, dict):
                            journal_recovery = True
                            journal_request_sha256 = recovery_error.get('request_sha256')
                        record, enroll_path = self.load_enrollment(enrollment_id)
                        if not record:
                            return 403, api_error('unknown enrollment id', 'AUTH_FAILED')
                        if not self._entry_enrollment_proof(record, payload, timestamp, body, headers):
                            return 403, api_error('approved Agent key proof required', 'AUTH_FAILED')
                        if 'entry_ticket_id' in record:
                            existing_entry_client = self.load_registry().get('clients', {}).get(machine_id)
                            if existing_entry_client and (
                                    existing_entry_client.get('mgmt_status') == 'revoked' or
                                    existing_entry_client.get('mgmt_fingerprint') !=
                                    MGMT.pubkey_fingerprint(payload['mgmt_pubkey'])):
                                return 403, api_error('Agent identity does not match approved key', 'AUTH_FAILED')
                        bound_machine_id = record.get('bound_machine_id')
                        if bound_machine_id and bound_machine_id != machine_id:
                            return 403, api_error(
                                'enrollment code is already bound to another machine',
                                'AUTH_FAILED',
                            )
                        # Bootstrap-ticket enrollments carry an authorized
                        # service scope. The Enrollment Code proves possession,
                        # not authority to widen that scope (an empty list is a
                        # management-only ticket and is enforced as such).
                        # Manual enrollment records have no scope and keep the
                        # client-supplied service set.
                        if 'authorized_services' in record:
                            if not services_match_authorized(
                                requested, record.get('authorized_services')
                            ):
                                return 403, api_error(
                                    'enrollment services do not match authorized '
                                    'ticket scope',
                                    'SERVICE_SCOPE_VIOLATION',
                                )

                    state = self.load_registry()
                    clients = state.setdefault('clients', {})
                    client = clients.get(machine_id)

                    if not identity_auth and record is not None and record.get('used_at'):
                        # Consumed Enrollment Codes are not fresh credentials.
                        # Exact lost-response retry (same machine, same mgmt key,
                        # same services) may recover the committed response.
                        # Any authority change requires a new Enrollment Code.
                        if not bound_machine_id:
                            return 403, api_error(
                                'enrollment code already used', 'AUTH_FAILED'
                            )
                        journal_replay = (
                            journal_recovery
                            and isinstance(journal_request_sha256, str)
                            and hmac.compare_digest(
                                journal_request_sha256,
                                hashlib.sha256(body).hexdigest(),
                            )
                        )
                        allocated, replay_error = self._used_enrollment_idempotent_replay(
                            client, record, payload, requested,
                            journal_recovery=journal_replay,
                        )
                        if replay_error:
                            return 403, api_error(replay_error, 'AUTH_FAILED')
                    elif identity_auth:
                        now_iso = utc_now_iso()
                        error, _now, pending_nonce = self.verify_mgmt_against_client(
                            client, machine_id, headers, body
                        )
                        if error:
                            return 403, api_error(error, classify_auth_error(error))
                        if payload.get('mgmt_pubkey'):
                            try:
                                presented = MGMT.canonicalize_pubkey_pem(payload.get('mgmt_pubkey'))
                                stored = MGMT.canonicalize_pubkey_pem(client.get('mgmt_pubkey'))
                            except Exception:
                                return 403, api_error(
                                    'invalid management public key', 'AUTH_FAILED'
                                )
                            if presented != stored:
                                return 403, api_error(
                                    'management public key does not match this client',
                                    'AUTH_FAILED',
                                )
                        if client is None:
                            return 403, api_error('unknown client identity', 'AUTH_FAILED')
                        if expected_services_sha256 is not None:
                            try:
                                verify_sqlite_apply_authority(
                                    self.cfg, machine_id, client.get('services') or {}
                                )
                                current_services_sha256 = hashlib.sha256(
                                    canonical_json(client.get('services') or {}).encode('utf-8')
                                ).hexdigest()
                            except ValueError:
                                return 409, api_error(
                                    'current Server/SQLite authority is inconsistent; preserve Apply journal',
                                    'RECOVERY_REQUIRED',
                                )
                            if not hmac.compare_digest(
                                    expected_services_sha256, current_services_sha256):
                                return 409, api_error(
                                    'Server authority changed since Apply prepare; preserve journal',
                                    'RECOVERY_REQUIRED',
                                )
                        if compensation is not None:
                            try:
                                if (type(compensation.get('schema_version')) is not int
                                        or compensation['schema_version'] != 1
                                        or not operation_id):
                                    raise ValueError('invalid compensation version')
                                verify_sqlite_apply_authority(self.cfg, machine_id, client.get('services') or {})
                                expected = compensation['authority_sha256']
                                actual = hashlib.sha256(canonical_json(client.get('services') or {}).encode('utf-8')).hexdigest()
                                if not isinstance(expected, str) or not hmac.compare_digest(expected, actual):
                                    raise ValueError('Server service generation changed')
                                ports = compensation['expected_ports']
                                if not isinstance(ports, dict):
                                    raise ValueError('missing previous reservations')
                                existing = enrollment_service_projection(client.get('services'), requested)
                                if not {spec['id'] for spec in requested}.issubset(ports):
                                    raise ValueError('missing enabled reservation')
                                for sid, port in ports.items():
                                    if (type(port) is not int or not 1 <= port <= 65535
                                            or coerce_port((existing.get(sid) or {}).get('remote_port')) != port):
                                        raise ValueError('previous reservation changed')
                            except (ValueError, TypeError, KeyError):
                                return 409, api_error('Server authority changed; compensation refused', 'RECOVERY_REQUIRED')
                        previous_client = json.loads(json.dumps(client))
                        client['hostname'] = hostname or client.get('hostname', '')
                        client['last_enrolled_at'] = now_iso
                        if not isinstance(client.get('services'), dict):
                            client['services'] = {}
                        CREG.apply_observed_fields(
                            client,
                            hostname=hostname,
                            source_ip=source_ip,
                            seen_at=now_iso,
                        )
                        CREG.seed_admin_metadata(
                            client,
                            label=(record or {}).get('label'),
                            note=(record or {}).get('note'),
                        )
                        existing_services = enrollment_service_projection(
                            client.get('services'), requested,
                        )
                        used = self.used_ports(state)
                        updated = {}
                        requested_ids = {svc['id'] for svc in requested}

                        for sid, rec in existing_services.items():
                            if sid in requested_ids:
                                continue
                            kept = dict(rec)
                            kept['enabled'] = False
                            updated[sid] = kept

                        allocated = []
                        for spec in requested:
                            sid = spec['id']
                            previous = existing_services.get(sid) or {}
                            remote_port = coerce_port(previous.get('remote_port'))
                            if remote_port is None:
                                remote_port = self.allocate_port(used)
                                used.add(remote_port)
                            stored = {
                                'name': spec['name'],
                                'protocol': 'tcp',
                                'local_ip': spec['local_ip'],
                                'local_port': spec['local_port'],
                                'remote_port': remote_port,
                                'preset': spec['preset'],
                                'enabled': True,
                            }
                            if 'health_check' in spec:
                                stored['health_check'] = spec['health_check']
                            updated[sid] = stored
                            allocated.append({
                                'id': sid,
                                'remote_port': remote_port,
                            })

                        client['services'] = updated
                        self.save_registry(state)

                        if pending_nonce:
                            try:
                                nonce_error = self.commit_nonce(
                                    machine_id, pending_nonce, int(time.time())
                                )
                            except OSError as exc:
                                # Registry mutation must not stick when nonce
                                # persistence fails: otherwise the caller sees
                                # failure while the signed request remains
                                # replayable against the new authority state.
                                clients[machine_id] = previous_client
                                self.save_registry(state)
                                print(
                                    'allocator nonce persist error after mutation: %s'
                                    % exc,
                                    flush=True,
                                )
                                return 500, api_error(
                                    'failed to persist management nonce',
                                    'SERVER_MUTATION_FAILED',
                                )
                            if nonce_error:
                                clients[machine_id] = previous_client
                                self.save_registry(state)
                                return 403, api_error(
                                    nonce_error, classify_auth_error(nonce_error)
                                )
                        if not sync_enrollment_to_control_plane(self.cfg, client, machine_id):
                            clients[machine_id] = previous_client
                            self.save_registry(state)
                            return 500, api_error(
                                'SQLite publication synchronization failed; verify current authority before retry',
                                'RECOVERY_REQUIRED',
                            )
                        response_mac_key = client.get('mgmt_mac_key')
                        if operation_id:
                            try:
                                verify_sqlite_apply_authority(self.cfg, machine_id, client['services'])
                            except ValueError:
                                return 409, api_error(
                                    'SQLite publication authority does not match applied inventory; preserve journal',
                                    'RECOVERY_REQUIRED',
                                )
                            authority_receipt = {
                                'operation_id': operation_id,
                                'request_nonce': str(headers.get('X-Mgmt-Nonce') or ''),
                                'apply_authority_sha256': hashlib.sha256(canonical_json(client['services']).encode('utf-8')).hexdigest(),
                                'apply_compensation_verified': compensation is not None,
                            }
                    else:
                        previous_client = (
                            json.loads(json.dumps(client))
                            if isinstance(client, dict)
                            else None
                        )
                        now_iso = utc_now_iso()
                        initial_enrollment = (
                            not identity_auth and record is not None
                            and previous_client is None
                        )
                        enrollment_journal_path = None
                        enrollment_journal = None

                        if client is None:
                            client = {
                                'hostname': hostname,
                                'created_at': now_iso,
                                'last_enrolled_at': now_iso,
                                'mgmt_status': 'legacy',
                                'services': {},
                            }
                            CREG.seed_admin_metadata(
                                client,
                                label=(record or {}).get('label'),
                                note=(record or {}).get('note'),
                            )
                            clients[machine_id] = client
                        else:
                            client['hostname'] = hostname or client.get('hostname', '')
                            client['last_enrolled_at'] = now_iso
                            if not isinstance(client.get('services'), dict):
                                client['services'] = {}
                            CREG.seed_admin_metadata(
                                client,
                                label=(record or {}).get('label'),
                                note=(record or {}).get('note'),
                            )

                        if client is None:
                            return 403, api_error('unknown client identity', 'AUTH_FAILED')
                        client['hostname'] = hostname or client.get('hostname', '')
                        client['last_enrolled_at'] = now_iso
                        if not isinstance(client.get('services'), dict):
                            client['services'] = {}
                        CREG.apply_observed_fields(
                            client,
                            hostname=hostname,
                            source_ip=source_ip,
                            seen_at=now_iso,
                        )
                        CREG.seed_admin_metadata(
                            client,
                            label=(record or {}).get('label'),
                            note=(record or {}).get('note'),
                        )

                        issued_mac, ident_error = self.register_mgmt_identity(
                            client, payload, record['secret'], machine_id
                        )
                        if ident_error:
                            return 400, api_error(ident_error, 'AUTH_FAILED')

                        existing_services = enrollment_service_projection(
                            client.get('services'), requested,
                        )
                        used = self.used_ports(state)
                        updated = {}
                        requested_ids = {svc['id'] for svc in requested}

                        for sid, rec in existing_services.items():
                            if sid in requested_ids:
                                continue
                            kept = dict(rec)
                            kept['enabled'] = False
                            updated[sid] = kept

                        allocated = []
                        for spec in requested:
                            sid = spec['id']
                            previous = existing_services.get(sid) or {}
                            remote_port = coerce_port(previous.get('remote_port'))
                            if remote_port is None:
                                remote_port = self.allocate_port(used)
                                used.add(remote_port)
                            stored = {
                                'name': spec['name'],
                                'protocol': 'tcp',
                                'local_ip': spec['local_ip'],
                                'local_port': spec['local_port'],
                                'remote_port': remote_port,
                                'preset': spec['preset'],
                                'enabled': True,
                            }
                            if 'health_check' in spec:
                                stored['health_check'] = spec['health_check']
                            updated[sid] = stored
                            allocated.append({
                                'id': sid,
                                'remote_port': remote_port,
                            })

                        client['services'] = updated
                        if initial_enrollment:
                            enrollment_journal_path = self.enrollment_transaction_path(
                                record.get('id') or enrollment_id
                            )
                            prior_sqlite_client = self.enrollment_control_plane_client_exists(machine_id)
                            enrollment_journal = {
                                'schema_version': 1,
                                'phase': 'prepared',
                                'machine_id': machine_id,
                                'enrollment_id': str(record.get('id') or enrollment_id),
                                'operation_id': operation_id or None,
                                'request_sha256': hashlib.sha256(body).hexdigest(),
                                'services_sha256': hashlib.sha256(
                                    canonical_json(client.get('services') or {}).encode('utf-8')
                                ).hexdigest(),
                                'sqlite_prior_client': prior_sqlite_client,
                                'committed_at': now_iso,
                            }
                            self.write_enrollment_transaction(
                                enrollment_journal_path, enrollment_journal
                            )
                        self.save_registry(state)
                        if enrollment_journal is not None:
                            enrollment_journal = dict(
                                enrollment_journal, phase='registry_committed'
                            )
                            self.write_enrollment_transaction(
                                enrollment_journal_path, enrollment_journal
                            )
                            try:
                                _test_enrollment_failure_point('AFTER_REGISTRY_DURABLE')
                            except Exception:
                                return 409, api_error(
                                    'registry committed but SQLite synchronization is pending; retry with the same identity and enrollment code',
                                    'RECOVERY_REQUIRED',
                                )
                        if not sync_enrollment_to_control_plane(
                                self.cfg, client, machine_id,
                                before_commit=lambda: _test_enrollment_failure_point(
                                    'AFTER_REGISTRY_COMMIT')):
                            if enrollment_journal is not None:
                                try:
                                    verify_sqlite_apply_authority(
                                        self.cfg, machine_id, client.get('services') or {}
                                    )
                                    sqlite_client_exists = self.enrollment_control_plane_client_exists(
                                        machine_id
                                    )
                                except Exception:
                                    sqlite_committed = False
                                else:
                                    sqlite_committed = (
                                        enrollment_journal.get('sqlite_prior_client') is False
                                        and sqlite_client_exists is True
                                    )
                                if sqlite_committed:
                                    return 409, api_error(
                                        'SQLite committed but enrollment finalization is pending; retry with the same identity and enrollment code',
                                        'RECOVERY_REQUIRED',
                                    )
                                if enrollment_journal.get('sqlite_prior_client') is not False:
                                    return 409, api_error(
                                        'SQLite prior authority is ambiguous; preserve enrollment journal and retry after review',
                                        'RECOVERY_REQUIRED',
                                    )
                            if previous_client is None:
                                clients.pop(machine_id, None)
                            else:
                                clients[machine_id] = previous_client
                            self.save_registry(state)
                            if enrollment_journal_path is not None:
                                unlink_quiet(enrollment_journal_path)
                            return 500, api_error(
                                'SQLite enrollment synchronization failed; verify current authority before retry',
                                'RECOVERY_REQUIRED',
                            )

                        if enrollment_journal is not None:
                            enrollment_journal = dict(
                                enrollment_journal, phase='sqlite_committed'
                            )
                            self.write_enrollment_transaction(
                                enrollment_journal_path, enrollment_journal
                            )
                            try:
                                _test_enrollment_failure_point('AFTER_SQLITE_COMMIT')
                            except Exception:
                                return 409, api_error(
                                    'SQLite committed but enrollment finalization is pending; retry with the same identity and enrollment code',
                                    'RECOVERY_REQUIRED',
                                )

                        if record is not None and enroll_path is not None:
                            record['bound_machine_id'] = machine_id
                            record['used_at'] = record.get('used_at') or now_iso
                            record['last_used_at'] = now_iso
                            if operation_id:
                                record['operation_id'] = operation_id
                            else:
                                record.pop('operation_id', None)
                            try:
                                self.save_enrollment(enroll_path, record)
                            except Exception:
                                # A committed SQLite projection is reconciled from
                                # the durable journal on the next same-credential
                                # retry; do not claim a cross-store rollback.
                                raise
                            if enrollment_journal is not None:
                                enrollment_journal = dict(
                                    enrollment_journal, phase='record_committed'
                                )
                                self.write_enrollment_transaction(
                                    enrollment_journal_path, enrollment_journal
                                )
                            try:
                                _test_enrollment_failure_point(
                                    'AFTER_ENROLLMENT_RECORD_COMMIT'
                                )
                            except Exception:
                                # Enrollment record already committed with registry.
                                # Leave recoverable committed generation; do not
                                # resurrect an unused enrollment code.
                                raise
                            completed = self.complete_bootstrap_for_enrollment(
                                record.get('id') or enrollment_id, machine_id
                            )
                            if not completed:
                                return 409, api_error(
                                    'SQLite and registry committed but bootstrap ticket completion is pending; retry with the same identity and enrollment code',
                                    'RECOVERY_REQUIRED',
                                )
                            if enrollment_journal is not None:
                                enrollment_journal = dict(
                                    enrollment_journal, phase='ticket_consumed'
                                )
                                self.write_enrollment_transaction(
                                    enrollment_journal_path, enrollment_journal
                                )
                            try:
                                _test_enrollment_failure_point('AFTER_BOOTSTRAP_CONSUME')
                            except Exception:
                                # Bootstrap already consumed; leave recoverable committed
                                # generation (registry + enrollment bound). Do not resurrect
                                # an unused enrollment code after bootstrap was spent.
                                raise
                        if enrollment_journal_path is not None:
                            unlink_quiet(enrollment_journal_path)
                        response_mac_key = None
        except RegistrySchemaError as exc:
            print('allocator registry error: %s' % exc, flush=True)
            return 500, api_error(
                'registry schema is invalid', 'REGISTRY_INVALID'
            )
        except PortRangeExhausted as exc:
            print('allocator port range exhausted: %s' % exc, flush=True)
            return 500, api_error(
                'no free ports remain in the configured range',
                'PORT_RANGE_EXHAUSTED',
            )
        except OSError as exc:
            print('allocator persist error: %s' % exc, flush=True)
            if (not identity_auth and enrollment_id
                    and self.enrollment_transaction_path(enrollment_id).exists()):
                return 409, api_error(
                    'initial enrollment is committed or ambiguous; retry with the same identity and enrollment code',
                    'RECOVERY_REQUIRED',
                )
            return 500, api_error(
                'failed to persist registry', 'SERVER_MUTATION_FAILED'
            )
        except RuntimeError as exc:
            print('allocator runtime error: %s' % exc, flush=True)
            if (not identity_auth and enrollment_id
                    and self.enrollment_transaction_path(enrollment_id).exists()):
                return 409, api_error(
                    'initial enrollment is committed or ambiguous; retry with the same identity and enrollment code',
                    'RECOVERY_REQUIRED',
                )
            return 500, api_error(
                'internal server error', 'SERVER_MUTATION_FAILED'
            )

        response_payload = {
            'frp_server': cfg_public_host(self.cfg),
            'frp_server_port': cfg_frp_control_public_port(self.cfg),
            'frp_transport': cfg_frp_transport(self.cfg),
            'services': allocated,
        }
        response_payload['public_hostname'] = cfg_public_hostname(self.cfg)
        if identity_auth:
            mac_secret = response_mac_key
            if not mac_secret:
                return 500, api_error(
                    'management response authentication is not available',
                    'SERVER_MUTATION_FAILED',
                )
            if authority_receipt is not None:
                response_payload.update(authority_receipt)
            response_payload['request_nonce'] = str(
                headers.get('X-Mgmt-Nonce') or ''
            ).strip().lower()
            response_payload['response_hmac'] = MGMT.hmac_hex(
                mac_secret, canonical_json(response_payload)
            )
            return 200, response_payload

        secret = record['secret']
        token_ciphertext = encrypt_token(read_text(self.token_file), secret)
        response_payload['token_ciphertext'] = token_ciphertext
        if issued_mac:
            response_payload['mgmt_status'] = 'enrolled'
        response_payload['response_hmac'] = hmac_hex(secret, canonical_json(response_payload))
        return 200, response_payload




    def authenticate_mgmt_read(self, headers, body=b''):
        """Authenticate a management identity for read-only allocator GETs."""
        machine_id = str(
            headers.get('X-Machine-Id')
            or headers.get('X-Machine-ID')
            or headers.get('X-Client-Id')
            or ''
        ).strip()
        if MID is not None:
            try:
                machine_id = MID.validate_machine_id(machine_id, required=True)
            except MID.MachineIdError as exc:
                return None, str(exc)
        elif not machine_id:
            return None, 'missing machine id'
        with self.registry_lock():
            state = self.load_registry()
            client = (state.get('clients') or {}).get(machine_id)
            error, now, nonce = self.verify_mgmt_against_client(
                client, machine_id, headers, body
            )
            if error:
                return None, error
            if nonce:
                nonce_error = self.commit_nonce(machine_id, nonce, int(time.time()))
                if nonce_error:
                    return None, nonce_error
            return machine_id, None

    def list_profiles_payload(self):
        # Service Profiles JSON store retired; Published Services / presets are canonical.
        return []

    def get_profile_payload(self, selector):
        raise KeyError('service profiles retired; use published-service / service-preset')



class DeferredAllocatorClaim:
    """Retain the exact TLS session after admission, not an exported raw FD.

    A fresh request-owned plane is opened on a wake. No connection or
    registry lock is held while waiting. The original signed admission
    and nonce are never replayed.
    """
    def __init__(self, handler, allocator, plane, auth, limit, hold, execution=None):
        self.handler = handler
        # Carried only by an account-bound claim, so that its resume checks it again.
        self._resume_options = {} if execution is None else {'execution': execution}
        self.allocator = allocator
        self.db_file = Path(plane.db_file)
        self.db_identity = plane._db_ident
        self._first_step = True
        self.auth = auth
        self.limit = limit
        self.deadline = time.monotonic() + hold
        self.coordinator = handler.server.native_deferred
        self.token = 0
        self.subscription = None
        self._lock = threading.RLock()
        self._closed = False
        self._owns_response = False

    def register(self):
        from drlink_db_watch import get_watcher
        with self._lock:
            self.token = self.coordinator.reserve(self)
            if not self.token:
                return False
            try:
                # Register BEFORE the post-admission look on the first
                # continuation. An earlier commit is found by that look.
                self.subscription = get_watcher(self.db_file).subscribe(
                    "claim", self.auth.machine_id,
                    on_signal=lambda: self.coordinator.notify(self.token))
                self.handler.server.defer_current_request(
                    lambda: self.coordinator.arm(self.token),
                    lambda: self.coordinator.cancel(self.token))
                self._owns_response = True
                self.handler._deferred_response = True
                # HTTP/1.1 permits a server to close after a response.
                # Never keep a dedicated idle handler for a held claim,
                # even when the client originally requested keep-alive.
                self.handler.close_connection = True
                return True
            except BaseException:
                self.coordinator.cancel(self.token)
                raise

    def _idle_probe(self):
        reader = getattr(self.handler.server, "idle_probe_reader", None)
        if reader is not None:
            path = RP.db_path(RP.root_from_cfg(self.allocator.cfg))
            return reader.probe(path, self.db_file, self.db_identity,
                                self.auth.machine_id, self._idle_probe_fresh)
        return self._idle_probe_fresh()

    def _idle_probe_fresh(self):
        # This read-only hint cannot authorize, claim or return a response.
        # Do not open a write/migration connection on every idle timer tick.
        # First look, expiry, changed DB, errors, and any queued row go through
        # the original fully validated request-owned plane.
        import sqlite3
        from drlink_control_db import connect_read_only, ControlPlaneError
        from contextlib import closing
        try:
            path = RP.db_path(RP.root_from_cfg(self.allocator.cfg))
            st = path.stat()
            if path != self.db_file or (st.st_dev, st.st_ino) != self.db_identity:
                return False
            with closing(connect_read_only(path=path)) as conn:
                with closing(conn.execute(
                        "SELECT 1 FROM ai_jobs WHERE status='queued' AND client_id=? LIMIT 1",
                        (self.auth.machine_id,))) as cursor:
                    idle = cursor.fetchone() is None
                st = path.stat()
                return idle and (st.st_dev, st.st_ino) == self.db_identity
        except (OSError, sqlite3.Error, ControlPlaneError):
            return False

    def _agent_gone(self):
        """True once the Agent closed this connection, for example by restarting.

        A job claimed for a closed connection reaches nobody and only times out,
        so the wait must end without a claim. Only the hang-up state is read; the
        TLS stream is left alone.
        """
        try:
            poller = select.poll()
            poller.register(self.handler.request, getattr(select, 'POLLRDHUP', 0x2000))
            return bool(poller.poll(0))
        except (AttributeError, OSError, TypeError, ValueError):
            return False  # No hang-up report on this platform: wait as before.

    def step(self):
        with self._lock:
            if self._closed or self._agent_gone():
                return None
            first = self._first_step
            self._first_step = False
            if not first and time.monotonic() < self.deadline and self._idle_probe():
                return max(0, min(1.0, self.deadline-time.monotonic()))
            plane = self.allocator.open_ai_request_plane()
            if plane is None:
                result = (503, api_error('control plane unavailable', 'SERVER_MUTATION_FAILED'))
            else:
                try:
                    # A restored database may have the identical pathname but
                    # a different inode. A parked admission must not be carried
                    # into that replacement or a now-unidentifiable database.
                    if (Path(plane.db_file) != self.db_file
                            or self.db_identity is None
                            or plane._db_ident != self.db_identity
                            or plane._db_file_ident() != self.db_identity):
                        result = (503, api_error('control plane changed', 'SERVER_MUTATION_FAILED'))
                    else:
                        result = MGMT_SYNC.resume_deferred_ai_claim(
                            plane, self.auth, self.limit, time.monotonic() >= self.deadline,
                            **self._resume_options)
                finally:
                    _close_control_plane(plane, 'deferred management claim')
            if result is None:
                return max(0, min(1.0, self.deadline-time.monotonic()))
            self.handler.send_json(result[0], result[1], close=True)
            return None

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                if self.subscription is not None:
                    self.subscription.close()
                    self.subscription = None
            finally:
                # Close only the handler's own TLS socket and stream
                # wrappers; no descriptor duplication or raw TLS reads.
                if self._owns_response:
                    try:
                        self.handler._finish_deferred()
                    finally:
                        self.handler.server.shutdown_request(self.handler.request)


def make_handler(allocator,*,native_source_observer=None):
    if native_source_observer is not None:
        from drlink_mcp_tls import NativeManagementSourceObserver
        root=Path(RP.root_from_cfg(allocator.cfg) or '/').resolve()
        if (not isinstance(native_source_observer,NativeManagementSourceObserver)
                or native_source_observer.root!=root
                or (root==Path('/') and (
                    native_source_observer.installed_service!='drlink-allocator.service'
                    or Path(allocator.config_path)!=Path('/etc/drlink/config.json')))):
            raise ValueError('native source observer requires exact allocator authority')
    class Handler(BaseHTTPRequestHandler):
        server_version = 'drlink/1.2'
        timeout = ALLOCATOR_REQUEST_TIMEOUT_SEC
        protocol_version = 'HTTP/1.1'

        def setup(self):
            super().setup()
            try:
                self.request.settimeout(ALLOCATOR_REQUEST_TIMEOUT_SEC)
            except OSError:
                pass

        def finish(self):
            if not getattr(self, '_deferred_response', False):
                super().finish()

        def _finish_deferred(self):
            super().finish()

        def _defer_claim(self, plane, auth, limit, hold, execution=None):
            task = DeferredAllocatorClaim(self, allocator, plane, auth, limit, hold, execution)
            return task.register()

        def log_message(self, fmt, *args):
            # BaseHTTPRequestHandler includes the CONNECT request target in
            # its default request log. Keep tunnel authorities and credentials
            # out of allocator access/error logs; Controlled Egress retains its
            # structured destination decision records.
            if getattr(self, 'command', '') == 'CONNECT':
                return
            try:
                message = fmt % args
            except Exception:
                message = str(fmt)
            message = redact_allocator_log_path(message)
            print('%s - %s' % (self.address_string(), message), flush=True)

        def send_json(self, code, data, close=False):
            if getattr(self, '_response_write_failed', False):
                # A response may already be on the wire. Never emit a
                # second status line after an incomplete first response.
                raise ConnectionError("management response already failed")
            body = json.dumps(data).encode()
            try:
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                if close:
                    self.send_header('Connection', 'close')
                self.end_headers()
                native = getattr(self.server, 'native_framed_stream', None)
                if native is None:
                    self.wfile.write(body)
                else:
                    native.write(self.wfile.write, body, self.request)
            except BaseException:
                self._response_write_failed = True
                self.close_connection = True
                raise

        def _read_exact_management_body(self, length):
            native = getattr(self.server, 'native_framed_stream', None)
            body = (native.read(self.rfile, length) if native is not None
                    else self.rfile.read(length))
            if len(body) != length:
                raise OSError("incomplete management request body")
            return body

        def _reject_request_body(self, code, data, declared_length,
                                 transfer_encoding=None, has_content_length=False):
            """Refuse a request body without leaving it unread on the socket.

            A bounded body is consumed first so the sender finishes writing and
            then reads this answer; an unbounded or unparseable one is not read,
            and the connection is closed so its bytes can never be parsed as the
            next request.
            """
            if transfer_encoding is not None:
                if (not has_content_length and len(transfer_encoding) == 1 and
                        transfer_encoding[0].strip().lower() == 'chunked'):
                    self._drain_rejected_chunked_body()
            elif isinstance(declared_length, int) and \
                    0 < declared_length <= ALLOCATOR_REJECTED_BODY_DRAIN_LIMIT:
                remaining = declared_length
                deadline = time.monotonic() + \
                    ALLOCATOR_REJECTED_BODY_DRAIN_DEADLINE_SEC
                previous_timeout = self.request.gettimeout()
                try:
                    while remaining > 0:
                        left = deadline - time.monotonic()
                        if left <= 0:
                            break
                        self.request.settimeout(left)
                        read_once = getattr(self.rfile, 'read1', self.rfile.read)
                        chunk = read_once(min(4096, remaining))
                        if not chunk:
                            break
                        remaining -= len(chunk)
                except OSError as exc:
                    _note_best_effort_failure('rejected request body drain', exc)
                finally:
                    try:
                        self.request.settimeout(previous_timeout)
                    except OSError as exc:
                        _note_best_effort_failure('socket timeout restore', exc)
            self.send_json(code, data, close=True)

        def _drain_rejected_chunked_body(self):
            """Consume one bounded chunked body under the shared drain deadline."""
            deadline = time.monotonic() + ALLOCATOR_REJECTED_BODY_DRAIN_DEADLINE_SEC
            previous_timeout = self.request.gettimeout()
            drained = 0

            def read_bytes(count):
                left = deadline - time.monotonic()
                if left <= 0:
                    return b''
                self.request.settimeout(left)
                read_once = getattr(self.rfile, 'read1', self.rfile.read)
                return read_once(count)

            def read_line(limit):
                line = bytearray()
                while len(line) < limit:
                    byte = read_bytes(1)
                    if not byte:
                        return bytes(line)
                    line.extend(byte)
                    if line.endswith(b'\r\n'):
                        return bytes(line)
                return bytes(line)

            try:
                while True:
                    line = read_line(4097)
                    if not line or len(line) > 4096 or not line.endswith(b'\r\n'):
                        return
                    size_text = line[:-2].split(b';', 1)[0].strip()
                    if not size_text or any(c not in b'0123456789abcdefABCDEF' for c in size_text):
                        return
                    size = int(size_text, 16)
                    if size == 0:
                        trailer_bytes = 0
                        while True:
                            trailer = read_line(8193)
                            if not trailer or len(trailer) > 8192 or not trailer.endswith(b'\r\n'):
                                return
                            trailer_bytes += len(trailer)
                            if trailer_bytes > 8192:
                                return
                            if trailer == b'\r\n':
                                return
                    if size > ALLOCATOR_REJECTED_BODY_DRAIN_LIMIT - drained:
                        return
                    remaining = size
                    while remaining > 0:
                        chunk = read_bytes(min(65536, remaining))
                        if not chunk:
                            return
                        remaining -= len(chunk)
                    if read_line(2) != b'\r\n':
                        return
                    drained += size
            except OSError:
                return
            finally:
                try:
                    self.request.settimeout(previous_timeout)
                except OSError as exc:
                    _note_best_effort_failure('socket timeout restore', exc)

        def _send_bootstrap_headers(self, code, content_type, body):
            if isinstance(body, str):
                body = body.encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Pragma', 'no-cache')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.end_headers()
            self.wfile.write(body)

        def _request_path(self):
            parsed = urlparse(self.path)
            return parsed.path or '/'

        def _short_url_platform(self):
            parsed = urlparse(self.path)
            requested = (
                parse_qs(parsed.query, keep_blank_values=True)
                .get('platform', [''])[0]
                .strip()
                .lower()
            )
            if requested == 'windows':
                return 'windows'
            if requested == 'linux':
                return 'linux'
            user_agent = str(self.headers.get('User-Agent') or '')
            if 'powershell' in user_agent.lower():
                return 'windows'
            return 'linux'

        def _handle_entry_get(self, path):
            if ZT is None or not ZT.BOOTSTRAP_LOCATOR_RE.fullmatch(path[1:]):
                return False
            source = CREG.request_source_ip(self.client_address[0], self.headers)
            if allocator.entry_rate_limited(source):
                self._send_bootstrap_headers(429, 'text/plain; charset=utf-8', 'bootstrap unavailable\n')
                return True
            # Never accept a query, encoded path or client-selected platform.
            script = allocator.build_entry_script(path[1:]) if self.path == path else None
            if script is None:
                self._send_bootstrap_headers(404, 'text/plain; charset=utf-8', 'bootstrap unavailable\n')
                return True
            self._send_bootstrap_headers(200, 'text/plain; charset=utf-8', script)
            return True

        def _handle_short_url_get(self, path):
            match = SHORT_URL_PATH_RE.match(path)
            if not match:
                return False
            raw_ticket = match.group(1)
            # Safe uniform failure for invalid/expired/revoked/completed tickets.
            unavailable = 'bootstrap unavailable\n'
            if not allocator.short_url_bootstrap_available(raw_ticket):
                self._send_bootstrap_headers(
                    404, 'text/plain; charset=utf-8', unavailable
                )
                return True
            platform = self._short_url_platform()
            script = allocator.build_short_url_script(raw_ticket, platform)
            if not script:
                self._send_bootstrap_headers(
                    503, 'text/plain; charset=utf-8', unavailable
                )
                return True
            content_type = (
                'text/plain; charset=utf-8'
                if platform == 'windows'
                else 'text/x-shellscript; charset=utf-8'
            )
            self._send_bootstrap_headers(200, content_type, script)
            return True

        def _handle_artifact_get(self, path):
            if not path.startswith('/artifacts'):
                return False
            if QA is None:
                body = b'Required qualified artifact is not available on this DRLink Server.\n'
                self._send_bootstrap_headers(503, 'text/plain; charset=utf-8', body.decode('utf-8'))
                return True
            root = QA.installed_root()
            try:
                file_path = QA.resolve_http_path(root, path)
            except QA.ArtifactError:
                msg = QA.missing_artifact_error()
                self._send_bootstrap_headers(404, 'text/plain; charset=utf-8', msg)
                return True
            data = file_path.read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', QA.content_type_for(file_path))
            self.send_header('Content-Length', str(len(data)))
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
            return True

        def _with_slot(self, fn):
            # Connection-level bounding is enforced by BoundedThreadingMixIn
            # before the worker thread starts. A second semaphore here deadlocks.
            if BOUNDED is None:
                acquired = _REQUEST_SLOTS.acquire(blocking=False)
                if not acquired:
                    self.send_json(
                        503,
                        api_error('server is busy; retry later', 'SERVER_BUSY'),
                    )
                    return
                try:
                    return fn()
                finally:
                    _REQUEST_SLOTS.release()
            return fn()

        def _content_length(self, required=False):
            """Return one strict ASCII Content-Length, or None if invalid."""
            values = self.headers.get_all('Content-Length') or []
            if not values:
                return 0 if not required else None
            if len(values) != 1:
                return None
            value = values[0].strip()
            if not value or not value.isascii() or not value.isdigit():
                return None
            return int(value)

        def do_GET(self):
            # Installer relay uses an ordinary management-path GET Upgrade so
            # stock Nginx can route it on Single-443 (CONNECT is rejected by
            # nginx's parser before location selection).
            if self._request_path() == '/bootstrap/install-relay':
                self._handle_install_relay_upgrade()
                return

            def _handle():
                allocator.reload_cfg_if_changed()
                transfer_encoding = self.headers.get_all('Transfer-Encoding') or []
                length_values = self.headers.get_all('Content-Length') or []
                has_body = bool(transfer_encoding) or any(value.strip() not in ('', '0') for value in length_values)
                length = self._content_length()
                if has_body:
                    self._reject_request_body(
                        400, {'error': 'request body not supported'}, length,
                        transfer_encoding=transfer_encoding if transfer_encoding else None,
                        has_content_length=bool(length_values),
                    )
                    return
                if length is None:
                    self._reject_request_body(
                        400, {'error': 'invalid request body length'}, None,
                        has_content_length=True)
                    return
                path = self._request_path()
                if self._handle_entry_get(path):
                    return
                if self._handle_short_url_get(path):
                    return
                if self._handle_artifact_get(path):
                    return
                if path == '/healthz':
                    if native_source_observer is not None:
                        native_source_observer.observe(self.client_address[0],self.headers,path)
                    try:
                        allocator.load_registry()
                    except RegistrySchemaError as exc:
                        self.send_json(
                            503,
                            {
                                'status': 'unhealthy',
                                'error': str(exc),
                            },
                        )
                        return
                    payload = {'status': 'ok'}
                    project_version = read_project_version(
                        os.environ.get('FRP_DEPLOY_TEST_ROOT', '')
                    )
                    if project_version:
                        payload['project_version'] = project_version
                    # Supported upgrade order: server first, then clients.
                    # Clients may refuse updates when server is older.
                    payload['min_client_version'] = '2.1.1'
                    self.send_json(200, payload)
                    return
                if path == '/ca.crt':
                    ca_path = allocator.cfg.get('tls_ca_cert')
                    if not ca_path or not Path(ca_path).is_file():
                        self.send_json(
                            500, {'error': 'CA certificate is not available'}
                        )
                        return
                    body = Path(ca_path).read_bytes()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/x-pem-file')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if path == '/v1/profiles' or path.startswith('/v1/profiles/'):
                    if PROF is None:
                        self.send_json(
                            503,
                            api_error(
                                'service profiles are unavailable on this server',
                                'SERVER_MUTATION_FAILED',
                            ),
                        )
                        return
                    _mid, auth_error = allocator.authenticate_mgmt_read(self.headers, b'')
                    if auth_error:
                        self.send_json(
                            403, api_error(auth_error, classify_auth_error(auth_error))
                        )
                        return
                    try:
                        if path == '/v1/profiles':
                            self.send_json(
                                200, {'profiles': allocator.list_profiles_payload()}
                            )
                            return
                        selector = path[len('/v1/profiles/'):]
                        if not selector or '/' in selector:
                            self.send_json(404, {'error': 'not found'})
                            return
                        from urllib.parse import unquote
                        selector = unquote(selector)
                        self.send_json(200, allocator.get_profile_payload(selector))
                        return
                    except Exception as exc:
                        # ProfileError / KeyError -> 404
                        msg = str(exc) or 'profile not found'
                        lowered = msg.lower()
                        if 'unknown profile' in lowered or 'unavailable' in lowered:
                            self.send_json(404, api_error(msg, 'AUTH_FAILED'))
                            return
                        print('allocator profile error: %s' % exc, flush=True)
                        self.send_json(
                            500,
                            api_error('internal server error', 'SERVER_MUTATION_FAILED'),
                        )
                        return
                if path == '/v1/catalog' and MGMT_SYNC is not None:
                    plane = _open_control_plane(allocator.cfg)
                    if plane is None:
                        self.send_json(
                            503,
                            api_error(
                                'control plane unavailable',
                                'SERVER_MUTATION_FAILED',
                            ),
                        )
                        return
                    try:
                        handled = MGMT_SYNC.handle_allocator_http(
                            plane,
                            'GET',
                            path,
                            self.headers,
                            b'',
                            verifier=MGMT_SYNC.AllocatorMgmtVerifier(allocator),
                        )
                        if handled is not None:
                            self.send_json(handled[0], handled[1])
                            return
                    finally:
                        _close_control_plane(plane, 'catalog GET')
                self.send_json(404, {'error': 'not found'})

            self._with_slot(_handle)

        def _handle_install_relay_upgrade(self):
            """Authenticate the installer session before handing off the socket."""
            self.close_connection = True
            if INSTALL_GRANT is None:
                self.send_error(503, 'Controlled Egress unavailable')
                return
            if (self.headers.get_all('Transfer-Encoding') or
                    any(value.strip() not in ('', '0') for value in
                        (self.headers.get_all('Content-Length') or []))):
                self.send_error(400, 'installation relay body is not supported')
                return
            upgrades = self.headers.get_all('Upgrade') or []
            connections = self.headers.get_all('Connection') or []
            connection_tokens = [
                token.strip().lower()
                for value in connections for token in value.split(',')
            ]
            if (len(upgrades) != 1 or upgrades[0].strip().lower() != 'drlink-install/1'
                    or 'upgrade' not in connection_tokens):
                self.send_error(426, 'installation relay upgrade is required')
                return
            relay_auth = self.headers.get_all('Proxy-Authorization') or []
            targets = self.headers.get_all('X-DRLink-Install-Target') or []
            if len(relay_auth) != 1:
                self.send_error(407, 'one grant credential is required')
                return
            if len(targets) != 1:
                self.send_error(400, 'one installation target is required')
                return
            parsed_auth = INSTALL_GRANT.parse_relay_authorization(relay_auth[0])
            if parsed_auth is None:
                self.send_error(407, 'one grant credential is required')
                return
            grant_id, _session_secret = parsed_auth
            if not _INSTALL_RELAY_LIMITER.acquire(grant_id):
                self.send_error(503, 'installer relay capacity reached')
                return
            try:
                module, gateway = _install_egress_gateway(allocator)
                hostname, port = module.EG.parse_authority_host_port(targets[0])
                plane = _open_control_plane(allocator.cfg)
                if plane is None:
                    self.send_error(503, 'Controlled Egress unavailable')
                    return
                try:
                    store = INSTALL_GRANT.store_path_for(plane)
                finally:
                    plane.close()
                module.serve_install_connect(
                    gateway, self.request, hostname=hostname, port=port,
                    authorization=relay_auth[0], grant_module=INSTALL_GRANT,
                    grant_store=store, response_upgrade=True,
                )
            except Exception:
                # Never include target, request headers, or grant credentials.
                print('allocator installation relay failed closed', flush=True)
                try:
                    self.send_error(503, 'Installation transport unavailable')
                except OSError as exc:
                    _note_best_effort_failure('installation 503 response', exc)
            finally:
                _INSTALL_RELAY_LIMITER.release(grant_id)

        def do_CONNECT(self):
            """Installer CONNECT over the already established management TLS."""
            self.close_connection = True
            if INSTALL_GRANT is None:
                self.send_error(503, 'Controlled Egress unavailable')
                return
            if (self.headers.get_all('Transfer-Encoding') or
                    any(value.strip() not in ('', '0') for value in
                        (self.headers.get_all('Content-Length') or []))):
                self.send_error(400, 'CONNECT request body is not supported')
                return
            relay_auth = self.headers.get_all('Proxy-Authorization') or []
            if len(relay_auth) != 1:
                self.send_error(407, 'one grant credential is required')
                return
            upgrades = self.headers.get_all('Upgrade') or []
            connections = self.headers.get_all('Connection') or []
            connection_tokens = [
                token.strip().lower()
                for value in connections for token in value.split(',')
            ]
            if (len(upgrades) != 1 or upgrades[0].strip().lower() != 'drlink-install/1'
                    or 'upgrade' not in connection_tokens):
                self.send_error(426, 'installation CONNECT upgrade is required')
                return
            parsed_auth = INSTALL_GRANT.parse_relay_authorization(relay_auth[0])
            if parsed_auth is None:
                self.send_error(407, 'one grant credential is required')
                return
            grant_id, _session_secret = parsed_auth
            if not _INSTALL_RELAY_LIMITER.acquire(grant_id):
                self.send_error(503, 'installer relay capacity reached')
                return
            try:
                module, gateway = _install_egress_gateway(allocator)
                hostname, port = module.EG.parse_authority_host_port(self.path)
                plane = _open_control_plane(allocator.cfg)
                if plane is None:
                    self.send_error(503, 'Controlled Egress unavailable')
                    return
                try:
                    store = INSTALL_GRANT.store_path_for(plane)
                finally:
                    plane.close()
                module.serve_install_connect(
                    gateway, self.request, hostname=hostname, port=port,
                    authorization=relay_auth[0],
                    grant_module=INSTALL_GRANT, grant_store=store,
                    response_upgrade=True,
                )
            except Exception:
                # Do not log request headers, CONNECT authority, or credential.
                print('allocator installation CONNECT failed closed', flush=True)
                try:
                    self.send_error(503, 'Installation transport unavailable')
                except OSError as exc:
                    _note_best_effort_failure('installation 503 response', exc)
            finally:
                _INSTALL_RELAY_LIMITER.release(grant_id)

        def do_POST(self):
            def _handle():
                allocator.reload_cfg_if_changed()
                path = self._request_path()
                transfer_encoding = self.headers.get_all('Transfer-Encoding') or []
                if transfer_encoding:
                    self._reject_request_body(
                        400, {'error': 'invalid request body length'}, None,
                        transfer_encoding=transfer_encoding,
                        has_content_length='Content-Length' in self.headers,
                    )
                    return
                length = self._content_length(required=True)
                # AI job completion may carry bounded file payloads (content_b64).
                relay_path=path in ('/v1/web-relay/review','/v1/web-relay/session','/v1/web-relay/material',
                                    '/v1/web-relay/status','/v1/web-relay/renew','/v1/web-relay/revoke','/v1/web-relay/promote')
                max_len = (4096 if relay_path and native_source_observer is not None else
                           1200 * 1024 if path == '/v1/ai-jobs/complete' else 65536)
                if length is None or length <= 0 or length > max_len:
                    self._reject_request_body(
                        400, {'error': 'invalid request body length'}, length
                    )
                    return
                try:
                    body = self._read_exact_management_body(length)
                except Exception:
                    self.send_json(
                        400, {'error': 'invalid request body length'}, close=True
                    )
                    return
                try:
                    if relay_path:
                        native_relay_owner=getattr(self.server,'native_relay_owner',None)
                        if native_source_observer is None:
                            native_relay_owner=None
                        elif native_source_observer.root==Path('/') and native_relay_owner is not None:
                            # Ordinary installed and recovery-only modes do
                            # not expose the qualification dispatch.
                            selected=self.server.native_relay_qualification_http_port
                            if selected is None or getattr(native_relay_owner.supervisor,'_qualification_http_port',None)!=selected:
                                native_relay_owner=None
                        if native_relay_owner is None:
                            self.send_json(404, {'error':'not found'})
                            return
                        if (self.server.native_relay_closing or
                                (self.server._relay_recovery_required and path in (
                                    '/v1/web-relay/session','/v1/web-relay/material','/v1/web-relay/renew','/v1/web-relay/promote')) or
                                Path(RP.root_from_cfg(allocator.cfg) or '/').resolve()!=native_source_observer.root):
                            self.send_json(503, {'error':'private relay lifecycle unavailable'},close=True)
                            return
                        def transport_check():
                            return (isinstance(self.request,ssl.SSLSocket)
                                    and self.request.server_side
                                    and self.request.context is self.server.ssl_context
                                    and self.request.version() is not None)
                        from frp_infrastructure_ports import web_relay_port_pool
                        # The supervisor compares types with the imported
                        # module; MGMT_SYNC is a separately loaded copy.
                        import drlink_mgmt_sync
                        # Serialize with the same owner lock used by reconciliation
                        # and shutdown. Recheck at the mutation boundary, not only
                        # before waiting for a busy supervisor.
                        with native_relay_owner.supervisor._lock:
                            if (self.server.native_relay_closing or
                                    self.server.native_relay_owner is not native_relay_owner or
                                    (self.server._relay_recovery_required and path in (
                                        '/v1/web-relay/session','/v1/web-relay/material','/v1/web-relay/renew','/v1/web-relay/promote'))):
                                handled=(503,{'error':'private relay lifecycle unavailable'})
                            else:
                                handled=native_relay_owner.supervisor.handle_private_management(
                                    'POST',path,self.headers,body,
                                    verifier=drlink_mgmt_sync.AllocatorMgmtVerifier(allocator),
                                    private_ports=sorted(web_relay_port_pool(allocator.cfg)),
                                    transport_check=transport_check,shared_frontend=native_relay_owner)
                        if handled is None:
                            raise ValueError('private relay dispatch unavailable')
                        self.send_json(handled[0],handled[1],close=True)
                        return
                    if path == '/enroll/preflight':
                        code, result = allocator.preflight_enrollment(
                            self.headers.get('X-Enrollment-ID', ''),
                            self.headers.get('X-Timestamp', ''),
                            self.headers.get('X-Signature', ''),
                            body,
                        )
                        self.send_json(code, result)
                        return
                    if path in ('/enroll', '/enroll/compensate'):
                        peer_host = ''
                        try:
                            peer_host = self.client_address[0]
                        except Exception:
                            peer_host = ''
                        code, result = allocator.enroll(
                            self.headers.get('X-Enrollment-ID', ''),
                            self.headers.get('X-Timestamp', ''),
                            self.headers.get('X-Signature', ''),
                            body,
                            headers=self.headers,
                            peer_host=peer_host,
                            compensation_only=(path == '/enroll/compensate'),
                        )
                        self.send_json(code, result)
                        return
                    if path in ('/bootstrap/entry/request', '/bootstrap/entry/redeem'):
                        source = CREG.request_source_ip(self.client_address[0], self.headers)
                        if self.path != path or allocator.entry_rate_limited(source):
                            self._send_bootstrap_headers(429, 'application/json',
                                json.dumps(api_error('bootstrap unavailable', 'BOOTSTRAP_RATE_LIMIT')))
                            return
                        payload = json.loads(body.decode('utf-8'))
                        handler = (allocator.request_entry_registration if path.endswith('/request')
                                   else allocator.redeem_entry_registration)
                        code, result = handler(payload)
                        self._send_bootstrap_headers(code, 'application/json', json.dumps(result))
                        return
                    if path == '/bootstrap/redeem':
                        code, result = allocator.redeem_bootstrap(body)
                        self.send_json(code, result)
                        return
                    if path == '/bootstrap/install-grant':
                        source = CREG.request_source_ip(self.client_address[0], self.headers)
                        if self.path != path or allocator.entry_rate_limited(source):
                            self._send_bootstrap_headers(
                                429, 'application/json',
                                json.dumps(api_error('bootstrap unavailable', 'BOOTSTRAP_RATE_LIMIT')),
                            )
                            return
                        plane = _open_control_plane(allocator.cfg)
                        if plane is None:
                            self.send_json(503, api_error(
                                'control plane unavailable', 'SERVER_MUTATION_FAILED'))
                            return
                        try:
                            peer_host = CREG.request_source_ip(
                                self.client_address[0], self.headers)
                            code, result = allocator.open_bootstrap_install_grant(
                                body, peer_host=peer_host, plane=plane)
                            self.send_json(code, result)
                        finally:
                            _close_control_plane(plane, 'bootstrap install grant')
                        return
                    if path in (
                        '/v1/remote-services',
                        '/v1/web-publications',
                        '/v1/remote-services-status',
                        '/v1/agent-lifecycle',
                        '/v1/ai-jobs/claim',
                        '/v1/ai-jobs/complete',
                        '/v1/install-grant',
                        '/v1/install-grant/close',
                    ) and MGMT_SYNC is not None:
                        maintenance = (allocator._request_spool_maintenance
                                       if path in ('/v1/ai-jobs/claim', '/v1/ai-jobs/complete')
                                       else None)
                        plane = (allocator.open_ai_request_plane()
                                 if maintenance is not None else _open_control_plane(allocator.cfg))
                        if plane is None:
                            self.send_json(
                                503,
                                api_error(
                                    'control plane unavailable',
                                    'SERVER_MUTATION_FAILED',
                                ),
                            )
                            return
                        try:
                            # A deferred response explicitly closes its
                            # connection, including a keep-alive request.
                            native_deferred = getattr(self.server, 'native_deferred', None)
                            defer_args = ({'defer_claim': self._defer_claim}
                                          if path == '/v1/ai-jobs/claim'
                                          and native_deferred is not None else {})
                            handled = MGMT_SYNC.handle_allocator_http(
                                plane,
                                'POST',
                                path,
                                self.headers,
                                body,
                                verifier=MGMT_SYNC.AllocatorMgmtVerifier(allocator),
                                peer_host=CREG.request_source_ip(
                                    self.client_address[0], self.headers),
                                **defer_args,
                            )
                            if handled is MGMT_SYNC.DEFERRED_CLAIM:
                                return
                            if handled is not None:
                                self.send_json(handled[0], handled[1])
                                return
                        finally:
                            _close_control_plane(plane, 'management POST')
                    self.send_json(404, {'error': 'not found'})
                except json.JSONDecodeError:
                    self.send_json(400, api_error('invalid JSON', 'AUTH_FAILED'))
                except RegistrySchemaError as exc:
                    print('allocator registry error: %s' % exc, flush=True)
                    self.send_json(
                        500,
                        api_error(
                            'registry schema is invalid', 'REGISTRY_INVALID'
                        ),
                    )
                except PortRangeExhausted as exc:
                    print(
                        'allocator port range exhausted: %s' % exc, flush=True
                    )
                    self.send_json(
                        500,
                        api_error(
                            'no free ports remain in the configured range',
                            'PORT_RANGE_EXHAUSTED',
                        ),
                    )
                except Exception as exc:
                    print('allocator request error: %s' % exc, flush=True)
                    self.send_json(
                        500,
                        api_error(
                            'internal server error', 'SERVER_MUTATION_FAILED'
                        ),
                    )

            # Classify the canonical request target before body/DB/nonce
            # work. Reserve capacity for completion/heartbeat/control.
            # A refused claim has no mutation or nonce side effect.
            if (self._request_path() == '/v1/ai-jobs/claim'
                    and getattr(self.server, 'native_deferred', None) is not None):
                if not self.server.try_claim_work():
                    self.close_connection = True
                    enc = self.headers.get_all('Transfer-Encoding') or []
                    self._reject_request_body(
                        503, api_error('server is busy; retry later', 'SERVER_BUSY'),
                        self._content_length(required=True), transfer_encoding=enc or None,
                        has_content_length='Content-Length' in self.headers)
                    return
                try:
                    self._with_slot(_handle)
                finally:
                    self.server.release_claim_work()
            else:
                self._with_slot(_handle)

        def do_DELETE(self):
            def _handle():
                allocator.reload_cfg_if_changed()
                path = self._request_path()
                transfer_encoding = self.headers.get_all('Transfer-Encoding') or []
                if transfer_encoding:
                    self._reject_request_body(
                        400, {'error': 'invalid request body length'}, None,
                        transfer_encoding=transfer_encoding,
                        has_content_length='Content-Length' in self.headers,
                    )
                    return
                length = self._content_length()
                length_values = self.headers.get_all('Content-Length') or []
                if length is None:
                    self._reject_request_body(
                        400, {'error': 'invalid request body length'}, None,
                        has_content_length=True)
                    return
                if length_values:
                    if length > 0 and (
                            not path.startswith(('/v1/remote-services/', '/v1/web-publications/')) or MGMT_SYNC is None):
                        self._reject_request_body(
                            400, {'error': 'request body not supported'}, length)
                        return
                if path.startswith(('/v1/remote-services/', '/v1/web-publications/')) and MGMT_SYNC is not None:
                    if length > 65536:
                        self._reject_request_body(
                            413, api_error('request body is too large', 'INVALID_REQUEST'),
                            length)
                        return
                    plane = _open_control_plane(allocator.cfg)
                    if plane is None:
                        self._reject_request_body(
                            503,
                            api_error('control plane unavailable', 'SERVER_MUTATION_FAILED'),
                            length,
                        )
                        return
                    try:
                        try:
                            raw = self._read_exact_management_body(length) if length else b''
                        except Exception:
                            self.send_json(400, {'error': 'invalid request body length'}, close=True)
                            return
                        handled = MGMT_SYNC.handle_allocator_http(
                            plane,
                            'DELETE',
                            path,
                            self.headers,
                            raw,
                            verifier=MGMT_SYNC.AllocatorMgmtVerifier(allocator),
                        )
                        if handled is not None:
                            self.send_json(handled[0], handled[1])
                            return
                    finally:
                        _close_control_plane(plane, 'management DELETE')
                self.send_json(404, {'error': 'not found'})

            self._with_slot(_handle)

    return Handler


def allocator_ssl_context(cfg):
    cert = str(cfg.get('tls_server_cert') or '').strip()
    key = str(cfg.get('tls_server_key') or '').strip()
    if not cert or not key:
        raise SystemExit(
            'ERROR: allocator TLS certificate or key is missing; refusing to start plain HTTP'
        )
    if not Path(cert).is_file() or not Path(key).is_file():
        raise SystemExit(
            'ERROR: allocator TLS certificate or key is missing; refusing to start plain HTTP'
        )
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    except AttributeError:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS)
    if hasattr(ssl, 'TLSVersion'):
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        context.options |= getattr(ssl, 'OP_NO_SSLv2', 0)
        context.options |= getattr(ssl, 'OP_NO_SSLv3', 0)
        context.options |= getattr(ssl, 'OP_NO_TLSv1', 0)
        context.options |= getattr(ssl, 'OP_NO_TLSv1_1', 0)
    try:
        context.load_cert_chain(certfile=cert, keyfile=key)
    except Exception as exc:
        raise SystemExit('ERROR: allocator TLS configuration is invalid: %s' % exc) from exc
    return context


class _InstalledRelayRecoveryFactory:
    """Own the installed supervisor and generation from the allocator worker.

    Construction is internal. By default derive the exact installed
    source-observation contract in the existing lifecycle worker, not on
    the accept loop. This is recovery-only until installed Web resources
    and Agent admission are qualified; main() does not select it.
    """
    def __init__(self, allocator, observer, contract=None, *, qualification_http_port=None):
        self.allocator=allocator
        self.observer=observer
        self.contract=contract
        self._given_contract=contract
        if qualification_http_port is not None:
            from frp_frontend import relay_installed_http_port, installed_relay_selection
            public=(qualification_http_port==80 and relay_installed_http_port(allocator.cfg)==80
                    and installed_relay_selection()==80)
            if type(qualification_http_port) is not int or not (public or 1024<qualification_http_port<=65535):
                raise ValueError('native relay requires exact installed HTTP selection')
            from frp_infrastructure_ports import web_relay_port_pool
            from frp_frontend import _external_reserved_ports
            if (not web_relay_port_pool(allocator.cfg)
                    or qualification_http_port in set(_external_reserved_ports(allocator.cfg))|{6443,6103}):
                raise ValueError('native relay qualification HTTP port conflicts with Server ports')
        self.qualification_http_port=qualification_http_port
        self.config_selected_port=None
        self._attempted=False
        self._resources=None
        self.assert_current()

    def assert_current(self):
        import drlink_mcp_tls as tls
        if (Path(self.allocator.config_path)!=Path('/etc/drlink/config.json')
                or Path(RP.root_from_cfg(self.allocator.cfg) or '/').resolve()!=Path('/')
                or type(self.observer) is not tls.NativeManagementSourceObserver
                or self.observer.root!=Path('/')
                or self.observer.installed_service!='drlink-allocator.service'
                or (self.contract is not None and (
                    type(self.contract) is not tls.NativeRelayManagementContract
                    or type(self.contract.source_observer) is not tls.NativeManagementSourceObservers
                    or self.contract.source_observer.allocator is not self.observer
                    or self.contract.source_observer.root!=Path('/')))):
            raise ValueError('installed relay recovery requires canonical allocator observation contract')
        tls._require_installed_source_service('drlink-allocator.service')
        if self.config_selected_port is not None:
            from frp_frontend import installed_relay_selection
            if installed_relay_selection()!=self.config_selected_port:
                raise ValueError('installed Relay selection changed; restart required')

    def ready(self):
        # Startup dependencies may not be ready while this service is
        # already accepting ordinary management. Observation is read-only;
        # no recovery attempt is made until the existing owners exist.
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        try:
            self.assert_current()
            tls.NativeSystemdFrontendIdentity._unit()
            frontend.InstalledNativeSourceTopology()
            tls.NativeMcpSourceObserverClient('/',tls._INSTALLED_MCP_CONTROL_SOCKET,installed=True)
            return True
        except (OSError,ValueError,KeyError,subprocess.SubprocessError):
            return False

    def __call__(self):
        import drlink_mcp_tls as tls
        self.assert_current()
        if self._attempted:
            raise ValueError('installed relay recovery cannot be replayed')
        self._attempted=True
        if self.contract is None:
            self.contract=tls.installed_relay_management_contract(self.observer)
            self.assert_current()
        path=Path('/usr/local/lib/drlink/frp-access-plugin.py')
        info=path.lstat()
        if (path.resolve(strict=True)!=path or not stat.S_ISREG(info.st_mode)
                or info.st_uid!=0 or info.st_mode&0o022):
            raise ValueError('installed access plugin identity unavailable')
        spec=importlib.util.spec_from_file_location('drlink_installed_relay_access',path)
        if spec is None or spec.loader is None:
            raise ValueError('installed relay access plugin unavailable')
        plugin=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(plugin)
        plane=RP.open_plane(self.allocator.cfg,root='/')
        cache=None
        generation=None
        try:
            cache=plugin.PolicyCache(Path('/etc/drlink/config.json'))
            supervisor=plugin.PrivateWebRelaySupervisor(plane,self.allocator,cache,
                workspace=Path('/run/drlink/allocator'),frps_binary=Path('/usr/local/bin/frps'),
                installed_observer=self.observer,
                qualification_http_port=self.qualification_http_port)
            supervisor._config_selected_qualification_port=self.config_selected_port
            proof=tls.NativeRelayRouteProof(port=self.contract.port,management=self.contract.control,
                relay_peers=supervisor.shared_control_route_peers,
                retired_names=supervisor.shared_control_retired_names,management_contract=self.contract)
            generation=tls.NativeInstalledRelayFrontendGeneration(verify_routes=proof)
            self.assert_current()
            owner=supervisor.open_recovered_frontend_owner(generation=generation)
            self._resources=(owner,plane,cache)
            return owner
        except BaseException as exc:
            if type(exc) is tls.RelayBaselineUnconfirmed:
                # Cold recovery had already settled and only the read-only
                # proof failed (for example a service still starting).
                self._attempted=False
            try:
                if generation is not None:
                    generation.close()
            finally:
                try:
                    if cache is not None:
                        cache._drop_idle()
                finally:
                    plane.close()
            raise

    def renew(self):
        """Allow one more cold recovery after the previous owner was released.

        The same journal, lease and baseline checks as a service start run
        again; nothing of the previous owner is carried over.
        """
        if self._resources is not None:
            raise ValueError('installed relay owner has not been released')
        self.contract=self._given_contract
        self._attempted=False

    def release(self,owner):
        # Called after the allocator has fenced and closed this exact owner.
        resources=self._resources
        if resources is None or resources[0] is not owner:
            raise ValueError('installed relay resource ownership mismatch')
        self._resources=None
        _,plane,cache=resources
        try:
            cache._drop_idle()
        finally:
            plane.close()


def make_allocator_server(allocator, host, port, context,*,native_source_observer=None,
                          native_relay_owner_factory=None):
    # Baseline proof needs an already-serving backend. Construct the owner
    # from the existing service lifecycle, not the accept loop or an HTTP
    # request. Installed recovery is selected only by the explicit internal service mode.
    from drlink_mcp_tls import relay_failure_reason
    root=Path(RP.root_from_cfg(allocator.cfg) or '/').resolve()
    installed_factory=None
    if native_relay_owner_factory is not None:
        if native_source_observer is None or not callable(native_relay_owner_factory):
            raise ValueError('native relay startup requires explicit isolated source observer')
        if root==Path('/'):
            if (type(native_relay_owner_factory) is not _InstalledRelayRecoveryFactory
                    or native_relay_owner_factory.allocator is not allocator
                    or native_relay_owner_factory.observer is not native_source_observer):
                raise ValueError('native relay startup requires explicit isolated source observer or installed recovery owner')
            native_relay_owner_factory.assert_current()
            installed_factory=native_relay_owner_factory
        elif type(native_relay_owner_factory) is _InstalledRelayRecoveryFactory:
            raise ValueError('installed relay recovery cannot bind an isolated allocator')
    handler = make_handler(allocator,native_source_observer=native_source_observer)
    if BOUNDED is None:
        raise SystemExit(BOUNDED_LOAD_ERROR)

    def _reject(request, _addr):
        # Overload path receives a raw TCP socket (TLS is deferred to workers).
        # Close without attempting an HTTP reply — clients expect TLS.
        BOUNDED.close_quietly(request)

    class AllocatorServer(BOUNDED.BoundedThreadingMixIn, HTTPServer):
        max_concurrent = ALLOCATOR_MAX_CONCURRENT
        request_timeout = float(ALLOCATOR_REQUEST_TIMEOUT_SEC)
        handshake_timeout = float(ALLOCATOR_TLS_HANDSHAKE_TIMEOUT_SEC)
        daemon_threads = True
        reject_callback = staticmethod(_reject)
        ssl_context = context
        idle_probe_reader = None
        native_relay_owner = None
        native_relay_qualification_http_port = (installed_factory.qualification_http_port
                                                if installed_factory is not None else None)
        native_relay_closing = False
        _relay_job = None
        _relay_next = 0.0
        _relay_recovery_required = False
        # Ordinary management keeps running while web publication is fenced.
        # Repeat the cold recovery of a service start, ever less often.
        RELAY_RECOVERY_DELAYS = (5.0,60.0,300.0,900.0)
        RELAY_RECOVERY_SETTLED = 1800.0
        _relay_recovery_attempts = 0
        _relay_recovery_due = None
        # Only a new service invocation proves that every process of a claimed
        # lane ended. Such a recovery restarts this service, first after this wait.
        RELAY_RESTART_INTERVAL = 30.0
        RELAY_STABLE_SECONDS = 120.0
        _relay_stable_since = None

        def __init__(self,*args,**kwargs):
            self._relay_state_lock=threading.Lock()
            self._relay_start_attempted=False
            super().__init__(*args,**kwargs)

        def attach_native_relay_owner(self,owner):
            from drlink_mcp_tls import (NativeRelayFrontendGeneration,NativeRelayRouteProof,
                NativeRelayManagementContract,NativeManagementSourceObservers,
                NativeInstalledRelayFrontendGeneration,_installed_control_transaction_owner)
            root=Path(RP.root_from_cfg(allocator.cfg) or '/').resolve()
            generation=owner.generation
            supervisor=owner.supervisor
            if (self.native_relay_owner is not None or self.native_relay_closing
                    or (root==Path('/') and (installed_factory is None
                        or type(generation) is not NativeInstalledRelayFrontendGeneration
                        or installed_factory._resources is None
                        or installed_factory._resources[0] is not owner
                        or getattr(supervisor,'_qualification_http_port',None)!=self.native_relay_qualification_http_port))
                    or native_source_observer is None
                    or not isinstance(context,ssl.SSLContext) or context.protocol!=ssl.PROTOCOL_TLS_SERVER
                    or not isinstance(generation,NativeRelayFrontendGeneration)
                    or generation.base!=root or supervisor._allocator is not allocator
                    or Path(supervisor._plane.root).resolve()!=root
                    or not isinstance(generation.verify_routes,NativeRelayRouteProof)
                    or not isinstance(generation.verify_routes.management_contract,NativeRelayManagementContract)
                    or not isinstance(generation.verify_routes.management_contract.source_observer,
                                      NativeManagementSourceObservers)
                    or generation.verify_routes.management_contract.source_observer.allocator is not native_source_observer
                    or owner.blocked or owner._web_stage is not None
                    or generation.reload_pending or generation.verified_generation is None
                    or not generation.verified_generation[1]
                    or generation.verified_generation[0]!=owner.sha256):
                raise ValueError('native relay requires exact verified isolated generation owner')
            # An empty-generation proof can go stale between construction
            # and service attachment. Recheck actual owner, workers and bytes
            # under the supervisor lock before publishing the dispatch owner.
            with supervisor._lock:
                try:
                    if root==Path('/'):
                        installed_factory.assert_current()
                        _installed_control_transaction_owner(root,generation.reload_exact,
                                                             generation.verify_exact)
                    receipt=generation.verified_generation
                    current=(not owner.blocked and owner._web_stage is None
                        and not generation.reload_pending and receipt is not None
                        and receipt[0]==owner.sha256
                        and generation._master_current()
                        and frozenset(generation._workers())==receipt[1]
                        and hashlib.sha256(generation.path.read_bytes()).hexdigest()==receipt[0]
                        and generation.verified_generation==receipt
                        and generation._master_current())
                except (OSError,ValueError,TypeError,AttributeError):
                    current=False
                with self._relay_state_lock:
                    if (not current or self.native_relay_owner is not None
                            or self.native_relay_closing or self._relay_recovery_required
                            or (native_relay_owner_factory is not None
                                and threading.current_thread() is not self._relay_job)):
                        raise ValueError('native relay requires exact verified isolated generation owner')
                    self.native_relay_owner=owner

        def _close_native_relay_owner(self,owner):
            try:
                owner.fence_service_shutdown()
            finally:
                try:
                    owner.generation.close()
                finally:
                    if installed_factory is not None:
                        installed_factory.release(owner)

        def _start_native_relay_owner(self):
            # Factory is private construction code, not configuration input.
            # It must recover/quarantine before returning an exact owner.
            owner=None
            try:
                if self.native_relay_closing:
                    return
                if installed_factory is not None and not installed_factory.ready():
                    with self._relay_state_lock:
                        self._relay_start_attempted=False
                        self._relay_next=time.monotonic()+5
                    return
                owner=native_relay_owner_factory()
                self.attach_native_relay_owner(owner)
            except Exception as exc:
                if (installed_factory is not None and owner is None
                        and type(exc).__name__=='RelayBaselineUnconfirmed'):
                    with self._relay_state_lock:
                        self._relay_start_attempted=False
                        self._relay_next=time.monotonic()+15
                    print('WARNING: native relay startup deferred (%s)'%relay_failure_reason(exc),flush=True)
                    return
                with self._relay_state_lock:
                    self._relay_recovery_required=True
                    attached=self.native_relay_owner is owner
                if owner is not None and not attached:
                    try:
                        # Never tear down a returned foreign owner. A factory
                        # must retain responsibility for resources it has not
                        # transferred to this exact allocator/root.
                        root=Path(RP.root_from_cfg(allocator.cfg) or '/').resolve()
                        if (owner.supervisor._allocator is not allocator
                                or owner.generation.base!=root
                                or Path(owner.supervisor._plane.root).resolve()!=root):
                            raise ValueError('foreign native relay owner')
                        self._close_native_relay_owner(owner)
                    except Exception:
                        print('WARNING: native relay startup cleanup requires recovery',flush=True)
                # Do not replay an ambiguous cold recovery or attach a
                # partial owner. Ordinary management remains available.
                print('WARNING: native relay startup requires recovery (%s)'%relay_failure_reason(exc),flush=True)

        def _relay_recovery_waiting(self):
            """True while a fenced installed relay is not yet due again."""
            now=time.monotonic()
            if self._relay_recovery_due is None:
                last=getattr(self,'_relay_recovery_last',None)
                if last is not None and now-last>=self.RELAY_RECOVERY_SETTLED:
                    self._relay_recovery_attempts=0
                step=min(self._relay_recovery_attempts,len(self.RELAY_RECOVERY_DELAYS)-1)
                self._relay_recovery_due=now+self.RELAY_RECOVERY_DELAYS[step]
            return now<self._relay_recovery_due

        def _relay_lanes_claimed(self):
            """Whether this service invocation started a process for a recorded lease.

            Lanes of an earlier invocation ended with it, and the ordinary
            cold recovery releases them.
            """
            import frp_frontend as frontend
            identity=frontend.installed_relay_boot_identity()
            def ended(claim):
                boot=claim.get('native_boot',{})
                return ('service_invocation' in boot
                        and boot['service_invocation']!=identity['service_invocation'])
            plane=RP.open_plane(allocator.cfg,root='/')
            try:
                with allocator.registry_lock():
                    leases,_=frontend._web_relay_leases_locked(plane)
                return any('runtime_claim' in lease and not ended(lease['runtime_claim'])
                           for lease in leases.values())
            finally:
                plane.close()

        def _self_restart_wait(self,*,note=False,settled=False):
            """Seconds until a recovery may restart this service again.

            The wait doubles with every such restart. A restart by an operator
            or an update does not count. Two minutes of publication, or half
            an hour without such a restart, start over.
            """
            key='web_relay_self_restart'
            plane=RP.open_plane(allocator.cfg,root='/')
            try:
                row=plane.conn.execute('SELECT value FROM system_meta WHERE key=?',(key,)).fetchone()
                try:
                    count,at=(int(v) for v in row[0].split()) if row else (0,0)
                except ValueError:
                    count,at=0,0
                age=time.time()-at
                # A clock set back says nothing about the past.
                if not 0<=age<self.RELAY_RECOVERY_SETTLED:
                    count=0
                if settled and row is None:
                    return 0
                if note or settled:
                    def writer():
                        if settled:
                            plane.conn.execute('DELETE FROM system_meta WHERE key=?',(key,))
                        else:
                            plane.conn.execute('INSERT OR REPLACE INTO system_meta(key,value) VALUES(?,?)',
                                               (key,'%d %d'%(count+1,int(time.time()))))
                        return {'operation':'web-relay-self-restart'}
                    plane.operate('web-relay-self-restart',
                        'Web publication is stable again' if settled else
                        'Web relay recovery restarts the Allocator',writer)
                    return 0
                return max(0,min(900,self.RELAY_RESTART_INTERVAL*2**(count-1))-age) if count else 0
            finally:
                plane.close()

        def _relay_settled(self,published):
            now=time.monotonic()
            if not published:
                self._relay_stable_since=None
            elif self._relay_stable_since is None:
                self._relay_stable_since=now
            elif self._relay_stable_since!=0 and now-self._relay_stable_since>=self.RELAY_STABLE_SECONDS:
                self._self_restart_wait(settled=True)
                self._relay_stable_since=0  # noted once

        def _recover_native_relay_owner(self):
            """Release the fenced owner and recover exactly as a restart would."""
            if self.native_relay_closing:
                return
            try:
                restart=self._relay_lanes_claimed()
                if not restart:
                    with self._relay_state_lock:
                        owner,self.native_relay_owner=self.native_relay_owner,None
                    if owner is not None:
                        self._close_native_relay_owner(owner)
                    installed_factory.renew()
            except Exception as exc:
                restart=True
                print('WARNING: native relay owner was not released (%s)'%relay_failure_reason(exc),flush=True)
            if restart:
                # Any other restart, by an operator or an update, costs no wait.
                wait=self._self_restart_wait()
                if wait>0:
                    self._relay_recovery_due=time.monotonic()+wait
                    return
                self._self_restart_wait(note=True)
                print('WARNING: native relay recovery restarts drlink-allocator',flush=True)
                signal.raise_signal(signal.SIGTERM)
                return
            self._relay_recovery_attempts+=1
            self._relay_recovery_last=time.monotonic()
            self._relay_recovery_due=None
            with self._relay_state_lock:
                self._relay_start_attempted=False
                self._relay_next=0.0
                self._relay_recovery_required=False
            print('native relay recovery attempt %d'%self._relay_recovery_attempts,flush=True)

        def _reconcile_native_relay(self):
            owner=self.native_relay_owner
            with owner.supervisor._lock:
                if self.native_relay_closing:
                    return
                try:
                    result=owner.reconcile_lifecycle()
                    if result.get('state')=='RECOVERY_REQUIRED':
                        self._relay_recovery_required=True
                        owner.blocked=True
                        owner.retire_ingress()
                except Exception as exc:
                    # Publish the recovery fence before releasing the dispatch
                    # lock. Keep durable records and prohibit new admission.
                    self._relay_recovery_required=True
                    owner.blocked=True
                    owner.retire_ingress()
                    print('WARNING: native relay reconciliation requires recovery (%s)'%relay_failure_reason(exc),flush=True)
                if owner.settling():
                    # Drained lanes and arrived relays are waited for, not polled
                    # at the pace of a generation that serves.
                    self._relay_next=time.monotonic()+1
                try:
                    owner.record_published_routes()
                    self._relay_settled(bool(owner.published_routes()))
                except Exception as exc:
                    # Only the display depends on it.
                    print('WARNING: published web routes not recorded (%s)'%relay_failure_reason(exc),flush=True)

        def service_actions(self):
            if self.idle_probe_reader is not None:
                self.idle_probe_reader.retire_idle()
            if native_source_observer is not None:
                with self._relay_state_lock:
                    idle=self._relay_job is None or not self._relay_job.is_alive()
                    if (not self.native_relay_closing and idle
                            and (not self._relay_recovery_required
                                 or installed_factory is not None and not self._relay_recovery_waiting())):
                        target=None
                        name=None
                        if self._relay_recovery_required:
                            target=self._recover_native_relay_owner
                            name='drlink-native-relay-recover'
                        elif (native_relay_owner_factory is not None
                                and self.native_relay_owner is None and not self._relay_start_attempted
                                and (installed_factory is None or time.monotonic()>=self._relay_next)):
                            self._relay_start_attempted=True
                            target=self._start_native_relay_owner
                            name='drlink-native-relay-start'
                        elif self.native_relay_owner is not None and time.monotonic()>=self._relay_next:
                            self._relay_next=time.monotonic()+5
                            target=self._reconcile_native_relay
                            name='drlink-native-relay-reconcile'
                        if target is not None:
                            # The same one-job slot covers startup and periodic
                            # reconciliation. Never block ordinary accepts.
                            self._relay_job=threading.Thread(target=target,name=name,daemon=True)
                            try:
                                self._relay_job.start()
                            except Exception:
                                self._relay_recovery_required=True
                                self._relay_job=None
            super().service_actions()

        def server_close(self):
            with self._relay_state_lock:
                self.native_relay_closing=True
                job=self._relay_job
            try:
                # The startup worker may exist before an owner is attached.
                # A late attachment cannot pass the closing-state CAS.
                if job is not None:
                    job.join(timeout=65)
                    if job.is_alive():
                        raise RuntimeError('native relay lifecycle shutdown unconfirmed')
                owner=self.native_relay_owner
                if owner is not None:
                    self._close_native_relay_owner(owner)
            finally:
                try:
                    super().server_close()
                finally:
                    if self.idle_probe_reader is not None:
                        self.idle_probe_reader.close()

        def prepare_request(self, request, client_address):
            """Wrap + handshake in the worker so accept() stays non-blocking."""
            del client_address
            ctx = self.ssl_context
            hs_timeout = float(self.handshake_timeout)
            request.settimeout(hs_timeout)
            ssl_sock = ctx.wrap_socket(
                request,
                server_side=True,
                do_handshake_on_connect=False,
            )
            try:
                ssl_sock.settimeout(hs_timeout)
                ssl_sock.do_handshake()
                ssl_sock.settimeout(float(self.request_timeout))
            except Exception:
                try:
                    ssl_sock.close()
                except OSError as exc:
                    _note_best_effort_failure('TLS handshake socket close', exc)
                raise
            return ssl_sock

    # Plain listen → accept raw → worker does bounded TLS handshake.
    # Wrapping the listening socket would run handshake inside accept() and
    # starve healthy clients when peers stall mid-ClientHello (AUDIT-004).
    server = AllocatorServer((host, port), handler)
    if RP is not None and MGMT_SYNC is not None:
        from drlink_control_db import IdleClaimProbeReader
        server.idle_probe_reader = IdleClaimProbeReader()
    return server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    parser.add_argument('--observe-native-source',action='store_true')
    parser.add_argument('--native-relay-recovery',action='store_true',help=argparse.SUPPRESS)
    parser.add_argument('--native-relay-qualification-http-port',type=int,help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.native_relay_qualification_http_port is not None and not args.native_relay_recovery:
        parser.error('native relay qualification requires explicit native relay recovery mode')

    allocator = Allocator(args.config)
    observer=None
    factory=None
    # Only the canonical installed unit consumes the same explicit selection
    # as MCP and boot preparation. Existing fixture flags retain their scope.
    from frp_frontend import relay_installed_http_port
    selected=relay_installed_http_port(allocator.cfg)
    if selected is not None:
        from frp_frontend import installed_relay_selection
        if (Path(args.config)!=Path('/etc/drlink/config.json')
                or installed_relay_selection()!=selected
                or args.native_relay_qualification_http_port not in (None,selected)):
            raise SystemExit('ERROR: installed Relay qualification selection mismatch')
        args.native_relay_recovery=True
        args.native_relay_qualification_http_port=selected
    if args.native_relay_recovery:
        from frp_infrastructure_ports import web_relay_port_pool
        if not web_relay_port_pool(allocator.cfg):
            raise SystemExit('ERROR: native relay requires an explicit private relay pool')
    if args.observe_native_source or args.native_relay_recovery:
        from drlink_mcp_tls import NativeManagementSourceObserver
        root=Path(RP.root_from_cfg(allocator.cfg) or '/').resolve(strict=True)
        if root!=Path('/') or Path(args.config)!=Path('/etc/drlink/config.json'):
            raise SystemExit('ERROR: installed source observation requires canonical Server config')
        observer=NativeManagementSourceObserver(root,installed_service='drlink-allocator.service')
        if args.native_relay_recovery:
            options=({'qualification_http_port':args.native_relay_qualification_http_port}
                     if args.native_relay_qualification_http_port is not None else {})
            factory=_InstalledRelayRecoveryFactory(allocator,observer,**options)
            factory.config_selected_port=selected
    try:
        allocator.load_registry()
    except RegistrySchemaError as exc:
        # Missing registry: stay up but unhealthy (/healthz=503, mutations fail).
        # Other schema/corruption errors remain fatal at boot.
        if not allocator.registry_present():
            print('ERROR: %s' % exc, flush=True)
        else:
            raise SystemExit(f'ERROR: {exc}') from exc
    try:
        import drlink_upgrade_reconcile as UR

        rec = UR.reconcile_from_allocator(allocator)
        if rec.get('ok') and rec.get('applied'):
            print(
                'upgrade reconcile applied clients=%s hosts=%s path=%s'
                % (
                    (rec.get('after') or rec.get('plan') or {}).get('sqlite_clients'),
                    (rec.get('after') or rec.get('plan') or {}).get('managed_hosts'),
                    rec.get('path') or '',
                ),
                flush=True,
            )
        elif rec.get('ok') and rec.get('skipped'):
            print('upgrade reconcile already converged', flush=True)
        elif not rec.get('ok'):
            print('WARNING: upgrade reconcile did not apply: %s' % rec.get('error'), flush=True)
    except Exception as exc:
        print('WARNING: upgrade reconcile failed (existing state preserved): %s' % exc, flush=True)
    allocator.cleanup_expired_enrollments()
    host = allocator.cfg.get('listen_host', '0.0.0.0')
    port = cfg_allocator_listen_port(allocator.cfg)
    if port is None:
        raise SystemExit('ERROR: allocator_listen_port is not configured')
    context = allocator_ssl_context(allocator.cfg)
    server = make_allocator_server(allocator, host, port, context,native_source_observer=observer,
                                   native_relay_owner_factory=factory)
    try:
        server.enable_native_ingress()
        server.enable_native_deferred()
        print(f'FRP allocator listening on https://{host}:{port}', flush=True)
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == '__main__':
    main()

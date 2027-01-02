#!/usr/bin/env python3
"""Pre-cutover snapshot and restore for the server installer.

Never rotates or deletes CA material, the Link Control token, the registry, or
reservations. Those paths are excluded from both snapshot and restore.

Managed project-file lists come from server-project-files.manifest.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

from frp_project_files import MANIFEST_NAME, load_entries, protected_exact, protected_prefixes, snapshot_rels

PROTECTED_EXACT = protected_exact()
PROTECTED_PREFIXES = protected_prefixes()
SNAPSHOT_RELS = tuple(snapshot_rels())

UNIT_NAMES = (
    'drlink-server.service',
    'drlink-allocator.service',
    'drlink-access.service',
    'drlink-egress.service',
    'drlink-tcp-egress.service',
    'drlink-frontend.service',
    'drlink-mcp-bridge.service',
    'drlink-mcp-tls-renew.timer',
    'drlink-web-manager.socket',
    'drlink-web-manager.service',
    'drlink-web-authority.socket',
    'drlink-web-authority.service',
    'drlink-relay.socket',
    'drlink-relay.service',
)

# Prior-stable names retired by frp_migrate_legacy_systemd_units. They are not
# current manifest entries: the manifest must not put frpctl back on PATH.
# Snapshot them anyway so a failed upgrade can restore the previous supervisor
# and CLI after that migration has already stopped and deleted them.
LEGACY_UNIT_NAMES = (
    'frps.service',
    'frpc.service',
    'frp-port-allocator.service',
    'frp-access-plugin.service',
    'frp-egress-gateway.service',
    'frp-frontend.service',
)
# Migration may install this unit while retiring frpc. If it did not exist
# before the snapshot, rollback must remove it again.
MIGRATION_CREATED_UNITS = (
    'drlink-client.service',
)
LEGACY_CLI_NAMES = (
    'frpctl',
    'frp-create-client',
    'frp-enrollments',
    'frp-enrollment-revoke',
    'frp-enrollment-purge',
    'frp-enroll-bulk',
    'frp-clients',
    'frp-client-info',
    'frp-client-set',
    'frp-groups',
    'frp-group-set',
    'frp-release-client',
    'frp-release-service',
    'frp-revoke-client',
    'frp-set-client-installer-url',
    'frp-server-set',
    'frp-server-status',
    'frp-project-update',
    'frp-backup',
    'frp-restore',
    'frp-support-bundle',
    'frp-update',
    'frp-upstream',
)


class ServiceStateQueryError(RuntimeError):
    """The pre-mutation systemd snapshot could not be read reliably."""


class Interrupted(RuntimeError):
    """The operator or the system asked this program to stop."""


class Interruption:
    """Ctrl-C, a lost terminal or a stop request while files change is a failure like any other: the earlier state returns."""

    SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def __init__(self):
        self._previous = {}

    def start(self):
        for number in self.SIGNALS:
            self._previous[number] = signal.signal(number, self._interrupt)

    def _interrupt(self, number, _frame):
        self.ignore()
        if number == signal.SIGHUP:  # writing to a terminal that is gone would end the return
            with open(os.devnull, 'r+b') as null:
                for stream in (0, 1, 2):
                    os.dup2(null.fileno(), stream)
        raise Interrupted('interrupted (%s)' % signal.Signals(number).name)

    def ignore(self):
        if self._previous:
            for number in self.SIGNALS:
                signal.signal(number, signal.SIG_IGN)

    def stop(self):
        for number, handler in self._previous.items():
            signal.signal(number, handler)
        self._previous = {}


def legacy_recovery_rels():
    rels = ['etc/systemd/system/%s' % name for name in LEGACY_UNIT_NAMES]
    rels.extend('etc/systemd/system/%s' % name for name in MIGRATION_CREATED_UNITS)
    for name in LEGACY_CLI_NAMES:
        rels.append('usr/local/bin/%s' % name)
        rels.append('usr/local/sbin/%s' % name)
    return tuple(rels)


def snapshot_paths():
    seen = set()
    ordered = []
    for rel in tuple(SNAPSHOT_RELS) + legacy_recovery_rels():
        if rel in seen:
            continue
        seen.add(rel)
        ordered.append(rel)
    return tuple(ordered)


def retired_rels(base):
    """Program files of the release under ``base`` that this release no longer has."""
    try:
        entries = load_entries(Path(base) / 'usr/local/lib/drlink' / MANIFEST_NAME)
    except (OSError, ValueError):
        return ()
    return tuple(e.dest for e in entries if e.cls in ('project', 'optional')
                 and e.dest.startswith('usr/local/lib/drlink/') and '..' not in Path(e.dest).parts
                 and e.dest not in SNAPSHOT_RELS)


def remove_retired(root, dest):
    """After a finished update. The snapshot holds them, so a rollback brings them back."""
    for rel in retired_rels(Path(dest) / 'files'):
        if (Path(dest) / 'files' / rel).is_file():
            (Path(root) / rel).unlink(missing_ok=True)


def service_capture_names():
    """Stop current/new units before restarting legacy supervisors."""
    ordered = list(UNIT_NAMES)
    for name in MIGRATION_CREATED_UNITS + LEGACY_UNIT_NAMES:
        if name not in ordered:
            ordered.append(name)
    return tuple(ordered)


def _is_protected(rel):
    rel = rel.lstrip('/')
    if rel in PROTECTED_EXACT:
        return True
    return any(rel.startswith(prefix) for prefix in PROTECTED_PREFIXES)


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def _systemctl_executable():
    hook = os.environ.get('FRP_INSTALL_TXN_HOOK_SYSTEMCTL')
    if hook:
        return hook
    return shutil.which('systemctl')


def _query_host_systemd():
    """Avoid touching host systemd from fixture trees unless a mock is injected."""
    if os.environ.get('FRP_INSTALL_TXN_HOOK_SYSTEMCTL'):
        return True
    if os.environ.get('FRP_SERVER_TEST_ROOT'):
        return False
    return _systemctl_executable() is not None


def _run_systemctl_query(args, timeout=5):
    exe = _systemctl_executable()
    if not exe:
        return None
    try:
        return subprocess.run(
            [exe, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _unit_existed_from_load(load_state):
    return load_state in ('loaded', 'masked', 'stub')


def _unit_existed(item):
    """Whether the unit existed before the transaction.

    Fresh-install units are typically LoadState=not-found while
    ``systemctl is-active`` still prints ``inactive``. Absence itself is
    the restored state; do not treat that inactive result as "must stop".
    """
    if item.get('existed') is not None:
        return bool(item.get('existed'))
    load_state = item.get('load_state')
    if load_state is not None:
        return _unit_existed_from_load(load_state)
    enabled = item.get('enabled')
    if enabled in (None, 'not-found'):
        return False
    return True


def _unit_state(unit):
    """Best-effort enabled/active/existence capture. Never raises."""
    state = {
        'unit': unit,
        'enabled': None,
        'active': None,
        'load_state': None,
        'existed': False,
        'query_errors': [],
    }
    if not _systemctl_executable():
        return state
    try:
        loaded = _run_systemctl_query(['show', '-p', 'LoadState', '--value', unit])
        if loaded is not None and (loaded.stdout or '').strip():
            state['load_state'] = (loaded.stdout or '').strip() or None
            state['existed'] = _unit_existed_from_load(state['load_state'])
        else:
            state['query_errors'].append('load_state')
    except (OSError, subprocess.SubprocessError):
        state['query_errors'].append('load_state')
    try:
        enabled = _run_systemctl_query(['is-enabled', unit])
        if enabled is not None and (enabled.stdout or '').strip():
            state['enabled'] = (enabled.stdout or '').strip() or None
        elif enabled is not None and enabled.returncode and state['load_state'] == 'not-found':
            # systemd before 253 names an absent unit only on standard error.
            state['enabled'] = 'not-found'
        else:
            state['query_errors'].append('enabled')
    except (OSError, subprocess.SubprocessError):
        state['query_errors'].append('enabled')
    try:
        active = _run_systemctl_query(['is-active', unit])
        if active is not None and (active.stdout or '').strip():
            state['active'] = (active.stdout or '').strip() or None
        else:
            state['query_errors'].append('active')
    except (OSError, subprocess.SubprocessError):
        state['query_errors'].append('active')
    if not state['existed'] and state.get('enabled') not in (None, 'not-found'):
        # Some systemd versions report is-enabled before LoadState is useful.
        state['existed'] = True
    return state


def capture_service_states(root):
    """Capture project unit and nginx ownership-relevant service state."""
    root = Path(root)
    if not _query_host_systemd():
        return {'units': [], 'skipped': True}
    units = [_unit_state(name) for name in service_capture_names()]
    nginx = _unit_state('nginx.service')
    return {'units': units, 'nginx': nginx, 'skipped': False}


def _service_state_query_failures(services):
    failures = []
    items = list(services.get('units') or [])
    if services.get('nginx'):
        items.append(services['nginx'])
    for item in items:
        errors = item.get('query_errors') or []
        if errors:
            failures.append('%s (%s)' % (item.get('unit') or 'unknown unit', ', '.join(errors)))
    return failures


def snapshot(root, dest, extra=None):
    root = Path(root)
    dest = Path(dest)
    service_states = capture_service_states(root)
    if not service_states.get('skipped'):
        failures = _service_state_query_failures(service_states)
        if failures:
            raise ServiceStateQueryError(
                'cannot capture pre-install service state: ' + '; '.join(failures)
            )
    files_dir = dest / 'files'
    files_dir.mkdir(parents=True, exist_ok=True)
    present = []
    absent = []
    for rel in snapshot_paths() + retired_rels(root):
        if _is_protected(rel):
            continue
        src = root / rel
        if src.is_file():
            target = files_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(src), str(target))
            os.chmod(target, _mode(src))
            owner = src.stat()
            present.append({'path': rel, 'mode': _mode(src), 'uid': owner.st_uid, 'gid': owner.st_gid})
        else:
            absent.append(rel)
    meta = {
        'present': present,
        'absent': absent,
        'services': service_states,
        'extra': extra or {},
    }
    (dest / 'metadata.json').write_text(
        json.dumps(meta, indent=2, sort_keys=True) + '\n', encoding='utf-8'
    )
    os.chmod(dest / 'metadata.json', 0o600)
    return meta


def assert_restore_authority(root, dest, meta, config=None):
    """Fail-closed execution-floor and approval-generation checks for a restore.

    Shared by the ordinary restore and the read-only rollback pre-check so the
    pre-check can never accept a snapshot that the restore would refuse.
    ``config`` is the configuration that will be in force when it is not the snapshot's.
    """
    root = Path(root)
    dest = Path(dest)
    files_dir = dest / 'files'
    from frp_server_config import (assert_server_execution_payload_compatible,
        load_server_execution_record,server_execution_migration_required,ConfigError,
        snapshot_owns_execution_migration)
    # Only the exact approval this snapshot's own upgrade migrated from the
    # prior operator profile may be undone with it; any other generation
    # (reapproval, withdrawal, foreign) keeps the floor.
    owned=snapshot_owns_execution_migration(root,dest)
    if not owned:
        assert_server_execution_payload_compatible(root,files_dir)
    # Software rollback is not execution-approval rollback. An ordinary
    # transaction's snapshot is taken under the existing lifecycle lock;
    # a different generation means it is not a valid authority snapshot.
    config_rel="etc/drlink/config.json"
    config_items=[item for item in meta.get("present") or [] if item.get("path")==config_rel]
    snapshot_config=files_dir/config_rel
    live_marker=server_execution_migration_required(root)
    if live_marker or (config_items and snapshot_config.is_file()):
        archived=None
        if config_items and snapshot_config.is_file():
            if snapshot_config.is_symlink():
                raise ConfigError("Unsafe software rollback config")
            archived=json.loads(snapshot_config.read_text(encoding="utf-8")) if config is None else config
        if owned and (len(config_items)!=1 or not isinstance(archived,dict)
                or "server_execution_identity" in archived or config_rel in (meta.get("absent") or [])):
            raise ConfigError("UEI_SECURITY_FLOOR: migrated approval snapshot is not a pre-migration configuration")
        if not owned and (live_marker or (isinstance(archived,dict) and "server_execution_identity" in archived)):
            live=load_server_execution_record(root) if live_marker else None
            if (len(config_items)!=1 or not isinstance(archived,dict)
                    or archived.get("server_execution_identity")!=live
                    or config_rel in (meta.get("absent") or [])):
                raise ConfigError("UEI_SECURITY_FLOOR: software rollback cannot replace local execution approval generation")
    return owned


def _restore_owner(tmp, item, target):
    """Give a restored file its recorded owner; service accounts read some files by group.

    A snapshot from a release that did not record ownership keeps the owner of
    the file it replaces.
    """
    uid, gid = item.get('uid'), item.get('gid')
    if uid is None or gid is None:
        if not target.is_file():
            return
        live = target.stat()
        uid, gid = live.st_uid, live.st_gid
    try:
        os.chown(tmp, int(uid), int(gid))
    except PermissionError:
        if os.geteuid() == 0:
            raise


FRONTEND_REL = 'etc/drlink/frontend.conf'
_RENDERER = 'def _render_current_frontend_config'
# Runs in a process of its own: the release on disk, not the one this program was started from, writes its frontend.
_RENDER_FRONTEND = '''
import sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
import drlink_mcp_tls as tls
base = Path(sys.argv[2]).resolve()
path = base / sys.argv[3]
if base == Path('/'):
    import frp_frontend
    getattr(frp_frontend, 'prepare_runtime', lambda: None)()
rendered, _port = tls._render_current_frontend_config(base)
tls._validate_frontend_candidate(path, rendered)
tls._write_public_file(path, rendered.encode('utf-8'), 0o600)
'''


def can_render_frontend(tree):
    """Whether the release under ``tree`` can write its frontend configuration on its own."""
    try:
        return _RENDERER in (Path(tree) / 'usr/local/lib/drlink/drlink_mcp_tls.py').read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError):
        return False


def render_frontend(root):
    """Write frontend.conf anew with the installed release, for the certificates and names of now.

    The file names certificate files that a renewal replaces and deletes. A stored copy can
    therefore name files that are gone, and the frontend would not start with it.
    """
    root = Path(root)
    try:
        done = subprocess.run(
            [sys.executable, '-I', '-B', '-c', _RENDER_FRONTEND, str(root / 'usr/local/lib/drlink'), str(root), FRONTEND_REL],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120, check=False)
    except subprocess.SubprocessError as exc:
        raise RuntimeError('the frontend configuration could not be written anew: %s' % type(exc).__name__) from exc
    if done.returncode:
        lines = done.stderr.decode('utf-8', 'replace').strip().splitlines()
        raise RuntimeError('the frontend configuration could not be written anew: %s'
                           % (lines[-1][:300] if lines else 'exit %d' % done.returncode))


def missing_frontend_files(root, text):
    """Certificate files that a frontend configuration names and that do not exist."""
    named = re.findall(r'^\s*ssl_certificate(?:_key)?\s+([^;\s]+);', text, re.M)
    return sorted({name for name in named if not Path(name).is_file()
                   and not (Path(root) / name.lstrip('/')).is_file()})


def put_back(root, files_dir, item):
    """Replace one live file by its stored copy, with the recorded mode and owner."""
    rel = str(item.get('path') or '')
    src = Path(files_dir) / rel
    if not src.is_file():
        return
    target = Path(root) / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + '.restore.tmp')
    shutil.copy2(str(src), str(tmp))
    mode = int(item.get('mode') or _mode(src))
    _restore_owner(tmp, item, target)
    os.chmod(tmp, mode)
    tmp.replace(target)


def replace_content(root, rel, data):
    """Write a live file anew. Services without root read it through its group or an access list: both stay."""
    target = Path(root) / rel
    tmp = target.with_name(target.name + '.restore.tmp')
    tmp.unlink(missing_ok=True)
    tmp.touch(0o600)
    tmp.write_bytes(data)
    shutil.copystat(str(target), str(tmp))
    _restore_owner(tmp, {}, target)
    tmp.replace(target)


def restore(root, dest, settings=None):
    """Bring the files of a snapshot back.

    ``settings`` names files that do not simply return: None leaves the file as it is,
    bytes are written in place of the snapshot's copy.
    """
    settings = settings or {}
    root = Path(root)
    dest = Path(dest)
    meta_path = dest / 'metadata.json'
    if not meta_path.is_file():
        return None
    meta = json.loads(meta_path.read_text(encoding='utf-8'))
    # The files replaced below include the modules this program runs from: load all it needs afterwards now.
    import sqlite3
    import drlink_control_db  # noqa: F401
    import frp_control_locks  # noqa: F401
    from frp_frontend import return_external_intent
    from frp_server_config import undo_unused_execution_cutover
    config_rel = 'etc/drlink/config.json'
    config = None
    if config_rel in settings:
        config = json.loads(settings[config_rel] or (root / config_rel).read_bytes())
    assert_restore_authority(root, dest, meta, config)
    files_dir = dest / 'files'
    for item in meta.get('present') or []:
        rel = str(item.get('path') or '')
        if not rel or _is_protected(rel) or rel in settings:
            continue
        put_back(root, files_dir, item)
    for rel in meta.get('absent') or []:
        rel = str(rel or '')
        if not rel or _is_protected(rel) or rel in settings:
            continue
        target = root / rel
        if target.is_file() or target.is_symlink():
            target.unlink()
    for rel, data in settings.items():
        if data is not None:
            replace_content(root, rel, data)
    try:
        return_external_intent(root, files_dir)
    except (OSError, ValueError) as exc:
        print('WARNING: %s could not be returned to the older format (%s)'
              % ('/etc/drlink/frontend-external-vhosts.json', exc), file=sys.stderr)
    try:
        undo_unused_execution_cutover(root, files_dir)
    except sqlite3.Error as exc:
        # The older release ignores these marks; only a later upgrade would miss hosts enrolled until then.
        print('WARNING: the execution cutover could not be undone (%s)' % type(exc).__name__, file=sys.stderr)
    return meta


def _systemctl(args, timeout=30):
    if os.environ.get('FRP_INSTALL_TXN_HOOK_SYSTEMD_FAIL') == '1':
        return False
    exe = _systemctl_executable()
    if not exe:
        return False
    try:
        result = subprocess.run(
            [exe, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _restore_enabled(unit, enabled):
    if enabled in ('enabled', 'enabled-runtime'):
        return _systemctl(['enable', unit], timeout=30)
    if enabled in ('disabled', 'disabled-runtime'):
        return _systemctl(['disable', unit], timeout=30)
    return True


CONTROL_SOCKET_UNIT = 'drlink-mcp-bridge.service'
CONTROL_SOCKET_DIRS = ('/run/drlink', '/run/drlink-mcp-control')
# Longer than RestartSec, so a service that dies right after its start is seen.
SETTLE_SECONDS = 3
# Older releases give the MCP authority 5 s to open the control DB and create its socket, and give up otherwise.
BRIDGE_START_SECONDS = 8
BRIDGE_ATTEMPTS = 5


def _control_socket(unit):
    shown = _run_systemctl_query(['show', '-p', 'Environment', '--value', unit])
    if shown is None:
        return None
    path = Path('/run/drlink/mcp-control.sock')
    for word in (shown.stdout or '').split():
        if word.startswith('DRLINK_MCP_CONTROL_SOCKET='):
            path = Path(word.split('=', 1)[1])
    return path


def _clear_stale_control_socket(unit):
    """Remove the control socket that a killed process left; True when the path is free.

    Releases without RuntimeDirectory= refuse to start while the path exists.
    Call only after the unit stopped. A socket that still answers, another file
    type and any other directory are left alone, and the restore fails instead.
    """
    path = _control_socket(unit)
    if path is None:
        return False
    if not os.path.lexists(path):
        return True
    if str(path.parent) not in CONTROL_SOCKET_DIRS or not stat.S_ISSOCK(os.lstat(path).st_mode):
        return False
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(3)
        if probe.connect_ex(str(path)) != errno.ECONNREFUSED:
            return False
    path.unlink()
    return True


def _invocations(units):
    """Which start of each unit is running; a crash and restart changes it."""
    found = {}
    for unit in units:
        shown = _run_systemctl_query(['show', '-p', 'InvocationID', '--value', unit])
        found[unit] = None if shown is None else (shown.stdout or '').strip()
    return found


def _bridge_stays_up(unit):
    """True once its authority answers, or when it outlived the time in which older releases give up."""
    first, end = _invocations([unit])[unit], time.monotonic() + BRIDGE_START_SECONDS
    while True:
        if first is None or _unit_state(unit).get('active') != 'active' or _invocations([unit])[unit] != first:
            return False
        path = _control_socket(unit)
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(3)
            if path is not None and probe.connect_ex(str(path)) == 0:
                return True
        if time.monotonic() >= end:
            return True
        time.sleep(0.5)


def _start_bridge(unit):
    """An older release loses its start against the other services opening a large control DB: try again."""
    for attempt in range(BRIDGE_ATTEMPTS):
        time.sleep(attempt * SETTLE_SECONDS)
        if not _systemctl(['stop', unit], timeout=60) or not _clear_stale_control_socket(unit):
            return False
        if _systemctl(['start', unit], timeout=60) and _bridge_stays_up(unit):
            return True
    return False


def _restore_active(unit, item):
    existed = _unit_existed(item)
    active = item.get('active')
    if not existed:
        # Fresh-install / previously absent: unit files were already removed.
        # reset-failed clears leftover NAMESPACE/start failures; ignore not-found.
        _systemctl(['reset-failed', unit], timeout=30)
        current = _unit_state(unit)
        if current.get('query_errors'):
            return False
        if current.get('active') in ('inactive', 'failed', 'unknown'):
            return True         # anything else runs, or is about to be started again
        if not _systemctl(['stop', unit], timeout=60):
            current = _unit_state(unit)
            if current.get('query_errors'):
                return False
            return current.get('active') != 'active'
        current = _unit_state(unit)
        if current.get('query_errors'):
            return False
        return current.get('active') != 'active'
    if active == 'active':
        if unit != CONTROL_SOCKET_UNIT:
            return _systemctl(['restart', unit], timeout=60)
        return _start_bridge(unit)
    if active in ('inactive', 'failed'):
        if not _systemctl(['stop', unit], timeout=60):
            return False
        current = _unit_state(unit)
        if current.get('query_errors'):
            return False
        return current.get('active') != 'active'
    return True


def _remove_enablement(root, unit):
    """An absent unit leaves no link that starts it at boot."""
    units = Path(root) / 'etc/systemd/system'
    for directory in [*units.glob('*.wants'), *units.glob('*.requires')]:
        link = directory / unit  # a pattern would not match a link to a missing file
        if link.is_symlink():
            link.unlink()


def apply_service_states(meta, skip=False, root=None):
    """Restore enabled/active semantics for project units after file restore."""
    if skip or not meta:
        return True
    services = meta.get('services') or {}
    if services.get('skipped'):
        return True
    if not _systemctl_executable():
        return True
    # Do not mutate services when their current state cannot be observed.
    # Later verification must not confuse a query failure with an absent unit.
    answer = _run_systemctl_query(['show', '-p', 'Version', '--value'])
    if answer is None or answer.returncode or not (answer.stdout or '').strip():
        return False
    items = list(services.get('units') or [])
    if services.get('nginx'):
        items.append(services['nginx'])
    try:
        for item in items:
            if root is not None and item.get('unit') and not _unit_existed(item):
                _remove_enablement(root, str(item['unit']))
    except OSError:
        return False
    # The reload changes how the running bridge has to report to its watchdog, which would kill it and leave its
    # control socket behind. It stops first and comes back last, when the other services have opened the control DB.
    items.sort(key=lambda item: item.get('unit') == CONTROL_SOCKET_UNIT)
    if items and items[-1].get('unit') == CONTROL_SOCKET_UNIT:
        _systemctl(['stop', CONTROL_SOCKET_UNIT], timeout=60)
    # Units are observed as the restored files describe them. Until this reload
    # SELinux may refuse to say anything about a running unit whose file is gone.
    if not _systemctl(['daemon-reload'], timeout=30):
        return False
    for item in items:
        unit = str(item.get('unit') or '')
        if not unit:
            continue
        current = _unit_state(unit)
        if current.get('query_errors'):
            return False
    for item in items:
        unit = str(item.get('unit') or '')
        if not unit or item is services.get('nginx'):
            continue
        if _unit_existed(item):
            if not _restore_enabled(unit, item.get('enabled')):
                return False
        if not _restore_active(unit, item):
            return False
    nginx = services.get('nginx') or {}
    if nginx:
        if _unit_existed(nginx):
            if not _restore_enabled('nginx.service', nginx.get('enabled')):
                return False
        if not _restore_active('nginx.service', nginx):
            return False
    return True


def verify_service_states(meta, skip=False):
    if skip or not meta:
        return True
    services = meta.get('services') or {}
    if services.get('skipped'):
        return True
    if not _systemctl_executable():
        return True
    running = [str(item['unit']) for item in services.get('units') or []
               if item.get('unit') and _unit_existed(item) and item.get('active') == 'active']
    before = _invocations(running)
    if running:
        time.sleep(SETTLE_SECONDS)
    for item in services.get('units') or []:
        unit = str(item.get('unit') or '')
        if not unit:
            continue
        current = _unit_state(unit)
        if current.get('query_errors'):
            return False
        if not _unit_existed(item):
            if current.get('active') == 'active':
                return False
            continue
        expected_enabled = item.get('enabled')
        expected_active = item.get('active')
        if expected_enabled in ('enabled', 'enabled-runtime'):
            if current.get('enabled') not in ('enabled', 'enabled-runtime', 'static'):
                return False
        if expected_active == 'active' and current.get('active') != 'active':
            return False
        if expected_active in ('inactive', 'failed') and current.get('active') == 'active':
            return False
    if None in before.values() or _invocations(running) != before:
        return False
    nginx = services.get('nginx') or {}
    if nginx:
        current = _unit_state('nginx.service')
        if current.get('query_errors'):
            return False
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description='Server installer snapshot/restore')
    parser.add_argument('action', choices=('snapshot', 'restore', 'remove-retired'))
    parser.add_argument('--root', required=True)
    parser.add_argument('--dest', required=True)
    parser.add_argument(
        '--apply-services',
        action='store_true',
        help='After restore, re-apply captured unit enabled/active state',
    )
    args = parser.parse_args(argv)
    if args.action == 'snapshot':
        try:
            snapshot(args.root, args.dest)
        except ServiceStateQueryError as exc:
            sys.stderr.write('ERROR: %s\n' % exc)
            return 1
        return 0
    if args.action == 'remove-retired':
        remove_retired(args.root, args.dest)
        return 0
    meta = restore(args.root, args.dest)
    if meta is None:
        sys.stderr.write('ERROR: install snapshot metadata is missing\n')
        return 1
    frontend = Path(args.root) / FRONTEND_REL
    if (frontend.is_file() and can_render_frontend(args.root) and missing_frontend_files(
            args.root, frontend.read_text(encoding='utf-8', errors='replace'))):
        render_frontend(args.root)
    skip = bool(os.environ.get('FRP_SERVER_TEST_ROOT')) and not os.environ.get(
        'FRP_INSTALL_TXN_HOOK_SYSTEMCTL'
    )
    if args.apply_services:
        if not apply_service_states(meta, skip=skip, root=args.root):
            sys.stderr.write('ERROR: service-state restoration failed\n')
            return 1
        if not verify_service_states(meta, skip=skip):
            sys.stderr.write('ERROR: restored service state verification failed\n')
            return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

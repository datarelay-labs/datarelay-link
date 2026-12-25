#!/usr/bin/env python3
"""Controlled Egress policy plane for Data Relay.

LEGACY/MIGRATION state previously: /var/lib/drlink/egress-control.json

Separate from inbound Access Control. Default DENY / fail-closed.
Agentless authorization is source IP/CIDR + FQDN:port allowlists.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import functools
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import stat
import struct
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# Schema v3: protocol=http|https|tcp; tcp_relays for Fixed TCP Egress.
# Legacy v1 (port-only) migrates 80→http, 443→https; other ports fail closed.
# v2→v3 adds tcp_relays={} preserving all profile IDs/fields.
EGRESS_SCHEMA_VERSION = 3
EGRESS_SCHEMA_VERSION_V2 = 2
EGRESS_SCHEMA_VERSION_LEGACY = 1
DEFAULT_EGRESS_PATH = "/var/lib/drlink/egress-control.json"
DEFAULT_CONN_LOG_PATH = "/var/log/drlink/egress/connections.jsonl"
LEGACY_CONN_LOG_PATH = "/var/log/drlink/egress-conn.jsonl"

PROTOCOL_HTTP = "http"
PROTOCOL_HTTPS = "https"
PROTOCOL_TCP = "tcp"
VALID_PROTOCOLS = frozenset({PROTOCOL_HTTP, PROTOCOL_HTTPS, PROTOCOL_TCP})
VALID_HTTP_PROTOCOLS = frozenset({PROTOCOL_HTTP, PROTOCOL_HTTPS})

def _default_egress_listen_port() -> int:
    """Resolve the canonical default without requiring package imports.

    Installers and tests often load this file via importlib.util.spec_from_file_location,
    which does not put the sibling lib directory on sys.path.
    """
    try:
        from frp_infrastructure_ports import DEFAULT_EGRESS_LISTEN_PORT as port  # noqa: WPS433
        return int(port)
    except ImportError:
        # A file-based import below supports callers that load this module
        # without the sibling library directory on sys.path.
        pass
    try:
        import importlib.util
        here = Path(__file__).resolve().parent
        path = here / "frp_infrastructure_ports.py"
        if path.is_file():
            spec = importlib.util.spec_from_file_location(
                "frp_infrastructure_ports", str(path)
            )
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return int(mod.DEFAULT_EGRESS_LISTEN_PORT)
    except (ImportError, OSError, AttributeError, ValueError):
        # 6102 is the protocol's published default and remains the last
        # recovery path when both canonical module import routes are absent.
        pass
    return 6102


DEFAULT_LISTEN_ADDR = "0.0.0.0"
DEFAULT_LISTEN_PORT = _default_egress_listen_port()  # 6102 — outside published pool 6000-6098

PROFILE_ID_PREFIX = "egp_"
PROFILE_ID_HEX_LEN = 12
SOURCE_ID_PREFIX = "egs_"
DEST_ID_PREFIX = "egd_"
RELAY_ID_PREFIX = "etr_"
ENTRY_ID_HEX_LEN = 12

DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"

REASON_SOURCE_NOT_ALLOWED = "SOURCE_NOT_ALLOWED"
REASON_DESTINATION_NOT_ALLOWED = "DESTINATION_NOT_ALLOWED"
REASON_POLICY_INVALID = "POLICY_INVALID"
REASON_AUTHORIZATION_ERROR = "AUTHORIZATION_ERROR"
REASON_UNSAFE_DESTINATION = "UNSAFE_DESTINATION"
REASON_DNS_FAILURE = "DNS_FAILURE"
REASON_DNS_UNSAFE = "DNS_UNSAFE"
REASON_MALFORMED_REQUEST = "MALFORMED_REQUEST"
REASON_POST_CONNECT_TLS_IDENTITY_DENY = "POST_CONNECT_TLS_IDENTITY_DENY"
REASON_POLICY_REVOKED = "POLICY_REVOKED"
REASON_RESOURCE_LIMIT = "RESOURCE_LIMIT"
REASON_CONNECT_FAILURE = "CONNECT_FAILURE"
REASON_POLICY_UNHEALTHY = "POLICY_UNHEALTHY"
REASON_RELAY_DISABLED = "RELAY_DISABLED"
REASON_RELAY_RUNTIME_FAILURE = "RELAY_RUNTIME_FAILURE"

# Audit outcome vocabulary (connection/session correlated; no payloads/secrets).
AUDIT_CONNECTED = "CONNECTED"
AUDIT_POLICY_DENY = "POLICY_DENY"
AUDIT_DNS_FAILURE = "DNS_FAILURE"
AUDIT_DNS_UNSAFE = "DNS_UNSAFE"
AUDIT_CONNECT_FAILURE = "CONNECT_FAILURE"
AUDIT_POST_CONNECT_TLS_IDENTITY_DENY = "POST_CONNECT_TLS_IDENTITY_DENY"
AUDIT_POLICY_REVOKED = "POLICY_REVOKED"
AUDIT_RESOURCE_LIMIT = "RESOURCE_LIMIT"
AUDIT_CLIENT_CLOSED = "CLIENT_CLOSED"
AUDIT_UPSTREAM_CLOSED = "UPSTREAM_CLOSED"
AUDIT_IDLE_TIMEOUT = "IDLE_TIMEOUT"
AUDIT_RELAY_FAILURE = "RELAY_FAILURE"

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DESCRIPTION_MAX_LEN = 1024
HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

CONN_LOG_MAX_BYTES = 5 * 1024 * 1024
CONN_LOG_KEEP = 5

# Destination categories blocked after DNS resolution (SSRF / pivot guard).
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",  # RFC6598 Shared Address Space / CGNAT (not is_private)
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "100::/64",
        "2001::/32",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


class EgressError(Exception):
    """User-facing egress-control error."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def utc_now_iso() -> str:
    return utc_now().isoformat().replace("+00:00", "Z")


def deploy_root() -> str:
    return os.environ.get("FRP_DEPLOY_TEST_ROOT", "")


def _rooted(path: str | Path) -> Path:
    path = Path(path)
    root = deploy_root()
    if not root:
        return path
    text = str(path)
    if text.startswith("/"):
        return Path(root + text)
    return Path(root) / path


def egress_control_path(cfg: Optional[dict] = None) -> Path:
    configured = ""
    if isinstance(cfg, dict):
        configured = str(cfg.get("egress_control_file") or "").strip()
    if not configured:
        configured = os.environ.get("FRP_EGRESS_CONTROL_FILE", "") or DEFAULT_EGRESS_PATH
    return _rooted(configured)


def conn_log_path(cfg: Optional[dict] = None) -> Path:
    configured = ""
    if isinstance(cfg, dict):
        configured = str(cfg.get("egress_conn_log_file") or "").strip()
    if configured:
        return _rooted(configured)
    env = os.environ.get("FRP_EGRESS_CONN_LOG", "").strip()
    if env:
        return _rooted(env)
    path = _rooted(DEFAULT_CONN_LOG_PATH)
    # Default path: prefer new layout; fall back to legacy flat file when present.
    if not path.exists():
        legacy = _rooted(LEGACY_CONN_LOG_PATH)
        if legacy.is_file():
            return legacy
    return path


def listen_bind(cfg: Optional[dict] = None) -> tuple[str, int]:
    host = DEFAULT_LISTEN_ADDR
    port = DEFAULT_LISTEN_PORT
    if isinstance(cfg, dict):
        host = str(cfg.get("egress_listen_addr") or host).strip() or host
        raw_port = cfg.get("egress_listen_port")
        if raw_port is not None and str(raw_port).strip() != "":
            try:
                port = int(raw_port)
            except (TypeError, ValueError) as exc:
                raise EgressError("invalid egress_listen_port") from exc
    env_host = os.environ.get("FRP_EGRESS_LISTEN_ADDR", "").strip()
    env_port = os.environ.get("FRP_EGRESS_LISTEN_PORT", "").strip()
    if env_host:
        host = env_host
    if env_port:
        try:
            port = int(env_port)
        except ValueError as exc:
            raise EgressError("invalid FRP_EGRESS_LISTEN_PORT") from exc
    if port < 1 or port > 65535:
        raise EgressError("egress listen port out of range")
    return host, port


def egress_lock_path(path: Path) -> Path:
    return path.parent / (path.name + ".lock")


_LOCKS = None


def _locks():
    global _LOCKS
    if _LOCKS is None:
        existing = sys.modules.get("frp_control_locks")
        if existing is not None:
            _LOCKS = existing
        else:
            path = Path(__file__).resolve().parent / "frp_control_locks.py"
            spec = importlib.util.spec_from_file_location("frp_control_locks", str(path))
            mod = importlib.util.module_from_spec(spec)
            sys.modules["frp_control_locks"] = mod
            spec.loader.exec_module(mod)
            _LOCKS = mod
    return _LOCKS


def _control_state_mutation_lock(state_path):
    return _locks().mutation_lock(state_path=state_path)


def _egress_uid_gid():
    """Return (uid, gid) for drlink-egress when the account exists."""
    try:
        import pwd
        import grp
    except ImportError:
        return None, None
    try:
        uid = pwd.getpwnam("drlink-egress").pw_uid
    except KeyError:
        return None, None
    try:
        gid = grp.getgrnam("drlink-egress").gr_gid
    except KeyError:
        gid = None
    return uid, gid


def state_gid() -> Optional[int]:
    """Group that may read the configuration and the Control DB."""
    try:
        import grp

        return grp.getgrnam("drlink-state").gr_gid
    except (ImportError, KeyError):
        return None


_ACL_GROUP_OBJ = 4


def _share(path: Path, gid: int, mode: int) -> None:
    """Give the group what ``mode`` says, without a moment in which nobody has it.

    SQLite gives new -wal and -shm files the owner, group and mode of the
    database, so readers keep their access when those files are made again. A
    named ACL would not be copied. Named entries that exist are left alone, but
    with an ACL chmod changes its mask and not what the owning group may do.

    A service can put anything into its own log directory. Only a plain file
    with one name, or a directory, is changed; a link is refused.

    The file is not opened for reading: SQLite holds its locks for the process,
    and closing any ordinary descriptor of the database would drop them all.
    """
    fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY | os.O_NONBLOCK) | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        held = "/proc/self/fd/%d" % fd if hasattr(os, "O_PATH") else fd
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) and (not stat.S_ISREG(info.st_mode) or info.st_nlink > 1):
            raise OSError(errno.EPERM, "neither a directory nor a plain file with one name")
        name = "system.posix_acl_access"
        try:
            acl = os.getxattr(held, name) if name in os.listxattr(held) else b""
        except (AttributeError, OSError):
            acl = b""               # no extended attributes, so no ACL either
        wanted = acl[:4] + b"".join(
            struct.pack("<HHI", tag, mode >> 3 & 7 if tag == _ACL_GROUP_OBJ else perm, who)
            for tag, perm, who in struct.iter_unpack("<HHI", acl[4:]))
        if acl == wanted and (info.st_uid, info.st_gid, info.st_mode & 0o7777) == (0, gid, mode):
            return
        os.chown(held, 0, gid)
        if acl != wanted:
            os.setxattr(held, name, wanted)
        os.chmod(held, mode)
    finally:
        os.close(fd)


def _share_connection_log(path: Path, gid: int) -> None:
    """The gateway writes its log and may replace it, so nothing here follows a link that is in its place."""
    with contextlib.suppress(FileExistsError):
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600))
    _share(path, gid, 0o660)


def share_program_files(directories, group: str = "drlink-run") -> None:
    """The services without root read and list the installed programs; other accounts do neither."""
    import grp

    gid = grp.getgrnam(group).gr_gid
    for directory in directories:
        _share(Path(directory), gid, 0o750)


def _setfacl_user(path: Path, perms: str) -> bool:
    """Apply a named-user ACL for drlink-egress. Returns True on success."""
    try:
        import subprocess
    except ImportError:
        return False
    try:
        proc = subprocess.run(
            ["setfacl", "-m", "u:drlink-egress:%s" % perms, str(path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    except OSError:
        return False


def _reapply_state_group(shared_gid, egress_gid, *, directories, config_path, control_path, control_db_path,
                         runtime_dir, internet_runtime_path, critical_inventory_path, egress_log_dir, conn_log_path):
    wanted = [(d, shared_gid, 0o710) for d in directories if d.is_dir()]
    wanted += [(p, shared_gid, 0o640) for p in (
        config_path, control_path, control_db_path, Path(str(control_db_path) + "-wal"),
        Path(str(control_db_path) + "-shm"), internet_runtime_path) if p.is_file()]
    if runtime_dir.is_dir():
        wanted.append((runtime_dir, shared_gid, 0o710))
    if critical_inventory_path.is_file():
        wanted.append((critical_inventory_path, 0, 0o600))
    if egress_gid is not None and egress_log_dir.is_dir():
        wanted.append((egress_log_dir, egress_gid, 0o770))
        if conn_log_path.parent.is_dir():
            wanted.append((conn_log_path, egress_gid, None))
    for path, gid, mode in wanted:
        try:
            _share_connection_log(path, gid) if mode is None else _share(path, gid, mode)
        except OSError as exc:
            if not path.exists():
                continue        # a -wal or -shm file that was just removed
            sys.stderr.write("[drlink] access for unprivileged services not granted path=%s error=%s\n" % (path, exc))


def reapply_egress_runtime_permissions(
    *,
    config_path: Optional[Path] = None,
    control_path: Optional[Path] = None,
    conn_log_path: Optional[Path] = None,
    control_db_path: Optional[Path] = None,
    parents: bool = True,
) -> None:
    """Re-grant drlink-egress the minimum read/write surface after inode replace.

    Mirrors install-server.sh frp_server_ensure_sandbox_dirs file grants:
    prefer named-user ACL; else root:drlink-egress with 0640/0660.
    Runtime access is least-privilege: client-inventory.json remains root-only
    while only the Internet Access projection is readable by drlink-egress.
    Never widens CA keys, FRP token, enrollment secrets, or critical inventory.

    Policy file is read-only for the egress service. Connection logging uses a
    service-owned writable subdirectory (``/var/log/drlink/egress``) so rotation
    (rename/unlink/create) works while the shared parent stays traverse-only.
    """
    if os.geteuid() != 0:
        return
    uid, gid = _egress_uid_gid()
    if uid is None:
        return

    etc_proj = Path("/etc/drlink")
    var_lib = Path("/var/lib/drlink")
    var_log = Path("/var/log/drlink")
    run_dir = Path("/run/drlink")
    test_root = os.environ.get("FRP_DEPLOY_TEST_ROOT") or os.environ.get("FRP_SERVER_TEST_ROOT") or ""
    if test_root:
        root = Path(test_root)
        etc_proj = root / "etc/drlink"
        var_lib = root / "var/lib/drlink"
        var_log = root / "var/log/drlink"
        run_dir = root / "run/drlink"

    egress_log_dir = var_log / "egress"
    try:
        egress_log_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass

    if config_path is None:
        config_path = etc_proj / "config.json"
    else:
        config_path = Path(config_path)
    if control_path is None:
        control_path = var_lib / "egress-control.json"
    else:
        control_path = Path(control_path)
    if control_db_path is None:
        control_db_path = var_lib / "drlink.db"
    else:
        control_db_path = Path(control_db_path)
    runtime_dir = var_lib / "runtime"
    internet_runtime_path = runtime_dir / "internet-access.json"
    critical_inventory_path = runtime_dir / "client-inventory.json"
    if conn_log_path is None:
        conn_log_path = egress_log_dir / "connections.jsonl"
    else:
        conn_log_path = Path(conn_log_path)
        # When a custom log path is under .../egress/, treat that dir as the
        # writable service log directory.
        if conn_log_path.parent.name == "egress":
            egress_log_dir = conn_log_path.parent
            try:
                egress_log_dir.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass

    shared_gid = state_gid()
    if shared_gid is not None:
        _reapply_state_group(shared_gid, gid, directories=(etc_proj, var_lib, var_log, run_dir) if parents else (),
                             config_path=config_path, control_path=control_path, control_db_path=control_db_path,
                             runtime_dir=runtime_dir, internet_runtime_path=internet_runtime_path,
                             critical_inventory_path=critical_inventory_path, egress_log_dir=egress_log_dir,
                             conn_log_path=conn_log_path)
        return

    parent_dirs = []
    if parents:
        for directory in (etc_proj, var_lib, var_log, run_dir):
            if directory.is_dir():
                parent_dirs.append(directory)

    def _acl_grant_file(path: Path, perms: str) -> bool:
        try:
            os.chown(path, 0, 0)
        except OSError:
            pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return _setfacl_user(path, perms)

    # Probe ACL support on a real path (parent or target file).
    probe = None
    if parent_dirs:
        probe = parent_dirs[0]
    elif control_path.is_file():
        probe = control_path
    elif config_path.is_file():
        probe = config_path
    elif egress_log_dir.is_dir():
        probe = egress_log_dir
    elif conn_log_path.is_file():
        probe = conn_log_path
    if probe is not None and _setfacl_user(probe, "--x" if probe in parent_dirs else "r--"):
        if probe in parent_dirs:
            for directory in parent_dirs:
                if directory is not probe:
                    _setfacl_user(directory, "--x")
        if egress_log_dir.is_dir():
            # Writable service log dir (rotation needs rename/unlink/create).
            _setfacl_user(egress_log_dir, "rwx")
        if config_path.is_file():
            _acl_grant_file(config_path, "r--")
        if control_path.is_file():
            # Least privilege: egress gateway only reads policy.
            _acl_grant_file(control_path, "r--")
        # SQLite SSOT + sidecars + derived runtime artifacts.
        for path in (
            control_db_path,
            Path(str(control_db_path) + "-wal"),
            Path(str(control_db_path) + "-shm"),
        ):
            if path.is_file():
                _acl_grant_file(path, "r--")
        # Runtime contains mixed-sensitivity projections.  The client inventory
        # is critical allocator state and must remain root-only.  Egress only
        # needs the Internet Access projection; grant traverse-only on the
        # directory and read access to that one file.
        if critical_inventory_path.is_file():
            try:
                os.chown(critical_inventory_path, 0, 0)
            except OSError:
                pass
            try:
                os.chmod(critical_inventory_path, 0o600)
            except OSError:
                pass
        if runtime_dir.is_dir():
            _setfacl_user(runtime_dir, "--x")
        if internet_runtime_path.is_file():
            _acl_grant_file(internet_runtime_path, "r--")
        if conn_log_path.parent.is_dir():
            with contextlib.suppress(OSError):
                _share_connection_log(conn_log_path, gid or 0)
        return

    if gid is None:
        return
    # Group fallback when setfacl is unavailable.
    for directory in parent_dirs:
        try:
            os.chown(directory, 0, gid)
            os.chmod(directory, 0o710)
        except OSError:
            pass
    if egress_log_dir.is_dir():
        try:
            os.chown(egress_log_dir, 0, gid)
            os.chmod(egress_log_dir, 0o770)
        except OSError:
            pass
    if config_path.is_file():
        try:
            os.chown(config_path, 0, gid)
            os.chmod(config_path, 0o640)
        except OSError:
            pass
    if control_path.is_file():
        try:
            os.chown(control_path, 0, gid)
            os.chmod(control_path, 0o640)
        except OSError:
            pass
    for path in (
        control_db_path,
        Path(str(control_db_path) + "-wal"),
        Path(str(control_db_path) + "-shm"),
    ):
        if path.is_file():
            try:
                os.chown(path, 0, gid)
                os.chmod(path, 0o640)
            except OSError:
                pass
    # Group fallback mirrors the ACL path without widening the whole runtime
    # tree.  Preserve/repair critical inventory as root-only; expose only the
    # Internet Access projection to the egress group.
    if critical_inventory_path.is_file():
        try:
            os.chown(critical_inventory_path, 0, 0)
            os.chmod(critical_inventory_path, 0o600)
        except OSError:
            pass
    if runtime_dir.is_dir():
        try:
            os.chown(runtime_dir, 0, gid)
            os.chmod(runtime_dir, 0o710)
        except OSError:
            pass
    if internet_runtime_path.is_file():
        try:
            os.chown(internet_runtime_path, 0, gid)
            os.chmod(internet_runtime_path, 0o640)
        except OSError:
            pass
    if conn_log_path.parent.is_dir():
        with contextlib.suppress(OSError):
            _share_connection_log(conn_log_path, gid)


def atomic_write_json(path: Path, data: dict, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            _locks().keep_shared_group(handle.fileno(), path)
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        # Inode replacement drops ACLs/group mode. Re-grant egress access for
        # the runtime policy file without widening secret material.
        try:
            if path.name == "egress-control.json" or str(path).endswith("/egress-control.json"):
                reapply_egress_runtime_permissions(control_path=path, parents=True)
            else:
                # Do not chmod parent to 0700 — that clears group-x / ACL mask.
                pass
        except OSError:
            pass
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


class FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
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


def _new_id(prefix: str) -> str:
    return prefix + secrets.token_hex(ENTRY_ID_HEX_LEN // 2)


_SOURCE_ID_RE = re.compile(r"^%s[0-9a-f]{%d}$" % (re.escape(SOURCE_ID_PREFIX), ENTRY_ID_HEX_LEN))
_DEST_ID_RE = re.compile(r"^%s[0-9a-f]{%d}$" % (re.escape(DEST_ID_PREFIX), ENTRY_ID_HEX_LEN))


def _canonical_entry_id(value, prefix: str) -> str:
    if not isinstance(value, str) or not value:
        raise EgressError("invalid %s entry id" % ("source" if prefix == SOURCE_ID_PREFIX else "destination"))
    if prefix == SOURCE_ID_PREFIX:
        if not _SOURCE_ID_RE.match(value):
            raise EgressError("malformed source entry id: %s" % value)
    elif prefix == DEST_ID_PREFIX:
        if not _DEST_ID_RE.match(value):
            raise EgressError("malformed destination entry id: %s" % value)
    else:
        raise EgressError("invalid entry id prefix")
    return value


def _is_canonical_entry_id(value, prefix: str) -> bool:
    try:
        _canonical_entry_id(value, prefix)
        return True
    except EgressError:
        return False


def _ensure_legacy_entry_id(entry: dict, prefix: str, seen: set[str]) -> None:
    """Preserve valid IDs; generate only on the legacy v1 migration path."""
    current = entry.get("id")
    if _is_canonical_entry_id(current, prefix) and current not in seen:
        seen.add(current)
        return
    new_id = _new_id(prefix)
    while new_id in seen:
        new_id = _new_id(prefix)
    entry["id"] = new_id
    seen.add(new_id)


def validate_profile_name(name: str) -> str:
    text = str(name or "").strip()
    if not text or not NAME_RE.match(text):
        raise EgressError(
            "invalid egress profile name (1-64 chars; letters, digits, ._- "
            "starting with alphanumeric)"
        )
    return text


def canonicalize_cidr(source: str) -> str:
    text = str(source or "").strip()
    if not text:
        raise EgressError("source CIDR/address is required")
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
        else:
            addr = ipaddress.ip_address(text)
            if isinstance(addr, ipaddress.IPv4Address):
                net = ipaddress.ip_network("%s/32" % addr.compressed, strict=False)
            else:
                net = ipaddress.ip_network("%s/128" % addr.compressed, strict=False)
    except ValueError as exc:
        raise EgressError("invalid IP/CIDR: %s" % source) from exc
    return net.with_prefixlen


def validate_port(port: Any) -> int:
    try:
        value = int(port)
    except (TypeError, ValueError) as exc:
        raise EgressError("invalid destination port: %s" % port) from exc
    if value < 1 or value > 65535:
        raise EgressError("destination port out of range: %s" % port)
    return value


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def validate_protocol(protocol: Any) -> str:
    text = str(protocol or "").strip().lower()
    if text not in VALID_PROTOCOLS:
        raise EgressError(
            "destination protocol must be http, https, or tcp (got %r)" % protocol
        )
    return text


def validate_http_protocol(protocol: Any) -> str:
    text = validate_protocol(protocol)
    if text not in VALID_HTTP_PROTOCOLS:
        raise EgressError("HTTP gateway protocol must be http or https (got %r)" % protocol)
    return text


def infer_legacy_protocol(port: int) -> str:
    """Safe legacy v1 inference only. Ambiguous ports must fail closed."""
    if port == 80:
        return PROTOCOL_HTTP
    if port == 443:
        return PROTOCOL_HTTPS
    raise EgressError(
        "legacy destination port %s requires explicit protocol migration "
        "(only :80→http and :443→https are auto-migrated)" % port
    )


@functools.lru_cache(maxsize=1)
def _load_psl_module():
    # An immutable packaged PSL helper must be loaded only once per process.
    # Its load_psl() already caches the validated rule set and is thread-safe.
    # Live policy inputs remain validated on every (re)load.
    try:
        from frp_public_suffix import (  # noqa: WPS433
            assert_wildcard_public_suffix_safe,
            is_public_suffix,
            psl_metadata,
            load_psl,
        )
        return assert_wildcard_public_suffix_safe, is_public_suffix, psl_metadata, load_psl
    except Exception:
        import importlib.util

        here = Path(__file__).resolve().parent
        path = here / "frp_public_suffix.py"
        if not path.is_file():
            raise EgressError("Public Suffix List helper missing")
        spec = importlib.util.spec_from_file_location("frp_public_suffix", str(path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return (
            mod.assert_wildcard_public_suffix_safe,
            mod.is_public_suffix,
            mod.psl_metadata,
            mod.load_psl,
        )


def validate_wildcard_public_suffix(policy_host: str) -> None:
    """Reject *.com / *.co.uk / other public-suffix wildcards at policy write/load."""
    assert_safe, _is_ps, _meta, _load = _load_psl_module()
    try:
        _load()
        assert_safe(policy_host)
    except FileNotFoundError as exc:
        raise EgressError(str(exc)) from exc
    except ValueError as exc:
        raise EgressError(str(exc)) from exc


def canonicalize_hostname(host: str, *, allow_wildcard: bool = True) -> tuple[str, str]:
    """Return (canonical_ascii_hostname, match_mode).

    match_mode is 'exact' or 'wildcard'.
    Wildcard form is strictly '*.label.label' (single leading '*.' only).
    Rejects trailing-dot ambiguity after strip, empty labels, IP literals,
    userinfo, ports, whitespace, and control characters.

    Wildcard apex non-match: *.example.com never matches example.com itself.
    Public-suffix wildcards (*.com, *.co.uk, …) are rejected when allow_wildcard.
    """
    raw = str(host or "")
    if not raw or _has_control_chars(raw) or any(ch.isspace() for ch in raw):
        raise EgressError("invalid hostname")
    text = raw.strip().lower()
    if text != raw.strip().lower() or text != text.strip():
        raise EgressError("invalid hostname")
    # Trailing dot: strip once for DNS absolute form, then require no further dots at end.
    if text.endswith("."):
        text = text[:-1]
        if not text or text.endswith("."):
            raise EgressError("invalid hostname")
    if not text or "/" in text or "@" in text or "\\" in text or "?" in text or "#" in text:
        raise EgressError("invalid hostname")
    if ":" in text:
        # Port must not be embedded in hostname field.
        raise EgressError("hostname must not include a port")

    match_mode = "exact"
    if text.startswith("*."):
        if not allow_wildcard:
            raise EgressError("wildcard hostnames are not allowed here")
        if text.count("*") != 1:
            raise EgressError("invalid wildcard hostname")
        suffix = text[2:]
        if not suffix or "*" in suffix or suffix.startswith("."):
            raise EgressError("invalid wildcard hostname")
        match_mode = "wildcard"
        ascii_host = _to_idna_ascii(suffix)
        canon = "*." + ascii_host
        validate_wildcard_public_suffix(canon)
        return canon, match_mode

    if "*" in text:
        raise EgressError("invalid hostname")

    # Reject IP literals in FQDN policy fields.
    try:
        ipaddress.ip_address(text)
        raise EgressError("IP literal destinations are not allowed in FQDN policy")
    except ValueError:
        pass
    if text.startswith("[") and text.endswith("]"):
        raise EgressError("IP literal destinations are not allowed in FQDN policy")

    ascii_host = _to_idna_ascii(text)
    return ascii_host, match_mode


def hostname_matches(request_host: str, policy_host: str, match_mode: str) -> bool:
    """Strict wildcard: *.example.com matches a.example.com and a.b.example.com,
    but never example.com itself, evil-example.com, or example.com.evil.org.
    """
    try:
        req, _ = canonicalize_hostname(request_host, allow_wildcard=False)
    except EgressError:
        return False
    pol = str(policy_host or "").lower().strip()
    mode = str(match_mode or "exact").lower()
    if mode == "exact":
        return req == pol
    if mode == "wildcard":
        if not pol.startswith("*."):
            return False
        suffix = pol[2:]
        if not suffix:
            return False
        return req.endswith("." + suffix)
    return False


def _to_idna_ascii(hostname: str) -> str:
    labels = hostname.split(".")
    if not labels or any(label == "" for label in labels):
        raise EgressError("invalid hostname")
    if len(hostname) > 253:
        raise EgressError("hostname too long")
    out = []
    for label in labels:
        if len(label) > 63:
            raise EgressError("invalid hostname label")
        try:
            # stdlib codec — no third-party idna dependency
            encoded = label.encode("idna").decode("ascii").lower()
        except Exception as exc:
            raise EgressError("invalid hostname (IDNA): %s" % hostname) from exc
        if not HOSTNAME_LABEL_RE.match(encoded):
            raise EgressError("invalid hostname label: %s" % label)
        out.append(encoded)
    return ".".join(out)


def is_unsafe_destination_ip(addr: ipaddress._BaseAddress) -> bool:
    """Return True if connecting to this IP would be SSRF/pivot risk."""
    if addr.is_unspecified or addr.is_loopback or addr.is_link_local:
        return True
    if addr.is_multicast or addr.is_reserved or addr.is_private:
        return True
    # is_private covers RFC1918 and ULA; still check explicit block list for docs/special.
    for net in _BLOCKED_NETWORKS:
        try:
            if addr in net:
                return True
        except TypeError:
            continue
    # Cloud metadata IPv4 is already in 169.254.0.0/16; keep explicit for clarity.
    if str(addr) == "169.254.169.254":
        return True
    return False


def validate_resolved_addresses(addresses: list[str]) -> list[str]:
    """Validate every candidate IP. Fail closed if any candidate is unsafe or invalid.

    Returns compressed validated addresses (all must be safe).
    """
    if not addresses:
        raise EgressError("DNS resolution returned no addresses")
    validated: list[str] = []
    for item in addresses:
        try:
            addr = ipaddress.ip_address(str(item).strip())
        except ValueError as exc:
            raise EgressError("invalid resolved address: %s" % item) from exc
        if is_unsafe_destination_ip(addr):
            raise EgressError("unsafe destination address: %s" % addr.compressed)
        validated.append(addr.compressed)
    return validated


def parse_authority_host_port(authority: str, *, default_port: Optional[int] = None) -> tuple[str, int]:
    """Parse CONNECT host:port or absolute-URI authority. Fail closed on ambiguity."""
    text = str(authority or "")
    if not text or _has_control_chars(text) or any(ch.isspace() for ch in text):
        raise EgressError("malformed authority")
    if "@" in text:
        raise EgressError("userinfo is not allowed in authority")
    host = ""
    port_text = ""
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            raise EgressError("malformed IPv6 authority")
        host = text[1:end]
        rest = text[end + 1 :]
        if rest:
            if not rest.startswith(":") or rest == ":":
                raise EgressError("malformed IPv6 authority")
            port_text = rest[1:]
        elif default_port is None:
            raise EgressError("missing port")
    else:
        if text.count(":") > 1:
            # Ambiguous bare IPv6 without brackets — reject.
            raise EgressError("malformed authority")
        if ":" in text:
            host, port_text = text.rsplit(":", 1)
        else:
            host = text
            if default_port is None:
                raise EgressError("missing port")
    if not host:
        raise EgressError("missing hostname")
    if port_text == "" and default_port is not None:
        port = default_port
    else:
        if not port_text.isdigit() or port_text != str(int(port_text)):
            # Reject leading zeros tricks / overflow / non-decimal.
            if not port_text.isdigit():
                raise EgressError("invalid port")
            # Allow canonical decimal without leading zeros except "0" which is invalid port anyway.
            if len(port_text) > 1 and port_text.startswith("0"):
                raise EgressError("invalid port")
            try:
                port = int(port_text)
            except ValueError as exc:
                raise EgressError("invalid port") from exc
        else:
            if len(port_text) > 1 and port_text.startswith("0"):
                raise EgressError("invalid port")
            port = int(port_text)
    if port < 1 or port > 65535:
        raise EgressError("port out of range")
    # IP literals are parseable; canonical Internet Access policy + safety checks
    # decide whether a literal may proceed (never via implicit FQDN inheritance).
    try:
        return ipaddress.ip_address(host).compressed, port
    except ValueError:
        pass
    canon, _ = canonicalize_hostname(host, allow_wildcard=False)
    return canon, port


def normalize_authority_host(host: str) -> str:
    """Return compressed IP or canonical ASCII hostname for an authority host token."""
    text = str(host or "").strip()
    if not text:
        raise EgressError("missing hostname")
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        pass
    canon, _ = canonicalize_hostname(text, allow_wildcard=False)
    return canon


def migrate_egress_state_v1_to_v2(raw: dict) -> dict:
    """Deterministic v1→v2 migration. Ambiguous ports fail closed."""
    if not isinstance(raw, dict):
        raise EgressError("egress-control.json must be a JSON object")
    profiles_in = raw.get("egress_profiles")
    if not isinstance(profiles_in, dict):
        raise EgressError("egress_profiles must be an object")
    profiles_out: dict = {}
    for pid, profile in profiles_in.items():
        if not isinstance(profile, dict):
            raise EgressError("invalid egress profile record: %s" % pid)
        dests_in = profile.get("destinations")
        if not isinstance(dests_in, list):
            raise EgressError("egress profile destinations must be a list: %s" % pid)
        dests_out = []
        for dest in dests_in:
            if not isinstance(dest, dict):
                raise EgressError("invalid destination entry in %s" % pid)
            if "protocol" in dest and dest.get("protocol") not in (None, ""):
                proto = validate_protocol(dest.get("protocol"))
                if proto == PROTOCOL_TCP:
                    raise EgressError(
                        "legacy v1 migration cannot introduce protocol=tcp "
                        "(upgrade to v2 first, then add tcp destinations)"
                    )
                proto = validate_http_protocol(proto)
            else:
                port = validate_port(dest.get("port"))
                proto = infer_legacy_protocol(port)
            entry = dict(dest)
            entry["protocol"] = proto
            dests_out.append(entry)
        sources_in = profile.get("sources")
        if sources_in is None:
            sources_out = []
        elif not isinstance(sources_in, list):
            raise EgressError("egress profile sources must be a list: %s" % pid)
        else:
            sources_out = [dict(src) if isinstance(src, dict) else src for src in sources_in]
        seen_src: set[str] = set()
        for src in sources_out:
            if isinstance(src, dict):
                _ensure_legacy_entry_id(src, SOURCE_ID_PREFIX, seen_src)
        seen_dest: set[str] = set()
        for dest in dests_out:
            _ensure_legacy_entry_id(dest, DEST_ID_PREFIX, seen_dest)
        new_profile = dict(profile)
        new_profile["destinations"] = dests_out
        new_profile["sources"] = sources_out
        profiles_out[pid] = new_profile
    return {
        "schema_version": EGRESS_SCHEMA_VERSION_V2,
        "egress_profiles": profiles_out,
    }


def migrate_egress_state_v2_to_v3(raw: dict) -> dict:
    """Deterministic v2→v3 migration: add tcp_relays={} preserving profiles."""
    if not isinstance(raw, dict):
        raise EgressError("egress-control.json must be a JSON object")
    version = raw.get("schema_version")
    if version != EGRESS_SCHEMA_VERSION_V2:
        raise EgressError("migrate_egress_state_v2_to_v3 requires schema_version=2")
    profiles = raw.get("egress_profiles")
    if not isinstance(profiles, dict):
        raise EgressError("egress_profiles must be an object")
    relays_in = raw.get("tcp_relays")
    if relays_in is None:
        relays_out: dict = {}
    elif isinstance(relays_in, dict):
        # Ambiguous: v2 must not already carry tcp_relays with data.
        if relays_in:
            raise EgressError(
                "schema_version=2 state must not define non-empty tcp_relays "
                "(ambiguous; refuse migration)"
            )
        relays_out = {}
    else:
        raise EgressError("tcp_relays must be an object when present")
    # Deep-copy profiles so IDs/fields are preserved without aliasing.
    profiles_out = json.loads(json.dumps(profiles))
    return {
        "schema_version": EGRESS_SCHEMA_VERSION,
        "egress_profiles": profiles_out,
        "tcp_relays": relays_out,
    }


def migrate_egress_state_to_current(raw: dict) -> dict:
    """Migrate any supported legacy schema to current. Corruption fails closed."""
    if not isinstance(raw, dict):
        raise EgressError("egress-control.json must be a JSON object")
    version = raw.get("schema_version")
    if version == EGRESS_SCHEMA_VERSION:
        return {
            "schema_version": EGRESS_SCHEMA_VERSION,
            "egress_profiles": raw.get("egress_profiles"),
            "tcp_relays": raw.get("tcp_relays") if "tcp_relays" in raw else {},
        }
    if version == EGRESS_SCHEMA_VERSION_V2:
        return migrate_egress_state_v2_to_v3(raw)
    if version == EGRESS_SCHEMA_VERSION_LEGACY:
        return migrate_egress_state_v2_to_v3(migrate_egress_state_v1_to_v2(raw))
    raise EgressError("unsupported egress-control schema_version: %s" % version)


def _parse_egress_state(raw: object, *, migrate: bool = True) -> dict:
    if not isinstance(raw, dict):
        raise EgressError("egress-control.json must be a JSON object")
    version = raw.get("schema_version")
    if version == EGRESS_SCHEMA_VERSION:
        profiles = raw.get("egress_profiles")
        if not isinstance(profiles, dict):
            raise EgressError("egress_profiles must be an object")
        relays = raw.get("tcp_relays")
        if relays is None:
            relays = {}
        if not isinstance(relays, dict):
            raise EgressError("tcp_relays must be an object")
        return {
            "schema_version": EGRESS_SCHEMA_VERSION,
            "egress_profiles": profiles,
            "tcp_relays": relays,
        }
    if version in (EGRESS_SCHEMA_VERSION_LEGACY, EGRESS_SCHEMA_VERSION_V2):
        if not migrate:
            raise EgressError("unsupported egress-control schema_version: %s" % version)
        return migrate_egress_state_to_current(raw)
    raise EgressError("unsupported egress-control schema_version: %s" % version)


def validate_egress_state(state: dict) -> None:
    if not isinstance(state, dict):
        raise EgressError("invalid egress state")
    if state.get("schema_version") != EGRESS_SCHEMA_VERSION:
        raise EgressError("unsupported egress-control schema_version")
    profiles = state.get("egress_profiles")
    if not isinstance(profiles, dict):
        raise EgressError("egress_profiles must be an object")
    relays = state.get("tcp_relays")
    if relays is None:
        state["tcp_relays"] = {}
        relays = state["tcp_relays"]
    if not isinstance(relays, dict):
        raise EgressError("tcp_relays must be an object")
    # Ensure PSL is available before accepting wildcards.
    try:
        validate_wildcard_public_suffix("*.example.com")
    except EgressError as exc:
        if "Public Suffix List missing" in str(exc):
            raise
    names: dict[str, str] = {}
    for pid, profile in profiles.items():
        if not isinstance(pid, str) or not pid.startswith(PROFILE_ID_PREFIX):
            raise EgressError("invalid egress profile id: %s" % pid)
        if not isinstance(profile, dict):
            raise EgressError("invalid egress profile record: %s" % pid)
        if profile.get("id") != pid:
            raise EgressError("egress profile id mismatch: %s" % pid)
        name = validate_profile_name(profile.get("name") or "")
        key = name.lower()
        if key in names:
            raise EgressError("duplicate egress profile name: %s" % name)
        names[key] = pid
        if "enabled" not in profile or not isinstance(profile.get("enabled"), bool):
            raise EgressError("egress profile enabled must be boolean: %s" % pid)
        desc = profile.get("description") or ""
        if not isinstance(desc, str) or len(desc) > DESCRIPTION_MAX_LEN:
            raise EgressError("invalid egress profile description: %s" % pid)
        sources = profile.get("sources")
        destinations = profile.get("destinations")
        if not isinstance(sources, list) or not isinstance(destinations, list):
            raise EgressError("egress profile sources/destinations must be lists: %s" % pid)
        seen_cidrs: set[str] = set()
        seen_source_ids: set[str] = set()
        for src in sources:
            if not isinstance(src, dict):
                raise EgressError("invalid source entry in %s" % pid)
            if "id" not in src:
                raise EgressError("source entry is missing id in %s" % pid)
            sid = _canonical_entry_id(src.get("id"), SOURCE_ID_PREFIX)
            if sid in seen_source_ids:
                raise EgressError("duplicate source entry id in %s: %s" % (pid, sid))
            seen_source_ids.add(sid)
            cidr = canonicalize_cidr(src.get("cidr") or "")
            if cidr in seen_cidrs:
                raise EgressError("duplicate source CIDR in %s: %s" % (pid, cidr))
            seen_cidrs.add(cidr)
        seen_dests: set[tuple[str, int, str, str]] = set()
        seen_dest_ids: set[str] = set()
        for dest in destinations:
            if not isinstance(dest, dict):
                raise EgressError("invalid destination entry in %s" % pid)
            if "id" not in dest:
                raise EgressError("destination entry is missing id in %s" % pid)
            did = _canonical_entry_id(dest.get("id"), DEST_ID_PREFIX)
            if did in seen_dest_ids:
                raise EgressError("duplicate destination entry id in %s: %s" % (pid, did))
            seen_dest_ids.add(did)
            protocol = validate_protocol(dest.get("protocol"))
            allow_wild = protocol != PROTOCOL_TCP
            host, mode = canonicalize_hostname(
                dest.get("host") or "", allow_wildcard=allow_wild
            )
            if protocol == PROTOCOL_TCP and mode != "exact":
                raise EgressError(
                    "tcp destinations require exact FQDN match (no wildcard) in %s" % pid
                )
            port = validate_port(dest.get("port"))
            stored_mode = str(dest.get("match") or mode).lower()
            if stored_mode not in ("exact", "wildcard"):
                raise EgressError("invalid destination match mode in %s" % pid)
            if protocol == PROTOCOL_TCP and stored_mode != "exact":
                raise EgressError(
                    "tcp destinations require match=exact in %s" % pid
                )
            if stored_mode != mode:
                if mode == "wildcard" and stored_mode != "wildcard":
                    raise EgressError("wildcard host requires match=wildcard")
                if mode == "exact" and stored_mode == "wildcard":
                    raise EgressError("exact host cannot use match=wildcard")
            key = (host, port, stored_mode, protocol)
            if key in seen_dests:
                raise EgressError(
                    "duplicate destination in %s: %s:%s/%s" % (pid, host, port, protocol)
                )
            seen_dests.add(key)
            dest["host"] = host
            dest["port"] = port
            dest["match"] = stored_mode
            dest["protocol"] = protocol

    _validate_tcp_relays(state)


_RELAY_ID_RE = re.compile(r"^%s[0-9a-f]{%d}$" % (re.escape(RELAY_ID_PREFIX), ENTRY_ID_HEX_LEN))


def _canonical_relay_id(value) -> str:
    if not isinstance(value, str) or not _RELAY_ID_RE.match(value):
        raise EgressError("malformed tcp relay id: %s" % value)
    return value


def _validate_listen_addr(addr: str) -> str:
    """Accept only addresses RelayServer can bind.

    The Fixed TCP runtime is IPv4 (AF_INET). IPv6 literals, ``::``, and ``*``
    are rejected before policy mutation. There is no v2.4 contract for an
    IPv6 or symbolic wildcard listener.
    """
    text = str(addr or "").strip()
    if not text:
        raise EgressError("listen_addr is required")
    if _has_control_chars(text) or any(ch.isspace() for ch in text):
        raise EgressError("invalid listen_addr")
    if text == "0.0.0.0":
        return "0.0.0.0"
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError as exc:
        raise EgressError(
            "unsupported listen_addr: %s (Fixed TCP accepts an IPv4 address or 0.0.0.0)"
            % addr
        ) from exc
    if not isinstance(parsed, ipaddress.IPv4Address):
        raise EgressError(
            "unsupported listen_addr: %s (Fixed TCP accepts an IPv4 address or 0.0.0.0)"
            % addr
        )
    return parsed.compressed


def _validate_tcp_relays(state: dict) -> None:
    relays = state.get("tcp_relays") or {}
    profiles = state.get("egress_profiles") or {}
    if not isinstance(relays, dict):
        raise EgressError("tcp_relays must be an object")
    names: dict[str, str] = {}
    listen_keys: set[tuple[str, int]] = set()
    for rid, relay in relays.items():
        if not isinstance(rid, str) or not rid.startswith(RELAY_ID_PREFIX):
            raise EgressError("invalid tcp relay id: %s" % rid)
        if not isinstance(relay, dict):
            raise EgressError("invalid tcp relay record: %s" % rid)
        if relay.get("id") != rid:
            raise EgressError("tcp relay id mismatch: %s" % rid)
        _canonical_relay_id(rid)
        name = validate_profile_name(relay.get("name") or "")
        key = name.lower()
        if key in names:
            raise EgressError("duplicate tcp relay name: %s" % name)
        names[key] = rid
        if "enabled" not in relay or not isinstance(relay.get("enabled"), bool):
            raise EgressError("tcp relay enabled must be boolean: %s" % rid)
        profile_id = str(relay.get("profile_id") or "")
        destination_id = str(relay.get("destination_id") or "")
        if profile_id not in profiles:
            raise EgressError("tcp relay %s references missing profile %s" % (rid, profile_id))
        profile = profiles[profile_id]
        dest = None
        for entry in profile.get("destinations") or []:
            if isinstance(entry, dict) and entry.get("id") == destination_id:
                dest = entry
                break
        if dest is None:
            raise EgressError(
                "tcp relay %s references missing destination %s" % (rid, destination_id)
            )
        if validate_protocol(dest.get("protocol")) != PROTOCOL_TCP:
            raise EgressError(
                "tcp relay %s destination must use protocol=tcp" % rid
            )
        if str(dest.get("match") or "exact") != "exact":
            raise EgressError("tcp relay %s destination must use match=exact" % rid)
        listen_addr = _validate_listen_addr(relay.get("listen_addr") or DEFAULT_LISTEN_ADDR)
        listen_port = validate_port(relay.get("listen_port"))
        listen_key = (listen_addr, listen_port)
        if listen_key in listen_keys:
            raise EgressError(
                "duplicate tcp relay listen %s:%s" % (listen_addr, listen_port)
            )
        listen_keys.add(listen_key)
        relay["name"] = name
        relay["profile_id"] = profile_id
        relay["destination_id"] = destination_id
        relay["listen_addr"] = listen_addr
        relay["listen_port"] = listen_port


def load_egress_state(
    path: Optional[Path] = None,
    cfg: Optional[dict] = None,
    *,
    persist_migration: bool = True,
) -> dict:
    path = path or egress_control_path(cfg)
    if not path.is_file():
        raise EgressError("egress-control.json is missing: %s" % path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EgressError("egress-control.json is unreadable or corrupt") from exc
    version = raw.get("schema_version") if isinstance(raw, dict) else None
    state = _parse_egress_state(raw, migrate=True)
    validate_egress_state(state)
    if persist_migration and version in (
        EGRESS_SCHEMA_VERSION_LEGACY,
        EGRESS_SCHEMA_VERSION_V2,
    ):
        locks = _locks()
        try:
            with _control_state_mutation_lock(path):
                with FileLock(egress_lock_path(path)):
                    # Re-read under lock to avoid clobbering concurrent writers.
                    try:
                        raw2 = json.loads(path.read_text(encoding="utf-8"))
                    except Exception:
                        raw2 = raw
                    if isinstance(raw2, dict) and raw2.get("schema_version") in (
                        EGRESS_SCHEMA_VERSION_LEGACY,
                        EGRESS_SCHEMA_VERSION_V2,
                    ):
                        migrated = migrate_egress_state_to_current(raw2)
                        validate_egress_state(migrated)
                        atomic_write_json(path, migrated)
                        state = migrated
        except locks.LockTimeout as exc:
            raise EgressError("timed out waiting for control-state lock") from exc
    return state


def resolve_profile(state: dict, selector: str) -> tuple[str, dict]:
    text = str(selector or "").strip()
    if not text:
        raise EgressError("egress profile selector is required")
    profiles = state.get("egress_profiles") or {}
    if text in profiles:
        return text, profiles[text]
    matches = []
    needle = text.lower()
    for pid, profile in profiles.items():
        if str(profile.get("name") or "").lower() == needle:
            matches.append((pid, profile))
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise EgressError("ambiguous egress profile name: %s" % selector)
    raise EgressError("egress profile not found: %s" % selector)


def list_profiles(state: dict) -> list[tuple[str, dict]]:
    profiles = state.get("egress_profiles") or {}
    rows = list(profiles.items())
    rows.sort(key=lambda item: str((item[1] or {}).get("name") or item[0]).lower())
    return rows


def destination_matches(
    host: str,
    port: int,
    destinations: list,
    *,
    protocol: str,
) -> Optional[dict]:
    proto = validate_protocol(protocol)
    if not isinstance(destinations, list) or not destinations:
        return None
    for entry in destinations:
        if not isinstance(entry, dict):
            continue
        try:
            if int(entry.get("port")) != int(port):
                continue
        except (TypeError, ValueError):
            continue
        try:
            if validate_protocol(entry.get("protocol")) != proto:
                continue
        except EgressError:
            continue
        if hostname_matches(host, entry.get("host") or "", entry.get("match") or "exact"):
            return entry
    return None


_AUDIT_FAIL_LOCK = threading.Lock()
_AUDIT_FAIL_SEEN: set[str] = set()


def _note_conn_log_failure(path: Path, detail: str) -> None:
    """Surface a dropped connection-audit record once per path and cause."""
    key = "%s\0%s" % (path, detail)
    with _AUDIT_FAIL_LOCK:
        if key in _AUDIT_FAIL_SEEN:
            return
        if len(_AUDIT_FAIL_SEEN) > 64:
            _AUDIT_FAIL_SEEN.clear()
        _AUDIT_FAIL_SEEN.add(key)
    sys.stderr.write(
        "[drlink-egress] connection audit unavailable path=%s error=%s\n" % (path, detail)
    )


def _write_all(fd: int, data: bytes) -> None:
    """Complete a locked record or rotation chunk, including short writes."""
    remaining = memoryview(data)
    while remaining:
        written = os.write(fd, remaining)
        if written <= 0:
            raise OSError("connection audit write made no progress")
        remaining = remaining[written:]


def emit_conn_log(event: dict, path: Optional[Path] = None, cfg: Optional[dict] = None) -> None:
    """Best-effort connection log. Never raises. Never logs secrets/payloads.

    Lock the log inode itself (fcntl on the open FD). Do not create a sidecar
    ``*.lock`` under the parent directory: production installs make
    ``/var/log/drlink`` traverse-only for ``drlink-egress`` (``--x`` / ``0710``)
    while granting write on the service subdirectory ``egress/`` so rotation
    (rename/unlink/create) can succeed.

    Rotation and append share one exclusive lock on the inode that ``path``
    currently names. Rotating outside the lock lets two writers rotate the same
    log, and lets a writer resolve, open, or append to an inode that is being
    replaced underneath it, which silently drops records.
    """
    try:
        path = Path(path) if path else conn_log_path(cfg)
        # Soft: shared parent mkdir may fail under traverse-only ACL; the
        # service log subdirectory is pre-created at install and is writable.
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        record = {
            "timestamp": event.get("timestamp") or utc_now_iso(),
            "connection_id": event.get("connection_id"),
            "session_id": event.get("session_id"),
            "source_ip": event.get("source_ip"),
            "hostname": event.get("hostname"),
            "port": event.get("port"),
            "protocol": event.get("protocol"),
            "method": event.get("method"),
            "profile_id": event.get("profile_id"),
            "profile_name": event.get("profile_name"),
            "relay_id": event.get("relay_id"),
            "relay_name": event.get("relay_name"),
            "decision": event.get("decision"),
            "reason": event.get("reason"),
            "outcome": event.get("outcome"),
            "policy_generation": event.get("policy_generation"),
        }
        # Optional safe SNI audit field (hostname only — never raw ClientHello).
        observed_sni = event.get("observed_sni")
        if observed_sni is not None:
            record["observed_sni"] = str(observed_sni)[:253]
        # Why the TLS start was refused: a fixed text, never a part of it.
        if event.get("tls_problem"):
            record["tls_problem"] = str(event["tls_problem"])[:80]
        # Drop None keys for compact logs.
        record = {k: v for k, v in record.items() if v is not None}
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        fd, created = _open_conn_log_locked(path)
        if fd is None:
            _note_conn_log_failure(path, "open failed")
            return
        try:
            if created:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                try:
                    reapply_egress_runtime_permissions(conn_log_path=path, parents=False)
                except OSError:
                    pass
            if os.fstat(fd).st_size >= CONN_LOG_MAX_BYTES:
                _rotate_conn_log_locked(path, fd)
            # Roll back a partially appended record on a terminal write
            # error. The same inode lock excludes other product writers.
            start_size = os.fstat(fd).st_size
            try:
                _write_all(fd, line.encode("utf-8"))
            except OSError:
                os.ftruncate(fd, start_size)
                raise
        finally:
            _unlock_close(fd)
    except Exception as exc:
        try:
            failed = path if isinstance(path, Path) else conn_log_path(cfg)
        except Exception:
            failed = Path("connections.jsonl")
        _note_conn_log_failure(failed, str(exc))
        return


def _unlock_close(fd: Optional[int]) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _open_conn_log_locked(path: Path, attempts: int = 8) -> tuple[Optional[int], bool]:
    """Open the active log for append, holding LOCK_EX on the *current* inode.

    A lock on an inode that is no longer named ``path`` protects nothing, so
    re-stat after locking and retry if the name moved on (an external logrotate,
    or an operator replacing the file). Returns ``(None, False)`` when the log
    cannot be locked; callers treat that as a dropped best-effort record.
    """
    flags = os.O_WRONLY | os.O_APPEND
    for _ in range(max(1, int(attempts))):
        created = False
        try:
            fd = os.open(str(path), flags)
        except FileNotFoundError:
            try:
                fd = os.open(str(path), flags | os.O_CREAT | os.O_EXCL, 0o600)
                created = True
            except FileExistsError:
                continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            actual, named = os.fstat(fd), os.stat(str(path))
            if (actual.st_dev, actual.st_ino) == (named.st_dev, named.st_ino):
                return fd, created
        except OSError:
            _unlock_close(fd)
            continue
        _unlock_close(fd)
    return None, False


def _rotate_conn_log_locked(path: Path, fd: int) -> None:
    """Shift ``.N`` generations and empty the active log in place.

    Callers must hold LOCK_EX on ``fd``, the inode named by ``path``. Copy then
    truncate, rather than rename plus recreate: the active inode stays the same,
    so writers already queued on this lock keep a valid lock instead of waking
    up on a rotated-away inode and having to queue again. Copying into a temp
    generation first means an interrupted rotation cannot lose the log.
    """
    tmp = Path("%s.rot.%d.tmp" % (path, os.getpid()))
    try:
        out = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with open(str(path), "rb") as src_file:
                while True:
                    chunk = src_file.read(256 * 1024)
                    if not chunk:
                        break
                    _write_all(out, chunk)
        finally:
            os.close(out)
        # The copy is complete. Only now do the older generations move, and the oldest goes.
        for idx in range(CONN_LOG_KEEP, 0, -1):
            src = Path("%s.%d" % (path, idx))
            dst = Path("%s.%d" % (path, idx + 1))
            if idx == CONN_LOG_KEEP and src.is_file():
                try:
                    src.unlink()
                except OSError:
                    pass
            elif src.is_file():
                os.replace(src, dst)
        os.replace(tmp, Path("%s.1" % path))
        os.ftruncate(fd, 0)
        try:
            reapply_egress_runtime_permissions(conn_log_path=path, parents=False)
        except OSError:
            pass
    except OSError as exc:
        _note_conn_log_failure(path, "rotation failed: " + type(exc).__name__)
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError as left:
            _note_conn_log_failure(path, "a partial copy stays: " + type(left).__name__)
        return


class CompiledDestination:
    __slots__ = (
        "host", "port", "protocol", "match", "profile_id",
        "profile_name", "enabled", "destination_id",
    )

    def __init__(
        self,
        host: str,
        port: int,
        protocol: str,
        match: str,
        profile_id: str,
        profile_name: str,
        enabled: bool,
        destination_id: str,
    ):
        self.host = host
        self.port = port
        self.protocol = protocol
        self.match = match
        self.profile_id = profile_id
        self.profile_name = profile_name
        self.enabled = enabled
        self.destination_id = destination_id


class PolicySnapshot:
    """Immutable compiled egress policy.

    Connections authorize only against a PolicySnapshot. When reload fails,
    PolicyEngine marks unhealthy=True and authorize() fails closed for ALL
    traffic (stale ALLOW snapshot is not silently kept as the live deny plane).
    Last-good snapshot may be retained for doctor/diagnostics only.

    Note: plain class (not dataclass) so importlib.spec_from_file_location
    loaders that omit sys.modules registration still work.
    """

    __slots__ = (
        "generation", "schema_version", "healthy", "load_error",
        "state", "exact_index", "wildcard_rules", "compiled_at",
    )

    def __init__(
        self,
        generation: int,
        schema_version: int,
        healthy: bool,
        load_error: Optional[str],
        state: dict,
        exact_index: dict,
        wildcard_rules: tuple,
        compiled_at: Optional[str] = None,
    ):
        self.generation = generation
        self.schema_version = schema_version
        self.healthy = healthy
        self.load_error = load_error
        self.state = state
        self.exact_index = exact_index
        self.wildcard_rules = wildcard_rules
        self.compiled_at = compiled_at if compiled_at is not None else utc_now_iso()


def compile_policy_snapshot(
    state: dict,
    *,
    generation: int,
    load_error: Optional[str] = None,
    healthy: bool = True,
) -> PolicySnapshot:
    if load_error is not None or not healthy:
        return PolicySnapshot(
            generation=generation,
            schema_version=int(state.get("schema_version") or EGRESS_SCHEMA_VERSION),
            healthy=False,
            load_error=load_error or REASON_POLICY_UNHEALTHY,
            state={"schema_version": EGRESS_SCHEMA_VERSION, "egress_profiles": {}, "tcp_relays": {}},
            exact_index={},
            wildcard_rules=(),
        )
    validate_egress_state(state)
    exact: dict = {}
    wildcards: list = []
    for pid, profile in list_profiles(state):
        enabled = bool(profile.get("enabled"))
        pname = str(profile.get("name") or "")
        for dest in profile.get("destinations") or []:
            if not isinstance(dest, dict):
                continue
            compiled = CompiledDestination(
                host=str(dest.get("host") or ""),
                port=int(dest.get("port")),
                protocol=validate_protocol(dest.get("protocol")),
                match=str(dest.get("match") or "exact"),
                profile_id=pid,
                profile_name=pname,
                enabled=enabled,
                destination_id=str(dest.get("id") or ""),
            )
            if compiled.match == "wildcard":
                wildcards.append(compiled)
            else:
                key = (compiled.host, compiled.port, compiled.protocol)
                exact.setdefault(key, []).append(compiled)
    return PolicySnapshot(
        generation=generation,
        schema_version=EGRESS_SCHEMA_VERSION,
        healthy=True,
        load_error=None,
        state=json.loads(json.dumps(state)),  # deep copy via JSON
        exact_index=exact,
        wildcard_rules=tuple(wildcards),
    )


class PolicyEngine:
    """Load → validate → compile → immutable snapshot → generation bump.

    Invalid reload does NOT keep serving the previous ALLOW snapshot as if the
    new deny/corrupt policy were active. Instead the engine enters unhealthy
    fail-closed: all authorize() calls DENY with POLICY_INVALID/UNHEALTHY until
    a valid policy loads again (new generation).
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._generation = 0
        self._snapshot: Optional[PolicySnapshot] = None
        self._last_good: Optional[PolicySnapshot] = None
        self._mtime = None

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def snapshot(self) -> Optional[PolicySnapshot]:
        with self._lock:
            return self._snapshot

    def mark_unhealthy(self, error: str) -> PolicySnapshot:
        with self._lock:
            self._generation += 1
            snap = compile_policy_snapshot(
                {
                    "schema_version": EGRESS_SCHEMA_VERSION,
                    "egress_profiles": {},
                    "tcp_relays": {},
                },
                generation=self._generation,
                load_error=str(error),
                healthy=False,
            )
            self._snapshot = snap
            return snap

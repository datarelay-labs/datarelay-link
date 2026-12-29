#!/usr/bin/env python3
"""Named Access Lists, TTL entries, and connection authorization for Data Relay Link.

LEGACY/MIGRATION state previously lived in /var/lib/drlink/access-control.json.
Runtime authorization is evaluated by the NewUserConn plugin using an
in-memory cache derived from that file plus registry.json proxy mapping.

Unbound services (when policy state is loaded) default to PUBLIC.
Missing or corrupt access-control.json is fail-closed at runtime and must
never be displayed as PUBLIC in operator CLI — use POLICY UNAVAILABLE /
ACCESS ERROR / UNKNOWN instead.
ALLOWLIST failures fail closed (DENY).
"""
from __future__ import annotations

import fcntl
import importlib.util
import ipaddress
import json
import logging
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

ACCESS_SCHEMA_VERSION = 1
DEFAULT_ACCESS_PATH = "/var/lib/drlink/access-control.json"
_LOG = logging.getLogger(__name__)
DEFAULT_CONN_LOG_PATH = "/var/log/drlink/access/connections.jsonl"
LEGACY_CONN_LOG_PATH = "/var/log/drlink/access-conn.jsonl"
DEFAULT_PLUGIN_ADDR = "127.0.0.1:6101"
DEFAULT_PLUGIN_PATH = "/access-auth"
ENTRY_ID_HEX_LEN = 12

MODE_PUBLIC = "PUBLIC"


DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"

REASON_PUBLIC = "PUBLIC"
REASON_SOURCE_NOT_ALLOWED = "SOURCE_NOT_ALLOWED"


PUBLIC_EXPOSURE_LINES = (
    "Exposure      : a public port of the Server",
    "Source policy : decided on the Server. Without a Remote Access Rule any source may attempt a connection",
    "Target auth   : SSH/application authentication is still required",
    "",
    "See or restrict who may connect, on the Server:",
    "  drlink show remote-access",
    "  drlink set remote-access",
)


def print_public_exposure_notice(*, service_id=None, heading=False):
    """Operator-facing PUBLIC exposure summary (no secrets)."""
    if heading:
        print()
        print("Public exposure")
        print("===============")
        print()
    if service_id:
        print("Service %s is publicly reachable." % service_id)
        print()
    for line in PUBLIC_EXPOSURE_LINES:
        print(line)

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}$")

DESCRIPTION_MAX_LEN = 1024


# Access Control mutation audit events (parity with egress.*/profile.*).
AUDIT_LIST_CREATED = "access.list.created"
AUDIT_LIST_UPDATED = "access.list.updated"
AUDIT_LIST_DELETED = "access.list.deleted"
AUDIT_SOURCE_ADDED = "access.source.added"
AUDIT_SOURCE_UPDATED = "access.source.updated"
AUDIT_SOURCE_REMOVED = "access.source.removed"
AUDIT_SERVICE_ASSIGNED = "access.service.assigned"
AUDIT_SERVICE_PUBLIC = "access.service.public"

ACCESS_AUDIT_EVENTS = frozenset(
    {
        AUDIT_LIST_CREATED,
        AUDIT_LIST_UPDATED,
        AUDIT_LIST_DELETED,
        AUDIT_SOURCE_ADDED,
        AUDIT_SOURCE_UPDATED,
        AUDIT_SOURCE_REMOVED,
        AUDIT_SERVICE_ASSIGNED,
        AUDIT_SERVICE_PUBLIC,
    }
)


CONN_LOG_MAX_BYTES = 5 * 1024 * 1024
CONN_LOG_KEEP = 5
CONN_LOG_MAX_AGE_DAYS = 7


class AccessError(Exception):
    """User-facing access-control error."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def utc_now_iso() -> str:
    return utc_now().isoformat().replace("+00:00", "Z")


def deploy_root() -> str:
    return os.environ.get("FRP_DEPLOY_TEST_ROOT", "")


def _rooted(path: str | Path) -> Path:
    return _locks().rooted(path, deploy_root())


def access_control_path(cfg: Optional[dict] = None) -> Path:
    configured = ""
    if isinstance(cfg, dict):
        configured = str(cfg.get("access_control_file") or "").strip()
    if not configured:
        configured = os.environ.get("FRP_ACCESS_CONTROL_FILE", "") or DEFAULT_ACCESS_PATH
    return _rooted(configured)


def conn_log_path(cfg: Optional[dict] = None) -> Path:
    configured = ""
    if isinstance(cfg, dict):
        configured = str(cfg.get("access_conn_log_file") or "").strip()
    if configured:
        return _rooted(configured)
    env = os.environ.get("FRP_ACCESS_CONN_LOG", "").strip()
    if env:
        return _rooted(env)
    path = _rooted(DEFAULT_CONN_LOG_PATH)
    # Default path: prefer new layout; fall back to legacy flat file when present.
    if not path.exists():
        legacy = _rooted(LEGACY_CONN_LOG_PATH)
        if legacy.is_file():
            return legacy
    return path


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


def atomic_write_json(path: Path, data: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        # Do NOT chmod shared parent (/var/lib/drlink): that clears ACL mask /
        # group+x needed by drlink-egress. File writers own only their inode.
        pass
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _parse_access_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise AccessError("access-control.json must be a JSON object")
    version = raw.get("schema_version")
    if version != ACCESS_SCHEMA_VERSION:
        raise AccessError("unsupported access-control schema version %s" % version)
    if not isinstance(raw.get("access_lists"), dict):
        raise AccessError("access_lists must be an object")
    if not isinstance(raw.get("service_access"), dict):
        raise AccessError("service_access must be an object")
    return raw


def require_access_state(path: Optional[Path] = None, cfg: Optional[dict] = None) -> dict:
    """Load authoritative Access Control state. Missing file is corruption."""
    path = path or access_control_path(cfg)
    if not path.exists():
        raise AccessError(
            "access-control.json is missing (legacy access-control.json missing (use SQLite control plane))"
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AccessError("access-control.json is unreadable: %s" % exc) from exc
    return _parse_access_state(raw)


def canonicalize_cidr(source: str) -> str:
    text = str(source or "").strip()
    if not text:
        raise AccessError("source CIDR/address is required")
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
        raise AccessError("invalid IP/CIDR: %s" % source) from exc
    return net.with_prefixlen


def sanitize_host_id_part(hostname: str) -> str:
    """Match install-client HOST_SAFE: tr -cs 'A-Za-z0-9._-' '-'."""
    text = str(hostname or "").strip().rstrip(".")
    if "." in text:
        text = text.split(".", 1)[0]
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text)


def expected_host_id(hostname: str, machine_id: str) -> str:
    mid = str(machine_id or "")
    return "%s-%s" % (sanitize_host_id_part(hostname), mid[:8])


def expected_proxy_name(hostname: str, machine_id: str, service_id: str) -> str:
    return "%s-%s" % (expected_host_id(hostname, machine_id), str(service_id).strip().lower())


def parse_remote_addr(remote_addr: str) -> str:
    """Strip host:port / [ipv6]:port down to a bare IP string."""
    text = str(remote_addr or "").strip()
    if not text:
        raise AccessError("missing remote address")
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            raise AccessError("invalid remote address: %s" % remote_addr)
        host = text[1:end]
    elif text.count(":") == 1:
        host = text.rsplit(":", 1)[0]
    else:
        # bare IPv6 without brackets, or host without port
        host = text
    try:
        address = ipaddress.ip_address(host)
        # An IPv4 visitor may arrive written as IPv6 (::ffff:192.0.2.1).
        return (getattr(address, "ipv4_mapped", None) or address).compressed
    except ValueError as exc:
        raise AccessError("invalid remote address: %s" % remote_addr) from exc


def build_proxy_map(registry: dict) -> dict[str, dict]:
    """Map FRP proxy_name -> {client_id, service_id, public_port, client_label, enabled}.

    Duplicate derived proxy names are a security identity collision — fail closed
    rather than last-write-wins.
    """
    mapping = {}
    collisions = {}
    clients = registry.get("clients") or {}
    if not isinstance(clients, dict):
        return mapping
    for mid, client in clients.items():
        if not isinstance(client, dict):
            continue
        hostname = client.get("hostname") or ""
        label = client.get("label") or ""
        services = client.get("services") or {}
        if not isinstance(services, dict):
            continue
        for sid, svc in services.items():
            if not isinstance(svc, dict):
                continue
            sid_s = str(sid).strip().lower()
            name = expected_proxy_name(hostname, mid, sid_s)
            entry = {
                "client_id": mid,
                "service_id": sid_s,
                "public_port": svc.get("remote_port"),
                "client_label": label,
                "enabled": bool(svc.get("enabled", True)),
                "hostname": hostname,
            }
            if name in mapping or name in collisions:
                collisions.setdefault(name, [mapping.pop(name, None)]).append(entry)
                continue
            mapping[name] = entry
    if collisions:
        owners = []
        for name, entries in sorted(collisions.items()):
            parts = []
            for e in entries:
                if not e:
                    continue
                parts.append("%s/%s" % (e.get("client_id"), e.get("service_id")))
            owners.append("%s => %s" % (name, ", ".join(parts)))
        raise AccessError(
            "derived proxy name collision (fail closed): %s" % "; ".join(owners)
        )
    return mapping


def validate_proxy_name_uniqueness(registry: dict) -> None:
    """Registry invariant: derived FRP proxy names must be unique."""
    build_proxy_map(registry)

_conn_log_pruned = None


def _rotate_conn_log(path: Path) -> None:
    try:
        if not path.exists():
            return
        if path.stat().st_size < CONN_LOG_MAX_BYTES:
            # age-based prune of rotated files, at most once a minute
            global _conn_log_pruned
            now = time.monotonic()
            if _conn_log_pruned is not None and now - _conn_log_pruned < 60:
                return
            _conn_log_pruned = now
            cutoff = time.time() - CONN_LOG_MAX_AGE_DAYS * 86400
            for sibling in path.parent.glob(path.name + ".*"):
                try:
                    if sibling.is_file() and sibling.stat().st_mtime < cutoff:
                        sibling.unlink()
                except OSError:
                    pass
            return
        # size rotate
        for idx in range(CONN_LOG_KEEP, 0, -1):
            src = path.with_name("%s.%d" % (path.name, idx))
            dst = path.with_name("%s.%d" % (path.name, idx + 1))
            if idx == CONN_LOG_KEEP and src.exists():
                try:
                    src.unlink()
                except OSError:
                    pass
            elif src.exists():
                os.replace(src, dst)
        os.replace(path, path.with_name(path.name + ".1"))
    except OSError:
        pass


def emit_conn_log(event: dict, path: Optional[Path] = None, cfg: Optional[dict] = None) -> None:
    """Best-effort bounded connection authorization log. Never raises to callers."""
    emit_conn_logs([event], path, cfg)


CONN_LOG_FIELDS = (
    "client_id", "client_label", "service_id", "public_port", "source_ip", "destination", "rule",
    "policy_generation", "decision", "reason", "proxy_name",
)


def emit_conn_logs(events: list, path: Optional[Path] = None, cfg: Optional[dict] = None) -> bool:
    """One line for each event, written together. Never raises to callers; False when nothing was written."""
    if not events:
        return True
    try:
        _append_conn_log(events, path or conn_log_path(cfg))
    except Exception as exc:
        _LOG.warning("%d access connections not logged (%s)", len(events), type(exc).__name__)
        return False
    return True


def _append_conn_log(events: list, path: Path) -> None:
    """Flock the log inode (not a sidecar ``*.lock``) so traverse-only log directories stay usable.

    Do NOT chmod the shared /var/log/drlink parent: that clears the egress ACL.
    """
    if not path.parent.is_dir():
        path.parent.mkdir(parents=True, exist_ok=True)
    _rotate_conn_log(path)
    lines = "".join(
        json.dumps(dict({field: event.get(field) for field in CONN_LOG_FIELDS},
                        timestamp=event.get("timestamp") or utc_now_iso(),
                        **{field: event[field] for field in ("count", "first_seen") if field in event}),
                   sort_keys=True, separators=(",", ":")) + "\n"
        for event in events)
    fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        start, data = os.fstat(fd).st_size, lines.encode("utf-8")
        try:
            while data:
                data = data[os.write(fd, data):]
        except OSError:
            os.ftruncate(fd, start)  # all or nothing, so that it can be written again
            raise
    finally:
        os.close(fd)  # releases the lock

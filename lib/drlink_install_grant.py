#!/usr/bin/env python3
"""Time-limited installation grants for the authenticated installer relay.

Grants are private, expiring records used by the management-HTTPS relay. They
do not modify or depend on ordinary Internet Access mode, rules or objects.
The existing Controlled Egress engine still supplies DNS/SSRF validation,
SNI checks, connection accounting and byte relay.

A grant is always bound to a holder: a valid Bootstrap/Enrollment credential
before an Agent exists, or the Agent identity for a later update. Holder ids are
stored only as a SHA-256 digest so the record never carries a credential in
clear. Grants never change or require the Internet Access policy.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import functools
import hashlib
import ipaddress
import json
import os
import re
import secrets
import hmac
import logging
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional

from drlink_control_plane import INSTALL_GRANT_EXPIRY_MARKER, INSTALL_GRANT_RULE_PREFIX

_LOG = logging.getLogger(__name__)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True

STORE_VERSION = 1
STORE_NAME = "install-grants.json"
GRANT_ID_PREFIX = "ig_"
RULE_PREFIX = INSTALL_GRANT_RULE_PREFIX
OBJECT_PREFIX = "igrant-"
# A grant rule carries its own expiry in the policy database; the gateway
# enforces it where access is decided (see drlink_control_plane).
EXPIRY_MARKER = INSTALL_GRANT_EXPIRY_MARKER
DEFAULT_LIFETIME_SEC = 900
MAX_LIFETIME_SEC = 3600
MAX_REPOSITORIES = 8
HOLDER_KINDS = ("enrollment", "agent")
ALLOWED_REPOSITORY_PORTS = (80, 443)
HOLDER_ID_MAX_LEN = 128
STATUS_ACTIVE = "active"
REQUIRED_POLICY_MODE = "whitelist"  # retained for legacy grant cleanup

# Relay sockets are process-local by design. The durable grant record contains
# only the credential digest; restart therefore invalidates any in-flight
# transport along with its worker process.
_ACTIVE_RELAY_LOCK = threading.RLock()
_ACTIVE_RELAY_SESSIONS = {}

_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


class GrantError(ValueError):
    """An installation grant was refused; nothing was changed."""


class GrantBusyError(GrantError):
    """The bounded installation-grant store lock could not be acquired."""


def store_path_for(plane) -> Path:
    """Private grant record file next to the control database."""
    return Path(plane.db_file).parent / STORE_NAME


def _now(now) -> int:
    return int(now if now is not None else time.time())


def _holder_digest(holder_id: str) -> str:
    return hashlib.sha256(holder_id.encode("utf-8")).hexdigest()


def _session_digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def parse_relay_authorization(value):
    """Parse the sole accepted relay credential form without logging secrets."""
    import base64
    raw = str(value or "")
    scheme, sep, token = raw.partition(" ")
    if not sep or scheme.lower() != "basic" or not token or any(c.isspace() for c in token):
        return None
    try:
        decoded = base64.b64decode(token.encode("ascii"), validate=True).decode("utf-8")
    except (ValueError, UnicodeError):
        return None
    grant_id, colon, secret = decoded.partition(":")
    if not colon or not re.fullmatch(r"ig_[0-9a-f]{16}", grant_id):
        return None
    if not secret or len(secret) > 256 or any(ord(ch) < 33 or ord(ch) > 126 for ch in secret):
        return None
    return grant_id, secret


def _terminate_relay_sessions(grant_id: str) -> None:
    """Close sockets authenticated to a grant when that grant is withdrawn."""
    with _ACTIVE_RELAY_LOCK:
        sessions = _ACTIVE_RELAY_SESSIONS.pop(str(grant_id), {})
    for sock in sessions.values():
        try:
            sock.shutdown(2)
        except (OSError, AttributeError) as exc:
            _LOG.debug("install relay session shutdown failed (%s)", type(exc).__name__)
        try:
            sock.close()
        except (OSError, AttributeError) as exc:
            _LOG.debug("install relay session close failed (%s)", type(exc).__name__)


def authenticate_relay(grant_id, session_secret, *, store_path, now=None) -> Optional[dict]:
    """Authenticate a grant session without relying on its shared-NAT source IP."""
    record = active_grant(grant_id, store_path=store_path, now=now)
    if record is None:
        return None
    supplied = str(session_secret or "")
    expected = str(record.get("session_secret_sha256") or "")
    if not supplied or not expected or not hmac.compare_digest(_session_digest(supplied), expected):
        return None
    return record


def register_relay_session(grant_id, session_secret, session_id, sock, *, store_path,
                           now=None) -> bool:
    """Attach a live tunnel to its grant; callers recheck before relaying bytes."""
    if authenticate_relay(grant_id, session_secret, store_path=store_path, now=now) is None:
        return False
    ident = str(session_id or "")
    if not ident:
        return False
    with _ACTIVE_RELAY_LOCK:
        _ACTIVE_RELAY_SESSIONS.setdefault(str(grant_id), {})[ident] = sock
    # Close a race with close/revoke between credential verification and insert.
    if authenticate_relay(grant_id, session_secret, store_path=store_path, now=now) is None:
        unregister_relay_session(grant_id, ident)
        return False
    return True


def relay_session_active(grant_id, session_id, *, store_path, now=None) -> bool:
    """Reauthorize a live session so expiry/revocation cuts established tunnels."""
    with _ACTIVE_RELAY_LOCK:
        present = str(session_id or "") in _ACTIVE_RELAY_SESSIONS.get(str(grant_id), {})
    return present and active_grant(grant_id, store_path=store_path, now=now) is not None


def unregister_relay_session(grant_id, session_id) -> None:
    with _ACTIVE_RELAY_LOCK:
        sessions = _ACTIVE_RELAY_SESSIONS.get(str(grant_id))
        if sessions is None:
            return
        sessions.pop(str(session_id), None)
        if not sessions:
            _ACTIVE_RELAY_SESSIONS.pop(str(grant_id), None)


def _validate_holder(holder_kind, holder_id) -> tuple[str, str]:
    kind = str(holder_kind or "").strip().lower()
    if kind not in HOLDER_KINDS:
        raise GrantError("grant holder must be an enrollment credential or an Agent identity")
    ident = str(holder_id or "").strip()
    if not ident or len(ident) > HOLDER_ID_MAX_LEN or any(ord(c) < 0x20 for c in ident):
        raise GrantError("grant holder identity is required")
    return kind, ident


def _validate_source_ip(source_ip) -> str:
    text = str(source_ip or "").strip()
    if not text:
        raise GrantError("observed source address is required")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise GrantError("observed source address is not an IP address") from None
    if (addr.is_unspecified or addr.is_loopback or addr.is_multicast
            or addr.is_reserved or addr.is_link_local):
        raise GrantError("observed source address cannot hold a grant")
    return str(addr)


def _validate_lifetime(lifetime_sec) -> int:
    if lifetime_sec is None:
        return DEFAULT_LIFETIME_SEC
    try:
        value = int(lifetime_sec)
    except (TypeError, ValueError):
        raise GrantError("grant lifetime must be a whole number of seconds") from None
    if value <= 0 or value > MAX_LIFETIME_SEC:
        raise GrantError("grant lifetime must be between 1 and %d seconds" % MAX_LIFETIME_SEC)
    return value


def validate_repository(authority) -> tuple[str, int]:
    """Validate one repository endpoint; returns (host, port)."""
    text = str(authority or "").strip()
    if not text or any(ord(c) < 0x21 or ord(c) == 0x7F for c in text):
        raise GrantError("repository endpoint must be host:port")
    if any(ch in text for ch in "/?#@*"):
        raise GrantError("repository endpoint must be host:port with no path or wildcard")
    host, sep, port_text = text.rpartition(":")
    if not sep or not host:
        raise GrantError("repository endpoint must include a port")
    try:
        port = int(port_text)
    except ValueError:
        raise GrantError("repository port must be a number") from None
    if port not in ALLOWED_REPOSITORY_PORTS:
        raise GrantError("repository port must be 80 or 443")
    host = host.strip().lower().rstrip(".")
    if _is_ip_literal(host.strip("[]")):
        raise GrantError("repository endpoint must be a public FQDN, not an IP address")
    if not _HOST_RE.match(host):
        raise GrantError("repository endpoint must be a public FQDN")
    return host, port


def _validate_repositories(repositories) -> list[tuple[str, int]]:
    if isinstance(repositories, str) or repositories is None:
        raise GrantError("repository endpoints must be a list of host:port values")
    items = list(repositories)
    if not items:
        raise GrantError("at least one repository endpoint is required")
    if len(items) > MAX_REPOSITORIES:
        raise GrantError("at most %d repository endpoints per grant" % MAX_REPOSITORIES)
    out: list[tuple[str, int]] = []
    for item in items:
        entry = validate_repository(item)
        if entry not in out:
            out.append(entry)
    return out


def _empty_store() -> dict:
    return {"version": STORE_VERSION, "grants": {}}


def read_store(store_path) -> dict:
    path = Path(store_path)
    if not path.is_file():
        return _empty_store()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise GrantError("installation grant records are unreadable") from None
    if not isinstance(data, dict) or int(data.get("version") or 0) != STORE_VERSION:
        raise GrantError("installation grant records have an unsupported version")
    grants = data.get("grants")
    if not isinstance(grants, dict):
        raise GrantError("installation grant records are invalid")
    return {"version": STORE_VERSION, "grants": grants}


_STORE_THREAD_LOCK = threading.RLock()
_STORE_THREAD_STATE = threading.local()
# This is an acquisition wait bound, not a timer that forcibly drops a lock
# during mutation. The critical section contains local store I/O and Internet
# Access DB writes/cleanup (open is capped at 8 repositories); it makes no
# network calls. SQLite busy waits are 5 seconds per DB lock acquisition. There
# is no separate hard wall-clock hold deadline because unlocking mid-write is
# unsafe; every caller must keep the protected work bounded and local.
STORE_LOCK_TIMEOUT_SEC = 10.0


@contextlib.contextmanager
def _store_lock(store_path, timeout_sec=None):
    """Serialise every read-modify-write of the grant record file.

    Two Server workers (or a purge racing an open) would otherwise both read
    the same records, then the later write would silently drop the earlier
    change, leaving a policy rule with no record to expire it.
    """
    path = Path(store_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + ".lock")
    timeout = STORE_LOCK_TIMEOUT_SEC if timeout_sec is None else max(0.0, float(timeout_sec))
    deadline = time.monotonic() + timeout
    if not _STORE_THREAD_LOCK.acquire(timeout=timeout):
        raise GrantBusyError("installation grant store lock timed out")
    held = getattr(_STORE_THREAD_STATE, "held", None)
    if held is None:
        held = {}
        _STORE_THREAD_STATE.held = held
    key = str(path.resolve())
    if key in held:
        held[key][1] += 1
        try:
            yield
        finally:
            held[key][1] -= 1
            _STORE_THREAD_LOCK.release()
        return

    fd = None
    locked = False
    try:
        try:
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except OSError as exc:
            code = getattr(exc, "errno", None)
            retryable = {
                errno.EMFILE, errno.ENFILE, errno.ENOSPC, errno.EAGAIN, errno.EINTR,
            }
            if code in retryable:
                raise GrantBusyError("installation grant store is temporarily unavailable") from None
            # Includes ELOOP/EACCES/ENOTDIR/EPERM: fail closed without revealing
            # the private store path or platform-specific path details.
            raise GrantError("installation grant lock file cannot be opened safely") from None
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GrantBusyError("installation grant store lock timed out") from None
                time.sleep(min(0.05, remaining))
        held[key] = [fd, 1]
        try:
            yield
        finally:
            del held[key]
    finally:
        if fd is not None:
            if locked:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
            else:
                os.close(fd)
        _STORE_THREAD_LOCK.release()


def _locked(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        with _store_lock(kwargs["store_path"]):
            return func(*args, **kwargs)
    return wrapper


KEEP_CLOSED_SECONDS = 7 * 86400
KEEP_CLOSED_RECORDS = 200


def _write_store(store_path, data: dict) -> None:
    path = Path(store_path)
    # The audit log keeps the history. Here closed grants only cost every later look-up.
    closed = sorted((int(record.get("closed_at") or 0), ident) for ident, record in data["grants"].items()
                    if record.get("status") != STATUS_ACTIVE)
    for number, (moment, ident) in enumerate(reversed(closed)):
        if number >= KEEP_CLOSED_RECORDS or moment < _now(None) - KEEP_CLOSED_SECONDS:
            del data["grants"][ident]
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _policy_mode(plane) -> Optional[str]:
    row = plane.conn.execute(
        "SELECT mode FROM access_policies WHERE plane = 'internet'").fetchone()
    return str(row["mode"]).lower() if row and row["mode"] else None


def _drop_policy(plane, record: dict) -> None:
    """Remove a grant's own rules and objects; never touch anything else."""
    from drlink_control_plane import ControlPlaneError

    for name in record.get("rules") or ():
        if not str(name).startswith(RULE_PREFIX):
            continue
        try:
            plane.unset_rule("internet", str(name), confirm=True)
        except ControlPlaneError as exc:
            _LOG.warning("install grant rule removal failed (%s)", type(exc).__name__)
    for name in record.get("objects") or ():
        if not str(name).startswith(OBJECT_PREFIX):
            continue
        try:
            plane.unset_object(str(name), confirm=True)
        except ControlPlaneError as exc:
            _LOG.warning("install grant object removal failed (%s)", type(exc).__name__)


def _close_record(record: dict, now: int, reason: str) -> None:
    record["status"] = reason
    record["closed_at"] = int(now)


def _build_policy(plane, token: str, source: str, repos, expires_at: int) -> dict:
    """Create the grant's objects and rules; the rules are enabled last."""
    src_name = "%s%s-src" % (OBJECT_PREFIX, token)
    record = {"objects": [], "rules": []}
    try:
        plane.set_object_type(src_name, "host")
        record["objects"].append(src_name)
        plane.set_object_value(src_name, source)
        for index, (host, port) in enumerate(repos):
            dst_name = "%s%s-d%d" % (OBJECT_PREFIX, token, index)
            rule_name = "%s%s-r%d" % (RULE_PREFIX, token, index)
            plane.set_object_type(dst_name, "fqdn")
            record["objects"].append(dst_name)
            plane.set_object_value(dst_name, host)
            plane.set_rule("internet", rule_name)
            record["rules"].append(rule_name)
            plane.set_rule_description(
                "internet", rule_name, "%s%d" % (EXPIRY_MARKER, int(expires_at)))
            plane.set_rule_source("internet", rule_name, src_name)
            plane.set_rule_destination("internet", rule_name, dst_name)
            plane.set_rule_service("internet", rule_name, "tcp", port)
            plane.set_rule_action("internet", rule_name, "allow")
        for rule_name in record["rules"]:
            plane.set_rule_enabled("internet", rule_name, True, confirm=True)
    except Exception as exc:
        _drop_policy(plane, record)
        raise GrantError("installation grant could not be applied: %s" % exc) from None
    return record


@_locked
def open_grant(*, holder_kind, holder_id, source_ip, repositories, plane,
               store_path, lifetime_sec=None, now=None) -> dict:
    """Open one scoped, expiring grant for this holder; replaces an earlier one."""
    kind, ident = _validate_holder(holder_kind, holder_id)
    source = _validate_source_ip(source_ip)
    lifetime = _validate_lifetime(lifetime_sec)
    repos = _validate_repositories(repositories)
    moment = _now(now)
    store = read_store(store_path)
    digest = _holder_digest(ident)
    token = secrets.token_hex(8)
    grant_id = GRANT_ID_PREFIX + token
    session_secret = secrets.token_urlsafe(32)
    # Do not create ordinary Internet Access rules: source-IP rules would
    # authorize unrelated users behind the same NAT. The management relay
    # checks this grant credential on each CONNECT instead.
    built = {"objects": [], "rules": []}
    for old_id, old in list(store["grants"].items()):
        holder = old.get("holder") or {}
        if (old.get("status") == STATUS_ACTIVE and holder.get("kind") == kind
                and holder.get("id_sha256") == digest):
            _drop_policy(plane, old)
            _close_record(old, moment, "replaced")
            _terminate_relay_sessions(old_id)
    record = {
        "id": grant_id,
        "holder": {"kind": kind, "id_sha256": digest},
        "session_secret_sha256": _session_digest(session_secret),
        "source_ip": source,
        "repositories": ["%s:%d" % (host, port) for host, port in repos],
        "objects": built["objects"],
        "rules": built["rules"],
        "opened_at": moment,
        "expires_at": moment + lifetime,
        "status": STATUS_ACTIVE,
        "closed_at": None,
    }
    store["grants"][grant_id] = record
    try:
        _write_store(store_path, store)
    except Exception:
        raise
    return {
        "id": grant_id,
        "holder_kind": kind,
        "source_ip": source,
        "repositories": list(record["repositories"]),
        "rules": list(record["rules"]),
        "expires_at": record["expires_at"],
        "lifetime_sec": lifetime,
        # Returned only once. Never persist or log the clear credential.
        "session_secret": session_secret,
    }


def active_grant(grant_id, *, store_path, now=None) -> Optional[dict]:
    """Return the grant record while it is open and unexpired, else None."""
    ident = str(grant_id or "").strip()
    if not ident:
        return None
    try:
        store = read_store(store_path)
    except GrantError:
        return None
    record = store["grants"].get(ident)
    if not isinstance(record, dict) or record.get("status") != STATUS_ACTIVE:
        return None
    if _now(now) >= int(record.get("expires_at") or 0):
        return None
    return dict(record)


@_locked
def close_grant(grant_id, *, plane, store_path, now=None, reason="closed") -> bool:
    ident = str(grant_id or "").strip()
    store = read_store(store_path)
    record = store["grants"].get(ident)
    if not isinstance(record, dict) or record.get("status") != STATUS_ACTIVE:
        return False
    _drop_policy(plane, record)
    _close_record(record, _now(now), reason)
    _write_store(store_path, store)
    _terminate_relay_sessions(ident)
    return True


@_locked
def purge_expired_grants(*, plane, store_path, now=None) -> list:
    store = read_store(store_path)
    moment = _now(now)
    closed = []
    for grant_id, record in list(store["grants"].items()):
        if (record.get("status") == STATUS_ACTIVE
                and moment >= int(record.get("expires_at") or 0)):
            _drop_policy(plane, record)
            _close_record(record, moment, "expired")
            closed.append(grant_id)
    if closed:
        _write_store(store_path, store)
        for grant_id in closed:
            _terminate_relay_sessions(grant_id)
    return closed


@_locked
def revoke_grants_for_holder(holder_kind, holder_id, *, plane, store_path, now=None) -> list:
    kind, ident = _validate_holder(holder_kind, holder_id)
    digest = _holder_digest(ident)
    store = read_store(store_path)
    moment = _now(now)
    revoked = []
    for grant_id, record in list(store["grants"].items()):
        holder = record.get("holder") or {}
        if (record.get("status") == STATUS_ACTIVE and holder.get("kind") == kind
                and holder.get("id_sha256") == digest):
            _drop_policy(plane, record)
            _close_record(record, moment, "revoked")
            revoked.append(grant_id)
    if revoked:
        _write_store(store_path, store)
        for grant_id in revoked:
            _terminate_relay_sessions(grant_id)
    return revoked


def list_grants(*, store_path) -> list:
    try:
        store = read_store(store_path)
    except GrantError:
        return []
    return sorted(store["grants"].values(), key=lambda r: int(r.get("opened_at") or 0))

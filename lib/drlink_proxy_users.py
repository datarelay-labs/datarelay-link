#!/usr/bin/env python3
"""Local Proxy Users for Controlled Egress (DRLink 3.0).

A Proxy User is a data-plane caller identity for agentless Internet Access. It
is not a Web operator, Managed Host, AI Identity or Service Account, and it
never grants network access by itself: a request is allowed only when the
credential is valid *and* the observed source, destination and service match an
Internet Access rule that names the user.

The Core owns one salted slow verifier per user. Plaintext passwords exist only
in the memory of the process that sets or verifies them; no function in this
module returns, logs or audits one.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Iterable, Optional

from drlink_control_db import ControlPlaneError, utc_now_iso

STATUS_ACTIVE = "active"
STATUS_DISABLED = "disabled"
STATUS_REVOKED = "revoked"
STATUSES = (STATUS_ACTIVE, STATUS_DISABLED, STATUS_REVOKED)

KDF_NAME = "pbkdf2-hmac-sha256"
KDF_ITERATIONS = 600_000
KDF_MIN_ITERATIONS = 600_000
KDF_MAX_ITERATIONS = 10_000_000
KDF_SALT_BYTES = 16
KDF_KEY_BYTES = 32

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_BYTES = 256
MAX_USERS_PER_RULE = 100
MAX_AUTHORIZATION_VALUE = 1024

# The same rule as every other public DRLink name. ':' is excluded, so the name
# is always unambiguous in an RFC 7617 user-pass pair.
_USER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
# Words that carry a meaning in the CLI grammar cannot be user names.
_RESERVED_NAMES = frozenset(
    {
        "none",
        "all",
        "any",
        "policy",
        "enabled",
        "disabled",
        "revoked",
        "password",
        "password-stdin",
        "description",
    }
)

REASON_REQUIRED = "PROXY_AUTH_REQUIRED"
REASON_INVALID = "PROXY_AUTH_INVALID"
REASON_THROTTLED = "PROXY_AUTH_THROTTLED"
REASON_BUSY = "PROXY_AUTH_BUSY"
REASON_TLS_REQUIRED = "PROXY_AUTH_TLS_REQUIRED"
REASON_USER_NOT_ALLOWED = "PROXY_USER_NOT_ALLOWED"


# ---------------------------------------------------------------------------
# Verifiers
# ---------------------------------------------------------------------------


def validate_user_name(value: Any) -> str:
    text = str(value or "").strip()
    if not _USER_RE.fullmatch(text):
        raise ControlPlaneError(
            "ERROR:\nProxy User name must start with a letter and may contain "
            "letters, digits, '.', '_' and '-' (at most 64 characters).\n\n"
            "No changes were applied."
        )
    if text.lower() in _RESERVED_NAMES:
        raise ControlPlaneError(
            "ERROR:\nProxy User name '%s' is a reserved word.\n\nNo changes were applied."
            % text
        )
    return text


def validate_password(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ControlPlaneError(
            "ERROR:\nA Proxy User password is required.\n\nNo changes were applied."
        )
    if len(value) < PASSWORD_MIN_LENGTH:
        raise ControlPlaneError(
            "ERROR:\nA Proxy User password needs at least %d characters.\n\n"
            "No changes were applied." % PASSWORD_MIN_LENGTH
        )
    if len(value.encode("utf-8")) > PASSWORD_MAX_BYTES:
        raise ControlPlaneError(
            "ERROR:\nA Proxy User password can be at most %d bytes.\n\n"
            "No changes were applied." % PASSWORD_MAX_BYTES
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ControlPlaneError(
            "ERROR:\nA Proxy User password cannot contain control characters.\n\n"
            "No changes were applied."
        )
    return value


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=KDF_KEY_BYTES
    )


def make_verifier(password: str) -> str:
    salt = secrets.token_bytes(KDF_SALT_BYTES)
    return "%s$%d$%s$%s" % (
        KDF_NAME,
        KDF_ITERATIONS,
        salt.hex(),
        _derive(password, salt, KDF_ITERATIONS).hex(),
    )


def parse_verifier(value: Any) -> Optional[tuple[int, bytes, bytes]]:
    """Return (iterations, salt, key) or None when the record cannot be trusted."""
    parts = str(value or "").split("$")
    if len(parts) != 4 or parts[0] != KDF_NAME:
        return None
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        key = bytes.fromhex(parts[3])
    except ValueError:
        return None
    if not KDF_MIN_ITERATIONS <= iterations <= KDF_MAX_ITERATIONS:
        return None
    if len(salt) < KDF_SALT_BYTES or len(key) != KDF_KEY_BYTES:
        return None
    return iterations, salt, key


# ---------------------------------------------------------------------------
# Rule binding (used by policy mutation, evaluation, export and restore)
# ---------------------------------------------------------------------------


def rule_requires_proxy_user(rule_row: Any) -> bool:
    """A rule that cannot prove it is source-only requires a Proxy User."""
    if "proxy_auth" not in rule_row.keys():
        return False
    return str(rule_row["proxy_auth"]) != "0"


def rule_proxy_user_names(conn: sqlite3.Connection, rule_id: str) -> list[str]:
    return [
        str(row["name"])
        for row in conn.execute(
            "SELECT u.name AS name FROM rule_proxy_users b "
            "JOIN proxy_users u ON u.id = b.proxy_user_id "
            "WHERE b.rule_id = ? ORDER BY u.name COLLATE NOCASE",
            (rule_id,),
        )
    ]


def rule_allows_proxy_user(
    conn: sqlite3.Connection, rule_id: str, proxy_user_id: Optional[str]
) -> bool:
    if not proxy_user_id:
        return False
    row = conn.execute(
        "SELECT u.status AS status FROM rule_proxy_users b "
        "JOIN proxy_users u ON u.id = b.proxy_user_id "
        "WHERE b.rule_id = ? AND b.proxy_user_id = ?",
        (rule_id, proxy_user_id),
    ).fetchone()
    return row is not None and str(row["status"]) == STATUS_ACTIVE


def any_enabled_proxy_auth_rule(conn: sqlite3.Connection) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM policy_rules WHERE plane = 'internet' AND enabled = 1 "
            "AND CAST(proxy_auth AS TEXT) <> '0' LIMIT 1"
        ).fetchone()
        is not None
    )


def rule_restore_fingerprint(conn: sqlite3.Connection, rule_row: Any) -> str:
    """Describe who may pass a rule, so a restore that changes it is noticed."""
    if not rule_requires_proxy_user(rule_row):
        return "source-only"
    users = [
        "%s:%s:%s" % (row["id"], row["status"], row["credential_version"])
        for row in conn.execute(
            "SELECT u.id AS id, u.status AS status, "
            "u.credential_version AS credential_version FROM rule_proxy_users b "
            "JOIN proxy_users u ON u.id = b.proxy_user_id "
            "WHERE b.rule_id = ? ORDER BY u.id",
            (rule_row["id"],),
        )
    ]
    return "required[%s]" % ",".join(users)


def parse_rule_users(value: Any) -> Optional[list[str]]:
    """Normalize a binding value.

    Returns ``None`` when the caller did not mention Proxy Users, an empty list
    for the explicit word ``none`` (the rule becomes source-only) and the user
    names otherwise. An empty value is an error rather than "no users", because
    guessing either way would silently change who can pass the rule.
    """
    if value is None:
        return None
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",")]
    elif isinstance(value, (list, tuple)):
        if any(not isinstance(part, str) for part in value):
            raise ControlPlaneError(
                "ERROR:\nproxy-users must be a list of Proxy User names or 'none'.\n\n"
                "No changes were applied."
            )
        items = [part.strip() for part in value]
    else:
        raise ControlPlaneError(
            "ERROR:\nproxy-users must be a list of Proxy User names or 'none'.\n\n"
            "No changes were applied."
        )
    if len(items) == 1 and items[0].lower() == "none":
        return []
    if not items or any(not item for item in items):
        raise ControlPlaneError(
            "ERROR:\nproxy-users needs at least one Proxy User name, or 'none' to make "
            "the rule source-only.\n\nNo changes were applied."
        )
    names: list[str] = []
    seen = set()
    for item in items:
        name = validate_user_name(item)
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    if len(names) > MAX_USERS_PER_RULE:
        raise ControlPlaneError(
            "ERROR:\nA rule can name at most %d Proxy Users.\n\nNo changes were applied."
            % MAX_USERS_PER_RULE
        )
    return names


def resolve_rule_users(conn: sqlite3.Connection, names: Iterable[str]) -> list[sqlite3.Row]:
    rows = []
    for name in names:
        row = _get(conn, name)
        if row is None:
            raise ControlPlaneError(
                "ERROR:\nProxy User '%s' does not exist.\n\nNo changes were applied.\n\n"
                "Create it first: set proxy-user %s" % (name, name)
            )
        if str(row["status"]) == STATUS_REVOKED:
            raise ControlPlaneError(
                "ERROR:\nProxy User '%s' is revoked and cannot be added to a rule.\n\n"
                "No changes were applied." % row["name"]
            )
        rows.append(row)
    return rows


def write_rule_binding(conn: sqlite3.Connection, rule_id: str, names: list[str]) -> None:
    """Replace a rule's binding. Call inside the caller's transaction."""
    # A revoked user that is already bound stays bindable, so an unrelated edit
    # that re-sends the current list does not fail.
    current = {name.lower() for name in rule_proxy_user_names(conn, rule_id)}
    rows = [_get(conn, name) for name in names if name.lower() in current]
    rows += resolve_rule_users(conn, [name for name in names if name.lower() not in current])
    conn.execute("DELETE FROM rule_proxy_users WHERE rule_id = ?", (rule_id,))
    for row in rows:
        conn.execute(
            "INSERT INTO rule_proxy_users(rule_id, proxy_user_id) VALUES (?, ?)",
            (rule_id, row["id"]),
        )
    conn.execute(
        "UPDATE policy_rules SET proxy_auth = ?, row_version = row_version + 1, "
        "updated_at = ? WHERE id = ?",
        (1 if names else 0, utc_now_iso(), rule_id),
    )


def binding_change(before: Optional[list[str]], after: Optional[list[str]]) -> Optional[str]:
    """Classify a binding change: 'broaden', 'narrow' or None.

    ``None`` as ``before`` means the rule was source-only. ``after`` follows
    ``parse_rule_users``: ``None`` is "not mentioned" and ``[]`` is source-only.
    """
    if after is None:
        return None
    was = None if before is None else {name.lower() for name in before}
    now = {name.lower() for name in after}
    if was is None:
        return "narrow" if now else None
    if not now:
        return "broaden"
    if now - was:
        return "broaden"
    if was - now:
        return "narrow"
    return None


# ---------------------------------------------------------------------------
# Account lifecycle
# ---------------------------------------------------------------------------


def _get(conn: sqlite3.Connection, name: Any) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM proxy_users WHERE name = ? COLLATE NOCASE", (str(name or "").strip(),)
    ).fetchone()


def _require(conn: sqlite3.Connection, name: Any) -> sqlite3.Row:
    row = _get(conn, name)
    if row is None:
        raise ControlPlaneError(
            "ERROR:\nProxy User '%s' was not found.\n\nNo changes were applied."
            % str(name or "").strip()
        )
    return row


def _bound_rules(conn: sqlite3.Connection, user_id: str) -> list[dict[str, Any]]:
    return [
        {"name": str(row["name"]), "enabled": bool(row["enabled"])}
        for row in conn.execute(
            "SELECT r.name AS name, r.enabled AS enabled FROM rule_proxy_users b "
            "JOIN policy_rules r ON r.id = b.rule_id "
            "WHERE b.proxy_user_id = ? ORDER BY r.name COLLATE NOCASE",
            (user_id,),
        )
    ]


def _public(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    status = str(row["status"])
    if status == STATUS_ACTIVE and parse_verifier(row["password_verifier"]) is None:
        # An active record without a usable verifier can never authenticate.
        status = "invalid"
    return {
        "id": str(row["id"]),
        "name": str(row["name"]),
        "description": str(row["description"] or ""),
        "status": status,
        "password_changed_at": row["password_changed_at"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "rules": _bound_rules(conn, str(row["id"])),
    }


def list_proxy_users(plane: Any) -> list[dict[str, Any]]:
    rows = plane.conn.execute(
        "SELECT * FROM proxy_users ORDER BY name COLLATE NOCASE"
    ).fetchall()
    return [_public(plane.conn, row) for row in rows]


def proxy_user_name(plane_db: Any, user_id: str) -> str:
    """Name of a Proxy User by its id."""
    row = plane_db.conn.execute(
        "SELECT name FROM proxy_users WHERE id = ?", (str(user_id),)
    ).fetchone()
    if row is None:
        raise ControlPlaneError("Proxy User was not found.\n\nNo changes were applied.")
    return str(row["name"])


def get_proxy_user(plane: Any, name: Any) -> dict[str, Any]:
    return _public(plane.conn, _require(plane.conn, name))


def _description(value: Any) -> str:
    text = str(value or "").strip()
    if len(text) > 256 or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ControlPlaneError(
            "ERROR:\nProxy User description must be printable and at most 256 characters.\n\n"
            "No changes were applied."
        )
    return text


def _result(operation: str, row_id: str, name: str) -> dict[str, Any]:
    return {
        "entity": {"type": "proxy-user", "id": row_id, "name": name},
        "operation": operation,
        # Audit text is fixed: it names the event, never the credential.
        "after": "proxy user %s: %s" % (name, operation),
    }


def create_proxy_user(
    plane: Any,
    name: Any,
    password: Any,
    *,
    description: Any = "",
    actor: Optional[str] = None,
    interface: Optional[str] = None,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    label = validate_user_name(name)
    text = _description(description)
    # Derive before the write transaction opens: the slow KDF must not hold the
    # Core database lock.
    verifier = make_verifier(validate_password(password))
    user_id = "pxu_" + secrets.token_hex(8)

    def write() -> dict[str, Any]:
        if _get(plane.conn, label) is not None:
            raise ControlPlaneError(
                "ERROR:\nProxy User '%s' already exists.\n\nNo changes were applied." % label
            )
        now = utc_now_iso()
        plane.conn.execute(
            "INSERT INTO proxy_users(id, name, description, status, password_verifier, "
            "credential_version, password_changed_at, row_version, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, 1, ?, 1, ?, ?)",
            (user_id, label, text, STATUS_ACTIVE, verifier, now, now, now),
        )
        return _result("create", user_id, label)

    return plane._mutate(
        "set proxy-user %s" % label,
        "create proxy user",
        write,
        actor=actor,
        interface=interface,
        expected_revision=expected_revision,
    )


def set_proxy_user_password(
    plane: Any,
    name: Any,
    password: Any,
    *,
    actor: Optional[str] = None,
    interface: Optional[str] = None,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    verifier = make_verifier(validate_password(password))
    label = str(_require(plane.conn, name)["name"])

    def write() -> dict[str, Any]:
        row = _require(plane.conn, label)
        if str(row["status"]) == STATUS_REVOKED:
            raise ControlPlaneError(
                "ERROR:\nProxy User '%s' is revoked. Delete it and create a new user "
                "instead.\n\nNo changes were applied." % label
            )
        now = utc_now_iso()
        plane.conn.execute(
            "UPDATE proxy_users SET password_verifier = ?, "
            "credential_version = credential_version + 1, password_changed_at = ?, "
            "row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (verifier, now, now, row["id"]),
        )
        return _result("password-change", str(row["id"]), label)

    return plane._mutate(
        "set proxy-user %s password" % label,
        "change proxy user password",
        write,
        actor=actor,
        interface=interface,
        expected_revision=expected_revision,
    )


def set_proxy_user_description(
    plane: Any,
    name: Any,
    description: Any,
    *,
    actor: Optional[str] = None,
    interface: Optional[str] = None,
) -> dict[str, Any]:
    text = _description(description)
    label = str(_require(plane.conn, name)["name"])

    def write() -> dict[str, Any]:
        row = _require(plane.conn, label)
        plane.conn.execute(
            "UPDATE proxy_users SET description = ?, row_version = row_version + 1, "
            "updated_at = ? WHERE id = ?",
            (text, utc_now_iso(), row["id"]),
        )
        return _result("description", str(row["id"]), label)

    return plane._mutate(
        "set proxy-user %s description" % label,
        "change proxy user description",
        write,
        actor=actor,
        interface=interface,
    )


def set_proxy_user_status(
    plane: Any,
    name: Any,
    status: str,
    *,
    confirm: Optional[bool] = None,
    actor: Optional[str] = None,
    interface: Optional[str] = None,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    if status not in STATUSES:
        raise ControlPlaneError(
            "ERROR:\nProxy User status must be enabled, disabled or revoked.\n\n"
            "No changes were applied."
        )
    current = _require(plane.conn, name)
    label = str(current["name"])
    before = str(current["status"])
    if before == STATUS_REVOKED and status != STATUS_REVOKED:
        raise ControlPlaneError(
            "ERROR:\nProxy User '%s' is revoked and cannot be used again. Delete it and "
            "create a new user instead.\n\nNo changes were applied." % label
        )
    if before == status:
        return dict(_result("no-change", str(current["id"]), label), changed=False)
    rules = [rule["name"] for rule in _bound_rules(plane.conn, current["id"]) if rule["enabled"]]
    impact = None
    if status == STATUS_ACTIVE and rules:
        impact = {
            "access_broadened": True,
            "access_narrowed": False,
            "requires_confirmation": True,
            "warning": "This change lets Proxy User '%s' pass Internet Access rules again: %s."
            % (label, ", ".join(rules)),
            "affected_rules": rules,
            "before": "Proxy User disabled / requests DENY",
            "after": "Proxy User enabled / matching requests ALLOW",
        }
    elif status == STATUS_REVOKED:
        impact = {
            "access_broadened": False,
            "access_narrowed": True,
            "requires_confirmation": True,
            "warning": "Revoking Proxy User '%s' erases its password and cannot be undone."
            % label,
            "affected_rules": rules,
            "before": "Proxy User %s" % before,
            "after": "Proxy User revoked / requests DENY",
        }

    def write() -> dict[str, Any]:
        row = _require(plane.conn, label)
        if str(row["status"]) == STATUS_REVOKED:
            raise ControlPlaneError(
                "ERROR:\nProxy User '%s' is revoked.\n\nNo changes were applied." % label
            )
        if status == STATUS_REVOKED:
            plane.conn.execute(
                "UPDATE proxy_users SET status = ?, password_verifier = '', "
                "credential_version = credential_version + 1, "
                "row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (status, utc_now_iso(), row["id"]),
            )
        else:
            plane.conn.execute(
                "UPDATE proxy_users SET status = ?, row_version = row_version + 1, "
                "updated_at = ? WHERE id = ?",
                (status, utc_now_iso(), row["id"]),
            )
        word = {
            STATUS_ACTIVE: "enable",
            STATUS_DISABLED: "disable",
            STATUS_REVOKED: "revoke",
        }[status]
        return dict(_result(word, str(row["id"]), label), changed=True)

    word = {STATUS_ACTIVE: "enabled"}.get(status, status)
    return plane._mutate(
        "set proxy-user %s %s" % (label, word),
        "change proxy user status",
        write,
        impact=impact,
        confirm=confirm,
        actor=actor,
        interface=interface,
        expected_revision=expected_revision,
    )


def delete_proxy_user(
    plane: Any,
    name: Any,
    *,
    actor: Optional[str] = None,
    interface: Optional[str] = None,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    label = str(_require(plane.conn, name)["name"])

    def write() -> dict[str, Any]:
        row = _require(plane.conn, label)
        rules = [rule["name"] for rule in _bound_rules(plane.conn, row["id"])]
        if rules:
            raise ControlPlaneError(
                "ERROR:\nProxy User '%s' is used by Internet Access rule(s): %s.\n\n"
                "No changes were applied.\n\n"
                "Remove the user from those rules first, or disable or revoke it."
                % (label, ", ".join(rules))
            )
        plane.conn.execute("DELETE FROM proxy_users WHERE id = ?", (row["id"],))
        return _result("delete", str(row["id"]), label)

    return plane._mutate(
        "unset proxy-user %s" % label,
        "delete proxy user",
        write,
        actor=actor,
        interface=interface,
        expected_revision=expected_revision,
    )


# ---------------------------------------------------------------------------
# Runtime verification (Controlled Egress gateway)
# ---------------------------------------------------------------------------


def parse_basic_authorization(value: Any) -> Optional[tuple[str, str]]:
    """Parse ``Proxy-Authorization: Basic``. None means "not a usable credential"."""
    text = str(value or "")
    if len(text) > MAX_AUTHORIZATION_VALUE:
        return None
    scheme, _sep, token = text.strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "basic" or not token:
        return None
    try:
        decoded = base64.b64decode(token.encode("ascii"), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeError, ValueError):
        return None
    name, sep, password = decoded.partition(":")
    if not sep or not _USER_RE.fullmatch(name) or not password:
        return None
    if len(password.encode("utf-8")) > PASSWORD_MAX_BYTES:
        return None
    return name, password


def load_account(conn: sqlite3.Connection, name: str) -> Optional[dict[str, str]]:
    """Copy what verification needs, so the KDF never runs with a DB handle open."""
    row = _get(conn, name)
    if row is None:
        return None
    return {
        key: str(row[key])
        for key in ("id", "name", "status", "password_verifier", "credential_version")
    }


class _FailureWindow:
    """Bounded sliding-window failure counter."""

    def __init__(self, limit: int, window: float, max_keys: int):
        self.limit = limit
        self.window = window
        self.max_keys = max_keys
        self._events: "OrderedDict[Any, deque]" = OrderedDict()

    def _trim(self, key: Any, now: float) -> Optional[deque]:
        events = self._events.get(key)
        if events is None:
            return None
        while events and now - events[0] >= self.window:
            events.popleft()
        if not events:
            del self._events[key]
            return None
        return events

    def blocked(self, key: Any, now: float) -> bool:
        events = self._trim(key, now)
        return events is not None and len(events) >= self.limit

    def record(self, key: Any, now: float) -> None:
        events = self._trim(key, now)
        if events is None:
            events = self._events[key] = deque(maxlen=self.limit)
        events.append(now)
        self._events.move_to_end(key)
        while len(self._events) > self.max_keys:
            self._events.popitem(last=False)

    def clear(self, key: Any) -> None:
        self._events.pop(key, None)


class ProxyAuthenticator:
    """Verify Basic credentials with bounded cost.

    * The slow KDF runs at most ``max_parallel`` times at once.
    * A verified credential is remembered briefly, so a client that opens many
      connections does not pay the KDF each time. The memory key is a keyed
      digest bound to the stored verifier, so a password change, disable or
      revoke takes effect on the next request.
    * Failures are limited per source+user and per source. A remembered
      credential is checked first, so one bad client behind a shared NAT address
      does not lock out a neighbour that already authenticated.
    """

    def __init__(
        self,
        *,
        max_parallel: int = 4,
        wait_seconds: float = 5.0,
        cache_seconds: float = 300.0,
        max_cached: int = 1024,
        account_failures: int = 5,
        source_failures: int = 30,
        window_seconds: float = 300.0,
        clock: Any = time.monotonic,
    ):
        self._clock = clock
        self._wait = wait_seconds
        self._cache_seconds = cache_seconds
        self._max_cached = max_cached
        self._slots = threading.BoundedSemaphore(max_parallel)
        self._lock = threading.Lock()
        self._cache: "OrderedDict[bytes, float]" = OrderedDict()
        self._key = secrets.token_bytes(32)
        self._dummy_salt = secrets.token_bytes(KDF_SALT_BYTES)
        self._accounts = _FailureWindow(account_failures, window_seconds, 4096)
        self._sources = _FailureWindow(source_failures, window_seconds, 4096)

    def _cache_key(self, row: dict[str, str], password: str) -> bytes:
        material = "\0".join(
            (row["id"], row["credential_version"], row["password_verifier"])
        ).encode("utf-8")
        return hmac.new(
            self._key, material + b"\0" + password.encode("utf-8"), hashlib.sha256
        ).digest()

    def _remembered(self, key: bytes, now: float) -> bool:
        expires = self._cache.get(key)
        if expires is None:
            return False
        if now >= expires:
            del self._cache[key]
            return False
        self._cache.move_to_end(key)
        return True

    def verify(
        self, row: Optional[dict[str, str]], source_ip: str, name: str, password: str
    ) -> dict[str, Any]:
        """Return ``{"state", "user_id", "user_name"}``.

        ``row`` comes from ``load_account``. ``state`` is ``ok``, ``invalid``,
        ``throttled`` or ``busy``. An unknown, disabled, revoked or corrupt
        account costs the same KDF work as a wrong password and gives the same
        answer.
        """
        parsed = parse_verifier(row["password_verifier"]) if row is not None else None
        usable = row is not None and row["status"] == STATUS_ACTIVE and parsed is not None
        known_name = row["name"] if row is not None else None
        account = (source_ip, name.lower())
        cache_key = self._cache_key(row, password) if usable and row is not None else None
        now = self._clock()
        with self._lock:
            if row is not None and cache_key is not None and self._remembered(cache_key, now):
                return {"state": "ok", "user_id": row["id"], "user_name": known_name}
            if self._accounts.blocked(account, now) or self._sources.blocked(source_ip, now):
                return {"state": "throttled", "user_id": None, "user_name": known_name}
        if not self._slots.acquire(timeout=self._wait):
            return {"state": "busy", "user_id": None, "user_name": known_name}
        try:
            if usable and parsed is not None:
                iterations, salt, expected = parsed
            else:
                iterations, salt, expected = KDF_ITERATIONS, self._dummy_salt, b""
            matched = hmac.compare_digest(_derive(password, salt, iterations), expected)
        finally:
            self._slots.release()
        now = self._clock()
        with self._lock:
            if row is not None and matched and cache_key is not None:
                self._accounts.clear(account)
                self._cache[cache_key] = now + self._cache_seconds
                while len(self._cache) > self._max_cached:
                    self._cache.popitem(last=False)
                return {"state": "ok", "user_id": row["id"], "user_name": known_name}
            self._accounts.record(account, now)
            self._sources.record(source_ip, now)
        return {"state": "invalid", "user_id": None, "user_name": known_name}

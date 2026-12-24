#!/usr/bin/env python3
"""MCP accounts and their connections (DRLink 3.0).

Several people can connect their own ChatGPT, Claude or other MCP client to the
same DRLink endpoint. What identifies a person here is the AI Identity an Admin
chose when approving that person's sign-in request:

* An MCP client registration (dynamic registration or a client metadata URL) is
  shared by every user of that client, so it never decides whose identity a
  request gets. Every new sign-in names the identity again.
* DRLink cannot verify an account name, e-mail or subject that a client sends,
  so none is read or stored as identity.
* Each approved sign-in is one *connection* with its own tokens. Refreshing,
  revoking or disconnecting one leaves the others alone.

Accounts created here are denied by default: they need an AI Access WHITELIST
rule, whatever the policy mode allows other identities. Authorization itself
stays with AI Access; there is no second policy here.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from drlink_control_db import ControlPlaneError, utc_now_iso

KIND_ACCOUNT = "mcp-account"
KIND_IDENTITY = "identity"
SHARED_SOURCES = ("dcr", "cimd")
MIN_COMMAND_TIMEOUT = 1
MAX_COMMAND_TIMEOUT = 3600
TOUCH_SECONDS = 60


def _error(text: str) -> ControlPlaneError:
    return ControlPlaneError("ERROR:\n%s\n\nNo changes were applied." % text)


def _host(uri: Any) -> str:
    try:
        return str(urlparse(str(uri or "")).hostname or "")
    except ValueError:
        return ""


def _text(value: Any, limit: int) -> str:
    """A label from outside: printable, bounded and never treated as identity."""
    return "".join(ch for ch in str(value or "") if ch.isprintable())[:limit].strip()


# ---------------------------------------------------------------------------
# Connections (called by the OAuth code in the control plane)
# ---------------------------------------------------------------------------


def client_label(conn: sqlite3.Connection, client_id: str) -> tuple[str, str]:
    """Return (name the client gives itself, how it registered)."""
    row = conn.execute(
        "SELECT client_name, metadata_url FROM ai_oauth_dcr_clients WHERE client_id = ?",
        (client_id,),
    ).fetchone()
    if row is None:
        return _text(client_id, 128), "static"
    return _text(row["client_name"], 128), "cimd" if str(row["metadata_url"] or "") else "dcr"


def open_connection(
    conn: sqlite3.Connection,
    *,
    principal_id: str,
    client_id: str,
    resource: str,
    redirect_uri: str = "",
    approved_by: str = "",
    source: str = "",
    connection_id: str = "",
) -> str:
    name, registered = client_label(conn, client_id)
    ident = connection_id or "aic_" + secrets.token_hex(8)
    conn.execute(
        "INSERT INTO ai_oauth_connections(id, principal_id, client_id, client_name, "
        "client_source, resource, redirect_host, approved_by, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            ident,
            principal_id,
            client_id,
            name,
            source or registered,
            resource or "",
            _host(redirect_uri),
            _text(approved_by, 128),
            utc_now_iso(),
        ),
    )
    return ident


def automation_connection(
    conn: sqlite3.Connection, *, principal_id: str, client_id: str, resource: str
) -> str:
    """One reusable connection for client-credentials tokens of an identity."""
    row = conn.execute(
        "SELECT id FROM ai_oauth_connections WHERE principal_id = ? AND client_id = ? "
        "AND resource = ? AND client_source = 'client-credentials' AND revoked_at IS NULL",
        (principal_id, client_id, resource or ""),
    ).fetchone()
    if row is not None:
        return str(row["id"])
    return open_connection(
        conn,
        principal_id=principal_id,
        client_id=client_id,
        resource=resource,
        source="client-credentials",
    )


def connection_is_live(conn: sqlite3.Connection, connection_id: Any) -> bool:
    row = conn.execute(
        "SELECT revoked_at FROM ai_oauth_connections WHERE id = ?", (str(connection_id or ""),)
    ).fetchone()
    return row is not None and not row["revoked_at"]


def touch_connection(conn: sqlite3.Connection, connection_id: str) -> None:
    """Record use at most once a minute, so reads do not become a write each."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    limit = datetime.fromtimestamp(now.timestamp() - TOUCH_SECONDS, timezone.utc)
    conn.execute(
        "UPDATE ai_oauth_connections SET last_used_at = ? WHERE id = ? "
        "AND (last_used_at IS NULL OR last_used_at <= ?)",
        (
            now.isoformat().replace("+00:00", "Z"),
            connection_id,
            limit.isoformat().replace("+00:00", "Z"),
        ),
    )


def rejected_sign_in(conn: sqlite3.Connection, token: Any) -> Optional[dict[str, str]]:
    """Why a token that belongs to a known identity is refused, or None.

    A rotated or timed-out token of a connection that still works is routine and
    returns None too.
    """
    digest = hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
    row = conn.execute(
        "SELECT p.name AS identity, p.enabled AS enabled, p.access_expires_at AS access_expires_at, "
        "p.credential_status AS status, t.connection_id AS connection_id, "
        "t.client_id AS client_id, c.revoked_at AS closed_at FROM ai_oauth_tokens t "
        "JOIN ai_principals p ON p.id = t.principal_id "
        "LEFT JOIN ai_oauth_connections c ON c.id = t.connection_id WHERE t.token_hash = ?",
        (digest,),
    ).fetchone()
    if row is None:
        return None
    if not int(row["enabled"] or 0):
        reason = "identity disabled"
    elif not identity_open(row):
        reason = "identity expired"
    elif str(row["status"] or "").lower() not in ("verified", "active"):
        reason = "credential revoked"
    elif row["closed_at"]:
        reason = "connection closed"
    else:
        return None
    return {
        "identity": str(row["identity"]),
        "connection_id": str(row["connection_id"] or ""),
        "client_id": str(row["client_id"] or ""),
        "reason": reason,
    }


def close_connections(
    conn: sqlite3.Connection,
    *,
    principal_id: Optional[str] = None,
    connection_id: Optional[str] = None,
    actor: str = "",
    reason: str = "",
) -> int:
    """Revoke connections and every token under them. Returns how many closed."""
    if connection_id:
        where, args = "id = ?", (connection_id,)
        token_where = "connection_id = ?"
    elif principal_id:
        where, args = "principal_id = ?", (principal_id,)
        token_where = "principal_id = ?"
    else:
        raise ValueError("a connection or an identity is required")
    now = utc_now_iso()
    closed = conn.execute(
        "UPDATE ai_oauth_connections SET revoked_at = ?, revoked_by = ?, revoke_reason = ? "
        "WHERE revoked_at IS NULL AND " + where,
        (now, _text(actor, 128), _text(reason, 128)) + args,
    ).rowcount
    conn.execute(
        "UPDATE ai_oauth_tokens SET revoked_at = ? WHERE revoked_at IS NULL AND " + token_where,
        (now,) + args,
    )
    conn.execute("DELETE FROM ai_oauth_codes WHERE " + token_where, args)
    return int(closed or 0)


def identity_open(row: Any, *, now: Optional[str] = None) -> bool:
    """Whether an identity may authenticate at all: enabled and not expired."""
    if row is None or not int(row["enabled"] or 0):
        return False
    expires = str(row["access_expires_at"] or "").strip()
    return not expires or expires > (now or utc_now_iso())


def is_account(row: Any) -> bool:
    return row is not None and str(row["kind"] or "") == KIND_ACCOUNT


def audit(
    conn: sqlite3.Connection,
    *,
    event: str,
    actor: str,
    interface: str,
    entity_type: str,
    entity_id: str,
    result: str = "success",
    identity: str = "",
    client_id: str = "",
    connection_id: str = "",
    reason: str = "",
) -> None:
    """Append one sign-in event. Ids and names only, never a code or token."""
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO audit_events(timestamp,actor,action,entity_type,entity_id,operation,"
        "result,event_id,schema_version,category,event_type,occurred_at,source,actor_type,"
        "actor_id,interface,reason_code,session_id,source_meta_json) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            now,
            actor,
            event,
            entity_type,
            entity_id,
            event,
            result,
            "evt_aic_" + secrets.token_hex(16),
            1,
            "SECURITY_LIFECYCLE",
            event,
            now,
            "drlink-core",
            "WEB_OPERATOR" if actor.startswith("web:") else "LOCAL_ADMIN"
            if interface == "CLI"
            else "ai-identity",
            actor,
            interface,
            _text(reason, 256),
            connection_id,
            json.dumps(
                {
                    key: value
                    for key, value in (
                        ("ai_identity", identity),
                        ("client_id", _text(client_id, 256)),
                    )
                    if value
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
        ),
    )


# ---------------------------------------------------------------------------
# Account administration
# ---------------------------------------------------------------------------


def _principal(plane: Any, name: Any) -> sqlite3.Row:
    row = plane.get_principal(str(name or "").strip())
    if row is None:
        raise _error("AI Identity '%s' was not found." % str(name or "").strip())
    return row


def identity_name(plane: Any, identity_id: Any) -> str:
    """Name of an identity by its id; the placeholder for unnamed requests is none."""
    row = plane.conn.execute(
        "SELECT name FROM ai_principals WHERE id = ?", (str(identity_id or ""),)
    ).fetchone()
    if row is None or plane.get_principal(str(row["name"])) is None:
        raise _error("AI Identity was not found.")
    return str(row["name"])


def _expiry(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    if not text or text.lower() == "never":
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise _error("The expiry must be an ISO-8601 time with a zone, or 'never'.") from exc
    if moment.tzinfo is None:
        raise _error("The expiry needs a time zone, for example 2027-01-01T00:00:00Z.")
    moment = moment.astimezone(timezone.utc).replace(microsecond=0)
    if moment <= datetime.now(timezone.utc):
        raise _error("The expiry must be in the future.")
    return moment.isoformat().replace("+00:00", "Z")


def _timeout(value: Any) -> Optional[int]:
    if value is None or str(value).strip().lower() in ("", "default"):
        return None
    try:
        seconds = int(str(value).strip())
    except ValueError as exc:
        raise _error("The command time limit must be a number of seconds.") from exc
    if not MIN_COMMAND_TIMEOUT <= seconds <= MAX_COMMAND_TIMEOUT:
        raise _error(
            "The command time limit must be from %d to %d seconds."
            % (MIN_COMMAND_TIMEOUT, MAX_COMMAND_TIMEOUT)
        )
    return seconds


def _result(row_id: str, name: str, operation: str, after: str = "") -> dict[str, Any]:
    return {
        "entity": {"type": "ai-identity", "id": row_id, "name": name},
        "operation": operation,
        "after": after or operation,
    }


def create_account(
    plane: Any,
    name: Any,
    *,
    description: Any = "",
    expires_at: Any = None,
    actor: Optional[str] = None,
    interface: Optional[str] = None,
) -> dict[str, Any]:
    """Create an identity for one MCP user. It has no access until a rule grants it."""
    import drlink_v24 as v24

    label = v24.validate_public_name(name, "AI Identity name")
    expiry = _expiry(expires_at)
    ident = "aipr_" + secrets.token_hex(8)

    def write() -> dict[str, Any]:
        if plane.get_principal(label) is not None:
            raise _error("AI Identity '%s' already exists." % label)
        now = utc_now_iso()
        plane.conn.execute(
            "INSERT INTO ai_principals(id, name, description, enabled, credential_status, "
            "auth_mode, kind, access_expires_at, row_version, created_at, updated_at) "
            "VALUES (?, ?, ?, 1, 'pending', 'oauth', ?, ?, 1, ?, ?)",
            (ident, label, _text(description, 256), KIND_ACCOUNT, expiry, now, now),
        )
        return _result(ident, label, "create", "MCP account created; no access granted")

    return plane._mutate(
        "set ai-identity %s mcp-account" % label,
        "create MCP account",
        write,
        actor=actor,
        interface=interface,
    )


def update_account(
    plane: Any,
    name: Any,
    *,
    enabled: Optional[bool] = None,
    expires_at: Any = None,
    command_timeout: Any = None,
    confirm: Optional[bool] = None,
    actor: Optional[str] = None,
    interface: Optional[str] = None,
) -> dict[str, Any]:
    """Change who may sign in and for how long. ``None`` leaves a field as it is."""
    current = _principal(plane, name)
    label = str(current["name"])
    fields: dict[str, Any] = {}
    notes = []
    broadened = False
    if enabled is not None:
        fields["enabled"] = 1 if enabled else 0
        notes.append("enabled" if enabled else "disabled")
        broadened = bool(enabled) and not int(current["enabled"] or 0)
    if expires_at is not None:
        fields["access_expires_at"] = _expiry(expires_at)
        notes.append("expires=%s" % (fields["access_expires_at"] or "never"))
        before = str(current["access_expires_at"] or "")
        after = str(fields["access_expires_at"] or "")
        broadened = broadened or (bool(before) and (not after or after > before))
    if command_timeout is not None:
        fields["command_timeout_seconds"] = _timeout(command_timeout)
        notes.append("command-timeout=%s" % (fields["command_timeout_seconds"] or "default"))
    if not fields:
        raise _error("There is nothing to change.")
    impact = None
    if broadened:
        impact = {
            "access_broadened": True,
            "access_narrowed": False,
            "requires_confirmation": True,
            "warning": "This change lets AI Identity '%s' sign in again or for longer." % label,
            "affected_rules": [],
            "before": "sign-in ends or is off",
            "after": ", ".join(notes),
        }

    def write() -> dict[str, Any]:
        row = _principal(plane, label)
        plane.conn.execute(
            "UPDATE ai_principals SET %s, row_version = row_version + 1, updated_at = ? "
            "WHERE id = ?" % ", ".join("%s = ?" % key for key in fields),
            tuple(fields.values()) + (utc_now_iso(), row["id"]),
        )
        if enabled is False:
            # Turning an identity back on must not bring old sessions back.
            close_connections(
                plane.conn, principal_id=row["id"], actor=actor or "", reason="identity disabled"
            )
        return _result(row["id"], label, "update", ", ".join(notes))

    return plane._mutate(
        "set ai-identity %s %s" % (label, " ".join(notes)),
        "change AI Identity",
        write,
        impact=impact,
        confirm=confirm,
        actor=actor,
        interface=interface,
    )


def disconnect(
    plane: Any,
    *,
    connection_id: Optional[str] = None,
    name: Any = None,
    actor: Optional[str] = None,
    interface: Optional[str] = None,
) -> dict[str, Any]:
    """End one connection, or every connection of an identity."""
    if connection_id:
        row = plane.conn.execute(
            "SELECT c.id AS id, c.revoked_at AS revoked_at, p.id AS principal_id, p.name AS name "
            "FROM ai_oauth_connections c JOIN ai_principals p ON p.id = c.principal_id "
            "WHERE c.id = ?",
            (str(connection_id),),
        ).fetchone()
        if row is None:
            raise _error("Connection '%s' was not found." % connection_id)
        if row["revoked_at"]:
            raise _error("Connection '%s' is already closed." % connection_id)
        label, principal_id = str(row["name"]), str(row["principal_id"])
    else:
        principal = _principal(plane, name)
        label, principal_id = str(principal["name"]), str(principal["id"])

    def write() -> dict[str, Any]:
        closed = close_connections(
            plane.conn,
            connection_id=connection_id,
            principal_id=None if connection_id else principal_id,
            actor=actor or "",
            reason="disconnected by an administrator",
        )
        out = _result(principal_id, label, "disconnect", "%d connection(s) closed" % closed)
        out["closed"] = closed
        return out

    return plane._mutate(
        "unset ai-connection %s" % (connection_id or "all of %s" % label),
        "disconnect MCP client",
        write,
        actor=actor,
        interface=interface,
    )


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------


def _token_state(conn: sqlite3.Connection, connection_id: str, now: str) -> dict[str, Any]:
    out: dict[str, Any] = {"access_expires_at": None, "sign_in_expires_at": None}
    for row in conn.execute(
        "SELECT kind, MAX(expires_at) AS expires_at FROM ai_oauth_tokens "
        "WHERE connection_id = ? AND revoked_at IS NULL GROUP BY kind",
        (connection_id,),
    ):
        key = "sign_in_expires_at" if row["kind"] == "refresh" else "access_expires_at"
        out[key] = row["expires_at"]
    latest = max((value for value in out.values() if value), default="")
    out["live"] = bool(latest) and latest > now
    return out


def list_connections(
    plane: Any, *, name: Any = None, include_closed: bool = False, limit: int = 200
) -> list[dict[str, Any]]:
    now = utc_now_iso()
    where, args = [], []
    if name is not None:
        where.append("c.principal_id = ?")
        args.append(_principal(plane, name)["id"])
    if not include_closed:
        where.append("c.revoked_at IS NULL")
    rows = plane.conn.execute(
        "SELECT c.*, p.name AS identity, p.enabled AS enabled, p.access_expires_at AS identity_expires "
        "FROM ai_oauth_connections c JOIN ai_principals p ON p.id = c.principal_id "
        + ("WHERE " + " AND ".join(where) if where else "")
        + " ORDER BY COALESCE(c.last_used_at, c.created_at) DESC, c.id LIMIT ?",
        (*args, int(limit)),
    ).fetchall()
    out = []
    for row in rows:
        tokens = _token_state(plane.conn, row["id"], now)
        if row["revoked_at"]:
            state = "closed"
        elif not int(row["enabled"] or 0):
            state = "identity disabled"
        elif row["identity_expires"] and str(row["identity_expires"]) <= now:
            state = "identity expired"
        elif tokens["live"]:
            state = "connected"
        else:
            state = "sign-in expired"
        out.append(
            {
                "id": str(row["id"]),
                "identity": str(row["identity"]),
                "client_name": str(row["client_name"] or ""),
                "client_id": str(row["client_id"] or ""),
                "client_source": str(row["client_source"] or ""),
                "redirect_host": str(row["redirect_host"] or ""),
                "approved_by": str(row["approved_by"] or ""),
                "created_at": row["created_at"],
                "last_used_at": row["last_used_at"],
                "sign_in_expires_at": tokens["sign_in_expires_at"] or tokens["access_expires_at"],
                "closed_at": row["revoked_at"],
                "close_reason": str(row["revoke_reason"] or ""),
                "state": state,
            }
        )
    return out


def _identity_state(row: sqlite3.Row, now: str) -> str:
    if not int(row["enabled"] or 0):
        return "disabled"
    if row["access_expires_at"] and str(row["access_expires_at"]) <= now:
        return "expired"
    status = str(row["credential_status"] or "none").lower()
    if status == "revoked":
        return "revoked"
    if status in ("verified", "active"):
        return "ready"
    return "waiting for first sign-in"


def list_accounts(plane: Any) -> list[dict[str, Any]]:
    from drlink_control_plane import OAUTH_UNBOUND_PRINCIPAL

    now = utc_now_iso()
    live: dict[str, int] = {}
    for item in list_connections(plane, limit=1000):
        if item["state"] == "connected":
            live[item["identity"]] = live.get(item["identity"], 0) + 1
    out = []
    for row in plane.conn.execute(
        "SELECT * FROM ai_principals WHERE name <> ? ORDER BY name COLLATE NOCASE",
        (OAUTH_UNBOUND_PRINCIPAL,),
    ).fetchall():
        rules = [
            {"name": str(rule["name"]), "enabled": bool(rule["enabled"])}
            for rule in plane.conn.execute(
                "SELECT name, enabled FROM ai_policy_rules WHERE source_identity_id = ? "
                "ORDER BY name COLLATE NOCASE",
                (row["id"],),
            )
        ]
        out.append(
            {
                "id": str(row["id"]),
                "name": str(row["name"]),
                "description": str(row["description"] or ""),
                "kind": str(row["kind"] or KIND_IDENTITY),
                "state": _identity_state(row, now),
                "auth_mode": str(row["auth_mode"] or ""),
                "last_authenticated_at": row["last_seen"],
                "expires_at": row["access_expires_at"],
                "command_timeout_seconds": row["command_timeout_seconds"],
                "connections": live.get(str(row["name"]), 0),
                "rules": rules,
            }
        )
    return out


def list_requests(plane: Any) -> list[dict[str, Any]]:
    """Sign-in requests waiting for an Admin. The client name is self-reported."""
    from drlink_control_plane import OAUTH_UNBOUND_PRINCIPAL

    now = utc_now_iso()
    out = []
    for row in plane.conn.execute(
        "SELECT o.*, p.name AS identity FROM ai_oauth_pending o "
        "JOIN ai_principals p ON p.id = o.principal_id "
        "WHERE o.status = 'pending' AND o.expires_at > ? ORDER BY o.created_at, o.id LIMIT 200",
        (now,),
    ).fetchall():
        name, source = client_label(plane.conn, row["client_id"])
        bound = str(row["identity"])
        out.append(
            {
                "id": str(row["id"]),
                "client_name": name,
                "client_id": str(row["client_id"]),
                "client_source": source,
                "redirect_host": _host(row["redirect_uri"]),
                "source_ip": str(row["source_addr"] or ""),
                "identity": None if bound == OAUTH_UNBOUND_PRINCIPAL else bound,
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
            }
        )
    return out

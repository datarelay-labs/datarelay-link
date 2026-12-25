#!/usr/bin/env python3
"""Data Relay Link v2.4 control plane: Objects, policy, AI Access, runtime.

SQLite is the SSOT. Runtime artifacts under /var/lib/drlink/runtime/ are derived.
"""
from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import hmac
import itertools
import ipaddress
import drlink_rule_expiry as _rule_expiry
import drlink_transitions as _transitions
import json
import logging
import os
import queue
import re
import secrets
import shutil
import sqlite3
import stat
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from drlink_references import assert_unreferenced

from drlink_control_db import (
    AGENT_PLATFORM_KEY,
    SCHEMA_VERSION,
    ControlPlaneError,
    ConnectionWriter,
    NoOpMutation,
    DatabaseCorruptError,
    SchemaTooNewError,
    connect_worker,
    db_path,
    ensure_ai_jobs_safety_schema_once,
    decision_integrity_check,
    integrity_check,
    open_control_db,
    control_db_receipt,
    control_db_unchanged,
    open_unchanged_control_db,
    open_control_db_readonly,
    pragma_snapshot,
    reserve_public_port,
    runtime_dir,
    utc_now_iso,
)

# Full-result spool bounds. Per-job output fits the Agent file-read and
# bounded stdout/stderr contracts while leaving room for JSON/base64 overhead.
AI_JOB_SPOOL_RESULT_MAX_BYTES = 4 * 1024 * 1024
AI_JOB_SPOOL_TOTAL_MAX_BYTES = 1024 * 1024 * 1024
AI_JOB_SPOOL_MAX_FILES = 4096
AI_JOB_SPOOL_RETENTION_SECONDS = 7 * 24 * 60 * 60
AI_JOB_SPOOL_RETENTION_MIN_SECONDS = 60
AI_JOB_SPOOL_RETENTION_MAX_SECONDS = 365 * 24 * 60 * 60


# How long a completion waits for a concurrent consumer to commit 'consumed'.
AI_JOB_PUBLISH_SETTLE_SECONDS = 2.0


def ai_job_spool_retention_seconds() -> int:
    raw = os.environ.get("DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS", "").strip()
    if not raw:
        return AI_JOB_SPOOL_RETENTION_SECONDS
    if not raw.isdecimal():
        raise ControlPlaneError("DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS must be an integer")
    # Longer digit strings are out of range and may exceed int()'s own digit limit.
    value = int(raw) if len(raw) <= 20 else AI_JOB_SPOOL_RETENTION_MAX_SECONDS + 1
    if not AI_JOB_SPOOL_RETENTION_MIN_SECONDS <= value <= AI_JOB_SPOOL_RETENTION_MAX_SECONDS:
        raise ControlPlaneError(
            "DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS must be between %d and %d"
            % (AI_JOB_SPOOL_RETENTION_MIN_SECONDS, AI_JOB_SPOOL_RETENTION_MAX_SECONDS)
        )
    return value

#: Newest rollback snapshots kept in ``revision_snapshots`` (OBS-P005). The
#: ledger (``config_revisions``) and audit trail are never pruned.
REVISION_SNAPSHOT_RETENTION_DEFAULT = 100
_SAVEPOINT_IDS = itertools.count(1)


def revision_snapshot_retention() -> int:
    """Return how many newest snapshots to keep; 0 means keep every snapshot.

    ``DRLINK_REVISION_SNAPSHOT_RETENTION`` overrides the default. An invalid or
    negative value falls back to the default instead of disabling retention.
    """
    raw = str(os.environ.get("DRLINK_REVISION_SNAPSHOT_RETENTION") or "").strip()
    if not raw:
        return REVISION_SNAPSHOT_RETENTION_DEFAULT
    try:
        value = int(raw)
    except ValueError:
        return REVISION_SNAPSHOT_RETENTION_DEFAULT
    return value if value >= 0 else REVISION_SNAPSHOT_RETENTION_DEFAULT


class OAuthClientAuthError(ControlPlaneError):
    """The application did not prove the secret it was issued."""


class OAuthScopeError(ControlPlaneError):
    """OAuth request exceeds the server/client scope contract."""

    oauth_error = "invalid_scope"


def _audit_row(row) -> str:
    """The fields of a stored row for the audit; never a credential or its hash."""
    left_out = ("id", "row_version", "created_at", "updated_at")
    return ", ".join("%s=%s" % (key, row[key]) for key in row.keys()
                     if key not in left_out and row[key] not in (None, "")
                     and not re.search("hash|secret|token|credential", key))[:400]


def _unreadable_for_now(exc: BaseException, job_id) -> bool:
    """An error of this moment (too many open files, an I/O error) does not say that a result is lost."""
    if not isinstance(exc, OSError) or exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EISDIR):
        return False
    LOG.warning("AI_RESULT_SPOOL_UNREADABLE job_id=%s errno=%s", job_id, exc.errno)
    return True


class PublicUrlUnavailableError(ControlPlaneError):
    """The public MCP address cannot be read now. It is neither missing nor another one."""

    oauth_error = "temporarily_unavailable"


class CimdUnavailableError(ControlPlaneError):
    """The description of an application could not be read now. It says nothing about the application."""

    oauth_error = "temporarily_unavailable"


class OAuthPendingCapacityError(ControlPlaneError):
    """Live pending OAuth transactions are at the admission cap."""

    oauth_error = "temporarily_unavailable"

    def __init__(self, scope: str):
        if scope not in ("client", "source", "global"):
            raise ValueError("invalid OAuth pending capacity scope: %s" % scope)
        self.scope = scope
        super().__init__(
            "too many pending OAuth authorizations; retry after existing requests expire or complete"
        )


class OAuthRequestError(ControlPlaneError):
    """A pending OAuth request lookup or decision failed for a reason the backend can name.

    ``reason`` is one of: not_found, completed, denied, expired, already_approved, not_pending, wrong_identity.
    ``not_found`` is deliberately not refined: expired and completed rows are deleted, so a missing ID cannot be
    told apart from a mistyped ID or an ID issued by another server.  The message text is unchanged for callers
    that match on it; ``bound_identity`` is only set for ``wrong_identity``.
    """

    def __init__(self, message: str, reason: str, *, bound_identity: Optional[str] = None):
        super().__init__(message)
        self.reason = reason
        self.bound_identity = bound_identity


_OAUTH_FAILURE_PARTICIPLE = {"approve": "approved", "deny": "denied"}


def _oauth_printable(value) -> str:
    """Operator-supplied IDs and names are echoed back; never let them carry control characters."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))[:200]


def oauth_request_failure_guidance(
    reason: str, pending_id: str, identity: str, *, action: str = "approve",
    bound_identity: Optional[str] = None,
) -> str:
    """Operator-facing text for a failed ``set ai-identity <NAME> approve|deny <PENDING-ID>``.

    Only causes the backend can tell apart are named.  A missing request is reported as "not found" with the
    checks that apply whatever the cause was.  Only commands that exist are suggested.
    """
    rid = _oauth_printable(pending_id)
    name = _oauth_printable(identity)
    done = _OAUTH_FAILURE_PARTICIPLE.get(action, "approved")
    again = "set ai-identity %s %s <NEW-PENDING-ID>" % (name, action)
    restart = "Start the connection again from the AI client and use the new request ID."
    if reason == "not_found":
        head = [
            "No OAuth request with ID %s was found on this server." % rid,
            "The ID alone does not show why: it may have been mistyped, issued by a different server, or "
            "removed after it expired or completed.",
        ]
        steps = [
            "1. Copy the Pending request ID again from the OAuth page in the browser.",
            "2. Run this command on the server that serves the MCP endpoint (check with: system diagnostics mcp).",
            "3. If the browser request no longer exists, start the connection again from the AI client and use "
            "the new ID:",
            "     %s" % again,
        ]
    elif reason == "expired":
        head = ["OAuth request %s has expired." % rid, "Expired requests cannot be %s." % done]
        steps = [
            "Start the connection again from the AI client, then run this before the new request expires:",
            "  %s" % again,
        ]
    elif reason == "completed":
        head = [
            "OAuth request %s was already completed through the browser." % rid,
            "It cannot be %s again." % done,
        ]
        steps = [
            "Check the result with:",
            "  show ai-identity %s" % name,
            "If the client still cannot connect, " + restart[0].lower() + restart[1:],
        ]
    elif reason == "denied":
        head = ["OAuth request %s was denied." % rid, "A denied request cannot be approved."]
        steps = [
            "If the connection should be allowed, start it again from the AI client and approve the new ID:",
            "  set ai-identity %s approve <NEW-PENDING-ID>" % name,
        ]
    elif reason == "already_approved" and action == "approve":
        head = ["OAuth request %s was already approved." % rid]
        steps = [
            "Return to the waiting browser and select Retry.",
            "Check the result with:",
            "  show ai-identity %s" % name,
        ]
    elif reason == "already_approved":
        head = ["OAuth request %s was already approved." % rid, "An approved request cannot be denied."]
        steps = ["Check the AI Identity state with:", "  show ai-identity %s" % name]
    elif reason == "wrong_identity":
        if bound_identity:
            bound = _oauth_printable(bound_identity)
            head = [
                "OAuth request %s is bound to AI Identity '%s', not '%s'." % (rid, bound, name),
                "Nothing was changed for either identity.",
            ]
            steps = [
                "If '%s' is the intended identity, run:" % bound,
                "  set ai-identity %s %s %s" % (bound, action, rid),
                "Otherwise " + restart[0].lower() + restart[1:],
            ]
        else:
            head = ["OAuth request %s is bound to a different AI Identity." % rid]
            steps = [restart]
    elif reason == "wrong_endpoint":
        head = ["OAuth request %s belongs to a different MCP endpoint than this server's." % rid]
        steps = [
            "Check this server's endpoint with: system diagnostics mcp",
            "Start the connection again from the AI client against that endpoint.",
        ]
    elif reason == "legacy":
        head = [
            "OAuth request %s was bound to an AI Identity before approval and cannot be approved safely." % rid
        ]
        steps = ["Start a new OAuth request from the AI client and approve it for the intended AI Identity:",
                 "  %s" % again]
    else:  # not_pending and anything else the backend names
        head = ["OAuth request %s is not in a state that can be %s." % (rid, done)]
        steps = [restart]
    return "ERROR:\n%s\n\nNext:\n%s\n\nNo changes were applied." % (
        "\n".join(head), "\n".join("  " + s if not s.startswith("  ") else s for s in steps))


def oauth_request_failure_error(
    reason: str, pending_id: str, identity: str, *, action: str = "approve",
    bound_identity: Optional[str] = None,
) -> ControlPlaneError:
    """ControlPlaneError carrying the guidance; ``failure_reported`` tells the interactive CLI not to add a
    second generic failure block (the return code stays 1)."""
    err = ControlPlaneError(
        oauth_request_failure_guidance(reason, pending_id, identity, action=action, bound_identity=bound_identity)
    )
    err.failure_reported = True
    return err


NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
TAG_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
BACKUP_FORMAT = "drlink-control-backup"
BACKUP_REQUIRED_TABLES = (
    "schema_migrations",
    "system_meta",
    "config_revisions",
    "runtime_generations",
    "clients",
    "objects",
    "published_services",
)
OAUTH_UNBOUND_PRINCIPAL = "__oauth_unbound__"
OAUTH_REDIRECT_BLOCKED_SCHEMES = frozenset((
    "javascript", "data", "file", "vbscript", "blob", "about", "ftp", "ftps", "ws", "wss",
    "mailto", "tel", "sms", "http", "https",
))

OAUTH_ACCESS_TTL = 3600
OAUTH_REFRESH_TTL = 30 * 24 * 3600
OAUTH_PENDING_TTL = 600
OAUTH_MAX_REDIRECTS = 16
# Live (unexpired) authorization transactions. Expired rows are reclaimed on admission.
OAUTH_PENDING_MAX_PER_CLIENT = 16
# One trusted admission source cannot consume the global pool by rotating clients.
OAUTH_PENDING_MAX_PER_SOURCE = 32
OAUTH_PENDING_MAX_GLOBAL = 128
OAUTH_UNUSED_CLIENTS_MAX = 500  # registrations nobody approved yet
OAUTH_UNUSED_CLIENT_SECONDS = 7 * 24 * 3600
OAUTH_REFRESH_RETRY_SECONDS = 60  # a repeated request whose answer got lost, not a copy
PKCE_CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43}")
PKCE_VERIFIER_RE = re.compile(r"[A-Za-z0-9._~-]{43,128}")
CIMD_FETCH_TIMEOUT = 8
_CIMD_FETCHES = threading.BoundedSemaphore(4)
_CIMD_SOURCES: set = set()  # who has a lookup at work; one each
_CIMD_SOURCES_LOCK = threading.Lock()
_HOUSEKEEPING = threading.local()
REVISION_CONFLICT = ("REVISION_CONFLICT\nExpected revision %s but current revision is %s.\n"
                     "No changes were applied.\nReview current state and retry.")


@contextlib.contextmanager
def ai_housekeeping():
    """The Server itself looks after jobs here. That is no activity of an AI, unless something is denied."""
    _HOUSEKEEPING.active = True
    try:
        yield
    finally:
        _HOUSEKEEPING.active = False


CIMD_REFRESH_SECONDS = 24 * 3600
CIMD_FETCH_MAX_BYTES = 5 * 1024  # IETF CIMD draft recommended maximum
# Extra special-use destinations beyond ipaddress "public" flags (CGNAT, docs, etc.).
_CIMD_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "100::/64",
        "2001::/32",
        "2001:db8::/32",
        "2002::/16",
    )
)
FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)
AI_CAPABILITIES = (
    "list_hosts",
    "get_host",
    "get_system_info",
    "exec",
    "read_file",
    "write_file",
    "delete_file",
    "upload_file",
    "download_file",
    "list_processes",
)
FILE_CAPABILITIES = frozenset({"read_file", "write_file", "delete_file", "upload_file", "download_file"})
UEI_FILE_CAPABILITIES = FILE_CAPABILITIES | {"list_processes"}
UEI_SHORT_CAPABILITIES = UEI_FILE_CAPABILITIES | {"exec"}
UEI_WORKERS = frozenset({"file-v1", "native-short-v1", "native-job-v1"})
UEI_RUNNING_LEASE_SECONDS = 8
AI_MUTATING_CAPABILITIES = frozenset({"exec", "write_file", "delete_file", "upload_file"})
AI_TERMINAL_JOB_STATUSES = frozenset(
    {"done", "timeout", "cancelled", "expired", "recovery_required"}
)
AI_ACTIVE_JOB_STATUSES = frozenset({"queued", "running"})
# Absolute claim/completion deadline includes MCP wait slack past the exec timeout.
AI_JOB_DISPATCH_GRACE_SECONDS = 10
# AI-executor freshness. This is not transport connectivity: a host can stay
# FRP-connected without a durable AI worker (macOS has no such worker in this
# release). Absence of AI polls must not be reported as Disconnected.
MANAGED_HOST_LIVENESS_SECONDS = 120
# Persist liveness well inside the TTL so claim polls do not rewrite the row
# on every poll. 30s is safely inside the 120s freshness bound.
MANAGED_HOST_LIVENESS_REFRESH_SECONDS = 30
# Held claim (AUD-21 step 2): an Agent may ask the Server to hold an empty claim
# for up to this long and answer the moment a job is queued for that host. It
# fits inside MANAGED_HOST_LIVENESS_SECONDS (120 s) and a front end's default
# 60 s read timeout.
MAX_CLAIM_WAIT_MS = 25000
# A held claim re-reads the database at least this often even if no change
# signal arrives, so a missed signal costs latency, never a lost job.
CLAIM_HOLD_FALLBACK_POLL_SECONDS = 1.0


def clamp_claim_wait_ms(value: Any) -> int:
    """Return a usable ``wait_ms``: an integer in [0, MAX_CLAIM_WAIT_MS]."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, min(number, MAX_CLAIM_WAIT_MS))
# Independent Agent lifecycle heartbeat. This is transport/product presence,
# not AI executor activity; macOS and other Agents without an AI worker use it.
AGENT_HEARTBEAT_SECONDS = 120
AGENT_HEARTBEAT_REFRESH_SECONDS = 30
MCP_AUTH_MODEL = "static-bearer+built-in-oauth2.1-as/rs+rfc9728"
OBJECT_TYPES = ("host", "network", "fqdn")
PLANES = ("remote", "internet")
POSITION_STEP = 1000

CONTEXT_MATRIX = {
    ("remote", "source"): frozenset({"host", "network", "fqdn", "managed_endpoint"}),
    ("remote", "destination"): frozenset({"host", "network", "fqdn", "managed_endpoint"}),
    ("internet", "source"): frozenset({"host", "network", "fqdn", "managed_endpoint"}),
    ("internet", "destination"): frozenset({"fqdn", "host", "network"}),
}


class ConfirmationRequired(ControlPlaneError):
    def __init__(self, message: str, impact: dict):
        super().__init__(message)
        self.impact = impact


class ConcurrencyError(ControlPlaneError):
    pass


def _epoch_ms() -> int:
    """Wall-clock milliseconds; comparable across the Bridge and allocator processes."""
    return int(time.time() * 1000)


def _new_id(prefix: str) -> str:
    return "%s_%s" % (prefix, secrets.token_hex(8))


def _parse_ai_job_ts(value: Optional[str]) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _ai_job_deadline_iso(now_iso: str, timeout_seconds: int) -> str:
    base = _parse_ai_job_ts(now_iso) or datetime.now(timezone.utc)
    delta = timedelta(seconds=max(0, int(timeout_seconds)))
    return (base + delta).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _ai_job_deadline_passed(deadline_at: Optional[str], *, now_iso: Optional[str] = None) -> bool:
    """True once the deadline passed. A missing deadline never expires; an unreadable one is expired."""
    if not str(deadline_at or "").strip():
        return False
    deadline = _parse_ai_job_ts(deadline_at)
    if deadline is None:
        return True
    now = _parse_ai_job_ts(now_iso) if now_iso else datetime.now(timezone.utc)
    if now is None:
        now = datetime.now(timezone.utc)
    if deadline.tzinfo is None:
        deadline = deadline.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now >= deadline


def last_contact(client) -> Optional[str]:
    """The last time the host called, for whatever reason. ``last_seen`` alone is the clock of the AI executor,
    which stands still on a host that may not run AI operations."""
    times = [client[k] for k in ("last_seen", "agent_heartbeat_at") if k in client.keys() and client[k]]
    return max(times) if times else None


def managed_host_liveness_fresh(last_seen: Optional[str], *, now_iso: Optional[str] = None) -> bool:
    """True when last_seen is within the AI-executor liveness bound."""
    seen = _parse_ai_job_ts(last_seen)
    if seen is None:
        return False
    now = _parse_ai_job_ts(now_iso) if now_iso else datetime.now(timezone.utc)
    if now is None:
        now = datetime.now(timezone.utc)
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    age = (now - seen).total_seconds()
    return 0 <= age <= MANAGED_HOST_LIVENESS_SECONDS


def agent_heartbeat_fresh(heartbeat_at: Optional[str], *, now_iso: Optional[str] = None) -> bool:
    """True when the independent authenticated Agent heartbeat is current."""
    seen = _parse_ai_job_ts(heartbeat_at)
    if seen is None:
        return False
    now = _parse_ai_job_ts(now_iso) if now_iso else datetime.now(timezone.utc)
    if now is None:
        now = datetime.now(timezone.utc)
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    age = (now - seen).total_seconds()
    return 0 <= age <= AGENT_HEARTBEAT_SECONDS


def _validate_name(value: str, kind: str = "name") -> str:
    text = str(value or "").strip()
    if not text:
        raise ControlPlaneError("%s is required" % kind)
    if not NAME_RE.fullmatch(text):
        raise ControlPlaneError(
            "%s must start with a letter and may contain letters, digits, '.', '_' and '-'"
            % kind
        )
    return text


def _normalize_public_hostname(value: Optional[str]) -> Optional[str]:
    """Validate and canonicalize a service-owned public DNS hostname.

    This is an operator-provided DNS identity, never a URL, wildcard, IP
    literal, or listener configuration. TLS remains end-to-end on the
    existing allocated public port.
    """
    try:
        from frp_hostname import normalize_public_hostname
        return normalize_public_hostname(value)
    except ValueError as exc:
        raise ControlPlaneError(str(exc)) from exc


def _normalize_stored_public_hostname(value: Optional[str]) -> Optional[str]:
    """Validate persisted/server-returned hostname syntax without new-input policy."""
    try:
        from frp_hostname import normalize_stored_public_hostname
        return normalize_stored_public_hostname(value)
    except ValueError as exc:
        raise ControlPlaneError(str(exc)) from exc


def display_position(position: int) -> int:
    if position >= POSITION_STEP and position % 100 == 0:
        return position // 100
    return int(position)


def _actor() -> str:
    return os.environ.get("DRLINK_ACTOR") or os.environ.get("USER") or "root"


def _confirm_requested(confirm: Optional[bool]) -> bool:
    if confirm is True:
        return True
    env = str(os.environ.get("DRLINK_CONFIRM") or "").strip().lower()
    return env in ("yes", "y", "1", "true")


def canonical_ip(value):
    """The address, with an IPv4 address written as IPv6 (::ffff:192.0.2.1) as IPv4."""
    address = ipaddress.ip_address(str(value).strip())
    return getattr(address, "ipv4_mapped", None) or address


def normalize_object_value(obj_type: str, value: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ControlPlaneError("Object value is required")
    kind = str(obj_type or "").strip().lower()
    if kind == "host":
        try:
            if "%" in text:
                raise ValueError("zone")
            address = canonical_ip(text)
            if address.is_unspecified:
                raise ValueError("unspecified")
            return str(address)
        except ValueError:
            # Public diagnostics must not echo submitted credentials or other
            # sensitive material accidentally pasted as an IP address.
            raise ControlPlaneError(
                "Invalid host value. Use a single IPv4 or IPv6 address "
                "(for example, 192.0.2.10)."
            ) from None
    if kind == "network":
        try:
            net = ipaddress.ip_network(text, strict=False)
            return str(net)
        except ValueError:
            raise ControlPlaneError(
                "Invalid network value. Use an IPv4 or IPv6 CIDR prefix "
                "(for example, 192.0.2.0/24)."
            ) from None
    if kind == "fqdn":
        host = text.rstrip(".").lower()
        if not FQDN_RE.fullmatch(host) or host.rsplit(".", 1)[-1].isdigit():
            raise ControlPlaneError(
                "Invalid FQDN value. Use a DNS hostname (for example, "
                "api.example.com) without URL, path, or credentials."
            )
        return host
    raise ControlPlaneError("Unknown object type: %s" % obj_type)


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def is_public_network(value: str) -> bool:
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return False
    return is_public_ip(str(net.network_address)) and not (
        net.is_private or net.is_loopback or net.is_link_local or net.is_multicast
    )


def classify_address(address: str) -> str:
    try:
        ip = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return "special"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return "special"
    if ip.is_private:
        return "private"
    return "public"


def membership_eligible(address: str) -> bool:
    return classify_address(address) in ("private", "public")


def coherent_read(function):
    """Read policy, revision and generation from one SQLite snapshot."""
    @wraps(function)
    def read(plane, *args, **kwargs):
        owned = not plane.conn.in_transaction
        if owned:
            plane.conn.execute("BEGIN")
        try:
            return function(plane, *args, **kwargs)
        finally:
            if owned and plane.conn.in_transaction:
                plane._rollback_open_transaction()
    return read


LOG = logging.getLogger("drlink.control_plane")


# Time-limited installation grants (drlink_install_grant) are ordinary Internet
# Access allow rules in this namespace. Each carries its own expiry in its
# description, so the gateway that decides access, a separate service user with
# a restricted module set, needs no other data source to stop honouring it.
INSTALL_GRANT_RULE_PREFIX = "igrant-"
INSTALL_GRANT_EXPIRY_MARKER = "igrant-expires-at="


def install_grant_rule_expires_at(name, description) -> Optional[int]:
    """Expiry (epoch seconds) a grant rule carries, or None when it has none."""
    if not str(name or "").startswith(INSTALL_GRANT_RULE_PREFIX):
        return None
    text = str(description or "").strip()
    if not text.startswith(INSTALL_GRANT_EXPIRY_MARKER):
        return None
    value = text[len(INSTALL_GRANT_EXPIRY_MARKER):]
    return int(value) if value.isascii() and value.isdigit() else None


def install_grant_rule_is_live(name, description, now, action="allow") -> bool:
    """Whether a rule may still apply at ``now`` (epoch seconds).

    Rules outside the grant namespace are not grant rules and stay live. Only an
    allow rule can expire: a rule in the grant namespace whose action is not
    allow is never skipped, because skipping a deny would widen access. A grant
    allow rule is live strictly before its own expiry; the expiry instant is
    already closed. A grant allow rule without a valid expiry is never live
    (fail closed).
    """
    if not str(name or "").startswith(INSTALL_GRANT_RULE_PREFIX):
        return True
    if str(action or "").strip().lower() != "allow":
        return True
    expires_at = install_grant_rule_expires_at(name, description)
    return expires_at is not None and int(now) < expires_at



def _is_operation_result(result) -> bool:
    """An `operate()` result: operational or observed state, never a Configuration change."""
    return isinstance(result, dict) and result.get("kind") == "operation"


class _BatchState:
    """Transaction bookkeeping follows the same owner as the SQLite connection."""
    def __init__(self):
        self.mode = False
        self.results = []


class RequestSpoolMaintenance:
    """Bound recovery to a service-owned schedule without sharing DB connections."""

    INTERVAL_SECONDS = 60.0
    IDLE_MAX = 8

    def __init__(self):
        self._lock = threading.Lock()
        self._identity = None
        self._last = None
        self._checked = None  # (path, receipt, time) of the last complete open
        self._idle = []  # connections no request owns at the moment
        self._closed = False

    def open_connection(self, root, path):
        """A connection of its own for one request.

        A complete open reads the whole database (integrity check, schema
        repair). Doing that for every Agent request cost more than the request
        itself on a large database. The service repeats it once per interval
        and whenever the file or its schema changed.
        """
        now = time.monotonic()
        with self._lock:
            checked = self._checked
            due = checked is not None and now - checked[2] >= self.INTERVAL_SECONDS
            if due:
                # One request repeats it; those beside it go on with the last receipt.
                self._checked = (checked[0], checked[1], now)
        if checked is not None and checked[0] == str(path) and not due:
            conn = self._take_idle(path, checked[1]) or open_unchanged_control_db(path, checked[1])
            if conn is not None:
                return conn
        self._drop_idle()
        try:
            conn = open_control_db(root)
        except BaseException:
            with self._lock:
                self._checked = None
            raise
        with self._lock:
            self._checked = (str(path), control_db_receipt(path, conn), now)
        return conn

    def _take_idle(self, path, receipt):
        """A connection an earlier request gave back, once it proved to be on the same file and schema.

        Opening one makes SQLite read the whole schema again and prepare every
        statement again. The request owns the connection alone, exactly as it
        owns a new one.
        """
        while True:
            with self._lock:
                if not self._idle:
                    return None
                conn = self._idle.pop()
            try:
                if control_db_unchanged(path, conn, receipt):
                    return conn
            except sqlite3.Error as exc:
                logging.getLogger(__name__).warning("idle Control DB connection dropped (%s)", type(exc).__name__)
            conn.close()

    def give_back(self, conn):
        """Keep the connection of a finished request, unless it is inside a transaction or not needed."""
        if not conn.in_transaction:
            with self._lock:
                if not self._closed and len(self._idle) < self.IDLE_MAX:
                    self._idle.append(conn)
                    return
        conn.close()

    def _drop_idle(self):
        with self._lock:
            idle, self._idle = self._idle, []
        for conn in idle:
            conn.close()

    def close(self):
        """Close what is idle now and whatever the requests still running give back."""
        with self._lock:
            self._closed = True
        self._drop_idle()

    def maintain(self, plane):
        # Do not take the service maintenance lock from inside a write
        # transaction: another request may hold it while waiting for SQLite.
        if plane.conn.in_transaction or not plane._ai_spool_retention_valid():
            return
        # The schedule tracks the configured root and actual DB identity.
        # Recovery itself resolves/checks spool paths and handles errors.
        identity = (str(plane.db_file), plane._db_ident,
                    str(plane.root), ai_job_spool_retention_seconds())
        with self._lock:
            now = time.monotonic()
            startup = identity != self._identity or plane._db_ident is None
            if not startup and self._last is not None and now - self._last < self.INTERVAL_SECONDS:
                return
            if startup:
                plane._recover_ai_spool_startup()
            else:
                plane._run_ai_spool_periodic()
            self._identity = identity
            self._last = time.monotonic()


class ControlPlane:
    # Idle pooled request connections kept for reuse (opening one costs ~1.7 ms).
    WORKER_POOL_IDLE_MAX = 32

    def __init__(
        self,
        root: Optional[str] = None,
        conn: Optional[sqlite3.Connection] = None,
        *,
        read_only: bool = False,
        expiry_relay: Optional[str] = None,
        spool_maintenance: Optional[RequestSpoolMaintenance] = None,
    ):
        self.root = root
        # Unprivileged enforcement points cannot write the Control DB; they hand the first observation of a
        # lapsed Rule to the root relay at this socket path instead (see drlink_expiry_relay).
        self._expiry_relay = expiry_relay
        # Resolve the live DB once: db_path() probes several host marker files and used to run three times
        # per request plane (db_file, runtime_dir, read-only connect). runtime_dir() is db_path().parent/runtime.
        self.db_file = db_path(root)
        self.runtime = self.db_file.parent / "runtime"
        self._read_only = bool(read_only and conn is None)
        # A caller-supplied connection (doctor, support bundle, in-memory preview)
        # is the only connection this plane may use. Pooled request connections
        # apply only to planes that opened the on-disk Control DB themselves.
        self._injected_conn = conn is not None
        self._tls = threading.local()
        self._worker_pool: list = []
        self._worker_pool_lock = threading.Lock()
        self._worker_generation = 0
        self.conn = conn or (
            open_control_db_readonly(root, path=self.db_file)
            if self._read_only
            else open_control_db(root) if spool_maintenance is None
            else spool_maintenance.open_connection(root, self.db_file)
        )
        self._db_ident = self._db_file_ident()
        self._primary_batch_state = _BatchState()
        self._public_revision_guard_consumed = False
        # Serialize threaded MCP Bridge access to the shared SQLite connection.
        self._db_lock = threading.RLock()
        # Agent Bundle / nested Apply: Server-side Remote Service creates to
        # reverse if the local transaction rolls back. Not a distributed txn.
        self._agent_mgmt_side_effects: list = []
        self._ai_spool_sweep_lock = threading.Lock()
        self._ai_spool_sweep_at = 0.0
        self._request_spool_maintenance = spool_maintenance
        if not read_only and self.conn is not None:
            if spool_maintenance is not None:
                spool_maintenance.maintain(self)
            elif self._ai_spool_retention_valid():
                self._recover_ai_spool_startup()

    def _recover_ai_spool_startup(self):
        # Only a proven invalid spool directory justifies marking every
        # unavailable output lost. A transient SQLite/I/O error is not proof
        # that otherwise valid immutable results have disappeared.
        try:
            if not self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_jobs'"
            ).fetchone():
                return
            ensure_ai_jobs_safety_schema_once(self.conn)
        except (ControlPlaneError, OSError, sqlite3.Error, ValueError) as exc:
            logging.getLogger(__name__).warning(
                "AI_RESULT_SPOOL_STARTUP_RECOVERY_FAILED error=%s", type(exc).__name__
            )
            return
        try:
            self._check_spool_path_components(
                self._ai_job_spool_dir(), allow_missing_leaf=True)
        except ControlPlaneError:
            logging.getLogger(__name__).warning("AI_RESULT_SPOOL_STARTUP_INVALID_DIRECTORY")
            try:
                with self.batch():
                    marked = self.conn.execute(
                        "UPDATE ai_jobs SET output_state='output_lost',"
                        "output_stage_name=NULL,output_cleanup_pending=0 "
                        "WHERE status='done' AND (output_state='available' "
                        "OR COALESCE(output_state,'')='')"
                    )
                if marked.rowcount == 0:
                    logging.getLogger(__name__).info(
                        "AI_RESULT_SPOOL_STARTUP_NO_AVAILABLE_ROWS"
                    )
            except sqlite3.Error:
                logging.getLogger(__name__).warning(
                    "AI_RESULT_SPOOL_STARTUP_LOSS_MARK_FAILED"
                )
            return
        except (OSError, ValueError, RuntimeError) as exc:
            logging.getLogger(__name__).warning(
                "AI_RESULT_SPOOL_STARTUP_PATH_CHECK_FAILED error=%s", type(exc).__name__
            )
            return
        try:
            self.recover_ai_job_result_spools()
            self.sweep_ai_job_result_spools()
            self._ai_spool_sweep_at = time.monotonic()
        except (ControlPlaneError, OSError, sqlite3.Error, ValueError) as exc:
            # Keep committed output metadata for a later bounded recovery.
            # Consumers still verify the exact spool and never return summary
            # data in place of a missing/corrupt full result.
            logging.getLogger(__name__).warning(
                "AI_RESULT_SPOOL_STARTUP_RECOVERY_FAILED error=%s", type(exc).__name__
            )

    # --- connection ownership ---------------------------------------------
    # One sqlite3 connection must never be used by two threads at once: that
    # produced SQLITE_MISUSE and interleaved cursors under concurrent MCP calls
    # (AUD-21). `conn` resolves to the calling thread's request-scoped connection
    # when inside request_scope(), otherwise to the primary connection, so the
    # existing `plane.conn` call sites keep working unchanged.
    @property
    def conn(self):
        scoped = getattr(self.__dict__.get("_tls"), "conn", None)
        if scoped is not None:
            return scoped
        return self.__dict__.get("_primary_conn")

    @conn.setter
    def conn(self, value) -> None:
        self.__dict__["_primary_conn"] = value

    def _current_batch_state(self):
        return getattr(self._tls, "batch_state", None) or self._primary_batch_state

    @property
    def _batch_mode(self):
        return self._current_batch_state().mode

    @_batch_mode.setter
    def _batch_mode(self, value):
        self._current_batch_state().mode = value

    @property
    def _batch_results(self):
        return self._current_batch_state().results

    @_batch_results.setter
    def _batch_results(self, value):
        self._current_batch_state().results = value

    @staticmethod
    def _close_quietly(conn) -> None:
        if conn is None:
            return
        try:
            conn.close()
        except sqlite3.Error as exc:
            # Connection shutdown is best-effort; the operation's own error remains primary.
            LOG.warning("control plane connection close failed (%s)", type(exc).__name__)

    def _open_worker_conn(self):
        if getattr(self, "_read_only", False):
            return open_control_db_readonly(self.root)
        return connect_worker(root=self.root)

    def _borrow_worker_conn(self):
        with self._worker_pool_lock:
            generation = self._worker_generation
            while self._worker_pool:
                conn, conn_generation = self._worker_pool.pop()
                if conn_generation == generation:
                    return conn, generation
                self._close_quietly(conn)
        return self._open_worker_conn(), generation

    def _return_worker_conn(self, conn, generation) -> None:
        keep = True
        try:
            if conn.in_transaction:
                # Work left open by a request must not leak to the next borrower.
                LOG.warning("request ended with an open transaction; rolled back")
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            keep = False
        with self._worker_pool_lock:
            if (
                keep
                and generation == self._worker_generation
                and len(self._worker_pool) < self.WORKER_POOL_IDLE_MAX
            ):
                self._worker_pool.append((conn, generation))
                return
        self._close_quietly(conn)

    def _borrow_probe_conn(self):
        """A connection for a held claim's wake-up probe: pooled, or private when it cannot be.

        A plane built on a caller-supplied or read-only connection has no request pool, so it
        keeps opening a private connection (``generation`` None marks that case).
        """
        if self.__dict__.get("_injected_conn") or getattr(self, "_read_only", False):
            return connect_worker(path=self.db_file), None
        return self._borrow_worker_conn()

    def _return_probe_conn(self, conn, generation) -> None:
        if generation is None:
            self._close_quietly(conn)
        else:
            self._return_worker_conn(conn, generation)

    def _invalidate_worker_pool(self) -> None:
        """Drop idle pooled connections (database replaced, or plane closing)."""
        with self._worker_pool_lock:
            self._worker_generation += 1
            stale, self._worker_pool = self._worker_pool, []
        for conn, _generation in stale:
            self._close_quietly(conn)

    @contextlib.contextmanager
    def request_scope(self):
        """Lend the calling thread a pooled connection for one request.

        No-op for a plane built on a caller-supplied connection and when this
        thread is already inside a scope.
        """
        tls = self._tls
        if self.__dict__.get("_injected_conn") or getattr(tls, "conn", None) is not None:
            yield self
            return
        conn, generation = self._borrow_worker_conn()
        tls.conn = conn
        tls.generation = generation
        tls.batch_state = _BatchState()
        try:
            yield self
        finally:
            # _ensure_live_conn may have swapped the connection mid-request.
            conn_now = getattr(tls, "conn", None) or conn
            generation_now = getattr(tls, "generation", generation)
            tls.conn = None
            tls.generation = None
            tls.batch_state = None
            self._return_worker_conn(conn_now, generation_now)

    def close(self) -> None:
        releaser = getattr(self, "_release_isolated_conn_lock", None)
        self._release_isolated_conn_lock = None
        try:
            self._invalidate_worker_pool()
            primary = self.__dict__.get("_primary_conn")
            if primary is not None:
                self.conn = None
                if self._request_spool_maintenance is not None:
                    self._request_spool_maintenance.give_back(primary)
                else:
                    primary.close()
        finally:
            if releaser is not None:
                releaser()

    def owns_live_request_connection(self) -> bool:
        """True only for this thread's current private worker connection.

        Shared/injected connections still need the caller's serialization.
        A retired generation must not enqueue an operation authorized on an
        older database. Do not silently reopen and reuse that authorization.
        """
        tls = self._tls
        if getattr(tls, "conn", None) is None:
            return False
        with self._worker_pool_lock:
            if (tls.generation != self._worker_generation
                    or self._db_ident is None
                    or self._db_file_ident() != self._db_ident):
                raise ControlPlaneError("Control DB changed during request")
        return True

    def _db_file_ident(self):
        try:
            st = os.stat(self.db_file)
            return (st.st_dev, st.st_ino)
        except OSError:
            return None

    def _ensure_live_conn(self) -> None:
        """Reopen SQLite when backup/restore replaced the database file.

        The long-lived MCP Bridge keeps a connection. Replacing drlink.db under
        that fd would otherwise keep serving the unlinked inode, and leftover
        WAL files from the old connection would replay onto the restored image.
        """
        ident = self._db_file_ident()
        if ident is None or ident == getattr(self, "_db_ident", None):
            return
        self._close_quietly(self.__dict__.get("_primary_conn"))
        self.conn = (
            open_control_db_readonly(self.root)
            if getattr(self, "_read_only", False)
            else open_control_db(self.root)
        )
        self._db_ident = ident
        # Pooled connections still point at the replaced file.
        self._invalidate_worker_pool()
        tls = self._tls
        if getattr(tls, "conn", None) is not None:
            self._close_quietly(tls.conn)
            tls.conn = self._open_worker_conn()
            tls.generation = self._worker_generation

    # --- revision / audit -------------------------------------------------
    def current_revision(self) -> int:
        row = self.conn.execute("SELECT COALESCE(MAX(revision), 0) FROM config_revisions").fetchone()
        return int(row[0] or 0)

    def _next_revision(self) -> int:
        return self.current_revision() + 1

    def _capture_revision_configuration(self) -> tuple[Optional[str], Optional[str]]:
        """Capture the canonical public ConfigurationBundle for rollback/diff.

        Revision history must never claim rollback support from summary-only
        metadata.  A snapshot is stored only when the canonical v2.4 exporter
        can describe the current configurable state.
        """
        try:
            from drlink_v24_bundle import export_configuration_v24

            return export_configuration_v24(self), None
        except Exception as exc:
            return None, "%s: %s" % (type(exc).__name__, exc)

    def _write_revision(
        self, command: str, summary: str, snapshot: Optional[dict] = None,
        *, minimum_revision: int = 0,
    ) -> int:
        rev = max(self._next_revision(), minimum_revision)
        now = utc_now_iso()
        self.conn.execute(
            "INSERT INTO config_revisions(revision, actor, command, created_at, summary) "
            "VALUES (?, ?, ?, ?, ?)",
            (rev, _actor(), command, now, summary),
        )
        payload_obj = dict(snapshot or {})
        payload_obj.setdefault("summary", summary)
        config_text, snapshot_error = self._capture_revision_configuration()
        if config_text:
            payload_obj["snapshot_format"] = "drlink-revision-configuration-v1"
            payload_obj["configuration_bundle"] = config_text
        elif snapshot_error:
            payload_obj["snapshot_unavailable"] = snapshot_error
        payload = json.dumps(payload_obj, sort_keys=True)
        self.conn.execute(
            "INSERT INTO revision_snapshots(revision, snapshot_json) VALUES (?, ?)",
            (rev, payload),
        )
        retention = revision_snapshot_retention()
        if retention:
            self._prune_revision_snapshots(retention)
        return rev

    def _prune_revision_snapshots(self, keep_last: int) -> int:
        """Delete rollback snapshots older than the newest ``keep_last``.

        Only ``revision_snapshots`` rows are removed. ``config_revisions`` (the
        revision ledger) and ``audit_events`` are never touched, so history,
        optimistic concurrency and audit stay complete; a pruned revision just
        reports "has no rollback snapshot". Every snapshot is a full
        ConfigurationBundle and the table dominates the control DB (about 85%
        of the production file), so it drives the O(DB size) integrity scan that
        NewUserConn runs per connection (OBS-P005). Runs inside the caller's
        transaction. Returns the number of snapshots deleted.
        """
        keep_last = int(keep_last)
        if keep_last < 1:
            raise ControlPlaneError("snapshot retention must be at least 1")
        cursor = self.conn.execute(
            "DELETE FROM revision_snapshots WHERE revision <= ("
            "SELECT revision FROM revision_snapshots "
            "ORDER BY revision DESC LIMIT 1 OFFSET ?)",
            (keep_last,),
        )
        return int(cursor.rowcount or 0)

    def terminalize_restored_remote_service_requests(self) -> int:
        """Retire unfinished requests in a restored database as one operation batch.

        A restored pending activation is just as stale as an undelivered request:
        runtime evidence in the restored lifetime cannot complete the old intent.
        """
        with self.batch():
            pending = self.conn.execute(
                "SELECT id,name,status,reason FROM managed_remote_service_requests "
                "WHERE status='PENDING' OR (status='FAILED' AND reason='ACTIVATION_PENDING') "
                "ORDER BY rowid").fetchall()
            for row in pending:
                def writer(row=row):
                    _transitions.transition(
                        self.conn, "managed_remote_service_requests", row["id"],
                        frm=row["status"], frm_reason=row["reason"], to="FAILED", reason="RESTORED")
                    return {"entity": {"type": "managed-remote-service-request",
                                       "id": row["id"], "name": row["name"]},
                            "operation": "restore-terminalize",
                            "after": "%s/%s -> FAILED/RESTORED" % (row["status"], row["reason"])}
                self.operate("restore", "Terminalize unfinished Remote Service request", writer)
        return len(pending)

    def reconcile_restored_remote_service_requests(self) -> int:
        """Fence the previous epoch and retire unfinished requests atomically."""
        import drlink_v24 as _v24
        with self.batch():
            _v24.rotate_server_epoch(self)
            return self.terminalize_restored_remote_service_requests()

    def advance_restored_revision(self, previous_revision: int) -> int:
        """Restore data, never a reusable optimistic-concurrency token.

        A fresh history entry also binds the restored configuration snapshot to
        the revision used when compiling its runtime. Failed cutovers still
        restore their exact pre-activation checkpoint.
        """
        with self.conn:
            return self._write_revision(
                "system restore", "restore configuration with a fresh revision",
                minimum_revision=int(previous_revision) + 1,
            )

    def revision_record(self, revision: int) -> dict:
        try:
            revision = int(revision)
        except (TypeError, ValueError) as exc:
            raise ControlPlaneError("revision must be an integer") from exc
        row = self.conn.execute(
            "SELECT * FROM config_revisions WHERE revision = ?", (revision,)
        ).fetchone()
        if row is None:
            raise ControlPlaneError("revision %s does not exist" % revision)
        return dict(row)

    def revision_snapshot(self, revision: int) -> dict:
        self.revision_record(revision)
        row = self.conn.execute(
            "SELECT snapshot_json FROM revision_snapshots WHERE revision = ?",
            (int(revision),),
        ).fetchone()
        if row is None:
            keep = revision_snapshot_retention()
            hint = (
                " (rollback snapshots are kept for the newest %d revisions)" % keep
                if keep else ""
            )
            raise ControlPlaneError(
                "revision %s has no rollback snapshot%s" % (int(revision), hint)
            )
        try:
            payload = json.loads(str(row["snapshot_json"] or "{}"))
        except (TypeError, ValueError) as exc:
            raise ControlPlaneError(
                "revision %s rollback snapshot is unreadable" % int(revision)
            ) from exc
        if not isinstance(payload, dict):
            raise ControlPlaneError(
                "revision %s rollback snapshot is invalid" % int(revision)
            )
        return payload

    def revision_configuration(self, revision: int) -> str:
        payload = self.revision_snapshot(revision)
        text = payload.get("configuration_bundle")
        if not isinstance(text, str) or not text.strip():
            reason = str(payload.get("snapshot_unavailable") or "").strip()
            detail = (" (%s)" % reason) if reason else ""
            raise ControlPlaneError(
                "revision %s cannot be rolled back because it predates "
                "configuration snapshots%s" % (int(revision), detail)
            )
        return text

    def _record_lapsed_winner(self, plane_key: str, alt: dict) -> list:
        """Attribute a denial to the Rule that would have admitted it had it not lapsed."""
        if str(alt.get("action") or "").upper() != "ALLOW":
            return []
        names = []
        winner = alt.get("winner")
        if isinstance(winner, dict) and winner.get("name"):
            names.append(str(winner["name"]))
        for item in alt.get("matched_rules") or []:
            name = item.get("name") if isinstance(item, dict) else item
            if name and str(name) not in names:
                names.append(str(name))
        recorded = []
        for name in names:
            row = self.conn.execute(
                "SELECT * FROM policy_rules WHERE plane = ? AND name = ? COLLATE NOCASE", (plane_key, name)
            ).fetchone()
            if row is None or _rule_expiry.row_expires_at(row) is None or _rule_expiry.rule_in_effect(row):
                continue
            self.record_rule_expiry_observed("%s-access" % plane_key, row["name"], _rule_expiry.row_expires_at(row))
            recorded.append(row["name"])
        return recorded

    def observe_lapsed_remote_denial(self, source_ip: str, destination: str, protocol: str, port: int) -> list:
        """Audit (once per Rule and expiry instant) a Remote Access denial caused by a lapsed Rule.

        Called by enforcement points after a DENY; it re-evaluates with expiry ignored only to
        name the lapsed Rule and never changes the decision.
        """
        if str(self.evaluate_remote_access(source_ip, destination, protocol, port).get("action")).upper() == "ALLOW":
            return []
        alt = self.evaluate_remote_access(source_ip, destination, protocol, port, _ignore_expiry=True)
        return self._record_lapsed_winner("remote", alt)

    def observe_lapsed_internet_denial(
        self, source_ip: str, destination: str, port: int, protocol: str, *, candidate_ips=None
    ) -> list:
        """Internet Access counterpart of :meth:`observe_lapsed_remote_denial`."""
        args = (source_ip, destination, port, protocol)
        if str(self.evaluate_internet_access(*args, candidate_ips=candidate_ips).get("action")).upper() == "ALLOW":
            return []
        alt = self.evaluate_internet_access(*args, candidate_ips=candidate_ips, _ignore_expiry=True)
        return self._record_lapsed_winner("internet", alt)

    def record_rule_expiry_observed_if_lapsed(self, plane: str, rule_name: str, expires_at: str) -> bool:
        """Relay entry point: record only if this exact Rule is enabled and its stored expiry has passed.

        The caller is not trusted, so the Rule is re-read here instead of believing the request.
        """
        family = {"remote-access": "remote", "internet-access": "internet"}.get(str(plane))
        if family is None:
            return False
        row = self.conn.execute(
            "SELECT * FROM policy_rules WHERE plane = ? AND name = ? COLLATE NOCASE", (family, str(rule_name))
        ).fetchone()
        stored = _rule_expiry.row_expires_at(row) if row is not None else None
        if row is None or not row["enabled"] or stored is None or stored != str(expires_at):
            return False
        if not _rule_expiry.is_expired(stored):
            return False
        return self.record_rule_expiry_observed(str(plane), row["name"], stored)

    def record_rule_expiry_observed(self, plane: str, rule_name: str, expires_at: str, *, commit: bool = True) -> bool:
        """Audit, once per (plane, rule, expiry instant), that an expired Rule was observed.

        Returns True only for the first observation. Evaluators never call this; it is
        invoked by enforcement points (MCP bridge denial, queued-job claim) so a flood of
        denied calls produces a single audit event.
        """
        if getattr(self, "_read_only", False):
            # Enforcement points evaluate on a read-only plane. Only the first observation of a
            # (plane, rule, expiry instant) needs a write, so repeats stay a cheap read.
            if self.conn.execute(
                "SELECT 1 FROM rule_expiry_observed WHERE plane = ? AND rule_name = ? AND expires_at = ?",
                (str(plane), str(rule_name), str(expires_at)),
            ).fetchone():
                return False
            if self._expiry_relay:
                import drlink_expiry_relay

                return drlink_expiry_relay.observe(self._expiry_relay, plane, rule_name, expires_at)
            writer = ControlPlane(self.root)
            try:
                return writer.record_rule_expiry_observed(plane, rule_name, expires_at, commit=commit)
            finally:
                writer.close()
        with self._db_lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO rule_expiry_observed(plane, rule_name, expires_at, observed_at) "
                "VALUES (?, ?, ?, ?)",
                (str(plane), str(rule_name), str(expires_at), utc_now_iso()),
            )
            if cur.rowcount != 1:
                return False
            self._audit(
                revision=self.current_revision(),
                action="rule-expiry-observed",
                entity_type="%s" % plane,
                entity_id=str(rule_name),
                operation="expiry-observed",
                after="expires_at=%s" % expires_at,
                impact=_rule_expiry.DISCLOSURE,
            )
            if commit:
                self.commit_if_autonomous()
            return True

    def _audit(
        self,
        *,
        revision: Optional[int],
        action: str,
        entity_type: str,
        entity_id: str,
        operation: str,
        result: str = "ok",
        before: str = "",
        after: str = "",
        impact: str = "",
    ) -> None:
        self.conn.execute(
            "INSERT INTO audit_events(timestamp, revision, actor, action, entity_type, "
            "entity_id, operation, before_summary, after_summary, impact_summary, result) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                utc_now_iso(),
                revision,
                _actor(),
                action,
                entity_type,
                entity_id,
                operation,
                before,
                after,
                impact,
                result,
            ),
        )

    def _runtime_activation_snapshot(self) -> dict[str, bytes]:
        """Capture runtime artifacts without the slower authoritative DB backup."""
        runtime_snap: dict[str, bytes] = {}
        try:
            runtime_info = self.runtime.lstat()
        except FileNotFoundError:
            return runtime_snap
        except OSError as exc:
            raise ControlPlaneError(
                "Cannot inspect runtime activation directory; no changes were applied."
            ) from exc
        if stat.S_ISLNK(runtime_info.st_mode) or not stat.S_ISDIR(runtime_info.st_mode):
            raise ControlPlaneError(
                "Cannot use a symlink or non-directory runtime activation directory; no changes were applied."
            )
        try:
            runtime_entries = list(self.runtime.iterdir())
        except OSError as exc:
            raise ControlPlaneError(
                "Cannot list runtime activation directory; no changes were applied."
            ) from exc
        for path in runtime_entries:
            try:
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    raise ControlPlaneError(
                        "Cannot capture runtime activation snapshot containing a symlink; no changes were applied."
                    )
                if stat.S_ISDIR(info.st_mode):
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise ControlPlaneError(
                        "Cannot capture runtime activation snapshot containing a non-regular artifact; no changes were applied."
                    )
                runtime_snap[path.name] = path.read_bytes()
            except ControlPlaneError:
                raise
            except OSError as exc:
                raise ControlPlaneError(
                    "Cannot inspect or read complete runtime activation snapshot; no changes were applied."
                ) from exc
        return runtime_snap

    def _restore_runtime_activation_snapshot(self, runtime_snap: dict[str, bytes]) -> None:
        if str(os.environ.get("DRLINK_FAULT_ROLLBACK") or "").strip().lower() in ("1", "yes", "y", "true"):
            raise ControlPlaneError("simulated runtime rollback failure")
        try:
            self.runtime.mkdir(parents=True, exist_ok=True)
            runtime_info = self.runtime.lstat()
        except OSError as exc:
            raise ControlPlaneError(
                "Cannot inspect runtime rollback directory."
            ) from exc
        if stat.S_ISLNK(runtime_info.st_mode) or not stat.S_ISDIR(runtime_info.st_mode):
            raise ControlPlaneError(
                "Cannot restore through a symlink or non-directory runtime rollback directory."
            )
        wanted = set(runtime_snap)
        for path in list(self.runtime.iterdir()):
            try:
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    raise ControlPlaneError("Cannot complete runtime rollback: symlink artifact found.")
                if stat.S_ISREG(info.st_mode) and path.name not in wanted:
                    path.unlink()
                elif not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    raise ControlPlaneError("Cannot complete runtime rollback: non-regular artifact found.")
            except ControlPlaneError:
                raise
            except OSError as exc:
                raise ControlPlaneError(
                    "Cannot complete runtime rollback: stale artifact could not be inspected or removed."
                ) from exc
        for name, data in runtime_snap.items():
            target = self.runtime / name
            try:
                try:
                    info = target.lstat()
                except FileNotFoundError:
                    info = None
                if info is not None and not stat.S_ISREG(info.st_mode):
                    raise ControlPlaneError("Cannot complete runtime rollback: artifact path is not a regular file.")
                if info is None or target.read_bytes() != data:
                    part = target.with_name(name + ".tmp")
                    part.write_bytes(data)
                    part.replace(target)
                os.chmod(target, 0o600)
            except ControlPlaneError:
                raise
            except OSError as exc:
                raise ControlPlaneError(
                    "Cannot complete runtime rollback: artifact could not be inspected, written, or secured."
                ) from exc

    def _rollback_precommit_runtime(self, runtime_snapshot: Optional[dict[str, bytes]]) -> None:
        """Give the open transaction up. Its runtime files go back first, while no other writer can start."""
        restored = True
        try:
            if runtime_snapshot is not None:
                self._restore_runtime_activation_snapshot(runtime_snapshot)
        except Exception as exc:
            LOG.warning("runtime rollback failed: %s", exc)
            restored = False
        self._rollback_open_transaction()
        if not restored:
            self._mark_generation_failed("activation failed; runtime rollback incomplete")
            raise ControlPlaneError(
                "ERROR:\nApply failed and automatic rollback was not fully successful.\n\n"
                "The current runtime state may require operator attention.\n\n"
                "Run:\n  system diagnostics"
            ) from None

    def _pre_activation_checkpoint(self) -> dict:
        """Snapshot authoritative DB + runtime artifacts before a mutating Apply."""
        runtime_snap = self._runtime_activation_snapshot()
        fd, backup_path = tempfile.mkstemp(prefix="drlink-act-", suffix=".tar")
        os.close(fd)
        try:
            self.backup(backup_path)
        except Exception:
            try:
                os.unlink(backup_path)
            except OSError as cleanup_exc:
                LOG.warning(
                    "activation checkpoint temp cleanup failed (%s)",
                    type(cleanup_exc).__name__,
                )
            raise
        return {
            "backup": backup_path,
            "runtime": runtime_snap,
            "revision": self.current_revision(),
        }

    def _restore_db_only(self, backup_path: str) -> None:
        """Restore DB from a control backup without re-entering activation."""
        self.backup_validate(backup_path)
        with tarfile.open(backup_path, "r") as tar:
            db_member = tar.extractfile("drlink.db")
            if db_member is None:
                raise ControlPlaneError("backup drlink.db unreadable")
            payload = db_member.read()
        # Close live connections so the on-disk DB can be replaced safely.
        self._invalidate_worker_pool()
        self._close_quietly(self.__dict__.get("_primary_conn"))
        self.conn = None
        db_file = Path(self.db_file)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        # Remove WAL/SHM companions from the previous connection.
        for suffix in ("", "-wal", "-shm"):
            companion = Path(str(db_file) + suffix) if suffix else db_file
            if suffix:
                try:
                    companion.unlink()
                except FileNotFoundError:
                    pass
        tmp = db_file.with_suffix(db_file.suffix + ".restore-tmp")
        tmp.write_bytes(payload)
        os.replace(str(tmp), str(db_file))
        self.conn = open_control_db(self.root)
        self._db_ident = self._db_file_ident()

    def _rollback_activation(self, checkpoint: dict) -> None:
        if str(os.environ.get("DRLINK_FAULT_ROLLBACK") or "").strip().lower() in (
            "1",
            "yes",
            "y",
            "true",
        ):
            raise ControlPlaneError("simulated rollback failure")
        backup_path = checkpoint.get("backup")
        if not backup_path:
            raise ControlPlaneError("activation checkpoint missing")
        self._restore_db_only(str(backup_path))
        self._restore_runtime_activation_snapshot(checkpoint.get("runtime") or {})

    def _cleanup_activation_checkpoint(self, checkpoint: Optional[dict]) -> None:
        if not checkpoint:
            return
        path = checkpoint.get("backup")
        if path:
            try:
                os.unlink(str(path))
            except OSError as exc:
                # Preserve the operation's primary result/error while making
                # any leftover database checkpoint visible to the operator.
                LOG.warning("unable to remove activation checkpoint backup %s: %s", path, exc)

    def _activation_should_run(self) -> bool:
        return str(os.environ.get("DRLINK_SKIP_ACTIVATION") or "").strip().lower() not in (
            "1",
            "yes",
            "y",
            "true",
        )

    def _forced_activation_failure(self) -> bool:
        return str(os.environ.get("DRLINK_FAULT_ACTIVATION") or "").strip().lower() in (
            "1",
            "yes",
            "y",
            "true",
        )

    def _forced_restore_failure(self) -> bool:
        return str(os.environ.get("DRLINK_FAULT_RESTORE") or "").strip().lower() in (
            "1",
            "yes",
            "y",
            "true",
        )

    def _commit_open_transaction(self) -> None:
        """COMMIT only when this connection still owns an open transaction."""
        try:
            if self.conn is not None and self.conn.in_transaction:
                self.conn.execute("COMMIT")
        except sqlite3.OperationalError as exc:
            if "no transaction is active" not in str(exc).lower():
                raise

    def _rollback_open_transaction(self) -> None:
        """ROLLBACK only when this connection still owns an open transaction."""
        try:
            if self.conn is not None and self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
        except sqlite3.OperationalError as exc:
            if "no transaction is active" not in str(exc).lower():
                raise

    def _commit_with_generation(self, configuration: bool) -> None:
        if not configuration or not self._activation_should_run():
            self._commit_open_transaction()
            return
        artifacts = self._runtime_activation_snapshot()
        try:
            self.compile_runtime()
            self._commit_open_transaction()
        except BaseException:
            self._rollback_precommit_runtime(artifacts)
            raise

    def commit_if_autonomous(self) -> None:
        """Commit only when this plane is not participating in an outer batch."""
        if self._batch_mode:
            return
        self._commit_open_transaction()

    @contextlib.contextmanager
    def batch(self, *, isolated: bool = False, transactional: bool = True):
        """Re-entrant batch scope that owns the transaction when no outer scope does.

        Writes inside a batch defer commit and activation to the outermost owner. When the
        caller has no open transaction, the outermost batch begins one, so a failure anywhere
        inside leaves nothing behind (F-17). On success it records exactly one Revision if a
        Configuration writer ran inside, and none otherwise (F-18, owner decision O6).
        That Revision and its runtime generation are one commit: a reader between them would
        have to refuse every connection. Any further activation stays with the caller. A nested batch, or one entered while the caller
        already holds a transaction, joins that scope and shares its result list.
        ``isolated=True`` starts a private result list (scratch preview, applyability check);
        the enclosing list is restored on exit. The previous mode is restored on every path.
        ``transactional=False`` is a deferral scope only: it owns no SQLite transaction and
        records no Revision. It exists for synchronization paths that hold the scope across
        network I/O and write observed/operation state with their own short commits; a
        configuration change must never be made there.
        Yields the active result list.
        """
        previous = (self._batch_mode, self._batch_results)
        owns = bool(transactional and not self._batch_mode and self.conn is not None
                    and not self.conn.in_transaction)
        savepoint = None
        if owns:
            self.conn.execute("BEGIN IMMEDIATE")
        elif transactional and self.conn is not None and self.conn.in_transaction:
            # A joined batch must be locally atomic even when its caller catches
            # an exception and continues the surrounding transaction.
            savepoint = "drlink_batch_%d" % next(_SAVEPOINT_IDS)
            self.conn.execute("SAVEPOINT " + savepoint)
        results_before = len(self._batch_results)
        if not (self._batch_mode and not isolated):
            self._batch_results = []
        self._batch_mode = True
        try:
            yield self._batch_results
            if owns:
                configuration = [r for r in self._batch_results if not _is_operation_result(r)]
                if configuration:
                    self._write_revision(
                        "batch", "%d configuration change(s)" % len(configuration),
                        snapshot={"summary": "batch"})
                self._commit_with_generation(bool(configuration))
            elif savepoint:
                self.conn.execute("RELEASE SAVEPOINT " + savepoint)
        except BaseException:
            if owns:
                self._rollback_open_transaction()
            elif savepoint:
                self.conn.execute("ROLLBACK TO SAVEPOINT " + savepoint)
                self.conn.execute("RELEASE SAVEPOINT " + savepoint)
            del self._batch_results[results_before:]
            raise
        finally:
            self._batch_mode, self._batch_results = previous

    def _public_expected_revision(self) -> Optional[int]:
        """Return an operator-supplied direct-mutation revision precondition.

        Data Relay Link public commands do not use GNU-style options. Operators
        that prepared an edit from revision N can bind that direct mutation by
        exporting DRLINK_EXPECTED_REVISION=N. The guard is consumed only after
        one successful top-level mutation; ConfigurationBundle has its own
        sourceRevision contract and does not use this path.
        """
        if self._public_revision_guard_consumed:
            return None
        raw = str(os.environ.get("DRLINK_EXPECTED_REVISION") or "").strip()
        if not raw:
            return None
        try:
            value = int(raw)
        except ValueError as exc:
            raise ControlPlaneError(
                "DRLINK_EXPECTED_REVISION must be a non-negative integer.\n"
                "No changes were applied."
            ) from exc
        if value < 0:
            raise ControlPlaneError(
                "DRLINK_EXPECTED_REVISION must be a non-negative integer.\n"
                "No changes were applied."
            )
        return value

    def operate(self, command: str, summary: str, writer: Callable[[], Any]) -> Any:
        """Record an operation or observed state change (design v2, owner decision O6).

        Unlike `_mutate` this is not a Configuration change: no Revision, snapshot or runtime
        generation is created. The write and its audit row (revision NULL) commit together,
        or neither does. Inside `batch()` the caller's transaction owns both.
        """
        owns = not self.conn.in_transaction
        savepoint = None
        if owns:
            self.conn.execute("BEGIN IMMEDIATE")
        else:
            savepoint = "drlink_operate_%d" % next(_SAVEPOINT_IDS)
            self.conn.execute("SAVEPOINT " + savepoint)
        try:
            expected = self._public_expected_revision()
            if expected is not None and expected != self.current_revision():
                raise ConcurrencyError(REVISION_CONFLICT % (expected, self.current_revision()))
            result = writer()
            entity = (result.get("entity") if isinstance(result, dict) else None) or {}
            self._audit(
                revision=None,
                action=command,
                entity_type=str(entity.get("type") or "control"),
                entity_id=str(entity.get("id") or entity.get("name") or ""),
                operation=str((result.get("operation") if isinstance(result, dict) else None) or command),
                before=str((result.get("before") if isinstance(result, dict) else None) or ""),
                after=str((result.get("after") if isinstance(result, dict) else None) or summary),
            )
            if owns:
                self._commit_open_transaction()
            elif savepoint:
                self.conn.execute("RELEASE SAVEPOINT " + savepoint)
            if self._batch_mode:
                if isinstance(result, dict):
                    result.setdefault("kind", "operation")
                self._batch_results.append(result)
            return result
        except BaseException:
            if owns:
                self._rollback_open_transaction()
            elif savepoint:
                self.conn.execute("ROLLBACK TO SAVEPOINT " + savepoint)
                self.conn.execute("RELEASE SAVEPOINT " + savepoint)
            raise

    _reviewed_impacts = None  # a list while a wizard collects what its batch would have asked

    def _mutate(
        self,
        command: str,
        summary: str,
        writer: Callable[[], Any],
        *,
        expected: Optional[dict] = None,
        impact: Optional[dict] = None,
        confirm: Optional[bool] = None,
        compile_runtime: bool = True,
        activate_before_commit: bool = True,
    ) -> Any:
        if impact and not _confirm_requested(confirm):
            needs_confirm = bool(
                impact.get("access_broadened")
                or impact.get("access_narrowed")
                or impact.get("requires_confirmation")
            )
            if needs_confirm and not self._batch_mode:
                raise ConfirmationRequired(self._format_impact(impact), impact)
            if needs_confirm and self._reviewed_impacts is not None:
                self._reviewed_impacts.append(impact)
        if self._batch_mode:
            owns_transaction = not self.conn.in_transaction
            if owns_transaction:
                # A transactional=False deferral scope may span network I/O; a
                # configuration helper inside it still gets a short atomic
                # transaction without extending the outer scope's lifetime.
                self.conn.execute("BEGIN IMMEDIATE")
            savepoint = "drlink_mutation_%d" % next(_SAVEPOINT_IDS)
            self.conn.execute("SAVEPOINT " + savepoint)
            try:
                for table, entity_id, version in (expected or {}).get("rows") or ():
                    row = self.conn.execute(
                        "SELECT row_version FROM %s WHERE id = ?" % table, (entity_id,)
                    ).fetchone()
                    if row is None or int(row["row_version"]) != int(version):
                        raise ConcurrencyError(
                            "Object changed while you were editing it.\n"
                            "No changes were applied.\n"
                            "Review current state and retry."
                        )
                result = writer()
                self.conn.execute("RELEASE SAVEPOINT " + savepoint)
                if owns_transaction:
                    self._commit_open_transaction()
            except BaseException:
                self.conn.execute("ROLLBACK TO SAVEPOINT " + savepoint)
                self.conn.execute("RELEASE SAVEPOINT " + savepoint)
                if owns_transaction:
                    self._rollback_open_transaction()
                raise
            self._batch_results.append(result)
            return result
        # Publish policy and its active generation in the same SQLite commit.
        # A commit followed by compilation exposes healthy updates as transient
        # generation mismatches to live fail-closed authorization readers.
        checkpoint = None
        runtime_checkpoint = None
        if compile_runtime and not activate_before_commit and self._activation_should_run():
            checkpoint = self._pre_activation_checkpoint()
        public_expected_revision = self._public_expected_revision()
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            if compile_runtime and activate_before_commit and self._activation_should_run():
                # Under the write lock: another writer's files are neither read half-way nor restored later.
                runtime_checkpoint = self._runtime_activation_snapshot()
            if public_expected_revision is not None:
                current = self.current_revision()
                if current != public_expected_revision:
                    raise ConcurrencyError(REVISION_CONFLICT % (public_expected_revision, current))
            # The configuration before this change: system revision and system diff show all of it.
            before = "revision %d" % self.current_revision()
            if expected:
                for table, entity_id, version in expected.get("rows") or ():
                    row = self.conn.execute(
                        "SELECT * FROM %s WHERE id = ?" % table, (entity_id,)
                    ).fetchone()
                    if row is None:
                        raise ControlPlaneError("Object changed while you were editing it.\nNo changes were applied.\nReview current state and retry.")
                    if int(row["row_version"]) != int(version):
                        raise ConcurrencyError(
                            "Object changed while you were editing it.\n"
                            "No changes were applied.\n"
                            "Review current state and retry."
                        )
                    before += "; " + _audit_row(row)
            result = writer()
            rev = self._write_revision(command, summary, snapshot={"summary": summary})
            if isinstance(result, dict):
                result["revision"] = rev
                entity = result.get("entity") or {}
                self._audit(
                    revision=rev,
                    action=command,
                    entity_type=str(entity.get("type") or "control"),
                    entity_id=str(entity.get("id") or entity.get("name") or ""),
                    operation=str(result.get("operation") or command),
                    before=before,
                    after=str(result.get("after") or summary),
                    impact=json.dumps(impact or {}, sort_keys=True)[:2000],
                )
            else:
                self._audit(
                    revision=rev,
                    action=command,
                    entity_type="control",
                    entity_id="",
                    operation=command,
                    before=before,
                    after=summary,
                    impact=json.dumps(impact or {}, sort_keys=True)[:2000],
                )
            if compile_runtime and activate_before_commit and self._activation_should_run():
                try:
                    if self._forced_activation_failure():
                        raise ControlPlaneError("simulated activation failure")
                    self.compile_runtime()
                except Exception:
                    raise ControlPlaneError(
                        "ERROR:\nRuntime activation failed.\n\n"
                        "Previous configuration was restored.\n"
                        "No configuration changes remain active."
                    ) from None
            self._commit_open_transaction()
            if public_expected_revision is not None:
                self._public_revision_guard_consumed = True
        except NoOpMutation:
            # Writer proved the desired state is already current before changing
            # anything: no revision, no snapshot, no audit, no activation, and no
            # runtime artifact rewrite.
            self._rollback_open_transaction()
            self._cleanup_activation_checkpoint(checkpoint)
            raise
        except ConfirmationRequired:
            self._rollback_precommit_runtime(runtime_checkpoint)
            self._cleanup_activation_checkpoint(checkpoint)
            raise
        except ConcurrencyError:
            self._rollback_precommit_runtime(runtime_checkpoint)
            self._cleanup_activation_checkpoint(checkpoint)
            raise
        except ControlPlaneError:
            self._rollback_precommit_runtime(runtime_checkpoint)
            self._cleanup_activation_checkpoint(checkpoint)
            raise
        except Exception as exc:
            self._rollback_precommit_runtime(runtime_checkpoint)
            self._cleanup_activation_checkpoint(checkpoint)
            if isinstance(exc, sqlite3.IntegrityError) and 'unique constraint' in str(exc).lower():
                raise ConcurrencyError(
                    'Change conflicts with current state.\n'
                    'No changes were applied.\n'
                    'Review current state and retry.'
                ) from exc
            if isinstance(exc, sqlite3.IntegrityError) and "foreign key" in str(exc).lower():
                raise ControlPlaneError(
                    "ERROR:\nCannot apply this change because a referenced dependency still exists.\n\n"
                    "No changes were applied.\n\n"
                    "Remove dependent Rules or Groups first, or include them in the same "
                    "ConfigurationBundle with dependency-aware delete ordering."
                ) from exc
            raise ControlPlaneError("No changes were applied. %s" % exc) from exc
        if compile_runtime and not activate_before_commit and self._activation_should_run():
            try:
                if self._forced_activation_failure():
                    raise ControlPlaneError("simulated activation failure")
                self.compile_runtime()
            except Exception:
                try:
                    self._rollback_activation(checkpoint or {})
                except Exception:
                    self._mark_generation_failed("activation failed; rollback incomplete")
                    self._cleanup_activation_checkpoint(checkpoint)
                    raise ControlPlaneError(
                        "ERROR:\nApply failed and automatic rollback was not fully successful.\n\n"
                        "The current runtime state may require operator attention.\n\n"
                        "Run:\n  system diagnostics"
                    ) from None
                self._cleanup_activation_checkpoint(checkpoint)
                raise ControlPlaneError(
                    "ERROR:\nRuntime activation failed.\n\n"
                    "Previous configuration was restored.\n"
                    "No configuration changes remain active."
                ) from None
            self._cleanup_activation_checkpoint(checkpoint)
        else:
            self._cleanup_activation_checkpoint(checkpoint)
        return result

    def _format_impact(self, impact: dict) -> str:
        if impact.get("kind") == "managed-host-retire":
            lines = [
                str(impact.get("warning") or "Managed Host will be removed"),
                "",
                "Host: %s" % (impact.get("host") or "-"),
            ]
            if impact.get("cleanup"):
                lines.append("")
                lines.append("Cleanup:")
                for item in impact["cleanup"]:
                    lines.append("  %s" % item)
            if impact.get("before") or impact.get("after"):
                lines.append("")
                lines.append("Before:")
                lines.append("  %s" % (impact.get("before") or "-"))
                lines.append("")
                lines.append("After:")
                lines.append("  %s" % (impact.get("after") or "Host removed"))
            lines.append("")
            lines.append("Continue? [y/N]:")
            return "\n".join(lines)
        if impact.get("kind") == "destructive-delete":
            label = str(impact.get("resource") or "Resource")
            name = str(impact.get("name") or "-")
            lines = [
                str(impact.get("warning") or ("This permanently deletes the %s." % label)),
                "",
                "%s: %s" % (label, name),
                "",
                "Continue? [y/N]:",
            ]
            return "\n".join(lines)
        lines = [
            "Policy behavior will change",
            "",
        ]
        if impact.get("warning"):
            lines.append(str(impact["warning"]))
            lines.append("")
        if impact.get("adding"):
            lines.append("Adding:")
            for item in impact["adding"]:
                lines.append("  %s" % item)
            lines.append("")
        for direction in ("broadened", "narrowed"):
            key = "access_" + direction
            value = ("UNKNOWN" if key in impact and impact[key] is None else
                     "YES" if impact.get(key) else "NO")
            lines.append("Access %s: %s" % (direction, value))
        if impact.get("affected_rules"):
            lines.append("")
            lines.append("Affected Rule:")
            for name in impact["affected_rules"]:
                lines.append("  %s" % name)
        if impact.get("before") or impact.get("after"):
            lines.append("")
            lines.append("Before:")
            lines.append("  %s" % (impact.get("before") or "DENY"))
            lines.append("")
            lines.append("After:")
            lines.append("  %s" % (impact.get("after") or "ALLOW"))
        lines.append("")
        lines.append("Continue? [y/N]:")
        return "\n".join(lines)

    # --- lookups ----------------------------------------------------------
    def get_object(self, name: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM objects WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()

    def require_object(self, name: str) -> sqlite3.Row:
        row = self.get_object(name)
        if row is None:
            raise ControlPlaneError("Object not found: %s" % name)
        return row

    def get_object_group(self, name: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM object_groups WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()

    def get_client(self, selector: str) -> Optional[sqlite3.Row]:
        text = str(selector or "").strip()
        if not text:
            return None
        row = self.conn.execute("SELECT * FROM clients WHERE id = ?", (text,)).fetchone()
        if row:
            return row
        rows = self.conn.execute(
            "SELECT * FROM clients WHERE lower(label) = lower(?)", (text,)
        ).fetchall()
        if len(rows) == 1:
            return rows[0]
        if len(rows) > 1:
            raise ControlPlaneError("multiple clients matched")
        rows = self.conn.execute(
            "SELECT * FROM clients WHERE lower(hostname) = lower(?)", (text,)
        ).fetchall()
        if len(rows) == 1:
            return rows[0]
        if len(rows) > 1:
            raise ControlPlaneError("multiple clients matched")
        row = self.get_object(text)
        if row and row["type"] == "managed_endpoint":
            ep = self.conn.execute(
                "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
                (row["id"],),
            ).fetchone()
            if ep and ep["client_id"]:
                return self.conn.execute(
                    "SELECT * FROM clients WHERE id = ?", (ep["client_id"],)
                ).fetchone()
        # A name comes first. What is left may be the beginning of a Host ID.
        if not re.fullmatch(r"[0-9A-Za-z-]{8,}", text):
            return None
        rows = self.conn.execute(
            "SELECT * FROM clients WHERE substr(id, 1, ?) = ?", (len(text), text)
        ).fetchall()
        if len(rows) > 1:
            raise ControlPlaneError("multiple clients matched")
        return rows[0] if rows else None

    def require_client(self, selector: str) -> sqlite3.Row:
        row = self.get_client(selector)
        if row is None:
            raise ControlPlaneError("Managed Host not found: %s" % selector)
        return row

    def resolve_ref(self, token: str) -> tuple[str, sqlite3.Row]:
        text = str(token or "").strip()
        obj = self.get_object(text)
        grp = self.get_object_group(text)
        if obj is not None and grp is not None:
            raise ControlPlaneError(
                "ERROR:\nPublic name '%s' is ambiguous because both a Network Object "
                "and a Network Group exist.\n\n"
                "Rename or remove one of them so the selector is unique.\n\n"
                "No changes were applied." % text
            )
        if obj is not None:
            return "object", obj
        if grp is not None:
            return "group", grp
        raise ControlPlaneError("Object or Object Group not found: %s" % token)

    # --- objects ----------------------------------------------------------
    def list_objects(self) -> list[dict]:
        rows = []
        for obj in self.conn.execute("SELECT * FROM objects ORDER BY name").fetchall():
            rows.append(self._object_view(obj))
        return rows

    def _object_values(self, object_id: str) -> list[str]:
        return [
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM object_values WHERE object_id = ? ORDER BY value",
                (object_id,),
            )
        ]

    def _object_view(self, obj: sqlite3.Row) -> dict:
        values = self._object_values(obj["id"])
        view = {
            "id": obj["id"],
            "name": obj["name"],
            "type": obj["type"],
            "origin": obj["origin"],
            "description": obj["description"],
            "status": obj["status"],
            "orphan_reason": obj["orphan_reason"],
            "row_version": obj["row_version"],
            "values": values,
        }
        if obj["type"] == "managed_endpoint":
            ep = self.conn.execute(
                "SELECT * FROM managed_endpoints WHERE object_id = ?", (obj["id"],)
            ).fetchone()
            view["client_id"] = ep["client_id"] if ep else None
            view["addresses"] = self.endpoint_addresses(obj["name"])
        return view

    def object_type_valid_for(self, obj: sqlite3.Row, plane: str, field: str) -> bool:
        allowed = CONTEXT_MATRIX.get((plane, field), frozenset())
        if obj["type"] not in allowed:
            return False
        if plane == "internet" and field == "destination":
            if obj["type"] == "managed_endpoint":
                return False
            if obj["type"] == "host":
                return all(is_public_ip(v) for v in self._object_values(obj["id"])) if self._object_values(obj["id"]) else True
            if obj["type"] == "network":
                return all(is_public_network(v) for v in self._object_values(obj["id"])) if self._object_values(obj["id"]) else True
        return True

    def _expand_group_members(self, group_id: str, seen: Optional[set] = None) -> list[sqlite3.Row]:
        seen = seen if seen is not None else set()
        if group_id in seen:
            raise ControlPlaneError("Object Group cycle detected.")
        seen.add(group_id)
        out = []
        for mem in self.conn.execute(
            "SELECT * FROM object_group_members WHERE group_id = ? "
            "ORDER BY member_kind, member_id",
            (group_id,),
        ):
            if mem["member_kind"] == "object":
                obj = self.conn.execute(
                    "SELECT * FROM objects WHERE id = ?", (mem["member_id"],)
                ).fetchone()
                if obj:
                    out.append(obj)
            else:
                out.extend(self._expand_group_members(mem["member_id"], seen))
        # Stable leaf order for public policy-test expansion (Finding Y).
        out.sort(key=lambda row: str(row["name"] or "").lower())
        return out

    def group_valid_for(self, group: sqlite3.Row, plane: str, field: str) -> tuple[bool, str]:
        members = self._expand_group_members(group["id"], set())
        for obj in members:
            if not self.object_type_valid_for(obj, plane, field):
                return False, obj["name"]
        return True, ""

    def set_object_type(self, name: str, obj_type: str, *, confirm: Optional[bool] = None) -> dict:
        obj_type = str(obj_type or "").strip().lower()
        if obj_type == "managed_endpoint" or obj_type in ("managed", "endpoint"):
            raise ControlPlaneError(
                "Managed Host is not a creatable Object type.\n"
                "Managed Hosts follow the Managed Host lifecycle."
            )
        if obj_type not in OBJECT_TYPES:
            raise ControlPlaneError("Object type must be host, network, or fqdn")
        name = _validate_name(name, "Object name")

        def write():
            existing = self.get_object(name)
            if existing:
                if existing["origin"] == "managed":
                    raise ControlPlaneError("Cannot change type of a Managed Host through Object CRUD.")
                values = self._object_values(existing["id"])
                refs = self.object_references(existing["name"])
                if existing["type"] != obj_type and (values or refs):
                    raise ControlPlaneError(
                        "Static Object type cannot change after values or references exist.\n"
                        "No changes were applied."
                    )
                self.conn.execute(
                    "UPDATE objects SET type = ?, row_version = row_version + 1, "
                    "updated_at = ?, updated_revision = ? WHERE id = ?",
                    (obj_type, utc_now_iso(), self._next_revision(), existing["id"]),
                )
                return {"entity": {"type": "object", "id": existing["id"], "name": name}, "operation": "set-type", "after": obj_type}
            if self.get_object_group(name):
                raise ControlPlaneError(
                    "ERROR:\nPublic name '%s' is already used by a Network Group.\n\n"
                    "Network Object and Network Group names must be unique across that "
                    "selector namespace.\n\n"
                    "No changes were applied." % name
                )
            oid = _new_id("obj")
            now = utc_now_iso()
            self.conn.execute(
                "INSERT INTO objects(id, name, type, origin, description, status, row_version, "
                "created_at, updated_at) VALUES (?, ?, ?, 'static', '', 'active', 1, ?, ?)",
                (oid, name, obj_type, now, now),
            )
            return {"entity": {"type": "object", "id": oid, "name": name}, "operation": "create", "after": obj_type}

        return self._mutate("set object %s type %s" % (name, obj_type), "create/set object type", write, confirm=confirm)

    def set_object_value(self, name: str, value: str, *, confirm: Optional[bool] = None, expected_row_version: Optional[int] = None) -> dict:
        obj = self.require_object(name)
        if obj["origin"] == "managed":
            raise ControlPlaneError("Cannot edit Managed Host values through Object CRUD.")
        normalized = normalize_object_value(obj["type"], value)
        impact = self._value_add_impact(obj, normalized)

        def write():
            cur = self.conn.execute("SELECT * FROM objects WHERE id = ?", (obj["id"],)).fetchone()
            if expected_row_version is not None and int(cur["row_version"]) != int(expected_row_version):
                raise ConcurrencyError(
                    "Object changed while you were editing it.\n"
                    "No changes were applied.\n"
                    "Review current state and retry."
                )
            exists = self.conn.execute(
                "SELECT 1 FROM object_values WHERE object_id = ? AND normalized = ?",
                (obj["id"], normalized),
            ).fetchone()
            if exists:
                return {"entity": {"type": "object", "id": obj["id"], "name": obj["name"]}, "operation": "noop", "after": normalized}
            self.conn.execute(
                "INSERT INTO object_values(object_id, value, normalized) VALUES (?, ?, ?)",
                (obj["id"], value.strip(), normalized),
            )
            self.conn.execute(
                "UPDATE objects SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), obj["id"]),
            )
            return {
                "entity": {"type": "object", "id": obj["id"], "name": obj["name"]},
                "operation": "add-value",
                "after": normalized,
            }

        expected = None
        if expected_row_version is not None:
            expected = {"rows": [("objects", obj["id"], expected_row_version)]}
        return self._mutate(
            "set object %s value %s" % (name, normalized),
            "add object value",
            write,
            expected=expected,
            impact=impact,
            confirm=confirm,
        )

    def replace_object_value(
        self,
        name: str,
        value: str,
        *,
        confirm: Optional[bool] = None,
        expected_row_version: Optional[int] = None,
        impact: Optional[dict] = None,
    ) -> dict:
        """Public v2.4 Network Object edit: one object → one canonical value.

        Replaces every stored value atomically. Managed Host objects are rejected.
        Legacy multi-value add remains on set_object_value() for compatibility.
        """
        obj = self.require_object(name)
        if obj["origin"] == "managed":
            raise ControlPlaneError("Cannot edit Managed Host values through Object CRUD.")
        normalized = normalize_object_value(obj["type"], value)
        current = [
            r["normalized"]
            for r in self.conn.execute(
                "SELECT normalized FROM object_values WHERE object_id = ? ORDER BY normalized",
                (obj["id"],),
            )
        ]
        # A stale explicit precondition must fail even when the requested
        # value happens to match the latest value (no-op is not acceptance).
        if expected_row_version is not None and int(obj["row_version"]) != int(expected_row_version):
            raise ConcurrencyError(
                "Object changed while you were editing it.\n"
                "No changes were applied.\n"
                "Review current state and retry."
            )
        if current == [normalized]:
            return {
                "entity": {"type": "object", "id": obj["id"], "name": obj["name"]},
                "operation": "noop",
                "after": normalized,
            }
        if impact is None:
            try:
                import drlink_v24 as v24

                impact = v24.referenced_selector_mutation_security_impact(
                    self,
                    kind="network-object",
                    name=name,
                    value=value,
                )
            except Exception:
                impact = self._value_add_impact(obj, normalized)
            if impact is None:
                impact = self._value_add_impact(obj, normalized)

        def write():
            cur = self.conn.execute("SELECT * FROM objects WHERE id = ?", (obj["id"],)).fetchone()
            if expected_row_version is not None and int(cur["row_version"]) != int(expected_row_version):
                raise ConcurrencyError(
                    "Object changed while you were editing it.\n"
                    "No changes were applied.\n"
                    "Review current state and retry."
                )
            self.conn.execute("DELETE FROM object_values WHERE object_id = ?", (obj["id"],))
            self.conn.execute(
                "INSERT INTO object_values(object_id, value, normalized) VALUES (?, ?, ?)",
                (obj["id"], value.strip(), normalized),
            )
            self.conn.execute(
                "UPDATE objects SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), obj["id"]),
            )
            # Dependent projections refresh in the same transaction; a failure rolls
            # the value change back instead of leaving stale published targets.
            from drlink_upgrade_reconcile import (
                rematerialize_fixed_tcp_for_object,
                rematerialize_published_targets_for_destination_name,
            )

            rematerialize_published_targets_for_destination_name(self, obj["name"])
            rematerialize_fixed_tcp_for_object(self, obj["id"])
            return {
                "entity": {"type": "object", "id": obj["id"], "name": obj["name"]},
                "operation": "replace-value",
                "after": normalized,
            }

        expected = None
        if expected_row_version is not None:
            expected = {"rows": [("objects", obj["id"], expected_row_version)]}
        return self._mutate(
            "set object %s value %s" % (name, normalized),
            "replace object value",
            write,
            expected=expected,
            impact=impact,
            confirm=confirm,
        )

    def _value_add_impact(self, obj: sqlite3.Row, value: str) -> dict:
        refs = self.object_references(obj["name"])
        allow_rules = [r for r in refs if r.get("action") == "allow" and r.get("enabled")]
        broadened = bool(allow_rules)
        names = [r["name"] for r in allow_rules]
        return {
            "access_broadened": broadened,
            "access_narrowed": False,
            "adding": [value],
            "affected_rules": names,
            "before": "DENY",
            "after": ("ALLOW via %s" % names[0]) if names else "unchanged",
        }

    def unset_object_value(self, name: str, value: str, *, confirm: Optional[bool] = None) -> dict:
        obj = self.require_object(name)
        if obj["origin"] == "managed":
            raise ControlPlaneError("Cannot edit Managed Host values through Object CRUD.")
        normalized = normalize_object_value(obj["type"], value)

        def write():
            cur = self.conn.execute(
                "DELETE FROM object_values WHERE object_id = ? AND (value = ? OR normalized = ?)",
                (obj["id"], value.strip(), normalized),
            )
            if cur.rowcount < 1:
                raise ControlPlaneError("Value not found on Object %s" % name)
            self.conn.execute(
                "UPDATE objects SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), obj["id"]),
            )
            return {"entity": {"type": "object", "id": obj["id"], "name": name}, "operation": "remove-value", "after": normalized}

        return self._mutate("unset object %s value %s" % (name, normalized), "remove object value", write, confirm=confirm)

    def set_object_description(self, name: str, text: str) -> dict:
        obj = self.require_object(name)

        def write():
            self.conn.execute(
                "UPDATE objects SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (str(text or ""), utc_now_iso(), obj["id"]),
            )
            return {"entity": {"type": "object", "id": obj["id"], "name": name}, "operation": "description"}

        return self._mutate("set object %s description" % name, "set description", write)

    def rename_object(self, name: str, new_name: str) -> dict:
        obj = self.require_object(name)
        new_name = _validate_name(new_name, "Object name")
        if obj["origin"] == "managed":
            raise ControlPlaneError("Rename a Managed Host with set managed-host / client label, not Object CRUD.")

        def write():
            clash = self.get_object(new_name)
            if clash and clash["id"] != obj["id"]:
                raise ControlPlaneError("Object already exists: %s" % new_name)
            self.conn.execute(
                "UPDATE objects SET name = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (new_name, utc_now_iso(), obj["id"]),
            )
            return {"entity": {"type": "object", "id": obj["id"], "name": new_name}, "operation": "rename", "after": new_name}

        return self._mutate("set object %s name %s" % (name, new_name), "rename object", write)

    def object_references(self, name: str) -> list[dict]:
        obj = self.require_object(name)
        refs = []
        for table, kind in (("rule_sources", "source"), ("rule_destinations", "destination")):
            for row in self.conn.execute(
                "SELECT r.plane, r.name, r.action, r.enabled, r.position FROM %s s "
                "JOIN policy_rules r ON r.id = s.rule_id "
                "WHERE s.ref_kind = 'object' AND s.ref_id = ?" % table,
                (obj["id"],),
            ):
                family = "Remote Access" if row["plane"] == "remote" else "Internet Access"
                refs.append(
                    {
                        "kind": "policy",
                        "plane": row["plane"],
                        "name": row["name"],
                        "field": kind,
                        "action": row["action"],
                        "enabled": bool(row["enabled"]),
                        "section": family,
                        "display": "%s: %s" % (family, row["name"]),
                    }
                )
        for row in self.conn.execute(
            "SELECT g.name FROM object_group_members m JOIN object_groups g ON g.id = m.group_id "
            "WHERE m.member_kind = 'object' AND m.member_id = ?",
            (obj["id"],),
        ):
            refs.append(
                {
                    "kind": "object-group",
                    "name": row["name"],
                    "section": "Network Groups",
                    "display": "Network Group: %s" % row["name"],
                }
            )
        for row in self.conn.execute(
            "SELECT name FROM fixed_tcp WHERE destination_object_id = ?", (obj["id"],)
        ):
            refs.append(
                {
                    "kind": "fixed-tcp",
                    "name": row["name"],
                    "section": "Fixed TCP",
                    "display": "Fixed TCP: %s" % row["name"],
                }
            )
        # Static Relay destinations remain named Network Object dependencies,
        # not disposable target-address snapshots. Disabled publications still
        # own their configuration/reservation; only released ones stop referring
        # to the object. Managed Host destinations use immutable client_id below.
        for row in self.conn.execute(
            "SELECT s.name, c.label, c.hostname, c.id AS owner_id "
            "FROM remote_service_meta m "
            "JOIN published_services s ON s.id = m.service_id "
            "JOIN clients c ON c.id = s.client_id "
            "WHERE m.destination_name = ? COLLATE NOCASE "
            "AND COALESCE(m.destination_client_id, '') = '' "
            "AND IFNULL(s.released, 0) = 0 ORDER BY c.id, s.name",
            (obj["name"],),
        ):
            owner = row["label"] or row["hostname"] or row["owner_id"][:8]
            refs.append(
                {
                    "kind": "remote-service",
                    "name": row["name"],
                    "owner": owner,
                    "section": "Remote Services",
                    "display": "Remote Service: %s (Agent %s)" % (row["name"], owner),
                }
            )
        import drlink_v24 as v24
        if obj["type"] != "managed_endpoint":
            refs.extend(v24.pending_remote_service_references(self, "object", obj["id"], obj["name"]))
        if obj["type"] == "managed_endpoint":
            for row in self.conn.execute(
                "SELECT r.name FROM ai_rule_targets t JOIN ai_access_rules r ON r.id = t.rule_id "
                "WHERE t.target_kind = 'endpoint' AND t.target_id = ?",
                (obj["id"],),
            ):
                refs.append(
                    {
                        "kind": "ai-access",
                        "name": row["name"],
                        "section": "AI Access",
                        "display": "AI Access: %s" % row["name"],
                    }
                )
            for row in self.conn.execute(
                "SELECT r.name FROM ai_policy_rules r "
                "WHERE r.destination_ref_kind = 'object' AND r.destination_ref_id = ?",
                (obj["id"],),
            ):
                refs.append(
                    {
                        "kind": "ai-access",
                        "name": row["name"],
                        "section": "AI Access",
                        "display": "AI Access: %s" % row["name"],
                    }
                )
            # Cross-host Remote Services bound by immutable Managed Host client_id.
            link = self.conn.execute(
                "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
                (obj["id"],),
            ).fetchone()
            bound_cid = link["client_id"] if link and link["client_id"] else None
            if bound_cid:
                refs.extend(v24.pending_remote_service_references(self, "client", bound_cid, obj["name"]))
                for row in self.conn.execute(
                    "SELECT s.name AS service_name, c.label AS owner_label, c.hostname AS owner_hostname, "
                    "c.id AS owner_id "
                    "FROM remote_service_meta m "
                    "JOIN published_services s ON s.id = m.service_id "
                    "JOIN clients c ON c.id = s.client_id "
                    "WHERE m.destination_client_id = ? AND s.client_id != ? "
                    "AND IFNULL(s.released, 0) = 0 ORDER BY s.name",
                    (bound_cid, bound_cid),
                ):
                    owner = row["owner_label"] or row["owner_hostname"] or row["owner_id"][:8]
                    refs.append(
                        {
                            "kind": "remote-service",
                            "name": row["service_name"],
                            "owner": owner,
                            "section": "Remote Services",
                            "display": "Remote Service: %s (Agent %s)"
                            % (row["service_name"], owner),
                        }
                    )
        return refs

    def unset_object(
        self,
        name: str,
        *,
        confirm: Optional[bool] = None,
        public_label: str = "Object",
    ) -> dict:
        obj = self.require_object(name)
        if obj["origin"] == "managed":
            raise ControlPlaneError(
                "Cannot remove Managed Host %s through Object CRUD.\n"
                "Use: unset managed-host %s"
                % (name, name)
            )
        def require_unreferenced():
            refs = self.object_references(name)
            if refs:
                listed = "\n".join("  %s" % r["display"] for r in refs)
                raise ControlPlaneError(
                    "Cannot remove Object %s.\n\nReferenced by:\n%s\n\nNo changes were applied."
                    % (name, listed)
                )
            from drlink_references import assert_unreferenced
            assert_unreferenced(self.conn, "network_object", obj["id"])

        require_unreferenced()

        def write():
            # Membership can commit after the public preflight/confirmation.
            # Recheck while holding the same write transaction as deletion.
            require_unreferenced()
            self.conn.execute("DELETE FROM object_values WHERE object_id = ?", (obj["id"],))
            self.conn.execute("DELETE FROM objects WHERE id = ?", (obj["id"],))
            return {"entity": {"type": "object", "id": obj["id"], "name": name}, "operation": "delete"}

        return self._mutate(
            "unset object %s" % name,
            "delete object",
            write,
            expected={"rows": [("objects", obj["id"], obj["row_version"])]},
            impact={
                "kind": "destructive-delete",
                "resource": public_label,
                "name": name,
                "warning": "This permanently deletes the %s." % public_label,
                "requires_confirmation": True,
            },
            confirm=confirm,
        )

    def format_object(self, name: str) -> str:
        view = self._object_view(self.require_object(name))
        type_label = {
            "host": "Host",
            "network": "Network",
            "fqdn": "FQDN",
            "managed_endpoint": "Managed Host",
        }.get(view["type"], view["type"])
        origin = "Data Relay" if view["origin"] == "managed" else "Static"
        lines = [
            "Object: %s" % view["name"],
            "Type  : %s" % type_label,
            "Origin: %s" % origin,
        ]
        if view.get("status") == "orphaned":
            lines.append("Status: Orphaned")
            if view.get("orphan_reason"):
                lines.append("Reason: %s" % view["orphan_reason"])
        if view.get("description"):
            lines.append("Description: %s" % view["description"])
        lines.extend(["", "Values", "------"])
        if view["values"]:
            lines.extend(view["values"])
        else:
            lines.append("(none)")
        return "\n".join(lines) + "\n"

    # --- object groups ----------------------------------------------------
    def set_object_group(self, name: str, description: Optional[str] = None) -> dict:
        name = _validate_name(name, "Object Group name")

        def write():
            existing = self.get_object_group(name)
            now = utc_now_iso()
            if existing:
                if description is not None:
                    self.conn.execute(
                        "UPDATE object_groups SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                        (description, now, existing["id"]),
                    )
                return {"entity": {"type": "object-group", "id": existing["id"], "name": name}, "operation": "update"}
            if self.get_object(name):
                raise ControlPlaneError(
                    "ERROR:\nPublic name '%s' is already used by a Network Object.\n\n"
                    "Network Object and Network Group names must be unique across that "
                    "selector namespace.\n\n"
                    "No changes were applied." % name
                )
            gid = _new_id("ogp")
            self.conn.execute(
                "INSERT INTO object_groups(id, name, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, 1, ?, ?)",
                (gid, name, description or "", now, now),
            )
            return {"entity": {"type": "object-group", "id": gid, "name": name}, "operation": "create"}

        return self._mutate("set object-group %s" % name, "create object group", write)

    def _group_cycle_path(self, start_id: str, adding_member_id: str) -> Optional[list[str]]:
        names = {}
        for row in self.conn.execute("SELECT id, name FROM object_groups"):
            names[row["id"]] = row["name"]
        graph = {gid: [] for gid in names}
        for mem in self.conn.execute(
            "SELECT group_id, member_id FROM object_group_members WHERE member_kind = 'group'"
        ):
            graph.setdefault(mem["group_id"], []).append(mem["member_id"])
        graph.setdefault(start_id, []).append(adding_member_id)

        def dfs(node, stack):
            if node in stack:
                cycle = stack[stack.index(node) :] + [node]
                return [names.get(i, i) for i in cycle]
            stack.append(node)
            for nxt in graph.get(node, []):
                found = dfs(nxt, stack)
                if found:
                    return found
            stack.pop()
            return None

        return dfs(start_id, [])

    def set_object_group_member(self, group_name: str, member: str) -> dict:
        grp = self.get_object_group(group_name)
        if grp is None:
            self.set_object_group(group_name)
            grp = self.get_object_group(group_name)
        kind, ref = self.resolve_ref(member)
        if kind == "group" and ref["id"] == grp["id"]:
            raise ControlPlaneError(
                "Object Group cycle detected.\n\n%s → %s\n\nNo changes were applied."
                % (group_name, member)
            )
        if kind == "group":
            cycle = self._group_cycle_path(grp["id"], ref["id"])
            if cycle:
                raise ControlPlaneError(
                    "Object Group cycle detected.\n\n%s\n\nNo changes were applied."
                    % " → ".join(cycle)
                )

        def write():
            self.conn.execute(
                "INSERT OR IGNORE INTO object_group_members(group_id, member_kind, member_id) VALUES (?, ?, ?)",
                (grp["id"], kind, ref["id"]),
            )
            self.conn.execute(
                "UPDATE object_groups SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), grp["id"]),
            )
            return {"entity": {"type": "object-group", "id": grp["id"], "name": grp["name"]}, "operation": "add-member", "after": member}

        return self._mutate("set object-group %s member %s" % (group_name, member), "add group member", write)

    def unset_object_group_member(self, group_name: str, member: str) -> dict:
        grp = self.get_object_group(group_name)
        if grp is None:
            raise ControlPlaneError("Object Group not found: %s" % group_name)
        kind, ref = self.resolve_ref(member)

        def write():
            self.conn.execute(
                "DELETE FROM object_group_members WHERE group_id = ? AND member_kind = ? AND member_id = ?",
                (grp["id"], kind, ref["id"]),
            )
            self.conn.execute(
                "UPDATE object_groups SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), grp["id"]),
            )
            return {"entity": {"type": "object-group", "id": grp["id"], "name": group_name}, "operation": "remove-member"}

        return self._mutate("unset object-group %s member %s" % (group_name, member), "remove group member", write)

    def unset_object_group(
        self,
        name: str,
        *,
        confirm: Optional[bool] = None,
        public_label: str = "Object Group",
    ) -> dict:
        grp = self.get_object_group(name)
        if grp is None:
            raise ControlPlaneError("Object Group not found: %s" % name)
        refs = []
        for table in ("rule_sources", "rule_destinations"):
            for row in self.conn.execute(
                "SELECT r.plane, r.name FROM %s s JOIN policy_rules r ON r.id = s.rule_id "
                "WHERE s.ref_kind = 'group' AND s.ref_id = ?" % table,
                (grp["id"],),
            ):
                refs.append("%s-access %s" % (row["plane"], row["name"]))
        if refs:
            raise ControlPlaneError(
                "Cannot remove Object Group %s.\n\nReferenced by:\n%s\n\nNo changes were applied."
                % (name, "\n".join("  %s" % r for r in refs))
            )

        from drlink_references import assert_unreferenced
        assert_unreferenced(self.conn, "network_group", grp["id"])

        def write():
            assert_unreferenced(self.conn, "network_group", grp["id"])
            self.conn.execute("DELETE FROM object_group_members WHERE group_id = ?", (grp["id"],))
            self.conn.execute("DELETE FROM object_groups WHERE id = ?", (grp["id"],))
            return {"entity": {"type": "object-group", "id": grp["id"], "name": name}, "operation": "delete"}

        return self._mutate(
            "unset object-group %s" % name,
            "delete object group",
            write,
            impact={
                "kind": "destructive-delete",
                "resource": public_label,
                "name": name,
                "warning": "This permanently deletes the %s." % public_label,
                "requires_confirmation": True,
            },
            confirm=confirm,
        )

    def format_object_group(self, name: str) -> str:
        grp = self.get_object_group(name)
        if grp is None:
            raise ControlPlaneError("Object Group not found: %s" % name)
        members = self.conn.execute(
            "SELECT member_kind, member_id FROM object_group_members WHERE group_id = ?",
            (grp["id"],),
        ).fetchall()
        lines = ["Object Group: %s" % grp["name"]]
        if grp["description"]:
            lines.append("Description : %s" % grp["description"])
        lines.extend(["", "Members", "-------"])
        if not members:
            lines.append("(none)")
        for mem in members:
            if mem["member_kind"] == "object":
                obj = self.conn.execute("SELECT name FROM objects WHERE id = ?", (mem["member_id"],)).fetchone()
                lines.append(obj["name"] if obj else mem["member_id"])
            else:
                g = self.conn.execute("SELECT name FROM object_groups WHERE id = ?", (mem["member_id"],)).fetchone()
                lines.append("(group) %s" % (g["name"] if g else mem["member_id"]))
        return "\n".join(lines) + "\n"

    # --- clients / endpoints ----------------------------------------------
    def upsert_client(
        self,
        client_id: str,
        *,
        label: Optional[str] = None,
        description: Optional[str] = None,
        hostname: Optional[str] = None,
        connected: bool = True,
        addresses: Optional[list[dict]] = None,
    ) -> dict:
        now = utc_now_iso()

        def write():
            # Read lifecycle and metadata only after _mutate owns the write
            # transaction. A reconnect can race an operator metadata edit;
            # stale pre-lock values would overwrite fields and duplicate the
            # row_version increment.
            existing = self.conn.execute(
                "SELECT * FROM clients WHERE id = ?", (client_id,)
            ).fetchone()
            endpoint_name = (label or (existing["label"] if existing else None) or client_id[:8]).strip()
            presence = "connected" if connected else "disconnected"
            was_connected = bool(int(existing["connected"] or 0)) if existing is not None else False
            if existing:
                # Metadata reconcile must not refresh last_seen. Only authenticated
                # management activity and AI job claim/complete move liveness.
                _transitions.transition(
                    self.conn, "clients", client_id,
                    frm=str(existing["status"] or ""), to=presence,
                    updates={
                        "label": label if label is not None else existing["label"],
                        "description": description if description is not None else existing["description"],
                        "hostname": hostname if hostname is not None else existing["hostname"],
                        "connected": 1 if connected else 0,
                        "row_version": int(existing["row_version"] or 0) + 1,
                        "updated_at": now,
                    },
                )
            else:
                self.conn.execute(
                    "INSERT INTO clients(id, label, description, hostname, status, trust_status, connected, "
                    "last_seen, row_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'trusted', ?, ?, 1, ?, ?)",
                    (
                        client_id,
                        label or "",
                        description or "",
                        hostname or "",
                        presence,
                        1 if connected else 0,
                        now,
                        now,
                        now,
                    ),
                )
            # Disconnect or reconnect invalidates prior runtime verification. A
            # previously verified HEALTHY bit must not survive reboot/reconnect
            # and make operator display HEALTHY before a fresh runtime report.
            now_connected = bool(connected)
            if existing is not None and was_connected != now_connected:
                self._invalidate_client_remote_service_runtime_verification(client_id, now=now)
            obj = self.conn.execute(
                "SELECT o.* FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
                (client_id,),
            ).fetchone()
            if obj is None:
                # Never rebind an orphaned or other-client endpoint that reused a label.
                name = endpoint_name
                existing_named = self.get_object(endpoint_name)
                if existing_named and existing_named["type"] == "managed_endpoint":
                    link = self.conn.execute(
                        "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
                        (existing_named["id"],),
                    ).fetchone()
                    other_client = bool(link and link["client_id"] and link["client_id"] != client_id)
                    if existing_named["status"] == "orphaned" or other_client:
                        name = client_id[:8] if client_id[:8] != endpoint_name else ("ep-" + client_id[:10])
                elif existing_named or self.get_object_group(endpoint_name):
                    # The operator uses this name for a Network Object or Group. It
                    # keeps it; an installation must not fail on that.
                    name = "%s-%s" % (endpoint_name, client_id[:8])
                if self.get_object_group(name):
                    raise ControlPlaneError(
                        "ERROR:\nPublic name '%s' is already used by a Network Group.\n\n"
                        "Managed Hosts participate in the Network Object namespace and must "
                        "not collide with Network Group names.\n\n"
                        "No changes were applied." % name
                    )
                oid = _new_id("obj")
                self.conn.execute(
                    "INSERT INTO objects(id, name, type, origin, description, status, row_version, created_at, updated_at) "
                    "VALUES (?, ?, 'managed_endpoint', 'managed', '', 'active', 1, ?, ?)",
                    (oid, name, now, now),
                )
                self.conn.execute(
                    "INSERT INTO managed_endpoints(id, object_id, client_id) VALUES (?, ?, ?)",
                    (_new_id("mep"), oid, client_id),
                )
                obj_id = oid
            else:
                obj_id = obj["id"]
                _transitions.transition(
                    self.conn, "objects", obj_id,
                    frm=str(obj["status"] or "").lower(),
                    frm_reason=obj["orphan_reason"], to="active",
                    updates={"orphan_reason": None, "updated_at": now},
                )
                self.conn.execute(
                    "UPDATE managed_endpoints SET client_id = ? WHERE object_id = ?",
                    (client_id, obj_id),
                )
            if addresses is not None:
                self._replace_addresses(obj_id, addresses, now)
            return {"entity": {"type": "client", "id": client_id, "name": endpoint_name}, "operation": "upsert"}

        return self._mutate("upsert managed-host %s" % client_id[:8], "upsert Managed Host", write)

    def _invalidate_client_remote_service_runtime_verification(
        self, client_id: str, *, now: Optional[str] = None
    ) -> None:
        """Clear persisted runtime_verified for a Managed Host's Remote Services.

        Connectivity lifecycle transitions (disconnect/reconnect) mean prior
        Agent runtime verification is no longer current. Operator display and
        fail-closed HEALTHY gates must wait for a fresh verified report.
        """
        del now  # remote_service_meta has no updated_at column
        self.conn.execute(
            "UPDATE remote_service_meta SET runtime_verified = 0 "
            "WHERE runtime_verified != 0 AND service_id IN ("
            "  SELECT id FROM published_services WHERE client_id = ? AND released = 0"
            ")",
            (client_id,),
        )

    def _replace_addresses(self, object_id: str, addresses: list[dict], now: str) -> None:
        self.conn.execute("DELETE FROM endpoint_addresses WHERE endpoint_object_id = ?", (object_id,))
        for item in addresses or []:
            addr = str(item.get("address") or "").strip()
            if not addr:
                continue
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            family = "ipv6" if ip.version == 6 else "ipv4"
            scope = classify_address(addr)
            self.conn.execute(
                "INSERT INTO endpoint_addresses(endpoint_object_id, address, address_family, interface_name, "
                "scope, active, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    object_id,
                    str(ip),
                    family,
                    item.get("interface") or item.get("interface_name") or "",
                    scope,
                    1 if item.get("active", True) else 0,
                    now,
                    now,
                ),
            )
        link = self.conn.execute(
            "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
            (object_id,),
        ).fetchone()
        if link and link["client_id"]:
            from drlink_upgrade_reconcile import rematerialize_published_targets_for_managed_host

            rematerialize_published_targets_for_managed_host(self, link["client_id"])

    def set_endpoint_addresses(self, endpoint: str, addresses: list[dict]) -> dict:
        obj = self.require_object(endpoint)
        if obj["type"] != "managed_endpoint":
            raise ControlPlaneError("Not a Managed Host: %s" % endpoint)

        def write():
            self._replace_addresses(obj["id"], addresses, utc_now_iso())
            self.conn.execute(
                "UPDATE objects SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), obj["id"]),
            )
            return {"entity": {"type": "managed-endpoint", "id": obj["id"], "name": obj["name"]}, "operation": "addresses"}

        return self._mutate("set endpoint addresses %s" % endpoint, "update address inventory", write)

    def endpoint_addresses(self, name: str) -> list[dict]:
        obj = self.require_object(name)
        rows = []
        for row in self.conn.execute(
            "SELECT * FROM endpoint_addresses WHERE endpoint_object_id = ? ORDER BY address",
            (obj["id"],),
        ):
            rows.append(
                {
                    "address": row["address"],
                    "family": row["address_family"],
                    "interface": row["interface_name"],
                    "scope": row["scope"],
                    "active": bool(row["active"]),
                }
            )
        return rows

    def format_managed_endpoint(self, name: str) -> str:
        obj = self.require_object(name)
        if obj["type"] != "managed_endpoint":
            raise ControlPlaneError("Not a Managed Host: %s" % name)
        ep = self.conn.execute(
            "SELECT * FROM managed_endpoints WHERE object_id = ?", (obj["id"],)
        ).fetchone()
        client = None
        if ep and ep["client_id"]:
            client = self.conn.execute("SELECT * FROM clients WHERE id = ?", (ep["client_id"],)).fetchone()
        if obj["status"] == "orphaned":
            status = "Orphaned"
        else:
            presence = self.managed_host_connectivity(client)
            status = {"connected": "Connected", "stale": "Stale"}.get(presence, "Disconnected")
        lines = [
            "Managed Host: %s" % obj["name"],
            "Client ID       : %s" % ((client["id"][:8] if client else (ep["client_id"][:8] if ep and ep["client_id"] else "-"))),
            "Status          : %s" % status,
            "Origin          : Data Relay",
        ]
        if obj["status"] == "orphaned":
            lines.append("Reason          : %s" % (obj["orphan_reason"] or "Client removed"))
        lines.extend(["", "Addresses", "---------"])
        addrs = [a for a in self.endpoint_addresses(name) if a["scope"] not in ("loopback", "link-local", "special")]
        if not addrs:
            lines.append("(none)")
        for addr in addrs:
            lines.append(addr["address"])
            lines.append("  Interface : %s" % (addr["interface"] or "-"))
            lines.append("  Scope     : %s" % addr["scope"])
            lines.append("  Active    : %s" % ("yes" if addr["active"] else "no"))
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def _retire_client_owned_state(self, client_id: str) -> list[str]:
        """Release reservations and delete Agent-owned published services for a client."""
        from drlink_web_publication import assert_not_moving
        assert_not_moving(self,owner_id=client_id)
        self.conn.execute("DELETE FROM system_meta WHERE key=?", (AGENT_PLATFORM_KEY + client_id,))
        cleaned: list[str] = []
        pubs = list(
            self.conn.execute(
                "SELECT id, name, public_port FROM published_services WHERE client_id = ?",
                (client_id,),
            )
        )
        for pub in pubs:
            if pub["public_port"] is not None:
                # An archived publication may point at a port later reused
                # by another Managed Host. Never release a foreign reservation.
                released = self.conn.execute(
                    "UPDATE port_reservations SET released = 1 "
                    "WHERE public_port = ? AND client_id = ? AND released = 0",
                    (int(pub["public_port"]), client_id),
                )
                if released.rowcount:
                    cleaned.append("release port reservation %s" % pub["public_port"])
            # remote_service_meta cascades from published_services
            self.conn.execute("DELETE FROM published_services WHERE id = ?", (pub["id"],))
            cleaned.append("delete published service %s" % pub["name"])
        for res in self.conn.execute(
            "SELECT public_port FROM port_reservations WHERE client_id = ? AND released = 0",
            (client_id,),
        ):
            released = self.conn.execute(
                "UPDATE port_reservations SET released = 1 "
                "WHERE public_port = ? AND client_id = ? AND released = 0",
                (int(res["public_port"]), client_id),
            )
            if released.rowcount:
                cleaned.append("release port reservation %s" % res["public_port"])
        self.conn.execute("DELETE FROM client_group_members WHERE client_id = ?", (client_id,))
        self.conn.execute("DELETE FROM client_tags WHERE client_id = ?", (client_id,))
        return cleaned

    def remove_client(self, selector: str, *, revoke_only: bool = False) -> dict:
        client = self.require_client(selector)
        ep = self.conn.execute(
            "SELECT o.* FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
            (client["id"],),
        ).fetchone()

        def write():
            if revoke_only:
                self.conn.execute(
                    "UPDATE clients SET trust_status = 'revoked', connected = 0, updated_at = ? WHERE id = ?",
                    (utc_now_iso(), client["id"]),
                )
                self.conn.execute(
                    "DELETE FROM system_meta WHERE key = ?",
                    (self._ai_agent_credential_key(client["id"]),),
                )
                return {"entity": {"type": "client", "id": client["id"]}, "operation": "revoke"}
            refs = []
            if ep:
                refs = self.object_references(ep["name"])
            self._retire_client_owned_state(client["id"])
            self.conn.execute(
                "DELETE FROM system_meta WHERE key = ?",
                (self._ai_agent_credential_key(client["id"]),),
            )
            if ep and refs:
                _transitions.transition(
                    self.conn, "objects", ep["id"],
                    frm=str(ep["status"] or "").lower(),
                    frm_reason=ep["orphan_reason"], to="orphaned",
                    updates={"orphan_reason": "Client removed", "updated_at": utc_now_iso()},
                )
                self.conn.execute(
                    "UPDATE managed_endpoints SET client_id = NULL WHERE object_id = ?",
                    (ep["id"],),
                )
            elif ep:
                self.conn.execute("DELETE FROM endpoint_addresses WHERE endpoint_object_id = ?", (ep["id"],))
                self.conn.execute("DELETE FROM managed_endpoints WHERE object_id = ?", (ep["id"],))
                self.conn.execute("DELETE FROM objects WHERE id = ?", (ep["id"],))
            self.conn.execute("DELETE FROM clients WHERE id = ?", (client["id"],))
            return {"entity": {"type": "client", "id": client["id"]}, "operation": "remove"}

        return self._mutate(
            "system revoke client" if revoke_only else "unset client %s" % selector,
            "revoke" if revoke_only else "remove client",
            write,
        )

    def unset_managed_host(
        self, selector: str, *, confirm: Optional[bool] = None
    ) -> dict:
        """Canonical server-side Managed Host retirement with impact review."""
        client = self.get_client(selector)
        if client is None:
            raise ControlPlaneError(
                "ERROR:\nManaged Host '%s' was not found.\n\nNo changes were applied." % selector
            )
        ep = self.conn.execute(
            "SELECT o.* FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
            (client["id"],),
        ).fetchone()
        host_name = (ep["name"] if ep else None) or client["label"] or client["id"][:8]
        if ep:
            refs = self.object_references(ep["name"])
            if refs:
                raise ControlPlaneError(
                    "ERROR:\nManaged Host '%s' is still referenced.\n\nReferences:\n%s\n\n"
                    "Remove or change those references first.\n\nNo changes were applied."
                    % (host_name, "\n".join("  %s" % r["display"] for r in refs))
                )
        assert_unreferenced(self.conn, "managed_host", client["id"])
        if ep:
            assert_unreferenced(self.conn, "network_object", ep["id"])

        pubs = list(
            self.conn.execute(
                "SELECT name, public_port, released FROM published_services WHERE client_id = ? ORDER BY name",
                (client["id"],),
            )
        )
        ports = [
            int(r["public_port"])
            for r in self.conn.execute(
                "SELECT public_port FROM port_reservations WHERE client_id = ? AND released = 0 "
                "ORDER BY public_port",
                (client["id"],),
            )
        ]
        cleanup_preview: list[str] = []
        # Keep history visible for removal, but do not describe a released
        # publication as a second active endpoint after the port was reused.
        active_ports = set(ports)
        mentioned_ports: set[int] = set()
        live_pubs = [pub for pub in pubs if not int(pub["released"] or 0)]
        for pub in pubs:
            label = ("published service " if not int(pub["released"] or 0)
                     else "historical published service ")
            cleanup_preview.append(label + str(pub["name"]))
            port = pub["public_port"]
            if port is not None and int(port) in active_ports and int(port) not in mentioned_ports:
                cleanup_preview.append("port reservation %s" % port)
                mentioned_ports.add(int(port))
        for port in ports:
            if port not in mentioned_ports:
                cleanup_preview.append("port reservation %s" % port)
                mentioned_ports.add(port)
        if ep:
            cleanup_preview.append("managed endpoint inventory %s" % ep["name"])
        cleanup_preview.append("client trust/inventory %s" % (client["id"][:8],))

        def write():
            # Queueing and dependency changes may race the earlier impact preview.
            assert_unreferenced(self.conn, "managed_host", client["id"])
            if ep:
                assert_unreferenced(self.conn, "network_object", ep["id"])
            if ep and self.object_references(ep["name"]):
                raise ControlPlaneError("Managed Host is still referenced. No changes were applied.")
            self._retire_client_owned_state(client["id"])
            if ep:
                self.conn.execute(
                    "DELETE FROM endpoint_addresses WHERE endpoint_object_id = ?", (ep["id"],)
                )
                self.conn.execute("DELETE FROM managed_endpoints WHERE object_id = ?", (ep["id"],))
                self.conn.execute("DELETE FROM objects WHERE id = ?", (ep["id"],))
            self.conn.execute("DELETE FROM clients WHERE id = ?", (client["id"],))
            self.conn.execute("DELETE FROM system_meta WHERE key = ?", (self._ai_agent_credential_key(client["id"]),))
            retire_allocator()
            return {
                "entity": {"type": "managed-host", "id": client["id"], "name": host_name},
                "operation": "remove",
            }

        impact = {
            "kind": "managed-host-retire",
            "requires_confirmation": True,
            "access_broadened": False,
            "access_narrowed": False,
            "host": host_name,
            "warning": (
                "This will permanently remove Managed Host '%s' and owned server-side state."
                % host_name
            ),
            "cleanup": cleanup_preview,
            "before": "trust=%s connected=%s services=%s active_reservations=%s"
            % (
                client["trust_status"],
                "yes" if client["connected"] else "no",
                len(live_pubs),
                len(ports),
            ),
            "after": "Managed Host removed; published services deleted; port reservations released",
        }
        from drlink_runtime_policy import allocator_retirement
        with allocator_retirement(self.root, client["id"], ports) as retire_allocator:
            return self._mutate(
                "unset managed-host %s" % host_name,
                "retire managed host",
                write,
                impact=impact,
                confirm=confirm,
            )

    def set_client_label(self, selector: str, label: str) -> dict:
        client = self.require_client(selector)

        def write():
            self.conn.execute(
                "UPDATE clients SET label = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (label, utc_now_iso(), client["id"]),
            )
            ep = self.conn.execute(
                "SELECT o.id FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
                (client["id"],),
            ).fetchone()
            if ep and label and NAME_RE.fullmatch(label) and not self.get_object(label):
                self.conn.execute(
                    "UPDATE objects SET name = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (label, utc_now_iso(), ep["id"]),
                )
            return {"entity": {"type": "client", "id": client["id"]}, "operation": "label"}

        return self._mutate("set client %s label" % selector, "set label", write)

    def set_client_description(self, selector: str, text: str) -> dict:
        client = self.require_client(selector)

        def write():
            self.conn.execute(
                "UPDATE clients SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (text, utc_now_iso(), client["id"]),
            )
            return {"entity": {"type": "client", "id": client["id"]}, "operation": "description"}

        return self._mutate("set client %s description" % selector, "set description", write)

    def set_client_tag(self, selector: str, key: str, value: str) -> dict:
        client = self.require_client(selector)
        key = str(key or "").strip()
        if not TAG_KEY_RE.fullmatch(key):
            raise ControlPlaneError("invalid tag key")

        def write():
            self.conn.execute(
                "INSERT INTO client_tags(client_id, key, value) VALUES (?, ?, ?) "
                "ON CONFLICT(client_id, key) DO UPDATE SET value = excluded.value",
                (client["id"], key, value),
            )
            return {"entity": {"type": "client", "id": client["id"]}, "operation": "tag"}

        return self._mutate("set client tag", "set tag", write)

    def unset_client_tag(self, selector: str, key: str) -> dict:
        client = self.require_client(selector)

        def write():
            self.conn.execute(
                "DELETE FROM client_tags WHERE client_id = ? AND key = ?",
                (client["id"], key),
            )
            return {"entity": {"type": "client", "id": client["id"]}, "operation": "untag"}

        return self._mutate("unset client tag", "unset tag", write)

    # --- client groups ----------------------------------------------------
    def set_client_group(self, name: str, description: Optional[str] = None) -> dict:
        # Client Group names predate the v2.4 generic object namespace and
        # historically allow an alphanumeric first character. Preserve that
        # compatibility so valid v2.3 groups remain manageable after upgrade.
        import frp_client_registry as creg

        try:
            name = creg.validate_group_name(name)
        except ValueError as exc:
            raise ControlPlaneError(str(exc)) from exc

        def write():
            existing = self.conn.execute(
                "SELECT * FROM client_groups WHERE name = ? COLLATE NOCASE", (name,)
            ).fetchone()
            now = utc_now_iso()
            if existing:
                if description is not None:
                    self.conn.execute(
                        "UPDATE client_groups SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                        (description, now, existing["id"]),
                    )
                return {"entity": {"type": "client-group", "id": existing["id"], "name": name}, "operation": "update"}
            gid = _new_id("cgrp")
            self.conn.execute(
                "INSERT INTO client_groups(id, name, description, row_version, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)",
                (gid, name, description or "", now, now),
            )
            return {"entity": {"type": "client-group", "id": gid, "name": name}, "operation": "create"}

        return self._mutate("set client-group %s" % name, "create client group", write)

    def set_client_group_member(self, group: str, client_sel: str) -> dict:
        self.set_client_group(group)
        grp = self.conn.execute(
            "SELECT * FROM client_groups WHERE name = ? COLLATE NOCASE", (group,)
        ).fetchone()
        client = self.require_client(client_sel)

        def write():
            self.conn.execute(
                "INSERT OR IGNORE INTO client_group_members(group_id, client_id) VALUES (?, ?)",
                (grp["id"], client["id"]),
            )
            return {"entity": {"type": "client-group", "id": grp["id"], "name": group}, "operation": "add-member"}

        return self._mutate("set client-group member", "add client group member", write)

    def unset_client_group_member(self, group: str, client_sel: str) -> dict:
        grp = self.conn.execute(
            "SELECT * FROM client_groups WHERE name = ? COLLATE NOCASE", (group,)
        ).fetchone()
        if grp is None:
            raise ControlPlaneError("Client Group not found: %s" % group)
        client = self.require_client(client_sel)

        def write():
            self.conn.execute(
                "DELETE FROM client_group_members WHERE group_id = ? AND client_id = ?",
                (grp["id"], client["id"]),
            )
            return {"entity": {"type": "client-group", "id": grp["id"]}, "operation": "remove-member"}

        return self._mutate("unset client-group member", "remove client group member", write)

    def unset_client_group(self, name: str) -> dict:
        grp = self.conn.execute(
            "SELECT * FROM client_groups WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if grp is None:
            raise ControlPlaneError("Client Group not found: %s" % name)
        refs = self.conn.execute(
            "SELECT r.name FROM ai_rule_targets t JOIN ai_access_rules r ON r.id = t.rule_id "
            "WHERE t.target_kind = 'client-group' AND t.target_id = ?",
            (grp["id"],),
        ).fetchall()
        if refs:
            raise ControlPlaneError(
                "Cannot remove Client Group %s.\nReferenced by:\n%s\n\nNo changes were applied."
                % (name, "\n".join("  ai-access %s" % r["name"] for r in refs))
            )

        from drlink_references import assert_unreferenced
        assert_unreferenced(self.conn, "client_group", grp["id"])

        def write():
            assert_unreferenced(self.conn, "client_group", grp["id"])
            self.conn.execute("DELETE FROM client_group_members WHERE group_id = ?", (grp["id"],))
            self.conn.execute("DELETE FROM client_groups WHERE id = ?", (grp["id"],))
            return {"entity": {"type": "client-group", "id": grp["id"], "name": name}, "operation": "delete"}

        return self._mutate("unset client-group %s" % name, "delete client group", write)

    # --- published services / presets -------------------------------------
    def review_web_name(self, owner_id: str, name: str, hostname: Optional[str]):
        """Ask DNS about a name that is about to be given; None when the present name stays."""
        import drlink_web_names as web_names

        old = self.conn.execute(
            "SELECT id,publication_intent_json FROM published_services WHERE client_id=? AND name=? COLLATE NOCASE "
            "AND released=0 AND publication_mode='fqdn'", (owner_id, name)).fetchone()
        if old is not None:
            intent = json.loads(old["publication_intent_json"])
            if hostname is None or (hostname == "auto" and intent.get("hostname_intent") == "auto"):
                return None
        try:
            return web_names.review(self, owner_id, name, hostname, existing=old["id"] if old else None)
        except (OSError, ValueError) as exc:
            raise ControlPlaneError(str(exc)) from exc

    def reserve_pending_web_publication(
        self, client_sel: str, name: str, *, destination: str, service: str,
        enabled: bool, application: Optional[str] = None,
        hostname: Optional[str] = None, public_scheme: Optional[str] = None,
        tls_mode: Optional[str] = None, expected_version: Optional[dict] = None,
        expected_epoch: Optional[str] = None, assigned_hostname: Optional[str] = None,
        expected_selector: Optional[dict] = None,
        expected_prior_selector: Optional[dict] = None,
        origin_fields: Optional[dict] = None,
        origin_contract: bool = False,
        name_review=None,
    ) -> dict:
        """Publish by hostname, or change such a publication, in one transaction.

        ``name_review`` is what DNS said about the names this request may get
        (``drlink_web_names.review``). A caller that holds a lock asks before it
        takes the lock; otherwise it is asked here, before the transaction.
        A Port service is moved by ``drlink_web_publication.start_move`` instead.
        """
        from drlink_upgrade_reconcile import resolve_authoritative_remote_target
        from frp_server_config import load_config
        from frp_hostname import normalize_public_hostname, WEB_ORIGIN_FIELDS, normalize_web_origin_fields
        from frp_frontend import web_ingress_reserved_hosts
        import drlink_web_names as web_names

        name = _validate_name(name, "Remote Service name")
        if type(enabled) is not bool:
            raise ControlPlaneError("Remote Service enabled must be boolean")
        if any(value is not None and not isinstance(value, str)
               for value in (application, hostname, public_scheme, tls_mode, assigned_hostname)):
            raise ControlPlaneError("Web publication fields must be strings")
        if assigned_hostname is not None and (hostname != "auto" or expected_version is None or expected_epoch is None):
            raise ControlPlaneError("Restoring an automatic FQDN requires auto intent and reviewed publication version/epoch")
        if expected_selector is not None:
            from drlink_mgmt_sync import validate_pending_web_selector_review
            validate_pending_web_selector_review(expected_selector)
            if expected_version is None or expected_epoch is None:
                raise ControlPlaneError("FQDN selector review requires publication version and Server epoch")
        if expected_prior_selector is not None and (expected_version is None or expected_epoch is None):
            raise ControlPlaneError("Prior FQDN selector review requires publication version and Server epoch")
        owner_id = self.require_client(client_sel)["id"]
        receipt = {}
        if name_review is None and assigned_hostname is None:
            name_review = self.review_web_name(owner_id, name, hostname)

        def canonical(value):
            try:
                return normalize_public_hostname(value)
            except (TypeError, ValueError) as exc:
                raise ControlPlaneError(str(exc)) from exc

        def write():
            nonlocal receipt
            owner = self.conn.execute("SELECT * FROM clients WHERE id=?", (owner_id,)).fetchone()
            if owner is None or (owner["trust_status"] or "trusted") != "trusted" or str(owner["status"]).lower() in ("retired","removed","deleted"):
                raise ControlPlaneError("Managed Host is not eligible for publication")
            old = self.conn.execute(
                "SELECT * FROM published_services WHERE client_id=? AND name=? COLLATE NOCASE",
                (owner_id, name)).fetchone()
            if expected_epoch is not None:
                from drlink_mgmt_sync import _check_pending_web_epoch
                _check_pending_web_epoch(self, expected_epoch)
            if expected_version is not None:
                from drlink_mgmt_sync import _parse_expected_publication_version, _check_expected_publication_version
                _check_expected_publication_version(_parse_expected_publication_version(expected_version),
                    old if old is not None and not old["released"] else None)
            if old is not None and not old["released"] and old["publication_mode"] != "fqdn":
                raise ControlPlaneError(
                    "Remote Service %s already uses a Port. On the Server move it: set managed-host %s remote-service %s "
                    "move start hostname <FQDN|auto>" % (old["name"], owner["label"] or owner_id, old["name"]))
            if self.conn.execute("SELECT 1 FROM managed_remote_service_requests WHERE client_id=? "
                    "AND name=? COLLATE NOCASE AND status='PENDING'", (owner_id,name)).fetchone():
                raise ControlPlaneError("Pending managed request conflicts with FQDN reservation")
            if self.conn.execute("SELECT 1 FROM port_reservations WHERE released=0 AND "
                    "client_id=? AND service_name=? COLLATE NOCASE", (owner_id,name)).fetchone():
                raise ControlPlaneError("Pending FQDN conflicts with existing port reservation")
            if old is not None and old["released"]:
                # What a deleted Port service left behind does not hold its name. The new one has an
                # identity of its own, so a late repeat of the deletion does not match it.
                self.conn.execute("DELETE FROM published_services WHERE id=?", (old["id"],))
                old = None
            from drlink_mgmt_sync import assert_prior_pending_web_selector
            assert_prior_pending_web_selector(self,old,expected_prior_selector)
            prior = json.loads(old["publication_intent_json"]) if old else {}
            if old and not isinstance(prior, dict):
                raise ControlPlaneError("Invalid stored web publication intent")
            old_origin = {k:prior[k] for k in WEB_ORIGIN_FIELDS if k in prior}
            if (old_origin or origin_fields is not None) and origin_contract is not True:
                raise ControlPlaneError("Server requires reviewed origin intent capability; upgrade the Agent")
            target = resolve_authoritative_remote_target(self, destination=destination,
                owner_client_id=owner_id, service_name=service)
            sobj = target["service_object"]
            if expected_selector is not None:
                from drlink_mgmt_sync import pending_web_destination_review, pending_web_service_review
                actual_selector = {"service":pending_web_service_review(sobj),
                    "destination":pending_web_destination_review(self,owner_id,destination,resolved=target)}
                if actual_selector != expected_selector:
                    raise ControlPlaneError("PUBLICATION_CONFLICT: FQDN selector changed after review; no changes applied")
            from drlink_mgmt_sync import conflicting_remote_service_binding
            duplicate = conflicting_remote_service_binding(self, owner_id=owner_id, name=name,
                            destination=destination, service=service, service_object_id=sobj["id"], target=target)
            if duplicate:
                raise ControlPlaneError("Destination and Service binding already uses Remote Service %s" % duplicate)
            app = application if application is not None else prior.get("application", sobj["application"])
            if sobj["type"] != "tcp" or app not in ("http", "https"):
                raise ControlPlaneError("FQDN publication requires explicit HTTP/HTTPS ordinary TCP intent")
            scheme = public_scheme if public_scheme is not None else prior.get("public_scheme", app)
            if tls_mode is not None:
                tls = tls_mode
            elif old and scheme == prior.get("public_scheme"):
                tls = prior.get("tls_mode")
            else:
                tls = "server" if scheme == "https" else None
            if scheme not in ("http","https") or (scheme == "http" and tls is not None) or (
                    scheme == "https" and tls not in ("server","passthrough")) or (
                    tls == "passthrough" and app != "https"):
                raise ControlPlaneError("Invalid public scheme/TLS mode for origin application")
            # A plaintext frontend over a TLS origin is not implicitly selected.
            if (app == "https" and scheme == "http" and public_scheme != "http"
                    and not (prior.get("application") == "https" and prior.get("public_scheme") == "http")):
                raise ControlPlaneError("HTTPS origin requires explicit HTTP public scheme")
            if hostname == "none":
                raise ControlPlaneError("FQDN publication requires a hostname")
            cfg_path = Path(self.root or "/") / "etc/drlink/config.json"
            try:
                cfg = load_config(cfg_path)
                reserved = web_ingress_reserved_hosts(self,config=cfg)
            except Exception as exc:
                raise ControlPlaneError("Cannot validate Server publication domain/control identities") from exc
            def unavailable(candidate):
                return candidate in reserved or self.conn.execute(
                    "SELECT 1 FROM published_services WHERE public_hostname=? COLLATE NOCASE "
                    "AND released=0 AND id<>? LIMIT 1",
                    (candidate, old["id"] if old else "")).fetchone() is not None

            if assigned_hostname is not None:
                # Export/restore must retain the reviewed assignment, even if
                # the configured automatic publication domain has changed.
                # Never replace an unavailable assignment with a fresh one.
                assigned = canonical(assigned_hostname)
                own = {n["hostname"] for n in (web_names.names(self).get(old["id"] if old else "") or {}).get("previous", ())}
                if not assigned or assigned != assigned_hostname or (assigned not in own and unavailable(assigned)):
                    raise ControlPlaneError("Assigned automatic FQDN is invalid, reserved or already assigned")
                host_intent = "auto"
            elif old and (hostname is None or (hostname == "auto" and prior.get("hostname_intent") == "auto")):
                assigned, host_intent = old["public_hostname"], prior["hostname_intent"]
                if unavailable(assigned):
                    raise ControlPlaneError("Existing FQDN now conflicts with Server control identity")
            else:
                try:
                    assigned,host_intent=web_names.choose(self,owner_id,name,
                        config=cfg,hostname=hostname,existing=old["id"] if old else None,reviewed=name_review)
                except ValueError as exc:
                    raise ControlPlaneError(str(exc)) from exc
            try:
                origin = normalize_web_origin_fields({**old_origin,**(origin_fields or {})},
                    application=app,tls_mode=tls)
                if origin.get("origin_trust_ref") and origin.get("origin_trust_ref") != old_origin.get("origin_trust_ref"):
                    from drlink_mcp_tls import _read_reviewed_origin_trust, McpTlsError
                    try:
                        _read_reviewed_origin_trust(self.root,origin["origin_trust_ref"])
                    except McpTlsError as exc:
                        raise ValueError(str(exc)) from exc
            except (ValueError,TypeError) as exc:
                raise ControlPlaneError(str(exc)) from exc
            intent = {"application":app,"public_scheme":scheme,"tls_mode":tls,
                      "hostname_intent":host_intent,"desired_enabled":enabled,**origin}
            raw = json.dumps(intent, sort_keys=True, separators=(",",":"))
            sid = old["id"] if old else _new_id("svc")
            receipt = {"id":sid,"name":old["name"] if old else name,
                       "generation":int(old["row_version"]) if old else 1,"public_hostname":assigned,
                       "public_port":None,"publication_mode":"fqdn","state":"PENDING_INGRESS",**intent}
            if expected_epoch is not None:
                receipt["server_epoch"] = expected_epoch
            if name_review is not None and name_review.checked and assigned in name_review.verdicts:
                verdict = name_review.verdict(assigned)
                receipt["dns"] = {"state":verdict["state"],"detail":verdict["detail"],
                                  "advice":web_names.advice(verdict,cfg)}
            meta = self.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?", (sid,)).fetchone()
            if old and meta and old["publication_intent_json"] == raw and old["public_hostname"] == assigned and (
                old["target_host"],old["target_port"],old["target_mode"],meta["service_object_id"],
                meta["destination_name"],meta["destination_client_id"]) == (
                target["target_host"],target["target_port"],target["target_mode"],sobj["id"],
                destination,target.get("destination_client_id")):
                raise NoOpMutation("Pending web publication unchanged")
            now = utc_now_iso()
            if old:
                receipt["generation"] += 1
                if assigned != old["public_hostname"]:
                    from drlink_web_publication import publishing_enabled
                    web_names.replace(self,sid,old["public_hostname"],assigned,now=int(time.time()),
                                      keep=bool(prior.get("desired_enabled")) and publishing_enabled(self.root))
                    kept = web_names.names(self)[sid]["previous"]
                    if kept:
                        receipt["previous_hostname"] = kept[0]["hostname"]
                self.conn.execute("UPDATE published_services SET target_host=?,target_port=?,target_mode=?,"
                    "public_hostname=?,publication_intent_json=?,row_version=row_version+1,updated_at=? WHERE id=?",
                    (target["target_host"],target["target_port"],target["target_mode"],assigned,raw,now,sid))
            else:
                from drlink_runtime_policy import service_sharing_connection_name
                other = service_sharing_connection_name(self, owner_id, name)
                if other:
                    raise ControlPlaneError(
                        "The names %s and %s are too alike: both Remote Services would use the same connection name. "
                        "Choose another name" % (name, other))
                self.conn.execute("INSERT INTO published_services(id,client_id,name,service_type,target_mode,"
                    "target_host,target_port,public_hostname,enabled,released,publication_mode,publication_intent_json,"
                    "created_at,updated_at) VALUES(?,?,?,'tcp',?,?,?,?,0,0,'fqdn',?,?,?)",
                    (sid,owner_id,name,target["target_mode"],target["target_host"],target["target_port"],assigned,raw,now,now))
            self.conn.execute("INSERT OR REPLACE INTO remote_service_meta(service_id,status,pool_class,service_object_id,"
                "destination_name,destination_client_id,pending_allocation,delete_pending,reason,runtime_verified) "
                "VALUES(?,'DEGRADED','normal',?,?,?,1,0,'Shared web ingress not qualified.',0)",
                (sid,sobj["id"],destination,target.get("destination_client_id")))
            return {"entity":{"type":"published-service","id":sid,"name":name},"operation":"reserve-fqdn",
                    "after":"Hostname %s; no public port" % assigned}
        try:
            self._mutate("reserve pending web publication %s" % name, "reserve pending web publication", write)
        except NoOpMutation:
            return receipt
        return receipt

    def cancel_pending_web_publication(self, client_id: str, name: str, *, expected_version: dict,
                                       expected_epoch: str, expected_prior_selector: Optional[dict] = None,
                                       origin_contract: bool = False) -> dict:
        """Remove a service that is published by hostname, under mandatory publication CAS."""
        from drlink_mgmt_sync import _parse_expected_publication_version, _check_expected_publication_version
        from drlink_v24 import validate_public_name
        name = validate_public_name(name, "Remote Service name")
        expected = _parse_expected_publication_version(expected_version)
        if expected["id"] is None:
            raise ControlPlaneError("Cancellation requires an observed pending publication identity")
        result = {"state":"CANCELLED","id":expected["id"],"name":name}

        def write():
            from drlink_mgmt_sync import _require_managed_host, _check_pending_web_epoch
            _require_managed_host(self, client_id)
            _check_pending_web_epoch(self, expected_epoch)
            row = self.conn.execute("SELECT * FROM published_services WHERE client_id=? "
                "AND name=? COLLATE NOCASE AND released=0", (client_id,name)).fetchone()
            _check_expected_publication_version(expected, row)
            if row["publication_mode"] != "fqdn" or row["enabled"] or row["public_port"] is not None:
                raise ControlPlaneError("Only a service published by hostname can be removed this way")
            from frp_hostname import WEB_ORIGIN_FIELDS
            prior=json.loads(row["publication_intent_json"])
            if any(k in prior for k in WEB_ORIGIN_FIELDS) and origin_contract is not True:
                raise ControlPlaneError("Server requires reviewed origin intent capability; upgrade the Agent")
            from drlink_mgmt_sync import assert_prior_pending_web_selector
            assert_prior_pending_web_selector(self,row,expected_prior_selector)
            if self.conn.execute("SELECT 1 FROM port_reservations WHERE released=0 AND "
                    "(service_id=? OR (client_id=? AND service_name=? COLLATE NOCASE))",
                    (row["id"],client_id,row["name"])).fetchone():
                raise ControlPlaneError("Pending FQDN has an unexpected port reservation")
            self.conn.execute("DELETE FROM published_services WHERE id=?", (row["id"],))
            from drlink_web_names import forget
            forget(self.conn, row["id"])
            return {"entity":{"type":"published-service","id":row["id"],"name":row["name"]},
                    "operation":"cancel-fqdn","after":"Hostname publication removed"}
        self._mutate("cancel pending web publication %s" % name, "cancel pending web publication", write)
        return result

    def set_published_service(
        self,
        client_sel: str,
        name: str,
        *,
        service_type: Optional[str] = None,
        target_mode: Optional[str] = None,
        target_host: Optional[str] = None,
        target_port: Optional[int] = None,
        enabled: Optional[bool] = None,
        public_port: Optional[int] = None,
        public_hostname: Optional[str] = None,
        from_preset: Optional[str] = None,
    ) -> dict:
        client = self.require_client(client_sel)
        name = str(name or "").strip()
        if not name:
            raise ControlPlaneError("Published Service name is required")

        def write():
            existing = self.conn.execute(
                "SELECT * FROM published_services WHERE client_id = ? AND name = ?",
                (client["id"], name),
            ).fetchone()
            if self.conn.execute(
                    "SELECT 1 FROM published_services WHERE client_id=? AND name=? COLLATE NOCASE "
                    "AND publication_mode='fqdn'", (client["id"], name)).fetchone():
                raise ControlPlaneError("Pending FQDN publication cannot use the legacy port setter")
            now = utc_now_iso()
            stype = (service_type or (existing["service_type"] if existing else "tcp")).lower()
            if stype not in ("ssh", "http", "https", "tcp"):
                raise ControlPlaneError("type must be ssh, http, https, or tcp")
            mode = (target_mode or (existing["target_mode"] if existing else "self")).lower()
            if mode not in ("self", "routed"):
                raise ControlPlaneError("target-mode must be self or routed")
            host = target_host if target_host is not None else (existing["target_host"] if existing else ("127.0.0.1" if mode == "self" else ""))
            port = int(target_port if target_port is not None else (existing["target_port"] if existing else (22 if stype == "ssh" else 443)))
            if mode == "self" and not host:
                host = "127.0.0.1"
            if mode == "routed" and not host:
                raise ControlPlaneError("ROUTED Published Service requires target-host")
            en = existing["enabled"] if existing and enabled is None else (1 if enabled else 0 if enabled is not None else 1)
            preset = from_preset or (existing["preset_name"] if existing else None)
            rport = public_port if public_port is not None else (existing["public_port"] if existing else None)
            from frp_hostname import normalize_public_hostname_change
            try:
                hostname = normalize_public_hostname_change(
                    existing["public_hostname"] if existing else None,
                    public_hostname,
                )
            except ValueError as exc:
                raise ControlPlaneError(str(exc)) from exc
            # Revalidate reserved/control collisions for new or changed input.
            # Unchanged legacy stored values are grandfathered so an unrelated
            # edit cannot make an otherwise recoverable row unusable.
            if hostname and (existing is None or existing["public_hostname"] != hostname):
                from frp_frontend import web_ingress_reserved_hosts
                from frp_server_config import load_config
                config_path = Path(self.root or "/") / "etc/drlink/config.json"
                try:
                    config = load_config(config_path) if config_path.is_file() else {}
                    reserved = web_ingress_reserved_hosts(self, config=config, include_legacy_routes=False)
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    raise ControlPlaneError("Cannot validate Remote Service hostname authority inventory") from exc
                if hostname in reserved:
                    raise ControlPlaneError(
                        "Public hostname %s is reserved for a server control endpoint or external ingress endpoint" % hostname
                    )
            if hostname:
                conflict = self.conn.execute(
                    "SELECT name FROM published_services WHERE public_hostname=? COLLATE NOCASE "
                    "AND released=0 AND id<>? LIMIT 1",
                    (hostname, existing["id"] if existing else ""),
                ).fetchone()
                if conflict:
                    raise ControlPlaneError(
                        "Public hostname %s is already assigned to another Remote Service" % hostname
                    )
            if rport is None:
                rport = self._allocate_port(client["id"], name)
            if existing:
                if existing["public_port"] != rport:
                    from drlink_web_publication import assert_not_moving
                    assert_not_moving(self,owner_id=client["id"],publication_id=existing["id"])
                unchanged = (
                    existing["service_type"] == stype
                    and existing["target_mode"] == mode
                    and existing["target_host"] == host
                    and int(existing["target_port"]) == port
                    and int(existing["public_port"] or 0) == int(rport)
                    and existing["public_hostname"] == hostname
                    and int(existing["enabled"]) == int(bool(en))
                    and int(existing["released"]) == 0
                )
                if not unchanged:
                    self.conn.execute(
                        "UPDATE published_services SET service_type = ?, target_mode = ?, target_host = ?, "
                        "target_port = ?, public_port = ?, public_hostname = ?, enabled = ?, released = 0, row_version = row_version + 1, "
                        "updated_at = ? WHERE id = ?",
                        (stype, mode, host, port, rport, hostname, int(bool(en)), now, existing["id"]),
                    )
                sid = existing["id"]
            else:
                sid = _new_id("svc")
                self.conn.execute(
                    "INSERT INTO published_services(id, client_id, name, service_type, target_mode, target_host, "
                    "target_port, public_port, public_hostname, enabled, released, preset_name, row_version, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, ?)",
                    (sid, client["id"], name, stype, mode, host, port, rport, hostname, int(bool(en)), preset, now, now),
                )
            # Enrollment and signed reconciliation share this authoritative
            # setter. Retire obsolete claims for this exact publication when
            # its endpoint moves, and heal claims left by older installations.
            # Never free a slot still used by any live publication.
            self.conn.execute(
                "UPDATE port_reservations SET released=1 "
                "WHERE client_id=? AND service_id=? AND released=0 "
                "AND public_port<>? AND NOT EXISTS ("
                "SELECT 1 FROM published_services owner "
                "WHERE owner.public_port=port_reservations.public_port "
                "AND owner.released=0)",
                (client["id"], sid, rport),
            )
            return {"entity": {"type": "published-service", "id": sid, "name": name}, "operation": "set"}

        result = self._mutate("set published-service %s" % name, "set published service", write)
        return result

    def _allocate_port(self, client_id: str, service_name: str) -> int:
        used = {r[0] for r in self.conn.execute("SELECT public_port FROM port_reservations WHERE released = 0")}
        used |= {r[0] for r in self.conn.execute("SELECT public_port FROM published_services WHERE public_port IS NOT NULL AND released = 0")}
        for port in range(6000, 6099):
            if port not in used:
                reserve_public_port(self.conn, port, client_id, "", service_name)
                return port
        raise ControlPlaneError("no public ports remaining")

    def unset_published_service(self, client_sel: str, name: str, *, release: bool = True) -> dict:
        client = self.require_client(client_sel)

        def write():
            existing = self.conn.execute(
                "SELECT * FROM published_services WHERE client_id = ? AND name = ?",
                (client["id"], name),
            ).fetchone()
            if existing is None:
                raise ControlPlaneError("Published Service not found: %s" % name)
            if existing["publication_mode"] == "fqdn":
                raise ControlPlaneError("Pending FQDN publication requires explicit web lifecycle handling")
            if release:
                from drlink_web_publication import assert_not_moving
                assert_not_moving(self,owner_id=client["id"],publication_id=existing["id"])
                if existing["public_port"]:
                    self.conn.execute(
                        "UPDATE port_reservations SET released = 1 WHERE public_port = ?",
                        (existing["public_port"],),
                    )
                self.conn.execute("DELETE FROM published_services WHERE id = ?", (existing["id"],))
            else:
                self.conn.execute(
                    "UPDATE published_services SET enabled = 0, updated_at = ? WHERE id = ?",
                    (utc_now_iso(), existing["id"]),
                )
            return {"entity": {"type": "published-service", "id": existing["id"], "name": name}, "operation": "unset"}

        result = self._mutate("unset published-service %s" % name, "unset published service", write)
        return result

    def set_published_service_enabled(self, client_sel: str, name: str, enabled: bool) -> dict:
        return self.set_published_service(client_sel, name, enabled=enabled)

    def format_published_service(self, client_or_endpoint: str, service: str) -> str:
        client = self.get_client(client_or_endpoint)
        if client is None:
            obj = self.get_object(client_or_endpoint)
            if obj and obj["type"] == "managed_endpoint":
                ep = self.conn.execute(
                    "SELECT client_id FROM managed_endpoints WHERE object_id = ?", (obj["id"],)
                ).fetchone()
                if ep and ep["client_id"]:
                    client = self.conn.execute("SELECT * FROM clients WHERE id = ?", (ep["client_id"],)).fetchone()
        if client is None:
            raise ControlPlaneError("client not found: %s" % client_or_endpoint)
        svc = self.conn.execute(
            "SELECT * FROM published_services WHERE client_id = ? AND name = ?",
            (client["id"], service),
        ).fetchone()
        if svc is None:
            raise ControlPlaneError("Published Service not found: %s" % service)
        ep = self.conn.execute(
            "SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
            (client["id"],),
        ).fetchone()
        endpoint_name = ep["name"] if ep else (client["label"] or client["id"][:8])
        mode = str(svc["target_mode"]).upper()
        lines = [
            "Published Service: %s" % svc["name"],
            "Client           : %s" % (client["label"] or endpoint_name),
            "Type             : %s" % str(svc["service_type"]).upper(),
            "Target Mode      : %s" % mode,
        ]
        if mode == "SELF":
            lines.append("Local Target     : %s:%s" % (svc["target_host"], svc["target_port"]))
            lines.append("Effective Target : %s" % endpoint_name)
        else:
            lines.append("Target           : %s:%s" % (svc["target_host"], svc["target_port"]))
            lines.append("Via              : %s" % endpoint_name)
        lines.append("Public Port      : %s" % (svc["public_port"] or "-"))
        lines.append("Public Hostname  : %s" % (svc["public_hostname"] or "-"))
        if "publication_mode" in svc.keys() and svc["publication_mode"] == "fqdn":
            intent = json.loads(svc["publication_intent_json"])
            lines.extend([
                "Publication      : FQDN (reservation)",
                "Application      : %s" % intent["application"],
                "Public Scheme    : %s" % intent["public_scheme"],
                "TLS Mode         : %s" % (intent["tls_mode"] or "-"),
                "Desired State    : %s" % ("Enabled" if intent["desired_enabled"] else "Disabled"),
                "Status           : %s" % __import__("drlink_web_publication").status(self).get(
                    svc["id"], ("PENDING_INGRESS", ""))[0],
            ])
        else:
            lines.append("Status           : %s" % ("Enabled" if svc["enabled"] else "Disabled"))
        return "\n".join(lines) + "\n"

    def set_service_preset(self, name: str, **fields) -> dict:
        name = _validate_name(name, "Service Preset name")

        def write():
            existing = self.conn.execute(
                "SELECT * FROM service_presets WHERE name = ? COLLATE NOCASE", (name,)
            ).fetchone()
            now = utc_now_iso()
            stype = fields.get("service_type") or fields.get("type")
            mode = fields.get("target_mode")
            port = fields.get("target_port")
            desc = fields.get("description")
            if existing:
                self.conn.execute(
                    "UPDATE service_presets SET service_type = COALESCE(?, service_type), "
                    "target_mode = COALESCE(?, target_mode), target_port = COALESCE(?, target_port), "
                    "description = COALESCE(?, description), row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (stype, mode, port, desc, now, existing["id"]),
                )
                return {"entity": {"type": "service-preset", "id": existing["id"], "name": name}, "operation": "update"}
            pid = _new_id("prst")
            self.conn.execute(
                "INSERT INTO service_presets(id, name, service_type, target_mode, target_port, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (pid, name, stype, mode, port, desc or "", now, now),
            )
            return {"entity": {"type": "service-preset", "id": pid, "name": name}, "operation": "create"}

        return self._mutate("set service-preset %s" % name, "set service preset", write)

    def unset_service_preset(self, name: str) -> dict:
        existing = self.conn.execute(
            "SELECT * FROM service_presets WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if existing is None:
            raise ControlPlaneError("Service Preset not found: %s" % name)

        def write():
            self.conn.execute("DELETE FROM service_presets WHERE id = ?", (existing["id"],))
            return {"entity": {"type": "service-preset", "id": existing["id"], "name": name}, "operation": "delete"}

        return self._mutate("unset service-preset %s" % name, "delete service preset", write)

    def apply_preset_to_new_service(self, client_sel: str, service_name: str, preset_name: str) -> dict:
        preset = self.conn.execute(
            "SELECT * FROM service_presets WHERE name = ? COLLATE NOCASE", (preset_name,)
        ).fetchone()
        if preset is None:
            raise ControlPlaneError("Service Preset not found: %s" % preset_name)
        return self.set_published_service(
            client_sel,
            service_name,
            service_type=preset["service_type"],
            target_mode=preset["target_mode"],
            target_port=preset["target_port"],
            from_preset=preset["name"],
        )

    # --- network policy ---------------------------------------------------
    def _get_rule(self, plane: str, name: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM policy_rules WHERE plane = ? AND name = ? COLLATE NOCASE",
            (plane, name),
        ).fetchone()

    def _bottom_position(self, plane: str) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(MAX(position), 0) FROM policy_rules WHERE plane = ?",
            (plane,),
        ).fetchone()
        current = int(row[0] or 0)
        return current + POSITION_STEP if current else POSITION_STEP

    def set_rule(self, plane: str, name: str) -> dict:
        if plane not in PLANES:
            raise ControlPlaneError("unknown plane")
        name = _validate_name(name, "Rule name")

        def write():
            existing = self._get_rule(plane, name)
            if existing:
                return {"entity": {"type": "%s-access" % plane, "id": existing["id"], "name": name}, "operation": "exists"}
            rid = _new_id("rul")
            now = utc_now_iso()
            pos = self._bottom_position(plane)
            self.conn.execute(
                "INSERT INTO policy_rules(id, plane, name, position, action, enabled, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, 'allow', 0, '', 1, ?, ?)",
                (rid, plane, name, pos, now, now),
            )
            return {"entity": {"type": "%s-access" % plane, "id": rid, "name": name}, "operation": "create"}

        return self._mutate("set %s-access %s" % ("remote" if plane == "remote" else "internet", name), "create rule", write)

    def _require_rule(self, plane: str, name: str) -> sqlite3.Row:
        row = self._get_rule(plane, name)
        if row is None:
            raise ControlPlaneError("Rule not found: %s" % name)
        return row

    def _assign_rule_ref(self, plane: str, name: str, field: str, token: str) -> dict:
        rule = self._require_rule(plane, name)
        kind, ref = self.resolve_ref(token)
        if kind == "object":
            if not self.object_type_valid_for(ref, plane, field):
                raise ControlPlaneError(
                    "Object type is not valid for %s Access %s.\nNo changes were applied."
                    % ("Remote" if plane == "remote" else "Internet", field.title())
                )
        else:
            ok, bad = self.group_valid_for(ref, plane, field)
            if not ok:
                raise ControlPlaneError(
                    "Object Group is not valid for %s Access %s.\n\nInvalid member:\n  %s\n\nNo changes were applied."
                    % ("Remote" if plane == "remote" else "Internet", field.title(), bad)
                )
        table = "rule_sources" if field == "source" else "rule_destinations"

        def write():
            self.conn.execute(
                "INSERT OR IGNORE INTO %s(rule_id, ref_kind, ref_id) VALUES (?, ?, ?)" % table,
                (rule["id"], kind, ref["id"]),
            )
            self.conn.execute(
                "UPDATE policy_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), rule["id"]),
            )
            return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "set-%s" % field}

        return self._mutate("set %s-access %s %s %s" % (plane, name, field, token), "set rule %s" % field, write)

    def set_rule_source(self, plane: str, name: str, token: str) -> dict:
        self.set_rule(plane, name)
        return self._assign_rule_ref(plane, name, "source", token)

    def set_rule_destination(self, plane: str, name: str, token: str) -> dict:
        self.set_rule(plane, name)
        return self._assign_rule_ref(plane, name, "destination", token)

    def set_rule_service(self, plane: str, name: str, protocol: str, port: int) -> dict:
        self.set_rule(plane, name)
        rule = self._require_rule(plane, name)
        proto = str(protocol or "").strip().lower()
        if proto in ("https",):
            proto = "tcp"
            port = int(port or 443)
        elif proto in ("http",):
            proto = "tcp"
            port = int(port or 80)
        elif proto not in ("tcp", "udp"):
            raise ControlPlaneError("protocol must be tcp or udp (http/https accepted)")
        port = int(port)

        def write():
            self.conn.execute(
                "INSERT OR IGNORE INTO rule_services(rule_id, protocol, port) VALUES (?, ?, ?)",
                (rule["id"], proto, port),
            )
            self.conn.execute(
                "UPDATE policy_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), rule["id"]),
            )
            return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "set-service"}

        return self._mutate("set %s-access service" % plane, "set rule service", write)

    def set_rule_action(self, plane: str, name: str, action: str) -> dict:
        self.set_rule(plane, name)
        rule = self._require_rule(plane, name)
        action = str(action or "").strip().lower()
        if action not in ("allow", "deny"):
            raise ControlPlaneError("action must be allow or deny")

        def write():
            self.conn.execute(
                "UPDATE policy_rules SET action = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (action, utc_now_iso(), rule["id"]),
            )
            return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "action"}

        return self._mutate("set %s-access action" % plane, "set action", write)

    def set_rule_description(self, plane: str, name: str, text: str) -> dict:
        self.set_rule(plane, name)
        rule = self._require_rule(plane, name)

        def write():
            self.conn.execute(
                "UPDATE policy_rules SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (text, utc_now_iso(), rule["id"]),
            )
            return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "description"}

        return self._mutate("set %s-access description" % plane, "set description", write)

    def set_rule_expires(self, plane: str, name: str, token: str) -> dict:
        """Set (24h / RFC3339 offset) or clear (never) the optional Rule expiry.

        WHITELIST allow Rules only. A relative duration is resolved once, here, to a
        UTC absolute time; nothing else about the Rule changes.
        """
        rule = self._require_rule(plane, name)
        expires_at = _rule_expiry.parse_expires(token)  # ValueError -> nothing changes
        import drlink_v24 as v24

        if expires_at is not None:
            if str(rule["action"]).lower() not in ("allow", "match"):
                raise ControlPlaneError(
                    "Only an allow Rule can expire. Use 'expires never' or change the action first."
                )
            if str(v24.get_access_policy(self, plane).get("mode") or "").lower() == "blacklist":
                raise ControlPlaneError("A Rule in a BLACKLIST policy cannot expire.")

        def write():
            self.conn.execute(
                "UPDATE policy_rules SET expires_at = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (expires_at, utc_now_iso(), rule["id"]),
            )
            return {
                "entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name},
                "operation": "expires",
                "before": _rule_expiry.row_expires_at(rule) or "permanent",
                "after": expires_at or "permanent",
            }

        return self._mutate("set %s-access expires" % plane, "set rule expiry", write)

    def set_rule_enabled(
        self, plane: str, name: str, enabled: bool, *, confirm: Optional[bool] = None
    ) -> dict:
        rule = self._require_rule(plane, name)

        def write():
            self.conn.execute(
                "UPDATE policy_rules SET enabled = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (1 if enabled else 0, utc_now_iso(), rule["id"]),
            )
            return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "enable" if enabled else "disable"}

        impact = None
        if not enabled and bool(rule["enabled"]):
            import drlink_v24 as v24

            impact = v24.last_enabled_rule_mutation_impact(
                self, plane, name, disabling=True
            )

        return self._mutate(
            "set %s-access enabled" % plane,
            "enable/disable rule",
            write,
            impact=impact,
            confirm=confirm,
        )

    def move_rule(self, plane: str, name: str, *, before: Optional[str] = None, after: Optional[str] = None) -> dict:
        rule = self._require_rule(plane, name)
        other_name = before or after
        other = self._require_rule(plane, other_name)

        def write():
            rules = list(
                self.conn.execute(
                    "SELECT id, position FROM policy_rules WHERE plane = ? ORDER BY position, name",
                    (plane,),
                )
            )
            ids = [r["id"] for r in rules]
            ids.remove(rule["id"])
            idx = ids.index(other["id"])
            if before:
                ids.insert(idx, rule["id"])
            else:
                ids.insert(idx + 1, rule["id"])
            for i, rid in enumerate(ids, start=1):
                self.conn.execute(
                    "UPDATE policy_rules SET position = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (i * POSITION_STEP, utc_now_iso(), rid),
                )
            return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "move"}

        return self._mutate("set %s-access order" % plane, "move rule", write)

    def unset_rule(
        self, plane: str, name: str, *, confirm: Optional[bool] = None
    ) -> dict:
        rule = self._require_rule(plane, name)

        def write():
            self.conn.execute("DELETE FROM rule_sources WHERE rule_id = ?", (rule["id"],))
            self.conn.execute("DELETE FROM rule_destinations WHERE rule_id = ?", (rule["id"],))
            self.conn.execute("DELETE FROM rule_services WHERE rule_id = ?", (rule["id"],))
            self.conn.execute("DELETE FROM rule_service_refs WHERE rule_id = ?", (rule["id"],))
            self.conn.execute("DELETE FROM policy_rules WHERE id = ?", (rule["id"],))
            return {"entity": {"type": "%s-access" % plane, "id": rule["id"], "name": name}, "operation": "delete"}

        impact = None
        if bool(rule["enabled"]):
            import drlink_v24 as v24

            impact = v24.last_enabled_rule_mutation_impact(
                self, plane, name, disabling=False
            )

        return self._mutate(
            "unset %s-access %s" % (plane, name),
            "delete rule",
            write,
            impact=impact,
            confirm=confirm,
        )

    def list_rules(self, plane: str) -> list[dict]:
        out = []
        for row in self.conn.execute(
            "SELECT * FROM policy_rules WHERE plane = ? ORDER BY position, name", (plane,)
        ):
            out.append(self._rule_view(row))
        return out

    def _rule_view(self, row: sqlite3.Row) -> dict:
        sources = []
        for s in self.conn.execute("SELECT ref_kind, ref_id FROM rule_sources WHERE rule_id = ?", (row["id"],)):
            sources.append(self._ref_name(s["ref_kind"], s["ref_id"]))
        dests = []
        for s in self.conn.execute("SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id = ?", (row["id"],)):
            dests.append(self._ref_name(s["ref_kind"], s["ref_id"]))
        services = [
            "%s/%s" % (s["protocol"], s["port"])
            for s in self.conn.execute("SELECT protocol, port FROM rule_services WHERE rule_id = ?", (row["id"],))
        ]
        return {
            "id": row["id"],
            "name": row["name"],
            "plane": row["plane"],
            "position": row["position"],
            "display_position": display_position(row["position"]),
            "action": row["action"],
            "enabled": bool(row["enabled"]),
            "description": row["description"],
            "sources": sources,
            "destinations": dests,
            "services": services,
            "row_version": row["row_version"],
            "expires_at": _rule_expiry.row_expires_at(row),
        }

    def _ref_name(self, kind: str, ref_id: str) -> str:
        if kind == "object":
            row = self.conn.execute("SELECT name FROM objects WHERE id = ?", (ref_id,)).fetchone()
            return row["name"] if row else ref_id
        row = self.conn.execute("SELECT name FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
        return row["name"] if row else ref_id

    def format_rulebase(self, plane: str) -> str:
        title = "Remote Access" if plane == "remote" else "Internet Access"
        lines = [
            title,
            "=" * len(title),
            "",
            "%-4s %-18s %-14s %-14s %-12s %-8s %s"
            % ("#", "NAME", "SOURCE", "DESTINATION", "SERVICE", "ACTION", "STATUS"),
        ]
        for rule in self.list_rules(plane):
            src = ",".join(rule["sources"]) or "-"
            dst = ",".join(rule["destinations"]) or "-"
            svc = ",".join(rule["services"]) or "-"
            lines.append(
                "%-4s %-18s %-14s %-14s %-12s %-8s %s"
                % (
                    rule["display_position"],
                    rule["name"][:18],
                    src[:14],
                    dst[:14],
                    svc[:12],
                    rule["action"].upper(),
                    "enabled" if rule["enabled"] else "disabled",
                )
            )
        lines.append("")
        lines.append("%-4s %-18s %-14s %-14s %-12s %-8s" % ("", "Implicit Default", "", "", "", "DENY"))
        return "\n".join(lines) + "\n"

    def shadow_analysis(self, plane: str) -> list[dict]:
        rules = [r for r in self.list_rules(plane) if r["enabled"]]
        findings = []
        for i, later in enumerate(rules):
            for earlier in rules[:i]:
                if self._rule_covers(earlier, later):
                    findings.append(
                        {
                            "shadowed": later["name"],
                            "by": earlier["name"],
                            "earlier_pos": earlier["display_position"],
                            "later_pos": later["display_position"],
                            "effective": earlier["action"].upper(),
                            "partial": not self._rule_equal_selectors(earlier, later),
                        }
                    )
                    break
        return findings

    def _rule_equal_selectors(self, a: dict, b: dict) -> bool:
        return set(a["sources"]) == set(b["sources"]) and set(a["destinations"]) == set(b["destinations"]) and set(a["services"]) == set(b["services"])

    def _rule_covers(self, earlier: dict, later: dict) -> bool:
        # Conservative: same-or-superset selectors in all dimensions.
        return (
            self._selector_covers(earlier["sources"], later["sources"])
            and self._selector_covers(earlier["destinations"], later["destinations"])
            and self._selector_covers(earlier["services"], later["services"])
        )

    def _selector_covers(self, earlier: list[str], later: list[str]) -> bool:
        if not later:
            return True
        if not earlier:
            return False
        return set(later).issubset(set(earlier)) or bool(set(earlier) & set(later))

    def format_shadow(self, plane: str) -> str:
        findings = self.shadow_analysis(plane)
        if not findings:
            return "No shadowed rules.\n"
        lines = []
        for item in findings:
            kind = "partially shadowed" if item["partial"] else "shadowed"
            lines.append(
                "Rule #%s %s is %s by #%s %s."
                % (item["later_pos"], item["shadowed"], kind, item["earlier_pos"], item["by"])
            )
            lines.append("Traffic matches #%s first." % item["earlier_pos"])
            lines.append("Effective action: %s" % item["effective"])
            lines.append("")
        return "\n".join(lines)

    def format_rule_impact(self, plane: str, name: str) -> str:
        rule = self._rule_view(self._require_rule(plane, name))
        shadows = [s for s in self.shadow_analysis(plane) if s["shadowed"] == name or s["by"] == name]
        lines = [
            "%s Access Rule: %s" % ("Remote" if plane == "remote" else "Internet", rule["name"]),
            "Position : #%s" % rule["display_position"],
            "Action   : %s" % rule["action"].upper(),
            "Enabled  : %s" % ("yes" if rule["enabled"] else "no"),
            *(
                ["Expires  : %s" % _rule_expiry.format_expiry(rule["expires_at"]),
                 "           %s" % _rule_expiry.DISCLOSURE]
                if rule.get("expires_at")
                else []
            ),
            "Source   : %s" % (", ".join(rule["sources"]) or "-"),
            "Dest     : %s" % (", ".join(rule["destinations"]) or "-"),
            "Service  : %s" % (", ".join(rule["services"]) or "-"),
            "",
        ]
        if shadows:
            lines.append("Shadow analysis")
            lines.append("---------------")
            lines.append(self.format_shadow(plane).rstrip())
        else:
            lines.append("Shadow analysis: none")
        return "\n".join(lines) + "\n"

    def completion_candidates(self, plane: str, field: str) -> list[str]:
        out = []
        for obj in self.conn.execute("SELECT * FROM objects ORDER BY name"):
            if self.object_type_valid_for(obj, plane, field):
                out.append(obj["name"])
        for grp in self.conn.execute("SELECT * FROM object_groups ORDER BY name"):
            ok, _bad = self.group_valid_for(grp, plane, field)
            if ok:
                out.append(grp["name"])
        return out

    # --- evaluation -------------------------------------------------------
    def _object_matches_ip(self, obj: sqlite3.Row, ip: str, *, role: str, known: Optional[dict] = None) -> bool:
        """``known`` holds the values of every object, for a caller that looks at all of them."""
        if obj["type"] == "managed_endpoint":
            # Managed Host participates as a Network Object for source and destination
            # where the context matrix allows it (Internet Access source; Remote Access both).
            for addr in known["addresses"].get(obj["id"], ()) if known is not None else self.conn.execute(
                "SELECT address, scope, active FROM endpoint_addresses WHERE endpoint_object_id = ?",
                (obj["id"],),
            ):
                if not addr["active"] or addr["scope"] in ("loopback", "link-local", "special"):
                    continue
                if addr["address"] == ip:
                    return True
            return False
        for val in self._object_values(obj["id"]) if known is None else known["values"].get(obj["id"], ()):
            if obj["type"] == "host" and val == ip:
                return True
            if obj["type"] == "network":
                try:
                    if ipaddress.ip_address(ip) in ipaddress.ip_network(val, strict=False):
                        return True
                except ValueError:
                    continue
            if obj["type"] == "fqdn" and val.lower() == str(ip).lower():
                return True
        return False

    def _object_matches_host(self, obj: sqlite3.Row, host: str, known: Optional[dict] = None) -> bool:
        if obj["type"] not in ("fqdn", "host", "network"):
            return False
        host_n = str(host).rstrip(".").lower()
        values = self._object_values(obj["id"]) if known is None else known["values"].get(obj["id"], ())
        if obj["type"] == "fqdn":
            return any(v.lower() == host_n for v in values)
        if obj["type"] == "host":
            return any(v == host for v in values)
        if obj["type"] == "network":
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                return False
            return any(ip in ipaddress.ip_network(v, strict=False) for v in values)
        return False

    def _object_matches_internet_destination(
        self,
        obj: sqlite3.Row,
        host: str,
        *,
        is_ip_literal: bool,
        candidate_ip: Optional[str] = None,
    ) -> bool:
        """Match an Internet Access destination selector against host and/or one candidate IP.

        FQDN selectors match the requested hostname only and never authorize an IP literal.
        Host/CIDR selectors match the candidate IP (or the literal itself).
        """
        if obj["type"] == "fqdn":
            if is_ip_literal:
                return False
            host_n = str(host).rstrip(".").lower()
            return any(str(v).rstrip(".").lower() == host_n for v in self._object_values(obj["id"]))
        ip_target = candidate_ip
        if ip_target is None:
            try:
                ip_target = ipaddress.ip_address(str(host).strip()).compressed
            except ValueError:
                return False
        try:
            addr = ipaddress.ip_address(str(ip_target).strip())
        except ValueError:
            return False
        if obj["type"] == "host":
            for val in self._object_values(obj["id"]):
                try:
                    if ipaddress.ip_address(str(val).strip()) == addr:
                        return True
                except ValueError:
                    continue
            return False
        if obj["type"] == "network":
            for val in self._object_values(obj["id"]):
                try:
                    if addr in ipaddress.ip_network(str(val).strip(), strict=False):
                        return True
                except ValueError:
                    continue
            return False
        return False

    def _ref_matches_ip(self, kind: str, ref_id: str, ip: str, *, role: str) -> bool:
        if kind == "object":
            obj = self.conn.execute("SELECT * FROM objects WHERE id = ?", (ref_id,)).fetchone()
            return bool(obj) and self._object_matches_ip(obj, ip, role=role)
        grp = self.conn.execute("SELECT * FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
        if not grp:
            return False
        for obj in self._expand_group_members(grp["id"], set()):
            if self._object_matches_ip(obj, ip, role=role):
                return True
        return False

    def _ref_covers_destination(self, kind: str, ref_id: str, address: str, named: Optional[sqlite3.Row]) -> bool:
        """Whether a Rule destination covers one service host.

        ``named`` is the host itself. A Managed Host is known by its identity: the address the Server saw it under
        belongs to its site, and other Managed Hosts behind the same address are other hosts.
        """
        if kind == "object":
            row = self.conn.execute("SELECT * FROM objects WHERE id = ?", (ref_id,)).fetchone()
            members = [row] if row else []
        else:
            group = self.conn.execute("SELECT id FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
            members = self._expand_group_members(group["id"], set()) if group else []
        host = named is not None and named["type"] == "managed_endpoint"
        return any(
            (named is not None and obj["id"] == named["id"])
            or (not (host and obj["type"] == "managed_endpoint")
                and self._object_matches_ip(obj, address, role="destination"))
            for obj in members)

    def _ref_contains_managed_endpoint(self, kind: str, ref_id: str) -> bool:
        """Return whether a Network selector contains a Managed Host leaf."""
        if kind == "object":
            obj = self.conn.execute("SELECT type FROM objects WHERE id = ?", (ref_id,)).fetchone()
            return bool(obj) and obj["type"] == "managed_endpoint"
        grp = self.conn.execute("SELECT * FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
        if not grp:
            return False
        return any(
            obj["type"] == "managed_endpoint"
            for obj in self._expand_group_members(grp["id"], set())
        )

    def _ref_matches_host(self, kind: str, ref_id: str, host: str) -> bool:
        if kind == "object":
            obj = self.conn.execute("SELECT * FROM objects WHERE id = ?", (ref_id,)).fetchone()
            return bool(obj) and self._object_matches_host(obj, host)
        grp = self.conn.execute("SELECT * FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
        if not grp:
            return False
        for obj in self._expand_group_members(grp["id"], set()):
            if self._object_matches_host(obj, host):
                return True
        return False

    def _ref_matches_internet_destination(
        self,
        kind: str,
        ref_id: str,
        host: str,
        *,
        is_ip_literal: bool,
        candidate_ip: Optional[str] = None,
    ) -> bool:
        if kind == "object":
            obj = self.conn.execute("SELECT * FROM objects WHERE id = ?", (ref_id,)).fetchone()
            return bool(obj) and self._object_matches_internet_destination(
                obj, host, is_ip_literal=is_ip_literal, candidate_ip=candidate_ip
            )
        grp = self.conn.execute("SELECT * FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
        if not grp:
            return False
        for obj in self._expand_group_members(grp["id"], set()):
            if self._object_matches_internet_destination(
                obj, host, is_ip_literal=is_ip_literal, candidate_ip=candidate_ip
            ):
                return True
        return False

    def _legacy_unmigrated(self, family: str) -> bool:
        """True when restrictive legacy policy is still unprojected (fail closed)."""
        try:
            from drlink_upgrade_reconcile import legacy_restrictive_unmigrated
        except Exception:
            # If the helper cannot be loaded, the legacy policy state is
            # unknown.  Returning False would remove the restrictive latch
            # and could turn unreadable legacy ALLOWLIST state into no-policy
            # ALLOW during migration or partial installation.
            return True
        try:
            return bool(legacy_restrictive_unmigrated(self, family))
        except Exception:
            return True

    def _known_object_values(self) -> dict:
        """Values and addresses of all objects, read once instead of once per object."""
        known = {"values": {}, "addresses": {}}
        for row in self.conn.execute("SELECT object_id, value FROM object_values ORDER BY object_id, value"):
            known["values"].setdefault(row["object_id"], []).append(row["value"])
        for row in self.conn.execute("SELECT endpoint_object_id, address, scope, active FROM endpoint_addresses"):
            known["addresses"].setdefault(row["endpoint_object_id"], []).append(row)
        return known

    def matching_objects_for_ip(self, ip: str, *, role: str) -> list[str]:
        known = self._known_object_values()
        return [obj["name"] for obj in self.conn.execute("SELECT * FROM objects")
                if self._object_matches_ip(obj, ip, role=role, known=known)]

    def matching_objects_for_host(self, host: str) -> list[str]:
        known = self._known_object_values()
        return [obj["name"] for obj in self.conn.execute("SELECT * FROM objects")
                if self._object_matches_host(obj, host, known)]

    def evaluate_remote_access(
        self, source_ip: str, destination: str, protocol: str, port: int, *, _ignore_expiry: bool = False
    ) -> dict:
        from drlink_v24 import effective_policy_result, get_access_policy, rule_matches_service

        proto = str(protocol).lower()
        if proto in ("https", "http"):
            proto = "tcp"
        dest_ip = destination
        try:
            dest_ip = str(ipaddress.ip_address(destination))
        except ValueError:
            obj = self.get_object(destination)
            if obj and obj["type"] == "managed_endpoint":
                addrs = [a["address"] for a in self.endpoint_addresses(obj["name"]) if membership_eligible(a["address"]) and a["active"]]
                dest_ip = addrs[0] if addrs else destination
        src_matches = self.matching_objects_for_ip(source_ip, role="source")
        dst_matches = self.matching_objects_for_ip(dest_ip, role="destination")
        dest_obj = self.get_object(destination)
        if dest_obj and dest_obj["type"] == "managed_endpoint":
            others = {row["name"] for row in self.conn.execute(
                "SELECT name FROM objects WHERE type='managed_endpoint' AND id<>?", (dest_obj["id"],))}
            dst_matches = [name for name in dst_matches if name not in others]
        if dest_obj and dest_obj["name"] not in dst_matches:
            dst_matches.append(dest_obj["name"])
        pol = get_access_policy(self, "remote")
        if pol["mode"] is None and self._legacy_unmigrated("remote"):
            reason = "Legacy v2.3 Remote Access policy is not migrated (fail closed)"
            return {
                "source_ip": source_ip,
                "destination": dest_ip,
                "protocol": proto,
                "port": int(port),
                "source_matches": src_matches,
                "destination_matches": dst_matches,
                "traces": [],
                "winner": None,
                "matched_rules": [],
                "mode": None,
                "enforcement": pol["enforcement"],
                "action": "DENY",
                "implicit": True,
                "published": None,
                "reason": reason,
                "effective": "DENY",
            }
        traces = []
        matched = []
        for rule_row in self.conn.execute(
            "SELECT * FROM policy_rules WHERE plane = 'remote' ORDER BY name"
        ):
            if not _rule_expiry.rule_in_effect(rule_row, ignore_expiry=_ignore_expiry):
                continue
            view = self._rule_view(rule_row)
            src_ok = False
            for s in self.conn.execute("SELECT ref_kind, ref_id FROM rule_sources WHERE rule_id = ?", (rule_row["id"],)):
                if self._ref_matches_ip(s["ref_kind"], s["ref_id"], source_ip, role="source"):
                    src_ok = True
                    break
            dst_ok = False
            for s in self.conn.execute("SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id = ?", (rule_row["id"],)):
                if self._ref_covers_destination(s["ref_kind"], s["ref_id"], dest_ip, dest_obj):
                    dst_ok = True
                    break
            svc_ok = rule_matches_service(self, rule_row["id"], proto, port)
            hit = bool(src_ok and dst_ok and svc_ok)
            traces.append({"rule": view, "evaluated": True, "source": src_ok, "dest": dst_ok, "service": svc_ok, "match": hit})
            if hit:
                matched.append(view)
        action = effective_policy_result(pol["mode"], pol["enforcement"], bool(matched), plane="remote")
        winner = matched[0] if matched else None
        published = self._published_for_destination(dest_ip, proto, port, dest_obj)
        if pol["mode"] is None:
            reason = "No Policy (ALLOW)"
        elif str(pol["enforcement"]).lower() == "disabled":
            reason = "Policy enforcement DISABLED (ALLOW ALL)"
        elif matched:
            reason = "Remote Access matched rule(s): %s" % ", ".join(m["name"] for m in matched)
        else:
            reason = "No enabled Remote Access rule matched (%s)" % (
                "ALLOW" if pol["mode"] == "blacklist" else "DENY"
            )
        return {
            "source_ip": source_ip,
            "destination": dest_ip,
            "protocol": proto,
            "port": int(port),
            "source_matches": src_matches,
            "destination_matches": dst_matches,
            "traces": traces,
            "winner": winner,
            "matched_rules": [m["name"] for m in matched],
            "mode": pol["mode"],
            "enforcement": pol["enforcement"],
            "action": action,
            "implicit": winner is None,
            "published": published,
            "reason": reason,
            "effective": action,
        }

    def compile_remote_access(self, destination: str, protocol: str, port: int) -> dict:
        """``evaluate_remote_access`` for one service and every source at once.

        Returns the source networks an enforcement point needs to reach the same
        decision without the database: ``policy`` is ``open``, ``whitelist`` or
        ``blacklist``; each source carries the time its Rule stops counting.
        """
        from drlink_v24 import get_access_policy, rule_matches_service

        policy = get_access_policy(self, "remote")
        if policy["mode"] is None:
            closed = self._legacy_unmigrated("remote")
            return {"policy": "whitelist" if closed else "open", "sources": []}
        if str(policy["enforcement"]).strip().lower() == "disabled":
            return {"policy": "open", "sources": []}
        mode = str(policy["mode"]).strip().lower()
        if mode not in ("whitelist", "blacklist"):
            return {"policy": "whitelist", "sources": []}
        named = self.get_object(destination)
        address = destination
        try:
            address = str(ipaddress.ip_address(destination))
        except ValueError:
            if named and named["type"] == "managed_endpoint":
                own = [a["address"] for a in self.endpoint_addresses(named["name"])
                       if membership_eligible(a["address"]) and a["active"]]
                address = own[0] if own else destination
        wire = "tcp" if str(protocol).lower() in ("http", "https") else str(protocol).lower()
        until_by_net = {}
        for rule in self.conn.execute("SELECT * FROM policy_rules WHERE plane = 'remote' ORDER BY name"):
            # An expired Rule stays listed with its time: it admits nothing new
            # and does not end what it admitted. Disabling it does.
            if not _rule_expiry.rule_in_effect(rule, ignore_expiry=True) or not rule_matches_service(
                    self, rule["id"], wire, port):
                continue
            if not any(
                self._ref_covers_destination(d["ref_kind"], d["ref_id"], address, named)
                for d in self.conn.execute(
                    "SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id = ?", (rule["id"],))
            ):
                continue
            until = _rule_expiry.expires_epoch(rule)
            for source in self.conn.execute(
                "SELECT ref_kind, ref_id FROM rule_sources WHERE rule_id = ?", (rule["id"],)
            ):
                for net in self._ref_networks(source["ref_kind"], source["ref_id"]):
                    if net in until_by_net and (until is None or until_by_net[net] is None):
                        until_by_net[net] = None
                    else:
                        until_by_net[net] = max(until, until_by_net.get(net, until)) if until is not None else None
        return {"policy": mode, "sources": [
            {"net": net, **({} if until is None else {"until": until})}
            for net, until in sorted(until_by_net.items())
        ]}

    def _ref_networks(self, kind: str, ref_id: str) -> set:
        """Every network ``_ref_matches_ip`` accepts for this reference."""
        if kind == "object":
            row = self.conn.execute("SELECT * FROM objects WHERE id = ?", (ref_id,)).fetchone()
            members = [row] if row else []
        else:
            row = self.conn.execute("SELECT id FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
            members = self._expand_group_members(row["id"], set()) if row else []
        networks = set()
        for obj in members:
            if obj["type"] == "managed_endpoint":
                values = [a["address"] for a in self.conn.execute(
                    "SELECT address, scope, active FROM endpoint_addresses WHERE endpoint_object_id = ?", (obj["id"],))
                    if a["active"] and a["scope"] not in ("loopback", "link-local", "special")]
            elif obj["type"] in ("host", "network"):
                values = self._object_values(obj["id"])
            else:
                continue
            networks.update(net for net in map(_network_text, values) if net)
        return networks

    def _published_for_destination(self, dest_ip: str, proto: str, port: int, dest_obj: Optional[sqlite3.Row]) -> Optional[dict]:
        for svc in self.conn.execute(
            "SELECT * FROM published_services WHERE enabled = 1 AND released = 0"
        ):
            if int(svc["target_port"]) != int(port):
                continue
            client = self.conn.execute("SELECT * FROM clients WHERE id = ?", (svc["client_id"],)).fetchone()
            ep = self.conn.execute(
                "SELECT o.* FROM objects o JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
                (svc["client_id"],),
            ).fetchone()
            endpoint_name = ep["name"] if ep else (client["label"] if client else "")
            if svc["target_mode"] == "self":
                if dest_obj and ep and dest_obj["id"] == ep["id"]:
                    return {"name": svc["name"], "mode": "SELF", "endpoint": endpoint_name, "public_port": svc["public_port"], "via": None}
                if ep and any(
                    a["address"] == dest_ip and membership_eligible(a["address"])
                    for a in self.endpoint_addresses(ep["name"])
                ):
                    return {"name": svc["name"], "mode": "SELF", "endpoint": endpoint_name, "public_port": svc["public_port"], "via": None}
            elif svc["target_mode"] == "routed" and svc["target_host"] == dest_ip:
                return {
                    "name": svc["name"],
                    "mode": "ROUTED",
                    "endpoint": endpoint_name,
                    "public_port": svc["public_port"],
                    "via": endpoint_name,
                    "target": "%s:%s" % (svc["target_host"], svc["target_port"]),
                }
        return None

    def format_remote_explain(self, result: dict) -> str:
        lines = [
            "Remote Access Policy Evaluation",
            "",
            "Source",
            "------",
            result["source_ip"],
            "Matched:",
        ]
        if result["source_matches"]:
            for name in result["source_matches"]:
                lines.append("  %s" % name)
        else:
            lines.append("  (none)")
        lines.extend(["", "Destination", "-----------", result["destination"], "Matched:"])
        if result["destination_matches"]:
            for name in result["destination_matches"]:
                lines.append("  %s" % name)
        else:
            lines.append("  (none)")
        lines.extend(["", "Service", "-------", "%s/%s" % (result["protocol"], result["port"]), "", "Rule Evaluation", "---------------"])
        decided = False
        for item in result["traces"]:
            rule = item["rule"]
            header = "#%s %s" % (rule["display_position"], rule["name"])
            if not item["evaluated"]:
                lines.append(header)
                lines.append("  Not evaluated")
                lines.append("")
                continue
            lines.append(header)
            lines.append("  Source      %s" % ("MATCH" if item["source"] else "NO MATCH"))
            lines.append("  Destination %s" % ("MATCH" if item["dest"] else "NO MATCH"))
            lines.append("  Service     %s" % ("MATCH" if item["service"] else "NO MATCH"))
            if item["source"] and item["dest"] and item["service"] and not decided:
                lines.append("")
                lines.append("FIRST COMPLETE MATCH")
                lines.append("Action: %s" % rule["action"].upper())
                decided = True
            lines.append("")
        pub = result.get("published")
        lines.extend(["Published Service", "-----------------"])
        if pub:
            lines.append(pub["name"])
            lines.append("Target Mode : %s" % pub["mode"])
            if pub["mode"] == "SELF":
                lines.append("Endpoint    : %s" % pub["endpoint"])
            else:
                lines.append("Via         : %s" % pub.get("via"))
            lines.append("Public Port : %s" % pub.get("public_port"))
        else:
            lines.append("(none)")
        lines.extend(
            [
                "",
                "Final Result",
                "------------",
                result["action"] if not result["implicit"] else "implicit DENY",
                "Reason: %s" % result["reason"],
            ]
        )
        return "\n".join(lines) + "\n"

    @coherent_read
    def evaluate_internet_access(
        self,
        source_ip: str,
        destination: str,
        port: int,
        protocol: str,
        *,
        candidate_ips: Optional[list[str]] = None,
        _ignore_expiry: bool = False,
    ) -> dict:
        from drlink_v24 import effective_policy_result, get_access_policy, rule_matches_service

        proto = str(protocol).lower()
        dest_raw = str(destination or "").strip()
        is_ip_literal = False
        try:
            dest = ipaddress.ip_address(dest_raw).compressed
            is_ip_literal = True
        except ValueError:
            dest = dest_raw.rstrip(".").lower()

        normalized_candidates: Optional[list[str]] = None
        if candidate_ips is not None:
            normalized_candidates = []
            for item in candidate_ips:
                try:
                    normalized_candidates.append(ipaddress.ip_address(str(item).strip()).compressed)
                except ValueError as exc:
                    raise ControlPlaneError("invalid candidate address: %s" % item) from exc
        elif is_ip_literal:
            normalized_candidates = [dest]

        src_matches = self.matching_objects_for_ip(source_ip, role="source")
        if is_ip_literal:
            dst_matches = self.matching_objects_for_ip(dest, role="destination")
        else:
            dst_matches = self.matching_objects_for_host(dest)
            if normalized_candidates:
                for cand in normalized_candidates:
                    for name in self.matching_objects_for_ip(cand, role="destination"):
                        if name not in dst_matches:
                            dst_matches.append(name)

        pol = get_access_policy(self, "internet")
        if pol["mode"] is None and self._legacy_unmigrated("internet"):
            reason = "Legacy v2.3 Internet Access policy is not migrated (fail closed)"
            return {
                "source_ip": source_ip,
                "destination": dest,
                "port": int(port),
                "protocol": proto,
                "is_ip_literal": is_ip_literal,
                "candidate_ips": list(normalized_candidates or []),
                "authorized_candidates": [],
                "candidate_results": [],
                "source_matches": src_matches,
                "destination_matches": dst_matches,
                "traces": [],
                "winner": None,
                "matched_rules": [],
                "mode": None,
                "enforcement": pol["enforcement"],
                "action": "DENY",
                "implicit": True,
                "reason": reason,
                "effective": "DENY",
            }

        # Build rule views once.
        rule_rows = []
        decided_at = time.time()
        for rule_row in self.conn.execute(
            "SELECT * FROM policy_rules WHERE plane = 'internet' ORDER BY name"
        ):
            if not _rule_expiry.rule_in_effect(rule_row, ignore_expiry=_ignore_expiry):
                continue
            # A time-limited installation grant stops allowing at its own
            # expiry, here where access is decided. It never waits for a
            # cleanup pass, and a grant rule without a valid expiry is ignored.
            if not install_grant_rule_is_live(
                    rule_row["name"], rule_row["description"], decided_at,
                    rule_row["action"]):
                continue
            rule_rows.append(rule_row)

        def _rule_src_svc(rule_row):
            view = self._rule_view(rule_row)
            src_ok = False
            managed_source = False
            for s in self.conn.execute(
                "SELECT ref_kind, ref_id FROM rule_sources WHERE rule_id = ?", (rule_row["id"],)
            ):
                if self._ref_contains_managed_endpoint(s["ref_kind"], s["ref_id"]):
                    managed_source = True
                if self._ref_matches_ip(s["ref_kind"], s["ref_id"], source_ip, role="source"):
                    src_ok = True
            svc_ok = rule_matches_service(self, rule_row["id"], proto, port)
            return view, src_ok, svc_ok, managed_source

        def _dest_ok(rule_row, cand_ip: Optional[str]) -> bool:
            for s in self.conn.execute(
                "SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id = ?", (rule_row["id"],)
            ):
                if self._ref_matches_internet_destination(
                    s["ref_kind"],
                    s["ref_id"],
                    dest,
                    is_ip_literal=is_ip_literal,
                    candidate_ip=cand_ip,
                ):
                    return True
            return False

        # Reuse only within this evaluation, never across policy revisions or
        # admission/expiry decisions. Both aggregate explanations and the
        # candidate decisions consume exactly the same rule facts.
        facts = [(row, _rule_src_svc(row)) for row in rule_rows]
        destination_matches = {}

        def matches_destination(row, candidate):
            key = (row["id"], candidate)
            if key not in destination_matches:
                destination_matches[key] = _dest_ok(row, candidate)
            return destination_matches[key]

        # Aggregate traces use hostname-level destination match (any candidate).
        traces = []
        matched = []
        ambiguous_managed_source_rules = []
        for rule_row, (view, src_ok, svc_ok, managed_source) in facts:
            if normalized_candidates is None:
                dst_ok = matches_destination(rule_row, None)
            else:
                dst_ok = False
                for cand in normalized_candidates:
                    if matches_destination(rule_row, cand):
                        dst_ok = True
                        break
                # FQDN selectors match hostname without needing a candidate IP.
                if not dst_ok and not is_ip_literal:
                    dst_ok = matches_destination(rule_row, None)
            hit = bool(src_ok and dst_ok and svc_ok)
            managed_source_ambiguous = bool(
                managed_source and not src_ok and dst_ok and svc_ok
            )
            traces.append(
                {
                    "rule": view,
                    "evaluated": True,
                    "source": src_ok,
                    "source_ambiguous": managed_source_ambiguous,
                    "dest": dst_ok,
                    "service": svc_ok,
                    "match": hit,
                }
            )
            if hit:
                matched.append(view)
            elif managed_source_ambiguous:
                ambiguous_managed_source_rules.append(view)

        candidate_results = []
        authorized_candidates: list[str] = []
        if normalized_candidates is not None:
            for cand in normalized_candidates:
                cand_matched = []
                cand_ambiguous_managed_source = []
                for rule_row, (view, src_ok, svc_ok, managed_source) in facts:
                    # Per-candidate: Host/CIDR vs cand, or FQDN vs hostname (non-literal).
                    dst_ok = matches_destination(rule_row, cand)
                    if not dst_ok and not is_ip_literal:
                        dst_ok = matches_destination(rule_row, None)
                    if src_ok and dst_ok and svc_ok:
                        cand_matched.append(view)
                    elif managed_source and dst_ok and svc_ok:
                        cand_ambiguous_managed_source.append(view)
                cand_action = effective_policy_result(
                    pol["mode"], pol["enforcement"], bool(cand_matched), plane="internet"
                )
                if (
                    pol["mode"] == "blacklist"
                    and str(pol["enforcement"]).lower() != "disabled"
                    and cand_ambiguous_managed_source
                ):
                    cand_action = "DENY"
                candidate_results.append(
                    {
                        "ip": cand,
                        "action": cand_action,
                        "matched_rules": [m["name"] for m in cand_matched],
                        "ambiguous_managed_source_rules": [
                            m["name"] for m in cand_ambiguous_managed_source
                        ],
                    }
                )
                if cand_action == "ALLOW":
                    authorized_candidates.append(cand)
            if pol["mode"] is None or str(pol["enforcement"]).lower() != "enabled":
                action = "DENY"
            elif str(pol["mode"]).lower() != "whitelist":
                action = "DENY"
            elif authorized_candidates:
                action = "ALLOW"
            else:
                action = "DENY"
        else:
            action = effective_policy_result(pol["mode"], pol["enforcement"], bool(matched), plane="internet")
            if (
                pol["mode"] == "blacklist"
                and str(pol["enforcement"]).lower() != "disabled"
                and ambiguous_managed_source_rules
            ):
                action = "DENY"

        winner = matched[0] if matched else None
        if pol["mode"] is None:
            reason = "No Policy (DENY)"
        elif str(pol["enforcement"]).lower() != "enabled":
            reason = "Policy enforcement DISABLED (DENY ALL)"
        elif str(pol["mode"]).lower() != "whitelist":
            reason = "Unsupported Internet Access policy mode (DENY)"
        elif matched:
            reason = "Internet Access matched rule(s): %s" % ", ".join(m["name"] for m in matched)
        elif action == "DENY" and ambiguous_managed_source_rules:
            reason = (
                "Managed Host source identity cannot be proven from observed proxy source "
                "address; fail closed for rule(s): %s"
                % ", ".join(m["name"] for m in ambiguous_managed_source_rules)
            )
        else:
            reason = "No enabled Internet Access rule matched (%s)" % (
                "ALLOW" if pol["mode"] == "blacklist" else "DENY"
            )
        return {
            "source_ip": source_ip,
            "destination": dest,
            "port": int(port),
            "protocol": proto,
            "is_ip_literal": is_ip_literal,
            "candidate_ips": list(normalized_candidates or []),
            "authorized_candidates": list(authorized_candidates),
            "candidate_results": candidate_results,
            "source_matches": src_matches,
            "destination_matches": dst_matches,
            "traces": traces,
            "winner": winner,
            "matched_rules": [m["name"] for m in matched],
            "ambiguous_managed_source_rules": [
                m["name"] for m in ambiguous_managed_source_rules
            ],
            "mode": pol["mode"],
            "enforcement": pol["enforcement"],
            "action": action,
            "implicit": winner is None,
            "reason": reason,
            "effective": action,
            # Without its addresses a name cannot match these rules; with them it might.
            "address_rules": bool(
                action == "DENY" and normalized_candidates is None and str(pol["mode"]).lower() == "whitelist"
                and str(pol["enforcement"]).lower() == "enabled" and any(
                    src_ok and svc_ok and self._rule_has_address_destination(rule_row["id"])
                    for rule_row, (_view, src_ok, svc_ok, _managed) in facts)),
        }

    def _rule_has_address_destination(self, rule_id: str) -> bool:
        for ref in self.conn.execute("SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id = ?", (rule_id,)).fetchall():
            objects = (self.conn.execute("SELECT * FROM objects WHERE id = ?", (ref["ref_id"],)).fetchall()
                       if ref["ref_kind"] == "object" else self._expand_group_members(ref["ref_id"], set()))
            if any(obj["type"] != "fqdn" for obj in objects):
                return True
        return False

    def format_internet_explain(self, result: dict, *, dns: Optional[dict] = None) -> str:
        lines = [
            "Internet Access Policy Evaluation",
            "",
            "Source",
            "------",
            result["source_ip"],
            "Matched:",
        ]
        lines.extend(["  %s" % n for n in result["source_matches"]] or ["  (none)"])
        lines.extend(["", "Destination", "-----------", result["destination"], "Matched:"])
        lines.extend(["  %s" % n for n in result["destination_matches"]] or ["  (none)"])
        if dns:
            lines.extend(["", "DNS", "---", "Resolution: %s" % dns.get("status", "-")])
            if dns.get("addresses"):
                for addr in dns["addresses"]:
                    lines.append("  %s" % addr)
            if dns.get("security"):
                lines.append("Security  : %s" % dns["security"])
        lines.extend(["", "Service", "-------", "%s/%s" % (result["protocol"], result["port"]), "", "Rule Evaluation", "---------------"])
        decided = False
        for item in result["traces"]:
            rule = item["rule"]
            header = "#%s %s" % (rule["display_position"], rule["name"])
            if not item.get("evaluated"):
                lines.append(header)
                lines.append("  Not evaluated")
                lines.append("")
                continue
            lines.append(header)
            lines.append("  Source      %s" % ("MATCH" if item.get("source") else "NO MATCH"))
            lines.append("  Destination %s" % ("MATCH" if item.get("dest") else "NO MATCH"))
            lines.append("  Service     %s" % ("MATCH" if item.get("service") else "NO MATCH"))
            if item.get("source") and item.get("dest") and item.get("service") and not decided:
                lines.append("")
                lines.append("FIRST COMPLETE MATCH")
                lines.append("Action: %s" % rule["action"].upper())
                decided = True
            lines.append("")
        lines.extend(["Final Result", "------------", result["action"], "Reason: %s" % result["reason"]])
        return "\n".join(lines) + "\n"

    # --- fixed TCP --------------------------------------------------------
    def set_fixed_tcp(self, name: str, *, dest_host: Optional[str] = None, dest_port: Optional[int] = None, destination_object: Optional[str] = None, listen_port: Optional[int] = None, enabled: Optional[bool] = None) -> dict:
        name = _validate_name(name, "Fixed TCP name")
        dest_obj_id = None
        if destination_object:
            obj = self.require_object(destination_object)
            dest_obj_id = obj["id"]
            vals = self._object_values(obj["id"])
            if obj["type"] == "host" and vals:
                dest_host = vals[0]
            if obj["type"] == "fqdn" and vals:
                dest_host = vals[0]

        def write():
            existing = self.conn.execute(
                "SELECT * FROM fixed_tcp WHERE name = ? COLLATE NOCASE", (name,)
            ).fetchone()
            now = utc_now_iso()
            if existing:
                self.conn.execute(
                    "UPDATE fixed_tcp SET dest_host = COALESCE(?, dest_host), dest_port = COALESCE(?, dest_port), "
                    "destination_object_id = COALESCE(?, destination_object_id), listen_port = COALESCE(?, listen_port), "
                    "enabled = COALESCE(?, enabled), row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (dest_host, dest_port, dest_obj_id, listen_port, (None if enabled is None else int(bool(enabled))), now, existing["id"]),
                )
                return {"entity": {"type": "fixed-tcp", "id": existing["id"], "name": name}, "operation": "update"}
            fid = _new_id("ftcp")
            lport = listen_port
            if lport is None:
                used = {r[0] for r in self.conn.execute("SELECT listen_port FROM fixed_tcp WHERE listen_port IS NOT NULL")}
                for candidate in range(6200, 6300):
                    if candidate not in used:
                        lport = candidate
                        break
            self.conn.execute(
                "INSERT INTO fixed_tcp(id, name, listen_port, dest_host, dest_port, destination_object_id, enabled, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (fid, name, lport, dest_host, dest_port, dest_obj_id, int(bool(enabled)) if enabled is not None else 0, now, now),
            )
            return {"entity": {"type": "fixed-tcp", "id": fid, "name": name}, "operation": "create"}

        return self._mutate("set fixed-tcp %s" % name, "set fixed tcp", write)

    def unset_fixed_tcp(self, name: str) -> dict:
        existing = self.conn.execute(
            "SELECT * FROM fixed_tcp WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if existing is None:
            raise ControlPlaneError("Fixed TCP entry not found: %s" % name)

        def write():
            self.conn.execute("DELETE FROM fixed_tcp WHERE id = ?", (existing["id"],))
            return {"entity": {"type": "fixed-tcp", "id": existing["id"], "name": name}, "operation": "delete"}

        return self._mutate("unset fixed-tcp %s" % name, "delete fixed tcp", write)

    def evaluate_fixed_tcp(self, name: str, source_ip: str) -> dict:
        entry = self.conn.execute(
            "SELECT * FROM fixed_tcp WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if entry is None:
            raise ControlPlaneError("Fixed TCP entry not found: %s" % name)
        dest = entry["dest_host"] or ""
        if entry["destination_object_id"]:
            vals = [
                str(v).strip()
                for v in self._object_values(entry["destination_object_id"])
                if str(v or "").strip()
            ]
            if vals:
                dest = vals[0]
        port = int(entry["dest_port"] or 0)
        policy = self.evaluate_internet_access(source_ip, dest, port, "tcp")
        return {"entry": name, "source_ip": source_ip, "destination": dest, "port": port, "policy": policy}

    # --- AI principals / rules --------------------------------------------
    def get_principal(self, name: str) -> Optional[sqlite3.Row]:
        row = self.conn.execute(
            "SELECT * FROM ai_principals WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if row is not None and row["name"] == OAUTH_UNBOUND_PRINCIPAL:
            return None
        return row

    def set_ai_principal(self, name: str, *, description: Optional[str] = None, enabled: Optional[bool] = None) -> dict:
        name = _validate_name(name, "AI Identity name")
        if name == OAUTH_UNBOUND_PRINCIPAL:
            raise ControlPlaneError("reserved AI Identity name")

        def write():
            existing = self.get_principal(name)
            now = utc_now_iso()
            if existing:
                self.conn.execute(
                    "UPDATE ai_principals SET description = COALESCE(?, description), "
                    "enabled = COALESCE(?, enabled), row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (description, None if enabled is None else int(bool(enabled)), now, existing["id"]),
                )
                return {"entity": {"type": "ai-principal", "id": existing["id"], "name": name}, "operation": "update"}
            pid = _new_id("aipr")
            self.conn.execute(
                "INSERT INTO ai_principals(id, name, description, enabled, credential_status, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, 'none', 1, ?, ?)",
                (pid, name, description or "", int(bool(enabled)) if enabled is not None else 0, now, now),
            )
            return {"entity": {"type": "ai-principal", "id": pid, "name": name}, "operation": "create"}

        return self._mutate("set ai-principal %s" % name, "set AI principal", write)

    def unset_ai_principal(
        self,
        name: str,
        *,
        confirm: Optional[bool] = None,
        public_label: str = "AI Identity",
    ) -> dict:
        existing = self.get_principal(name)
        if existing is None:
            raise ControlPlaneError("AI Identity not found: %s" % name)
        # v2.4 AI Access stores sources on ai_policy_rules; legacy capability
        # rules remain on ai_access_rules. Both must block deletion.
        refs = []
        for row in self.conn.execute(
            "SELECT name FROM ai_policy_rules WHERE source_identity_id = ? ORDER BY name COLLATE NOCASE",
            (existing["id"],),
        ):
            refs.append("ai-access %s" % row["name"])
        for row in self.conn.execute(
            "SELECT name FROM ai_access_rules WHERE principal_id = ? ORDER BY name COLLATE NOCASE",
            (existing["id"],),
        ):
            refs.append("ai-access %s" % row["name"])
        if refs:
            raise ControlPlaneError(
                "ERROR:\nAI Identity '%s' is still referenced.\n\nReferences:\n%s\n\n"
                "No changes were applied."
                % (name, "\n".join("  %s" % r for r in refs))
            )

        from drlink_references import assert_unreferenced
        assert_unreferenced(self.conn, "ai_identity", existing["id"])

        def write():
            assert_unreferenced(self.conn, "ai_identity", existing["id"])
            # Credential/session rows are owned by the identity (F-006): remove
            # them with it so an unreferenced identity is always deletable.
            for table in (
                "ai_sessions",
                "ai_oauth_codes",
                "ai_oauth_tokens",
                "ai_oauth_pending",
                "ai_oauth_clients",
            ):
                self.conn.execute("DELETE FROM %s WHERE principal_id = ?" % table, (existing["id"],))
            self.conn.execute("DELETE FROM ai_principals WHERE id = ?", (existing["id"],))
            return {"entity": {"type": "ai-principal", "id": existing["id"], "name": name}, "operation": "delete"}

        return self._mutate(
            "unset ai-principal %s" % name,
            "delete AI principal",
            write,
            impact={
                "kind": "destructive-delete",
                "resource": public_label,
                "name": name,
                "warning": "This permanently deletes the %s and its active session state." % public_label,
                "requires_confirmation": True,
            },
            confirm=confirm,
        )

    def rotate_ai_credential(self, name: str) -> dict:
        principal = self.get_principal(name)
        if principal is None:
            raise ControlPlaneError("AI Identity not found: %s" % name)
        token = "drk_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        fp = digest[:12]

        def write():
            now = utc_now_iso()
            self.conn.execute(
                "UPDATE ai_sessions SET revoked_at = ? WHERE principal_id = ? AND revoked_at IS NULL",
                (now, principal["id"]),
            )
            self.conn.execute(
                # A new credential is how an operator takes a revoked identity back into use, also
                # after a restore that withdrew execution. One disabled by configuration stays disabled.
                "UPDATE ai_principals SET credential_hash = ?, credential_fingerprint = ?, "
                "enabled = CASE WHEN credential_status = 'revoked' THEN 1 ELSE enabled END, "
                "credential_status = 'active', auth_mode = COALESCE(NULLIF(auth_mode, ''), 'static-bearer'), "
                "row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (digest, fp, now, principal["id"]),
            )
            self._revoke_oauth_tokens(principal["id"], now)
            sid = _new_id("sess")
            self.conn.execute(
                "INSERT INTO ai_sessions(id, principal_id, credential_fingerprint, created_at) VALUES (?, ?, ?, ?)",
                (sid, principal["id"], fp, now),
            )
            return {
                "entity": {"type": "ai-principal", "id": principal["id"], "name": name},
                "operation": "rotate",
                "fingerprint": fp,
                "after": "credential rotated fingerprint=%s" % fp,
            }

        result = self._mutate("set ai-identity %s rotate" % name, "rotate credential", write)
        if isinstance(result, dict):
            result["token"] = token
        return result

    def revoke_ai_credential(self, name: str) -> dict:
        principal = self.get_principal(name)
        if principal is None:
            raise ControlPlaneError("AI Identity not found: %s" % name)

        def write():
            now = utc_now_iso()
            self.conn.execute(
                "UPDATE ai_sessions SET revoked_at = ? WHERE principal_id = ? AND revoked_at IS NULL",
                (now, principal["id"]),
            )
            self.conn.execute(
                "UPDATE ai_principals SET credential_hash = NULL, credential_status = 'revoked', "
                "row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (now, principal["id"]),
            )
            self._revoke_oauth_tokens(principal["id"], now)
            return {"entity": {"type": "ai-principal", "id": principal["id"], "name": name}, "operation": "revoke"}

        return self._mutate("set ai-identity %s revoke" % name, "revoke credential", write)

    def _revoke_oauth_tokens(self, principal_id: str, now: Optional[str] = None) -> None:
        stamp = now or utc_now_iso()
        self.conn.execute(
            "UPDATE ai_oauth_tokens SET revoked_at = ? WHERE principal_id = ? AND revoked_at IS NULL",
            (stamp, principal_id),
        )
        self.conn.execute("DELETE FROM ai_oauth_codes WHERE principal_id = ?", (principal_id,))
        self.conn.execute("DELETE FROM ai_oauth_pending WHERE principal_id = ?", (principal_id,))

    def _touch_principal(self, principal_id: str, observed_last_seen=None) -> None:
        # Authentication has already read the current credential row. Do not
        # compete for a SQLite writer to repeat the exact same second-resolution
        # activity value. This is metadata, never a cached auth decision.
        stamp = utc_now_iso()
        if observed_last_seen == stamp:
            return
        self.conn.execute(
            "UPDATE ai_principals SET last_seen = ? WHERE id = ? AND last_seen IS NOT ?",
            (stamp, principal_id, stamp),
        )

    def _iso_plus_seconds(self, seconds: int) -> str:
        return (
            datetime.now(timezone.utc) + timedelta(seconds=int(seconds))
        ).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def _pkce_s256(self, verifier: str) -> str:
        if not PKCE_VERIFIER_RE.fullmatch(str(verifier)):
            return ""  # matches no challenge: those are always 43 characters
        digest = hashlib.sha256(str(verifier).encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    def _ensure_oauth_unbound_principal(self) -> str:
        row = self.conn.execute(
            "SELECT id FROM ai_principals WHERE name = ?", (OAUTH_UNBOUND_PRINCIPAL,)
        ).fetchone()
        if row:
            return row["id"]
        now = utc_now_iso()
        pid = _new_id("aip")
        self.conn.execute(
            "INSERT INTO ai_principals(id, name, description, provider, enabled, credential_status, "
            "auth_mode, oauth_issuer, oauth_subject, row_version, created_at, updated_at) "
            "VALUES (?, ?, 'OAuth unbound placeholder', '', 0, 'revoked', 'oauth', '', '', 1, ?, ?)",
            (pid, OAUTH_UNBOUND_PRINCIPAL, now, now),
        )
        return pid

    def _oauth_loopback_http_host(self, host: str) -> bool:
        """True only for actual loopback hostnames/addresses (not prefix lookalikes)."""
        name = str(host or "").strip().lower().rstrip(".")
        if not name:
            return False
        if name == "localhost":
            return True
        try:
            return ipaddress.ip_address(name).is_loopback
        except ValueError:
            return False

    def _validate_oauth_redirect_uri(self, uri: str) -> str:
        text = str(uri or "").strip()
        if not text:
            raise ControlPlaneError("redirect_uri is required")
        if "*" in text:
            raise ControlPlaneError("wildcard redirect_uri is not allowed")
        # A redirect URI is later written into a Location header and stored in a
        # newline-joined list: CR/LF/NUL/whitespace/DEL/C1 controls would allow header
        # splitting and smuggling extra registered entries. Reject them for every scheme.
        if any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text):
            raise ControlPlaneError("redirect_uri control characters or whitespace are not allowed")
        # OAuth 2.0 §3.1.2: redirection endpoint URI MUST NOT include a fragment.
        if "#" in text:
            raise ControlPlaneError("redirect_uri fragment is not allowed")
        lower = text.lower()
        if lower.startswith("javascript:") or lower.startswith("data:") or lower.startswith("file:"):
            raise ControlPlaneError("redirect_uri scheme is not allowed")
        from urllib.parse import urlparse

        try:
            parsed = urlparse(text)
        except ValueError as exc:
            raise ControlPlaneError("redirect_uri is malformed") from exc
        try:
            port = parsed.port
        except ValueError as exc:
            raise ControlPlaneError("redirect_uri port is malformed") from exc
        if port is not None and not (1 <= int(port) <= 65535):
            raise ControlPlaneError("redirect_uri port is out of range")
        scheme = str(parsed.scheme or "").lower()
        if scheme == "https":
            if not parsed.hostname:
                raise ControlPlaneError("redirect_uri host is required")
            if parsed.username is not None or parsed.password is not None:
                raise ControlPlaneError("redirect_uri userinfo is not allowed")
            return text
        if scheme == "http":
            host = parsed.hostname
            if host is None:
                raise ControlPlaneError("redirect_uri host is required")
            if parsed.username is not None or parsed.password is not None:
                raise ControlPlaneError("redirect_uri userinfo is not allowed")
            if not self._oauth_loopback_http_host(host):
                raise ControlPlaneError("OAuth redirect URI must be https or loopback http")
            return text
        # RFC 8252 section 7.1: a native app may use a private-use URI scheme (Cursor registers
        # cursor://...). Matching stays exact; PKCE S256 and operator approval still gate the code.
        if (
            scheme
            and scheme not in OAUTH_REDIRECT_BLOCKED_SCHEMES
            and re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme)
            and not any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text)
            and parsed.username is None
            and parsed.password is None
            and text[len(scheme) + 1:].lstrip("/")
        ):
            return text
        raise ControlPlaneError("OAuth redirect URI must be https, loopback http or a private-use scheme")

    def _redirect_uris_list(self, raw: str) -> list[str]:
        return [p for p in str(raw or "").split("\n") if p]

    def _redirect_uri_registered(self, requested: str, registered: list[str]) -> bool:
        """Registered-redirect match (OAuth 2.1 exact match + RFC 8252 section 7.3).

        A native client's loopback redirect (``http`` to 127.0.0.0/8, ``::1`` or localhost) is
        matched on scheme, host, path and query only: the port is chosen at request time, so any
        port is accepted. Everything else, including every https redirect, stays an exact match.
        """
        if requested in registered:
            return True
        from urllib.parse import urlparse

        try:
            req = urlparse(requested)
            req.port  # a malformed or out-of-range port raises ValueError
            if (
                req.scheme != "http"
                or req.username is not None
                or req.password is not None
                or not self._oauth_loopback_http_host(req.hostname or "")
            ):
                return False
            for item in registered:
                if self._oauth_redirect_uri_matches(item, requested):
                    return True
                reg = urlparse(item)
                if (
                    reg.scheme == "http"
                    and reg.username is None
                    and reg.password is None
                    and (reg.hostname or "").lower() == (req.hostname or "").lower()
                    and reg.path == req.path
                    and reg.query == req.query
                    and reg.params == req.params
                    and reg.fragment == req.fragment
                ):
                    return True
        except ValueError:
            return False
        return False

    def _lookup_oauth_client(self, client_id: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM ai_oauth_clients WHERE client_id = ?", (client_id,)
        ).fetchone()

    def _lookup_dcr_client(self, client_id: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM ai_oauth_dcr_clients WHERE client_id = ?", (client_id,)
        ).fetchone()

    def is_legacy_oauth_binding(self, client_id: str, identity_name: str) -> bool:
        """A previously bound dynamic request is not fresh operator consent.

        Identity names are case-insensitive; registered OAuth client IDs are
        still looked up and exchanged exactly, without case normalization.
        """
        return identity_name != OAUTH_UNBOUND_PRINCIPAL and (
            self._lookup_dcr_client(client_id) is not None
            or client_id.lower() != identity_name.lower()
        )

    def _oauth_redirect_uri_matches(self, registered_uri: str, requested_uri: str) -> bool:
        """Match exact redirects, plus RFC 8252 dynamic loopback ports.

        Native clients such as Claude Code reserve an ephemeral localhost port
        for the OAuth callback. Permit only that port to vary when the
        registered callback is an unported loopback HTTP URI; host, path,
        query, and fragment must still match exactly.
        """
        if registered_uri == requested_uri:
            return True
        from urllib.parse import urlparse

        try:
            registered = urlparse(registered_uri)
            requested = urlparse(requested_uri)
            registered_port = registered.port
            requested_port = requested.port
        except ValueError:
            return False
        if (
            registered.scheme != "http"
            or requested.scheme != "http"
            or registered.username is not None
            or registered.password is not None
            or requested.username is not None
            or requested.password is not None
            or registered_port is not None
            or requested_port is None
            or not self._oauth_loopback_http_host(registered.hostname or "")
            or (registered.hostname or "").lower() != (requested.hostname or "").lower()
            or registered.path != requested.path
            or registered.params != requested.params
            or registered.query != requested.query
            or registered.fragment != requested.fragment
        ):
            return False
        return True

    def _cimd_exact_identifier(self, url: str) -> str:
        """Return the Client Identifier URL unchanged.

        Leading or trailing whitespace/control characters are rejected. The
        identifier must not be stripped or rewritten before fetch, metadata
        comparison, or cache keying (simple string comparison).
        """
        requested = "" if url is None else str(url)
        if not requested:
            return requested

        def _edge_rejected(ch: str) -> bool:
            code = ord(ch)
            return ch.isspace() or code < 32 or code == 127

        if _edge_rejected(requested[0]) or _edge_rejected(requested[-1]):
            raise ControlPlaneError(
                "CIMD client_id must not include leading or trailing whitespace or control characters"
            )
        return requested

    def _cimd_validate_request_url(self, url: str):
        """Structurally validate a CIMD metadata URL (https, path, no unsafe authority)."""
        from urllib.parse import urlparse

        text = self._cimd_exact_identifier(url)
        if not text:
            raise ControlPlaneError("CIMD client_id must be an https URL with a path")
        if "#" in text:
            raise ControlPlaneError("CIMD URL fragment is not allowed")
        try:
            parsed = urlparse(text)
        except ValueError as exc:
            raise ControlPlaneError("CIMD URL is malformed") from exc
        if str(parsed.scheme or "").lower() != "https":
            raise ControlPlaneError("CIMD client_id must be an https URL with a path")
        if parsed.username is not None or parsed.password is not None:
            raise ControlPlaneError("CIMD URL userinfo is not allowed")
        if not parsed.hostname:
            raise ControlPlaneError("CIMD URL host is required")
        if parsed.path in ("", "/"):
            raise ControlPlaneError("CIMD client_id must be an https URL with a path")
        for segment in str(parsed.path).split("/"):
            if segment in (".", ".."):
                raise ControlPlaneError("CIMD URL path must not contain dot segments")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ControlPlaneError("CIMD URL port is malformed") from exc
        if port is not None and not (1 <= int(port) <= 65535):
            raise ControlPlaneError("CIMD URL port is out of range")
        return parsed

    def _cimd_ip_blocked(self, ip: ipaddress._BaseAddress) -> bool:
        """Fail closed for loopback/private/link-local/multicast/reserved/special-use."""
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return self._cimd_ip_blocked(ip.ipv4_mapped)
        if not is_public_ip(ip.compressed):
            return True
        for net in _CIMD_BLOCKED_NETWORKS:
            if ip in net:
                return True
        return False

    def _cimd_resolve_validated_ips(self, hostname: str) -> list[str]:
        """Resolve hostname; fail closed if any candidate is private/special."""
        import socket

        host = str(hostname or "").strip()
        if not host:
            raise ControlPlaneError("CIMD URL host is required")
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            if self._cimd_ip_blocked(literal):
                raise ControlPlaneError("CIMD destination is not allowed")
            return [literal.compressed]
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise CimdUnavailableError("CIMD metadata fetch failed") from exc
        allowed: list[str] = []
        seen: set[str] = set()
        for info in infos:
            addr = info[4][0]
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if self._cimd_ip_blocked(ip):
                raise ControlPlaneError("CIMD destination is not allowed")
            key = ip.compressed
            if key in seen:
                continue
            seen.add(key)
            allowed.append(key)
        if not allowed:
            raise ControlPlaneError("CIMD destination is not allowed")
        return allowed

    def _cimd_ssl_context(self):
        import ssl

        return ssl.create_default_context()

    def _cimd_content_type_allowed(self, content_type: str) -> bool:
        ctype = str(content_type or "").split(";", 1)[0].strip().lower()
        if ctype == "application/json":
            return True
        return ctype.startswith("application/") and ctype.endswith("+json")

    def _cimd_https_get_pinned(self, parsed, peer_ip: str, seconds: Optional[float] = None) -> tuple[int, dict[str, str], bytes]:
        """HTTPS GET connecting only to a previously validated peer IP (anti-rebinding)."""
        import http.client
        import socket

        host = str(parsed.hostname or "")
        port = int(parsed.port or 443)
        path = parsed.path or "/"
        if parsed.query:
            path = "%s?%s" % (path, parsed.query)
        peer = str(peer_ip or "").strip()
        try:
            peer_obj = ipaddress.ip_address(peer)
        except ValueError as exc:
            raise ControlPlaneError("CIMD destination is not allowed") from exc
        if self._cimd_ip_blocked(peer_obj):
            raise ControlPlaneError("CIMD destination is not allowed")

        context = self._cimd_ssl_context()
        seconds = CIMD_FETCH_TIMEOUT if seconds is None else seconds
        deadline = time.monotonic() + seconds
        sock = socket.create_connection((peer, port), timeout=seconds)
        try:
            ssock = context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
        except Exception:
            sock.close()
            raise

        def give_up():
            with contextlib.suppress(OSError):
                socket.socket.shutdown(ssock, socket.SHUT_RDWR)

        # A timeout counts from the last byte; this one counts from the start.
        limit = threading.Timer(max(0.0, deadline - time.monotonic()), give_up)
        limit.daemon = True
        limit.start()
        try:
            ssock.do_handshake()
        except Exception:
            limit.cancel()
            ssock.close()
            raise
        conn = http.client.HTTPSConnection(host, port, timeout=seconds, context=context)
        conn.sock = ssock
        try:
            host_header = host if port == 443 else "%s:%s" % (host, port)
            conn.request(
                "GET",
                path,
                headers={
                    "Accept": "application/json",
                    "User-Agent": "DataRelayLink-MCP/2.4",
                    "Host": host_header,
                },
            )
            resp = conn.getresponse()
            chunks: list[bytes] = []
            total = 0
            while True:
                if time.monotonic() > deadline:
                    raise CimdUnavailableError("CIMD metadata fetch took too long")
                chunk = resp.read1(8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > CIMD_FETCH_MAX_BYTES:
                    raise ControlPlaneError("CIMD metadata response too large")
                chunks.append(chunk)
            headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
            return int(resp.status), headers, b"".join(chunks)
        finally:
            limit.cancel()
            try:
                conn.close()
            except OSError:
                LOG.debug("CIMD HTTPS connection close failed", exc_info=True)
                pass

    def _fetch_cimd_document(self, url: str, source: str = "") -> dict:
        """Fetch the document in one of a few places, within one time limit from the first lookup to the last byte.

        The address is chosen by whoever asks. A peer that answers slowly must not take
        the workers that sign-ins and tokens of others need, and one source gets one place.
        """
        busy = "too many applications are being looked up; try again in a moment"
        with contextlib.suppress(ValueError):
            address = ipaddress.ip_address(source)
            source = str(ipaddress.ip_network((address, 64), strict=False)) if address.version == 6 else source
        with _CIMD_SOURCES_LOCK:
            if source and source in _CIMD_SOURCES:
                raise CimdUnavailableError(busy)
            if not _CIMD_FETCHES.acquire(blocking=False):
                raise CimdUnavailableError(busy)
            _CIMD_SOURCES.add(source)

        def leave():
            with _CIMD_SOURCES_LOCK:
                _CIMD_SOURCES.discard(source)
                _CIMD_FETCHES.release()

        done: queue.SimpleQueue = queue.SimpleQueue()

        def fetch():
            try:
                done.put((self._read_cimd_document(url), None))
            except Exception as exc:
                done.put((None, exc))
            finally:
                leave()

        try:
            threading.Thread(target=fetch, name="drlink-cimd", daemon=True).start()
        except BaseException:
            leave()
            raise
        try:
            document, failure = done.get(timeout=CIMD_FETCH_TIMEOUT + 2)
        except queue.Empty:
            raise CimdUnavailableError("CIMD metadata fetch took too long") from None
        if failure is not None:
            raise failure
        return document

    def _read_cimd_document(self, url: str) -> dict:
        """Fetch CIMD JSON with SSRF-safe destination pinning (no redirect follow)."""
        requested = self._cimd_exact_identifier(url)
        parsed = self._cimd_validate_request_url(requested)
        deadline = time.monotonic() + CIMD_FETCH_TIMEOUT
        peers = self._cimd_resolve_validated_ips(parsed.hostname)[:3]
        failure = None
        for index, peer in enumerate(peers):
            left = deadline - time.monotonic()
            if left <= 0:
                raise CimdUnavailableError("CIMD metadata fetch took too long") from failure
            try:
                # An address that does not answer leaves time for the ones after it.
                status, headers, raw = self._cimd_https_get_pinned(parsed, peer, left / (len(peers) - index))
                break
            except CimdUnavailableError as exc:
                failure = exc
            except ControlPlaneError:
                raise
            except Exception as exc:
                failure = exc
        else:
            raise CimdUnavailableError("CIMD metadata fetch failed") from failure
        if status >= 500:
            raise CimdUnavailableError("CIMD metadata fetch failed")
        if 300 <= status < 400:
            raise ControlPlaneError("CIMD metadata redirect is not allowed")
        if status != 200:
            raise ControlPlaneError("CIMD metadata fetch failed")
        if not self._cimd_content_type_allowed(headers.get("content-type") or ""):
            raise ControlPlaneError("CIMD metadata content-type is not allowed")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ControlPlaneError("CIMD metadata is not valid JSON") from exc
        if not isinstance(doc, dict):
            raise ControlPlaneError("CIMD metadata must be a JSON object")
        meta_client_id = doc.get("client_id")
        if not isinstance(meta_client_id, str) or meta_client_id != requested:
            raise ControlPlaneError("CIMD metadata client_id must exactly match the requested URL")
        return doc

    def _prune_oauth_registrations(self) -> None:
        """Anybody can register an application. Forget the ones no operator ever approved."""
        unused = ("FROM ai_oauth_dcr_clients WHERE used_at = '' AND client_id NOT IN (SELECT client_id FROM ai_oauth_pending) "
                  "AND client_id NOT IN (SELECT client_id FROM ai_oauth_codes)")
        with self._db_lock, self.batch():
            self.conn.execute("DELETE " + unused + " AND created_at < ?", (self._iso_plus_seconds(-OAUTH_UNUSED_CLIENT_SECONDS),))
            self.conn.execute(
                "DELETE FROM ai_oauth_dcr_clients WHERE client_id IN (SELECT client_id " + unused
                + " ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)", (OAUTH_UNUSED_CLIENTS_MAX - 1,))

    def _assert_oauth_client_secret(self, client_id: str, client_secret: str) -> None:
        """An application that was issued a secret proves it at the token endpoint."""
        registration = self._lookup_dcr_client(client_id)
        expected = registration["client_secret_hash"] if registration is not None else None
        if expected and not hmac.compare_digest(
                expected, hashlib.sha256(str(client_secret or "").encode("utf-8")).hexdigest()):
            raise OAuthClientAuthError("client authentication failed")

    def register_oauth_client(self, metadata: dict, *, supported_scopes=("drlink.ai", "offline_access")) -> dict:
        """RFC 7591 Dynamic Client Registration (public clients)."""
        if not isinstance(metadata, dict):
            raise ControlPlaneError("client metadata must be a JSON object")
        redirects = metadata.get("redirect_uris") or []
        if not isinstance(redirects, list) or not redirects:
            raise ControlPlaneError("redirect_uris is required")
        if len(redirects) > OAUTH_MAX_REDIRECTS:
            raise ControlPlaneError("too many redirect_uris")
        cleaned = []
        for item in redirects:
            cleaned.append(self._validate_oauth_redirect_uri(str(item)))
        # Exact-match only; reject open-prefix patterns
        for uri in cleaned:
            if "*" in uri:
                raise ControlPlaneError("wildcard redirect_uri is not allowed")
        auth_method = str(metadata.get("token_endpoint_auth_method") or "none").strip() or "none"
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            raise ControlPlaneError("unsupported token_endpoint_auth_method")
        requested_scope = str(metadata.get("scope") or " ".join(supported_scopes)).strip()
        requested_scopes = tuple(x for x in requested_scope.split() if x)
        allowed_scopes = tuple(str(x) for x in supported_scopes)
        if "drlink.ai" not in requested_scopes or any(x not in allowed_scopes for x in requested_scopes):
            raise ControlPlaneError("unsupported scope in registration")
        grant_types = metadata.get("grant_types") or ["authorization_code", "refresh_token"]
        if not isinstance(grant_types, list):
            raise ControlPlaneError("grant_types must be a list")
        for gt in grant_types:
            if str(gt) not in ("authorization_code", "refresh_token"):
                raise ControlPlaneError("unsupported grant_type in registration")
        client_id = "drcid_" + secrets.token_urlsafe(18)
        secret = None
        secret_hash = None
        if auth_method != "none":
            secret = "drcs_" + secrets.token_urlsafe(24)
            secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        now = utc_now_iso()
        self._prune_oauth_registrations()
        self.conn.execute(
            "INSERT INTO ai_oauth_dcr_clients(client_id, redirect_uris, token_endpoint_auth_method, "
            "client_secret_hash, client_name, metadata_url, scope, created_at) VALUES (?, ?, ?, ?, ?, '', ?, ?)",
            (
                client_id,
                "\n".join(cleaned),
                auth_method,
                secret_hash,
                str(metadata.get("client_name") or "")[:128],
                " ".join(requested_scopes),
                now,
            ),
        )
        issued = {
            "client_id": client_id,
            "client_id_issued_at": int(time.time()),
            "redirect_uris": cleaned,
            "token_endpoint_auth_method": auth_method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": " ".join(requested_scopes),
            "client_name": str(metadata.get("client_name") or "")[:128] or None,
        }
        if secret:
            issued["client_secret"] = secret
            issued["client_secret_expires_at"] = 0
        return {k: v for k, v in issued.items() if v is not None}

    def resolve_oauth_authorize_client(self, client_id: str, redirect_uri: str, *, _cimd_doc: Optional[dict] = None) -> dict:
        """Resolve static, DCR, or CIMD client for authorization."""
        redirect_uri = self._validate_oauth_redirect_uri(redirect_uri)
        # A DCR/CIMD registration identifies the application, not its user.
        # Older releases also wrote a principal-bound alias for the same ID.
        # The independent registration takes precedence without touching old
        # grants, codes, tokens or identity-owned static registrations.
        dcr = self._lookup_dcr_client(client_id) if _cimd_doc is None else None
        static = self._lookup_oauth_client(client_id)
        if static is not None and dcr is None and not str(client_id).startswith("https://"):
            allowed = self._redirect_uris_list(static["redirect_uris"])
            if not self._redirect_uri_registered(redirect_uri, allowed):
                raise ControlPlaneError("redirect_uri is not registered")
            principal = self.conn.execute(
                "SELECT * FROM ai_principals WHERE id = ? AND enabled = 1", (static["principal_id"],)
            ).fetchone()
            if principal is None:
                raise ControlPlaneError("AI Identity disabled or missing")
            if client_id.lower() != principal["name"].lower():
                raise ControlPlaneError("OAuth application registration missing; reconnect the client")
            return {
                "client_id": client_id,
                "principal_id": principal["id"],
                "principal_name": principal["name"],
                "redirect_uri": redirect_uri,
                "allowed_scopes": str(static["scope"] or "drlink.ai offline_access"),
                "unbound": False,
                "source": "static",
            }
        if dcr is not None:
            allowed = self._redirect_uris_list(dcr["redirect_uris"])
            if not self._redirect_uri_registered(redirect_uri, allowed):
                raise ControlPlaneError("redirect_uri is not registered")
            return {
                "client_id": client_id,
                "principal_id": self._ensure_oauth_unbound_principal(),
                "principal_name": OAUTH_UNBOUND_PRINCIPAL,
                "redirect_uri": redirect_uri,
                "allowed_scopes": str(dcr["scope"] or "drlink.ai offline_access"),
                "unbound": True,
                "source": "dcr",
            }
        # CIMD: HTTPS URL client_id with path
        if str(client_id).startswith("https://"):
            doc = _cimd_doc if _cimd_doc is not None else self._fetch_cimd_document(client_id)
            redirects = doc.get("redirect_uris") or []
            if not isinstance(redirects, list):
                raise ControlPlaneError("CIMD redirect_uris must be a list")
            allowed = [self._validate_oauth_redirect_uri(str(x)) for x in redirects]
            if not self._redirect_uri_registered(redirect_uri, allowed):
                raise ControlPlaneError("redirect_uri is not registered")
            now = utc_now_iso()
            cimd_scope = str(doc.get("scope") or "drlink.ai offline_access").strip()
            cimd_scopes = tuple(dict.fromkeys(x for x in cimd_scope.split() if x))
            if "drlink.ai" not in cimd_scopes or any(x not in ("drlink.ai", "offline_access") for x in cimd_scopes):
                raise ControlPlaneError("unsupported scope in CIMD metadata")
            values = ("\n".join(allowed), str(doc.get("client_name") or "cimd")[:128], client_id, " ".join(cimd_scopes), now, client_id)
            if not self.conn.execute(
                    "UPDATE ai_oauth_dcr_clients SET redirect_uris = ?, client_name = ?, metadata_url = ?, scope = ?, "
                    "created_at = ? WHERE client_id = ?", values).rowcount:
                self._prune_oauth_registrations()
                self.conn.execute(
                    "INSERT INTO ai_oauth_dcr_clients(redirect_uris, client_name, metadata_url, scope, created_at, client_id) "
                    "VALUES (?, ?, ?, ?, ?, ?)", values)
            return {
                "client_id": client_id,
                "principal_id": self._ensure_oauth_unbound_principal(),
                "principal_name": OAUTH_UNBOUND_PRINCIPAL,
                "redirect_uri": redirect_uri,
                "allowed_scopes": " ".join(cimd_scopes),
                "unbound": True,
                "source": "cimd",
            }
        raise ControlPlaneError("unknown OAuth client")

    def configure_ai_auth(self, name: str, mode: str) -> dict:
        principal = self.get_principal(name)
        if principal is None:
            raise ControlPlaneError("AI Identity not found: %s" % name)
        normalized = str(mode or "").strip().lower().replace("_", "-")
        if normalized in ("static", "static-bearer", "bearer"):
            normalized = "static-bearer"
        elif normalized == "oauth":
            normalized = "oauth"
        else:
            raise ControlPlaneError("Authentication type must be static-bearer or oauth")

        def write():
            now = utc_now_iso()
            subject = principal["name"] if normalized == "oauth" else ""
            self.conn.execute(
                "UPDATE ai_principals SET auth_mode = ?, oauth_subject = ?, row_version = row_version + 1, "
                "updated_at = ? WHERE id = ?",
                (normalized, subject, now, principal["id"]),
            )
            if normalized == "oauth":
                self.conn.execute(
                    "INSERT OR REPLACE INTO ai_oauth_clients(client_id, principal_id, redirect_uris, scope, created_at) "
                    "VALUES (?, ?, COALESCE((SELECT redirect_uris FROM ai_oauth_clients WHERE client_id = ?), ''), "
                    "COALESCE((SELECT scope FROM ai_oauth_clients WHERE client_id = ?), 'drlink.ai offline_access'), ?)",
                    (principal["name"], principal["id"], principal["name"], principal["name"], now),
                )
            return {
                "entity": {"type": "ai-principal", "id": principal["id"], "name": name},
                "operation": "configure-auth",
                "after": "authentication=%s" % normalized,
            }

        return self._mutate("set ai-identity %s authentication" % name, "configure credential", write)

    def add_oauth_redirect(self, name: str, uri: str) -> dict:
        principal = self.get_principal(name)
        if principal is None:
            raise ControlPlaneError("AI Identity not found: %s" % name)
        text = self._validate_oauth_redirect_uri(uri)

        def write():
            now = utc_now_iso()
            row = self.conn.execute(
                "SELECT redirect_uris, scope FROM ai_oauth_clients WHERE client_id = ?",
                (principal["name"],),
            ).fetchone()
            existing = [p for p in str(row["redirect_uris"] if row else "").split("\n") if p]
            allowed_scope = str(row["scope"] if row else "drlink.ai offline_access")
            if text not in existing:
                if len(existing) >= OAUTH_MAX_REDIRECTS:
                    raise ControlPlaneError("too many redirect_uris")
                existing.append(text)
            self.conn.execute(
                "INSERT OR REPLACE INTO ai_oauth_clients(client_id, principal_id, redirect_uris, scope, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (principal["name"], principal["id"], "\n".join(existing), allowed_scope, now),
            )
            self.conn.execute(
                "UPDATE ai_principals SET auth_mode = 'oauth', oauth_subject = ?, row_version = row_version + 1, "
                "updated_at = ? WHERE id = ?",
                (principal["name"], now, principal["id"]),
            )
            return {
                "entity": {"type": "ai-principal", "id": principal["id"], "name": name},
                "operation": "configure-oauth-redirect",
            }

        return self._mutate("set ai-identity %s oauth-redirect" % name, "configure credential", write)

    def _oauth_pending_full(self, client_id: str, source: str) -> str:
        """Whose limit allows no further waiting request, or "". Empty ``source`` (not HTTP) has no limit of its own."""
        waiting = lambda where="", *values: int(self.conn.execute(  # noqa: E731
            "SELECT COUNT(*) FROM ai_oauth_pending" + where, values).fetchone()[0])
        if waiting(" WHERE client_id = ?", client_id) >= OAUTH_PENDING_MAX_PER_CLIENT:
            return "client"
        if source and waiting(" WHERE source_addr = ?", source) >= OAUTH_PENDING_MAX_PER_SOURCE:
            return "source"
        return "global" if waiting() >= OAUTH_PENDING_MAX_GLOBAL else ""

    def create_oauth_pending(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str,
        state: str = "",
        source: str = "",
        scope: str = "drlink.ai offline_access",
    ) -> dict:
        if not PKCE_CHALLENGE_RE.fullmatch(str(code_challenge or "")):
            raise ControlPlaneError("code_challenge must be the 43 characters of an S256 challenge")
        requested_scopes = tuple(dict.fromkeys(x for x in str(scope or "drlink.ai offline_access").split() if x))
        if "drlink.ai" not in requested_scopes or any(x not in ("drlink.ai", "offline_access") for x in requested_scopes):
            raise ControlPlaneError("unsupported OAuth scope")
        requested_scope = " ".join(requested_scopes)
        # CIMD metadata is fetched before the DB lock so a slow peer cannot stall admission.
        cimd_doc = None
        with self._db_lock:
            known = self._lookup_dcr_client(client_id)
            # A client that describes itself at its URL can change or withdraw a redirect there.
            dcr_known = known is not None and (
                not known["metadata_url"] or known["created_at"] > self._iso_plus_seconds(-CIMD_REFRESH_SECONDS))
            fetch = not dcr_known and str(client_id).startswith("https://")
            if fetch:
                self._sweep_expired_oauth_pending()
                full = self._oauth_pending_full(client_id, str(source or "").strip())
                if full:
                    raise OAuthPendingCapacityError(full)
        if fetch:
            try:
                cimd_doc = self._fetch_cimd_document(client_id, str(source or "").strip())
            except CimdUnavailableError:
                # A known application signs in with what it last said, for one more period at most.
                # An answer that withdraws or changes something is not this error.
                if known is None or known["created_at"] <= self._iso_plus_seconds(-2 * CIMD_REFRESH_SECONDS):
                    raise
        pending_id = _new_id("oap")
        completion_token = secrets.token_urlsafe(32)
        now = utc_now_iso()
        expires_at = self._iso_plus_seconds(OAUTH_PENDING_TTL)
        # Public authorize passes the trusted request source. Empty means a non-HTTP
        # caller; those admissions stay under the per-client and global caps only.
        admission_source = str(source or "").strip()
        with self._db_lock:
            resolved = self.resolve_oauth_authorize_client(
                client_id, redirect_uri, _cimd_doc=cimd_doc
            )
            allowed_scopes = tuple(
                x for x in str(resolved.get("allowed_scopes") or "drlink.ai offline_access").split() if x
            )
            if any(x not in allowed_scopes for x in requested_scopes):
                raise OAuthScopeError("requested OAuth scope exceeds registered client scope")
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self._sweep_expired_oauth_pending()
                full = self._oauth_pending_full(client_id, admission_source)
                if full:
                    # Persist expiry reclamation even when the new row is refused.
                    self._commit_open_transaction()
                    raise OAuthPendingCapacityError(full)
                self.conn.execute(
                    "INSERT INTO ai_oauth_pending(id, principal_id, client_id, redirect_uri, code_challenge, resource, scope, state, "
                    "created_at, completion_token, status, expires_at, decision_at, consumed_at, code_plain, source_addr) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, '', '', '', ?)",
                    (
                        pending_id,
                        resolved["principal_id"],
                        client_id,
                        resolved["redirect_uri"],
                        code_challenge,
                        resource or "",
                        requested_scope,
                        state or "",
                        now,
                        completion_token,
                        expires_at,
                        admission_source,
                    ),
                )
                self._commit_open_transaction()
            except OAuthPendingCapacityError:
                raise
            except Exception:
                self._rollback_open_transaction()
                raise
        return {
            "id": pending_id,
            "principal": resolved["principal_name"],
            "client_id": client_id,
            "unbound": bool(resolved.get("unbound")),
            "source": resolved.get("source"),
            "completion_token": completion_token,
            "expires_at": expires_at,
        }

    def _sweep_expired_oauth_pending(self) -> None:
        """Drop expired pending transactions and any unused authorization codes they hold."""
        rows = self.conn.execute("SELECT * FROM ai_oauth_pending").fetchall()
        for row in rows:
            if self._oauth_pending_expired(row):
                self._expire_oauth_pending_row(row)

    def _oauth_pending_expired(self, row) -> bool:
        expires = str(row["expires_at"] or "").strip()
        if not expires:
            return False
        try:
            exp = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        except ValueError:
            return True
        return datetime.now(timezone.utc) >= exp

    def _expire_oauth_pending_row(self, row) -> None:
        """Drop an expired pending/approved/denied transaction and any unused code."""
        code_plain = str(row["code_plain"] or "").strip()
        if code_plain:
            digest = hashlib.sha256(code_plain.encode("utf-8")).hexdigest()
            self.conn.execute(
                "DELETE FROM ai_oauth_codes WHERE code_hash = ? AND used_at IS NULL",
                (digest,),
            )
        self.conn.execute("DELETE FROM ai_oauth_pending WHERE id = ?", (row["id"],))

    def _oauth_approval_lifecycle_error(self, name: str) -> ControlPlaneError:
        """Revoked, disabled and unverified identities stay fail-closed. Approval does not revive them."""
        row = self.get_principal(name)
        if row is not None and str(row["credential_status"] or "").lower() == "revoked":
            step = ("Approval leaves a revoked identity revoked. Take it back into use first, then approve again:\n"
                    "  set ai-identity %s rotate" % name)
        elif row is not None and not row["enabled"]:
            step = "The AI Identity is disabled by configuration (enabled: false). Approval does not enable it."
        else:
            step = "Verify the AI Identity explicitly before OAuth approval:\n  set ai-identity %s" % name
        return ControlPlaneError(
            "ERROR:\nAI Identity '%s' is revoked, disabled or not VERIFIED.\n\n%s\n\n"
            "No changes were applied." % (name, step)
        )

    def approve_oauth_pending(
        self, pending_id: str, principal_name: Optional[str] = None, *, retain_for_browser: bool = True
    ) -> dict:
        def approve():
            return self._approve_oauth_pending_in_batch(pending_id, principal_name, retain_for_browser=retain_for_browser)

        if retain_for_browser:
            return self._decide_oauth_pending(pending_id, "approve", principal_name, approve)
        with self.batch():      # the sign-in of an identity that is verified already
            before = self.conn.execute("SELECT client_id, principal_id FROM ai_oauth_pending WHERE id = ?", (pending_id,)).fetchone()
            answer = approve()
            self._audit(revision=self.current_revision() or None, action="oauth sign-in", entity_type="ai-identity",
                        entity_id=before["principal_id"], operation="oauth-sign-in",
                        after="application=%s request=%s" % (before["client_id"], pending_id))
            return answer

    def _decide_oauth_pending(self, pending_id: str, decision: str, named: Optional[str], decide: Callable[[], dict]) -> dict:
        """Who let which application in, or kept it out, stays on record. An answer that is repeated is not a decision."""
        before = self.conn.execute("SELECT status, client_id FROM ai_oauth_pending WHERE id = ?", (pending_id,)).fetchone()
        if before is None or before["status"] != "pending":
            with self.batch():
                return decide()
        answer = {}

        def write():
            answer.update(decide())
            bound = self.conn.execute(
                "SELECT i.id, i.name FROM ai_oauth_pending p JOIN ai_principals i ON i.id = p.principal_id WHERE p.id = ?",
                (pending_id,)).fetchone()
            return {"entity": {"type": "ai-identity", "id": bound["id"] if bound else "", "name": bound["name"] if bound else ""},
                    "operation": "oauth-" + decision, "after": "application=%s request=%s" % (before["client_id"], pending_id)}

        self._mutate("set ai-identity %s %s %s" % (named or "-", decision, pending_id), "OAuth request: %s" % decision, write)
        return answer

    def _approve_oauth_pending_in_batch(
        self, pending_id: str, principal_name: Optional[str] = None, *, retain_for_browser: bool = True
    ) -> dict:
        row = self.conn.execute("SELECT * FROM ai_oauth_pending WHERE id = ?", (pending_id,)).fetchone()
        if row is None:
            raise OAuthRequestError("OAuth request not found", "not_found")
        if principal_name:
            bound = self.conn.execute("SELECT name FROM ai_principals WHERE id=?", (row["principal_id"],)).fetchone()
            if bound is None or (bound["name"] != OAUTH_UNBOUND_PRINCIPAL
                                 and bound["name"].lower() != principal_name.lower()):
                raise OAuthRequestError(
                    "pending OAuth request is bound to a different AI Identity", "wrong_identity",
                    bound_identity=(bound["name"] if bound is not None else None))
        status = str(row["status"] or "pending")
        if str(row["consumed_at"] or "").strip():
            raise OAuthRequestError("OAuth request already completed", "completed")
        if status == "denied":
            raise OAuthRequestError("OAuth request was denied", "denied")
        if self._oauth_pending_expired(row):
            self._expire_oauth_pending_row(row)
            raise OAuthRequestError("OAuth request expired", "expired")
        if status == "approved":
            # Idempotent confirmation while browser has not continued yet.
            # Do not re-emit the authorization code; browser /oauth/continue delivers it once.
            out = {
                "redirect_uri": row["redirect_uri"],
                "state": row["state"],
                "resource": row["resource"],
                "completion_token": row["completion_token"],
                "status": "approved",
            }
            if not retain_for_browser and str(row["code_plain"] or "").strip():
                out["code"] = row["code_plain"]
            return out
        if status != "pending":
            raise OAuthRequestError("OAuth request is not pending", "not_pending")
        principal = self.conn.execute(
            "SELECT * FROM ai_principals WHERE id = ?", (row["principal_id"],)
        ).fetchone()
        unbound = principal is not None and principal["name"] == OAUTH_UNBOUND_PRINCIPAL
        first_identity_approval = False
        if principal is not None and self.is_legacy_oauth_binding(row["client_id"], principal["name"]):
            # A pre-upgrade pending application request may already have been
            # attributed to the first account. Never rebind or approve it on
            # ambiguous evidence; the browser must initiate a fresh request.
            raise ControlPlaneError(
                "Legacy OAuth application request was bound before approval; "
                "start a new OAuth request and approve it for the intended AI Identity"
            )
        if unbound:
            if self._lookup_dcr_client(row["client_id"]) is None:
                raise ControlPlaneError("OAuth application registration missing; reconnect the client")
            if not principal_name:
                raise ControlPlaneError(
                    "DCR/CIMD OAuth approval requires an AI Identity: "
                    "set ai-identity <AI-IDENTITY> approve %s" % pending_id
                )
            target = self.get_principal(principal_name)
            if target is None:
                # An operator-approved DCR/CIMD request is the first opportunity
                # to name a new AI Identity. It is NOT authentication: the
                # identity remains untrusted until the browser returns an
                # authorization code and the client proves its PKCE verifier.
                name = _validate_name(principal_name, "AI Identity name")
                if name == OAUTH_UNBOUND_PRINCIPAL:
                    raise ControlPlaneError("reserved AI Identity name")
                now = utc_now_iso()
                self.conn.execute(
                    "INSERT INTO ai_principals(id, name, description, enabled, "
                    "credential_status, auth_mode, row_version, created_at, updated_at) "
                    "VALUES (?, ?, '', 1, 'pending', 'oauth', 1, ?, ?)",
                    (_new_id("aipr"), name, now, now),
                )
                target = self.get_principal(name)
                first_identity_approval = True
            elif not int(target["enabled"] or 0):
                raise self._oauth_approval_lifecycle_error(target["name"])
            elif str(target["credential_status"] or "").lower() not in ("verified", "active"):
                # Repeat an explicit operator consent for a first-time identity
                # whose previous approved code has not verified it yet.
                # A normal wizard-staged or revoked identity has no marker.
                marker = self.conn.execute(
                    "SELECT value FROM system_meta WHERE key = ?",
                    ("oauth_operator_bootstrap:%s" % target["id"],),
                ).fetchone()
                if str(target["credential_status"] or "").lower() != "pending" or marker is None:
                    raise self._oauth_approval_lifecycle_error(target["name"])
                first_identity_approval = True
            # Bind this authorization transaction to the approved principal,
            # never the reusable DCR/CIMD application identifier. Codes and
            # tokens below already carry the immutable principal_id.
            now = utc_now_iso()
            self.conn.execute(
                "UPDATE ai_principals SET auth_mode = 'oauth', oauth_subject = COALESCE(NULLIF(oauth_subject, ''), ?), "
                "row_version = row_version + 1, updated_at = ? WHERE id = ? "
                # What does not change must not end the running jobs of this identity.
                "AND (auth_mode IS NOT 'oauth' OR COALESCE(oauth_subject, '') = '')",
                (target["name"], now, target["id"]),
            )
            principal_id = target["id"]
        else:
            if principal is None:
                raise ControlPlaneError("AI Identity missing")
            if not int(principal["enabled"] or 0):
                raise self._oauth_approval_lifecycle_error(principal["name"])
            # pending: in-progress verification ceremony (stage_ai_identity_oauth).
            # verified/active: already trusted. none and other untrusted states are not.
            if str(principal["credential_status"] or "").lower() not in ("pending", "verified", "active"):
                raise self._oauth_approval_lifecycle_error(principal["name"])
            if principal_name and str(principal["name"]).lower() != str(principal_name).lower():
                raise OAuthRequestError(
                    "pending OAuth request is bound to a different AI Identity", "wrong_identity",
                    bound_identity=principal["name"])
            principal_id = principal["id"]
        now = utc_now_iso()
        if first_identity_approval:
            # Keep a one-use fingerprint of the explicit operator bootstrap.
            # Supersede the previous unfinished ceremony without leaving
            # a dormant bearer token/code that might gain trust later.
            bootstrap_key = "oauth_operator_bootstrap:%s" % principal_id
            prior = self.conn.execute(
                "SELECT value FROM system_meta WHERE key = ?", (bootstrap_key,)
            ).fetchone()
            if prior is not None:
                self.conn.execute(
                    "DELETE FROM ai_oauth_codes WHERE code_hash = ? AND principal_id = ? "
                    "AND used_at IS NULL",
                    (str(prior["value"]), principal_id),
                )
                stale_approvals = self.conn.execute(
                    "SELECT id, client_id FROM ai_oauth_pending WHERE principal_id = ? "
                    "AND status = 'approved' AND consumed_at = ''", (principal_id,)
                ).fetchall()
                for stale in stale_approvals:
                    _transitions.transition(
                        self.conn, "ai_oauth_pending", stale["id"], frm="approved", to="denied",
                        client_id=stale["client_id"],
                        updates={"decision_at": now, "code_plain": ""})
            self.conn.execute(
                "INSERT OR REPLACE INTO system_meta(key, value) VALUES (?, ?)",
                (bootstrap_key, "approval:" + str(pending_id)),
            )
        if retain_for_browser:
            _transitions.transition(
                self.conn, "ai_oauth_pending", pending_id, frm="pending", to="approved",
                client_id=row["client_id"],
                updates={"decision_at": now, "principal_id": principal_id},
            )
            # Browser /oauth/continue makes the code and is its sole production delivery boundary.
            return {
                "redirect_uri": row["redirect_uri"],
                "state": row["state"],
                "resource": row["resource"],
                "completion_token": row["completion_token"],
                "status": "approved",
            }
        # Auto-approve / direct redirect: code is delivered immediately; drop pending.
        code = self._issue_oauth_code(row, principal_id)
        self.conn.execute("DELETE FROM ai_oauth_pending WHERE id = ?", (pending_id,))
        return {
            "code": code,
            "redirect_uri": row["redirect_uri"],
            "state": row["state"],
            "resource": row["resource"],
            "completion_token": row["completion_token"],
            "status": "approved",
        }

    def _issue_oauth_code(self, row, principal_id: str) -> str:
        """The one-time code of an approved request; only its digest is stored."""
        code = "drc_" + secrets.token_urlsafe(24)
        digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
        self.conn.execute("DELETE FROM ai_oauth_codes WHERE expires_at < ?", (self._iso_plus_seconds(-86400),))
        self.conn.execute(
            "INSERT INTO ai_oauth_codes(code_hash, principal_id, client_id, redirect_uri, code_challenge, resource, scope, expires_at, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (digest, principal_id, row["client_id"], row["redirect_uri"], row["code_challenge"], row["resource"],
             str(row["scope"] or "drlink.ai"), self._iso_plus_seconds(300), utc_now_iso()))
        self.conn.execute(
            "UPDATE system_meta SET value = ? WHERE key = ? AND value = ?",
            (digest, "oauth_operator_bootstrap:%s" % principal_id, "approval:" + str(row["id"])))
        return code

    def deny_oauth_pending(self, pending_id: str, *, principal_name: Optional[str] = None) -> dict:
        row = self.conn.execute("SELECT * FROM ai_oauth_pending WHERE id = ?", (pending_id,)).fetchone()
        if row is None:
            raise OAuthRequestError("OAuth request not found", "not_found")
        if principal_name:
            bound = self.conn.execute("SELECT name FROM ai_principals WHERE id=?", (row["principal_id"],)).fetchone()
            if bound is None or (bound["name"] != OAUTH_UNBOUND_PRINCIPAL
                                 and bound["name"].lower() != principal_name.lower()):
                raise OAuthRequestError(
                    "pending OAuth request is bound to a different AI Identity", "wrong_identity",
                    bound_identity=(bound["name"] if bound is not None else None))
        if str(row["consumed_at"] or "").strip():
            raise OAuthRequestError("OAuth request already completed", "completed")
        status = str(row["status"] or "pending")
        if status == "denied":
            return {
                "status": "denied",
                "redirect_uri": row["redirect_uri"],
                "state": row["state"],
                "completion_token": row["completion_token"],
            }
        if status == "approved":
            raise OAuthRequestError("OAuth request already approved", "already_approved")
        if self._oauth_pending_expired(row):
            self._expire_oauth_pending_row(row)
            raise OAuthRequestError("OAuth request expired", "expired")
        now = utc_now_iso()

        def deny():
            _transitions.transition(
                self.conn, "ai_oauth_pending", pending_id, frm="pending", to="denied",
                client_id=row["client_id"],
                updates={"decision_at": now, "code_plain": ""})
            return {"status": "denied", "redirect_uri": row["redirect_uri"], "state": row["state"],
                    "completion_token": row["completion_token"]}

        return self._decide_oauth_pending(pending_id, "deny", principal_name, deny)

    def complete_oauth_pending_browser(self, completion_token: str) -> dict:
        """Browser completion for manual consent. Token is unguessable and single-use."""
        token = str(completion_token or "").strip()
        if not token:
            raise ControlPlaneError("completion token is required")
        with self._db_lock:
            return self._complete_oauth_pending_browser_locked(token)

    def _claim_oauth_row(self, table: str, key: str, value: str, column: str, unclaimed: str, now: str):
        """Take a one-time row, or return None when another request already has it.

        The write lock is held from the check to the change, across threads'
        connections and Bridge processes. UPDATE ... RETURNING would say the same in
        one statement, but needs SQLite 3.35: Enterprise Linux 8 and 9 have less.
        """
        with self._db_lock, self.batch():
            row = self.conn.execute(
                "SELECT * FROM %s WHERE %s = ? AND %s" % (table, key, unclaimed), (value,)).fetchone()
            if row is not None:
                self.conn.execute("UPDATE %s SET %s = ? WHERE %s = ?" % (table, column, key), (now, value))
        return row

    def _complete_oauth_pending_browser_locked(self, token: str) -> dict:
        row = self.conn.execute(
            "SELECT * FROM ai_oauth_pending WHERE completion_token = ?", (token,)
        ).fetchone()
        if row is None:
            raise ControlPlaneError("OAuth continuation not found")
        if str(row["consumed_at"] or "").strip():
            raise ControlPlaneError("OAuth continuation already used")
        # Expiry bounds the whole transaction, including post-approval continuation.
        if self._oauth_pending_expired(row):
            self._expire_oauth_pending_row(row)
            raise OAuthRequestError("OAuth request expired", "expired")
        status = str(row["status"] or "pending")
        if status == "pending":
            # The waiting page must distinguish an unbound DCR/CIMD request
            # from a client already bound to an AI Identity. This is only
            # display metadata, never a consent or authorization decision.
            principal = self.conn.execute(
                "SELECT name FROM ai_principals WHERE id = ?", (row["principal_id"],)
            ).fetchone()
            return {
                "status": "pending",
                "id": row["id"],
                "expires_at": row["expires_at"],
                "unbound": principal is None or principal["name"] == OAUTH_UNBOUND_PRINCIPAL,
            }
        now = utc_now_iso()
        claimed = self._claim_oauth_row(
            "ai_oauth_pending", "id", row["id"], "consumed_at", "consumed_at = ''", now)
        if claimed is None:
            raise ControlPlaneError("OAuth continuation already used")
        status = str(claimed["status"] or "")
        redirect_uri = claimed["redirect_uri"]
        state = claimed["state"]
        # Drop the pending row after consumption so tokens cannot be replayed.
        with self.batch():
            self.conn.execute("DELETE FROM ai_oauth_pending WHERE id = ?", (row["id"],))
            code = self._issue_oauth_code(claimed, claimed["principal_id"]) if status == "approved" else ""
        if status == "denied":
            return {
                "status": "denied",
                "redirect_uri": redirect_uri,
                "state": state,
                "error": "access_denied",
                "error_description": "The resource owner denied the request",
            }
        if status != "approved":
            raise ControlPlaneError("OAuth request is not completable")
        return {
            "status": "approved",
            "redirect_uri": redirect_uri,
            "state": state,
            "code": code,
        }

    def issue_oauth_access_token(
        self,
        *,
        principal_id: str,
        client_id: str,
        resource: str,
        ttl: int = OAUTH_ACCESS_TTL,
        include_refresh: bool = False,
        rotated_from: Optional[str] = None,
        scope: str = "drlink.ai",
        family: Optional[str] = None,
    ) -> dict:
        granted = tuple(dict.fromkeys(x for x in str(scope or "drlink.ai").split() if x))
        if "drlink.ai" not in granted or any(x not in ("drlink.ai", "offline_access") for x in granted):
            raise ControlPlaneError("unsupported OAuth scope")
        granted_scope = " ".join(granted)
        token = "drauth_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        fp = digest[:12]
        now = utc_now_iso()
        self.conn.execute("DELETE FROM ai_oauth_tokens WHERE expires_at < ?", (self._iso_plus_seconds(-86400),))
        self.conn.execute(
            "INSERT INTO ai_oauth_tokens(token_hash, principal_id, client_id, resource, expires_at, fingerprint, created_at, kind, rotated_from, family) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'access', ?, ?)",
            (digest, principal_id, client_id, resource or "", self._iso_plus_seconds(ttl), fp, now, rotated_from, family),
        )
        issued = {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": int(ttl),
            "scope": granted_scope,
        }
        if include_refresh and "offline_access" in granted:
            refresh = "drref_" + secrets.token_urlsafe(32)
            rdigest = hashlib.sha256(refresh.encode("utf-8")).hexdigest()
            self.conn.execute(
                "INSERT INTO ai_oauth_tokens(token_hash, principal_id, client_id, resource, expires_at, fingerprint, created_at, kind, rotated_from, family) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'refresh', ?, ?)",
                (
                    rdigest,
                    principal_id,
                    client_id,
                    resource or "",
                    self._iso_plus_seconds(OAUTH_REFRESH_TTL),
                    rdigest[:12],
                    now,
                    rotated_from,
                    family,
                ),
            )
            issued["refresh_token"] = refresh
        return issued

    def client_credentials_token(self, client_id: str, client_secret: str, resource: str) -> Optional[dict]:
        principal = self.authenticate_static_bearer(client_secret)
        if principal is None:
            return None
        if str(principal["name"]).lower() != str(client_id or "").lower():
            return None
        if not resource:
            raise ControlPlaneError("resource is required")
        return self.issue_oauth_access_token(
            principal_id=principal["id"], client_id=client_id, resource=resource, include_refresh=False, scope="drlink.ai"
        )

    def exchange_authorization_code(
        self, *, code: str, verifier: str, redirect_uri: str, resource: str, client_id: str, client_secret: str = ""
    ) -> Optional[dict]:
        self._assert_oauth_client_secret(client_id, client_secret)
        digest = hashlib.sha256(str(code or "").encode("utf-8")).hexdigest()
        row = self.conn.execute(
            "SELECT * FROM ai_oauth_codes WHERE code_hash = ? AND used_at IS NULL", (digest,)
        ).fetchone()
        if row is None:
            return None
        if row["expires_at"] <= utc_now_iso():
            return None
        if not resource:
            raise ControlPlaneError("resource is required")
        if row["client_id"] != client_id or row["redirect_uri"] != redirect_uri:
            return None
        if resource != row["resource"]:
            return None
        if self._pkce_s256(verifier) != row["code_challenge"]:
            return None
        principal = self.conn.execute(
            "SELECT name, enabled, credential_status, auth_mode "
            "FROM ai_principals WHERE id = ?",
            (row["principal_id"],),
        ).fetchone()
        if (
            principal is None
            or principal["name"] == OAUTH_UNBOUND_PRINCIPAL
            or not int(principal["enabled"] or 0)
        ):
            return None
        status = str(principal["credential_status"] or "").lower()
        if status in ("revoked", "disabled"):
            return None
        bootstrap_key = "oauth_operator_bootstrap:%s" % row["principal_id"]
        marker = self.conn.execute(
            "SELECT value FROM system_meta WHERE key = ?", (bootstrap_key,)
        ).fetchone()
        first_identity_proven = (
            status == "pending"
            and str(principal["auth_mode"] or "").lower() == "oauth"
            and marker is not None
            and str(marker["value"]) == digest
        )
        if status == "pending" and marker is not None and not first_identity_proven:
            # This code belongs to an older superseded first-identity
            # consent, not the currently operator-approved one.
            return None
        # Atomically claim the code, including across concurrent exchange
        # requests. Wrong PKCE/client/redirect/resource never reach this step.
        claimed = self._claim_oauth_row(
            "ai_oauth_codes", "code_hash", digest, "used_at", "used_at IS NULL", utc_now_iso())
        if claimed is None:
            return None
        if first_identity_proven:
            # Only this operator-approved NEW identity earns trust here.
            # Normal wizard-pending identities keep their separate lifecycle.
            self.conn.execute(
                "UPDATE ai_principals SET credential_status = 'verified', "
                "row_version = row_version + 1, updated_at = ? "
                "WHERE id = ? AND enabled = 1 AND credential_status = 'pending' "
                "AND auth_mode = 'oauth'",
                (utc_now_iso(), row["principal_id"]),
            )
            self.conn.execute("DELETE FROM system_meta WHERE key = ?", (bootstrap_key,))
            # Authentication establishes identity only. Authorization is configured separately.
        self.conn.execute(
            "UPDATE ai_oauth_dcr_clients SET used_at = ? WHERE client_id = ? AND used_at = ''", (utc_now_iso(), client_id))
        return self.issue_oauth_access_token(
            family=digest,
            principal_id=row["principal_id"],
            client_id=client_id,
            resource=row["resource"] or resource,
            include_refresh=("offline_access" in str(row["scope"] or "").split()),
            scope=str(row["scope"] or "drlink.ai"),
        )

    def exchange_refresh_token(
        self, *, refresh_token: str, client_id: str, resource: str, client_secret: str = ""
    ) -> Optional[dict]:
        self._assert_oauth_client_secret(client_id, client_secret)
        digest = hashlib.sha256(str(refresh_token or "").encode("utf-8")).hexdigest()
        # The old token ends, and the new ones exist, together or not at all.
        with self._db_lock, self.batch():
            return self._exchange_refresh_token(digest, client_id, resource, utc_now_iso())

    def _exchange_refresh_token(self, digest: str, client_id: str, resource: str, now: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT t.* FROM ai_oauth_tokens t "
            "JOIN ai_principals p ON p.id = t.principal_id "
            "WHERE t.token_hash = ? AND t.kind = 'refresh' AND t.client_id = ? "
            "AND t.expires_at > ? AND p.enabled = 1 "
            "AND lower(p.credential_status) IN ('verified', 'active')",
            (digest, str(client_id or ""), now),
        ).fetchone()
        if row is not None and row["revoked_at"] is not None and not self._answer_was_lost(row):
            row = None
        if row is None:
            self._end_replayed_oauth_family(digest, client_id)
            return None
        stored = str(row["resource"] or "")
        if str(resource or stored) != stored:
            return None
        if row["revoked_at"] is None:
            self.conn.execute("UPDATE ai_oauth_tokens SET revoked_at = ? WHERE token_hash = ?", (now, digest))
        # Rotate: the tokens of this sign-in end, not those of another one of the same application.
        self._revoke_oauth_family(row, now)
        return self.issue_oauth_access_token(
            family=row["family"] or digest,
            principal_id=row["principal_id"],
            client_id=row["client_id"],
            resource=stored,
            include_refresh=True,
            rotated_from=digest,
            scope="drlink.ai offline_access",
        )

    def _answer_was_lost(self, row) -> bool:
        """A client repeats an exchange at once when no answer arrived; what was issued then is still unused.

        It gets new tokens and the unused ones end. After that moment, or when one of
        the issued tokens has been used or revoked, the old one is worth nothing.
        """
        if row["family"] is None or row["revoked_at"] < self._iso_plus_seconds(-OAUTH_REFRESH_RETRY_SECONDS):
            return False
        issued = self.conn.execute(
            "SELECT 1 FROM ai_oauth_tokens WHERE rotated_from = ? AND kind = 'refresh' AND revoked_at IS NULL",
            (row["token_hash"],)).fetchone()
        used = self.conn.execute(
            "SELECT 1 FROM ai_oauth_tokens WHERE family = ? AND kind = 'access' AND created_at >= ? AND used_at IS NOT NULL",
            (row["family"], row["revoked_at"])).fetchone()
        return issued is not None and used is None

    def _revoke_oauth_family(self, row, now: str) -> None:
        """End one sign-in: every token that goes back to the same authorization."""
        self.conn.execute(
            "UPDATE ai_oauth_tokens SET revoked_at = ? WHERE client_id IS ? AND resource = ? "
            "AND principal_id = ? AND family IS ? AND revoked_at IS NULL",
            (now, row["client_id"], row["resource"], row["principal_id"], row["family"]),
        )

    def _end_replayed_oauth_family(self, digest: str, client_id: str) -> None:
        """A refresh token that was exchanged long ago comes back: somebody has a copy.

        Who of the two is the owner cannot be told, so the sign-in ends for both.
        A client that repeats a request whose answer got lost does so at once.
        """
        row = self.conn.execute(
            "SELECT * FROM ai_oauth_tokens WHERE token_hash = ? AND kind = 'refresh' AND client_id = ? AND family IS NOT NULL "
            "AND revoked_at < ? AND token_hash IN (SELECT rotated_from FROM ai_oauth_tokens WHERE rotated_from IS NOT NULL)",
            (digest, str(client_id or ""), self._iso_plus_seconds(-OAUTH_REFRESH_RETRY_SECONDS))).fetchone()
        if row is not None:
            LOG.warning("a used refresh token was presented again; the sign-in %s has ended", str(row["family"])[:12])
            self._revoke_oauth_family(row, utc_now_iso())

    def revoke_oauth_credential(self, token: str) -> bool:
        digest = hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
        now = utc_now_iso()
        row = self.conn.execute(
            "SELECT * FROM ai_oauth_tokens WHERE token_hash = ? AND revoked_at IS NULL", (digest,)
        ).fetchone()
        if row is None:
            return False
        self._revoke_oauth_family(row, now)
        return True

    def authenticate_static_bearer(self, token: str) -> Optional[sqlite3.Row]:
        digest = hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
        return self.conn.execute(
            "SELECT * FROM ai_principals WHERE credential_hash = ? AND credential_status = 'active' AND enabled = 1",
            (digest,),
        ).fetchone()

    def authenticate_oauth_token(self, token: str, resource: Optional[str] = None) -> Optional[sqlite3.Row]:
        digest = hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
        now = utc_now_iso()
        row = self.conn.execute(
            "SELECT t.* FROM ai_oauth_tokens t "
            "JOIN ai_principals p ON p.id = t.principal_id "
            "WHERE t.token_hash = ? AND t.kind = 'access' AND t.revoked_at IS NULL AND t.expires_at > ? "
            "AND p.enabled = 1 AND lower(p.credential_status) IN ('verified', 'active') AND p.name != ?",
            (digest, now, OAUTH_UNBOUND_PRINCIPAL),
        ).fetchone()
        if row is None:
            return None
        stored = str(row["resource"] or "")
        if str(resource or "") != stored:
            return None
        if row["used_at"] is None:  # proves that the answer with this token arrived
            self.conn.execute("UPDATE ai_oauth_tokens SET used_at = ? WHERE token_hash = ?", (now, digest))
            self.commit_if_autonomous()
        return self.conn.execute("SELECT * FROM ai_principals WHERE id = ?", (row["principal_id"],)).fetchone()

    def authenticate_principal(self, token: str, resource: Optional[str] = None) -> Optional[sqlite3.Row]:
        self._ensure_live_conn()
        text = str(token or "")
        if text.startswith("drref_"):
            # Refresh tokens are not MCP access credentials.
            return None
        if text.startswith("drauth_"):
            row = self.authenticate_oauth_token(text, resource=resource)
        else:
            row = self.authenticate_static_bearer(text)
            if row is None and not text.startswith("drk_"):
                row = self.authenticate_oauth_token(text, resource=resource)
        if row is not None:
            self._touch_principal(row["id"], row["last_seen"])
        return row

    def _ai_agent_credential_key(self, client_id: str) -> str:
        return "ai_agent_hash:%s" % client_id

    def _ai_job_spool_dir(self) -> Path:
        # Canonicalize the parent so platform-standard ancestor links such as
        # macOS /var -> /private/var are resolved once. The ai-jobs leaf is
        # deliberately appended after resolution and remains lstat/O_NOFOLLOW
        # checked by _check_spool_path_components and the file operations.
        return Path(os.path.realpath(os.path.join(self.root or "/", "var/lib/drlink/runtime")), "ai-jobs")

    def _ai_job_spool_path(self, job_id: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(job_id or ""))
        return self._ai_job_spool_dir() / ("%s.json" % safe)

    @staticmethod
    def _check_spool_path_components(directory: Path, *, allow_missing_leaf: bool = False) -> None:
        """Reject symlink/non-directory ancestors before touching spool paths."""
        names = os.path.abspath(directory).split(os.sep)
        for index in range(1, len(names) + 1):
            try:
                info = os.lstat(os.sep.join(names[:index]) or os.sep)
            except FileNotFoundError:
                if allow_missing_leaf and index == len(names):
                    return
                continue
            if stat.S_ISLNK(info.st_mode):
                raise ControlPlaneError("AI result spool path contains a symlink")
            if not stat.S_ISDIR(info.st_mode):
                raise ControlPlaneError("AI result spool %s is not a directory"
                                        % ("path" if index == len(names) else "parent"))

    @staticmethod
    def _read_ai_job_spool_file(path: Path) -> bytes:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ControlPlaneError("AI job output is not a regular file")
            if info.st_size > AI_JOB_SPOOL_RESULT_MAX_BYTES:
                raise ControlPlaneError("AI job output exceeds the spool result bound")
            chunks = []
            remaining = AI_JOB_SPOOL_RESULT_MAX_BYTES + 1
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > AI_JOB_SPOOL_RESULT_MAX_BYTES:
                raise ControlPlaneError("AI job output exceeds the spool result bound")
            return raw
        finally:
            os.close(fd)

    def issue_agent_credential(self, client_id: str, *, rotate: bool = False) -> Optional[str]:
        """Issue a one-time plaintext AI agent bearer token (hash stored server-side).

        Production Managed Host workers should prefer enrolled management identity
        claim/complete over long-lived bearer tokens. This bearer path remains for
        hermetic tests and optional bridge-local agent loops behind an explicit
        test seam.
        """
        client = self.conn.execute(
            "SELECT id, trust_status FROM clients WHERE id = ?", (client_id,)
        ).fetchone()
        if client is None or str(client["trust_status"] or "") != "trusted":
            return None
        key = self._ai_agent_credential_key(client_id)
        existing = self.conn.execute("SELECT value FROM system_meta WHERE key = ?", (key,)).fetchone()
        if existing and not rotate:
            return None
        token = "dra_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self.conn.execute(
            "INSERT OR REPLACE INTO system_meta(key, value) VALUES (?, ?)",
            (key, digest),
        )
        self.commit_if_autonomous()
        return token

    def revoke_agent_credential(self, client_id: str) -> None:
        self.conn.execute(
            "DELETE FROM system_meta WHERE key = ?",
            (self._ai_agent_credential_key(client_id),),
        )
        self.commit_if_autonomous()

    def authenticate_agent(self, token: str) -> Optional[str]:
        digest = hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
        row = self.conn.execute(
            "SELECT key FROM system_meta WHERE value = ? AND key LIKE 'ai_agent_hash:%'",
            (digest,),
        ).fetchone()
        if row is None:
            return None
        client_id = str(row["key"]).split(":", 1)[1]
        client = self.conn.execute(
            "SELECT trust_status FROM clients WHERE id = ?", (client_id,)
        ).fetchone()
        if client is None or str(client["trust_status"] or "") != "trusted":
            return None
        return client_id

    def assert_ai_job_claimant(self, client_id: str) -> None:
        """Fail closed when a Managed Host is missing, revoked, or retired."""
        from drlink_control_db import execution_maintenance_pending
        if execution_maintenance_pending(self.root):
            raise ControlPlaneError("AI execution unavailable during Server maintenance")
        row = self.conn.execute(
            "SELECT id, trust_status, status FROM clients WHERE id = ?", (client_id,)
        ).fetchone()
        if row is None:
            raise ControlPlaneError("unknown Managed Host")
        if str(row["trust_status"] or "") != "trusted":
            raise ControlPlaneError("Managed Host is not trusted")
        if str(row["status"] or "").lower() in ("retired", "removed", "deleted"):
            raise ControlPlaneError("Managed Host is retired")

    def enqueue_ai_job(
        self,
        *,
        principal_id: Optional[str],
        endpoint_object_id: str,
        client_id: str,
        capability: str,
        arguments: dict,
        patterns: list[str],
        timeout: Optional[int],
        correlation_id: Optional[str] = None,
        authz_valid_until: Optional[str] = None,
        authz_context: Optional[dict] = None,
    ) -> str:
        """Queue one AI job.

        ``authz_context`` (the operand that was authorized) makes ``claim_ai_jobs`` re-evaluate the
        CURRENT AI Access policy before the job starts; the MCP Bridge always passes it.
        """
        from drlink_control_db import execution_exception,execution_maintenance_pending
        if execution_maintenance_pending(self.root):
            raise ControlPlaneError("AI execution unavailable during Server maintenance")
        if not (isinstance(authz_context,dict) and isinstance(authz_context.get("execution"),dict)):
            refused=self.unapproved_execution_refusal(client_id,capability,arguments)
            if refused is not None:raise ControlPlaneError(refused)
            exception=execution_exception(self.conn,client_id)
            if exception is not None and (not authz_valid_until or exception["expires_at"]<authz_valid_until):
                authz_valid_until=exception["expires_at"]
        ensure_ai_jobs_safety_schema_once(self.conn)
        job_id = _new_id("job")
        now = utc_now_iso()
        timeout_seconds = int(timeout or 30)
        deadline_at = _ai_job_deadline_iso(
            now, timeout_seconds + AI_JOB_DISPATCH_GRACE_SECONDS
        )
        payload = {
            "client_id": client_id,
            "arguments": arguments,
            "patterns": list(patterns or []),
            "timeout": timeout_seconds,
            "deadline_at": deadline_at,
        }
        if authz_valid_until:
            payload["authz_valid_until"] = authz_valid_until
        if authz_context is not None:
            payload["authz"] = dict(authz_context)
        authz_snapshot_version = int(
            isinstance(authz_context, dict) and "references" in authz_context
        )
        self.conn.execute(
            "INSERT INTO ai_jobs(id, principal_id, endpoint_object_id, capability, payload_json, authz_snapshot_version, "
            "status, result_json, created_at, updated_at, timeout_seconds, client_id, deadline_at, "
            "claim_token, attempt_id, claimed_at, correlation_id, enqueued_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, 'queued', NULL, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)",
            (
                job_id,
                principal_id,
                endpoint_object_id,
                capability,
                json.dumps(payload, sort_keys=True),
                authz_snapshot_version,
                now,
                now,
                timeout_seconds,
                client_id,
                deadline_at,
                correlation_id,
                _epoch_ms(),
            ),
        )
        return job_id

    def _terminalize_expired_queued_ai_jobs(self, *, client_id: str, now: str) -> None:
        rows = self.conn.execute(
            "SELECT id FROM ai_jobs WHERE status = 'queued' AND client_id = ? "
            "AND deadline_at IS NOT NULL AND deadline_at <= ?", (client_id, now)
        ).fetchall()
        for row in rows:
            _transitions.transition(
                self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                owner_id=client_id, updates={"updated_at": now})

    def _fail_closed_stale_running_ai_jobs(self, *, client_id: str, now: str) -> None:
        rows = list(
            self.conn.execute(
                "SELECT id, capability FROM ai_jobs WHERE status = 'running' AND client_id = ? "
                "AND deadline_at IS NOT NULL AND deadline_at <= ?",
                (client_id, now),
            )
        )
        for row in rows:
            capability = str(row["capability"] or "")
            terminal = (
                "recovery_required"
                if capability in AI_MUTATING_CAPABILITIES
                else "expired"
            )
            claim = self.conn.execute(
                "SELECT claim_token FROM ai_jobs WHERE id=? AND status='running' AND client_id=?",
                (row["id"], client_id)).fetchone()
            if claim is None:
                continue
            _transitions.transition(
                self.conn, "ai_jobs", row["id"], frm="running", to=terminal,
                owner_id=client_id, expected_claim_token=claim["claim_token"],
                updates={"updated_at": now})

    def _managed_host_admitted(self, client) -> bool:
        """Trusted, not retired, and the persisted transport flag is up.

        This is not AI-executor freshness. A quiet AI worker does not clear it.
        """
        if client is None:
            return False
        try:
            connected = int(client["connected"] or 0)
        except (KeyError, TypeError, ValueError):
            connected = 0
        if not connected:
            return False
        trust = str(client["trust_status"] or "") if "trust_status" in client.keys() else ""
        if trust and trust != "trusted":
            return False
        status = str(client["status"] or "").lower() if "status" in client.keys() else ""
        if status in ("retired", "removed", "deleted"):
            return False
        return True

    def ai_executor_ready(self, client) -> bool:
        """True when this host can accept an AI job now.

        Requires admission plus last_seen inside MANAGED_HOST_LIVENESS_SECONDS.
        """
        if not self._managed_host_admitted(client):
            return False
        from drlink_control_db import execution_maintenance_pending,uei_legacy_disabled
        if execution_maintenance_pending(self.root) or uei_legacy_disabled(self.conn,client["id"]):
            return False
        # A UEI profile report alone is not qualified execution readiness.
        # The account-bound claim and native lifecycle will supply this gate.
        if "ai_execution_version" in client.keys() and client["ai_execution_version"] != 0:
            return False
        last_seen = client["last_seen"] if "last_seen" in client.keys() else None
        return managed_host_liveness_fresh(last_seen)

    def client_effectively_connected(self, client) -> bool:
        """AI-executor readiness. Dispatch uses this; public connectivity does not."""
        return self.ai_executor_ready(client)

    def managed_host_connectivity(self, client) -> str:
        """Public Agent lifecycle projection, independent from AI freshness.

        Legacy rows preserve the pre-heartbeat connected flag during upgrade.
        Once an Agent has reported lifecycle state, current connectivity comes
        only from its authenticated heartbeat/disconnect signal.
        """
        if not self._managed_host_admitted(client):
            return "disconnected"
        keys = client.keys() if client is not None else ()
        lifecycle = (
            str(client["agent_lifecycle_state"] or "legacy").strip().lower()
            if "agent_lifecycle_state" in keys
            else "legacy"
        )
        heartbeat = client["agent_heartbeat_at"] if "agent_heartbeat_at" in keys else None
        if lifecycle == "disconnected":
            return "disconnected"
        if lifecycle == "connected":
            return "connected" if agent_heartbeat_fresh(heartbeat) else "stale"
        # Migration compatibility only. The lifecycle worker converts a live
        # upgraded Agent from legacy to connected on its first signed heartbeat.
        return "connected"

    def refresh_agent_lifecycle(self, client_id: str, state: str = "connected") -> bool:
        """Record independent signed Agent presence without touching AI liveness."""
        lifecycle = str(state or "").strip().lower()
        if lifecycle not in ("connected", "disconnected"):
            raise ControlPlaneError("Agent lifecycle state must be connected or disconnected")
        row = self.conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
        if row is None:
            return False
        if str(row["trust_status"] or "") != "trusted":
            return False
        if str(row["status"] or "").lower() in ("retired", "removed", "deleted"):
            return False
        old_state = str(row["agent_lifecycle_state"] or "legacy").strip().lower()
        old_heartbeat = row["agent_heartbeat_at"]
        old_connected = bool(int(row["connected"] or 0))
        was_fresh = (
            old_connected
            and old_state == "connected"
            and agent_heartbeat_fresh(old_heartbeat)
        )
        now = utc_now_iso()
        if lifecycle == "connected" and was_fresh:
            seen = _parse_ai_job_ts(old_heartbeat)
            now_dt = datetime.now(timezone.utc)
            if seen is not None:
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
                if 0 <= (now_dt - seen).total_seconds() < AGENT_HEARTBEAT_REFRESH_SECONDS:
                    return True
        # A reconnect after disconnect/staleness invalidates prior runtime truth
        # before presence becomes fresh again. Heartbeat alone never marks a
        # Remote Service HEALTHY.
        with self.batch():
            if lifecycle == "disconnected" or not was_fresh:
                self._invalidate_client_remote_service_runtime_verification(client_id, now=now)
                metas = self.conn.execute(
                    "SELECT m.service_id,m.status,m.reason FROM remote_service_meta m "
                    "JOIN published_services s ON s.id=m.service_id "
                    "WHERE s.client_id=? AND s.released=0 AND s.enabled=1", (client_id,)
                ).fetchall()
                for meta in metas:
                    _transitions.transition(
                        self.conn, "remote_service_meta", meta["service_id"],
                        frm=str(meta["status"] or "").upper(),
                        frm_reason=str(meta["reason"] or ""), to="DEGRADED",
                        reason="Agent lifecycle verification pending.")
            self.conn.execute(
                "UPDATE clients SET agent_heartbeat_at = ?, agent_lifecycle_state = ?, "
                "connected = ?, updated_at = ? WHERE id = ?",
                (now, lifecycle, 1 if lifecycle == "connected" else 0, now, client_id),
            )
        self.commit_if_autonomous()
        return True

    def ai_executor_status(self, client) -> str:
        ready = self.ai_executor_ready(client) or self._account_bound_executor_ready(client)
        return "ready" if ready else "not_ready"

    def _account_bound_executor_ready(self, client) -> bool:
        """Display only: the host conditions every account-bound admission checks again."""
        from drlink_control_db import execution_maintenance_pending
        if client is None or "ai_execution_version" not in client.keys():
            return False
        return (client["ai_execution_version"] == 1 and client["ai_execution_worker"] in UEI_WORKERS
                and bool(client["ai_execution_profile_json"]) and bool(client["ai_execution_enrollment"])
                and self._managed_host_admitted(client)
                and managed_host_liveness_fresh(client["last_seen"])
                and not execution_maintenance_pending(self.root))

    def record_agent_platform(self, client_id: str, platform) -> None:
        """What a signed heartbeat says the host runs on. It words hints and grants nothing."""
        if platform not in ("linux", "macos", "windows"):
            return  # an Agent from before this report
        key = AGENT_PLATFORM_KEY + client_id
        known = self.conn.execute("SELECT value FROM system_meta WHERE key=?", (key,)).fetchone()
        if known is not None and known[0] == platform:
            return
        self.conn.execute("INSERT OR REPLACE INTO system_meta(key,value) VALUES (?,?)", (key, platform))
        if platform == "windows":
            self.conn.execute("UPDATE clients SET ai_executor_platform='windows' WHERE id=?", (client_id,))
        self.commit_if_autonomous()

    def refresh_managed_host_liveness(self, client_id: str) -> bool:
        """Record signed management activity on the AI-executor clock only.

        Does not change the transport connected flag. Revoked and retired
        hosts are not revived. Repeated calls inside
        MANAGED_HOST_LIVENESS_REFRESH_SECONDS do not rewrite the row.
        Registry nonce commit is not this clock.
        """
        row = self.conn.execute(
            "SELECT trust_status, status, last_seen FROM clients WHERE id = ?", (client_id,)
        ).fetchone()
        if row is None:
            return False
        if str(row["trust_status"] or "") != "trusted":
            return False
        if str(row["status"] or "").lower() in ("retired", "removed", "deleted"):
            return False
        if self._liveness_refresh_not_due(row["last_seen"]):
            return True
        now = utc_now_iso()
        self.conn.execute(
            "UPDATE clients SET last_seen = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (now, now, client_id),
        )
        self.commit_if_autonomous()
        return True

    @staticmethod
    def _liveness_refresh_not_due(last_seen) -> bool:
        seen = _parse_ai_job_ts(last_seen)
        if seen is None:
            return False
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - seen).total_seconds()
        return 0 <= age < MANAGED_HOST_LIVENESS_REFRESH_SECONDS

    def _assert_request_db_identity(self) -> None:
        """Reject known replaced DBs on allocator-owned request planes.

        Do not reopen and reuse an admission on a different database.
        Caller-injected/shared planes retain their existing ownership rules.
        """
        if (self._request_spool_maintenance is not None
                and not self._injected_conn and not self._read_only
                and (self._db_ident is None
                     or self._db_file_ident() != self._db_ident)):
            raise ControlPlaneError("Control DB changed during request")

    def _claim_snapshot_is_idle(self, client_id: str, limit: int) -> bool:
        """Prove no claim-side mutation is needed using one fresh SQL snapshot.

        Only request-local allocator planes qualify. All nonempty, uncertain,
        stale or caller-owned paths retain the complete transactional claim.
        A later enqueue is handled by the existing register-before-look hold
        protocol, or by the next ordinary claim. Never claim a job here.
        """
        if (self._request_spool_maintenance is None or self._injected_conn
                or self._read_only or self._batch_mode or self.conn.in_transaction
                or getattr(self._tls, "conn", None) is not None
                or type(limit) is not int):
            return False
        self._assert_request_db_identity()
        now = utc_now_iso()
        with contextlib.closing(self.conn.execute(
            "SELECT c.trust_status,c.status,c.last_seen,"
            "EXISTS(SELECT 1 FROM ai_jobs j WHERE j.client_id=c.id AND j.status='queued') AS queued,"
            "EXISTS(SELECT 1 FROM ai_jobs j WHERE j.client_id=c.id AND j.status='running' "
            "AND j.deadline_at IS NOT NULL AND j.deadline_at<=?) AS stale_running "
            "FROM clients c WHERE c.id=?", (now, client_id))) as cursor:
            row = cursor.fetchone()
        self._assert_request_db_identity()
        return bool(row is not None
                    and str(row["trust_status"] or "") == "trusted"
                    and str(row["status"] or "").lower() not in ("retired", "removed", "deleted")
                    and not row["queued"] and not row["stale_running"]
                    and self._liveness_refresh_not_due(row["last_seen"]))

    def record_ai_executor_platform(self, client_id: str, platform: str) -> None:
        """Signed Agent claim metadata is a path dialect, never a permission grant."""
        if platform not in ("posix", "windows"):
            raise ControlPlaneError("unsupported AI executor platform")
        self.assert_ai_job_claimant(client_id)
        current = self.conn.execute("SELECT ai_executor_platform FROM clients WHERE id=?", (client_id,)).fetchone()
        if current is not None and current[0] == platform:
            return
        self.conn.execute(
            "UPDATE clients SET ai_executor_platform=? WHERE id=? AND ai_executor_platform!=?",
            (platform, client_id, platform),
        )
        self.commit_if_autonomous()

    def record_uei_executor(self, client_id: str, *, enrollment: str, profile, worker=None) -> None:
        """Called only after existing signed Management API authentication.

        Persist the non-widening protocol floor and reported profile together.
        A report is not an execution grant. A newer unsupported version must
        never be interpreted as the historical inherited-account executor.
        """
        import drlink_v24 as v24
        if not isinstance(enrollment,str) or not re.fullmatch(r'[0-9a-f]{64}',enrollment):
            raise ControlPlaneError('Invalid execution enrollment binding')
        if worker is not None and worker not in UEI_WORKERS:
            raise ControlPlaneError('Unsupported account-bound worker')
        worker = worker if profile is not None else None
        encoded = None if profile is None else json.dumps(
            v24.normalize_approved_execution_profile(profile),sort_keys=True,separators=(',',':'))
        if encoded is not None and len(encoded.encode('utf-8'))>256*1024:
            raise ControlPlaneError('Execution approval exceeds supported size')
        with self.batch():
            self.assert_ai_job_claimant(client_id)
            marker=Path(self.root or "/")/"var/lib/drlink/server-update-pending.json"
            if marker.exists() or marker.is_symlink():
                raise ControlPlaneError("Execution negotiation unavailable during Server maintenance")
            from drlink_control_db import retain_uei_security_floor
            retain_uei_security_floor(self.conn)
            row = self.conn.execute('SELECT ai_execution_version,ai_execution_profile_json,ai_execution_enrollment,ai_execution_worker FROM clients WHERE id=?',(client_id,)).fetchone()
            if row['ai_execution_version'] not in (0,1):
                raise ControlPlaneError('Unsupported persisted execution protocol')
            prior = row['ai_execution_profile_json']
            if prior is not None and encoded is not None and row['ai_execution_enrollment']==enrollment:
                old = v24.normalize_approved_execution_profile(json.loads(prior))
                new = v24.normalize_approved_execution_profile(json.loads(encoded))
                if old['generation']==new['generation'] and old!=new:
                    raise ControlPlaneError('Execution approval changed without a new generation')
            if (row['ai_execution_version'],row['ai_execution_profile_json'],row['ai_execution_enrollment'],row['ai_execution_worker'])!=(1,encoded,enrollment,worker):
                self.conn.execute('UPDATE clients SET ai_execution_version=1,ai_execution_profile_json=?,ai_execution_enrollment=?,ai_execution_worker=?,ai_execution_epoch=ai_execution_epoch+1 WHERE id=?',
                                  (encoded,enrollment,worker,client_id))

    def _uei_job_authority(self, principal_id, endpoint_object_id, client_id, capability, arguments):
        """One complete current rule and exact target profile, in the owner's SQL snapshot."""
        import drlink_v24 as v24
        import drlink_rule_expiry as expiry
        if capability not in UEI_SHORT_CAPABILITIES or not isinstance(arguments,dict):
            raise ControlPlaneError('Account-bound operation is not supported')
        if capability=='exec' and 'job_action' in arguments:
            return self._uei_followup_authority(principal_id,endpoint_object_id,client_id,arguments)
        allowed = {'endpoint','host','run_as'} | ({'path'} if capability in FILE_CAPABILITIES else set())
        if capability in ('write_file','upload_file'):
            allowed |= {'content','encoding'}
        if capability=='exec':
            allowed |= {'command','cwd','execution_timeout'}
            command=arguments.get('command')
            if 'execution_timeout' in arguments:
                duration=arguments['execution_timeout']
                if type(duration) is not int or not 1<=duration<=86400:
                    raise ControlPlaneError('Invalid account-bound job duration')
                if 'job_key' in arguments:
                    allowed.add('job_key')
                    if not isinstance(arguments['job_key'],str) or not re.fullmatch(r'mhj_[0-9a-f]{32}',arguments['job_key']):
                        raise ControlPlaneError('Invalid managed job key')
            if (not isinstance(command,str) or not command.strip() or '\x00' in command
                    or len(command.encode('utf-8'))>64*1024
                    or ('cwd' in arguments and not isinstance(arguments['cwd'],str))):
                raise ControlPlaneError('Invalid account-bound command')
        if set(arguments)-allowed or ('run_as' in arguments and not isinstance(arguments['run_as'],str)):
            raise ControlPlaneError('Invalid account-bound operation arguments')
        self.assert_ai_job_claimant(client_id)
        client = self.conn.execute('SELECT * FROM clients WHERE id=?',(client_id,)).fetchone()
        endpoint = self.conn.execute('SELECT * FROM objects WHERE id=?',(endpoint_object_id,)).fetchone()
        principal = self.conn.execute('SELECT * FROM ai_principals WHERE id=?',(principal_id,)).fetchone()
        bound = self.client_for_endpoint(endpoint_object_id)
        if (not principal or not endpoint or endpoint['type']!='managed_endpoint' or endpoint['origin']!='managed'
                or endpoint['status']=='orphaned' or not bound or bound['id']!=client_id
                or not managed_host_liveness_fresh(client['last_seen'])
                or client['ai_execution_version']!=1 or client['ai_execution_worker'] not in UEI_WORKERS
                or (capability=='exec' and client['ai_execution_worker'] not in ('native-short-v1','native-job-v1'))
                or (capability=='exec' and 'execution_timeout' in arguments
                    and client['ai_execution_worker']!='native-job-v1')
                or not client['ai_execution_profile_json'] or not client['ai_execution_enrollment']
                or not self._managed_host_admitted(client)):
            raise ControlPlaneError('Account-bound execution not ready')
        profile = v24.normalize_approved_execution_profile(json.loads(client['ai_execution_profile_json']))
        operand = arguments.get('path') if capability in FILE_CAPABILITIES else arguments.get('cwd') if capability=='exec' else None
        grant = v24.resolve_ai_execution_grant(self,identity=principal['name'],principal_id=principal_id,
            destination=endpoint['name'],capability=capability,operand=operand,run_as=arguments.get('run_as'),
            local_accounts=list(profile['accounts']),approved_profile=profile)
        if grant['action']!='ALLOW':
            raise ControlPlaneError('No complete account-bound AI Access grant')
        rule = self.conn.execute('SELECT * FROM ai_policy_rules WHERE id=?',(grant['winner']['id'],)).fetchone()
        policy = self.conn.execute("SELECT row_version FROM access_policies WHERE plane='ai'").fetchone()
        if not rule or not policy:
            raise ControlPlaneError('Account-bound rule disappeared')
        if capability=='exec' and 'execution_timeout' in arguments:
            cap=rule['job_timeout_seconds']
            if cap is not None and (type(cap) is not int or arguments['execution_timeout']>cap):
                raise ControlPlaneError('Account-bound job duration exceeds Rule cap')
        refs = v24.ai_authorization_references(self,{'principal_row':principal,'endpoint_row':endpoint,
            'authorization_policy_row_version':policy['row_version'],'matched_rules':[rule['name']],
            'matched_rule_versions':[{'id':rule['id'],'row_version':rule['row_version']}]})
        grant={'version':1,'principal':principal_id,'endpoint':endpoint_object_id,'client':client_id,
            'enrollment':client['ai_execution_enrollment'],'epoch':client['ai_execution_epoch'],
            'account':grant['account'],'identity':grant['execution_identity'],'rule':grant['winner'],
            'references':refs,'capability':capability,'operand':operand,'patterns':grant['patterns'],
            'arguments_digest':hashlib.sha256(json.dumps(arguments,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest(),
            'rule_expiry':expiry.row_expires_at(rule)}
        if capability=='exec' and 'execution_timeout' in arguments:
            grant['execution_timeout']=arguments['execution_timeout']
        return grant

    def _uei_followup_authority(self, principal_id, endpoint_object_id, client_id, arguments):
        # A continuation is an operation on one original native attempt,
        # not an independent command grant or a model-selected account.
        action=arguments.get('job_action')
        fields={'job_action','parent_job_id'}
        if action=='job_poll':
            fields|={'stdout_cursor','stderr_cursor','wait_ms'}
            if any(type(arguments.get(k)) is not int or not 0<=arguments[k]<=2**63-1
                   for k in ('stdout_cursor','stderr_cursor','wait_ms')) or arguments['wait_ms']>5000:
                raise ControlPlaneError('Invalid job cursor or wait')
        elif action=='job_input':
            fields|={'data_b64','eof'}
            if type(arguments.get('eof')) is not bool or not isinstance(arguments.get('data_b64'),str) or len(arguments['data_b64'])>87384:
                raise ControlPlaneError('Invalid job input')
            import base64
            try:
                if len(base64.b64decode(arguments['data_b64'],validate=True))>65536:
                    raise ValueError('input limit')
            except ValueError as exc:
                raise ControlPlaneError('Invalid job input') from exc
        elif action!='job_stop':
            raise ControlPlaneError('Invalid job continuation')
        if set(arguments)!=fields or not isinstance(arguments.get('parent_job_id'),str):
            raise ControlPlaneError('Invalid job continuation arguments')
        row=self.conn.execute('SELECT * FROM ai_jobs WHERE id=? AND principal_id=? AND endpoint_object_id=? AND client_id=?',
            (arguments['parent_job_id'],principal_id,endpoint_object_id,client_id)).fetchone()
        if not row or row['capability']!='exec' or row['status'] not in ('running','done') or not row['attempt_id'] or not row['claim_token']:
            raise ControlPlaneError('Original job attempt unavailable')
        payload=json.loads(row['payload_json']);original_args=payload['arguments']
        original=(payload.get('authz') or {}).get('execution')
        if (not isinstance(original,dict) or 'execution_timeout' not in original
                or 'job_action' in original_args or row['uei_lease_revoked']):
            raise ControlPlaneError('Original renewable job unavailable or revoked')
        if action=='job_input':
            if row['status']!='running' or not row['uei_lease_until'] or _ai_job_deadline_passed(row['uei_lease_until']):
                raise ControlPlaneError('Original job input authority expired')
        current=self._uei_job_authority(principal_id,endpoint_object_id,client_id,'exec',original_args)
        if current!=original:
            raise ControlPlaneError('Original job authority changed')
        envelope=dict(original,job_id=row['id'],attempt_id=row['attempt_id'],claim_token=row['claim_token'],
                      deadline_at=row['deadline_at'],issued_at=row['claimed_at'])
        digest=lambda value:hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()
        grant=dict(original)
        grant.pop('execution_timeout')
        grant['arguments_digest']=digest(arguments)
        grant['continuation']={'job_id':row['id'],'attempt_id':row['attempt_id'],'grant_digest':digest(envelope)}
        return grant

    def ai_job_execution(self, job_id) -> Optional[dict]:
        """The account, rule and operand that a job was granted; None for one without an account."""
        row = self.conn.execute("SELECT payload_json FROM ai_jobs WHERE id=?", (job_id,)).fetchone()
        try:
            return json.loads(row[0])["authz"]["execution"] if row else None
        except (KeyError, TypeError, ValueError):
            return None

    def enqueue_uei_job(self, *, principal_id, endpoint_object_id, client_id, capability, arguments, correlation_id=None):
        with self.batch():
            grant = self._uei_job_authority(principal_id,endpoint_object_id,client_id,capability,arguments)
            job_id = self.enqueue_ai_job(principal_id=principal_id,endpoint_object_id=endpoint_object_id,
                client_id=client_id,capability=capability,arguments=arguments,patterns=grant['patterns'],
                timeout=grant.get('execution_timeout',30),
                correlation_id=correlation_id,authz_valid_until=grant['rule_expiry'],
                authz_context={'operand':grant['operand'],'references':grant['references'],'execution':grant})
        return job_id

    def claim_uei_jobs(self,client_id,*,enrollment):
        self._assert_request_db_identity()
        ensure_ai_jobs_safety_schema_once(self.conn)
        with self.batch():
            self._assert_request_db_identity()
            return self._claim_ai_jobs_in_batch(client_id,1,uei_enrollment=enrollment)

    def renew_uei_running_job(self, client_id, *, enrollment, request):
        """Authenticated continuation of an existing Attempt; never claim new work."""
        import drlink_v24 as v24
        from drlink_references import revalidate_at_use
        self._assert_request_db_identity()
        ensure_ai_jobs_safety_schema_once(self.conn)
        fields={'job_id','attempt_id','claim_token','grant_digest','sequence','profile'}
        if (not isinstance(request,dict) or set(request)!=fields
                or any(not isinstance(request[k],str) or not request[k] or len(request[k])>128
                       for k in ('job_id','attempt_id','claim_token','grant_digest'))
                or type(request['sequence']) is not int or not 1<=request['sequence']<2**63-1):
            raise ControlPlaneError('Invalid execution renewal request')
        profile=v24.normalize_approved_execution_profile(request['profile'])
        with self.batch():
            self._assert_request_db_identity()
            row=self.conn.execute('SELECT * FROM ai_jobs WHERE id=? AND client_id=?',
                                  (request['job_id'],client_id)).fetchone()
            if (not row or row['status']!='running' or row['capability']!='exec'
                    or row['attempt_id']!=request['attempt_id'] or row['claim_token']!=request['claim_token']):
                raise ControlPlaneError('Execution renewal attempt unavailable')
            payload=json.loads(row['payload_json']);authz=payload.get('authz') or {};grant=authz.get('execution')
            if not isinstance(grant,dict) or grant.get('enrollment')!=enrollment or 'continuation' in grant:
                raise ControlPlaneError('Execution renewal enrollment changed')
            envelope=dict(grant,job_id=row['id'],attempt_id=row['attempt_id'],claim_token=row['claim_token'],
                          deadline_at=row['deadline_at'],issued_at=row['claimed_at'])
            digest=hashlib.sha256(json.dumps(envelope,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()
            if digest!=request['grant_digest'] or not (
                    # An Agent that lost the answer asks again with the number that was already accepted.
                    max(1,row['uei_lease_sequence'])<=request['sequence']<=row['uei_lease_sequence']+1):
                raise ControlPlaneError('Execution renewal digest or sequence changed')
            now=datetime.now(timezone.utc);until=row['uei_lease_until']
            try:
                if row['uei_lease_revoked'] or not row['claimed_at'] or not row['deadline_at']:
                    raise ControlPlaneError('Execution renewal already revoked')
                # First renewal must arrive within the bounded original claim;
                # subsequent grants must be renewed before their own expiry.
                claimed=_parse_ai_job_ts(row['claimed_at'])
                duration=grant.get('execution_timeout',30)
                if (type(duration) is not int or not 1<=duration<=86400
                        or row['timeout_seconds']!=duration or payload.get('timeout')!=duration):
                    raise ControlPlaneError('Execution renewal duration changed')
                hard=min(_parse_ai_job_ts(row['deadline_at']),claimed+timedelta(seconds=duration))
                if grant['rule_expiry'] is not None:hard=min(hard,_parse_ai_job_ts(grant['rule_expiry']))
                # Initial long-job authorization must arrive within the
                # same short admission window as a normal Command.
                prior=_parse_ai_job_ts(until) if until else min(hard,claimed+timedelta(seconds=30))
                if now>=prior or now>=hard:raise ControlPlaneError('Execution renewal expired')
                client=self.conn.execute('SELECT * FROM clients WHERE id=?',(client_id,)).fetchone()
                if (not client or not client['ai_execution_profile_json'] or client['ai_execution_enrollment']!=enrollment
                        or json.loads(client['ai_execution_profile_json'])!=profile):
                    raise ControlPlaneError('Execution renewal approval changed')
                current=self._uei_job_authority(row['principal_id'],row['endpoint_object_id'],client_id,row['capability'],payload['arguments'])
                if current!=grant or authz.get('references')!=grant['references']:
                    raise ControlPlaneError('Execution renewal rule changed')
                revalidate_at_use(self.conn,grant['references'])
                end=min(hard,now+timedelta(seconds=UEI_RUNNING_LEASE_SECONDS))
                ttl_ms=int((end-now).total_seconds()*1000)
                if ttl_ms<=0:raise ControlPlaneError('Execution renewal expired')
            except (ControlPlaneError,ValueError,TypeError,KeyError,AttributeError):
                self.conn.execute('UPDATE ai_jobs SET uei_lease_revoked=1 WHERE id=? AND attempt_id=?',
                                  (row['id'],row['attempt_id']))
                return {'version':1,'state':'revoked','job_id':row['id'],'attempt_id':row['attempt_id'],
                        'grant_digest':digest,'sequence':request['sequence'],'ttl_ms':0}
            self.conn.execute('UPDATE ai_jobs SET uei_lease_sequence=?,uei_lease_until=? WHERE id=? AND attempt_id=?',
                              (request['sequence'],end.isoformat(),row['id'],row['attempt_id']))
            return {'version':1,'state':'active','job_id':row['id'],'attempt_id':row['attempt_id'],
                    'grant_digest':digest,'sequence':request['sequence'],'ttl_ms':ttl_ms}

    def unapproved_execution_refusal(self, client_id: str, capability: str, arguments=None) -> Optional[str]:
        """Why an operation that carries no approved account may not run on this host, or None."""
        from drlink_control_db import execution_exception,uei_legacy_disabled
        from drlink_v24 import CAP_TO_PERMISSION
        if not uei_legacy_disabled(self.conn,client_id):
            exception=execution_exception(self.conn,client_id) if uei_legacy_disabled(self.conn) else None
            if exception is None:return None  # not switched over yet, or a Windows host
            if CAP_TO_PERMISSION.get(capability) not in exception["permissions"]:
                return ("The exception for this host does not include %s. It allows %s until %s."
                        % (CAP_TO_PERMISSION.get(capability) or capability,", ".join(exception["permissions"]),exception["expires_at"]))
            if isinstance(arguments,dict) and arguments.get("op") in ("job_start","job_input"):
                return "An exception allows no long jobs. Approve execution accounts on the host for them."
            return None
        return ("This host has no execution approval. On the host run 'sudo drlink system update product' and "
                "'sudo drlink system execution configure'; until then nothing runs there for AI.")

    def assert_legacy_ai_claim_allowed(self, client_id: str) -> None:
        from drlink_control_db import execution_maintenance_pending,uei_legacy_disabled
        if execution_maintenance_pending(self.root):
            raise ControlPlaneError("AI execution unavailable during Server maintenance")
        if uei_legacy_disabled(self.conn,client_id):
            raise ControlPlaneError("Compatible account-bound execution is required on this host")
        row = self.conn.execute('SELECT ai_execution_version FROM clients WHERE id=?',(client_id,)).fetchone()
        if row is None or row['ai_execution_version']!=0:
            raise ControlPlaneError('Compatible account-bound execution is required')

    def claim_ai_jobs(self, client_id: str, limit: int = 4) -> list[dict]:
        self._assert_request_db_identity()
        ensure_ai_jobs_safety_schema_once(self.conn)
        self._maybe_sweep_ai_job_result_spools()
        self.assert_legacy_ai_claim_allowed(client_id)
        if self._claim_snapshot_is_idle(client_id, limit):
            return []
        with self.batch():
            self._assert_request_db_identity()
            return self._claim_ai_jobs_in_batch(client_id, limit)

    def _claim_ai_jobs_in_batch(self, client_id: str, limit: int = 4, *, uei_enrollment=None) -> list[dict]:
        self.assert_ai_job_claimant(client_id)
        if uei_enrollment is None:
            self.assert_legacy_ai_claim_allowed(client_id)
        else:
            client = self.conn.execute("SELECT * FROM clients WHERE id=?",(client_id,)).fetchone()
            if client["ai_execution_version"]!=1 or client["ai_execution_enrollment"]!=uei_enrollment or client["ai_execution_worker"] not in UEI_WORKERS:
                raise ControlPlaneError("Account-bound claim is not ready")
        self.refresh_managed_host_liveness(client_id)
        now = utc_now_iso()
        self._terminalize_expired_queued_ai_jobs(client_id=client_id, now=now)
        self._fail_closed_stale_running_ai_jobs(client_id=client_id, now=now)
        # Filter by target host before LIMIT so one busy host cannot starve another.
        take = max(1, int(limit))
        rows = list(
            self.conn.execute(
                "SELECT * FROM ai_jobs WHERE status = 'queued' AND client_id = ? "
                "AND (deadline_at IS NULL OR deadline_at > ?) "
                "ORDER BY created_at LIMIT ?",
                (client_id, now, take),
            )
        )
        claimed = []
        for row in rows:
            if len(claimed) >= take:
                break
            try:
                payload = json.loads(row["payload_json"] or "{}")
            except (TypeError, ValueError):
                payload = None
            snapshot_version = row["authz_snapshot_version"]
            if (
                isinstance(snapshot_version, bool)
                or not isinstance(snapshot_version, int)
                or snapshot_version not in (0, 1)
            ):
                payload = None
            if not isinstance(payload, dict):
                _transitions.transition(
                    self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                    owner_id=client_id,
                    updates={"updated_at": now, "result_json": json.dumps({"error": "Stored AI job authorization snapshot is invalid"})},
                )
                continue
            if _ai_job_deadline_passed(row["deadline_at"], now_iso=now):
                # Not caught by the SQL comparison above when the stored deadline is unreadable.
                _transitions.transition(
                    self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                    owner_id=client_id,
                    updates={"updated_at": now,
                             "result_json": json.dumps({"error": "AI job deadline passed before execution"})},
                )
                continue
            authz = payload.get("authz")
            if snapshot_version == 1:
                refs = authz.get("references") if isinstance(authz, dict) else None
                valid_refs = isinstance(refs, list) and bool(refs)
                seen_refs = set()
                if valid_refs:
                    for ref in refs:
                        if not isinstance(ref, dict) or set(ref) != {"kind", "id", "row_version"}:
                            valid_refs = False
                            break
                        kind, ref_id, version = ref.get("kind"), ref.get("id"), ref.get("row_version")
                        if (not isinstance(kind, str) or not kind or not isinstance(ref_id, str) or not ref_id
                                or isinstance(version, bool) or not isinstance(version, int) or version <= 0
                                or (kind, ref_id) in seen_refs):
                            valid_refs = False
                            break
                        seen_refs.add((kind, ref_id))
                if (not isinstance(authz, dict) or "operand" not in authz or not valid_refs):
                    _transitions.transition(
                        self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                        owner_id=client_id,
                        updates={"updated_at": now, "result_json": json.dumps({"error": "Stored AI job authorization snapshot is invalid"})},
                    )
                    continue
            elif "authz" in payload and not isinstance(authz, dict):
                _transitions.transition(
                    self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                    owner_id=client_id,
                    updates={"updated_at": now, "result_json": json.dumps({"error": "Stored AI job authorization snapshot is invalid"})},
                )
                continue
            execution = authz.get('execution') if isinstance(authz,dict) else None
            if uei_enrollment is not None or execution is not None:
                try:
                    if uei_enrollment is None or not isinstance(execution,dict) or snapshot_version!=1:
                        raise ControlPlaneError('Account-bound queued grant required')
                    current = self._uei_job_authority(row['principal_id'],row['endpoint_object_id'],client_id,
                        row['capability'],payload.get('arguments'))
                    if (execution!=current or current['enrollment']!=uei_enrollment
                            or payload.get('patterns')!=current['patterns'] or authz['operand']!=current['operand']
                            or authz['references']!=current['references'] or payload.get('authz_valid_until')!=current['rule_expiry']
                            or not row['deadline_at'] or row['deadline_at']!=payload.get('deadline_at')
                            or row['timeout_seconds']!=current.get('execution_timeout',30)
                            or payload.get('timeout')!=current.get('execution_timeout',30)):
                        raise ControlPlaneError('Account-bound queued grant changed')
                    lapse = None
                except (ControlPlaneError,ValueError,TypeError,KeyError):
                    lapse = 'Account-bound queued grant missing or changed'
            else:
                lapse = (self.unapproved_execution_refusal(client_id,row['capability'],payload.get('arguments'))
                         or self._queued_ai_job_authorization_lapse(row, payload))
            if lapse is not None:
                # The grant that admitted this job no longer holds (Rule removed, disabled, changed,
                # expired, or the AI Identity was disabled): fail closed, never start it.
                _transitions.transition(
                    self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                    owner_id=client_id,
                    updates={"updated_at": now,
                             "result_json": json.dumps({"error": "AI Access no longer authorizes this job: %s" % lapse})},
                )
                continue
            valid_until = payload.get("authz_valid_until")
            if valid_until and _rule_expiry.is_expired(valid_until):
                # The Rule that admitted this job lapsed while it waited: fail closed,
                # never start it. Jobs that already started are not touched here.
                _transitions.transition(
                    self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                    owner_id=client_id,
                    updates={"updated_at": now,
                             "result_json": json.dumps({"error": "AI Access Rule expired before execution"})},
                )
                # One audit event per distinct expiry instant, not per queued job.
                self.record_rule_expiry_observed("ai-access", "queued-ai-jobs", valid_until, commit=False)
                continue
            # Jobs admitted by current Bridge versions carry typed immutable IDs
            # and row versions. Older persisted jobs omit this field; those rows
            # retain the legacy current-policy-only claim behavior below.
            if snapshot_version == 1:
                try:
                    from drlink_references import revalidate_at_use
                    revalidate_at_use(self.conn, authz["references"])
                except ControlPlaneError as exc:
                    _transitions.transition(
                        self.conn, "ai_jobs", row["id"], frm="queued", to="expired",
                        owner_id=client_id,
                        updates={"updated_at": now,
                                 "result_json": json.dumps({"error": "AI authorization reference changed before execution: %s" % exc})},
                    )
                    continue
            claim_token = "atk_" + secrets.token_urlsafe(24)
            attempt_id = _new_id("att")
            _transitions.transition(
                self.conn, "ai_jobs", row["id"], frm="queued", to="running",
                owner_id=client_id,
                updates={"claim_token": claim_token, "attempt_id": attempt_id,
                         "claimed_at": now, "updated_at": now,
                         "queue_ms": max(0, _epoch_ms() - int(row["enqueued_ms"] or 0))},
            )
            if execution is not None:
                execution = dict(execution,job_id=row['id'],attempt_id=attempt_id,claim_token=claim_token,
                    deadline_at=row['deadline_at'],issued_at=now)
            claimed.append(
                    {
                        "id": row["id"],
                        "capability": row["capability"],
                        "arguments": payload.get("arguments") or {},
                        "patterns": payload.get("patterns") or [],
                        "timeout": payload.get("timeout") or row["timeout_seconds"],
                        "deadline_at": row["deadline_at"] or payload.get("deadline_at"),
                        "claim_token": claim_token,
                        "attempt_id": attempt_id,
                        **({'execution':execution} if execution is not None else {}),
                    }
                )
        self.commit_if_autonomous()
        return claimed

    def _queued_ai_job_authorization_lapse(self, row, payload: dict) -> Optional[str]:
        """Reason the CURRENT AI policy no longer authorizes a queued job, or None while it still does."""
        context = payload.get("authz")
        if not isinstance(context, dict):
            return None
        import drlink_v24 as v24

        return v24.queued_ai_job_authorization_lapse(self, row, context)

    def claim_ai_jobs_held(self, client_id: str, limit: int = 4, wait_ms: int = 0) -> list[dict]:
        """Claim like ``claim_ai_jobs``, but hold an empty claim for ``wait_ms``.

        With no job queued the call waits for a change to the Control DB (any
        connection, any process) and answers as soon as a job is queued for this
        host, so an idle Agent picks work up in milliseconds instead of at its
        next poll. The database stays the source of truth: the generation is
        read before each look, so a commit between the look and the wait is
        never missed, and the wait itself is bounded by a fallback poll.
        """
        jobs = self.claim_ai_jobs(client_id, limit)
        wait_s = clamp_claim_wait_ms(wait_ms) / 1000.0
        if jobs or wait_s <= 0:
            return jobs
        # Server-only helpers, imported here so the Agent-only client bundle (which
        # carries this module but not these two) never needs them.
        from drlink_db_watch import get_watcher
        from frp_bounded_server import parked_slot

        watcher = get_watcher(self.db_file)
        deadline = time.monotonic() + wait_s
        # A connection of its own: this thread may sit here for 25 s and must not
        # share the request connection while it waits. It comes from the request pool
        # and goes back to it: opening one per claim cost about 11 % of the Bridge CPU
        # under 30 simultaneous calls (AUD-21 5d, perf).
        probe, probe_generation = self._borrow_probe_conn()
        # Subscribe BEFORE the first look: a job queued after this point wakes
        # only this host's claim (not every held claim), and one queued before it
        # is seen by the look itself.
        sub = watcher.subscribe("claim", client_id)
        try:
            while True:
                sub.clear()
                queued = probe.execute(
                    "SELECT 1 FROM ai_jobs WHERE status = 'queued' AND client_id = ? LIMIT 1",
                    (client_id,),
                ).fetchone()
                if queued is not None:
                    jobs = self.claim_ai_jobs(client_id, limit)
                    if jobs:
                        return jobs
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                with parked_slot() as parked:
                    if not parked:
                        # Too many held requests: answer empty now, the Agent asks again.
                        return []
                    sub.wait(min(remaining, CLAIM_HOLD_FALLBACK_POLL_SECONDS))
        finally:
            sub.close()
            self._return_probe_conn(probe, probe_generation)

    def _stage_ai_job_result_blob(self, job_id: str, raw: bytes) -> Path:
        """Stage full output privately; publish only after the job CAS commits."""
        spool_dir = self._ai_job_spool_dir()
        spool_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_spool_path_components(spool_dir)
        info = spool_dir.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ControlPlaneError("AI result spool path is not a directory")
        if info.st_mode & 0o077:
            os.chmod(str(spool_dir), 0o700)
        safe_job_id = re.sub(r"[^A-Za-z0-9._-]", "_", str(job_id or ""))
        tmp = spool_dir / (safe_job_id + "." + secrets.token_hex(12) + ".tmp")
        try:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                view = memoryview(raw)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("AI result spool write made no progress")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            self._fsync_directory(spool_dir)
        except BaseException:
            try:
                tmp.unlink()
            except OSError as cleanup_error:
                LOG.warning("unable to remove partial AI result spool %s: %s", tmp, cleanup_error)
            raise
        return tmp

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        fd = os.open(str(path), flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _ai_job_spool_file_matches(path: Path, expected_size: int, expected_sha256: str) -> bool:
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size != int(expected_size):
                return False
            digest = hashlib.sha256(ControlPlane._read_ai_job_spool_file(path)).hexdigest()
            return secrets.compare_digest(digest, str(expected_sha256 or ""))
        except (OSError, ControlPlaneError, ValueError, TypeError):
            return False

    @staticmethod
    def _ai_spool_retention_valid() -> bool:
        """False when the retention setting is invalid.

        A mistyped ``DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS`` is an operator error, not
        spool damage. Startup recovery is skipped so committed results stay untouched
        instead of being recorded as ``output_lost``; the Bridge refuses to start on the
        same error (see ``drlink_mcp_bridge.serve``).
        """
        try:
            ai_job_spool_retention_seconds()
        except ControlPlaneError:
            logging.getLogger(__name__).error(
                "AI_RESULT_SPOOL_RETENTION_INVALID startup recovery skipped; "
                "existing results are unchanged until DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS is corrected"
            )
            return False
        return True

    def recover_ai_job_result_spools(
        self, *, job_id: Optional[str] = None,
        max_rows: int = 16, max_bytes: int = 16 * 1024 * 1024,
    ) -> dict:
        """Bound recovery work and optionally restrict it to one job."""
        ensure_ai_jobs_safety_schema_once(self.conn)
        directory = self._ai_job_spool_dir()
        self._check_spool_path_components(directory, allow_missing_leaf=True)
        row_limit = max(1, int(max_rows))
        byte_limit = max(1, int(max_bytes))
        job_filter = " AND id=?" if job_id else ""
        job_args = (str(job_id),) if job_id else ()
        rows = list(self.conn.execute(
            "SELECT id,output_size,output_sha256,output_stage_name,output_state "
            # "+status": use the stage name index, not the one listing every finished job.
            "FROM ai_jobs WHERE +status='done' AND output_size IS NOT NULL "
            "AND output_stage_name > '' "
            "AND COALESCE(output_state,'') NOT IN ('consumed','output_lost','output_expired')"
            + job_filter + " ORDER BY updated_at,id LIMIT ?",
            job_args + (row_limit,),
        ))
        # Two equality lookups, because an OR would read every finished job.
        legacy_rows = list(self.conn.execute(
            "SELECT id,updated_at FROM ("
            + " UNION ALL ".join(
                "SELECT id,updated_at FROM ai_jobs WHERE status='done' "
                "AND output_size IS NULL AND output_state" + missing + job_filter
                for missing in (" IS NULL", "=''")
            )
            + ") ORDER BY updated_at,id LIMIT ?",
            job_args * 2 + (row_limit,),
        ))
        repaired = lost = legacy_recovered = 0
        bytes_examined = 0
        for row in legacy_rows:
            final = self._ai_job_spool_path(row["id"])
            state = "output_lost"
            size = digest = expires_at = None
            try:
                info = final.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise ControlPlaneError("AI job output is not a regular file")
                if info.st_size > byte_limit - bytes_examined:
                    continue
                raw = self._read_ai_job_spool_file(final)
                bytes_examined += len(raw)
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict):
                    size = len(raw)
                    digest = hashlib.sha256(raw).hexdigest()
                    updated = _parse_ai_job_ts(str(row["updated_at"] or ""))
                    expires = (updated or datetime.now(timezone.utc)) + timedelta(
                        seconds=ai_job_spool_retention_seconds()
                    )
                    expires_at = expires.replace(microsecond=0).isoformat().replace("+00:00", "Z")
                    state = "available" if expires > datetime.now(timezone.utc) else "output_expired"
            except (OSError, UnicodeError, ValueError, TypeError, ControlPlaneError) as exc:
                if _unreadable_for_now(exc, row["id"]):
                    continue
                state = "output_lost"
            with self.batch():
                marked = self.conn.execute(
                    "UPDATE ai_jobs SET output_size=?,output_sha256=?,output_stage_name=NULL,"
                    "output_state=?,output_expires_at=?,output_cleanup_pending=? "
                    "WHERE id=? AND status='done' AND output_size IS NULL",
                    (size, digest, state, expires_at, 1 if state == "output_expired" else 0, row["id"]),
                )
            if marked.rowcount == 1 and state == "available":
                legacy_recovered += 1
            if marked.rowcount == 1 and state == "output_expired":
                logging.getLogger(__name__).info("AI_RESULT_SPOOL_LEGACY_EXPIRED")
        for row in rows:
            if bytes_examined >= byte_limit:
                break
            if int(row["output_size"] or 0) > byte_limit - bytes_examined:
                continue
            bytes_examined += int(row["output_size"] or 0)
            final = self._ai_job_spool_path(row["id"])
            stage_name = str(row["output_stage_name"] or "")
            stage = directory / stage_name if stage_name and Path(stage_name).name == stage_name else None
            candidate = final if final.exists() else stage
            valid = False
            if candidate is not None:
                try:
                    info = candidate.lstat()
                    if stat.S_ISREG(info.st_mode) and info.st_size == int(row["output_size"]):
                        digest = hashlib.sha256(self._read_ai_job_spool_file(candidate)).hexdigest()
                        valid = secrets.compare_digest(digest, str(row["output_sha256"] or ""))
                except FileNotFoundError:
                    # The completing writer can rename the immutable stage
                    # after our path selection or stat, without clearing its
                    # committed stage name. A missing stage in that window is
                    # not evidence of lost output. Recheck the published
                    # file against the exact committed size and digest.
                    if candidate == stage:
                        valid = self._ai_job_spool_file_matches(
                            final, int(row["output_size"]),
                            str(row["output_sha256"] or ""))
                        if valid:
                            self._fsync_directory(directory)
                except (OSError, ControlPlaneError) as exc:
                    if _unreadable_for_now(exc, row["id"]):
                        continue
                    valid = False
            if valid:
                if not final.exists() and stage is not None:
                    did_publish = False
                    try:
                        os.replace(str(stage), str(final))
                        did_publish = True
                    except FileNotFoundError:
                        if self._ai_job_spool_file_matches(
                            final, int(row["output_size"]), str(row["output_sha256"] or "")
                        ):
                            # Another recovery already published the same
                            # immutable bytes. Continue through the row CAS.
                            pass
                        else:
                            current = self.conn.execute(
                                "SELECT output_state,output_stage_name FROM ai_jobs WHERE id=?",
                                (row["id"],),
                            ).fetchone()
                            if current and (
                                current["output_state"] == "consumed"
                                and current["output_stage_name"] is None
                            ):
                                # A concurrent consumer won after a competing
                                # recovery published the stage. Its durable
                                # state is authoritative; this row is complete.
                                continue
                            if current and current["output_stage_name"] != stage_name:
                                # The row changed while filesystem work was in
                                # flight. Let the next bounded sweep reconcile
                                # any remaining state instead of aborting all
                                # other jobs in this pass.
                                continue
                            with self.batch():
                                marked = self.conn.execute(
                                    "UPDATE ai_jobs SET output_state='output_lost',"
                                    "output_cleanup_pending=0 WHERE id=? AND status='done' "
                                    "AND output_state='available' AND output_stage_name=?",
                                    (row["id"], stage_name),
                                )
                            if marked.rowcount:
                                lost += 1
                            continue
                    self._fsync_directory(directory)
                    if did_publish:
                        repaired += 1
                with self.batch():
                    cleared = self.conn.execute(
                        "UPDATE ai_jobs SET output_stage_name=NULL WHERE id=? "
                        "AND status='done' AND output_state='available' "
                        "AND output_stage_name=? AND output_size=? AND output_sha256=?",
                        (row["id"], row["output_stage_name"], row["output_size"],
                         row["output_sha256"]),
                    )
                if cleared.rowcount == 0:
                    logging.getLogger(__name__).info(
                        "AI_RESULT_SPOOL_RECOVERY_ROW_CHANGED job_id=%s", row["id"]
                    )
            elif not valid:
                has_final = False
                try:
                    final.lstat()
                    has_final = True
                except OSError:
                    pass
                with self.batch():
                    marked = self.conn.execute(
                        "UPDATE ai_jobs SET output_state='output_lost',"
                        "output_cleanup_pending=?,output_stage_name=? "
                        "WHERE id=? AND status='done' AND output_state='available' "
                        "AND output_stage_name=? AND output_size=? AND output_sha256=?",
                        (1 if has_final or stage is not None else 0,
                         stage_name if stage is not None else None,
                         row["id"], row["output_stage_name"],
                         row["output_size"], row["output_sha256"]),
                    )
                if marked.rowcount == 1:
                    lost += 1
        return {"repaired": repaired, "output_lost": lost, "legacy_recovered": legacy_recovered}

    def sweep_ai_job_result_spools(self, *, max_entries: int = 128, tmp_ttl_seconds: int = 600) -> dict:
        """Remove bounded orphan stages without following links or paths."""
        directory = self._ai_job_spool_dir()
        self._check_spool_path_components(directory, allow_missing_leaf=True)
        if not directory.exists():
            return {"removed": 0, "deferred": 0}
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ControlPlaneError("AI result spool path is not a directory")
        referenced = {
            str(row[0]) for row in self.conn.execute(
                "SELECT output_stage_name FROM ai_jobs WHERE output_stage_name > ''"
            )
        }
        expired_rows = list(self.conn.execute(
            "SELECT id,output_stage_name FROM ai_jobs WHERE output_state='available' "
            "AND output_expires_at IS NOT NULL AND output_expires_at <= ? LIMIT ?",
            (utc_now_iso(), max(1, int(max_entries))),
        ))
        newly_expired = 0
        if expired_rows:
            with self.batch():
                for row in expired_rows:
                    updated = self.conn.execute(
                        "UPDATE ai_jobs SET output_state='output_expired',output_cleanup_pending=1 "
                        "WHERE id=? AND output_state='available' AND output_expires_at <= ?",
                        (row["id"], utc_now_iso()),
                    )
                    newly_expired += max(0, updated.rowcount)
        pending_cleanup = list(self.conn.execute(
            "SELECT id,output_stage_name FROM ai_jobs "
            "WHERE output_state IN ('output_expired','output_lost') "
            "AND status='done' AND output_cleanup_pending=1 LIMIT ?", (max(1, int(max_entries)),)
        ))
        removed = deferred = 0
        for row in pending_cleanup:
            job_id = str(row["id"])
            stage_name = str(row["output_stage_name"] or "")
            clean = True
            for candidate_name in (self._ai_job_spool_path(job_id).name, stage_name):
                if not candidate_name or Path(candidate_name).name != candidate_name:
                    continue
                candidate_path = directory / candidate_name
                try:
                    candidate_info = candidate_path.lstat()
                    if stat.S_ISREG(candidate_info.st_mode) or stat.S_ISLNK(candidate_info.st_mode):
                        os.unlink(str(candidate_path))
                        removed += 1
                    else:
                        deferred += 1
                        clean = False
                except FileNotFoundError:
                    pass
                except OSError:
                    deferred += 1
                    clean = False
            if clean:
                with self.batch():
                    self.conn.execute(
                        "UPDATE ai_jobs SET output_cleanup_pending=0,output_stage_name=NULL "
                        "WHERE id=? AND output_state IN ('output_expired','output_lost') "
                        "AND output_cleanup_pending=1",
                        (job_id,),
                    )
        work = len(pending_cleanup)
        with os.scandir(str(directory)) as entries:
            for entry in entries:
                if work >= max(1, int(max_entries)):
                    break
                if not entry.name.endswith(".tmp") or entry.name in referenced:
                    continue
                try:
                    entry_info = entry.stat(follow_symlinks=False)
                    if time.time() - entry_info.st_mtime < max(1, int(tmp_ttl_seconds)):
                        deferred += 1
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        deferred += 1
                        continue
                    # Unlinking a symlink removes only the link itself; it never
                    # traverses its target. Other directories/files stay untouched.
                    os.unlink(entry.path)
                    removed += 1
                    work += 1
                except FileNotFoundError:
                    work += 1
                    continue
                except OSError:
                    deferred += 1
                    work += 1
        if removed:
            self._fsync_directory(directory)
            with self.batch():
                self.conn.execute(
                    "INSERT INTO system_meta(key,value) VALUES ('ai_job_spool_files_removed',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=CAST(system_meta.value AS INTEGER)+?",
                    (str(removed), removed),
                )
        if removed or deferred:
            logging.getLogger(__name__).info(
                "AI_RESULT_SPOOL_SWEEP removed=%d deferred=%d expired_jobs=%d",
                removed, deferred, newly_expired,
            )
        return {"removed": removed, "deferred": deferred}

    def _maybe_sweep_ai_job_result_spools(self) -> None:
        if self._request_spool_maintenance is not None:
            self._request_spool_maintenance.maintain(self)
            return
        now = time.monotonic()
        if now - self._ai_spool_sweep_at < 60:
            return
        with self._ai_spool_sweep_lock:
            now = time.monotonic()
            if now - self._ai_spool_sweep_at < 60:
                return
            self._ai_spool_sweep_at = now
            self._run_ai_spool_periodic()

    def _run_ai_spool_periodic(self) -> None:
        try:
            self.recover_ai_job_result_spools(max_rows=4, max_bytes=16 * 1024 * 1024)
            self.sweep_ai_job_result_spools()
        except (ControlPlaneError, OSError, sqlite3.Error, ValueError) as exc:
            logging.getLogger(__name__).warning(
                "AI_RESULT_SPOOL_PERIODIC_RECOVERY_FAILED error=%s",
                type(exc).__name__,
            )

    def ai_job_spool_status(self) -> dict:
        """Durable spool counters; no output content or paths are returned."""
        rows = self.conn.execute(
            "SELECT COALESCE(output_state,'legacy'),COUNT(*),"
            "COALESCE(SUM(CASE WHEN output_state='available' THEN output_size ELSE 0 END),0) "
            "FROM ai_jobs WHERE status='done' GROUP BY COALESCE(output_state,'legacy')"
        )
        result = {
            str(row[0]): {"jobs": int(row[1]), "bytes": int(row[2])}
            for row in rows
        }
        counter = self.conn.execute(
            "SELECT value FROM system_meta WHERE key='ai_job_spool_files_removed'"
        ).fetchone()
        result["cleanup"] = {
            "files_removed": int(counter[0]) if counter else 0,
        }
        return result

    def consume_ai_job_result(self, job_id: str) -> Optional[dict]:
        """Return a verified full result; never hide corruption with a summary."""
        job = self.get_ai_job(job_id)
        path = self._ai_job_spool_path(job_id)
        if job and job.get("output_stage_name") and not path.exists():
            self.recover_ai_job_result_spools(
                job_id=job_id, max_rows=1, max_bytes=AI_JOB_SPOOL_RESULT_MAX_BYTES
            )
            job = self.get_ai_job(job_id)
        self._check_spool_path_components(path.parent, allow_missing_leaf=True)
        if job and job.get("output_state") in ("output_lost", "output_expired"):
            raise ControlPlaneError(
                "AI job output is unavailable (%s)" % job["output_state"]
            )
        if path.exists():
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise ControlPlaneError("AI job output is not a regular file")
                raw = self._read_ai_job_spool_file(path)
                expected_size = job.get("output_size") if job else None
                expected_hash = job.get("output_sha256") if job else None
                if expected_size is not None and len(raw) != int(expected_size):
                    raise ControlPlaneError("AI job output size mismatch")
                if expected_hash and not secrets.compare_digest(
                    hashlib.sha256(raw).hexdigest(), str(expected_hash)
                ):
                    raise ControlPlaneError("AI job output digest mismatch")
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ControlPlaneError("AI job output is invalid JSON")
            except (OSError, UnicodeError, ValueError, TypeError, ControlPlaneError) as exc:
                if _unreadable_for_now(exc, job_id):
                    raise ControlPlaneError("AI job output cannot be read now. It is kept; try again.") from exc
                with self.batch():
                    marked = self.conn.execute(
                        "UPDATE ai_jobs SET output_state='output_lost',"
                        "output_cleanup_pending=1 WHERE id=? AND status='done' "
                        "AND output_state='available'",
                        (job_id,),
                    )
                if marked.rowcount == 0:
                    refreshed = self.get_ai_job(job_id)
                    if refreshed and refreshed.get("output_state") == "consumed":
                        raise ControlPlaneError("AI job output was already consumed")
                if isinstance(exc, ControlPlaneError):
                    raise ControlPlaneError(
                        "AI job output unavailable (output_lost): %s" % exc
                    ) from exc
                raise ControlPlaneError("AI job output is corrupt") from exc
            path.unlink()
            self._fsync_directory(path.parent)
            if job:
                with self.batch():
                    marked = self.conn.execute(
                        "UPDATE ai_jobs SET output_state='consumed',output_stage_name=NULL WHERE id=?",
                        (job_id,),
                    )
                if marked.rowcount == 0:
                    logging.getLogger(__name__).warning(
                        "AI_RESULT_SPOOL_CONSUME_STATE_UPDATE_MISSED job_id=%s", job_id
                    )
            return data
        if job and job.get("output_size") is not None and job.get("output_state") != "consumed":
            with self.batch():
                marked = self.conn.execute(
                    "UPDATE ai_jobs SET output_state='output_lost',output_cleanup_pending=0 "
                    "WHERE id=? AND status='done' AND output_state='available'",
                    (job_id,),
                )
            if marked.rowcount == 0:
                refreshed = self.get_ai_job(job_id)
                if refreshed and refreshed.get("output_state") == "consumed":
                    raise ControlPlaneError("AI job output was already consumed")
            raise ControlPlaneError("AI job output is unavailable (output_lost)")
        if job and isinstance(job.get("result"), dict):
            return dict(job["result"])
        return None

    def terminalize_ai_job(self, job_id: str, status: str = "timeout") -> dict:
        """Move a non-terminal job to a fail-closed terminal status."""
        ensure_ai_jobs_safety_schema_once(self.conn)
        terminal = str(status or "timeout").strip().lower()
        if terminal not in ("timeout", "cancelled", "expired", "recovery_required"):
            raise ControlPlaneError("invalid AI job terminal status")
        now = utc_now_iso()
        with self.batch():
            row = self.conn.execute("SELECT status, client_id, claim_token FROM ai_jobs WHERE id=?",
                                    (job_id,)).fetchone()
            if row is not None:
                status = str(row["status"] or "")
                if status not in ("queued", "running"):
                    raise ControlPlaneError("AI job is already terminal (%s)" % status)
                _transitions.transition(
                    self.conn, "ai_jobs", job_id, frm=status, to=terminal,
                    owner_id=row["client_id"],
                    expected_claim_token=row["claim_token"] if status == "running" else None,
                    updates={"updated_at": now})
        job = self.get_ai_job(job_id) or {"id": job_id, "status": terminal}
        return job

    def complete_ai_job(
        self,
        job_id: str,
        client_id: str,
        result: dict,
        *,
        claim_token: Optional[str] = None,
        attempt_id: Optional[str] = None,
        uei_enrollment: Optional[str] = None,
    ) -> None:
        self._assert_request_db_identity()
        ensure_ai_jobs_safety_schema_once(self.conn)
        self.assert_ai_job_claimant(client_id)
        self.refresh_managed_host_liveness(client_id)
        row = self.conn.execute("SELECT * FROM ai_jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            raise ControlPlaneError("AI job not found")
        status = str(row["status"] or "")
        if status in AI_TERMINAL_JOB_STATUSES:
            raise ControlPlaneError("AI job is already terminal (%s)" % status)
        if status != "running":
            raise ControlPlaneError("AI job is not open for completion")
        payload = json.loads(row["payload_json"] or "{}")
        owner = row["client_id"] or payload.get("client_id")
        if owner != client_id:
            raise ControlPlaneError("AI job does not belong to this client")
        expected_token = str(row["claim_token"] or "")
        provided_token = str(claim_token or "")
        # Compare the claim secret and attempt id in constant time (IA-17).
        # compare_digest on text rejects non-ASCII, so compare the UTF-8 bytes.
        if not expected_token or not secrets.compare_digest(
            provided_token.encode("utf-8"), expected_token.encode("utf-8")
        ):
            raise ControlPlaneError("AI job claim token mismatch")
        expected_attempt = str(row["attempt_id"] or "")
        context = payload.get('authz') or {}
        execution = context.get('execution') if isinstance(context,dict) else None
        if execution is not None:
            if (not isinstance(execution,dict) or not uei_enrollment
                    or execution.get('enrollment')!=uei_enrollment or not attempt_id
                    or not expected_attempt):
                raise ControlPlaneError('Account-bound completion requires exact enrolled attempt')
        if attempt_id is not None:
            provided_attempt = str(attempt_id or "")
            if expected_attempt and not secrets.compare_digest(
                provided_attempt.encode("utf-8"), expected_attempt.encode("utf-8")
            ):
                raise ControlPlaneError("AI job attempt mismatch")
        full = dict(result or {})
        safe = dict(full)
        # Never persist file contents or unbounded streams in SQLite.
        safe.pop("content_b64", None)
        stdout = str(safe.get("stdout") or "")
        stderr = str(safe.get("stderr") or "")
        if len(stdout) > 256:
            safe["stdout"] = stdout[:256]
            safe["stdout_truncated"] = True
        if len(stderr) > 256:
            safe["stderr"] = stderr[:256]
            safe["stderr_truncated"] = True
        now = utc_now_iso()
        done_ms = _epoch_ms()
        retention_seconds = ai_job_spool_retention_seconds()
        output_expires_at = _ai_job_deadline_iso(now, retention_seconds)
        raw_spool = json.dumps(full or {}, sort_keys=True).encode("utf-8")
        output_size = len(raw_spool)
        output_sha256 = hashlib.sha256(raw_spool).hexdigest()
        staged = None
        output_stage_name = None
        output_state = (
            "available" if output_size <= AI_JOB_SPOOL_RESULT_MAX_BYTES
            else "output_expired"
        )
        try:
            with self.batch():
                self._assert_request_db_identity()
                current = self.conn.execute(
                    "SELECT status,client_id,claim_token,attempt_id,payload_json FROM ai_jobs WHERE id=?",
                    (job_id,),
                ).fetchone()
                if current is None:
                    raise ControlPlaneError("AI job not found")
                if str(current["status"] or "") != "running":
                    raise ControlPlaneError(
                        "AI job is already terminal (%s)" % str(current["status"] or "unknown")
                    )
                if current["client_id"] != client_id or not secrets.compare_digest(
                    str(current["claim_token"] or "").encode("utf-8"),
                    expected_token.encode("utf-8"),
                ):
                    raise ControlPlaneError("AI job claim token mismatch")
                if execution is not None:
                    enrolled = self.conn.execute('SELECT ai_execution_enrollment FROM clients WHERE id=?',(client_id,)).fetchone()
                    if (not enrolled or enrolled[0]!=uei_enrollment or current['attempt_id']!=expected_attempt
                            or current['payload_json']!=row['payload_json']):
                        raise ControlPlaneError('Account-bound completion identity changed')
                if output_state == "available":
                    usage = self.conn.execute(
                        "SELECT COALESCE(SUM(output_size),0),COUNT(*) FROM ai_jobs "
                        "WHERE output_state='available' AND output_size IS NOT NULL"
                    ).fetchone()
                    if (int(usage[1]) + 1 > AI_JOB_SPOOL_MAX_FILES
                            or int(usage[0]) + output_size > AI_JOB_SPOOL_TOTAL_MAX_BYTES):
                        output_state = "output_expired"
                    else:
                        # BEGIN IMMEDIATE serializes the capacity decision
                        # across SQLite connections and processes. Stage only
                        # after the reservation point so concurrent writers
                        # cannot fill the spool with unpublished temporary files.
                        # Stage the identical immutable bytes used for the
                        # capacity reservation and digest, without serializing
                        # the full result again while owning SQLite's writer.
                        staged = self._stage_ai_job_result_blob(job_id, raw_spool)
                        output_stage_name = staged.name
                _transitions.transition(
                    self.conn, "ai_jobs", job_id, frm="running", to="done",
                    owner_id=client_id, expected_claim_token=expected_token,
                    updates={"result_json": json.dumps(safe, sort_keys=True)[:8000],
                             "updated_at": now,
                             "output_size": output_size,
                             "output_sha256": output_sha256,
                             "output_stage_name": output_stage_name,
                             "output_state": output_state,
                             "output_expires_at": output_expires_at,
                             "output_cleanup_pending": 0,
                             "total_ms": max(0, done_ms - int(row["enqueued_ms"] or 0)),
                             "run_ms": max(0, done_ms - int(row["enqueued_ms"] or 0)
                                           - int(row["queue_ms"] or 0))})
        except BaseException:
            if staged is not None:
                try:
                    staged.unlink()
                except OSError:
                    pass
            raise
        # A terminal timeout/cancel can never leave readable output behind: the
        # immutable spool becomes visible only after the exact attempt commits.
        if staged is not None and output_state == "available":
            final = self._ai_job_spool_path(job_id)
            try:
                os.replace(str(staged), str(final))
            except FileNotFoundError:
                if not self._ai_job_published_elsewhere(
                    job_id, output_stage_name, final, output_size, output_sha256
                ):
                    raise
            self._fsync_directory(final.parent)
        elif staged is not None:
            staged.unlink()
            self._fsync_directory(staged.parent)
        if output_state == "output_expired":
            logging.getLogger(__name__).warning(
                "AI_RESULT_SPOOL_OUTPUT_EXPIRED size_bytes=%d job_id=%s",
                output_size, job_id,
            )

    def _ai_job_published_elsewhere(self, job_id, stage_name, final, size, sha256) -> bool:
        """True once a second ControlPlane is known to have published this stage.

        Recovery may publish the committed stage and a consumer may read it before
        this process does. The consumer unlinks the file first and commits
        'consumed' after, so for a moment neither the file nor that state exists:
        give the row a bounded time to settle before reporting a lost stage.
        """
        deadline = time.monotonic() + AI_JOB_PUBLISH_SETTLE_SECONDS
        while True:
            if self._ai_job_spool_file_matches(final, size, sha256):
                return True
            current = self.conn.execute(
                "SELECT output_state,output_stage_name FROM ai_jobs WHERE id=?", (job_id,),
            ).fetchone()
            if (current is None or current["output_state"] not in ("available", "consumed")):
                return False
            if current["output_stage_name"] != stage_name:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)

    def get_ai_job(self, job_id: str) -> Optional[dict]:
        row = self.conn.execute("SELECT * FROM ai_jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            return None
        out = dict(row)
        if out.get("result_json"):
            try:
                out["result"] = json.loads(out["result_json"])
            except Exception:
                out["result"] = {}
        return out

    def wait_ai_job(self, job_id: str, timeout: float) -> dict:
        deadline = time.monotonic() + max(0.2, float(timeout))
        while time.monotonic() < deadline:
            job = self.get_ai_job(job_id)
            if job and job.get("status") == "done":
                return job
            if job and job.get("status") in AI_TERMINAL_JOB_STATUSES:
                return job
            time.sleep(0.05)
        return self.terminalize_ai_job(job_id, "timeout")

    def connected_clients(self) -> list[dict]:
        return [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM clients WHERE connected = 1 AND trust_status = 'trusted'"
            )
            if self.client_effectively_connected(r)
        ]

    def client_for_endpoint(self, endpoint_obj_id: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT c.* FROM clients c JOIN managed_endpoints e ON e.client_id = c.id WHERE e.object_id = ?",
            (endpoint_obj_id,),
        ).fetchone()

    def _get_ai_rule(self, name: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM ai_access_rules WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()

    def set_ai_rule(self, name: str) -> dict:
        name = _validate_name(name, "AI Access rule name")

        def write():
            existing = self._get_ai_rule(name)
            if existing:
                return {"entity": {"type": "ai-access", "id": existing["id"], "name": name}, "operation": "exists"}
            rid = _new_id("airl")
            now = utc_now_iso()
            row = self.conn.execute("SELECT COALESCE(MAX(position), 0) FROM ai_access_rules").fetchone()
            pos = int(row[0] or 0) + POSITION_STEP if row[0] else POSITION_STEP
            self.conn.execute(
                "INSERT INTO ai_access_rules(id, name, position, action, enabled, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, 'allow', 0, '', 1, ?, ?)",
                (rid, name, pos, now, now),
            )
            return {"entity": {"type": "ai-access", "id": rid, "name": name}, "operation": "create"}

        return self._mutate("set ai-access %s" % name, "create AI rule", write)

    def _require_ai_rule(self, name: str) -> sqlite3.Row:
        row = self._get_ai_rule(name)
        if row is None:
            raise ControlPlaneError("AI Access rule not found: %s" % name)
        return row

    def set_ai_rule_principal(self, rule: str, principal: str) -> dict:
        self.set_ai_rule(rule)
        p = self.get_principal(principal)
        if p is None:
            raise ControlPlaneError("AI Identity not found: %s" % principal)
        r = self._require_ai_rule(rule)

        def write():
            self.conn.execute(
                "UPDATE ai_access_rules SET principal_id = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (p["id"], utc_now_iso(), r["id"]),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "principal"}

        return self._mutate("set ai-access principal", "set principal", write)

    def set_ai_rule_target(self, rule: str, kind: str, token: str) -> dict:
        self.set_ai_rule(rule)
        r = self._require_ai_rule(rule)
        kind = str(kind).lower()
        if kind in ("endpoint", "managed-endpoint"):
            obj = self.require_object(token)
            if obj["type"] != "managed_endpoint":
                raise ControlPlaneError("AI target endpoint must be a Managed Host")
            tkind, tid = "endpoint", obj["id"]
        elif kind in ("client-group", "group"):
            grp = self.conn.execute(
                "SELECT * FROM client_groups WHERE name = ? COLLATE NOCASE", (token,)
            ).fetchone()
            if grp is None:
                raise ControlPlaneError("Client Group not found: %s" % token)
            tkind, tid = "client-group", grp["id"]
        else:
            raise ControlPlaneError("AI target must be endpoint or client-group")

        def write():
            self.conn.execute(
                "INSERT OR IGNORE INTO ai_rule_targets(rule_id, target_kind, target_id) VALUES (?, ?, ?)",
                (r["id"], tkind, tid),
            )
            self.conn.execute(
                "UPDATE ai_access_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), r["id"]),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "target"}

        return self._mutate("set ai-access target", "set target", write)

    def set_ai_rule_capability(self, rule: str, capability: str) -> dict:
        self.set_ai_rule(rule)
        cap = str(capability).strip()
        if cap not in AI_CAPABILITIES:
            raise ControlPlaneError("Unknown capability %s. Denied." % cap)
        r = self._require_ai_rule(rule)

        def write():
            self.conn.execute(
                "INSERT OR IGNORE INTO ai_rule_capabilities(rule_id, capability) VALUES (?, ?)",
                (r["id"], cap),
            )
            self.conn.execute(
                "UPDATE ai_access_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), r["id"]),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "capability"}

        return self._mutate("set ai-access capability", "set capability", write)

    def set_ai_rule_path(self, rule: str, pattern: str) -> dict:
        self.set_ai_rule(rule)
        r = self._require_ai_rule(rule)
        pattern = canonical_path_scope(pattern)

        def write():
            self.conn.execute(
                "INSERT OR IGNORE INTO ai_path_scopes(rule_id, pattern) VALUES (?, ?)",
                (r["id"], pattern),
            )
            self.conn.execute(
                "UPDATE ai_access_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), r["id"]),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "path"}

        return self._mutate("set ai-access path", "set path", write)

    def set_ai_rule_exec_timeout(self, rule: str, seconds: int) -> dict:
        self.set_ai_rule(rule)
        r = self._require_ai_rule(rule)
        seconds = int(seconds)

        def write():
            self.conn.execute(
                "UPDATE ai_access_rules SET exec_timeout = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (seconds, utc_now_iso(), r["id"]),
            )
            self.conn.execute(
                "INSERT INTO ai_exec_constraints(rule_id, timeout_seconds) VALUES (?, ?) "
                "ON CONFLICT(rule_id) DO UPDATE SET timeout_seconds = excluded.timeout_seconds",
                (r["id"], seconds),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "exec-timeout"}

        return self._mutate("set ai-access exec-timeout", "set exec timeout", write)

    def set_ai_rule_action(self, rule: str, action: str) -> dict:
        self.set_ai_rule(rule)
        r = self._require_ai_rule(rule)
        action = str(action).lower()
        if action not in ("allow", "deny"):
            raise ControlPlaneError("action must be allow or deny")

        def write():
            self.conn.execute(
                "UPDATE ai_access_rules SET action = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (action, utc_now_iso(), r["id"]),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "action"}

        return self._mutate("set ai-access action", "set action", write)

    def set_ai_rule_description(self, rule: str, text: str) -> dict:
        self.set_ai_rule(rule)
        r = self._require_ai_rule(rule)

        def write():
            self.conn.execute(
                "UPDATE ai_access_rules SET description = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (text, utc_now_iso(), r["id"]),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "description"}

        return self._mutate("set ai-access description", "set description", write)

    def set_ai_rule_enabled(self, rule: str, enabled: bool) -> dict:
        r = self._require_ai_rule(rule)

        def write():
            self.conn.execute(
                "UPDATE ai_access_rules SET enabled = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (1 if enabled else 0, utc_now_iso(), r["id"]),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "enable"}

        return self._mutate("set ai-access enabled", "enable AI rule", write)

    def move_ai_rule(self, name: str, *, before: Optional[str] = None, after: Optional[str] = None) -> dict:
        rule = self._require_ai_rule(name)
        other = self._require_ai_rule(before or after)

        def write():
            rows = list(self.conn.execute("SELECT id FROM ai_access_rules ORDER BY position, name"))
            ids = [r["id"] for r in rows]
            ids.remove(rule["id"])
            idx = ids.index(other["id"])
            ids.insert(idx if before else idx + 1, rule["id"])
            for i, rid in enumerate(ids, start=1):
                self.conn.execute(
                    "UPDATE ai_access_rules SET position = ?, updated_at = ? WHERE id = ?",
                    (i * POSITION_STEP, utc_now_iso(), rid),
                )
            return {"entity": {"type": "ai-access", "id": rule["id"], "name": name}, "operation": "move"}

        return self._mutate("set ai-access order", "move AI rule", write)

    def unset_ai_rule_target(self, rule: str, kind: str, token: str) -> dict:
        r = self._require_ai_rule(rule)
        kind = "endpoint" if "endpoint" in kind else "client-group"
        if kind == "endpoint":
            obj = self.require_object(token)
            tid = obj["id"]
        else:
            grp = self.conn.execute(
                "SELECT id FROM client_groups WHERE name = ? COLLATE NOCASE", (token,)
            ).fetchone()
            if not grp:
                raise ControlPlaneError("Client Group not found")
            tid = grp["id"]

        def write():
            self.conn.execute(
                "DELETE FROM ai_rule_targets WHERE rule_id = ? AND target_kind = ? AND target_id = ?",
                (r["id"], kind, tid),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "unset-target"}

        return self._mutate("unset ai-access target", "unset target", write)

    def unset_ai_rule_capability(self, rule: str, capability: str) -> dict:
        r = self._require_ai_rule(rule)

        def write():
            self.conn.execute(
                "DELETE FROM ai_rule_capabilities WHERE rule_id = ? AND capability = ?",
                (r["id"], capability),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "unset-capability"}

        return self._mutate("unset ai-access capability", "unset capability", write)

    def unset_ai_rule_path(self, rule: str, pattern: str) -> dict:
        r = self._require_ai_rule(rule)

        def write():
            self.conn.execute(
                "DELETE FROM ai_path_scopes WHERE rule_id = ? AND pattern = ?",
                (r["id"], pattern),
            )
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "unset-path"}

        return self._mutate("unset ai-access path", "unset path", write)

    def unset_ai_rule_exec_timeout(self, rule: str) -> dict:
        r = self._require_ai_rule(rule)

        def write():
            self.conn.execute("UPDATE ai_access_rules SET exec_timeout = NULL WHERE id = ?", (r["id"],))
            self.conn.execute("DELETE FROM ai_exec_constraints WHERE rule_id = ?", (r["id"],))
            return {"entity": {"type": "ai-access", "id": r["id"], "name": rule}, "operation": "unset-timeout"}

        return self._mutate("unset ai-access exec-timeout", "unset timeout", write)

    def unset_ai_rule(self, name: str) -> dict:
        r = self._require_ai_rule(name)

        def write():
            self.conn.execute("DELETE FROM ai_rule_targets WHERE rule_id = ?", (r["id"],))
            self.conn.execute("DELETE FROM ai_rule_capabilities WHERE rule_id = ?", (r["id"],))
            self.conn.execute("DELETE FROM ai_path_scopes WHERE rule_id = ?", (r["id"],))
            self.conn.execute("DELETE FROM ai_exec_constraints WHERE rule_id = ?", (r["id"],))
            self.conn.execute("DELETE FROM ai_access_rules WHERE id = ?", (r["id"],))
            return {"entity": {"type": "ai-access", "id": r["id"], "name": name}, "operation": "delete"}

        return self._mutate("unset ai-access %s" % name, "delete AI rule", write)

    def _endpoint_in_client_group(self, endpoint_obj: sqlite3.Row, group_id: str) -> bool:
        ep = self.conn.execute(
            "SELECT client_id FROM managed_endpoints WHERE object_id = ?", (endpoint_obj["id"],)
        ).fetchone()
        if not ep or not ep["client_id"]:
            return False
        row = self.conn.execute(
            "SELECT 1 FROM client_group_members WHERE group_id = ? AND client_id = ?",
            (group_id, ep["client_id"]),
        ).fetchone()
        return bool(row)

    def evaluate_ai_access(self, principal: str, endpoint: str, capability: str, operand: Optional[str] = None) -> dict:
        self._ensure_live_conn()
        cap = str(capability).strip()
        p = self.get_principal(principal)
        ep = self.get_object(endpoint)
        traces = []
        winner = None
        path_ok = True
        if cap not in AI_CAPABILITIES:
            return {
                "principal": principal,
                "endpoint": endpoint,
                "capability": cap,
                "operand": operand,
                "action": "DENY",
                "implicit": True,
                "reason": "unknown capability",
                "winner": None,
                "traces": [],
                "principal_row": p,
                "endpoint_row": ep,
                "exec_timeout": None,
            }
        if p is None or not p["enabled"] or p["credential_status"] == "revoked":
            return {
                "principal": principal,
                "endpoint": endpoint,
                "capability": cap,
                "operand": operand,
                "action": "DENY",
                "implicit": True,
                "reason": "unknown, disabled or revoked principal",
                "winner": None,
                "traces": [],
                "principal_row": p,
                "endpoint_row": ep,
                "exec_timeout": None,
            }
        for row in self.conn.execute("SELECT * FROM ai_access_rules ORDER BY position, name"):
            if not row["enabled"]:
                continue
            view = self._ai_rule_view(row)
            if winner is not None:
                traces.append({"rule": view, "evaluated": False})
                continue
            prin_ok = bool(p) and row["principal_id"] == p["id"]
            tgt_ok = False
            if ep:
                for t in self.conn.execute(
                    "SELECT target_kind, target_id FROM ai_rule_targets WHERE rule_id = ?", (row["id"],)
                ):
                    if t["target_kind"] == "endpoint" and t["target_id"] == ep["id"]:
                        tgt_ok = True
                    elif t["target_kind"] == "client-group" and self._endpoint_in_client_group(ep, t["target_id"]):
                        tgt_ok = True
            cap_ok = any(
                c["capability"] == cap
                for c in self.conn.execute(
                    "SELECT capability FROM ai_rule_capabilities WHERE rule_id = ?", (row["id"],)
                )
            )
            constraint_ok = True
            if cap in FILE_CAPABILITIES:
                patterns = [x["pattern"] for x in self.conn.execute("SELECT pattern FROM ai_path_scopes WHERE rule_id = ?", (row["id"],))]
                if not operand or not patterns:
                    constraint_ok = False
                else:
                    constraint_ok = path_allowed(operand, patterns)
            traces.append(
                {
                    "rule": view,
                    "evaluated": True,
                    "principal": prin_ok,
                    "target": tgt_ok,
                    "capability": cap_ok,
                    "constraint": constraint_ok,
                }
            )
            if prin_ok and tgt_ok and cap_ok and constraint_ok:
                winner = view
                winner["exec_timeout"] = row["exec_timeout"]
                path_ok = constraint_ok
        action = winner["action"].upper() if winner else "DENY"
        return {
            "principal": principal,
            "endpoint": endpoint,
            "capability": cap,
            "operand": operand,
            "action": action,
            "implicit": winner is None,
            "reason": (
                "AI Access rule #%s %s" % (winner["display_position"], winner["name"])
                if winner
                else "implicit DENY"
            ),
            "winner": winner,
            "traces": traces,
            "principal_row": p,
            "endpoint_row": ep,
            "exec_timeout": winner.get("exec_timeout") if winner else None,
            "path_ok": path_ok,
        }

    def _ai_rule_view(self, row: sqlite3.Row) -> dict:
        p = None
        if row["principal_id"]:
            p = self.conn.execute("SELECT name FROM ai_principals WHERE id = ?", (row["principal_id"],)).fetchone()
        targets = []
        for t in self.conn.execute("SELECT target_kind, target_id FROM ai_rule_targets WHERE rule_id = ?", (row["id"],)):
            if t["target_kind"] == "endpoint":
                obj = self.conn.execute("SELECT name FROM objects WHERE id = ?", (t["target_id"],)).fetchone()
                targets.append(obj["name"] if obj else t["target_id"])
            else:
                g = self.conn.execute("SELECT name FROM client_groups WHERE id = ?", (t["target_id"],)).fetchone()
                targets.append("client-group:%s" % (g["name"] if g else t["target_id"]))
        caps = [c["capability"] for c in self.conn.execute("SELECT capability FROM ai_rule_capabilities WHERE rule_id = ?", (row["id"],))]
        paths = [c["pattern"] for c in self.conn.execute("SELECT pattern FROM ai_path_scopes WHERE rule_id = ?", (row["id"],))]
        return {
            "id": row["id"],
            "name": row["name"],
            "position": row["position"],
            "display_position": display_position(row["position"]),
            "action": row["action"],
            "enabled": bool(row["enabled"]),
            "principal": p["name"] if p else None,
            "targets": targets,
            "capabilities": caps,
            "paths": paths,
            "exec_timeout": row["exec_timeout"],
            "description": row["description"],
        }

    def format_ai_explain(self, result: dict) -> str:
        lines = [
            "AI Access Policy Evaluation",
            "",
            "Principal : %s" % result["principal"],
            "Endpoint  : %s" % result["endpoint"],
            "Capability: %s" % result["capability"],
        ]
        if result.get("operand"):
            lines.append("Operand   : %s" % result["operand"])
        lines.extend(["", "Rule Evaluation", "---------------"])
        decided = False
        for item in result["traces"]:
            rule = item["rule"]
            header = "#%s %s" % (rule["display_position"], rule["name"])
            if not item.get("evaluated"):
                lines.append(header)
                lines.append("  Not evaluated")
                lines.append("")
                continue
            lines.append(header)
            lines.append("  Principal   %s" % ("MATCH" if item.get("principal") else "NO MATCH"))
            lines.append("  Target      %s" % ("MATCH" if item.get("target") else "NO MATCH"))
            lines.append("  Capability  %s" % ("MATCH" if item.get("capability") else "NO MATCH"))
            lines.append("  Constraint  %s" % ("MATCH" if item.get("constraint") else "NO MATCH"))
            if item.get("principal") and item.get("target") and item.get("capability") and item.get("constraint") and not decided:
                lines.append("")
                lines.append("FIRST COMPLETE MATCH")
                lines.append("Action: %s" % rule["action"].upper())
                decided = True
            lines.append("")
        if result["capability"] == "exec" and result["action"] == "ALLOW":
            lines.extend(
                [
                    "Note",
                    "----",
                    "exec can modify the target through shell/OS permissions.",
                    "A true read-only AI role requires exec disabled.",
                    "",
                ]
            )
        lines.extend(["Final Result", "------------", result["action"], "Reason: %s" % result["reason"]])
        return "\n".join(lines) + "\n"

    def record_ai_activity(
        self,
        *,
        principal: str,
        endpoint: str,
        capability: str,
        result: str,
        rule: Optional[str] = None,
        duration_ms: Optional[int] = None,
        operand: Optional[str] = None,
        correlation_id: Optional[str] = None,
        outcome: Optional[str] = None,
    ) -> None:
        if getattr(_HOUSEKEEPING, "active", False) and result != "DENY":
            return
        p = self.get_principal(principal)
        summary = str(operand or "")
        if len(summary) > 200:
            summary = summary[:197] + "..."
        if outcome:
            summary = (summary + " [%s]" % outcome).lstrip()
        host = self.conn.execute(
            "SELECT e.client_id FROM objects o JOIN managed_endpoints e ON e.object_id=o.id "
            "WHERE o.name=? COLLATE NOCASE", (endpoint,)).fetchone()
        # A fresh install has no config_revisions row yet (OAuth identity creation/approval and
        # `set mcp-server ...` do not write one) and current_revision() is 0 there.  audit_events.revision
        # REFERENCES config_revisions(revision), so revision 0 would violate the foreign key and the first
        # MCP tools/call would fail with "internal error".  "No revision yet" is stored as NULL, exactly as
        # _audit(revision=None) already does; once a revision exists the rows keep referencing it.
        revision = self.current_revision() or None
        values = (
            utc_now_iso(),
            p["id"] if p else None,
            principal,
            host[0] if host else None,
            endpoint,
            capability,
            rule or "",
            result,
            duration_ms,
            revision,
            summary,
        )
        # Commit both audit ledgers together; no second fsync or partial intent.
        with ConnectionWriter(self.conn).batch():
            # Only dispatched calls carry a correlation id (AUD-21 D4); every other
            # audit row keeps the original statement.
            if correlation_id is None:
                self.conn.execute(
                    "INSERT INTO ai_activity(timestamp, principal_id, principal_name, endpoint_id, endpoint_name, "
                    "capability, matched_rule, result, duration_ms, revision, operand_summary) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    values,
                )
            else:
                self.conn.execute(
                    "INSERT INTO ai_activity(timestamp, principal_id, principal_name, endpoint_id, endpoint_name, "
                    "capability, matched_rule, result, duration_ms, revision, operand_summary, correlation_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    values + (correlation_id,),
                )
            self.conn.execute(
                "INSERT INTO audit_events(timestamp, revision, actor, action, entity_type, "
                "entity_id, operation, before_summary, after_summary, impact_summary, result) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    utc_now_iso(),
                    revision,
                    principal,
                    "ai %s" % capability,
                    "ai-principal",
                    principal,
                    capability,
                    "",
                    "%s %s" % (endpoint, summary[:80]),
                    rule or "",
                    result,
                ),
            )

    AI_ACTIVITY_LIMIT = 200

    def list_ai_activity(self, *, principal: Optional[str] = None, endpoint: Optional[str] = None,
                         capabilities=None) -> list[dict]:
        """The latest entries that match, newest first; at most ``AI_ACTIVITY_LIMIT``."""
        sql = "SELECT * FROM ai_activity WHERE 1=1"
        args: list[Any] = []
        if capabilities is not None:
            sql += " AND capability IN (%s)" % ",".join("?" * len(capabilities))
            args.extend(capabilities)
        if principal:
            sql += " AND principal_name = ?"
            args.append(principal)
        if endpoint:
            sql += " AND endpoint_name = ?"
            args.append(endpoint)
        sql += " ORDER BY id DESC LIMIT %d" % self.AI_ACTIVITY_LIMIT
        out = []
        for row in self.conn.execute(sql, args):
            out.append(dict(row))
        return out

    def format_ai_activity(self, rows: list[dict]) -> str:
        if not rows:
            return "(no AI activity)\n"
        blocks = []
        for row in rows:
            blocks.append(
                "\n".join(
                    [
                        row["timestamp"],
                        "Principal : %s" % row["principal_name"],
                        "Endpoint  : %s%s" % (row["endpoint_name"], " (%s)" % row["endpoint_id"] if row["endpoint_id"] else ""),
                        "Tool      : %s" % row["capability"],
                        "Path      : %s" % (row["operand_summary"] or "-"),
                        "Rule      : %s" % (row["matched_rule"] or "-"),
                        "Result    : %s" % row["result"],
                        "Revision  : %s" % (row["revision"] or "-"),
                        "Duration  : %sms" % (row["duration_ms"] if row["duration_ms"] is not None else "-"),
                    ]
                )
            )
        return "\n\n".join(blocks) + "\n"

    # --- runtime compiler -------------------------------------------------
    def compile_runtime(self, *, fail: Optional[str] = None) -> dict:
        self.runtime.mkdir(parents=True, exist_ok=True)
        if fail:
            rev = self.current_revision()
            self._write_runtime_generation_state("internet", "failed", rev, error=fail)
            raise ControlPlaneError(fail)

        # Runtime artifacts must represent one coherent configuration revision.
        # Live Agents can advance the Server revision while an upgrade is
        # rebuilding policy payloads, so discard an unstable pass instead of
        # publishing artifacts stamped with the previous generation.
        for _attempt in range(3):
            rev = self.current_revision()
            now = utc_now_iso()
            artifacts = {}
            planes = {
                "remote": self.list_rules("remote"),
                "internet": self.list_rules("internet"),
                "ai": [self._ai_rule_view(r) for r in self.conn.execute("SELECT * FROM ai_access_rules ORDER BY position")],
            }
            if self.current_revision() != rev:
                continue
            for plane, payload in planes.items():
                path = self.runtime / ("%s-access.json" % plane)
                data = {
                    "plane": plane,
                    "revision": rev,
                    "generated_at": now,
                    "rules": payload,
                    "implicit_default": "DENY",
                }
                tmp = path.with_suffix(".json.tmp")
                tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
                tmp.replace(path)
                os.chmod(path, 0o600)
                artifacts[plane] = str(path)
                ai_configured = plane != "ai" or bool(payload) or self.conn.execute("SELECT 1 FROM ai_principals LIMIT 1").fetchone()
                status = "active" if (plane != "ai" or ai_configured) else "not_configured"
                if plane == "ai" and not ai_configured:
                    status = "not_configured"
                elif plane == "ai":
                    status = "active"
                self._write_runtime_generation_state(
                    plane, status, rev, generation=rev, artifact_path=str(path),
                    activated_at=now, error="")
            if self.current_revision() != rev:
                continue
            gen_path = self.runtime / "generation.json"
            gen_path.write_text(
                json.dumps({"db_revision": rev, "planes": {k: rev for k in planes}, "generated_at": now}, indent=2),
                encoding="utf-8",
            )
            return {"revision": rev, "artifacts": artifacts}

        error = "configuration revision changed during runtime compilation"
        self._mark_generation_failed(error)
        raise ControlPlaneError(error)

    def _mark_generation_failed(self, error: str) -> None:
        """No plane may serve a configuration whose activation is unconfirmed."""
        rev = self.current_revision()
        with self.batch():
            for plane in ("remote", "internet", "ai"):
                row = self.conn.execute(
                    "SELECT status FROM runtime_generations WHERE plane=?", (plane,)
                ).fetchone()
                if row is None or row["status"] == "not_configured":
                    continue
                self._write_runtime_generation_state(plane, "mismatch", rev, error=error[:500])

    def _write_runtime_generation_state(self, plane: str, status: str, revision: int, **fields) -> None:
        """Persist a runtime generation update through its registered state graph."""
        values = {"db_revision": revision, **fields}
        with self.batch():
            row = self.conn.execute(
                "SELECT status FROM runtime_generations WHERE plane=?", (plane,)
            ).fetchone()
            if row is None:
                # Runtime generation creation establishes its initial state.
                self.conn.execute(
                    "INSERT INTO runtime_generations(plane,db_revision,generation,status,artifact_path,activated_at,error) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (plane, revision, values.get("generation", revision), status,
                     values.get("artifact_path"), values.get("activated_at"), values.get("error", "")),
                )
                return
            current = str(row["status"] or "")
            if current != status:
                _transitions.transition(
                    self.conn, "runtime_generations", plane, frm=current, to=status,
                    updates=values)
            else:
                assignments = ", ".join("%s=?" % key for key in sorted(values))
                changed = self.conn.execute(
                    "UPDATE runtime_generations SET %s WHERE plane=? AND status=?" % assignments,
                    [values[key] for key in sorted(values)] + [plane, current])
                if changed.rowcount != 1:
                    raise _transitions.TransitionLost(
                        "Runtime generation %s changed during metadata update." % plane)

    def force_generation_mismatch(self, plane: str = "internet") -> None:
        """Test seam: create a stale mismatch using the registered transition path."""
        rev = self.current_revision()
        self._write_runtime_generation_state(
            plane, "mismatch", rev, generation=max(rev - 1, 0),
            error="compile/activation failure",
        )

    @coherent_read
    def decision_status(self) -> dict:
        """State an access decision depends on; its cost does not grow with history."""
        generations = {r["plane"]: dict(r) for r in self.conn.execute("SELECT * FROM runtime_generations")}
        revision = self.current_revision()
        try:
            decision_integrity_check(self.conn)
            healthy = True
        except Exception:
            healthy = False
        return {"db_healthy": healthy, "revision": revision, "generations": generations}

    @coherent_read
    def status(self) -> dict:
        from drlink_v24 import detect_cli_role

        rev = self.current_revision()
        role = detect_cli_role(self.root)
        gens = {r["plane"]: dict(r) for r in self.conn.execute("SELECT * FROM runtime_generations")}
        clients = self.conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
        services = self.conn.execute("SELECT COUNT(*) FROM published_services WHERE released = 0").fetchone()[0]
        db_ok = True
        try:
            integrity_check(self.conn)
        except Exception:
            db_ok = False

        def agent_server_policy_lag(plane: str, generation: dict) -> bool:
            # Agent Bundles advance local desired-state revisions, then verify
            # FRPC through the Agent activation path. They deliberately do not
            # recompile these Server authorization artifacts. Exempt only an
            # internally coherent old active row, never an explicit failure.
            value = generation.get("generation")
            return (
                role == "agent"
                and plane in ("remote", "internet", "ai")
                and generation.get("status") == "active"
                and type(value) is int
                and type(generation.get("db_revision")) is int
                and generation["db_revision"] == value
                and 0 <= value < rev
                and generation.get("error") in (None, "")
            )

        mismatch = any(
            g.get("status") == "mismatch" or (
                g.get("generation") != rev and g.get("status") == "active"
                and not agent_server_policy_lag(plane, g)
            )
            for plane, g in gens.items()
        )
        return {
            "db_healthy": db_ok,
            "revision": rev,
            "schema": SCHEMA_VERSION,
            "generations": gens,
            "clients": clients,
            "services": services,
            "mismatch": mismatch,
            "ai_configured": gens.get("ai", {}).get("status") == "active",
            "mcp_configured": gens.get("ai", {}).get("status") == "active",
        }

    def format_status(self) -> str:
        from drlink_v24 import detect_cli_role, format_show_status, probe_agent_runtime_unit

        role = detect_cli_role(self.root)
        base = format_show_status(role, self)
        # Append compact operational health for operators.
        st = self.status()
        db_line = "Healthy" if st["db_healthy"] and not st["mismatch"] else (
            "Critical" if not st["db_healthy"] else "Warning"
        )
        extra = [
            "",
            "Control DB       : %s" % db_line,
            "DB Revision      : %s" % st["revision"],
        ]
        if role == "server":
            extra.append("Managed Hosts    : %s" % st["clients"])
        if role == "agent":
            runtime = probe_agent_runtime_unit(root=self.root)
            level = runtime.get("level") or "Unknown"
            detail = runtime.get("detail") or "unavailable"
            if level == "Healthy" and runtime.get("runtime_required") is not False:
                extra.append("Agent Runtime   : Healthy")
            else:
                extra.append("Agent Runtime   : %s — %s" % (level, detail))
            # Server connection from local identity / client-state when present.
            server_line = "Unknown"
            try:
                from drlink_v24 import load_agent_identity, detect_server_reachable

                identity = load_agent_identity(self.root) or {}
                if detect_server_reachable(self, self.root):
                    from drlink_v24_runtime import _current_runtime_ready
                    if level == 'Healthy' and runtime.get('runtime_required') is False:
                        server_line = 'Management connected; no enabled relay services'
                    elif level == 'Healthy' and _current_runtime_ready(self.root, '', {}):
                        server_line = 'Connected'
                    else:
                        server_line = 'Management reachable; Agent transport unverified'
                elif identity:
                    server_line = "Disconnected"
                    try:
                        import drlink_install_transport as install_transport
                    except ImportError:
                        install_transport = None
                    try:
                        if install_transport is not None:
                            install_transport.load_customer_proxy(self.root)
                    except install_transport.ProxyConfigError as exc:
                        # A malformed saved proxy is an actionable cause of
                        # the failed reachability check; the exception text is
                        # fixed and never contains proxy credentials.
                        server_line += " — %s" % exc
            except Exception:
                server_line = "Unknown"
            extra.append("Server          : %s" % server_line)
            try:
                rs_count = self.conn.execute(
                    "SELECT COUNT(*) FROM agent_remote_services WHERE delete_pending = 0"
                ).fetchone()[0]
            except Exception:
                rs_count = 0
            extra.append("Remote Services : %s" % rs_count)
        else:
            extra.append("Remote Services  : %s" % st["services"])
        if role == "server":
            mcp = self.mcp_endpoint_status()
            extra.append("MCP Public Endpoint : %s" % (
                "Healthy" if mcp["remote_ready"] else (
                    "Not configured" if mcp["public_url"] == "Not configured" else (
                        self._mcp_service_problem(mcp) or "Warning")
                )
            ))
            extra.append("Authentication      : %s" % mcp["authentication"])
        return base.rstrip() + "\n" + "\n".join(extra) + "\n"

    def _read_server_config(self) -> dict:
        env = os.environ.get("DRLINK_SERVER_CONFIG") or ""
        candidates = []
        if env:
            candidates.append(Path(env))
        if self.root:
            # Explicit filesystem roots are isolation boundaries, including
            # temporary E2E fixtures. A missing config in that root must not
            # silently inherit the installed Server's public URL or TLS mode.
            candidates.append(Path(self.root) / "etc" / "drlink" / "config.json")
        else:
            candidates.append(Path("/etc/drlink/config.json"))
        for path in candidates:
            try:
                if path.is_file():
                    return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                LOG.warning("unable to read Server config %s: %s", path, exc)
                continue
        return {}

    def mcp_public_url(self, cfg: Optional[dict] = None) -> str:
        data = cfg if cfg is not None else self._read_server_config()
        raw_mode = str(data.get("deployment_mode") or "").strip()
        mode = raw_mode.lower().replace("-", "").replace("_", "")
        # Public MCP is served only by the single-443 HTTPS frontend. A stale
        # TLS intent from an earlier configuration must never make Direct mode
        # advertise https://<host>/mcp, because TCP/443 is the FRP listener
        # there rather than an HTTP MCP endpoint.
        if raw_mode and mode not in ("single443", "enterprise", "enterprisesingle443"):
            return "Not configured"
        # A dedicated MCP TLS hostname is the operator-selected public
        # certificate/SNI identity. It must also be the OAuth issuer and
        # registration origin; an old process-wide IP override must never
        # silently supersede it (F008). The override remains the explicit
        # fallback when no dedicated TLS hostname is configured.
        try:
            import drlink_mcp_tls as mcp_tls

            tls_state = mcp_tls.load_state(self)
            host = str(tls_state.get("hostname") or "").strip()
            if host and tls_state.get("mode"):
                port = str(data.get("frp_control_public_port") or "443")
                return "https://%s%s/mcp" % (host, "" if port in ("443", "443.0") else ":" + port)
        except Exception as exc:
            LOG.warning("MCP TLS intent unavailable while deriving public URL (%s)", type(exc).__name__)
            raise PublicUrlUnavailableError("The MCP TLS state cannot be read now. Try again.") from exc
        override = (os.environ.get("DRLINK_MCP_PUBLIC_URL") or "").strip().rstrip("/")
        if override:
            return override if override.endswith("/mcp") else override + "/mcp"
        if mode not in ("single443", "enterprise", "enterprisesingle443"):
            return "Not configured"
        try:
            import frp_server_config as scfg

            host = str(scfg.public_url_host(data) or "").strip()
        except Exception:
            host = str(
                data.get("public_url_host")
                or data.get("public_hostname")
                or data.get("public_ip")
                or data.get("public_host")
                or ""
            ).strip()
        if not host:
            return "Not configured"
        port = str(data.get("frp_control_public_port") or data.get("frontend_port") or "443")
        if port in ("443", "443.0"):
            return "https://%s/mcp" % host
        return "https://%s:%s/mcp" % (host, port)

    MCP_UNCHECKED = "Configured (not checked)"

    def _mcp_backend_state(self, bind: str) -> str:
        """Whether the MCP service answers now. Configured says nothing about a service that stopped."""
        import http.client
        if self.root and str(self.root) != "/":
            return self.MCP_UNCHECKED  # the files of another system; its service is not here
        host, _, port = bind.rpartition(":")
        connection = http.client.HTTPConnection(host, int(port), timeout=2)
        try:
            connection.request("GET", "/healthz")
            status = connection.getresponse().status
        except (OSError, http.client.HTTPException) as exc:
            LOG.debug("MCP service check failed (%s)", type(exc).__name__)
            return "Not answering"
        finally:
            connection.close()
        return "Healthy" if status == 200 else "Not ready (HTTP %d)" % status

    def mcp_endpoint_status(self) -> dict:
        st = self.status()
        cfg = self._read_server_config()
        try:
            public_url, known = self.mcp_public_url(cfg), True
        except PublicUrlUnavailableError:
            public_url, known = "Unable to determine (TLS state unavailable)", False
        bind = "127.0.0.1:6103"
        backend = self._mcp_backend_state(bind) if st.get("mcp_configured") else "Not configured"
        frontend_conf = None
        if self.root:
            frontend_conf = Path(self.root) / "etc" / "drlink" / "frontend.conf"
        else:
            frontend_conf = Path("/etc/drlink/frontend.conf")
        routed = False
        try:
            text = frontend_conf.read_text(encoding="utf-8")
            routed = "location = /mcp" in text or 'location = "/mcp"' in text
        except Exception:
            routed = False
        modes = []
        if self.conn.execute(
            "SELECT 1 FROM ai_principals WHERE credential_status = 'active' AND name != ? LIMIT 1",
            (OAUTH_UNBOUND_PRINCIPAL,),
        ).fetchone():
            modes.append("Static Bearer")
        if self.conn.execute(
            "SELECT 1 FROM ai_principals WHERE auth_mode = 'oauth' AND name != ? LIMIT 1",
            (OAUTH_UNBOUND_PRINCIPAL,),
        ).fetchone():
            modes.append("OAuth")
        raw_mode = str(cfg.get("deployment_mode") or "").strip().lower().replace("-", "").replace("_", "")
        deployment_mode = (
            "single443" if raw_mode in ("single443", "enterprise", "enterprisesingle443")
            else ("direct" if raw_mode else "unknown")
        )
        return {
            "backend": backend,
            "bind": bind,
            "public_url": public_url,
            "deployment_mode": deployment_mode,
            "protocol": "2026-07-28",
            "transport": "Streamable HTTP",
            "authentication": " / ".join(modes) or "Not configured",
            "auth_model": MCP_AUTH_MODEL,
            "frontend_routed": routed,
            "remote_ready": bool(known and routed and public_url != "Not configured" and backend in ("Healthy", self.MCP_UNCHECKED)),
        }

    def _native_mcp_runtime_settings(self) -> dict | None:
        """Read only allowlisted execution settings from the verified running Bridge."""
        import subprocess
        if self.root and str(self.root) != "/":
            return None
        try:
            def main_pid():
                result = subprocess.run(
                    ["systemctl", "show", "drlink-mcp-bridge.service", "--property=MainPID", "--value"],
                    check=True, capture_output=True, text=True, timeout=3,
                )
                return int(result.stdout.strip())
            pid = main_pid()
            if pid > 1:
                with open("/proc/%d/environ" % pid, "rb") as stream:
                    data = stream.read(1024 * 1024 + 1)
                if len(data) <= 1024 * 1024 and main_pid() == pid:
                    from drlink_mcp_full_control import running_profile_environment_values, FullControlDenied
                    try:
                        return running_profile_environment_values(data)
                    except FullControlDenied:
                        LOG.warning("Invalid running Native MCP execution settings")
                        return None
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
            LOG.warning(
                "unable to inspect running Native MCP environment (%s)", type(exc).__name__
            )
            pass
        return None

    def _native_mcp_profile_status(self, values) -> dict:
        """Use one running-settings snapshot for diagnostics and account discovery."""
        from drlink_mcp_full_control import execution_profile_status, managed_profile_consistency
        status = execution_profile_status(values)
        consistency, reason = managed_profile_consistency(values, self.root or "/")
        status["profile_consistency"] = consistency
        status["profile_reason"] = reason
        if consistency in ("MISMATCH", "INVALID"):
            status.update(readiness="Not ready", reason=reason)
        elif consistency == "UNVERIFIED":
            status.update(readiness="Unknown", reason=reason)
        return status

    def _native_mcp_approved_snapshot(self):
        """Return the local approval record and currently resolvable accounts,
        not a claim that the live MCP owner or an AI grant is ready."""
        from frp_server_config import load_server_execution_record,server_execution_migration_required,ConfigError
        import drlink_mcp_full_control as full
        from pathlib import Path
        path=Path(self.root or "/")/"etc/drlink/config.json"
        try:
            path.lstat()
        except FileNotFoundError:
            return None,{}
        try:
            if not server_execution_migration_required(self.root):return None,{}
            record=load_server_execution_record(self.root)
            if not record or not record["profile"]:return record,{}
            accounts,refused=full.approved_accounts(record["profile"])
            return dict(record,refused=refused),accounts
        except (ConfigError,OSError,ValueError,ControlPlaneError):
            # An invalid record must not be mistaken for legacy eligibility.
            return {"profile":None,"invalid":True},{}

    def native_mcp_runtime_status(self) -> dict:
        settings=self._native_mcp_runtime_settings()
        record,accounts=self._native_mcp_approved_snapshot()
        if record is None:return self._native_mcp_profile_status(settings)
        status={"self":None,"local":None,"full":None,"admin":None,
            "profile_consistency":"INVALID" if record.get("invalid") else "STORED",
            "profile_reason":"Protected local execution approval",
            "readiness":"Unknown" if accounts else "Not ready",
            "reason":"Stored approval; live owner/AI operation NOT TESTED" if accounts else
                     "; ".join("%s: %s"%item for item in sorted((record.get("refused") or {}).items()))
                     or "No current approved local execution account"}
        if settings is not None:
            for key,suffix in (("self","SELF_ENABLED"),("local","LOCAL_EXEC_ENABLED"),
                               ("full","FULL_CONTROL_ENABLED"),("admin","ADMIN_ENABLED")):
                raw=settings.get("DRLINK_MCP_SERVER_"+suffix)
                status[key]=None if raw is None else raw=="1"
        return status

    def _native_mcp_verified_accounts(self, settings):
        """Offer only accounts from a consistent and locally launchable profile."""
        import drlink_mcp_full_control as full
        status = self._native_mcp_profile_status(settings)
        if (status["readiness"] != "Configured" or
                status["profile_consistency"] != "MATCH"):
            return {}
        try:
            return full.eligible_accounts(settings)
        except (full.FullControlDenied, OSError, ValueError, RuntimeError):
            return {}

    def native_mcp_configured_profile(self) -> dict:
        """Operator repair hint only, never an authorization or readiness claim."""
        import drlink_mcp_full_control as full
        record,accounts=self._native_mcp_approved_snapshot()
        if record is not None:
            profile=record.get("profile")
            return {"accounts":sorted(accounts),"roots":sorted({root for account in accounts.values() for root in account.roots}),
                    "reader":next((name for name,account in accounts.items() if not account.approved_administrative),None)} if profile else {}
        settings = self._native_mcp_runtime_settings()
        if not settings:
            return {}
        try:
            entries = full._profile_accounts(settings)
        except full.FullControlDenied:
            return {}
        return {"accounts":sorted(entries),
                "roots":settings.get("DRLINK_MCP_SERVER_ALLOWED_ROOTS","").split(os.pathsep),
                "reader":settings.get("DRLINK_MCP_SERVER_READ_USER") or None}

    def native_mcp_local_accounts(self) -> list[str]:
        record,accounts=self._native_mcp_approved_snapshot()
        if record is not None:return sorted(accounts)
        return sorted(self._native_mcp_verified_accounts(self._native_mcp_runtime_settings()))

    def native_mcp_reader_account(self) -> str | None:
        import drlink_mcp_full_control as full
        record,accounts=self._native_mcp_approved_snapshot()
        if record is not None:
            if not record.get("profile"):return None
            default=record["profile"]["default"]
            return next((name for name in [default,*sorted(accounts)]
                if name in accounts and accounts[name].uid!=0 and not accounts[name].approved_administrative),None)
        settings = self._native_mcp_runtime_settings()
        accounts = self._native_mcp_verified_accounts(settings)
        return full.reader_execution_account(accounts, settings) if accounts else None

    def native_mcp_reader_ready(self) -> bool:
        return self.native_mcp_reader_account() is not None

    def native_mcp_account_details(self) -> list[dict]:
        import drlink_mcp_full_control as full
        record,accounts=self._native_mcp_approved_snapshot()
        if record is None:accounts=self._native_mcp_verified_accounts(self._native_mcp_runtime_settings())
        return [{"account":name,"uid":account.uid,
                 "cwd":full.default_cwd(account),"roots":list(account.roots)}
                for name,account in sorted(accounts.items())]

    def native_mcp_grant_test(self, identity, permission, path=None) -> list[dict]:
        """Resolve configured complete grants, not a live authenticated OS test."""
        import drlink_v24 as v24
        import drlink_mcp_full_control as full
        settings = self._native_mcp_runtime_settings()
        record,approved_accounts=self._native_mcp_approved_snapshot()
        status = self.native_mcp_runtime_status() if record is not None else self._native_mcp_profile_status(settings)
        atoms = v24.asked_permissions(self, permission)
        result = []
        for atom in sorted(atoms):
            if atom == "host-info":
                allowed = v24.evaluate_ai_access_v24(self,identity=identity,destination="server:self",permission="host-info")["result"]=="ALLOW"
                state = ("DENY" if not allowed else "NOT TESTED" if settings is None else
                    "CONFIGURED" if settings.get("DRLINK_MCP_SERVER_SELF_ENABLED")=="1" else "DENY")
                result.append({"permission":atom,"result":state,"reason":"Server-self endpoint; live call not tested"})
                continue
            if record is not None:
                result.append({"permission":atom,"result":"NOT TESTED","reason":status["reason"]})
                continue
            if (settings is None or status["profile_consistency"] != "MATCH"
                    or status["readiness"] != "Configured"):
                result.append({"permission":atom,"result":"NOT TESTED","reason":status["reason"]})
                continue
            try:
                accounts = full.eligible_accounts(settings)
                cap = v24.PERMISSION_TO_CAPS[atom][0]
                if atom in v24.FILE_PERMISSIONS and not path:
                    result.append({"permission":atom,"result":"NOT TESTED","reason":"Supply a concrete file path"})
                    continue
                # A supplied path denotes a file when testing a compound permission;
                # test commands against their default cwd, not that file.
                operand = path if atom in v24.FILE_PERMISSIONS or atom=="command-exec" and atoms=={"command-exec"} else None
                def validate(name, patterns, value):
                    try:
                        account = accounts[name]
                        if cap == "exec":
                            full.allowed_cwd(value if value is not None else full.default_cwd(account),patterns,account)
                        elif cap != "list_processes":
                            full.allowed_path(value,patterns,account)
                        return True
                    except (full.FullControlDenied,OSError,ValueError,TypeError):
                        return False
                grant = v24.resolve_ai_execution_grant(self,identity=identity,destination="server:self",
                    capability=cap,operand=operand,local_accounts=accounts,
                    legacy_account=full.legacy_execution_account(settings),
                    legacy_rule_ids=full.legacy_execution_rule_ids(settings),
                    reader_account=full.reader_execution_account(accounts,settings),validate_operand=validate)
                result.append({"permission":atom,"result":grant["action"],"reason":grant["reason_code"],
                               "account":grant.get("account"),"choices":grant.get("accounts",[])})
            except (full.FullControlDenied, OSError, ValueError, KeyError, TypeError, ControlPlaneError):
                result.append({"permission":atom,"result":"DENY","reason":"Local execution profile unavailable"})
        return result

    def _native_mcp_diagnostics(self) -> list[str]:
        status = self.native_mcp_runtime_status()
        lines = ["", "Native Server MCP (running Bridge)", "---------------------------------"]
        for key, label in (("self", "Server-self"), ("local", "Local executor"),
                           ("full", "Full control"), ("admin", "Admin opt-in")):
            value = status[key]
            text = "Unknown (not verified)" if value is None else ("Enabled" if value else "Disabled")
            lines.append("%-20s: %s" % (label, text))
        lines.append("Profile consistency : %s" % status.get("profile_consistency", "UNVERIFIED"))
        lines.append("Executor readiness  : %s" % status["readiness"])
        lines.append("Reason              : %s" % status["reason"])
        for account in self.native_mcp_account_details():
            lines.append("Account             : %s (UID %s)" % (account["account"], account["uid"]))
            lines.append("  Default cwd       : " + account["cwd"])
            lines.append("  Local roots       : " + ", ".join(account["roots"]))
        if status["readiness"] == "Configured":
            lines.append("Read-only reader    : " + ("Configured" if self.native_mcp_reader_ready() else "Unavailable (nonprivileged reader required)"))
        lines.append("Live AI operation   : NOT TESTED by this diagnostic")
        lines.append("AI Access           : independently evaluated for every call")
        lines.append("Operator settings   : see docs/SERVER_NATIVE_MCP.md; explicit local opt-in required")
        return lines

    def _mcp_service_problem(self, mcp: dict) -> str:
        """What is wrong when the MCP service itself does not serve; empty otherwise."""
        if mcp["backend"] in ("Healthy", "Not configured", self.MCP_UNCHECKED):
            return ""
        return "Critical (the MCP service is not serving: %s; see: systemctl status drlink-mcp-bridge)" % mcp["backend"]

    def _mcp_verification_layers(self, mcp: dict, status: dict) -> list[str]:
        """Separate what was checked from what was only stored, and what is next to run (read-only)."""
        routed = bool(mcp.get("frontend_routed"))
        configured = mcp.get("public_url") != "Not configured"
        if mcp.get("deployment_mode") == "direct":
            endpoint = "Warning (direct mode has no public HTTPS MCP frontend)"
        elif not routed:
            endpoint = "Critical (/mcp is not routed by the HTTPS frontend)"
        elif not configured:
            endpoint = "Warning (public URL is not configured)"
        elif self._mcp_service_problem(mcp):
            endpoint = self._mcp_service_problem(mcp)
        else:
            endpoint = "Healthy"
        readiness = str(status.get("readiness") or "Unknown")
        accounts = []
        try:
            accounts = list(self.native_mcp_local_accounts())
        except Exception:
            accounts = []
        lines = ["", "MCP verification layers (each is separate)", "------------------------------------------"]
        lines.append("1 Endpoint / TLS          : %s; reachability and certificate only" % endpoint)
        lines.append("2 OAuth / AI Identity     : not checked here; query: show ai-identities")
        lines.append("3 AI Access rules         : evaluated on every call; query: show ai-access")
        if readiness == "Not ready" or (readiness in ("Disabled", "Unknown") and not accounts):
            lines.append("4 Local execution approval: NOT APPROVED (%s)" % (status.get("reason") or readiness))
            lines.append("5 Command execution       : NOT EXECUTABLE until a local execution account is approved")
            lines.append("Next action               : system execution configure")
        elif readiness == "Configured":
            lines.append("4 Local execution approval: configured%s" % (" for: " + ", ".join(accounts) if accounts else ""))
            lines.append("5 Command execution       : UNVERIFIED; this diagnostic runs no command")
        else:
            lines.append("4 Local execution approval: stored approval%s" % (" for: " + ", ".join(accounts) if accounts else ""))
            lines.append("5 Command execution       : UNVERIFIED; unverified is not the same as not executable")
            lines.append("Configuration             : no change is advised from this result")
        lines.append("Note                      : a stored approval, a Healthy endpoint or TLS result, or exit code 0 does not prove that a command runs")
        if readiness != "Not ready":
            lines.append("Next query (read-only)    : test ai-access source <AI-IDENTITY> destination <TARGET> permission <PERMISSION>")
        return lines

    def diagnostics_mcp(self) -> str:
        mcp = self.mcp_endpoint_status()
        lines = ["MCP diagnostics", "===============", ""]
        public_ok = mcp["public_url"] != "Not configured" and mcp["frontend_routed"]
        if mcp.get("deployment_mode") == "direct":
            lines.append("MCP Public Endpoint : Warning")
            lines.append("Reason              : Direct mode has no public HTTPS MCP frontend")
            try:
                import drlink_mcp_tls as mcp_tls
                lines.append("Next action         : %s" % mcp_tls.single443_recovery_guidance())
            except Exception:
                lines.append("Next action         : Re-run the Server installer in single443 mode")
        elif not mcp["frontend_routed"]:
            lines.append("MCP Public Endpoint : Critical")
            lines.append("Reason              : /mcp is not routed by HTTPS frontend")
        elif mcp["public_url"] == "Not configured":
            lines.append("MCP Public Endpoint : Warning")
            lines.append("Reason              : Public URL is not configured (direct mode has no 443 MCP frontend)")
        else:
            lines.append("MCP Public Endpoint : %s" % (
                self._mcp_service_problem(mcp) or ("Healthy" if public_ok else "Warning")))
        lines.append("Backend             : %s" % mcp["backend"])
        lines.append("Backend Bind        : %s" % mcp["bind"])
        lines.append("Public URL          : %s" % mcp["public_url"])
        lines.append("Protocol            : %s" % mcp["protocol"])
        lines.append("Transport           : %s" % mcp["transport"])
        lines.append("Authentication      : %s" % mcp["authentication"])
        lines.append("Auth Model          : %s" % mcp["auth_model"])
        try:
            import drlink_mcp_tls as mcp_tls

            view = mcp_tls.status_view(self, self.root)
            lines.append("")
            lines.append("MCP Public TLS")
            lines.append("--------------")
            lines.append("TLS mode            : %s" % view.get("mode"))
            lines.append("Certificate         : %s" % view.get("certificate"))
            lines.append("Issuer              : %s" % view.get("issuer"))
            lines.append("Expires             : %s" % view.get("expires"))
            lines.append("Auto renewal        : %s" % view.get("auto_renewal"))
            if view.get("private_ca_warning"):
                lines.append(
                    "Warning             : PRIVATE_CA is not suitable for cloud-hosted Remote MCP by default"
                )
        except Exception as exc:
            LOG.warning("MCP TLS diagnostics unavailable (%s)", type(exc).__name__)
            lines.append("TLS details unavailable; inspect MCP TLS diagnostics.")
        lines.extend(self._native_mcp_diagnostics())
        lines.extend(self._mcp_verification_layers(mcp, self.native_mcp_runtime_status()))
        if mcp["backend"] == "Healthy" and not mcp["remote_ready"]:
            lines.append("")
            lines.append("Backend Healthy alone does not imply MCP Remote Access = Healthy.")
        return "\n".join(lines) + "\n"

    def diagnostics_control_plane(self) -> str:
        lines = ["Control-plane diagnostics", "==========================", ""]
        try:
            integrity_check(self.conn)
            lines.append("SQLite integrity : OK")
            lines.append("Foreign keys     : OK")
        except Exception as exc:
            lines.append("SQLite integrity : FAIL (%s)" % exc)
        pragmas = pragma_snapshot(self.conn)
        lines.append("Schema version   : %s" % SCHEMA_VERSION)
        lines.append("DB path          : %s" % self.db_file)
        lines.append("journal_mode     : %s" % pragmas.get("journal_mode"))
        lines.append("synchronous      : %s" % pragmas.get("synchronous"))
        lines.append("foreign_keys     : %s" % pragmas.get("foreign_keys"))
        lines.append("Revision         : %s" % self.current_revision())
        lines.append("JSON authority   : no (derived runtime only)")
        lines.append("Implicit DENY    : active")
        return "\n".join(lines) + "\n"

    def diagnostics_runtime(self) -> str:
        st = self.status()
        lines = ["Runtime diagnostics", "===================", ""]
        lines.append("DB Revision : %s" % st["revision"])
        for plane in ("remote", "internet", "ai"):
            g = st["generations"].get(plane) or {}
            lines.append(
                "%s: generation=%s status=%s error=%s"
                % (plane, g.get("generation"), g.get("status"), g.get("error") or "-")
            )
        if st["mismatch"]:
            lines.append("")
            lines.append("Generation mismatch is visible. Affected authorization fails closed.")
        return "\n".join(lines) + "\n"

    def reconcile_ai_jobs_after_disaster_recovery(self) -> dict:
        """Fail-closed reconciliation of nonterminal AI jobs after Server DR restore.

        Restored queued/running jobs must not execute or replay after recovery.
        Mutating in-flight work becomes recovery_required; other nonterminal work
        becomes expired.
        """
        with self.batch():
            ensure_ai_jobs_safety_schema_once(self.conn)
            now = utc_now_iso()
            rows = list(
                self.conn.execute(
                    "SELECT id, capability, status, client_id, claim_token FROM ai_jobs "
                    "WHERE status IN ('queued', 'running')"
                )
            )
            expired = 0
            recovery = 0
            for row in rows:
                capability = str(row["capability"] or "")
                status = str(row["status"] or "")
                if status == "running" and capability in AI_MUTATING_CAPABILITIES:
                    terminal = "recovery_required"
                    recovery += 1
                else:
                    terminal = "expired"
                    expired += 1
                _transitions.transition(
                    self.conn, "ai_jobs", row["id"], frm=status, to=terminal,
                    owner_id=row["client_id"],
                    expected_claim_token=row["claim_token"] if status == "running" else None,
                    updates={"updated_at": now, "claim_token": None, "attempt_id": None})
        return {"expired": expired, "recovery_required": recovery, "total": len(rows)}

    # --- backup / restore -------------------------------------------------
    def backup(self, dest: str) -> str:
        dest_path = Path(dest)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            snap = tmp_path / "drlink.db"
            dest_conn = sqlite3.connect(str(snap))
            self.conn.backup(dest_conn)
            dest_conn.close()
            meta = {
                "format": "drlink-control-backup",
                "schema_version": SCHEMA_VERSION,
                "revision": self.current_revision(),
                "created_at": utc_now_iso(),
            }
            (tmp_path / "backup-meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            with tarfile.open(dest_path, "w") as tar:
                tar.add(snap, arcname="drlink.db")
                tar.add(tmp_path / "backup-meta.json", arcname="backup-meta.json")
        os.chmod(dest_path, 0o600)
        return str(dest_path)

    def _read_backup_archive(self, src: str) -> tuple[bytes, dict]:
        """Extract drlink.db bytes and parsed backup-meta.json without mutating live state."""
        try:
            tar = tarfile.open(src, "r")
        except (OSError, tarfile.TarError) as exc:
            raise ControlPlaneError("backup archive unreadable: %s" % exc) from exc
        with tar:
            names = set(tar.getnames())
            if "drlink.db" not in names:
                raise ControlPlaneError("backup is missing drlink.db")
            if "backup-meta.json" not in names:
                raise ControlPlaneError("backup is missing backup-meta.json")
            db_member = tar.extractfile("drlink.db")
            if db_member is None:
                raise ControlPlaneError("backup drlink.db unreadable")
            meta_member = tar.extractfile("backup-meta.json")
            if meta_member is None:
                raise ControlPlaneError("backup backup-meta.json unreadable")
            payload = db_member.read()
            try:
                meta = json.loads(meta_member.read().decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ControlPlaneError("backup-meta.json is not valid JSON") from exc
            if not isinstance(meta, dict):
                raise ControlPlaneError("backup-meta.json must be a JSON object")
        return payload, meta

    def _validate_backup_candidate(self, db_path_str: str, meta: dict) -> dict:
        """Validate a candidate DB file + metadata without initialize/migrate."""
        fmt = str(meta.get("format") or "").strip()
        if fmt != BACKUP_FORMAT:
            raise ControlPlaneError(
                "backup format %r is unsupported (expected %s)" % (fmt or "<missing>", BACKUP_FORMAT)
            )
        try:
            meta_schema = int(meta.get("schema_version"))
        except (TypeError, ValueError):
            raise ControlPlaneError("backup-meta.json schema_version is missing or invalid")
        try:
            meta_revision = int(meta.get("revision"))
        except (TypeError, ValueError):
            raise ControlPlaneError("backup-meta.json revision is missing or invalid")
        if meta_revision < 0:
            raise ControlPlaneError("backup-meta.json revision is invalid")

        conn = sqlite3.connect(db_path_str)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            try:
                integrity_check(conn)
            except DatabaseCorruptError as exc:
                raise ControlPlaneError("backup database failed integrity checks: %s" % exc) from exc

            tables = {
                str(row[0])
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            missing = [name for name in BACKUP_REQUIRED_TABLES if name not in tables]
            if missing:
                raise ControlPlaneError(
                    "backup is not a DRLink control-plane database (missing tables: %s)"
                    % ", ".join(missing)
                )

            try:
                found_schema = int(
                    conn.execute(
                        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations"
                    ).fetchone()[0]
                    or 0
                )
            except sqlite3.Error as exc:
                raise ControlPlaneError(
                    "backup schema_migrations is unreadable: %s" % exc
                ) from exc
            if found_schema <= 0:
                raise ControlPlaneError(
                    "backup schema version is unknown or unsupported (found %s)" % found_schema
                )
            if found_schema > SCHEMA_VERSION:
                raise SchemaTooNewError(found_schema, SCHEMA_VERSION)
            if meta_schema != found_schema:
                raise ControlPlaneError(
                    "backup metadata schema_version %s does not match database schema %s"
                    % (meta_schema, found_schema)
                )

            meta_row = conn.execute(
                "SELECT value FROM system_meta WHERE key = 'schema_version'"
            ).fetchone()
            if meta_row is not None:
                try:
                    sys_schema = int(meta_row[0])
                except (TypeError, ValueError):
                    raise ControlPlaneError("backup system_meta schema_version is invalid")
                if sys_schema != found_schema:
                    raise ControlPlaneError(
                        "backup system_meta schema_version %s does not match schema_migrations %s"
                        % (sys_schema, found_schema)
                    )

            try:
                db_revision = int(
                    conn.execute(
                        "SELECT COALESCE(MAX(revision), 0) FROM config_revisions"
                    ).fetchone()[0]
                    or 0
                )
            except sqlite3.Error as exc:
                raise ControlPlaneError(
                    "backup config_revisions is unreadable: %s" % exc
                ) from exc
            if meta_revision != db_revision:
                raise ControlPlaneError(
                    "backup metadata revision %s does not match database revision %s"
                    % (meta_revision, db_revision)
                )
            from drlink_control_db import has_uei_execution_state
            return {
                "ok": True,
                "format": BACKUP_FORMAT,
                "schema_version": found_schema,
                "revision": db_revision,
                "uei_execution_state":has_uei_execution_state(conn),
            }
        finally:
            conn.close()

    def backup_validate(self, src: str) -> dict:
        """Prove a candidate is a supported DRLink control backup without live mutation."""
        payload, meta = self._read_backup_archive(src)
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as fh:
            fh.write(payload)
            tmp = fh.name

        def cleanup_candidate() -> None:
            failures = []
            for candidate in (tmp, tmp + "-wal", tmp + "-shm"):
                try:
                    Path(candidate).unlink(missing_ok=True)
                except OSError as exc:
                    failures.append(exc)
            if failures:
                raise OSError("one or more temporary backup validation files could not be removed") from failures[0]

        try:
            info = self._validate_backup_candidate(tmp, meta)
        except BaseException as validation_error:
            try:
                cleanup_candidate()
            except OSError as cleanup_error:
                if hasattr(validation_error, "add_note"):  # Python 3.11
                    validation_error.add_note(
                        "temporary validation database cleanup also failed: %s" % cleanup_error
                    )
            raise
        try:
            cleanup_candidate()
        except OSError as exc:
            raise ControlPlaneError(
                "Backup validation could not remove its temporary database copy"
            ) from exc
        info["path"] = src
        return info

    def restore(self, src: str) -> dict:
        """Atomically restore a validated candidate; roll back live DB/runtime on failure."""
        # Full candidate validation before any live checkpoint or cutover.
        info=self.backup_validate(src)
        from drlink_control_db import has_uei_execution_state
        from frp_server_config import server_execution_migration_required,ConfigError
        try:
            local=server_execution_migration_required(self.root)
        except (ConfigError,OSError,ValueError) as exc:
            raise ControlPlaneError("Unable to verify local execution floor") from exc
        if local or info["uei_execution_state"] or has_uei_execution_state(self.conn):
            raise ControlPlaneError("UEI_SECURITY_FLOOR: database-only restore cannot replace account-bound execution authority; reviewed recovery required")
        previous_revision = self.current_revision()
        checkpoint = self._pre_activation_checkpoint()
        try:
            self._restore_db_only(src)
            self.advance_restored_revision(previous_revision)
            self.reconcile_restored_remote_service_requests()
            if self._forced_restore_failure():
                raise ControlPlaneError("simulated restore activation failure")
            self.compile_runtime()
            st = self.status()
            self._cleanup_activation_checkpoint(checkpoint)
            return {"ok": True, "revision": st["revision"]}
        except Exception as exc:
            try:
                self._rollback_activation(checkpoint)
            except Exception as rollback_exc:
                self._cleanup_activation_checkpoint(checkpoint)
                raise ControlPlaneError(
                    "restore failed and previous state could not be restored: %s "
                    "(rollback error: %s)" % (exc, rollback_exc)
                ) from exc
            self._cleanup_activation_checkpoint(checkpoint)
            raise ControlPlaneError(
                "restore failed; previous control-plane state was restored "
                "(revision %s): %s" % (previous_revision, exc)
            ) from exc

    def list_revisions(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM config_revisions ORDER BY revision DESC LIMIT 200")]

    def upsert_enrollment_plan(
        self,
        name: str,
        *,
        platform: str = "linux",
        client_groups: Optional[list] = None,
        initial_services: Optional[list] = None,
        description: str = "",
    ) -> dict:
        name = _validate_name(name, "Enrollment plan name")
        platform = str(platform or "linux").strip().lower()
        if platform not in ("linux", "windows", "macos"):
            raise ControlPlaneError("enrollment plan platform must be linux|windows|macos")
        client_groups = list(client_groups or [])
        initial_services = list(initial_services or [])

        def write():
            now = utc_now_iso()
            existing = self.conn.execute(
                "SELECT * FROM enrollment_plans WHERE lower(name)=lower(?)", (name,)
            ).fetchone()
            payload_groups = json.dumps(client_groups, sort_keys=True)
            payload_services = json.dumps(initial_services, sort_keys=True)
            if existing:
                if (
                    existing["platform"] == platform
                    and existing["client_groups_json"] == payload_groups
                    and existing["initial_services_json"] == payload_services
                    and (existing["description"] or "") == description
                ):
                    return {
                        "entity": {"type": "enrollment-plan", "id": existing["id"], "name": name},
                        "operation": "noop",
                    }
                self.conn.execute(
                    "UPDATE enrollment_plans SET platform=?, client_groups_json=?, "
                    "initial_services_json=?, description=?, updated_at=?, updated_revision=? "
                    "WHERE id=?",
                    (
                        platform,
                        payload_groups,
                        payload_services,
                        description,
                        now,
                        self._next_revision(),
                        existing["id"],
                    ),
                )
                return {
                    "entity": {"type": "enrollment-plan", "id": existing["id"], "name": name},
                    "operation": "update",
                }
            eid = _new_id("epl")
            self.conn.execute(
                "INSERT INTO enrollment_plans(id, name, platform, client_groups_json, "
                "initial_services_json, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (eid, name, platform, payload_groups, payload_services, description, now, now),
            )
            return {"entity": {"type": "enrollment-plan", "id": eid, "name": name}, "operation": "create"}

        return self._mutate("set enrollment-plan %s" % name, "upsert enrollment plan", write)

    def delete_enrollment_plan(self, name: str) -> dict:
        name = _validate_name(name, "Enrollment plan name")

        def write():
            row = self.conn.execute(
                "SELECT id FROM enrollment_plans WHERE lower(name)=lower(?)", (name,)
            ).fetchone()
            if not row:
                return {"entity": {"type": "enrollment-plan", "name": name}, "operation": "absent"}
            self.conn.execute("DELETE FROM enrollment_plans WHERE id = ?", (row["id"],))
            return {
                "entity": {"type": "enrollment-plan", "id": row["id"], "name": name},
                "operation": "delete",
            }

        return self._mutate("unset enrollment-plan %s" % name, "delete enrollment plan", write)

    def _audit_bundle_attempt(self, plan, *, result: str, result_revision: int) -> None:
        """Record non-secret ConfigurationBundle metadata (no raw bundle body)."""
        try:
            self._audit(
                revision=int(result_revision),
                action="system apply configuration",
                entity_type="configuration-bundle",
                entity_id=str(getattr(plan, "bundle_name", "") or ""),
                operation=str(result),
                after="bundle_hash=%s input=%s" % (
                    getattr(plan, "bundle_hash", ""),
                    getattr(plan, "input_path", ""),
                ),
                impact=json.dumps(
                    {
                        "bundle_hash": getattr(plan, "bundle_hash", ""),
                        "input_path": getattr(plan, "input_path", ""),
                        "base_revision": getattr(plan, "base_revision", None),
                        "result": result,
                    },
                    sort_keys=True,
                )[:2000],
            )
            self.commit_if_autonomous()
        except Exception as exc:
            LOG.warning("Configuration bundle audit write failed (%s)", type(exc).__name__)

    def list_audit(self, *, revision: Optional[int] = None, entity_type: Optional[str] = None, entity_id: Optional[str] = None, principal: Optional[str] = None) -> list[dict]:
        sql = "SELECT * FROM audit_events WHERE 1=1"
        args: list[Any] = []
        if revision is not None:
            sql += " AND revision = ?"
            args.append(revision)
        if entity_type:
            sql += " AND entity_type = ?"
            args.append(entity_type)
        if entity_id:
            sql += " AND (entity_id = ? OR after_summary LIKE ?)"
            args.extend([entity_id, "%" + entity_id + "%"])
        if principal:
            sql += " AND (entity_id LIKE ? OR after_summary LIKE ? OR action LIKE ?)"
            args.extend(["%" + principal + "%", "%" + principal + "%", "%" + principal + "%"])
        sql += " ORDER BY id DESC LIMIT 200"
        return [dict(r) for r in self.conn.execute(sql, args)]


def _linked_part(raw: str) -> str:
    """'/var/run -> /run' for the first link on the way to this path; empty when there is none."""
    current = Path("/")
    for part in [p for p in Path(raw).parts if p not in ("/", "")]:
        current = current / part
        if current.is_symlink():
            return "%s -> %s" % (current, os.path.realpath(str(current)))
    return ""


def path_refusal(operand: str) -> str:
    """Why a file of this host is not opened under this path."""
    from urllib.parse import unquote

    raw = str(operand or "")
    if unquote(raw) != raw:
        return "path contains an encoded character (%XX); name the file as it is on the host"
    link = _linked_part(raw) if raw.startswith("/") and "\x00" not in raw else ""
    if link:
        return ("path goes through a link (%s); use the real path in the request and in the AI Access Rule" % link)
    return "path is outside allowed scope"


def _decoded_absolute_path(operand: str) -> Optional[str]:
    from urllib.parse import unquote

    raw = str(operand or "")
    if unquote(raw) != raw:
        return None  # the file of the decoded name is another file than the one that was named
    if not raw or "\x00" in raw:
        return None
    if not raw.startswith("/"):
        return None
    parts = raw.split("/")
    for part in parts[1:]:
        if part == "..":
            return None
        if "%" in part:
            # Remaining encodings after double-unquote are fail-closed.
            lowered = part.lower()
            if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered:
                return None
    return raw


def _walk_no_symlink(raw: str) -> Optional[Path]:
    """Resolve a path without following any symlink component.

    Returns None when a symlink is present. Missing leaf files are allowed so
    writes can create a new regular file inside an in-scope parent.
    """
    import stat as statmod

    try:
        current = Path("/")
        parts = [p for p in Path(raw).parts if p not in ("/", "")]
        for idx, part in enumerate(parts):
            current = current / part
            try:
                st = current.lstat()
            except FileNotFoundError:
                if idx == len(parts) - 1:
                    parent = Path(os.path.realpath(str(current.parent)))
                    return parent / part
                return Path(os.path.realpath(str(Path(raw))))
            if statmod.S_ISLNK(st.st_mode):
                return None
        return Path(os.path.realpath(str(Path(raw))))
    except OSError:
        return None


def _canonical_posix_path(value) -> bool:
    return (isinstance(value, str) and value.startswith('/') and not value.startswith('//')
            and len(value) <= 4096 and '%' not in value and '\\' not in value
            and not any(ord(c) < 32 for c in value)
            and (value == '/' or all(part not in ('', '.', '..') for part in value[1:].split('/'))))


def canonical_path_scope(pattern: str) -> str:
    """The path scope as it is stored, or an error that says what to write instead.

    A scope is one absolute path, or a directory with everything below it
    ('/app/**', 'C:/Data/**'). Server and Agent match exactly these two forms, so
    any other wildcard would mean one thing on the Server and nothing on a host.
    """
    text = str(pattern or "").strip()
    tree = text.endswith(("/**", "\\**"))
    base = text[:-3] if tree else text
    if re.match(r"[A-Za-z]:", base):
        drive = base + "/" if len(base) == 2 else base
        valid = windows_absolute_path(drive) is not None and (tree or len(base) > 2)
    else:
        valid = _canonical_posix_path(base or "/" if tree else base) and not any(c in "*?[]" for c in base)
    if valid:
        return text
    if not re.match(r"/|[A-Za-z]:", text):
        reason = "it is not an absolute path"
    elif any(c in "*?[]" for c in base):
        reason = "a wildcard is only possible as '/**' at the end"
    elif {".", ".."} & set(re.split(r"[/\\]", base)):
        reason = "'.' and '..' are not allowed"
    else:
        reason = "it is not a plain path"
    raise ControlPlaneError(
        "Path scope '%s' was not accepted: %s. Use an exact path (/app/a.log) or a directory with everything "
        "below it (/app/**)." % (text, reason))


def path_scope_is_canonical(pattern) -> bool:
    try:
        canonical_path_scope(pattern)
    except ControlPlaneError:
        return False
    return True


def _pattern_prefixes(patterns: list[str], resolve=os.path.realpath) -> list[tuple[str, str]]:
    out = []
    for pattern in patterns:
        patt = str(pattern or "")
        if not patt.startswith("/") or not path_scope_is_canonical(patt):
            continue  # stored by a release that did not check it: it opens nothing, as on an Agent
        if patt.endswith("/**"):
            prefix = patt[:-3].rstrip("/")
            kind = "tree"
        else:
            prefix = patt.rstrip("/")
            kind = "exact"
        prefix_res = resolve(prefix) if prefix else prefix
        out.append((kind, str(prefix_res).rstrip("/") or "/"))
    return out


def path_allowed(operand: str, patterns: list[str]) -> bool:
    """Fail-closed path match using canonicalization, not string prefix."""
    raw = _decoded_absolute_path(operand)
    if not raw or not patterns:
        return False
    walked = _walk_no_symlink(raw)
    if walked is None:
        return False
    return _in_prefixes(str(walked), _pattern_prefixes(patterns))


def remote_path_allowed(operand: str, patterns: list[str]) -> bool:
    """The match for a path of a Managed Host: by its text, never by the Server's own files.

    A link of the same name on the Server says nothing about the host. The Agent
    checks the same scopes against its own file system before it opens anything.
    """
    raw = _decoded_absolute_path(operand)
    if not raw or not patterns:
        return False
    return _in_prefixes("/" + os.path.normpath(raw).lstrip("/"), _pattern_prefixes(patterns, os.path.normpath))


def _in_prefixes(text: str, prefixes: list[tuple[str, str]]) -> bool:
    for kind, prefix in prefixes:
        if kind == "tree":
            # '/**' is an explicit operator-selected filesystem-wide tree.
            # Joining '/' + '/' otherwise yields '//' and matches nothing.
            boundary = prefix if prefix == "/" else prefix + "/"
            if text == prefix or text.startswith(boundary):
                return True
        elif text == prefix:
            return True
    return False


def posix_execution_path_allowed(operand: str, patterns: list[str]) -> bool:
    """Lexical UEI target path check: never resolve a remote path on the Server.

    Only canonical absolute POSIX paths and existing exact/tree rule scopes.
    The selected target independently enforces real no-follow/OS checks.
    """
    if not _canonical_posix_path(operand):
        return False
    for pattern in patterns:
        if not isinstance(pattern, str):
            continue
        tree = pattern.endswith('/**')
        base = (pattern[:-3] or '/') if tree else pattern
        if path_scope_is_canonical(pattern) and (operand == base or (tree and operand.startswith(base.rstrip('/')+'/'))):
            return True
    return False


def windows_absolute_path(operand: str) -> Optional[str]:
    """Conservative lexical Windows drive path dialect, shared with native Agent.

    No relative, UNC, device, alternate stream, encoded, wildcard, trailing
    dot/space, DOS-device or short-name aliases. Case is intentionally exact
    except the drive letter; never let case folding widen a scope on NTFS.
    Filesystem/reparse/link checks are performed on the actual Windows host.
    """
    raw = str(operand or "").replace(chr(92), "/")
    if not re.fullmatch(r"[A-Za-z]:/.*", raw) or len(raw) > 240:
        return None
    suffix = raw[3:]
    if not suffix:
        return raw[0].upper() + ":/"
    parts = suffix.split("/")
    for part in parts:
        if (not part or part in (".", "..") or part[-1] in ". "
                or any(ord(c) < 32 or c in '<>:"|?*%~' for c in part)
                or re.fullmatch(r"(?i:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|COM[0-9¹²³]|LPT[0-9¹²³])", part.split(".", 1)[0].rstrip(" "))):
            return None
    return raw[0].upper() + ":/" + "/".join(parts)


def windows_path_allowed(operand: str, patterns: list[str]) -> bool:
    """Evaluate Windows path scopes without interpreting them on the Linux Server."""
    path = windows_absolute_path(operand)
    if not path or not patterns:
        return False
    for raw in patterns:
        if raw == "/**":
            return True
        patt = str(raw or "").replace(chr(92), "/")
        tree = patt.endswith("/**")
        base = patt[:-3] if tree else patt
        if re.fullmatch(r"[A-Za-z]:", base):
            base += "/"
        base = windows_absolute_path(base)
        if not base:
            continue
        if path == base or (tree and path.startswith(base.rstrip("/") + "/")):
            return True
    return False


def validate_safe_path(operand: str, patterns: list[str], *, must_exist: bool = False) -> Path:
    raw = _decoded_absolute_path(operand)
    if not raw:
        raise ControlPlaneError("path must be absolute" if "%" not in str(operand) else path_refusal(operand))
    walked = _walk_no_symlink(raw)
    if walked is None:
        raise ControlPlaneError(path_refusal(raw))
    if not path_allowed(str(walked), patterns):
        raise ControlPlaneError("path is outside allowed scope")
    if must_exist and not walked.exists():
        raise ControlPlaneError("path does not exist")
    return walked


# ---------------------------------------------------------------------------
# Owner write layer for the Port/Web transition rows.
#
# frp_frontend builds its rollback/finalization state out of helpers that run
# inside a caller-owned write transaction (plane.operate/_mutate/batch). Their SQL
# lives here, in the writer layer, so that the statements are named, reviewed in
# one place and refuse to run outside a caller-owned write transaction. Status
# changes go through drlink_transitions.transition(), never a literal
# "SET status=". Every function returns the affected row count (the callers
# compare it to the exact CAS they expect) and raises IllegalTransition when no
# write transaction is open.
# ---------------------------------------------------------------------------
def _require_write_transaction(conn, what: str) -> None:
    if conn is None or not conn.in_transaction:
        raise _transitions.IllegalTransition(
            "%s requires a caller-owned write transaction." % what)


def _network_text(value) -> Optional[str]:
    """Canonical network of a stored address value; None for one that is not an address (a hostname)."""
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


def published_name_record(conn, key, value) -> None:
    """Keep, or with None drop, the naming record of a publication."""
    _require_write_transaction(conn, "published name record")
    if value is None:
        conn.execute("DELETE FROM system_meta WHERE key=?", (key,))
    else:
        conn.execute("INSERT OR REPLACE INTO system_meta(key,value) VALUES(?,?)", (key, value))


def published_service_port_to_hostname(conn, service_id, *, hostname, intent, move_key) -> None:
    """Give up the Port of a publication that also has a hostname; the row keeps its identity."""
    _require_write_transaction(conn, "published service Port to hostname")
    if conn.execute(
            "UPDATE published_services SET publication_mode='fqdn', service_type='tcp', public_port=NULL, enabled=0, "
            "public_hostname=?, publication_intent_json=?, row_version=row_version+1, "
            "updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') "
            "WHERE id=? AND released=0 AND publication_mode='port'", (hostname, intent, service_id)).rowcount != 1:
        raise ControlPlaneError("Remote Service changed while its Port was being released")
    if conn.execute("UPDATE remote_service_meta SET delete_pending=0 WHERE service_id=?", (service_id,)).rowcount != 1:
        raise ControlPlaneError("Remote Service has no runtime record")
    if remote_service_meta_transition(conn, service_id, status="DEGRADED", pending_allocation=1, runtime_verified=0,
                                      reason="") != 1:
        raise ControlPlaneError("Remote Service state cannot change now")
    if conn.execute("DELETE FROM system_meta WHERE key=?", (move_key,)).rowcount != 1:
        raise ControlPlaneError("The move of this Remote Service is no longer recorded")


def remote_service_meta_transition(conn, service_id, *, status, pending_allocation, runtime_verified, reason) -> int:
    """Move one live (not delete-pending) remote service meta row through the transition table.

    Returns 1 when moved, 0 when the row is missing, delete-pending or changed
    underneath (the caller turns that into its own CAS error).
    """
    _require_write_transaction(conn, "remote service meta transition")
    row = conn.execute("SELECT status,delete_pending FROM remote_service_meta WHERE service_id=?",
                       (service_id,)).fetchone()
    if row is None or row[1] != 0:
        return 0
    try:
        _transitions.transition(
            conn, "remote_service_meta", service_id, frm=row[0], to=status, reason=reason,
            updates={"pending_allocation": pending_allocation, "runtime_verified": runtime_verified})
    except _transitions.TransitionLost:
        return 0
    return 1

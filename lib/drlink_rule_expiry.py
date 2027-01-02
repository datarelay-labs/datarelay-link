#!/usr/bin/env python3
"""Optional expiry for WHITELIST allow Rules (UX-06).

One optional Rule property ``expires_at`` (UTC absolute, ``YYYY-MM-DDTHH:MM:SSZ``,
NULL = permanent). Semantics:

* A relative duration (``30m`` / ``24h`` / ``7d``) is resolved exactly once, when the
  mutation is committed. Only the absolute UTC time is stored and replayed.
* ``never`` clears the expiry. Omitting the field never changes it.
* Expiry is *admission-only*: it is evaluated for each new authorization. It never
  disables or deletes the Rule and never terminates an already admitted
  connection/request/job.
* Any value that cannot be parsed counts as expired (fail closed).
* Expiry is final. Once an expiry instant has passed on this Server, ``expiry_lapsed_for``
  holds that instant and the Rule stays expired even if the clock goes back. Only a
  different ``expires_at``, set explicitly, renews the Rule.
"""
from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

EXPIRY_TABLES = ("policy_rules", "ai_policy_rules")

_DURATION = re.compile(r"^([1-9][0-9]{0,5})([mhd])$")
_RFC3339 = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"
)
_STORED = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_UNIT = {"m": timedelta(minutes=1), "h": timedelta(hours=1), "d": timedelta(days=1)}

DISCLOSURE = (
    "Expiry stops NEW connections, requests and jobs after the time shown. "
    "Sessions or jobs that were already admitted are not guaranteed to end."
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _now(now: Optional[datetime]) -> datetime:
    value = now if now is not None else utcnow()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _fmt(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_expires(token: str, *, now: Optional[datetime] = None, allow_past: bool = False) -> Optional[str]:
    """Return the UTC absolute expiry to store, or None for ``never`` (clear).

    Raises ValueError for anything else; callers must not change the Rule then.
    """
    if not isinstance(token, str) or token != token.strip() or not token:
        raise ValueError("expires needs 24h, 30m, 7d, an RFC3339 timestamp with offset, or never")
    if token == "never":
        return None
    current = _now(now)
    match = _DURATION.match(token)
    if match:
        try:
            return _fmt(current + int(match.group(1)) * _UNIT[match.group(2)])
        except OverflowError:
            raise ValueError("expires duration is too large") from None
    if _RFC3339.match(token):
        try:
            moment = datetime.fromisoformat(token.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("expires is not a valid RFC3339 timestamp") from None
        if moment.tzinfo is None:
            raise ValueError("expires timestamp needs a UTC offset")
        moment = moment.astimezone(timezone.utc).replace(microsecond=0)
        if moment <= current and not allow_past:
            raise ValueError("expires must be in the future; use 'never' to clear it")
        return _fmt(moment)
    raise ValueError("expires needs 24h, 30m, 7d, an RFC3339 timestamp with offset, or never")


def is_relative(token) -> bool:
    """True for a relative duration such as 24h (resolved once per committed mutation)."""
    return isinstance(token, str) and bool(_DURATION.match(token))


def _stored_moment(expires_at: str) -> Optional[datetime]:
    if not isinstance(expires_at, str) or not _STORED.match(expires_at):
        return None
    try:
        return datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def is_expired(expires_at: Optional[str], *, now: Optional[datetime] = None) -> bool:
    """True when the Rule must not admit new authorizations (fail closed).

    Only NULL means permanent. A blank or otherwise unreadable stored value is expired.
    """
    if expires_at is None:
        return False
    moment = _stored_moment(expires_at)
    if moment is None:
        return True
    return _now(now) >= moment


def row_expires_at(row) -> Optional[str]:
    try:
        return row["expires_at"]
    except (KeyError, IndexError, TypeError):
        return None


def row_is_expired(row, *, now: Optional[datetime] = None) -> bool:
    """True when the Rule expired by the clock, or was recorded as expired before the clock went back.

    A row that has an expiry must be read with ``expiry_lapsed_for``: a missing column is a programming error,
    not a Rule that never lapsed.
    """
    text = row_expires_at(row)
    if text is None:
        return False
    return row["expiry_lapsed_for"] == text or is_expired(text, now=now)


def expires_epoch(row) -> Optional[int]:
    """First whole second at which the Rule no longer counts; None when it is permanent."""
    text = row_expires_at(row)
    if text is None:
        return None
    moment = _stored_moment(text)
    return 0 if moment is None or row["expiry_lapsed_for"] == text else int(moment.timestamp())


def rule_in_effect(row, *, now: Optional[datetime] = None, ignore_expiry: bool = False) -> bool:
    """enabled AND not expired. Used at every new authorization (no cleanup timer).

    ``ignore_expiry`` re-checks an already admitted session: expiry is admission-only,
    but a disabled Rule is still an explicit revocation.
    """
    if not row["enabled"]:
        return False
    return ignore_expiry or not row_is_expired(row, now=now)


def format_expiry(expires_at: Optional[str], *, now: Optional[datetime] = None, lapsed: bool = False) -> str:
    if expires_at is None:
        return "permanent"
    moment = _stored_moment(expires_at)
    if moment is None:
        return "INVALID (%s) - treated as EXPIRED" % expires_at
    delta = moment - _now(now)
    if lapsed or delta.total_seconds() <= 0:
        return "EXPIRED at %s (Rule retained; extend with expires <duration>)" % expires_at
    minutes = int(delta.total_seconds() // 60)
    days, rem = divmod(minutes, 1440)
    hours, mins = divmod(rem, 60)
    parts = []
    if days:
        parts.append("%dd" % days)
    if days or hours:
        parts.append("%dh" % hours)
    parts.append("%dm" % mins)
    return "expires %s (%s remaining)" % (expires_at, " ".join(parts))


def list_status(enabled, expires_at: Optional[str], *, now: Optional[datetime] = None, lapsed: bool = False) -> str:
    """List-line status. Permanent Rules keep the historic ``enabled``/``disabled`` text.

    ``disabled`` (an operator choice) and ``EXPIRED`` (the clock) are shown separately.
    """
    base = "enabled" if enabled else "disabled"
    if expires_at is None:
        return base
    if lapsed or is_expired(expires_at, now=now):
        return "%s, EXPIRED" % base
    return "%s, expires %s" % (base, expires_at)


def detail_lines(expires_at: Optional[str], *, pad: bool = False, now: Optional[datetime] = None,
                 lapsed: bool = False) -> list:
    """Detail-view lines for a limited Rule; nothing for a permanent Rule (output unchanged)."""
    if expires_at is None:
        return []
    keys = ("Expires     : ", "Note        : ") if pad else ("Expires: ", "Note: ")
    return [keys[0] + format_expiry(expires_at, now=now, lapsed=lapsed), keys[1] + DISCLOSURE]


def row_status(row, *, now: Optional[datetime] = None) -> str:
    return list_status(row["enabled"], row_expires_at(row), now=now, lapsed=row_is_expired(row, now=now))


def row_detail_lines(row, *, pad: bool = False, now: Optional[datetime] = None) -> list:
    return detail_lines(row_expires_at(row), pad=pad, now=now, lapsed=row_is_expired(row, now=now))


def ensure_expiry_schema(conn: sqlite3.Connection) -> None:
    """Idempotent migration: add nullable ``expires_at``; existing rows stay permanent."""
    # One row per (plane, rule, expiry instant) that was observed to lapse; it keeps the
    # audit trail from repeating for every denied call.
    conn.execute(
        "CREATE TABLE IF NOT EXISTS rule_expiry_observed("
        "plane TEXT NOT NULL, rule_name TEXT NOT NULL, expires_at TEXT NOT NULL, "
        "observed_at TEXT NOT NULL, PRIMARY KEY(plane, rule_name, expires_at))"
    )
    for table in EXPIRY_TABLES:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)]
        if cols and "expires_at" not in cols:
            conn.execute("ALTER TABLE %s ADD COLUMN expires_at TEXT" % table)
        if cols and "expiry_lapsed_for" not in cols:
            conn.execute("ALTER TABLE %s ADD COLUMN expiry_lapsed_for TEXT" % table)

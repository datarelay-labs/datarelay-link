"""The single writer of persisted state transitions (design v2, common part 1).

Every state-bearing table lists its legal edges once. A transition is one conditional UPDATE
whose row count is checked, so a lost race or a skipped row is an error the caller must
handle, never a silent no-op. Status literals are not written anywhere else for the tables
registered here (rule S1 of tools/structure_lint.py).
"""
from __future__ import annotations

import json
import sqlite3
from typing import Optional

from drlink_control_db import ControlPlaneError, utc_now_iso


class IllegalTransition(ControlPlaneError):
    """The requested edge is not in the table; nothing was written."""


class TransitionLost(ControlPlaneError):
    """The row was not in the expected state any more; nothing was written."""


# (from status, from reason or "*", to status). "*" matches any recorded reason.
REQUEST_EDGES = frozenset({
    ("PENDING", "*", "APPLIED"),
    ("PENDING", "*", "FAILED"),
    ("FAILED", "ACTIVATION_PENDING", "APPLIED"),
    ("FAILED", "ACTIVATION_PENDING", "FAILED"),
})

# Agent-side receipt of a request: written STARTED before applying, then final once.
RECEIPT_EDGES = frozenset({
    ("STARTED", "*", "APPLIED"),
    ("STARTED", "*", "FAILED"),
})

EDGES = {
    "managed_remote_service_requests": REQUEST_EDGES,
    "agent_remote_service_request_receipts": RECEIPT_EDGES,
    # Queue jobs are owned by the claiming client while running. Keep these
    # edges explicit: terminal states never return to the runnable queue.
    "ai_jobs": frozenset({
        ("queued", "*", "running"),
        ("queued", "*", "expired"),
        ("queued", "*", "cancelled"),
        ("queued", "*", "failed"),
        ("queued", "*", "denied"),
        ("queued", "*", "timeout"),
        ("running", "*", "done"),
        ("running", "*", "failed"),
        ("running", "*", "cancelled"),
        ("running", "*", "expired"),
        ("running", "*", "timeout"),
        ("running", "*", "recovery_required"),
    }),
    "ai_oauth_pending": frozenset({
        ("pending", "*", "approved"),
        ("pending", "*", "denied"),
        ("approved", "*", "denied"),
    }),
    "runtime_generations": frozenset(
        (frm, "*", to)
        for frm in ("active", "not_configured", "failed", "mismatch")
        for to in ("active", "not_configured", "failed", "mismatch")
        if frm != to
    ),
    "agent_remote_services": frozenset(
        (frm, "*", to)
        for frm in ("HEALTHY", "DEGRADED", "DISABLED")
        for to in ("HEALTHY", "DEGRADED", "DISABLED")
    ),
    "remote_service_meta": frozenset(
        (frm, "*", to)
        for frm in ("HEALTHY", "DEGRADED", "DISABLED")
        for to in ("HEALTHY", "DEGRADED", "DISABLED")
    ),
    "clients": frozenset(
        (frm, "*", to)
        for frm in ("connected", "disconnected")
        for to in ("connected", "disconnected")
    ),
    "objects": frozenset({
        ("active", "*", "active"), ("active", "*", "orphaned"),
        ("orphaned", "*", "active"), ("orphaned", "*", "orphaned"),
    }),
}

# Tables that carry no completion timestamp column.
NO_COMPLETED_AT = frozenset({"agent_remote_service_request_receipts", "ai_jobs", "ai_oauth_pending", "runtime_generations", "agent_remote_services", "remote_service_meta", "objects", "clients"})
NO_REASON = frozenset({"ai_jobs", "ai_oauth_pending", "runtime_generations", "objects", "clients"})
ROW_KEY = {"runtime_generations": "plane", "agent_remote_services": "name", "remote_service_meta": "service_id", "clients": "id"}
REASON_COLUMN = {"objects": "orphan_reason"}

# Additional assignments are deliberately table-specific. Callers cannot use
# the transition writer to update arbitrary columns while claiming an edge.
TRANSITION_COLUMNS = {
    "managed_remote_service_requests": frozenset(),
    "agent_remote_service_request_receipts": frozenset(),
    "ai_jobs": frozenset({
        "updated_at", "result_json", "claim_token", "attempt_id", "claimed_at",
        "queue_ms", "run_ms", "total_ms", "output_size", "output_sha256",
        "output_stage_name", "output_state", "output_expires_at", "output_cleanup_pending",
    }),
    "ai_oauth_pending": frozenset({"decision_at", "code_plain", "principal_id"}),
    "runtime_generations": frozenset({
        "db_revision", "generation", "error", "artifact_path", "activated_at",
    }),
    "agent_remote_services": frozenset({
        "runtime_verified", "updated_at", "destination", "destination_client_id",
        "service_object", "enabled", "endpoint_host", "endpoint_port",
        "public_hostname", "pending_allocation", "delete_pending", "pool_class", "enrollment_seed",
    }),
    "remote_service_meta": frozenset({
        "runtime_verified", "pending_allocation", "destination_name", "destination_client_id",
    }),
    "clients": frozenset({"label", "description", "hostname", "connected", "row_version", "updated_at"}),
    "objects": frozenset({"orphan_reason", "updated_at"}),
}


def is_legal(table: str, frm: str, frm_reason: Optional[str], to: str) -> bool:
    edges = EDGES[table]
    return (frm, "*", to) in edges or (frm, frm_reason or "", to) in edges


def transition(conn: sqlite3.Connection, table: str, row_id: str, *, frm: str, to: str,
               reason: str = "", frm_reason: Optional[str] = None,
               client_id: Optional[str] = None, completed_at: Optional[str] = None,
               owner_id: Optional[str] = None, expected_claim_token: Optional[str] = None,
               updates: Optional[dict] = None) -> None:
    """Move one row from `frm` to `to`; raise unless exactly that row was in `frm`."""
    if not conn.in_transaction:
        raise IllegalTransition("State transition requires a caller-owned write transaction.")
    if table not in EDGES:
        raise IllegalTransition("No transition table is registered for %s." % table)
    if not is_legal(table, frm, frm_reason, to):
        raise IllegalTransition(
            "%s: %s%s -> %s is not a legal transition." % (
                table, frm, "/" + frm_reason if frm_reason else "", to))
    extra = dict(updates or {})
    if not set(extra).issubset(TRANSITION_COLUMNS[table]):
        raise IllegalTransition("Unregistered transition columns for %s." % table)
    if table in NO_REASON:
        assignments = ["status=?"] + ["%s=?" % col for col in sorted(extra)]
        key_col = ROW_KEY.get(table, "id")
        sql = "UPDATE %s SET %s WHERE %s=? AND status=?" % (table, ", ".join(assignments), key_col)
        params = [to] + [extra[col] for col in sorted(extra)] + [row_id, frm]
    elif table in NO_COMPLETED_AT:
        key_col = ROW_KEY.get(table, "id")
        assignments = ["status=?", "reason=?"] + ["%s=?" % col for col in sorted(extra)]
        sql = "UPDATE %s SET %s WHERE %s=? AND status=?" % (table, ", ".join(assignments), key_col)
        params = [to, reason] + [extra[col] for col in sorted(extra)] + [row_id, frm]
    else:
        sql = "UPDATE %s SET status=?, reason=?, completed_at=? WHERE id=? AND status=?" % table
        params = [to, reason, completed_at or utc_now_iso(), row_id, frm]
    if table == "objects":
        sql += " AND orphan_reason IS ?"
        params.append(frm_reason)
    elif frm_reason is not None:
        sql += " AND %s=?" % REASON_COLUMN.get(table, "reason")
        params.append(frm_reason)
    if client_id is not None:
        sql += " AND client_id=?"
        params.append(client_id)
    if owner_id is not None:
        if table != "ai_jobs":
            raise IllegalTransition("Owner binding is not registered for %s." % table)
        sql += " AND client_id=?"
        params.append(owner_id)
    if expected_claim_token is not None:
        if table != "ai_jobs":
            raise IllegalTransition("Claim ownership is not registered for %s." % table)
        sql += " AND claim_token=?"
        params.append(expected_claim_token)
    if conn.execute(sql, params).rowcount != 1:
        raise TransitionLost(
            "%s %s was not %s any more; no change was recorded." % (table, row_id, frm))


def record_managed_request_effect(conn: sqlite3.Connection, request_id: str) -> None:
    """Record the first effect in the same transaction as the publication."""
    if not conn.in_transaction:
        raise IllegalTransition("Managed publication effect requires a write transaction.")
    changed = conn.execute(
        "UPDATE managed_remote_service_requests SET effect_applied_at=COALESCE(effect_applied_at,?) "
        "WHERE id=? AND status='PENDING'", (utc_now_iso(), request_id)).rowcount
    if changed != 1:
        raise TransitionLost("Managed Remote Service request changed during publication.")

def append_managed_request_history(conn: sqlite3.Connection, request_id: str, history: list) -> None:
    """Store receipt evidence under the same lock used to read its previous history."""
    if not conn.in_transaction:
        raise IllegalTransition("Managed request history requires a write transaction.")
    changed = conn.execute(
        "UPDATE managed_remote_service_requests SET agent_history=? WHERE id=?",
        (json.dumps(history, separators=(",", ":")), request_id)).rowcount
    if changed != 1:
        raise TransitionLost("Managed request history target disappeared.")

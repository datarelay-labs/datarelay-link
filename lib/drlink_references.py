"""Typed, row-versioned references for delayed control-plane operations.

The table/column allowlist is deliberate: persisted JSON is data, never SQL.
Callers capture references when they admit work and revalidate them at the
effect boundary while holding the same SQLite write transaction as the effect.
"""
from __future__ import annotations

from dataclasses import dataclass
import sqlite3
from typing import Iterable

from drlink_control_db import ControlPlaneError


class StaleReference(ControlPlaneError):
    """A typed reference was deleted, rebound, or changed after admission."""


@dataclass(frozen=True, order=True)
class TypedReference:
    kind: str
    id: str
    row_version: int

    def as_dict(self) -> dict:
        return {"kind": self.kind, "id": self.id, "row_version": self.row_version}


# Public storage kinds which participate in delayed authorization/use. Keep
# this list narrow and explicit; extending it requires a schema-backed test.
_TABLES = {
    "ai_identity": ("ai_principals", "id"),
    "network_object": ("objects", "id"),
    "network_group": ("object_groups", "id"),
    "permission_object": ("permission_objects", "id"),
    "permission_group": ("permission_groups", "id"),
    "ai_access_rule": ("ai_policy_rules", "id"),
    "policy_rule": ("policy_rules", "id"),
    "access_policy": ("access_policies", "plane"),
    "service_object": ("service_objects", "id"),
    "service_group": ("service_groups", "id"),
    "fixed_tcp": ("fixed_tcp", "id"),
    "managed_host": ("clients", "id"),
    "client_group": ("client_groups", "id"),
    "remote_service": ("published_services", "id"),
    "legacy_ai_access_rule": ("ai_access_rules", "id"),
}


def _coerce(ref) -> TypedReference:
    if isinstance(ref, TypedReference):
        out = ref
    elif isinstance(ref, dict):
        try:
            out = TypedReference(str(ref["kind"]), str(ref["id"]), int(ref["row_version"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise StaleReference("Malformed typed reference.") from exc
    else:
        raise StaleReference("Malformed typed reference.")
    if out.kind not in _TABLES or not out.id or out.row_version < 1:
        raise StaleReference("Unknown or invalid typed reference.")
    return out


# Keep well below the SQLite compound-select (500) and older bind (999)
# defaults. Only fixed allowlisted table/column names enter SQL syntax.
_CAPTURE_CHUNK = 128


def capture_references(conn: sqlite3.Connection, refs: Iterable[tuple[str, str]]) -> list[dict]:
    """Capture current row versions in bounded, statement-consistent batches."""
    captured = []
    keys = []
    seen = set()
    for kind, identity in refs:
        if kind not in _TABLES or not str(identity or ""):
            raise StaleReference("Unknown or empty typed reference.")
        key = (kind, str(identity))
        if key not in seen:
            seen.add(key)
            keys.append(key)
    for start in range(0, len(keys), _CAPTURE_CHUNK):
        chunk = keys[start:start + _CAPTURE_CHUNK]
        statements = []
        args = []
        for slot, (kind, identity) in enumerate(chunk):
            table, key_col = _TABLES[kind]
            statements.append(
                "SELECT ? AS ref_slot,row_version FROM %s WHERE %s=?" % (table, key_col))
            args.extend((slot, identity))
        versions = {row["ref_slot"]: row["row_version"]
                    for row in conn.execute(" UNION ALL ".join(statements), args)}
        for slot, (kind, identity) in enumerate(chunk):
            if slot not in versions:
                raise StaleReference("Referenced %s no longer exists." % kind.replace("_", " "))
            version = int(versions[slot])
            if version < 1:
                raise StaleReference("Referenced %s has an invalid row version." % kind.replace("_", " "))
            captured.append(TypedReference(kind, identity, version).as_dict())
    return sorted(captured, key=lambda x: (x["kind"], x["id"]))


def references_of(conn: sqlite3.Connection, kind: str, identity: str) -> list[dict]:
    """Return known incoming dependencies as typed, versioned owner references.

    This inventory is intentionally explicit and covers live policy and
    publication relationships. Unknown kinds fail closed instead of silently
    claiming an entity is unreferenced.
    """
    if kind not in _TABLES or not identity:
        raise StaleReference("Unknown or empty reference target.")
    queries = {
        "ai_identity": (
            ("ai_access_rule", "SELECT id,row_version FROM ai_policy_rules WHERE source_identity_id=?"),
            ("legacy_ai_access_rule", "SELECT id,row_version FROM ai_access_rules WHERE principal_id=?"),
        ),
        "network_object": (
            ("ai_access_rule", "SELECT id,row_version FROM ai_policy_rules WHERE destination_ref_kind='object' AND destination_ref_id=?"),
            ("legacy_ai_access_rule", "SELECT r.id,r.row_version FROM ai_rule_targets t JOIN ai_access_rules r ON r.id=t.rule_id WHERE t.target_kind='endpoint' AND t.target_id=?"),
            ("network_group", "SELECT g.id,g.row_version FROM object_group_members m JOIN object_groups g ON g.id=m.group_id WHERE m.member_kind='object' AND m.member_id=?"),
            ("network_group", "SELECT g.id,g.row_version FROM object_group_members m JOIN object_groups g ON g.id=m.group_id WHERE m.member_kind='group' AND m.member_id=?"),
            ("policy_rule", "SELECT r.id,r.row_version FROM rule_sources x JOIN policy_rules r ON r.id=x.rule_id WHERE x.ref_kind='object' AND x.ref_id=?"),
            ("policy_rule", "SELECT r.id,r.row_version FROM rule_destinations x JOIN policy_rules r ON r.id=x.rule_id WHERE x.ref_kind='object' AND x.ref_id=?"),
            ("fixed_tcp", "SELECT id,row_version FROM fixed_tcp WHERE destination_object_id=?"),
        ),
        "network_group": (
            ("ai_access_rule", "SELECT id,row_version FROM ai_policy_rules WHERE destination_ref_kind='group' AND destination_ref_id=?"),
            ("network_group", "SELECT g.id,g.row_version FROM object_group_members m JOIN object_groups g ON g.id=m.group_id WHERE m.member_kind='group' AND m.member_id=?"),
            ("policy_rule", "SELECT r.id,r.row_version FROM rule_sources x JOIN policy_rules r ON r.id=x.rule_id WHERE x.ref_kind='group' AND x.ref_id=?"),
            ("policy_rule", "SELECT r.id,r.row_version FROM rule_destinations x JOIN policy_rules r ON r.id=x.rule_id WHERE x.ref_kind='group' AND x.ref_id=?"),
        ),
        "permission_object": (
            ("ai_access_rule", "SELECT id,row_version FROM ai_policy_rules WHERE permission_ref_kind='permission_object' AND permission_ref_id=?"),
            ("permission_group", "SELECT g.id,g.row_version FROM permission_group_members m JOIN permission_groups g ON g.id=m.group_id WHERE m.permission_object_id=?"),
        ),
        "permission_group": (
            ("ai_access_rule", "SELECT id,row_version FROM ai_policy_rules WHERE permission_ref_kind='permission_group' AND permission_ref_id=?"),
        ),
        "service_object": (
            ("service_group", "SELECT g.id,g.row_version FROM service_group_members m JOIN service_groups g ON g.id=m.group_id WHERE m.service_object_id=?"),
            ("policy_rule", "SELECT r.id,r.row_version FROM rule_service_refs x JOIN policy_rules r ON r.id=x.rule_id WHERE x.ref_kind='service_object' AND x.ref_id=?"),
            ("remote_service", "SELECT s.id,s.row_version FROM remote_service_meta m JOIN published_services s ON s.id=m.service_id WHERE m.service_object_id=? AND s.released=0"),
        ),
        "service_group": (
            ("policy_rule", "SELECT r.id,r.row_version FROM rule_service_refs x JOIN policy_rules r ON r.id=x.rule_id WHERE x.ref_kind='service_group' AND x.ref_id=?"),
        ),
        "managed_host": (
            # A host's own services are retired atomically with that host. Only
            # services owned by another host are incoming dependencies.
            ("remote_service", "SELECT s.id,s.row_version FROM published_services s JOIN remote_service_meta m ON m.service_id=s.id WHERE m.destination_client_id=? AND s.released=0 AND s.client_id != m.destination_client_id"),
        ),
        "client_group": (
            ("legacy_ai_access_rule", "SELECT r.id,r.row_version FROM ai_rule_targets t JOIN ai_access_rules r ON r.id=t.rule_id WHERE t.target_kind='client-group' AND t.target_id=?"),
        ),
        "remote_service": (),
    }
    if kind not in queries:
        raise StaleReference("No dependency inventory is registered for %s." % kind)
    out = []
    for owner_kind, sql in queries[kind]:
        for row in conn.execute(sql, (identity,)):
            version = int(row["row_version"])
            if version < 1:
                raise StaleReference("A dependency has an invalid row version.")
            out.append(TypedReference(owner_kind, str(row["id"]), version).as_dict())
    return sorted(out, key=lambda x: (x["kind"], x["id"]))


def assert_unreferenced(conn: sqlite3.Connection, kind: str, identity: str) -> None:
    """Fail closed at a deletion boundary if the shared inventory finds a dependency."""
    refs = references_of(conn, kind, identity)
    if refs:
        raise StaleReference("Cannot delete referenced %s (%d dependents remain)." %
                             (kind.replace("_", " "), len(refs)))


def revalidate_at_use(conn: sqlite3.Connection, refs: Iterable[dict]) -> None:
    """Fail closed unless every typed identity still has its admitted row version."""
    if not conn.in_transaction:
        raise StaleReference("Reference revalidation requires the effect transaction.")
    for raw in refs:
        ref = _coerce(raw)
        table, key_col = _TABLES[ref.kind]
        row = conn.execute(
            "SELECT row_version FROM %s WHERE %s=?" % (table, key_col), (ref.id,)
        ).fetchone()
        if row is None or int(row["row_version"]) != ref.row_version:
            raise StaleReference("Referenced %s changed or disappeared before use." % ref.kind.replace("_", " "))
